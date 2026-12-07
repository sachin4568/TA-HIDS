"""
Machine Learning Anomaly Detection Pipeline & Feature Extraction (Phase 6).
Provides normalized, privacy-filtered feature representations for Isolation Forest
and LSTM sequence models, routing signature misses to ML anomaly detectors.

Key Design Principles:
1. First Layer Preserved: YARA signatures and IOC hash lookups run first;
   events that miss signatures are forwarded to ML detectors.
2. Explicit Data Availability: Missing telemetry (e.g. socket table failure,
   unreadable parent) is represented explicitly in feature vectors so missing
   visibility is never mistaken for benign behavior.
3. Privacy & Secret Scrubbing: Passwords, tokens, API keys, and sensitive paths
   are scrubbed before feature vector construction.
4. Explainable Scoring: ML findings attach the exact feature contributions and
   transition anomalies that produced the score.
5. Fail-Safe Shadow Mode: Operates in alert-only / shadow mode by default.
"""

import hashlib
import json
import logging
import math
import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np

from finding import Finding, get_utc_iso_timestamp
from normalizer import normalize_path

logger = logging.getLogger(__name__)

# Secret scrubbing patterns
SUSPICIOUS_EXTENSIONS = {'.scr', '.vbs', '.js', '.bat', '.cmd', '.ps1', '.hta', '.cpl', '.pif', '.wsf', '.jar'}
OFFICE_BROWSER_EXES = {'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'opera.exe'}
SYSTEM_DIRECTORIES = {
    'c:\\windows\\system32',
    'c:\\windows\\syswow64',
    'c:\\windows',
    'c:\\program files',
    'c:\\program files (x86)',
    'c:\\tools',
}


def scrub_secrets(text: str) -> str:
    """Scrub sensitive credentials, passwords, authorization tokens, and JWTs from text."""
    if not text:
        return ""
    scrubbed = text
    scrubbed = re.sub(r'(password|passwd|pwd|secret|token|api_?key|bearer|authorization)\s*[:=]\s*["\']?([^"\'\s]+)["\']?', r'\1: [REDACTED]', scrubbed, flags=re.IGNORECASE)
    scrubbed = re.sub(r'(-{1,2}(?:p|pwd|password|token|key|secret))\s+([^\s]+)', r'\1 [REDACTED]', scrubbed, flags=re.IGNORECASE)
    scrubbed = re.sub(r'(ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)', r'[REDACTED_JWT]', scrubbed)
    scrubbed = re.sub(r'([A-Za-z0-9+/]{40,}={0,2})', r'[REDACTED_BASE64]', scrubbed)
    return scrubbed


def calculate_shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string (higher entropy indicates encoding or encryption)."""
    if not text:
        return 0.0
    prob_dist = [float(text.count(c)) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in prob_dist if p > 0.0)


class IsolationForestFeatureExtractor:
    """
    Extracts fixed-length normalized numeric and categorical feature vectors
    for individual process, file, or host events.
    Schema Version: 1.0.0
    Feature Count: 16
    """

    FEATURE_NAMES = [
        "path_is_system",
        "path_is_user_profile",
        "path_is_temp",
        "has_suspicious_extension",
        "file_size_log",
        "is_known_parent_child",
        "parent_is_system",
        "parent_is_office_or_browser",
        "is_late_night",
        "num_connections_scaled",
        "has_remote_connection",
        "cmdline_length_log",
        "cmdline_entropy",
        "telemetry_net_unavailable",
        "telemetry_parent_unavailable",
        "is_unsigned_or_unknown",
    ]
    SCHEMA_VERSION = "1.0.0"

    def __init__(self, known_parent_child_pairs: Optional[Set[str]] = None):
        self.known_parent_child_pairs = set(known_parent_child_pairs or [])

    def extract_features(self, event_data: Dict[str, Any]) -> Tuple[np.ndarray, Dict[str, Any]]:
        """
        Extract fixed 16-dimensional normalized feature vector from event dictionary.
        Returns (feature_array, raw_features_dict).
        Raises ValueError on non-dict or non-finite numeric fields.
        """
        if not isinstance(event_data, dict):
            raise ValueError("Event data must be a dictionary")

        raw_path = str(event_data.get("path") or event_data.get("process_path") or "").lower()
        eval_path = str(event_data.get("ml_eval_path") or raw_path).lower()
        name = str(event_data.get("name") or event_data.get("process_name") or os.path.basename(raw_path)).lower()
        parent_name = str(event_data.get("parent_name") or "unknown").lower()
        parent_path = str(event_data.get("parent_path") or "").lower()
        is_file_event = str(event_data.get("source") or event_data.get("event_type") or "").lower() == "file"
        raw_cmdline = str(event_data.get("command_line") or event_data.get("cmdline") or "")
        cmdline = scrub_secrets(raw_cmdline)

        # 1. Path indicators (use ml_eval_path when supplied so watch-root prefixes don't mask/inflate Temp flags)
        path = raw_path
        path_is_system = 1.0 if any(path.startswith(sd) for sd in SYSTEM_DIRECTORIES) else 0.0
        path_is_user = 1.0 if ("\\users\\" in eval_path or "\\appdata\\" in eval_path) else 0.0
        path_is_temp = 1.0 if ("\\temp\\" in eval_path or "\\tmp\\" in eval_path or "\\users\\public\\" in eval_path or "users\\public" in eval_path) else 0.0

        # 2. Extension
        _, ext = os.path.splitext(path or name)
        has_susp_ext = 1.0 if ext.lower() in SUSPICIOUS_EXTENSIONS else 0.0

        # 3. File size (log scaled: ~5 for 100KB, ~7 for 10MB, normalized / 8.0)
        raw_size = event_data.get("size_bytes")
        if raw_size is None:
            raw_size = event_data.get("size", 0)
        if raw_size is None:
            raw_size = 0
        try:
            size_bytes = float(raw_size)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Malformed size_bytes value: {raw_size!r}") from exc
        if not math.isfinite(size_bytes) or size_bytes < 0:
            raise ValueError(f"Non-finite or negative size_bytes value: {raw_size!r}")
        file_size_log = min(1.0, math.log10(size_bytes + 1.0) / 8.0) if size_bytes > 0 else 0.0

        # 4. Process tree relationship
        pair_key = f"{parent_name}->{name}"
        is_known_pair = 1.0 if pair_key in self.known_parent_child_pairs else 0.0
        parent_is_system = 1.0 if any(parent_path.startswith(sd) for sd in SYSTEM_DIRECTORIES) else 0.0
        is_browser_child = (parent_name in {'chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'opera.exe'} and name == parent_name)
        parent_is_office_browser = 1.0 if (parent_name in OFFICE_BROWSER_EXES and not is_browser_child) else 0.0

        # 5. Temporal
        explicit_hour = event_data.get("hour")
        if explicit_hour is not None:
            try:
                hour = int(explicit_hour)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Malformed hour value: {explicit_hour!r}") from exc
            if not 0 <= hour <= 23:
                raise ValueError(f"Out-of-range hour value: {explicit_hour!r}")
        else:
            hour = time.localtime().tm_hour
        is_late_night = 1.0 if hour in (23, 0, 1, 2, 3, 4, 5) else 0.0

        # 6. Network context
        connections = event_data.get("connections") or []
        if not isinstance(connections, list):
            raise ValueError("connections field must be a list")
        num_connections = len(connections)
        num_connections_scaled = min(1.0, num_connections / 20.0)
        has_remote = 0.0
        for c in connections:
            if isinstance(c, dict):
                r_addr = c.get("raddr") or ()
                if r_addr and len(r_addr) >= 1 and r_addr[0] not in ("127.0.0.1", "::1", "localhost"):
                    has_remote = 1.0
                    break

        # 7. Command line complexity
        cmd_len = len(cmdline)
        cmdline_length_log = min(1.0, math.log10(cmd_len + 1.0) / 4.0) if cmd_len > 0 else 0.0
        cmdline_entropy = min(1.0, calculate_shannon_entropy(cmdline) / 8.0)

        # 8. Data availability flags (CRITICAL: missing data is an explicit anomaly input)
        data_avail = event_data.get("data_availability") or {}
        if not isinstance(data_avail, dict):
            data_avail = {}
        conn_avail = str(data_avail.get("connections") or "")
        parent_avail = str(data_avail.get("parent_pid") or data_avail.get("parent_ancestry") or "")
        net_unavailable = 1.0 if conn_avail.startswith("UNAVAILABLE") else 0.0
        parent_unavailable = 1.0 if (parent_avail.startswith("UNAVAILABLE") or (not is_file_event and parent_name == "unknown")) else 0.0

        # 9. Signer status
        signer_status = str(event_data.get("signer_status") or "unknown").lower()
        if signer_status in ("valid", "trusted_catalog", "microsoft_signed", "not_applicable"):
            is_unsigned = 0.0
        elif is_file_event and ext.lower() not in SUSPICIOUS_EXTENSIONS:
            is_unsigned = 0.0
        else:
            is_unsigned = 1.0

        # Helper risk signals for explainability
        cmd_lower = cmdline.lower()
        cmdline_has_untrusted_staging = 1.0 if ("users\\public" in cmd_lower or ("\\temp\\" in cmd_lower and "powershell" in name) or ("\\temp\\" in cmd_lower and "certutil" in name)) else 0.0
        cmdline_has_suspicious_flags = 1.0 if any(k in cmd_lower for k in ("-urlcache", "downloadstring", "-enc ", "/transfer", "javascript:a=")) else 0.0

        features_dict = {
            "path_is_system": path_is_system,
            "path_is_user_profile": path_is_user,
            "path_is_temp": path_is_temp,
            "has_suspicious_extension": has_susp_ext,
            "file_size_log": file_size_log,
            "is_known_parent_child": is_known_pair,
            "parent_is_system": parent_is_system,
            "parent_is_office_or_browser": parent_is_office_browser,
            "is_late_night": is_late_night,
            "num_connections_scaled": num_connections_scaled,
            "has_remote_connection": has_remote,
            "cmdline_length_log": cmdline_length_log,
            "cmdline_entropy": cmdline_entropy,
            "telemetry_net_unavailable": net_unavailable,
            "telemetry_parent_unavailable": parent_unavailable,
            "is_unsigned_or_unknown": is_unsigned,
            "cmdline_has_untrusted_staging": cmdline_has_untrusted_staging,
            "cmdline_has_suspicious_flags": cmdline_has_suspicious_flags,
        }

        vector = np.array([features_dict[name] for name in self.FEATURE_NAMES], dtype=np.float32)
        if not np.all(np.isfinite(vector)):
            raise ValueError("Extracted feature vector contains non-finite values")
        return vector, features_dict


class LSTMSequenceFeatureExtractor:
    """
    Extracts time-ordered categorical event sequences for sequential anomaly detection.
    Encodes process, file, registry, and network event sequences into bounded window tokens.
    """

    EVENT_VOCAB = {
        "<PAD>": 0,
        "PROC_START": 1,
        "FILE_EXEC": 2,
        "FILE_WRITE": 3,
        "REG_PERSIST": 4,
        "NET_CONN": 5,
        "PROC_TERM": 6,
        "MISSING_GAP": 7,
        "<UNK>": 8,
    }
    REVERSE_VOCAB = {v: k for k, v in EVENT_VOCAB.items()}
    MAX_SEQ_LENGTH = 16

    @classmethod
    def token_to_id(cls, token: str) -> int:
        return cls.EVENT_VOCAB.get(token, cls.EVENT_VOCAB["<UNK>"])

    @classmethod
    def id_to_token(cls, token_id: int) -> str:
        return cls.REVERSE_VOCAB.get(token_id, "<UNK>")

    @classmethod
    def classify_event(cls, event: Dict[str, Any]) -> str:
        """Categorize an arbitrary raw telemetry event into a vocabulary token."""
        src = str(event.get("source") or event.get("event_type") or "").lower()
        action = str(event.get("action") or "").lower()

        if "missing" in src or event.get("is_gap"):
            return "MISSING_GAP"
        if src in ("registry", "reg") or "registry" in action:
            return "REG_PERSIST"
        if src in ("network", "net") or "connect" in action:
            return "NET_CONN"
        if "term" in action or src == "process_terminated":
            return "PROC_TERM"
        if src in ("file", "filesystem"):
            return "FILE_WRITE" if ("creat" in action or "modif" in action) else "FILE_EXEC"
        return "PROC_START"


class MLDetectionPipeline:
    """
    Coordinating pipeline routing signature misses to Isolation Forest and LSTM sequence detectors.
    Ensures explainability, shadow-mode compliance, and correlation with the incident engine.
    """

    def __init__(
        self,
        enabled: bool = True,
        shadow_mode: bool = True,
        if_model_path: str = "isolation_forest.json",
        lstm_model_path: str = "lstm_sequence.json",
        if_threshold: float = 0.65,
        lstm_threshold: float = 0.70,
        lstm_session_timeout_seconds: float = 300.0,
        signing_key: Optional[bytes] = None,
    ):
        self.enabled = enabled
        self.shadow_mode = shadow_mode
        self.signing_key = signing_key

        from isolation_forest_detector import IsolationForestAnomalyDetector
        from lstm_detector import LSTMSequenceAnomalyDetector

        self.if_detector = IsolationForestAnomalyDetector(
            model_path=if_model_path,
            threshold=if_threshold,
            signing_key=signing_key,
        )
        self.lstm_detector = LSTMSequenceAnomalyDetector(
            model_path=lstm_model_path,
            threshold=lstm_threshold,
            session_timeout_seconds=lstm_session_timeout_seconds,
            signing_key=signing_key,
        )

    def evaluate_telemetry(
        self,
        event_dict: Dict[str, Any],
        has_signature_match: bool = False,
        session_key: Optional[str] = None,
    ) -> List[Finding]:
        """
        Evaluate an event with ML models.
        Preserves Layer 1: If has_signature_match is True, does not produce duplicate ML findings.

        Threshold Calibration Notes:
        - Isolation Forest threshold (default 0.65): maps Liu et al. path-length score
          in [0, 1] where normal inliers score ~0.40-0.55 and isolated outliers score >= 0.65.
        - LSTM Sequence threshold (default 0.70): maps sigmoid-scaled transition NLL in [0, 1]
          where learned benign chains score < 0.55 and unexpected transitions score >= 0.70.
        Thresholds are configurable via [ML] isolation_forest_threshold / lstm_threshold in config.ini.
        """
        if not self.enabled or has_signature_match:
            return []

        findings: List[Finding] = []
        path = str(event_dict.get("path") or event_dict.get("process_path") or "")
        name = str(event_dict.get("name") or event_dict.get("process_name") or os.path.basename(path) or "unknown")
        pid = event_dict.get("pid")
        parent_pid = event_dict.get("parent_pid")
        scrubbed_cmd = scrub_secrets(str(event_dict.get("command_line") or event_dict.get("cmdline") or ""))
        norm_path, _ = normalize_path(path) if path else (None, None)

        # 1. Isolation Forest Evaluation
        if_res = self.if_detector.score_event(event_dict)
        if if_res.get("is_anomaly", False) and if_res.get("trained", False):
            score = if_res["score"]
            top_features_desc = ", ".join(f"{f['feature']}({round(f['observed_value'], 2)})" for f in if_res.get("top_contributing_features", []))
            msg = f"ISOLATION FOREST ANOMALY: {name} (Score: {score:.2f} >= {if_res['threshold']}) - Top contributors: {top_features_desc}"
            severity = "High" if score >= 0.80 else "Medium"
            conf = min(0.95, score)

            finding = Finding(
                source="ml_anomaly",
                message=msg,
                severity=severity,
                confidence=conf,
                detection_methods=["isolation_forest"],
                detection_source="isolation_forest",
                rule_or_model_version=f"ml:isolation_forest@{self.if_detector.MODEL_VERSION}",
                rule_or_detector_version=f"ml:isolation_forest@{self.if_detector.MODEL_VERSION}",
                response_status="shadow_mode_monitored" if self.shadow_mode else "alert_only",
                action_result="Alerted (ML Shadow Mode)" if self.shadow_mode else "Alerted (ML Anomaly)",
                evidence={
                    "detector": "isolation_forest",
                    "model": "isolation_forest",
                    "model_version": self.if_detector.MODEL_VERSION,
                    "model_status": if_res.get("status", self.if_detector.status),
                    "score": score,
                    "threshold": if_res["threshold"],
                    "contributing_features": if_res.get("top_contributing_features", []),
                    "top_features": if_res.get("top_contributing_features", []),
                    "data_availability": event_dict.get("data_availability", {}),
                    "shadow_mode": self.shadow_mode,
                },
                data_availability=event_dict.get("data_availability", {}),
                risk_score=int(score * 100),
                process_name=name,
                pid=pid,
                parent_pid=parent_pid,
                process_path=norm_path or path,
                command_line=scrubbed_cmd,
                action_taken="Shadow Mode Monitored" if self.shadow_mode else "Detected",
                alert_type="Anomaly",
            )
            findings.append(finding)

        # 2. LSTM Sequence Evaluation
        sess_id = session_key or str(pid or name)
        lstm_res = self.lstm_detector.record_and_score_event(sess_id, event_dict)
        if lstm_res.get("is_anomaly", False) and lstm_res.get("trained", False):
            score = lstm_res["score"]
            unexpected = lstm_res.get("unexpected_transitions", [])
            trans_desc = "; ".join(f"{u['from_token']}->{u['to_token']} (p={u['transition_probability']})" for u in unexpected) if unexpected else "Rare behavioral sequence"
            msg = f"LSTM SEQUENCE ANOMALY: Session {sess_id} (Score: {score:.2f} >= {lstm_res['threshold']}) - Transitions: {trans_desc}"
            severity = "High" if score >= 0.85 else "Medium"
            conf = min(0.95, score)

            finding = Finding(
                source="ml_anomaly",
                message=msg,
                severity=severity,
                confidence=conf,
                detection_methods=["lstm"],
                detection_source="lstm",
                rule_or_model_version=f"ml:lstm_sequence@{self.lstm_detector.MODEL_VERSION}",
                rule_or_detector_version=f"ml:lstm_sequence@{self.lstm_detector.MODEL_VERSION}",
                response_status="shadow_mode_monitored" if self.shadow_mode else "alert_only",
                action_result="Alerted (ML Shadow Mode)" if self.shadow_mode else "Alerted (ML Anomaly)",
                evidence={
                    "detector": "lstm",
                    "model": "lstm_sequence",
                    "model_version": self.lstm_detector.MODEL_VERSION,
                    "model_status": lstm_res.get("status", self.lstm_detector.status),
                    "score": score,
                    "threshold": lstm_res["threshold"],
                    "sequence_tokens": lstm_res.get("sequence_tokens", []),
                    "unexpected_transitions": unexpected,
                    "shadow_mode": self.shadow_mode,
                },
                data_availability=event_dict.get("data_availability", {}),
                risk_score=int(score * 100),
                process_name=name,
                pid=pid,
                parent_pid=parent_pid,
                process_path=norm_path or path,
                command_line=scrubbed_cmd,
                action_taken="Shadow Mode Monitored" if self.shadow_mode else "Detected",
                alert_type="Anomaly",
            )
            findings.append(finding)

        return findings

    def get_model_status(self) -> Dict[str, Any]:
        """Return operational state, versioning, thresholds, and drift metrics for ML detectors."""
        if_status = self.if_detector.get_model_status()
        lstm_status = self.lstm_detector.get_model_status()

        is_tampered = bool(if_status.get("tampered") or lstm_status.get("tampered"))
        all_trained = bool(if_status.get("trained") and lstm_status.get("trained"))
        any_trained = bool(if_status.get("trained") or lstm_status.get("trained"))

        if not self.enabled:
            overall = "DISABLED"
        elif is_tampered:
            overall = "TAMPERED_UNAVAILABLE"
        elif all_trained:
            overall = "TRAINED_OPERATIONAL"
        elif any_trained:
            overall = "PARTIALLY_TRAINED"
        else:
            overall = "UNTRAINED_FALLBACK"

        return {
            "enabled": self.enabled,
            "shadow_mode": self.shadow_mode,
            "overall_status": overall,
            "unknown_behavior_detection_active": bool(self.enabled and not is_tampered and all_trained),
            "tampered": is_tampered,
            "isolation_forest": if_status,
            "lstm_sequence": lstm_status,
        }

    def train_on_benign_observations(
        self,
        benign_events: List[Dict[str, Any]],
        benign_sequences: Optional[List[List[Dict[str, Any]]]] = None,
        signing_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Train both models on reviewed benign dataset and seal artifacts."""
        key = signing_key or self.signing_key
        if_meta = self.if_detector.train(benign_events, signing_key=key)

        seqs_to_train = benign_sequences or [benign_events[i:i+5] for i in range(0, max(1, len(benign_events)-4), 3)]
        lstm_meta = self.lstm_detector.train(seqs_to_train, signing_key=key)

        return {
            "trained_at": get_utc_iso_timestamp(),
            "isolation_forest": if_meta,
            "lstm_sequence": lstm_meta,
            "status": "MODELS_TRAINED_AND_SIGNED",
        }

    def train_on_baseline(self, custom_events: Optional[List[Dict[str, Any]]] = None) -> Tuple[bool, Any]:
        """Convenience method to retrain both models on reviewed benign events."""
        events = custom_events
        if not events:
            events = [
                {"name": "explorer.exe", "path": "C:\\Windows\\explorer.exe", "command_line": "C:\\Windows\\explorer.exe", "action": "process_created"},
                {"name": "svchost.exe", "path": "C:\\Windows\\System32\\svchost.exe", "command_line": "svchost.exe -k netsvcs", "action": "process_created"},
                {"name": "conhost.exe", "path": "C:\\Windows\\System32\\conhost.exe", "command_line": "conhost.exe", "action": "process_created"},
                {"name": "notepad.exe", "path": "C:\\Windows\\notepad.exe", "command_line": "notepad.exe", "action": "process_created"},
                {"name": "calc.exe", "path": "C:\\Windows\\calc.exe", "command_line": "calc.exe", "action": "process_created"},
            ] * 20
        try:
            meta = self.train_on_benign_observations(events)
            return True, meta
        except Exception as exc:
            return False, str(exc)


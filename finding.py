import json
import socket
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

# Standard severities
SEVERITY_LEVELS = ("Informational", "Low", "Medium", "High", "Critical")

# Standard confidence levels
CONFIDENCE_LEVELS = {
    "Low": 0.3,
    "Medium": 0.6,
    "High": 0.85,
    "Confirmed": 1.0,
}

# Standard response statuses
RESPONSE_STATUSES = (
    "detected_only",
    "quarantined",
    "quarantine_failed",
    "terminated",
    "termination_failed",
    "alert_only",
    "pending",
    "suppressed",
    "shadow_mode_monitored",
)

# Standard sources
SOURCES = (
    "file",
    "process",
    "registry",
    "behavior",
    "integrity",
    "system",
    "ml_anomaly",
)


def get_normalized_hostname() -> str:
    """Return canonical lowercase hostname."""
    try:
        return socket.gethostname().strip().lower()
    except Exception:
        return "unknown_host"


def get_utc_iso_timestamp(dt: Optional[datetime] = None) -> str:
    """Return ISO-8601 UTC timestamp with Z suffix."""
    if dt is None:
        dt = datetime.now(timezone.utc)
    elif dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


class Finding:
    """
    Unified finding representation for all detections:
    file, process, registry, behavior, integrity, and system events.

    Guarantees consistent schema, evidence capture, confidence, severity,
    response status, and visibility gap tracking.
    """

    def __init__(
        self,
        source: str,
        message: str,
        severity: str = "Medium",
        confidence: Union[float, str] = 0.8,
        rule_or_detector_version: str = "detector:generic@1.0.0",
        response_status: str = "detected_only",
        evidence: Optional[Dict[str, Any]] = None,
        data_availability: Optional[Dict[str, str]] = None,
        finding_id: Optional[str] = None,
        timestamp: Optional[str] = None,
        host: Optional[str] = None,
        risk_score: Optional[int] = None,
        # Provenance and pipeline fields
        detection_methods: Optional[List[str]] = None,
        detection_source: Optional[str] = None,
        rule_or_model_version: Optional[str] = None,
        sha256: Optional[str] = None,
        action_result: Optional[str] = None,
        acknowledged: bool = False,
        acknowledged_at: Optional[str] = None,
        acknowledged_by: Optional[str] = None,
        # Backward-compatible fields
        process_name: Optional[str] = None,
        pid: Optional[int] = None,
        parent_pid: Optional[int] = None,
        process_path: Optional[str] = None,
        command_line: Optional[str] = None,
        yara_rules: Optional[List[str]] = None,
        action_taken: Optional[str] = None,
        alert_type: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        self.finding_id = finding_id or str(uuid.uuid4())
        self.timestamp = timestamp or get_utc_iso_timestamp()
        self.host = host or get_normalized_hostname()
        self.source = source if source in SOURCES else (source or "system")
        self.message = str(message)

        # Standardize severity
        normalized_severity = severity.capitalize() if isinstance(severity, str) else "Medium"
        if normalized_severity not in SEVERITY_LEVELS:
            normalized_severity = "Medium"
        self.severity = normalized_severity

        # Standardize confidence (numeric 0.0 - 1.0)
        if isinstance(confidence, str):
            self.confidence = float(CONFIDENCE_LEVELS.get(confidence.capitalize(), 0.5))
        else:
            try:
                self.confidence = max(0.0, min(1.0, float(confidence)))
            except (ValueError, TypeError):
                self.confidence = 0.5

        self.rule_or_detector_version = str(rule_or_model_version or rule_or_detector_version)
        self.rule_or_model_version = self.rule_or_detector_version
        self.response_status = response_status if response_status in RESPONSE_STATUSES else "detected_only"

        # Evidence dictionary
        self.evidence: Dict[str, Any] = dict(evidence or {})

        # Visibility / Data availability tracking
        self.data_availability: Dict[str, str] = dict(data_availability or {})

        # Calculated risk score (0 - 100)
        if risk_score is not None:
            self.risk_score = max(0, min(100, int(risk_score)))
        else:
            severity_defaults = {
                "Informational": 10,
                "Low": 25,
                "Medium": 50,
                "High": 75,
                "Critical": 95,
            }
            base = severity_defaults.get(self.severity, 50)
            self.risk_score = int(round(base * self.confidence))

        # Backward compatibility attributes
        self.process_name = process_name or self.evidence.get("process_name") or ""
        self.pid = pid if pid is not None else self.evidence.get("pid")
        self.parent_pid = parent_pid if parent_pid is not None else self.evidence.get("parent_pid")
        self.process_path = process_path or self.evidence.get("process_path") or self.evidence.get("path") or ""
        self.command_line = command_line or self.evidence.get("command_line") or ""
        self.yara_rules = list(yara_rules or self.evidence.get("yara_rules") or self.evidence.get("matched_yara_rules") or [])
        self.action_taken = action_taken or self._map_response_status_to_action(self.response_status)
        self.alert_type = alert_type or self._map_source_to_alert_type(self.source)

        # SHA-256 derivation
        self.sha256 = sha256 or self.evidence.get("sha256") or self.evidence.get("file_hash") or None

        # Action result derivation
        self.action_result = action_result or self.action_taken or self._map_response_status_to_action(self.response_status)

        # Acknowledgement state
        self.acknowledged = bool(acknowledged)
        self.acknowledged_at = acknowledged_at
        self.acknowledged_by = acknowledged_by

        # Detection methods & provenance determination
        if detection_methods:
            self.detection_methods = list(detection_methods)
        else:
            self.detection_methods = self._infer_detection_methods()

        if detection_source:
            self.detection_source = detection_source
        elif self.source == "correlated" or (self.detection_methods and len(self.detection_methods) > 1):
            self.detection_source = "correlated"
        elif self.detection_methods:
            self.detection_source = self.detection_methods[0]
        else:
            self.detection_source = "unknown"

        # Merge backward details
        merged_details = dict(details or {})
        if self.evidence:
            merged_details.setdefault("evidence", self.evidence)
        if self.data_availability:
            merged_details.setdefault("data_availability", self.data_availability)
        merged_details.setdefault("rule_or_detector_version", self.rule_or_detector_version)
        merged_details.setdefault("confidence", self.confidence)
        merged_details.setdefault("response_status", self.response_status)
        merged_details.setdefault("detection_methods", self.detection_methods)
        merged_details.setdefault("detection_source", self.detection_source)
        merged_details.setdefault("action_result", self.action_result)
        self.details = merged_details

    def _infer_detection_methods(self) -> List[str]:
        """Infer detection methods from non-empty evidence and rule metadata, or report unknown."""
        methods: List[str] = []
        rule_ver = self.rule_or_detector_version.lower()
        ev = self.evidence

        if self.yara_rules or "yara:" in rule_ver or bool(ev.get("matched_yara_rules")):
            methods.append("yara")
        if bool(ev.get("hash_ioc")) or "ioc:" in rule_ver or "known malicious hash" in self.message.lower():
            methods.append("hash_ioc")
        if (
            "isolation_forest" in rule_ver
            or ev.get("model") == "isolation_forest"
            or "isolation forest" in self.message.lower()
        ):
            methods.append("isolation_forest")
        if (
            "lstm" in rule_ver
            or ev.get("model") == "lstm_sequence"
            or "lstm" in self.message.lower()
        ):
            methods.append("lstm")

        non_sig_risk_factors = [
            rf for rf in (ev.get("risk_factors") or [])
            if str(rf).strip().lower() not in ("", "malicious signature", "known malicious hash")
        ]
        apk_obj = ev.get("apk")
        apk_flagged = isinstance(apk_obj, dict) and (apk_obj.get("risk_score", 0) or 0) > 0
        if (
            bool(ev.get("zero_day"))
            or bool(ev.get("indicators"))
            or bool(non_sig_risk_factors)
            or apk_flagged
            or "detector:process_zero_day" in rule_ver
            or "detector:file_indicator" in rule_ver
            or "detector:ransomware_burst" in rule_ver
            or "detector:persistence" in rule_ver
            or "detector:ancestry" in rule_ver
            or self.source == "behavior"
            or "zero-day" in self.message.lower()
            or "heuristic" in self.message.lower()
        ):
            if "heuristic" not in methods:
                methods.append("heuristic")
        if self.source == "integrity" or "integrity:" in rule_ver:
            if "integrity" not in methods:
                methods.append("integrity")

        # Corroborated check: if 2 or more independent sources contributed
        if len(methods) >= 2:
            methods.append("correlated")

        return methods if methods else ["unknown"]

    @staticmethod
    def _map_response_status_to_action(status: str) -> str:
        mapping = {
            "detected_only": "Detected",
            "quarantined": "Quarantined",
            "quarantine_failed": "Detection only; quarantine failed",
            "terminated": "Terminated",
            "termination_failed": "Detection only; termination failed",
            "alert_only": "Alerted",
            "pending": "Pending",
            "suppressed": "Suppressed",
        }
        return mapping.get(status, "Detected")

    @staticmethod
    def _map_source_to_alert_type(source: str) -> str:
        mapping = {
            "file": "File",
            "process": "Process",
            "registry": "Registry",
            "behavior": "Behavior",
            "integrity": "Integrity",
            "system": "System",
        }
        return mapping.get(source, "Info")

    def to_dict(self) -> Dict[str, Any]:
        """Return canonical dictionary representation of the finding."""
        return {
            "finding_id": self.finding_id,
            "event_id": self.finding_id,
            "timestamp": self.timestamp,
            "timestamp_utc": self.timestamp,
            "host": self.host,
            "source": self.source,
            "detection_source": self.detection_source,
            "detection_methods": self.detection_methods,
            "severity": self.severity,
            "confidence": self.confidence,
            "rule_or_detector_version": self.rule_or_detector_version,
            "rule_or_model_version": self.rule_or_model_version,
            "response_status": self.response_status,
            "action_result": self.action_result,
            "message": self.message,
            "risk_score": self.risk_score,
            "sha256": self.sha256,
            "evidence": self.evidence,
            "data_availability": self.data_availability,
            "acknowledged": self.acknowledged,
            "acknowledged_at": self.acknowledged_at,
            "acknowledged_by": self.acknowledged_by,
            # Backward-compatible fields
            "process_name": self.process_name,
            "pid": self.pid,
            "parent_pid": self.parent_pid,
            "process_path": self.process_path,
            "file_path": self.process_path,
            "command_line": self.command_line,
            "yara_rules": self.yara_rules,
            "action_taken": self.action_taken,
            "alert_type": self.alert_type,
            "details": self.details,
        }

    def to_canonical_json(self) -> str:
        """Deterministic JSON for tamper-evident hash chaining."""
        payload = {
            "finding_id": self.finding_id,
            "timestamp": self.timestamp,
            "host": self.host,
            "source": self.source,
            "severity": self.severity,
            "confidence": self.confidence,
            "rule_or_detector_version": self.rule_or_detector_version,
            "response_status": self.response_status,
            "message": self.message,
            "risk_score": self.risk_score,
            "evidence": self.evidence,
            "data_availability": self.data_availability,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        """Deserialize from dictionary."""
        return cls(
            source=data.get("source", "system"),
            message=data.get("message", ""),
            severity=data.get("severity", "Medium"),
            confidence=data.get("confidence", 0.8),
            rule_or_detector_version=data.get("rule_or_model_version") or data.get("rule_or_detector_version", "detector:generic@1.0.0"),
            rule_or_model_version=data.get("rule_or_model_version"),
            response_status=data.get("response_status", "detected_only"),
            evidence=data.get("evidence"),
            data_availability=data.get("data_availability"),
            finding_id=data.get("finding_id") or data.get("event_id"),
            timestamp=data.get("timestamp") or data.get("timestamp_utc"),
            host=data.get("host"),
            risk_score=data.get("risk_score"),
            detection_methods=data.get("detection_methods"),
            detection_source=data.get("detection_source"),
            sha256=data.get("sha256"),
            action_result=data.get("action_result"),
            acknowledged=bool(data.get("acknowledged", False)),
            acknowledged_at=data.get("acknowledged_at"),
            acknowledged_by=data.get("acknowledged_by"),
            process_name=data.get("process_name"),
            pid=data.get("pid"),
            parent_pid=data.get("parent_pid"),
            process_path=data.get("process_path") or data.get("file_path"),
            command_line=data.get("command_line"),
            yara_rules=data.get("yara_rules"),
            action_taken=data.get("action_taken"),
            alert_type=data.get("alert_type"),
            details=data.get("details"),
        )

    # Dictionary emulation for full backwards compatibility
    def __getitem__(self, key: str) -> Any:
        d = self.to_dict()
        if key in d:
            return d[key]
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)

    def __contains__(self, key: str) -> bool:
        return key in self.to_dict()

    def keys(self):
        return self.to_dict().keys()

    def values(self):
        return self.to_dict().values()

    def items(self):
        return self.to_dict().items()

    def __repr__(self) -> str:
        return f"<Finding [{self.finding_id[:8]}] {self.severity} {self.source} - {self.message}>"

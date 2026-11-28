"""
Incident Correlator and Controlled Containment Engine for HIDS Phase 3.
Correlates related process, file, registry, signature, and behavioral findings into
unified Incidents. Evaluates multi-source corroboration, escalates severity, and enforces
strictly controlled containment response policies with audit records.
"""

import logging
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from finding import Finding, get_utc_iso_timestamp

logger = logging.getLogger(__name__)

# System critical processes that must NEVER be automatically terminated
CRITICAL_SYSTEM_PROCESS_WHITELIST = {
    "system", "system idle process", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "spoolsv.exe",
}


class CorrelatedIncident:
    """
    Unified incident container grouping multiple related findings
    (e.g., Office macro -> script launch -> LOLBAS payload -> C2 beacon).
    """

    def __init__(
        self,
        initial_finding: Finding,
        title: Optional[str] = None,
    ):
        self.incident_id = uuid.uuid4().hex
        self.created_at = get_utc_iso_timestamp()
        self.updated_at = self.created_at
        self.title = title or f"Incident: {initial_finding.message}"

        self.findings: List[Finding] = [initial_finding]
        self.sources: Set[str] = {initial_finding.source}
        self.pids: Set[int] = {initial_finding.pid} if initial_finding.pid else set()
        self.process_names: Set[str] = {initial_finding.process_name.lower()} if initial_finding.process_name else set()
        self.file_paths: Set[str] = set()

        if initial_finding.process_path:
            self.file_paths.add(initial_finding.process_path.lower())
        if initial_finding.evidence and "path" in initial_finding.evidence:
            self.file_paths.add(str(initial_finding.evidence["path"]).lower())

        self.severity = initial_finding.severity
        self.confidence = float(initial_finding.confidence)
        self.risk_score = initial_finding.risk_score or 50
        self._last_updated_epoch = time.time()
        self.response_actions: List[Dict[str, Any]] = []

        if initial_finding.evidence and "response_policy" in initial_finding.evidence:
            self.response_actions.append(initial_finding.evidence["response_policy"])
        elif initial_finding.action_taken and initial_finding.action_taken != "Detected":
            self.response_actions.append({
                "action_taken": initial_finding.action_taken,
                "response_status": initial_finding.response_status,
                "source": initial_finding.source,
                "recorded_at": initial_finding.timestamp,
            })

    def add_finding(self, finding: Finding):
        """Append corroborating finding and escalate incident score."""
        self.findings.append(finding)
        self.sources.add(finding.source)
        if finding.pid:
            self.pids.add(finding.pid)
        if finding.process_name:
            self.process_names.add(finding.process_name.lower())
        if finding.process_path:
            self.file_paths.add(finding.process_path.lower())

        self.updated_at = get_utc_iso_timestamp()
        self._last_updated_epoch = time.time()

        if finding.evidence and "response_policy" in finding.evidence:
            self.response_actions.append(finding.evidence["response_policy"])
        elif finding.action_taken and finding.action_taken != "Detected":
            self.response_actions.append({
                "action_taken": finding.action_taken,
                "response_status": finding.response_status,
                "source": finding.source,
                "recorded_at": finding.timestamp,
            })

        # Multi-source corroboration escalation
        source_count = len(self.sources)
        base_score = max(f.risk_score for f in self.findings if f.risk_score is not None) or 50

        # Escalation logic based on independent evidence sources
        if source_count >= 3:
            self.risk_score = min(100, base_score + 30)
            self.severity = "Critical"
            self.confidence = min(1.0, self.confidence + 0.15)
        elif source_count == 2:
            self.risk_score = min(100, base_score + 15)
            if self.severity in ("Low", "Medium"):
                self.severity = "High"
            self.confidence = min(1.0, self.confidence + 0.10)
        else:
            self.risk_score = max(self.risk_score, finding.risk_score or 50)
            if finding.severity == "Critical":
                self.severity = "Critical"
            elif finding.severity == "High" and self.severity != "Critical":
                self.severity = "High"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "severity": self.severity,
            "confidence": round(self.confidence, 2),
            "risk_score": self.risk_score,
            "finding_count": len(self.findings),
            "sources": sorted(list(self.sources)),
            "pids": sorted(list(self.pids)),
            "process_names": sorted(list(self.process_names)),
            "findings": [f.to_dict() for f in self.findings],
            "response_actions": self.response_actions,
            "last_updated_epoch": self._last_updated_epoch,
        }


class IncidentCorrelator:
    """
    Correlates disparate security events (Process, Registry, File, Behavior, Signatures)
    into unified incidents within a temporal window.
    """

    def __init__(self, correlation_window_seconds: float = 45.0):
        self.correlation_window_seconds = correlation_window_seconds
        self.active_incidents: List[CorrelatedIncident] = []
        self.incident_history: List[CorrelatedIncident] = []

    def correlate(self, finding: Finding) -> Tuple[CorrelatedIncident, bool]:
        """
        Process a finding. Either merges it into an active matching incident or starts a new one.
        Returns: (CorrelatedIncident, is_new_incident: bool)
        """
        now = time.time()

        # Bounded temporal maintenance: evict active incidents inactive for > 300s into history
        fresh_active = []
        for inc in self.active_incidents:
            last_epoch = getattr(inc, "_last_updated_epoch", now)
            if now - last_epoch <= 300.0:
                fresh_active.append(inc)
        self.active_incidents = fresh_active[-100:]

        # Find matching active incident by PID, process name, or file path
        matching_incident: Optional[CorrelatedIncident] = None

        f_pid = finding.pid
        f_proc = finding.process_name.lower() if finding.process_name else None
        f_path = finding.process_path.lower() if finding.process_path else None
        parent_pid = finding.parent_pid

        for inc in reversed(self.active_incidents):
            # 1. Match by PID or parent PID
            pid_match = (f_pid and f_pid in inc.pids) or (parent_pid and parent_pid in inc.pids)
            # 2. Match by process name
            proc_match = f_proc and f_proc in inc.process_names and f_proc not in CRITICAL_SYSTEM_PROCESS_PROCESS_NAMES()
            # 3. Match by file path
            path_match = f_path and f_path in inc.file_paths

            if pid_match or (proc_match and len(inc.findings) < 10) or path_match:
                matching_incident = inc
                break

        if matching_incident:
            matching_incident.add_finding(finding)
            return matching_incident, False
        else:
            new_inc = CorrelatedIncident(initial_finding=finding)
            self.active_incidents.append(new_inc)
            if len(self.active_incidents) > 100:
                self.active_incidents = self.active_incidents[-100:]
            self.incident_history.append(new_inc)
            if len(self.incident_history) > 500:
                self.incident_history = self.incident_history[-500:]
            return new_inc, True

    def get_active_incidents(self) -> List[Dict[str, Any]]:
        return [inc.to_dict() for inc in self.active_incidents]


def CRITICAL_SYSTEM_PROCESS_PROCESS_NAMES() -> Set[str]:
    return {"svchost.exe", "explorer.exe", "chrome.exe", "msedge.exe", "conhost.exe"}


class ResponsePolicyEngine:
    """
    Evaluates and enforces controlled containment responses.
    Prevents unauthorized or premature process termination, enforces
    strict thresholds, and maintains full audit records.
    """

    def __init__(
        self,
        allow_kill_process: bool = False,
        allow_quarantine: bool = True,
        kill_threshold_severity: str = "Critical",
        kill_threshold_confidence: float = 0.90,
    ):
        self.allow_kill_process = allow_kill_process
        self.allow_quarantine = allow_quarantine
        self.kill_threshold_severity = kill_threshold_severity
        self.kill_threshold_confidence = kill_threshold_confidence

    def evaluate_process_response(
        self,
        finding: Finding,
        process_name: Optional[str] = None,
        pid: Optional[int] = None,
    ) -> Tuple[str, str, Dict[str, Any]]:
        """
        Evaluate allowed response for a process finding.
        Returns: (decision: 'terminate' | 'alert_only' | 'suppressed', response_status, record_details)
        """
        p_name = (process_name or finding.process_name or "").lower()
        target_pid = pid or finding.pid

        record = {
            "evaluated_at": get_utc_iso_timestamp(),
            "target_pid": target_pid,
            "target_process": p_name,
            "finding_severity": finding.severity,
            "finding_confidence": finding.confidence,
        }

        # 1. Safety check: Never terminate critical system processes
        if p_name in CRITICAL_SYSTEM_PROCESS_WHITELIST:
            record["decision"] = "alert_only"
            record["rationale"] = f"Protected system critical process ({p_name})"
            return "alert_only", "detected_only", record

        # 2. Safety check: Standalone ML anomaly findings operate in alert-only mode
        if finding.source == "ml_anomaly":
            record["decision"] = "alert_only"
            record["rationale"] = "Automated containment prohibited for standalone ML anomaly detections (alert-only policy)"
            return "alert_only", "detected_only", record

        # 2. Check policy configuration
        if not self.allow_kill_process:
            record["decision"] = "alert_only"
            record["rationale"] = "Automated process termination disabled by policy (allow_kill_process=False)"
            return "alert_only", "detected_only", record

        # 3. Check severity and confidence thresholds
        is_critical_severity = (finding.severity == self.kill_threshold_severity)
        meets_confidence = (float(finding.confidence) >= self.kill_threshold_confidence)

        if is_critical_severity and meets_confidence:
            record["decision"] = "terminate"
            record["rationale"] = f"Meets critical containment threshold (sev={finding.severity}, conf={finding.confidence})"
            return "terminate", "terminated", record
        else:
            record["decision"] = "alert_only"
            record["rationale"] = f"Does not meet critical termination threshold (required {self.kill_threshold_severity} >= {self.kill_threshold_confidence})"
            return "alert_only", "detected_only", record

    def evaluate_file_response(self, finding: Finding) -> Tuple[str, str, Dict[str, Any]]:
        """Evaluate allowed response for a file finding (quarantine vs alert_only)."""
        record = {
            "evaluated_at": get_utc_iso_timestamp(),
            "target_path": finding.process_path,
            "finding_severity": finding.severity,
        }
        if not self.allow_quarantine:
            record["decision"] = "alert_only"
            record["rationale"] = "Quarantine disabled by policy"
            return "alert_only", "detected_only", record

        # Standalone ML anomaly detections operate in alert-only mode
        if finding.source == "ml_anomaly":
            record["decision"] = "alert_only"
            record["rationale"] = "Automated quarantine prohibited for standalone ML anomaly detections (alert-only policy)"
            return "alert_only", "detected_only", record

        if finding.severity in ("High", "Critical"):
            record["decision"] = "quarantine"
            record["rationale"] = f"Severity {finding.severity} qualifies for automated quarantine"
            return "quarantine", "quarantined", record

        record["decision"] = "alert_only"
        record["rationale"] = "Below quarantine severity threshold"
        return "alert_only", "detected_only", record

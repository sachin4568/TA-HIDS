"""
Behavior and Anomaly Detectors for HIDS Phase 3.
Provides independent, evidence-backed detectors for:
1. Process Ancestry & Suspicious Execution Sequences (Office->Script, Script->LOLBAS, Masquerading)
2. Ransomware Burst Activity (Rapid file modifications, mass deletions, encrypted extensions)
3. Unusual Persistence Creation (Registry Run/RunOnce, Startup directories, suspicious paths)
4. Outbound Network Connection Correlation (Script/LOLBAS or writable-dir outbound sockets)
"""

import collections
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from behavior_events import (
    BehaviorEvent,
    FileActivityEvent,
    NetworkEvent,
    ProcessEvent,
    RegistryEvent,
    is_private_or_loopback_ip,
    RANSOMWARE_SUSPICIOUS_EXTENSIONS,
)
from finding import Finding, get_utc_iso_timestamp

logger = logging.getLogger(__name__)

# Known Document / Office application parent names
DOCUMENT_EDITORS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "acrord32.exe", "acrobat.exe", "foxitreader.exe",
}

# Known script interpreters
SCRIPT_INTERPRETERS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "bash.exe", "csh.exe", "sh.exe",
}

# Living-off-the-land binaries and downloader utilities
LOLBAS_UTILITIES = {
    "certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
    "rundll32.exe", "curl.exe", "wget.exe", "schtasks.exe",
    "vssadmin.exe", "wbadmin.exe", "bcdedit.exe",
}

# Core Windows system binaries that must reside only in System32 / SysWOW64
SYSTEM_BINARIES_CANONICAL = {
    "svchost.exe", "lsass.exe", "services.exe", "csrss.exe",
    "smss.exe", "winlogon.exe", "taskhostw.exe",
}

# Writable or temporary directories frequently abused by malware
USER_WRITABLE_PATH_MARKERS = [
    r"\appdata\local\temp",
    r"\appdata\roaming",
    r"\appdata\local",
    r"\users\public",
    r"\windows\temp",
    r"%temp%",
]


class ProcessAncestryDetector:
    """
    Evaluates process hierarchy, execution context, parent-child relationships,
    and sequence patterns to detect fileless execution and stagers.
    """

    def __init__(self):
        self.detector_version = "detector:process_ancestry@3.0.0"

    def analyze(self, event: ProcessEvent) -> List[Finding]:
        """Analyze a process event and its parent context for suspicious sequences."""
        findings: List[Finding] = []
        child_name = event.name.lower()
        parent_name = (event.parent_name or "").lower()
        child_cmd = event.command_line.lower()
        child_path = (event.exe_path or "").lower()

        # 1. Document / Office application launching script interpreter
        if parent_name in DOCUMENT_EDITORS and child_name in SCRIPT_INTERPRETERS:
            seq_desc = f"{parent_name} -> {child_name}"
            msg = f"SUSPICIOUS ANCESTRY: Office/Document reader launched script interpreter ({seq_desc})"
            evidence = {
                "sequence": seq_desc,
                "parent_name": parent_name,
                "parent_pid": event.parent_pid,
                "parent_cmd": event.parent_command_line,
                "child_name": child_name,
                "child_pid": event.pid,
                "child_cmd": event.command_line,
                "child_path": event.exe_path,
                "rationale": "Document processors executing script engines is a primary malicious macro/exploit pattern",
            }
            # Escalate if hidden or encoded switches are present
            has_hidden = any(sw in child_cmd for sw in ["-w hidden", "-windowstyle hidden", "-enc", "-encodedcommand", "downloadstring", "iex"])
            severity = "Critical" if has_hidden else "High"
            confidence = 0.95 if has_hidden else 0.88

            findings.append(Finding(
                source="behavior",
                message=msg,
                severity=severity,
                confidence=confidence,
                rule_or_detector_version=f"{self.detector_version}:doc_to_script",
                response_status="alert_only",
                evidence=evidence,
                data_availability=event.data_availability,
                risk_score=90 if has_hidden else 75,
                process_name=child_name,
                pid=event.pid,
                parent_pid=event.parent_pid,
                process_path=event.exe_path,
                command_line=event.command_line,
                alert_type="Behavior",
            ))

        # 2. Script interpreter launching LOLBAS utility (e.g. powershell -> certutil / mshta)
        if parent_name in SCRIPT_INTERPRETERS and child_name in LOLBAS_UTILITIES:
            seq_desc = f"{parent_name} -> {child_name}"
            msg = f"SUSPICIOUS SEQUENCE: Script engine chained into LOLBAS staging utility ({seq_desc})"
            evidence = {
                "sequence": seq_desc,
                "parent_name": parent_name,
                "parent_pid": event.parent_pid,
                "child_name": child_name,
                "child_pid": event.pid,
                "child_cmd": event.command_line,
                "child_path": event.exe_path,
                "rationale": "Script engines invoking LOLBAS binaries indicates multi-stage payload retrieval or evasion",
            }
            has_url = "http://" in child_cmd or "https://" in child_cmd or "-urlcache" in child_cmd
            findings.append(Finding(
                source="behavior",
                message=msg,
                severity="Critical" if has_url else "High",
                confidence=0.92 if has_url else 0.82,
                rule_or_detector_version=f"{self.detector_version}:script_to_lolbas",
                response_status="alert_only",
                evidence=evidence,
                data_availability=event.data_availability,
                risk_score=85 if has_url else 70,
                process_name=child_name,
                pid=event.pid,
                parent_pid=event.parent_pid,
                process_path=event.exe_path,
                command_line=event.command_line,
                alert_type="Behavior",
            ))

        # 3. Masquerading System Binary (core Windows executable outside System32)
        if child_name in SYSTEM_BINARIES_CANONICAL and child_path:
            is_valid_sys32 = ("system32" in child_path or "syswow64" in child_path)
            if not is_valid_sys32:
                msg = f"CRITICAL MASQUERADING: {child_name} executing from non-system location ({event.exe_path})"
                evidence = {
                    "process_name": child_name,
                    "process_path": event.exe_path,
                    "pid": event.pid,
                    "parent_name": parent_name,
                    "command_line": event.command_line,
                    "rationale": "Core Windows system binaries must execute strictly from System32 or SysWOW64",
                }
                findings.append(Finding(
                    source="behavior",
                    message=msg,
                    severity="Critical",
                    confidence=0.98,
                    rule_or_detector_version=f"{self.detector_version}:binary_masquerading",
                    response_status="alert_only",
                    evidence=evidence,
                    data_availability=event.data_availability,
                    risk_score=95,
                    process_name=child_name,
                    pid=event.pid,
                    parent_pid=event.parent_pid,
                    process_path=event.exe_path,
                    command_line=event.command_line,
                    alert_type="Behavior",
                ))

        # 4. Writable/Temporary Directory Execution with suspicious parent or flags
        if child_path and any(marker in child_path for marker in USER_WRITABLE_PATH_MARKERS):
            if child_name.endswith((".exe", ".dll", ".ps1", ".vbs", ".bat", ".cmd")):
                # Check if spawned by script or document editor
                suspicious_parent = (parent_name in SCRIPT_INTERPRETERS or parent_name in DOCUMENT_EDITORS)
                suspicious_tokens = any(t in child_cmd for t in ["-enc", "-w hidden", "downloadstring", "bypass"])
                if suspicious_parent or suspicious_tokens:
                    seq_desc = f"{parent_name or 'unknown'} -> {child_name} in {os.path.basename(os.path.dirname(child_path))}"
                    msg = f"SUSPICIOUS EXECUTION: Binary executed from temporary directory ({seq_desc})"
                    evidence = {
                        "process_name": child_name,
                        "process_path": event.exe_path,
                        "parent_name": parent_name,
                        "parent_pid": event.parent_pid,
                        "command_line": event.command_line,
                        "rationale": "Execution of binaries or scripts from temporary paths via script parent is typical of droppers",
                    }
                    findings.append(Finding(
                        source="behavior",
                        message=msg,
                        severity="High",
                        confidence=0.85,
                        rule_or_detector_version=f"{self.detector_version}:writable_dir_exec",
                        response_status="alert_only",
                        evidence=evidence,
                        data_availability=event.data_availability,
                        risk_score=75,
                        process_name=child_name,
                        pid=event.pid,
                        parent_pid=event.parent_pid,
                        process_path=event.exe_path,
                        command_line=event.command_line,
                        alert_type="Behavior",
                    ))

        return findings


class RansomwareBurstDetector:
    """
    Detects rapid file modifications, mass deletions, or batch renames with
    encryption extensions consistent with active ransomware extortion.
    Uses sliding-window burst tracking.
    """

    def __init__(self, window_seconds: float = 10.0, burst_count_threshold: int = 15):
        self.detector_version = "detector:ransomware_burst@3.0.0"
        self.window_seconds = window_seconds
        self.burst_count_threshold = burst_count_threshold
        # Double-ended queue for file activity events: (timestamp, FileActivityEvent) with bounded maxlen
        self.activity_window: collections.deque = collections.deque(maxlen=300)
        self.last_alert_time: float = 0.0
        self.cooldown_seconds: float = 15.0

    MUTATING_ACTIONS = {
        "created",
        "modified",
        "deleted",
        "moved",
        "renamed",
        "write",
        "written",
        "on_created",
        "on_modified",
        "on_deleted",
        "on_moved",
    }

    def record_activity(self, event: FileActivityEvent) -> Optional[Finding]:
        """Record a mutating file event and evaluate whether a ransomware burst has occurred."""
        act = str(getattr(event, "action", "") or "").strip().lower()
        if act not in self.MUTATING_ACTIONS:
            return None

        now = time.time()
        self.activity_window.append((now, event))

        # Evict older events outside the sliding window
        cutoff = now - self.window_seconds
        while self.activity_window and self.activity_window[0][0] < cutoff:
            self.activity_window.popleft()

        # Count events in current window
        events_in_window = [e for _, e in self.activity_window]
        total_count = len(events_in_window)

        # Check for encrypted extensions
        encrypted_events = [e for e in events_in_window if e.is_suspicious_extension]
        unique_dirs = {os.path.dirname(e.file_path) for e in events_in_window}

        is_burst = (total_count >= self.burst_count_threshold and len(unique_dirs) >= 1)
        is_targeted_ransom = len(encrypted_events) >= 3

        if is_burst or is_targeted_ransom:
            # Check alert cooldown
            if now - self.last_alert_time < self.cooldown_seconds:
                return None
            self.last_alert_time = now

            affected_samples = [e.file_path for e in events_in_window[:8]]
            ext_summary = list({e.extension for e in encrypted_events if e.extension})

            severity = "Critical" if (is_targeted_ransom or total_count >= 25) else "High"
            confidence = 0.95 if is_targeted_ransom else 0.85
            score = 95 if is_targeted_ransom else 80

            msg = (
                f"RANSOMWARE BURST DETECTED: {total_count} files modified/deleted within "
                f"{self.window_seconds}s"
            )
            if is_targeted_ransom:
                msg += f" (detected ransomware extensions: {', '.join(ext_summary)})"

            evidence = {
                "events_in_window": total_count,
                "window_seconds": self.window_seconds,
                "encrypted_extension_count": len(encrypted_events),
                "encrypted_extensions": ext_summary,
                "affected_directories_count": len(unique_dirs),
                "sample_files": affected_samples,
                "rationale": "High-velocity file modification/deletion burst characteristic of ransomware encryption engine",
            }

            return Finding(
                source="behavior",
                message=msg,
                severity=severity,
                confidence=confidence,
                detection_methods=["heuristic"],
                detection_source="heuristic",
                rule_or_detector_version=f"{self.detector_version}:mass_file_burst",
                response_status="alert_only",
                evidence=evidence,
                data_availability={"file_burst_tracking": "AVAILABLE", "window_duration": f"{self.window_seconds}s"},
                risk_score=score,
                alert_type="Behavior",
            )

        return None


class PersistenceDetector:
    """
    Detects unauthorized creation or modification of Windows persistence mechanisms:
    Run/RunOnce registry keys, Startup directory scripts, and scheduled task triggers.
    """

    def __init__(self):
        self.detector_version = "detector:persistence_monitor@3.0.0"

    def analyze(self, event: RegistryEvent) -> List[Finding]:
        """Analyze a registry event and return findings list."""
        finding = self.analyze_registry(event)
        return [finding] if finding else []

    def analyze_registry(self, event: RegistryEvent) -> Optional[Finding]:
        """Analyze a registry modification event for persistence indicators."""
        full_key = event.full_key.lower()
        val_name = (event.value_name or "").lower()
        val_data = (event.value_data or "").lower()

        # Check for Run/RunOnce keys
        is_run_key = any(k in full_key for k in [
            r"software\microsoft\windows\currentversion\run",
            r"software\microsoft\windows\currentversion\runonce",
            r"software\wow6432node\microsoft\windows\currentversion\run",
            r"system\currentcontrolset\services",
        ])

        if not is_run_key:
            return None

        # Check value data for suspicious script or writable paths
        indicators = []
        if any(sw in val_data for sw in ["powershell", "wscript", "cscript", "mshta", "cmd.exe /c"]):
            indicators.append("invokes script interpreter")
        if any(sw in val_data for sw in ["-w hidden", "-windowstyle hidden", "-enc", "-nop", "bypass"]):
            indicators.append("uses hidden or evasive execution switches")
        if any(sw in val_data for sw in [r"\appdata\local\temp", r"\users\public", "%temp%"]):
            indicators.append("targets user-writable / temp directory binary")
        if "http://" in val_data or "https://" in val_data or "downloadstring" in val_data:
            indicators.append("contains remote download URL")

        if indicators:
            severity = "Critical" if len(indicators) >= 2 else "High"
            confidence = 0.95 if len(indicators) >= 2 else 0.85
            score = 90 if severity == "Critical" else 75

            msg = f"PERSISTENCE MODIFICATION: {event.full_key}\\{event.value_name or ''}"
            if indicators:
                msg += f" [{', '.join(indicators)}]"

            evidence = {
                "registry_key": event.full_key,
                "value_name": event.value_name,
                "value_data": event.value_data,
                "previous_data": event.previous_data,
                "action": event.action,
                "indicators": indicators,
                "risk_indicators": indicators,
                "process_pid": event.process_pid,
                "process_name": event.process_name,
                "rationale": "Malware establishes persistent survival across reboot by modifying Windows Run keys",
            }

            return Finding(
                source="registry",
                message=msg,
                severity=severity,
                confidence=confidence,
                rule_or_detector_version=f"{self.detector_version}:run_key_persistence",
                response_status="alert_only",
                evidence=evidence,
                data_availability=event.data_availability,
                risk_score=score,
                process_name=event.process_name or "",
                pid=event.process_pid,
                alert_type="Registry",
            )

        return None


class NetworkCorrelationDetector:
    """
    Correlates outbound network socket events with process lineage and execution context.
    Detects unauthorized C2 beacons, interactive LOLBAS downloads, or suspicious script connections.
    """

    def __init__(self):
        self.detector_version = "detector:network_correlation@3.0.0"

    def analyze(self, net_event: NetworkEvent, proc_event: Optional[ProcessEvent] = None) -> Optional[Finding]:
        """Correlate a network connection event with attributing process context."""
        if not net_event.is_outbound:
            return None

        proc_name = (net_event.process_name or (proc_event.name if proc_event and proc_event.name else "") or "").lower()
        proc_cmd = (proc_event.command_line if proc_event and proc_event.command_line else "").lower()
        proc_path = (net_event.process_path or (proc_event.exe_path if proc_event and proc_event.exe_path else "") or "").lower()

        # Check for script interpreters or LOLBAS utilities connecting externally
        is_script_or_lolbas = (proc_name in SCRIPT_INTERPRETERS or proc_name in LOLBAS_UTILITIES)
        is_writable_dir = any(m in proc_path for m in USER_WRITABLE_PATH_MARKERS) if proc_path else False

        if is_script_or_lolbas or is_writable_dir:
            indicators = []
            if is_script_or_lolbas:
                indicators.append(f"script/utility process ({proc_name}) established external connection")
            if is_writable_dir:
                indicators.append("process executing from user-writable directory")
            if proc_cmd and any(t in proc_cmd for t in ["-enc", "-w hidden", "downloadstring"]):
                indicators.append("command line contains evasion switches")

            severity = "Critical" if len(indicators) >= 2 else "High"
            confidence = 0.90 if len(indicators) >= 2 else 0.80
            score = 85 if severity == "Critical" else 70

            msg = (
                f"SUSPICIOUS OUTBOUND CONNECTION: {proc_name} (PID: {net_event.pid}) connected to "
                f"{net_event.remote_ip}:{net_event.remote_port}"
            )
            conn_str = f"{proc_name} -> {net_event.remote_ip}:{net_event.remote_port}"
            rationale = "Direct outbound internet socket initiated by script interpreter or LOLBAS indicates C2 or staged payload download"
            if is_writable_dir:
                rationale += "; process executing from temporary or user-writable path"

            evidence = {
                "process_name": proc_name,
                "pid": net_event.pid,
                "remote_ip": net_event.remote_ip,
                "remote_port": net_event.remote_port,
                "local_port": net_event.local_port,
                "proto": net_event.proto,
                "status": net_event.status,
                "command_line": proc_cmd,
                "exe_path": proc_path,
                "indicators": indicators,
                "connection": conn_str,
                "rationale": rationale,
            }

            return Finding(
                source="behavior",
                message=msg,
                severity=severity,
                confidence=confidence,
                rule_or_detector_version=f"{self.detector_version}:suspicious_outbound_socket",
                response_status="alert_only",
                evidence=evidence,
                data_availability=net_event.data_availability,
                risk_score=score,
                process_name=proc_name,
                pid=net_event.pid,
                alert_type="Behavior",
            )

        return None

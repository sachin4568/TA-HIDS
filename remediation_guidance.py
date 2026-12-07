"""
Remediation and Fix System Guidance Engine (UI Phase 2).
Provides safe, evidence-grounded, non-destructive recommendations,
investigation CLI commands, and Windows Settings destinations for security findings.

Safety Principles:
1. Advisory Only: Does NOT execute commands, terminate processes, modify files,
   or alter system settings.
2. Evidence Grounded: Recommendations are derived strictly from finding metadata,
   matched rules, and observed artifacts.
3. Explicit Uncertainty: If data availability indicates missing telemetry,
   the guidance explicitly notes what is unknown and prescribes safe verification steps.
4. Non-Hyperbolic: Clearly states that guidance does not guarantee detection or remediation
   of zero-day threats or stealthy advanced persistent threats.
"""

import os
import re
from typing import Any, Dict, List, Optional, Set

from finding import Finding

CRITICAL_SYSTEM_PROCESSES: Set[str] = {
    "system", "system idle process", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "spoolsv.exe",
}


def sanitize_cli_arg(text: str) -> str:
    """Sanitize and quote strings for safe display in copyable CLI templates."""
    if not text:
        return ""
    # Strip dangerous shell metacharacters for template display
    cleaned = re.sub(r'["`$;|&<>]', '', text).strip()
    return cleaned


def generate_finding_guidance(finding_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate grounded, safe remediation and investigation guidance for a finding.
    Returns a structured dictionary with plain-language explanations,
    tailored investigation steps, copyable CLI commands, and Windows Settings targets.
    """
    finding_id = str(finding_data.get("finding_id") or "")
    message = str(finding_data.get("message") or "")
    source = str(finding_data.get("source") or "system").lower()
    severity = str(finding_data.get("severity") or "Medium")
    risk_score = int(finding_data.get("risk_score") or 50)
    confidence = float(finding_data.get("confidence") or 0.8)
    process_name = str(finding_data.get("process_name") or "").lower()
    process_path = str(finding_data.get("process_path") or "")
    pid = finding_data.get("pid")
    parent_pid = finding_data.get("parent_pid")
    command_line = str(finding_data.get("command_line") or "")
    yara_rules = finding_data.get("yara_rules") or []
    evidence = finding_data.get("evidence") or {}
    data_availability = finding_data.get("data_availability") or {}
    response_status = str(finding_data.get("response_status") or finding_data.get("action_taken") or "detected_only")

    # 1. Identify critical process boundary
    is_critical_process = process_name in CRITICAL_SYSTEM_PROCESSES

    # 2. Extract telemetry limitations
    telemetry_limitations: List[str] = []
    if isinstance(data_availability, dict):
        for key, val in data_availability.items():
            val_str = str(val)
            if val_str.startswith("UNAVAILABLE") or "FAILED" in val_str or "DENIED" in val_str:
                telemetry_limitations.append(
                    f"Telemetry for '{key}' was unavailable at detection time ({val_str}). "
                    f"Perform manual validation before concluding system status."
                )
    if pid is None or pid == 0:
        telemetry_limitations.append("Target process ID was unavailable or process terminated prior to sensor sampling.")

    # 3. Categorize Threat Context
    rule_str = " ".join(yara_rules).lower()
    msg_lower = message.lower()
    cmd_lower = command_line.lower()

    is_ransomware = "ransomware" in msg_lower or "inhibit" in rule_str or "vssadmin" in cmd_lower
    is_injection = "injection" in rule_str or "injection" in msg_lower
    is_script_dropper = "script" in rule_str or "cradle" in rule_str or "-enc" in cmd_lower or "downloadstring" in cmd_lower
    is_lolbin = any(tool in process_name for tool in ("certutil", "mshta", "rundll32", "bitsadmin", "schtasks", "regsvr32")) or any(t in cmd_lower for t in ("certutil", "mshta", "rundll32", "bitsadmin"))
    is_persistence = "persistence" in rule_str or "registry" in source or "run key" in msg_lower or "startup" in msg_lower
    is_ml_anomaly = source == "ml_anomaly" or "isolation forest" in msg_lower or "lstm" in msg_lower
    is_integrity = source == "integrity" or "tamper" in msg_lower or "seal" in msg_lower

    # 4. Formulate Plain-Language Explanation
    if is_ransomware:
        explanation = (
            f"HIDS identified volume shadow copy manipulation or ransomware behavior markers associated with "
            f"'{process_name or 'the target process'}'. Attackers frequently attempt to delete volume snapshots to prevent recovery."
        )
    elif is_injection:
        explanation = (
            f"HIDS detected process memory manipulation or injection API indicators referencing "
            f"'{process_name or 'the inspected binary'}'. Malicious code may be executing within an authorized process context."
        )
    elif is_script_dropper:
        explanation = (
            f"A suspicious script execution or encoded command cradle was observed. Attackers use obfuscated "
            f"scripts or web cradles to retrieve staging payloads directly into system memory."
        )
    elif is_lolbin:
        explanation = (
            f"A built-in Windows administrative tool ('{process_name}') was invoked with suspicious arguments "
            f"(such as downloading external URLs, decoding binaries, or creating unauthorized scheduled tasks)."
        )
    elif is_persistence:
        explanation = (
            f"A registry run key, startup folder, or persistence mechanism was created or modified. "
            f"Threat actors utilize persistence entries to survive system reboots."
        )
    elif is_ml_anomaly:
        explanation = (
            f"Machine learning anomaly detectors identified statistically significant deviations from normal workstation baseline "
            f"in process ancestry, execution directory, entropy, or behavioral transition sequences."
        )
    elif is_integrity:
        explanation = (
            f"An unexpected change was detected in HIDS system configuration, signature manifests, or baseline stores. "
            f"This may indicate an unauthorized administrative edit or configuration drift."
        )
    else:
        explanation = (
            f"HIDS recorded suspicious activity on host '{finding_data.get('host', 'local')}' involving "
            f"'{process_name or process_path or 'system telemetry'}'. Review the evidence below to determine intent."
        )

    # 5. Formulate Response Policy Rationale
    if is_critical_process:
        rationale = (
            f"Automated containment was bypassed because '{process_name}' is a critical Windows operating system component. "
            f"Terminating system-critical processes will cause immediate blue-screen or OS instability. "
            f"Investigation must focus on child processes, network sockets, or loaded modules."
        )
    elif source == "ml_anomaly":
        rationale = (
            "Response policy strictly prohibits automated termination or quarantine for heuristic machine-learning "
            "anomaly detections. Machine learning findings operate in shadow mode to prevent false disruption."
        )
    elif response_status == "detected_only":
        rationale = (
            "Alert-only policy enforced: Automated process termination is disabled by default in response policy configuration "
            "(allow_kill_process=False). Manual verification is required before taking containment action."
        )
    elif response_status == "quarantined":
        rationale = (
            "File was safely moved into the isolated quarantine directory with restricted access permissions. "
            "It cannot execute in its current location."
        )
    else:
        rationale = f"Response status recorded as '{response_status}' under active security engine rules."

    # 6. Build Tailored Grounded Steps
    steps: List[Dict[str, Any]] = []
    step_num = 1

    safe_pid = str(pid) if pid else "<PID>"
    safe_name = sanitize_cli_arg(process_name or "process.exe")
    safe_path = sanitize_cli_arg(process_path or "")

    # Step: Telemetry Gap Check (if incomplete)
    if telemetry_limitations:
        steps.append({
            "step_number": step_num,
            "title": "Acknowledge Missing Telemetry & Verify Live Process",
            "reason": "Missing sensor telemetry requires verifying whether the target process is actively running.",
            "description": "Certain sensor telemetry was unavailable during detection (e.g. socket table failure or access denied). Verify whether the process is currently running using PowerShell.",
            "risk_level": "Low",
            "expected_effect": "Confirms live process existence and current execution status without modifying the process.",
            "category": "investigation",
            "windows_settings_path": "Task Manager > Details tab",
            "windows_settings_uri": None,
            "command": f"Get-Process -Id {safe_pid} -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, Path, StartTime",
        })
        step_num += 1

    # Step: Process / Binary Signature Verification
    if safe_path or safe_name:
        cmd_target = f'"{safe_path}"' if safe_path else f'(Get-Process -Name "{safe_name}" -ErrorAction SilentlyContinue).Path'
        steps.append({
            "step_number": step_num,
            "title": "Verify Digital Authenticode Signature",
            "reason": "Legitimate system binaries are signed by Microsoft or authorized software vendors.",
            "description": f"Verify whether the executable is legitimately signed by Microsoft or a trusted catalog vendor.",
            "risk_level": "Low",
            "expected_effect": "Outputs Authenticode signature status (Valid, Unknown, or HashMismatch). Legitimate system binaries are signed by Microsoft.",
            "category": "investigation",
            "windows_settings_path": None,
            "windows_settings_uri": None,
            "command": f"Get-AuthenticodeSignature -FilePath {cmd_target}",
        })
        step_num += 1

    # Step: Command-Line and Process Ancestry Audit
    if is_script_dropper or is_lolbin or command_line:
        steps.append({
            "step_number": step_num,
            "title": "Inspect Process Command-Line Arguments & Parent",
            "reason": "Suspicious execution chains often carry encoded PowerShell commands or unauthorized download cradles.",
            "description": "Examine the exact command-line string and parent process hierarchy to inspect for encoded payloads or download URLs.",
            "risk_level": "Low",
            "expected_effect": "Displays full command line and parent process ID for forensic review.",
            "category": "investigation",
            "windows_settings_path": "Task Manager > Details tab (right-click column header > enable 'Command line')",
            "windows_settings_uri": None,
            "command": f'Get-CimInstance Win32_Process -Filter "ProcessId = {safe_pid}" | Select-Object ProcessId, ParentProcessId, CommandLine',
        })
        step_num += 1

    # Step: Cryptographic Hash Calculation
    if safe_path:
        steps.append({
            "step_number": step_num,
            "title": "Calculate SHA-256 File Hash for IOC Lookup",
            "reason": "Cryptographic file hashes enable correlation against global threat intelligence and malware databases.",
            "description": "Calculate the cryptographic hash of the suspicious file to query against known threat intelligence databases.",
            "risk_level": "Low",
            "expected_effect": "Generates SHA-256 hash string for comparison with internal threat feeds or VirusTotal.",
            "category": "cli",
            "windows_settings_path": None,
            "windows_settings_uri": None,
            "command": f'Get-FileHash -Path "{safe_path}" -Algorithm SHA256',
        })
        step_num += 1

    # Step: Persistence & Startup App Review
    if is_persistence or is_ransomware:
        steps.append({
            "step_number": step_num,
            "title": "Review Startup Apps and Scheduled Tasks",
            "reason": "Persistence mechanisms allow threats to survive reboot and maintain long-term footholds.",
            "description": "Review configured autoruns and scheduled tasks to verify if persistence was established.",
            "risk_level": "Low",
            "expected_effect": "Lists registry Run keys and active scheduled tasks for administrative review.",
            "category": "settings",
            "windows_settings_path": "Settings > Apps > Startup (or Task Manager > Startup apps)",
            "windows_settings_uri": "ms-settings:startupapps",
            "command": 'Get-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" -ErrorAction SilentlyContinue',
        })
        step_num += 1

    # Step: Active Network Sockets Audit
    if "net" in rule_str or "connection" in msg_lower or is_script_dropper or is_lolbin:
        steps.append({
            "step_number": step_num,
            "title": "Audit Active Outbound Network Connections",
            "reason": "Hostile processes frequently establish command-and-control communication with remote endpoints.",
            "description": f"Check for active TCP sockets or remote IP addresses established by PID {safe_pid}.",
            "risk_level": "Low",
            "expected_effect": "Displays remote IP addresses, ports, and connection states.",
            "category": "investigation",
            "windows_settings_path": "Windows Security > Firewall & network protection",
            "windows_settings_uri": "ms-settings:network",
            "command": f'Get-NetTCPConnection -OwningProcess {safe_pid} -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State',
        })
        step_num += 1

    # Step: Controlled Containment Guidance (Manual Confirmation Required)
    if is_critical_process:
        steps.append({
            "step_number": step_num,
            "title": "DO NOT Terminate System Critical Process",
            "reason": "Terminating core OS processes results in immediate system crash and potential corruption.",
            "description": f"'{safe_name}' is essential to Windows operation. Do not kill this process. If malware has injected into it, reboot into Safe Mode or run Windows Defender Offline Scan.",
            "risk_level": "High",
            "expected_effect": "Prevents catastrophic system crash while ensuring infected memory is cleared via reboot or offline scan.",
            "category": "settings",
            "windows_settings_path": "Windows Security > Virus & threat protection > Scan options > Microsoft Defender Antivirus (offline scan)",
            "windows_settings_uri": "ms-settings:windowsdefender",
            "command": None,
        })
        step_num += 1
    elif not is_ml_anomaly and (severity in ("High", "Critical") or risk_score >= 70):
        steps.append({
            "step_number": step_num,
            "title": "Manual Process Termination (If Confirmed Malicious)",
            "reason": "Terminating an active hostile process stops live damage, network exfiltration, or secondary stages.",
            "description": f"If manual investigation confirms that PID {safe_pid} ({safe_name}) is an unauthorized or hostile process, terminate it with user confirmation.",
            "risk_level": "High",
            "expected_effect": "Halts process execution and closes all open sockets. Review process details carefully before executing.",
            "category": "remediation",
            "windows_settings_path": "Task Manager > Processes tab > Right click > End task",
            "windows_settings_uri": None,
            "command": f'Stop-Process -Id {safe_pid} -Confirm',
        })
        step_num += 1

    # Step: Windows Security Scan Destination
    steps.append({
        "step_number": step_num,
        "title": "Run Full Endpoint Antivirus Scan",
        "reason": "Secondary droppers, registry scripts, or companion payloads may reside elsewhere on disk.",
        "description": "Initiate a full endpoint scan using Microsoft Defender to check secondary staging artifacts or companion trojans.",
        "risk_level": "Low",
        "expected_effect": "Triggers comprehensive background scan across all local storage volumes.",
        "category": "settings",
        "windows_settings_path": "Windows Security > Virus & threat protection > Quick scan / Full scan",
        "windows_settings_uri": "ms-settings:windowsdefender",
        "command": 'Start-MpScan -ScanType FullScan',
    })

    # 7. Determine Specific Recommended Host Actions (Confirmation Mandatory)
    recommended_actions: List[Dict[str, Any]] = []
    file_target = str(finding_data.get("file_path") or process_path or evidence.get("file_path") or evidence.get("path") or "").strip()
    sha256_val = str(finding_data.get("sha256") or evidence.get("sha256") or evidence.get("file_hash") or "").strip()

    if not is_ml_anomaly:
        if file_target and source == "file" and response_status not in ("quarantined", "purged"):
            recommended_actions.append({
                "action_type": "quarantine",
                "label": "Quarantine File",
                "target": file_target,
                "file_path": file_target,
                "sha256": sha256_val or None,
                "finding_id": finding_id,
                "risk_level": "Medium",
                "reversibility": "reversible",
                "expected_effect": (
                    f"Moves '{file_target}' into protected quarantine storage with restricted access permissions. "
                    f"Can be restored after SHA-256 verification."
                ),
            })
        if pid and not is_critical_process and (severity in ("High", "Critical") or risk_score >= 60):
            recommended_actions.append({
                "action_type": "terminate",
                "label": "Terminate Process",
                "target": f"{safe_name} (PID: {safe_pid})",
                "pid": pid,
                "process_name": process_name or safe_name,
                "finding_id": finding_id,
                "risk_level": "High",
                "reversibility": "irreversible",
                "expected_effect": (
                    f"Revalidates process creation timestamp and executable path, then terminates "
                    f"'{safe_name}' (PID {safe_pid}). This action is IRREVERSIBLE."
                ),
            })

    target_summary = file_target or (f"{process_name} (PID: {pid})" if pid else (process_name or "Host System"))

    return {
        "finding_id": finding_id,
        "severity": severity,
        "risk_score": risk_score,
        "confidence": confidence,
        "process_name": process_name or "System",
        "process_path": process_path,
        "file_path": file_target,
        "sha256": sha256_val or None,
        "pid": pid,
        "target_summary": target_summary,
        "why_flagged": explanation,
        "explanation": explanation,
        "telemetry_limitations": telemetry_limitations,
        "response_policy_rationale": rationale,
        "is_critical_system_process": is_critical_process,
        "recommended_actions": recommended_actions,
        "steps": steps,
        "safety_disclaimer": (
            "This guidance is strictly advisory. No system settings, processes, or files have been modified. "
            "Review all commands and paths before manual execution. HIDS cannot guarantee prevention or detection of all zero-day attacks."
        ),
        "safety_notice": (
            "This guidance is strictly advisory. No system settings, processes, or files have been modified. "
            "Review all commands and paths before manual execution. HIDS cannot guarantee prevention or detection of all zero-day attacks."
        ),
    }

# 🛡️ Deployment & Operations Guide — Windows Host Intrusion Detection System (HIDS)

This guide documents setup, configuration, baseline provisioning, signature updates, health verification, and operational procedures for deploying the HIDS on Windows endpoints and servers.

---

## 📋 System Requirements & Environment

### Supported Operating Systems
- **Windows 10 / Windows 11** (64-bit, Professional / Enterprise)
- **Windows Server 2016 / 2019 / 2022**

### Runtime & Dependencies
- **Python 3.8+** (Validated on Python 3.10 – 3.13)
- Required privileges: **Elevated Administrator** with `SeDebugPrivilege` (`SE_DEBUG_NAME`) enabled. This privilege is required to:
  - Query running processes across user sessions via `psutil` and Windows APIs.
  - Apply Windows NTFS Discretionary Access Control Lists (DACLs) via `win32security`.
  - Encrypt cryptographic checkpoint keys using Windows Data Protection API (DPAPI).
  - Inspect protected file paths and apply quarantine containment.

---

## ⚙️ Installation & Provisioning

### 1. Repository Setup & Dependencies
Open **PowerShell as Administrator**:

```powershell
# Clone or extract repository
cd c:\path\to\Host-Intrusion-System-main

# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install pinned dependencies
pip install -r requirements.txt
```

Verify installed packages:
```powershell
python -c "import win32security, yara, psutil, watchdog, cryptography, flask; print('All core modules loaded successfully')"
```

---

## 🛠️ Baseline Provisioning & Cryptographic Sealing

Before activating real-time monitoring in production, provision the baseline and internal integrity seal:

### Step 1: Baseline Learning
Run the learning mode to profile normal host activity, standard executable locations, and legitimate process ancestry trees:

```powershell
python hids.py --learn
```
- Observes running processes and standard system paths.
- Compiles `hids_baseline.json` with baseline process ancestry relationships.
- Generates initial file integrity state (`hids_file_baseline.json`).

### Step 2: Cryptographic Seal Provisioning
Seal the configuration, active signatures, IOC hashes, and baseline files:

```powershell
python hids.py --provision-seal
```
- Computes SHA-256 hashes of `signatures.py`, `config.ini`, `hids_baseline.json`, and `hash_indicators.json`.
- Writes `internal_seal.json` and locks it using Windows DPAPI and restrictive NTFS DACLs.
- If any sealed component is modified without re-sealing, HIDS flags an internal integrity violation alert.

---

## 🚀 Running the HIDS Service

### Starting the Service
Start the service in interactive mode or register it as a background service:

```powershell
python hids.py
```

Access the management dashboard at:
```
http://127.0.0.1:5000
```

### Dashboard Actions & REST API
- `POST /api/start` — Initializes filesystem observers, process monitor threads, periodic scanner, and registry polling.
- `POST /api/stop` — Safely stops monitoring workers and flushes audit records.
- `GET /api/status` — Returns comprehensive operational telemetry, sensor health, and active incidents.
- `POST /api/clear` — Clears dashboard display buffer (audit ledger records remain preserved on disk).

---

## ⚙️ Configuration Reference (`config.ini`)

| Section | Key | Default | Description |
| :--- | :--- | :--- | :--- |
| `[MONITORING]` | `filesystem` | `true` | Real-time file system modification and creation monitoring. |
| | `processes` | `true` | Periodic process table inspection and ancestry tree analysis. |
| | `periodic_scans` | `true` | Background full scans of critical system paths. |
| | `registry` | `true` | Autorun and persistence registry key polling. |
| | `process_check_interval` | `2` | Polling frequency (seconds) for process table. |
| | `registry_check_interval` | `5` | Polling frequency (seconds) for registry keys. |
| `[PATHS]` | `watch_paths` | `C:\Windows\System32;...` | Monitored file system root directories. |
| | `quarantine_dir` | `quarantine` | Secure directory for isolated malware samples. |
| `[RESPONSE]` | `quarantine` | `true` | Automated file isolation for High/Critical detections. |
| | `kill_process` | `false` | **Safe Default**: Automated termination is disabled by default. |
| `[INDICATORS]` | `signatures_version`| `2.0.0` | Active version of compiled YARA ruleset. |
| | `hash_indicators_file` | `hash_indicators.json`| Known malicious SHA-256 hashes repository. |
| `[LIMITS]` | `max_file_size_mb` | `50` | Maximum file size for inline YARA scanning (skips oversized files). |
| | `debounce_seconds` | `2.0` | Rapid-change cooldown to prevent scan flooding. |
| | `yara_timeout_seconds` | `10` | Timeout cap to prevent catastrophic regex backtracking. |
| `[INTEGRITY]` | `security_mode` | `windows_enforced` | Requires DPAPI and restrictive NTFS DACLs. |
| `[LEDGER]` | `security_mode` | `windows_enforced` | Requires DPAPI and HMAC checkpoint protection. |

---

## 🔒 Response Policy & Critical Safeguards

1. **Sole Response Authority**: All containment actions (process termination, file quarantine) are strictly governed by the `ResponsePolicyEngine`. Configuration flags cannot bypass policy evaluation.
2. **Safe Defaults**: Automated process termination (`kill_process`) is disabled by default (`false`).
3. **Strict Containment Thresholds**: When enabled, termination requires:
   - Finding severity: `Critical`
   - Confidence threshold: $\ge 0.90$
4. **Hardcoded Process Whitelist**: Under no circumstances will HIDS terminate core Windows operating system processes:
   - `svchost.exe`, `explorer.exe`, `services.exe`, `lsass.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `winlogon.exe`.
   - Calls to `terminate_process()` verify process identity against `CRITICAL_SYSTEM_PROCESS_WHITELIST` and log a Critical alert if termination of a core binary is attempted.
5. **Fail-Safe Quarantine**: Files moved to quarantine are locked with restrictive Windows ACLs (SYSTEM and Administrators only). Non-existent or locked files fail safely without crashing the event loop.

---

## 🔍 System Health & Audit Ledger Verification

### Checking Sensor Health
Query `GET /api/status` or inspect the dashboard:
- `sensor_health.status`: `HEALTHY`, `DEGRADED`, or `FAILED`.
- `sensors_healthy`: Boolean flag reflecting overall monitoring capability.
- Sensor states:
  - `ACTIVE`: Sensor thread is running and inspecting telemetry.
  - `STOPPED`: Sensor is cleanly stopped or not configured.
  - `DEGRADED`: Sensor is experiencing high latency, excessive access denials, or elevated error rates.
  - `FAILED`: Sensor worker thread unexpectedly terminated. HIDS automatically detects thread death and marks health as `FAILED`.

### Verifying Audit Ledger Integrity
The audit ledger records all findings in an append-only HMAC-SHA256 hash chain (`audit_ledger.jsonl`). To verify ledger integrity:

```powershell
python -c "from tamper_evident_log import AuditLedger; ledger = AuditLedger(); ok, errs = ledger.verify_integrity(); print('Valid:', ok, 'Errors:', errs)"
```

### Recovering from Detected Tampering
If the ledger or internal seal detects modification:
1. Identify tampered record sequence numbers from the verification report.
2. The HMAC checkpoint will refuse subsequent updates from an invalid state.
3. Review `hids.log` for the exact timestamp and process responsible.
4. Restore clean configuration/signatures from repository version control.
5. Re-run `python hids.py --provision-seal` with authorized administrative credentials.

---

## ⚠️ Threat Boundary & Visibility Boundaries

### 1. Polling Model Limits vs. Kernel Visibility
- The process and registry sensors operate via user-space polling (`psutil` and `winreg`).
- **Limitation**: Ephemeral processes that execute, perform malicious tasks, and terminate within polling intervals ($< 2$ seconds) may avoid snapshot capture.
- **Production Recommendation**: For complete process lifecycle visibility, complement HIDS with kernel-level event tracing such as **Sysmon** (Event ID 1 process create) or **ETW (Event Tracing for Windows)**.

### 2. Local Administrator and SYSTEM Security Boundary
- HIDS runs in user space as a Windows service/process.
- An attacker who obtains local Administrator or `NT AUTHORITY\SYSTEM` privileges operates at the same or higher privilege boundary and can pause or terminate user-mode processes.
- **Role of Audit Ledger**: The hash-chained HMAC audit ledger and DPAPI-protected checkpoints provide **tamper evidence** (mathematical proof that logs were altered or truncated), not hypervisor-level tamper prevention.

### 3. Heuristic & Anomaly Detection Scope
- Behavioral detectors (process ancestry, ransomware bursts, persistence monitoring, and baseline anomaly detection) identify observable deviations and known attack patterns.
- **Zero-Day Scope**: While behavioral correlation significantly improves detection of novel tradecraft, **no detection system can guarantee 100% detection of all unknown zero-day exploits**.

# 📖 HIDS Operational Runbooks & Incident Response Procedures

This document provides standardized, step-by-step procedures for systems engineers, SOC analysts, and security administrators operating the Windows Host Intrusion Detection System.

---

## 📑 Table of Runbooks

1. **[RB-01: Signature Ruleset & IOC Updates with Atomic Rollback](#rb-01-signature-ruleset--ioc-updates-with-atomic-rollback)**
2. **[RB-02: Baseline Provisioning, Profiling, and Internal Seal Recovery](#rb-02-baseline-provisioning-profiling-and-internal-seal-recovery)**
3. **[RB-03: Quarantine Triage, False-Positive Review, and Restoration](#rb-03-quarantine-triage-false-positive-review-and-restoration)**
4. **[RB-04: Security Incident Response: Audit Ledger Compromise or Sensor Failure](#rb-04-security-incident-response-audit-ledger-compromise-or-sensor-failure)**
5. **[RB-05: Remote Audit Forwarding & Out-of-Band SIEM Integration](#rb-05-remote-audit-forwarding--out-of-band-siem-integration)**

---

## RB-01: Signature Ruleset & IOC Updates with Atomic Rollback

### Purpose
To deploy new YARA detection rules, add malicious SHA-256 IOC hashes, verify syntax, update cryptographic manifests, and maintain immediate rollback capability without service downtime.

### Pre-requisites
- Administrative shell on the HIDS host.
- New YARA rule text or updated `hash_indicators.json` entries.

### Procedure

#### 1. Test Syntax and Regression Prior to Activation
Run the threat evaluation harness to ensure the new rule does not match benign weak spots:
```powershell
python eval_threats.py
```

#### 2. Apply Rule Update via SignatureManager
In Python or management script:
```python
from hids import HIDS
hids = HIDS()

# Update rules with author provenance
success, msg = hids.update_signatures(
    new_source=updated_yara_source_code,
    version="2.1.0",
    category="ransomware",
    provenance="analyst_ticket_SEC-4029"
)
print("Update status:", success, msg)
```
- The active ruleset is updated in memory.
- `signatures.py` is safely replaced on disk.
- `signature_manifest.json` is updated with author, timestamp, and SHA-256 hash.
- The internal cryptographic seal (`internal_seal.json`) is automatically re-computed using the ledger secret key.

#### 3. Emergency Atomic Rollback
If a newly deployed signature induces unexpected false positives in production:
```python
success, msg = hids.sig_manager.rollback(
    signing_key=hids.audit_ledger.secret_key,
    integrity_monitor=hids.internal_integrity
)
print("Rollback status:", success, msg)
```
- The active ruleset immediately reverts to the prior operational version.
- Disk files and internal seal are restored to the previous signed state.

---

## RB-02: Baseline Provisioning, Profiling, and Internal Seal Recovery

### Purpose
To profile legitimate enterprise host activity into an authorized baseline and restore cryptographic integrity seals following authorized system upgrades.

### Procedure

#### 1. Baseline Learning (Controlled Environment)
Deploy the endpoint in learning mode during a controlled installation or staging window:
```powershell
python hids.py --learn
```
- Tracks standard process ancestry relationships (`services.exe -> svchost.exe`, `explorer.exe -> chrome.exe`).
- Generates `hids_baseline.json`.

#### 2. Provision Internal Integrity Seal
Lock the authorized configuration, baseline, signatures, and hash indicators:
```powershell
python hids.py --provision-seal
```
- Computes SHA-256 hashes of core components.
- Writes `internal_seal.json` and secures it using Windows DPAPI and NTFS DACLs.

#### 3. Handling Seal Tampering Alerts
If HIDS generates an alert stating `INTERNAL INTEGRITY COMPROMISED: Component mismatch`:
1. Check `hids.log` to identify which file altered (`signatures.py`, `config.ini`, `hids_baseline.json`, or `hash_indicators.json`).
2. If the modification was **unauthorized**:
   - Treat as an active host compromise.
   - Quarantine or isolate the host from the network.
   - Restore the altered file from version control.
3. If the modification was an **authorized change**:
   - Re-run `python hids.py --provision-seal` with Administrator privileges.

---

## RB-03: Quarantine Triage, False-Positive Review, and Restoration

### Purpose
To inspect isolated files, review false positives, restore legitimate files to their original location, and record an immutable audit trail.

### Procedure

#### 1. List Quarantined Files
Using `quarantine_manager.py`:
```powershell
python -c "from quarantine_manager import QuarantineManager; qm = QuarantineManager(); print(qm.list_quarantined_files())"
```

#### 2. Analyst False-Positive Verification
1. Inspect file identity, size, and SHA-256 hash.
2. Verify against internal software catalogs and vendor code-signing certificates.
3. Update the matching YARA rule or add the binary SHA-256 to `whitelisted_processes` / `whitelisted_paths` in `config.ini`.

#### 3. Perform Safe Restoration
Restore the file using documented analyst justification:
```python
from quarantine_manager import QuarantineManager
qm = QuarantineManager()

success, msg = qm.restore_file(
    quarantined_filename="tool_sample.exe",
    destination_path="C:\\Program Files\\InternalApp\\tool.exe",
    analyst_id="analyst_jdoe",
    justification="Approved enterprise administrative tool; YARA rule tightened in v2.1.0"
)
print(msg)
```
- File is moved to destination.
- Original permissions are restored.
- A `quarantine_restored` audit record is immutably recorded in `audit_ledger.jsonl`.

---

## RB-04: Security Incident Response: Audit Ledger Compromise or Sensor Failure

### Purpose
To respond when the audit ledger detects hash-chain corruption or when background sensors degrade.

### Indicator: Ledger Compromise
- Log entry: `CRITICAL: AUDIT LEDGER INTEGRITY CHECK FAILED`.
- API status: `audit_ledger_valid = false`, `status = "FAILED"`.
- Cause: Records in `audit_ledger.jsonl` or HMAC checkpoints in `checkpoint_store/` were modified out-of-band by an unauthorized process or attacker.

### Incident Actions:
1. **Host Isolation**: Immediately isolate the host from the network.
2. **Evidence Preservation**:
   - Copy `audit_ledger.jsonl`, `checkpoint_store/`, and `hids.log` to write-blocked external media.
   - Run verification in diagnostic mode:
     ```powershell
     python -c "from tamper_evident_log import AuditLedger; ok, errs = AuditLedger().verify_integrity(); print('Errors:', errs)"
     ```
   - Note the exact sequence number where the hash chain broken.
3. **Forensic Reconciliation**:
   - Correlate with remote audit forwarder records (RB-05) to compare the last acknowledged record sequence with the local disk state.
   - Any gap represents logs purged or modified by the adversary.
4. **Recovery**:
   - Re-image or restore the host from clean golden master images.
   - Re-provision internal seals with new keys.

### Indicator: Sensor Failure or Thread Death
- API status: `sensors_healthy = false`, sensor state reports `FAILED`.
- Action:
  1. Inspect `sensor_health.degraded_reasons` via `GET /api/status`.
  2. If `ProcessMonitor` died: check for process table resource exhaustion or conflicting anti-malware drivers.
  3. Restart monitoring via dashboard (`POST /api/stop` then `POST /api/start`) or restart HIDS process.

---

## RB-05: Remote Audit Forwarding & Out-of-Band SIEM Integration

### Purpose
To stream tamper-evident audit records out-of-band to prevent local Administrator or SYSTEM attackers from destroying evidence.

### Architecture
```plaintext
[ Host Intrusion Detection System ]
               │
      Audit Ledger Append
               │
               ▼
     [ Local Hash Chain ]
               │
               ▼
[ RemoteAuditForwarder (HMAC-Signed) ] ──── HTTPS POST ───► [ Central SIEM / Collector ]
  (Buffer on disk/memory if offline)                         (Verified with Shared Secret)
```

### Procedure

#### 1. Enable Forwarding in `config.ini` or `config.deployment.ini`:
```ini
[FORWARDING]
remote_forwarding_enabled = true
forwarding_destination = https://siem.internal.corp/api/v1/hids_events
forwarding_hmac_header = X-HIDS-HMAC-SHA256
forwarding_buffer_size = 500
```

#### 2. Verify Remote Ingestion
In collector logs, verify:
1. `X-HIDS-HMAC-SHA256` header validates against shared secret key.
2. Sequence numbers are strictly incrementing ($0, 1, 2, \dots$).
3. Any sequence gap triggers an immediate SOC Sev-1 alert for audit log truncation.

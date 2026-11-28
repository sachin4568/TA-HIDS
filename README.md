# Host Intrusion Detection System (HIDS) — Windows Enterprise Edition

A modular, hardened, and tamper-evident **Windows Host Intrusion Detection System** integrating signature scanning, behavioral sequence analysis, ransomware burst detection, multi-source incident correlation, and cryptographic audit logging.

---

## 🌟 Core Architecture & Capabilities

### 1. Multi-Stage Detection Pipeline
- **YARA Signature Engine**: Versioned ruleset (v2.1.0) with script, PE, persistence, credential theft, ransomware, dropper, offensive tooling, spyware, trojan, and Android malware behavior clusters. These are behavioral indicators and do not establish precise malware-family attribution.
- **APK & Archive Inspection**: Bounded inspection of `.apk`, `.jar`, and `.zip` archives with zip-slip path traversal guards, dangerous permission correlation, and Android certificate scheme extraction.
- **Behavioral & Sequence Detection**:
  - *Process Ancestry*: Detects Office $\rightarrow$ Script Interpreter $\rightarrow$ LOLBAS download cradles.
  - *Binary Masquerading*: Detects core Windows binaries executing from non-standard directories (`%TEMP%`, `C:\Users\Public`).
  - *Ransomware Burst Detector*: Sliding-window velocity tracking with rapid change debouncing and high-confidence ransomware extension detection (`.locked`, `.crypto`, `.enc`).
  - *Persistence Monitoring*: Detects unauthorized Run, RunOnce, and startup registry key modifications.
  - *Network Correlation*: Correlates non-browser network sockets with recent process spawns while suppressing RFC1918 private subnets and loopback IPv4/IPv6 traffic.
- **Multi-Source Incident Corroboration**: Correlates independent indicators into unified incidents, escalating risk scores and severity only when corroborated by multiple telemetry streams.
- **Unknown-Behavior Anomaly Pipeline**: Isolation Forest scores per-event features and the recurrent LSTM sequence model scores ordered behavior after signature misses. ML findings stay alert-only; ML-driven automatic termination and quarantine are prohibited.

### 2. Hardened Runtime & Operational Safety
- **Sole Response Authority**: Containment decisions are strictly managed by `ResponsePolicyEngine`. Automated termination (`kill_process`) defaults to `false` and requires Critical severity and $\ge 0.90$ confidence.
- **Critical System Process Safeguards**: Core Windows processes (`svchost.exe`, `explorer.exe`, `services.exe`, `lsass.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `winlogon.exe`) are whitelisted and strictly protected from automated termination.
- **Fail-Safe Quarantine**: Quarantined files are moved and secured with restrictive Windows NTFS DACLs; missing or locked files fail safely without crashing monitoring loops.
- **Bounded Resource Management**: All queues, burst activity windows, incident caches, scan debouncing maps, and deduplication dictionaries are bounded to prevent memory leaks and scan-flooding denial-of-service.

### 3. Cryptographic Tamper Evidence
- **Hash-Chained Audit Ledger**: Every detection, file change, baseline update, and signature modification is recorded in an append-only hash chain (`audit_ledger.jsonl`).
- **HMAC Checkpoints & DPAPI Protection**: Cryptographic ledger checkpoints are signed with HMAC-SHA256 and protected using the Windows Data Protection API (DPAPI) and restrictive NTFS permissions.
- **Internal Integrity Seal**: Authoritative HMAC seal (`internal_seal.json`) monitors configuration, rulesets, hash indicators, and baselines against unauthorized offline modifications.

---

## 📊 Verification & Evaluation Benchmark

### Comprehensive Test Suite (141 / 141 Passed)
```powershell
python -m unittest test_phase1.py test_phase2.py test_phase3.py test_phase4.py test_phase5.py test_phase6.py
```
- **Phase 1 (29 tests)**: Common Finding model, SHA-256 integrity, HMAC hash-chain audit ledger, DPAPI protection, resource limits, file change detection.
- **Phase 2 (32 tests)**: YARA categories, APK analysis, signature manager, atomic rollback, scoring calibration, deduplication.
- **Phase 3 (34 tests)**: Behavioral events, process ancestry, ransomware burst tracking, persistence, network correlation, baseline learning, incident escalation.
- **Phase 4 (20 tests)**: Sensor health degradation, thread death detection, response policy sole authority, critical system whitelist defense, evidence preservation, bounded memory, fail-safe quarantine.
- **Phase 5 (12 tests)**: Deployment preflight, quarantine workflow, audit forwarding, configuration checks.
- **Phase 6 (14 tests)**: Isolation Forest/LSTM features, model integrity, shadow routing, anomaly response isolation.

### Evaluation Corpora Metrics

> **Methodology Notice**: Metrics below reflect evaluation against curated synthetic test fixtures and boundary test cases. They validate detector threshold calibration and boundary handling, not real-world production detection rates or zero-day guarantees.

#### 1. Threat Detection Evaluation (`eval_threats.py`)
- **Corpus**: 30 synthetic samples across 7 categories (16 malicious, 14 benign lookalikes).
- **Results**: 16 TP, 0 FP, 14 TN, 0 FN. Accuracy: 100.0%, Precision: 100.0%, Recall: 100.0%, FPR: 0.0%.

#### 2. Behavior & Anomaly Evaluation (`eval_behavior.py`)
- **Corpus**: 34 synthetic scenarios across 7 behavioral categories (14 malicious, 20 benign lookalikes / boundary cases / failure scenarios).
- **Boundary Handling**:
  - Burst boundary: 14 rapid files in 10s $\rightarrow$ TN (below threshold 15).
  - Burst boundary: 15 rapid files in 10s $\rightarrow$ TP (meets threshold 15).
  - Extension boundary: 2 `.locked` files $\rightarrow$ TN (below threshold 3).
  - Extension boundary: 3 `.locked` files $\rightarrow$ TP (meets threshold 3).
  - Network boundary: IPv6 loopback (`::1`) & RFC1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`) $\rightarrow$ TN (safely suppressed).
  - Process failure: Ephemeral exit before inspection (`NoSuchProcess`) $\rightarrow$ TN (gracefully recorded as unavailable telemetry).
  - Safeguard check: Critical system binaries (`svchost.exe`, `explorer.exe`) $\rightarrow$ TN (termination strictly refused).
- **Results**: 14 TP, 0 FP, 20 TN, 0 FN. Accuracy: 100.0%, Precision: 100.0%, Recall: 100.0%, FPR: 0.0%.

#### 3. ML Anomaly Evaluation (`eval_ml.py`)
- **Corpus**: 40 synthetic samples (20 benign and 20 simulated attack chains); the benchmark trains temporary models and removes them afterward.
- **Results**: 20 TP, 0 FP, 20 TN, 0 FN; 9.28 ms average event latency; zero containment actions in shadow mode.
- **Resource caveat**: Measured process RSS was 163 MB, above the current 150 MB target. This remains a deployment sizing item.

> These synthetic evaluation scores demonstrate regression behavior only. They are not evidence of zero-day detection rates or real-world efficacy.

---

## 📁 Project Structure & File Layout

```
Host-Intrusion-System-main/
│
├── hids.py                          # Main service entrypoint & Flask API backend
├── finding.py                       # Unified detection finding data model
├── config.ini                       # Local development / evaluation configuration
├── config.deployment.ini            # Production enterprise deployment template
├── requirements.txt                 # Pinned dependencies
├── LICENSE                          # License file
├── .gitignore                       # Git exclusion rules
│
├── Core Detection & Behavior/
│   ├── baseline_manager.py          # Process ancestry & system baseline profiling
│   ├── behavior_detectors.py        # Behavioral heuristic threat detectors
│   ├── behavior_events.py           # Behavioral event data representations
│   ├── incident_correlator.py       # Multi-source incident correlation & response engine
│   ├── event_telemetry.py           # Sysmon & ETW lifecycle telemetry collector
│   ├── normalizer.py                # File & path normalization with traversal checks
│   ├── resource_guard.py            # Rapid change rate limiter & bounded file readers
│   ├── apk_inspector.py             # Android package archive & manifest inspector
│   └── threat_scoring.py            # Composite threat & risk scoring calculator
│
├── Signatures & Baselines/
│   ├── signatures.py                # Core signature definitions & rulesets
│   ├── signature_manager.py         # Dynamic YARA ruleset compiler & IOC manager
│   ├── signatures_active.yara       # Active compiled YARA ruleset (v2.1.0)
│   ├── signature_manifest.json      # Cryptographic manifest of active YARA rules
│   ├── hash_indicators.json         # Known malicious IOC hash database
│   ├── hids_baseline.json           # Trained baseline process relationship graph
│   └── hids_file_baseline.json      # Monitored file integrity baseline
│
├── Machine Learning Anomaly Engine/
│   ├── ml_pipeline.py               # Combined ML detection orchestrator
│   ├── isolation_forest_detector.py # Feature extraction & Isolation Forest anomaly detector
│   ├── lstm_detector.py             # Event sequence & LSTM anomaly detector
│   ├── isolation_forest.json        # Serialized Isolation Forest model parameters
│   └── isolation_forest_meta.json   # Model metadata, scaler parameters & feature manifest
│
├── Security, Storage & Audit/
│   ├── file_integrity.py            # Real-time SHA-256/MD5 hashing & integrity tracking
│   ├── internal_integrity.py        # Authoritative internal cryptographic seal manager
│   ├── internal_seal.json           # Sealed manifest with HMAC-SHA256 signature
│   ├── tamper_evident_log.py        # HMAC-SHA256 append-only ledger & checkpoint manager
│   ├── audit_ledger.jsonl           # Immutable sequential audit event log
│   ├── checkpoint_store/            # Protected checkpoint store (ACL-restricted)
│   │   ├── checkpoint.key           # DPAPI-encrypted HMAC signing key
│   │   └── ledger_checkpoint.json   # Signed audit ledger state checkpoint
│   ├── log_database.py              # SQLite indexed search cache with WAL mode
│   ├── system_logs.db               # SQLite log database (created on first run)
│   ├── permission_safeguards.py     # CSRF validation, critical process & target revalidation
│   ├── quarantine_manager.py        # Encrypted quarantine storage with metadata sidecars
│   ├── audit_forwarder.py           # Out-of-band TLS/HMAC audit event forwarder
│   └── remediation_guidance.py      # Advisory remediation guidance generator
│
├── Web Presentation & Dashboard/
│   ├── templates/                   # Jinja2 HTML templates
│   │   └── index.html               # Main dashboard, System Logs & Permission Manager
│   └── static/                      # Static web assets (white & magenta theme)
│       ├── style.css                # CSS styling, modals, drawers & responsive layout
│       └── script.js                # Frontend controller, API polling & analytics charts
│
├── Evaluation & Operational Tools/
│   ├── preflight.py                 # Pre-deployment environment & security check tool
│   ├── pilot_runner.py              # Controlled enterprise pilot runner & telemetry logger
│   ├── eval_yara.py                 # YARA signature detection benchmark
│   ├── eval_threats.py              # Synthetic threat detection & FP benchmark
│   ├── eval_behavior.py             # Behavioral event & ancestry benchmark
│   └── eval_ml.py                   # Machine learning anomaly model benchmark
│
├── Test Suites (Core & UI)/
│   ├── test_phase1.py               # Phase 1: Signatures & File Integrity
│   ├── test_phase2.py               # Phase 2: YARA, IOC Hashes & Rapid Guard
│   ├── test_phase3.py               # Phase 3: Behavior Detection & Telemetry
│   ├── test_phase4.py               # Phase 4: Hardening & Response Safeguards
│   ├── test_phase5.py               # Phase 5: Deployment Readiness & Preflight
│   ├── test_phase6.py               # Phase 6: ML Anomaly Models (IF + LSTM)
│   ├── test_ui_phase1.py            # UI Phase 1: Shell & Navigation
│   ├── test_ui_phase2.py            # UI Phase 2: Home Insights & Guidance
│   ├── test_ui_phase3.py            # UI Phase 3: Database-Backed System Logs
│   ├── test_ui_phase4.py            # UI Phase 4: Permission Manager & Safeguards
│   └── test_ui_phase5.py            # UI Phase 5: Hardening, Readiness & Cross-View
│
└── Monitored & Quarantine Directories/
    ├── quarantine/                  # Production quarantine directory (.gitkeep)
    ├── test_area/                   # Monitored directory for test events (.gitkeep)
    └── test_quarantine/             # Test quarantine directory (.gitkeep)
```

---

## 🚀 Quick Start & Deployment

### Prerequisites
- Windows 10/11 or Windows Server 2016+ (64-bit).
- Python 3.8+ running as **Administrator** with `SeDebugPrivilege`.

### Setup
```powershell
git clone <repo_url>
cd Host-Intrusion-System-main
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Provisioning
```powershell
# 1. Learn host baseline
python hids.py --learn

# 2. Provision internal cryptographic seal
python hids.py --provision-seal
```

### ML model provisioning
ML detection is not ready until both models load trained artifacts. Train on an analyst-reviewed benign host corpus; do not use the synthetic evaluation fixtures as a production baseline. The JSON input shape is `{ "benign_events": [ ... ], "benign_sequences": [ [ ... ], ... ] }`; `benign_sequences` is optional.

```powershell
python hids.py --config config.deployment.ini --train-ml-corpus C:\SecureData\reviewed_benign_corpus.json
python hids.py --config config.deployment.ini --preflight
```

Preflight reports untrained models, missing administrator privileges, and missing preferred telemetry as warnings. `passed` means no blocking integrity/runtime errors; `deployment_ready` requires all checks to be clear, and the CLI returns nonzero until then. Zero-day coverage depends on host-representative training data and observable telemetry; this user-space HIDS cannot guarantee detection or prevention of every unknown exploit. ML findings remain advisory and do not automatically stop a process.

### Running HIDS
```powershell
python hids.py
```
Dashboard available at `http://127.0.0.1:5000`.

---

## ⚠️ Security Model & Operational Limitations

1. **User-Space Polling Boundary**:
   - Process and registry sensors poll system tables at configured intervals (default: 2s process, 5s registry).
   - Ephemeral processes executing and exiting within milliseconds may avoid polling snapshots unless paired with kernel-level event tracing (such as Sysmon or ETW Event Tracing for Windows).
2. **Local Administrator & SYSTEM Threat Boundary**:
   - HIDS runs in user space. A local attacker possessing Administrator or SYSTEM privileges operates at the same boundary and can terminate processes or unhook API calls.
   - The HMAC-SHA256 audit ledger provides **cryptographic tamper evidence** (proving logs were altered or truncated), not hypervisor-level tamper prevention.
3. **Detection Scope**:
   - Behavioral and anomaly detectors identify observable deviations and known attack techniques; they cannot guarantee detection of every possible zero-day exploit.

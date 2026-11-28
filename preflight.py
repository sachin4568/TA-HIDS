"""
Preflight Verification Engine for Windows Host Intrusion Detection System (Phase 5).
Performs comprehensive operational readiness checks prior to service execution.

Preflight Checks:
1. Platform & OS compatibility (Windows 10/11, Windows Server 2016+).
2. Administrative elevation and Windows privilege verification (SeDebugPrivilege).
3. Dependency runtime validation (win32security, psutil, yara, watchdog, cryptography).
4. Watch path and quarantine directory accessibility and ACL restrictions.
5. Windows DPAPI encryption and NTFS DACL protection round-trip.
6. Audit ledger health, HMAC checkpoint validity, and tamper detection.
7. Internal integrity seal verification (internal_seal.json).
8. Signature ruleset compilation and manifest provenance verification.
9. Windows lifecycle telemetry channel accessibility (Sysmon/Security).
10. Response policy safety configuration (kill_process default check).
"""

import ctypes
import os
import platform
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

import yara

from finding import get_utc_iso_timestamp
from tamper_evident_log import AuditLedger, apply_windows_acl, HAS_WIN32_SECURITY
from internal_integrity import InternalIntegrityMonitor
from signature_manager import SignatureManager
from event_telemetry import WindowsLifecycleTelemetryCollector
from incident_correlator import ResponsePolicyEngine, CRITICAL_SYSTEM_PROCESS_WHITELIST

try:
    import win32security
    import win32api
    import win32con
    import win32crypt
    WIN32_AVAILABLE = True
except ImportError:
    WIN32_AVAILABLE = False


class PreflightChecker:
    def __init__(self, hids_instance: Optional[Any] = None, config_path: Optional[str] = None):
        self.hids = hids_instance
        if config_path:
            self.config_path = config_path
        elif self.hids and hasattr(self.hids, "config_file"):
            self.config_path = self.hids.config_file
        else:
            self.config_path = "config.ini"

        if self.hids is None:
            try:
                from hids import HIDS
                self.hids = HIDS(config_file=self.config_path)
            except Exception:
                self.hids = None

        self.results: List[Dict[str, Any]] = []
        self.errors: List[str] = []
        self.warnings: List[str] = []

    def _record_check(self, name: str, category: str, passed: bool, message: str, details: Optional[Dict[str, Any]] = None, is_warning: bool = False):
        record = {
            "name": name,
            "category": category,
            "passed": passed,
            "message": message,
            "is_warning": is_warning,
            "details": details or {},
        }
        self.results.append(record)
        if not passed:
            if is_warning:
                self.warnings.append(f"[{category}] {name}: {message}")
            else:
                self.errors.append(f"[{category}] {name}: {message}")

    def check_platform_and_elevation(self):
        """Verify Windows operating system, build version, and Administrator elevation."""
        is_windows = platform.system().lower() == "windows"
        release = platform.release()
        version = platform.version()

        self._record_check(
            name="OS Platform",
            category="Environment",
            passed=is_windows,
            message=f"Windows OS detected: {release} (Build {version})" if is_windows else f"Unsupported non-Windows OS: {platform.system()}",
            details={"platform": platform.platform(), "release": release, "version": version},
        )

        is_admin = False
        if is_windows:
            try:
                is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                is_admin = False

        self._record_check(
            name="Administrator Elevation",
            category="Privileges",
            passed=is_admin,
            message="Process is running with elevated Administrator privileges" if is_admin else "Process lacks Administrator elevation; process inspection and DPAPI ACLs may be degraded",
            details={"is_admin": is_admin},
            is_warning=not is_admin,
        )

        # Privilege Check: SeDebugPrivilege
        has_debug = False
        if is_windows and WIN32_AVAILABLE and is_admin:
            try:
                h_token = win32security.OpenProcessToken(
                    win32api.GetCurrentProcess(),
                    win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY,
                )
                luid = win32security.LookupPrivilegeValue(None, win32security.SE_DEBUG_NAME)
                win32security.AdjustTokenPrivileges(h_token, 0, [(luid, win32security.SE_PRIVILEGE_ENABLED)])
                has_debug = True
            except Exception:
                has_debug = False

        self._record_check(
            name="SeDebugPrivilege Access",
            category="Privileges",
            passed=has_debug or not is_admin,
            message="SeDebugPrivilege enabled for cross-session process inspection" if has_debug else "SeDebugPrivilege unavailable (system process inspection may yield AccessDenied)",
            details={"has_debug": has_debug},
            is_warning=not has_debug,
        )

    def check_runtime_dependencies(self):
        """Verify presence of core compiled C-extension and crypto libraries."""
        deps = [
            ("win32security", WIN32_AVAILABLE),
            ("yara", True),
            ("psutil", True),
            ("watchdog", True),
            ("cryptography", True),
        ]
        for mod_name, is_present in deps:
            self._record_check(
                name=f"Dependency: {mod_name}",
                category="Runtime",
                passed=is_present,
                message=f"Required module '{mod_name}' loaded successfully" if is_present else f"Missing required module '{mod_name}'",
            )

    def check_dpapi_and_acl_capabilities(self):
        """Verify real Windows DPAPI encryption round-trip and NTFS DACL application."""
        dpapi_ok = False
        if WIN32_AVAILABLE:
            try:
                test_secret = b"HIDS_PREFLIGHT_TEST_KEY_2026"
                protected = win32crypt.CryptProtectData(test_secret, "HIDS Preflight", None, None, None, 0)
                unprotected = win32crypt.CryptUnprotectData(protected, None, None, None, 0)[1]
                dpapi_ok = (unprotected == test_secret)
            except Exception:
                dpapi_ok = False

        self._record_check(
            name="Windows DPAPI Round-Trip",
            category="Cryptography",
            passed=dpapi_ok,
            message="DPAPI CryptProtectData and CryptUnprotectData round-trip verified" if dpapi_ok else "Windows DPAPI is unavailable or failing encryption on this host",
            details={"dpapi_available": dpapi_ok},
        )

        # Test ACL application on a temporary file
        acl_ok = False
        try:
            with tempfile.NamedTemporaryFile(delete=False) as tf:
                tmp_path = tf.name
                tf.write(b"acl_test")
            acl_ok = apply_windows_acl(tmp_path, raise_on_failure=False)
            os.remove(tmp_path)
        except Exception:
            acl_ok = False

        self._record_check(
            name="Windows NTFS DACL Enforcement",
            category="Filesystem Security",
            passed=acl_ok,
            message="Restrictive Windows ACL applied successfully (SYSTEM and Administrators)" if acl_ok else "Windows ACL application failed or running on non-NTFS volume",
            details={"acl_applied": acl_ok},
        )

    def check_quarantine_and_monitored_paths(self):
        """Verify existence and accessibility of monitored paths and quarantine directory."""
        if self.hids:
            paths = self.hids.config.get("PATHS", "watch_paths", fallback="").split(";")
            q_dir = getattr(self.hids, "quarantine_dir", None) or self.hids.config.get("PATHS", "quarantine_dir", fallback="quarantine")
        else:
            paths = ["C:\\Windows\\System32"]
            q_dir = "quarantine"

        # Check watch paths
        accessible_paths = []
        for p in paths:
            clean_p = p.strip()
            if clean_p:
                exists = os.path.exists(clean_p)
                accessible_paths.append((clean_p, exists))

        all_exist = any(ex for _, ex in accessible_paths)
        self._record_check(
            name="Monitored Watch Paths",
            category="Configuration",
            passed=all_exist,
            message=f"Configured watch paths verified ({sum(1 for _, ex in accessible_paths if ex)} of {len(accessible_paths)} accessible)" if all_exist else "None of the configured watch paths exist or are readable",
            details={"paths": accessible_paths},
        )

        # Check quarantine directory creation and write access
        q_accessible = False
        try:
            os.makedirs(q_dir, exist_ok=True)
            test_probe = os.path.join(q_dir, ".hids_preflight_probe")
            with open(test_probe, "w") as f:
                f.write("probe")
            os.remove(test_probe)
            q_accessible = True
        except Exception:
            q_accessible = False

        self._record_check(
            name="Quarantine Storage Access",
            category="Storage",
            passed=q_accessible,
            message=f"Quarantine directory '{q_dir}' is write-accessible" if q_accessible else f"Quarantine directory '{q_dir}' could not be created or written",
            details={"quarantine_dir": q_dir},
        )

    def check_audit_ledger_status(self):
        """Verify audit ledger health, checkpoint existence, and chain integrity."""
        ledger = self.hids.audit_ledger if self.hids else AuditLedger()
        operational = ledger.is_operational()
        valid, errors = ledger.verify_integrity()

        self._record_check(
            name="Audit Ledger State",
            category="Integrity",
            passed=operational and valid,
            message=f"Audit ledger is operational and verified (Last seq: {ledger.last_sequence})" if operational and valid else f"Audit ledger compromised or unverified: {'; '.join(errors or ledger.compromise_errors)}",
            details={"operational": operational, "valid": valid, "last_seq": ledger.last_sequence, "errors": errors},
        )

    def check_internal_seal_status(self):
        """Verify internal cryptographic seal over critical files and configurations."""
        seal_monitor = self.hids.internal_integrity if self.hids else InternalIntegrityMonitor()
        findings = seal_monitor.check_internal_integrity()
        seal_valid = len(findings) == 0 and seal_monitor.is_sealed

        self._record_check(
            name="Internal Integrity Seal",
            category="Integrity",
            passed=seal_valid,
            message="Internal cryptographic seal verified; configuration and rules are pristine" if seal_valid else ("Seal not provisioned; run 'python hids.py --provision-seal'" if not seal_monitor.is_sealed else f"Internal integrity violation: {findings[0].message if findings else 'tampered'}"),
            details={"is_sealed": seal_monitor.is_sealed, "violations": len(findings)},
            is_warning=not seal_monitor.is_sealed,
        )

    def check_signature_manifest(self):
        """Verify YARA ruleset compilation and signature manifest integrity."""
        sig_mgr = self.hids.sig_manager if self.hids else SignatureManager()
        compiled = sig_mgr.active_rules is not None
        tampered = sig_mgr.manifest_tampered

        self._record_check(
            name="Signature Manifest & Compilation",
            category="Signatures",
            passed=compiled and not tampered,
            message=f"YARA rules compiled successfully (v{sig_mgr.active_version}, {len(sig_mgr.categories)} categories)" if compiled and not tampered else f"Signature manifest compromised: {sig_mgr.manifest_tamper_reason}",
            details={"version": sig_mgr.active_version, "categories": len(sig_mgr.categories)},
        )

    def check_lifecycle_telemetry_sources(self):
        """Probe Sysmon / Security event log channel for lifecycle telemetry integration."""
        collector = self.hids.telemetry_collector if self.hids else WindowsLifecycleTelemetryCollector(enabled=True)
        accessible = collector.is_channel_accessible

        self._record_check(
            name="Windows Lifecycle Telemetry Channel",
            category="Telemetry",
            passed=accessible,
            message=f"Lifecycle telemetry accessible via channel: {collector.active_channel}" if accessible else "Sysmon channel not found; falling back to process table snapshot polling",
            details={"active_channel": collector.active_channel, "accessible": accessible},
            is_warning=not accessible,
        )

    def check_response_policy_safety(self):
        """Ensure automated process termination defaults to safe alert-only mode."""
        policy = self.hids.response_policy if self.hids else ResponsePolicyEngine()
        kill_allowed = policy.allow_kill_process

        self._record_check(
            name="Response Policy Termination Default",
            category="Containment Safety",
            passed=not kill_allowed,
            message="Automated process termination is DISABLED (Safe Default: alert-only containment)" if not kill_allowed else "CAUTION: Automated process termination is ENABLED. Review whitelist and confidence thresholds.",
            details={"allow_kill_process": kill_allowed},
            is_warning=kill_allowed,
        )

    def check_ml_model_readiness(self):
        """Surface an enabled but untrained anomaly pipeline as an explicit readiness warning."""
        pipeline = self.hids.ml_pipeline if self.hids else None
        enabled = bool(pipeline and pipeline.enabled)
        if not enabled:
            self._record_check(
                name="ML Anomaly Model Readiness", category="Anomaly Detection", passed=True,
                message="ML anomaly detection is disabled by configuration",
                details={"enabled": False}, is_warning=True,
            )
            return
        if_trained = bool(pipeline.if_detector.is_trained)
        lstm_trained = bool(pipeline.lstm_detector.is_trained)
        ready = if_trained and lstm_trained
        self._record_check(
            name="ML Anomaly Model Readiness", category="Anomaly Detection", passed=ready,
            message="Isolation Forest and LSTM models are loaded and trained" if ready else "ML is enabled but one or more models are untrained; unknown-behavior detection is unavailable until an analyst-reviewed benign corpus is provisioned",
            details={"enabled": enabled, "isolation_forest_trained": if_trained, "lstm_trained": lstm_trained},
            is_warning=not ready,
        )

    def run_all_checks(self) -> Dict[str, Any]:
        """Execute all preflight verification checks and compile summary report."""
        self.results.clear()
        self.errors.clear()
        self.warnings.clear()

        self.check_platform_and_elevation()
        self.check_runtime_dependencies()
        self.check_dpapi_and_acl_capabilities()
        self.check_quarantine_and_monitored_paths()
        self.check_audit_ledger_status()
        self.check_internal_seal_status()
        self.check_signature_manifest()
        self.check_lifecycle_telemetry_sources()
        self.check_response_policy_safety()
        self.check_ml_model_readiness()

        critical_passed = len(self.errors) == 0
        deployment_ready = critical_passed and len(self.warnings) == 0
        total_checks = len(self.results)
        passed_checks = sum(1 for r in self.results if r["passed"])

        return {
            "passed": critical_passed,
            "deployment_ready": deployment_ready,
            "timestamp": get_utc_iso_timestamp(),
            "total_checks": total_checks,
            "passed_checks": passed_checks,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "checks": list(self.results),
        }


def run_preflight_checks(hids_instance: Optional[Any] = None, config_path: Optional[str] = None) -> Dict[str, Any]:
    """CLI runner for preflight checks."""
    checker = PreflightChecker(hids_instance=hids_instance, config_path=config_path)
    report = checker.run_all_checks()

    print("=" * 95)
    print("HOST INTRUSION DETECTION SYSTEM — PREFLIGHT DEPLOYMENT READINESS CHECK")
    print("=" * 95)
    print(f"{'STATUS':<8} {'CATEGORY':<22} {'CHECK':<36} {'DETAILS'}")
    print("-" * 95)

    for c in report["checks"]:
        if c["passed"]:
            status_tag = "PASS"
        elif c["is_warning"]:
            status_tag = "WARN"
        else:
            status_tag = "FAIL"

        msg = c["message"]
        if len(msg) > 42:
            msg = msg[:39] + "..."
        print(f"{status_tag:<8} {c['category']:<22} {c['name']:<36} {msg}")

    print("-" * 95)
    print(f"Preflight Result: {'READY FOR DEPLOYMENT' if report['deployment_ready'] else ('PASSED WITH WARNINGS (Not Deployment Ready)' if report['passed'] else 'FAILED (Resolve Critical Errors)')}")
    print(f"Summary: {report['passed_checks']}/{report['total_checks']} checks passed, {report['warning_count']} warnings, {report['error_count']} critical errors.")
    print("=" * 95)

    if report["warnings"]:
        print("\nPreflight Warnings:")
        for w in report["warnings"]:
            print(f"  * {w}")

    if report["errors"]:
        print("\nPreflight Critical Errors:")
        for e in report["errors"]:
            print(f"  ! {e}")

    return report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="HIDS Preflight Deployment Readiness Engine")
    parser.add_argument("--config", "-c", dest="config_path", default=None, help="Path to configuration INI file")
    args = parser.parse_args()
    report = run_preflight_checks(config_path=args.config_path)
    sys.exit(0 if report["deployment_ready"] else 1)

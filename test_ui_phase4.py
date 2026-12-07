"""
Unit and Integration Tests for UI Phase 4:
Permission Manager and Carefully Controlled Process / Quarantine Actions.

Verifies:
1. CSRF token generation, validation, and rejection.
2. Protection of critical Windows operating system infrastructure processes.
3. Process target revalidation (PID reuse and creation timestamp defense).
4. Quarantine manager path traversal defense, companion metadata, and hash re-verification.
5. Protection against restoring into critical Windows system directories.
6. Alert-only ML anomaly finding containment rejection.
7. Fail-closed audit ledger enforcement when ledger is non-operational.
8. Flask API endpoints (/api/csrf-token, /api/permissions/policy, /api/permissions/quarantine,
   /api/permissions/restore, /api/permissions/purge, /api/permissions/terminate).
9. Template & DOM structure (meta CSRF, policy cards, storage metrics, inventory table, confirmation modal).
"""

import hashlib
import configparser
import json
import os
import shutil
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from permission_safeguards import (
    CSRFManager,
    CRITICAL_SYSTEM_PROCESSES,
    is_critical_process,
    revalidate_process_target,
    validate_action_request,
)
from quarantine_manager import QuarantineManager
from hids import app, hids
from incident_correlator import ResponsePolicyEngine
from finding import Finding
import hids as hids_module


class TestPermissionSafeguardsCore(unittest.TestCase):
    """Unit tests for CSRF, process validation, and action payload verification."""

    def setUp(self):
        self.csrf = CSRFManager()

    def test_csrf_token_lifecycle(self):
        """CSRF tokens are generated, matched safely, and invalid tokens rejected."""
        token = self.csrf.get_token()
        self.assertIsInstance(token, str)
        self.assertEqual(len(token), 64)  # 32 bytes hex = 64 characters

        # Valid token matches
        self.assertTrue(self.csrf.validate_token(token))

        # Invalid, missing, or mismatched tokens fail
        self.assertFalse(self.csrf.validate_token(None))
        self.assertFalse(self.csrf.validate_token(""))
        self.assertFalse(self.csrf.validate_token("invalid_token_value_0123456789abcdef0123456789abcdef0123456789abcdef"))

        # Regeneration produces new valid token
        new_token = self.csrf.regenerate_token()
        self.assertNotEqual(token, new_token)
        self.assertTrue(self.csrf.validate_token(new_token))
        self.assertFalse(self.csrf.validate_token(token))

    def test_critical_system_process_rejection(self):
        """12+ critical Windows infrastructure processes are permanently protected from termination."""
        critical_names = [
            "system", "System", "smss.exe", "SMSS.EXE", "csrss.exe",
            "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
            "svchost.exe", "SVCHOST.EXE", "explorer.exe", "EXPLORER.EXE",
            "spoolsv.exe", "dwm.exe", "fontdrvhost.exe"
        ]
        for name in critical_names:
            self.assertTrue(
                is_critical_process(name),
                f"Expected {name} to be identified as critical Windows process"
            )

        # Non-critical processes are allowed through the name filter
        safe_names = ["notepad.exe", "python.exe", "suspicious_miner.exe", "test_runner.exe"]
        for name in safe_names:
            self.assertFalse(is_critical_process(name))

    def test_action_payload_validation(self):
        """Action requests require valid confirmation and minimum justification length."""
        # Non-dict rejected
        valid, msg = validate_action_request(None)
        self.assertFalse(valid)

        # Missing confirmation
        valid, msg = validate_action_request({"justification": "Valid ticket #12345"})
        self.assertFalse(valid)
        self.assertIn("Explicit confirmation is mandatory", msg)

        # Short justification (< 5 chars)
        valid, msg = validate_action_request({"confirmed": True, "justification": "bad"})
        self.assertFalse(valid)
        self.assertIn("at least 5 characters", msg)

        # Valid payload
        valid, msg = validate_action_request({"confirmed": True, "justification": "Incident response ticket IR-9412 approved by analyst."})
        self.assertTrue(valid)

    @patch("psutil.Process", side_effect=lambda pid: (_ for _ in ()).throw(unittest.mock.MagicMock(spec=BaseException)))
    def test_revalidate_process_target_nonexistent_pid(self, mock_proc):
        """Nonexistent PID returns False with appropriate error message."""
        import psutil
        with patch("psutil.Process", side_effect=psutil.NoSuchProcess(99999)):
            valid, proc, msg = revalidate_process_target(pid=99999, expected_name="test.exe")
            self.assertFalse(valid)
            self.assertIsNone(proc)
            self.assertIn("no longer exists", msg)

    def test_revalidate_process_target_critical_name(self):
        """Critical process names are rejected immediately as critical system infrastructure."""
        valid, proc, msg = revalidate_process_target(pid=1000, expected_name="svchost.exe")
        self.assertFalse(valid)
        self.assertIsNone(proc)
        self.assertIn("critical system infrastructure process", msg)

    def test_revalidate_process_target_pid_reuse_detection(self):
        """PID reuse is caught when process start time does not match expected creation time."""
        mock_proc = MagicMock()
        mock_proc.name.return_value = "suspicious.exe"
        mock_proc.create_time.return_value = 1000.0  # current process creation time
        mock_proc.exe.return_value = "C:\\Tools\\suspicious.exe"

        with patch("psutil.Process", return_value=mock_proc):
            # Target was created at 500.0 (time delta 500s > tolerance 2.0s) -> PID reuse!
            valid, proc, msg = revalidate_process_target(
                pid=4812,
                expected_name="suspicious.exe",
                expected_create_time=500.0
            )
            self.assertFalse(valid)
            self.assertIsNone(proc)
            self.assertIn("PID reuse detected", msg)

            # Matching create time within tolerance succeeds
            valid, proc, msg = revalidate_process_target(
                pid=4812,
                expected_name="suspicious.exe",
                expected_create_time=1000.5
            )
            self.assertTrue(valid)
            self.assertEqual(proc, mock_proc)


class TestQuarantineManagerSafeguards(unittest.TestCase):
    """Unit tests for QuarantineManager safeguards, metadata, traversal, and restore verification."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="hids_quar_test_")
        self.quarantine_dir = os.path.join(self.test_dir, "quarantine")
        self.watch_dir = os.path.join(self.test_dir, "monitored")
        os.makedirs(self.quarantine_dir, exist_ok=True)
        os.makedirs(self.watch_dir, exist_ok=True)

        self.mock_audit = MagicMock()
        self.mock_audit.is_operational.return_value = True

        self.qm = QuarantineManager(
            quarantine_dir=self.quarantine_dir,
            audit_ledger=self.mock_audit,
            enforce_acls=False
        )

    def tearDown(self):
        try:
            shutil.rmtree(self.test_dir, ignore_errors=True)
        except Exception:
            pass

    def test_quarantine_with_metadata_and_hash(self):
        """Quarantining a file moves it to storage, saves companion .meta.json, and computes SHA-256."""
        sample_path = os.path.join(self.watch_dir, "malware_artifact.bin")
        content = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE-FIXTURE-CONTENT"
        expected_sha256 = hashlib.sha256(content).hexdigest()
        with open(sample_path, "wb") as f:
            f.write(content)

        dest = self.qm.quarantine_file(
            file_path=sample_path,
            reason="YARA rule match Trojan.Generic",
            threat_name="Trojan.Generic",
            analyst="secops_analyst"
        )

        self.assertIsNotNone(dest)
        self.assertFalse(os.path.exists(sample_path))  # Original file moved
        self.assertTrue(os.path.exists(dest))

        # Check metadata details
        quar_fname = os.path.basename(dest)
        details = self.qm.get_file_details(quar_fname)
        self.assertIsNotNone(details)
        self.assertEqual(details["sha256"], expected_sha256)
        self.assertEqual(details["original_path"], sample_path)

        # Companion .meta.json exists
        meta_path = dest + ".meta.json"
        self.assertTrue(os.path.exists(meta_path))
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
            self.assertEqual(meta["original_path"], sample_path)
            self.assertEqual(meta["sha256"], expected_sha256)

        # Storage stats updated
        stats = self.qm.get_storage_stats()
        self.assertEqual(stats["file_count"], 1)
        self.assertGreater(stats["total_bytes"], 0)

    def test_quarantine_path_traversal_prevention(self):
        """Attempted path traversal when reading, restoring, or purging is rejected."""
        # Non-existent or traversal filename
        record = self.qm.get_quarantine_record("../outside.txt")
        self.assertIsNone(record)

        with self.assertRaises(ValueError):
            self.qm.restore_file(quarantined_filename="../../etc/passwd", reviewer="analyst")

        with self.assertRaises(ValueError):
            self.qm.purge_quarantined_file(quarantined_filename="..\\windows\\system32\\cmd.exe", reviewer="analyst")

    def test_restore_hash_reverification_and_tamper_defense(self):
        """Restoration cryptographically re-verifies SHA-256 before moving; tampered files are rejected."""
        sample_path = os.path.join(self.watch_dir, "important_document.docx")
        original_content = b"ORIGINAL CLEAN USER DATA"
        with open(sample_path, "wb") as f:
            f.write(original_content)

        dest = self.qm.quarantine_file(sample_path, reason="False positive test")
        self.assertIsNotNone(dest)
        quar_filename = os.path.basename(dest)

        # 1. Tamper with the quarantined file content
        with open(dest, "wb") as f:
            f.write(b"TAMPERED FILE CONTENT MODIFIED IN TRANSIT")

        # Restoration must fail due to SHA-256 mismatch
        success, msg = self.qm.restore_file(
            quarantined_filename=quar_filename,
            reviewer="secops_operator",
            justification="Restoring false positive"
        )
        self.assertFalse(success)
        self.assertIn("Hash verification failed", msg)

        # 2. Revert content back to valid original
        with open(dest, "wb") as f:
            f.write(original_content)

        # Restoration succeeds now
        success, msg = self.qm.restore_file(
            quarantined_filename=quar_filename,
            reviewer="secops_operator",
            justification="Restoring false positive after hash verification"
        )
        self.assertTrue(success)
        self.assertTrue(os.path.exists(sample_path))
        with open(sample_path, "rb") as f:
            self.assertEqual(f.read(), original_content)

    def test_restore_protected_system_directory_rejection(self):
        """Restoring to protected Windows system paths (C:\\Windows, System32) is permanently blocked."""
        sample_path = os.path.join(self.watch_dir, "suspicious.dll")
        with open(sample_path, "wb") as f:
            f.write(b"SAMPLE CONTENT")

        dest = self.qm.quarantine_file(sample_path, reason="Test")
        quar_filename = os.path.basename(dest)

        # Attempt to restore to C:\Windows\System32\overwrite.dll
        success, msg = self.qm.restore_file(
            quarantined_filename=quar_filename,
            destination_path="C:\\Windows\\System32\\malicious_overwrite.dll",
            reviewer="secops_operator",
            justification="Attempting protected path overwrite"
        )
        self.assertFalse(success)
        self.assertIn("protected Windows system path", msg)

    def test_purge_quarantined_file(self):
        """Purging permanently removes the quarantined artifact and companion metadata."""
        sample_path = os.path.join(self.watch_dir, "malware_purge.bin")
        with open(sample_path, "wb") as f:
            f.write(b"EICAR CONTENT")

        dest = self.qm.quarantine_file(sample_path, reason="Test purge")
        quar_filename = os.path.basename(dest)
        meta_path = dest + ".meta.json"

        self.assertTrue(os.path.exists(dest))
        self.assertTrue(os.path.exists(meta_path))

        success, msg = self.qm.purge_quarantined_file(quar_filename, reviewer="analyst", justification="IR cleanup")
        self.assertTrue(success)
        self.assertFalse(os.path.exists(dest))
        self.assertFalse(os.path.exists(meta_path))

    def test_fail_closed_when_audit_ledger_unhealthy(self):
        """Quarantine operations fail closed if the audit ledger is non-operational."""
        self.mock_audit.is_operational.return_value = False

        sample_path = os.path.join(self.watch_dir, "unquarantined.bin")
        with open(sample_path, "wb") as f:
            f.write(b"DATA")

        # Quarantine fails closed
        res = self.qm.quarantine_file(sample_path, reason="Test audit down")
        self.assertIsNone(res)
        self.assertTrue(os.path.exists(sample_path))  # File preserved untouched


class TestPermissionApiEndpoints(unittest.TestCase):
    """Integration tests for Flask permission routes, CSRF security, and response policy."""

    def setUp(self):
        self.client = app.test_client()
        hids.csrf_manager = CSRFManager()
        self.csrf_token = hids.csrf_manager.get_token()

    def test_csrf_token_endpoint(self):
        """GET /api/csrf-token returns valid 64-character token."""
        res = self.client.get("/api/csrf-token")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(len(data["csrf_token"]), 64)

    def test_permissions_policy_endpoint(self):
        """GET /api/permissions/policy returns effective response policies and safeguards."""
        res = self.client.get("/api/permissions/policy")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("process_termination", data)
        self.assertIn("quarantine_policy", data)
        self.assertIn("audit_ledger_status", data)
        self.assertTrue(data["audit_ledger_status"]["fail_closed_enforced"])
        self.assertTrue(data["process_termination"]["critical_processes_protected"])

    def test_csrf_protection_on_post_routes(self):
        """All POST permission routes reject requests without a valid CSRF token."""
        endpoints = [
            "/api/permissions/terminate",
            "/api/permissions/restore",
            "/api/permissions/purge",
            "/api/permissions/quarantine",
        ]
        payload = {"confirmed": True, "justification": "Test valid justification"}

        for ep in endpoints:
            # 1. Missing CSRF header -> 403 Forbidden
            res = self.client.post(ep, json=payload)
            self.assertEqual(res.status_code, 403, f"Expected 403 on {ep} without CSRF header")
            data = res.get_json()
            self.assertIn("CSRF", data.get("error", ""))

            # 2. Invalid CSRF header -> 403 Forbidden
            res = self.client.post(ep, json=payload, headers={"X-CSRF-Token": "bad_token"})
            self.assertEqual(res.status_code, 403, f"Expected 403 on {ep} with bad CSRF token")

    def test_terminate_critical_process_rejected(self):
        """POST /api/permissions/terminate rejects critical processes (e.g., svchost.exe, explorer.exe)."""
        critical_targets = ["svchost.exe", "explorer.exe", "csrss.exe", "services.exe", "lsass.exe"]
        for target in critical_targets:
            res = self.client.post(
                "/api/permissions/terminate",
                headers={"X-CSRF-Token": self.csrf_token},
                json={
                    "pid": 9999,
                    "process_name": target,
                    "confirmed": True,
                    "justification": "Unauthorized attempt to kill critical process"
                }
            )
            self.assertEqual(res.status_code, 403)
            data = res.get_json()
            self.assertFalse(data["success"])
            self.assertIn("critical system process", data["error"])

    def test_terminate_rejected_when_policy_disabled(self):
        """When kill_process = False (safe default), termination requests are rejected with 403."""
        # Ensure policy has kill_process disabled
        hids.config.set("RESPONSE", "kill_process", "false")

        res = self.client.post(
            "/api/permissions/terminate",
            headers={"X-CSRF-Token": self.csrf_token},
            json={
                "pid": 4812,
                "process_name": "suspicious_miner.exe",
                "confirmed": True,
                "justification": "IR ticket IR-1234 approved by SOC"
            }
        )
        self.assertEqual(res.status_code, 403)
        data = res.get_json()
        self.assertFalse(data["success"])
        self.assertIn("Process termination disabled", data["error"])

    def test_ml_anomaly_finding_cannot_trigger_containment(self):
        """ML anomaly findings are strictly alert-only and rejected if passed to quarantine containment."""
        ml_finding = {
            "source": "ml_anomaly",
            "file_path": "C:\\Tools\\model_flagged.exe",
            "severity": "High",
            "confirmed": True,
            "justification": "Attempting automated ML containment"
        }
        res = self.client.post(
            "/api/permissions/quarantine",
            headers={"X-CSRF-Token": self.csrf_token},
            json=ml_finding
        )
        self.assertEqual(res.status_code, 403)
        data = res.get_json()
        self.assertFalse(data["success"])
        self.assertIn("ML anomaly detections are alert-only", data["error"])

    def test_audit_failure_causes_fail_closed_termination(self):
        """If the audit ledger is non-operational, state-changing actions fail closed."""
        previous_policy = hids.config.getboolean("RESPONSE", "kill_process", fallback=False)
        hids.config.set("RESPONSE", "kill_process", "true")
        try:
            with patch.object(hids.audit_ledger, "is_operational", return_value=False):
                res = self.client.post(
                    "/api/permissions/terminate",
                    headers={"X-CSRF-Token": self.csrf_token},
                    json={
                        "pid": 4812,
                        "process_name": "test.exe",
                        "confirmed": True,
                        "justification": "Valid justification with audit down"
                    }
                )
                self.assertEqual(res.status_code, 503)
                data = res.get_json()
                self.assertFalse(data["success"])
                self.assertIn("Audit ledger unavailable", data["error"])
        finally:
            hids.config.set("RESPONSE", "kill_process", str(previous_policy).lower())


class TestPermissionManagerDOM(unittest.TestCase):
    """Tests verifying HTML template DOM integrity for Permission Manager and Action Modal."""

    def setUp(self):
        self.client = app.test_client()
        res = self.client.get("/")
        self.html = res.get_data(as_text=True)

    def test_head_meta_csrf_token_present(self):
        """CSRF meta tag is rendered in <head>."""
        self.assertIn('<meta name="csrf-token"', self.html)

    def test_view_permissions_structure(self):
        """Permission Manager contains effective policy switches and storage controls."""
        self.assertIn('id="view-permissions"', self.html)
        self.assertIn('id="perm-kill-policy-toggle"', self.html)
        self.assertIn('id="perm-quarantine-policy-toggle"', self.html)
        self.assertIn('role="switch"', self.html)
        self.assertIn('id="policy-save-status"', self.html)
        self.assertNotIn('id="perm-arch-kill-badge"', self.html)
        self.assertNotIn('id="perm-arch-quar-badge"', self.html)

    def test_quarantine_storage_and_inventory_elements(self):
        """Quarantine storage metrics and inventory table exist in template."""
        self.assertIn('id="perm-storage-path"', self.html)
        self.assertIn('id="perm-storage-count"', self.html)
        self.assertIn('id="perm-storage-size"', self.html)
        self.assertIn('id="perm-storage-acl"', self.html)
        self.assertIn('id="perm-quarantine-table"', self.html)
        self.assertIn('id="perm-quarantine-table-body"', self.html)
        self.assertIn('id="perm-quarantine-loading"', self.html)
        self.assertIn('id="perm-quarantine-empty"', self.html)

    def test_manual_process_containment_form(self):
        """Manual process containment form has PID, Name, Justification inputs and terminate button."""
        self.assertIn('id="perm-manual-pid-input"', self.html)
        self.assertIn('id="perm-manual-name-input"', self.html)
        self.assertIn('id="perm-manual-just-input"', self.html)
        self.assertIn('id="perm-manual-terminate-btn"', self.html)

    def test_action_confirmation_modal(self):
        """Destructive action confirmation modal exists with mandatory safeguards."""
        self.assertIn('id="action-confirm-modal"', self.html)
        self.assertIn('id="action-confirm-backdrop"', self.html)
        self.assertIn('id="confirm-modal-title"', self.html)
        self.assertIn('id="confirm-target-display"', self.html)
        self.assertIn('id="confirm-reversibility-display"', self.html)
        self.assertIn('id="confirm-effect-display"', self.html)
        self.assertIn('id="confirm-justification-input"', self.html)
        self.assertIn('id="confirm-explicit-checkbox"', self.html)
        self.assertIn('id="confirm-submit-btn"', self.html)
        self.assertIn('id="toast-container"', self.html)


class TestResponsePolicyTogglePersistence(unittest.TestCase):
    """Policy switches persist atomically and update live response behavior."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="hids_policy_toggle_")
        self.config_path = os.path.join(self.temp_dir, "config.ini")
        with open(self.config_path, "w", encoding="utf-8") as config_file:
            config_file.write("[RESPONSE]\nkill_process = false\nquarantine = true\n")
        parser = configparser.ConfigParser()
        parser.read(self.config_path, encoding="utf-8")
        self.ledger = MagicMock()
        self.ledger.is_operational.return_value = True
        self.ledger.append_record.return_value = {"sequence": 7, "record_hash": "test-hash"}
        self.fake_hids = SimpleNamespace(
            config_file=self.config_path,
            config=parser,
            response_policy=SimpleNamespace(allow_kill_process=False, allow_quarantine=True),
            audit_ledger=self.ledger,
            csrf_manager=SimpleNamespace(validate_token=lambda token: token == "valid-test-token"),
            internal_integrity=None,
            log_database=None,
        )
        self.hids_patch = patch.object(hids_module, "hids", self.fake_hids)
        self.acl_patch = patch.object(hids_module, "apply_windows_acl", return_value=True)
        self.hids_patch.start()
        self.acl_patch.start()
        self.addCleanup(self.hids_patch.stop)
        self.addCleanup(self.acl_patch.stop)
        self.addCleanup(shutil.rmtree, self.temp_dir, ignore_errors=True)
        self.client = app.test_client()

    def test_switch_persists_and_updates_runtime_policy(self):
        response = self.client.post(
            "/api/permissions/policy",
            headers={"X-CSRF-Token": "valid-test-token"},
            json={
                "setting": "kill_process",
                "enabled": True,
                "confirmed": True,
                "analyst_id": "test_operator",
                "justification": "Approved test policy change",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.fake_hids.config.getboolean("RESPONSE", "kill_process"))
        self.assertTrue(self.fake_hids.response_policy.allow_kill_process)
        with open(self.config_path, encoding="utf-8") as config_file:
            self.assertIn("kill_process = true", config_file.read())
        self.ledger.append_record.assert_called_once()

    def test_audit_outage_rejects_switch_without_changing_config(self):
        self.ledger.is_operational.return_value = False
        response = self.client.post(
            "/api/permissions/policy",
            headers={"X-CSRF-Token": "valid-test-token"},
            json={
                "setting": "kill_process",
                "enabled": True,
                "confirmed": True,
                "analyst_id": "test_operator",
                "justification": "Approved test policy change",
            },
        )
        self.assertEqual(response.status_code, 503)
        self.assertFalse(self.fake_hids.config.getboolean("RESPONSE", "kill_process"))
        self.assertFalse(self.fake_hids.response_policy.allow_kill_process)

    def test_quarantine_switch_updates_runtime_and_blocks_manual_quarantine(self):
        response = self.client.post(
            "/api/permissions/policy",
            headers={"X-CSRF-Token": "valid-test-token"},
            json={
                "setting": "quarantine",
                "enabled": False,
                "confirmed": True,
                "analyst_id": "test_operator",
                "justification": "Disable quarantine for test",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(self.fake_hids.config.getboolean("RESPONSE", "quarantine"))
        self.assertFalse(self.fake_hids.response_policy.allow_quarantine)

        containment = self.client.post(
            "/api/permissions/quarantine",
            headers={"X-CSRF-Token": "valid-test-token"},
            json={
                "file_path": "C:\\temp\\test-sample.bin",
                "confirmed": True,
                "justification": "Verify policy switch applies",
            },
        )
        self.assertEqual(containment.status_code, 403)
        self.assertIn("Quarantine disabled", containment.get_json()["error"])


class TestWindowsSecuritySettingsAndRiskAlerts(unittest.TestCase):
    """Tests Windows security settings read-only inspection, Open Settings endpoint, and Risk Alert DOM/JS."""

    def setUp(self):
        self.client = app.test_client()
        hids.csrf_manager = CSRFManager()
        self.csrf_token = hids.csrf_manager.get_token()

    def test_windows_settings_inspection_returns_expected_items(self):
        """GET /api/permissions/windows-settings returns 6 core host security checks honestly."""
        res = self.client.get("/api/permissions/windows-settings")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertTrue(data["read_only"])

        ids = {item["id"] for item in data["settings"]}
        expected_ids = {
            "defender_protection",
            "firewall",
            "smartscreen",
            "uac",
            "windows_update",
            "ransomware_protection",
        }
        self.assertEqual(ids, expected_ids)
        for item in data["settings"]:
            self.assertIn("current_state", item)
            self.assertIn("recommended_state", item)
            self.assertIn("why_it_matters", item)
            self.assertIn("settings_path", item)

    def test_windows_settings_reports_managed_and_unknown_honestly(self):
        """Managed Group Policy keys report 'Managed' and missing keys report 'Unknown' rather than guessing."""
        import windows_security_settings as wss

        # Policy present -> Managed
        with patch.object(wss, "_read_reg_value", return_value=("OK", 1)):
            fw = wss._inspect_firewall()
            self.assertEqual(fw["current_state"], "Managed")
            self.assertEqual(fw["state_category"], "managed")

        # Missing/unreadable registry and unavailable service -> Unknown
        with patch.object(wss, "_read_reg_value", return_value=("MISSING", None)), \
             patch.object(wss, "_get_service_status", return_value=None):
            sm = wss._inspect_smartscreen()
            self.assertEqual(sm["current_state"], "Unknown")
            self.assertEqual(sm["state_category"], "unknown")

            wu = wss._inspect_windows_update()
            self.assertEqual(wu["current_state"], "Unknown")

            uac = wss._inspect_uac()
            self.assertEqual(uac["current_state"], "Unknown")

    def test_open_windows_setting_requires_csrf_and_validates_id(self):
        """POST /api/permissions/windows-settings/open enforces CSRF and allowlist."""
        # No CSRF -> 403
        res_no_csrf = self.client.post("/api/permissions/windows-settings/open", json={"setting_id": "firewall"})
        self.assertEqual(res_no_csrf.status_code, 403)

        # Unknown setting_id -> 400
        res_bad = self.client.post(
            "/api/permissions/windows-settings/open",
            headers={"X-CSRF-Token": self.csrf_token},
            json={"setting_id": "calc.exe"},
        )
        self.assertEqual(res_bad.status_code, 400)

        # Valid setting_id with mocked launcher -> 200
        with patch("windows_security_settings.open_windows_security_setting", return_value=(True, "Opened", {"name": "Windows Firewall", "settings_path": "Windows Security", "settings_uri": "windowsdefender://network"})):
            res_ok = self.client.post(
                "/api/permissions/windows-settings/open",
                headers={"X-CSRF-Token": self.csrf_token},
                json={"setting_id": "firewall"},
            )
            self.assertEqual(res_ok.status_code, 200)
            self.assertTrue(res_ok.get_json()["launched"])

    def test_template_and_js_contain_risk_alerts_and_two_permission_areas(self):
        """Verify risk notification region, HIDS vs Windows separation, and non-replay on page load."""
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn('id="risk-notifications-region"', html)
        self.assertIn('id="perm-area-hids-controls"', html)
        self.assertIn('HIDS Response Controls', html)
        self.assertIn('id="perm-area-windows-settings"', html)
        self.assertIn('Windows Security Settings', html)
        self.assertIn('id="winsec-settings-grid"', html)
        self.assertIn('id="perm-refresh-winsec-btn"', html)

        with open(os.path.join("static", "script.js"), "r", encoding="utf-8") as f:
            js = f.read()
        self.assertIn("showRiskNotification", js)
        self.assertIn("dismissRiskNotification", js)
        self.assertIn("processIncomingAlertsForNotifications", js)
        self.assertIn("getAlertActionSummary", js)
        self.assertIn("fetchWindowsSecuritySettings", js)
        self.assertIn("/api/permissions/windows-settings", js)


if __name__ == "__main__":
    unittest.main()

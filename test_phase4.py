"""
Phase 4 Comprehensive Test Suite:
1. Sensor Health & Telemetry Availability (Degraded/failed states, thread death detection, error logging).
2. Response Policy Engine as Sole Authority (Single decision point, threshold enforcement, safe defaults).
3. Critical System Process Termination Safeguards (Whitelist enforcement, hard defense in terminate_process).
4. Correlated Finding & Incident Evidence Preservation (Evidence retention, source attribution, response tracking).
5. Bounded Memory, Queue, and Cache Enforcement (RapidChangeGuard, BurstDetector, AlertDeduplicator, HIDS activities).
6. Fail-Safe Quarantine, Windows ACL Application, and Error Recovery.
"""

import collections
import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import psutil

from finding import Finding, get_normalized_hostname, get_utc_iso_timestamp
from behavior_events import (
    BehaviorEvent,
    ProcessEvent,
    RegistryEvent,
    FileActivityEvent,
    NetworkEvent,
    SensorHealthTracker,
)
from behavior_detectors import (
    ProcessAncestryDetector,
    RansomwareBurstDetector,
    PersistenceDetector,
    NetworkCorrelationDetector,
)
from baseline_manager import BaselineManager
from incident_correlator import (
    CorrelatedIncident,
    IncidentCorrelator,
    ResponsePolicyEngine,
    CRITICAL_SYSTEM_PROCESS_WHITELIST,
)
from resource_guard import RapidChangeGuard
from threat_scoring import AlertDeduplicator
from hids import HIDS


class TestSensorHealthAndAvailability(unittest.TestCase):
    """Verify explicit health tracking, error logging, thread monitoring, and status API visibility."""

    def setUp(self):
        self.tracker = SensorHealthTracker()

    def test_sensor_state_lifecycle(self):
        """Sensors transition through ACTIVE, DEGRADED, FAILED, and STOPPED with reasons."""
        self.tracker.set_sensor_state("processes", "ACTIVE")
        health = self.tracker.get_health_status()
        self.assertEqual(health["sensor_states"]["processes"], "ACTIVE")
        self.assertTrue(health["status"] in ("HEALTHY", "DEGRADED"))

        # Transition to DEGRADED
        self.tracker.set_sensor_state("processes", "DEGRADED", reason="High polling latency (>5s)")
        health = self.tracker.get_health_status()
        self.assertEqual(health["sensor_states"]["processes"], "DEGRADED")
        self.assertEqual(health["status"], "DEGRADED")
        self.assertFalse(health["is_healthy"])

        # Transition to FAILED
        self.tracker.set_sensor_state("filesystem", "FAILED", reason="Watchdog observer crashed")
        health = self.tracker.get_health_status()
        self.assertEqual(health["sensor_states"]["filesystem"], "FAILED")
        self.assertEqual(health["status"], "FAILED")
        self.assertFalse(health["is_healthy"])

    def test_record_sensor_error_and_access_denied(self):
        """Errors and AccessDenied exceptions are recorded without losing telemetry state."""
        self.tracker.record_sensor_error("registry", "Permission denied accessing HKLM", exc_info="WinError 5")
        self.tracker.record_access_denied("process", 4, "System process query denied")
        self.tracker.record_missed_event("ephemeral_process", "PID 9999 exited before inspect")

        health = self.tracker.get_health_status()
        self.assertEqual(len(health["sensor_errors"]), 1)
        self.assertEqual(health["sensor_errors"][0]["sensor"], "registry")
        self.assertEqual(len(health["access_denied_events"]), 1)
        self.assertEqual(health["access_denied_events"][0]["target"], 4)
        self.assertEqual(health["missed_events_counts"]["ephemeral_process"], 1)

    def test_hids_get_status_detects_dead_threads(self):
        """HIDS get_status marks a sensor as FAILED when its worker thread unexpectedly terminates."""
        hids = HIDS()
        hids.monitoring_active = True

        # Simulate a dead ProcessMonitor thread in background_threads
        mock_dead_thread = MagicMock()
        mock_dead_thread.name = "ProcessMonitor"
        mock_dead_thread.is_alive.return_value = False
        hids.background_threads = [mock_dead_thread]

        status = hids.get_status()
        self.assertFalse(status["sensors_healthy"])
        self.assertEqual(status["sensor_health_status"].get("processes"), "FAILED")
        self.assertEqual(status["status"], "FAILED")

    def test_hids_get_status_healthy_when_threads_alive(self):
        """HIDS get_status reports HEALTHY when active threads are running."""
        hids = HIDS()
        hids.monitoring_active = True

        mock_alive_thread1 = MagicMock()
        mock_alive_thread1.name = "ProcessMonitor"
        mock_alive_thread1.is_alive.return_value = True

        mock_alive_thread2 = MagicMock()
        mock_alive_thread2.name = "PeriodicScan"
        mock_alive_thread2.is_alive.return_value = True

        mock_alive_thread3 = MagicMock()
        mock_alive_thread3.name = "RegistryMonitor"
        mock_alive_thread3.is_alive.return_value = True

        mock_observer = MagicMock()
        mock_observer.is_alive.return_value = True

        hids.background_threads = [mock_alive_thread1, mock_alive_thread2, mock_alive_thread3]
        hids.observer = mock_observer

        # Reset any error state
        hids.sensor_health = SensorHealthTracker()
        status = hids.get_status()
        self.assertTrue(status["sensors_healthy"])
        self.assertEqual(status["sensor_health_status"].get("processes"), "ACTIVE")
        self.assertEqual(status["sensor_health_status"].get("filesystem"), "ACTIVE")


class TestResponsePolicySoleAuthority(unittest.TestCase):
    """Verify that ResponsePolicyEngine is the sole authority for process containment and quarantine."""

    def test_policy_defaults_to_safe_alert_only(self):
        """Default policy prevents automated process termination even on Critical findings."""
        policy = ResponsePolicyEngine(allow_kill_process=False)
        finding = Finding(
            source="behavior",
            message="Active Ransomware Executable",
            severity="Critical",
            confidence=0.99,
            pid=5555,
            process_name="evil_ransomware.exe",
        )
        decision, status, details = policy.evaluate_process_response(
            finding, process_name="evil_ransomware.exe", pid=5555
        )
        self.assertEqual(decision, "alert_only")
        self.assertEqual(status, "detected_only")
        self.assertIn("disabled by policy", details["rationale"])

    def test_policy_allows_termination_when_explicitly_configured(self):
        """When allow_kill_process is True, non-whitelisted Critical findings trigger termination."""
        policy = ResponsePolicyEngine(
            allow_kill_process=True,
            kill_threshold_severity="Critical",
            kill_threshold_confidence=0.90,
        )
        finding = Finding(
            source="behavior",
            message="Confirmed Cobalt Strike Beacon",
            severity="Critical",
            confidence=0.95,
            pid=7777,
            process_name="beacon.exe",
        )
        decision, status, details = policy.evaluate_process_response(
            finding, process_name="beacon.exe", pid=7777
        )
        self.assertEqual(decision, "terminate")
        self.assertEqual(status, "terminated")
        self.assertEqual(details["decision"], "terminate")

    def test_policy_rejects_sub_threshold_severity_or_confidence(self):
        """Findings below Critical severity or below 0.90 confidence are not terminated."""
        policy = ResponsePolicyEngine(allow_kill_process=True)

        # High severity (not Critical)
        f_high = Finding(
            source="behavior",
            message="Suspicious LOLBAS command",
            severity="High",
            confidence=0.99,
            pid=1234,
            process_name="certutil.exe",
        )
        dec, stat, _ = policy.evaluate_process_response(f_high, "certutil.exe", 1234)
        self.assertEqual(dec, "alert_only")

        # Critical severity but confidence 0.85 (< 0.90)
        f_low_conf = Finding(
            source="behavior",
            message="Possible malware",
            severity="Critical",
            confidence=0.85,
            pid=1235,
            process_name="unknown.exe",
        )
        dec, stat, _ = policy.evaluate_process_response(f_low_conf, "unknown.exe", 1235)
        self.assertEqual(dec, "alert_only")

    def test_file_quarantine_policy_authority(self):
        """Quarantine policy controls whether High/Critical files are quarantined or alert-only."""
        policy_enabled = ResponsePolicyEngine(allow_quarantine=True)
        policy_disabled = ResponsePolicyEngine(allow_quarantine=False)

        finding = Finding(
            source="file",
            message="YARA match: Ransomware.WannaCry",
            severity="Critical",
            confidence=0.99,
            process_path=r"C:\Temp\bad.exe",
        )

        dec1, stat1, _ = policy_enabled.evaluate_file_response(finding)
        self.assertEqual(dec1, "quarantine")
        self.assertEqual(stat1, "quarantined")

        dec2, stat2, det2 = policy_disabled.evaluate_file_response(finding)
        self.assertEqual(dec2, "alert_only")
        self.assertEqual(stat2, "detected_only")
        self.assertIn("Quarantine disabled", det2["rationale"])


class TestCriticalSystemProcessSafeguards(unittest.TestCase):
    """Verify that critical Windows processes are strictly protected from termination."""

    def test_whitelist_coverage_in_response_policy(self):
        """All critical Windows binaries are blocked from termination by policy."""
        policy = ResponsePolicyEngine(allow_kill_process=True)
        for binary in CRITICAL_SYSTEM_PROCESS_WHITELIST:
            finding = Finding(
                source="behavior",
                message=f"False positive alert on {binary}",
                severity="Critical",
                confidence=1.0,
                pid=999,
                process_name=binary,
            )
            decision, status, details = policy.evaluate_process_response(finding, binary, 999)
            self.assertEqual(decision, "alert_only", f"Failed to protect critical process {binary}")
            self.assertIn("Protected system critical process", details["rationale"])

    @patch("psutil.Process")
    def test_hids_terminate_process_hard_defense(self, mock_psutil_proc):
        """HIDS.terminate_process refuses to kill processes in CRITICAL_SYSTEM_PROCESS_WHITELIST."""
        hids = HIDS()

        # Mock target process as svchost.exe
        mock_proc_instance = MagicMock()
        mock_proc_instance.name.return_value = "svchost.exe"
        mock_psutil_proc.return_value = mock_proc_instance

        result = hids.terminate_process(888)
        self.assertFalse(result)
        # Verify p.terminate() was NEVER called
        mock_proc_instance.terminate.assert_not_called()

        # Mock target process as non-whitelisted malware
        mock_malware_instance = MagicMock()
        mock_malware_instance.name.return_value = "bad_miner.exe"
        mock_psutil_proc.return_value = mock_malware_instance

        result_mal = hids.terminate_process(999)
        self.assertTrue(result_mal)
        mock_malware_instance.terminate.assert_called_once()


class TestCorrelatedIncidentEvidencePreservation(unittest.TestCase):
    """Verify that IncidentCorrelator preserves findings, evidence, response policies, and sources."""

    def test_evidence_and_sources_preservation(self):
        """CorrelatedIncident retains individual finding evidence, response records, and source attribution."""
        correlator = IncidentCorrelator()

        f1 = Finding(
            source="process",
            message="PowerShell executed with hidden window",
            severity="Medium",
            confidence=0.85,
            pid=4000,
            process_name="powershell.exe",
            evidence={"cli_flag": "-w hidden", "parent": "winword.exe"},
        )
        f1.evidence["response_policy"] = {"decision": "alert_only", "rationale": "Severity Medium"}

        f2 = Finding(
            source="network",
            message="Outbound socket to foreign IP",
            severity="High",
            confidence=0.90,
            pid=4000,
            process_name="powershell.exe",
            evidence={"remote_ip": "198.51.100.10", "remote_port": 443},
        )
        f2.evidence["response_policy"] = {"decision": "alert_only", "rationale": "Network only"}

        inc1, _ = correlator.correlate(f1)
        inc2, _ = correlator.correlate(f2)

        self.assertEqual(inc1.incident_id, inc2.incident_id)
        # Check sources preserved
        self.assertIn("process", inc2.sources)
        self.assertIn("network", inc2.sources)
        # Check findings preserved
        self.assertEqual(len(inc2.findings), 2)
        # Check finding evidence preserved
        self.assertEqual(inc2.findings[0].evidence["cli_flag"], "-w hidden")
        self.assertEqual(inc2.findings[1].evidence["remote_ip"], "198.51.100.10")
        # Check response actions preserved
        self.assertEqual(len(inc2.response_actions), 2)

    def test_incident_serialization(self):
        """CorrelatedIncident.to_dict produces clean serializable dictionary with all attributes."""
        correlator = IncidentCorrelator()
        f = Finding(
            source="file",
            message="Malicious executable written",
            severity="High",
            confidence=0.92,
            pid=3333,
            process_name="dropper.exe",
        )
        inc, _ = correlator.correlate(f)
        data = inc.to_dict()

        self.assertIn("incident_id", data)
        self.assertIn("sources", data)
        self.assertIn("findings", data)
        self.assertIn("last_updated_epoch", data)
        self.assertIn("response_actions", data)
        self.assertEqual(data["finding_count"], 1)

    def test_incident_correlator_temporal_and_size_bounding(self):
        """IncidentCorrelator evicts stale incidents and caps active_incidents list at 100."""
        correlator = IncidentCorrelator()

        # Add 110 distinct process incidents
        for i in range(110):
            f = Finding(
                source="behavior",
                message=f"Threat {i}",
                severity="Low",
                confidence=0.5,
                pid=1000 + i,
                process_name=f"proc_{i}.exe",
            )
            correlator.correlate(f)

        # Active incidents must be bounded to <= 100
        self.assertLessEqual(len(correlator.active_incidents), 100)


class TestBoundedMemoryAndResourceGuards(unittest.TestCase):
    """Verify that queues, caches, and tracking structures do not grow unbounded."""

    def test_rapid_change_guard_memory_bounding(self):
        """RapidChangeGuard prunes old scan timestamps when tracking map exceeds 3000 entries."""
        guard = RapidChangeGuard(debounce_seconds=1.0)
        # Inject 3500 stale entries
        stale_time = time.time() - 700.0
        for i in range(3500):
            guard._last_scan_times[f"C:\\Dummy\\file_{i}.txt"] = stale_time

        # Trigger check with a new path
        guard.should_throttle("C:\\Dummy\\new_file.txt")
        # Map should have been pruned to well below 3500
        self.assertLessEqual(len(guard._last_scan_times), 3001)

    def test_ransomware_burst_window_bounding(self):
        """RansomwareBurstDetector activity_window is capped at maxlen=300."""
        detector = RansomwareBurstDetector(window_seconds=10.0, burst_count_threshold=15)
        # Feed 400 events
        for i in range(400):
            ev = FileActivityEvent(rf"C:\Data\file_{i}.dat", action="modified")
            detector.record_activity(ev)

        self.assertLessEqual(len(detector.activity_window), 300)

    def test_alert_deduplicator_bounding(self):
        """AlertDeduplicator prunes stale keys when cache exceeds 2000 entries."""
        dedup = AlertDeduplicator()
        for i in range(2500):
            f = Finding(
                source="file",
                message=f"Threat {i}",
                severity="Low",
                confidence=0.5,
            )
            dedup.process(f, file_hash=f"hash_key_{i}")

        self.assertLessEqual(len(dedup._seen), 2000)

    def test_hids_suspicious_activities_bounded(self):
        """HIDS.suspicious_activities is bounded to max 1000 items."""
        hids = HIDS()
        # Append 1200 findings
        for i in range(1200):
            f = Finding(
                source="test",
                message=f"Test Finding {i}",
                severity="Low",
                confidence=0.5,
            )
            hids.record_finding(f)

        self.assertLessEqual(len(hids.suspicious_activities), 1000)


class TestFailSafeQuarantineAndLedger(unittest.TestCase):
    """Verify that file quarantine and audit ledger handle edge cases safely."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.quarantine_dir = os.path.join(self.temp_dir, "quarantine")
        os.makedirs(self.quarantine_dir, exist_ok=True)
        self.hids = HIDS()
        self.hids.quarantine_dir = self.quarantine_dir
        self.hids.config.set("PATHS", "quarantine_dir", self.quarantine_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_quarantine_existing_file_success(self):
        """Quarantine moves target file into quarantine directory and protects it."""
        test_file = os.path.join(self.temp_dir, "malware_sample.exe")
        with open(test_file, "wb") as f:
            f.write(b"MZ\x90\x00malicious_content")

        dest = self.hids.quarantine_file(test_file)
        self.assertIsNotNone(dest)
        self.assertEqual(os.path.dirname(dest), self.quarantine_dir)
        self.assertEqual(os.path.basename(dest), "malware_sample.exe")
        self.assertFalse(os.path.exists(test_file))
        self.assertTrue(os.path.exists(dest))

    def test_quarantine_nonexistent_file_fails_safely(self):
        """Quarantine of missing file returns None without raising uncaught exception."""
        nonexistent = os.path.join(self.temp_dir, "ghost.exe")
        dest = self.hids.quarantine_file(nonexistent)
        self.assertIsNone(dest)

    def test_quarantine_permission_error_fails_safely(self):
        """Quarantine handles PermissionError safely, logs sensor error, and returns None."""
        test_file = os.path.join(self.temp_dir, "locked.exe")
        with open(test_file, "wb") as f:
            f.write(b"locked_payload")

        with patch("shutil.move", side_effect=PermissionError("File locked by process")):
            dest = self.hids.quarantine_file(test_file)
            self.assertIsNone(dest)
            # Ensure sensor health tracker recorded error
            health = self.hids.sensor_health.get_health_status()
            self.assertTrue(health["recent_errors_count"] > 0 or len(health["sensor_errors"]) > 0)


if __name__ == "__main__":
    unittest.main()

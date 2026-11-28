"""
Phase 5 Comprehensive Test Suite:
1. Windows Lifecycle Telemetry (Sysmon Event 1/5 and Security Event 4688/4689 parsing).
2. Telemetry Correlation & Ephemeral Process Visibility in HIDS.
3. Preflight Operational Verification Engine.
4. Quarantine Management, Analyst Oversight, and Safe Restoration with Ledger Audit.
5. Out-of-Band Remote Audit Forwarding with HMAC-SHA256 Authentication.
6. Socket Query Resilience (GetExtendedTcpTable failure handling).
"""

import collections
import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from finding import Finding, get_utc_iso_timestamp
from behavior_events import ProcessEvent, SensorHealthTracker
from event_telemetry import (
    ProcessLifecycleEvent,
    WindowsLifecycleTelemetryCollector,
)
from preflight import PreflightChecker, run_preflight_checks
from quarantine_manager import QuarantineManager
from audit_forwarder import RemoteAuditForwarder
from hids import HIDS


class TestWindowsLifecycleTelemetry(unittest.TestCase):
    """Verify parsing and standardization of Sysmon and Windows Security process events."""

    def setUp(self):
        self.health = SensorHealthTracker()
        self.collector = WindowsLifecycleTelemetryCollector(enabled=True, health_tracker=self.health)

    def test_sysmon_event1_process_create_parsing(self):
        """Sysmon Event 1 XML parses into standardized ProcessLifecycleEvent with hashes and ancestry."""
        sample_sysmon_xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}" />
                <EventID>1</EventID>
                <Version>5</Version>
                <EventRecordID>987654</EventRecordID>
                <TimeCreated SystemTime="2026-11-27T18:00:00.123456Z" />
            </System>
            <EventData>
                <Data Name="ProcessId">4104</Data>
                <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
                <Data Name="CommandLine">cmd.exe /c whoami</Data>
                <Data Name="ParentProcessId">1024</Data>
                <Data Name="ParentImage">C:\\Program Files\\Microsoft Office\\winword.exe</Data>
                <Data Name="ParentCommandLine">"C:\\Program Files\\Microsoft Office\\winword.exe" document.docm</Data>
                <Data Name="User">CORP\\victim_user</Data>
                <Data Name="Hashes">SHA256=A1B2C3D4E5F678901234567890ABCDEF1234567890ABCDEF1234567890ABCDEF,MD5=11223344556677889900AABBCCDDEEFF</Data>
            </EventData>
        </Event>
        """
        event = self.collector.parse_sysmon_xml(sample_sysmon_xml)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_id, 1)
        self.assertEqual(event.event_source, "Sysmon")
        self.assertEqual(event.action, "process_created")
        self.assertEqual(event.pid, 4104)
        self.assertEqual(event.image_path, "C:\\Windows\\System32\\cmd.exe")
        self.assertEqual(event.command_line, "cmd.exe /c whoami")
        self.assertEqual(event.parent_pid, 1024)
        self.assertEqual(event.parent_image, "C:\\Program Files\\Microsoft Office\\winword.exe")
        self.assertEqual(event.user, "CORP\\victim_user")
        self.assertIn("SHA256", event.hashes)
        self.assertEqual(event.record_id, 987654)

        # Convert to ProcessEvent
        pe = event.to_process_event()
        self.assertEqual(pe.name, "cmd.exe")
        self.assertEqual(pe.parent_name, "winword.exe")
        self.assertEqual(pe.sha256, "A1B2C3D4E5F678901234567890ABCDEF1234567890ABCDEF1234567890ABCDEF")

    def test_sysmon_event5_process_terminate_parsing(self):
        """Sysmon Event 5 XML parses into process_terminated lifecycle event."""
        sample_sysmon_term_xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <EventID>5</EventID>
                <EventRecordID>987655</EventRecordID>
                <TimeCreated SystemTime="2026-11-27T18:00:05.000000Z" />
            </System>
            <EventData>
                <Data Name="ProcessId">4104</Data>
                <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
                <Data Name="User">CORP\\victim_user</Data>
            </EventData>
        </Event>
        """
        event = self.collector.parse_sysmon_xml(sample_sysmon_term_xml)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_id, 5)
        self.assertEqual(event.action, "process_terminated")
        self.assertEqual(event.pid, 4104)

    def test_security_event4688_process_create_parsing(self):
        """Security Event 4688 parses hex/dec PIDs, creator processes, and command lines."""
        sample_sec_xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <EventID>4688</EventID>
                <EventRecordID>554433</EventRecordID>
                <TimeCreated SystemTime="2026-11-27T18:01:00.000000Z" />
            </System>
            <EventData>
                <Data Name="NewProcessId">0x1f40</Data>
                <Data Name="NewProcessName">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
                <Data Name="CommandLine">powershell.exe -ep bypass</Data>
                <Data Name="ProcessId">0x0400</Data>
                <Data Name="ParentProcessName">C:\\Windows\\explorer.exe</Data>
                <Data Name="SubjectUserName">AdminUser</Data>
            </EventData>
        </Event>
        """
        event = self.collector.parse_security_xml(sample_sec_xml)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_id, 4688)
        self.assertEqual(event.event_source, "Security")
        self.assertEqual(event.pid, 8000)  # 0x1f40 == 8000
        self.assertEqual(event.parent_pid, 1024)  # 0x0400 == 1024
        self.assertEqual(event.command_line, "powershell.exe -ep bypass")

    def test_malformed_xml_handling(self):
        """Malformed XML or unrelated event IDs return None and increment error count safely."""
        self.assertIsNone(self.collector.parse_sysmon_xml("<NotValidXml>"))
        self.assertGreater(self.collector.error_count, 0)
        self.assertIsNone(self.collector.parse_sysmon_xml("<Event><System><EventID>999</EventID></System></Event>"))

    def test_hids_process_lifecycle_event_correlation(self):
        """HIDS.process_lifecycle_event correlates Sysmon process creation and detects suspicious sequences."""
        hids = HIDS()
        # Create an event representing Office launching PowerShell
        ev = ProcessLifecycleEvent(
            event_id=1,
            event_source="Sysmon",
            channel="Microsoft-Windows-Sysmon/Operational",
            action="process_created",
            pid=9911,
            image_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            command_line="powershell.exe -w hidden -enc JABzAD0...",
            parent_pid=8800,
            parent_image=r"C:\Program Files\Microsoft Office\winword.exe",
            hashes={"SHA256": "feedbeef" * 8},
        )
        findings = hids.process_lifecycle_event(ev)
        self.assertTrue(len(findings) > 0)
        top = findings[0]
        self.assertIn("lifecycle_telemetry", top.evidence)
        self.assertEqual(top.evidence["lifecycle_telemetry"]["event_id"], 1)
        self.assertEqual(top.evidence["lifecycle_telemetry"]["source"], "Sysmon")


class TestPreflightVerification(unittest.TestCase):
    """Verify deployment preflight check execution and detection of configuration risks."""

    def test_preflight_checks_run_cleanly(self):
        """PreflightChecker runs all 9 categories and produces structured report."""
        checker = PreflightChecker()
        report = checker.run_all_checks()
        self.assertIn("passed", report)
        self.assertIn("checks", report)
        self.assertGreater(report["total_checks"], 10)
        self.assertEqual(report["error_count"], 0)
        self.assertIn("deployment_ready", report)
        if report["warning_count"]:
            self.assertFalse(report["deployment_ready"])

    def test_preflight_detects_unsafe_kill_process_warning(self):
        """When kill_process is enabled, preflight surfaces a containment safety warning."""
        hids = HIDS()
        hids.response_policy.allow_kill_process = True
        checker = PreflightChecker(hids_instance=hids)
        report = checker.run_all_checks()
        warn_entry = next((c for c in report["checks"] if c["name"] == "Response Policy Termination Default"), None)
        self.assertIsNotNone(warn_entry)
        self.assertTrue(warn_entry["is_warning"])


class TestQuarantineManager(unittest.TestCase):
    """Verify quarantine inventory, analyst oversight, and safe restoration with immutable auditing."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.quarantine_dir = os.path.join(self.temp_dir, "q_store")
        self.restore_dir = os.path.join(self.temp_dir, "restored")
        os.makedirs(self.quarantine_dir, exist_ok=True)
        os.makedirs(self.restore_dir, exist_ok=True)
        self.qm = QuarantineManager(quarantine_dir=self.quarantine_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_inventory_and_file_details(self):
        """QuarantineManager inventories files and calculates SHA-256 identities."""
        sample_path = os.path.join(self.quarantine_dir, "malware_sample.exe")
        with open(sample_path, "wb") as f:
            f.write(b"MZ\x90\x00fake_pe_binary_content")

        items = self.qm.list_quarantined_files()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["filename"], "malware_sample.exe")
        self.assertIn("sha256", items[0])

        details = self.qm.get_file_details("malware_sample.exe")
        self.assertIsNotNone(details)
        self.assertEqual(details["file_type"], "Windows PE Executable")

    def test_safe_restoration_with_mandatory_justification(self):
        """Restoring a file requires analyst ID and justification, and appends to ledger."""
        sample_path = os.path.join(self.quarantine_dir, "tool.exe")
        with open(sample_path, "wb") as f:
            f.write(b"tool_binary_data")

        # Refusal without justification
        ok_fail, _ = self.qm.restore_file("tool.exe", os.path.join(self.restore_dir, "tool.exe"), "", "")
        self.assertFalse(ok_fail)

        # Successful restore
        dest_target = os.path.join(self.restore_dir, "tool.exe")
        ok_succ, msg = self.qm.restore_file(
            "tool.exe", dest_target, "analyst_sec_01", "False positive on approved admin tool"
        )
        self.assertTrue(ok_succ)
        self.assertTrue(os.path.exists(dest_target))
        self.assertFalse(os.path.exists(sample_path))


class TestRemoteAuditForwarding(unittest.TestCase):
    """Verify out-of-band audit record forwarding with HMAC-SHA256 signatures and spooling."""

    def test_forwarder_hmac_signing(self):
        """Payloads are canonically signed with HMAC-SHA256."""
        forwarder = RemoteAuditForwarder(enabled=True, shared_secret=b"SECRET_KEY_123")
        sig = forwarder.sign_payload('{"sequence": 1}')
        self.assertEqual(len(sig), 64)  # 256-bit hex string

    def test_forwarder_spooling_and_flushing(self):
        """When destination is unreachable, records are spooled and flushed on reconnect."""
        forwarder = RemoteAuditForwarder(
            enabled=True,
            destination_url="http://unreachable.invalid.local/events",
            max_buffer_size=10,
        )
        # Attempt forwarding (will fail and spool)
        ok = forwarder.forward_record("finding", 1, "a" * 64, {"test": "data"})
        self.assertFalse(ok)
        self.assertEqual(len(forwarder.spool_buffer), 1)
        self.assertEqual(forwarder.get_status()["status"], "DEGRADED")

        # Re-route with successful sender_fn
        delivered_records = []
        forwarder.sender_fn = lambda raw, headers: delivered_records.append(raw) or True
        flushed = forwarder.flush_spool()
        self.assertEqual(flushed, 1)
        self.assertEqual(len(forwarder.spool_buffer), 0)
        self.assertEqual(forwarder.get_status()["status"], "ACTIVE")


class TestSocketQueryResilienceRegression(unittest.TestCase):
    """Verify that socket query exceptions (GetExtendedTcpTable) leave process events intact."""

    def test_process_event_survives_getextendedtcptable_failure(self):
        """RuntimeError during socket query preserves process details with UNAVAILABLE tag."""
        health = SensorHealthTracker()
        with patch("psutil.Process.net_connections", side_effect=RuntimeError("GetExtendedTcpTable failed")):
            pe = ProcessEvent.from_pid(os.getpid(), sensor_health=health)
            self.assertIsNotNone(pe)
            self.assertEqual(pe.pid, os.getpid())
            self.assertEqual(pe.active_connections, [])
            self.assertTrue(pe.data_availability["connections"].startswith("UNAVAILABLE"))
            self.assertEqual(health.missed_events_counts.get("socket_inspection_failed", 0), 1)


if __name__ == "__main__":
    unittest.main()

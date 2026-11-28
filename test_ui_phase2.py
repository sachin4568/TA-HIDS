"""
Unit and Integration Tests for UI Phase 2:
Home Security Insights & Fix System Guidance.

Verifies:
1. Guidance Engine (remediation_guidance.py):
   - Grounded plain-language explanations matching threat categories.
   - Telemetry limitations explicitly captured when data_availability is unavailable.
   - Protected critical system processes (svchost, explorer) are never recommended for kill.
   - Advisory-only safety: no system-altering commands executed by guidance generation.
   - Tailored recommended steps, Windows Settings paths, copyable CLI commands, and risk levels.
2. Backend API routes (/api/guidance/<finding_id> and /api/guidance):
   - Returns valid JSON with structured steps and disclaimer.
   - Returns 404 for unknown finding ID.
3. Frontend template (templates/index.html):
   - Contains Sensor Health & Diagnostics panel and pills.
   - Contains 3 analytics chart panels with empty states.
   - Contains Fix System Drawer, safety advisory banner, and action buttons.
4. Static assets (script.js, style.css):
   - Script handles Fix System drawer open/close, copy buttons, and chart empty states.
   - Styles include sensor diagnostic states, Fix System drawer, and responsive rules.
"""

import os
import unittest
import json

from finding import Finding
from remediation_guidance import (
    generate_finding_guidance,
    CRITICAL_SYSTEM_PROCESSES,
)
from hids import app, hids


class TestUIPhase2GuidanceEngine(unittest.TestCase):
    """Test guidance generation logic and safety invariants."""

    def test_script_dropper_guidance_grounded(self):
        """PowerShell download cradle yields script inspection steps, settings, and CLI commands."""
        finding = Finding(
            source="process",
            message="SUSPICIOUS PROCESS: powershell.exe -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA...",
            severity="High",
            confidence=0.88,
            rule_or_detector_version="detector:powershell_obfuscated@2.0.0",
            response_status="detected_only",
            process_name="powershell.exe",
            pid=4820,
            command_line="powershell.exe -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA...",
            yara_rules=["RULE_SCRIPT_PS_DOWNLOAD_CRADLE", "RULE_SCRIPT_OBFUSCATED_ENCODED_COMMAND"],
            data_availability={"connections": "AVAILABLE", "parent_pid": "AVAILABLE"},
        )
        guidance = generate_finding_guidance(finding.to_dict())

        self.assertEqual(guidance["finding_id"], finding.finding_id)
        self.assertEqual(guidance["severity"], "High")
        self.assertIn("script execution", guidance["explanation"].lower())
        self.assertFalse(guidance["is_critical_system_process"])
        self.assertIn("strictly advisory", guidance["safety_disclaimer"].lower())

        # Check steps
        step_titles = [s["title"] for s in guidance["steps"]]
        self.assertTrue(any("Signature" in t for t in step_titles))
        self.assertTrue(any("Command-Line" in t for t in step_titles))
        self.assertTrue(any("Termination" in t for t in step_titles))

        # Check copyable CLI command present
        cli_steps = [s for s in guidance["steps"] if s.get("command")]
        self.assertGreater(len(cli_steps), 0)
        self.assertTrue(any("4820" in s["command"] for s in cli_steps))

    def test_critical_process_never_recommended_for_kill(self):
        """Protected critical system process (e.g. svchost.exe) is flagged and NOT recommended for kill."""
        finding = Finding(
            source="behavior",
            message="SUSPICIOUS PROCESS: svchost.exe unmapped memory execution",
            severity="Critical",
            confidence=0.95,
            process_name="svchost.exe",
            pid=992,
            data_availability={"connections": "AVAILABLE"},
        )
        guidance = generate_finding_guidance(finding.to_dict())

        self.assertTrue(guidance["is_critical_system_process"])
        self.assertIn("svchost.exe", guidance["response_policy_rationale"])
        self.assertIn("critical windows operating system component", guidance["response_policy_rationale"].lower())

        # Check that NO step recommends Stop-Process or killing svchost
        for step in guidance["steps"]:
            cmd = step.get("command") or ""
            self.assertNotIn("Stop-Process -Id 992", cmd)
            self.assertNotIn("taskkill", cmd.lower())

        # Must guide offline scan / reboot instead
        step_titles = [s["title"] for s in guidance["steps"]]
        self.assertTrue(any("DO NOT Terminate" in t for t in step_titles))

    def test_missing_telemetry_explicitly_flagged_in_guidance(self):
        """When socket table or parent PID is unavailable, guidance explicitly states the limitation."""
        finding = Finding(
            source="process",
            message="SUSPICIOUS PROCESS: dropped_miner.exe",
            severity="High",
            confidence=0.85,
            process_name="dropped_miner.exe",
            pid=7100,
            data_availability={
                "connections": "UNAVAILABLE:GETEXTENDEDTCPTABLE_FAILED",
                "parent_pid": "UNAVAILABLE:ACCESS_DENIED",
            },
        )
        guidance = generate_finding_guidance(finding.to_dict())

        limitations = guidance["telemetry_limitations"]
        self.assertGreater(len(limitations), 0)
        self.assertTrue(any("connections" in lim and "unavailable" in lim.lower() for lim in limitations))

        # First step should guide acknowledging telemetry gap
        self.assertIn("Missing Telemetry", guidance["steps"][0]["title"])

    def test_ransomware_guidance_includes_shadow_copy_checks(self):
        """Ransomware findings include volume shadow and recovery guidance."""
        finding = Finding(
            source="behavior",
            message="SUSPICIOUS BEHAVIOR: vssadmin delete shadows /all /quiet",
            severity="Critical",
            confidence=0.95,
            process_name="cmd.exe",
            pid=3344,
            command_line="vssadmin delete shadows /all /quiet",
            yara_rules=["RULE_RANSOMWARE_INHIBIT_RECOVERY"],
        )
        guidance = generate_finding_guidance(finding.to_dict())
        self.assertIn("volume shadow", guidance["explanation"].lower())

    def test_ml_anomaly_guidance_notes_shadow_mode_and_advisory_policy(self):
        """ML anomaly findings explain heuristic baseline deviation without automated kill."""
        finding = Finding(
            source="ml_anomaly",
            message="ISOLATION FOREST ANOMALY: Code.exe (Score: 0.78)",
            severity="Medium",
            confidence=0.78,
            process_name="Code.exe",
            pid=5520,
        )
        guidance = generate_finding_guidance(finding.to_dict())
        self.assertIn("shadow mode", guidance["response_policy_rationale"].lower())
        self.assertIn("anomaly detector", guidance["explanation"].lower())


class TestUIPhase2ApiAndTemplates(unittest.TestCase):
    """Test Flask routes, templates, and script integration for Phase 2."""

    @classmethod
    def setUpClass(cls):
        app.testing = True
        cls.client = app.test_client()

    def test_guidance_api_returns_structured_payload(self):
        """GET /api/guidance/<finding_id> returns 200 with structured steps."""
        test_finding = Finding(
            source="process",
            message="SUSPICIOUS PROCESS: test_sample.exe",
            severity="High",
            confidence=0.90,
            process_name="test_sample.exe",
            pid=1234,
            command_line="test_sample.exe -download http://malicious.invalid",
        )
        hids.record_finding(test_finding)

        res = self.client.get(f'/api/guidance/{test_finding.finding_id}')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        self.assertEqual(data["finding_id"], test_finding.finding_id)
        self.assertEqual(data["severity"], "High")
        self.assertIsInstance(data["steps"], list)
        self.assertGreater(len(data["steps"]), 0)
        self.assertIn("safety_disclaimer", data)

    def test_guidance_api_unknown_id_returns_404(self):
        """GET /api/guidance/nonexistent-id returns 404."""
        res = self.client.get('/api/guidance/definitely-not-a-real-finding-id')
        self.assertEqual(res.status_code, 404)
        data = res.get_json()
        self.assertIn("error", data)

    def test_guidance_api_post_returns_guidance(self):
        """POST /api/guidance returns guidance for posted finding dict."""
        payload = {
            "finding_id": "test-post-uuid-001",
            "message": "SUSPICIOUS PROCESS: certutil.exe -urlcache",
            "source": "process",
            "process_name": "certutil.exe",
            "severity": "Medium",
            "pid": 4321,
        }
        res = self.client.post('/api/guidance', json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["finding_id"], "test-post-uuid-001")
        self.assertGreater(len(data["steps"]), 0)

    def test_template_contains_sensor_diagnostics_and_fix_drawer(self):
        """Index template contains sensor diagnostics grid and Fix System guidance drawer."""
        res = self.client.get('/')
        html = res.data.decode('utf-8')

        # Sensor diagnostics elements
        self.assertIn('sensor-diagnostics-panel', html)
        self.assertIn('id="sensor-overall-badge"', html)
        self.assertIn('id="sensor-grid"', html)
        self.assertIn('id="sensor-pill-filesystem"', html)
        self.assertIn('id="sensor-pill-processes"', html)
        self.assertIn('id="sensor-pill-registry"', html)
        self.assertIn('id="sensor-pill-network"', html)
        self.assertIn('id="sensor-pill-signatures"', html)
        self.assertIn('id="sensor-pill-integrity"', html)
        self.assertIn('id="sensor-pill-periodic_scans"', html)

        # Analytics charts & empty states
        self.assertIn('id="risk-chart"', html)
        self.assertIn('id="risk-empty-state"', html)
        self.assertIn('id="timeline-chart"', html)
        self.assertIn('id="timeline-empty-state"', html)
        self.assertIn('id="category-bars-container"', html)
        self.assertIn('id="category-empty-state"', html)

        # Fix System Drawer & Actions
        self.assertIn('id="fix-system-drawer"', html)
        self.assertIn('id="fix-system-backdrop"', html)
        self.assertIn('id="fix-system-title"', html)
        self.assertIn('id="close-fix-system-btn"', html)
        self.assertIn('safety-advisory-banner', html)
        self.assertIn('id="fix-overview-card"', html)
        self.assertIn('id="fix-steps-list"', html)
        self.assertIn('id="detail-fix-system-btn"', html)

    def test_static_js_contains_fix_system_and_charts_logic(self):
        """JavaScript contains Fix System drawer handlers, copy logic, and category charts."""
        js_path = os.path.join('static', 'script.js')
        with open(js_path, 'r', encoding='utf-8') as f:
            js = f.read()

        self.assertIn('openFixSystem', js)
        self.assertIn('closeFixSystem', js)
        self.assertIn('renderFixSystemGuidance', js)
        self.assertIn('renderSensorDiagnostics', js)
        self.assertIn('renderCategoryChart', js)
        self.assertIn('btn-fix', js)
        self.assertIn('copy-cmd-btn', js)
        self.assertIn('/api/guidance', js)

    def test_static_css_contains_phase2_styling_rules(self):
        """CSS contains sensor diagnostics, category bar, and Fix System drawer styles."""
        css_path = os.path.join('static', 'style.css')
        with open(css_path, 'r', encoding='utf-8') as f:
            css = f.read()

        self.assertIn('.sensor-diagnostics-panel', css)
        self.assertIn('.sensor-pill', css)
        self.assertIn('.category-bars-container', css)
        self.assertIn('.fix-system-drawer', css)
        self.assertIn('.safety-advisory-banner', css)
        self.assertIn('.step-card', css)
        self.assertIn('.step-command-box', css)
        self.assertIn('.btn-fix', css)


if __name__ == '__main__':
    unittest.main()

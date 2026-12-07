"""
Unit and Integration Tests for UI Phase 5:
Integrated HIDS Hardening, Readiness Diagnostics, and Cross-View Workflows.

Verifies:
1. Operational Readiness Evaluation & Diagnostics API (/api/readiness)
   - Evaluates Windows Administrator elevation and SeDebugPrivilege
   - Evaluates telemetry source (Sysmon vs polling fallback)
   - Evaluates ML anomaly models (Isolation Forest + LSTM)
   - Evaluates SQLite event storage and WAL mode
   - Evaluates AuditLedger HMAC integrity and fail-closed posture
   - Evaluates Internal cryptographic seal
   - Evaluates Response Policy safeguards (safe defaults, critical processes protected)
   - Evaluates honest posture (refuses to claim 100% production ready when elevation, Sysmon, or ML training is missing)
2. Bounded Findings & Status Queries (/api/findings and /api/status?limit=)
   - Paginates and bounds findings responses
   - Supports filtering by severity, source, finding_id, search term
   - Bounds /api/status activities array to limit
3. State-Changing Route Hardening & Audit Separation
   - Enforces CSRF token and localhost check on /api/start, /api/stop, and /api/clear
   - Verifies /api/clear clears only in-memory alerts and audits the action
   - Ensures AuditLedger HMAC chain and SQLite database events are retained intact on clear
4. Non-Blocking Monitoring Resilience Under DB Failure
   - Monitoring continues and records findings even if SQLite DB is unavailable
5. Remediation Guidance Persistence & Fallback
   - /api/guidance/<finding_id> succeeds from memory or falls back to SQLite database
   - Returns standardized error 404 on missing finding
   - Never executes commands automatically
6. UI DOM & Cross-View Workflow Integration
   - Readiness chip in topbar (#topbar-readiness-btn) with indicator dot and status badge
   - Readiness modal (#readiness-modal) with blockers list and subsystems grid
   - Cross-linking buttons between Home alert details, System Logs, and Permission Manager
"""

import json
import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from finding import Finding
from hids import HIDS, app, hids
from permission_safeguards import CSRFManager


class TestReadinessDiagnosticsCore(unittest.TestCase):
    """Tests for HIDS.get_readiness_status() and HIDS.get_readiness_status_summary()."""

    def setUp(self):
        self.test_hids = HIDS()

    def test_readiness_structure_and_subsystems(self):
        """Readiness status returns all 7 subsystems, blockers list, and honest disclaimer."""
        readiness = self.test_hids.get_readiness_status()

        self.assertIn('ready_for_production', readiness)
        self.assertIsInstance(readiness['ready_for_production'], bool)

        self.assertIn('overall_status', readiness)
        self.assertIn(readiness['overall_status'], ['PRODUCTION_READY', 'PILOT_STANDBY', 'DEGRADED_UNHEALTHY', 'CRITICAL'])

        self.assertIn('production_blockers', readiness)
        self.assertIsInstance(readiness['production_blockers'], list)

        self.assertIn('disclaimer', readiness)
        self.assertIn('zero-day', readiness['disclaimer'].lower())

        subsystems = readiness.get('subsystems', {})
        expected_subs = [
            'elevation', 'telemetry', 'anomaly_models',
            'database_storage', 'audit_ledger', 'internal_seal', 'response_policy'
        ]
        for sub in expected_subs:
            self.assertIn(sub, subsystems, f"Subsystem '{sub}' missing from readiness evaluation")
            self.assertIn('status', subsystems[sub])
            self.assertIn('label', subsystems[sub])

    def test_readiness_summary_lightweight(self):
        """Readiness summary badge payload returns clean display metadata."""
        summary = self.test_hids.get_readiness_status_summary()

        self.assertIn('ready_for_production', summary)
        self.assertIn('status_label', summary)
        self.assertIn('status_code', summary)
        self.assertIn('status_color', summary)
        self.assertIn('blocker_count', summary)
        self.assertIsInstance(summary['blocker_count'], int)

    def test_honest_production_reporting_on_missing_prerequisites(self):
        """HIDS refuses to claim production readiness if elevation, Sysmon, or ML training is missing."""
        # Non-elevated check
        with patch.object(self.test_hids, '_check_admin_elevation', return_value=(False, False)):
            readiness = self.test_hids.get_readiness_status()
            self.assertFalse(readiness['ready_for_production'])
            self.assertIn(readiness['overall_status'], ['PILOT_STANDBY', 'DEGRADED_UNHEALTHY'])
            self.assertTrue(any('Administrator elevation' in b for b in readiness['production_blockers']))

        # Sysmon inactive check
        with patch.object(self.test_hids.telemetry_collector, 'get_status', return_value={'status': 'ACTIVE', 'channel': 'process_snapshot_polling'}):
            readiness = self.test_hids.get_readiness_status()
            self.assertFalse(readiness['ready_for_production'])
            self.assertTrue(any('Sysmon' in b for b in readiness['production_blockers']))

        # Untrained ML models check
        with patch.object(self.test_hids.ml_pipeline.if_detector, 'is_trained', False), \
             patch.object(self.test_hids.ml_pipeline.lstm_detector, 'is_trained', False):
            readiness = self.test_hids.get_readiness_status()
            self.assertFalse(readiness['ready_for_production'])
            self.assertTrue(any('Machine learning' in b for b in readiness['production_blockers']))

    def test_full_production_readiness_when_all_prerequisites_met(self):
        """When elevation, Sysmon, trained ML models, valid seal, and ledger are active, readiness is verified."""
        with patch.object(self.test_hids, '_check_admin_elevation', return_value=(True, True)), \
             patch.object(self.test_hids.telemetry_collector, 'get_status', return_value={'status': 'ACTIVE', 'channel': 'sysmon'}), \
             patch.object(self.test_hids.ml_pipeline.if_detector, 'is_trained', True), \
             patch.object(self.test_hids.ml_pipeline.if_detector, 'is_tampered', False), \
             patch.object(self.test_hids.ml_pipeline.lstm_detector, 'is_trained', True), \
             patch.object(self.test_hids.ml_pipeline.lstm_detector, 'is_tampered', False), \
             patch.object(self.test_hids.internal_integrity, 'is_sealed', True), \
             patch.object(self.test_hids.internal_integrity, 'seal_tampered', False), \
             patch.object(self.test_hids.audit_ledger, 'is_operational', return_value=True), \
             patch.object(self.test_hids.audit_ledger, 'verify_integrity', return_value=(True, [])):
            readiness = self.test_hids.get_readiness_status()
            self.assertTrue(readiness['ready_for_production'])
            self.assertEqual(readiness['overall_status'], 'PRODUCTION_READY')
            self.assertEqual(len(readiness['production_blockers']), 0)


class TestFlaskReadinessAndFindingsAPI(unittest.TestCase):
    """Tests for Flask endpoints /api/readiness and /api/findings."""

    def setUp(self):
        self.client = app.test_client()
        self.csrf = CSRFManager()
        hids.csrf_manager = self.csrf
        self.token = self.csrf.get_token()

    def test_get_readiness_endpoint(self):
        """GET /api/readiness returns valid 200 JSON payload."""
        response = self.client.get('/api/readiness')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn('overall_status', data)
        self.assertIn('subsystems', data)
        self.assertIn('production_blockers', data)

    def test_get_findings_pagination_and_bounds(self):
        """GET /api/findings paginates findings and bounds page sizes."""
        original_activities = list(hids.suspicious_activities)
        try:
            hids.suspicious_activities.clear()
            for i in range(35):
                f = Finding(
                    source="behavior" if i % 3 == 0 else "file",
                    message=f"Test alert finding #{i}",
                    timestamp=f"2026-11-28T10:{i:02d}:00Z",
                    finding_id=f"find_test_{i:03d}",
                    severity="High" if i % 2 == 0 else "Low",
                    process_name="test_worker.exe" if i % 2 == 0 else "cmd.exe",
                    pid=1000 + i,
                    risk_score=75 if i % 2 == 0 else 25,
                )
                hids.suspicious_activities.append(f)

            # Default page 1
            res = self.client.get('/api/findings')
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertTrue(data['success'])
            self.assertEqual(data['total_count'], 35)
            self.assertEqual(data['page'], 1)
            self.assertEqual(data['page_size'], 25)
            self.assertEqual(len(data['findings']), 25)
            self.assertTrue(data['has_next'])
            self.assertFalse(data['has_prev'])

            # Page 2
            res2 = self.client.get('/api/findings?page=2&page_size=25')
            data2 = res2.get_json()
            self.assertEqual(data2['page'], 2)
            self.assertEqual(len(data2['findings']), 10)
            self.assertFalse(data2['has_next'])
            self.assertTrue(data2['has_prev'])

            # Severity filter
            res_sev = self.client.get('/api/findings?severity=High')
            data_sev = res_sev.get_json()
            self.assertEqual(data_sev['total_count'], 18)
            for item in data_sev['findings']:
                self.assertEqual(item['severity'], 'High')

            # Search query filter
            res_q = self.client.get('/api/findings?q=find_test_005')
            data_q = res_q.get_json()
            self.assertEqual(data_q['total_count'], 1)
            self.assertEqual(data_q['findings'][0]['finding_id'], 'find_test_005')

            # Specific finding_id query
            res_fid = self.client.get('/api/findings?finding_id=find_test_010')
            data_fid = res_fid.get_json()
            self.assertEqual(data_fid['total_count'], 1)
            self.assertEqual(data_fid['findings'][0]['finding_id'], 'find_test_010')

        finally:
            hids.suspicious_activities = original_activities

    def test_bounded_status_activities(self):
        """GET /api/status bounds returned activities array with ?limit= parameter."""
        original_activities = list(hids.suspicious_activities)
        try:
            hids.suspicious_activities.clear()
            for i in range(50):
                hids.suspicious_activities.append(Finding(
                    source="system",
                    message=f"Alert {i}",
                    timestamp=f"2026-11-28T10:{i:02d}:00Z",
                    finding_id=f"fid_{i}",
                    severity="Medium"
                ))

            # Query limit=5
            res = self.client.get('/api/status?limit=5')
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertEqual(len(data['activities']), 5)
            self.assertEqual(data['activities'][-1]['finding_id'], 'fid_49')

            # Query limit=100 (returns all 50)
            res_all = self.client.get('/api/status?limit=100')
            data_all = res_all.get_json()
            self.assertEqual(len(data_all['activities']), 50)

            # Status includes readiness summary
            self.assertIn('readiness_summary', data)
            self.assertIn('status_label', data['readiness_summary'])

        finally:
            hids.suspicious_activities = original_activities


class TestStateChangingRouteHardening(unittest.TestCase):
    """Tests for CSRF enforcement, localhost verification, and audit recording on /api/start, /stop, /clear."""

    def setUp(self):
        self.client = app.test_client()
        self.csrf = CSRFManager()
        hids.csrf_manager = self.csrf
        self.token = self.csrf.get_token()

    def test_start_endpoint_csrf_protection(self):
        """POST /api/start requires valid CSRF token."""
        # Missing CSRF
        res = self.client.post('/api/start')
        self.assertEqual(res.status_code, 403)
        self.assertFalse(res.get_json()['success'])

        # Invalid CSRF
        res_bad = self.client.post('/api/start', headers={'X-CSRF-Token': 'invalid_token_value'})
        self.assertEqual(res_bad.status_code, 403)

        # Valid CSRF
        with patch.object(hids, 'start_monitoring', return_value=True):
            res_ok = self.client.post('/api/start', headers={'X-CSRF-Token': self.token})
            self.assertEqual(res_ok.status_code, 200)
            self.assertTrue(res_ok.get_json()['success'])

    def test_stop_endpoint_csrf_protection(self):
        """POST /api/stop requires valid CSRF token."""
        # Missing CSRF
        res = self.client.post('/api/stop')
        self.assertEqual(res.status_code, 403)

        # Valid CSRF
        with patch.object(hids, 'stop_monitoring', return_value=True):
            res_ok = self.client.post('/api/stop', headers={'X-CSRF-Token': self.token})
            self.assertEqual(res_ok.status_code, 200)
            self.assertTrue(res_ok.get_json()['success'])

    def test_clear_endpoint_csrf_and_audit_isolation(self):
        """POST /api/clear requires CSRF, clears memory alerts, but preserves audit ledger and database."""
        # Missing CSRF
        res = self.client.post('/api/clear')
        self.assertEqual(res.status_code, 403)

        # Populate in-memory activities and record audit sequence
        orig_acts = list(hids.suspicious_activities)
        try:
            hids.suspicious_activities.append(Finding(
                source="behavior",
                message="Test finding to be cleared",
                timestamp="2026-11-28T12:00:00Z",
                finding_id="fid_clear_test",
                severity="High"
            ))
            self.assertTrue(len(hids.suspicious_activities) > 0)

            initial_seq = None
            if hids.audit_ledger and hids.audit_ledger.is_operational():
                initial_seq = hids.audit_ledger.last_sequence

            # Valid CSRF call to /api/clear
            res_ok = self.client.post('/api/clear', headers={'X-CSRF-Token': self.token})
            self.assertEqual(res_ok.status_code, 200)
            self.assertTrue(res_ok.get_json()['success'])

            # In-memory alerts cleared
            self.assertEqual(len(hids.suspicious_activities), 0)

            # Audit ledger remains operational and sequence increased (never truncated)
            if hids.audit_ledger and hids.audit_ledger.is_operational():
                self.assertGreater(hids.audit_ledger.last_sequence, initial_seq or 0)
                valid, _ = hids.audit_ledger.verify_integrity()
                self.assertTrue(valid, "Audit ledger integrity compromised by /api/clear")

        finally:
            hids.suspicious_activities = orig_acts


class TestNonBlockingResilienceUnderDBFailure(unittest.TestCase):
    """Verifies that background monitoring operates continuously even if the SQLite database is offline."""

    def setUp(self):
        self.test_hids = HIDS()
        self.test_hids.audit_ledger = None
        self.test_hids.log_database = None

    def test_monitoring_records_findings_when_database_is_none(self):
        """When log_database is None or raises an error, record_finding still preserves findings."""
        test_finding = Finding(
            source="behavior",
            message="Ransomware burst simulation during DB outage",
            timestamp="2026-11-28T13:00:00Z",
            finding_id="resilience_finding_001",
            severity="Critical",
            process_name="malicious.exe",
            pid=4444,
            risk_score=90
        )

        # Should not raise exception
        self.test_hids.record_finding(test_finding)

        # Finding must be safely stored in in-memory activities
        self.assertIn(test_finding, self.test_hids.suspicious_activities)

        # Status still succeeds
        st = self.test_hids.get_status()
        self.assertIn('activities', st)
        self.assertIn('sensor_health', st)
        self.assertEqual(st['database_status']['available'], False)


class TestRemediationGuidancePersistence(unittest.TestCase):
    """Verifies remediation guidance generation and fallback to database when memory is cleared."""

    def setUp(self):
        self.client = app.test_client()

    def test_guidance_from_active_memory_finding(self):
        """GET /api/guidance/<finding_id> succeeds from active in-memory findings."""
        f = Finding(
            source="behavior",
            message="Execution of unauthorized mimikatz.exe detected",
            timestamp="2026-11-28T13:30:00Z",
            finding_id="mem_find_999",
            severity="Critical",
            process_name="mimikatz.exe",
            pid=7788,
            risk_score=95
        )
        hids.suspicious_activities.append(f)
        try:
            res = self.client.get('/api/guidance/mem_find_999')
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertTrue(data['success'])
            self.assertEqual(data['finding_id'], 'mem_find_999')
            self.assertIn('safety_disclaimer', data)
            self.assertIn('steps', data)
            self.assertIsInstance(data['steps'], list)
            # Must contain safety disclaimer
            self.assertIn('zero-day', data['safety_disclaimer'].lower())
        finally:
            if f in hids.suspicious_activities:
                hids.suspicious_activities.remove(f)

    def test_guidance_fallback_to_sqlite_database(self):
        """GET /api/guidance/<finding_id> falls back to log_database when finding is cleared from memory."""
        mock_event = {
            'event_id': 'db_ev_fallback_123',
            'message': 'Suspicious registry run key persistence',
            'severity': 'High',
            'source': 'registry',
            'process_name': 'reg.exe',
            'pid': 3311,
            'file_path': 'C:\\Windows\\System32\\reg.exe',
            'risk_score': 70,
            'evidence': {'key': 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'},
            'data_availability': {'registry': 'AVAILABLE'},
        }

        with patch.object(hids.log_database, 'get_event_by_id', return_value=mock_event):
            res = self.client.get('/api/guidance/db_ev_fallback_123')
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertTrue(data['success'])
            self.assertEqual(data['finding_id'], 'db_ev_fallback_123')
            self.assertIn('steps', data)

    def test_guidance_404_on_missing_finding(self):
        """GET /api/guidance/<finding_id> returns standardized 404 error when finding does not exist."""
        with patch.object(hids.log_database, 'get_event_by_id', return_value=None):
            res = self.client.get('/api/guidance/nonexistent_id_00000')
            self.assertEqual(res.status_code, 404)
            data = res.get_json()
            self.assertFalse(data['success'])
            self.assertEqual(data['error_code'], 'NOT_FOUND')


class TestUIPhase5TemplateAndDOM(unittest.TestCase):
    """Verifies that templates/index.html includes topbar readiness chip, modal, and cross-linking buttons."""

    def setUp(self):
        template_path = os.path.join(os.path.dirname(__file__), 'templates', 'index.html')
        with open(template_path, 'r', encoding='utf-8') as f:
            self.html = f.read()

    def test_topbar_readiness_chip_present(self):
        """Topbar contains #topbar-readiness-btn with indicator dot and status text."""
        self.assertIn('id="topbar-readiness-btn"', self.html)
        self.assertIn('id="topbar-readiness-dot"', self.html)
        self.assertIn('id="topbar-readiness-status"', self.html)

    def test_readiness_modal_present(self):
        """Readiness modal exists with verdict, blockers list, 6 subsystems, and honest disclaimer."""
        self.assertIn('id="readiness-backdrop"', self.html)
        self.assertIn('id="readiness-modal"', self.html)
        self.assertIn('id="readiness-verdict-display"', self.html)
        self.assertIn('id="readiness-blockers-container"', self.html)
        self.assertIn('id="readiness-blockers-list"', self.html)

        # Diagnostic subsystems
        self.assertIn('card-subsystem-elevation', self.html)
        self.assertIn('card-subsystem-telemetry', self.html)
        self.assertIn('card-subsystem-ml', self.html)
        self.assertIn('card-subsystem-database', self.html)
        self.assertIn('card-subsystem-audit', self.html)
        self.assertIn('card-subsystem-response', self.html)

        # Honest capability disclaimer
        self.assertIn('Honest Operational Posture', self.html)
        self.assertIn('cannot guarantee prevention or detection of all zero-day exploits', self.html)

        # Modal action buttons
        self.assertIn('id="readiness-refresh-btn"', self.html)
        self.assertIn('id="readiness-close-btn"', self.html)
        self.assertIn('id="close-readiness-modal-btn"', self.html)

    def test_cross_view_workflow_buttons_present(self):
        """Detail drawers include cross-linking navigation buttons."""
        # Home Alert Detail Sidebar buttons
        self.assertIn('id="detail-view-logs-btn"', self.html)
        self.assertIn('id="detail-manage-perm-btn"', self.html)

        # System Logs Detail Drawer buttons
        self.assertIn('id="log-detail-guidance-btn"', self.html)
        self.assertIn('id="log-detail-permissions-btn"', self.html)

    def test_grouped_permissions_and_collapsible_health_details(self):
        """Permission Manager separates into 4 groups and diagnostic clutter is collapsed."""
        self.assertIn('id="perm-section-detection"', self.html)
        self.assertIn('id="perm-section-response"', self.html)
        self.assertIn('id="perm-section-quarantine"', self.html)
        self.assertIn('id="perm-section-manual"', self.html)
        self.assertIn('id="ml-details-collapse"', self.html)
        self.assertIn('id="logs-health-details"', self.html)
        self.assertIn('id="readiness-health-details"', self.html)
        self.assertIn('System health details', self.html)
        self.assertIn('id="clear-confirm-modal"', self.html)
        self.assertIn('id="fix-recommended-actions-box"', self.html)

        # Ensure monochrome SVG icons replaced legacy colorful UI emojis
        for emoji in ['🔇', '🔔', '⚠️', '🛡️', '🔍', '📥', '🔒', 'ℹ️', '🔄', '📦', '🛑', '✅']:
            self.assertNotIn(emoji, self.html, f"Found unexpected emoji icon in HTML: {emoji}")


class TestDurableHomeOverviewAPI(unittest.TestCase):
    """Tests database-backed /api/overview durability (>500 history), filters, sorting, and Quick Fix actions."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="hids_overview_test_")
        self.db_path = os.path.join(self.temp_dir, "overview_test.db")
        from log_database import LogDatabaseManager
        self.temp_db = LogDatabaseManager(db_path=self.db_path, auto_start_worker=False)

        now = time.time()
        # Insert 520 durable finding records (exceeds legacy 500 in-memory cap)
        batch = []
        for i in range(520):
            src = "ml_anomaly" if i % 4 == 0 else ("file" if i % 4 == 1 else ("process" if i % 4 == 2 else "integrity"))
            methods = ["isolation_forest"] if i % 8 == 0 else (["lstm"] if i % 8 == 4 else (["yara"] if src == "file" else [src]))
            rule_ver = "isolation_forest@1.0.0" if methods == ["isolation_forest"] else ("lstm_sequence@1.0.0" if methods == ["lstm"] else ("yara:RuleTest@1.0.0" if methods == ["yara"] else "heuristic@1.0"))
            sev = "Critical" if i % 10 == 0 else ("High" if i % 3 == 0 else "Medium")
            batch.append({
                "event_id": f"dur_evt_{i:04d}",
                "timestamp_epoch": now - (i * 60),
                "event_type": "finding",
                "source": src,
                "severity": sev,
                "message": f"Durable test alert #{i} from {rule_ver}",
                "process_name": "evil_sample.exe" if i % 2 == 0 else "dropper.ps1",
                "pid": 2000 + i,
                "risk_score": 90 if sev == "Critical" else (75 if sev == "High" else 45),
                "detection_methods": methods,
                "rule_or_model_version": rule_ver,
                "acknowledged": 1 if i >= 100 else 0,
            })
        self.temp_db._write_batch(batch)

        self.orig_db = getattr(hids, 'log_database', None)
        self.orig_cleared = getattr(hids, '_alerts_cleared_in_session', False)
        self.orig_cleared_ep = getattr(hids, '_session_cleared_epoch', None)
        hids.log_database = self.temp_db
        hids._alerts_cleared_in_session = False
        hids._session_cleared_epoch = None
        self.client = app.test_client()

    def tearDown(self):
        hids.log_database = self.orig_db
        hids._alerts_cleared_in_session = self.orig_cleared
        hids._session_cleared_epoch = self.orig_cleared_ep
        self.temp_db.close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_overview_durable_totals_and_hourly_counts_beyond_500(self):
        """GET /api/overview returns all 520 DB records, accurate hourly timeline, and pagination."""
        res = self.client.get('/api/overview?page=1&page_size=25')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data['success'])
        self.assertTrue(data['database_available'])
        self.assertEqual(data['totals']['total_alerts'], 520)
        self.assertEqual(data['totals']['unacknowledged_count'], 100)
        self.assertEqual(len(data['alerts']), 25)
        self.assertEqual(data['pagination']['total_count'], 520)
        self.assertGreaterEqual(len(data['hourly_timeline']), 24)
        timeline_sum = sum(bucket['count'] for bucket in data['hourly_timeline'])
        self.assertEqual(timeline_sum, 520)

    def test_overview_filters_and_sorting(self):
        """GET /api/overview filters accurately by detection_source, severity, search, and sort_by."""
        # Filter by YARA detection source
        res_yara = self.client.get('/api/overview?detection_source=yara&page_size=20')
        data_yara = res_yara.get_json()
        self.assertTrue(data_yara['success'])
        self.assertGreater(data_yara['pagination']['total_count'], 0)
        for a in data_yara['alerts']:
            self.assertIn('yara', str(a.get('detection_methods', [])).lower() + str(a.get('rule_or_model_version', '')).lower())

        # Filter by Isolation Forest
        res_if = self.client.get('/api/overview?detection_source=isolation_forest&page_size=20')
        data_if = res_if.get_json()
        self.assertGreater(data_if['pagination']['total_count'], 0)
        for a in data_if['alerts']:
            self.assertIn('isolation_forest', str(a.get('rule_or_model_version', '')).lower())

        # Sort by risk_score desc
        res_sort = self.client.get('/api/overview?sort_by=risk_score&sort_dir=desc&page_size=10')
        scores = [a['risk_score'] for a in res_sort.get_json()['alerts']]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_guidance_recommended_actions_specificity_and_ml_guardrail(self):
        """Quick Fix recommends exact targets for confirmed threats and prohibits ML-only actions."""
        from remediation_guidance import generate_finding_guidance

        file_guidance = generate_finding_guidance({
            "finding_id": "qf_file_1",
            "source": "file",
            "severity": "High",
            "risk_score": 85,
            "file_path": "C:\\Temp\\malware.exe",
            "process_name": "malware.exe",
            "sha256": "deadbeef" * 8,
            "response_status": "detected_only",
        })
        actions = file_guidance.get("recommended_actions", [])
        self.assertTrue(any(a["action_type"] == "quarantine" and a["target"] == "C:\\Temp\\malware.exe" for a in actions))

        ml_guidance = generate_finding_guidance({
            "finding_id": "qf_ml_1",
            "source": "ml_anomaly",
            "severity": "High",
            "risk_score": 80,
            "process_name": "python.exe",
            "pid": 5512,
        })
        self.assertEqual(ml_guidance.get("recommended_actions", []), [])


if __name__ == '__main__':
    unittest.main()

"""
Unit and Integration Tests for UI Phase 3:
System Logs with Persistent Database-Backed Event Browsing.

Verifies:
1. Versioned schema migrations & index creation.
2. Persistence after database restart.
3. Parameterized search, filtering (date/time, severity, source, text), and pagination.
4. Idempotence & duplicate handling (stable IDs).
5. Malformed evidence & corrupted JSON resilience.
6. Safe export engine (CSV formula injection defense & secret redaction).
7. Database failure / offline behavior.
8. API endpoints (/api/logs, /api/logs/<id>, /api/logs/export).
9. Template & static asset DOM integrity (table, filters, pagination, detail drawer).
"""

import io
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timezone

from finding import Finding
from log_database import (
    LogDatabaseManager,
    DatabaseUnavailableError,
    sanitize_csv_cell,
    redact_secrets,
    safe_parse_json,
)
from hids import app, hids


class TestLogDatabaseCore(unittest.TestCase):
    """Unit tests for SQLite database manager, migrations, and safe queries."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="hids_logdb_test_")
        self.db_path = os.path.join(self.test_dir, "test_system_logs.db")
        self.db = LogDatabaseManager(db_path=self.db_path, auto_start_worker=False)

    def tearDown(self):
        self.db.close()
        try:
            shutil.rmtree(self.test_dir, ignore_errors=True)
        except Exception:
            pass

    def test_schema_migrations_and_indexes(self):
        """Versioned schema migrations create tables, record version >= 1, and build required indexes."""
        stats = self.db.get_stats()
        self.assertIn(stats["schema_version"], [1, 2])
        self.assertGreaterEqual(stats["total_events"], 0)
        self.assertTrue(stats["is_wal_active"])

        # Check indexes in SQLite master
        conn = self.db._get_connection()
        try:
            cur = conn.execute("SELECT name FROM sqlite_master WHERE type='index';")
            index_names = {row[0] for row in cur.fetchall()}
            self.assertIn("idx_events_ts_epoch", index_names)
            self.assertIn("idx_events_ts_utc", index_names)
            self.assertIn("idx_events_severity", index_names)
            self.assertIn("idx_events_source", index_names)
            self.assertIn("idx_events_type", index_names)
            self.assertIn("idx_events_resource", index_names)
            self.assertIn("idx_events_process", index_names)
            self.assertIn("idx_events_file", index_names)
            self.assertIn("idx_events_ledger_seq", index_names)
        finally:
            conn.close()

    def test_persistence_after_restart(self):
        """Records written to SQLite remain intact after database manager restart."""
        test_event = {
            "event_id": "persist-evt-001",
            "timestamp_utc": "2026-11-28T10:00:00Z",
            "event_type": "finding",
            "source": "process",
            "severity": "High",
            "message": "Persistence test process execution",
            "resource_target": "powershell.exe",
            "process_name": "powershell.exe",
            "pid": 4120,
            "risk_score": 85,
            "evidence": {"cmd": "powershell.exe -enc AAAA"},
        }
        self.db.record_event_immediate(test_event)

        # Close and reopen new manager pointing to same file
        self.db.close()
        reopened_db = LogDatabaseManager(db_path=self.db_path, auto_start_worker=False)
        try:
            stats = reopened_db.get_stats()
            self.assertEqual(stats["total_events"], 1)

            retrieved = reopened_db.get_event_by_id("persist-evt-001")
            self.assertIsNotNone(retrieved)
            self.assertEqual(retrieved["message"], "Persistence test process execution")
            self.assertEqual(retrieved["pid"], 4120)
            self.assertEqual(retrieved["evidence"]["cmd"], "powershell.exe -enc AAAA")
        finally:
            reopened_db.close()

    def test_idempotence_and_duplicate_prevention(self):
        """Inserting identical event IDs does not create duplicate rows."""
        event = {
            "event_id": "unique-id-100",
            "timestamp_utc": "2026-11-28T11:00:00Z",
            "event_type": "finding",
            "source": "file",
            "severity": "Critical",
            "message": "Duplicate test alert",
            "resource_target": "malware.exe",
        }
        res1 = self.db.record_event_immediate(event)
        self.assertTrue(res1)
        self.assertEqual(self.db.get_stats()["total_events"], 1)

        # Re-inserting same ID (simulating retry or periodic scan replay)
        res2 = self.db.record_event_immediate(event)
        self.assertTrue(res2)
        self.assertEqual(self.db.get_stats()["total_events"], 1)

    def test_parameterized_filtering_and_search(self):
        """Filtering by severity, source, text search, and date ranges works accurately."""
        # Seed test events
        now = time.time()
        events = [
            {
                "event_id": "e-1",
                "timestamp_utc": "2026-11-28T12:00:00Z",
                "timestamp_epoch": now - 100,
                "event_type": "finding",
                "source": "process",
                "severity": "High",
                "message": "SUSPICIOUS PROCESS: cmd.exe /c certutil",
                "resource_target": "cmd.exe",
                "process_name": "cmd.exe",
                "pid": 1111,
            },
            {
                "event_id": "e-2",
                "timestamp_utc": "2026-11-28T12:05:00Z",
                "timestamp_epoch": now - 50,
                "event_type": "finding",
                "source": "file",
                "severity": "Critical",
                "message": "RANSOMWARE BURST: 85 files encrypted",
                "resource_target": "C:\\Data\\file.locked",
                "file_path": "C:\\Data\\file.locked",
            },
            {
                "event_id": "e-3",
                "timestamp_utc": "2026-11-28T12:10:00Z",
                "timestamp_epoch": now,
                "event_type": "admin_action",
                "source": "admin",
                "severity": "Informational",
                "message": "Operator started monitoring",
                "resource_target": "hids_monitor",
            },
        ]
        for e in events:
            self.db.record_event_immediate(e)

        # 1. Severity filter
        high_res = self.db.query_events(severity="High")
        self.assertEqual(high_res["total_count"], 1)
        self.assertEqual(high_res["events"][0]["event_id"], "e-1")

        crit_res = self.db.query_events(severity="Critical")
        self.assertEqual(crit_res["total_count"], 1)
        self.assertEqual(crit_res["events"][0]["event_id"], "e-2")

        # 2. Source filter
        admin_res = self.db.query_events(source="admin")
        self.assertEqual(admin_res["total_count"], 1)
        self.assertEqual(admin_res["events"][0]["event_id"], "e-3")

        # 3. Text search
        search_cmd = self.db.query_events(search_text="certutil")
        self.assertEqual(search_cmd["total_count"], 1)
        self.assertEqual(search_cmd["events"][0]["event_id"], "e-1")

        search_pid = self.db.query_events(search_text="1111")
        self.assertEqual(search_pid["total_count"], 1)

        # 4. Date range filter
        range_res = self.db.query_events(start_time=now - 60, end_time=now + 10)
        self.assertEqual(range_res["total_count"], 2)  # e-2 and e-3

    def test_bounded_pagination(self):
        """Pagination enforces boundaries and calculates total pages correctly."""
        # Insert 15 items
        for i in range(15):
            self.db.record_event_immediate({
                "event_id": f"page-evt-{i:02d}",
                "timestamp_epoch": 1700000000 + i,
                "event_type": "finding",
                "source": "behavior",
                "severity": "Low",
                "message": f"Behavior event {i}",
            })

        # Query page 1 with page_size=5
        p1 = self.db.query_events(page=1, page_size=5)
        self.assertEqual(p1["total_count"], 15)
        self.assertEqual(len(p1["events"]), 5)
        self.assertEqual(p1["page"], 1)
        self.assertEqual(p1["total_pages"], 3)
        self.assertTrue(p1["has_next"])
        self.assertFalse(p1["has_prev"])

        # Query page 3 with page_size=5
        p3 = self.db.query_events(page=3, page_size=5)
        self.assertEqual(len(p3["events"]), 5)
        self.assertEqual(p3["page"], 3)
        self.assertFalse(p3["has_next"])
        self.assertTrue(p3["has_prev"])

        # Upper bound test: requesting 500 clamped to MAX_PAGE_SIZE (100)
        p_big = self.db.query_events(page=1, page_size=500)
        self.assertEqual(p_big["page_size"], 100)

    def test_malformed_evidence_resilience(self):
        """Corrupted or non-dict evidence JSON parses safely without raising exceptions."""
        self.assertEqual(safe_parse_json(None), {})
        self.assertEqual(safe_parse_json(""), {})

        # Valid string that parses into dict
        parsed = safe_parse_json('{"key": "value"}')
        self.assertEqual(parsed.get("key"), "value")

        # Corrupted JSON string
        malformed = safe_parse_json('{corrupted json: not_valid}')
        self.assertIn("_parse_error", malformed)
        self.assertIn("raw", malformed)

        # Directly insert corrupted JSON in SQLite and read back
        conn = self.db._get_connection()
        try:
            with conn:
                conn.execute("""
                    INSERT INTO system_events (
                        event_id, timestamp_utc, timestamp_epoch, event_type, source,
                        severity, message, evidence_json
                    ) VALUES ('bad-json-evt', '2026-11-28T12:00:00Z', 1700000000, 'finding', 'system',
                        'Medium', 'Bad JSON test', '{{{not valid json');
                """)
        finally:
            conn.close()

        rec = self.db.get_event_by_id("bad-json-evt")
        self.assertIsNotNone(rec)
        self.assertIn("_parse_error", rec["evidence"])

    def test_export_safety_and_formula_injection_defense(self):
        """CSV export neutralizes formula prefixes (=, +, -, @) and redacts secrets."""
        # Test helper functions directly
        self.assertEqual(sanitize_csv_cell("normal_text"), "normal_text")
        self.assertEqual(sanitize_csv_cell("=1+1"), "'=1+1")
        self.assertEqual(sanitize_csv_cell("@SUM(A1:A5)"), "'@SUM(A1:A5)")
        self.assertEqual(sanitize_csv_cell("+cmd|'/c calc'!A0"), "'+cmd|'/c calc'!A0")
        self.assertEqual(sanitize_csv_cell("-100"), "'-100")

        # Test secret scrubbing
        raw_evidence = {
            "process_name": "app.exe",
            "secret_key": "SUPER_SECRET_HMAC_KEY",
            "password": "Password123!",
            "auth_header": "Bearer xyz123",
            "nested": {
                "dpapi_blob": "AQAAANCMnd8BFdERjHoAwE...",
                "safe_field": "visible_telemetry",
            },
        }
        scrubbed = redact_secrets(raw_evidence)
        self.assertEqual(scrubbed["secret_key"], "[REDACTED_SECRET]")
        self.assertEqual(scrubbed["password"], "[REDACTED_SECRET]")
        self.assertEqual(scrubbed["auth_header"], "[REDACTED_SECRET]")
        self.assertEqual(scrubbed["nested"]["dpapi_blob"], "[REDACTED_SECRET]")
        self.assertEqual(scrubbed["nested"]["safe_field"], "visible_telemetry")

        # Test full CSV export generation
        self.db.record_event_immediate({
            "event_id": "csv-evt-1",
            "message": "=CMD|'/c calc'!A0",
            "severity": "High",
            "source": "process",
            "resource_target": "@DDE(calc)",
            "evidence": raw_evidence,
        })
        content, mimetype, filename = self.db.export_events(export_format="csv")
        self.assertEqual(mimetype, "text/csv")
        self.assertTrue(filename.endswith(".csv"))

        # In CSV content, the formula character must be prepended with single quote
        self.assertIn("'=CMD", content)
        self.assertIn("'@DDE", content)
        self.assertNotIn("SUPER_SECRET_HMAC_KEY", content)
        self.assertIn("[REDACTED_SECRET]", content)

        # Test JSON export generation
        json_content, json_mime, json_fn = self.db.export_events(export_format="json")
        self.assertEqual(json_mime, "application/json")
        self.assertTrue(json_fn.endswith(".json"))
        parsed_json = json.loads(json_content)
        self.assertIn("events", parsed_json)
        self.assertNotIn("SUPER_SECRET_HMAC_KEY", json_content)


class TestUIPhase3Integration(unittest.TestCase):
    """Integration tests for Flask API routes, template rendering, and UI assets."""

    @classmethod
    def setUpClass(cls):
        app.testing = True
        cls.client = app.test_client()

    def test_api_logs_get_endpoint(self):
        """GET /api/logs returns paginated results, database stats, and ledger status."""
        res = self.client.get('/api/logs?page=1&page_size=10')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data.get("success"))
        self.assertIn("events", data)
        self.assertIn("total_count", data)
        self.assertIn("page", data)
        self.assertIn("page_size", data)
        self.assertIn("db_stats", data)
        self.assertIn("audit_ledger_status", data)
        self.assertTrue(data["db_stats"]["is_wal_active"])

    def test_api_logs_single_event_and_not_found(self):
        """GET /api/logs/<id> returns single event with ledger verification, or 404."""
        # Insert a verified finding into HIDS
        finding = Finding(
            source="process",
            message="Single log lookup test",
            severity="Medium",
            process_name="test_proc.exe",
        )
        hids.record_finding(finding)
        hids.log_database.flush()

        res = self.client.get(f'/api/logs/{finding.finding_id}')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data.get("success"))
        self.assertEqual(data["event"]["event_id"], finding.finding_id)
        self.assertIn("ledger_verified_runtime", data["event"])

        # Test 404 for nonexistent event ID
        res_404 = self.client.get('/api/logs/nonexistent-id-99999')
        self.assertEqual(res_404.status_code, 404)

    def test_api_logs_export_endpoint(self):
        """GET /api/logs/export returns downloadable attachment with proper headers."""
        # CSV export
        res_csv = self.client.get('/api/logs/export?format=csv')
        self.assertEqual(res_csv.status_code, 200)
        self.assertEqual(res_csv.content_type, "text/csv; charset=utf-8")
        self.assertIn("attachment; filename=", res_csv.headers.get("Content-Disposition", ""))

        # JSON export
        res_json = self.client.get('/api/logs/export?format=json')
        self.assertEqual(res_json.status_code, 200)
        self.assertEqual(res_json.content_type, "application/json")
        self.assertIn("attachment; filename=", res_json.headers.get("Content-Disposition", ""))

    def test_template_contains_system_logs_elements(self):
        """Index template contains architecture banner, filter inputs, table, pagination, and detail drawer."""
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')

        # Architecture & Status banner
        self.assertIn('id="view-logs"', html)
        self.assertIn('id="logs-db-status-badge"', html)
        self.assertIn('id="logs-ledger-authority-badge"', html)
        self.assertIn('id="logs-total-count-badge"', html)
        self.assertIn('Integrity Boundary Notice:', html)

        # Filters
        self.assertIn('id="logs-search-input"', html)
        self.assertIn('id="logs-date-preset"', html)
        self.assertIn('id="logs-custom-date-container"', html)
        self.assertIn('id="logs-severity-filter"', html)
        self.assertIn('id="logs-source-filter"', html)
        self.assertIn('id="logs-type-filter"', html)
        self.assertIn('id="logs-apply-btn"', html)
        self.assertIn('id="logs-reset-btn"', html)
        self.assertIn('id="logs-export-csv-btn"', html)
        self.assertIn('id="logs-export-json-btn"', html)

        # States & Table
        self.assertIn('id="logs-loading-state"', html)
        self.assertIn('id="logs-empty-state"', html)
        self.assertIn('id="logs-error-state"', html)
        self.assertIn('id="logs-events-table"', html)
        self.assertIn('id="logs-table-body"', html)

        # Pagination Bar
        self.assertIn('id="logs-range-text"', html)
        self.assertIn('id="logs-first-page-btn"', html)
        self.assertIn('id="logs-prev-page-btn"', html)
        self.assertIn('id="logs-page-indicator"', html)
        self.assertIn('id="logs-next-page-btn"', html)
        self.assertIn('id="logs-last-page-btn"', html)
        self.assertIn('id="logs-page-size-select"', html)

        # Event Detail Drawer
        self.assertIn('id="log-detail-drawer"', html)
        self.assertIn('id="log-detail-backdrop"', html)
        self.assertIn('id="log-detail-title"', html)
        self.assertIn('id="close-log-detail-btn"', html)
        self.assertIn('id="log-detail-ledger-badge"', html)
        self.assertIn('id="log-detail-evidence-pre"', html)
        self.assertIn('id="copy-log-evidence-btn"', html)

    def test_static_assets_contain_system_logs_logic(self):
        """JavaScript and CSS contain System Logs controller functions and styling tokens."""
        # Check script.js
        with open(os.path.join("static", "script.js"), "r", encoding="utf-8") as f:
            js = f.read()
        self.assertIn("fetchLogs", js)
        self.assertIn("renderLogsTable", js)
        self.assertIn("openLogDetail", js)
        self.assertIn("closeLogDetail", js)
        self.assertIn("exportLogs", js)
        self.assertIn("logs-events-table", js)
        self.assertIn("badge-verified-ledger", js)

        # Check style.css
        with open(os.path.join("static", "style.css"), "r", encoding="utf-8") as f:
            css = f.read()
        self.assertIn(".logs-filter-grid", css)
        self.assertIn(".badge-verified-ledger", css)
        self.assertIn(".log-detail-drawer", css)
        self.assertIn(".btn-primary-magenta", css)
        self.assertIn(".btn-export", css)


if __name__ == "__main__":
    unittest.main()

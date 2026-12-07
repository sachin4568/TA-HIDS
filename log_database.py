"""
Persistent SQLite Database & Ingestion Engine for HIDS System Logs.
Provides:
1. Versioned schema migrations with index optimization.
2. Structured security findings, sensor health telemetry, worker recovery, and administrative events.
3. Non-blocking asynchronous background ingestion queue for zero detection latency.
4. Parameterized SQL, bounded queries, pagination, and safe JSON parsing.
5. Explicit audit-ledger integrity boundary (SQLite is for fast search/display, not cryptographic authority).
6. Idempotent insertion and duplicate prevention via stable event IDs.
7. Safe export engine with CSV formula injection mitigation and secret redaction.
"""

import csv
import io
import json
import logging
import os
import queue
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

logger = logging.getLogger(__name__)

# Default Database Settings
DEFAULT_DB_PATH = "system_logs.db"
DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
MAX_EXPORT_LIMIT = 5000

# Allowed Severities and Sources for Query Filtering
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}
VALID_SOURCES = {
    "file",
    "process",
    "registry",
    "behavior",
    "integrity",
    "system",
    "sensor",
    "admin",
    "ml_anomaly",
}
VALID_EVENT_TYPES = {
    "finding",
    "repeat_finding",
    "sensor_health",
    "worker_recovery",
    "admin_action",
    "response_action",
    "system",
}

# Sensitive keys to sanitize/redact in exports
SECRET_KEYS_TO_SCRUB = {
    "secret_key",
    "signing_key",
    "dpapi_blob",
    "password",
    "token",
    "credential",
    "auth_header",
    "private_key",
    "hmac_key",
    "api_key",
}

# CSV formula trigger characters
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def get_utc_iso_timestamp(dt: Optional[datetime] = None) -> str:
    """Return ISO-8601 UTC timestamp string with Z suffix."""
    if dt is None:
        dt = datetime.now(timezone.utc)
    elif dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def safe_parse_json(text: Optional[str]) -> Dict[str, Any]:
    """Safely parse JSON text without raising exceptions."""
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except Exception as exc:
        return {"_parse_error": str(exc), "raw": str(text)[:300]}


def sanitize_csv_cell(val: Any) -> str:
    """
    Mitigate CSV Formula Injection (CSV / Spreadsheet command injection).
    Prepends a single quote if the string begins with =, +, -, @, \\t, or \\r.
    """
    s = str(val if val is not None else "")
    if s and s[0] in CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


def redact_secrets(obj: Any) -> Any:
    """Recursively scrub sensitive keys from dictionaries and lists."""
    if isinstance(obj, dict):
        cleaned = {}
        for k, v in obj.items():
            if any(secret_term in k.lower() for secret_term in SECRET_KEYS_TO_SCRUB):
                cleaned[k] = "[REDACTED_SECRET]"
            else:
                cleaned[k] = redact_secrets(v)
        return cleaned
    elif isinstance(obj, list):
        return [redact_secrets(item) for item in obj]
    return obj


class DatabaseUnavailableError(Exception):
    """Raised when SQLite database is offline, locked, or unavailable."""
    pass


class LogDatabaseManager:
    """
    Thread-safe SQLite manager for HIDS System Logs.
    Maintains schema migrations, asynchronous event ingestion, parameterized search,
    and safe export generation.
    """

    def __init__(self, db_path: str = DEFAULT_DB_PATH, auto_start_worker: bool = True):
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)

        self._lock = threading.Lock()
        self._queue: queue.Queue = queue.Queue(maxsize=10000)
        self._stop_event = threading.Event()
        self._flush_requested = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._is_closed = False
        self._batch_in_flight = False
        self.write_failure_count: int = 0
        self.last_write_error: Optional[str] = None

        # Apply schema migrations on startup
        self._run_migrations()

        if auto_start_worker:
            self.start_worker()

    def _get_connection(self) -> sqlite3.Connection:
        """Create a dedicated, tuned SQLite connection."""
        try:
            conn = sqlite3.connect(
                self.db_path,
                timeout=10.0,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            # Enable Write-Ahead Logging for high concurrency
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            return conn
        except Exception as exc:
            logger.error("Failed to connect to SQLite database %s: %s", self.db_path, exc)
            raise DatabaseUnavailableError(f"Database connection failed: {exc}") from exc

    def _run_migrations(self):
        """Execute versioned database migrations inside a transaction."""
        with self._lock:
            conn = self._get_connection()
            try:
                with conn:
                    # Create migration tracking table
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS schema_migrations (
                            version INTEGER PRIMARY KEY,
                            applied_at TEXT NOT NULL,
                            description TEXT NOT NULL
                        );
                    """)

                    cur = conn.execute("SELECT MAX(version) FROM schema_migrations")
                    row = cur.fetchone()
                    current_version = row[0] if (row and row[0] is not None) else 0

                    # Migration 1: Initial System Events Table & Indexes
                    if current_version < 1:
                        logger.info("Applying SQLite schema migration v1 (initial schema)...")
                        conn.execute("""
                            CREATE TABLE IF NOT EXISTS system_events (
                                event_id TEXT PRIMARY KEY,
                                timestamp_utc TEXT NOT NULL,
                                timestamp_epoch REAL NOT NULL,
                                event_type TEXT NOT NULL,
                                source TEXT NOT NULL,
                                severity TEXT NOT NULL,
                                message TEXT NOT NULL,
                                resource_target TEXT,
                                process_name TEXT,
                                pid INTEGER,
                                file_path TEXT,
                                risk_score INTEGER DEFAULT 0,
                                response_status TEXT DEFAULT 'detected_only',
                                ledger_seq INTEGER,
                                ledger_hash TEXT,
                                ledger_verified INTEGER DEFAULT 0,
                                evidence_json TEXT,
                                data_availability_json TEXT,
                                metadata_json TEXT
                            );
                        """)
                        # Create indexes for fast filtering and pagination
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts_epoch ON system_events (timestamp_epoch DESC);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts_utc ON system_events (timestamp_utc DESC);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON system_events (severity);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON system_events (source);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON system_events (event_type);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_resource ON system_events (resource_target);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_process ON system_events (process_name);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_file ON system_events (file_path);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ledger_seq ON system_events (ledger_seq);")

                        conn.execute(
                            "INSERT INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?);",
                            (1, get_utc_iso_timestamp(), "Initial system_events schema with WAL and query indexes"),
                        )
                        logger.info("Schema migration v1 applied successfully.")

                    # Migration 2: Provenance, sha256, model version, action_result, and acknowledgement
                    if current_version < 2:
                        logger.info("Applying SQLite schema migration v2 (provenance, action_result, acknowledgement)...")
                        cur = conn.execute("PRAGMA table_info(system_events);")
                        existing_cols = {col[1] for col in cur.fetchall()}

                        cols_to_add = [
                            ("detection_methods", "TEXT"),
                            ("rule_or_model_version", "TEXT"),
                            ("confidence", "REAL DEFAULT 0.8"),
                            ("sha256", "TEXT"),
                            ("action_result", "TEXT"),
                            ("acknowledged", "INTEGER DEFAULT 0"),
                            ("acknowledged_at", "TEXT"),
                            ("acknowledged_by", "TEXT"),
                        ]
                        for col_name, col_type in cols_to_add:
                            if col_name not in existing_cols:
                                conn.execute(f"ALTER TABLE system_events ADD COLUMN {col_name} {col_type};")

                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_sha256 ON system_events (sha256);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_methods ON system_events (detection_methods);")
                        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ack ON system_events (acknowledged);")

                        conn.execute(
                            "INSERT INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?);",
                            (2, get_utc_iso_timestamp(), "Added detection_methods, rule_or_model_version, sha256, action_result, acknowledgement"),
                        )
                        logger.info("Schema migration v2 applied successfully.")
            finally:
                conn.close()

    def start_worker(self):
        """Start asynchronous background ingestion worker thread."""
        if self._worker_thread is not None and self._worker_thread.is_alive():
            return
        self._stop_event.clear()
        self._worker_thread = threading.Thread(
            target=self._ingestion_worker_loop,
            daemon=True,
            name="HIDS-LogDB-Worker",
        )
        self._worker_thread.start()
        logger.info("Log database ingestion worker started for %s", self.db_path)

    def enqueue_event(self, event_data: Dict[str, Any]) -> bool:
        """
        Enqueue an event record for non-blocking asynchronous writing.
        Never blocks the caller; returns False if queue is full.
        """
        if self._is_closed:
            return False
        try:
            self._queue.put_nowait(event_data)
            return True
        except queue.Full:
            logger.warning("Log database ingestion queue is full (10000 items); dropping event %s", event_data.get("event_id"))
            return False

    def _ingestion_worker_loop(self):
        """Worker loop that batches events from the queue and inserts them."""
        batch: List[Dict[str, Any]] = []
        last_flush = time.time()

        while not self._stop_event.is_set() or not self._queue.empty() or batch:
            try:
                # Wait briefly so explicit flush requests react promptly
                item = self._queue.get(timeout=0.05)
                self._batch_in_flight = True
                batch.append(item)
                self._queue.task_done()
            except queue.Empty:
                pass

            now = time.time()
            flush_now = bool(getattr(self, "_flush_requested", None) and self._flush_requested.is_set() and self._queue.empty())
            if batch and (len(batch) >= 50 or (now - last_flush) >= 0.5 or flush_now or self._stop_event.is_set()):
                self._batch_in_flight = True
                try:
                    self._write_batch(batch)
                finally:
                    batch = []
                    last_flush = now
                    if self._queue.empty():
                        self._batch_in_flight = False
            elif not batch and self._queue.empty():
                self._batch_in_flight = False

        if batch:
            self._batch_in_flight = True
            try:
                self._write_batch(batch)
            finally:
                self._batch_in_flight = False

    def _write_batch(self, batch: List[Dict[str, Any]]) -> bool:
        """Insert a batch of event records into SQLite idempotently."""
        if not batch:
            return True
        conn = None
        try:
            conn = self._get_connection()
            rows_to_insert = []
            for item in batch:
                row = self._prepare_row_tuple(item)
                rows_to_insert.append(row)

            with conn:
                conn.executemany("""
                    INSERT OR IGNORE INTO system_events (
                        event_id, timestamp_utc, timestamp_epoch, event_type, source,
                        severity, message, resource_target, process_name, pid,
                        file_path, risk_score, response_status, ledger_seq, ledger_hash,
                        ledger_verified, evidence_json, data_availability_json, metadata_json,
                        detection_methods, rule_or_model_version, confidence, sha256, action_result,
                        acknowledged, acknowledged_at, acknowledged_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, rows_to_insert)
            return True
        except Exception as exc:
            self.write_failure_count += 1
            self.last_write_error = str(exc)
            logger.error("Error writing batch of %d events to SQLite: %s", len(batch), exc)
            return False
        finally:
            if conn:
                conn.close()

    def record_event_immediate(self, event_data: Dict[str, Any]) -> bool:
        """Synchronously insert a single event into SQLite (idempotent)."""
        row = self._prepare_row_tuple(event_data)
        conn = None
        try:
            conn = self._get_connection()
            with conn:
                conn.execute("""
                    INSERT OR IGNORE INTO system_events (
                        event_id, timestamp_utc, timestamp_epoch, event_type, source,
                        severity, message, resource_target, process_name, pid,
                        file_path, risk_score, response_status, ledger_seq, ledger_hash,
                        ledger_verified, evidence_json, data_availability_json, metadata_json,
                        detection_methods, rule_or_model_version, confidence, sha256, action_result,
                        acknowledged, acknowledged_at, acknowledged_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, row)
            return True
        except Exception as exc:
            self.write_failure_count += 1
            self.last_write_error = str(exc)
            logger.error("Failed to write immediate event %s: %s", event_data.get("event_id"), exc)
            return False
        finally:
            if conn:
                conn.close()

    def _prepare_row_tuple(self, item: Dict[str, Any]) -> Tuple:
        """Normalize event dictionary into a structured row tuple."""
        event_id = str(item.get("event_id") or item.get("finding_id") or "")
        ts_utc = str(item.get("timestamp_utc") or item.get("timestamp") or get_utc_iso_timestamp())

        # Determine epoch timestamp
        ts_epoch = item.get("timestamp_epoch")
        if ts_epoch is None:
            try:
                # Parse ISO-8601 UTC
                clean_ts = ts_utc.replace("Z", "+00:00")
                dt = datetime.fromisoformat(clean_ts)
                ts_epoch = dt.timestamp()
            except Exception:
                ts_epoch = time.time()

        event_type = str(item.get("event_type") or "finding")
        source = str(item.get("source") or "system")
        severity = str(item.get("severity") or "Informational").capitalize()
        message = str(item.get("message") or "")
        resource_target = str(item.get("resource_target") or item.get("process_name") or item.get("file_path") or "")
        process_name = str(item.get("process_name") or "")
        pid = item.get("pid")
        file_path = str(item.get("file_path") or item.get("process_path") or "")
        risk_score = int(item.get("risk_score", 0) or 0)
        response_status = str(item.get("response_status") or "detected_only")

        ledger_seq = item.get("ledger_seq")
        ledger_hash = item.get("ledger_hash")
        ledger_verified = 1 if item.get("ledger_verified") else 0

        # Safe serialization of JSON blobs
        evidence = item.get("evidence") or item.get("evidence_json")
        evidence_json = json.dumps(evidence) if isinstance(evidence, (dict, list)) else (str(evidence) if evidence else "{}")

        data_avail = item.get("data_availability") or item.get("data_availability_json")
        data_avail_json = json.dumps(data_avail) if isinstance(data_avail, dict) else (str(data_avail) if data_avail else "{}")

        metadata = item.get("metadata") or item.get("metadata_json")
        metadata_json = json.dumps(metadata) if isinstance(metadata, dict) else (str(metadata) if metadata else "{}")

        # Provenance and V2 fields
        det_methods = item.get("detection_methods") or []
        if isinstance(det_methods, list):
            detection_methods = json.dumps(det_methods)
        elif isinstance(det_methods, str):
            detection_methods = det_methods
        else:
            detection_methods = json.dumps([source])

        rule_or_model_version = str(
            item.get("rule_or_model_version")
            or item.get("rule_or_detector_version")
            or (item.get("metadata") or {}).get("rule_or_detector_version")
            or "unknown"
        )
        try:
            confidence = float(item.get("confidence", 0.8) or 0.8)
        except (ValueError, TypeError):
            confidence = 0.8

        sha256 = item.get("sha256")
        if not sha256 and isinstance(evidence, dict):
            sha256 = evidence.get("sha256") or evidence.get("file_hash")
        sha256 = str(sha256) if sha256 else None

        action_result = str(item.get("action_result") or item.get("action_taken") or response_status)

        acknowledged = 1 if item.get("acknowledged") else 0
        acknowledged_at = item.get("acknowledged_at")
        acknowledged_by = item.get("acknowledged_by")

        return (
            event_id,
            ts_utc,
            float(ts_epoch),
            event_type,
            source,
            severity,
            message,
            resource_target,
            process_name,
            pid,
            file_path,
            risk_score,
            response_status,
            ledger_seq,
            ledger_hash,
            ledger_verified,
            evidence_json,
            data_avail_json,
            metadata_json,
            detection_methods,
            rule_or_model_version,
            confidence,
            sha256,
            action_result,
            acknowledged,
            acknowledged_at,
            acknowledged_by,
        )

    # -------------------------------------------------------------------------
    # Query, Search & Pagination Engine
    # -------------------------------------------------------------------------

    def query_events(
        self,
        start_time: Optional[Union[str, float]] = None,
        end_time: Optional[Union[str, float]] = None,
        severity: Optional[str] = None,
        source: Optional[str] = None,
        event_type: Optional[str] = None,
        search_text: Optional[str] = None,
        page: int = 1,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> Dict[str, Any]:
        """
        Query events with strict parameterization, bounded pagination,
        and safe JSON unpacking.
        """
        # Ensure page bounds
        page = max(1, int(page))
        page_size = min(max(1, int(page_size)), MAX_PAGE_SIZE)
        offset = (page - 1) * page_size

        where_clauses = ["1=1"]
        params: List[Any] = []

        # Start time filter
        if start_time is not None:
            start_epoch = self._parse_to_epoch(start_time)
            if start_epoch is not None:
                where_clauses.append("timestamp_epoch >= ?")
                params.append(start_epoch)

        # End time filter
        if end_time is not None:
            end_epoch = self._parse_to_epoch(end_time)
            if end_epoch is not None:
                where_clauses.append("timestamp_epoch <= ?")
                params.append(end_epoch)

        # Severity filter (validated)
        if severity and severity.strip().capitalize() in VALID_SEVERITIES:
            where_clauses.append("severity = ?")
            params.append(severity.strip().capitalize())

        # Source filter
        if source and source.strip().lower() in VALID_SOURCES:
            where_clauses.append("source = ?")
            params.append(source.strip().lower())

        # Event type filter
        if event_type and event_type.strip().lower() in VALID_EVENT_TYPES:
            where_clauses.append("event_type = ?")
            params.append(event_type.strip().lower())

        # Text search (parameterized LIKE)
        if search_text and search_text.strip():
            raw_term = search_text.strip()
            like_pattern = f"%{raw_term}%"
            where_clauses.append(
                "(message LIKE ? OR resource_target LIKE ? OR process_name LIKE ? OR file_path LIKE ? OR event_id = ? OR CAST(pid AS TEXT) LIKE ?)"
            )
            params.extend([like_pattern, like_pattern, like_pattern, like_pattern, raw_term, like_pattern])

        where_sql = " AND ".join(where_clauses)

        conn = self._get_connection()
        try:
            # 1. Total count for pagination
            count_sql = f"SELECT COUNT(*) FROM system_events WHERE {where_sql};"
            cur = conn.execute(count_sql, params)
            total_count = cur.fetchone()[0]

            # 2. Page slice query
            query_sql = f"""
                SELECT
                    event_id, timestamp_utc, timestamp_epoch, event_type, source,
                    severity, message, resource_target, process_name, pid,
                    file_path, risk_score, response_status, ledger_seq, ledger_hash,
                    ledger_verified, evidence_json, data_availability_json, metadata_json,
                    detection_methods, rule_or_model_version, confidence, sha256, action_result,
                    acknowledged, acknowledged_at, acknowledged_by
                FROM system_events
                WHERE {where_sql}
                ORDER BY timestamp_epoch DESC
                LIMIT ? OFFSET ?;
            """
            cur = conn.execute(query_sql, params + [page_size, offset])
            rows = cur.fetchall()

            events = [self._row_to_event_dict(row) for row in rows]
            total_pages = max(1, (total_count + page_size - 1) // page_size) if total_count > 0 else 1

            return {
                "events": events,
                "total_count": total_count,
                "page": page,
                "page_size": page_size,
                "total_pages": total_pages,
                "has_prev": page > 1,
                "has_next": page < total_pages,
            }
        finally:
            conn.close()

    def get_event(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Alias for get_event_by_id."""
        return self.get_event_by_id(event_id)

    def get_event_by_id(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve single event by ID with safe JSON parsing."""
        if not event_id:
            return None
        conn = self._get_connection()
        try:
            cur = conn.execute("""
                SELECT
                    event_id, timestamp_utc, timestamp_epoch, event_type, source,
                    severity, message, resource_target, process_name, pid,
                    file_path, risk_score, response_status, ledger_seq, ledger_hash,
                    ledger_verified, evidence_json, data_availability_json, metadata_json,
                    detection_methods, rule_or_model_version, confidence, sha256, action_result,
                    acknowledged, acknowledged_at, acknowledged_by
                FROM system_events
                WHERE event_id = ?
                LIMIT 1;
            """, (str(event_id),))
            row = cur.fetchone()
            if not row:
                return None
            return self._row_to_event_dict(row)
        finally:
            conn.close()

    def _row_to_event_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        """Convert a database row into a clean dictionary with parsed JSON."""
        d = dict(row)
        d["finding_id"] = d.get("event_id")
        d["timestamp"] = d.get("timestamp_utc")
        d["evidence"] = safe_parse_json(d.pop("evidence_json", None))
        d["data_availability"] = safe_parse_json(d.pop("data_availability_json", None))
        d["metadata"] = safe_parse_json(d.pop("metadata_json", None))
        d["ledger_verified"] = bool(d.get("ledger_verified", 0))

        # Provenance decoding
        raw_methods = d.get("detection_methods")
        if raw_methods:
            try:
                parsed = json.loads(raw_methods)
                d["detection_methods"] = parsed if isinstance(parsed, list) else [str(parsed)]
            except Exception:
                d["detection_methods"] = [m.strip() for m in str(raw_methods).split(",") if m.strip()]
        else:
            d["detection_methods"] = [d.get("source") or "unknown"]
        if d.get("source") == "correlated" or "correlated" in d["detection_methods"] or len(d["detection_methods"]) > 1:
            d["detection_source"] = "correlated"
        else:
            d["detection_source"] = d["detection_methods"][0] if d["detection_methods"] else (d.get("source") or "unknown")
        d["rule_or_detector_version"] = d.get("rule_or_model_version") or "unknown"
        d["finding_id"] = d.get("event_id")
        d["timestamp"] = d.get("timestamp_utc")
        d["process_path"] = d.get("file_path") or ""

        # Fallback SHA-256
        if not d.get("sha256") and isinstance(d["evidence"], dict):
            d["sha256"] = d["evidence"].get("sha256") or d["evidence"].get("file_hash")

        # Action result fallback
        if not d.get("action_result"):
            d["action_result"] = d.get("response_status", "detected_only")

        # Acknowledgement decoding
        d["acknowledged"] = bool(d.get("acknowledged", 0))

        return d

    def get_recent_alerts(
        self,
        cursor: Optional[str] = None,
        created_after: Optional[str] = None,
        limit: int = 50,
        unacknowledged_only: bool = False,
    ) -> Dict[str, Any]:
        """
        Retrieve recent alert events for frontend polling or notifications.
        Supports created_after (ISO UTC timestamp) or cursor (composite 'epoch|event_id',
        ISO UTC timestamp, or epoch float).
        Guarantees stable IDs and cursor tracking so repeated polling does not return
        already-seen alerts as new.
        """
        limit = min(max(1, int(limit)), 200)
        conn = self._get_connection()
        try:
            where_clauses = ["event_type = 'finding'"]
            params: List[Any] = []

            filter_time = created_after or (str(cursor) if cursor is not None else None)
            if filter_time:
                if "|" in filter_time:
                    epoch_part, id_part = filter_time.split("|", 1)
                    cursor_epoch = self._parse_to_epoch(epoch_part)
                    if cursor_epoch is not None:
                        where_clauses.append("(timestamp_epoch > ? OR (timestamp_epoch = ? AND event_id > ?))")
                        params.extend([cursor_epoch, cursor_epoch, id_part])
                else:
                    filter_epoch = self._parse_to_epoch(filter_time)
                    if filter_epoch is not None:
                        where_clauses.append("timestamp_epoch > ?")
                        params.append(filter_epoch)
                    else:
                        where_clauses.append("timestamp_utc > ?")
                        params.append(str(filter_time))

            if unacknowledged_only:
                where_clauses.append("(acknowledged IS NULL OR acknowledged = 0)")

            where_sql = " AND ".join(where_clauses)
            cur = conn.execute(f"""
                SELECT
                    event_id, timestamp_utc, timestamp_epoch, event_type, source,
                    severity, message, resource_target, process_name, pid,
                    file_path, risk_score, response_status, ledger_seq, ledger_hash,
                    ledger_verified, evidence_json, data_availability_json, metadata_json,
                    detection_methods, rule_or_model_version, confidence, sha256, action_result,
                    acknowledged, acknowledged_at, acknowledged_by
                FROM system_events
                WHERE {where_sql}
                ORDER BY timestamp_epoch DESC, event_id DESC
                LIMIT ?;
            """, params + [limit])
            rows = cur.fetchall()
            alerts = [self._row_to_event_dict(row) for row in rows]

            if alerts:
                top = alerts[0]
                next_cursor = f"{repr(float(top['timestamp_epoch']))}|{top['event_id']}"
            else:
                next_cursor = filter_time

            return {
                "success": True,
                "alerts": alerts,
                "count": len(alerts),
                "cursor": next_cursor,
                "next_cursor": next_cursor,
            }
        finally:
            conn.close()

    def get_hourly_counts(self, hours: int = 24) -> Dict[str, Any]:
        """
        Calculate alert event counts grouped by hour for the past N hours from database records.
        Returns a complete 24-bucket timeline with severity breakdowns.
        """
        hours = max(1, min(int(hours), 168))  # 1 hour to 7 days
        now_epoch = time.time()
        start_epoch = now_epoch - (hours * 3600)

        conn = self._get_connection()
        try:
            # Query findings in range using timestamp_epoch so any ISO format variant buckets accurately
            cur = conn.execute("""
                SELECT
                    strftime('%Y-%m-%dT%H:00:00Z', datetime(timestamp_epoch, 'unixepoch')) as hour_bucket,
                    severity,
                    COUNT(*) as count
                FROM system_events
                WHERE timestamp_epoch >= ? AND event_type = 'finding'
                GROUP BY hour_bucket, severity
                ORDER BY hour_bucket ASC;
            """, (start_epoch,))
            rows = cur.fetchall()

            # Aggregate by hour bucket
            aggregated: Dict[str, Dict[str, Any]] = {}
            total_count = 0
            for r in rows:
                h_bucket = r[0]
                sev = str(r[1]).capitalize() if r[1] else "Informational"
                cnt = int(r[2])
                total_count += cnt

                if h_bucket not in aggregated:
                    aggregated[h_bucket] = {
                        "hour_start": h_bucket,
                        "count": 0,
                        "severities": {s: 0 for s in VALID_SEVERITIES},
                    }
                aggregated[h_bucket]["count"] += cnt
                if sev in aggregated[h_bucket]["severities"]:
                    aggregated[h_bucket]["severities"][sev] += cnt

            # Fill missing hours across the entire window (exact `hours` buckets ending at current UTC hour)
            timeline: List[Dict[str, Any]] = []
            end_hour_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc).replace(minute=0, second=0, microsecond=0)
            start_hour_dt = datetime.fromtimestamp(end_hour_dt.timestamp() - ((hours - 1) * 3600), tz=timezone.utc)

            curr = start_hour_dt
            while curr <= end_hour_dt:
                bucket_key = curr.strftime("%Y-%m-%dT%H:00:00Z")
                if bucket_key in aggregated:
                    timeline.append(aggregated[bucket_key])
                else:
                    timeline.append({
                        "hour_start": bucket_key,
                        "count": 0,
                        "severities": {s: 0 for s in VALID_SEVERITIES},
                    })
                curr = datetime.fromtimestamp(curr.timestamp() + 3600, tz=timezone.utc)

            return {
                "success": True,
                "hours_queried": hours,
                "total_alerts": total_count,
                "hourly_timeline": timeline,
            }
        finally:
            conn.close()

    def get_home_overview(
        self,
        hours: int = 24,
        start_time: Optional[Union[str, float]] = None,
        end_time: Optional[Union[str, float]] = None,
        severity: Optional[str] = None,
        detection_source: Optional[str] = None,
        search_text: Optional[str] = None,
        sort_by: str = "time",
        sort_dir: str = "desc",
        page: int = 1,
        page_size: int = DEFAULT_PAGE_SIZE,
        cleared_after_epoch: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Provide durable database-backed overview totals, 24h hourly timeline counts,
        and filtered/sorted/paginated alert rows for the Home dashboard.
        """
        page = max(1, int(page))
        page_size = min(max(1, int(page_size)), MAX_PAGE_SIZE)
        offset = (page - 1) * page_size

        hourly_res = self.get_hourly_counts(hours=hours)

        conn = self._get_connection()
        try:
            # 1. Durable database totals across all persisted findings
            cur = conn.execute("""
                SELECT
                    COUNT(*) AS total_alerts,
                    SUM(CASE WHEN severity IN ('Critical', 'High') OR risk_score >= 60 THEN 1 ELSE 0 END) AS high_critical_count,
                    SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) AS critical_count,
                    SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) AS high_count,
                    SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) AS medium_count,
                    SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END) AS low_count,
                    SUM(CASE WHEN severity = 'Informational' THEN 1 ELSE 0 END) AS informational_count,
                    SUM(CASE WHEN acknowledged IS NULL OR acknowledged = 0 THEN 1 ELSE 0 END) AS unacknowledged_count
                FROM system_events
                WHERE event_type = 'finding';
            """)
            row = cur.fetchone()
            totals = {
                "total_alerts": int(row["total_alerts"] or 0),
                "high_critical_count": int(row["high_critical_count"] or 0),
                "critical_count": int(row["critical_count"] or 0),
                "high_count": int(row["high_count"] or 0),
                "medium_count": int(row["medium_count"] or 0),
                "low_count": int(row["low_count"] or 0),
                "informational_count": int(row["informational_count"] or 0),
                "unacknowledged_count": int(row["unacknowledged_count"] or 0),
            }

            # 2. Filtered, sorted, paginated alerts query
            where_clauses = ["event_type = 'finding'"]
            params: List[Any] = []

            if cleared_after_epoch is not None:
                where_clauses.append("timestamp_epoch > ?")
                params.append(float(cleared_after_epoch))

            if start_time is not None:
                start_epoch = self._parse_to_epoch(start_time)
                if start_epoch is not None:
                    where_clauses.append("timestamp_epoch >= ?")
                    params.append(start_epoch)

            if end_time is not None:
                end_epoch = self._parse_to_epoch(end_time)
                if end_epoch is not None:
                    where_clauses.append("timestamp_epoch <= ?")
                    params.append(end_epoch)

            if severity and severity.strip().capitalize() in VALID_SEVERITIES:
                where_clauses.append("severity = ?")
                params.append(severity.strip().capitalize())

            if detection_source and detection_source.strip():
                det = detection_source.strip().lower()
                if det == "yara":
                    where_clauses.append("(detection_methods LIKE '%\"yara\"%' OR rule_or_model_version LIKE 'yara:%' OR evidence_json LIKE '%\"matched_yara_rules\": [\"%')")
                elif det == "hash_ioc":
                    where_clauses.append("(detection_methods LIKE '%\"hash_ioc\"%' OR rule_or_model_version LIKE 'ioc:%' OR evidence_json LIKE '%\"hash_ioc\": {%')")
                elif det == "isolation_forest":
                    where_clauses.append("(detection_methods LIKE '%\"isolation_forest\"%' OR rule_or_model_version LIKE '%isolation_forest%' OR evidence_json LIKE '%\"isolation_forest\"%')")
                elif det == "lstm":
                    where_clauses.append("(detection_methods LIKE '%\"lstm\"%' OR rule_or_model_version LIKE '%lstm%' OR evidence_json LIKE '%\"lstm_sequence\"%')")
                elif det == "integrity":
                    where_clauses.append("(source = 'integrity' OR detection_methods LIKE '%\"integrity\"%')")
                elif det == "correlated":
                    where_clauses.append("(source = 'correlated' OR detection_methods LIKE '%\"correlated\"%')")
                elif det == "heuristic":
                    where_clauses.append("(source IN ('behavior', 'process', 'file', 'registry') AND COALESCE(rule_or_model_version, '') NOT LIKE 'yara:%' AND COALESCE(rule_or_model_version, '') NOT LIKE 'ioc:%')")
                elif det in VALID_SOURCES:
                    where_clauses.append("source = ?")
                    params.append(det)

            if search_text and search_text.strip():
                raw_term = search_text.strip()
                like_pattern = f"%{raw_term}%"
                where_clauses.append(
                    "(message LIKE ? OR resource_target LIKE ? OR process_name LIKE ? OR file_path LIKE ? OR event_id = ? OR CAST(pid AS TEXT) LIKE ? OR COALESCE(rule_or_model_version, '') LIKE ? OR COALESCE(sha256, '') LIKE ?)"
                )
                params.extend([like_pattern, like_pattern, like_pattern, like_pattern, raw_term, like_pattern, like_pattern, like_pattern])

            where_sql = " AND ".join(where_clauses)

            count_cur = conn.execute(f"SELECT COUNT(*) FROM system_events WHERE {where_sql};", params)
            filtered_total = int(count_cur.fetchone()[0] or 0)

            sort_col_map = {
                "time": "timestamp_epoch",
                "risk_score": "risk_score",
                "severity": "CASE severity WHEN 'Critical' THEN 5 WHEN 'High' THEN 4 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 2 ELSE 1 END",
                "source": "source",
            }
            order_expr = sort_col_map.get(str(sort_by).lower(), "timestamp_epoch")
            direction = "ASC" if str(sort_dir).lower() == "asc" else "DESC"

            rows_cur = conn.execute(f"""
                SELECT
                    event_id, timestamp_utc, timestamp_epoch, event_type, source,
                    severity, message, resource_target, process_name, pid,
                    file_path, risk_score, response_status, ledger_seq, ledger_hash,
                    ledger_verified, evidence_json, data_availability_json, metadata_json,
                    detection_methods, rule_or_model_version, confidence, sha256, action_result,
                    acknowledged, acknowledged_at, acknowledged_by
                FROM system_events
                WHERE {where_sql}
                ORDER BY {order_expr} {direction}, timestamp_epoch DESC, event_id DESC
                LIMIT ? OFFSET ?;
            """, params + [page_size, offset])
            alerts = [self._row_to_event_dict(r) for r in rows_cur.fetchall()]
            total_pages = max(1, (filtered_total + page_size - 1) // page_size) if filtered_total > 0 else 1

            return {
                "success": True,
                "totals": totals,
                "hourly_timeline": hourly_res.get("hourly_timeline", []),
                "hours_queried": hourly_res.get("hours_queried", hours),
                "alerts": alerts,
                "pagination": {
                    "total_count": filtered_total,
                    "page": page,
                    "page_size": page_size,
                    "total_pages": total_pages,
                    "has_prev": page > 1,
                    "has_next": page < total_pages,
                },
            }
        finally:
            conn.close()

    def acknowledge_alert(
        self,
        event_id: str,
        acknowledged_by: str,
        justification: Optional[str] = None,
    ) -> bool:
        """
        Record acknowledgement/read status for an alert event in SQLite.
        Returns True if the event was found and updated.
        """
        if not event_id:
            return False

        ack_at = get_utc_iso_timestamp()
        conn = self._get_connection()
        try:
            with conn:
                cur = conn.execute("""
                    UPDATE system_events
                    SET acknowledged = 1,
                        acknowledged_at = ?,
                        acknowledged_by = ?
                    WHERE event_id = ?;
                """, (ack_at, str(acknowledged_by), str(event_id)))
                return cur.rowcount > 0
        except Exception as exc:
            logger.error("Failed to acknowledge alert %s: %s", event_id, exc)
            return False
        finally:
            conn.close()

    def _parse_to_epoch(self, val: Union[str, float, int]) -> Optional[float]:
        """Parse string or number to epoch timestamp."""
        if isinstance(val, (int, float)):
            return float(val)
        if isinstance(val, str):
            val = val.strip()
            # Try float conversion
            try:
                return float(val)
            except ValueError:
                pass
            # Try ISO-8601
            try:
                clean_ts = val.replace("Z", "+00:00")
                return datetime.fromisoformat(clean_ts).timestamp()
            except Exception:
                pass
        return None

    # -------------------------------------------------------------------------
    # Safe Export Engine (CSV & JSON)
    # -------------------------------------------------------------------------

    def export_events(
        self,
        start_time: Optional[Union[str, float]] = None,
        end_time: Optional[Union[str, float]] = None,
        severity: Optional[str] = None,
        source: Optional[str] = None,
        event_type: Optional[str] = None,
        search_text: Optional[str] = None,
        export_format: str = "csv",
        max_records: int = 1000,
    ) -> Tuple[Union[str, bytes], str, str]:
        """
        Export filtered log events in CSV or JSON format.
        Applies formula injection neutralization and sensitive secret redaction.
        Returns: (content, media_type, suggested_filename)
        """
        max_records = min(max(1, int(max_records)), MAX_EXPORT_LIMIT)

        # Retrieve up to max_records matching criteria
        res = self.query_events(
            start_time=start_time,
            end_time=end_time,
            severity=severity,
            source=source,
            event_type=event_type,
            search_text=search_text,
            page=1,
            page_size=max_records,
        )
        records = res.get("events", [])
        timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

        if export_format.lower() == "json":
            # Sanitize records
            clean_records = redact_secrets(records)
            export_payload = {
                "exported_at": get_utc_iso_timestamp(),
                "total_records": len(clean_records),
                "filter_criteria": {
                    "start_time": start_time,
                    "end_time": end_time,
                    "severity": severity,
                    "source": source,
                    "event_type": event_type,
                    "search_text": search_text,
                },
                "disclaimer": "Exported from HIDS SQLite search index. Authoritative tamper-evident records reside in audit_ledger.jsonl.",
                "events": clean_records,
            }
            content = json.dumps(export_payload, indent=2)
            filename = f"hids_logs_{timestamp_str}.json"
            return content, "application/json", filename

        # Default: Safe CSV
        output = io.StringIO()
        writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

        # CSV Headers
        headers = [
            "Event ID",
            "Timestamp (UTC)",
            "Severity",
            "Source",
            "Event Type",
            "Message",
            "Resource Target",
            "PID",
            "Risk Score",
            "Response Status",
            "Audit Ledger Sequence",
            "Audit Ledger Hash",
            "Ledger Verified",
            "Evidence Summary",
        ]
        writer.writerow(headers)

        for rec in records:
            scrubbed_evidence = redact_secrets(rec.get("evidence", {}))
            evidence_summary = json.dumps(scrubbed_evidence, separators=(",", ":"))

            row = [
                sanitize_csv_cell(rec.get("event_id")),
                sanitize_csv_cell(rec.get("timestamp_utc")),
                sanitize_csv_cell(rec.get("severity")),
                sanitize_csv_cell(rec.get("source")),
                sanitize_csv_cell(rec.get("event_type")),
                sanitize_csv_cell(rec.get("message")),
                sanitize_csv_cell(rec.get("resource_target")),
                sanitize_csv_cell(rec.get("pid")),
                sanitize_csv_cell(rec.get("risk_score")),
                sanitize_csv_cell(rec.get("response_status")),
                sanitize_csv_cell(rec.get("ledger_seq") if rec.get("ledger_seq") is not None else "N/A"),
                sanitize_csv_cell(rec.get("ledger_hash") or "N/A"),
                sanitize_csv_cell("Yes" if rec.get("ledger_verified") else "No"),
                sanitize_csv_cell(evidence_summary),
            ]
            writer.writerow(row)

        content = output.getvalue()
        filename = f"hids_logs_{timestamp_str}.csv"
        return content, "text/csv", filename

    # -------------------------------------------------------------------------
    # Management & Shutdown
    # -------------------------------------------------------------------------

    def flush(self, timeout: float = 5.0):
        """Block until the queue and any in-flight batch are completely drained."""
        if not hasattr(self, "_flush_requested"):
            self._flush_requested = threading.Event()
        self._flush_requested.set()
        end_time = time.time() + timeout
        try:
            while (not self._queue.empty() or self._batch_in_flight) and time.time() < end_time:
                time.sleep(0.01)
        finally:
            self._flush_requested.clear()

    def close(self):
        """Stop worker and flush remaining writes."""
        self._is_closed = True
        self._stop_event.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=3.0)

    def get_stats(self) -> Dict[str, Any]:
        """Return runtime database statistics."""
        conn = self._get_connection()
        try:
            cur = conn.execute("SELECT COUNT(*) FROM system_events;")
            total_events = cur.fetchone()[0]

            cur = conn.execute("SELECT MAX(version) FROM schema_migrations;")
            schema_ver = cur.fetchone()[0]

            file_size = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0

            return {
                "db_path": self.db_path,
                "total_events": total_events,
                "schema_version": schema_ver,
                "file_size_bytes": file_size,
                "queue_pending": self._queue.qsize(),
                "is_wal_active": True,
                "write_failure_count": self.write_failure_count,
                "last_write_error": self.last_write_error,
            }
        finally:
            conn.close()

    def sync_from_audit_ledger(self, ledger_path: str, ledger_verified: bool = True) -> int:
        """
        Backfill or sync events from an existing audit_ledger.jsonl into SQLite.
        Uses INSERT OR IGNORE so existing records are preserved without duplicates.
        Returns count of synced records.
        """
        if not os.path.exists(ledger_path):
            return 0

        synced_count = 0
        batch = []
        verified_flag = 1 if ledger_verified else 0
        try:
            with open(ledger_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                        seq = record.get("sequence")
                        ts = record.get("timestamp")
                        rec_type = record.get("record_type")
                        rec_hash = record.get("record_hash")
                        payload = record.get("payload", {})

                        # If payload is a finding
                        if rec_type in ("finding", "repeat_finding"):
                            event_id = payload.get("finding_id") or f"ledger_seq_{seq}"
                            event_data = {
                                "event_id": event_id,
                                "timestamp_utc": payload.get("timestamp") or ts,
                                "event_type": rec_type,
                                "source": payload.get("source") or "system",
                                "severity": payload.get("severity") or "Medium",
                                "message": payload.get("message") or f"Audit ledger {rec_type}",
                                "resource_target": payload.get("process_name") or payload.get("process_path") or payload.get("host") or "",
                                "process_name": payload.get("process_name") or "",
                                "pid": payload.get("pid"),
                                "file_path": payload.get("process_path") or payload.get("file_path") or payload.get("evidence", {}).get("file_path") or "",
                                "risk_score": payload.get("risk_score", 50),
                                "response_status": payload.get("response_status") or "detected_only",
                                "ledger_seq": seq,
                                "ledger_hash": rec_hash,
                                "ledger_verified": verified_flag,
                                "evidence": payload.get("evidence", {}),
                                "data_availability": payload.get("data_availability", {}),
                                "detection_methods": payload.get("detection_methods"),
                                "rule_or_model_version": payload.get("rule_or_model_version") or payload.get("rule_or_detector_version"),
                                "confidence": payload.get("confidence", 0.8),
                                "sha256": payload.get("sha256") or (payload.get("evidence") or {}).get("sha256"),
                                "action_result": payload.get("action_result") or payload.get("action_taken"),
                                "acknowledged": payload.get("acknowledged", False),
                                "acknowledged_at": payload.get("acknowledged_at"),
                                "acknowledged_by": payload.get("acknowledged_by"),
                            }
                            batch.append(event_data)
                        else:
                            # Operational record
                            event_id = f"ledger_seq_{seq}"
                            event_data = {
                                "event_id": event_id,
                                "timestamp_utc": ts,
                                "event_type": rec_type,
                                "source": "system",
                                "severity": "Informational",
                                "message": f"Ledger record: {rec_type}",
                                "resource_target": "audit_ledger",
                                "ledger_seq": seq,
                                "ledger_hash": rec_hash,
                                "ledger_verified": verified_flag,
                                "evidence": payload,
                            }
                            batch.append(event_data)

                        if len(batch) >= 100:
                            self._write_batch(batch)
                            synced_count += len(batch)
                            batch = []
                    except Exception as err:
                        logger.warning("Error parsing ledger line during sync: %s", err)

            if batch:
                self._write_batch(batch)
                synced_count += len(batch)
        except Exception as exc:
            logger.error("Failed to sync from audit ledger: %s", exc)

        return synced_count

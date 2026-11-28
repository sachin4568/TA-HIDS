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
        self._worker_thread: Optional[threading.Thread] = None
        self._is_closed = False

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

        while not self._stop_event.is_set() or not self._queue.empty():
            try:
                # Wait up to 250ms for items
                item = self._queue.get(timeout=0.25)
                batch.append(item)
                self._queue.task_done()
            except queue.Empty:
                pass

            now = time.time()
            if batch and (len(batch) >= 50 or (now - last_flush) >= 0.5 or self._stop_event.is_set()):
                self._write_batch(batch)
                batch = []
                last_flush = now

        if batch:
            self._write_batch(batch)

    def _write_batch(self, batch: List[Dict[str, Any]]):
        """Insert a batch of event records into SQLite idempotently."""
        if not batch:
            return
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
                        ledger_verified, evidence_json, data_availability_json, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, rows_to_insert)
        except Exception as exc:
            logger.error("Error writing batch of %d events to SQLite: %s", len(batch), exc)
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
                        ledger_verified, evidence_json, data_availability_json, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, row)
            return True
        except Exception as exc:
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
        file_path = str(item.get("file_path") or "")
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
                    ledger_verified, evidence_json, data_availability_json, metadata_json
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
                    ledger_verified, evidence_json, data_availability_json, metadata_json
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
        d["evidence"] = safe_parse_json(d.pop("evidence_json", None))
        d["data_availability"] = safe_parse_json(d.pop("data_availability_json", None))
        d["metadata"] = safe_parse_json(d.pop("metadata_json", None))
        d["ledger_verified"] = bool(d.get("ledger_verified", 0))
        return d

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
        """Block until the queue is completely drained."""
        end_time = time.time() + timeout
        while not self._queue.empty() and time.time() < end_time:
            time.sleep(0.05)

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
            }
        finally:
            conn.close()

    def sync_from_audit_ledger(self, ledger_path: str) -> int:
        """
        Backfill or sync events from an existing audit_ledger.jsonl into SQLite.
        Uses INSERT OR IGNORE so existing records are preserved without duplicates.
        Returns count of synced records.
        """
        if not os.path.exists(ledger_path):
            return 0

        synced_count = 0
        batch = []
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
                                "file_path": payload.get("process_path") or payload.get("evidence", {}).get("file_path") or "",
                                "risk_score": payload.get("risk_score", 50),
                                "response_status": payload.get("response_status") or "detected_only",
                                "ledger_seq": seq,
                                "ledger_hash": rec_hash,
                                "ledger_verified": 1,
                                "evidence": payload.get("evidence", {}),
                                "data_availability": payload.get("data_availability", {}),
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
                                "ledger_verified": 1,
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

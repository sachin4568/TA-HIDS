import os
import hashlib
import json
import logging
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from finding import Finding, get_utc_iso_timestamp
from normalizer import normalize_hash, normalize_path, normalize_timestamp

logger = logging.getLogger(__name__)


def compute_file_identity(
    file_path: str,
    max_size_bytes: int = 50 * 1024 * 1024,
    chunk_size: int = 65536,
    max_stability_retries: int = 1,
) -> Dict[str, Any]:
    """
    Calculate file identity: SHA-256, size, creation time, modification time.
    Guarantees:
    - Safe-read file stability check: checks stat before and after streaming hash chunks.
      If the file is modified concurrently during read, retries safely or marks
      UNAVAILABLE:MODIFIED_DURING_HASHING rather than producing an inconsistent digest.
    - Resource limit enforcement: skips full reads of oversized files.
    - Explicit availability tracking for locked, inaccessible, or changing files.
    """
    norm_path, path_avail = normalize_path(file_path)
    result: Dict[str, Any] = {
        "path": norm_path or file_path,
        "sha256": None,
        "md5": None,
        "size_bytes": None,
        "ctime_utc": None,
        "mtime_utc": None,
        "data_availability": dict(path_avail),
    }

    if not norm_path or path_avail.get("file_access") != "EXISTS":
        result["data_availability"]["file_read"] = "UNAVAILABLE:FILE_NOT_FOUND"
        return result

    for attempt in range(max_stability_retries + 1):
        try:
            stat_before = os.stat(norm_path)
            file_size = stat_before.st_size
            mtime_before = stat_before.st_mtime
            result["size_bytes"] = file_size
            result["data_availability"]["size"] = "AVAILABLE"

            ctime_iso, ctime_status = normalize_timestamp(stat_before.st_ctime)
            result["ctime_utc"] = ctime_iso
            result["data_availability"]["ctime"] = ctime_status

            mtime_iso, mtime_status = normalize_timestamp(stat_before.st_mtime)
            result["mtime_utc"] = mtime_iso
            result["data_availability"]["mtime"] = mtime_status
        except PermissionError:
            result["data_availability"]["stat"] = "UNAVAILABLE:ACCESS_DENIED"
            result["data_availability"]["file_read"] = "UNAVAILABLE:ACCESS_DENIED"
            return result
        except OSError as exc:
            result["data_availability"]["stat"] = f"UNAVAILABLE:OS_ERROR_{exc}"
            result["data_availability"]["file_read"] = f"UNAVAILABLE:OS_ERROR_{exc}"
            return result

        # Check size limit before hashing
        if max_size_bytes is not None and file_size > max_size_bytes:
            result["data_availability"]["sha256"] = "UNAVAILABLE:EXCEEDS_SIZE_LIMIT"
            result["data_availability"]["file_read"] = "PARTIAL:EXCEEDS_SIZE_LIMIT"
            return result

        # Compute SHA-256 and MD5 with chunked streaming
        hasher_sha256 = hashlib.sha256()
        hasher_md5 = hashlib.md5()
        read_failed = False
        try:
            with open(norm_path, "rb") as handle:
                while True:
                    chunk = handle.read(chunk_size)
                    if not chunk:
                        break
                    hasher_sha256.update(chunk)
                    hasher_md5.update(chunk)
        except PermissionError:
            result["data_availability"]["sha256"] = "UNAVAILABLE:ACCESS_DENIED"
            result["data_availability"]["md5"] = "UNAVAILABLE:ACCESS_DENIED"
            result["data_availability"]["file_read"] = "UNAVAILABLE:ACCESS_DENIED"
            return result
        except OSError as exc:
            result["data_availability"]["sha256"] = f"UNAVAILABLE:FILE_LOCKED_{exc}"
            result["data_availability"]["md5"] = f"UNAVAILABLE:FILE_LOCKED_{exc}"
            result["data_availability"]["file_read"] = f"UNAVAILABLE:FILE_LOCKED_{exc}"
            return result

        # Concurrent modification check: stat after reading to guarantee stability
        try:
            stat_after = os.stat(norm_path)
            if stat_after.st_mtime != mtime_before or stat_after.st_size != file_size:
                if attempt < max_stability_retries:
                    time.sleep(0.05)
                    continue  # Retry once after brief pause
                result["data_availability"]["file_read"] = "UNAVAILABLE:MODIFIED_DURING_HASHING"
                result["data_availability"]["sha256"] = "UNAVAILABLE:MODIFIED_DURING_HASHING"
                result["data_availability"]["md5"] = "UNAVAILABLE:MODIFIED_DURING_HASHING"
                result["sha256"] = None
                result["md5"] = None
                return result
        except OSError:
            result["data_availability"]["file_read"] = "UNAVAILABLE:DISAPPEARED_DURING_HASHING"
            result["data_availability"]["sha256"] = "UNAVAILABLE:DISAPPEARED_DURING_HASHING"
            result["data_availability"]["md5"] = "UNAVAILABLE:DISAPPEARED_DURING_HASHING"
            return result

        # Successfully hashed with verified stability
        digest_sha256 = hasher_sha256.hexdigest().lower()
        digest_md5 = hasher_md5.hexdigest().lower()
        result["sha256"] = digest_sha256
        result["md5"] = digest_md5
        result["data_availability"]["sha256"] = "AVAILABLE"
        result["data_availability"]["md5"] = "AVAILABLE"
        result["data_availability"]["file_read"] = "AVAILABLE"
        return result

    return result


class FileIntegrityManager:
    """
    Maintains a baseline of file identities and detects modifications,
    creations, deletions, and metadata tampering between scans.
    """

    def __init__(
        self,
        baseline_path: str = "hids_file_baseline.json",
        max_file_size_bytes: int = 50 * 1024 * 1024,
        internal_monitor: Optional[Any] = None,
    ):
        self._lock = threading.RLock()
        self.baseline_path = os.path.abspath(baseline_path)
        self.max_file_size_bytes = max_file_size_bytes
        self.internal_monitor = internal_monitor
        self.baseline: Dict[str, Dict[str, Any]] = {}
        self.load_baseline()

    def load_baseline(self) -> bool:
        """Load baseline from disk."""
        with self._lock:
            if not os.path.exists(self.baseline_path):
                logger.info("File integrity baseline not found at %s (starting fresh)", self.baseline_path)
                self.baseline = {}
                return False
            try:
                with open(self.baseline_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.baseline = data.get("files", {})
                logger.info("Loaded file integrity baseline with %d records", len(self.baseline))
                return True
            except Exception as exc:
                logger.warning("Failed to load file integrity baseline from %s: %s", self.baseline_path, exc)
                self.baseline = {}
                return False

    def save_baseline(self) -> bool:
        """Save baseline atomically to disk and notify internal integrity monitor."""
        with self._lock:
            try:
                dir_name = os.path.dirname(os.path.abspath(self.baseline_path))
                os.makedirs(dir_name, exist_ok=True)
                tmp_path = f"{self.baseline_path}.tmp"
                payload = {
                    "version": "1.0",
                    "saved_at": get_utc_iso_timestamp(),
                    "file_count": len(self.baseline),
                    "files": dict(self.baseline),
                }
                with open(tmp_path, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2, sort_keys=True)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.baseline_path)

                # Update internal seal for this file so authorized saves don't trigger alerts
                if self.internal_monitor:
                    self.internal_monitor.update_component_seal(self.baseline_path)

                return True
            except Exception as exc:
                logger.error("Failed to save file integrity baseline: %s", exc)
                return False

    def check_file_and_update(
        self,
        file_path: str,
        record_new: bool = True,
        flag_unexpected: bool = False,
        auto_update_baseline: bool = True,
    ) -> Tuple[Optional[Finding], Dict[str, Any]]:
        """
        Inspect file, compare against baseline, and optionally update baseline.
        Returns: (Optional[Finding], current_identity)
        """
        identity = compute_file_identity(file_path, max_size_bytes=self.max_file_size_bytes)
        norm_path = identity["path"]

        with self._lock:
            if norm_path not in self.baseline:
                if record_new:
                    self.baseline[norm_path] = {
                        "sha256": identity["sha256"],
                        "size_bytes": identity["size_bytes"],
                        "mtime_utc": identity["mtime_utc"],
                        "ctime_utc": identity["ctime_utc"],
                        "first_seen": get_utc_iso_timestamp(),
                        "last_checked": get_utc_iso_timestamp(),
                    }
                    return None, identity
                if flag_unexpected:
                    finding = Finding(
                        source="integrity",
                        message=f"UNEXPECTED FILE DETECTED: {norm_path} (not in integrity baseline)",
                        severity="Medium",
                        confidence=0.90,
                        rule_or_detector_version="integrity:unexpected_file@1.0.0",
                        response_status="alert_only",
                        sha256=identity.get("sha256"),
                        evidence={
                            "path": norm_path,
                            "observed_sha256": identity.get("sha256"),
                            "observed_size_bytes": identity.get("size_bytes"),
                            "observed_mtime": identity.get("mtime_utc"),
                        },
                        data_availability=identity["data_availability"],
                        process_path=norm_path,
                        alert_type="Integrity",
                    )
                    return finding, identity
                return None, identity

            baseline_entry = self.baseline[norm_path]

            # Check content change (hash or size)
            base_hash = baseline_entry.get("sha256")
            curr_hash = identity.get("sha256")
            base_size = baseline_entry.get("size_bytes")
            curr_size = identity.get("size_bytes")

            if curr_hash and base_hash and curr_hash != base_hash:
                finding = Finding(
                    source="integrity",
                    message=f"FILE CONTENT MODIFIED: {norm_path} (SHA-256 changed)",
                    severity="High",
                    confidence=1.0,
                    rule_or_detector_version="integrity:file_content_hash_mismatch@1.0.0",
                    response_status="alert_only",
                    sha256=curr_hash,
                    evidence={
                        "path": norm_path,
                        "expected_sha256": base_hash,
                        "observed_sha256": curr_hash,
                        "expected_size_bytes": base_size,
                        "observed_size_bytes": curr_size,
                        "previous_mtime": baseline_entry.get("mtime_utc"),
                        "observed_mtime": identity.get("mtime_utc"),
                    },
                    data_availability=identity["data_availability"],
                    process_path=norm_path,
                    alert_type="Integrity",
                )
                if auto_update_baseline:
                    baseline_entry["sha256"] = curr_hash
                    baseline_entry["size_bytes"] = curr_size
                    baseline_entry["mtime_utc"] = identity["mtime_utc"]
                    baseline_entry["last_checked"] = get_utc_iso_timestamp()
                return finding, identity

            # Check size change if hash is unavailable
            if curr_size is not None and base_size is not None and curr_size != base_size:
                finding = Finding(
                    source="integrity",
                    message=f"FILE SIZE CHANGED: {norm_path} ({base_size} -> {curr_size} bytes)",
                    severity="Medium",
                    confidence=0.85,
                    rule_or_detector_version="integrity:file_size_mismatch@1.0.0",
                    response_status="alert_only",
                    sha256=curr_hash,
                    evidence={
                        "path": norm_path,
                        "expected_size_bytes": base_size,
                        "observed_size_bytes": curr_size,
                        "observed_sha256": curr_hash,
                    },
                    data_availability=identity["data_availability"],
                    process_path=norm_path,
                    alert_type="Integrity",
                )
                if auto_update_baseline:
                    baseline_entry["size_bytes"] = curr_size
                    baseline_entry["mtime_utc"] = identity["mtime_utc"]
                    baseline_entry["last_checked"] = get_utc_iso_timestamp()
                return finding, identity

            # Check metadata change (timestamp change without content change)
            base_mtime = baseline_entry.get("mtime_utc")
            curr_mtime = identity.get("mtime_utc")
            if curr_mtime and base_mtime and curr_mtime != base_mtime:
                finding = Finding(
                    source="integrity",
                    message=f"FILE METADATA MODIFIED: {norm_path} (mtime touched without hash change)",
                    severity="Low",
                    confidence=0.7,
                    rule_or_detector_version="integrity:file_metadata_touched@1.0.0",
                    response_status="alert_only",
                    sha256=curr_hash,
                    evidence={
                        "path": norm_path,
                        "expected_mtime": base_mtime,
                        "observed_mtime": curr_mtime,
                        "sha256": curr_hash,
                    },
                    data_availability=identity["data_availability"],
                    process_path=norm_path,
                    alert_type="Integrity",
                )
                if auto_update_baseline:
                    baseline_entry["mtime_utc"] = curr_mtime
                    baseline_entry["last_checked"] = get_utc_iso_timestamp()
                return finding, identity

            baseline_entry["last_checked"] = get_utc_iso_timestamp()
            return None, identity

    def check_missing_files(self, current_paths: Set[str]) -> List[Finding]:
        """Detect baseline files that were deleted/removed."""
        findings = []
        with self._lock:
            for baseline_path, info in list(self.baseline.items()):
                if baseline_path not in current_paths and not os.path.exists(baseline_path):
                    finding = Finding(
                        source="integrity",
                        message=f"FILE DELETED: {baseline_path} (present in baseline but missing from disk)",
                        severity="High",
                        confidence=0.95,
                        rule_or_detector_version="integrity:baseline_file_deleted@1.0.0",
                        response_status="alert_only",
                        evidence={
                            "path": baseline_path,
                            "expected_sha256": info.get("sha256"),
                            "last_known_sha256": info.get("sha256"),
                            "last_known_size_bytes": info.get("size_bytes"),
                            "first_seen": info.get("first_seen"),
                        },
                        data_availability={"file_access": "UNAVAILABLE:DELETED"},
                        process_path=baseline_path,
                        alert_type="Integrity",
                    )
                    findings.append(finding)
        return findings

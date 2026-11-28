import logging
import os
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

import yara

from finding import Finding
from normalizer import normalize_path

logger = logging.getLogger(__name__)

DEFAULT_MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB
DEFAULT_DEBOUNCE_SECONDS = 2.0
DEFAULT_BURST_THRESHOLD = 8
DEFAULT_BURST_WINDOW_SECONDS = 5.0


class RapidChangeGuard:
    """
    Guards against scan flooding, CPU starvation, and race conditions from rapidly changing files.
    - Debounces rapid events for the same file.
    - Detects change bursts.
    - Verifies file stability across reads.
    """

    def __init__(
        self,
        debounce_seconds: float = DEFAULT_DEBOUNCE_SECONDS,
        burst_threshold: int = DEFAULT_BURST_THRESHOLD,
        burst_window_seconds: float = DEFAULT_BURST_WINDOW_SECONDS,
    ):
        self.debounce_seconds = debounce_seconds
        self.burst_threshold = burst_threshold
        self.burst_window_seconds = burst_window_seconds
        self._last_scan_times: Dict[str, float] = {}
        self._event_timestamps: Dict[str, List[float]] = defaultdict(list)

    def should_throttle(self, file_path: str) -> Tuple[bool, str]:
        """
        Determine if scanning this file should be throttled.
        Returns: (should_throttle: bool, reason: str)
        """
        now = time.time()
        norm_path = os.path.abspath(file_path).lower()

        # Clean old timestamps outside burst window
        timestamps = [t for t in self._event_timestamps[norm_path] if now - t <= self.burst_window_seconds]
        timestamps.append(now)
        self._event_timestamps[norm_path] = timestamps

        # Burst detection
        if len(timestamps) > self.burst_threshold:
            return True, f"BURST_THROTTLED: {len(timestamps)} events in {self.burst_window_seconds}s"

        # Debounce check
        last_scan = self._last_scan_times.get(norm_path)
        if last_scan is not None and (now - last_scan) < self.debounce_seconds:
            return True, f"DEBOUNCED: Scanned {now - last_scan:.2f}s ago (min {self.debounce_seconds}s)"

        # Bounded memory maintenance: prune stale tracking dictionaries if size exceeds threshold
        if len(self._last_scan_times) > 3000:
            cutoff = now - 600.0
            self._last_scan_times = {k: v for k, v in self._last_scan_times.items() if v > cutoff}
            self._event_timestamps = defaultdict(
                list,
                {k: [t for t in v if now - t <= self.burst_window_seconds] for k, v in self._event_timestamps.items() if k in self._last_scan_times}
            )

        self._last_scan_times[norm_path] = now
        return False, "PROCEED"


def safe_read_file(
    file_path: str,
    max_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
    chunk_size: int = 65536,
) -> Tuple[Optional[bytes], str, Dict[str, str]]:
    """
    Safely read file contents with resource constraints, concurrent modification check,
    and granular error reporting.

    Returns: (content_bytes, status, data_availability)
    """
    norm_path, path_avail = normalize_path(file_path)
    avail = dict(path_avail)

    if not norm_path or path_avail.get("file_access") != "EXISTS":
        avail["file_read"] = "UNAVAILABLE:FILE_NOT_FOUND"
        return None, "UNAVAILABLE:FILE_NOT_FOUND", avail

    # Stat check before reading
    try:
        stat_before = os.stat(norm_path)
        file_size = stat_before.st_size
        avail["file_size"] = "AVAILABLE"
    except PermissionError:
        avail["file_read"] = "UNAVAILABLE:ACCESS_DENIED"
        return None, "UNAVAILABLE:ACCESS_DENIED", avail
    except OSError as exc:
        avail["file_read"] = f"UNAVAILABLE:OS_ERROR_{exc}"
        return None, f"UNAVAILABLE:OS_ERROR_{exc}", avail

    # Resource limit check
    if file_size > max_bytes:
        avail["file_read"] = f"UNAVAILABLE:EXCEEDS_SIZE_LIMIT_{file_size}_BYTES"
        return None, "UNAVAILABLE:EXCEEDS_SIZE_LIMIT", avail

    # Read content safely in chunks
    chunks = []
    total_read = 0
    try:
        with open(norm_path, "rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                chunks.append(chunk)
                total_read += len(chunk)
                if total_read > max_bytes:
                    avail["file_read"] = "UNAVAILABLE:EXCEEDED_SIZE_DURING_STREAM"
                    return None, "UNAVAILABLE:EXCEEDED_SIZE_DURING_STREAM", avail
    except PermissionError:
        avail["file_read"] = "UNAVAILABLE:ACCESS_DENIED"
        return None, "UNAVAILABLE:ACCESS_DENIED", avail
    except OSError as exc:
        avail["file_read"] = f"UNAVAILABLE:LOCKED_OR_ERROR_{exc}"
        return None, f"UNAVAILABLE:LOCKED_OR_ERROR_{exc}", avail

    content = b"".join(chunks)

    # Check for concurrent modification during read
    try:
        stat_after = os.stat(norm_path)
        if stat_after.st_mtime != stat_before.st_mtime or stat_after.st_size != stat_before.st_size:
            avail["file_read"] = "UNAVAILABLE:MODIFIED_DURING_READ"
            return None, "UNAVAILABLE:MODIFIED_DURING_READ", avail
    except OSError:
        pass

    avail["file_read"] = "AVAILABLE"
    return content, "AVAILABLE", avail


def safe_yara_scan(
    rules: yara.Rules,
    file_path: str,
    timeout_seconds: int = 10,
    max_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
) -> Tuple[List[Any], Dict[str, str]]:
    """
    Safely execute YARA scan on a file with size limits, execution timeouts,
    and post-scan stability verification.
    Returns: (matches, availability_dict)
    """
    avail: Dict[str, str] = {}
    norm_path, path_avail = normalize_path(file_path)
    avail.update(path_avail)

    if not norm_path or not os.path.exists(norm_path):
        avail["yara_scan"] = "UNAVAILABLE:FILE_NOT_FOUND"
        return [], avail

    try:
        stat_before = os.stat(norm_path)
        file_size = stat_before.st_size
        if file_size > max_size_bytes:
            avail["yara_scan"] = f"SKIPPED:EXCEEDS_SIZE_LIMIT_{file_size}_BYTES"
            return [], avail
    except OSError as exc:
        avail["yara_scan"] = f"UNAVAILABLE:STAT_ERROR_{exc}"
        return [], avail

    try:
        matches = rules.match(filepath=norm_path, timeout=timeout_seconds)

        # Post-scan stability check
        try:
            stat_after = os.stat(norm_path)
            if stat_after.st_mtime != stat_before.st_mtime or stat_after.st_size != stat_before.st_size:
                avail["yara_scan"] = "UNAVAILABLE:MODIFIED_DURING_SCAN"
            else:
                avail["yara_scan"] = "AVAILABLE"
        except OSError:
            avail["yara_scan"] = "UNAVAILABLE:DISAPPEARED_DURING_SCAN"

        return matches, avail
    except yara.TimeoutError:
        avail["yara_scan"] = f"UNAVAILABLE:TIMEOUT_EXCEEDED_{timeout_seconds}S"
        logger.warning("YARA scan timed out on %s (> %ds)", norm_path, timeout_seconds)
        return [], avail
    except (yara.Error, OSError) as exc:
        avail["yara_scan"] = f"UNAVAILABLE:YARA_ERROR_{exc}"
        logger.warning("YARA scan error on %s: %s", norm_path, exc)
        return [], avail

"""
Remote Audit Forwarding & Out-of-Band Telemetry Module (Phase 5).
Protects against local Administrator or SYSTEM compromise by streaming
HMAC-authenticated audit ledger records out-of-band to a remote SIEM or log collector.

Threat Boundary Mitigation:
A local adversary with root/SYSTEM privileges can rewrite user-mode process state,
but cannot rewrite records already forwarded and acknowledged by an independent remote collector.
"""

import collections
import hashlib
import hmac
import json
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from finding import get_utc_iso_timestamp
from tamper_evident_log import canonical_json


class RemoteAuditForwarder:
    """
    Asynchronously streams or spools audit ledger records to an out-of-band collector.
    Includes HMAC-SHA256 signature verification headers to guarantee event authenticity.
    """

    def __init__(
        self,
        enabled: bool = False,
        destination_url: str = "",
        shared_secret: Optional[bytes] = None,
        max_buffer_size: int = 500,
        sender_fn: Optional[Callable[[str, Dict[str, str]], bool]] = None,
    ):
        self.enabled = enabled
        self.destination_url = destination_url
        self.shared_secret = shared_secret or b"DEFAULT_REMOTE_FORWARDING_SECRET_KEY_2026"
        self.max_buffer_size = max_buffer_size
        self.sender_fn = sender_fn  # Optional custom transport for tests/mocking

        self.spool_buffer: collections.deque = collections.deque(maxlen=max_buffer_size)
        self.forwarded_count = 0
        self.spooled_count = 0
        self.error_count = 0
        self.last_forwarded_time: Optional[str] = None
        self.last_error: Optional[str] = None

    def sign_payload(self, canonical_payload: str) -> str:
        """Generate HMAC-SHA256 signature over canonical payload string."""
        h = hmac.new(self.shared_secret, canonical_payload.encode("utf-8"), hashlib.sha256)
        return h.hexdigest()

    def forward_record(
        self,
        record_type: str,
        sequence: int,
        record_hash: str,
        payload: Any,
    ) -> bool:
        """
        Package, sign, and forward an audit record out-of-band.
        Falls back to local bounded spool buffer if remote destination is unreachable.
        """
        if not self.enabled:
            return False

        message = {
            "forwarded_at": get_utc_iso_timestamp(),
            "sequence": sequence,
            "record_type": record_type,
            "record_hash": record_hash,
            "payload": payload,
        }
        raw_json = canonical_json(message)
        signature = self.sign_payload(raw_json)

        headers = {
            "Content-Type": "application/json",
            "X-HIDS-HMAC-SHA256": signature,
            "X-HIDS-Sequence": str(sequence),
        }

        # Attempt immediate dispatch
        delivered = False
        try:
            if self.sender_fn:
                delivered = self.sender_fn(raw_json, headers)
            elif self.destination_url:
                # Standard HTTP POST if requests or urllib is used
                delivered = self._http_post(self.destination_url, raw_json, headers)
            else:
                delivered = True  # Spool or dry-run mode
        except Exception as exc:
            self.error_count += 1
            self.last_error = f"Forwarding dispatch failed: {exc}"
            delivered = False

        if delivered:
            self.forwarded_count += 1
            self.last_forwarded_time = message["forwarded_at"]
            return True
        else:
            # Buffer for later retry
            self.spool_buffer.append((raw_json, headers))
            self.spooled_count += 1
            return False

    def flush_spool(self) -> int:
        """Retry dispatching spooled records when network connectivity is restored."""
        if not self.enabled or not self.spool_buffer:
            return 0

        flushed = 0
        items_to_send = list(self.spool_buffer)
        self.spool_buffer.clear()

        for raw_json, headers in items_to_send:
            try:
                success = False
                if self.sender_fn:
                    success = self.sender_fn(raw_json, headers)
                elif self.destination_url:
                    success = self._http_post(self.destination_url, raw_json, headers)

                if success:
                    flushed += 1
                    self.forwarded_count += 1
                    self.last_forwarded_time = get_utc_iso_timestamp()
                else:
                    self.spool_buffer.append((raw_json, headers))
            except Exception as exc:
                self.error_count += 1
                self.last_error = f"Spool flush error: {exc}"
                self.spool_buffer.append((raw_json, headers))
                break

        return flushed

    def _http_post(self, url: str, data: str, headers: Dict[str, str]) -> bool:
        """Internal HTTP POST using standard library urllib."""
        import urllib.request
        req = urllib.request.Request(
            url,
            data=data.encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return 200 <= resp.status < 300

    def get_status(self) -> Dict[str, Any]:
        """Return diagnostic health and buffering status."""
        if not self.enabled:
            status_str = "STOPPED"
        elif len(self.spool_buffer) >= self.max_buffer_size:
            status_str = "FAILED"
        elif len(self.spool_buffer) > 0:
            status_str = "DEGRADED"
        else:
            status_str = "ACTIVE"

        return {
            "enabled": self.enabled,
            "destination_url": self.destination_url,
            "status": status_str,
            "forwarded_count": self.forwarded_count,
            "spooled_count": len(self.spool_buffer),
            "total_spooled_historical": self.spooled_count,
            "error_count": self.error_count,
            "last_forwarded_time": self.last_forwarded_time,
            "last_error": self.last_error,
        }

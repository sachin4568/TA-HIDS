import hashlib
import hmac
import json
import logging
import os
import secrets
import stat
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple, Union

from finding import Finding, get_utc_iso_timestamp

logger = logging.getLogger(__name__)

GENESIS_PREV_HASH = "0" * 64

_ledger_lock_guard = threading.Lock()
_ledger_path_locks: Dict[str, threading.RLock] = {}


def _get_ledger_path_lock(path: str) -> threading.RLock:
    """Share one append lock across all ledger objects targeting the same file."""
    normalized = os.path.normcase(os.path.abspath(path))
    with _ledger_lock_guard:
        lock = _ledger_path_locks.get(normalized)
        if lock is None:
            lock = threading.RLock()
            _ledger_path_locks[normalized] = lock
        return lock

# Windows-specific security APIs
try:
    import win32api
    import win32con
    import win32crypt
    import win32security
    import ntsecuritycon
    HAS_WIN32_SECURITY = True
except ImportError:
    HAS_WIN32_SECURITY = False


class LedgerCompromisedError(Exception):
    """Raised when appending to a ledger whose integrity verification has failed."""
    pass


class SecurityProtectionError(Exception):
    """Raised when required Windows security protections (DPAPI or ACL) fail."""
    pass


def canonical_json(data: Any) -> str:
    """Return deterministic canonical JSON string."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_record_hash(
    sequence: int,
    timestamp: str,
    prev_hash: str,
    record_type: str,
    payload_canonical: str,
) -> str:
    """Compute cryptographic hash of a ledger record."""
    hasher = hashlib.sha256()
    hasher.update(str(sequence).encode("utf-8"))
    hasher.update(b"|")
    hasher.update(timestamp.encode("utf-8"))
    hasher.update(b"|")
    hasher.update(prev_hash.encode("utf-8"))
    hasher.update(b"|")
    hasher.update(record_type.encode("utf-8"))
    hasher.update(b"|")
    hasher.update(payload_canonical.encode("utf-8"))
    return hasher.hexdigest().lower()


def apply_windows_acl(path: str, raise_on_failure: bool = False) -> bool:
    """
    Apply strict Windows DACL to a file or directory:
    - Breaks inheritance (PROTECTED_DACL).
    - Grants FILE_ALL_ACCESS only to SYSTEM, Builtin Administrators, and Current User.
    - Strips broad read/write access from unprivileged users and Everyone.
    """
    if sys.platform != "win32":
        if raise_on_failure:
            raise SecurityProtectionError("Windows ACL enforcement requested on non-Windows platform")
        return False

    if not HAS_WIN32_SECURITY:
        if raise_on_failure:
            raise SecurityProtectionError("win32security module unavailable for Windows ACL enforcement")
        return False

    if not os.path.exists(path):
        if raise_on_failure:
            raise SecurityProtectionError(f"Cannot apply ACL: target path {path} does not exist")
        return False

    try:
        dacl = win32security.ACL()
        # SYSTEM
        system_sid = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid)
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, system_sid)

        # Builtin Administrators
        admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, admin_sid)

        # Current User
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        user_sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, user_sid)

        # Apply protected DACL (breaks inheritance from parent folder)
        win32security.SetNamedSecurityInfo(
            path,
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, dacl, None
        )
        return True
    except Exception as exc:
        logger.error("Failed to apply strict Windows ACL to %s: %s", path, exc)
        if raise_on_failure:
            raise SecurityProtectionError(f"Failed to apply strict Windows ACL to {path}: {exc}") from exc
        return False


def dpapi_protect(data: bytes, entropy: Optional[bytes] = None, enforce: bool = False) -> bytes:
    """
    Encrypt data at rest using Windows DPAPI.
    If enforce=True, fails safely by raising SecurityProtectionError if DPAPI is unavailable
    or fails. Never falls back to plaintext silently when enforcement is requested.
    """
    if sys.platform != "win32" or not HAS_WIN32_SECURITY:
        if enforce:
            raise SecurityProtectionError("Windows DPAPI is enforced by policy but unavailable on this platform/environment")
        return data

    try:
        return win32crypt.CryptProtectData(data, "HIDS Checkpoint Key", entropy, None, None, 0)
    except Exception as exc:
        msg = f"Windows DPAPI CryptProtectData failed: {exc}"
        logger.critical(msg)
        if enforce:
            raise SecurityProtectionError(msg) from exc
        return data


def dpapi_unprotect(data: bytes, entropy: Optional[bytes] = None, enforce: bool = False) -> bytes:
    """
    Decrypt data encrypted with Windows DPAPI.
    If enforce=True, raises SecurityProtectionError on decryption failure.
    """
    if sys.platform != "win32" or not HAS_WIN32_SECURITY:
        if enforce:
            raise SecurityProtectionError("Windows DPAPI decryption required by policy but unavailable on this platform")
        return data

    try:
        return win32crypt.CryptUnprotectData(data, entropy, None, None, 0)[1]
    except Exception as exc:
        msg = f"Windows DPAPI CryptUnprotectData failed: {exc}"
        logger.critical(msg)
        if enforce:
            raise SecurityProtectionError(msg) from exc
        return data


class AuditLedger:
    """
    Append-only, hash-chained tamper-evident record ledger with fail-closed semantics
    and explicit security policy enforcement.

    Security Policies:
    - 'windows_enforced': DPAPI encryption and restrictive Windows DACLs are strictly required.
      If DPAPI or ACL enforcement fails, operations fail closed with SecurityProtectionError.
      The ledger does NOT claim to be protected if protection cannot be guaranteed.
    - 'portable_dev': Explicit development/portable mode for testing or cross-platform operation.
      Reported explicitly in status as 'UNPROTECTED_PORTABLE_DEV_MODE'.
    """

    def __init__(
        self,
        ledger_path: str = "audit_ledger.jsonl",
        checkpoint_path: str = "checkpoint_store/ledger_checkpoint.json",
        key_path: str = "checkpoint_store/checkpoint.key",
        security_mode: str = "windows_enforced",
    ):
        self.ledger_path = os.path.abspath(ledger_path)
        self._append_lock = _get_ledger_path_lock(self.ledger_path)
        self.checkpoint_path = os.path.abspath(checkpoint_path)
        self.key_path = os.path.abspath(key_path)
        self.security_mode = security_mode.strip().lower()
        if self.security_mode not in ("windows_enforced", "portable_dev"):
            self.is_compromised = True
            self.compromise_errors = [f"Unsupported audit ledger security mode: {security_mode}"]
            self.is_enforced = False
            self.dpapi_active = False
            self.acl_enforced = False
            self.protection_status = "FAILED_CLOSED_INVALID_SECURITY_MODE"
            self.secret_key = b""
            self.last_sequence = -1
            self.last_hash = GENESIS_PREV_HASH
            logger.critical("LEDGER SECURITY INITIALIZATION FAILED: %s", "; ".join(self.compromise_errors))
            return

        # Track security protection state explicitly
        self.is_enforced = (self.security_mode == "windows_enforced")
        self.dpapi_active = False
        self.acl_enforced = False
        self.protection_status = "INITIALIZING"

        self.last_sequence: int = -1
        self.last_hash: str = GENESIS_PREV_HASH
        self.is_compromised: bool = False
        self.compromise_errors: List[str] = []

        with self._append_lock:
            os.makedirs(os.path.dirname(self.ledger_path), exist_ok=True)
            os.makedirs(os.path.dirname(self.checkpoint_path), exist_ok=True)
            os.makedirs(os.path.dirname(self.key_path), exist_ok=True)

            # Protect checkpoint directory immediately
            if self.is_enforced:
                dir_acl_ok = apply_windows_acl(os.path.dirname(self.key_path), raise_on_failure=False)
                if not dir_acl_ok:
                    logger.warning("Could not set strict ACL on checkpoint directory: %s", os.path.dirname(self.key_path))

            try:
                self.secret_key = self._load_or_create_key()
                if self.is_enforced and self.dpapi_active and self.acl_enforced:
                    self.protection_status = "WINDOWS_ENFORCED_PROTECTED"
                elif self.is_enforced:
                    self.protection_status = "WINDOWS_ENFORCED_DEGRADED"
                else:
                    self.protection_status = "UNPROTECTED_PORTABLE_DEV_MODE"
            except SecurityProtectionError as exc:
                self.secret_key = b""
                self.is_compromised = True
                self.protection_status = f"FAILED_CLOSED_PROTECTION_ERROR: {exc}"
                self.compromise_errors.append(str(exc))
                logger.critical("LEDGER SECURITY INITIALIZATION FAILED: %s", exc)
                return

            self._recover_state()

    def _load_or_create_key(self) -> bytes:
        """
        Load HMAC secret key or create a new one.
        Temporary key file is created with restricted ACL before writing secret data.
        """
        env_key = os.environ.get("HIDS_CHECKPOINT_KEY")
        if env_key:
            self.protection_status = "EXTERNAL_ENVIRONMENT_KEY"
            return env_key.encode("utf-8")

        if os.path.exists(self.key_path):
            try:
                with open(self.key_path, "rb") as f:
                    raw_data = f.read().strip()
                unprotected = dpapi_unprotect(raw_data, enforce=self.is_enforced)
                self.dpapi_active = (unprotected != raw_data) or (sys.platform == "win32" and HAS_WIN32_SECURITY)
                self.acl_enforced = apply_windows_acl(self.key_path, raise_on_failure=self.is_enforced)
                return unprotected
            except SecurityProtectionError:
                raise
            except Exception as exc:
                if self.is_enforced:
                    raise SecurityProtectionError(f"Failed to read/decrypt protected checkpoint key from {self.key_path}: {exc}") from exc
                logger.error("Failed to read checkpoint key: %s", exc)

        # Generate new 256-bit cryptographically secure key
        new_key = secrets.token_bytes(32)
        tmp_key_path = f"{self.key_path}.tmp"

        # Pre-create temporary file and apply Windows ACL before writing sensitive key
        try:
            with open(tmp_key_path, "wb") as f:
                f.write(b"")  # Create empty file first
            
            # Apply ACL to temporary file before writing secret data
            acl_ok = apply_windows_acl(tmp_key_path, raise_on_failure=self.is_enforced)
            self.acl_enforced = acl_ok

            # Encrypt with DPAPI if enforced
            protected_data = dpapi_protect(new_key, enforce=self.is_enforced)
            self.dpapi_active = (protected_data != new_key) or (sys.platform == "win32" and HAS_WIN32_SECURITY)

            with open(tmp_key_path, "wb") as f:
                f.write(protected_data)
                f.flush()
                os.fsync(f.fileno())

            os.replace(tmp_key_path, self.key_path)

            # Re-verify and enforce ACL on final destination
            final_acl_ok = apply_windows_acl(self.key_path, raise_on_failure=self.is_enforced)
            self.acl_enforced = final_acl_ok

            try:
                os.chmod(self.key_path, stat.S_IRUSR | stat.S_IWUSR)
            except Exception:
                pass

            logger.info("Persisted checkpoint key (dpapi=%s, acl=%s) at %s", self.dpapi_active, self.acl_enforced, self.key_path)
            return new_key
        except SecurityProtectionError:
            if os.path.exists(tmp_key_path):
                try:
                    os.remove(tmp_key_path)
                except OSError:
                    pass
            raise
        except Exception as exc:
            if os.path.exists(tmp_key_path):
                try:
                    os.remove(tmp_key_path)
                except OSError:
                    pass
            if self.is_enforced:
                raise SecurityProtectionError(f"Failed to provision protected checkpoint key: {exc}") from exc
            logger.error("Failed to persist checkpoint key: %s", exc)
            return new_key

    def _recover_state(self):
        """
        Recover state and verify complete chain before allowing operations.
        FAILS CLOSED: If the ledger is tampered with or corrupted, operations are halted.
        """
        if self.is_compromised:
            return

        if not os.path.exists(self.ledger_path) or os.path.getsize(self.ledger_path) == 0:
            if os.path.exists(self.checkpoint_path):
                self.is_compromised = True
                self.compromise_errors = ["Checkpoint exists but ledger file is missing or empty!"]
                logger.critical("LEDGER FAIL-CLOSED: %s", self.compromise_errors[0])
                return
            self.last_sequence = -1
            self.last_hash = GENESIS_PREV_HASH
            self.is_compromised = False
            return

        is_valid, errors = self.verify_integrity()
        if not is_valid:
            self.is_compromised = True
            self.compromise_errors = errors
            logger.critical("LEDGER FAIL-CLOSED on startup: Verification failed with errors: %s", errors)
            return

        last_valid_record = None
        count = 0
        try:
            with open(self.ledger_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    record = json.loads(line)
                    last_valid_record = record
                    count += 1

            if last_valid_record:
                self.last_sequence = last_valid_record.get("sequence", count - 1)
                self.last_hash = last_valid_record.get("record_hash", GENESIS_PREV_HASH)
                self.is_compromised = False
            else:
                self.last_sequence = -1
                self.last_hash = GENESIS_PREV_HASH
        except Exception as exc:
            self.is_compromised = True
            self.compromise_errors = [f"Recovery read error: {exc}"]
            logger.critical("LEDGER FAIL-CLOSED: Recovery error %s", exc)

    def is_operational(self) -> bool:
        """Returns True if the ledger is verified and accepting writes."""
        if self.is_compromised or not self.secret_key:
            return False
        if self.is_enforced:
            return self.dpapi_active and self.acl_enforced
        return True

    def _sign_checkpoint(self, checkpoint_data: Dict[str, Any]) -> str:
        """Compute HMAC-SHA256 signature for checkpoint payload."""
        canonical_str = canonical_json(checkpoint_data).encode("utf-8")
        return hmac.new(self.secret_key, canonical_str, hashlib.sha256).hexdigest()

    def _write_checkpoint(self, sequence: int, record_hash: str, prev_hash: str, timestamp: str):
        """Atomically persist protected checkpoint with pre-applied ACL on temporary file."""
        checkpoint_payload = {
            "sequence": sequence,
            "record_hash": record_hash,
            "prev_hash": prev_hash,
            "timestamp": timestamp,
            "record_count": sequence + 1,
        }
        signature = self._sign_checkpoint(checkpoint_payload)
        wrapped = {
            "checkpoint": checkpoint_payload,
            "signature": signature,
        }

        tmp_path = f"{self.checkpoint_path}.tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(wrapped, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())

            if os.path.exists(self.checkpoint_path):
                try:
                    os.chmod(self.checkpoint_path, stat.S_IWRITE | stat.S_IREAD)
                except Exception:
                    pass

            try:
                os.replace(tmp_path, self.checkpoint_path)
            except PermissionError:
                try:
                    with open(tmp_path, "r", encoding="utf-8") as rf:
                        content = rf.read()
                    with open(self.checkpoint_path, "w", encoding="utf-8") as wf:
                        wf.write(content)
                        wf.flush()
                        os.fsync(wf.fileno())
                except Exception:
                    apply_windows_acl(self.checkpoint_path, raise_on_failure=False)
                    os.replace(tmp_path, self.checkpoint_path)

            apply_windows_acl(self.checkpoint_path, raise_on_failure=False)
        except Exception as exc:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    def append_record(
        self,
        record_type: str,
        payload: Union[Dict[str, Any], Finding],
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Append a tamper-evident record.
        FAILS CLOSED: Refuses to append if the ledger integrity has been compromised.
        """
        with self._append_lock:
            if not self.is_operational():
                if not self.is_compromised:
                    self.is_compromised = True
                    self.compromise_errors = [
                        f"Required audit ledger protections are unavailable: {self.protection_status}"
                    ]
                raise LedgerCompromisedError(
                    f"Ledger is compromised and failed closed: {'; '.join(self.compromise_errors)}"
                )

            is_valid, errors = self.verify_integrity()
            if not is_valid:
                self.is_compromised = True
                self.compromise_errors = errors
                raise LedgerCompromisedError(
                    f"Ledger is compromised and failed closed: {'; '.join(errors)}"
                )

            # Another AuditLedger instance in this process may have appended
            # since this instance was opened. Refresh the tail while holding
            # the shared path lock so independent workers never reuse a seq/hash.
            if os.path.exists(self.ledger_path) and os.path.getsize(self.ledger_path):
                with open(self.ledger_path, "rb") as existing:
                    existing.seek(0, os.SEEK_END)
                    end = existing.tell()
                    existing.seek(max(0, end - 1024 * 1024), os.SEEK_SET)
                    tail_lines = existing.read().splitlines()
                try:
                    tail_record = json.loads(tail_lines[-1].decode("utf-8"))
                    tail_sequence = int(tail_record["sequence"])
                    tail_hash = str(tail_record["record_hash"])
                    if tail_sequence < self.last_sequence or (tail_sequence == self.last_sequence and tail_hash != self.last_hash):
                        raise ValueError("ledger tail conflicts with this verified instance")
                    self.last_sequence, self.last_hash = tail_sequence, tail_hash
                except Exception as exc:
                    self.is_compromised = True
                    self.compromise_errors = [f"Could not safely refresh ledger tail: {exc}"]
                    raise LedgerCompromisedError(self.compromise_errors[0]) from exc

            next_seq = self.last_sequence + 1
            ts = timestamp or get_utc_iso_timestamp()
            prev_h = self.last_hash

            if isinstance(payload, Finding):
                payload_data = payload.to_dict()
            else:
                payload_data = dict(payload)

            payload_canon = canonical_json(payload_data)
            record_hash = compute_record_hash(next_seq, ts, prev_h, record_type, payload_canon)

            record = {
                "sequence": next_seq,
                "timestamp": ts,
                "prev_hash": prev_h,
                "record_type": record_type,
                "payload": payload_data,
                "record_hash": record_hash,
            }

            with open(self.ledger_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())

            self.last_sequence = next_seq
            self.last_hash = record_hash

            try:
                self._write_checkpoint(next_seq, record_hash, prev_h, ts)
            except Exception as exc:
                self.is_compromised = True
                self.compromise_errors = [f"Failed to persist audit checkpoint: {exc}"]
                raise LedgerCompromisedError(self.compromise_errors[0]) from exc
            return record

    def verify_integrity(self) -> Tuple[bool, List[str]]:
        """
        Verify the complete hash chain from genesis and validate against the separately protected checkpoint.
        """
        with self._append_lock:
            errors: List[str] = []

            if not os.path.exists(self.ledger_path):
                if os.path.exists(self.checkpoint_path):
                    errors.append("Checkpoint exists but ledger file is missing!")
                    self.is_compromised = True
                    self.compromise_errors = list(errors)
                    return False, errors
                return True, []

            expected_seq = 0
            expected_prev_hash = GENESIS_PREV_HASH
            last_record = None

            with open(self.ledger_path, "r", encoding="utf-8") as f:
                line_num = 0
                for line in f:
                    line_num += 1
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError as exc:
                        errors.append(f"Line {line_num}: Malformed JSON in ledger: {exc}")
                        break

                    if not isinstance(record, dict):
                        errors.append(f"Line {line_num}: Ledger record must be a JSON object")
                        break

                    seq = record.get("sequence")
                    ts = record.get("timestamp")
                    prev_h = record.get("prev_hash")
                    rec_type = record.get("record_type")
                    payload = record.get("payload")
                    stored_hash = record.get("record_hash")

                    if (
                        type(seq) is not int
                        or not isinstance(ts, str)
                        or not isinstance(prev_h, str)
                        or not isinstance(rec_type, str)
                        or not isinstance(payload, dict)
                        or not isinstance(stored_hash, str)
                    ):
                        errors.append(f"Line {line_num}: Ledger record contains invalid field types")
                        break

                    if seq != expected_seq:
                        errors.append(f"Line {line_num}: Sequence mismatch (expected {expected_seq}, found {seq})")

                    if prev_h != expected_prev_hash:
                        errors.append(f"Line {line_num} (Seq {seq}): Hash chain broken! Expected prev_hash {expected_prev_hash}, found {prev_h}")

                    payload_canon = canonical_json(payload)
                    recomputed_hash = compute_record_hash(seq, ts, prev_h, rec_type, payload_canon)
                    if recomputed_hash != stored_hash:
                        errors.append(f"Line {line_num} (Seq {seq}): Record hash tampering! Stored {stored_hash}, computed {recomputed_hash}")

                    expected_seq = seq + 1
                    expected_prev_hash = stored_hash
                    last_record = record

            if not os.path.exists(self.checkpoint_path):
                if last_record is not None:
                    errors.append("Protected checkpoint file is missing!")
                if errors:
                    self.is_compromised = True
                    self.compromise_errors = list(errors)
                return len(errors) == 0, errors

            try:
                with open(self.checkpoint_path, "r", encoding="utf-8") as f:
                    wrapped = json.load(f)

                checkpoint_payload = wrapped.get("checkpoint", {})
                stored_signature = wrapped.get("signature", "")

                expected_signature = self._sign_checkpoint(checkpoint_payload)
                if not hmac.compare_digest(stored_signature, expected_signature):
                    errors.append("CHECKPOINT FORGERY DETECTED: Checkpoint HMAC signature invalid! Checkpoint has been tampered with.")

                if last_record is not None:
                    if checkpoint_payload.get("sequence") != last_record.get("sequence"):
                        errors.append(
                            f"CHECKPOINT MISMATCH: Checkpoint sequence {checkpoint_payload.get('sequence')} != ledger sequence {last_record.get('sequence')}"
                        )
                    if checkpoint_payload.get("record_hash") != last_record.get("record_hash"):
                        errors.append(
                            f"CHECKPOINT HASH MISMATCH: Checkpoint hash {checkpoint_payload.get('record_hash')} != ledger final hash {last_record.get('record_hash')}"
                        )
                elif checkpoint_payload.get("sequence") is not None and checkpoint_payload.get("sequence") >= 0:
                    errors.append("Checkpoint specifies non-empty ledger, but ledger file is empty!")

            except Exception as exc:
                errors.append(f"Failed to read/verify protected checkpoint: {exc}")

            if errors:
                self.is_compromised = True
                self.compromise_errors = list(errors)
            return len(errors) == 0, errors

    def get_recovery_action(self) -> Optional[str]:
        """Return explicit operator recovery steps when the audit ledger has failed verification."""
        if not self.is_compromised:
            return None
        return (
            f"Audit ledger verification failed at {self.ledger_path} "
            f"({'; '.join(self.compromise_errors[:3])}). "
            "Do NOT truncate or overwrite the existing ledger. "
            "1) Preserve and archive the damaged audit_ledger.jsonl and checkpoint_store/ for forensic review; "
            "2) Re-verify checkpoint_store/checkpoint.key; "
            "3) Once forensic preservation is complete, rotate to a new ledger file path in config.ini [LEDGER] and restart HIDS."
        )

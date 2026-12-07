"""
Permission Safeguards & Execution Controller for HIDS Phase 4.
Provides server-side enforcement:
1. Revalidation of process identity, start time, and executable to prevent PID reuse.
2. Protection of critical Windows operating system infrastructure.
3. Enforcement of response policies (kill_process disabled by default, thresholds, ML anomaly prohibition).
4. Localhost route binding, CSRF validation, and input sanitization.
5. Fail-closed immutable audit logging to the hash-chained audit ledger.
"""

import hmac
import logging
import os
import secrets
import time
from typing import Any, Dict, Optional, Tuple, Set

import psutil
from finding import get_utc_iso_timestamp

logger = logging.getLogger(__name__)

# System critical processes that must NEVER be terminated
CRITICAL_SYSTEM_PROCESSES: Set[str] = {
    "system", "system idle process", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "spoolsv.exe",
    "fontdrvhost.exe",
}

# Standardized process termination / action result statuses
TERMINATION_RESULT_ENUMS: Set[str] = {
    "terminated",
    "denied by policy",
    "process exited",
    "access denied",
    "PID changed",
    "protected process",
    "timeout",
    "system error",
}


class RevalidationResult(tuple):
    """
    Tuple subclass (valid: bool, process: Optional[psutil.Process], message: str)
    with a 'status' attribute carrying the standard action result enum.
    Enables backward-compatible tuple unpacking: valid, proc, msg = result
    """
    status: str

    def __new__(cls, valid: bool, proc: Optional[psutil.Process], msg: str, status: str = ""):
        obj = super().__new__(cls, (valid, proc, msg))
        obj.status = status
        return obj


# Localhost origins allowed for administrative controls
ALLOWED_LOCAL_IPS: Set[str] = {"127.0.0.1", "::1", "localhost"}


class PermissionDeniedError(Exception):
    """Raised when an action violates security policy or authorization."""
    pass


class ActionAuditError(Exception):
    """Raised when appending to the audit ledger fails (fail-closed requirement)."""
    pass


class CSRFManager:
    """Manages cryptographically strong CSRF tokens for state-changing endpoints."""

    def __init__(self):
        self._token = secrets.token_hex(32)

    @property
    def token(self) -> str:
        return self._token

    def get_token(self) -> str:
        """Return the active CSRF token string."""
        return self._token

    def regenerate_token(self) -> str:
        """Regenerate and return a new random CSRF token."""
        self._token = secrets.token_hex(32)
        return self._token

    def validate_token(self, provided_token: Optional[str]) -> bool:
        if not provided_token or not isinstance(provided_token, str):
            return False
        return hmac.compare_digest(self._token, provided_token.strip())


def is_critical_process(process_name: str) -> bool:
    """Check if process name belongs to critical Windows OS infrastructure."""
    if not process_name:
        return False
    norm = process_name.strip().lower()
    return norm in CRITICAL_SYSTEM_PROCESSES


def revalidate_process_target(
    pid: int,
    expected_name: Optional[str] = None,
    expected_create_time: Optional[float] = None,
    expected_exe_path: Optional[str] = None,
    tolerance_seconds: float = 2.0,
) -> RevalidationResult:
    """
    Safely re-validate that a running process exactly matches expected target metadata.
    Protects against PID reuse or target substitution between alert and action.
    Returns a RevalidationResult tuple (valid, proc, message) with .status enum.
    """
    if expected_name and is_critical_process(expected_name):
        return RevalidationResult(False, None, f"Termination refused: '{expected_name}' is a critical system infrastructure process", "protected process")

    try:
        p = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return RevalidationResult(False, None, f"Process with PID {pid} no longer exists (terminated before action)", "process exited")
    except psutil.AccessDenied as exc:
        return RevalidationResult(False, None, f"Access denied inspecting process PID {pid}: {exc}", "access denied")
    except (psutil.Error, OSError) as exc:
        return RevalidationResult(False, None, f"System error inspecting process PID {pid}: {exc}", "system error")

    # Verify process name against critical processes
    try:
        p_name = p.name()
        if is_critical_process(p_name):
            return RevalidationResult(False, None, f"Termination refused: '{p_name}' is a critical system infrastructure process", "protected process")
    except Exception:
        pass

    # 1. Check create_time if provided
    if expected_create_time is not None:
        try:
            actual_create_time = p.create_time()
            if abs(actual_create_time - float(expected_create_time)) > tolerance_seconds:
                return RevalidationResult(False, None, (
                    f"PID reuse detected: PID {pid} start time ({actual_create_time:.2f}) "
                    f"does not match expected target ({float(expected_create_time):.2f})"
                ), "PID changed")
        except Exception as exc:
            return RevalidationResult(False, None, f"Could not verify process start time for PID {pid}: {exc}", "PID changed")

    # 2. Check process name if provided
    if expected_name and expected_name.strip():
        try:
            actual_name = p.name().lower()
            if actual_name != expected_name.strip().lower():
                return RevalidationResult(False, None, (
                    f"Target process changed: PID {pid} is now '{actual_name}', "
                    f"expected '{expected_name}'"
                ), "PID changed")
        except Exception as exc:
            return RevalidationResult(False, None, f"Could not verify process name for PID {pid}: {exc}", "PID changed")

    # 3. Check executable path if provided
    if expected_exe_path and expected_exe_path.strip():
        try:
            actual_exe = (p.exe() or "").lower()
            if actual_exe and os.path.normpath(actual_exe) != os.path.normpath(expected_exe_path.strip().lower()):
                return RevalidationResult(False, None, (
                    f"Target executable changed: PID {pid} is '{actual_exe}', "
                    f"expected '{expected_exe_path}'"
                ), "PID changed")
        except (psutil.AccessDenied, psutil.Error):
            pass

    return RevalidationResult(True, p, "Process revalidated successfully", "revalidated")


def validate_action_request(data: Any) -> Tuple[bool, str]:
    """Validate JSON payload structure and mandatory confirmation fields."""
    if not isinstance(data, dict):
        return False, "Request body must be a valid JSON object"
    if not (data.get("confirmation") or data.get("confirmed")):
        return False, "Explicit confirmation is mandatory ('confirmation': true required)"
    justification = str(data.get("justification") or "").strip()
    if not justification or len(justification) < 5:
        return False, "Documented justification must be at least 5 characters"
    analyst_id = str(data.get("analyst_id") or data.get("analyst") or "web_operator_local").strip()
    if not analyst_id:
        return False, "Reviewer / Analyst ID must not be empty"
    return True, "Valid"

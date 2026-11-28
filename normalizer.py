import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
import psutil

try:
    import win32api
except ImportError:
    win32api = None


def normalize_timestamp(val: Any = None) -> Tuple[str, str]:
    """
    Normalize timestamp to ISO-8601 UTC string with 'Z' suffix.
    Returns: (normalized_timestamp_str, availability_status)
    """
    if val is None or val == "":
        dt = datetime.now(timezone.utc)
        return dt.isoformat().replace("+00:00", "Z"), "AVAILABLE"

    # Unix epoch timestamp (int or float)
    if isinstance(val, (int, float)):
        try:
            dt = datetime.fromtimestamp(val, tz=timezone.utc)
            return dt.isoformat().replace("+00:00", "Z"), "AVAILABLE"
        except (ValueError, OSError, OverflowError):
            fallback = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            return fallback, "UNAVAILABLE:INVALID_EPOCH_TIMESTAMP"

    if isinstance(val, datetime):
        if val.tzinfo is None:
            dt = val.replace(tzinfo=timezone.utc)
        else:
            dt = val.astimezone(timezone.utc)
        return dt.isoformat().replace("+00:00", "Z"), "AVAILABLE"

    if isinstance(val, str):
        val = val.strip()
        formats = [
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
        ]
        clean_val = val.replace("Z", "").replace("+00:00", "")
        for fmt in formats:
            try:
                dt = datetime.strptime(clean_val, fmt).replace(tzinfo=timezone.utc)
                return dt.isoformat().replace("+00:00", "Z"), "AVAILABLE"
            except ValueError:
                continue

    fallback = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return fallback, f"UNAVAILABLE:UNPARSEABLE_TIMESTAMP_{str(val)[:30]}"


def normalize_path(raw_path: Optional[str]) -> Tuple[Optional[str], Dict[str, str]]:
    """
    Normalize filesystem path:
    - Resolves environment variables (%TEMP%, etc.)
    - Expands user home (~)
    - Converts Windows short (8.3) names to long names
    - Resolves symlinks, NTFS directory junctions, and reparse points via Path.resolve()
    - Standardizes separators and drive casing
    - Returns: (normalized_path, availability_dict)
    """
    availability: Dict[str, str] = {}
    if not raw_path or not str(raw_path).strip():
        availability["file_path"] = "UNAVAILABLE:EMPTY_OR_NONE"
        return None, availability

    path_str = str(raw_path).strip()

    try:
        path_str = os.path.expandvars(os.path.expanduser(path_str))
    except Exception as exc:
        availability["path_expansion"] = f"UNAVAILABLE:EXPANSION_FAILED_{exc}"

    if path_str.startswith("\\\\?\\"):
        path_str = path_str[4:]

    try:
        path_str = os.path.normpath(path_str)
        abs_path = os.path.abspath(path_str)

        # On Windows, resolve 8.3 short paths if win32api is available
        if win32api and sys.platform == "win32" and os.path.exists(abs_path):
            try:
                abs_path = win32api.GetLongPathName(abs_path)
            except Exception:
                pass

        # Resolve NTFS junctions, symlinks, and reparse points to true physical target
        try:
            resolved_obj = Path(abs_path).resolve(strict=False)
            resolved_path = str(resolved_obj)
            if resolved_path.lower() != abs_path.lower():
                availability["symlink_resolved"] = "TRUE"
                availability["symlink_target"] = resolved_path
            abs_path = resolved_path
        except Exception as exc:
            availability["symlink_resolution"] = f"UNAVAILABLE:RESOLVE_FAILED_{exc}"

        # Normalize Windows drive letter to uppercase (e.g., C:\)
        if len(abs_path) >= 2 and abs_path[1] == ":":
            abs_path = abs_path[0].upper() + abs_path[1:]

        availability["file_path"] = "AVAILABLE"
        if os.path.exists(abs_path):
            availability["file_access"] = "EXISTS"
        else:
            availability["file_access"] = "UNAVAILABLE:NOT_FOUND_ON_DISK"

        return abs_path, availability
    except Exception as exc:
        availability["file_path"] = f"UNAVAILABLE:NORMALIZATION_FAILED_{exc}"
        return path_str, availability


def normalize_hash(raw_hash: Optional[str], expected_type: str = "sha256") -> Tuple[Optional[str], str]:
    """
    Normalize cryptographic hash:
    - Strips whitespace
    - Lowercases
    - Validates expected hexadecimal length (sha256=64, md5=32, sha1=40)
    Returns: (normalized_hash_or_none, availability_status)
    """
    if not raw_hash or not str(raw_hash).strip():
        return None, "UNAVAILABLE:EMPTY_OR_NONE"

    cleaned = str(raw_hash).strip().lower()

    expected_lengths = {
        "sha256": 64,
        "md5": 32,
        "sha1": 40,
    }

    req_len = expected_lengths.get(expected_type.lower())
    if req_len is not None:
        if len(cleaned) != req_len or not re.fullmatch(r"[0-9a-f]+", cleaned):
            return None, f"UNAVAILABLE:INVALID_{expected_type.upper()}_FORMAT"

    return cleaned, "AVAILABLE"


def normalize_process_details(
    pid: Optional[int],
    name: Optional[str] = None,
    path: Optional[str] = None,
    command_line: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Normalize process metadata with explicit visibility gap tracking.
    Inspects live process via psutil if PID is provided, recording when
    attributes are unavailable due to permission (AccessDenied) or early termination (NoSuchProcess).
    """
    details: Dict[str, Any] = {
        "pid": pid,
        "parent_pid": None,
        "process_name": name or "",
        "process_path": path or "",
        "command_line": command_line or "",
        "command_line_args": [],
        "username": None,
        "create_time": None,
        "data_availability": {},
    }

    if pid is None or pid < 0:
        details["data_availability"]["pid"] = "UNAVAILABLE:NO_PID_SPECIFIED"
        return details

    details["data_availability"]["pid"] = "AVAILABLE"

    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        details["data_availability"]["process"] = "UNAVAILABLE:NO_SUCH_PROCESS"
        return details
    except psutil.AccessDenied:
        details["data_availability"]["process"] = "UNAVAILABLE:ACCESS_DENIED"
        return details
    except psutil.ZombieProcess:
        details["data_availability"]["process"] = "UNAVAILABLE:ZOMBIE_PROCESS"
        return details
    except Exception as exc:
        details["data_availability"]["process"] = f"UNAVAILABLE:PROCESS_QUERY_ERROR_{exc}"
        return details

    # Process Name
    try:
        proc_name = proc.name()
        details["process_name"] = proc_name or details["process_name"]
        details["data_availability"]["process_name"] = "AVAILABLE" if proc_name else "UNAVAILABLE:EMPTY"
    except (psutil.AccessDenied, psutil.NoSuchProcess) as exc:
        details["data_availability"]["process_name"] = f"UNAVAILABLE:{type(exc).__name__}"

    # Executable Path
    try:
        proc_exe = proc.exe()
        if proc_exe:
            norm_exe, avail = normalize_path(proc_exe)
            details["process_path"] = norm_exe or proc_exe
            details["data_availability"]["process_path"] = "AVAILABLE"
        else:
            details["data_availability"]["process_path"] = "UNAVAILABLE:EMPTY"
    except psutil.AccessDenied:
        details["data_availability"]["process_path"] = "UNAVAILABLE:ACCESS_DENIED"
    except psutil.NoSuchProcess:
        details["data_availability"]["process_path"] = "UNAVAILABLE:NO_SUCH_PROCESS"
    except Exception as exc:
        details["data_availability"]["process_path"] = f"UNAVAILABLE:QUERY_ERROR_{exc}"

    # Parent PID
    try:
        details["parent_pid"] = proc.ppid()
        details["data_availability"]["parent_pid"] = "AVAILABLE"
    except (psutil.AccessDenied, psutil.NoSuchProcess) as exc:
        details["data_availability"]["parent_pid"] = f"UNAVAILABLE:{type(exc).__name__}"

    # Command Line
    try:
        cmdline_list = proc.cmdline()
        if cmdline_list:
            details["command_line_args"] = cmdline_list
            details["command_line"] = " ".join(cmdline_list)
            details["data_availability"]["command_line"] = "AVAILABLE"
        else:
            details["data_availability"]["command_line"] = "UNAVAILABLE:EMPTY_OR_UNREADABLE"
    except psutil.AccessDenied:
        details["data_availability"]["command_line"] = "UNAVAILABLE:ACCESS_DENIED"
    except psutil.NoSuchProcess:
        details["data_availability"]["command_line"] = "UNAVAILABLE:NO_SUCH_PROCESS"
    except Exception as exc:
        details["data_availability"]["command_line"] = f"UNAVAILABLE:QUERY_ERROR_{exc}"

    # Username / Account
    try:
        details["username"] = proc.username()
        details["data_availability"]["username"] = "AVAILABLE"
    except (psutil.AccessDenied, psutil.NoSuchProcess) as exc:
        details["data_availability"]["username"] = f"UNAVAILABLE:{type(exc).__name__}"
    except Exception as exc:
        details["data_availability"]["username"] = f"UNAVAILABLE:QUERY_ERROR_{exc}"

    # Create Time
    try:
        create_raw = proc.create_time()
        iso_ts, status = normalize_timestamp(create_raw)
        details["create_time"] = iso_ts
        details["data_availability"]["create_time"] = status
    except (psutil.AccessDenied, psutil.NoSuchProcess) as exc:
        details["data_availability"]["create_time"] = f"UNAVAILABLE:{type(exc).__name__}"

    return details

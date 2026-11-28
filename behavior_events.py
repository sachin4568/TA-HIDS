"""
Standardized Behavior Event Model and Visibility Tracker for HIDS Phase 3.
Provides consistent event representations for Process, Registry, File Activity,
and Network Observations with explicit field-level data availability and sensor health tracking.
"""

import ipaddress
import logging
import os
import re
import socket
import sys
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

import psutil
from finding import get_normalized_hostname, get_utc_iso_timestamp
from normalizer import normalize_path, normalize_process_details

logger = logging.getLogger(__name__)

# Known suspicious extensions often associated with ransomware encryption
RANSOMWARE_SUSPICIOUS_EXTENSIONS = {
    ".locked", ".crypto", ".crypt", ".enc", ".encrypted", ".locky",
    ".wnry", ".wcry", ".wannacry", ".phobos", ".dharma", ".stop",
    ".makop", ".blackcat", ".alphv", ".royal", ".lockbit",
}


def is_private_or_loopback_ip(ip_str: Optional[str]) -> bool:
    """Check if an IP address string is loopback, link-local, or RFC 1918 private."""
    if not ip_str or ip_str in ("127.0.0.1", "::1", "localhost", "0.0.0.0", ""):
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback or ip_obj.is_link_local:
            return True
        # Treat RFC 5737 documentation test networks (frequently used in threat intel/tests) as external
        if any(ip_obj in net for net in [
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
        ]):
            return False
        return ip_obj.is_private
    except ValueError:
        return False


class BehaviorEvent:
    """Base class for all standardized behavior events."""

    def __init__(
        self,
        event_type: str,
        timestamp: Optional[str] = None,
        host: Optional[str] = None,
        data_availability: Optional[Dict[str, str]] = None,
    ):
        self.event_id = uuid.uuid4().hex
        self.event_type = event_type
        self.timestamp = timestamp or get_utc_iso_timestamp()
        self.host = host or get_normalized_hostname()
        self.data_availability: Dict[str, str] = data_availability or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "host": self.host,
            "data_availability": dict(self.data_availability),
        }


class ProcessEvent(BehaviorEvent):
    """
    Standardized Process Start, Execution, or Lineage Event.
    Captures process details, parent context, command line, user, binary hash,
    and associated network sockets.
    """

    def __init__(
        self,
        pid: int,
        name: str,
        exe_path: Optional[str] = None,
        command_line: str = "",
        command_line_args: Optional[List[str]] = None,
        parent_pid: Optional[int] = None,
        parent_name: Optional[str] = None,
        parent_exe_path: Optional[str] = None,
        parent_command_line: Optional[str] = None,
        username: Optional[str] = None,
        sha256: Optional[str] = None,
        signer: Optional[str] = None,
        is_elevated: Optional[bool] = None,
        start_time: Optional[str] = None,
        active_connections: Optional[List[Dict[str, Any]]] = None,
        timestamp: Optional[str] = None,
        data_availability: Optional[Dict[str, str]] = None,
    ):
        super().__init__(
            event_type="process_start",
            timestamp=timestamp or start_time,
            data_availability=data_availability or {},
        )
        self.pid = pid
        self.name = (name or "").lower()
        self.exe_path = exe_path
        self.command_line = command_line or ""
        self.command_line_args = command_line_args or []
        self.parent_pid = parent_pid
        self.parent_name = (parent_name or "").lower() if parent_name else None
        self.parent_exe_path = parent_exe_path
        self.parent_command_line = parent_command_line or ""
        self.username = username
        self.sha256 = sha256
        self.signer = signer
        self.is_elevated = is_elevated
        self.start_time = start_time or self.timestamp
        self.active_connections: List[Dict[str, Any]] = active_connections or []

    @classmethod
    def from_pid(cls, pid: int, sensor_health: Optional["SensorHealthTracker"] = None) -> Optional["ProcessEvent"]:
        """Safely extract process details and ancestry context from a live PID."""
        data_avail: Dict[str, str] = {}
        try:
            p = psutil.Process(pid)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            if sensor_health:
                sensor_health.record_missed_event("process_already_terminated")
            return None
        except psutil.AccessDenied:
            if sensor_health:
                sensor_health.record_access_denied("process_open")
            data_avail["process_access"] = "UNAVAILABLE:ACCESS_DENIED"
            return cls(
                pid=pid,
                name="unknown_access_denied",
                data_availability=data_avail,
            )

        name = ""
        try:
            name = p.name()
            data_avail["process_name"] = "AVAILABLE"
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            data_avail["process_name"] = "UNAVAILABLE:ACCESS_DENIED"

        exe_path = None
        try:
            exe_path = p.exe()
            data_avail["process_path"] = "AVAILABLE" if exe_path else "UNAVAILABLE:EMPTY"
        except psutil.AccessDenied:
            data_avail["process_path"] = "UNAVAILABLE:ACCESS_DENIED"
            if sensor_health:
                sensor_health.record_access_denied("process_exe")
        except (psutil.NoSuchProcess, OSError):
            data_avail["process_path"] = "UNAVAILABLE:PROCESS_EXITED"

        cmdline_str = ""
        cmdline_args = []
        try:
            cmdline_args = p.cmdline()
            cmdline_str = " ".join(cmdline_args)
            data_avail["command_line"] = "AVAILABLE"
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            data_avail["command_line"] = "UNAVAILABLE:ACCESS_DENIED"

        parent_pid = None
        parent_name = None
        parent_exe = None
        parent_cmd = None
        try:
            parent_pid = p.ppid()
            if parent_pid and parent_pid > 0:
                data_avail["parent_pid"] = "AVAILABLE"
                try:
                    parent_proc = psutil.Process(parent_pid)
                    parent_name = parent_proc.name()
                    data_avail["parent_name"] = "AVAILABLE"
                    try:
                        parent_exe = parent_proc.exe()
                        data_avail["parent_exe"] = "AVAILABLE"
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        data_avail["parent_exe"] = "UNAVAILABLE:ACCESS_DENIED"
                    try:
                        parent_cmd = " ".join(parent_proc.cmdline())
                        data_avail["parent_cmd"] = "AVAILABLE"
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        data_avail["parent_cmd"] = "UNAVAILABLE:ACCESS_DENIED"
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    data_avail["parent_name"] = "UNAVAILABLE:PARENT_EXITED_OR_DENIED"
            else:
                data_avail["parent_pid"] = "UNAVAILABLE:ROOT_PROCESS"
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            data_avail["parent_pid"] = "UNAVAILABLE:ACCESS_DENIED"

        username = None
        try:
            username = p.username()
            data_avail["username"] = "AVAILABLE"
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            data_avail["username"] = "UNAVAILABLE:ACCESS_DENIED"

        start_time_iso = None
        try:
            c_time = p.create_time()
            from datetime import datetime, timezone
            start_time_iso = get_utc_iso_timestamp(datetime.fromtimestamp(c_time, timezone.utc))
            data_avail["start_time"] = "AVAILABLE"
        except Exception:
            data_avail["start_time"] = "UNAVAILABLE:ERROR"

        # Connections for this PID
        conns = []
        try:
            conn_list = p.net_connections(kind="inet") if hasattr(p, "net_connections") else p.connections(kind="inet")
            for c in conn_list:
                r_ip = getattr(c.raddr, "ip", None) if getattr(c, "raddr", None) else None
                r_port = getattr(c.raddr, "port", None) if getattr(c, "raddr", None) else None
                conns.append({
                    "fd": c.fd,
                    "proto": "tcp" if c.type == socket.SOCK_STREAM else "udp",
                    "local_ip": c.laddr.ip if getattr(c, "laddr", None) else None,
                    "local_port": c.laddr.port if getattr(c, "laddr", None) else None,
                    "remote_ip": r_ip,
                    "remote_port": r_port,
                    "status": c.status,
                    "is_outbound": bool(r_ip and not is_private_or_loopback_ip(r_ip)),
                })
            data_avail["connections"] = "AVAILABLE"
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            data_avail["connections"] = "UNAVAILABLE:ACCESS_DENIED"
        except (RuntimeError, OSError, psutil.Error, Exception) as conn_exc:
            data_avail["connections"] = f"UNAVAILABLE:{type(conn_exc).__name__.upper()}"
            if sensor_health:
                sensor_health.record_missed_event("socket_inspection_failed", str(conn_exc))

        # Normalize paths
        norm_path = None
        if exe_path:
            norm_path, _ = normalize_path(exe_path)

        norm_parent_path = None
        if parent_exe:
            norm_parent_path, _ = normalize_path(parent_exe)

        return cls(
            pid=pid,
            name=name,
            exe_path=norm_path or exe_path,
            command_line=cmdline_str,
            command_line_args=cmdline_args,
            parent_pid=parent_pid,
            parent_name=parent_name,
            parent_exe_path=norm_parent_path or parent_exe,
            parent_command_line=parent_cmd or "",
            username=username,
            start_time=start_time_iso,
            active_connections=conns,
            data_availability=data_avail,
        )

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update({
            "pid": self.pid,
            "name": self.name,
            "exe_path": self.exe_path,
            "command_line": self.command_line,
            "command_line_args": self.command_line_args,
            "parent_pid": self.parent_pid,
            "parent_name": self.parent_name,
            "parent_exe_path": self.parent_exe_path,
            "parent_command_line": self.parent_command_line,
            "username": self.username,
            "sha256": self.sha256,
            "signer": self.signer,
            "is_elevated": self.is_elevated,
            "start_time": self.start_time,
            "active_connections": self.active_connections,
        })
        return d


class RegistryEvent(BehaviorEvent):
    """
    Standardized Windows Registry Modification or Persistence Event.
    Captures hive, key path, value name, value data, previous data, and attributing PID.
    """

    def __init__(
        self,
        hive: str,
        key_path: str,
        value_name: Optional[str] = None,
        value_data: Optional[str] = None,
        previous_data: Optional[str] = None,
        action: str = "set_value",
        process_pid: Optional[int] = None,
        process_name: Optional[str] = None,
        timestamp: Optional[str] = None,
        data_availability: Optional[Dict[str, str]] = None,
        pid: Optional[int] = None,
    ):
        super().__init__(
            event_type="registry_change",
            timestamp=timestamp,
            data_availability=data_availability or {},
        )
        self.hive = hive.upper().strip()
        self.key_path = key_path.strip()
        self.full_key = f"{self.hive}\\{self.key_path}" if self.hive else self.key_path
        self.value_name = value_name
        self.value_data = value_data
        self.previous_data = previous_data
        self.action = action
        self.process_pid = process_pid if process_pid is not None else pid
        self.process_name = process_name

        if not self.data_availability:
            self.data_availability = {
                "registry_key": "AVAILABLE",
                "value_name": "AVAILABLE" if value_name is not None else "UNAVAILABLE:NOT_SPECIFIED",
                "value_data": "AVAILABLE" if value_data is not None else "UNAVAILABLE:NOT_SPECIFIED",
                "previous_data": "AVAILABLE" if previous_data is not None else "UNAVAILABLE:NO_PREVIOUS",
                "process_attribution": "AVAILABLE" if process_pid is not None else "UNAVAILABLE:POLLING_MODEL",
            }

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update({
            "hive": self.hive,
            "key_path": self.key_path,
            "full_key": self.full_key,
            "value_name": self.value_name,
            "value_data": self.value_data,
            "previous_data": self.previous_data,
            "action": self.action,
            "process_pid": self.process_pid,
            "pid": self.process_pid,
            "process_name": self.process_name,
        })
        return d


class FileActivityEvent(BehaviorEvent):
    """
    Standardized File Activity Event (Creation, Modification, Deletion, Rename).
    Tracks file attributes, hashes, rate indicators, and potential ransomware extensions.
    """

    def __init__(
        self,
        file_path: str,
        action: str = "modified",
        size_bytes: int = 0,
        sha256: Optional[str] = None,
        md5: Optional[str] = None,
        timestamp: Optional[str] = None,
        data_availability: Optional[Dict[str, str]] = None,
    ):
        super().__init__(
            event_type="file_activity",
            timestamp=timestamp,
            data_availability=data_availability or {},
        )
        norm, path_avail = normalize_path(file_path)
        self.file_path = norm or file_path
        self.action = action
        self.size_bytes = size_bytes
        self.sha256 = sha256
        self.md5 = md5

        _, ext = os.path.splitext(self.file_path.lower())
        self.extension = ext
        self.is_suspicious_extension = ext in RANSOMWARE_SUSPICIOUS_EXTENSIONS

        if not self.data_availability:
            self.data_availability = dict(path_avail)
            self.data_availability["file_sha256"] = "AVAILABLE" if sha256 else "UNAVAILABLE:NOT_COMPUTED"
            self.data_availability["file_action"] = "AVAILABLE"

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update({
            "file_path": self.file_path,
            "action": self.action,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "md5": self.md5,
            "extension": self.extension,
            "is_suspicious_extension": self.is_suspicious_extension,
        })
        return d


class NetworkEvent(BehaviorEvent):
    """
    Standardized Network Connection Observation.
    Records socket protocol, local/remote endpoints, connection state, and attributing PID.
    """

    def __init__(
        self,
        pid: int,
        proto: str = "tcp",
        local_ip: str = "127.0.0.1",
        local_port: int = 0,
        remote_ip: Optional[str] = None,
        remote_port: Optional[int] = None,
        status: str = "ESTABLISHED",
        process_name: Optional[str] = None,
        process_path: Optional[str] = None,
        timestamp: Optional[str] = None,
        data_availability: Optional[Dict[str, str]] = None,
    ):
        super().__init__(
            event_type="network_connection",
            timestamp=timestamp,
            data_availability=data_availability or {},
        )
        self.pid = pid
        self.proto = proto.lower()
        self.local_ip = local_ip
        self.local_port = local_port
        self.remote_ip = remote_ip
        self.remote_port = remote_port
        self.status = status
        self.process_name = process_name
        self.process_path = process_path
        self.is_outbound = bool(remote_ip and not is_private_or_loopback_ip(remote_ip))

        if not self.data_availability:
            self.data_availability = {
                "local_endpoint": "AVAILABLE",
                "remote_endpoint": "AVAILABLE" if remote_ip else "UNAVAILABLE:NO_REMOTE",
                "process_pid": "AVAILABLE",
                "process_name": "AVAILABLE" if process_name else "UNAVAILABLE:UNRESOLVED",
            }

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update({
            "pid": self.pid,
            "proto": self.proto,
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "status": self.status,
            "process_name": self.process_name,
            "process_path": self.process_path,
            "is_outbound": self.is_outbound,
        })
        return d


class SensorHealthTracker:
    """
    Monitors sensor operational status, visibility limits, access denials, and telemetry gaps.
    Ensures missing visibility (e.g. AccessDenied on protected processes or crashed threads) is explicitly accounted for.
    """

    def __init__(self):
        self.sensors_enabled = {
            "filesystem": True,
            "processes": True,
            "registry": True,
            "network": True,
            "signatures": True,
            "integrity": True,
            "periodic_scans": True,
        }
        self.sensor_states = {
            "filesystem": "STOPPED",
            "processes": "STOPPED",
            "registry": "STOPPED",
            "network": "ACTIVE",
            "signatures": "ACTIVE",
            "integrity": "ACTIVE",
            "periodic_scans": "STOPPED",
        }
        self.sensor_state_reasons: Dict[str, str] = {}
        self.access_denied_counts: Dict[str, int] = {}
        self.access_denied_events: List[Dict[str, Any]] = []
        self.missed_events_counts: Dict[str, int] = {}
        self.sensor_errors: List[Dict[str, Any]] = []
        self.start_time = get_utc_iso_timestamp()

    def set_sensor_state(self, sensor_name: str, state: str, reason: str = ""):
        self.sensor_states[sensor_name] = state
        if reason:
            self.sensor_state_reasons[sensor_name] = reason
        elif sensor_name in self.sensor_state_reasons and state in ("ACTIVE", "STOPPED"):
            self.sensor_state_reasons.pop(sensor_name, None)

    def record_access_denied(self, operation: str, target: Any = None, note: str = ""):
        self.access_denied_counts[operation] = self.access_denied_counts.get(operation, 0) + 1
        self.access_denied_events.append({
            "timestamp": get_utc_iso_timestamp(),
            "operation": operation,
            "target": target,
            "note": note,
        })
        if len(self.access_denied_events) > 100:
            self.access_denied_events = self.access_denied_events[-100:]

    def record_missed_event(self, reason: str, note: str = ""):
        self.missed_events_counts[reason] = self.missed_events_counts.get(reason, 0) + 1

    def record_sensor_error(self, sensor_name: str, error_msg: str, exc_info: Any = None):
        self.sensor_errors.append({
            "timestamp": get_utc_iso_timestamp(),
            "sensor": sensor_name,
            "error": str(error_msg),
            "exc_info": str(exc_info) if exc_info else None,
        })
        if len(self.sensor_errors) > 100:
            self.sensor_errors = self.sensor_errors[-100:]

    def get_health_status(self) -> Dict[str, Any]:
        """Return comprehensive sensor health summary."""
        total_denials = sum(self.access_denied_counts.values())
        has_failed_sensor = any(s == "FAILED" for s in self.sensor_states.values())
        has_degraded_sensor = any(s == "DEGRADED" for s in self.sensor_states.values())
        is_degraded = has_failed_sensor or has_degraded_sensor or total_denials > 50 or len(self.sensor_errors) > 10

        status_str = "FAILED" if has_failed_sensor else ("DEGRADED" if is_degraded else "HEALTHY")

        reasons = []
        for s_name, reason in self.sensor_state_reasons.items():
            reasons.append(f"{s_name}: {reason}")
        if total_denials > 50:
            reasons.append(f"Excessive access denials ({total_denials}) across monitored objects")
        if len(self.sensor_errors) > 10:
            reasons.append(f"Elevated sensor error count ({len(self.sensor_errors)} errors recorded)")

        return {
            "status": status_str,
            "is_healthy": (status_str == "HEALTHY"),
            "uptime_since": self.start_time,
            "sensors_enabled": dict(self.sensors_enabled),
            "sensor_states": dict(self.sensor_states),
            "degraded_reasons": reasons,
            "access_denied_counts": dict(self.access_denied_counts),
            "access_denied_events": list(self.access_denied_events),
            "total_access_denials": total_denials,
            "missed_events_counts": dict(self.missed_events_counts),
            "sensor_errors": list(self.sensor_errors),
            "recent_errors_count": len(self.sensor_errors),
            "recent_errors": list(self.sensor_errors[-5:]),
            "visibility_limitations_note": (
                "Windows polling model provides snapshot visibility. Ephemeral processes "
                "(< interval) or protected system processes with AccessDenied may have partial "
                "or unavailable telemetry as documented in data_availability."
            ),
        }

    get_status = get_health_status


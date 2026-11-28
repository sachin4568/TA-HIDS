"""
Windows Lifecycle Telemetry & Event Correlation Module (Phase 5).
Integrates Windows Event Log / Sysmon / Security Audit process lifecycle events
to eliminate ephemeral process visibility gaps inherent in snapshot polling.

Supported Event Sources:
- Microsoft-Windows-Sysmon/Operational:
    Event ID 1: Process Creation (CommandLine, ParentImage, ParentCommandLine, Hashes, User)
    Event ID 5: Process Termination
- Security (Audit Process Creation):
    Event ID 4688: Process Creation (NewProcessName, CommandLine, CreatorProcessId)
    Event ID 4689: Process Exit

Features:
- Fallback Resilience: Snapshot polling remains active; lifecycle telemetry augments it.
- Attribution & Evidence: Retains event ID, provider channel, record timestamp, and hash context.
- Health Tracking: Reports ACTIVE, DEGRADED, or FAILED if the event log channel is unreadable or stopped.
"""

import os
import re
import socket
import threading
import time
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple

from finding import Finding, get_normalized_hostname, get_utc_iso_timestamp
from normalizer import normalize_path
from behavior_events import ProcessEvent, SensorHealthTracker

try:
    import win32evtlog
    WIN32EVTLOG_AVAILABLE = True
except ImportError:
    WIN32EVTLOG_AVAILABLE = False


class ProcessLifecycleEvent:
    """
    Standardized process lifecycle event derived from kernel or event telemetry (Sysmon/Security).
    """

    def __init__(
        self,
        event_id: int,
        event_source: str,
        channel: str,
        action: str,  # "process_created" | "process_terminated"
        pid: int,
        image_path: str,
        command_line: str = "",
        parent_pid: Optional[int] = None,
        parent_image: Optional[str] = None,
        parent_command_line: str = "",
        user: Optional[str] = None,
        hashes: Optional[Dict[str, str]] = None,
        timestamp: Optional[str] = None,
        record_id: Optional[int] = None,
        data_availability: Optional[Dict[str, str]] = None,
    ):
        self.event_id = event_id
        self.event_source = event_source
        self.channel = channel
        self.action = action
        self.pid = pid
        self.image_path = image_path
        self.command_line = command_line or ""
        self.parent_pid = parent_pid
        self.parent_image = parent_image
        self.parent_command_line = parent_command_line or ""
        self.user = user
        self.hashes = hashes or {}
        self.timestamp = timestamp or get_utc_iso_timestamp()
        self.record_id = record_id
        self.data_availability = data_availability or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_source": self.event_source,
            "channel": self.channel,
            "action": self.action,
            "pid": self.pid,
            "image_path": self.image_path,
            "command_line": self.command_line,
            "parent_pid": self.parent_pid,
            "parent_image": self.parent_image,
            "parent_command_line": self.parent_command_line,
            "user": self.user,
            "hashes": dict(self.hashes),
            "timestamp": self.timestamp,
            "record_id": self.record_id,
            "data_availability": dict(self.data_availability),
        }

    def to_process_event(self) -> ProcessEvent:
        """Convert lifecycle record into standard ProcessEvent for detector pipeline."""
        p_name = os.path.basename(self.image_path) if self.image_path else "unknown"
        p_parent_name = os.path.basename(self.parent_image) if self.parent_image else None
        sha256 = self.hashes.get("SHA256") or self.hashes.get("sha256")

        return ProcessEvent(
            pid=self.pid,
            name=p_name,
            exe_path=self.image_path,
            command_line=self.command_line,
            parent_pid=self.parent_pid,
            parent_name=p_parent_name,
            parent_exe_path=self.parent_image,
            parent_command_line=self.parent_command_line,
            username=self.user,
            sha256=sha256,
            start_time=self.timestamp,
            timestamp=self.timestamp,
            data_availability=dict(self.data_availability),
        )


class WindowsLifecycleTelemetryCollector:
    """
    Collects and parses Windows process lifecycle events (Sysmon / Security).
    Maintains health status and surfaces event loss or access errors.
    """

    DEFAULT_SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
    DEFAULT_SECURITY_CHANNEL = "Security"

    def __init__(
        self,
        enabled: bool = False,
        preferred_channel: str = DEFAULT_SYSMON_CHANNEL,
        fallback_channel: str = DEFAULT_SECURITY_CHANNEL,
        health_tracker: Optional[SensorHealthTracker] = None,
    ):
        self.enabled = enabled
        self.preferred_channel = preferred_channel
        self.fallback_channel = fallback_channel
        self.health_tracker = health_tracker
        self.active_channel: Optional[str] = None
        self.is_channel_accessible = False
        self.last_record_id: Optional[int] = None
        self.events_processed = 0
        self.process_creates = 0
        self.process_terminations = 0
        self.error_count = 0
        self.last_error: Optional[str] = None
        self.last_event_time: Optional[str] = None
        self._running = False
        self.worker_thread: Optional[threading.Thread] = None
        self._callback: Optional[Callable[[ProcessLifecycleEvent], None]] = None

        if self.enabled:
            self._probe_channel_availability()

    def start_collection(self, callback: Optional[Callable[[ProcessLifecycleEvent], None]] = None) -> bool:
        """Start background polling thread for Windows lifecycle events."""
        if not self.enabled:
            return False
        if self._running and self.worker_thread and self.worker_thread.is_alive():
            return True

        self._running = True
        self._callback = callback

        def _collector_worker():
            if self.health_tracker:
                self.health_tracker.set_sensor_state("lifecycle_telemetry", "ACTIVE")
            while self._running:
                try:
                    if self.is_channel_accessible and self.active_channel:
                        self._poll_channel_events()
                except Exception as exc:
                    self.error_count += 1
                    self.last_error = f"Lifecycle collector error: {exc}"
                    if self.health_tracker:
                        self.health_tracker.record_sensor_error("lifecycle_telemetry", str(exc))
                time.sleep(2.0)
            if self.health_tracker:
                self.health_tracker.set_sensor_state("lifecycle_telemetry", "STOPPED")

        self.worker_thread = threading.Thread(target=_collector_worker, daemon=True, name="LifecycleTelemetry")
        self.worker_thread.start()
        return True

    def stop_collection(self) -> bool:
        """Stop background event collector thread."""
        self._running = False
        if self.worker_thread and self.worker_thread.is_alive():
            self.worker_thread.join(timeout=2.0)
        self.worker_thread = None
        if self.health_tracker:
            self.health_tracker.set_sensor_state("lifecycle_telemetry", "STOPPED")
        return True

    def _poll_channel_events(self):
        """Poll channel for new process lifecycle events using win32evtlog."""
        if not WIN32EVTLOG_AVAILABLE or not self.active_channel:
            return
        try:
            flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
            query = win32evtlog.EvtQuery(self.active_channel, flags, "*[System[(EventID=1 or EventID=5 or EventID=4688 or EventID=4689)]]")
            events = win32evtlog.EvtNext(query, 10)
            for ev_handle in events:
                xml = win32evtlog.EvtRender(ev_handle, win32evtlog.EvtRenderEventXml)
                parsed = self.process_event_record(xml)
                if parsed and self._callback:
                    self._callback(parsed)
        except Exception:
            pass

    def _probe_channel_availability(self) -> bool:
        """Check if Sysmon or Security channels exist and are queryable."""
        if not WIN32EVTLOG_AVAILABLE:
            self.is_channel_accessible = False
            self.active_channel = None
            self.last_error = "win32evtlog module not available"
            if self.health_tracker:
                self.health_tracker.set_sensor_state(
                    "lifecycle_telemetry", "FAILED", "win32evtlog module not available"
                )
            return False

        # Try preferred channel (Sysmon)
        for ch in [self.preferred_channel, self.fallback_channel]:
            try:
                handle = win32evtlog.EvtQuery(ch, win32evtlog.EvtQueryChannelPath, None, None)
                if handle:
                    self.active_channel = ch
                    self.is_channel_accessible = True
                    if self.health_tracker:
                        self.health_tracker.set_sensor_state("lifecycle_telemetry", "ACTIVE")
                    return True
            except Exception as exc:
                self.last_error = f"Channel {ch} unavailable: {exc}"

        self.is_channel_accessible = False
        self.active_channel = None
        if self.health_tracker:
            self.health_tracker.set_sensor_state(
                "lifecycle_telemetry",
                "DEGRADED",
                f"Neither {self.preferred_channel} nor {self.fallback_channel} queryable: {self.last_error}",
            )
        return False

    def parse_sysmon_xml(self, xml_str: str) -> Optional[ProcessLifecycleEvent]:
        """Parse Sysmon Event 1 (Process Create) or Event 5 (Process Terminate) XML."""
        try:
            # Strip namespaces for simpler parsing
            xml_clean = re.sub(r'xmlns="[^"]+"', '', xml_str)
            root = ET.fromstring(xml_clean)

            system_elem = root.find("System")
            if system_elem is None:
                return None

            event_id_elem = system_elem.find("EventID")
            if event_id_elem is None or not event_id_elem.text:
                return None

            event_id = int(event_id_elem.text)
            if event_id not in (1, 5):
                return None  # Only process creation and termination

            record_id_elem = system_elem.find("EventRecordID")
            record_id = int(record_id_elem.text) if record_id_elem is not None and record_id_elem.text else None

            time_elem = system_elem.find("TimeCreated")
            event_ts = time_elem.attrib.get("SystemTime") if time_elem is not None else get_utc_iso_timestamp()

            event_data = root.find("EventData")
            data_map: Dict[str, str] = {}
            if event_data is not None:
                for d in event_data.findall("Data"):
                    name = d.attrib.get("Name")
                    if name:
                        data_map[name] = d.text or ""

            # Extract fields
            pid = int(data_map.get("ProcessId") or 0)
            image = data_map.get("Image") or ""
            user = data_map.get("User")

            if event_id == 1:
                cmdline = data_map.get("CommandLine") or ""
                parent_pid = int(data_map.get("ParentProcessId") or 0) if data_map.get("ParentProcessId") else None
                parent_image = data_map.get("ParentImage")
                parent_cmdline = data_map.get("ParentCommandLine") or ""

                # Parse hashes: e.g. "SHA256=xxx,MD5=yyy"
                hashes_dict = {}
                hash_str = data_map.get("Hashes") or ""
                for pair in hash_str.split(","):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        hashes_dict[k.strip().upper()] = v.strip()

                return ProcessLifecycleEvent(
                    event_id=1,
                    event_source="Sysmon",
                    channel=self.preferred_channel,
                    action="process_created",
                    pid=pid,
                    image_path=image,
                    command_line=cmdline,
                    parent_pid=parent_pid,
                    parent_image=parent_image,
                    parent_command_line=parent_cmdline,
                    user=user,
                    hashes=hashes_dict,
                    timestamp=event_ts,
                    record_id=record_id,
                    data_availability={"process_lifecycle": "AVAILABLE:SYSMON"},
                )

            elif event_id == 5:
                return ProcessLifecycleEvent(
                    event_id=5,
                    event_source="Sysmon",
                    channel=self.preferred_channel,
                    action="process_terminated",
                    pid=pid,
                    image_path=image,
                    user=user,
                    timestamp=event_ts,
                    record_id=record_id,
                    data_availability={"process_lifecycle": "AVAILABLE:SYSMON"},
                )

        except Exception as exc:
            self.error_count += 1
            self.last_error = f"Sysmon XML parse error: {exc}"
            return None

        return None

    def parse_security_xml(self, xml_str: str) -> Optional[ProcessLifecycleEvent]:
        """Parse Security Event 4688 (Process Create) or Event 4689 (Process Exit) XML."""
        try:
            xml_clean = re.sub(r'xmlns="[^"]+"', '', xml_str)
            root = ET.fromstring(xml_clean)

            system_elem = root.find("System")
            if system_elem is None:
                return None

            event_id_elem = system_elem.find("EventID")
            if event_id_elem is None or not event_id_elem.text:
                return None

            event_id = int(event_id_elem.text)
            if event_id not in (4688, 4689):
                return None

            record_id_elem = system_elem.find("EventRecordID")
            record_id = int(record_id_elem.text) if record_id_elem is not None and record_id_elem.text else None

            time_elem = system_elem.find("TimeCreated")
            event_ts = time_elem.attrib.get("SystemTime") if time_elem is not None else get_utc_iso_timestamp()

            event_data = root.find("EventData")
            data_map: Dict[str, str] = {}
            if event_data is not None:
                for d in event_data.findall("Data"):
                    name = d.attrib.get("Name")
                    if name:
                        data_map[name] = d.text or ""

            # In Event 4688, PID is often in hex e.g. "0x12a4"
            def parse_hex_or_int(val: str) -> int:
                if not val:
                    return 0
                val = val.strip()
                return int(val, 16) if val.startswith(("0x", "0X")) else int(val)

            if event_id == 4688:
                pid = parse_hex_or_int(data_map.get("NewProcessId") or "0")
                image = data_map.get("NewProcessName") or ""
                cmdline = data_map.get("CommandLine") or ""
                parent_pid = parse_hex_or_int(data_map.get("ProcessId") or "0")
                parent_image = data_map.get("ParentProcessName")
                user = data_map.get("SubjectUserName")

                return ProcessLifecycleEvent(
                    event_id=4688,
                    event_source="Security",
                    channel="Security",
                    action="process_created",
                    pid=pid,
                    image_path=image,
                    command_line=cmdline,
                    parent_pid=parent_pid,
                    parent_image=parent_image,
                    user=user,
                    timestamp=event_ts,
                    record_id=record_id,
                    data_availability={"process_lifecycle": "AVAILABLE:SECURITY_AUDIT"},
                )

            elif event_id == 4689:
                pid = parse_hex_or_int(data_map.get("ProcessId") or "0")
                image = data_map.get("ProcessName") or ""
                user = data_map.get("SubjectUserName")

                return ProcessLifecycleEvent(
                    event_id=4689,
                    event_source="Security",
                    channel="Security",
                    action="process_terminated",
                    pid=pid,
                    image_path=image,
                    user=user,
                    timestamp=event_ts,
                    record_id=record_id,
                    data_availability={"process_lifecycle": "AVAILABLE:SECURITY_AUDIT"},
                )

        except Exception as exc:
            self.error_count += 1
            self.last_error = f"Security XML parse error: {exc}"
            return None

        return None

    def process_event_record(self, raw_xml: str) -> Optional[ProcessLifecycleEvent]:
        """Inspect and parse an event record XML into a ProcessLifecycleEvent."""
        event: Optional[ProcessLifecycleEvent] = None
        if "Sysmon" in raw_xml or self.active_channel == self.preferred_channel:
            event = self.parse_sysmon_xml(raw_xml)
        if event is None and ("4688" in raw_xml or "4689" in raw_xml or self.active_channel == "Security"):
            event = self.parse_security_xml(raw_xml)

        if event:
            self.events_processed += 1
            self.last_event_time = event.timestamp
            if event.action == "process_created":
                self.process_creates += 1
            else:
                self.process_terminations += 1

        return event

    def get_status(self) -> Dict[str, Any]:
        """Return diagnostic health and status summary for telemetry sensor."""
        if not self.enabled:
            status_str = "STOPPED"
            reasons = ["Telemetry collector disabled in configuration"]
        elif not self.is_channel_accessible:
            status_str = "DEGRADED"
            reasons = [self.last_error or "Channel query access unavailable"]
        else:
            status_str = "ACTIVE"
            reasons = []

        return {
            "enabled": self.enabled,
            "active_channel": self.active_channel,
            "channel_accessible": self.is_channel_accessible,
            "status": status_str,
            "reasons": reasons,
            "events_processed": self.events_processed,
            "process_creates": self.process_creates,
            "process_terminations": self.process_terminations,
            "error_count": self.error_count,
            "last_error": self.last_error,
            "last_event_time": self.last_event_time,
        }

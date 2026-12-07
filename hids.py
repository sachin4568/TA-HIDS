import os
import sys
import platform
import ctypes
import time
import json
import shutil
import threading
import uuid
import hashlib
import zipfile
import winreg
import win32api
import win32con
import win32security
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import yara
import configparser
import logging
from logging.handlers import RotatingFileHandler
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple
from flask import Flask, jsonify, render_template, request, Response

from log_database import LogDatabaseManager
from permission_safeguards import (
    CSRFManager,
    revalidate_process_target,
    is_critical_process,
    validate_action_request,
    CRITICAL_SYSTEM_PROCESSES,
)
from finding import Finding, get_normalized_hostname, get_utc_iso_timestamp
from normalizer import normalize_path, normalize_process_details, normalize_hash, normalize_timestamp
from file_integrity import FileIntegrityManager, compute_file_identity
try:
    from tamper_evident_log import AuditLedger, LedgerCompromisedError, SecurityProtectionError, apply_windows_acl
except ImportError:
    from tamper_evident_log import AuditLedger, LedgerCompromisedError, SecurityProtectionError
    apply_windows_acl = lambda p, raise_on_failure=False: False
from internal_integrity import InternalIntegrityMonitor
from resource_guard import RapidChangeGuard, safe_read_file, safe_yara_scan
from signature_manager import SignatureManager
from apk_inspector import BoundedAPKInspector, is_apk_structure
from threat_scoring import ThreatScorer, AlertDeduplicator
from behavior_events import (
    BehaviorEvent,
    ProcessEvent,
    RegistryEvent,
    FileActivityEvent,
    NetworkEvent,
    SensorHealthTracker,
)
from behavior_detectors import (
    ProcessAncestryDetector,
    RansomwareBurstDetector,
    PersistenceDetector,
    NetworkCorrelationDetector,
)
from baseline_manager import BaselineManager
from incident_correlator import (
    IncidentCorrelator,
    ResponsePolicyEngine,
    CorrelatedIncident,
    CRITICAL_SYSTEM_PROCESS_WHITELIST,
)
from event_telemetry import WindowsLifecycleTelemetryCollector, ProcessLifecycleEvent
from quarantine_manager import QuarantineManager
from audit_forwarder import RemoteAuditForwarder
from ml_pipeline import MLDetectionPipeline

class SafeRotatingFileHandler(RotatingFileHandler):
    """Windows-safe RotatingFileHandler that tolerates locked backup files during rollover."""
    def doRollover(self):
        try:
            super().doRollover()
        except (PermissionError, OSError):
            pass

# Configure logging
log_handler = SafeRotatingFileHandler('hids.log', maxBytes=1_000_000, backupCount=3)
logging.basicConfig(
    handlers=[log_handler],
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

app = Flask(__name__, template_folder='templates', static_folder='static')
_response_policy_update_lock = threading.RLock()

# Windows API Process Monitoring
class ProcessMonitor:
    def __init__(self):
        self.last_processes = set()

    def get_process_list(self):
        """Return process IDs visible to the current user."""
        return {proc.pid for proc in psutil.process_iter()}

    def get_process_name(self, pid):
        if not pid:
            return None
        try:
            return psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def get_process_info(self, pid):
        try:
            process = psutil.Process(pid)
            info = process.as_dict(attrs=['name', 'exe', 'ppid', 'cmdline'])
            return {
                'name': info.get('name') or '',
                'path': info.get('exe'),
                'parent_pid': info.get('ppid'),
                'command_line': ' '.join(info.get('cmdline') or [])
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def detect_new_processes(self):
        current_processes = self.get_process_list()
        new_processes = current_processes - self.last_processes
        self.last_processes = current_processes
        return new_processes

    def get_parent_pid(self, pid):
        try:
            return psutil.Process(pid).ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

# Enable SeDebugPrivilege
def enable_privilege(privilege_name):
    try:
        flags = win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), flags)
        privilege_id = win32security.LookupPrivilegeValue(None, privilege_name)
        win32security.AdjustTokenPrivileges(token, False, [(privilege_id, win32con.SE_PRIVILEGE_ENABLED)])
        logging.info(f"Privilege {privilege_name} enabled successfully")
        return True
    except Exception as e:
        logging.error(f"Failed to enable privilege {privilege_name}: {str(e)}")
        return False

class RegistryMonitor:
    def __init__(self, hids):
        self.hids = hids
        raw_keys = hids.config.get('ANOMALY', 'suspicious_registry_keys', fallback='')
        self.suspicious_keys = [value.strip() for value in raw_keys.split(',') if value.strip()]

    def _registry_keys(self):
        roots = {
            'HKLM': winreg.HKEY_LOCAL_MACHINE,
            'HKEY_LOCAL_MACHINE': winreg.HKEY_LOCAL_MACHINE,
            'HKCU': winreg.HKEY_CURRENT_USER,
            'HKEY_CURRENT_USER': winreg.HKEY_CURRENT_USER,
            'HKU': winreg.HKEY_USERS,
            'HKEY_USERS': winreg.HKEY_USERS
        }
        result = []
        for value in self.suspicious_keys:
            hive, separator, subkey = value.partition('\\')
            if separator and hive.upper() in roots:
                result.append((value, roots[hive.upper()], subkey))
            else:
                logging.warning('Ignoring unsupported registry path: %s', value)
        return result

    @staticmethod
    def _last_write_time(root, subkey):
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                return winreg.QueryInfoKey(key)[2]
        except FileNotFoundError:
            return None

    @staticmethod
    def _read_registry_values(root, subkey):
        values = {}
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                num_vals = winreg.QueryInfoKey(key)[1]
                for i in range(num_vals):
                    try:
                        v_name, v_data, _ = winreg.EnumValue(key, i)
                        values[str(v_name)] = str(v_data)
                    except OSError:
                        pass
        except OSError:
            pass
        return values

    def monitor_registry(self):
        registry_keys = self._registry_keys()
        last_write = {}
        last_values = {}
        for name, root, subkey in registry_keys:
            try:
                last_write[name] = self._last_write_time(root, subkey)
                last_values[name] = self._read_registry_values(root, subkey)
            except OSError as exc:
                last_write[name] = None
                last_values[name] = {}
                logging.warning('Initial registry check failed for %s: %s', name, exc)
                self.hids.sensor_health.record_sensor_error('registry', f'{name}: {exc}')
        logging.info('Registry monitor started (%d configured keys)', len(registry_keys))
        self.hids.sensor_health.set_sensor_state('registry', 'ACTIVE')
        interval = int(self.hids.config.get('MONITORING', 'registry_check_interval', fallback=5))
        try:
            while self.hids.monitoring_active and not self.hids.stop_event.is_set():
                for name, root, subkey in registry_keys:
                    try:
                        current = self._last_write_time(root, subkey)
                        previous = last_write.get(name)
                        if current is not None and previous is not None and current != previous:
                            current_vals = self._read_registry_values(root, subkey)
                            prev_vals = last_values.get(name, {})
                            hive, _, subkey_str = name.partition('\\')

                            # Identify changed or new values
                            changed_any = False
                            for v_name, v_data in current_vals.items():
                                if v_name not in prev_vals or prev_vals[v_name] != v_data:
                                    changed_any = True
                                    reg_event = RegistryEvent(
                                        hive=hive,
                                        key_path=subkey_str,
                                        value_name=v_name,
                                        value_data=v_data,
                                        previous_data=prev_vals.get(v_name),
                                        action="set_value",
                                    )
                                    # Check specialized persistence detector
                                    p_finding = self.hids.persistence_detector.analyze_registry(reg_event)
                                    if p_finding:
                                        self.hids.record_finding(p_finding)
                                        self.hids.incident_correlator.correlate(p_finding)

                                    # Update or check baseline
                                    if self.hids.baseline_manager.is_learning:
                                        self.hids.baseline_manager.record_persistence_observation(name, v_name, v_data)
                                    else:
                                        anomalies = self.hids.baseline_manager.check_persistence_anomalies(name, v_name, v_data)
                                        if anomalies:
                                            anom_finding = Finding(
                                                source="registry",
                                                message=f"ANOMALOUS REGISTRY PERSISTENCE: {'; '.join(anomalies)}",
                                                severity="High",
                                                confidence=0.85,
                                                rule_or_detector_version="detector:persistence_anomaly@3.0.0",
                                                response_status="alert_only",
                                                evidence={"key": name, "value": v_name, "data": v_data, "anomalies": anomalies},
                                                data_availability={"registry_access": "AVAILABLE"},
                                                alert_type="Registry",
                                            )
                                            self.hids.record_finding(anom_finding)
                                            self.hids.incident_correlator.correlate(anom_finding)

                            if not changed_any:
                                finding = Finding(
                                    source="registry",
                                    message=f'SUSPICIOUS REGISTRY MODIFICATION: {name}',
                                    severity="Medium",
                                    confidence=0.8,
                                    rule_or_detector_version="detector:registry_modification@2.0.0",
                                    response_status="alert_only",
                                    evidence={
                                        'registry_path': name,
                                        'previous_last_write': previous,
                                        'current_last_write': current,
                                    },
                                    data_availability={'registry_access': 'AVAILABLE'},
                                    alert_type='Registry',
                                )
                                self.hids.record_finding(finding)
                                self.hids.incident_correlator.correlate(finding)

                            last_values[name] = current_vals
                        last_write[name] = current
                    except OSError as exc:
                        logging.warning('Registry check failed for %s: %s', name, exc)
                        self.hids.sensor_health.record_sensor_error('registry', f'{name}: {exc}')
                self.hids.stop_event.wait(interval)
        except Exception as loop_exc:
            logging.error('Registry monitor loop encountered fatal error: %s', loop_exc)
            self.hids.sensor_health.record_sensor_error('registry', f'Fatal loop error: {loop_exc}')
            self.hids.sensor_health.set_sensor_state('registry', 'FAILED', str(loop_exc))
        finally:
            self.hids.sensor_health.set_sensor_state('registry', 'STOPPED')

class HIDS:
    def __init__(self, config_file: Optional[str] = None):
        explicit_config = config_file is not None
        self.config_file = config_file or os.environ.get('HIDS_CONFIG_FILE') or 'config.ini'
        self.config = configparser.ConfigParser()
        if not os.path.exists(self.config_file):
            if not explicit_config and self.config_file != 'config.ini' and os.path.exists('config.ini'):
                logging.warning("Config file %s not found, falling back to config.ini", self.config_file)
                self.config_file = 'config.ini'
        self.config.read(self.config_file, encoding='utf-8-sig')
        self.monitoring_active = False
        self._alerts_cleared_in_session = False
        self._session_cleared_epoch = None
        enable_privilege(win32con.SE_DEBUG_NAME)

        # Security mode configuration
        self.security_mode = self.config.get('LEDGER', 'security_mode', fallback='windows_enforced')

        # Tamper-evident hash-chained ledger and protected checkpoint
        default_dir = os.path.dirname(os.path.abspath(self.config_file)) if explicit_config else '.'
        ledger_path = (
            self.config.get('LEDGER', 'ledger_path', fallback=None)
            or self.config.get('LEDGER', 'ledger_file', fallback=None)
            or os.path.join(default_dir, 'audit_ledger.jsonl')
        )
        checkpoint_path = (
            self.config.get('LEDGER', 'checkpoint_path', fallback=None)
            or self.config.get('LEDGER', 'checkpoint_file', fallback=None)
            or os.path.join(default_dir, 'checkpoint_store', 'ledger_checkpoint.json')
        )
        key_path = (
            self.config.get('LEDGER', 'key_path', fallback=None)
            or self.config.get('LEDGER', 'checkpoint_key_file', fallback=None)
            or os.path.join(default_dir, 'checkpoint_store', 'checkpoint.key')
        )
        self.audit_ledger = AuditLedger(
            ledger_path=ledger_path,
            checkpoint_path=checkpoint_path,
            key_path=key_path,
            security_mode=self.security_mode,
        )

        # Wire quarantine manager for containment and safe restoration
        self.quarantine_dir = self.config.get('PATHS', 'quarantine_dir', fallback='quarantine')
        os.makedirs(self.quarantine_dir, exist_ok=True)
        self.quarantine_manager = QuarantineManager(
            quarantine_dir=self.quarantine_dir,
            audit_ledger=self.audit_ledger,
        )

        # Wire remote audit forwarder for out-of-band SIEM streaming
        forwarding_enabled = self.config.getboolean('FORWARDING', 'remote_forwarding_enabled', fallback=False)
        forwarding_dest = self.config.get('FORWARDING', 'forwarding_destination', fallback='https://siem-collector.internal.corp/api/v1/hids_events')
        self.audit_forwarder = RemoteAuditForwarder(
            destination_url=forwarding_dest,
            shared_secret=self.audit_ledger.secret_key,
            enabled=forwarding_enabled,
        )

        # Worker thread recovery tracking
        self.worker_recovery_attempts = defaultdict(int)
        self.max_worker_recoveries = 3

        # Signature & IOC Manager (persistent rules & signed manifest)
        sig_ver = self.config.get('INDICATORS', 'signatures_version', fallback='2.0.0')
        hash_file = (
            self.config.get('INDICATORS', 'hash_indicators_file', fallback=None)
            or os.path.join(default_dir, 'hash_indicators.json')
        )
        rules_file = (
            self.config.get('INDICATORS', 'signatures_active_file', fallback=None)
            or self.config.get('PATHS', 'rules_file', fallback=None)
            or os.path.join(default_dir, 'signatures_active.yara')
        )
        manifest_file = (
            self.config.get('INDICATORS', 'signature_manifest_file', fallback=None)
            or self.config.get('PATHS', 'rules_manifest_file', fallback=None)
            or os.path.join(default_dir, 'signature_manifest.json')
        )
        self.sig_manager = SignatureManager(
            initial_version=sig_ver,
            hash_indicators_path=hash_file,
            signatures_path=rules_file,
            manifest_path=manifest_file,
            signing_key=self.audit_ledger.secret_key,
        )
        self.rules = self.sig_manager.active_rules
        self.process_rules = self.sig_manager.process_rules
        logging.info('Versioned signature set v%s initialized (%d categories)', self.sig_manager.active_version, len(self.sig_manager.categories))

        self.suspicious_activities = []
        self.process_monitor = ProcessMonitor()
        self.last_alert_time = {}
        self.whitelist = self.load_whitelist()
        self.observer = None
        self.background_threads = []
        self.stop_event = threading.Event()
        self.last_periodic_scan = None
        self.last_periodic_scan_files = 0
        self.periodic_scan_count = 0
        self.registry_monitor = RegistryMonitor(self)
        self.anomaly_detection = self.config.getboolean('MONITORING', 'anomaly_detection', fallback=True)
        self.learning_duration = int(self.config.get('ANOMALY', 'learning_duration', fallback=3600))
        self.baseline_path = self.config.get('PATHS', 'baseline_file', fallback='hids_baseline.json')

        # Resource limits configuration
        max_mb = float(self.config.get('LIMITS', 'max_file_size_mb', fallback='50'))
        self.max_file_size_bytes = int(max_mb * 1024 * 1024)
        debounce_sec = float(self.config.get('LIMITS', 'debounce_seconds', fallback='2.0'))
        self.yara_timeout = int(self.config.get('LIMITS', 'yara_timeout_seconds', fallback='10'))
        self.rapid_guard = RapidChangeGuard(debounce_seconds=debounce_sec)

        # Bounded APK Inspector
        self.apk_inspector = BoundedAPKInspector(max_file_size=self.max_file_size_bytes)

        # Threat Scorer & Alert Deduplicator
        self.scorer = ThreatScorer()
        self.deduplicator = AlertDeduplicator()

        # File baseline path
        file_baseline_path = (
            self.config.get('INTEGRITY', 'file_baseline', fallback=None)
            or self.config.get('INTEGRITY', 'baseline_file', fallback=None)
            or os.path.join(default_dir, 'hids_file_baseline.json')
        )

        # Internal configuration, signatures, and baseline integrity monitor
        internal_seal_path = (
            self.config.get('INTEGRITY', 'internal_seal', fallback=None)
            or self.config.get('INTEGRITY', 'seal_file', fallback=None)
            or os.path.join(default_dir, 'internal_seal.json')
        )
        critical_components = [
            self.config_file,
            self.sig_manager.signatures_path,
            self.sig_manager.manifest_path,
            self.sig_manager.hash_indicators_path,
            self.baseline_path,
            file_baseline_path,
        ]
        is_default_config = os.path.basename(self.config_file).lower() in ('config.ini', 'config.deployment.ini') and os.path.dirname(os.path.abspath(self.config_file)) == os.path.abspath('.')
        if is_default_config:
            if os.path.exists('config.deployment.ini') and self.config_file != 'config.deployment.ini':
                critical_components.append('config.deployment.ini')
            if os.path.exists('config.ini') and self.config_file != 'config.ini':
                critical_components.append('config.ini')
            if os.path.exists('signatures.py'):
                critical_components.append('signatures.py')

        self.internal_integrity = InternalIntegrityMonitor(
            critical_files=critical_components,
            seal_path=internal_seal_path,
            auto_seal_if_missing=False,
            signing_key=self.audit_ledger.secret_key,
            security_mode=self.security_mode,
        )
        self.sig_manager.integrity_monitor = self.internal_integrity

        # File integrity manager linked with internal integrity monitor
        self.file_integrity = FileIntegrityManager(
            baseline_path=file_baseline_path,
            max_file_size_bytes=self.max_file_size_bytes,
            internal_monitor=self.internal_integrity
        )

        # Phase 3: Behavior Event Infrastructure & Detectors
        self.sensor_health = SensorHealthTracker()
        self.ancestry_detector = ProcessAncestryDetector()
        self.ransomware_burst_detector = RansomwareBurstDetector()
        self.persistence_detector = PersistenceDetector()
        self.network_detector = NetworkCorrelationDetector()
        self.incident_correlator = IncidentCorrelator()

        # Controlled Response Policy Engine
        allow_kill = self.config.getboolean('RESPONSE', 'kill_process', fallback=False)
        allow_quar = self.config.getboolean('RESPONSE', 'quarantine', fallback=True)
        self.response_policy = ResponsePolicyEngine(
            allow_kill_process=allow_kill,
            allow_quarantine=allow_quar,
        )

        # Versioned Baseline Manager
        self.baseline_manager = BaselineManager(
            baseline_path=self.baseline_path,
            learning_duration=self.learning_duration,
            integrity_monitor=self.internal_integrity,
        )
        self.learning_mode = self.baseline_manager.is_learning
        self.behavior_baseline = {'process_tree': self.baseline_manager.process_ancestry}

        # Phase 5: Windows Lifecycle Telemetry (Sysmon / Security Event Log)
        telemetry_enabled = self.config.getboolean('TELEMETRY', 'enabled', fallback=False)
        telemetry_channel = self.config.get('TELEMETRY', 'channel', fallback=WindowsLifecycleTelemetryCollector.DEFAULT_SYSMON_CHANNEL)
        self.telemetry_collector = WindowsLifecycleTelemetryCollector(
            enabled=telemetry_enabled,
            preferred_channel=telemetry_channel,
            health_tracker=self.sensor_health,
        )

        # Phase 6: Machine Learning Anomaly Detection Pipeline (Isolation Forest & LSTM)
        ml_enabled = self.config.getboolean(
            'ML', 'enabled',
            fallback=self.config.getboolean('ML', 'enable_anomaly_detection', fallback=True)
        )
        ml_shadow = self.config.getboolean('ML', 'shadow_mode', fallback=True)
        ml_if_thresh = float(
            self.config.get('ML', 'isolation_forest_threshold', fallback=None)
            or self.config.get('ML', 'if_threshold', fallback='0.65')
        )
        ml_lstm_thresh = float(self.config.get('ML', 'lstm_threshold', fallback='0.70'))
        ml_if_model_path = self.config.get('ML', 'if_model_path', fallback=None) or os.path.join(default_dir, 'isolation_forest.json')
        ml_lstm_model_path = self.config.get('ML', 'lstm_model_path', fallback=None) or os.path.join(default_dir, 'lstm_sequence.json')
        ml_lstm_timeout = float(self.config.get('ML', 'lstm_session_timeout_seconds', fallback='300.0'))
        self.ml_pipeline = MLDetectionPipeline(
            enabled=ml_enabled,
            shadow_mode=ml_shadow,
            if_model_path=ml_if_model_path,
            lstm_model_path=ml_lstm_model_path,
            if_threshold=ml_if_thresh,
            lstm_threshold=ml_lstm_thresh,
            lstm_session_timeout_seconds=ml_lstm_timeout,
            signing_key=self.audit_ledger.secret_key,
        )

        self.load_baseline()

        # Check signature compilation & manifest integrity on startup
        if not self.sig_manager.rules_valid or self.sig_manager.compile_error:
            self.sensor_health.set_sensor_state('signatures', 'DEGRADED', self.sig_manager.compile_error or 'Invalid YARA rules')
            sig_err_finding = Finding(
                source="integrity",
                message=f"SIGNATURE COMPILATION DEGRADED: {self.sig_manager.compile_error or 'Invalid active YARA rules'}",
                severity="High",
                confidence=1.0,
                rule_or_detector_version="integrity:invalid_yara_rules@1.0.0",
                response_status="alert_only",
                evidence={
                    "signatures_path": self.sig_manager.signatures_path,
                    "signature_status": self.sig_manager.signature_status,
                    "compile_error": self.sig_manager.compile_error,
                },
                alert_type="Integrity",
            )
            self.record_finding(sig_err_finding)

        if self.sig_manager.manifest_tampered:
            self.sensor_health.set_sensor_state('signatures', 'DEGRADED', self.sig_manager.manifest_tamper_reason or 'Manifest tampered')
            manifest_finding = Finding(
                source="integrity",
                message=f"CRITICAL SIGNATURE MANIFEST COMPROMISE: {self.sig_manager.manifest_tamper_reason}",
                severity="Critical",
                confidence=1.0,
                rule_or_detector_version="integrity:signature_manifest_tampering@1.0.0",
                response_status="alert_only",
                evidence={
                    "manifest_path": self.sig_manager.manifest_path,
                    "reason": self.sig_manager.manifest_tamper_reason,
                    "rules_integrity_error": self.sig_manager.rules_integrity_error,
                },
                alert_type="Integrity",
            )
            self.record_finding(manifest_finding)
        elif self.sig_manager.rules_valid:
            self.sensor_health.set_sensor_state('signatures', 'ACTIVE')

        # Check audit ledger operational status
        if not self.audit_ledger.is_operational():
            compromised_msg = f"AUDIT LEDGER COMPROMISED ON STARTUP: {'; '.join(self.audit_ledger.compromise_errors)}"
            logging.critical(compromised_msg)
            emergency_finding = Finding(
                source="integrity",
                message=compromised_msg,
                severity="Critical",
                confidence=1.0,
                rule_or_detector_version="integrity:audit_ledger_compromised@1.0.0",
                response_status="alert_only",
                evidence={"errors": self.audit_ledger.compromise_errors},
                alert_type="Integrity",
            )
            self.suspicious_activities.append(emergency_finding)

        # Persistent SQLite database for System Logs and fast event search
        db_path = (
            self.config.get('DATABASE', 'db_path', fallback=None)
            or self.config.get('DATABASE', 'db_file', fallback=None)
            or os.path.join(default_dir, 'system_logs.db')
        )
        self.log_database = LogDatabaseManager(db_path=db_path)
        # Backfill existing ledger records into database only if ledger is verified operational
        if os.path.exists(ledger_path) and self.audit_ledger.is_operational():
            try:
                self.log_database.sync_from_audit_ledger(ledger_path)
            except Exception as sync_exc:
                logging.warning("Initial sync from audit ledger to SQLite encountered issue: %s", sync_exc)

        # CSRF Protection Manager for state-changing administrative requests
        self.csrf_manager = CSRFManager()

        # Check internal integrity on startup
        initial_tamper_findings = self.internal_integrity.check_internal_integrity()
        for finding in initial_tamper_findings:
            self.record_finding(finding)

    def provision_seal(self):
        """Administrative action: explicitly provision or re-seal reference state."""
        return self.internal_integrity.provision_seal()

    def update_signatures(
        self,
        new_source: str,
        version: str,
        category: Optional[str] = None,
        provenance: str = "analyst_update",
        analyst_id: str = "system_operator",
    ) -> Tuple[bool, str]:
        """Authorized update of active YARA rules, updating manifest, audit ledger, and internal integrity seal."""
        if not getattr(self, 'audit_ledger', None) or not self.audit_ledger.is_operational():
            return False, "Audit ledger unavailable or compromised; signature update refused (fail-closed policy)"
        ok, msg = self.sig_manager.update_rules(
            new_source=new_source,
            version=version,
            category=category,
            provenance=provenance,
            signing_key=self.audit_ledger.secret_key,
            integrity_monitor=self.internal_integrity,
        )
        if ok:
            self.rules = self.sig_manager.active_rules
            self.sensor_health.set_sensor_state('signatures', 'ACTIVE')
            try:
                rec = self.audit_ledger.append_record('signature_update', {
                    'action': 'signature_update',
                    'version': version,
                    'category': category or 'full_ruleset',
                    'provenance': provenance,
                    'analyst_id': analyst_id,
                    'outcome': 'ACTIVATED',
                    'timestamp': get_utc_iso_timestamp(),
                })
                if getattr(self, 'log_database', None):
                    self.log_database.enqueue_event({
                        'event_id': f"sig_upd_{rec.get('sequence', int(time.time() * 1000))}_{uuid.uuid4().hex[:8]}",
                        'timestamp_utc': get_utc_iso_timestamp(),
                        'event_type': 'admin_action',
                        'source': 'admin',
                        'severity': 'Informational',
                        'message': f"YARA signatures updated to v{version} ({provenance})",
                        'resource_target': self.sig_manager.signatures_path,
                        'action_result': 'activated',
                        'ledger_seq': rec.get('sequence'),
                        'ledger_hash': rec.get('record_hash'),
                        'ledger_verified': 1,
                    })
            except Exception as exc:
                logging.error("Failed to audit signature update: %s", exc)
        return ok, msg

    def rollback_signatures(self, analyst_id: str = "system_operator") -> Tuple[bool, str]:
        """Authorized rollback of YARA signatures, restoring backups, auditing, and updating internal integrity seal."""
        if not getattr(self, 'audit_ledger', None) or not self.audit_ledger.is_operational():
            return False, "Audit ledger unavailable or compromised; signature rollback refused (fail-closed policy)"
        ok, msg = self.sig_manager.rollback(integrity_monitor=self.internal_integrity)
        if ok:
            self.rules = self.sig_manager.active_rules
            try:
                rec = self.audit_ledger.append_record('signature_rollback', {
                    'action': 'signature_rollback',
                    'restored_version': self.sig_manager.active_version,
                    'analyst_id': analyst_id,
                    'outcome': 'ROLLED_BACK',
                    'timestamp': get_utc_iso_timestamp(),
                })
                if getattr(self, 'log_database', None):
                    self.log_database.enqueue_event({
                        'event_id': f"sig_rb_{rec.get('sequence', int(time.time() * 1000))}_{uuid.uuid4().hex[:8]}",
                        'timestamp_utc': get_utc_iso_timestamp(),
                        'event_type': 'admin_action',
                        'source': 'admin',
                        'severity': 'Medium',
                        'message': f"YARA signatures rolled back to v{self.sig_manager.active_version}",
                        'resource_target': self.sig_manager.signatures_path,
                        'action_result': 'rolled_back',
                        'ledger_seq': rec.get('sequence'),
                        'ledger_hash': rec.get('record_hash'),
                        'ledger_verified': 1,
                    })
            except Exception as exc:
                logging.error("Failed to audit signature rollback: %s", exc)
        return ok, msg

    def add_ioc_hash(
        self,
        file_hash: str,
        threat_name: str,
        severity: str = "High",
        confidence: float = 1.0,
        source: str = "local_analyst",
        notes: str = "",
        md5_hash: Optional[str] = None,
    ) -> bool:
        """Authorized addition/update of an IOC hash, updating hash_indicators.json and resealing it."""
        if not getattr(self, 'audit_ledger', None) or not self.audit_ledger.is_operational():
            return False
        ok = self.sig_manager.add_hash_indicator(
            file_hash=file_hash,
            threat_name=threat_name,
            severity=severity,
            confidence=confidence,
            source=source,
            notes=notes,
            md5_hash=md5_hash,
            integrity_monitor=self.internal_integrity,
        )
        if ok:
            try:
                self.audit_ledger.append_record('hash_ioc_added', {
                    'action': 'hash_ioc_added',
                    'sha256': file_hash,
                    'threat_name': threat_name,
                    'source': source,
                    'timestamp': get_utc_iso_timestamp(),
                })
            except Exception as exc:
                logging.error("Failed to audit IOC hash update: %s", exc)
        return ok

    def provision_baseline(self) -> bool:
        """Administrative action: explicitly provision, seal, and lock the baseline."""
        ok = self.baseline_manager.provision_baseline()
        self.learning_mode = self.baseline_manager.is_learning
        self.behavior_baseline['process_tree'] = self.baseline_manager.process_ancestry
        return ok

    def reset_baseline(self) -> bool:
        """Administrative action: reset baseline models and re-enter fresh learning mode."""
        ok = self.baseline_manager.reset_baseline()
        self.learning_mode = self.baseline_manager.is_learning
        self.behavior_baseline['process_tree'] = self.baseline_manager.process_ancestry
        return ok

    def start_baseline_learning(self, duration_seconds: Optional[int] = None) -> bool:
        """Administrative action: enter learning mode."""
        ok = self.baseline_manager.start_learning(duration_seconds=duration_seconds)
        self.learning_mode = self.baseline_manager.is_learning
        return ok

    def load_baseline(self):
        ok = self.baseline_manager.load_baseline()
        self.learning_mode = self.baseline_manager.is_learning
        self.behavior_baseline['process_tree'] = self.baseline_manager.process_ancestry
        return ok

    def save_baseline(self):
        return self.baseline_manager.save_baseline()

    def build_baseline(self):
        logging.info('Building behavior baseline for anomaly detection...')
        start_time = time.time()
        self.start_baseline_learning()
        while time.time() - start_time < self.learning_duration:
            for pid in self.process_monitor.get_process_list():
                info = self.process_monitor.get_process_info(pid)
                if not info:
                    continue
                parent_name = self.process_monitor.get_process_name(info['parent_pid']) or 'unknown'
                self.baseline_manager.record_process_observation(parent_name, info['name'], info.get('path'))
            time.sleep(5)
        self.provision_baseline()
        logging.info('Baseline established with %d process relationships', len(self.baseline_manager.process_ancestry))

    def load_whitelist(self):
        whitelist = {
            'paths': [
                r'C:\\Windows\\System32\\DriverStore\\',
                r'C:\\Windows\\Temp\\',
                r'AppData\\Local\\Temp\\',
                r'\\$Recycle.Bin\\',
                r'\\AMD\\EeuDumps\\',
                r'\\Microsoft\\Edge\\User Data\\',
                r'\\Spotify\\Users\\'
            ],
            'processes': [
                'svchost.exe',
                'explorer.exe',
                'notepad.exe',
                'chrome.exe',
                'msedge.exe',
                'winlogon.exe'
            ],
            'extensions': ['.apk', '.exe', '.dll', '.ps1', '.vbs', '.js', '.bat', '.cmd', '.zip', '.bin']
        }
        if self.config.has_option('FILTERS', 'whitelisted_paths'):
            whitelist['paths'].extend(
                [x.strip() for x in self.config.get('FILTERS', 'whitelisted_paths').split(';')]
            )
        if self.config.has_option('FILTERS', 'whitelisted_processes'):
            whitelist['processes'].extend(
                [x.strip() for x in self.config.get('FILTERS', 'whitelisted_processes').split(',')]
            )
        if self.config.has_option('FILTERS', 'scan_extensions'):
            whitelist['extensions'] = [
                x.strip() for x in self.config.get('FILTERS', 'scan_extensions').split(',')
            ]
        return whitelist

    def is_whitelisted(self, path_or_name):
        if not path_or_name:
            return False
        path_or_name = path_or_name.lower()
        if any(re.search(rf'\\{p.lower()}$', path_or_name) or
               path_or_name.endswith(p.lower()) for p in self.whitelist['processes']):
            return True
        if any(p.lower() in path_or_name for p in self.whitelist['paths']):
            return True
        return False

    def should_scan_file(self, file_path):
        if not file_path:
            return False
        norm_path, path_avail = normalize_path(file_path)
        if not norm_path:
            return False
        normalized_path = norm_path.lower()
        quarantine_path = os.path.abspath(self.config.get(
            'PATHS', 'quarantine_dir', fallback='quarantine'
        )).lower()
        try:
            if os.path.commonpath([normalized_path, quarantine_path]) == quarantine_path:
                return False
        except ValueError:
            pass
        if self.is_whitelisted(normalized_path):
            return False
        if not any(normalized_path.endswith(ext.lower()) for ext in self.whitelist['extensions']):
            return False
        last_alert = self.last_alert_time.get(normalized_path)
        return last_alert is None or time.time() - last_alert >= 60

    def start_monitoring(self):
        if self.monitoring_active:
            return False
        self.background_threads = [thread for thread in self.background_threads if thread.is_alive()]
        for thread in self.background_threads:
            thread.join(timeout=2)
        self.background_threads = []
        self.stop_event.clear()
        self.monitoring_active = True
        logging.info('Starting HIDS monitoring')
        if self.anomaly_detection and self.learning_mode:
            self.capture_baseline_snapshot()
        if self.config.getboolean('MONITORING', 'filesystem', fallback=True):
            self.start_file_monitor()
        if self.config.getboolean('MONITORING', 'processes', fallback=True):
            self.start_api_process_monitor()
        if self.config.getboolean('MONITORING', 'periodic_scans', fallback=True):
            self.start_periodic_scans()
        if self.config.getboolean('MONITORING', 'registry', fallback=False):
            self._start_background_thread(self.registry_monitor.monitor_registry, 'RegistryMonitor')
        if getattr(self, 'telemetry_collector', None) and self.telemetry_collector.enabled:
            self.telemetry_collector.start_collection(callback=self.process_lifecycle_event)
            if self.telemetry_collector.worker_thread:
                self.background_threads.append(self.telemetry_collector.worker_thread)
        if hasattr(self, 'log_database') and self.log_database:
            self.log_database.enqueue_event({
                "event_id": f"admin_start_{int(time.time()*1000)}",
                "timestamp_utc": get_utc_iso_timestamp(),
                "event_type": "admin_action",
                "source": "admin",
                "severity": "Informational",
                "message": "Monitoring sensors started",
                "resource_target": "hids_monitor",
            })
        return True

    def capture_baseline_snapshot(self):
        """Seed and persist a baseline from currently running process relationships."""
        for pid in self.process_monitor.get_process_list():
            info = self.process_monitor.get_process_info(pid)
            if not info or not info['name']:
                continue
            parent_name = self.process_monitor.get_process_name(info['parent_pid']) or 'unknown'
            self.behavior_baseline['process_tree'][f"{parent_name}->{info['name']}"] += 1
        self.learning_mode = False
        try:
            self.save_baseline()
        except OSError as exc:
            logging.error('Unable to persist process baseline: %s', exc)

    def _start_background_thread(self, target, name):
        thread = threading.Thread(target=target, daemon=True, name=name)
        thread.start()
        self.background_threads.append(thread)
        return thread

    def stop_monitoring(self):
        if not self.monitoring_active:
            return False
        self.monitoring_active = False
        self.stop_event.set()
        logging.info('Stopping HIDS monitoring')
        if getattr(self, 'telemetry_collector', None) and self.telemetry_collector.enabled:
            self.telemetry_collector.stop_collection()
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
            self.observer = None
        for thread in self.background_threads:
            thread.join(timeout=2)
        for s in ['filesystem', 'processes', 'registry', 'periodic_scans', 'lifecycle_telemetry']:
            self.sensor_health.set_sensor_state(s, 'STOPPED')
        if hasattr(self, 'log_database') and self.log_database:
            self.log_database.enqueue_event({
                "event_id": f"admin_stop_{int(time.time()*1000)}",
                "timestamp_utc": get_utc_iso_timestamp(),
                "event_type": "admin_action",
                "source": "admin",
                "severity": "Informational",
                "message": "Monitoring sensors stopped",
                "resource_target": "hids_monitor",
            })
            self.log_database.flush(timeout=1.0)
        return True

    def close(self):
        """Gracefully stop monitoring and release database handles."""
        try:
            if self.monitoring_active:
                self.stop_monitoring()
        except Exception:
            pass
        if getattr(self, 'log_database', None):
            try:
                self.log_database.flush(timeout=1.0)
                self.log_database.close()
            except Exception:
                pass

    def clear_logs(self):
        cleared_count = len(self.suspicious_activities)
        self.suspicious_activities.clear()
        self._alerts_cleared_in_session = True
        self._session_cleared_epoch = time.time()
        logging.info('Cleared suspicious activities log')
        if getattr(self, 'audit_ledger', None) and self.audit_ledger.is_operational():
            try:
                self.audit_ledger.append_record('admin_clear_alerts', {
                    'action': 'clear_alerts',
                    'cleared_count': cleared_count,
                    'timestamp': get_utc_iso_timestamp(),
                })
            except Exception as exc:
                logging.error("Failed to append clear to audit ledger: %s", exc)
        if hasattr(self, 'log_database') and self.log_database:
            self.log_database.enqueue_event({
                "event_id": f"admin_clear_{int(time.time()*1000)}",
                "timestamp_utc": get_utc_iso_timestamp(),
                "event_type": "admin_action",
                "source": "admin",
                "severity": "Informational",
                "message": "Operator cleared active dashboard alerts (audit ledger and database retained)",
                "resource_target": "dashboard_view",
            })
        return True

    def start_file_monitor(self):
        paths = [value.strip() for value in self.config.get(
            'PATHS', 'watch_paths', fallback='C:\\Windows\\System32;C:\\Windows\\SysWOW64'
        ).split(';') if value.strip()]
        event_handler = FileSystemEventHandler()
        event_handler.on_modified = self.on_file_modified
        event_handler.on_created = self.on_file_created
        observer = Observer()
        scheduled = 0
        quarantine_path = os.path.abspath(self.config.get('PATHS', 'quarantine_dir', fallback='quarantine'))
        for path in paths:
            if not os.path.isdir(path):
                logging.warning('Watch path is missing or not a directory: %s', path)
                continue
            if os.path.commonpath([os.path.abspath(path), quarantine_path]) == os.path.abspath(path):
                logging.warning('Skipping watch path that contains quarantine: %s', path)
                continue
            try:
                observer.schedule(event_handler, path, recursive=True)
                scheduled += 1
                logging.info('Monitoring path: %s', path)
            except (OSError, ValueError) as exc:
                logging.error('Failed to monitor path %s: %s', path, exc)
                self.sensor_health.record_sensor_error('filesystem', f'{path}: {exc}')
        if not scheduled:
            observer.stop()
            logging.warning('File monitoring not started: no valid watch paths')
            self.sensor_health.set_sensor_state('filesystem', 'FAILED', 'No valid watch paths configured or accessible')
            self.sensor_health.record_sensor_error('filesystem', 'No valid watch paths configured or accessible')
            return False
        try:
            observer.start()
            self.observer = observer
            self.sensor_health.set_sensor_state('filesystem', 'ACTIVE')
            logging.info('File system monitoring started')
            return True
        except Exception as exc:
            logging.error('Failed to start file monitor: %s', exc)
            self.sensor_health.set_sensor_state('filesystem', 'FAILED', str(exc))
            self.sensor_health.record_sensor_error('filesystem', str(exc))
            return False

    def on_file_modified(self, event):
        try:
            if not event.is_directory and self.should_scan_file(event.src_path):
                logging.debug('Scanning modified file: %s', event.src_path)
                self.analyze_file(event.src_path, 'modified')
        except PermissionError:
            self.sensor_health.record_access_denied('file_modified_scan')
        except Exception as exc:
            logging.error('Error in on_file_modified: %s', exc)
            self.sensor_health.record_sensor_error('filesystem', f'on_file_modified: {exc}')

    def on_file_created(self, event):
        try:
            if not event.is_directory and self.should_scan_file(event.src_path):
                logging.debug('Scanning created file: %s', event.src_path)
                self.analyze_file(event.src_path, 'created')
        except PermissionError:
            self.sensor_health.record_access_denied('file_created_scan')
        except Exception as exc:
            logging.error('Error in on_file_created: %s', exc)
            self.sensor_health.record_sensor_error('filesystem', f'on_file_created: {exc}')

    def start_api_process_monitor(self):
        interval = max(1, int(self.config.get('MONITORING', 'process_check_interval', fallback=5)))
        self.process_monitor.last_processes = self.process_monitor.get_process_list()
        logging.info('Process polling monitor started (interval=%ss)', interval)

        def poll_processes():
            self.sensor_health.set_sensor_state('processes', 'ACTIVE')
            while self.monitoring_active and not self.stop_event.is_set():
                try:
                    for pid in self.process_monitor.detect_new_processes():
                        try:
                            info = self.process_monitor.get_process_info(pid)
                            if info and not self.is_whitelisted(info['name']):
                                self.analyze_process(
                                    info['name'], pid, info['path'], info['command_line']
                                )
                        except (psutil.NoSuchProcess, psutil.ZombieProcess):
                            self.sensor_health.record_missed_event('ephemeral_process_exited')
                        except psutil.AccessDenied:
                            self.sensor_health.record_access_denied('process_info')
                        except Exception as p_exc:
                            logging.error('Process analyze error for PID %s: %s', pid, p_exc)
                            self.sensor_health.record_sensor_error('processes', f'PID {pid}: {p_exc}')
                except Exception as exc:
                    logging.error('Process monitor error: %s', exc)
                    self.sensor_health.record_sensor_error('processes', str(exc))
                    self.sensor_health.set_sensor_state('processes', 'DEGRADED', str(exc))
                self.stop_event.wait(interval)
            self.sensor_health.set_sensor_state('processes', 'STOPPED')

        return self._start_background_thread(poll_processes, 'ProcessMonitor')

    def _extract_yara_match_evidence(
        self,
        matches: List[Any],
        matched_target: str,
        timestamp_utc: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Extract structured rule metadata and bounded string match evidence for YARA hits."""
        ts = timestamp_utc or get_utc_iso_timestamp()
        rule_meta_list: List[Dict[str, Any]] = []
        match_details: List[Dict[str, Any]] = []

        for m in matches or []:
            meta = self.sig_manager.get_rule_metadata(m.rule)
            rule_meta_list.append(meta)
            namespace = getattr(m, "namespace", None) or "default"
            category = meta.get("category") or namespace
            matched_strings: List[Dict[str, Any]] = []
            for s_match in (getattr(m, "strings", None) or [])[:5]:
                ident = getattr(s_match, "identifier", None)
                instances = getattr(s_match, "instances", None)
                if ident is not None and instances is not None:
                    first_inst = instances[0] if instances else None
                    sample_bytes = getattr(first_inst, "matched_data", b"") if first_inst else b""
                    offset = getattr(first_inst, "offset", None) if first_inst else None
                    preview = sample_bytes[:64].decode("utf-8", errors="replace") if isinstance(sample_bytes, (bytes, bytearray)) else str(sample_bytes)[:64]
                    matched_strings.append({"identifier": ident, "offset": offset, "preview": preview})
                elif isinstance(s_match, (tuple, list)) and len(s_match) >= 3:
                    raw_val = s_match[2]
                    preview = raw_val[:64].decode("utf-8", errors="replace") if isinstance(raw_val, (bytes, bytearray)) else str(raw_val)[:64]
                    matched_strings.append({"identifier": str(s_match[1]), "offset": s_match[0], "preview": preview})

            match_details.append({
                "rule": m.rule,
                "namespace": namespace,
                "category": category,
                "version": meta.get("version", self.sig_manager.active_version),
                "severity": meta.get("severity", "High"),
                "confidence": meta.get("confidence", 0.85),
                "matched_target": matched_target,
                "matched_strings": matched_strings,
                "timestamp": ts,
            })

        return rule_meta_list, match_details

    def analyze_process(self, name, pid, path, command_line='', parent_pid=None, parent_name=None):
        try:
            proc_norm = normalize_process_details(pid, name=name, path=path, command_line=command_line)
            norm_name = proc_norm['process_name']
            norm_path = proc_norm['process_path']
            norm_cmd = proc_norm['command_line']
            data_availability = proc_norm['data_availability']

            # 1. Standardized ProcessEvent & ancestry inspection
            proc_event = ProcessEvent.from_pid(pid, sensor_health=self.sensor_health)
            if not proc_event:
                proc_event = ProcessEvent(
                    pid=pid,
                    name=norm_name,
                    exe_path=norm_path,
                    command_line=norm_cmd,
                    command_line_args=proc_norm.get('command_line_args'),
                    parent_pid=parent_pid or proc_norm.get('parent_pid'),
                    parent_name=parent_name,
                    username=proc_norm.get('username'),
                    data_availability=data_availability,
                )
            else:
                if not proc_event.name or proc_event.name == "unknown_access_denied":
                    proc_event.name = norm_name
                if not proc_event.exe_path:
                    proc_event.exe_path = norm_path
                if not proc_event.command_line:
                    proc_event.command_line = norm_cmd
                if not proc_event.parent_pid and (parent_pid or proc_norm.get('parent_pid')):
                    proc_event.parent_pid = parent_pid or proc_norm.get('parent_pid')
                if not proc_event.parent_name and parent_name:
                    proc_event.parent_name = parent_name

            inferred_parent = (
                proc_event.parent_name
                or parent_name
                or (self.process_monitor.get_process_name(proc_event.parent_pid) if proc_event.parent_pid else None)
                or 'unknown'
            )
            proc_event.parent_name = inferred_parent
            parent_name = inferred_parent

            # 2. YARA matching first (single traceable alert on signature hit, bypassing duplicate ML alerts)
            process_data = f'{norm_name} {norm_path or ""} {norm_cmd or ""}'.encode('utf-8', errors='ignore')
            proc_rules = getattr(self.sig_manager, 'process_rules', None) or self.process_rules
            matches = proc_rules.match(data=process_data) if proc_rules else []

            if matches:
                event_ts = get_utc_iso_timestamp()
                target_label = f"{norm_name} (PID: {pid})"
                rule_meta_list, yara_details = self._extract_yara_match_evidence(
                    matches, matched_target=target_label, timestamp_utc=event_ts
                )
                self.baseline_manager.record_process_observation(
                    parent_name=parent_name,
                    child_name=norm_name,
                    exe_path=norm_path,
                    is_compromised_or_alert=True,
                )
                score, severity, confidence = self.scorer.calculate_score_and_severity(
                    matched_rules=rule_meta_list,
                )
                rule_version = f"yara:{matches[0].rule}@{rule_meta_list[0]['version']}"
                alert_msg = f"SUSPICIOUS PROCESS: {norm_name} (PID: {pid}) - Matches: {', '.join(str(m.rule) for m in matches)}"
                finding = Finding(
                    source="process",
                    message=alert_msg,
                    severity=severity,
                    confidence=confidence,
                    timestamp=event_ts,
                    detection_methods=["yara"],
                    detection_source="yara",
                    rule_or_detector_version=rule_version,
                    rule_or_model_version=rule_version,
                    response_status="detected_only",
                    evidence={
                        'process_name': norm_name,
                        'pid': pid,
                        'parent_pid': proc_event.parent_pid or proc_norm.get('parent_pid'),
                        'parent_name': parent_name,
                        'process_path': norm_path,
                        'command_line': norm_cmd,
                        'command_line_args': proc_norm.get('command_line_args'),
                        'username': proc_norm.get('username'),
                        'create_time': proc_norm.get('create_time'),
                        'matched_target': target_label,
                        'matched_yara_rules': [str(m.rule) for m in matches],
                        'rule_metadata': rule_meta_list,
                        'yara_matches_detail': yara_details,
                        'risk_factors': ['malicious process'],
                    },
                    data_availability=data_availability,
                    risk_score=score,
                    process_name=norm_name,
                    pid=pid,
                    parent_pid=proc_event.parent_pid or proc_norm.get('parent_pid'),
                    process_path=norm_path,
                    command_line=norm_cmd,
                    yara_rules=[str(m.rule) for m in matches],
                    action_taken="Detected",
                    action_result="detected_only",
                    alert_type='Process',
                    details={
                        'risk_factors': ['malicious process'],
                        'matched_rules': [str(m.rule) for m in matches],
                    }
                )
                decision, resp_status, policy_record = self.response_policy.evaluate_process_response(
                    finding,
                    process_name=norm_name,
                    pid=pid,
                )
                finding.response_status = resp_status
                finding.evidence['response_policy'] = policy_record

                if decision == 'terminate':
                    if self.terminate_process(pid):
                        finding.action_taken = 'Terminated'
                        finding.response_status = 'terminated'
                        finding.action_result = 'terminated'
                    else:
                        finding.action_taken = 'Detection only; termination failed'
                        finding.response_status = 'termination_failed'
                        finding.action_result = 'termination_failed'

                self.record_finding(finding)
                self.incident_correlator.correlate(finding)
                return

            # 3. Signature miss: behavioral ancestry detection & outbound network correlation
            ancestry_findings = self.ancestry_detector.analyze(proc_event)
            for af in ancestry_findings:
                self.record_finding(af)
                self.incident_correlator.correlate(af)

            if proc_event.active_connections:
                for conn_info in proc_event.active_connections:
                    net_event = NetworkEvent(
                        pid=pid,
                        process_name=norm_name,
                        process_path=norm_path,
                        proto=conn_info.get('proto', 'TCP'),
                        local_ip=conn_info.get('local_ip', ''),
                        local_port=conn_info.get('local_port', 0),
                        remote_ip=conn_info.get('remote_ip', ''),
                        remote_port=conn_info.get('remote_port', 0),
                        status=conn_info.get('status', 'ESTABLISHED'),
                        data_availability=proc_event.data_availability,
                    )
                    net_finding = self.network_detector.analyze(net_event)
                    if net_finding:
                        self.record_finding(net_finding)
                        self.incident_correlator.correlate(net_finding)

            risk_factors = []
            is_compromised = bool(ancestry_findings)
            self.baseline_manager.record_process_observation(
                parent_name=parent_name,
                child_name=norm_name,
                exe_path=norm_path,
                is_compromised_or_alert=is_compromised,
            )
            if self.anomaly_detection and not self.baseline_manager.is_learning:
                anomalies = self.baseline_manager.check_process_anomalies(
                    parent_name=parent_name,
                    child_name=norm_name,
                    exe_path=norm_path,
                )
                if anomalies:
                    risk_factors.extend(anomalies)

            if self.anomaly_detection and not self.learning_mode:
                extra_risk = self.detect_process_anomalies(norm_name, pid, norm_path)
                risk_factors.extend(extra_risk)
            zero_day = self.detect_zero_day_behavior(name=norm_name, pid=pid, path=norm_path, command_line=norm_cmd)
            risk_factors.extend(zero_day)

            if risk_factors:
                alert_details = []
                if zero_day:
                    alert_details.append(f"Zero-day heuristics: {', '.join(zero_day)}")
                if risk_factors:
                    alert_details.append(f"risk_factors: {', '.join(dict.fromkeys(risk_factors))}")
                alert_msg = f"SUSPICIOUS PROCESS: {norm_name} (PID: {pid}) - {' | '.join(alert_details)}"

                score, severity, confidence = self.scorer.calculate_score_and_severity(
                    matched_rules=[],
                    zero_day_markers=zero_day
                )
                rule_version = "detector:process_zero_day@2.0.0"

                finding = Finding(
                    source="process",
                    message=alert_msg,
                    severity=severity,
                    confidence=confidence,
                    rule_or_detector_version=rule_version,
                    response_status="detected_only",
                    evidence={
                        'process_name': norm_name,
                        'pid': pid,
                        'parent_pid': proc_event.parent_pid or proc_norm.get('parent_pid'),
                        'parent_name': parent_name,
                        'process_path': norm_path,
                        'command_line': norm_cmd,
                        'command_line_args': proc_norm.get('command_line_args'),
                        'username': proc_norm.get('username'),
                        'create_time': proc_norm.get('create_time'),
                        'matched_yara_rules': [],
                        'risk_factors': list(dict.fromkeys(risk_factors)),
                        'zero_day': zero_day,
                    },
                    data_availability=data_availability,
                    risk_score=score,
                    process_name=norm_name,
                    pid=pid,
                    parent_pid=proc_event.parent_pid or proc_norm.get('parent_pid'),
                    process_path=norm_path,
                    command_line=norm_cmd,
                    yara_rules=[],
                    action_taken="Detected",
                    alert_type='Process',
                    details={
                        'risk_factors': list(dict.fromkeys(risk_factors)),
                        'matched_rules': [],
                    }
                )

                decision, resp_status, policy_record = self.response_policy.evaluate_process_response(
                    finding,
                    process_name=norm_name,
                    pid=pid,
                )
                finding.response_status = resp_status
                finding.evidence['response_policy'] = policy_record

                if decision == 'terminate':
                    if self.terminate_process(pid):
                        finding.action_taken = 'Terminated'
                        finding.response_status = 'terminated'
                        finding.action_result = 'terminated'
                    else:
                        finding.action_taken = 'Detection only; termination failed'
                        finding.response_status = 'termination_failed'
                        finding.action_result = 'termination_failed'

                self.record_finding(finding)
                self.incident_correlator.correlate(finding)

            # 5. Route signature miss to Isolation Forest & LSTM ML anomaly detectors
            if self.anomaly_detection and getattr(self, 'ml_pipeline', None) and self.ml_pipeline.enabled:
                event_dict = {
                    "pid": pid,
                    "name": norm_name,
                    "path": norm_path,
                    "parent_pid": proc_event.parent_pid or proc_norm.get('parent_pid'),
                    "parent_name": parent_name,
                    "command_line": norm_cmd,
                    "data_availability": dict(data_availability),
                    "source": "process",
                    "action": "process_created",
                }
                ml_findings = self.ml_pipeline.evaluate_telemetry(
                    event_dict,
                    has_signature_match=False,
                    session_key=str(proc_event.parent_pid or pid)
                )
                for ml_f in ml_findings:
                    # ML findings must remain alert-only; never terminate or quarantine
                    ml_f.response_status = "shadow_mode_monitored" if self.ml_pipeline.shadow_mode else "alert_only"
                    ml_f.action_taken = "Shadow Mode Monitored" if self.ml_pipeline.shadow_mode else "Alert only (ML finding)"
                    ml_f.action_result = "alert_only"
                    self.record_finding(ml_f)
                    self.incident_correlator.correlate(ml_f)
        except Exception as exc:
            logging.error('Error analyzing process %s: %s', name, exc)

    def process_lifecycle_event(self, event: ProcessLifecycleEvent) -> List[Finding]:
        """
        Process a kernel or event-log lifecycle event (Sysmon/Security).
        Eliminates visibility gaps for short-lived ephemeral processes.
        """
        if event.action != "process_created":
            return []

        proc_event = event.to_process_event()
        # 1. Evaluate process ancestry & masquerading
        findings = self.ancestry_detector.analyze(proc_event)

        # 2. Check baseline anomaly
        anomalies = self.baseline_manager.check_process_anomalies(
            parent_name=proc_event.parent_name or "",
            child_name=proc_event.name,
            exe_path=proc_event.exe_path,
        )
        if anomalies:
            findings.append(Finding(
                source="behavior",
                message=f"Baseline anomaly (lifecycle telemetry): {', '.join(anomalies)}",
                severity="High",
                confidence=0.85,
                pid=proc_event.pid,
                process_name=proc_event.name,
                process_path=proc_event.exe_path or "",
                evidence={
                    "anomalies": anomalies,
                    "lifecycle_telemetry": {
                        "event_id": event.event_id,
                        "source": event.event_source,
                        "channel": event.channel,
                        "hashes": event.hashes,
                    }
                },
                data_availability=dict(proc_event.data_availability),
                alert_type="Process",
            ))

        # 3. Route to ML anomaly detection pipeline
        if self.anomaly_detection and getattr(self, 'ml_pipeline', None) and self.ml_pipeline.enabled:
            event_dict = {
                "pid": proc_event.pid,
                "name": proc_event.name,
                "path": proc_event.exe_path,
                "parent_pid": proc_event.parent_pid,
                "parent_name": proc_event.parent_name,
                "parent_path": proc_event.parent_exe_path,
                "command_line": proc_event.command_line,
                "data_availability": dict(proc_event.data_availability),
                "source": "process",
                "action": "process_created",
            }
            ml_findings = self.ml_pipeline.evaluate_telemetry(
                event_dict,
                has_signature_match=bool(findings),
                session_key=str(proc_event.parent_pid or proc_event.pid)
            )
            for ml_f in ml_findings:
                findings.append(ml_f)

        # Attach lifecycle telemetry attribution
        for f in findings:
            if not f.evidence:
                f.evidence = {}
            f.evidence["lifecycle_telemetry"] = {
                "event_id": event.event_id,
                "source": event.event_source,
                "channel": event.channel,
                "hashes": event.hashes,
            }
            self.record_finding(f)
            self.incident_correlator.correlate(f)

        return findings

    def detect_process_anomalies(self, name, pid, path):
        findings = []
        parent_pid = self.process_monitor.get_parent_pid(pid)
        parent_name = self.process_monitor.get_process_name(parent_pid)
        process_key = f"{parent_name}->{name}"
        if not self.behavior_baseline['process_tree'].get(process_key, 0):
            findings.append('suspicious process tree')
        current_hour = time.localtime().tm_hour
        late_hours = [int(x) for x in self.config.get('ANOMALY', 'late_night_hours', fallback="23,0,1,2,3,4,5").split(',')]
        if current_hour in late_hours:
            findings.append('late-night process')
        return findings

    def record_finding(self, finding: Finding):
        """
        Record a finding into the live alert list, the tamper-evident hash-chained ledger,
        and the persistent SQLite event database.
        Fails closed if the ledger is compromised.
        """
        ledger_seq = None
        ledger_hash = None
        ledger_verified = 0

        if getattr(self, 'audit_ledger', None) and self.audit_ledger.is_operational():
            try:
                ledger_rec = self.audit_ledger.append_record(record_type='finding', payload=finding)
                if ledger_rec:
                    ledger_seq = ledger_rec.get("sequence")
                    ledger_hash = ledger_rec.get("record_hash")
                    ledger_verified = 1
            except LedgerCompromisedError as exc:
                logging.critical("AUDIT LEDGER REFUSED APPEND: %s", exc)
                finding.evidence['ledger_status'] = 'REFUSED_LEDGER_COMPROMISED'
            except Exception as exc:
                logging.error('Failed to append finding to tamper-evident ledger: %s', exc)
                finding.evidence['ledger_status'] = f'FAILED_{exc}'
        else:
            logging.critical("AUDIT LEDGER COMPROMISED: Suppressing append of finding %s", finding.finding_id)
            finding.evidence['ledger_status'] = 'REFUSED_LEDGER_COMPROMISED'

        log_message = f"{finding.message} [Risk: {finding.risk_score}/100 ({finding.severity})]"
        if finding.severity in ('High', 'Critical'):
            logging.warning(log_message)
        else:
            logging.info(log_message)

        self.suspicious_activities.append(finding)
        # Bounded memory: keep active list bounded to 1000 items
        if len(self.suspicious_activities) > 1000:
            self.suspicious_activities = self.suspicious_activities[-1000:]

        # Remote out-of-band audit forwarding
        if hasattr(self, 'audit_forwarder') and self.audit_forwarder and self.audit_forwarder.enabled:
            try:
                self.audit_forwarder.forward_finding(finding)
            except Exception as fwd_exc:
                logging.warning("Remote audit forwarder encountered error: %s", fwd_exc)

        # Enqueue into persistent SQLite event database with full provenance
        if hasattr(self, 'log_database') and self.log_database:
            try:
                event_item = {
                    "event_id": finding.finding_id,
                    "timestamp_utc": finding.timestamp,
                    "event_type": "finding",
                    "source": finding.source,
                    "severity": finding.severity,
                    "message": finding.message,
                    "resource_target": finding.process_name or finding.process_path or finding.host or "",
                    "process_name": finding.process_name,
                    "pid": finding.pid,
                    "file_path": finding.process_path or finding.evidence.get("file_path", ""),
                    "risk_score": finding.risk_score,
                    "response_status": finding.response_status,
                    "ledger_seq": ledger_seq,
                    "ledger_hash": ledger_hash,
                    "ledger_verified": ledger_verified,
                    "evidence": finding.evidence,
                    "data_availability": finding.data_availability,
                    "detection_methods": finding.detection_methods,
                    "rule_or_model_version": finding.rule_or_model_version,
                    "confidence": finding.confidence,
                    "sha256": finding.sha256,
                    "action_result": finding.action_result,
                    "acknowledged": finding.acknowledged,
                    "acknowledged_at": finding.acknowledged_at,
                    "acknowledged_by": finding.acknowledged_by,
                }
                enqueued = self.log_database.enqueue_event(event_item)
                if not enqueued:
                    finding.evidence['db_status'] = 'ENQUEUE_FAILED'
                    finding.evidence['db_persisted'] = False
                else:
                    finding.evidence['db_persisted'] = True
            except Exception as db_exc:
                logging.error("Failed to enqueue finding into log database: %s", db_exc)
                finding.evidence['db_status'] = f'FAILED_{db_exc}'
                finding.evidence['db_persisted'] = False
        else:
            finding.evidence['db_status'] = 'DATABASE_UNAVAILABLE'
            finding.evidence['db_persisted'] = False

    def trigger_alert(
        self, message, risk_factors=None, process_name=None, pid=None, parent_pid=None,
        process_path=None, command_line=None, yara_rules=None, action_taken='Detected',
        alert_type='Info', details=None
    ):
        """Compatibility wrapper that constructs a unified Finding and records it."""
        source_map = {
            'File': 'file',
            'Process': 'process',
            'Registry': 'registry',
            'Integrity': 'integrity',
            'Behavior': 'behavior',
        }
        source = source_map.get(alert_type, 'system')

        resp_status = 'detected_only'
        if action_taken == 'Quarantined':
            resp_status = 'quarantined'
        elif action_taken == 'Terminated':
            resp_status = 'terminated'
        elif 'failed' in action_taken.lower():
            resp_status = 'quarantine_failed' if 'quarantine' in action_taken.lower() else 'termination_failed'

        rule_version = f"yara:{yara_rules[0]}@2.0.0" if yara_rules else "detector:legacy@1.0.0"

        evidence = {
            'raw_message': message,
            'process_name': process_name,
            'pid': pid,
            'parent_pid': parent_pid,
            'process_path': process_path,
            'command_line': command_line,
            'yara_rules': yara_rules or [],
            'risk_factors': risk_factors or [],
            'details': details or {},
        }

        finding = Finding(
            source=source,
            message=message,
            severity='Medium',
            confidence=0.85 if yara_rules else 0.7,
            rule_or_detector_version=rule_version,
            response_status=resp_status,
            evidence=evidence,
            process_name=process_name or '',
            pid=pid,
            parent_pid=parent_pid,
            process_path=process_path or '',
            command_line=command_line or '',
            yara_rules=yara_rules or [],
            action_taken=action_taken,
            alert_type=alert_type,
            details=details or {},
        )
        self.record_finding(finding)

    def detect_zero_day_behavior(self, name=None, pid=None, path=None, command_line=''):
        findings = []
        lower_name = (name or '').lower()
        lower_path = (path or '').lower()
        lower_command = (command_line or '').lower()

        suspicious_tokens = [
            'powershell', 'rundll32', 'regsvr32', 'mshta', 'certutil', 'bitsadmin',
            'wscript', 'cscript', 'cmd.exe /c', '-nop', '-enc', 'downloadstring',
            'invoke-webrequest', 'http://', 'https://', '.onion', 'start-process',
            'bypass', 'hidden', 'frombase64string'
        ]
        if lower_command and any(token in lower_command for token in suspicious_tokens):
            findings.append('suspicious command line')

        if lower_name and lower_name.endswith(('.tmp', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.dll', '.exe')):
            if not lower_name.startswith(('explorer', 'chrome', 'msedge', 'svchost', 'notepad')):
                findings.append('unknown executable')

        if any(marker in lower_path for marker in ['\\startup', '\\runonce', '\\run', 'currentversion\\run', 'startup folder']):
            findings.append('suspicious persistence')

        if re.search(r'(\\appdata\\.*(temp|roaming|local)\\|\\windows\\temp\\)', lower_path):
            if lower_name.endswith(('.exe', '.dll', '.ps1', '.js', '.vbs', '.bat', '.cmd')):
                findings.append('suspicious persistence')

        if any(token in lower_command for token in ['http://', 'https://', '.onion']) and any(token in lower_command for token in ['powershell', 'mshta', 'certutil', 'bitsadmin', 'curl', 'wget']):
            findings.append('abnormal outbound connection')

        try:
            for conn in psutil.net_connections(kind='inet'):
                if pid is not None and conn.pid != pid:
                    continue
                if getattr(conn, 'raddr', None) and getattr(conn.raddr, 'ip', None):
                    remote_ip = conn.raddr.ip
                    if remote_ip not in ('127.0.0.1', '::1', '') and remote_ip != 'localhost':
                        findings.append('abnormal outbound connection')
                        break
        except (psutil.Error, OSError, RuntimeError, Exception):
            pass

        return list(dict.fromkeys(findings))

    def detect_zero_day_file_behavior(self, file_path):
        findings = []
        lower_path = (file_path or '').lower()
        lower_name = os.path.basename(file_path).lower() if file_path else ''

        # Exclude configured watch_paths prefix so isolated temp watch roots don't false-positive on %TEMP%
        rel_lower_path = lower_path
        watch_raw = self.config.get('PATHS', 'watch_paths', fallback='')
        for wp in watch_raw.split(';'):
            wp_clean = wp.strip()
            if not wp_clean:
                continue
            wp_abs = os.path.abspath(wp_clean).lower()
            if lower_path.startswith(wp_abs + os.sep) or lower_path == wp_abs:
                rel_lower_path = lower_path[len(wp_abs):]
                break

        if any(marker in rel_lower_path for marker in ['\\startup', '\\runonce', '\\run', 'currentversion\\run', 'startup folder']):
            findings.append('suspicious persistence')
        if any(marker in rel_lower_path for marker in ['\\appdata\\local\\temp\\', '\\appdata\\roaming\\', '\\windows\\temp\\']):
            if lower_name.endswith(('.exe', '.dll', '.ps1', '.js', '.vbs', '.bat', '.cmd', '.scr')):
                findings.append('suspicious persistence')
        if lower_name.endswith(('.ps1', '.bat', '.cmd', '.js', '.vbs', '.scr')) and 'temp' in rel_lower_path:
            findings.append('suspicious script behavior')
        if lower_name.endswith(('.exe', '.dll')) and any(marker in rel_lower_path for marker in ['temp', 'download', 'cache']):
            findings.append('unknown executable')
        return list(dict.fromkeys(findings))

    def compute_sha256(self, file_path):
        """Safe SHA-256 calculation with stability verification."""
        identity = compute_file_identity(file_path, max_size_bytes=self.max_file_size_bytes)
        return identity.get('sha256')

    def detect_custom_indicators(self, file_path, file_hash=None, md5_hash=None):
        indicators = []
        risk_factors = []
        data_avail = {}

        if file_hash or md5_hash:
            known_match = self.sig_manager.lookup_hash(file_hash, md5_hash=md5_hash)
            if known_match:
                matched_id = file_hash or md5_hash
                indicators.append(f"known malicious IOC: {known_match.get('threat_name')} ({matched_id})")
                risk_factors.append(f"known malicious hash: {known_match.get('threat_name')}")

        sample_bytes, sample_status, read_avail = safe_read_file(file_path, max_bytes=4096)
        data_avail.update(read_avail)

        if sample_bytes:
            sample_text = sample_bytes.decode('latin-1', errors='ignore').lower()
            configured_markers = [
                value.strip().lower() for value in self.config.get(
                    'INDICATORS', 'suspicious_markers', fallback=''
                ).split(',') if value.strip()
            ]
            suspicious_markers = [
                'frombase64string', 'invoke-expression', 'iex', 'rundll32', 'regsvr32',
                'mshta', 'certutil', 'bitsadmin', 'wscript.shell', 'powershell',
                'virtualalloc', 'writeprocessmemory', 'createremotethread', 'urldownloadtofile',
                'internetopena', 'amsi', 'commandline', 'winexec', 'schtasks'
            ] + configured_markers
            matches = [marker for marker in dict.fromkeys(suspicious_markers) if marker in sample_text]
            if matches:
                indicators.append(f"suspicious script or loader markers: {', '.join(matches[:6])}")
                risk_factors.append('suspicious script behavior')

            if sample_bytes.startswith(b'MZ') and any(marker in sample_text for marker in [
                'virtualalloc', 'writeprocessmemory', 'createremotethread', 'urldownloadtofile',
                'internetopena', 'winexec'
            ]):
                indicators.append('suspicious PE header or import table')
                risk_factors.append('suspicious PE/loader')

        return indicators, risk_factors, data_avail

    def analyze_file(self, file_path, action):
        try:
            norm_path, path_avail = normalize_path(file_path)
            if not norm_path or path_avail.get('file_access') != 'EXISTS':
                return []

            throttle, throttle_reason = self.rapid_guard.should_throttle(norm_path)
            if throttle:
                logging.debug('Throttled file scan on %s: %s', norm_path, throttle_reason)
                return []

            # 1. File identity & baseline change detection with stability verification
            integrity_finding, file_identity = self.file_integrity.check_file_and_update(norm_path)
            if integrity_finding:
                self.record_finding(integrity_finding)
                self.incident_correlator.correlate(integrity_finding)

            file_hash = file_identity.get('sha256')
            file_md5 = file_identity.get('md5')
            data_availability = dict(path_avail)
            data_availability.update(file_identity.get('data_availability', {}))

            # 1b. Ransomware burst activity tracking
            file_event = FileActivityEvent(
                file_path=norm_path,
                action=action,
                size_bytes=file_identity.get('size_bytes'),
                sha256=file_hash,
                md5=file_md5,
                data_availability=data_availability,
            )
            burst_finding = self.ransomware_burst_detector.record_activity(file_event)
            if burst_finding:
                self.record_finding(burst_finding)
                self.incident_correlator.correlate(burst_finding)

            # 2. Bounded APK inspection (checks structure as well as extension)
            apk_info = None
            is_apk, id_reason = is_apk_structure(norm_path)
            if is_apk:
                apk_info = self.apk_inspector.inspect(norm_path)
                data_availability.update(apk_info.get('data_availability', {}))

            # 3. Versioned YARA behavior rule matching with stability check
            active_rules = getattr(self.sig_manager, 'active_rules', None)
            if active_rules is not None:
                matches, yara_avail = safe_yara_scan(
                    active_rules, norm_path,
                    timeout_seconds=self.yara_timeout,
                    max_size_bytes=self.max_file_size_bytes
                )
            else:
                matches, yara_avail = [], {'yara_scan': 'UNAVAILABLE:NO_COMPILED_RULES'}
            data_availability.update(yara_avail)
            event_ts = get_utc_iso_timestamp()
            rule_meta_list, yara_details = self._extract_yara_match_evidence(
                matches, matched_target=norm_path, timestamp_utc=event_ts
            )

            # 4. Structured IOC hash lookup (dual SHA-256 + MD5); run fallback keyword/zero-day heuristics only on signature misses
            hash_match = self.sig_manager.lookup_hash(file_hash, md5_hash=file_md5)
            if matches or hash_match:
                custom_indicators, risk_factors = [], []
                zero_day_file = []
                if matches:
                    risk_factors.append('malicious signature')
                if hash_match:
                    risk_factors.append(f"known malicious hash: {hash_match.get('threat_name')}")
            else:
                custom_indicators, risk_factors, indicator_avail = self.detect_custom_indicators(
                    norm_path, file_hash=file_hash, md5_hash=file_md5
                )
                data_availability.update(indicator_avail)
                zero_day_file = self.detect_zero_day_file_behavior(norm_path)
                risk_factors.extend(zero_day_file)

            if apk_info and apk_info.get('risk_factors'):
                risk_factors.extend(apk_info.get('risk_factors', []))

            # 5. Threat scoring & corroboration engine
            score, severity, confidence = self.scorer.calculate_score_and_severity(
                matched_rules=rule_meta_list,
                known_hash_match=hash_match,
                apk_info=apk_info,
                zero_day_markers=zero_day_file,
                custom_markers=custom_indicators,
            )

            # Signature misses route to ML anomaly pipeline when enabled
            if not matches and not hash_match and not zero_day_file and (not apk_info or apk_info.get('risk_score', 0) == 0):
                if self.anomaly_detection and getattr(self, 'ml_pipeline', None) and self.ml_pipeline.enabled:
                    ml_eval_path = norm_path
                    watch_raw = self.config.get('PATHS', 'watch_paths', fallback='')
                    for wp in watch_raw.split(';'):
                        wp_clean = wp.strip()
                        if wp_clean:
                            wp_abs = os.path.abspath(wp_clean).lower()
                            if norm_path.lower().startswith(wp_abs + os.sep) or norm_path.lower() == wp_abs:
                                ml_eval_path = os.path.join('watched_root', norm_path[len(wp_abs):].lstrip('\\/'))
                                break
                    event_dict = {
                        'path': norm_path,
                        'ml_eval_path': ml_eval_path,
                        'name': os.path.basename(norm_path),
                        'size_bytes': file_identity.get('size_bytes'),
                        'ctime_utc': file_identity.get('ctime_utc'),
                        'mtime_utc': file_identity.get('mtime_utc'),
                        'hour': 12,
                        'signer_status': 'not_applicable' if not norm_path.lower().endswith(('.exe', '.dll', '.sys')) else 'unknown',
                        'data_availability': data_availability,
                        'source': 'file',
                        'action': action,
                    }
                    ml_findings = self.ml_pipeline.evaluate_telemetry(event_dict, has_signature_match=False)
                    for ml_f in ml_findings:
                        ml_f.sha256 = file_hash
                        if file_hash:
                            ml_f.evidence['sha256'] = file_hash
                        ml_f.evidence['path'] = norm_path
                        is_new, processed_ml = self.deduplicator.process(ml_f, file_hash)
                        if is_new:
                            self.record_finding(processed_ml)
                            self.incident_correlator.correlate(processed_ml)
                return []

            self.last_alert_time[norm_path.lower()] = time.time()
            details = []
            if hash_match:
                details.append(f"IOC Hash: {hash_match.get('threat_name')} (Confidence: {hash_match.get('confidence')})")
            if matches:
                details.append(f"YARA: {', '.join(str(m.rule) for m in matches)}")
            if custom_indicators:
                details.append(f"Indicators: {'; '.join(custom_indicators)}")
            if zero_day_file:
                details.append(f"Zero-day: {', '.join(zero_day_file)}")
            if apk_info and apk_info.get('is_apk'):
                details.append(
                    f"APK ({apk_info.get('identification')}): pkg={apk_info.get('package_name') or 'unknown'}; perms={len(apk_info.get('permissions', []))}; combos={len(apk_info.get('high_risk_combinations', []))}"
                )

            alert_msg = f"SUSPICIOUS FILE {action}: {norm_path} - {' | '.join(details)}"
            action_taken = 'Detected'
            response_status = 'detected_only'

            # Determine dominant rule or detector version
            if hash_match:
                rule_version = f"ioc:{hash_match.get('threat_name')}@1.0.0"
            elif matches:
                rule_version = f"yara:{matches[0].rule}@{rule_meta_list[0]['version']}"
            elif apk_info and apk_info.get('is_apk') and apk_info.get('risk_score', 0) > 0:
                rule_version = f"detector:apk_inspector@2.0.0"
            else:
                rule_version = "detector:file_indicator@2.0.0"

            finding = Finding(
                source="file",
                message=alert_msg,
                severity=severity,
                confidence=confidence,
                timestamp=event_ts,
                rule_or_detector_version=rule_version,
                response_status=response_status,
                sha256=file_hash,
                evidence={
                    'path': norm_path,
                    'file_path': norm_path,
                    'matched_target': norm_path,
                    'sha256': file_hash,
                    'size_bytes': file_identity.get('size_bytes'),
                    'ctime_utc': file_identity.get('ctime_utc'),
                    'mtime_utc': file_identity.get('mtime_utc'),
                    'matched_yara_rules': [str(match.rule) for match in matches],
                    'rule_metadata': rule_meta_list,
                    'yara_matches_detail': yara_details,
                    'hash_ioc': hash_match,
                    'indicators': custom_indicators,
                    'risk_factors': list(dict.fromkeys(risk_factors)),
                    'zero_day': zero_day_file,
                    'apk': apk_info,
                },
                data_availability=data_availability,
                risk_score=score,
                process_name=os.path.basename(norm_path),
                process_path=norm_path,
                yara_rules=[str(match.rule) for match in matches],
                action_taken=action_taken,
                alert_type='File',
                details={
                    'risk_factors': list(dict.fromkeys(risk_factors)),
                    'indicators': custom_indicators,
                    'apk': apk_info,
                    'matched_rules': [str(match.rule) for match in matches],
                }
            )

            # Controlled quarantine response: requires high/critical confirmed threats
            decision, resp_status, policy_record = self.response_policy.evaluate_file_response(finding)
            finding.evidence['response_policy'] = policy_record

            if decision == 'quarantine' and score >= 60:
                destination = self.quarantine_file(norm_path, finding_id=finding.finding_id)
                if destination:
                    action_taken = 'Quarantined'
                    response_status = 'quarantined'
                else:
                    action_taken = 'Detection only; quarantine failed'
                    response_status = 'quarantine_failed'
                finding.action_taken = action_taken
                finding.response_status = response_status
                finding.action_result = response_status

            # 6. Alert deduplication
            is_new, processed_finding = self.deduplicator.process(finding, file_hash)
            if is_new:
                self.record_finding(processed_finding)
                self.incident_correlator.correlate(processed_finding)
            else:
                # Retain audit trail in ledger without spamming active dashboard rows
                if getattr(self, 'audit_ledger', None) and self.audit_ledger.is_operational():
                    try:
                        self.audit_ledger.append_record("repeat_finding", processed_finding)
                    except Exception:
                        pass

            return matches
        except (yara.Error, OSError) as exc:
            logging.error('Error analyzing file %s: %s', file_path, exc)
            return []

    def quarantine_file(self, file_path, finding_id: Optional[str] = None):
        current_qdir = getattr(self, "quarantine_dir", None) or self.config.get("PATHS", "quarantine_dir", fallback="quarantine")
        if self.quarantine_manager.quarantine_dir != current_qdir:
            self.quarantine_manager.quarantine_dir = current_qdir
            os.makedirs(current_qdir, exist_ok=True)
        dest = self.quarantine_manager.quarantine_file(file_path, finding_id=finding_id)
        if dest:
            logging.warning('QUARANTINED file %s to %s', file_path, dest)
            return dest
        self.sensor_health.record_sensor_error('quarantine', f'Failed to quarantine {file_path}')
        return None

    def restore_quarantined_file(self, filename: str, destination: str, analyst_id: str, justification: str, dry_run: bool = False):
        return self.quarantine_manager.restore_file(
            quarantined_filename=filename,
            destination_path=destination,
            analyst_id=analyst_id,
            justification=justification,
            dry_run=dry_run,
        )

    def list_quarantined_files(self):
        return self.quarantine_manager.list_quarantined_files()

    def terminate_process(self, pid):
        try:
            p = psutil.Process(pid)
            p_name = p.name().lower()
            if p_name in CRITICAL_SYSTEM_PROCESS_WHITELIST:
                logging.critical('TERMINATION REFUSED: Process %s (PID: %s) is protected in CRITICAL_SYSTEM_PROCESS_WHITELIST', p_name, pid)
                return False
            p.terminate()
            logging.warning('TERMINATED process with PID: %s', pid)
            return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error) as exc:
            logging.error('Failed to terminate process %s: %s', pid, exc)
            return False

    def start_periodic_scans(self):
        interval = max(1, int(self.config.get('MONITORING', 'scan_interval', fallback=3600)))

        def scan_job():
            self.sensor_health.set_sensor_state('periodic_scans', 'ACTIVE')
            while self.monitoring_active and not self.stop_event.is_set():
                try:
                    self.scan_critical_files()
                except Exception as exc:
                    logging.error('Periodic scan error: %s', exc)
                    self.sensor_health.record_sensor_error('periodic_scans', str(exc))
                    self.sensor_health.set_sensor_state('periodic_scans', 'DEGRADED', str(exc))
                self.stop_event.wait(interval)
            self.sensor_health.set_sensor_state('periodic_scans', 'STOPPED')

        logging.info('Periodic scanner started (interval=%ss)', interval)
        return self._start_background_thread(scan_job, 'PeriodicScan')

    def scan_critical_files(self):
        internal_findings = self.internal_integrity.check_internal_integrity()
        for finding in internal_findings:
            self.record_finding(finding)

        paths = [value.strip() for value in self.config.get(
            'PATHS', 'watch_paths', fallback='C:\\Windows\\System32;C:\\Windows\\SysWOW64'
        ).split(';') if value.strip()]
        quarantine_path = os.path.abspath(self.config.get(
            'PATHS', 'quarantine_dir', fallback='quarantine'
        )).lower()
        scanned = 0
        scanned_paths = set()

        for root in paths:
            if not os.path.isdir(root):
                continue
            for current_root, directories, filenames in os.walk(root):
                directories[:] = [directory for directory in directories
                                  if os.path.commonpath([
                                      os.path.abspath(os.path.join(current_root, directory)).lower(),
                                      quarantine_path
                                  ]) != quarantine_path]
                for filename in filenames:
                    file_path = os.path.join(current_root, filename)
                    norm_path, _ = normalize_path(file_path)
                    if norm_path:
                        scanned_paths.add(norm_path)
                    try:
                        if self.should_scan_file(file_path):
                            scanned += 1
                            self.analyze_file(file_path, 'periodic scan')
                    except PermissionError:
                        self.sensor_health.record_access_denied('periodic_file_scan')
                    except Exception as f_exc:
                        logging.error('Error scanning periodic file %s: %s', file_path, f_exc)
                        self.sensor_health.record_sensor_error('periodic_scans', f'{file_path}: {f_exc}')

        deleted_findings = self.file_integrity.check_missing_files(scanned_paths)
        for finding in deleted_findings:
            self.record_finding(finding)

        self.file_integrity.save_baseline()

        self.periodic_scan_count += 1
        self.last_periodic_scan = time.strftime('%Y-%m-%d %H:%M:%S')
        self.last_periodic_scan_files = scanned
        logging.info('Periodic scan completed: %d eligible files inspected', scanned)
        return scanned

    def recover_dead_workers(self) -> Dict[str, str]:
        """
        Inspects worker threads. If a thread died unexpectedly while monitoring
        is active, attempts automated recovery (up to self.max_worker_recoveries).
        Logs recovery to the audit ledger and updates sensor health state.
        """
        if not self.monitoring_active:
            return {}

        recovered = {}
        threads = {thread.name: thread.is_alive() for thread in self.background_threads}

        if self.config.getboolean('MONITORING', 'processes', fallback=True):
            if not threads.get('ProcessMonitor', False):
                attempts = self.worker_recovery_attempts['processes']
                if attempts < self.max_worker_recoveries:
                    self.worker_recovery_attempts['processes'] += 1
                    self.start_api_process_monitor()
                    recovered['processes'] = f'Recovered (attempt {attempts + 1}/{self.max_worker_recoveries})'
                    self.sensor_health.set_sensor_state('processes', 'ACTIVE')
                    if getattr(self, 'audit_ledger', None) and self.audit_ledger.is_operational():
                        try:
                            self.audit_ledger.append_record('worker_recovery', {
                                'sensor': 'processes',
                                'action': 'restart_thread',
                                'attempt': attempts + 1,
                                'timestamp': get_utc_iso_timestamp(),
                            })
                        except Exception:
                            pass
                else:
                    self.sensor_health.set_sensor_state('processes', 'FAILED', 'Auto-recovery limit exceeded (3/3)')

        if self.config.getboolean('MONITORING', 'periodic_scans', fallback=True):
            if not threads.get('PeriodicScan', False):
                attempts = self.worker_recovery_attempts['periodic_scans']
                if attempts < self.max_worker_recoveries:
                    self.worker_recovery_attempts['periodic_scans'] += 1
                    self.start_periodic_scans()
                    recovered['periodic_scans'] = f'Recovered (attempt {attempts + 1}/{self.max_worker_recoveries})'
                    self.sensor_health.set_sensor_state('periodic_scans', 'ACTIVE')
                    if getattr(self, 'audit_ledger', None) and self.audit_ledger.is_operational():
                        try:
                            self.audit_ledger.append_record('worker_recovery', {
                                'sensor': 'periodic_scans',
                                'action': 'restart_thread',
                                'attempt': attempts + 1,
                                'timestamp': get_utc_iso_timestamp(),
                            })
                        except Exception:
                            pass
                else:
                    self.sensor_health.set_sensor_state('periodic_scans', 'FAILED', 'Auto-recovery limit exceeded (3/3)')

        if self.config.getboolean('MONITORING', 'registry', fallback=False):
            if not threads.get('RegistryMonitor', False):
                attempts = self.worker_recovery_attempts['registry']
                if attempts < self.max_worker_recoveries:
                    self.worker_recovery_attempts['registry'] += 1
                    self._start_background_thread(self.registry_monitor.monitor_registry, 'RegistryMonitor')
                    recovered['registry'] = f'Recovered (attempt {attempts + 1}/{self.max_worker_recoveries})'
                    self.sensor_health.set_sensor_state('registry', 'ACTIVE')
                    if getattr(self, 'audit_ledger', None) and self.audit_ledger.is_operational():
                        try:
                            self.audit_ledger.append_record('worker_recovery', {
                                'sensor': 'registry',
                                'action': 'restart_thread',
                                'attempt': attempts + 1,
                                'timestamp': get_utc_iso_timestamp(),
                            })
                        except Exception:
                            pass
                else:
                    self.sensor_health.set_sensor_state('registry', 'FAILED', 'Auto-recovery limit exceeded (3/3)')

        return recovered

    def _safe_database_status(self) -> Dict[str, Any]:
        """Return database availability, stats, and write failure indicators without crashing."""
        db = getattr(self, 'log_database', None)
        if db is None or getattr(db, '_is_closed', False):
            return {
                'available': False,
                'write_failure_count': getattr(db, 'write_failure_count', 0) if db else 0,
                'last_write_error': getattr(db, 'last_write_error', 'Database closed or uninitialized') if db else 'Database uninitialized',
                'stats': {},
            }
        try:
            stats = db.get_stats()
            return {
                'available': True,
                'write_failure_count': int(stats.get('write_failure_count', 0) or 0),
                'last_write_error': stats.get('last_write_error'),
                'stats': stats,
            }
        except Exception as exc:
            return {
                'available': False,
                'write_failure_count': int(getattr(db, 'write_failure_count', 0) or 0),
                'last_write_error': getattr(db, 'last_write_error', None) or str(exc),
                'error': str(exc),
                'stats': {
                    'write_failure_count': int(getattr(db, 'write_failure_count', 0) or 0),
                    'last_write_error': getattr(db, 'last_write_error', None) or str(exc),
                },
            }

    def get_status(self, auto_recover: bool = False):
        if self.monitoring_active and auto_recover:
            self.recover_dead_workers()

        paths = self.config.get('PATHS', 'watch_paths', fallback='C:\\Windows\\System32;C:\\Windows\\SysWOW64').split(';')
        threads = {thread.name: thread.is_alive() for thread in self.background_threads}

        # Check live thread states against expected monitoring
        if self.monitoring_active:
            if self.config.getboolean('MONITORING', 'filesystem', fallback=True):
                fs_alive = bool(self.observer and self.observer.is_alive())
                if not fs_alive:
                    self.sensor_health.set_sensor_state('filesystem', 'FAILED', 'Filesystem observer thread is not alive')
                else:
                    self.sensor_health.set_sensor_state('filesystem', 'ACTIVE')

            if self.config.getboolean('MONITORING', 'processes', fallback=True):
                proc_alive = threads.get('ProcessMonitor', False)
                if not proc_alive:
                    self.sensor_health.set_sensor_state('processes', 'FAILED', 'ProcessMonitor thread is not alive')
                else:
                    self.sensor_health.set_sensor_state('processes', 'ACTIVE')

            if self.config.getboolean('MONITORING', 'registry', fallback=False):
                reg_alive = threads.get('RegistryMonitor', False)
                if not reg_alive:
                    self.sensor_health.set_sensor_state('registry', 'FAILED', 'RegistryMonitor thread is not alive')
                else:
                    self.sensor_health.set_sensor_state('registry', 'ACTIVE')

            if self.config.getboolean('MONITORING', 'periodic_scans', fallback=True):
                periodic_alive = threads.get('PeriodicScan', False)
                if not periodic_alive:
                    self.sensor_health.set_sensor_state('periodic_scans', 'FAILED', 'PeriodicScan thread is not alive')
                else:
                    self.sensor_health.set_sensor_state('periodic_scans', 'ACTIVE')

        ledger_valid, ledger_errors = self.audit_ledger.verify_integrity() if self.audit_ledger else (False, [])
        dedup_summary = self.deduplicator.get_summary()
        health_summary = self.sensor_health.get_status()
        sig_status = self.sig_manager.get_status() if hasattr(self, 'sig_manager') and self.sig_manager else {'healthy': False, 'status': 'UNAVAILABLE'}
        ml_status = self.ml_pipeline.get_model_status() if hasattr(self, 'ml_pipeline') and self.ml_pipeline else {
            'enabled': False, 'shadow_mode': True, 'overall_status': 'UNAVAILABLE',
            'unknown_behavior_detection_active': False, 'tampered': False,
            'isolation_forest': {'trained': False, 'tampered': False, 'status': 'UNAVAILABLE'},
            'lstm_sequence': {'trained': False, 'tampered': False, 'status': 'UNAVAILABLE'},
        }

        return {
            'status': health_summary['status'],
            'sensors_healthy': health_summary['is_healthy'],
            'sensor_health_status': health_summary['sensor_states'],
            'monitoring': self.monitoring_active,
            'paths': '\\n'.join(paths),
            'activities': [a.to_dict() if isinstance(a, Finding) else a for a in self.suspicious_activities[-500:]],
            'sensor_health': health_summary,
            'baseline_status': self.baseline_manager.get_status(),
            'active_incidents': self.incident_correlator.get_active_incidents(),
            'lifecycle_telemetry': self.telemetry_collector.get_status(),
            'signatures': sig_status,
            'ml_pipeline': {
                'enabled': ml_status.get('enabled', False),
                'shadow_mode': ml_status.get('shadow_mode', True),
                'overall_status': ml_status.get('overall_status', 'UNTRAINED_FALLBACK'),
                'unknown_behavior_detection_active': ml_status.get('unknown_behavior_detection_active', False),
                'tampered': ml_status.get('tampered', False),
                'isolation_forest_trained': ml_status.get('isolation_forest', {}).get('trained', False),
                'isolation_forest_tampered': ml_status.get('isolation_forest', {}).get('tampered', False),
                'isolation_forest_status': ml_status.get('isolation_forest', {}).get('status', 'UNTRAINED'),
                'lstm_sequence_trained': ml_status.get('lstm_sequence', {}).get('trained', False),
                'lstm_sequence_tampered': ml_status.get('lstm_sequence', {}).get('tampered', False),
                'lstm_sequence_status': ml_status.get('lstm_sequence', {}).get('status', 'UNTRAINED'),
            },
            'quarantine_dir': getattr(self, 'quarantine_dir', 'quarantine'),
            'response_policy': {
                'allow_kill_process': self.response_policy.allow_kill_process,
                'allow_quarantine': self.response_policy.allow_quarantine,
                'critical_processes_protected': True,
                'shadow_mode': getattr(getattr(self, 'ml_pipeline', None), 'shadow_mode', True),
            },
            'components': {
                'filesystem': bool(self.observer and self.observer.is_alive()),
                'processes': threads.get('ProcessMonitor', False),
                'periodic_scans': threads.get('PeriodicScan', False),
                'registry': threads.get('RegistryMonitor', False),
                'lifecycle_telemetry_status': self.telemetry_collector.get_status()['status'],
                'sensors_healthy': health_summary['is_healthy'],
                'sensor_health_status': health_summary['status'],
                'anomaly_detection': bool(self.anomaly_detection and not self.learning_mode and ml_status.get('unknown_behavior_detection_active', False)),
                'baseline_relationships': len(self.behavior_baseline['process_tree']),
                'baseline_tracked_ancestry': len(self.baseline_manager.process_ancestry),
                'baseline_tracked_locations': len(self.baseline_manager.standard_exe_locations),
                'baseline_learning_active': self.baseline_manager.is_learning,
                'active_incident_count': len(self.incident_correlator.active_incidents),
                'sensor_errors': len(self.sensor_health.sensor_errors),
                'sensor_access_denials': sum(self.sensor_health.access_denied_counts.values()),
                'scan_count': self.periodic_scan_count,
                'last_scan': self.last_periodic_scan,
                'last_scan_files': self.last_periodic_scan_files,
                'audit_ledger_operational': self.audit_ledger.is_operational() if self.audit_ledger else False,
                'audit_ledger_valid': ledger_valid,
                'audit_ledger_errors': ledger_errors[:10] if ledger_errors else (self.audit_ledger.compromise_errors[:10] if self.audit_ledger else []),
                'audit_ledger_recovery_action': self.audit_ledger.get_recovery_action() if (self.audit_ledger and hasattr(self.audit_ledger, 'get_recovery_action')) else None,
                'ledger_security_mode': self.security_mode,
                'ledger_protection_status': self.audit_ledger.protection_status if self.audit_ledger else 'UNAVAILABLE',
                'dpapi_active': self.audit_ledger.dpapi_active if self.audit_ledger else False,
                'key_acl_protected': self.audit_ledger.acl_enforced if self.audit_ledger else False,
                'internal_seal_valid': self.internal_integrity.is_sealed and not self.internal_integrity.seal_tampered,
                'internal_seal_acl_protected': self.internal_integrity.acl_protected,
                'signature_version': self.sig_manager.active_version,
                'signature_healthy': sig_status.get('healthy', False),
                'signature_status': sig_status.get('status', 'UNKNOWN'),
                'signature_categories': len(self.sig_manager.categories),
                'tracked_ioc_hashes': len(self.sig_manager.hash_indicators),
                'ledger_records': (self.audit_ledger.last_sequence + 1) if self.audit_ledger else 0,
                'file_baseline_records': len(self.file_integrity.baseline),
                'internal_integrity_sealed': len(self.internal_integrity.sealed_state),
                'dedup_unique_targets': dedup_summary['unique_tracked_targets'],
                'dedup_total_encounters': dedup_summary['total_encounters'],
            },
            'database_status': self._safe_database_status(),
            'readiness_summary': self.get_readiness_status_summary(),
        }

    def _check_admin_elevation(self) -> Tuple[bool, bool]:
        """Check whether process has Administrator elevation and SeDebugPrivilege."""
        is_windows = platform.system().lower() == "windows"
        is_elevated = False
        has_sedebug = False

        if is_windows:
            try:
                is_elevated = bool(ctypes.windll.shell32.IsUserAnAdmin() != 0)
            except Exception:
                is_elevated = False

            try:
                import win32api
                import win32security
                h_tok = win32security.OpenProcessToken(
                    win32api.GetCurrentProcess(),
                    win32security.TOKEN_QUERY
                )
                privs = win32security.GetTokenInformation(h_tok, win32security.TokenPrivileges)
                for luid, flags in privs:
                    name = win32security.LookupPrivilegeName(None, luid)
                    if name == "SeDebugPrivilege":
                        has_sedebug = bool(flags & (win32security.SE_PRIVILEGE_ENABLED | win32security.SE_PRIVILEGE_ENABLED_BY_DEFAULT))
                        break
            except Exception:
                has_sedebug = False
        else:
            is_elevated = bool(hasattr(os, "getuid") and os.getuid() == 0)

        return is_elevated, has_sedebug

    def get_readiness_status_summary(self) -> Dict[str, Any]:
        """Return a lightweight readiness summary for status polling."""
        r = self.get_readiness_status()
        return {
            'ready_for_production': r['ready_for_production'],
            'deployment_state': r['deployment_state'],
            'overall_status': r['deployment_state'],
            'verdict_label': r['verdict_label'],
            'status_label': r['verdict_label'],
            'status_code': r['deployment_state'],
            'status_color': r.get('status_color', '#F39C12'),
            'verdict_badge': r['verdict_badge'],
            'blocker_count': r['blocker_count'],
        }

    def get_readiness_status(self) -> Dict[str, Any]:
        """
        Evaluate full operational readiness and capabilities across:
        1. Environment, Administrator elevation & Windows privileges
        2. Windows Sysmon lifecycle event telemetry channel
        3. Machine learning anomaly models training status & shadow mode
        4. Persistent SQLite event database health
        5. DPAPI-protected tamper-evident audit ledger integrity & fail-closed enforcement
        6. Response containment policy safe defaults
        7. Internal cryptographic seal verification
        """
        is_elevated, has_sedebug = self._check_admin_elevation()

        # Telemetry channel check
        telem_status = self.telemetry_collector.get_status() if hasattr(self, 'telemetry_collector') else {'status': 'DISABLED', 'channel': 'none'}
        sysmon_active = bool(telem_status.get('status') == 'ACTIVE' and telem_status.get('channel') == 'sysmon')

        # ML anomaly models check
        if_trained = False
        lstm_trained = False
        if_tampered = False
        lstm_tampered = False
        ml_shadow = True
        ml_enabled = False
        if hasattr(self, 'ml_pipeline') and self.ml_pipeline:
            ml_enabled = self.ml_pipeline.enabled
            ml_shadow = getattr(self.ml_pipeline, 'shadow_mode', True)
            if hasattr(self.ml_pipeline, 'if_detector'):
                if_trained = getattr(self.ml_pipeline.if_detector, 'is_trained', False)
                if_tampered = getattr(self.ml_pipeline.if_detector, 'is_tampered', False)
            if hasattr(self.ml_pipeline, 'lstm_detector'):
                lstm_trained = getattr(self.ml_pipeline.lstm_detector, 'is_trained', False)
                lstm_tampered = getattr(self.ml_pipeline.lstm_detector, 'is_tampered', False)
        ml_tampered = bool(if_tampered or lstm_tampered)

        # Signatures health check
        sig_status = self.sig_manager.get_status() if hasattr(self, 'sig_manager') and self.sig_manager else {'healthy': False, 'status': 'UNAVAILABLE'}
        sig_healthy = bool(sig_status.get('healthy', False))

        # Database health check
        db_info = self._safe_database_status()
        db_available = db_info['available']
        db_stats = db_info.get('stats', {})
        db_write_failures = int(db_info.get('write_failure_count', 0) or 0)

        # Audit ledger health
        audit_operational = self.audit_ledger.is_operational() if self.audit_ledger else False
        ledger_valid, ledger_errors = self.audit_ledger.verify_integrity() if self.audit_ledger else (False, [])
        protection_status = getattr(self.audit_ledger, 'protection_status', 'UNAVAILABLE')
        recovery_action = self.audit_ledger.get_recovery_action() if (self.audit_ledger and hasattr(self.audit_ledger, 'get_recovery_action')) else None

        # Internal seal
        seal_valid = bool(self.internal_integrity.is_sealed and not self.internal_integrity.seal_tampered)

        # Response policy
        allow_kill = self.config.getboolean('RESPONSE', 'kill_process', fallback=False)
        allow_quar = self.config.getboolean('RESPONSE', 'quarantine', fallback=True)

        # Production blockers identification
        blockers: List[str] = []
        if not is_elevated:
            blockers.append("Process lacks Administrator elevation; process socket inspection, registry hooks, and SYSTEM NTFS DACLs are degraded")
        if not sysmon_active:
            blockers.append("Windows Sysmon lifecycle telemetry channel not active; operating with process polling fallback (short-lived ephemeral processes may be missed)")
        if not sig_healthy:
            blockers.append(f"YARA signature engine is degraded ({sig_status.get('status')}); check rule compilation and signed manifest")
        if ml_enabled and ml_tampered:
            blockers.append("Machine learning anomaly model artifacts failed integrity verification (tampered/corrupt); unknown-behavior ML detection is disabled")
        elif ml_enabled and (not if_trained or not lstm_trained):
            blockers.append("Machine learning anomaly detection models are untrained; operating in heuristic baseline fallback mode")
        if not db_available or db_write_failures > 0:
            blockers.append("SQLite system log database is offline or experiencing write failures; event persistence is degraded")
        if not audit_operational or not ledger_valid:
            blockers.append("Audit ledger is compromised or offline; containment actions fail closed")
        if not seal_valid:
            blockers.append("Internal cryptographic integrity seal is compromised or modified")

        ready_for_production = len(blockers) == 0

        # Operational verdict
        if not audit_operational or not ledger_valid or not seal_valid or not db_available or not sig_healthy or ml_tampered:
            deployment_state = "DEGRADED_UNHEALTHY"
            verdict_label = "Unhealthy / Degraded"
            verdict_badge = "badge-danger"
        elif not ready_for_production:
            deployment_state = "PILOT_STANDBY"
            verdict_label = "Pilot / Monitored Standby (Warnings)"
            verdict_badge = "badge-warning"
        else:
            deployment_state = "PRODUCTION_READY"
            verdict_label = "Production Ready"
            verdict_badge = "badge-healthy"

        status_color = "#27AE60" if ready_for_production else ("#F39C12" if deployment_state == "PILOT_STANDBY" else "#E74C3C")

        ml_sub_status = "TAMPERED_UNAVAILABLE" if ml_tampered else ("TRAINED" if (if_trained and lstm_trained) else "UNTRAINED_FALLBACK")

        return {
            "success": True,
            "ready_for_production": ready_for_production,
            "deployment_state": deployment_state,
            "overall_status": deployment_state,
            "verdict_label": verdict_label,
            "status_label": verdict_label,
            "status_code": deployment_state,
            "status_color": status_color,
            "verdict_badge": verdict_badge,
            "blockers": blockers,
            "production_blockers": blockers,
            "blocker_count": len(blockers),
            "subsystems": {
                "elevation": {
                    "is_elevated": is_elevated,
                    "has_sedebug": has_sedebug,
                    "status": "HEALTHY" if is_elevated else "DEGRADED",
                    "label": "Administrator Elevation"
                },
                "telemetry": {
                    "sysmon_active": sysmon_active,
                    "channel": telem_status.get('channel', 'process_snapshot_polling'),
                    "status": "HEALTHY" if sysmon_active else "DEGRADED",
                    "label": "Windows Lifecycle Telemetry"
                },
                "signatures": {
                    "healthy": sig_healthy,
                    "version": sig_status.get('version'),
                    "rules_valid": sig_status.get('rules_valid', False),
                    "manifest_tampered": sig_status.get('manifest_tampered', False),
                    "compile_error": sig_status.get('compile_error'),
                    "status": sig_status.get('status', 'UNKNOWN'),
                    "label": "YARA Signature Engine"
                },
                "anomaly_models": {
                    "enabled": ml_enabled,
                    "isolation_forest_trained": if_trained,
                    "isolation_forest_tampered": if_tampered,
                    "lstm_sequence_trained": lstm_trained,
                    "lstm_sequence_tampered": lstm_tampered,
                    "unknown_behavior_detection_active": bool(ml_enabled and not ml_tampered and if_trained and lstm_trained),
                    "shadow_mode": ml_shadow,
                    "status": ml_sub_status,
                    "label": "ML Anomaly Detection Models"
                },
                "database_storage": {
                    "available": db_available,
                    "write_failure_count": db_write_failures,
                    "last_write_error": db_stats.get('last_write_error'),
                    "stats": db_stats,
                    "status": "HEALTHY" if (db_available and db_write_failures == 0) else ("DEGRADED" if db_available else "OFFLINE"),
                    "label": "SQLite Event Database"
                },
                "audit_ledger": {
                    "operational": audit_operational,
                    "integrity_valid": ledger_valid,
                    "errors": ledger_errors[:10] if ledger_errors else (self.audit_ledger.compromise_errors[:10] if self.audit_ledger else []),
                    "recovery_action": recovery_action,
                    "protection_status": protection_status,
                    "fail_closed_enforced": True,
                    "status": "HEALTHY" if (audit_operational and ledger_valid) else "COMPROMISED",
                    "label": "Tamper-Evident Audit Ledger"
                },
                "internal_seal": {
                    "sealed": self.internal_integrity.is_sealed,
                    "valid": seal_valid,
                    "status": "HEALTHY" if seal_valid else "TAMPERED",
                    "label": "Internal Cryptographic Seal"
                },
                "response_policy": {
                    "kill_process_enabled": allow_kill,
                    "safe_default": not allow_kill,
                    "quarantine_enabled": allow_quar,
                    "critical_processes_protected": True,
                    "ml_containment_prohibited": True,
                    "status": "SAFE",
                    "label": "Response Policy Enforcement"
                }
            },
            "disclaimer": "HIDS cannot guarantee detection or remediation of all unknown or zero-day attacks. Heuristic and ML anomaly detections are advisory."
        }

class _LazyHIDSProxy:
    """Lazy proxy for default module-level HIDS instance to avoid import-time side effects."""

    def __init__(self):
        object.__setattr__(self, "_instance", None)
        object.__setattr__(self, "_lock", threading.RLock())

    def _get_instance(self) -> HIDS:
        inst = object.__getattribute__(self, "_instance")
        if inst is None:
            with object.__getattribute__(self, "_lock"):
                inst = object.__getattribute__(self, "_instance")
                if inst is None:
                    inst = HIDS(config_file=os.environ.get("HIDS_CONFIG_FILE"))
                    object.__setattr__(self, "_instance", inst)
        return inst

    def _set_instance(self, inst: Optional[HIDS]):
        with object.__getattribute__(self, "_lock"):
            object.__setattr__(self, "_instance", inst)

    def __getattr__(self, name: str):
        return getattr(self._get_instance(), name)

    def __setattr__(self, name: str, value: Any):
        setattr(self._get_instance(), name, value)

    def __delattr__(self, name: str):
        delattr(self._get_instance(), name)


def set_active_hids(instance: Optional[HIDS]):
    """Bind an isolated or custom HIDS instance for the Flask app."""
    global hids
    if isinstance(hids, _LazyHIDSProxy):
        hids._set_instance(instance)
    else:
        proxy = _LazyHIDSProxy()
        proxy._set_instance(instance)
        hids = proxy


# Flask API endpoints
hids = _LazyHIDSProxy()

@app.route('/')
def index():
    return render_template('index.html', csrf_token=hids.csrf_manager.token)

@app.route('/api/status')
def status():
    limit = request.args.get('limit', default=200, type=int)
    limit = max(1, min(limit, 500))
    st = hids.get_status()
    st['activities'] = st['activities'][-limit:]
    return jsonify(st)

@app.route('/api/readiness', methods=['GET'])
def get_readiness():
    return jsonify(hids.get_readiness_status())

def _find_finding_by_id(finding_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """Locate a finding dictionary by ID across active memory and persistent SQLite database."""
    if not finding_id:
        return None
    for a in reversed(hids.suspicious_activities):
        f_dict = a.to_dict() if hasattr(a, 'to_dict') else a
        if str(f_dict.get('finding_id')) == str(finding_id):
            return f_dict
    if getattr(hids, 'log_database', None):
        try:
            return hids.log_database.get_event_by_id(str(finding_id))
        except Exception:
            return None
    return None


def _is_ml_only_finding(finding_dict: Optional[Dict[str, Any]]) -> bool:
    """Return True if a finding originates from ML anomaly detection without non-ML corroboration."""
    if not finding_dict:
        return False
    methods = finding_dict.get('detection_methods') or []
    if isinstance(methods, str):
        methods = [methods]
    if finding_dict.get('source') == 'ml_anomaly' or finding_dict.get('detection_source') in ('isolation_forest', 'lstm'):
        return True
    return bool(methods) and all(m in ('isolation_forest', 'lstm', 'ml_anomaly', 'correlated') for m in methods) and any(
        m in ('isolation_forest', 'lstm', 'ml_anomaly') for m in methods
    )


@app.route('/api/findings', methods=['GET'])
def get_findings():
    page = request.args.get('page', default=1, type=int)
    page_size = request.args.get('page_size', default=25, type=int)
    page = max(1, page)
    page_size = max(1, min(page_size, 100))
    severity = request.args.get('severity')
    source = request.args.get('source')
    q = (request.args.get('q') or '').strip().lower()
    finding_id = request.args.get('finding_id')

    all_findings = []
    for a in reversed(hids.suspicious_activities):
        f_dict = a.to_dict() if hasattr(a, 'to_dict') else a
        all_findings.append(f_dict)

    # Fallback to persistent SQLite store if requested ID is not in memory or memory is empty (and not cleared)
    if finding_id and not any(str(f.get('finding_id')) == str(finding_id) for f in all_findings):
        if getattr(hids, 'log_database', None):
            try:
                hids.log_database.flush(timeout=0.2)
                db_ev = hids.log_database.get_event_by_id(finding_id)
                if db_ev:
                    all_findings = [db_ev]
            except Exception as exc:
                logging.warning("DB fallback lookup for finding %s failed: %s", finding_id, exc)
    elif not all_findings and not getattr(hids, '_alerts_cleared_in_session', False) and getattr(hids, 'log_database', None):
        try:
            hids.log_database.flush(timeout=0.2)
            db_res = hids.log_database.query_events(
                severity=severity,
                source=source,
                event_type='finding',
                search_text=q or None,
                page=page,
                page_size=page_size,
            )
            return jsonify({
                'success': True,
                'findings': db_res['events'],
                'total_count': db_res['total_count'],
                'page': db_res['page'],
                'page_size': db_res['page_size'],
                'total_pages': db_res['total_pages'],
                'has_prev': db_res['has_prev'],
                'has_next': db_res['has_next'],
            })
        except Exception as exc:
            logging.warning("DB fallback query for findings failed: %s", exc)

    filtered = []
    for f in all_findings:
        if finding_id and str(f.get('finding_id')) != str(finding_id):
            continue
        if severity and str(f.get('severity', '')).lower() != severity.lower():
            continue
        if source and str(f.get('source', '')).lower() != source.lower():
            continue
        if q:
            match = (
                q in str(f.get('message', '')).lower() or
                q in str(f.get('process_name', '')).lower() or
                q in str(f.get('file_path', '')).lower() or
                q in str(f.get('finding_id', '')).lower() or
                q in str(f.get('pid', ''))
            )
            if not match:
                continue
        filtered.append(f)

    total_count = len(filtered)
    total_pages = max(1, (total_count + page_size - 1) // page_size)
    page = min(page, total_pages)
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    paginated = filtered[start_idx:end_idx]

    return jsonify({
        'success': True,
        'findings': paginated,
        'total_count': total_count,
        'page': page,
        'page_size': page_size,
        'total_pages': total_pages,
        'has_prev': page > 1,
        'has_next': page < total_pages,
    })

def _sync_acknowledge_memory(target_id: str, analyst_id: str, now_ts: str) -> bool:
    found = False
    for a in hids.suspicious_activities:
        fid = getattr(a, 'finding_id', None) or (a.get('finding_id') if isinstance(a, dict) else None)
        if str(fid) == str(target_id):
            if hasattr(a, 'acknowledged'):
                a.acknowledged = True
                a.acknowledged_at = now_ts
                a.acknowledged_by = analyst_id
            elif isinstance(a, dict):
                a['acknowledged'] = True
                a['acknowledged_at'] = now_ts
                a['acknowledged_by'] = analyst_id
            found = True
            break
    return found


@app.route('/api/findings/<finding_id>/acknowledge', methods=['POST'])
@app.route('/api/findings/acknowledge', methods=['POST'])
def acknowledge_finding(finding_id: Optional[str] = None):
    data = request.get_json(silent=True) or {}
    target_id = finding_id or data.get('finding_id')
    if not target_id:
        return jsonify({'success': False, 'error': 'finding_id is required'}), 400
    analyst_id = str(data.get('analyst_id') or data.get('analyst') or 'web_operator_local').strip()
    justification = str(data.get('justification') or 'Acknowledged by operator').strip()
    now_ts = get_utc_iso_timestamp()

    found_db = False
    db_error = None

    if getattr(hids, 'log_database', None):
        try:
            hids.log_database.flush(timeout=0.2)
            found_db = hids.log_database.acknowledge_alert(str(target_id), analyst_id, justification)
        except Exception as exc:
            db_error = str(exc)
            logging.error("Failed to update acknowledgement in database: %s", exc)

    if db_error:
        return jsonify({'success': False, 'error': f"Database acknowledgement failed: {db_error}", 'persisted_to_db': False}), 500

    found_mem = _sync_acknowledge_memory(str(target_id), analyst_id, now_ts)
    if not found_mem and not found_db:
        return jsonify({'success': False, 'error': f"Finding '{target_id}' not found"}), 404

    if getattr(hids, 'audit_ledger', None) and hids.audit_ledger.is_operational():
        try:
            hids.audit_ledger.append_record('alert_acknowledged', {
                'event_id': str(target_id),
                'acknowledged_by': analyst_id,
                'justification': justification,
                'timestamp': now_ts,
            })
        except Exception as exc:
            logging.error("Failed to append finding acknowledgement to audit ledger: %s", exc)

    return jsonify({
        'success': True,
        'finding_id': target_id,
        'acknowledged': True,
        'acknowledged_at': now_ts,
        'acknowledged_by': analyst_id,
        'persisted_to_db': found_db,
    })

@app.route('/api/guidance/<finding_id>')
def get_guidance(finding_id: str):
    from remediation_guidance import generate_finding_guidance
    finding_dict = None
    for act in reversed(hids.suspicious_activities):
        f_dict = act.to_dict() if hasattr(act, 'to_dict') else act
        if str(f_dict.get('finding_id')) == str(finding_id):
            finding_dict = f_dict
            break

    if not finding_dict:
        # Fallback to persistent SQLite event log database
        if hasattr(hids, 'log_database') and hids.log_database:
            try:
                db_ev = hids.log_database.get_event(finding_id)
                if db_ev:
                    ev_blob = db_ev.get('evidence', {}) or {}
                    finding_dict = {
                        'finding_id': db_ev.get('event_id'),
                        'message': db_ev.get('message'),
                        'severity': db_ev.get('severity'),
                        'source': db_ev.get('source'),
                        'process_name': db_ev.get('process_name'),
                        'pid': db_ev.get('pid'),
                        'process_path': db_ev.get('file_path'),
                        'file_path': db_ev.get('file_path'),
                        'sha256': db_ev.get('sha256') or ev_blob.get('sha256'),
                        'yara_rules': ev_blob.get('matched_yara_rules') or [],
                        'detection_methods': db_ev.get('detection_methods') or [],
                        'response_status': db_ev.get('response_status'),
                        'action_result': db_ev.get('action_result'),
                        'risk_score': db_ev.get('risk_score', 0),
                        'evidence': ev_blob,
                        'data_availability': db_ev.get('data_availability', {}),
                    }
            except Exception:
                pass

    if not finding_dict:
        return jsonify({'success': False, 'error': 'Finding not found', 'error_code': 'NOT_FOUND', 'finding_id': finding_id}), 404
    guidance = generate_finding_guidance(finding_dict)
    guidance['success'] = True
    return jsonify(guidance)

@app.route('/api/guidance', methods=['POST'])
def post_guidance():
    from remediation_guidance import generate_finding_guidance
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'success': False, 'error': 'Request body must be a JSON object', 'error_code': 'BAD_REQUEST'}), 400
    guidance = generate_finding_guidance(data)
    guidance['success'] = True
    return jsonify(guidance)

@app.route('/api/start', methods=['POST'])
def start():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err, 'error_code': 'FORBIDDEN'}), auth_code

    success = hids.start_monitoring()
    if hids.audit_ledger and hids.audit_ledger.is_operational():
        try:
            hids.audit_ledger.append_record('admin_start_monitoring', {
                'action': 'start_monitoring',
                'outcome': 'ACTIVE' if success else 'ALREADY_ACTIVE',
                'timestamp': get_utc_iso_timestamp(),
            })
        except Exception:
            pass
    return jsonify({
        'success': True,
        'message': 'Monitoring started' if success else 'Monitoring already active',
        'monitoring': hids.monitoring_active
    })

@app.route('/api/stop', methods=['POST'])
def stop():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err, 'error_code': 'FORBIDDEN'}), auth_code

    success = hids.stop_monitoring()
    if hids.audit_ledger and hids.audit_ledger.is_operational():
        try:
            hids.audit_ledger.append_record('admin_stop_monitoring', {
                'action': 'stop_monitoring',
                'outcome': 'STOPPED' if success else 'ALREADY_STOPPED',
                'timestamp': get_utc_iso_timestamp(),
            })
        except Exception:
            pass
    return jsonify({
        'success': True,
        'message': 'Monitoring stopped' if success else 'Monitoring already stopped',
        'monitoring': hids.monitoring_active
    })

@app.route('/api/clear', methods=['POST'])
def clear():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err, 'error_code': 'FORBIDDEN'}), auth_code

    success = hids.clear_logs()
    return jsonify({
        'success': success,
        'cleared_in_session': bool(getattr(hids, '_alerts_cleared_in_session', False)),
        'message': 'Active dashboard alert feed cleared (permanent SQLite database and audit ledger retained)' if success else 'Failed to clear active alerts'
    })


@app.route('/api/overview', methods=['GET'])
def get_home_overview():
    """Database-backed Home overview returning durable alert totals, 24h hourly timeline, and filtered/paged alerts."""
    if not getattr(hids, 'log_database', None):
        return jsonify({
            'success': False,
            'database_available': False,
            'error': 'SQLite event database is offline or unavailable.',
        }), 503

    hours = request.args.get('hours', default=24, type=int)
    time_range = (request.args.get('time_range') or 'all').strip().lower()
    severity = request.args.get('severity')
    detection_source = request.args.get('detection_source') or request.args.get('source')
    search_text = request.args.get('q')
    sort_by = request.args.get('sort_by', default='time')
    sort_dir = request.args.get('sort_dir', default='desc')
    page = request.args.get('page', default=1, type=int)
    page_size = request.args.get('page_size', default=25, type=int)
    include_cleared = str(request.args.get('include_cleared', 'false')).lower() in ('1', 'true', 'yes')

    start_time = request.args.get('start_time')
    end_time = request.args.get('end_time')
    if not start_time and time_range in ('1h', '24h', '7d'):
        now_ep = time.time()
        delta = {'1h': 3600, '24h': 86400, '7d': 7 * 86400}[time_range]
        start_time = now_ep - delta

    cleared_after_epoch = None
    if not include_cleared and getattr(hids, '_alerts_cleared_in_session', False):
        cleared_after_epoch = getattr(hids, '_session_cleared_epoch', None)

    try:
        hids.log_database.flush(timeout=0.2)
        overview = hids.log_database.get_home_overview(
            hours=hours,
            start_time=start_time,
            end_time=end_time,
            severity=severity,
            detection_source=detection_source,
            search_text=search_text,
            sort_by=sort_by,
            sort_dir=sort_dir,
            page=page,
            page_size=page_size,
            cleared_after_epoch=cleared_after_epoch,
        )
        overview['database_available'] = True
        overview['cleared_in_session'] = bool(cleared_after_epoch is not None)
        return jsonify(overview)
    except Exception as exc:
        logging.error("Failed to build durable overview from SQLite: %s", exc)
        return jsonify({
            'success': False,
            'database_available': False,
            'error': f'Database overview query failed: {exc}',
        }), 500

@app.route('/api/logs', methods=['GET'])
def get_logs():
    if not hasattr(hids, 'log_database') or not hids.log_database:
        return jsonify({'success': False, 'error': 'Database unavailable'}), 503

    start_time = request.args.get('start_time')
    end_time = request.args.get('end_time')
    severity = request.args.get('severity')
    source = request.args.get('source')
    event_type = request.args.get('type')
    search_text = request.args.get('q')
    page = request.args.get('page', default=1, type=int)
    page_size = request.args.get('page_size', default=25, type=int)

    try:
        # Quick flush so recent events are visible
        hids.log_database.flush(timeout=0.1)
        res = hids.log_database.query_events(
            start_time=start_time,
            end_time=end_time,
            severity=severity,
            source=source,
            event_type=event_type,
            search_text=search_text,
            page=page,
            page_size=page_size,
        )
        stats = hids.log_database.get_stats()
        ledger_valid, _ = hids.audit_ledger.verify_integrity() if hids.audit_ledger else (False, [])
        return jsonify({
            'success': True,
            'events': res['events'],
            'total_count': res['total_count'],
            'page': res['page'],
            'page_size': res['page_size'],
            'total_pages': res['total_pages'],
            'has_prev': res['has_prev'],
            'has_next': res['has_next'],
            'db_stats': stats,
            'audit_ledger_status': {
                'operational': hids.audit_ledger.is_operational() if hids.audit_ledger else False,
                'valid': ledger_valid,
                'protection_status': hids.audit_ledger.protection_status if hids.audit_ledger else 'UNAVAILABLE',
            }
        })
    except Exception as exc:
        logging.error("Failed to query system logs: %s", exc)
        return jsonify({'success': False, 'error': str(exc)}), 500

@app.route('/api/logs/<event_id>', methods=['GET'])
def get_log_event(event_id: str):
    if not hasattr(hids, 'log_database') or not hids.log_database:
        return jsonify({'success': False, 'error': 'Database unavailable'}), 503

    try:
        event = hids.log_database.get_event_by_id(event_id)
        if not event:
            return jsonify({'success': False, 'error': 'Event not found'}), 404

        # Cross-reference ledger verification
        ledger_seq = event.get('ledger_seq')
        if ledger_seq is not None and hids.audit_ledger and hids.audit_ledger.is_operational():
            event['ledger_verified_runtime'] = True
            event['ledger_authority_note'] = f"Referenced in tamper-evident HMAC audit ledger at sequence #{ledger_seq}"
        else:
            event['ledger_verified_runtime'] = False
            event['ledger_authority_note'] = "Operational / telemetry-only event, or ledger reference unverified"

        return jsonify({'success': True, 'event': event})
    except Exception as exc:
        logging.error("Failed to get log event %s: %s", event_id, exc)
        return jsonify({'success': False, 'error': str(exc)}), 500

@app.route('/api/logs/export', methods=['GET'])
def export_logs():
    if not hasattr(hids, 'log_database') or not hids.log_database:
        return jsonify({'success': False, 'error': 'Database unavailable'}), 503

    start_time = request.args.get('start_time')
    end_time = request.args.get('end_time')
    severity = request.args.get('severity')
    source = request.args.get('source')
    event_type = request.args.get('type')
    search_text = request.args.get('q')
    export_format = request.args.get('format', default='csv')
    max_records = request.args.get('limit', default=1000, type=int)

    try:
        content, mimetype, filename = hids.log_database.export_events(
            start_time=start_time,
            end_time=end_time,
            severity=severity,
            source=source,
            event_type=event_type,
            search_text=search_text,
            export_format=export_format,
            max_records=max_records,
        )
        return Response(
            content,
            mimetype=mimetype,
            headers={
                'Content-Disposition': f'attachment; filename="{filename}"',
                'Cache-Control': 'no-cache, no-store, must-revalidate',
            }
        )
    except Exception as exc:
        logging.error("Failed to export logs: %s", exc)
        return jsonify({'success': False, 'error': str(exc)}), 500

# -----------------------------------------------------------------------------
# Phase 4: Permission Manager & Controlled Containment Endpoints
# -----------------------------------------------------------------------------

def check_permission_auth():
    """Verify that administrative request originates from localhost and carries a valid CSRF token."""
    client_ip = request.remote_addr or ""
    # Allow localhost IPs (127.0.0.1, ::1, localhost, test client)
    if client_ip and client_ip not in ('127.0.0.1', '::1', 'localhost', 'testclient') and not client_ip.startswith('127.'):
        return False, "Access denied: Administrative controls restricted to localhost", 403

    csrf_token = request.headers.get('X-CSRF-Token')
    if not csrf_token and request.is_json:
        csrf_token = (request.get_json(silent=True) or {}).get('csrf_token')

    if not hids.csrf_manager.validate_token(csrf_token):
        return False, "Invalid or missing CSRF token (X-CSRF-Token header required)", 403

    return True, "", 200

@app.route('/api/csrf-token', methods=['GET'])
def get_csrf_token():
    return jsonify({'success': True, 'csrf_token': hids.csrf_manager.token})

@app.route('/api/permissions/policy', methods=['GET'])
def get_permission_policy():
    allow_kill = hids.config.getboolean('RESPONSE', 'kill_process', fallback=False)
    allow_quar = hids.config.getboolean('RESPONSE', 'quarantine', fallback=True)
    q_stats = hids.quarantine_manager.get_storage_stats()
    ledger_valid, _ = hids.audit_ledger.verify_integrity() if hids.audit_ledger else (False, [])

    ml_pipeline_obj = getattr(hids, 'ml_pipeline', None)
    if_detector_obj = getattr(ml_pipeline_obj, 'if_detector', None) if ml_pipeline_obj else None
    lstm_detector_obj = getattr(ml_pipeline_obj, 'lstm_detector', None) if ml_pipeline_obj else None
    is_if_trained = getattr(if_detector_obj, 'is_trained', False)
    is_lstm_trained = getattr(lstm_detector_obj, 'is_trained', False)
    is_if_tampered = getattr(if_detector_obj, 'is_tampered', False)
    is_lstm_tampered = getattr(lstm_detector_obj, 'is_tampered', False)
    ml_tampered = bool(is_if_tampered or is_lstm_tampered)
    ledger_errors = (hids.audit_ledger.compromise_errors if hids.audit_ledger else []) or []

    if ml_tampered:
        ml_unavail_reason = 'Model integrity verification failed (tampered or corrupt artifacts); unknown-behavior ML detection disabled'
    elif not (is_if_trained and is_lstm_trained):
        ml_unavail_reason = 'Model baseline not fully calibrated on benign system observations'
    else:
        ml_unavail_reason = None

    return jsonify({
        'success': True,
        'process_termination': {
            'enabled': allow_kill,
            'source': 'config.ini [RESPONSE] kill_process' if hids.config.has_option('RESPONSE', 'kill_process') else 'Default (Disabled)',
            'threshold_severity': hids.response_policy.kill_threshold_severity,
            'threshold_confidence': hids.response_policy.kill_threshold_confidence,
            'critical_processes_protected': True,
            'critical_process_count': len(CRITICAL_SYSTEM_PROCESSES),
            'revalidation_required': True,
        },
        'quarantine_policy': {
            'enabled': allow_quar,
            'source': 'config.ini [RESPONSE] quarantine' if hids.config.has_option('RESPONSE', 'quarantine') else 'Default (Enabled)',
            'quarantine_dir': q_stats['quarantine_dir'],
            'storage_stats': q_stats,
        },
        'anomaly_detection': {
            'enabled': bool(getattr(hids, 'anomaly_detection', True) and getattr(ml_pipeline_obj, 'enabled', True)),
            'source': 'config.ini [MONITORING] anomaly_detection',
            'isolation_forest_trained': is_if_trained,
            'isolation_forest_tampered': is_if_tampered,
            'isolation_forest_status': getattr(if_detector_obj, 'status', 'UNTRAINED') if if_detector_obj else 'UNAVAILABLE',
            'lstm_sequence_trained': is_lstm_trained,
            'lstm_sequence_tampered': is_lstm_tampered,
            'lstm_sequence_status': getattr(lstm_detector_obj, 'status', 'UNTRAINED') if lstm_detector_obj else 'UNAVAILABLE',
            'unknown_behavior_detection_active': bool(getattr(hids, 'anomaly_detection', True) and getattr(ml_pipeline_obj, 'enabled', True) and is_if_trained and is_lstm_trained and not ml_tampered),
            'if_threshold': getattr(if_detector_obj, 'threshold', 0.65) if if_detector_obj else 0.65,
            'lstm_threshold': getattr(lstm_detector_obj, 'threshold', 0.70) if lstm_detector_obj else 0.70,
            'shadow_mode': getattr(ml_pipeline_obj, 'shadow_mode', True),
            'model_version': getattr(if_detector_obj, 'MODEL_VERSION', '1.0.0') if if_detector_obj else '1.0.0',
            'last_trained': getattr(if_detector_obj, 'training_metadata', {}).get('trained_at') if if_detector_obj else None,
            'unavailable_reason': ml_unavail_reason,
        },
        'ml_anomaly_policy': {
            'mode': 'shadow_mode (alert-only)',
            'containment_allowed': False,
            'rationale': 'ML anomaly findings operate in alert-only mode and are strictly prohibited from authorizing containment',
        },
        'audit_ledger_status': {
            'operational': hids.audit_ledger.is_operational() if hids.audit_ledger else False,
            'valid': ledger_valid,
            'errors': ledger_errors[:10],
            'recovery_action': hids.audit_ledger.get_recovery_action() if (hids.audit_ledger and hasattr(hids.audit_ledger, 'get_recovery_action')) else None,
            'protection_status': hids.audit_ledger.protection_status if hids.audit_ledger else 'UNAVAILABLE',
            'fail_closed_enforced': True,
        },
        'policy': {
            'kill_process': allow_kill,
            'quarantine': allow_quar,
            'kill_threshold_severity': hids.response_policy.kill_threshold_severity,
            'threshold_severity': hids.response_policy.kill_threshold_severity,
            'kill_threshold_confidence': hids.response_policy.kill_threshold_confidence,
            'threshold_confidence': hids.response_policy.kill_threshold_confidence,
        },
        'safeguards': {
            'fail_closed_enforced': True,
            'critical_processes_protected': list(CRITICAL_SYSTEM_PROCESSES),
        },
        'storage': q_stats
    })

def _persist_response_policy_change(setting: str, enabled: bool, analyst_id: str, justification: str):
    """Persist one response-policy switch atomically, update runtime policy, then audit it."""
    if setting not in {'kill_process', 'quarantine', 'anomaly_detection'}:
        return False, 'Unsupported policy setting', 400
    ledger = getattr(hids, 'audit_ledger', None)
    if not ledger or not ledger.is_operational():
        return False, 'Audit ledger unavailable or compromised; policy changes are disabled', 503

    config_path = os.path.abspath(hids.config_file)
    if not os.path.isfile(config_path):
        return False, 'Active configuration file is unavailable', 503

    with _response_policy_update_lock:
        original_bytes = None
        replaced = False
        config_section = 'MONITORING' if setting == 'anomaly_detection' else 'RESPONSE'
        previous_value = hids.config.getboolean(config_section, setting, fallback=(setting in {'quarantine', 'anomaly_detection'}))
        tmp_path = config_path + '.policy.tmp'
        try:
            with open(config_path, 'rb') as source:
                original_bytes = source.read()
            original_text = original_bytes.decode('utf-8-sig')
            value_text = 'true' if enabled else 'false'
            section_match = re.search(rf'(?ims)^\s*\[{config_section}\]\s*\r?\n.*?(?=^\s*\[[^\]]+\]\s*$|\Z)', original_text)
            if section_match:
                block = section_match.group(0)
                key_match = re.search(rf'(?im)^\s*{re.escape(setting)}\s*=.*$', block)
                if key_match:
                    block = block[:key_match.start()] + f'{setting} = {value_text}' + block[key_match.end():]
                else:
                    block = block.rstrip() + f'\n{setting} = {value_text}\n'
                updated_text = original_text[:section_match.start()] + block + original_text[section_match.end():]
            else:
                updated_text = original_text.rstrip() + f'\n\n[{config_section}]\n{setting} = {value_text}\n'

            # Also mirror to [ML] enabled if setting is anomaly_detection
            if setting == 'anomaly_detection':
                ml_section_match = re.search(r'(?ims)^\s*\[ML\]\s*\r?\n.*?(?=^\s*\[[^\]]+\]\s*$|\Z)', updated_text)
                if ml_section_match:
                    ml_block = ml_section_match.group(0)
                    ml_key_match = re.search(r'(?im)^\s*enabled\s*=.*$', ml_block)
                    if ml_key_match:
                        ml_block = ml_block[:ml_key_match.start()] + f'enabled = {value_text}' + ml_block[ml_key_match.end():]
                    else:
                        ml_block = ml_block.rstrip() + f'\nenabled = {value_text}\n'
                    updated_text = updated_text[:ml_section_match.start()] + ml_block + updated_text[ml_section_match.end():]

            with open(tmp_path, 'w', encoding='utf-8', newline='') as staged:
                staged.write(updated_text)
                staged.flush()
                os.fsync(staged.fileno())
            apply_windows_acl(tmp_path, raise_on_failure=True)
            os.replace(tmp_path, config_path)
            replaced = True
            apply_windows_acl(config_path, raise_on_failure=True)

            monitor = getattr(hids, 'internal_integrity', None)
            if monitor and not monitor.update_component_seal(config_path):
                raise OSError('Could not update the configuration integrity seal')

            ledger_record = ledger.append_record('response_policy_changed', {
                'setting': setting,
                'enabled': enabled,
                'analyst_id': analyst_id,
                'justification': justification,
                'previous_value': previous_value,
                'timestamp': get_utc_iso_timestamp(),
            })

            hids.config.set(config_section, setting, value_text)
            if setting == 'kill_process':
                hids.response_policy.allow_kill_process = enabled
            elif setting == 'quarantine':
                hids.response_policy.allow_quarantine = enabled
            elif setting == 'anomaly_detection':
                hids.anomaly_detection = enabled
                if hasattr(hids, 'ml_pipeline') and hids.ml_pipeline:
                    hids.ml_pipeline.enabled = enabled
                if hids.config.has_section('ML'):
                    hids.config.set('ML', 'enabled', value_text)

            if getattr(hids, 'log_database', None):
                try:
                    hids.log_database.enqueue_event({
                        'event_id': f'policy_{ledger_record.get("sequence", int(time.time() * 1000))}',
                        'event_type': 'response_policy',
                        'source': 'admin',
                        'severity': 'Medium',
                        'message': f'Response policy {setting} set to {value_text}',
                        'resource_target': setting,
                        'ledger_seq': ledger_record.get('sequence'),
                        'ledger_hash': ledger_record.get('record_hash'),
                        'ledger_verified': 1,
                    })
                except Exception:
                    logging.exception('Policy was applied and ledgered, but SQLite mirror logging failed')
            return True, 'Response policy saved and applied', 200
        except Exception as exc:
            logging.exception('Could not apply response policy setting %s', setting)
            if replaced and original_bytes is not None:
                try:
                    with open(tmp_path, 'wb') as rollback_file:
                        rollback_file.write(original_bytes)
                        rollback_file.flush()
                        os.fsync(rollback_file.fileno())
                    apply_windows_acl(tmp_path, raise_on_failure=True)
                    os.replace(tmp_path, config_path)
                    if getattr(hids, 'internal_integrity', None):
                        hids.internal_integrity.update_component_seal(config_path)
                except Exception:
                    logging.critical('Response policy rollback failed; restart HIDS and verify config seal')
                hids.config.read(config_path, encoding='utf-8-sig')
                hids.response_policy.allow_kill_process = hids.config.getboolean('RESPONSE', 'kill_process', fallback=False)
                hids.response_policy.allow_quarantine = hids.config.getboolean('RESPONSE', 'quarantine', fallback=True)
                hids.anomaly_detection = hids.config.getboolean('MONITORING', 'anomaly_detection', fallback=True)
            return False, f'Policy change failed: {exc}', 500
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

@app.route('/api/permissions/policy', methods=['POST'])
def update_permission_policy():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err}), auth_code

    data = request.get_json(silent=True) or {}
    valid, message = validate_action_request(data)
    if not valid:
        return jsonify({'success': False, 'error': message}), 400
    setting = data.get('setting')
    enabled = data.get('enabled')
    if setting not in {'kill_process', 'quarantine', 'anomaly_detection'} or type(enabled) is not bool:
        return jsonify({'success': False, 'error': 'Provide a supported setting and boolean enabled value'}), 400

    success, result_message, status_code = _persist_response_policy_change(
        setting,
        enabled,
        str(data.get('analyst_id') or data.get('analyst') or 'web_operator_local').strip(),
        str(data.get('justification') or '').strip(),
    )
    return jsonify({'success': success, 'message': result_message, 'error': None if success else result_message}), status_code


@app.route('/api/permissions/windows-settings', methods=['GET'])
def get_windows_settings():
    from windows_security_settings import get_windows_security_settings
    try:
        payload = get_windows_security_settings()
        payload['success'] = True
        return jsonify(payload)
    except Exception as exc:
        logging.error("Failed to inspect Windows security settings: %s", exc)
        return jsonify({
            'success': False,
            'error': f'Unable to inspect Windows security settings: {exc}',
            'settings': [],
        }), 500


@app.route('/api/permissions/windows-settings/open', methods=['POST'])
def open_windows_setting_route():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err}), auth_code

    from windows_security_settings import open_windows_security_setting
    data = request.get_json(silent=True) or {}
    setting_id = str(data.get('setting_id') or '').strip()
    if not setting_id:
        return jsonify({'success': False, 'error': 'setting_id is required'}), 400

    launched, msg, meta = open_windows_security_setting(setting_id)
    if not meta:
        return jsonify({'success': False, 'error': msg}), 400

    if getattr(hids, 'audit_ledger', None) and hids.audit_ledger.is_operational():
        try:
            hids.audit_ledger.append_record('windows_settings_opened', {
                'setting_id': setting_id,
                'setting_name': meta.get('name'),
                'launched': launched,
                'timestamp': get_utc_iso_timestamp(),
            })
        except Exception:
            pass

    return jsonify({
        'success': True,
        'launched': launched,
        'message': msg,
        'settings_path': meta.get('settings_path'),
        'settings_uri': meta.get('settings_uri'),
    })

@app.route('/api/permissions/quarantine', methods=['GET', 'POST'])
def handle_quarantine():
    if request.method == 'GET':
        items = hids.quarantine_manager.list_quarantined_files()
        stats = hids.quarantine_manager.get_storage_stats()
        return jsonify({
            'success': True,
            'items': items,
            'total_count': len(items),
            'storage_stats': stats,
        })

    # POST: Manual quarantine action
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err}), auth_code

    data = request.get_json(silent=True) or {}
    val_ok, val_err = validate_action_request(data)
    if not val_ok:
        return jsonify({'success': False, 'error': val_err}), 400

    file_path = data.get('file_path')
    if not file_path or not isinstance(file_path, str):
        return jsonify({'success': False, 'error': 'Valid file_path is mandatory'}), 400

    analyst_id = str(data.get('analyst_id') or 'web_operator_local').strip()
    justification = str(data.get('justification') or '').strip()
    finding_id = data.get('finding_id')

    # Check ML anomaly finding safeguard across memory and DB
    if data.get('source') == 'ml_anomaly':
        return jsonify({
            'success': False,
            'error': 'ML anomaly detections are alert-only and prohibited from authorizing containment'
        }), 403

    if finding_id:
        target_finding = _find_finding_by_id(finding_id)
        if _is_ml_only_finding(target_finding):
            return jsonify({
                'success': False,
                'error': 'ML anomaly detections are alert-only and prohibited from authorizing containment'
            }), 403

    if not hids.response_policy.allow_quarantine:
        return jsonify({'success': False, 'error': 'Quarantine disabled by response policy'}), 403

    # Fail-closed audit check only after the request has passed policy checks.
    if not hids.audit_ledger or not hids.audit_ledger.is_operational():
        return jsonify({
            'success': False,
            'error': 'Audit ledger is offline or compromised; quarantine refused (fail-closed policy)'
        }), 503

    dest = hids.quarantine_manager.quarantine_file(
        file_path=file_path,
        finding_id=finding_id,
        detection_reason=justification,
        analyst=analyst_id,
    )
    if not dest:
        return jsonify({
            'success': False,
            'error': 'Quarantine operation failed (file missing, inside quarantine, or access denied)'
        }), 500

    details = hids.quarantine_manager.get_file_details(os.path.basename(dest))
    sha256 = details.get('sha256', 'unknown') if details else 'unknown'
    audit_rec = getattr(hids.quarantine_manager, 'last_audit_record', None)

    if hasattr(hids, 'log_database') and hids.log_database:
        hids.log_database.enqueue_event({
            'event_id': f"quar_{uuid.uuid4().hex[:12]}",
            'timestamp_utc': get_utc_iso_timestamp(),
            'event_type': 'response_action',
            'source': 'admin',
            'severity': 'Medium',
            'message': f"File quarantined by administrator ({analyst_id}): {os.path.basename(dest)}",
            'resource_target': dest,
            'file_path': dest,
            'sha256': sha256,
            'action_result': 'quarantined',
            'ledger_seq': audit_rec.get('sequence') if audit_rec else None,
            'ledger_hash': audit_rec.get('record_hash') if audit_rec else None,
            'ledger_verified': 1 if audit_rec else 0,
            'evidence': {
                'action': 'quarantine',
                'analyst_id': analyst_id,
                'justification': justification,
                'finding_id': finding_id,
                'original_path': file_path,
                'destination': dest,
            },
        })

    return jsonify({
        'success': True,
        'message': f"Successfully quarantined file to {dest}",
        'destination': dest,
        'filename': os.path.basename(dest),
        'sha256': sha256,
    })

@app.route('/api/permissions/restore', methods=['POST'])
def restore_file_action():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err}), auth_code

    data = request.get_json(silent=True) or {}
    val_ok, val_err = validate_action_request(data)
    if not val_ok:
        return jsonify({'success': False, 'error': val_err}), 400

    filename = data.get('filename')
    destination = data.get('destination_path')
    analyst_id = str(data.get('analyst_id') or data.get('analyst') or 'web_operator_local').strip()
    justification = str(data.get('justification') or '').strip()
    expected_sha256 = data.get('expected_sha256')

    if not filename or not destination:
        return jsonify({'success': False, 'error': 'Both filename and destination_path are required'}), 400

    if not hids.audit_ledger or not hids.audit_ledger.is_operational():
        return jsonify({
            'success': False,
            'error': 'Audit ledger unavailable or compromised; restoration refused (fail-closed policy)'
        }), 503

    success, msg = hids.quarantine_manager.restore_file(
        quarantined_filename=filename,
        destination_path=destination,
        analyst_id=analyst_id,
        justification=justification,
        expected_sha256=expected_sha256,
    )
    if not success:
        return jsonify({'success': False, 'error': msg}), 400

    audit_rec = getattr(hids.quarantine_manager, 'last_audit_record', None)
    if hasattr(hids, 'log_database') and hids.log_database:
        hids.log_database.enqueue_event({
            'event_id': f"restore_{uuid.uuid4().hex[:12]}",
            'timestamp_utc': get_utc_iso_timestamp(),
            'event_type': 'response_action',
            'source': 'admin',
            'severity': 'Medium',
            'message': f"Quarantined file restored by reviewer ({analyst_id}): {filename} -> {destination}",
            'resource_target': destination,
            'file_path': destination,
            'action_result': 'restored',
            'ledger_seq': audit_rec.get('sequence') if audit_rec else None,
            'ledger_hash': audit_rec.get('record_hash') if audit_rec else None,
            'ledger_verified': 1 if audit_rec else 0,
            'evidence': {
                'action': 'restore',
                'filename': filename,
                'analyst_id': analyst_id,
                'justification': justification,
                'destination': destination,
            },
        })

    return jsonify({'success': True, 'message': msg, 'destination': destination})

@app.route('/api/permissions/purge', methods=['POST'])
def purge_file_action():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err}), auth_code

    data = request.get_json(silent=True) or {}
    val_ok, val_err = validate_action_request(data)
    if not val_ok:
        return jsonify({'success': False, 'error': val_err}), 400

    filename = data.get('filename')
    analyst_id = str(data.get('analyst_id') or data.get('analyst') or 'web_operator_local').strip()
    justification = str(data.get('justification') or '').strip()

    if not filename:
        return jsonify({'success': False, 'error': 'filename is required'}), 400

    if not hids.audit_ledger or not hids.audit_ledger.is_operational():
        return jsonify({
            'success': False,
            'error': 'Audit ledger unavailable or compromised; purge refused (fail-closed policy)'
        }), 503

    success, msg = hids.quarantine_manager.purge_file(
        quarantined_filename=filename,
        analyst_id=analyst_id,
        justification=justification,
    )
    if not success:
        return jsonify({'success': False, 'error': msg}), 400

    action_result = 'pending_audit_log' if ('PENDING_AUDIT_LOG' in msg or 'needs review' in msg) else 'purged'
    audit_rec = getattr(hids.quarantine_manager, 'last_audit_record', None)

    if hasattr(hids, 'log_database') and hids.log_database:
        try:
            hids.log_database.enqueue_event({
                'event_id': f"purge_{uuid.uuid4().hex[:12]}",
                'timestamp_utc': get_utc_iso_timestamp(),
                'event_type': 'response_action',
                'source': 'admin',
                'severity': 'Low',
                'message': f"Quarantined sample purged by administrator ({analyst_id}): {filename}",
                'resource_target': filename,
                'action_result': action_result,
                'ledger_seq': audit_rec.get('sequence') if audit_rec else None,
                'ledger_hash': audit_rec.get('record_hash') if audit_rec else None,
                'ledger_verified': 1 if audit_rec else 0,
                'evidence': {
                    'action': 'purge',
                    'filename': filename,
                    'analyst_id': analyst_id,
                    'justification': justification,
                    'outcome': action_result,
                },
            })
        except Exception:
            logging.exception('Quarantine purge completed and ledgered, but SQLite mirror logging failed')

    return jsonify({'success': True, 'action_result': action_result, 'message': msg})

def _record_termination_attempt(
    pid: int,
    process_name: Optional[str],
    analyst_id: str,
    justification: str,
    finding_id: Optional[str],
    outcome: str,
    action_result: str,
    reason: str = "",
    create_time: Optional[float] = None,
):
    """Persist termination attempt (succeeded, denied, or failed) into audit ledger and SQLite."""
    ts = get_utc_iso_timestamp()
    audit_rec = None
    if getattr(hids, 'audit_ledger', None) and hids.audit_ledger.is_operational():
        try:
            audit_rec = hids.audit_ledger.append_record('process_termination_action', {
                'action': 'process_termination',
                'pid': pid,
                'process_name': process_name or 'unknown',
                'create_time': create_time,
                'analyst_id': analyst_id,
                'justification': justification,
                'finding_id': finding_id,
                'outcome': outcome,
                'action_result': action_result,
                'reason': reason,
                'timestamp': ts,
            })
        except Exception as exc:
            logging.error("Failed to audit termination attempt for PID %s: %s", pid, exc)

    if getattr(hids, 'log_database', None):
        try:
            hids.log_database.enqueue_event({
                'event_id': f"term_{pid}_{uuid.uuid4().hex[:10]}",
                'timestamp_utc': ts,
                'event_type': 'response_action',
                'source': 'admin',
                'severity': 'High' if outcome == 'TERMINATED' else 'Medium',
                'message': f"Process termination {action_result}: {process_name or 'unknown'} (PID: {pid})",
                'resource_target': process_name or str(pid),
                'process_name': process_name or '',
                'pid': pid,
                'action_result': action_result,
                'ledger_seq': audit_rec.get('sequence') if audit_rec else None,
                'ledger_hash': audit_rec.get('record_hash') if audit_rec else None,
                'ledger_verified': 1 if audit_rec else 0,
                'evidence': {
                    'action': 'process_termination',
                    'pid': pid,
                    'process_name': process_name,
                    'analyst_id': analyst_id,
                    'justification': justification,
                    'finding_id': finding_id,
                    'outcome': outcome,
                    'reason': reason,
                },
            })
        except Exception as exc:
            logging.error("Failed to record termination attempt in DB: %s", exc)
    return audit_rec


@app.route('/api/permissions/terminate', methods=['POST'])
def terminate_process_action():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'action_result': 'denied by policy', 'error': auth_err}), auth_code

    data = request.get_json(silent=True) or {}
    val_ok, val_err = validate_action_request(data)
    if not val_ok:
        return jsonify({'success': False, 'action_result': 'denied by policy', 'error': val_err}), 400

    pid = data.get('pid')
    if not pid or not isinstance(pid, int) or pid <= 0:
        return jsonify({'success': False, 'action_result': 'denied by policy', 'error': 'Valid positive integer PID is mandatory'}), 400

    analyst_id = str(data.get('analyst_id') or data.get('analyst') or 'web_operator_local').strip()
    justification = str(data.get('justification') or '').strip()
    expected_name = data.get('expected_name') or data.get('process_name')
    expected_create_time = data.get('expected_create_time') or data.get('create_time')
    expected_exe_path = data.get('expected_exe_path') or data.get('exe_path')
    finding_id = data.get('finding_id')

    # Protected critical Windows OS processes checked immediately
    if expected_name and is_critical_process(expected_name):
        err_msg = f"Termination refused: critical system process '{expected_name}' (PID: {pid}) is protected Windows OS infrastructure"
        _record_termination_attempt(pid, expected_name, analyst_id, justification, finding_id, 'DENIED_PROTECTED_PROCESS', 'protected process', err_msg)
        return jsonify({
            'success': False,
            'action_result': 'protected process',
            'error': err_msg
        }), 403

    # Check response policy first
    allow_kill = hids.config.getboolean('RESPONSE', 'kill_process', fallback=False)
    if not allow_kill:
        err_msg = 'Process termination disabled by response policy ([RESPONSE] kill_process=false)'
        _record_termination_attempt(pid, expected_name, analyst_id, justification, finding_id, 'DENIED_BY_POLICY', 'denied by policy', err_msg)
        return jsonify({
            'success': False,
            'action_result': 'denied by policy',
            'error': err_msg
        }), 403

    # Fail closed for otherwise authorized termination requests.
    if not hids.audit_ledger or not hids.audit_ledger.is_operational():
        return jsonify({
            'success': False,
            'action_result': 'denied by policy',
            'error': 'Audit ledger unavailable or compromised; process termination refused (fail-closed policy)'
        }), 503

    # 3. ML anomaly finding safeguard across memory and DB
    if finding_id:
        target_finding = _find_finding_by_id(finding_id)
        if _is_ml_only_finding(target_finding):
            err_msg = 'ML anomaly findings operate in alert-only mode and are strictly prohibited from authorizing process termination'
            _record_termination_attempt(pid, expected_name, analyst_id, justification, finding_id, 'DENIED_ML_ONLY', 'denied by policy', err_msg)
            return jsonify({
                'success': False,
                'action_result': 'denied by policy',
                'error': err_msg
            }), 403

    # 4. Revalidate process target (PID reuse / target change defense)
    reval_res = revalidate_process_target(
        pid=pid,
        expected_name=expected_name,
        expected_create_time=expected_create_time,
        expected_exe_path=expected_exe_path,
    )
    valid_proc, proc_obj, reval_msg = reval_res[0], reval_res[1], reval_res[2]
    reval_status = getattr(reval_res, 'status', 'PID changed') or 'PID changed'

    if not valid_proc or not proc_obj:
        status_code = 403 if reval_status in ('protected process', 'access denied') else (404 if reval_status == 'process exited' else 409)
        _record_termination_attempt(pid, expected_name, analyst_id, justification, finding_id, f'FAILED_{reval_status.upper().replace(" ", "_")}', reval_status, reval_msg)
        return jsonify({'success': False, 'action_result': reval_status, 'error': reval_msg}), status_code

    proc_name = proc_obj.name().lower()

    # 5. Protected critical Windows OS processes
    if is_critical_process(proc_name):
        err_msg = f"Process '{proc_name}' (PID: {pid}) is protected Windows OS infrastructure; termination permanently prohibited"
        _record_termination_attempt(pid, proc_name, analyst_id, justification, finding_id, 'DENIED_PROTECTED_PROCESS', 'protected process', err_msg)
        return jsonify({
            'success': False,
            'action_result': 'protected process',
            'error': err_msg
        }), 403

    # 6. Execute termination with exit verification
    try:
        p_create_time = proc_obj.create_time() if hasattr(proc_obj, 'create_time') else None
        proc_obj.terminate()

        # Wait for termination verification
        try:
            proc_obj.wait(timeout=2.0)
        except psutil.TimeoutExpired:
            try:
                proc_obj.kill()
                proc_obj.wait(timeout=1.0)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
                pass

        if proc_obj.is_running():
            err_msg = f"Process PID {pid} did not terminate within timeout window"
            _record_termination_attempt(pid, proc_name, analyst_id, justification, finding_id, 'FAILED_TIMEOUT', 'timeout', err_msg, p_create_time)
            return jsonify({
                'success': False,
                'action_result': 'timeout',
                'error': err_msg
            }), 504

        audit_rec = _record_termination_attempt(
            pid, proc_name, analyst_id, justification, finding_id,
            'TERMINATED', 'terminated', 'Process terminated after revalidation', p_create_time
        )

        return jsonify({
            'success': True,
            'action_result': 'terminated',
            'message': f"Successfully terminated process '{proc_name}' (PID: {pid})",
            'pid': pid,
            'process_name': proc_name,
            'audit_sequence': audit_rec.get('sequence') if audit_rec else None,
        })
    except psutil.AccessDenied as exc:
        _record_termination_attempt(pid, proc_name, analyst_id, justification, finding_id, 'FAILED_ACCESS_DENIED', 'access denied', str(exc))
        return jsonify({'success': False, 'action_result': 'access denied', 'error': str(exc)}), 403
    except psutil.NoSuchProcess:
        _record_termination_attempt(pid, proc_name, analyst_id, justification, finding_id, 'ALREADY_EXITED', 'process exited', 'Process already exited')
        return jsonify({'success': True, 'action_result': 'process exited', 'message': f"Process PID {pid} already exited"}), 200
    except Exception as exc:
        logging.error("Failed to terminate process %s: %s", pid, exc)
        _record_termination_attempt(pid, proc_name, analyst_id, justification, finding_id, 'FAILED_SYSTEM_ERROR', 'system error', str(exc))
        return jsonify({'success': False, 'action_result': 'system error', 'error': f"Termination failed: {exc}"}), 500

@app.route('/api/alerts/recent', methods=['GET'])
def get_recent_alerts():
    cursor = request.args.get('cursor')
    created_after = request.args.get('created_after')
    limit = request.args.get('limit', default=50, type=int)
    unacknowledged_only = request.args.get('unacknowledged_only', default=False, type=lambda v: str(v).lower() in ('1', 'true', 'yes'))

    if not hasattr(hids, 'log_database') or not hids.log_database:
        return jsonify({'success': False, 'error': 'Database offline'}), 503

    hids.log_database.flush(timeout=0.2)
    db_res = hids.log_database.get_recent_alerts(
        cursor=cursor,
        created_after=created_after,
        limit=limit,
        unacknowledged_only=unacknowledged_only,
    )
    alerts = db_res.get('alerts', [])

    for a in alerts:
        a['notification_event'] = {
            'should_notify': a.get('severity') in ('High', 'Critical') and not a.get('acknowledged'),
            'sound_recommended': a.get('severity') in ('High', 'Critical') and not a.get('acknowledged'),
            'severity': a.get('severity'),
            'detection_methods': a.get('detection_methods') or [a.get('source', 'unknown')],
            'affected_target': a.get('resource_target') or a.get('process_name') or a.get('file_path') or 'Unknown Target',
            'recommended_next_action': 'Investigate immediately' if a.get('severity') in ('High', 'Critical') else 'Review finding',
        }

    return jsonify({
        'success': True,
        'count': len(alerts),
        'alerts': alerts,
        'next_cursor': db_res.get('cursor') or cursor,
    })

@app.route('/api/alerts/hourly-counts', methods=['GET'])
def get_hourly_counts():
    hours = request.args.get('hours', default=24, type=int)
    if not hasattr(hids, 'log_database') or not hids.log_database:
        return jsonify({'success': False, 'error': 'Database offline'}), 503

    counts = hids.log_database.get_hourly_counts(hours=hours)
    return jsonify({
        'success': True,
        'hours': hours,
        'counts': counts,
    })

@app.route('/api/alerts/<event_id>/acknowledge', methods=['POST'])
@app.route('/api/alerts/acknowledge', methods=['POST'])
def acknowledge_alert(event_id=None):
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err}), auth_code

    data = request.get_json(silent=True) or {}
    target_id = event_id or data.get('event_id')
    if not target_id:
        return jsonify({'success': False, 'error': 'event_id is required'}), 400

    analyst_id = str(data.get('analyst_id') or data.get('analyst') or 'web_operator_local').strip()
    justification = str(data.get('justification') or 'Acknowledged by operator').strip()

    if not hasattr(hids, 'log_database') or not hids.log_database:
        return jsonify({'success': False, 'error': 'Database offline'}), 503

    hids.log_database.flush(timeout=0.2)
    ok = hids.log_database.acknowledge_alert(target_id, analyst_id, justification)
    if not ok:
        return jsonify({'success': False, 'error': f"Alert '{target_id}' not found or update failed"}), 404

    now_ts = get_utc_iso_timestamp()
    _sync_acknowledge_memory(str(target_id), analyst_id, now_ts)

    if hasattr(hids, 'audit_ledger') and hids.audit_ledger and hids.audit_ledger.is_operational():
        hids.audit_ledger.append_record('alert_acknowledged', {
            'event_id': target_id,
            'acknowledged_by': analyst_id,
            'justification': justification,
            'timestamp': now_ts,
        })

    return jsonify({
        'success': True,
        'event_id': target_id,
        'acknowledged': True,
        'acknowledged_by': analyst_id,
        'acknowledged_at': now_ts,
    })

@app.route('/api/ml/status', methods=['GET'])
def get_ml_status():
    if not hasattr(hids, 'ml_pipeline') or not hids.ml_pipeline:
        return jsonify({'success': False, 'error': 'ML pipeline offline'}), 503
    return jsonify({
        'success': True,
        'status': hids.ml_pipeline.get_model_status(),
    })

@app.route('/api/ml/retrain', methods=['POST'])
def retrain_ml_models():
    auth_ok, auth_err, auth_code = check_permission_auth()
    if not auth_ok:
        return jsonify({'success': False, 'error': auth_err}), auth_code

    data = request.get_json(silent=True) or {}
    valid, message = validate_action_request(data)
    if not valid:
        return jsonify({'success': False, 'error': message}), 400

    analyst_id = str(data.get('analyst_id') or 'web_operator_local').strip()
    justification = str(data.get('justification') or '').strip()

    if not hasattr(hids, 'audit_ledger') or not hids.audit_ledger or not hids.audit_ledger.is_operational():
        return jsonify({'success': False, 'error': 'Audit ledger offline or compromised'}), 503

    if not hasattr(hids, 'ml_pipeline') or not hids.ml_pipeline:
        return jsonify({'success': False, 'error': 'ML pipeline offline'}), 503

    success, res_meta = hids.ml_pipeline.train_on_baseline()
    if not success:
        return jsonify({'success': False, 'error': str(res_meta)}), 500

    audit_rec = hids.audit_ledger.append_record('ml_models_retrained', {
        'action': 'ml_models_retrained',
        'analyst_id': analyst_id,
        'justification': justification,
        'result': 'MODELS_TRAINED_AND_SIGNED',
        'timestamp': get_utc_iso_timestamp(),
    })

    return jsonify({
        'success': True,
        'message': 'ML anomaly models successfully retrained and signed on benign observations',
        'audit_sequence': audit_rec.get('sequence') if audit_rec else None,
        'model_status': hids.ml_pipeline.get_model_status(),
    })

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Windows Host Intrusion Detection System (HIDS)")
    parser.add_argument("--config", "-c", dest="config_path", default=None, help="Path to configuration INI file")
    parser.add_argument("--preflight", action="store_true", help="Run deployment preflight checks and exit")
    parser.add_argument("--provision-seal", action="store_true", help="Provision internal cryptographic seal and exit")
    parser.add_argument("--learn", action="store_true", help="Run baseline learning mode and exit")
    parser.add_argument("--host", default="127.0.0.1", help="Web UI host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Web UI port (default: 5000)")
    args = parser.parse_args()

    if args.config_path:
        hids = HIDS(config_file=args.config_path)

    if args.preflight:
        from preflight import run_preflight_checks
        res = run_preflight_checks(hids_instance=hids, config_path=args.config_path)
        sys.exit(0 if res.get('passed', False) else 1)
    if args.provision_seal:
        success = hids.provision_seal()
        print(f"Authoritative internal seal provisioned: {success}")
        sys.exit(0)
    if args.learn:
        hids.build_baseline()
        print("Baseline learning complete. Restart HIDS in normal mode.")
        sys.exit(0)
    app.run(host=args.host, port=args.port, debug=False)

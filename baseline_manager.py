"""
Baseline Manager for HIDS Phase 3.
Provides a versioned, multi-dimensional behavior baseline:
- Process ancestry relationships (parent -> child)
- Standard executable filesystem locations
- Known persistence registry entries
- Explicit administrative provisioning, learning control, and reset actions
- Tamper protection integrated with InternalIntegrityMonitor
- Compromise-aware: Suppresses automatic learning during active alerts or ledger compromise
"""

import json
import logging
import os
import shutil
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from finding import get_utc_iso_timestamp
from normalizer import normalize_path

logger = logging.getLogger(__name__)

# Windows-specific security APIs
try:
    from tamper_evident_log import apply_windows_acl
except ImportError:
    apply_windows_acl = lambda p, raise_on_failure=False: False


class BaselineManager:
    """
    Manages structured behavior baseline with explicit lifecycle:
    - Versioned schema (v3.0.0)
    - Learning vs Enforced state tracking
    - Explicit provisioning and reset actions
    - Cryptographic seal integration
    - Poisoning protection (refuses learning during compromised periods)
    """

    def __init__(
        self,
        baseline_path: str = "hids_baseline.json",
        learning_duration: int = 3600,
        integrity_monitor: Optional[Any] = None,
    ):
        self.baseline_path = os.path.abspath(baseline_path)
        self.learning_duration = learning_duration
        self.integrity_monitor = integrity_monitor

        self.version = "3.0.0"
        self.created_at = get_utc_iso_timestamp()
        self.updated_at = self.created_at
        self.is_learning: bool = False
        self.learning_started_at: Optional[str] = None
        self.total_learning_samples: int = 0

        # Multi-dimensional baseline structures
        self.process_ancestry: Dict[str, int] = {}
        self.standard_exe_locations: Dict[str, List[str]] = {}
        self.known_persistence_entries: Dict[str, Dict[str, str]] = {}
        self.file_activity_baseline: Dict[str, Any] = {
            "average_rate_per_minute": 0.0,
            "max_burst_observed": 0,
        }

        # Load or initialize
        if os.path.exists(self.baseline_path):
            self.load_baseline()
        else:
            self.is_learning = True
            self.learning_started_at = get_utc_iso_timestamp()
            logger.info("No baseline found at %s. Initialized in LEARNING mode.", self.baseline_path)

    def load_baseline(self) -> bool:
        """Load baseline from disk, supporting both legacy and v3 schemas."""
        try:
            with open(self.baseline_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            self.version = data.get("version", "2.0.0")
            self.created_at = data.get("created_at", get_utc_iso_timestamp())
            self.updated_at = data.get("updated_at", get_utc_iso_timestamp())

            learning_state = data.get("learning_state", {})
            self.is_learning = learning_state.get("is_learning", False)
            self.learning_started_at = learning_state.get("learning_started_at")
            self.total_learning_samples = learning_state.get("total_learning_samples", 0)

            # Support legacy 'process_tree' or modern 'process_ancestry'
            self.process_ancestry = data.get("process_ancestry") or data.get("process_tree", {})
            self.standard_exe_locations = data.get("standard_executable_locations", {})
            self.known_persistence_entries = data.get("known_persistence_entries", {})
            self.file_activity_baseline = data.get("file_activity_baseline", self.file_activity_baseline)

            logger.info(
                "Loaded baseline v%s (%d ancestry pairs, %d locations, learning=%s)",
                self.version, len(self.process_ancestry), len(self.standard_exe_locations), self.is_learning
            )
            return True
        except Exception as exc:
            logger.warning("Could not load baseline from %s: %s", self.baseline_path, exc)
            self.is_learning = True
            return False

    def save_baseline(self) -> bool:
        """Atomically persist baseline to disk with Windows ACL and update cryptographic seal."""
        tmp_path = f"{self.baseline_path}.tmp"
        try:
            os.makedirs(os.path.dirname(self.baseline_path), exist_ok=True)
            self.updated_at = get_utc_iso_timestamp()
            payload = {
                "version": self.version,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "learning_state": {
                    "is_learning": self.is_learning,
                    "learning_started_at": self.learning_started_at,
                    "learning_duration_seconds": self.learning_duration,
                    "total_learning_samples": self.total_learning_samples,
                },
                "process_ancestry": self.process_ancestry,
                "process_tree": self.process_ancestry,  # Backwards compatibility
                "standard_executable_locations": self.standard_exe_locations,
                "known_persistence_entries": self.known_persistence_entries,
                "file_activity_baseline": self.file_activity_baseline,
            }

            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())

            apply_windows_acl(tmp_path, raise_on_failure=False)
            os.replace(tmp_path, self.baseline_path)
            apply_windows_acl(self.baseline_path, raise_on_failure=False)

            # Update component seal in InternalIntegrityMonitor
            if self.integrity_monitor:
                try:
                    self.integrity_monitor.update_component_seal(self.baseline_path)
                except Exception as exc:
                    logger.warning("Could not update seal after saving baseline: %s", exc)

            logger.info("Saved baseline v%s (%d ancestry pairs)", self.version, len(self.process_ancestry))
            return True
        except Exception as exc:
            if os.path.exists(tmp_path):
                try: os.remove(tmp_path)
                except OSError: pass
            logger.error("Failed to save baseline: %s", exc)
            return False

    def start_learning(self, duration_seconds: Optional[int] = None) -> bool:
        """Enter explicit learning mode."""
        self.is_learning = True
        self.learning_started_at = get_utc_iso_timestamp()
        if duration_seconds:
            self.learning_duration = duration_seconds
        logger.info("Baseline learning mode ACTIVATED (duration=%ss)", self.learning_duration)
        return self.save_baseline()

    def provision_baseline(self) -> bool:
        """
        Explicit administrative action: locks in the current learned state,
        exits learning mode, and seals baseline.
        """
        self.is_learning = False
        self.learning_started_at = None
        self.version = "3.0.0"
        logger.info(
            "Baseline explicitly PROVISIONED and sealed (%d ancestry pairs, %d locations)",
            len(self.process_ancestry), len(self.standard_exe_locations)
        )
        return self.save_baseline()

    def reset_baseline(self) -> bool:
        """
        Explicit administrative reset: wipes learned models and enters fresh learning state.
        """
        self.process_ancestry = {}
        self.standard_exe_locations = {}
        self.known_persistence_entries = {}
        self.total_learning_samples = 0
        self.is_learning = True
        self.learning_started_at = get_utc_iso_timestamp()
        self.created_at = self.learning_started_at
        logger.warning("Baseline explicitly RESET. Re-entered learning mode.")
        return self.save_baseline()

    def record_process_observation(
        self,
        parent_name: Optional[str],
        child_name: str,
        exe_path: Optional[str] = None,
        is_compromised_or_alert: bool = False,
    ):
        """
        Record observed process ancestry during learning mode.
        Guarded: Refuses to learn during compromised or active alert periods.
        """
        if not self.is_learning:
            return
        if is_compromised_or_alert:
            logger.debug("Suppressed baseline learning for %s due to active threat/compromise", child_name)
            return

        p_name = (parent_name or "unknown").lower().strip()
        c_name = child_name.lower().strip()
        pair_key = f"{p_name}->{c_name}"

        self.process_ancestry[pair_key] = self.process_ancestry.get(pair_key, 0) + 1
        self.total_learning_samples += 1

        if exe_path:
            norm_path, _ = normalize_path(exe_path)
            directory = os.path.dirname(norm_path or exe_path).lower()
            if directory:
                locs = self.standard_exe_locations.setdefault(c_name, [])
                if directory not in locs:
                    locs.append(directory)

    def record_persistence_observation(
        self,
        full_key: str,
        value_name: Optional[str],
        value_data: Optional[str],
        is_compromised_or_alert: bool = False,
    ):
        """Record known legitimate persistence entries during learning mode."""
        if not self.is_learning or is_compromised_or_alert or not value_name:
            return

        k = full_key.lower().strip()
        v_name = value_name.lower().strip()
        entries = self.known_persistence_entries.setdefault(k, {})
        entries[v_name] = (value_data or "").lower().strip()

    def check_process_anomalies(
        self,
        parent_name: Optional[str],
        child_name: str,
        exe_path: Optional[str] = None,
    ) -> List[str]:
        """
        Compare an active process observation against the established baseline.
        Returns explainable anomaly markers if behavior deviates from baseline.
        """
        if self.is_learning:
            return []

        anomalies: List[str] = []
        p_name = (parent_name or "unknown").lower().strip()
        c_name = child_name.lower().strip()
        pair_key = f"{p_name}->{c_name}"

        # 1. Unseen process ancestry
        if pair_key not in self.process_ancestry:
            anomalies.append(f"unseen process ancestry ({pair_key})")

        # 2. Anomalous executable directory
        if exe_path and c_name in self.standard_exe_locations:
            norm_path, _ = normalize_path(exe_path)
            directory = os.path.dirname(norm_path or exe_path).lower()
            known_dirs = self.standard_exe_locations[c_name]
            if known_dirs and directory not in known_dirs:
                anomalies.append(f"anomalous executable path for {c_name} ({directory})")

        return anomalies

    def check_persistence_anomalies(
        self,
        full_key: str,
        value_name: Optional[str],
        value_data: Optional[str],
    ) -> List[str]:
        """Check if a registry persistence value is unknown in the established baseline."""
        if self.is_learning or not value_name:
            return []

        k = full_key.lower().strip()
        v_name = value_name.lower().strip()
        v_data = (value_data or "").lower().strip()

        known = self.known_persistence_entries.get(k, {})
        if v_name not in known:
            return [f"unseen persistence value '{value_name}' in {full_key}"]
        elif known[v_name] != v_data:
            return [f"modified persistence value data for '{value_name}' (expected: {known[v_name]})"]

        return []

    def get_status(self) -> Dict[str, Any]:
        """Return structured baseline state summary."""
        return {
            "version": self.version,
            "baseline_path": self.baseline_path,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "is_learning": self.is_learning,
            "learning_started_at": self.learning_started_at,
            "learning_duration_seconds": self.learning_duration,
            "total_learning_samples": self.total_learning_samples,
            "tracked_ancestry_pairs": len(self.process_ancestry),
            "tracked_executable_locations": len(self.standard_exe_locations),
            "tracked_persistence_keys": len(self.known_persistence_entries),
        }

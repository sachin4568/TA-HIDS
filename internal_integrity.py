import hmac
import hashlib
import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

from file_integrity import compute_file_identity
from finding import Finding, get_utc_iso_timestamp
from normalizer import normalize_path

logger = logging.getLogger(__name__)

# Windows-specific security APIs
try:
    from tamper_evident_log import apply_windows_acl, canonical_json, SecurityProtectionError
except ImportError:
    apply_windows_acl = lambda p, raise_on_failure=False: False
    canonical_json = lambda d: json.dumps(d, sort_keys=True, separators=(",", ":"))
    class SecurityProtectionError(Exception): pass

DEFAULT_CRITICAL_FILES = [
    "config.ini",
    "config.deployment.ini",
    "signatures_active.yara",
    "signature_manifest.json",
    "hash_indicators.json",
    "signatures.py",
    "hids_baseline.json",
    "hids_file_baseline.json",
]



class InternalIntegrityMonitor:
    """
    Monitors configuration, signatures, and baselines (process & file) for unauthorized changes.
    Guarantees:
    - No silent re-sealing: If internal_seal.json is missing at runtime, it fails closed
      and generates a Critical finding. Re-sealing requires explicit administrative provisioning.
    - Cryptographic seal signature: The seal is signed with the checkpoint HMAC key,
      preventing offline tampering with the seal itself.
    - Covers file integrity baseline (hids_file_baseline.json) as well as config, signatures, and process baseline.
    - Temporary seal files are created with restrictive DACLs before writing.
    """

    def __init__(
        self,
        critical_files: Optional[List[str]] = None,
        seal_path: str = "internal_seal.json",
        auto_seal_if_missing: bool = False,
        signing_key: Optional[bytes] = None,
        security_mode: str = "windows_enforced",
    ):
        self.seal_path = os.path.abspath(seal_path)
        self.signing_key = signing_key
        self.security_mode = security_mode.strip().lower()
        self.is_enforced = (self.security_mode == "windows_enforced")

        self.critical_files: List[str] = []
        seen_targets = set()
        for path in critical_files or DEFAULT_CRITICAL_FILES:
            norm, _ = normalize_path(path)
            target = norm or os.path.abspath(path)
            if target not in seen_targets:
                seen_targets.add(target)
                self.critical_files.append(target)

        self.sealed_state: Dict[str, Dict[str, Any]] = {}
        self.is_sealed: bool = False
        self.seal_tampered: bool = False
        self.seal_tamper_reason: Optional[str] = None
        self.acl_protected: bool = False

        if os.path.exists(self.seal_path):
            self.load_seal()
        elif auto_seal_if_missing:
            logger.warning("Auto-sealing internal state because auto_seal_if_missing=True")
            self.provision_seal()
        else:
            self.is_sealed = False
            logger.critical("AUTHORITATIVE INTERNAL SEAL MISSING at %s (Fail-Closed)", self.seal_path)

    def _compute_seal_signature(self, components: Dict[str, Any]) -> Optional[str]:
        """Compute HMAC-SHA256 signature for sealed components using signing key."""
        if not self.signing_key:
            return None
        canon = canonical_json(components).encode("utf-8")
        return hmac.new(self.signing_key, canon, hashlib.sha256).hexdigest()

    def provision_seal(self) -> bool:
        """
        Explicit administrative provisioning of the reference seal.
        Must be invoked explicitly (not silently on missing file during normal runs).
        """
        new_seal: Dict[str, Dict[str, Any]] = {}
        for path in self.critical_files:
            if os.path.exists(path):
                identity = compute_file_identity(path)
                new_seal[path] = {
                    "sha256": identity["sha256"],
                    "size_bytes": identity["size_bytes"],
                    "mtime_utc": identity["mtime_utc"],
                    "sealed_at": get_utc_iso_timestamp(),
                    "data_availability": identity["data_availability"],
                }
            else:
                new_seal[path] = {
                    "sha256": None,
                    "size_bytes": 0,
                    "mtime_utc": None,
                    "sealed_at": get_utc_iso_timestamp(),
                    "data_availability": {"file_access": "UNAVAILABLE:INITIAL_PROVISIONING_ABSENT"},
                }

        self.sealed_state = new_seal
        signature = self._compute_seal_signature(new_seal)

        tmp_path = f"{self.seal_path}.tmp"
        try:
            os.makedirs(os.path.dirname(self.seal_path), exist_ok=True)
            with open(tmp_path, "w", encoding="utf-8") as f:
                pass  # create empty first
            apply_windows_acl(tmp_path, raise_on_failure=False)

            payload = {
                "version": "1.0",
                "sealed_at": get_utc_iso_timestamp(),
                "components": self.sealed_state,
                "seal_signature": signature,
            }
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())

            os.replace(tmp_path, self.seal_path)
            self.acl_protected = apply_windows_acl(self.seal_path, raise_on_failure=self.is_enforced)
            self.is_sealed = True
            self.seal_tampered = False
            logger.info("Internal integrity baseline explicitly provisioned for %d critical files (acl=%s)", len(self.sealed_state), self.acl_protected)
            return True
        except SecurityProtectionError:
            if os.path.exists(tmp_path):
                try: os.remove(tmp_path)
                except OSError: pass
            raise
        except Exception as exc:
            if os.path.exists(tmp_path):
                try: os.remove(tmp_path)
                except OSError: pass
            logger.error("Failed to persist internal integrity seal: %s", exc)
            return False

    def load_seal(self) -> bool:
        """Load sealed reference state from disk and verify its signature."""
        try:
            with open(self.seal_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            components = data.get("components", {})
            stored_signature = data.get("seal_signature")

            # Verify signature if key is configured
            if self.signing_key:
                if not stored_signature:
                    self.seal_tampered = True
                    self.seal_tamper_reason = "INTERNAL SEAL SIGNATURE MISSING: seal_signature was omitted or stripped!"
                    self.is_sealed = False
                    logger.critical(self.seal_tamper_reason)
                    return False
                expected_signature = self._compute_seal_signature(components)
                if not expected_signature or not hmac.compare_digest(stored_signature, expected_signature):
                    self.seal_tampered = True
                    self.seal_tamper_reason = "INTERNAL SEAL SIGNATURE INVALID: internal_seal.json has been tampered with!"
                    self.is_sealed = False
                    logger.critical(self.seal_tamper_reason)
                    return False

            self.sealed_state = components
            self.is_sealed = True
            self.seal_tampered = False
            self.acl_protected = apply_windows_acl(self.seal_path, raise_on_failure=False)
            logger.info("Loaded internal integrity seal with %d components (acl=%s)", len(self.sealed_state), self.acl_protected)
            return True
        except Exception as exc:
            logger.warning("Failed to load internal integrity seal from %s: %s", self.seal_path, exc)
            self.sealed_state = {}
            self.is_sealed = False
            return False

    def update_component_seal(self, path: str) -> bool:
        """
        Authorized update of a single component's seal (e.g. when HIDS legitimately saves its baseline).
        Refuses if the existing seal has failed verification.
        """
        if self.seal_tampered:
            logger.critical("Refusing to update component seal while internal seal is compromised")
            return False
        norm, _ = normalize_path(path)
        target = norm or os.path.abspath(path)
        if target not in self.critical_files:
            self.critical_files.append(target)
        identity = compute_file_identity(target)
        self.sealed_state[target] = {
            "sha256": identity["sha256"],
            "size_bytes": identity["size_bytes"],
            "mtime_utc": identity["mtime_utc"],
            "sealed_at": get_utc_iso_timestamp(),
            "data_availability": identity["data_availability"],
        }
        signature = self._compute_seal_signature(self.sealed_state)
        tmp_path = f"{self.seal_path}.tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                pass
            apply_windows_acl(tmp_path, raise_on_failure=False)

            payload = {
                "version": "1.0",
                "sealed_at": get_utc_iso_timestamp(),
                "components": self.sealed_state,
                "seal_signature": signature,
            }
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())

            os.replace(tmp_path, self.seal_path)
            apply_windows_acl(self.seal_path, raise_on_failure=False)
            return True
        except Exception as exc:
            if os.path.exists(tmp_path):
                try: os.remove(tmp_path)
                except OSError: pass
            logger.error("Failed to update seal for %s: %s", target, exc)
            return False

    def check_internal_integrity(self) -> List[Finding]:
        """
        Verify that configuration, signatures, and baselines match their sealed reference hashes.
        FAILS CLOSED: If seal is missing or tampered with, reports Critical finding.
        """
        findings: List[Finding] = []

        if self.seal_tampered:
            findings.append(
                Finding(
                    source="integrity",
                    message=f"CRITICAL SEAL FORGERY DETECTED: {self.seal_tamper_reason}",
                    severity="Critical",
                    confidence=1.0,
                    rule_or_detector_version="integrity:seal_tampering@1.0.0",
                    response_status="alert_only",
                    evidence={"seal_path": self.seal_path, "reason": self.seal_tamper_reason},
                    data_availability={"seal_access": "UNAVAILABLE:SIGNATURE_MISMATCH"},
                    process_path=self.seal_path,
                    alert_type="Integrity",
                )
            )
            return findings

        if not self.is_sealed or not os.path.exists(self.seal_path):
            findings.append(
                Finding(
                    source="integrity",
                    message=f"CRITICAL INTERNAL SEAL MISSING: {self.seal_path} not found. Cannot verify system integrity!",
                    severity="Critical",
                    confidence=1.0,
                    rule_or_detector_version="integrity:missing_internal_seal@1.0.0",
                    response_status="alert_only",
                    evidence={"seal_path": self.seal_path, "status": "FAIL_CLOSED_UNSEALED"},
                    data_availability={"seal_access": "UNAVAILABLE:SEAL_FILE_MISSING"},
                    process_path=self.seal_path,
                    alert_type="Integrity",
                )
            )
            return findings

        for path in self.critical_files:
            file_name = os.path.basename(path)
            expected = self.sealed_state.get(path)

            if not expected:
                identity = compute_file_identity(path)
                findings.append(
                    Finding(
                        source="integrity",
                        message=f"UNSEALED INTERNAL COMPONENT: {file_name} has no cryptographic baseline seal",
                        severity="High",
                        confidence=0.85,
                        rule_or_detector_version="integrity:unsealed_internal_component@1.0.0",
                        response_status="alert_only",
                        evidence={
                            "path": path,
                            "observed_sha256": identity["sha256"],
                            "observed_size": identity["size_bytes"],
                        },
                        data_availability=identity["data_availability"],
                        process_path=path,
                        alert_type="Integrity",
                    )
                )
                continue

            if expected.get("sha256") is None and not os.path.exists(path):
                continue

            if not os.path.exists(path):
                findings.append(
                    Finding(
                        source="integrity",
                        message=f"CRITICAL INTERNAL COMPONENT MISSING: {file_name} was removed or deleted!",
                        severity="Critical",
                        confidence=1.0,
                        rule_or_detector_version="integrity:missing_internal_component@1.0.0",
                        response_status="alert_only",
                        evidence={
                            "path": path,
                            "expected_sha256": expected.get("sha256"),
                            "expected_size_bytes": expected.get("size_bytes"),
                            "sealed_at": expected.get("sealed_at"),
                        },
                        data_availability={"file_access": "UNAVAILABLE:NOT_FOUND_ON_DISK"},
                        process_path=path,
                        alert_type="Integrity",
                    )
                )
                continue

            current = compute_file_identity(path)

            if current["sha256"] is None:
                findings.append(
                    Finding(
                        source="integrity",
                        message=f"INTERNAL COMPONENT UNREADABLE: {file_name} cannot be verified ({current['data_availability'].get('sha256')})",
                        severity="High",
                        confidence=0.9,
                        rule_or_detector_version="integrity:unreadable_internal_component@1.0.0",
                        response_status="alert_only",
                        evidence={
                            "path": path,
                            "expected_sha256": expected.get("sha256"),
                            "data_availability": current["data_availability"],
                        },
                        data_availability=current["data_availability"],
                        process_path=path,
                        alert_type="Integrity",
                    )
                )
                continue

            if expected.get("sha256") and current["sha256"] != expected.get("sha256"):
                detector_version = "integrity:config_tampering@1.0.0"
                if "signature" in file_name.lower():
                    detector_version = "integrity:signature_tampering@1.0.0"
                elif "baseline" in file_name.lower():
                    detector_version = "integrity:baseline_tampering@1.0.0"

                findings.append(
                    Finding(
                        source="integrity",
                        message=f"UNEXPECTED INTERNAL CHANGE DETECTED: {file_name} modified! Cryptographic hash mismatch",
                        severity="Critical",
                        confidence=1.0,
                        rule_or_detector_version=detector_version,
                        response_status="alert_only",
                        evidence={
                            "path": path,
                            "component": file_name,
                            "expected_sha256": expected.get("sha256"),
                            "observed_sha256": current["sha256"],
                            "expected_size_bytes": expected.get("size_bytes"),
                            "observed_size_bytes": current["size_bytes"],
                            "sealed_at": expected.get("sealed_at"),
                            "observed_mtime": current["mtime_utc"],
                        },
                        data_availability=current["data_availability"],
                        process_path=path,
                        alert_type="Integrity",
                    )
                )

        return findings

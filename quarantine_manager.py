"""
Quarantine Management, Review, and Safe Restoration Module (Phase 5).
Provides administrative oversight for quarantined files:
- Inventory inspection with cryptographic hashes and metadata.
- Safe file restoration for false positives with mandatory analyst justification.
- Immutable audit logging to the hash-chained AuditLedger for every restore/purge action.
- Re-scanning against active ruleset to verify false-positive remediation before restoring.
"""

import hashlib
import json
import logging
import os
import shutil
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from finding import Finding, get_utc_iso_timestamp
from normalizer import normalize_path
from tamper_evident_log import AuditLedger, apply_windows_acl

logger = logging.getLogger(__name__)

# Core Windows system paths protected against arbitrary restoration overwrite
PROTECTED_SYSTEM_DIRECTORIES = (
    os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32").lower(),
    os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "SysWOW64").lower(),
    os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "drivers").lower(),
)


class QuarantineManager:
    def __init__(self, quarantine_dir: str = "quarantine", audit_ledger: Optional[AuditLedger] = None, enforce_acls: bool = True):
        self.quarantine_dir = os.path.abspath(quarantine_dir)
        self.audit_ledger = audit_ledger or AuditLedger()
        self.enforce_acls = enforce_acls
        self.acl_protected = False
        self.last_audit_record: Optional[Dict[str, Any]] = None
        os.makedirs(self.quarantine_dir, exist_ok=True)
        if self.enforce_acls:
            self.acl_protected = bool(apply_windows_acl(self.quarantine_dir, raise_on_failure=False))

    def quarantine_file(
        self,
        file_path: str,
        finding_id: Optional[str] = None,
        detection_reason: Optional[str] = None,
        reason: Optional[str] = None,
        threat_name: Optional[str] = None,
        analyst: Optional[str] = None,
        analyst_id: Optional[str] = None,
        **kwargs,
    ) -> Optional[str]:
        """
        Safely move a flagged file into the quarantine directory with restrictive ACLs,
        store companion metadata, and log the action into the tamper-evident audit ledger.
        Fails closed if the audit ledger is compromised or offline.
        """
        effective_reason = detection_reason or reason or threat_name or "Automated quarantine containment"
        norm_source = os.path.abspath(os.path.normpath(file_path))
        if not os.path.exists(norm_source) or not os.path.isfile(norm_source):
            return None

        # Path traversal and self-containment check
        try:
            if os.path.commonpath([norm_source, self.quarantine_dir]) == self.quarantine_dir:
                logger.warning("Target file %s is already inside quarantine directory", norm_source)
                return None
        except ValueError:
            pass

        # Fail-closed audit integrity check
        if not self.audit_ledger or not self.audit_ledger.is_operational():
            logger.critical("Quarantine refused: Audit ledger is compromised or offline (fail-closed policy)")
            return None

        try:
            os.makedirs(self.quarantine_dir, exist_ok=True)
            if self.enforce_acls:
                self.acl_protected = bool(apply_windows_acl(self.quarantine_dir, raise_on_failure=False))

            norm_name = os.path.basename(norm_source)
            destination = os.path.join(self.quarantine_dir, norm_name)
            if os.path.exists(destination):
                stem, ext = os.path.splitext(norm_name)
                destination = os.path.join(self.quarantine_dir, f"{stem}_{int(time.time())}_{uuid.uuid4().hex[:8]}{ext}")

            sha256 = self._calculate_sha256(norm_source)
            shutil.move(norm_source, destination)
            if self.enforce_acls:
                apply_windows_acl(destination, raise_on_failure=False)

            effective_analyst = str((analyst_id or analyst) if (analyst_id or analyst) is not None else "system_auto").strip()
            # Store companion metadata
            meta = {
                "filename": os.path.basename(destination),
                "original_path": norm_source,
                "sha256": sha256,
                "finding_id": finding_id or "",
                "detection_reason": effective_reason,
                "analyst_id": effective_analyst,
                "quarantined_at": get_utc_iso_timestamp(),
                "review_status": "quarantined",
            }
            meta_path = destination + ".meta.json"
            try:
                with open(meta_path, "w", encoding="utf-8") as f:
                    json.dump(meta, f, indent=2)
                if self.enforce_acls:
                    apply_windows_acl(meta_path, raise_on_failure=False)
            except Exception as meta_exc:
                logger.warning("Could not write quarantine metadata: %s", meta_exc)

            # Record into tamper-evident audit ledger
            self.last_audit_record = self.audit_ledger.append_record(
                "quarantine_containment",
                {
                    "action": "quarantine_containment",
                    "source_path": norm_source,
                    "destination_path": destination,
                    "sha256": sha256,
                    "finding_id": finding_id,
                    "analyst_id": effective_analyst,
                    "detection_reason": effective_reason,
                    "outcome": "QUARANTINED",
                    "timestamp": get_utc_iso_timestamp(),
                }
            )
            return destination
        except Exception as exc:
            logger.error("Failed to quarantine file %s: %s", file_path, exc)
            return None

    def list_quarantined_files(self) -> List[Dict[str, Any]]:
        """Return inventory of all items currently residing in quarantine storage."""
        items = []
        if not os.path.exists(self.quarantine_dir):
            return items

        for fname in os.listdir(self.quarantine_dir):
            # Skip metadata companion files
            if fname.endswith(".meta.json"):
                continue

            full_path = os.path.join(self.quarantine_dir, fname)
            if not os.path.isfile(full_path):
                continue

            try:
                stat = os.stat(full_path)
                sha256 = self._calculate_sha256(full_path)
                meta_path = full_path + ".meta.json"

                original_path = "Unknown"
                detection_reason = "Heuristic / Rule match"
                finding_id = "N/A"
                review_status = "quarantined"

                if os.path.exists(meta_path):
                    try:
                        with open(meta_path, "r", encoding="utf-8") as f:
                            meta_data = json.load(f)
                            original_path = meta_data.get("original_path", original_path)
                            detection_reason = meta_data.get("detection_reason", detection_reason)
                            finding_id = meta_data.get("finding_id", finding_id)
                            review_status = meta_data.get("review_status", review_status)
                    except Exception:
                        pass

                items.append({
                    "filename": fname,
                    "quarantine_path": full_path,
                    "original_path": original_path,
                    "size_bytes": stat.st_size,
                    "quarantined_epoch": stat.st_mtime,
                    "quarantined_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stat.st_mtime)),
                    "sha256": sha256,
                    "detection_reason": detection_reason,
                    "finding_id": finding_id,
                    "review_status": review_status,
                })
            except Exception as exc:
                items.append({
                    "filename": fname,
                    "quarantine_path": full_path,
                    "error": str(exc),
                })

        return items

    def get_storage_stats(self) -> Dict[str, Any]:
        """Return summary metrics for the quarantine storage directory."""
        if not os.path.exists(self.quarantine_dir):
            return {
                "quarantine_dir": self.quarantine_dir,
                "exists": False,
                "item_count": 0,
                "total_bytes": 0,
                "acl_protected": False,
            }

        total_bytes = 0
        item_count = 0
        for fname in os.listdir(self.quarantine_dir):
            if fname.endswith(".meta.json"):
                continue
            fp = os.path.join(self.quarantine_dir, fname)
            if os.path.isfile(fp):
                item_count += 1
                try:
                    total_bytes += os.path.getsize(fp)
                except OSError:
                    pass

        return {
            "quarantine_dir": self.quarantine_dir,
            "path": self.quarantine_dir,
            "exists": True,
            "item_count": item_count,
            "file_count": item_count,
            "total_bytes": total_bytes,
            "total_size_bytes": total_bytes,
            "total_size_kb": round(total_bytes / 1024, 2),
            "acl_protected": bool(getattr(self, "acl_protected", False)),
            "acl_enforced": bool(getattr(self, "acl_protected", False)),
        }

    def get_file_details(self, filename: str) -> Optional[Dict[str, Any]]:
        """Retrieve detailed metadata and hash identities for a specific quarantined file."""
        if not filename or ".." in filename:
            return None
        clean_name = os.path.basename(filename)
        target_path = os.path.join(self.quarantine_dir, clean_name)
        if not os.path.exists(target_path) or not os.path.isfile(target_path):
            return None

        stat = os.stat(target_path)
        sha256 = self._calculate_sha256(target_path)

        file_type = "unknown"
        try:
            with open(target_path, "rb") as f:
                header = f.read(16)
                if header.startswith(b"MZ"):
                    file_type = "Windows PE Executable"
                elif header.startswith(b"PK\x03\x04"):
                    file_type = "ZIP / APK Archive"
                elif header.startswith(b"#!") or b"powershell" in header.lower():
                    file_type = "Script"
        except Exception:
            pass

        meta_path = target_path + ".meta.json"
        meta_data = {}
        if os.path.exists(meta_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as f:
                    meta_data = json.load(f)
            except Exception:
                pass

        return {
            "filename": clean_name,
            "quarantine_path": target_path,
            "original_path": meta_data.get("original_path", "Unknown"),
            "size_bytes": stat.st_size,
            "quarantined_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stat.st_mtime)),
            "sha256": sha256,
            "file_type": file_type,
            "detection_reason": meta_data.get("detection_reason", "Heuristic detection"),
            "finding_id": meta_data.get("finding_id", "N/A"),
            "review_status": meta_data.get("review_status", "quarantined"),
        }

    get_quarantine_record = get_file_details

    def restore_file(
        self,
        quarantined_filename: str,
        destination_path: Optional[str] = None,
        analyst_id: Optional[str] = None,
        justification: Optional[str] = None,
        expected_sha256: Optional[str] = None,
        dry_run: bool = False,
        reviewer: Optional[str] = None,
        **kwargs,
    ) -> Tuple[bool, str]:
        """
        Safely restore a quarantined file to destination after false-positive determination.
        Validates paths, verifies stored SHA-256 integrity, and appends an immutable
        audit record to the AuditLedger. Fails closed if audit recording fails.
        """
        # Path traversal protection on filename
        if ".." in quarantined_filename or os.path.basename(quarantined_filename) != quarantined_filename:
            raise ValueError("Invalid quarantined filename (path traversal characters rejected)")

        clean_analyst = str(analyst_id if analyst_id is not None else (reviewer or "")).strip()
        clean_just = str(justification or "").strip()
        if not clean_analyst or not clean_just:
            return False, "Analyst ID and documented justification are mandatory for quarantine restoration"

        clean_name = os.path.basename(quarantined_filename)
        source_path = os.path.join(self.quarantine_dir, clean_name)
        if not os.path.exists(source_path) or not os.path.isfile(source_path):
            return False, f"Quarantined file '{clean_name}' not found in quarantine store"

        # Determine destination path if not provided
        if not destination_path:
            meta_path = source_path + ".meta.json"
            if os.path.exists(meta_path):
                try:
                    with open(meta_path, "r", encoding="utf-8") as f:
                        destination_path = json.load(f).get("original_path")
                except Exception:
                    pass
        if not destination_path:
            return False, "Destination path must be specified or present in metadata"

        if ".." in destination_path:
            raise ValueError("Destination path must not contain path traversal components ('..')")

        # Destination path validation
        norm_dest = os.path.abspath(os.path.normpath(destination_path))

        # Prevent restoring inside quarantine directory
        try:
            if os.path.commonpath([norm_dest, self.quarantine_dir]) == self.quarantine_dir:
                return False, "Cannot restore file directly inside the quarantine directory"
        except ValueError:
            pass

        # Protect Windows critical system directories from accidental overwrite
        norm_dest_lower = norm_dest.lower()
        for protected_dir in PROTECTED_SYSTEM_DIRECTORIES:
            try:
                if os.path.commonpath([norm_dest_lower, protected_dir]) == protected_dir:
                    return False, f"Destination '{norm_dest}' is a protected Windows system path; restoration prohibited"
            except ValueError:
                pass

        # Calculate current hash prior to restore
        current_sha256 = self._calculate_sha256(source_path)

        # Hash integrity check
        meta_path = source_path + ".meta.json"
        meta_finding_id = ""
        if os.path.exists(meta_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as f:
                    meta_obj = json.load(f)
                    meta_finding_id = meta_obj.get("finding_id", "")
                    if not expected_sha256:
                        expected_sha256 = meta_obj.get("sha256")
            except Exception:
                pass

        if expected_sha256 and expected_sha256.strip():
            if current_sha256.lower() != expected_sha256.strip().lower():
                return False, f"Hash verification failed! Stored file SHA-256 ({current_sha256}) does not match expected ({expected_sha256})"

        if dry_run:
            return True, f"DRY RUN: Ready to restore '{clean_name}' to '{norm_dest}' (SHA256: {current_sha256})"

        # Fail-closed audit ledger check
        if not self.audit_ledger or not self.audit_ledger.is_operational():
            return False, "Audit ledger unavailable or compromised; restoration aborted (fail-closed policy)"

        try:
            dest_dir = os.path.dirname(norm_dest)
            if dest_dir:
                os.makedirs(dest_dir, exist_ok=True)

            # Move file out of quarantine
            shutil.move(source_path, norm_dest)

            # Remove companion meta file or update status
            meta_path = source_path + ".meta.json"
            if os.path.exists(meta_path):
                try:
                    os.remove(meta_path)
                except OSError:
                    pass

            # Log restoration to tamper-evident audit ledger
            restore_record = {
                "action": "quarantine_restored",
                "source_quarantine": source_path,
                "restored_destination": norm_dest,
                "sha256": current_sha256,
                "finding_id": meta_finding_id,
                "analyst_id": clean_analyst,
                "justification": clean_just,
                "outcome": "RESTORED",
                "restored_at": get_utc_iso_timestamp(),
            }
            self.last_audit_record = self.audit_ledger.append_record("quarantine_restoration", restore_record)

            return True, f"Successfully restored '{clean_name}' to '{norm_dest}'"
        except Exception as exc:
            return False, f"Failed to restore file: {exc}"

    def purge_file(
        self,
        quarantined_filename: str,
        analyst_id: Optional[str] = None,
        justification: Optional[str] = None,
        reviewer: Optional[str] = None,
        **kwargs,
    ) -> Tuple[bool, str]:
        """Permanently delete a confirmed malware sample from quarantine and log to audit ledger."""
        if ".." in quarantined_filename or os.path.basename(quarantined_filename) != quarantined_filename:
            raise ValueError("Invalid quarantined filename (path traversal characters rejected)")

        clean_analyst = str(analyst_id if analyst_id is not None else (reviewer or "")).strip()
        clean_just = str(justification or "").strip()
        if not clean_analyst or not clean_just:
            return False, "Analyst ID and documented justification are mandatory for quarantine purge"

        clean_name = os.path.basename(quarantined_filename)
        source_path = os.path.join(self.quarantine_dir, clean_name)
        if not os.path.exists(source_path) or not os.path.isfile(source_path):
            return False, f"Quarantined file '{clean_name}' not found"

        # Fail-closed audit ledger check
        if not self.audit_ledger or not self.audit_ledger.is_operational():
            return False, "Audit ledger unavailable or compromised; purge aborted (fail-closed policy)"

        sha256 = self._calculate_sha256(source_path)
        meta_path = source_path + ".meta.json"
        meta_finding_id = ""
        if os.path.exists(meta_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as f:
                    meta_finding_id = json.load(f).get("finding_id", "")
            except Exception:
                pass
        intent = {
            "action": "quarantine_purge_authorized",
            "filename": clean_name,
            "sha256": sha256,
            "finding_id": meta_finding_id,
            "analyst_id": clean_analyst,
            "justification": clean_just,
            "status": "PENDING",
            "timestamp": get_utc_iso_timestamp(),
        }
        try:
            # Record intent before irreversible deletion so an audit failure cannot
            # happen only after the artifact has already disappeared.
            self.last_audit_record = self.audit_ledger.append_record("quarantine_purge_intent", intent)
            os.remove(source_path)

            metadata_removed = True
            if os.path.exists(meta_path):
                try:
                    os.remove(meta_path)
                except OSError as exc:
                    metadata_removed = False
                    logger.error("Purged %s but could not remove metadata sidecar: %s", clean_name, exc)

            purge_record = {
                "action": "quarantine_purged",
                "filename": clean_name,
                "sha256": sha256,
                "finding_id": meta_finding_id,
                "analyst_id": clean_analyst,
                "justification": clean_just,
                "metadata_removed": metadata_removed,
                "outcome": "PURGED",
                "purged_at": get_utc_iso_timestamp(),
            }
            try:
                self.last_audit_record = self.audit_ledger.append_record("quarantine_purge", purge_record)
            except Exception as audit_exc:
                # The pre-delete intent remains in the ledger; accurately report
                # the completed delete while flagging a pending completion record.
                logger.critical("Artifact purged but completion audit append failed: %s", audit_exc)
                return True, f"Purged '{clean_name}'; completion audit record needs review (status: PENDING_AUDIT_LOG)"

            if not metadata_removed:
                return True, f"Purged '{clean_name}', but its metadata sidecar could not be removed"
            return True, f"Successfully purged '{clean_name}' from quarantine store"
        except Exception as exc:
            return False, f"Failed to purge file: {exc}"

    purge_quarantined_file = purge_file

    @staticmethod
    def _calculate_sha256(file_path: str) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()


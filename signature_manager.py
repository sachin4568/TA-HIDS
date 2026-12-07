"""
Signature Manager: Versioned, Categorized, and Reversible YARA Rule Management
and Structured Hash IOC Indicator Repository.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

import yara
from finding import get_utc_iso_timestamp

logger = logging.getLogger(__name__)

# Windows-specific security APIs
try:
    from tamper_evident_log import apply_windows_acl, canonical_json
except ImportError:
    apply_windows_acl = lambda p, raise_on_failure=False: False
    canonical_json = lambda d: json.dumps(d, sort_keys=True, separators=(",", ":"))

# Categorized YARA Behavior & Threat Signatures
CATEGORIZED_SIGNATURES = {
    "scripts": r"""
rule RULE_SCRIPT_PS_DOWNLOAD_CRADLE_01 {
    meta:
        id = "RULE_SCRIPT_PS_DOWNLOAD_CRADLE_01"
        version = "2.0.0"
        description = "Detects hidden or unconstrained PowerShell WebClient download and execution cradles"
        severity = "High"
        confidence = "0.90"
        category = "scripts"
        rationale = "In-memory download and execution of remote scripts is a primary initial access and staging vector"
    strings:
        $ps = "powershell" nocase
        $iex1 = "Invoke-Expression" nocase
        $iex2 = /\biex\b/ nocase
        $webclient = "Net.WebClient" nocase
        $download = "DownloadString" nocase
        $hidden = /-WindowStyle\s+Hidden|-w\s+hidden/ nocase
        $nop = /-NoP(rofile)?|-nop/ nocase
    condition:
        ($download and ($iex1 or $iex2) and $webclient) and
        ($hidden or $nop or $ps)
}

rule RULE_SCRIPT_OBFUSCATED_ENCODED_01 {
    meta:
        id = "RULE_SCRIPT_OBFUSCATED_ENCODED_01"
        version = "2.0.0"
        description = "Detects obfuscated PowerShell execution using base64 encoded command arguments"
        severity = "High"
        confidence = "0.92"
        category = "scripts"
        rationale = "Encoded commands paired with base64 decoding are frequently used to evade command-line auditing"
    strings:
        $ps = "powershell" nocase
        $enc = /\s-enc(odedcommand)?\b/ nocase
        $b64 = "FromBase64String" nocase
        $hidden = /-w(indowstyle)?\s+hidden/ nocase
    condition:
        ($ps and $enc) or ($b64 and $hidden)
}

rule RULE_SCRIPT_GENERIC_DOWNLOADER_01 {
    meta:
        id = "RULE_SCRIPT_GENERIC_DOWNLOADER_01"
        version = "2.1.0"
        description = "Detects standalone IEX DownloadString cradles over unencrypted HTTP, raw IP URLs, or evasive flags"
        severity = "High"
        confidence = "0.82"
        category = "scripts"
        rationale = "Requires unencrypted HTTP, direct IP URL, hidden/encoded flags, or Temp staging to exclude HTTPS package managers like Chocolatey"
    strings:
        $iex = /\bIEX\b|\bInvoke-Expression\b/ nocase
        $dl = "DownloadString" nocase
        $web = "Net.WebClient" nocase
        $untrusted_url = /http:\/\/|https:\/\/\d{1,3}(\.\d{1,3}){3}/ nocase
        $evade = /-w(indowstyle)?\s+hidden|-nop(rofile)?\b|-enc(odedcommand)?\b|\\temp\\|%TEMP%/ nocase
    condition:
        $iex and $dl and $web and ($untrusted_url or $evade)
}
""",
    "pe_files": r"""
rule RULE_PE_PROCESS_INJECTION_LOADER_01 {
    meta:
        id = "RULE_PE_PROCESS_INJECTION_LOADER_01"
        version = "2.0.0"
        description = "Detects PE files importing process memory allocation and injection APIs"
        severity = "Critical"
        confidence = "0.95"
        category = "pe_files"
        rationale = "Combination of VirtualAlloc, WriteProcessMemory, and CreateRemoteThread indicates code injection"
    strings:
        $mz = "MZ"
        $alloc = "VirtualAlloc" nocase wide ascii
        $write = "WriteProcessMemory" nocase wide ascii
        $thread = "CreateRemoteThread" nocase wide ascii
        $unmap = "NtUnmapViewOfSection" nocase wide ascii
    condition:
        $mz at 0 and (($alloc and $write and $thread) or ($unmap and $alloc and $write))
}

rule RULE_PE_SUSPICIOUS_TOOL_MARKERS_01 {
    meta:
        id = "RULE_PE_SUSPICIOUS_TOOL_MARKERS_01"
        version = "2.0.0"
        description = "Detects known offensive framework strings in PE executables"
        severity = "Critical"
        confidence = "0.98"
        category = "pe_files"
        rationale = "Presence of known C2 framework identifiers in executable binaries"
    strings:
        $mz = "MZ"
        $s1 = "mimikatz" nocase wide ascii
        $s2 = "cobaltstrike" nocase wide ascii
        $s3 = "meterpreter" nocase wide ascii
        $s4 = /\bempire\s+agent\b|\bpowershell_empire\b/ nocase wide ascii
    condition:
        $mz at 0 and any of ($s*)
}
""",
    "persistence": r"""
rule RULE_PERSISTENCE_STARTUP_AUTORUN_01 {
    meta:
        id = "RULE_PERSISTENCE_STARTUP_AUTORUN_01"
        version = "2.0.0"
        description = "Detects persistence via Windows Run registry keys or startup directory paired with scripts or evasion"
        severity = "High"
        confidence = "0.90"
        category = "persistence"
        rationale = "Malware commonly establishes persistence by writing script interpreters or evasive commands to CurrentVersion\\Run"
    strings:
        $run = /CurrentVersion\\(Run|RunOnce)/ nocase
        $startup = /Programs\\Startup/ nocase
        $schtasks = /schtasks(\.exe)?\s+\/create/ nocase

        $susp1 = /powershell.*(-w(indowstyle)?\s+hidden|-nop|-enc(odedcommand)?\b|bypass|downloadstring|frombase64string|\biex\b)/ nocase
        $susp2 = /cmd(\.exe)?\s+\/c/ nocase
        $susp3 = /wscript|cscript|mshta|rundll32|regsvr32/ nocase
        $susp4 = /AppData\\Local\\Temp|%TEMP%|%APPDATA%/ nocase
        $susp5 = /-w(indowstyle)?\s+hidden/ nocase
        $ps_run = /powershell/ nocase
    condition:
        (($run or $startup) and ($ps_run or $susp2 or $susp3 or $susp4 or $susp5)) or ($schtasks and ($susp1 or $susp2 or $susp3 or $susp4 or $susp5))
}
""",
    "credentials": r"""
rule RULE_CREDENTIAL_ACCESS_DUMP_01 {
    meta:
        id = "RULE_CREDENTIAL_ACCESS_DUMP_01"
        version = "2.0.0"
        description = "Detects credential dumping patterns (LSASS, SAM, Sekurlsa)"
        severity = "Critical"
        confidence = "0.98"
        category = "credentials"
        rationale = "Targeting LSASS process memory or registry SAM hive to extract credentials"
    strings:
        $mimi = "sekurlsa::logonpasswords" nocase wide ascii
        $lsass = "lsass.exe" nocase wide ascii
        $procdump = /procdump(\.exe)?.*lsass/ nocase
        $comsvcs = /comsvcs\.dll.*MiniDump/ nocase
        $sam = /reg(\.exe)?\s+save\s+hklm\\sam/ nocase
    condition:
        $mimi or $procdump or $comsvcs or $sam or ($lsass and "MiniDumpWriteDump")
}
""",
    "ransomware": r"""
rule RULE_RANSOMWARE_INHIBIT_RECOVERY_01 {
    meta:
        id = "RULE_RANSOMWARE_INHIBIT_RECOVERY_01"
        version = "2.0.0"
        description = "Detects volume shadow copy deletion and recovery inhibition"
        severity = "Critical"
        confidence = "0.95"
        category = "ransomware"
        rationale = "Ransomware routinely disables Windows system recovery and deletes shadow copies before encryption"
    strings:
        $vss = /vssadmin(\.exe)?\s+delete\s+shadows(\s+\/all)?(\s+\/quiet)?/ nocase
        $bcd = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+bootstatuspolicy\s+ignoreallfailures/ nocase
        $recovery = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ nocase
        $wbadmin = /wbadmin(\.exe)?\s+delete\s+catalog\s+-quiet/ nocase
    condition:
        any of them
}

rule RULE_RANSOMWARE_NOTE_INDICATORS_01 {
    meta:
        id = "RULE_RANSOMWARE_NOTE_INDICATORS_01"
        version = "2.0.0"
        description = "Detects typical ransomware ransom note and payment demand indicators"
        severity = "Critical"
        confidence = "0.90"
        category = "ransomware"
        rationale = "Extortion instructions demanding cryptocurrency payment to restore encrypted files"
    strings:
        $r1 = "readme_for_your_files" nocase
        $r2 = "your files have been encrypted" nocase
        $r3 = "paybitcoin" nocase
        $r4 = ".onion" nocase
        $r5 = "decrypt your files" nocase
    condition:
        2 of them
}
""",
    "droppers": r"""
rule RULE_DROPPER_LOLBAS_UTILITIES_01 {
    meta:
        id = "RULE_DROPPER_LOLBAS_UTILITIES_01"
        version = "2.0.0"
        description = "Detects Living-off-the-Land (LOLBAS) utilities used for payload staging"
        severity = "High"
        confidence = "0.85"
        category = "droppers"
        rationale = "Abuse of built-in administrative tools like certutil, bitsadmin, mshta to download payloads"
    strings:
        $certutil = /certutil(\.exe)?.*-urlcache.*https?:\/\// nocase
        $bits = /bitsadmin(\.exe)?\s+\/transfer.*https?:\/\// nocase
        $mshta = /mshta(\.exe)?.*(https?:\/\/|script:|vbscript:)/ nocase
        $regsvr = /regsvr32(\.exe)?\s+(\/s)?\s+\/u\s+\/i:https?:\/\// nocase
    condition:
        any of them
}
""",
    "tooling": r"""
rule RULE_OFFENSIVE_TOOLING_NAMES_01 {
    meta:
        id = "RULE_OFFENSIVE_TOOLING_NAMES_01"
        version = "2.0.0"
        description = "Detects offensive security framework tokens with operational command context"
        severity = "High"
        confidence = "0.90"
        category = "tooling"
        rationale = "Known post-exploitation agent and framework process commands"
    strings:
        $s1 = /\bmimikatz\.exe\b|invoke-mimikatz|sekurlsa::/ nocase
        $s2 = /\bbloodhound\.exe\b|sharphound(\.exe)?|invoke-bloodhound/ nocase
        $s3 = /\bcobaltstrike\.exe\b|cobaltstrike\s+(beacon|stager|listener)/ nocase
        $s4 = /\bmeterpreter\b.*(reverse_tcp|reverse_http|reverse_https|stager|payload)/ nocase
    condition:
        any of them
}
""",
    "spyware": r"""
rule RULE_SPYWARE_BROWSER_CREDENTIAL_THEFT_01 {
    meta:
        id = "RULE_SPYWARE_BROWSER_CREDENTIAL_THEFT_01"
        version = "2.1.0"
        description = "Detects browser credential theft patterns commonly seen in infostealers"
        severity = "High"
        confidence = "0.88"
        category = "spyware"
        rationale = "Browser credential stores combined with decryption or credential database access"
    strings:
        $chrome = "Login Data" nocase ascii wide
        $key = "Local State" nocase ascii wide
        $decrypt = "CryptUnprotectData" nocase ascii wide
        $firefox = "logins.json" nocase ascii wide
        $gecko = "key4.db" nocase ascii wide
        $sqlite = "sqlite3_open" nocase ascii wide
    condition:
        ($chrome and $key and $decrypt) or ($firefox and $gecko and $sqlite)
}

rule RULE_SPYWARE_KEYLOG_EXFIL_01 {
    meta:
        id = "RULE_SPYWARE_KEYLOG_EXFIL_01"
        version = "2.1.0"
        description = "Detects keylogging APIs combined with network exfiltration indicators"
        severity = "High"
        confidence = "0.87"
        category = "spyware"
        rationale = "Keyboard capture combined with outbound transfer is stronger than either indicator alone"
    strings:
        $key1 = "GetAsyncKeyState" nocase ascii wide
        $key2 = "SetWindowsHookEx" nocase ascii wide
        $file = "keylog" nocase ascii wide
        $http = "WinHttpSendRequest" nocase ascii wide
        $sock = "connect" nocase ascii wide
        $smtp = "smtp" nocase ascii wide
    condition:
        ($key1 or $key2) and ($http or $sock or $smtp) and $file
}
""",
    "trojans": r"""
rule RULE_TROJAN_REMOTE_ACCESS_01 {
    meta:
        id = "RULE_TROJAN_REMOTE_ACCESS_01"
        version = "2.1.0"
        description = "Detects remote-access trojan control and persistence indicators"
        severity = "Critical"
        confidence = "0.90"
        category = "trojans"
        rationale = "Combines command execution, remote channel, and persistence artifacts"
    strings:
        $cmd1 = "CreateProcessA" nocase ascii wide
        $cmd2 = "ShellExecute" nocase ascii wide
        $net1 = "InternetOpenUrl" nocase ascii wide
        $net2 = "WinHttpConnect" nocase ascii wide
        $persist1 = "CurrentVersion\\Run" nocase ascii wide
        $persist2 = "schtasks /create" nocase ascii wide
    condition:
        ($cmd1 or $cmd2) and ($net1 or $net2) and ($persist1 or $persist2)
}

rule RULE_TROJAN_DOWNLOAD_EXECUTE_01 {
    meta:
        id = "RULE_TROJAN_DOWNLOAD_EXECUTE_01"
        version = "2.1.0"
        description = "Detects downloader trojan behavior in script or executable content"
        severity = "High"
        confidence = "0.86"
        category = "trojans"
        rationale = "Remote payload retrieval paired with process launch or script evaluation"
    strings:
        $dl1 = "URLDownloadToFile" nocase ascii wide
        $dl2 = "DownloadFile" nocase ascii wide
        $exec1 = "CreateProcess" nocase ascii wide
        $exec2 = "Invoke-Expression" nocase ascii wide
        $exec3 = "ShellExecute" nocase ascii wide
    condition:
        ($dl1 or $dl2) and ($exec1 or $exec2 or $exec3)
}
""",
    "android_malware": r"""
rule RULE_ANDROID_SMS_SPYWARE_01 {
    meta:
        id = "RULE_ANDROID_SMS_SPYWARE_01"
        version = "2.1.0"
        description = "Detects Android SMS interception and command channel indicators"
        severity = "High"
        confidence = "0.88"
        category = "android_malware"
        rationale = "SMS receipt, outbound SMS, and dynamic payload loading indicators in one APK"
    strings:
        $recv = "android.provider.Telephony.SMS_RECEIVED" ascii wide
        $send = "android.permission.SEND_SMS" ascii wide
        $read = "android.permission.READ_SMS" ascii wide
        $dex = "DexClassLoader" ascii wide
        $http = "HttpURLConnection" ascii wide
    condition:
        $recv and $send and $read and ($dex or $http)
}

rule RULE_ANDROID_DYNAMIC_PAYLOAD_01 {
    meta:
        id = "RULE_ANDROID_DYNAMIC_PAYLOAD_01"
        version = "2.1.0"
        description = "Detects Android dynamic code loading paired with broad device control permissions"
        severity = "High"
        confidence = "0.85"
        category = "android_malware"
        rationale = "Dynamic DEX loading plus accessibility or overlay abuse is a common spyware/dropper pattern"
    strings:
        $dex1 = "DexClassLoader" ascii wide
        $dex2 = "PathClassLoader" ascii wide
        $access = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $boot = "android.intent.action.BOOT_COMPLETED" ascii wide
    condition:
        ($dex1 or $dex2) and (($access and $overlay) or ($overlay and $boot))
}
""",
}

SIGNATURE_CATEGORIES = CATEGORIZED_SIGNATURES

# Categorized Process Signatures
PROCESS_SIGNATURES = r"""
rule RULE_PROC_SUSPICIOUS_COMMAND_LINE_01 {
    meta:
        id = "RULE_PROC_SUSPICIOUS_COMMAND_LINE_01"
        version = "2.0.0"
        description = "Detects offensive tooling and hidden execution switches in process command lines"
        severity = "High"
        confidence = "0.92"
        category = "tooling"
        rationale = "Offensive tools executed with evasive command-line flags"
    strings:
        $mimi = /\bmimikatz\b/ nocase
        $cobalt = /\bcobaltstrike\b/ nocase
        $meterp = /\bmeterpreter\b/ nocase
        $blood = /\bbloodhound\b/ nocase
        $ps_hidden = /powershell.*-w(indowstyle)?\s+hidden.*(\s-enc(odedcommand)?\b|-nop)/ nocase
        $cert_dl = /certutil.*-urlcache.*-f/ nocase
    condition:
        any of them
}
"""


def combine_all_signatures(sig_dict: Dict[str, str]) -> str:
    """Combine categorized rules into a single compilation source."""
    return "\n\n".join(sig_dict.values())


class SignatureManager:
    """
    Versioned, Categorized, and Reversible Signature Management.
    - Validates rule compilation before activating updates (no partial/broken states).
    - Preserves previous rule set in memory and on disk for atomic rollback.
    - Persists active rules to disk (signatures_active.yara) and tracks signed provenance (signature_manifest.json).
    - Separates hash IOC indicators from behavioral detection rules with dual SHA-256 and MD5 lookups.
    - Captures rule metadata (id, version, severity, confidence, rationale).
    """

    def __init__(
        self,
        initial_version: str = "2.0.0",
        hash_indicators_path: str = "hash_indicators.json",
        signatures_path: str = "signatures_active.yara",
        manifest_path: str = "signature_manifest.json",
        signing_key: Optional[bytes] = None,
        integrity_monitor: Optional[Any] = None,
    ):
        self.active_version = initial_version
        self.signatures_path = os.path.abspath(signatures_path)
        self.manifest_path = os.path.abspath(manifest_path)
        self.backup_signatures_path = f"{self.signatures_path}.backup"
        self.backup_manifest_path = f"{self.manifest_path}.backup"
        self.signing_key = signing_key
        self.integrity_monitor = integrity_monitor

        self.categories = dict(CATEGORIZED_SIGNATURES)
        self.combined_source = combine_all_signatures(self.categories)
        self.rules_valid: bool = True
        self.compile_error: Optional[str] = None
        self.signature_status: str = "HEALTHY"
        self.rules_integrity_error: Optional[str] = None
        self.persistence_error: Optional[str] = None
        loaded_from_disk = False

        # On-disk rule persistence check
        if os.path.exists(self.signatures_path):
            try:
                if os.path.getsize(self.signatures_path) == 0:
                    raise ValueError(f"Signature file {self.signatures_path} is empty")
                with open(self.signatures_path, "r", encoding="utf-8") as f:
                    disk_source = f.read()
                test_compile = yara.compile(source=disk_source)
                self.combined_source = disk_source
                self.active_rules = test_compile
                loaded_from_disk = True
            except Exception as exc:
                self.rules_valid = False
                self.compile_error = str(exc)
                self.signature_status = "INVALID_DISK_RULES_FALLBACK"
                logger.error("Could not compile disk signatures from %s: %s; falling back to built-in rules", self.signatures_path, exc)
                self.active_rules = yara.compile(source=self.combined_source)
        else:
            self.active_rules = yara.compile(source=self.combined_source)
            persisted = self._persist_rules_and_manifest(
                source=self.combined_source,
                version=self.active_version,
                provenance="curated_built_in",
                signing_key=self.signing_key,
            )
            if not persisted:
                self.signature_status = "RULE_PERSISTENCE_FAILED"

        # Load active version from manifest if present and verify authenticity
        self.manifest_tampered: bool = False
        self.manifest_tamper_reason: Optional[str] = None
        if os.path.exists(self.manifest_path):
            try:
                with open(self.manifest_path, "r", encoding="utf-8") as f:
                    m_data = json.load(f)
                if "version" in m_data:
                    self.active_version = m_data["version"]
                stored_sig = m_data.get("manifest_signature")
                if self.signing_key:
                    if not stored_sig:
                        self.manifest_tampered = True
                        self.manifest_tamper_reason = "SIGNATURE MANIFEST INTEGRITY COMPROMISED: missing manifest_signature"
                        self.signature_status = "MANIFEST_TAMPERED"
                        logger.critical(self.manifest_tamper_reason)
                    else:
                        expected_sig = self._compute_manifest_signature(m_data, key=self.signing_key)
                        if not expected_sig or not hmac.compare_digest(stored_sig, expected_sig):
                            self.manifest_tampered = True
                            self.manifest_tamper_reason = "SIGNATURE MANIFEST INTEGRITY COMPROMISED: HMAC mismatch"
                            self.signature_status = "MANIFEST_TAMPERED"
                            logger.critical(self.manifest_tamper_reason)

                expected_rules_sha = m_data.get("rules_sha256")
                if loaded_from_disk and self.rules_valid and expected_rules_sha:
                    actual_sha = hashlib.sha256(self.combined_source.encode("utf-8")).hexdigest().lower()
                    if not hmac.compare_digest(str(expected_rules_sha).lower(), actual_sha):
                        self.manifest_tampered = True
                        self.rules_integrity_error = "SIGNATURE RULES HASH MISMATCH: on-disk rules do not match signed manifest"
                        self.manifest_tamper_reason = self.manifest_tamper_reason or self.rules_integrity_error
                        self.signature_status = "RULES_HASH_MISMATCH"
                        logger.critical(self.rules_integrity_error)
            except Exception as exc:
                self.manifest_tampered = True
                self.manifest_tamper_reason = f"Error reading signature manifest {self.manifest_path}: {exc}"
                self.signature_status = "MANIFEST_INVALID"
                logger.warning(self.manifest_tamper_reason)

        try:
            self.process_rules = yara.compile(source=PROCESS_SIGNATURES)
        except Exception as exc:
            self.process_rules = None
            self.rules_valid = False
            self.compile_error = f"Process rules compile error: {exc}"
            self.signature_status = "INVALID_PROCESS_RULES"
        self._rule_meta_cache: Dict[str, Dict[str, Any]] = {}
        self._rebuild_rule_cache()

        # Rollback state
        self.previous_version: Optional[str] = None
        self.previous_source: Optional[str] = None
        self.previous_rules: Optional[yara.Rules] = None
        self.previous_meta_cache: Optional[Dict[str, Dict[str, Any]]] = None
        self.previous_categories: Optional[Dict[str, str]] = None

        # Hash indicator repository
        self.hash_indicators_path = os.path.abspath(hash_indicators_path)
        self.hash_indicators: Dict[str, Dict[str, Any]] = {}
        self._load_default_indicators()
        self.load_hash_indicators()

    def _compute_manifest_signature(self, manifest_dict: Dict[str, Any], key: Optional[bytes] = None) -> Optional[str]:
        """Compute HMAC-SHA256 signature over canonical JSON manifest (excluding the signature itself)."""
        k = key or self.signing_key
        if not k:
            return None
        clean_dict = {k_field: v_field for k_field, v_field in manifest_dict.items() if k_field != "manifest_signature"}
        canon = canonical_json(clean_dict).encode("utf-8")
        return hmac.new(k, canon, hashlib.sha256).hexdigest()

    def _persist_rules_and_manifest(
        self,
        source: str,
        version: str,
        provenance: str = "curated_built_in",
        signing_key: Optional[bytes] = None,
    ) -> bool:
        """Persist active YARA rules and signed provenance manifest to disk atomically with Windows ACLs."""
        try:
            # 1. Write rules file atomically
            os.makedirs(os.path.dirname(self.signatures_path), exist_ok=True)
            tmp_rules = f"{self.signatures_path}.tmp"
            with open(tmp_rules, "w", encoding="utf-8", newline="\n") as f:
                f.write(source)
                f.flush()
                os.fsync(f.fileno())
            apply_windows_acl(tmp_rules, raise_on_failure=False)
            os.replace(tmp_rules, self.signatures_path)
            apply_windows_acl(self.signatures_path, raise_on_failure=False)

            # 2. Build manifest
            source_bytes = source.encode("utf-8")
            rules_sha256 = hashlib.sha256(source_bytes).hexdigest().lower()
            manifest: Dict[str, Any] = {
                "version": version,
                "updated_at": get_utc_iso_timestamp(),
                "provenance": provenance,
                "rules_file": os.path.basename(self.signatures_path),
                "rules_sha256": rules_sha256,
                "rules_size_bytes": len(source_bytes),
                "rule_count": len(re.findall(r"\brule\s+[A-Za-z0-9_]+", source)),
                "category_counts": {k: len(re.findall(r"\brule\s+[A-Za-z0-9_]+", v)) for k, v in self.categories.items()},
            }
            manifest["manifest_signature"] = self._compute_manifest_signature(manifest, key=signing_key)

            # 3. Write manifest atomically
            tmp_manifest = f"{self.manifest_path}.tmp"
            with open(tmp_manifest, "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            apply_windows_acl(tmp_manifest, raise_on_failure=False)
            os.replace(tmp_manifest, self.manifest_path)
            apply_windows_acl(self.manifest_path, raise_on_failure=False)
            self.persistence_error = None
            return True
        except Exception as exc:
            self.persistence_error = str(exc)
            logger.error("Failed to persist signatures and manifest: %s", exc)
            return False

    def _load_default_indicators(self):
        """Seed default IOC hashes with structured metadata (dual SHA-256 and MD5 support)."""
        defaults = [
            (
                "31d6cfe0d16ae931b73c59d7e0c089c000000000000000000000000000000000",
                "31d6cfe0d16ae931b73c59d7e0c089c0",
                "Trojan.Downloader.SampleA",
                "High",
                1.0,
                "Known lab sample",
            ),
            (
                "85b9b7e72f20851ee4f7fdbdf5ada23471f80000000000000000000000000000",
                "b7e72f20851ee4f7fdbdf5ada23471f8",
                "Ransomware.LockBit.Indicator",
                "Critical",
                1.0,
                "Threat intel feed",
            ),
            (
                "d41d8cd98f00b204e9800998ecf8427e00000000000000000000000000000000",
                "d41d8cd98f00b204e9800998ecf8427e",
                "Test.Fixture.ZeroByte",
                "Low",
                0.5,
                "Diagnostic fixture",
            ),
        ]
        for sha, md5_val, threat, sev, conf, notes in defaults:
            entry = {
                "sha256": sha.lower(),
                "md5": md5_val.lower(),
                "threat_name": threat,
                "severity": sev,
                "confidence": conf,
                "source": "curated_built_in",
                "updated_at": get_utc_iso_timestamp(),
                "notes": notes,
            }
            self.hash_indicators[sha.lower()] = entry
            self.hash_indicators[md5_val.lower()] = entry

    def load_hash_indicators(self) -> bool:
        """Load external hash indicators from disk, indexing both SHA-256 and MD5 for dual lookup."""
        if not os.path.exists(self.hash_indicators_path):
            return False
        try:
            with open(self.hash_indicators_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            indicators = data.get("indicators", {})
            if isinstance(indicators, dict):
                for k, v in indicators.items():
                    clean_k = k.lower().strip()
                    self.hash_indicators[clean_k] = v
                    sha = v.get("sha256")
                    md5_val = v.get("md5")
                    if sha:
                        self.hash_indicators[sha.lower().strip()] = v
                    if md5_val:
                        self.hash_indicators[md5_val.lower().strip()] = v
            elif isinstance(indicators, list):
                for item in indicators:
                    sha = item.get("sha256")
                    md5_val = item.get("md5")
                    if sha:
                        self.hash_indicators[sha.lower().strip()] = item
                    if md5_val:
                        self.hash_indicators[md5_val.lower().strip()] = item
            return True
        except Exception as exc:
            logger.warning("Could not load hash indicators from %s: %s", self.hash_indicators_path, exc)
            return False

    def save_hash_indicators(self, integrity_monitor: Optional[Any] = None) -> bool:
        """Persist hash indicators atomically and update component seal."""
        try:
            os.makedirs(os.path.dirname(self.hash_indicators_path), exist_ok=True)
            tmp_path = f"{self.hash_indicators_path}.tmp"
            payload = {
                "version": "1.0",
                "updated_at": get_utc_iso_timestamp(),
                "count": len(self.hash_indicators),
                "indicators": self.hash_indicators,
            }
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            apply_windows_acl(tmp_path, raise_on_failure=False)
            os.replace(tmp_path, self.hash_indicators_path)
            apply_windows_acl(self.hash_indicators_path, raise_on_failure=False)

            mon = integrity_monitor or self.integrity_monitor
            if mon:
                try:
                    mon.update_component_seal(self.hash_indicators_path)
                except Exception as exc:
                    logger.warning("Could not update seal for %s: %s", self.hash_indicators_path, exc)

            return True
        except Exception as exc:
            logger.error("Could not save hash indicators: %s", exc)
            return False

    def add_hash_indicator(
        self,
        file_hash: str,
        threat_name: str,
        severity: str = "High",
        confidence: float = 1.0,
        source: str = "local_analyst",
        notes: str = "",
        md5_hash: Optional[str] = None,
        integrity_monitor: Optional[Any] = None,
    ) -> bool:
        """Add or update an IOC hash with structured attribution and update seal."""
        clean_hash = file_hash.strip().lower()
        entry: Dict[str, Any] = {
            "sha256": clean_hash,
            "threat_name": threat_name,
            "severity": severity,
            "confidence": confidence,
            "source": source,
            "updated_at": get_utc_iso_timestamp(),
            "notes": notes,
        }
        if md5_hash:
            entry["md5"] = md5_hash.strip().lower()
            self.hash_indicators[entry["md5"]] = entry

        self.hash_indicators[clean_hash] = entry
        return self.save_hash_indicators(integrity_monitor=integrity_monitor)

    def lookup_hash(
        self,
        file_hash: Optional[str],
        md5_hash: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Query hash indicator repository with primary file_hash (SHA-256) and fallback md5_hash."""
        if file_hash:
            match = self.hash_indicators.get(file_hash.strip().lower())
            if match:
                return match
        if md5_hash:
            match = self.hash_indicators.get(md5_hash.strip().lower())
            if match:
                return match
        return None

    def _rebuild_rule_cache(self):
        """Pre-cache metadata dictionary to prevent C-level iterator exhaustion in yara.Rules."""
        self._rule_meta_cache = {}
        for ruleset in (self.active_rules, getattr(self, "process_rules", None)):
            if not ruleset:
                continue
            for r in ruleset:
                meta = dict(r.meta or {})
                self._rule_meta_cache[r.identifier] = {
                    "id": meta.get("id", r.identifier),
                    "version": meta.get("version", self.active_version),
                    "description": meta.get("description", "YARA detection rule"),
                    "severity": meta.get("severity", "High"),
                    "confidence": float(meta.get("confidence", 0.85)),
                    "category": meta.get("category", "generic"),
                    "rationale": meta.get("rationale", ""),
                }

    def update_rules(
        self,
        new_source: str,
        version: str,
        category: Optional[str] = None,
        provenance: str = "analyst_update",
        signing_key: Optional[bytes] = None,
        integrity_monitor: Optional[Any] = None,
    ) -> Tuple[bool, str]:
        """
        Validate and atomically activate a new YARA rule set with disk persistence and signed manifest.
        Fails safely: If syntax validation fails, active rules remain UNTOUCHED.
        Preserves prior set in memory and on disk for rollback.
        """
        if not isinstance(new_source, str) or not new_source.strip():
            return False, "Rule compilation failed: rule source must be a non-empty string. Active rule set preserved."

        try:
            compiled = yara.compile(source=new_source)
            if category and category in self.categories:
                candidate_categories = dict(self.categories)
                candidate_categories[category] = new_source
                candidate_combined = combine_all_signatures(candidate_categories)
                compiled_combined = yara.compile(source=candidate_combined)
            else:
                candidate_categories = dict(self.categories)
                candidate_combined = new_source
                compiled_combined = compiled
        except yara.Error as exc:
            msg = f"Rule compilation failed: {exc}. Active rule set preserved."
            logger.error(msg)
            return False, msg

        # Stage previous set for rollback
        self.previous_version = self.active_version
        self.previous_source = self.combined_source
        self.previous_rules = self.active_rules
        self.previous_meta_cache = dict(self._rule_meta_cache)
        self.previous_categories = dict(self.categories)

        # Stage on-disk backups
        try:
            if os.path.exists(self.signatures_path):
                shutil.copy2(self.signatures_path, self.backup_signatures_path)
            if os.path.exists(self.manifest_path):
                shutil.copy2(self.manifest_path, self.backup_manifest_path)
        except Exception as exc:
            logger.warning("Could not stage backup signature files: %s", exc)

        self.categories = candidate_categories
        self.combined_source = candidate_combined
        self.active_rules = compiled_combined
        self.active_version = version
        self._rebuild_rule_cache()

        # Persist new rules and signed manifest to disk. Never report success or
        # leave a partially applied in-memory ruleset when persistence fails.
        persisted = self._persist_rules_and_manifest(
            source=self.combined_source,
            version=self.active_version,
            provenance=provenance,
            signing_key=signing_key or self.signing_key,
        )

        # Update internal integrity monitor component seal if provided
        mon = integrity_monitor or self.integrity_monitor
        if not persisted:
            rolled_back, rollback_message = self.rollback(integrity_monitor=mon)
            if rolled_back:
                return False, "Signature persistence failed; previous ruleset restored"
            return False, f"Signature persistence failed and rollback needs review: {rollback_message}"

        self.rules_valid = True
        self.compile_error = None
        self.manifest_tampered = False
        self.manifest_tamper_reason = None
        self.rules_integrity_error = None
        self.persistence_error = None
        self.signature_status = "HEALTHY"

        if mon:
            try:
                mon.update_component_seal(self.signatures_path)
                mon.update_component_seal(self.manifest_path)
            except Exception as exc:
                logger.warning("Could not update seal after signature update: %s", exc)

        logger.info("Activated signature set version %s (previous %s preserved for rollback)", self.active_version, self.previous_version)
        return True, f"Successfully activated signature set version {version}"

    def rollback(self, integrity_monitor: Optional[Any] = None) -> Tuple[bool, str]:
        """
        Revert to the previously active rule set in memory and on disk.
        """
        if not self.previous_rules or not self.previous_source:
            return False, "No previous signature set available for rollback"

        curr_v = self.active_version
        self.active_rules = self.previous_rules
        self.combined_source = self.previous_source
        self.active_version = self.previous_version or "rolled_back"
        if self.previous_categories:
            self.categories = self.previous_categories
        if self.previous_meta_cache is not None:
            self._rule_meta_cache = self.previous_meta_cache
        else:
            self._rebuild_rule_cache()

        # Restore on-disk files from backup if available
        try:
            if os.path.exists(self.backup_signatures_path):
                os.replace(self.backup_signatures_path, self.signatures_path)
                apply_windows_acl(self.signatures_path, raise_on_failure=False)
            if os.path.exists(self.backup_manifest_path):
                os.replace(self.backup_manifest_path, self.manifest_path)
                apply_windows_acl(self.manifest_path, raise_on_failure=False)
        except Exception as exc:
            logger.warning("Could not restore backup signature files during rollback: %s", exc)

        mon = integrity_monitor or self.integrity_monitor
        if mon:
            try:
                mon.update_component_seal(self.signatures_path)
                mon.update_component_seal(self.manifest_path)
            except Exception as exc:
                logger.warning("Could not update seal after rollback: %s", exc)

        self.previous_rules = None
        self.previous_source = None
        self.previous_version = None
        self.previous_meta_cache = None
        self.previous_categories = None

        logger.warning("Rolled back signatures from %s to %s", curr_v, self.active_version)
        return True, f"Rolled back signatures to {self.active_version}"

    def get_rule_metadata(self, rule_name: str) -> Dict[str, Any]:
        """Extract structured metadata for a matched rule name from pre-cached rule store."""
        if rule_name in self._rule_meta_cache:
            return dict(self._rule_meta_cache[rule_name])

        return {
            "id": rule_name,
            "version": self.active_version,
            "description": f"Matched rule {rule_name}",
            "severity": "Medium",
            "confidence": 0.8,
            "category": "generic",
            "rationale": "Pattern matched active signature set",
        }

    def get_status(self) -> Dict[str, Any]:
        """Return signature engine compilation, integrity, and provenance status."""
        healthy = bool(
            self.rules_valid
            and not self.manifest_tampered
            and not self.rules_integrity_error
            and not self.persistence_error
            and self.active_rules is not None
        )
        return {
            "version": self.active_version,
            "healthy": healthy,
            "rules_valid": self.rules_valid,
            "compile_error": self.compile_error,
            "manifest_tampered": self.manifest_tampered,
            "manifest_tamper_reason": self.manifest_tamper_reason,
            "rules_integrity_error": self.rules_integrity_error,
            "persistence_error": self.persistence_error,
            "status": self.signature_status if not healthy else "HEALTHY",
            "rule_count": len(self._rule_meta_cache),
            "category_count": len(self.categories),
            "hash_indicator_count": len(self.hash_indicators),
        }

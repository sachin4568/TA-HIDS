"""
Read-Only Windows Host Security Settings Inspector.
Provides honest verification of key Windows OS security controls for display
inside the Permission Manager under "Windows security settings":
- Microsoft Defender Antivirus (Real-Time Protection)
- Windows Defender Firewall
- Microsoft Defender SmartScreen
- User Account Control (UAC)
- Windows Update
- Ransomware Protection (Controlled Folder Access)

Design Principles:
1. Read-Only Inspection: Never modifies Windows Registry or OS policy directly.
2. Honest Reporting: Returns "Unknown" when a setting cannot be verified and
   "Managed" when Group Policy / MDM organization policies override local control.
3. Explicit Navigation Only: Open Settings launches only allowlisted Windows Settings
   URIs or Control Panel applets via safe OS APIs (no shell=True) and returns manual
   navigation paths as a fallback.
"""

import json
import logging
import os
import subprocess
import sys
import winreg
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import psutil

logger = logging.getLogger(__name__)

# Strict allowlist of navigable Windows Settings destinations
WINDOWS_SETTINGS_CATALOG: Dict[str, Dict[str, str]] = {
    "defender_protection": {
        "name": "Defender protection",
        "recommended_state": "Enabled (Real-Time & Behavior Monitoring On)",
        "why_it_matters": "Provides kernel-level malware interception, behavioral monitoring, and cloud signature protection.",
        "settings_path": "Windows Security > Virus & threat protection > Virus & threat protection settings",
        "settings_uri": "windowsdefender://threatsettings",
        "fallback_uri": "ms-settings:windowsdefender",
    },
    "firewall": {
        "name": "Windows Firewall",
        "recommended_state": "Enabled on Domain, Private, and Public profiles",
        "why_it_matters": "Filters unsolicited inbound connections and limits lateral movement exposure across networks.",
        "settings_path": "Windows Security > Firewall & network protection",
        "settings_uri": "windowsdefender://network",
        "fallback_uri": "ms-settings:windowsdefender",
    },
    "smartscreen": {
        "name": "SmartScreen",
        "recommended_state": "Enabled (Warn or Block unrecognized apps and files)",
        "why_it_matters": "Warns before running untrusted downloads, unrecognized binaries, or known phishing sites.",
        "settings_path": "Windows Security > App & browser control > Reputation-based protection",
        "settings_uri": "windowsdefender://appbrowser",
        "fallback_uri": "ms-settings:windowsdefender",
    },
    "uac": {
        "name": "User Account Control (UAC)",
        "recommended_state": "Enabled (Notify when apps try to make changes)",
        "why_it_matters": "Prevents unauthorized programs and scripts from silently elevating to Administrator privileges.",
        "settings_path": "Control Panel > User Accounts > Change User Account Control settings",
        "settings_uri": "UserAccountControlSettings.exe",
        "fallback_uri": "ms-settings:yourinfo",
    },
    "windows_update": {
        "name": "Windows Update",
        "recommended_state": "Automatic updates active and not paused",
        "why_it_matters": "Delivers OS, kernel, and security patches to close known vulnerabilities before exploitation.",
        "settings_path": "Settings > Windows Update",
        "settings_uri": "ms-settings:windowsupdate",
        "fallback_uri": "ms-settings:windowsupdate",
    },
    "ransomware_protection": {
        "name": "Ransomware protection",
        "recommended_state": "Controlled Folder Access enabled for protected folders",
        "why_it_matters": "Blocks untrusted processes from encrypting or modifying files in protected document folders.",
        "settings_path": "Windows Security > Virus & threat protection > Ransomware protection",
        "settings_uri": "windowsdefender://ransomwareprotection",
        "fallback_uri": "ms-settings:windowsdefender",
    },
}


def _read_reg_value(root: int, subkey: str, value_name: str) -> Tuple[str, Any]:
    """
    Safely read a Windows Registry value without guessing on missing/denied keys.
    Returns (status, value) where status is 'OK', 'MISSING', 'DENIED', or 'ERROR'.
    """
    try:
        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(root, subkey, 0, access) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return "OK", val
    except FileNotFoundError:
        return "MISSING", None
    except PermissionError:
        return "DENIED", None
    except OSError as exc:
        logger.debug("Registry read error %s\\%s: %s", subkey, value_name, exc)
        return "ERROR", None


def _get_service_status(service_name: str) -> Optional[Dict[str, str]]:
    """Return Windows service runtime status and start type, or None if unavailable."""
    try:
        svc = psutil.win_service_get(service_name)
        return {
            "status": str(svc.status() or "").lower(),
            "start_type": str(svc.start_type() or "").lower(),
        }
    except Exception:
        return None


def _query_defender_powershell() -> Optional[Dict[str, Any]]:
    """
    Query Microsoft Defender status and Controlled Folder Access via one bounded PowerShell invocation.
    Returns None if Defender cmdlets are unavailable or time out.
    """
    if sys.platform != "win32":
        return None
    ps_script = (
        "$st = Get-MpComputerStatus -ErrorAction Stop | "
        "Select-Object AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled; "
        "$pr = Get-MpPreference -ErrorAction Stop | "
        "Select-Object EnableControlledFolderAccess; "
        "@{ status = $st; pref = $pr } | ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=4.0,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None
        parsed = json.loads(res.stdout.strip())
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        logger.debug("Defender PowerShell inspection unavailable: %s", exc)
        return None


def _inspect_defender(ps_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Inspect Microsoft Defender Antivirus real-time protection."""
    meta = WINDOWS_SETTINGS_CATALOG["defender_protection"]
    pol_as, pol_as_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"
    )
    pol_rt, pol_rt_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    )
    if pol_as == "OK" or pol_rt == "OK":
        return {
            "id": "defender_protection",
            **meta,
            "current_state": "Managed",
            "state_category": "managed",
            "detail": (
                f"Configured by organization Group Policy "
                f"(DisableAntiSpyware={pol_as_val}, DisableRealtimeMonitoring={pol_rt_val})."
            ),
            "verification_source": "Registry Policy (HKLM\\SOFTWARE\\Policies)",
        }

    status_obj = (ps_data or {}).get("status") if isinstance(ps_data, dict) else None
    if isinstance(status_obj, dict) and "RealTimeProtectionEnabled" in status_obj:
        rt = bool(status_obj.get("RealTimeProtectionEnabled"))
        av = bool(status_obj.get("AntivirusEnabled"))
        if av and rt:
            return {
                "id": "defender_protection",
                **meta,
                "current_state": "Enabled",
                "state_category": "recommended",
                "detail": "Microsoft Defender Antivirus and Real-Time Protection are active.",
                "verification_source": "Get-MpComputerStatus",
            }
        return {
            "id": "defender_protection",
            **meta,
            "current_state": "Disabled",
            "state_category": "attention",
            "detail": f"AntivirusEnabled={av}, RealTimeProtectionEnabled={rt}.",
            "verification_source": "Get-MpComputerStatus",
        }

    svc = _get_service_status("WinDefend")
    if svc and svc["status"] == "stopped":
        return {
            "id": "defender_protection",
            **meta,
            "current_state": "Disabled",
            "state_category": "attention",
            "detail": f"WinDefend service is stopped (start_type={svc['start_type']}).",
            "verification_source": "Windows Service Manager (WinDefend)",
        }

    return {
        "id": "defender_protection",
        **meta,
        "current_state": "Unknown",
        "state_category": "unknown",
        "detail": "Unable to verify Defender real-time state from local cmdlets or registry.",
        "verification_source": "Verification unavailable",
    }


def _inspect_firewall() -> Dict[str, Any]:
    """Inspect Windows Defender Firewall profiles and mpssvc service."""
    meta = WINDOWS_SETTINGS_CATALOG["firewall"]
    policy_profiles = []
    for prof in ("DomainProfile", "StandardProfile", "PublicProfile"):
        st, val = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            rf"SOFTWARE\Policies\Microsoft\WindowsFirewall\{prof}",
            "EnableFirewall",
        )
        if st == "OK":
            policy_profiles.append(f"{prof}={val}")

    if policy_profiles:
        return {
            "id": "firewall",
            **meta,
            "current_state": "Managed",
            "state_category": "managed",
            "detail": f"Managed by Group Policy ({', '.join(policy_profiles)}).",
            "verification_source": "Registry Policy (WindowsFirewall)",
        }

    svc = _get_service_status("mpssvc")
    profile_states: Dict[str, Optional[int]] = {}
    for label, sub in (("Domain", "DomainProfile"), ("Private", "StandardProfile"), ("Public", "PublicProfile")):
        st, val = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            rf"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{sub}",
            "EnableFirewall",
        )
        if st == "OK" and val is not None:
            profile_states[label] = int(val)

    if len(profile_states) == 3 and svc is not None:
        all_on = all(v == 1 for v in profile_states.values()) and svc["status"] == "running"
        any_off = any(v == 0 for v in profile_states.values()) or svc["status"] != "running"
        if all_on:
            return {
                "id": "firewall",
                **meta,
                "current_state": "Enabled",
                "state_category": "recommended",
                "detail": "Firewall enabled across Domain, Private, and Public profiles; mpssvc service running.",
                "verification_source": "FirewallPolicy Registry & mpssvc",
            }
        if any_off:
            disabled_list = [k for k, v in profile_states.items() if v == 0]
            return {
                "id": "firewall",
                **meta,
                "current_state": "Disabled" if len(disabled_list) == 3 or svc["status"] != "running" else "Partially Enabled",
                "state_category": "attention",
                "detail": f"Service={svc['status']}; profile flags={profile_states}.",
                "verification_source": "FirewallPolicy Registry & mpssvc",
            }

    return {
        "id": "firewall",
        **meta,
        "current_state": "Unknown",
        "state_category": "unknown",
        "detail": "Unable to verify all Windows Firewall profiles.",
        "verification_source": "Verification unavailable",
    }


def _inspect_smartscreen() -> Dict[str, Any]:
    """Inspect Windows Defender SmartScreen setting without guessing."""
    meta = WINDOWS_SETTINGS_CATALOG["smartscreen"]
    pol_st, pol_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen"
    )
    if pol_st == "OK":
        return {
            "id": "smartscreen",
            **meta,
            "current_state": "Managed",
            "state_category": "managed",
            "detail": f"Controlled by Group Policy (EnableSmartScreen={pol_val}).",
            "verification_source": "Registry Policy (Windows\\System)",
        }

    exp_st, exp_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled"
    )
    if exp_st == "OK" and exp_val is not None:
        norm = str(exp_val).strip().lower()
        if norm in ("requireadmin", "warn", "on", "1", "block"):
            return {
                "id": "smartscreen",
                **meta,
                "current_state": "Enabled",
                "state_category": "recommended",
                "detail": f"Explorer SmartScreen mode: {exp_val}.",
                "verification_source": "Registry (Explorer\\SmartScreenEnabled)",
            }
        if norm in ("off", "0"):
            return {
                "id": "smartscreen",
                **meta,
                "current_state": "Disabled",
                "state_category": "attention",
                "detail": "SmartScreen is set to Off in Explorer configuration.",
                "verification_source": "Registry (Explorer\\SmartScreenEnabled)",
            }

    app_st, app_val = _read_reg_value(
        winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost", "EnableWebContentEvaluation"
    )
    if app_st == "OK" and app_val is not None:
        enabled = int(app_val) != 0
        return {
            "id": "smartscreen",
            **meta,
            "current_state": "Enabled" if enabled else "Disabled",
            "state_category": "recommended" if enabled else "attention",
            "detail": f"AppHost EnableWebContentEvaluation={app_val}.",
            "verification_source": "Registry (HKCU\\AppHost)",
        }

    return {
        "id": "smartscreen",
        **meta,
        "current_state": "Unknown",
        "state_category": "unknown",
        "detail": "SmartScreen status is not explicitly present in readable registry keys. Review in Windows Security.",
        "verification_source": "Verification unavailable",
    }


def _inspect_uac() -> Dict[str, Any]:
    """Inspect User Account Control (EnableLUA & ConsentPromptBehaviorAdmin)."""
    meta = WINDOWS_SETTINGS_CATALOG["uac"]
    lua_st, lua_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"
    )
    prompt_st, prompt_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "ConsentPromptBehaviorAdmin",
    )
    if lua_st == "OK" and lua_val is not None:
        if int(lua_val) == 0:
            return {
                "id": "uac",
                **meta,
                "current_state": "Disabled",
                "state_category": "attention",
                "detail": "EnableLUA=0; User Account Control elevation prompts are disabled.",
                "verification_source": "Registry (Policies\\System\\EnableLUA)",
            }
        mode_desc = f"ConsentPromptBehaviorAdmin={prompt_val}" if prompt_st == "OK" else "Default prompt active"
        return {
            "id": "uac",
            **meta,
            "current_state": "Enabled",
            "state_category": "recommended",
            "detail": f"UAC active (EnableLUA=1; {mode_desc}).",
            "verification_source": "Registry (Policies\\System\\EnableLUA)",
        }

    return {
        "id": "uac",
        **meta,
        "current_state": "Unknown",
        "state_category": "unknown",
        "detail": "Unable to read UAC EnableLUA policy key.",
        "verification_source": "Verification unavailable",
    }


def _inspect_windows_update() -> Dict[str, Any]:
    """Inspect Windows Update policy keys, pause status, and wuauserv service."""
    meta = WINDOWS_SETTINGS_CATALOG["windows_update"]
    pol_no, pol_no_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate"
    )
    pol_opt, pol_opt_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "AUOptions"
    )
    if pol_no == "OK" or pol_opt == "OK":
        return {
            "id": "windows_update",
            **meta,
            "current_state": "Managed",
            "state_category": "managed",
            "detail": f"Managed by Windows Update policy (NoAutoUpdate={pol_no_val}, AUOptions={pol_opt_val}).",
            "verification_source": "Registry Policy (WindowsUpdate\\AU)",
        }

    pause_st, pause_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings", "PauseUpdatesExpiryTime"
    )
    if pause_st == "OK" and pause_val:
        try:
            exp_dt = datetime.fromisoformat(str(pause_val).replace("Z", "+00:00"))
            if exp_dt > datetime.now(timezone.utc):
                return {
                    "id": "windows_update",
                    **meta,
                    "current_state": "Paused",
                    "state_category": "attention",
                    "detail": f"Updates paused until {pause_val}.",
                    "verification_source": "Registry (WindowsUpdate\\UX\\Settings)",
                }
        except Exception:
            pass

    svc = _get_service_status("wuauserv")
    if svc is not None:
        if svc["start_type"] == "disabled":
            return {
                "id": "windows_update",
                **meta,
                "current_state": "Disabled",
                "state_category": "attention",
                "detail": "Windows Update service (wuauserv) startup type is disabled.",
                "verification_source": "Windows Service Manager (wuauserv)",
            }
        return {
            "id": "windows_update",
            **meta,
            "current_state": "Enabled",
            "state_category": "recommended",
            "detail": f"Windows Update service ready (start_type={svc['start_type']}, status={svc['status']}).",
            "verification_source": "Windows Service Manager & UX\\Settings",
        }

    return {
        "id": "windows_update",
        **meta,
        "current_state": "Unknown",
        "state_category": "unknown",
        "detail": "Unable to verify Windows Update service or policy configuration.",
        "verification_source": "Verification unavailable",
    }


def _inspect_ransomware_protection(ps_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Inspect Windows Defender Controlled Folder Access (Ransomware Protection)."""
    meta = WINDOWS_SETTINGS_CATALOG["ransomware_protection"]
    pol_st, pol_val = _read_reg_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
        "EnableControlledFolderAccess",
    )
    if pol_st == "OK":
        return {
            "id": "ransomware_protection",
            **meta,
            "current_state": "Managed",
            "state_category": "managed",
            "detail": f"Managed by organization Group Policy (EnableControlledFolderAccess={pol_val}).",
            "verification_source": "Registry Policy (Exploit Guard)",
        }

    cfa_val = None
    pref_obj = (ps_data or {}).get("pref") if isinstance(ps_data, dict) else None
    if isinstance(pref_obj, dict) and "EnableControlledFolderAccess" in pref_obj:
        cfa_val = pref_obj.get("EnableControlledFolderAccess")
    else:
        reg_st, reg_val = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            "EnableControlledFolderAccess",
        )
        if reg_st == "OK":
            cfa_val = reg_val

    if cfa_val is not None:
        num = int(cfa_val)
        if num == 1:
            return {
                "id": "ransomware_protection",
                **meta,
                "current_state": "Enabled",
                "state_category": "recommended",
                "detail": "Controlled Folder Access is enabled in blocking mode.",
                "verification_source": "Get-MpPreference / Exploit Guard",
            }
        if num == 2:
            return {
                "id": "ransomware_protection",
                **meta,
                "current_state": "Audit Only",
                "state_category": "attention",
                "detail": "Controlled Folder Access is in Audit mode (logs without blocking).",
                "verification_source": "Get-MpPreference / Exploit Guard",
            }
        return {
            "id": "ransomware_protection",
            **meta,
            "current_state": "Disabled",
            "state_category": "attention",
            "detail": "Controlled Folder Access is turned off (EnableControlledFolderAccess=0).",
            "verification_source": "Get-MpPreference / Exploit Guard",
        }

    return {
        "id": "ransomware_protection",
        **meta,
        "current_state": "Unknown",
        "state_category": "unknown",
        "detail": "Unable to verify Controlled Folder Access status.",
        "verification_source": "Verification unavailable",
    }


def get_windows_security_settings() -> Dict[str, Any]:
    """
    Inspect host Windows security settings safely in read-only mode.
    Returns structured setting cards with verified state (or Unknown / Managed).
    """
    if sys.platform != "win32":
        settings = [
            {
                "id": sid,
                **meta,
                "current_state": "Unknown",
                "state_category": "unknown",
                "detail": "Non-Windows platform detected; Windows security verification unavailable.",
                "verification_source": "Not Windows",
            }
            for sid, meta in WINDOWS_SETTINGS_CATALOG.items()
        ]
        return {"platform": sys.platform, "read_only": True, "settings": settings}

    ps_data = _query_defender_powershell()
    settings: List[Dict[str, Any]] = [
        _inspect_defender(ps_data),
        _inspect_firewall(),
        _inspect_smartscreen(),
        _inspect_uac(),
        _inspect_windows_update(),
        _inspect_ransomware_protection(ps_data),
    ]
    return {
        "platform": "win32",
        "read_only": True,
        "checked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "settings": settings,
    }


def open_windows_security_setting(setting_id: str) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Launch an allowlisted Windows Settings page on localhost without modifying host state.
    Returns (launched, message, setting_metadata).
    """
    meta = WINDOWS_SETTINGS_CATALOG.get(setting_id)
    if not meta:
        return False, f"Unknown Windows setting identifier: '{setting_id}'", {}

    if sys.platform != "win32":
        return False, "Direct Windows Settings launch is only supported on Windows.", meta

    uri = meta["settings_uri"]
    fallback_uri = meta["fallback_uri"]
    try:
        if uri.endswith(".exe"):
            exe_path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", uri)
            subprocess.Popen([exe_path], close_fds=True)
        else:
            os.startfile(uri)
        return True, f"Opened Windows Settings for {meta['name']}.", meta
    except Exception as exc:
        logger.warning("Failed primary Windows Settings URI %s: %s", uri, exc)
        if fallback_uri and fallback_uri != uri:
            try:
                os.startfile(fallback_uri)
                return True, f"Opened Windows Security for {meta['name']}. Navigate to: {meta['settings_path']}", meta
            except Exception as fb_exc:
                logger.warning("Fallback Windows Settings URI failed: %s", fb_exc)
        return False, f"Could not launch automatically. Open manually: {meta['settings_path']}", meta

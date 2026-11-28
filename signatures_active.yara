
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
        $enc = /-enc(odedcommand)?/ nocase
        $b64 = "FromBase64String" nocase
        $hidden = /-w(indowstyle)?\s+hidden/ nocase
    condition:
        ($ps and $enc) or ($b64 and $hidden)
}

rule RULE_SCRIPT_GENERIC_DOWNLOADER_01 {
    meta:
        id = "RULE_SCRIPT_GENERIC_DOWNLOADER_01"
        version = "2.0.0"
        description = "Detects standalone IEX DownloadString execution cradles"
        severity = "Medium"
        confidence = "0.75"
        category = "scripts"
        rationale = "Detects download strings executed via IEX; may match benign package bootstrap scripts"
    strings:
        $iex = /\bIEX\b|\bInvoke-Expression\b/ nocase
        $dl = "DownloadString" nocase
        $web = "Net.WebClient" nocase
    condition:
        $iex and $dl and $web
}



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

        $susp1 = /powershell/ nocase
        $susp2 = /cmd(\.exe)?\s+\/c/ nocase
        $susp3 = /wscript|cscript|mshta|rundll32|regsvr32/ nocase
        $susp4 = /AppData\\Local\\Temp|%TEMP%|%APPDATA%/ nocase
        $susp5 = /-w(indowstyle)?\s+hidden/ nocase
    condition:
        ($run or $startup or $schtasks) and any of ($susp*)
}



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
        $s1 = /\bmimikatz(\.exe)?\b/ nocase
        $s2 = /\bbloodhound(\.exe)?\b/ nocase
        $s3 = /\bcobaltstrike(\.exe)?\b/ nocase
        $s4 = /\bmeterpreter\b/ nocase
    condition:
        any of them
}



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

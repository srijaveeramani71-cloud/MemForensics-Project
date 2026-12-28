"""Dual-module transparent forensic detection engine.

Supports:
1. Malware Investigation (`module='malware'` or `'both'`):
   - Suspicious process names & masquerading/typosquatting
   - Unknown/unusual executable file paths (Temp, AppData, Downloads, Public, ProgramData)
   - Unusual parent-child relationships
   - Suspicious DLL paths (dlllist)
   - Injected / RWX / MZ memory regions (malfind)
   - Network connections linked to malware indicators
   - Singleton & PID anomalies

2. Hacker Activity Investigation (`module='hacker_activity'` or `'both'`):
   - Process tree / parent process anomalies (Office/Web/Spooler/Browser spawning shells)
   - Command-line artifact analysis (cmdline)
   - Suspicious PowerShell activity (encoded commands, downloaders, hidden windows, IEX)
   - Unauthorized reconnaissance, credential dumping, persistence & defense evasion commands
   - Network connection / C2 / reverse shell analysis
   - Chronological Evidence Timeline synthesis

Never invents findings when extracted evidence is empty.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections import Counter
from typing import Any

HIGH_RISK_PROCESS_NAMES: dict[str, str] = {
    "mimikatz": "Known credential-dumping tool often used to extract plaintext passwords and Kerberos tickets from LSASS memory.",
    "mimi": "Name fragment associated with Mimikatz credential-access utility.",
    "procdump": "Legitimate Sysinternals tool frequently abused to dump LSASS memory for offline credential theft.",
    "cobaltstrike": "Associated with Cobalt Strike adversary simulation / C2 framework.",
    "beacon": "Common name pattern for C2 beacon payloads (verify full path and signer).",
    "meterpreter": "Associated with Metasploit post-exploitation payload.",
    "rubeus": "Known Kerberos abuse and ticket-forging toolkit.",
    "bloodhound": "Active Directory reconnaissance tool frequently used during lateral movement.",
    "sharphound": "BloodHound data collector executable.",
    "lazagne": "Open-source password recovery utility commonly abused by attackers.",
    "xmrig": "Known cryptocurrency miner executable.",
    "nanominer": "Cryptocurrency mining software.",
    "chisel": "TCP/UDP tunneling tool frequently used for C2 pivoting.",
    "sliver": "Cross-platform adversary emulation / C2 implant name.",
    "empire": "Post-exploitation framework indicator.",
    "psexesvc": "PsExec service binary often linked to lateral movement.",
    "psexec": "Remote execution tool used by both admins and attackers for lateral movement.",
    "nc.exe": "Netcat utility commonly used for reverse shells or raw data exfiltration.",
    "nc64.exe": "64-bit Netcat utility commonly used for reverse shells.",
    "ncat": "Nmap Netcat variant often used for reverse shells or tunneling.",
}

RECON_AND_LATERAL_NAMES = {
    "whoami.exe",
    "nltest.exe",
    "net.exe",
    "net1.exe",
    "quser.exe",
    "qwinsta.exe",
    "klist.exe",
    "nslookup.exe",
    "arp.exe",
    "systeminfo.exe",
    "tasklist.exe",
    "ipconfig.exe",
    "vssadmin.exe",
    "bcdedit.exe",
    "schtasks.exe",
    "wevtutil.exe",
}

TYPOSQUAT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^svch0st\.exe$|^scvhost\.exe$|^svhost\.exe$|^svchosts\.exe$|^svchost32\.exe$"), "svchost.exe"),
    (re.compile(r"^lssas\.exe$|^lsasss\.exe$|^lsas\.exe$|^1sass\.exe$|^isass\.exe$"), "lsass.exe"),
    (re.compile(r"^csrs\.exe$|^cssrs\.exe$|^csrsss\.exe$|^csrss32\.exe$"), "csrss.exe"),
    (re.compile(r"^expl0rer\.exe$|^expi0rer\.exe$|^explor3r\.exe$|^explorer32\.exe$"), "explorer.exe"),
    (re.compile(r"^winlog0n\.exe$|^winl0gon\.exe$|^wlnlogon\.exe$"), "winlogon.exe"),
    (re.compile(r"^smss32\.exe$|^ssms\.exe$|^smsss\.exe$"), "smss.exe"),
    (re.compile(r"^taskh0st\.exe$|^taskmgr32\.exe$"), "taskhost/taskmgr"),
    (re.compile(r"^rundl132\.exe$|^rundll64\.exe$|^rundl32\.exe$"), "rundll32.exe"),
    (re.compile(r"^services32\.exe$|^servlces\.exe$"), "services.exe"),
    (re.compile(r"^conh0st\.exe$|^conhosts\.exe$"), "conhost.exe"),
]

CORE_WINDOWS_EXPECTED_PATHS: dict[str, tuple[str, ...]] = {
    "svchost.exe": ("\\windows\\system32\\", "\\windows\\syswow64\\"),
    "lsass.exe": ("\\windows\\system32\\",),
    "services.exe": ("\\windows\\system32\\",),
    "csrss.exe": ("\\windows\\system32\\",),
    "wininit.exe": ("\\windows\\system32\\",),
    "winlogon.exe": ("\\windows\\system32\\",),
    "smss.exe": ("\\windows\\system32\\",),
    "explorer.exe": ("\\windows\\explorer.exe",),
    "spoolsv.exe": ("\\windows\\system32\\",),
}

SUSPICIOUS_PATH_MARKERS = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\recycle.bin\\",
    "\\$recycle.bin\\",
    "\\perflogs\\",
    "\\programdata\\",
    "\\appdata\\roaming\\",
    "/tmp/",
    "/dev/shm/",
)

EXPECTED_PARENTS: dict[str, set[str]] = {
    "smss.exe": {"system"},
    "csrss.exe": {"smss.exe"},
    "wininit.exe": {"smss.exe"},
    "winlogon.exe": {"smss.exe"},
    "services.exe": {"wininit.exe"},
    "lsass.exe": {"wininit.exe"},
    "svchost.exe": {"services.exe"},
    "lsm.exe": {"wininit.exe"},
    "taskhostw.exe": {"services.exe", "svchost.exe"},
}

SINGLETON_PROCESSES = {"wininit.exe", "services.exe", "lsass.exe", "smss.exe"}

SHELL_AND_LOLBINS = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "installutil.exe",
    "msbuild.exe",
    "curl.exe",
}

OFFICE_AND_READER_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    "acrobat.exe",
    "foxitreader.exe",
    "onenote.exe",
}
WEB_SERVER_PARENTS = {"w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "sqlservr.exe", "mysqld.exe"}
BROWSER_PROCESSES = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe"}

SUSPICIOUS_PORTS: dict[int, str] = {
    4444: "Default Metasploit / reverse-shell handler port.",
    4445: "Common alternate reverse-shell / C2 listener port.",
    1337: "Frequently used by custom RATs, CTFs, or backdoors.",
    31337: "Historically associated with backdoor trojans (e.g., Back Orifice).",
    5555: "Commonly targeted ADB / custom reverse-shell port.",
    6666: "Commonly used by IRC botnets and malware C2.",
    6667: "IRC protocol port (occasionally abused for botnet C2 channels).",
    6697: "IRC over TLS port (check if authorized chat client).",
    8081: "Non-standard HTTP alternate port sometimes used for C2 proxies.",
    8443: "Alternate HTTPS port (may be legitimate admin UI or C2 beacon).",
    9001: "Common Tor relay or reverse-shell port.",
    9050: "Default Tor SOCKS proxy port.",
    12345: "Historically associated with legacy remote-access trojans.",
    54321: "Unusual high port occasionally used by backdoors.",
}

ODD_NETWORK_OWNERS = SHELL_AND_LOLBINS | {
    "lsass.exe",
    "wininit.exe",
    "winlogon.exe",
    "csrss.exe",
    "smss.exe",
    "spoolsv.exe",
    "notepad.exe",
    "calc.exe",
    "explorer.exe",
}

POWERSHELL_PATTERNS: list[tuple[re.Pattern[str], int, str]] = [
    (re.compile(r"-(?:enc|encodedcommand)\s+[a-z0-9+/=]{12,}", re.I), 86, "Encoded PowerShell command (-EncodedCommand / -enc) often used to hide malicious scripts."),
    (re.compile(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient", re.I), 78, "PowerShell download cradle pattern attempting to fetch remote payloads."),
    (re.compile(r"\biex\b|invoke-expression", re.I), 72, "Dynamic script execution (Invoke-Expression / IEX) commonly used in fileless attacks."),
    (re.compile(r"-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?|-exec(?:utionpolicy)?\s+bypass", re.I), 64, "Evasion flags (-WindowStyle Hidden, -NoProfile, or -ExecutionPolicy Bypass) used to conceal execution."),
    (re.compile(r"frombase64string|gzipstream|memorystream", re.I), 70, "In-memory Base64/decompression pattern suggestive of staged payloads."),
]

CMDLINE_ATTACK_PATTERNS: list[tuple[re.Pattern[str], int, str, str]] = [
    (re.compile(r"sekurlsa|lsadump|kerberos::|privilege::debug", re.I), 92, "Credential-dumping command syntax detected (Mimikatz-style arguments).", "both"),
    (re.compile(r"vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit.*recoveryenabled\s+no", re.I), 94, "Shadow copy / recovery deletion command strongly associated with ransomware preparation.", "both"),
    (re.compile(r"certutil.*(-urlcache|-split|-decode)", re.I), 80, "Certutil abused for remote file download or payload decoding.", "both"),
    (re.compile(r"bitsadmin.*/transfer", re.I), 74, "Bitsadmin abused for covert background payload download.", "hacker_activity"),
    (re.compile(r"schtasks\s+/create|reg\s+add.*\\run", re.I), 68, "Persistence mechanism command (Scheduled Task or Run Registry key).", "hacker_activity"),
    (re.compile(r"net\s+(?:user|localgroup\s+administrators).*/add", re.I), 86, "Unauthorized account creation or privilege escalation command.", "hacker_activity"),
    (re.compile(r"wevtutil\s+cl\s+|clear-eventlog", re.I), 85, "Event log clearing command indicative of anti-forensic tampering.", "hacker_activity"),
    (re.compile(r"rundll32.*javascript:|mshta\s+https?://", re.I), 84, "LOLBin remote script execution pattern (mshta/rundll32).", "both"),
    (re.compile(r"whoami\s+/all|nltest\s+/domain_trusts|net\s+group\s+\"domain admins\"", re.I), 62, "Active Directory / privilege reconnaissance command line.", "hacker_activity"),
]


def score_to_severity(score: int) -> str:
    if score >= 65:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def _is_external_ip(addr: str | None) -> bool:
    if not addr:
        return False
    cleaned = addr.strip().strip("[]").split("%")[0]
    if cleaned in {"*", "0.0.0.0", "::", "-", "", "127.0.0.1", "::1"}:
        return False
    try:
        ip = ipaddress.ip_address(cleaned)
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _finding(
    *,
    rule_id: str,
    module: str,
    category: str,
    title: str,
    risk_score: int,
    entity_type: str,
    pid: int | None,
    process_name: str | None,
    reason: str,
    technical_evidence: str,
    recommendation: str,
    evidence_type: str = "suspicious_indicator",
) -> dict[str, Any]:
    score = max(1, min(100, int(risk_score)))
    return {
        "id": f"FND-{uuid.uuid4().hex[:8].upper()}",
        "rule_id": rule_id,
        "module": module,
        "category": category,
        "title": title,
        "severity": score_to_severity(score),
        "risk_score": score,
        "evidence_type": evidence_type,
        "entity_type": entity_type,
        "pid": pid,
        "process_name": process_name,
        "reason": reason,
        "technical_evidence": technical_evidence,
        "recommendation": recommendation,
        "review_status": "Open",
        "analyst_notes": "",
    }


def _path_is_suspicious(path: str | None) -> str | None:
    if not path:
        return None
    low = path.lower().replace("/", "\\")
    for marker in SUSPICIOUS_PATH_MARKERS:
        if marker.replace("/", "\\") in low:
            return marker.strip("\\")
    return None


def run_threat_detection(
    processes: list[dict[str, Any]],
    network_connections: list[dict[str, Any]],
    dll_entries: list[dict[str, Any]] | None = None,
    malfind_hits: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Run deterministic Malware + Hacker Activity rules on extracted artifacts."""
    dll_entries = dll_entries or []
    malfind_hits = malfind_hits or []
    findings: list[dict[str, Any]] = []
    if not processes and not network_connections and not dll_entries and not malfind_hits:
        return findings

    proc_by_pid: dict[int, dict[str, Any]] = {}
    name_counts: Counter[str] = Counter()
    for p in processes:
        pid = int(p.get("pid", 0))
        proc_by_pid[pid] = p
        name_counts[str(p.get("name", "")).strip().lower()] += 1

    flagged_pids: set[int] = set()
    emitted_keys: set[tuple[str, int | None, str]] = set()

    def add_unique(f: dict[str, Any], extra_key: str = "") -> None:
        key = (f["rule_id"], f["pid"], extra_key or f["technical_evidence"][:60])
        if key not in emitted_keys:
            emitted_keys.add(key)
            findings.append(f)

    # 1. Process & Command-line Rules
    for p in processes:
        pid = int(p.get("pid", 0))
        ppid = int(p.get("ppid", 0))
        name = str(p.get("name", "")).strip()
        name_l = name.lower()
        img_path = p.get("image_path") or p.get("audit_path")
        cmdline = str(p.get("command_line") or "").strip()
        parent = proc_by_pid.get(ppid)
        parent_name = str(parent.get("name", "unknown")) if parent else "unknown (parent PID not in pslist)"
        parent_l = parent_name.lower()

        # TD-001: Known offensive / malware tool names
        for pattern, desc in HIGH_RISK_PROCESS_NAMES.items():
            if pattern in name_l:
                score = 84 if pattern in {"mimikatz", "meterpreter", "cobaltstrike", "rubeus", "xmrig", "lazagne", "sliver"} else 68
                flagged_pids.add(pid)
                add_unique(
                    _finding(
                        rule_id="TD-001",
                        module="both",
                        category="process_name",
                        title=f"Suspicious tool/malware name indicator: {name}",
                        risk_score=score,
                        entity_type="process",
                        pid=pid,
                        process_name=name,
                        reason=f"Process name '{name}' matches known high-risk pattern '{pattern}'. {desc}",
                        technical_evidence=f"PID={pid}, PPID={ppid} ({parent_name}), Name={name}, Path={img_path or 'N/A'}",
                        recommendation="Verify binary path, hash, and digital signature. Isolate host if unauthorized.",
                    ),
                    extra_key=pattern,
                )
                break

        # TD-002: Typosquatted / masqueraded Windows system binaries
        for regex, legit_name in TYPOSQUAT_PATTERNS:
            if regex.match(name_l):
                flagged_pids.add(pid)
                add_unique(
                    _finding(
                        rule_id="TD-002",
                        module="malware",
                        category="process_name",
                        title=f"Possible system process masquerading: {name} (resembles {legit_name})",
                        risk_score=88,
                        entity_type="process",
                        pid=pid,
                        process_name=name,
                        reason=f"Process '{name}' imitates legitimate Windows binary '{legit_name}'—a classic malware evasion tactic.",
                        technical_evidence=f"PID={pid}, PPID={ppid} ({parent_name}), Name={name}, Path={img_path or 'N/A'}",
                        recommendation="Inspect full image path, loaded DLLs, and memory regions immediately.",
                    )
                )
                break

        # MAL-001: Executable running from suspicious / unknown user-writable path or wrong Windows path
        if img_path:
            img_l = img_path.lower().replace("/", "\\")
            if name_l in CORE_WINDOWS_EXPECTED_PATHS:
                allowed = CORE_WINDOWS_EXPECTED_PATHS[name_l]
                if not any(seg in img_l for seg in allowed):
                    flagged_pids.add(pid)
                    add_unique(
                        _finding(
                            rule_id="MAL-001",
                            module="malware",
                            category="file_path",
                            title=f"Core system binary '{name}' running from unexpected path",
                            risk_score=88,
                            entity_type="process",
                            pid=pid,
                            process_name=name,
                            reason=f"'{name}' should run from {allowed}, not '{img_path}'. This strongly suggests binary masquerading.",
                            technical_evidence=f"PID={pid}, Name={name}, Path={img_path}",
                            recommendation="Acquire the binary from disk for offline hash lookup and sandbox analysis.",
                        )
                    )
            else:
                susp_marker = _path_is_suspicious(img_path)
                if susp_marker:
                    flagged_pids.add(pid)
                    add_unique(
                        _finding(
                            rule_id="MAL-001",
                            module="malware",
                            category="file_path",
                            title=f"Executable running from suspicious path ({susp_marker}): {name}",
                            risk_score=62,
                            entity_type="process",
                            pid=pid,
                            process_name=name,
                            reason=f"Process '{name}' is executing from '{img_path}', a user-writable/temporary folder commonly abused by droppers and malware.",
                            technical_evidence=f"PID={pid}, PPID={ppid} ({parent_name}), Path={img_path}",
                            recommendation="Confirm whether this executable is signed and expected in this folder.",
                        )
                    )

        # TD-003: Unexpected parent for core Windows processes
        if name_l in EXPECTED_PARENTS and parent is not None and parent_l not in EXPECTED_PARENTS[name_l]:
            score = 78 if name_l in {"lsass.exe", "services.exe", "csrss.exe"} else 66
            flagged_pids.add(pid)
            add_unique(
                _finding(
                    rule_id="TD-003",
                    module="both",
                    category="parent_child",
                    title=f"Unexpected parent for system process {name} (parent: {parent_name})",
                    risk_score=score,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason=f"Core process '{name}' normally descends from {', '.join(sorted(EXPECTED_PARENTS[name_l]))}, not '{parent_name}'.",
                    technical_evidence=f"PID={pid} ({name}) <- PPID={ppid} ({parent_name})",
                    recommendation="Investigate parent ancestry and verify full executable path.",
                )
            )

        # TD-004: Office / PDF reader spawning shell or LOLBin
        if name_l in SHELL_AND_LOLBINS and parent_l in OFFICE_AND_READER_PARENTS:
            flagged_pids.add(pid)
            add_unique(
                _finding(
                    rule_id="TD-004",
                    module="both",
                    category="parent_child",
                    title=f"Document app '{parent_name}' spawned shell/LOLBin '{name}'",
                    risk_score=86,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason=f"'{parent_name}' launched '{name}', a hallmark indicator of phishing macros or document exploits.",
                    technical_evidence=f"Parent={parent_name} (PID {ppid}) -> Child={name} (PID {pid}) | Cmd={cmdline or 'N/A'}",
                    recommendation="Inspect command line, quarantine source document/email, and trace downstream sockets.",
                )
            )

        # TD-005: Web/DB server spawning shell
        if name_l in SHELL_AND_LOLBINS and parent_l in WEB_SERVER_PARENTS:
            flagged_pids.add(pid)
            add_unique(
                _finding(
                    rule_id="TD-005",
                    module="hacker_activity",
                    category="parent_child",
                    title=f"Server process '{parent_name}' spawned shell '{name}'",
                    risk_score=82,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason=f"Service '{parent_name}' spawned '{name}', often indicating web shell or RCE exploitation.",
                    technical_evidence=f"Parent={parent_name} (PID {ppid}) -> Child={name} (PID {pid}) | Cmd={cmdline or 'N/A'}",
                    recommendation="Audit web/DB access logs and inspect web roots for unauthorized scripts.",
                )
            )

        # TD-006: Browser spawning scripting host
        if name_l in {"powershell.exe", "pwsh.exe", "mshta.exe", "certutil.exe", "wscript.exe", "cscript.exe"} and parent_l in BROWSER_PROCESSES:
            flagged_pids.add(pid)
            add_unique(
                _finding(
                    rule_id="TD-006",
                    module="hacker_activity",
                    category="parent_child",
                    title=f"Browser '{parent_name}' spawned '{name}'",
                    risk_score=64,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason="Browsers rarely spawn scripting utilities directly; verify for drive-by downloads or social-engineering lures.",
                    technical_evidence=f"Parent={parent_name} (PID {ppid}) -> Child={name} (PID {pid}) | Cmd={cmdline or 'N/A'}",
                    recommendation="Review browser download history and the spawned process command line.",
                )
            )

        # TD-007: Print Spooler spawning shell
        if name_l in SHELL_AND_LOLBINS and parent_l == "spoolsv.exe":
            flagged_pids.add(pid)
            add_unique(
                _finding(
                    rule_id="TD-007",
                    module="both",
                    category="parent_child",
                    title=f"Print Spooler (spoolsv.exe) spawned '{name}'",
                    risk_score=85,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason="Print Spooler launching a shell suggests potential spooler exploitation (e.g., PrintNightmare).",
                    technical_evidence=f"Parent=spoolsv.exe (PID {ppid}) -> Child={name} (PID {pid})",
                    recommendation="Check spooler patch level and inspect newly dropped DLLs.",
                )
            )

        # HCK-002: Suspicious PowerShell activity detection (command-line artifacts)
        if name_l in {"powershell.exe", "pwsh.exe"} and cmdline:
            for rx, score, desc in POWERSHELL_PATTERNS:
                if rx.search(cmdline):
                    flagged_pids.add(pid)
                    add_unique(
                        _finding(
                            rule_id="HCK-002",
                            module="hacker_activity",
                            category="powershell",
                            title=f"Suspicious PowerShell command line (PID {pid})",
                            risk_score=score,
                            entity_type="process",
                            pid=pid,
                            process_name=name,
                            reason=desc,
                            technical_evidence=f"PID={pid}, Parent={parent_name}, Cmd={cmdline[:400]}",
                            recommendation="Decode any Base64 script safely offline (do NOT execute), review PowerShell ScriptBlock logs, and inspect network connections.",
                        ),
                        extra_key=rx.pattern[:24],
                    )

        # HCK-001: Suspicious command-line artifacts (non-PowerShell or general LOLBins/defense evasion)
        if cmdline:
            for rx, score, desc, mod in CMDLINE_ATTACK_PATTERNS:
                if rx.search(cmdline):
                    flagged_pids.add(pid)
                    add_unique(
                        _finding(
                            rule_id="HCK-001",
                            module=mod,
                            category="cmdline",
                            title=f"Suspicious command-line artifact in {name} (PID {pid})",
                            risk_score=score,
                            entity_type="process",
                            pid=pid,
                            process_name=name,
                            reason=desc,
                            technical_evidence=f"PID={pid}, Parent={parent_name}, Cmd={cmdline[:400]}",
                            recommendation="Correlate timestamp with Windows Security Event Logs (4688/4104) and verify user authorization.",
                        ),
                        extra_key=rx.pattern[:24],
                    )

        # HCK-003: Reconnaissance / admin discovery utilities
        if name_l in RECON_AND_LATERAL_NAMES:
            add_unique(
                _finding(
                    rule_id="HCK-003",
                    module="hacker_activity",
                    category="recon",
                    title=f"System discovery/admin utility observed: {name}",
                    risk_score=34 if not cmdline else 42,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason=f"'{name}' is frequently executed after initial access for host/domain discovery or defense modification. Verify if launched by an authorized admin.",
                    technical_evidence=f"PID={pid}, Parent={parent_name}, Cmd={cmdline or 'N/A'}",
                    recommendation="Check whether the parent process is a suspicious shell or Office application.",
                )
            )

        # TD-008: Random-looking alphanumeric executable
        if re.match(r"^[a-z0-9]{6,12}\.exe$", name_l) and sum(c.isdigit() for c in name_l) >= 3:
            add_unique(
                _finding(
                    rule_id="TD-008",
                    module="malware",
                    category="process_anomaly",
                    title=f"Unknown / random-looking executable name: {name}",
                    risk_score=32,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason=f"'{name}' resembles a randomly generated dropper or unknown payload name. Requires path and hash verification.",
                    technical_evidence=f"PID={pid}, PPID={ppid} ({parent_name}), Path={img_path or 'N/A'}",
                    recommendation="Inspect full image path, signature, and loaded DLLs.",
                )
            )

        # TD-009: Standalone dual-use scripting host
        if name_l in {"powershell.exe", "pwsh.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe"} and pid not in flagged_pids:
            add_unique(
                _finding(
                    rule_id="TD-009",
                    module="hacker_activity",
                    category="process_anomaly",
                    title=f"Dual-use scripting/LOLBin host observed: {name}",
                    risk_score=26,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason=f"'{name}' is a legitimate Windows tool often abused for unauthorized scripts. Alone it is NOT proof of intrusion.",
                    technical_evidence=f"PID={pid}, PPID={ppid} ({parent_name}), Cmd={cmdline or 'N/A'}",
                    recommendation="Inspect command-line arguments and parent process context.",
                )
            )

        # TD-010: Reserved PID mismatch
        if pid in {0, 4} and name_l not in {"system", "system idle process", "idle"}:
            flagged_pids.add(pid)
            add_unique(
                _finding(
                    rule_id="TD-010",
                    module="malware",
                    category="process_anomaly",
                    title=f"Anomalous core PID {pid} assigned to '{name}'",
                    risk_score=76,
                    entity_type="process",
                    pid=pid,
                    process_name=name,
                    reason=f"Kernel PID {pid} normally belongs to System/Idle, not '{name}'.",
                    technical_evidence=f"PID={pid}, Name={name}, PPID={ppid}",
                    recommendation="Verify memory profile accuracy and inspect for rootkit tampering.",
                )
            )

    # TD-011: Multiple instances of singleton Windows system processes
    for sname in SINGLETON_PROCESSES:
        if name_counts[sname] > 1:
            matching = [p for p in processes if str(p.get("name", "")).strip().lower() == sname]
            pids_str = ", ".join(str(m.get("pid")) for m in matching)
            for m in matching:
                flagged_pids.add(int(m.get("pid", 0)))
            add_unique(
                _finding(
                    rule_id="TD-011",
                    module="malware",
                    category="process_anomaly",
                    title=f"Multiple instances of singleton process '{sname}' ({name_counts[sname]} found)",
                    risk_score=80,
                    entity_type="process",
                    pid=int(matching[0].get("pid", 0)),
                    process_name=matching[0].get("name"),
                    reason=f"Windows normally runs one active '{sname}', yet {name_counts[sname]} entries were found (PIDs: {pids_str}).",
                    technical_evidence=f"Process={sname}, Count={name_counts[sname]}, PIDs=[{pids_str}]",
                    recommendation="Compare exit times and parent PIDs to distinguish lingering exited entries from masquerading.",
                ),
                extra_key=sname,
            )

    # 2. DLL Analysis (Malware Module)
    for d in dll_entries:
        dll_path = d.get("dll_path") or ""
        dll_name = d.get("dll_name") or "unknown.dll"
        pid = int(d.get("pid", 0))
        pname = d.get("process_name") or proc_by_pid.get(pid, {}).get("name") or "unknown"
        susp_marker = _path_is_suspicious(dll_path)
        if susp_marker and dll_path.lower().endswith(".dll"):
            flagged_pids.add(pid)
            add_unique(
                _finding(
                    rule_id="MAL-002",
                    module="malware",
                    category="dll",
                    title=f"Suspicious DLL loaded from {susp_marker}: {dll_name} (in {pname})",
                    risk_score=74,
                    entity_type="dll",
                    pid=pid,
                    process_name=pname,
                    reason=(
                        f"Process '{pname}' (PID {pid}) loaded '{dll_name}' from user-writable folder '{dll_path}'. "
                        "This can indicate DLL side-loading, hijacking, or dropped malware modules."
                    ),
                    technical_evidence=f"PID={pid} ({pname}), DLL={dll_name}, Path={dll_path}, Base={d.get('base_addr') or 'N/A'}",
                    recommendation="Dump and hash the DLL offline, check its digital signature, and verify if the parent app normally loads it.",
                ),
                extra_key=f"{dll_name}:{pid}",
            )

    # 3. Malfind Injected Memory Regions (Malware Module)
    for m in malfind_hits:
        pid = int(m.get("pid", 0))
        pname = m.get("process_name") or proc_by_pid.get(pid, {}).get("name") or "unknown"
        prot = str(m.get("protection") or "")
        hexdump = str(m.get("hexdump") or "")
        is_rwx = "EXECUTE_READWRITE" in prot.upper()
        has_mz = "4d 5a" in hexdump.lower() or "mz" in hexdump[:80].lower()
        score = 90 if (is_rwx and has_mz) else 76 if is_rwx else 58
        flagged_pids.add(pid)
        add_unique(
            _finding(
                rule_id="MAL-003",
                module="malware",
                category="malfind",
                title=f"Potential injected memory region in {pname} (PID {pid}, {prot or 'RWX'})",
                risk_score=score,
                entity_type="malfind",
                pid=pid,
                process_name=pname,
                reason=(
                    "Volatility malfind detected private memory marked executable"
                    + (" and containing a PE/MZ executable signature." if has_mz else ".")
                    + " While JIT compilers (browsers/.NET) can cause false positives, RWX memory in core/unexpected processes strongly suggests code injection or shellcode."
                ),
                technical_evidence=f"PID={pid} ({pname}), Range={m.get('start_vpn')}–{m.get('end_vpn')}, Protection={prot}, Tag={m.get('tag') or 'N/A'}",
                recommendation="Cross-check whether the process uses a JIT runtime. If unexpected, carve the region for safe offline malware triage.",
            ),
            extra_key=f"{m.get('start_vpn')}:{pid}",
        )

    # 4. Network-level Rules (Both Modules)
    for conn in network_connections:
        pid = conn.get("pid")
        pid_int = int(pid) if pid is not None else None
        owner = str(conn.get("owner") or (proc_by_pid.get(pid_int, {}).get("name") if pid_int is not None else "unknown"))
        owner_l = owner.lower()
        proto = str(conn.get("proto") or "UNKNOWN")
        l_addr = str(conn.get("local_addr") or "*")
        l_port = conn.get("local_port")
        f_addr = str(conn.get("foreign_addr") or "*")
        f_port = conn.get("foreign_port")
        state = str(conn.get("state") or "")
        endpoint = f"{proto} {l_addr}:{l_port} -> {f_addr}:{f_port} [{state or 'N/A'}]"

        f_external = _is_external_ip(f_addr)
        port_int = int(f_port) if isinstance(f_port, int) or (isinstance(f_port, str) and f_port.isdigit()) else None
        lport_int = int(l_port) if isinstance(l_port, int) or (isinstance(l_port, str) and l_port.isdigit()) else None

        if port_int is not None and port_int in SUSPICIOUS_PORTS and f_addr not in {"*", "0.0.0.0", "::"}:
            score = 80 if port_int in {4444, 4445, 1337, 31337, 9050, 12345} else 52
            if pid_int in flagged_pids:
                score = min(98, score + 15)
            add_unique(
                _finding(
                    rule_id="TD-012",
                    module="both",
                    category="network",
                    title=f"Connection to commonly abused port {port_int} ({owner})",
                    risk_score=score,
                    entity_type="network",
                    pid=pid_int,
                    process_name=owner,
                    reason=f"Process '{owner}' (PID {pid_int}) communicated with {f_addr}:{port_int}. {SUSPICIOUS_PORTS[port_int]}",
                    technical_evidence=f"{endpoint}, Owner={owner}, PID={pid_int}",
                    recommendation="Check remote IP reputation in authorized threat-intel tools and firewall logs; isolate host if unauthorized.",
                ),
                extra_key=f"{f_addr}:{port_int}",
            )

        if f_external and owner_l in ODD_NETWORK_OWNERS:
            score = 72 if owner_l in {"lsass.exe", "wininit.exe", "csrss.exe", "spoolsv.exe", "notepad.exe", "calc.exe"} else 58
            if pid_int in flagged_pids:
                score = min(96, score + 18)
            add_unique(
                _finding(
                    rule_id="TD-013",
                    module="both",
                    category="network",
                    title=f"Unusual external connection from '{owner}' to {f_addr}:{port_int}",
                    risk_score=score,
                    entity_type="network",
                    pid=pid_int,
                    process_name=owner,
                    reason=f"'{owner}' is not a typical Internet browser or chat app, yet holds an external socket to {f_addr}:{port_int}.",
                    technical_evidence=f"{endpoint}, Owner={owner}, PID={pid_int}",
                    recommendation="Confirm with DNS/firewall telemetry and parent process ancestry.",
                ),
                extra_key=f"ext:{f_addr}:{port_int}",
            )

        if state.upper() == "LISTENING" and lport_int is not None and lport_int in SUSPICIOUS_PORTS:
            score = 76 if lport_int in {4444, 4445, 1337, 31337, 5555, 9050, 12345} else 46
            add_unique(
                _finding(
                    rule_id="TD-014",
                    module="hacker_activity",
                    category="network",
                    title=f"Listening socket on suspicious port {lport_int} ({owner})",
                    risk_score=score,
                    entity_type="network",
                    pid=pid_int,
                    process_name=owner,
                    reason=f"Process '{owner}' (PID {pid_int}) is listening on {l_addr}:{lport_int}. {SUSPICIOUS_PORTS[lport_int]}",
                    technical_evidence=f"{endpoint}, Owner={owner}, PID={pid_int}",
                    recommendation="Determine why this port is open and inspect the owning executable.",
                ),
                extra_key=f"listen:{lport_int}",
            )

        if pid_int is not None and pid_int in flagged_pids and f_external and owner_l not in ODD_NETWORK_OWNERS:
            add_unique(
                _finding(
                    rule_id="TD-015",
                    module="both",
                    category="network",
                    title=f"External network traffic from previously flagged process '{owner}'",
                    risk_score=78,
                    entity_type="network",
                    pid=pid_int,
                    process_name=owner,
                    reason=f"Process '{owner}' (PID {pid_int}) triggered prior suspicious rules and also contacted external IP {f_addr}:{port_int}.",
                    technical_evidence=f"{endpoint}, Owner={owner}, PID={pid_int}",
                    recommendation="Treat correlated process + external traffic anomalies as high-priority triage.",
                ),
                extra_key=f"corr:{f_addr}:{port_int}",
            )

        if f_external and pid_int is not None and pid_int not in proc_by_pid and pid_int > 4:
            add_unique(
                _finding(
                    rule_id="TD-016",
                    module="hacker_activity",
                    category="network",
                    title=f"External connection from PID {pid_int} absent from pslist",
                    risk_score=48,
                    entity_type="network",
                    pid=pid_int,
                    process_name=owner,
                    reason=f"Network socket references PID {pid_int} ({f_addr}:{port_int}), missing from active pslist (may have exited or been unlinked).",
                    technical_evidence=f"{endpoint}, Owner={owner}, PID={pid_int}",
                    recommendation="Cross-check with Volatility psscan to inspect exited or hidden EPROCESS objects.",
                ),
                extra_key=f"ghost:{pid_int}:{f_addr}",
            )

    findings.sort(key=lambda x: (-x["risk_score"], x["rule_id"]))
    return findings


def build_evidence_timeline(
    processes: list[dict[str, Any]],
    network_connections: list[dict[str, Any]],
    dll_entries: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Synthesize a chronological evidence timeline from real extracted timestamps."""
    flagged_sev_by_pid: dict[int, str] = {}
    rank = {"High": 3, "Medium": 2, "Low": 1, "Info": 0}
    for f in findings:
        pid = f.get("pid")
        if pid is None:
            continue
        pid_i = int(pid)
        cur = flagged_sev_by_pid.get(pid_i, "Info")
        if rank.get(f["severity"], 0) > rank.get(cur, 0):
            flagged_sev_by_pid[pid_i] = f["severity"]

    events: list[dict[str, Any]] = []

    for p in processes:
        ts = p.get("create_time")
        if ts:
            pid = int(p.get("pid", 0))
            cmd_preview = f" | cmd: {str(p['command_line'])[:90]}" if p.get("command_line") else ""
            events.append(
                {
                    "event_time": str(ts),
                    "event_type": "Process Started",
                    "source": p.get("source_plugin") or "pslist",
                    "pid": pid,
                    "process_name": p.get("name"),
                    "summary": f"{p.get('name')} (PID {pid}, PPID {p.get('ppid')}){cmd_preview}",
                    "severity": flagged_sev_by_pid.get(pid, "Info"),
                }
            )
        if p.get("exit_time"):
            pid = int(p.get("pid", 0))
            events.append(
                {
                    "event_time": str(p["exit_time"]),
                    "event_type": "Process Exited",
                    "source": "pslist",
                    "pid": pid,
                    "process_name": p.get("name"),
                    "summary": f"{p.get('name')} (PID {pid}) terminated",
                    "severity": "Info",
                }
            )

    for n in network_connections:
        ts = n.get("created")
        if ts:
            pid = n.get("pid")
            pid_i = int(pid) if pid is not None else None
            sev = flagged_sev_by_pid.get(pid_i, "Info") if pid_i is not None else "Info"
            events.append(
                {
                    "event_time": str(ts),
                    "event_type": "Network Socket",
                    "source": "netscan",
                    "pid": pid_i,
                    "process_name": n.get("owner"),
                    "summary": (
                        f"{n.get('proto') or 'TCP'} {n.get('local_addr')}:{n.get('local_port')} → "
                        f"{n.get('foreign_addr')}:{n.get('foreign_port')} [{n.get('state') or 'N/A'}]"
                    ),
                    "severity": sev,
                }
            )

    for d in dll_entries:
        ts = d.get("load_time")
        path = d.get("dll_path") or ""
        if ts and _path_is_suspicious(path):
            events.append(
                {
                    "event_time": str(ts),
                    "event_type": "Suspicious DLL Loaded",
                    "source": "dlllist",
                    "pid": int(d.get("pid", 0)),
                    "process_name": d.get("process_name"),
                    "summary": f"{d.get('dll_name')} loaded from {path}",
                    "severity": "High",
                }
            )

    events.sort(key=lambda e: e["event_time"])
    return events[:200]

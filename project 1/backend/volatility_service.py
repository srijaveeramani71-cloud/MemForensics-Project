"""Volatility 3 integration service with 7 Windows forensic plugins.

Plugins integrated (gracefully skipped/reported if unsupported or symbols missing):
- windows.info.Info          (OS version, architecture & memory profile details)
- windows.pslist.PsList      (active processes)
- windows.pstree.PsTree      (parent-child hierarchy)
- windows.netscan.NetScan    (network sockets & endpoints)
- windows.cmdline.CmdLine    (process command-line arguments)
- windows.dlllist.DllList    (loaded DLL modules & executable paths)
- windows.malfind.Malfind    (injected/RWX suspicious memory regions)

Bug fix:
- Prefers `[sys.executable, "-c", "from volatility3.cli import main; main()"]`
  over `.venv/Scripts/vol.exe` because Windows Application Control / Smart App Control
  can block generated `.exe` launcher stubs with `[WinError 4551]`.
- Never invents or fabricates forensic evidence on failure.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from backend.config import Config

PLUGIN_INFO = "windows.info.Info"
PLUGIN_PSLIST = "windows.pslist.PsList"
PLUGIN_PSTREE = "windows.pstree.PsTree"
PLUGIN_NETSCAN = "windows.netscan.NetScan"
PLUGIN_CMDLINE = "windows.cmdline.CmdLine"
PLUGIN_DLLLIST = "windows.dlllist.DllList"
PLUGIN_MALFIND = "windows.malfind.Malfind"

ALL_WINDOWS_PLUGINS = (
    PLUGIN_INFO,
    PLUGIN_PSLIST,
    PLUGIN_PSTREE,
    PLUGIN_NETSCAN,
    PLUGIN_CMDLINE,
    PLUGIN_DLLLIST,
    PLUGIN_MALFIND,
)

# Cap noisy DLL rows stored per dump while preserving suspicious paths first
MAX_DLL_ROWS_STORED = 400
MAX_MALFIND_ROWS_STORED = 150


def _vol_env() -> dict[str, str]:
    """Ensure Volatility 3 has a writable cache directory even on restricted accounts."""
    env = os.environ.copy()
    default_cache = Path(env.get("APPDATA", "")) / "volatility3" if env.get("APPDATA") else None
    needs_fallback = False
    if default_cache is None:
        needs_fallback = True
    else:
        try:
            default_cache.mkdir(parents=True, exist_ok=True)
            test_file = default_cache / ".write_check"
            test_file.write_text("", encoding="utf-8")
            test_file.unlink(missing_ok=True)
        except OSError:
            needs_fallback = True

    if needs_fallback:
        fallback_root = Config.DATABASE_PATH.parent / ".vol_cache"
        fallback_root.mkdir(parents=True, exist_ok=True)
        env["APPDATA"] = str(fallback_root)
        env["XDG_CACHE_HOME"] = str(fallback_root)
    return env


def _python_cli_cmd() -> list[str]:
    return [sys.executable, "-c", "import sys; from volatility3.cli import main; sys.argv[0] = 'vol'; main()"]


def _resolve_vol_command() -> tuple[list[str] | None, str | None, str | None]:
    """Locate Volatility 3 invocation method safely avoiding blocked .exe stubs."""
    # 1. Explicit path from .env
    if Config.VOLATILITY_PATH:
        p = Path(Config.VOLATILITY_PATH)
        if p.exists():
            cmd = (
                [str(p)]
                if p.suffix.lower() in {".exe", ".bat", ".cmd"}
                else [sys.executable, str(p)]
            )
            return cmd, f"custom_path ({p.name})", _probe_version(cmd)

    # 2. Prefer direct Python CLI module invocation (avoids Windows Smart App Control blocking vol.exe with WinError 4551)
    try:
        if importlib.util.find_spec("volatility3") is not None:
            cmd = _python_cli_cmd()
            ver = _probe_version(cmd)
            if ver:
                return cmd, "python_cli_module", ver
    except Exception:
        pass

    # 3. vol / vol.exe next to sys.executable
    exe_dir = Path(sys.executable).resolve().parent
    for candidate_name in ("vol.exe", "vol", "vol3.exe", "vol3"):
        candidate = exe_dir / candidate_name
        if candidate.exists() and candidate.is_file():
            cmd = [str(candidate)]
            ver = _probe_version(cmd)
            if ver:
                return cmd, f"venv_cli ({candidate_name})", ver

    # 4. vol / vol.exe on PATH
    for binary in ("vol", "vol.exe", "vol3", "vol3.exe"):
        found = shutil.which(binary)
        if found:
            cmd = [found]
            ver = _probe_version(cmd)
            if ver:
                return cmd, f"cli ({binary})", ver

    return None, None, None


def _probe_version(cmd: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            cmd + ["-h"],
            capture_output=True,
            text=True,
            timeout=18,
            shell=False,
            env=_vol_env(),
        )
        if proc.returncode != 0 and not (proc.stdout or proc.stderr):
            return None
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return out[0][:120] if out else None
    except OSError:
        return None
    except Exception:
        return None


def get_volatility_status() -> dict[str, Any]:
    """Report real Volatility 3 availability and supported plugins for UI & API."""
    cmd, mode, version = _resolve_vol_command()
    if not cmd:
        return {
            "available": False,
            "mode": None,
            "version": None,
            "command_preview": None,
            "supported_plugins": list(ALL_WINDOWS_PLUGINS),
            "symbol_dirs": Config.VOLATILITY_SYMBOL_DIRS,
            "timeout_seconds": Config.VOLATILITY_TIMEOUT_SECONDS,
            "message": (
                "Volatility 3 is not installed or could not be executed in this environment. "
                "Install it with `pip install volatility3` (see docs/WINDOWS_SETUP.md). "
                "Demo Mode JSON fixtures still work for testing."
            ),
        }
    return {
        "available": True,
        "mode": mode,
        "version": version or "detected",
        "command_preview": " ".join(cmd[:3]) + (" ..." if len(cmd) > 3 else ""),
        "supported_plugins": list(ALL_WINDOWS_PLUGINS),
        "symbol_dirs": Config.VOLATILITY_SYMBOL_DIRS,
        "timeout_seconds": Config.VOLATILITY_TIMEOUT_SECONDS,
        "message": f"Volatility 3 detected via {mode} ({version or 'unknown version'}).",
    }


def _classify_vol_error(stderr: str, stdout: str, plugin: str) -> str:
    combined = f"{stderr}\n{stdout}".strip()
    low = combined.lower()

    if "unable to validate the plugin requirements" in low or ("symbol" in low and "unsatisfied" in low):
        return (
            f"{plugin}: Required OS kernel symbols (ISF table) or translation layer could not be matched for this memory image. "
            "Ensure the file is a genuine, supported Windows RAM dump and that Volatility symbol files are accessible."
        )
    if "no suitable" in low or "cannot determine" in low or ("invalid" in low and "layer" in low):
        return (
            f"{plugin}: Could not recognize a supported Windows kernel layer in this file. "
            "Verify it is a complete, compatible binary RAM dump."
        )
    if "not supported" in low or "unavailable" in low:
        return f"{plugin}: This plugin is not supported for the detected memory profile."
    if "winerror 4551" in low or "application control policy" in low:
        return f"{plugin}: Blocked by Windows Application Control policy. Ensure Volatility 3 runs via python.exe."
    if "permission denied" in low:
        return f"{plugin}: Permission denied while accessing the evidence file or symbol cache."
    if "memoryerror" in low or "out of memory" in low:
        return f"{plugin}: Insufficient system RAM to process this memory dump."

    snippet = [line.strip() for line in combined.splitlines() if line.strip() and not line.strip().startswith("Progress:")]
    tail = " | ".join(snippet[-4:])
    if len(tail) > 360:
        tail = tail[:360] + "..."
    return f"{plugin} failed: {tail or 'Unknown Volatility 3 error (no diagnostic output).'}"


def _extract_json_payload(stdout: str) -> list[dict[str, Any]]:
    text = (stdout or "").strip()
    if not text:
        return []
    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end == -1 or end < start:
        return []
    raw = json.loads(text[start : end + 1])
    return raw if isinstance(raw, list) else []


def _flatten_tree_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    for node in nodes:
        copy = {k: v for k, v in node.items() if k != "__children"}
        flat.append(copy)
        children = node.get("__children")
        if isinstance(children, list) and children:
            flat.extend(_flatten_tree_nodes(children))
    return flat


def _clean_val(val: Any) -> Any:
    if val in (None, "N/A", "Disabled", ""):
        return None
    return val


def _to_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if not s or s.upper() == "N/A":
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _to_hex(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, int):
        return hex(val)
    c = _clean_val(val)
    return str(c) if c is not None else None


def _run_plugin(base_cmd: list[str], dump_path: Path, plugin: str, optional: bool = False) -> dict[str, Any]:
    args = list(base_cmd)
    args.append("-q")
    if Config.VOLATILITY_SYMBOL_DIRS:
        args.extend(["-s", os.pathsep.join(Config.VOLATILITY_SYMBOL_DIRS)])
    args.extend(["-f", str(dump_path), "-r", "json", plugin])

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=Config.VOLATILITY_TIMEOUT_SECONDS,
            shell=False,
            env=_vol_env(),
        )
    except subprocess.TimeoutExpired:
        duration = int((time.monotonic() - t0) * 1000)
        return {
            "plugin_name": plugin,
            "status": "error",
            "rows": [],
            "row_count": 0,
            "duration_ms": duration,
            "error_message": f"{plugin} timed out after {Config.VOLATILITY_TIMEOUT_SECONDS}s.",
        }
    except OSError as exc:
        # Automatic fallback to Python CLI invocation if an .exe launcher was blocked (WinError 4551)
        if base_cmd != _python_cli_cmd() and importlib.util.find_spec("volatility3") is not None:
            return _run_plugin(_python_cli_cmd(), dump_path, plugin, optional=optional)
        duration = int((time.monotonic() - t0) * 1000)
        return {
            "plugin_name": plugin,
            "status": "error",
            "rows": [],
            "row_count": 0,
            "duration_ms": duration,
            "error_message": f"{plugin} could not start Volatility 3: {exc}",
        }

    duration = int((time.monotonic() - t0) * 1000)
    if proc.returncode != 0:
        return {
            "plugin_name": plugin,
            "status": "unavailable" if optional else "error",
            "rows": [],
            "row_count": 0,
            "duration_ms": duration,
            "error_message": _classify_vol_error(proc.stderr or "", proc.stdout or "", plugin),
        }

    try:
        parsed = _extract_json_payload(proc.stdout)
    except json.JSONDecodeError as exc:
        return {
            "plugin_name": plugin,
            "status": "error",
            "rows": [],
            "row_count": 0,
            "duration_ms": duration,
            "error_message": f"{plugin} returned unreadable JSON output: {exc}",
        }

    return {
        "plugin_name": plugin,
        "status": "success",
        "rows": parsed,
        "row_count": len(parsed),
        "duration_ms": duration,
        "error_message": None,
    }


def _normalize_process_row(row: dict[str, Any], source_plugin: str) -> dict[str, Any]:
    return {
        "pid": _to_int(row.get("PID")) or 0,
        "ppid": _to_int(row.get("PPID")) or 0,
        "name": str(row.get("ImageFileName") or row.get("Name") or "unknown").strip(),
        "offset_v": _to_hex(row.get("Offset(V)") or row.get("Offset")),
        "threads": _to_int(row.get("Threads")),
        "handles": _to_int(row.get("Handles")),
        "session_id": _clean_val(row.get("SessionId")),
        "wow64": bool(row.get("Wow64")) if row.get("Wow64") is not None else None,
        "create_time": str(row["CreateTime"]) if _clean_val(row.get("CreateTime")) else None,
        "exit_time": str(row["ExitTime"]) if _clean_val(row.get("ExitTime")) else None,
        "audit_path": str(row["Audit"]) if _clean_val(row.get("Audit")) else None,
        "image_path": str(row["Path"]) if _clean_val(row.get("Path")) else None,
        "command_line": str(row["Cmd"]) if _clean_val(row.get("Cmd")) else None,
        "source_plugin": source_plugin,
    }


def _normalize_network_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "proto": str(row.get("Proto") or "").strip() or None,
        "local_addr": str(row.get("LocalAddr") or "").strip() or None,
        "local_port": _to_int(row.get("LocalPort")),
        "foreign_addr": str(row.get("ForeignAddr") or "").strip() or None,
        "foreign_port": _to_int(row.get("ForeignPort")),
        "state": str(row.get("State") or "").strip() or None,
        "pid": _to_int(row.get("PID")),
        "owner": str(row.get("Owner") or "").strip() or None,
        "created": str(row["Created"]) if _clean_val(row.get("Created")) else None,
        "offset_v": _to_hex(row.get("Offset") or row.get("Offset(V)")),
    }


def _normalize_dll_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "pid": _to_int(row.get("PID")) or 0,
        "process_name": str(row.get("Process") or "").strip() or None,
        "base_addr": _to_hex(row.get("Base")),
        "size_bytes": _to_int(row.get("Size")),
        "dll_name": str(row.get("Name") or "").strip() or None,
        "dll_path": str(row.get("Path") or "").strip() or None,
        "load_time": str(row["LoadTime"]) if _clean_val(row.get("LoadTime")) else None,
    }


def _normalize_malfind_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "pid": _to_int(row.get("PID")) or 0,
        "process_name": str(row.get("Process") or "").strip() or None,
        "start_vpn": _to_hex(row.get("Start VPN")),
        "end_vpn": _to_hex(row.get("End VPN")),
        "tag": str(row.get("Tag") or "").strip() or None,
        "protection": str(row.get("Protection") or "").strip() or None,
        "commit_charge": _to_int(row.get("CommitCharge")),
        "private_memory": _to_int(row.get("PrivateMemory")),
        "hexdump": str(row.get("Hexdump") or "")[:600] or None,
        "disasm": str(row.get("Disasm") or "")[:600] or None,
    }


def _parse_windows_info(rows: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    kv = {str(r.get("Variable", "")).strip(): str(r.get("Value", "")).strip() for r in rows}
    if not kv:
        return None, None
    major = kv.get("NtMajorVersion")
    minor = kv.get("NtMinorVersion")
    build = kv.get("Major/Minor") or kv.get("NtBuildLab") or kv.get("SystemRoot")
    is_64 = kv.get("Is64Bit")
    arch = "x64" if is_64 and is_64.lower() in {"true", "1"} else "x86" if is_64 else ""
    parts = []
    if major:
        os_ver = f"Windows {major}.{minor or '0'}"
        if major == "10":
            os_ver = "Windows 10/11 (NT 10.0)"
        elif major == "6" and minor == "1":
            os_ver = "Windows 7 (NT 6.1)"
        elif major == "6" and minor == "3":
            os_ver = "Windows 8.1 (NT 6.3)"
        parts.append(os_ver)
    if arch:
        parts.append(arch)
    os_profile = " ".join(parts) if parts else "Windows (auto-detected via Volatility 3)"
    detail_items = []
    for k in ("NtBuildLab", "Kernel Base", "SystemTime", "IsPAE"):
        if kv.get(k):
            detail_items.append(f"{k}: {kv[k]}")
    if build and not kv.get("NtBuildLab"):
        detail_items.append(f"Build: {build}")
    return os_profile, (" | ".join(detail_items) if detail_items else None)


def _record_meta(res: dict[str, Any]) -> dict[str, Any]:
    return {k: res[k] for k in ("plugin_name", "status", "row_count", "duration_ms", "error_message")}


def analyze_memory_dump(dump_path: Path) -> dict[str, Any]:
    """Run Volatility 3 Windows triage plugins against a genuine memory dump.

    Returns structured artifacts + honest plugin diagnostics with ZERO fabricated rows.
    """
    base_cmd, mode, version = _resolve_vol_command()
    limitations: list[str] = [
        "Automated extraction uses Volatility 3 plugins: info, pslist, pstree, netscan, cmdline, dlllist, and malfind when supported by the memory image.",
        "Heuristic rules highlight suspicious indicators for human review — they cannot prove malicious intent or attribute an attacker.",
    ]

    empty_return = lambda err, runs=None: {
        "success": False,
        "os_profile": None,
        "kernel_info": None,
        "volatility_mode": mode,
        "volatility_version": version,
        "processes": [],
        "network_connections": [],
        "dll_entries": [],
        "malfind_hits": [],
        "plugin_runs": runs or [],
        "error_message": err,
        "limitations": [err] + limitations,
    }

    if not base_cmd:
        runs = [
            {
                "plugin_name": p,
                "status": "unavailable",
                "row_count": 0,
                "duration_ms": 0,
                "error_message": "Volatility 3 is not installed or blocked.",
            }
            for p in ALL_WINDOWS_PLUGINS
        ]
        return empty_return(
            "Volatility 3 is not installed or not runnable in this Python environment. "
            "No forensic data was fabricated. Install Volatility 3 (`pip install volatility3`) and re-run.",
            runs,
        )

    if not dump_path.exists() or not dump_path.is_file():
        return empty_return("Evidence file was not found in quarantined storage.")

    plugin_runs: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    network_connections: list[dict[str, Any]] = []
    dll_entries: list[dict[str, Any]] = []
    malfind_hits: list[dict[str, Any]] = []
    os_profile: str | None = None
    kernel_info: str | None = None

    # 1. Core process extraction (pslist) — fast-fail cleanly if dump has no valid kernel/symbols
    res_pslist = _run_plugin(base_cmd, dump_path, PLUGIN_PSLIST, optional=False)
    plugin_runs.append(_record_meta(res_pslist))
    if res_pslist["status"] == "success":
        for row in _flatten_tree_nodes(res_pslist["rows"]):
            processes.append(_normalize_process_row(row, "pslist"))

    # If pslist failed completely, try info once to confirm if OS/symbols are totally unrecognizable
    if not processes:
        res_info = _run_plugin(base_cmd, dump_path, PLUGIN_INFO, optional=True)
        plugin_runs.insert(0, _record_meta(res_info))
        if res_info["status"] == "success":
            os_profile, kernel_info = _parse_windows_info(res_info["rows"])
        else:
            # Avoid wasting minutes running 5 more plugins on an invalid/unsupported file
            for skipped in (PLUGIN_PSTREE, PLUGIN_NETSCAN, PLUGIN_CMDLINE, PLUGIN_DLLLIST, PLUGIN_MALFIND):
                plugin_runs.append(
                    {
                        "plugin_name": skipped,
                        "status": "unavailable",
                        "row_count": 0,
                        "duration_ms": 0,
                        "error_message": "Skipped because core kernel layer/symbols could not be validated by pslist.",
                    }
                )
            return empty_return(res_pslist["error_message"] or res_info["error_message"] or "Volatility 3 could not validate this memory image.", plugin_runs)

    # 2. OS & Memory Profile Info
    res_info = _run_plugin(base_cmd, dump_path, PLUGIN_INFO, optional=True)
    plugin_runs.insert(0, _record_meta(res_info))
    if res_info["status"] == "success":
        os_profile, kernel_info = _parse_windows_info(res_info["rows"])
    else:
        os_profile = "Windows (auto-detected via Volatility 3)"

    # 3. Process tree (pstree)
    res_pstree = _run_plugin(base_cmd, dump_path, PLUGIN_PSTREE, optional=True)
    flat_pstree = _flatten_tree_nodes(res_pstree["rows"]) if res_pstree["status"] == "success" else []
    meta_pstree = _record_meta(res_pstree)
    meta_pstree["row_count"] = len(flat_pstree)
    plugin_runs.append(meta_pstree)
    if flat_pstree:
        audit_by_pid = {
            _to_int(r.get("PID")): str(r["Audit"])
            for r in flat_pstree
            if _to_int(r.get("PID")) is not None and _clean_val(r.get("Audit"))
        }
        for p in processes:
            if not p.get("audit_path") and p["pid"] in audit_by_pid:
                p["audit_path"] = audit_by_pid[p["pid"]]

    proc_by_pid = {p["pid"]: p for p in processes}

    # 4. Network connections (netscan)
    res_net = _run_plugin(base_cmd, dump_path, PLUGIN_NETSCAN, optional=True)
    plugin_runs.append(_record_meta(res_net))
    if res_net["status"] == "success":
        for row in _flatten_tree_nodes(res_net["rows"]):
            network_connections.append(_normalize_network_row(row))
    else:
        limitations.append(f"Network analysis (netscan) unavailable: {res_net['error_message']}")

    # 5. Command-line artifacts (cmdline)
    res_cmd = _run_plugin(base_cmd, dump_path, PLUGIN_CMDLINE, optional=True)
    plugin_runs.append(_record_meta(res_cmd))
    if res_cmd["status"] == "success":
        for row in _flatten_tree_nodes(res_cmd["rows"]):
            pid = _to_int(row.get("PID"))
            args_str = str(row.get("Args") or "").strip()
            if pid is not None and pid in proc_by_pid and args_str and args_str != "Required memory at":
                proc_by_pid[pid]["command_line"] = args_str[:1200]
    else:
        limitations.append(f"Command-line extraction (cmdline) unavailable: {res_cmd['error_message']}")

    # 6. Loaded DLLs & Executable paths (dlllist)
    res_dll = _run_plugin(base_cmd, dump_path, PLUGIN_DLLLIST, optional=True)
    plugin_runs.append(_record_meta(res_dll))
    if res_dll["status"] == "success":
        all_dlls = [_normalize_dll_row(r) for r in _flatten_tree_nodes(res_dll["rows"])]
        # Enrich process image_path from first matching .exe module entry
        for d in all_dlls:
            pid = d["pid"]
            path_l = (d.get("dll_path") or "").lower()
            if pid in proc_by_pid and not proc_by_pid[pid].get("image_path"):
                if path_l.endswith(".exe") or (d.get("dll_name") or "").lower() == proc_by_pid[pid]["name"].lower():
                    proc_by_pid[pid]["image_path"] = d.get("dll_path")
        # Prioritize non-system32 DLLs so suspicious paths aren't truncated
        all_dlls.sort(key=lambda x: (1 if "\\windows\\system32\\" in (x.get("dll_path") or "").lower() else 0, x["pid"]))
        dll_entries = all_dlls[:MAX_DLL_ROWS_STORED]
        if len(all_dlls) > MAX_DLL_ROWS_STORED:
            limitations.append(
                f"dlllist extracted {len(all_dlls)} entries; top {MAX_DLL_ROWS_STORED} (prioritizing non-System32 paths) were stored for UI responsiveness."
            )
    else:
        limitations.append(f"DLL analysis (dlllist) unavailable: {res_dll['error_message']}")

    # 7. Injected memory regions (malfind)
    res_mal = _run_plugin(base_cmd, dump_path, PLUGIN_MALFIND, optional=True)
    plugin_runs.append(_record_meta(res_mal))
    if res_mal["status"] == "success":
        all_mal = [_normalize_malfind_row(r) for r in _flatten_tree_nodes(res_mal["rows"])]
        malfind_hits = all_mal[:MAX_MALFIND_ROWS_STORED]
        if len(all_mal) > MAX_MALFIND_ROWS_STORED:
            limitations.append(f"malfind returned {len(all_mal)} regions; first {MAX_MALFIND_ROWS_STORED} stored.")
    else:
        limitations.append(f"Injected memory detection (malfind) unavailable: {res_mal['error_message']}")

    return {
        "success": True,
        "os_profile": os_profile,
        "kernel_info": kernel_info,
        "volatility_mode": mode,
        "volatility_version": version,
        "processes": processes,
        "network_connections": network_connections,
        "dll_entries": dll_entries,
        "malfind_hits": malfind_hits,
        "plugin_runs": plugin_runs,
        "error_message": None,
        "limitations": limitations,
    }


def build_process_tree(processes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build a nested parent-child tree from flat process records."""
    nodes: dict[int, dict[str, Any]] = {}
    for p in processes:
        pid = int(p.get("pid", 0))
        nodes[pid] = {
            "pid": pid,
            "ppid": int(p.get("ppid", 0)),
            "name": p.get("name", "unknown"),
            "threads": p.get("threads"),
            "handles": p.get("handles"),
            "create_time": p.get("create_time"),
            "exit_time": p.get("exit_time"),
            "offset_v": p.get("offset_v"),
            "image_path": p.get("image_path"),
            "command_line": p.get("command_line"),
            "children": [],
        }

    roots: list[dict[str, Any]] = []
    for pid, node in nodes.items():
        ppid = node["ppid"]
        if ppid != pid and ppid in nodes:
            nodes[ppid]["children"].append(node)
        else:
            roots.append(node)

    def sort_tree(items: list[dict[str, Any]]) -> None:
        items.sort(key=lambda x: x["pid"])
        for it in items:
            sort_tree(it["children"])

    sort_tree(roots)
    return roots

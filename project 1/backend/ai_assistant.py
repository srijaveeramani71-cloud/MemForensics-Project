"""Modular AI Forensic Assistant with honest, transparent rule-based fallback.

Covers BOTH investigation modules:
- Malware Investigation (processes, paths, DLLs, malfind injection, network)
- Hacker Activity Investigation (process trees, cmdline, PowerShell, recon, timeline, C2)

Never fabricates evidence, never claims zero findings on a failed scan means "safe",
and never claims to identify an attacker without corroborated evidence.
"""

from __future__ import annotations

from typing import Any

import requests

from backend.config import Config

NO_ATTRIBUTION_DISCLAIMER = (
    "Forensic Caution: Indicators highlight suspicious behavior for human review, NOT confirmed "
    "attacker attribution or final proof of compromise."
)


def _summarize_context(
    investigation: dict[str, Any],
    processes: list[dict[str, Any]],
    network_connections: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    dll_entries: list[dict[str, Any]] | None = None,
    malfind_hits: list[dict[str, Any]] | None = None,
    timeline_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    dll_entries = dll_entries or []
    malfind_hits = malfind_hits or []
    timeline_events = timeline_events or []
    malware = [f for f in findings if f.get("module") in ("malware", "both")]
    hacker = [f for f in findings if f.get("module") in ("hacker_activity", "both")]
    return {
        "inv_id": investigation["id"],
        "filename": investigation["original_filename"],
        "is_demo": bool(investigation.get("is_demo")),
        "status": investigation["status"],
        "sha256": investigation["sha256_hash"],
        "os_profile": investigation.get("os_profile") or "Unknown / Not detected",
        "kernel_info": investigation.get("kernel_info") or "",
        "analysis_error": investigation.get("analysis_error"),
        "process_count": len(processes),
        "network_count": len(network_connections),
        "dll_count": len(dll_entries),
        "malfind_count": len(malfind_hits),
        "timeline_count": len(timeline_events),
        "high": [f for f in findings if f["severity"] == "High"],
        "medium": [f for f in findings if f["severity"] == "Medium"],
        "low": [f for f in findings if f["severity"] == "Low"],
        "malware": malware,
        "hacker": hacker,
        "findings": findings,
        "dll_entries": dll_entries,
        "malfind_hits": malfind_hits,
        "timeline_events": timeline_events,
    }


def _build_rule_based_summary(ctx: dict[str, Any]) -> dict[str, Any]:
    confirmed: list[str] = [
        f"Investigation ID: {ctx['inv_id']} | File: {ctx['filename']}"
        + (" [DEMO DATA — SYNTHETIC FIXTURE, NOT REAL EVIDENCE]" if ctx["is_demo"] else ""),
        f"SHA-256 baseline hash: {ctx['sha256']}",
        f"Analysis status: {ctx['status'].upper()} | OS Profile: {ctx['os_profile']}",
        (
            f"Extracted artifacts: {ctx['process_count']} process(es), "
            f"{ctx['network_count']} network socket(s), {ctx['dll_count']} DLL row(s), "
            f"{ctx['malfind_count']} malfind hit(s), {ctx['timeline_count']} timeline event(s)."
        ),
    ]
    if ctx["analysis_error"]:
        confirmed.append(f"Recorded Volatility 3 error: {ctx['analysis_error']}")

    suspicious_lines: list[str] = []
    if ctx["status"] == "error":
        suspicious_lines.append(
            "INCONCLUSIVE SCAN: Memory extraction failed. Zero alerts does NOT mean the system is safe or malware-free! "
            "Fix the Volatility 3 / image error before trusting any conclusion."
        )
    elif ctx["findings"]:
        for f in ctx["findings"][:14]:
            mod_tag = "MALWARE & HACKER" if f.get("module") == "both" else str(f.get("module", "malware")).upper()
            suspicious_lines.append(
                f"[{f['severity']} | {f['risk_score']}/100 | {mod_tag} | {f['rule_id']}] {f['title']} — {f['reason']}"
            )
    else:
        suspicious_lines.append(
            "No heuristic rules triggered on the extracted evidence. Zero alerts still does NOT guarantee zero malware—advanced threats may evade rule-based triage."
        )

    recommendations: list[str] = []
    if ctx["status"] == "error":
        recommendations.append(
            "Confirm the uploaded file is a genuine binary RAM dump (.raw, .mem, .dmp) and NOT a renamed JSON/text fixture."
        )
        recommendations.append(
            "Verify Volatility 3 symbol tables are accessible (or inspect Demo Mode JSON fixtures to test platform workflows)."
        )
    if ctx["malware"]:
        recommendations.append(
            "Malware Module: Inspect executable paths, suspicious DLLs, and malfind RWX regions for flagged PIDs."
        )
    if ctx["hacker"]:
        recommendations.append(
            "Hacker Activity Module: Review command-line arguments (especially PowerShell flags), parent-child chains, and the chronological Evidence Timeline."
        )
    if ctx["high"]:
        recommendations.append(
            "Prioritize High-risk findings first, isolate the host if unauthorized C2/injection is confirmed, and preserve logs (4688/4104/firewall)."
        )
    recommendations.append("Keep original evidence unchanged and re-verify its SHA-256 hash before sharing reports.")

    sections = [
        "### Plain-English Overview",
        (
            f"**{ctx['filename']}** (`{ctx['inv_id']}`) — Status: **{ctx['status'].upper()}**. "
            + (
                "⚠️ **Analysis failed / inconclusive — do NOT treat 0 findings as proof of safety.**"
                if ctx["status"] == "error"
                else (
                    f"Detection flagged **{len(ctx['high'])} High**, **{len(ctx['medium'])} Medium**, "
                    f"and **{len(ctx['low'])} Low** indicator(s): **{len(ctx['malware'])}** in Malware Investigation "
                    f"and **{len(ctx['hacker'])}** in Hacker Activity Investigation."
                )
            )
        ),
        "\n### Confirmed Evidence (Directly Extracted Facts)",
        "\n".join(f"- {line}" for line in confirmed),
        "\n### Suspicious Indicators (Require Human Verification)",
        "\n".join(f"- {line}" for line in suspicious_lines),
        "\n### Recommended Next Steps",
        "\n".join(f"- {line}" for line in recommendations),
    ]

    return {
        "answer": "\n".join(sections),
        "engine_used": "rule_based",
        "engine_label": "Rule-Based Explanation Engine (No External AI Used)",
        "model_name": "deterministic-rules-v2",
        "is_external_ai": False,
        "disclaimer": NO_ATTRIBUTION_DISCLAIMER,
    }


def _answer_question_rule_based(
    question: str,
    ctx: dict[str, Any],
    processes: list[dict[str, Any]],
    network_connections: list[dict[str, Any]],
) -> str:
    q = (question or "").strip().lower()
    if not q:
        return _build_rule_based_summary(ctx)["answer"]

    if any(k in q for k in ("who", "attacker", "apt", "hacker name", "country", "blame", "attribution")):
        return (
            "### Attribution Check\n"
            "This system **cannot identify who is responsible** (individual, group, or nation-state). "
            "Memory dumps show local artifacts (processes, command lines, sockets), not attacker identity.\n\n"
            "Correlate external IPs, hashes, and timestamps with firewall, EDR, and authorized threat-intel logs instead."
        )

    if any(k in q for k in ("malware", "dll", "malfind", "inject", "rwx", "masquerad", "path")):
        lines = [
            f"### Malware Investigation Explanation ({len(ctx['malware'])} finding(s))",
            f"- Suspicious DLL entries extracted: **{ctx['dll_count']}** | Malfind injected-memory regions: **{ctx['malfind_count']}**",
        ]
        if ctx["status"] == "error":
            lines.append("- ⚠️ **Analysis failed:** No malware scan conclusion is possible. Zero findings ≠ safe.")
        elif ctx["malware"]:
            for f in ctx["malware"][:10]:
                lines.append(f"- [{f['severity']} | {f['rule_id']}] **{f['title']}** — {f['reason']}")
        else:
            lines.append("- No malware-specific rules triggered on the extracted artifacts.")
        return "\n".join(lines)

    if any(k in q for k in ("hacker", "powershell", "cmdline", "command", "timeline", "recon", "unauthorized")):
        lines = [
            f"### Hacker Activity Explanation ({len(ctx['hacker'])} finding(s))",
            f"- Timeline events reconstructed: **{ctx['timeline_count']}**",
        ]
        if ctx["status"] == "error":
            lines.append("- ⚠️ **Analysis failed:** Cannot evaluate unauthorized activity because extraction failed.")
        elif ctx["hacker"]:
            for f in ctx["hacker"][:10]:
                lines.append(f"- [{f['severity']} | {f['rule_id']}] **{f['title']}** — {f['reason']}")
        else:
            lines.append("- No hacker-activity rules triggered on the extracted command lines, trees, or sockets.")
        return "\n".join(lines)

    if any(k in q for k in ("network", "ip", "port", "connection", "socket", "c2", "outbound")):
        net_findings = [f for f in ctx["findings"] if f["category"] == "network"]
        if not network_connections:
            return (
                "### Network Evidence Summary\n"
                "No network sockets were extracted (either `netscan` was unavailable or empty). "
                "Therefore, network activity can neither be confirmed nor ruled out."
            )
        lines = [f"### Network Evidence Summary ({len(network_connections)} socket(s))"]
        for c in network_connections[:8]:
            lines.append(
                f"- {c.get('proto') or '?'} {c.get('local_addr')}:{c.get('local_port')} → "
                f"{c.get('foreign_addr')}:{c.get('foreign_port')} [{c.get('state') or 'N/A'}] "
                f"(PID {c.get('pid')} / {c.get('owner') or 'unknown'})"
            )
        if net_findings:
            lines.append("\n**Flagged Network Indicators:**")
            for f in net_findings:
                lines.append(f"- [{f['severity']} | {f['rule_id']}] {f['title']} — {f['reason']}")
        return "\n".join(lines)

    if any(k in q for k in ("safe", "clean", "error", "fail", "inconclusive")):
        if ctx["status"] == "error":
            return (
                "### Why Zero Findings Does NOT Mean Safe\n"
                f"This investigation ended with status **`ERROR`** (`{ctx['analysis_error']}`). "
                "Because Volatility 3 could not read the memory structures, no processes or indicators could be checked. "
                "**Always treat a failed scan as INCONCLUSIVE**, never as proof that a machine is clean."
            )
        return _build_rule_based_summary(ctx)["answer"]

    if any(k in q for k in ("hash", "sha", "integrity", "tamper")):
        return (
            "### File Integrity Explanation\n"
            f"- **SHA-256 Hash:** `{ctx['sha256']}`\n"
            "- Even a 1-byte change completely alters the SHA-256 fingerprint.\n"
            "- Uploaded evidence is quarantined read-only and never executed."
        )

    if any(k in q for k in ("confirmed", "difference", "indicator", "false positive")):
        return (
            "### Confirmed Evidence vs. Suspicious Indicators\n"
            "- **Confirmed Evidence:** Directly extracted facts (SHA-256 hash, PID/PPID, file paths, command lines, sockets, DLL paths).\n"
            "- **Suspicious Indicators:** Automated rule matches suggesting risk—requiring human analyst review before declaring compromise."
        )

    mentioned = [p for p in processes if p["name"].lower() in q or str(p["pid"]) in q.split()]
    if mentioned:
        lines = ["### Matched Process Details (Rule-Based Lookup)"]
        for p in mentioned[:5]:
            related = [f for f in ctx["findings"] if f.get("pid") == p["pid"]]
            lines.append(
                f"- **PID {p['pid']} — `{p['name']}`** (PPID: {p['ppid']}, Path: `{p.get('image_path') or 'N/A'}`)"
            )
            if p.get("command_line"):
                lines.append(f"  - CmdLine: `{p['command_line'][:240]}`")
            if related:
                for f in related:
                    lines.append(f"  - ⚠️ [{f['severity']} | {f['rule_id']}] {f['title']} — {f['reason']}")
            else:
                lines.append("  - No rules flagged this specific PID.")
        return "\n".join(lines)

    return _build_rule_based_summary(ctx)["answer"]


def _build_llm_prompt(question: str, ctx: dict[str, Any]) -> str:
    finding_bullets = "\n".join(
        f"- [{f['severity']} | module={f.get('module')} | {f['rule_id']}] {f['title']} | {f['technical_evidence']}"
        for f in ctx["findings"][:25]
    ) or "None"
    return (
        "You are a careful, beginner-friendly digital forensics assistant.\n"
        "STRICT RULES:\n"
        "1. Only reference the facts below. Never invent PIDs, IPs, hashes, or malware families.\n"
        "2. Clearly separate Confirmed Evidence from Suspicious Indicators.\n"
        "3. Never claim to identify an attacker.\n"
        "4. If status=error, explicitly state the scan is INCONCLUSIVE and zero findings does NOT mean safe.\n\n"
        f"ID: {ctx['inv_id']} | File: {ctx['filename']} (demo={ctx['is_demo']}) | Status: {ctx['status']}\n"
        f"OS: {ctx['os_profile']} | SHA-256: {ctx['sha256']}\n"
        f"Counts: processes={ctx['process_count']}, net={ctx['network_count']}, dlls={ctx['dll_count']}, malfind={ctx['malfind_count']}, timeline={ctx['timeline_count']}\n"
        f"Error: {ctx['analysis_error'] or 'None'}\n"
        f"Findings:\n{finding_bullets}\n\n"
        f"Question: {question}"
    )


def _call_openai(prompt: str) -> tuple[str | None, str | None]:
    url = f"{Config.OPENAI_BASE_URL}/chat/completions"
    headers = {"Authorization": f"Bearer {Config.OPENAI_API_KEY}", "Content-Type": "application/json"}
    payload = {
        "model": Config.OPENAI_MODEL,
        "messages": [
            {"role": "system", "content": "You are an honest, cautious DFIR assistant. Never fabricate evidence."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
        "max_tokens": 900,
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=Config.AI_TIMEOUT_SECONDS)
        if resp.status_code != 200:
            return None, f"OpenAI API returned HTTP {resp.status_code}."
        return resp.json()["choices"][0]["message"]["content"].strip(), None
    except Exception as exc:
        return None, f"OpenAI API failed: {type(exc).__name__}"


def _call_gemini(prompt: str) -> tuple[str | None, str | None]:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{Config.GEMINI_MODEL}:generateContent"
    headers = {"Content-Type": "application/json", "x-goog-api-key": Config.GEMINI_API_KEY}
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900},
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=Config.AI_TIMEOUT_SECONDS)
        if resp.status_code != 200:
            return None, f"Gemini API returned HTTP {resp.status_code}."
        return resp.json()["candidates"][0]["content"]["parts"][0]["text"].strip(), None
    except Exception as exc:
        return None, f"Gemini API failed: {type(exc).__name__}"


def generate_assistant_response(
    *,
    investigation: dict[str, Any],
    processes: list[dict[str, Any]],
    network_connections: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    dll_entries: list[dict[str, Any]] | None = None,
    malfind_hits: list[dict[str, Any]] | None = None,
    timeline_events: list[dict[str, Any]] | None = None,
    question: str = "",
) -> dict[str, Any]:
    ctx = _summarize_context(
        investigation, processes, network_connections, findings, dll_entries, malfind_hits, timeline_events
    )
    status = Config.public_ai_status()
    effective_question = question.strip() or "Provide a complete beginner-friendly forensic summary covering both Malware and Hacker Activity modules."

    if status["configured"]:
        prompt = _build_llm_prompt(effective_question, ctx)
        llm_text, err = _call_openai(prompt) if status["provider"] == "openai" else _call_gemini(prompt)
        if llm_text:
            return {
                "question": effective_question,
                "answer": llm_text,
                "engine_used": status["provider"],
                "engine_label": status["engine_label"],
                "model_name": status["model"],
                "is_external_ai": True,
                "disclaimer": NO_ATTRIBUTION_DISCLAIMER,
                "fallback_reason": None,
            }
        fallback_answer = (
            _build_rule_based_summary(ctx)["answer"]
            if not question.strip()
            else _answer_question_rule_based(effective_question, ctx, processes, network_connections)
        )
        return {
            "question": effective_question,
            "answer": fallback_answer,
            "engine_used": "rule_based_fallback",
            "engine_label": "Rule-Based Fallback (External AI Unavailable)",
            "model_name": "deterministic-rules-v2",
            "is_external_ai": False,
            "disclaimer": f"{NO_ATTRIBUTION_DISCLAIMER} External AI call failed ({err}); switched honestly to rule-based engine.",
            "fallback_reason": err,
        }

    base = _build_rule_based_summary(ctx)
    answer = (
        base["answer"]
        if not question.strip()
        else _answer_question_rule_based(effective_question, ctx, processes, network_connections)
    )
    return {
        "question": effective_question,
        "answer": answer,
        "engine_used": "rule_based",
        "engine_label": "Rule-Based Explanation Engine (External AI Not Configured)",
        "model_name": "deterministic-rules-v2",
        "is_external_ai": False,
        "disclaimer": NO_ATTRIBUTION_DISCLAIMER,
        "fallback_reason": None,
    }

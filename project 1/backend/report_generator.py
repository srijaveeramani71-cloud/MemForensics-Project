"""Upgraded PDF Forensic Report Generator (ReportLab).

Includes:
- Investigation ID, uploaded file details, SHA-256 hash, analysis status, OS profile
- Prominent DEMO DATA watermark when is_demo=True
- Prominent INCONCLUSIVE / ANALYSIS FAILED alert when status='error' (never claims 0 threats = safe!)
- Plugin execution log (info, pslist, pstree, netscan, cmdline, dlllist, malfind)
- Separate Malware Investigation Findings & Hacker Activity Investigation Findings
- Extracted evidence (processes with paths/cmdlines, DLLs, malfind, network, timeline)
- AI / Rule-Based explanation with honest engine attribution
- Recommendations & Analysis Limitations
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.security import compute_sha256, format_bytes

NAVY = colors.HexColor("#0B1120")
NAVY_LIGHT = colors.HexColor("#16213E")
ACCENT_PURPLE = colors.HexColor("#8B5CF6")
TEXT_DARK = colors.HexColor("#0F172A")
TEXT_MUTED = colors.HexColor("#475569")
BORDER = colors.HexColor("#CBD5E1")
ROW_ALT = colors.HexColor("#F1F5F9")
HIGH_RED = colors.HexColor("#DC2626")
HIGH_BG = colors.HexColor("#FEE2E2")
MED_AMBER = colors.HexColor("#D97706")
MED_BG = colors.HexColor("#FEF3C7")
LOW_BLUE = colors.HexColor("#2563EB")
LOW_BG = colors.HexColor("#DBEAFE")
DEMO_BG = colors.HexColor("#FEF3C7")
DEMO_BORDER = colors.HexColor("#F59E0B")


def _safe(val: Any) -> str:
    return escape(str(val if val is not None else "N/A"))


def _markdown_to_paragraphs(md_text: str, body_style: ParagraphStyle, sub_style: ParagraphStyle) -> list:
    elements = []
    for raw_line in (md_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            elements.append(Spacer(1, 3))
            continue
        if line.startswith("### "):
            elements.append(Paragraph(_safe(line[4:]), sub_style))
        elif line.startswith("- "):
            elements.append(Paragraph(f"&bull; {_safe(line[2:].replace('**', '').replace('`', ''))}", body_style))
        else:
            elements.append(Paragraph(_safe(line.replace("**", "").replace("`", "")), body_style))
    return elements


def _findings_table(items: list[dict[str, Any]], small_style: ParagraphStyle) -> Table:
    rows = [["Sev / Score", "Rule", "Finding, Evidence & Recommendation", "Status"]]
    for f in items:
        sev = f["severity"]
        sev_color = "#DC2626" if sev == "High" else "#D97706" if sev == "Medium" else "#2563EB"
        detail = (
            f"<b>{_safe(f['title'])}</b><br/>"
            f"{_safe(f['reason'])}<br/>"
            f"<font color='#475569'><i>Evidence:</i> {_safe(f['technical_evidence'])}</font><br/>"
            f"<font color='#1E40AF'><i>Action:</i> {_safe(f['recommendation'])}</font>"
        )
        status_cell = _safe(f.get("review_status", "Open"))
        if f.get("analyst_notes"):
            status_cell += f"<br/><font color='#475569'>Note: {_safe(f['analyst_notes'])}</font>"
        rows.append(
            [
                Paragraph(f"<font color='{sev_color}'><b>{_safe(sev)}</b></font><br/>{f['risk_score']}/100", small_style),
                Paragraph(_safe(f["rule_id"]), small_style),
                Paragraph(detail, small_style),
                Paragraph(status_cell, small_style),
            ]
        )
    tbl = Table(rows, colWidths=[0.85 * inch, 0.65 * inch, 4.45 * inch, 1.1 * inch], repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY_LIGHT),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def generate_forensic_pdf(
    *,
    reports_dir: Path,
    investigation: dict[str, Any],
    processes: list[dict[str, Any]],
    network_connections: list[dict[str, Any]],
    plugin_runs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    ai_summary: dict[str, Any],
    dll_entries: list[dict[str, Any]] | None = None,
    malfind_hits: list[dict[str, Any]] | None = None,
    timeline_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    dll_entries = dll_entries or []
    malfind_hits = malfind_hits or []
    timeline_events = timeline_events or []

    reports_dir.mkdir(parents=True, exist_ok=True)
    report_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"forensic_report_{investigation['id']}_{stamp}_{report_id}.pdf"
    pdf_path = reports_dir / filename
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"Forensic Report {investigation['id']}",
        author="AI-Powered Memory Forensics & Threat Detection System",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("DocTitle", parent=styles["Heading1"], fontSize=18, textColor=colors.white, leading=22)
    subtitle_style = ParagraphStyle("DocSubtitle", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#CBD5E1"))
    h2_style = ParagraphStyle("SectionH2", parent=styles["Heading2"], fontSize=12, textColor=NAVY, spaceBefore=11, spaceAfter=5)
    sub_style = ParagraphStyle("SubH3", parent=styles["Heading3"], fontSize=9.5, textColor=ACCENT_PURPLE, spaceBefore=5, spaceAfter=2)
    body_style = ParagraphStyle("BodyDark", parent=styles["Normal"], fontSize=8.7, leading=12.5, textColor=TEXT_DARK)
    small_style = ParagraphStyle("SmallDark", parent=styles["Normal"], fontSize=7.4, leading=10, textColor=TEXT_DARK)
    small_muted = ParagraphStyle("SmallMuted", parent=styles["Normal"], fontSize=7.8, leading=10.5, textColor=TEXT_MUTED)

    story: list[Any] = []

    # Header Banner
    banner = Table(
        [
            [
                Paragraph("AI-POWERED MEMORY FORENSICS<br/>&amp; THREAT DETECTION REPORT", title_style),
                Paragraph(
                    f"<b>Report ID:</b> {_safe(report_id)}<br/>"
                    f"<b>Investigation:</b> {_safe(investigation['id'])}<br/>"
                    f"<b>Generated:</b> {_safe(generated_at)}",
                    subtitle_style,
                ),
            ]
        ],
        colWidths=[4.55 * inch, 2.5 * inch],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 13),
                ("RIGHTPADDING", (0, 0), (-1, -1), 13),
                ("TOPPADDING", (0, 0), (-1, -1), 13),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 13),
                ("LINEBELOW", (0, 0), (-1, 0), 3, ACCENT_PURPLE),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 8))

    # Demo banner
    if investigation.get("is_demo"):
        t = Table(
            [[Paragraph("<b>DEMO DATA NOTICE:</b> Generated from a synthetic JSON fixture in Demo Mode. This does NOT represent a real forensic investigation or genuine memory dump.", ParagraphStyle("Demo", parent=body_style, textColor=colors.HexColor("#92400E")))]],
            colWidths=[7.05 * inch],
        )
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), DEMO_BG), ("BOX", (0, 0), (-1, -1), 1.2, DEMO_BORDER), ("PADDING", (0, 0), (-1, -1), 7)]))
        story.append(t)
        story.append(Spacer(1, 8))

    # Failed / Inconclusive banner — NEVER allow failed scans to look safe!
    is_failed = investigation.get("status") == "error"
    if is_failed:
        err_box = Table(
            [[Paragraph(
                f"<b>INCONCLUSIVE / ANALYSIS FAILED:</b> Volatility 3 could not complete analysis "
                f"({_safe(investigation.get('analysis_error') or 'Unknown error')}). "
                "<b>Zero findings does NOT indicate that the system is safe or malware-free.</b>",
                ParagraphStyle("Err", parent=body_style, textColor=HIGH_RED),
            )]],
            colWidths=[7.05 * inch],
        )
        err_box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), HIGH_BG), ("BOX", (0, 0), (-1, -1), 1.4, HIGH_RED), ("PADDING", (0, 0), (-1, -1), 8)]))
        story.append(err_box)
        story.append(Spacer(1, 8))

    # 1. File Details & Integrity
    story.append(Paragraph("1. Uploaded File Details &amp; Integrity", h2_style))
    meta_rows = [
        ["Investigation ID", _safe(investigation["id"]), "Evidence Source", "DEMO DATA (JSON Fixture)" if investigation.get("is_demo") else "Real Uploaded Dump"],
        ["File Name", _safe(investigation["original_filename"]), "File Size", _safe(format_bytes(int(investigation["file_size"])))],
        ["Analysis Status", _safe(str(investigation.get("status", "")).upper()), "Analyzed (UTC)", _safe(investigation.get("analyzed_at") or "Not yet")],
        ["OS / Profile", _safe(investigation.get("os_profile") or "Not detected"), "Volatility 3 Mode", _safe(investigation.get("volatility_mode") or "N/A")],
        ["Integrity Status", _safe(investigation.get("integrity_status")), "Artifacts", f"P:{len(processes)} N:{len(network_connections)} DLL:{len(dll_entries)} MF:{len(malfind_hits)}"],
        ["SHA-256 Hash", Paragraph(f"<font name='Courier' size='7.5'>{_safe(investigation['sha256_hash'])}</font>", small_style), "", ""],
    ]
    meta_tbl = Table(meta_rows, colWidths=[1.35 * inch, 2.2 * inch, 1.35 * inch, 2.15 * inch])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), ROW_ALT),
                ("BACKGROUND", (2, 0), (2, 4), ROW_ALT),
                ("SPAN", (1, 5), (3, 5)),
                ("GRID", (0, 0), (-1, -1), 0.45, BORDER),
                ("FONTSIZE", (0, 0), (-1, -1), 7.9),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, 4), "Helvetica-Bold"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 4.5),
            ]
        )
    )
    story.append(meta_tbl)

    malware_findings = [f for f in findings if f.get("module") in ("malware", "both")]
    hacker_findings = [f for f in findings if f.get("module") in ("hacker_activity", "both")]
    high_c = sum(1 for f in findings if f["severity"] == "High")
    med_c = sum(1 for f in findings if f["severity"] == "Medium")
    low_c = sum(1 for f in findings if f["severity"] == "Low")

    story.append(Spacer(1, 6))
    kpi_tbl = Table(
        [
            [
                Paragraph(f"<b>{len(malware_findings)}</b><br/>Malware Findings", ParagraphStyle("k1", alignment=1, fontSize=9)),
                Paragraph(f"<b>{len(hacker_findings)}</b><br/>Hacker Findings", ParagraphStyle("k2", alignment=1, fontSize=9)),
                Paragraph(f"<font color='#DC2626'><b>{high_c}</b></font><br/>High Risk", ParagraphStyle("k3", alignment=1, fontSize=9)),
                Paragraph(f"<font color='#D97706'><b>{med_c}</b></font><br/>Medium Risk", ParagraphStyle("k4", alignment=1, fontSize=9)),
                Paragraph(f"<font color='#2563EB'><b>{low_c}</b></font><br/>Low Risk", ParagraphStyle("k5", alignment=1, fontSize=9)),
            ]
        ],
        colWidths=[1.41 * inch] * 5,
    )
    kpi_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (1, 0), ROW_ALT),
                ("BACKGROUND", (2, 0), (2, 0), HIGH_BG),
                ("BACKGROUND", (3, 0), (3, 0), MED_BG),
                ("BACKGROUND", (4, 0), (4, 0), LOW_BG),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(kpi_tbl)

    # 2. Plugin Log
    story.append(Paragraph("2. Volatility 3 Plugin Execution Log", h2_style))
    if plugin_runs:
        pr_rows = [["Plugin", "Status", "Rows", "ms", "Diagnostic Message"]]
        for pr in plugin_runs:
            pr_rows.append([Paragraph(_safe(pr.get("plugin_name")), small_style), _safe(str(pr.get("status", "")).upper()), str(pr.get("row_count", 0)), str(pr.get("duration_ms", 0)), Paragraph(_safe(pr.get("error_message") or "OK"), small_style)])
        p_tbl = Table(pr_rows, colWidths=[1.85 * inch, 0.85 * inch, 0.5 * inch, 0.5 * inch, 3.35 * inch], repeatRows=1)
        p_tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY_LIGHT), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7.5), ("GRID", (0, 0), (-1, -1), 0.35, BORDER), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 3.5)]))
        story.append(p_tbl)
    else:
        story.append(Paragraph("No plugin runs recorded.", body_style))

    # 3. Malware Findings
    story.append(Paragraph(f"3. Malware Investigation Findings ({len(malware_findings)})", h2_style))
    if is_failed:
        story.append(Paragraph("INCONCLUSIVE — Analysis failed; malware presence could not be evaluated.", body_style))
    elif malware_findings:
        story.append(_findings_table(malware_findings, small_style))
    else:
        story.append(Paragraph("No heuristic malware rules triggered. Note: zero alerts does not guarantee absence of malware.", body_style))

    # 4. Hacker Activity Findings
    story.append(Paragraph(f"4. Hacker Activity Investigation Findings ({len(hacker_findings)})", h2_style))
    if is_failed:
        story.append(Paragraph("INCONCLUSIVE — Analysis failed; unauthorized activity could not be evaluated.", body_style))
    elif hacker_findings:
        story.append(_findings_table(hacker_findings, small_style))
    else:
        story.append(Paragraph("No heuristic hacker-activity rules triggered on extracted data.", body_style))

    # 5. AI Explanation & Recommendations
    story.append(Paragraph("5. AI Forensic Assistant Explanations &amp; Recommendations", h2_style))
    story.append(Paragraph(f"<b>Engine:</b> {_safe(ai_summary.get('engine_label', 'Rule-Based Engine'))}", small_muted))
    story.append(Spacer(1, 3))
    story.extend(_markdown_to_paragraphs(ai_summary.get("answer", ""), body_style, sub_style))
    story.append(Spacer(1, 3))
    story.append(Paragraph(f"<i>{_safe(ai_summary.get('disclaimer', ''))}</i>", small_muted))

    # 6. Extracted Evidence (Processes + Paths/Cmdlines, Malfind, DLLs, Network, Timeline)
    story.append(Paragraph(f"6. Extracted Processes (showing {min(len(processes), 35)} of {len(processes)})", h2_style))
    if processes:
        rows = [["PID", "PPID", "Name", "Path / Command Line"]]
        for p in processes[:35]:
            extra = p.get("command_line") or p.get("image_path") or "—"
            rows.append([str(p.get("pid")), str(p.get("ppid")), Paragraph(_safe(p.get("name")), small_style), Paragraph(_safe(extra[:220]), small_style)])
        tbl = Table(rows, colWidths=[0.55 * inch, 0.55 * inch, 1.45 * inch, 4.5 * inch], repeatRows=1)
        tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY_LIGHT), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7.2), ("GRID", (0, 0), (-1, -1), 0.3, BORDER), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 3)]))
        story.append(tbl)
    else:
        story.append(Paragraph("No process artifacts extracted.", body_style))

    if malfind_hits or dll_entries:
        story.append(Paragraph(f"7. Memory Injection &amp; DLL Evidence (Malfind: {len(malfind_hits)}, DLLs: {len(dll_entries)})", h2_style))
        if malfind_hits:
            mf_rows = [["PID", "Process", "Range", "Protection", "Tag"]]
            for m in malfind_hits[:15]:
                mf_rows.append([str(m.get("pid")), _safe(m.get("process_name")), _safe(f"{m.get('start_vpn')} - {m.get('end_vpn')}"), _safe(m.get("protection")), _safe(m.get("tag"))])
            mt = Table(mf_rows, colWidths=[0.6 * inch, 1.5 * inch, 2.35 * inch, 1.9 * inch, 0.7 * inch], repeatRows=1)
            mt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY_LIGHT), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7.2), ("GRID", (0, 0), (-1, -1), 0.3, BORDER), ("PADDING", (0, 0), (-1, -1), 3)]))
            story.append(mt)
            story.append(Spacer(1, 5))
        if dll_entries:
            dl_rows = [["PID", "Process", "DLL Name", "Path"]]
            for d in dll_entries[:20]:
                dl_rows.append([str(d.get("pid")), _safe(d.get("process_name")), _safe(d.get("dll_name")), Paragraph(_safe(d.get("dll_path")), small_style)])
            dt = Table(dl_rows, colWidths=[0.55 * inch, 1.3 * inch, 1.35 * inch, 3.85 * inch], repeatRows=1)
            dt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY_LIGHT), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7.2), ("GRID", (0, 0), (-1, -1), 0.3, BORDER), ("PADDING", (0, 0), (-1, -1), 3)]))
            story.append(dt)

    story.append(Paragraph(f"8. Network Connections ({len(network_connections)})", h2_style))
    if network_connections:
        n_rows = [["Proto", "Local", "Foreign", "State", "PID", "Owner"]]
        for n in network_connections[:25]:
            n_rows.append([_safe(n.get("proto")), _safe(f"{n.get('local_addr')}:{n.get('local_port')}"), _safe(f"{n.get('foreign_addr')}:{n.get('foreign_port')}"), _safe(n.get("state")), _safe(n.get("pid")), _safe(n.get("owner"))])
        nt = Table(n_rows, colWidths=[0.6 * inch, 1.75 * inch, 1.75 * inch, 0.95 * inch, 0.55 * inch, 1.45 * inch], repeatRows=1)
        nt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY_LIGHT), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7.2), ("GRID", (0, 0), (-1, -1), 0.3, BORDER), ("PADDING", (0, 0), (-1, -1), 3)]))
        story.append(nt)
    else:
        story.append(Paragraph("No network sockets extracted.", body_style))

    if timeline_events:
        story.append(Paragraph(f"9. Chronological Evidence Timeline (first {min(len(timeline_events), 25)})", h2_style))
        tl_rows = [["Timestamp", "Type", "Sev", "Summary"]]
        for ev in timeline_events[:25]:
            tl_rows.append([_safe(ev.get("event_time")), _safe(ev.get("event_type")), _safe(ev.get("severity")), Paragraph(_safe(str(ev.get("summary", ""))[:180]), small_style)])
        tt = Table(tl_rows, colWidths=[1.45 * inch, 1.15 * inch, 0.6 * inch, 3.85 * inch], repeatRows=1)
        tt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY_LIGHT), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7.0), ("GRID", (0, 0), (-1, -1), 0.3, BORDER), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 2.8)]))
        story.append(tt)

    # Limitations
    story.append(Paragraph("10. Analysis Limitations &amp; Forensic Disclaimer", h2_style))
    limitations = list(investigation.get("limitations") or [])
    if is_failed:
        limitations.insert(0, "CRITICAL: Analysis failed; zero findings MUST NOT be interpreted as proof of safety.")
    if not limitations:
        limitations = ["Automated triage is limited to supported Volatility 3 plugins and deterministic heuristics."]
    for lim in limitations:
        story.append(Paragraph(f"&bull; {_safe(lim)}", small_style))

    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=0.6, color=BORDER))
    story.append(Spacer(1, 3))
    story.append(Paragraph(f"AI-Powered Memory Forensics &amp; Threat Detection System | Report {_safe(report_id)}", small_muted))

    doc.build(story)
    return {
        "id": report_id,
        "investigation_id": investigation["id"],
        "filename": filename,
        "file_size": pdf_path.stat().st_size,
        "sha256_hash": compute_sha256(pdf_path),
        "ai_engine_used": ai_summary.get("engine_label", "Rule-Based Engine"),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

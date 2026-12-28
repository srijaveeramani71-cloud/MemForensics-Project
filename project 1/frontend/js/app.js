/* ============================================================
   MemForensics v2.0 — Main Frontend Controller (Vanilla JS)
   Security: All dynamic values escaped via escapeHtml().
   ============================================================ */

(() => {
  const PAGE_META = {
    dashboard: { title: "Investigation Dashboard", sub: "Malware & Hacker Activity Memory Forensics Overview" },
    upload: { title: "Upload & Demo Mode", sub: "Quarantined real RAM dumps + separate synthetic JSON fixtures" },
    analysis: { title: "Memory Analysis", sub: "Volatility 3 extraction (info, pslist, pstree, netscan, cmdline, dlllist, malfind)" },
    malware: { title: "Malware Investigation", sub: "Suspicious processes, paths, DLLs, malfind memory injection & network" },
    hacker: { title: "Hacker Activity Investigation", sub: "Process trees, cmdline, PowerShell, C2 sockets & evidence timeline" },
    threats: { title: "All Findings", sub: "Cross-module threat detection scoring & analyst review workflow" },
    assistant: { title: "AI Forensic Assistant", sub: "Beginner-friendly explanations with honest engine attribution" },
    reports: { title: "Forensic Reports", sub: "Downloadable PDF covering Malware & Hacker Activity modules" },
    history: { title: "Investigation History", sub: "Search, filter & manage SQLite investigation records" },
    about: { title: "About & Help", sub: "Platform modules, 7 Volatility 3 plugins & DFIR honesty guide" },
  };

  const state = {
    activePage: "dashboard",
    dashSource: "all",
    system: null,
    investigations: [],
    activeInvId: null,
    activeDetail: null,
    selectedFile: null,
    uploadXhr: null,
    reviewTarget: null,
    maxUploadMb: 512,
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let val = n / 1024;
    for (const u of units) {
      if (val < 1024 || u === "TB") return `${val.toFixed(2)} ${u}`;
      val /= 1024;
    }
    return `${n} B`;
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return isNaN(d.getTime()) ? String(iso) : d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
    } catch {
      return String(iso);
    }
  }

  function severityBadge(sev) {
    const s = String(sev || "None");
    if (s === "High") return `<span class="badge badge-high">High</span>`;
    if (s === "Medium") return `<span class="badge badge-medium">Medium</span>`;
    if (s === "Low") return `<span class="badge badge-low">Low</span>`;
    if (s === "Inconclusive") return `<span class="badge badge-high">Inconclusive</span>`;
    return `<span class="badge badge-neutral">None</span>`;
  }

  function moduleBadge(mod) {
    if (mod === "both") return `<span class="badge badge-malware">Malware</span> <span class="badge badge-hacker">Hacker</span>`;
    if (mod === "hacker_activity") return `<span class="badge badge-hacker">Hacker</span>`;
    return `<span class="badge badge-malware">Malware</span>`;
  }

  function statusBadge(status) {
    const s = String(status || "").toLowerCase();
    if (s === "completed") return `<span class="badge badge-success">Completed</span>`;
    if (s === "demo") return `<span class="badge badge-demo">DEMO DATA</span>`;
    if (s === "error") return `<span class="badge badge-high">Failed</span>`;
    if (s === "analyzing") return `<span class="badge badge-medium">Analyzing</span>`;
    if (s === "uploaded") return `<span class="badge badge-low">Uploaded</span>`;
    return `<span class="badge badge-neutral">${escapeHtml(status || "unknown")}</span>`;
  }

  function sourceBadge(isDemo) {
    return isDemo
      ? `<span class="badge badge-demo">DEMO DATA</span>`
      : `<span class="badge badge-real">REAL</span>`;
  }

  function showToast(msg, type = "info") {
    const wrap = document.getElementById("toastContainer");
    const el = document.createElement("div");
    el.className = `toast toast-${type}`;
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      setTimeout(() => el.remove(), 220);
    }, 4500);
  }

  function renderSimpleMarkdown(text) {
    const lines = String(text || "").split(/\r?\n/);
    let html = "";
    let inList = false;
    const inline = (s) =>
      escapeHtml(s)
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/`([^`]+)`/g, "<code>$1</code>");
    for (const raw of lines) {
      const line = raw.trim();
      if (!line) {
        if (inList) { html += "</ul>"; inList = false; }
        continue;
      }
      if (line.startsWith("### ")) {
        if (inList) { html += "</ul>"; inList = false; }
        html += `<h4>${inline(line.slice(4))}</h4>`;
      } else if (line.startsWith("- ")) {
        if (!inList) { html += "<ul>"; inList = true; }
        html += `<li>${inline(line.slice(2))}</li>`;
      } else {
        if (inList) { html += "</ul>"; inList = false; }
        html += `<p>${inline(line)}</p>`;
      }
    }
    if (inList) html += "</ul>";
    return html;
  }

  function setSidebarOpen(open) {
    document.getElementById("sidebar").classList.toggle("open", open);
    document.getElementById("sidebarBackdrop").classList.toggle("open", open);
    const toggle = document.getElementById("menuToggle");
    if (toggle) toggle.setAttribute("aria-expanded", String(open));
  }

  function navigate(page) {
    if (!PAGE_META[page]) return;
    state.activePage = page;
    document.querySelectorAll(".nav-item").forEach((b) => {
      const active = b.dataset.page === page;
      b.classList.toggle("active", active);
      b.setAttribute("aria-current", active ? "page" : "false");
    });
    document.querySelectorAll(".page-view").forEach((s) => s.classList.toggle("active", s.id === `page-${page}`));
    document.getElementById("pageTitle").textContent = PAGE_META[page].title;
    document.getElementById("pageSubtitle").textContent = PAGE_META[page].sub;
    setSidebarOpen(false);

    if (page === "dashboard") loadDashboard();
    if (page === "upload") loadDemoScenarios();
    if (page === "analysis") loadActiveDetailView("analysis");
    if (page === "malware") loadActiveDetailView("malware");
    if (page === "hacker") loadActiveDetailView("hacker");
    if (page === "threats") loadThreats();
    if (page === "assistant") loadAssistantPage();
    if (page === "reports") loadReportsPage();
    if (page === "history") loadHistory();
  }

  async function loadSystemStatus() {
    try {
      const sys = await Api.getSystemStatus();
      state.system = sys;
      state.maxUploadMb = sys.max_upload_size_mb || 512;
      document.getElementById("maxUploadLabel").textContent = `${state.maxUploadMb} MB`;

      const volPill = document.getElementById("volStatusPill");
      if (sys.volatility?.available) {
        volPill.className = "status-pill status-ok";
        volPill.innerHTML = `<span class="dot"></span><span>Volatility 3 Ready</span>`;
        volPill.title = sys.volatility.message;
      } else {
        volPill.className = "status-pill status-warn";
        volPill.innerHTML = `<span class="dot"></span><span>Volatility 3 Unavailable</span>`;
        volPill.title = sys.volatility?.message || "";
      }

      const aiPill = document.getElementById("aiStatusPill");
      const bannerTitle = document.getElementById("aiBannerTitle");
      const bannerDesc = document.getElementById("aiBannerDesc");
      const modeBadge = document.getElementById("aiModeBadge");
      const aiDot = document.getElementById("aiBannerDot");
      if (sys.ai?.configured) {
        aiPill.className = "status-pill status-ai";
        aiPill.innerHTML = `<span class="dot"></span><span>AI: ${escapeHtml(sys.ai.provider)}</span>`;
        bannerTitle.textContent = sys.ai.engine_label;
        bannerDesc.textContent = sys.ai.fallback_note;
        modeBadge.className = "badge badge-real";
        modeBadge.textContent = "External AI Active";
        aiDot.className = "pulse-dot purple";
      } else {
        aiPill.className = "status-pill status-warn";
        aiPill.innerHTML = `<span class="dot"></span><span>AI: Rule-Based</span>`;
        bannerTitle.textContent = sys.ai?.engine_label || "Rule-Based Explanation Engine";
        bannerDesc.textContent = `${sys.ai?.reason || ""} ${sys.ai?.fallback_note || ""}`;
        modeBadge.className = "badge badge-demo";
        modeBadge.textContent = "Rule-Based Only";
        aiDot.className = "pulse-dot amber";
      }

      const dashBanner = document.getElementById("dashSystemBanner");
      if (sys.volatility && !sys.volatility.available) {
        dashBanner.className = "alert-banner alert-warn";
        dashBanner.innerHTML = `<strong>Volatility 3 Warning:</strong> ${escapeHtml(sys.volatility.message)}`;
      } else {
        dashBanner.classList.add("hidden");
      }
    } catch (err) {
      showToast(`System status error: ${err.message}`, "error");
    }
  }

  async function refreshInvestigationsList(preferId = null) {
    try {
      const data = await Api.listInvestigations();
      state.investigations = data.investigations || [];
      if (preferId && state.investigations.some((i) => i.id === preferId)) {
        state.activeInvId = preferId;
      } else if (!state.activeInvId || !state.investigations.some((i) => i.id === state.activeInvId)) {
        state.activeInvId = state.investigations.length ? state.investigations[0].id : null;
      }

      const sel = document.getElementById("globalInvSelect");
      const rptSel = document.getElementById("reportInvSelect");
      if (!state.investigations.length) {
        sel.innerHTML = `<option value="">No investigations yet</option>`;
        rptSel.innerHTML = `<option value="">No investigations available</option>`;
      } else {
        const opts = state.investigations
          .map((inv) => `<option value="${escapeHtml(inv.id)}">${escapeHtml((inv.is_demo ? "[DEMO] " : "[REAL] ") + inv.id + " — " + inv.original_filename)}</option>`)
          .join("");
        sel.innerHTML = opts;
        rptSel.innerHTML = opts;
        sel.value = state.activeInvId || "";
        rptSel.value = state.activeInvId || "";
      }

      const active = state.investigations.find((i) => i.id === state.activeInvId);
      const malB = document.getElementById("navMalwareBadge");
      const hckB = document.getElementById("navHackerBadge");
      const thrB = document.getElementById("navThreatBadge");
      const malCount = active ? active.malware_finding_count || 0 : 0;
      const hckCount = active ? active.hacker_finding_count || 0 : 0;
      const highCount = state.investigations.reduce((a, b) => a + (b.high_risk_count || 0), 0);
      malB.textContent = String(malCount);
      malB.classList.toggle("hidden", malCount === 0);
      hckB.textContent = String(hckCount);
      hckB.classList.toggle("hidden", hckCount === 0);
      thrB.textContent = String(highCount);
      thrB.classList.toggle("hidden", highCount === 0);
    } catch (err) {
      console.error("Failed to list investigations:", err);
    }
  }

  // ---- 1. Dashboard ----

  async function loadDashboard() {
    try {
      const d = await Api.getDashboard(state.dashSource);
      document.getElementById("kpiTotalInv").textContent = String(d.total_investigations);
      document.getElementById("kpiInvBreakdown").textContent = `${d.real_investigations} real · ${d.demo_investigations} demo`;
      document.getElementById("kpiSuccess").textContent = String(d.successful_analyses ?? d.dumps_analyzed);
      document.getElementById("kpiDumpsMeta").textContent = `${d.total_processes_extracted} processes extracted`;
      document.getElementById("kpiFailed").textContent = String(d.failed_analyses ?? d.dumps_with_errors);
      document.getElementById("kpiSuspProcs").textContent = String(d.suspicious_processes);
      document.getElementById("kpiMalfindMeta").textContent = `${d.total_malfind_hits || 0} malfind hits`;
      document.getElementById("kpiMalwareInd").textContent = String(d.malware_indicators || 0);
      document.getElementById("kpiDllMeta").textContent = `${d.total_dlls_extracted || 0} DLL rows inspected`;
      document.getElementById("kpiHackerInd").textContent = String(d.hacker_indicators || 0);
      document.getElementById("kpiNetFindings").textContent = String(d.network_findings || 0);
      document.getElementById("kpiNetMeta").textContent = `${d.total_network_connections} sockets recorded`;
      document.getElementById("kpiHighRisk").textContent = String(d.high_risk_findings);
      document.getElementById("kpiTotalFindingsMeta").textContent = `${d.total_findings} total findings`;

      Charts.drawDoughnut(document.getElementById("severityChart"), document.getElementById("severityLegend"), d.severity_distribution || {});
      Charts.drawTimelineStackedBar(document.getElementById("timelineChart"), d.scan_timeline || []);
      Charts.drawCategoryBars(document.getElementById("categoryChart"), d.category_distribution || {});

      const wrap = document.getElementById("recentInvTableWrap");
      const rows = d.recent_investigations || [];
      if (!rows.length) {
        wrap.innerHTML = `<div class="muted-text" style="padding:18px;text-align:center;">No investigations yet. Upload a real RAM dump or click <strong>Load Malware Demo</strong>.</div>`;
        return;
      }
      wrap.innerHTML = `
        <table class="data-table">
          <thead><tr><th>ID</th><th>File</th><th>Source</th><th>Status</th><th>Risk</th><th>Action</th></tr></thead>
          <tbody>
            ${rows.map((r) => `<tr>
              <td><code>${escapeHtml(r.id)}</code></td>
              <td title="${escapeHtml(r.original_filename)}">${escapeHtml(r.original_filename.slice(0, 26))}</td>
              <td>${sourceBadge(r.is_demo)}</td>
              <td>${statusBadge(r.status)}</td>
              <td>${severityBadge(r.highest_severity)}</td>
              <td><button class="btn btn-ghost btn-xs" data-open-inv="${escapeHtml(r.id)}">Open</button></td>
            </tr>`).join("")}
          </tbody>
        </table>`;
      wrap.querySelectorAll("[data-open-inv]").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.activeInvId = btn.dataset.openInv;
          document.getElementById("globalInvSelect").value = state.activeInvId;
          refreshInvestigationsList(state.activeInvId);
          navigate("analysis");
        });
      });
    } catch (err) {
      showToast(`Dashboard error: ${err.message}`, "error");
    }
  }

  async function handleLoadDemo(scenarioId = "DEMO-SAMPLE-001", triggerBtn = null) {
    const orig = triggerBtn ? triggerBtn.textContent : null;
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Loading...";
    }
    try {
      const res = await Api.loadDemoSample(scenarioId);
      showToast(res.message, "success");
      await refreshInvestigationsList(res.investigation.id);
      if (state.activePage === "dashboard") loadDashboard();
      else navigate(scenarioId === "DEMO-HACKER-002" ? "hacker" : "malware");
    } catch (err) {
      showToast(`Demo load failed: ${err.message}`, "error");
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = orig;
      }
    }
  }

  // ---- 2. Upload & Demo Mode ----

  async function loadDemoScenarios() {
    const wrap = document.getElementById("demoScenariosWrap");
    try {
      const data = await Api.listDemoScenarios();
      const scenarios = data.scenarios || [];
      if (!scenarios.length) {
        wrap.innerHTML = `<div class="muted-text">No built-in demo scenarios available.</div>`;
        return;
      }
      wrap.innerHTML = scenarios
        .map((s) => `<article class="scenario-card">
          <div class="scenario-card-head">
            <h4>${escapeHtml(s.fixture_name)}</h4>
            <span class="badge badge-demo">DEMO</span>
          </div>
          <p>${escapeHtml(s.description)}</p>
          <div class="scenario-card-meta">P:${s.process_count} · Net:${s.network_count} · DLL:${s.dll_count} · Malfind:${s.malfind_count}</div>
          <div class="scenario-card-footer">
            <button type="button" class="btn btn-secondary btn-sm" data-load-scenario="${escapeHtml(s.id)}">Load Fixture</button>
          </div>
        </article>`)
        .join("");
      wrap.querySelectorAll("[data-load-scenario]").forEach((btn) => {
        btn.addEventListener("click", () => handleLoadDemo(btn.dataset.loadScenario, btn));
      });
    } catch (err) {
      wrap.innerHTML = `<div class="muted-text">${escapeHtml(err.message)}</div>`;
    }
  }

  function validateClientFile(file) {
    if (!file) return "No file selected.";
    const parts = (file.name || "").toLowerCase().split(".");
    if (parts.length < 2) return "File must have a .raw, .mem, or .dmp extension.";
    const ext = "." + parts[parts.length - 1];
    if (![".raw", ".mem", ".dmp"].includes(ext)) {
      return `Unsupported extension "${ext}". Real uploads accept .raw, .mem, .dmp (use Demo Mode for .json fixtures).`;
    }
    const badMid = ["exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "msi", "scr", "sh", "py"];
    for (let i = 1; i < parts.length - 1; i++) {
      if (badMid.includes(parts[i])) return `Rejected suspicious double extension ".${parts[i]}${ext}".`;
    }
    if (file.size === 0) return "File is empty (0 bytes).";
    if (file.size > state.maxUploadMb * 1024 * 1024) return `Exceeds max size (${state.maxUploadMb} MB).`;
    return null;
  }

  function setSelectedFile(file) {
    const card = document.getElementById("selectedFileCard");
    const msg = document.getElementById("uploadValidationMsg");
    const btn = document.getElementById("btnStartUpload");
    if (!file) {
      state.selectedFile = null;
      card.classList.add("hidden");
      btn.disabled = true;
      return;
    }
    state.selectedFile = file;
    document.getElementById("selFileName").textContent = file.name;
    document.getElementById("selFileMeta").textContent = `${formatBytes(file.size)}`;
    card.classList.remove("hidden");
    const err = validateClientFile(file);
    if (err) {
      msg.textContent = err;
      msg.classList.remove("hidden");
      btn.disabled = true;
    } else {
      msg.textContent = "";
      msg.classList.add("hidden");
      btn.disabled = false;
    }
  }

  async function startUpload() {
    if (!state.selectedFile) return;
    const progWrap = document.getElementById("uploadProgressWrap");
    const progBar = document.getElementById("uploadProgressBar");
    const progPct = document.getElementById("uploadProgressPct");
    const progLabel = document.getElementById("uploadProgressLabel");
    const speedMeta = document.getElementById("uploadSpeedMeta");
    const btnUp = document.getElementById("btnStartUpload");
    const btnCancel = document.getElementById("btnCancelUpload");

    progWrap.classList.remove("hidden");
    progBar.style.width = "0%";
    progPct.textContent = "0%";
    progLabel.textContent = "Uploading & validating binary evidence...";
    btnUp.disabled = true;
    btnCancel.classList.remove("hidden");

    try {
      const result = await Api.uploadWithProgress(state.selectedFile, (info) => {
        if (info.xhr) { state.uploadXhr = info.xhr; return; }
        progBar.style.width = `${info.percent}%`;
        progPct.textContent = `${info.percent}%`;
        speedMeta.textContent = `${formatBytes(info.loaded)} / ${formatBytes(info.total)} (${formatBytes(info.speedBps)}/s)`;
      });
      const inv = result.investigation;
      progLabel.textContent = "Upload complete & SHA-256 verified.";
      showToast(`Uploaded ${inv.original_filename} (${inv.id})`, "success");
      if (result.warnings?.length) showToast(result.warnings[0], "warn");

      document.getElementById("uploadResultCard").classList.remove("hidden");
      document.getElementById("resInvId").textContent = inv.id;
      document.getElementById("resFileName").textContent = inv.original_filename;
      document.getElementById("resFileSize").textContent = formatBytes(inv.file_size);
      document.getElementById("resHeaderHint").textContent = inv.header_hint || "Raw binary";
      document.getElementById("resSha256").textContent = inv.sha256_hash;

      await refreshInvestigationsList(inv.id);
      setSelectedFile(null);
      document.getElementById("fileInput").value = "";
    } catch (err) {
      progLabel.textContent = "Upload rejected.";
      showToast(err.message, "error");
    } finally {
      state.uploadXhr = null;
      btnCancel.classList.add("hidden");
      btnUp.disabled = !state.selectedFile;
    }
  }

  // ---- Shared Detail Loader for Analysis / Malware / Hacker Views ----

  async function loadActiveDetailView(targetPage) {
    if (!state.activeInvId) {
      if (targetPage === "analysis") {
        document.getElementById("analysisEmpty").classList.remove("hidden");
        document.getElementById("analysisContent").classList.add("hidden");
      } else if (targetPage === "malware") {
        renderEmptyModule("malwareBanner", "malwareFindingsWrap", "Select an investigation or load a Demo Mode fixture.");
      } else if (targetPage === "hacker") {
        renderEmptyModule("hackerBanner", "hackerFindingsWrap", "Select an investigation or load a Demo Mode fixture.");
      }
      return;
    }

    try {
      const detail = await Api.getInvestigation(state.activeInvId);
      state.activeDetail = detail;
      if (targetPage === "analysis") renderAnalysisDetail(detail);
      if (targetPage === "malware") renderMalwareView(detail);
      if (targetPage === "hacker") renderHackerView(detail);
    } catch (err) {
      showToast(`Failed to load investigation: ${err.message}`, "error");
    }
  }

  function renderEmptyModule(bannerId, wrapId, msg) {
    const b = document.getElementById(bannerId);
    b.className = "alert-banner alert-info";
    b.textContent = msg;
    document.getElementById(wrapId).innerHTML = "";
    if (bannerId === "malwareBanner") {
      ["malTotal", "malPaths", "malDlls", "malInjected"].forEach((id) => (document.getElementById(id).textContent = "0"));
      ["malwarePathsWrap", "malwareMalfindWrap", "malwareDllsWrap"].forEach((id) => (document.getElementById(id).innerHTML = `<div class="muted-text" style="padding:12px;">No active investigation data.</div>`));
    } else if (bannerId === "hackerBanner") {
      ["hckTotal", "hckCmd", "hckNet", "hckTimelineCount"].forEach((id) => (document.getElementById(id).textContent = "0"));
      ["hackerCmdlineWrap", "hackerTreeWrap", "hackerTimelineWrap", "hackerNetWrap"].forEach((id) => (document.getElementById(id).innerHTML = `<div class="muted-text" style="padding:12px;">No active investigation data.</div>`));
    }
  }

  function renderStatusBanners(el, inv) {
    if (inv.status === "error") {
      el.className = "alert-banner alert-error";
      el.innerHTML = `<strong>INCONCLUSIVE / ANALYSIS FAILED:</strong> ${escapeHtml(inv.analysis_error || "Volatility 3 error.")} — <strong>Zero findings does NOT mean this system is safe or clean!</strong>`;
    } else if (inv.is_demo) {
      el.className = "alert-banner alert-demo";
      el.innerHTML = `<strong>DEMO DATA:</strong> Showing synthetic JSON fixture <code>${escapeHtml(inv.original_filename)}</code> — NOT a real memory dump.`;
    } else {
      el.classList.add("hidden");
    }
  }

  function renderFindingCards(container, list) {
    if (!list.length) {
      const inv = state.activeDetail?.investigation;
      const msg = inv?.status === "error"
        ? "INCONCLUSIVE: Analysis failed, so zero alerts cannot prove safety."
        : "No heuristic indicators triggered for this filter/module.";
      container.innerHTML = `<div class="muted-text" style="padding:14px;">${escapeHtml(msg)}</div>`;
      return;
    }
    container.innerHTML = list.map((f) => {
      const sevL = f.severity.toLowerCase();
      return `<div class="finding-card sev-${sevL}">
        <div class="finding-top">
          <div>
            <h4 class="finding-title">${escapeHtml(f.title)}</h4>
            <div class="muted-text" style="font-size:11.6px">
              <code>${escapeHtml(f.rule_id)}</code> · ${moduleBadge(f.module)} · ${sourceBadge(f.is_demo)}
              ${f.pid !== null ? ` · PID <code>${f.pid}</code>` : ""}
            </div>
          </div>
          <div class="finding-tags">
            <span class="score-meter"><span class="score-fill ${sevL}" style="width:${f.risk_score}%"></span></span>
            <strong style="font-size:12px">${f.risk_score}/100</strong>
            ${severityBadge(f.severity)}
            <span class="badge badge-neutral">${escapeHtml(f.review_status)}</span>
          </div>
        </div>
        <div class="finding-body">
          <p><strong>Why suspicious:</strong> ${escapeHtml(f.reason)}</p>
          <div class="finding-evidence">${escapeHtml(f.technical_evidence)}</div>
          <p><strong>Recommendation:</strong> ${escapeHtml(f.recommendation)}</p>
          ${f.analyst_notes ? `<p><strong>Analyst Notes:</strong> ${escapeHtml(f.analyst_notes)}</p>` : ""}
        </div>
        <div class="finding-foot">
          <span class="badge badge-low">Indicator (Verify Manually)</span>
          <button class="btn btn-secondary btn-xs" data-review-id="${escapeHtml(f.id)}">Review / Mark</button>
        </div>
      </div>`;
    }).join("");

    container.querySelectorAll("[data-review-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = list.find((x) => x.id === btn.dataset.reviewId);
        if (item) openReviewModal(item);
      });
    });
  }

  function renderMalfindCards(container, hits) {
    if (!hits.length) {
      container.innerHTML = `<div class="muted-text" style="padding:12px;">No malfind injected-memory regions extracted (plugin unavailable or 0 hits).</div>`;
      return;
    }
    container.innerHTML = hits.map((m) => `<div class="plugin-card" style="margin-bottom:10px;border-color:rgba(239,68,68,0.42);">
      <div class="plugin-card-head">
        <span class="plugin-name">${escapeHtml(m.process_name)} (PID ${m.pid})</span>
        <span class="badge badge-high">${escapeHtml(m.protection || "RWX")}</span>
      </div>
      <div class="plugin-meta">Range: ${escapeHtml(m.start_vpn)} – ${escapeHtml(m.end_vpn)} · Tag: ${escapeHtml(m.tag || "N/A")} · Commit: ${escapeHtml(m.commit_charge ?? "—")}</div>
      ${m.hexdump ? `<div class="hex-box">${escapeHtml(m.hexdump)}</div>` : ""}
      ${m.disasm ? `<div class="hex-box" style="color:#ddd6fe">${escapeHtml(m.disasm)}</div>` : ""}
    </div>`).join("");
  }

  function renderTreeInto(wrap, tree, flaggedPids) {
    if (!tree.length) {
      wrap.innerHTML = `<div class="muted-text" style="padding:14px;">No process tree extracted.</div>`;
      return;
    }
    wrap.innerHTML = tree.map((n) => renderTreeNode(n, flaggedPids, true)).join("");
    wrap.querySelectorAll(".tree-toggle").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ch = btn.closest(".tree-node").querySelector(":scope > .tree-children");
        if (!ch) return;
        const c = ch.classList.toggle("collapsed");
        btn.textContent = c ? "+" : "−";
      });
    });
  }

  function renderTreeNode(node, flaggedPids, isRoot) {
    const hasChildren = node.children && node.children.length > 0;
    const flagged = flaggedPids.has(Number(node.pid));
    const toggle = hasChildren
      ? `<button class="tree-toggle" type="button">−</button>`
      : `<span style="display:inline-block;width:20px;text-align:center;color:#475569">•</span>`;
    return `<div class="tree-node ${isRoot ? "root" : ""}">
      <div class="tree-row ${flagged ? "flagged" : ""}">
        ${toggle}
        <strong>${escapeHtml(node.name)}</strong>
        <span style="color:#94a3b8">PID ${node.pid}</span>
        <span style="color:#64748b">PPID ${node.ppid}</span>
        ${flagged ? `<span class="badge badge-high" style="margin-left:auto">Flagged</span>` : ""}
      </div>
      ${hasChildren ? `<div class="tree-children">${node.children.map((c) => renderTreeNode(c, flaggedPids, false)).join("")}</div>` : ""}
    </div>`;
  }

  // ---- 3. Memory Analysis ----

  function renderAnalysisDetail(detail) {
    const inv = detail.investigation;
    document.getElementById("analysisEmpty").classList.add("hidden");
    document.getElementById("analysisContent").classList.remove("hidden");

    const demoB = document.getElementById("analysisDemoBanner");
    const errB = document.getElementById("analysisErrorBanner");
    demoB.classList.toggle("hidden", !inv.is_demo);
    if (inv.is_demo) demoB.innerHTML = `<strong>DEMO DATA:</strong> Viewing synthetic JSON fixture. Volatility 3 runs only on genuine binary RAM dumps.`;
    errB.classList.toggle("hidden", !inv.analysis_error);
    if (inv.analysis_error) errB.innerHTML = `<strong>INCONCLUSIVE / ANALYSIS FAILED:</strong> ${escapeHtml(inv.analysis_error)} — <strong>Zero findings does NOT prove safety!</strong>`;

    document.getElementById("anFileName").textContent = inv.original_filename;
    document.getElementById("anSourceBadge").outerHTML = `<span id="anSourceBadge" class="badge ${inv.is_demo ? "badge-demo" : "badge-real"}">${inv.is_demo ? "DEMO DATA" : "REAL EVIDENCE"}</span>`;
    document.getElementById("anStatusBadge").outerHTML = `<span id="anStatusBadge">${statusBadge(inv.status)}</span>`;
    document.getElementById("anInvId").textContent = inv.id;
    document.getElementById("anFileSize").textContent = formatBytes(inv.file_size);
    document.getElementById("anOsProfile").textContent = inv.os_profile || "Not detected";
    document.getElementById("anDate").textContent = formatDate(inv.analyzed_at || inv.created_at);
    document.getElementById("anKernelLine").textContent = inv.kernel_info ? `Kernel Info: ${inv.kernel_info}` : "";
    document.getElementById("anSha256").textContent = inv.sha256_hash;

    const intBadge = document.getElementById("anIntegrityBadge");
    intBadge.className = inv.integrity_status === "mismatch" ? "badge badge-high" : inv.integrity_status === "demo_virtual" ? "badge badge-demo" : "badge badge-success";
    intBadge.textContent = inv.integrity_status.replace(/_/g, " ");
    document.getElementById("btnRunVolAnalysis").disabled = !!inv.is_demo;
    document.getElementById("anVolMode").textContent = inv.volatility_mode || "7 plugins";

    const procs = detail.processes || [];
    const nets = detail.network_connections || [];
    const dlls = detail.dll_entries || [];
    const malfind = detail.malfind_hits || [];
    document.getElementById("countPslist").textContent = String(procs.length);
    document.getElementById("countNetscan").textContent = String(nets.length);
    document.getElementById("countDlls").textContent = String(dlls.length);
    document.getElementById("countMalfind").textContent = String(malfind.length);

    const prWrap = document.getElementById("pluginRunsWrap");
    const runs = detail.plugin_runs || [];
    prWrap.innerHTML = runs.length
      ? runs.map((r) => `<div class="plugin-card">
          <div class="plugin-card-head">
            <span class="plugin-name">${escapeHtml(r.plugin_name)}</span>
            <span class="badge ${r.status === "success" ? "badge-success" : r.status === "unavailable" ? "badge-medium" : "badge-high"}">${escapeHtml(r.status)}</span>
          </div>
          <div class="plugin-meta">${r.row_count} row(s) · ${r.duration_ms} ms</div>
          ${r.error_message ? `<div class="plugin-err">${escapeHtml(r.error_message)}</div>` : ""}
        </div>`).join("")
      : `<div class="muted-text">No plugins executed yet. Click <strong>Run Volatility 3</strong>.</div>`;

    renderAnalysisTables(detail);
  }

  function renderAnalysisTables(detail) {
    const q = (document.getElementById("analysisSearch").value || "").trim().toLowerCase();
    const flaggedPids = new Set((detail.findings || []).filter((f) => f.pid !== null).map((f) => Number(f.pid)));

    const procs = (detail.processes || []).filter((p) =>
      !q || String(p.pid).includes(q) || String(p.name || "").toLowerCase().includes(q) || String(p.image_path || "").toLowerCase().includes(q) || String(p.command_line || "").toLowerCase().includes(q)
    );
    document.getElementById("pslistTableWrap").innerHTML = procs.length
      ? `<table class="data-table"><thead><tr><th>PID</th><th>PPID</th><th>Name</th><th>Path</th><th>Command Line</th><th>Status</th></tr></thead><tbody>
        ${procs.map((p) => `<tr class="${flaggedPids.has(Number(p.pid)) ? "row-flagged" : ""}">
          <td><code>${p.pid}</code></td><td><code>${p.ppid}</code></td><td><strong>${escapeHtml(p.name)}</strong></td>
          <td style="font-size:11.5px;word-break:break-all;max-width:260px;">${escapeHtml(p.image_path || "—")}</td>
          <td><span class="cmdline-cell">${escapeHtml(p.command_line || "—")}</span></td>
          <td>${flaggedPids.has(Number(p.pid)) ? `<span class="badge badge-high">Flagged</span>` : `<span class="badge badge-neutral">Normal</span>`}</td>
        </tr>`).join("")}</tbody></table>`
      : `<div class="muted-text" style="padding:16px;text-align:center;">No process rows available.</div>`;

    renderTreeInto(document.getElementById("pstreeContainer"), detail.process_tree || [], flaggedPids);

    const nets = (detail.network_connections || []).filter((n) =>
      !q || String(n.pid ?? "").includes(q) || String(n.owner || "").toLowerCase().includes(q) || String(n.foreign_addr || "").includes(q) || String(n.foreign_port ?? "").includes(q)
    );
    document.getElementById("netscanTableWrap").innerHTML = nets.length
      ? `<table class="data-table"><thead><tr><th>Proto</th><th>Local</th><th>Foreign</th><th>State</th><th>PID</th><th>Owner</th><th>Created</th></tr></thead><tbody>
        ${nets.map((n) => `<tr class="${flaggedPids.has(Number(n.pid)) ? "row-flagged" : ""}">
          <td><code>${escapeHtml(n.proto || "—")}</code></td>
          <td><code>${escapeHtml(`${n.local_addr || "*"}:${n.local_port ?? "*"}`)}</code></td>
          <td><code>${escapeHtml(`${n.foreign_addr || "*"}:${n.foreign_port ?? "*"}`)}</code></td>
          <td>${escapeHtml(n.state || "—")}</td><td><code>${n.pid ?? "—"}</code></td>
          <td><strong>${escapeHtml(n.owner || "—")}</strong></td><td>${escapeHtml(n.created || "—")}</td>
        </tr>`).join("")}</tbody></table>`
      : `<div class="muted-text" style="padding:16px;text-align:center;">No network connections extracted.</div>`;

    const dlls = (detail.dll_entries || []).filter((d) =>
      !q || String(d.pid).includes(q) || String(d.dll_name || "").toLowerCase().includes(q) || String(d.dll_path || "").toLowerCase().includes(q)
    );
    document.getElementById("dllTableWrap").innerHTML = dlls.length
      ? `<table class="data-table"><thead><tr><th>PID</th><th>Process</th><th>DLL Name</th><th>Path</th><th>Base</th><th>Load Time</th></tr></thead><tbody>
        ${dlls.map((d) => `<tr><td><code>${d.pid}</code></td><td>${escapeHtml(d.process_name || "—")}</td><td><strong>${escapeHtml(d.dll_name || "—")}</strong></td><td style="font-size:11.5px;word-break:break-all;">${escapeHtml(d.dll_path || "—")}</td><td><code>${escapeHtml(d.base_addr || "—")}</code></td><td>${escapeHtml(d.load_time || "—")}</td></tr>`).join("")}</tbody></table>`
      : `<div class="muted-text" style="padding:16px;text-align:center;">No DLL entries extracted.</div>`;

    renderMalfindCards(document.getElementById("malfindWrap"), detail.malfind_hits || []);
  }

  // ---- 4. Malware Investigation View ----

  function renderMalwareView(detail) {
    const inv = detail.investigation;
    renderStatusBanners(document.getElementById("malwareBanner"), inv);
    const malFindings = detail.malware_findings || [];
    const dlls = detail.dll_entries || [];
    const malfind = detail.malfind_hits || [];
    const procs = detail.processes || [];

    document.getElementById("malTotal").textContent = String(malFindings.length);
    document.getElementById("malPaths").textContent = String(malFindings.filter((f) => ["file_path", "process_name"].includes(f.category)).length);
    document.getElementById("malDlls").textContent = String(malFindings.filter((f) => f.category === "dll").length);
    document.getElementById("malInjected").textContent = String(malfind.length);

    renderFindingCards(document.getElementById("malwareFindingsWrap"), malFindings);

    const flagged = new Set(malFindings.filter((f) => f.pid !== null).map((f) => Number(f.pid)));
    document.getElementById("malwarePathsWrap").innerHTML = procs.length
      ? `<table class="data-table"><thead><tr><th>PID</th><th>Process</th><th>Executable Path</th><th>Flag</th></tr></thead><tbody>
        ${procs.map((p) => `<tr class="${flagged.has(Number(p.pid)) ? "row-flagged" : ""}">
          <td><code>${p.pid}</code></td><td><strong>${escapeHtml(p.name)}</strong></td>
          <td style="font-size:11.5px;word-break:break-all;">${escapeHtml(p.image_path || "Unknown / Unavailable")}</td>
          <td>${flagged.has(Number(p.pid)) ? `<span class="badge badge-high">Suspicious</span>` : `<span class="badge badge-neutral">OK</span>`}</td>
        </tr>`).join("")}</tbody></table>`
      : `<div class="muted-text" style="padding:14px;">No processes extracted.</div>`;

    renderMalfindCards(document.getElementById("malwareMalfindWrap"), malfind);

    document.getElementById("malwareDllsWrap").innerHTML = dlls.length
      ? `<table class="data-table"><thead><tr><th>PID</th><th>Process</th><th>DLL</th><th>Path</th><th>Base</th></tr></thead><tbody>
        ${dlls.map((d) => `<tr><td><code>${d.pid}</code></td><td>${escapeHtml(d.process_name || "—")}</td><td><strong>${escapeHtml(d.dll_name || "—")}</strong></td><td style="font-size:11.5px;word-break:break-all;">${escapeHtml(d.dll_path || "—")}</td><td><code>${escapeHtml(d.base_addr || "—")}</code></td></tr>`).join("")}</tbody></table>`
      : `<div class="muted-text" style="padding:14px;">No DLL entries extracted.</div>`;
  }

  // ---- 5. Hacker Activity View ----

  function renderHackerView(detail) {
    const inv = detail.investigation;
    renderStatusBanners(document.getElementById("hackerBanner"), inv);
    const hckFindings = detail.hacker_findings || [];
    const procs = detail.processes || [];
    const nets = detail.network_connections || [];
    const timeline = detail.timeline_events || [];

    document.getElementById("hckTotal").textContent = String(hckFindings.length);
    document.getElementById("hckCmd").textContent = String(hckFindings.filter((f) => ["powershell", "cmdline", "recon"].includes(f.category)).length);
    document.getElementById("hckNet").textContent = String(nets.length);
    document.getElementById("hckTimelineCount").textContent = String(timeline.length);

    renderFindingCards(document.getElementById("hackerFindingsWrap"), hckFindings);

    const flagged = new Set(hckFindings.filter((f) => f.pid !== null).map((f) => Number(f.pid)));
    const cmdProcs = procs.filter((p) => p.command_line);
    document.getElementById("hackerCmdlineWrap").innerHTML = cmdProcs.length
      ? `<table class="data-table"><thead><tr><th>PID</th><th>PPID</th><th>Process</th><th>Command-Line Artifact</th><th>Risk</th></tr></thead><tbody>
        ${cmdProcs.map((p) => `<tr class="${flagged.has(Number(p.pid)) ? "row-flagged" : ""}">
          <td><code>${p.pid}</code></td><td><code>${p.ppid}</code></td><td><strong>${escapeHtml(p.name)}</strong></td>
          <td><span class="cmdline-cell">${escapeHtml(p.command_line)}</span></td>
          <td>${flagged.has(Number(p.pid)) ? `<span class="badge badge-high">Flagged</span>` : `<span class="badge badge-neutral">Info</span>`}</td>
        </tr>`).join("")}</tbody></table>`
      : `<div class="muted-text" style="padding:14px;">No command-line artifacts extracted (cmdline plugin unavailable or empty).</div>`;

    renderTreeInto(document.getElementById("hackerTreeWrap"), detail.process_tree || [], flagged);

    const tlWrap = document.getElementById("hackerTimelineWrap");
    tlWrap.innerHTML = timeline.length
      ? timeline.map((ev) => {
          const sevL = String(ev.severity || "Info").toLowerCase();
          return `<div class="timeline-item sev-${sevL}">
            <div class="timeline-head">
              <span class="timeline-time">${escapeHtml(ev.event_time)}</span>
              <div><span class="badge badge-neutral">${escapeHtml(ev.event_type)}</span> ${ev.severity !== "Info" ? severityBadge(ev.severity) : ""}</div>
            </div>
            <div class="timeline-summary">${escapeHtml(ev.summary)}</div>
          </div>`;
        }).join("")
      : `<div class="muted-text">No timestamped timeline events extracted.</div>`;

    document.getElementById("hackerNetWrap").innerHTML = nets.length
      ? `<table class="data-table"><thead><tr><th>Proto</th><th>Local</th><th>Foreign</th><th>State</th><th>PID</th><th>Owner</th><th>Timestamp</th></tr></thead><tbody>
        ${nets.map((n) => `<tr class="${flagged.has(Number(n.pid)) ? "row-flagged" : ""}">
          <td><code>${escapeHtml(n.proto || "—")}</code></td>
          <td><code>${escapeHtml(`${n.local_addr || "*"}:${n.local_port ?? "*"}`)}</code></td>
          <td><code>${escapeHtml(`${n.foreign_addr || "*"}:${n.foreign_port ?? "*"}`)}</code></td>
          <td>${escapeHtml(n.state || "—")}</td><td><code>${n.pid ?? "—"}</code></td>
          <td><strong>${escapeHtml(n.owner || "—")}</strong></td><td>${escapeHtml(n.created || "—")}</td>
        </tr>`).join("")}</tbody></table>`
      : `<div class="muted-text" style="padding:14px;">No network connections extracted.</div>`;
  }

  // ---- 6. All Findings ----

  async function loadThreats() {
    const scope = document.getElementById("threatScopeSelect").value;
    const mod = document.getElementById("threatModuleSelect").value;
    const sev = document.getElementById("threatSeveritySelect").value;
    const rev = document.getElementById("threatReviewSelect").value;
    const params = { module: mod, severity: sev, review_status: rev };
    if (scope === "active" && state.activeInvId) params.investigation_id = state.activeInvId;
    else if (scope !== "active") params.source = scope;
    try {
      const data = await Api.listFindings(params);
      renderFindingCards(document.getElementById("findingsList"), data.findings || []);
    } catch (err) {
      showToast(`Failed to load findings: ${err.message}`, "error");
    }
  }

  function openReviewModal(finding) {
    state.reviewTarget = finding;
    document.getElementById("reviewModalSummary").textContent = `${finding.rule_id} — ${finding.title}`;
    document.getElementById("reviewStatusInput").value = finding.review_status || "Open";
    document.getElementById("reviewNotesInput").value = finding.analyst_notes || "";
    document.getElementById("reviewModal").classList.remove("hidden");
  }

  async function saveReviewModal() {
    if (!state.reviewTarget) return;
    const btn = document.getElementById("saveReviewBtn");
    btn.disabled = true;
    btn.textContent = "Saving...";
    try {
      await Api.updateFinding(
        state.reviewTarget.id,
        document.getElementById("reviewStatusInput").value,
        document.getElementById("reviewNotesInput").value
      );
      showToast("Review saved.", "success");
      document.getElementById("reviewModal").classList.add("hidden");
      if (state.activePage === "threats") loadThreats();
      else loadActiveDetailView(state.activePage);
    } catch (err) {
      showToast(`Save failed: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Save Review";
    }
  }

  // ---- Volatility / Integrity Actions ----

  async function runVolatilityAnalysis(invId) {
    if (!invId) return;
    const btns = [document.getElementById("btnRunVolAnalysis"), document.getElementById("btnRunAnalysisAfterUpload")].filter(Boolean);
    btns.forEach((b) => { b.disabled = true; b.dataset.orig = b.textContent; b.textContent = "Analyzing..."; });
    showToast("Running Volatility 3 (info, pslist, pstree, netscan, cmdline, dlllist, malfind)...", "info");
    try {
      const res = await Api.runAnalysis(invId);
      showToast(res.message, "success");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btns.forEach((b) => { b.disabled = false; if (b.dataset.orig) b.textContent = b.dataset.orig; });
    }
    await refreshInvestigationsList(invId);
    state.activeInvId = invId;
    navigate("analysis");
  }

  async function verifyInvIntegrity(invId) {
    if (!invId) return;
    const btns = [document.getElementById("btnVerifyIntegrity"), document.getElementById("btnVerifyAfterUpload")].filter(Boolean);
    btns.forEach((b) => { b.disabled = true; b.dataset.orig = b.textContent; b.textContent = "Verifying..."; });
    try {
      const res = await Api.verifyIntegrity(invId);
      showToast(res.message, res.verified ? "success" : "error");
      if (state.activePage === "analysis") loadActiveDetailView("analysis");
    } catch (err) {
      showToast(`Verify failed: ${err.message}`, "error");
    } finally {
      btns.forEach((b) => { b.disabled = false; if (b.dataset.orig) b.textContent = b.dataset.orig; });
    }
  }

  // ---- 7. AI Assistant ----

  async function loadAssistantPage() {
    const feed = document.getElementById("aiConversation");
    if (!state.activeInvId) {
      feed.innerHTML = `<div class="empty-chat">Select an investigation first (or load a Demo fixture).</div>`;
      return;
    }
    try {
      const data = await Api.getAiHistory(state.activeInvId);
      const list = data.interactions || [];
      if (!list.length) {
        feed.innerHTML = `<div class="empty-chat">No explanations yet for <code>${escapeHtml(state.activeInvId)}</code>. Click <strong>Generate Full Summary</strong>.</div>`;
        return;
      }
      feed.innerHTML = list.slice().reverse().map((item) => {
        const label = item.is_external_ai ? `External AI (${item.model_name})` : "Rule-Based Explanation Engine (No External AI Used)";
        return `<div class="chat-entry">
          <div class="chat-q">${escapeHtml(item.question)}</div>
          <div class="chat-a">
            <div class="chat-engine-meta">
              <span>Engine: <strong>${escapeHtml(label)}</strong></span>
              <span class="badge ${item.is_external_ai ? "badge-real" : "badge-demo"}">${item.is_external_ai ? "External AI" : "Rule-Based"}</span>
            </div>
            ${renderSimpleMarkdown(item.answer)}
            <div class="chat-disclaimer">${escapeHtml(item.disclaimer)}</div>
          </div>
        </div>`;
      }).join("");
      feed.scrollTop = feed.scrollHeight;
    } catch (err) {
      showToast(`AI history error: ${err.message}`, "error");
    }
  }

  async function sendAiPrompt(q = "") {
    if (!state.activeInvId) { showToast("Select an investigation first.", "warn"); return; }
    document.getElementById("btnSendAi").disabled = true;
    document.getElementById("btnGenerateSummary").disabled = true;
    try {
      await Api.aiAnalyze(state.activeInvId, q);
      document.getElementById("aiQuestionInput").value = "";
      await loadAssistantPage();
    } catch (err) {
      showToast(`Assistant error: ${err.message}`, "error");
    } finally {
      document.getElementById("btnSendAi").disabled = false;
      document.getElementById("btnGenerateSummary").disabled = false;
    }
  }

  // ---- 8. Reports ----

  async function loadReportsPage() {
    await refreshInvestigationsList(state.activeInvId);
    try {
      const data = await Api.listReports();
      const rows = data.reports || [];
      document.getElementById("reportsTableWrap").innerHTML = rows.length
        ? `<table class="data-table"><thead><tr><th>Report ID</th><th>Investigation</th><th>Source</th><th>Engine</th><th>Size</th><th>Generated</th><th>PDF</th></tr></thead><tbody>
          ${rows.map((r) => `<tr>
            <td><code>${escapeHtml(r.id)}</code></td><td><code>${escapeHtml(r.investigation_id)}</code></td>
            <td>${sourceBadge(r.is_demo)}</td><td>${escapeHtml(r.ai_engine_used)}</td>
            <td>${formatBytes(r.file_size)}</td><td>${formatDate(r.generated_at)}</td>
            <td><a class="btn btn-secondary btn-xs" href="/api/reports/${encodeURIComponent(r.id)}/download" download>Download PDF</a></td>
          </tr>`).join("")}</tbody></table>`
        : `<div class="muted-text" style="padding:18px;text-align:center;">No reports generated yet.</div>`;
    } catch (err) {
      showToast(`Reports error: ${err.message}`, "error");
    }
  }

  async function handleGenerateReport() {
    const invId = document.getElementById("reportInvSelect").value || state.activeInvId;
    if (!invId) { showToast("Select an investigation.", "warn"); return; }
    const btn = document.getElementById("btnGenerateReport");
    btn.disabled = true;
    btn.textContent = "Generating PDF...";
    try {
      const res = await Api.generateReport(invId);
      const r = res.report;
      const card = document.getElementById("latestReportCard");
      card.classList.remove("hidden");
      card.innerHTML = `<div class="integrity-header"><span class="badge badge-success">PDF Ready</span><span class="mono-tag">${escapeHtml(r.id)}</span></div>
        <div class="kv-list">
          <div><span>Investigation:</span><strong>${escapeHtml(r.investigation_id)}</strong></div>
          <div><span>Size:</span><strong>${formatBytes(r.file_size)}</strong></div>
          <div class="kv-full"><span>PDF SHA-256:</span><code class="hash-box">${escapeHtml(r.sha256_hash)}</code></div>
        </div>
        <a class="btn btn-primary btn-sm" href="${escapeHtml(res.download_url)}" download>Download PDF Now</a>`;
      showToast("PDF forensic report generated.", "success");
      loadReportsPage();
    } catch (err) {
      showToast(`Report failed: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Generate PDF Report";
    }
  }

  // ---- 9. History ----

  async function loadHistory() {
    const params = {
      search: document.getElementById("historySearch").value.trim(),
      source: document.getElementById("historySource").value,
      severity: document.getElementById("historySeverity").value,
      status: document.getElementById("historyStatus").value,
    };
    try {
      const data = await Api.listInvestigations(params);
      const items = data.investigations || [];
      const wrap = document.getElementById("historyTableWrap");
      if (!items.length) {
        wrap.innerHTML = `<div class="muted-text" style="padding:20px;text-align:center;">No investigations match filters.</div>`;
        return;
      }
      wrap.innerHTML = `<table class="data-table"><thead><tr><th>ID</th><th>File</th><th>Source</th><th>Status</th><th>P / N / DLL / MF</th><th>Mal / Hck</th><th>Risk</th><th>Actions</th></tr></thead><tbody>
        ${items.map((i) => `<tr>
          <td><code>${escapeHtml(i.id)}</code></td>
          <td title="${escapeHtml(i.original_filename)}">${escapeHtml(i.original_filename.slice(0, 24))}</td>
          <td>${sourceBadge(i.is_demo)}</td><td>${statusBadge(i.status)}</td>
          <td>${i.process_count} / ${i.network_count} / ${i.dll_count || 0} / ${i.malfind_count || 0}</td>
          <td>${i.malware_finding_count || 0} / ${i.hacker_finding_count || 0}</td>
          <td>${severityBadge(i.highest_severity)}</td>
          <td><div style="display:flex;gap:4px">
            <button class="btn btn-secondary btn-xs" data-hist-open="${escapeHtml(i.id)}">Open</button>
            <button class="btn btn-danger btn-xs" data-hist-del="${escapeHtml(i.id)}">Delete</button>
          </div></td>
        </tr>`).join("")}</tbody></table>`;

      wrap.querySelectorAll("[data-hist-open]").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.activeInvId = btn.dataset.histOpen;
          refreshInvestigationsList(state.activeInvId);
          navigate("analysis");
        });
      });
      wrap.querySelectorAll("[data-hist-del]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.dataset.histDel;
          if (!confirm(`Delete investigation ${id}?`)) return;
          try {
            await Api.deleteInvestigation(id);
            showToast(`Deleted ${id}.`, "success");
            if (state.activeInvId === id) state.activeInvId = null;
            await refreshInvestigationsList();
            loadHistory();
          } catch (err) {
            showToast(`Delete failed: ${err.message}`, "error");
          }
        });
      });
    } catch (err) {
      showToast(`History error: ${err.message}`, "error");
    }
  }

  // ---- Events ----

  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => navigate(b.dataset.page)));
    document.querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click", () => navigate(b.dataset.goto)));
    document.getElementById("menuToggle").addEventListener("click", () => {
      setSidebarOpen(!document.getElementById("sidebar").classList.contains("open"));
    });
    document.getElementById("sidebarBackdrop").addEventListener("click", () => setSidebarOpen(false));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        setSidebarOpen(false);
        document.getElementById("reviewModal").classList.add("hidden");
      }
    });
    document.getElementById("topbarUploadBtn").addEventListener("click", () => navigate("upload"));
    document.getElementById("globalInvSelect").addEventListener("change", (e) => {
      state.activeInvId = e.target.value || null;
      refreshInvestigationsList(state.activeInvId);
      if (["analysis", "malware", "hacker"].includes(state.activePage)) loadActiveDetailView(state.activePage);
      if (state.activePage === "threats") loadThreats();
      if (state.activePage === "assistant") loadAssistantPage();
    });

    document.querySelectorAll("[data-dash-source]").forEach((b) => b.addEventListener("click", () => {
      document.querySelectorAll("[data-dash-source]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.dashSource = b.dataset.dashSource;
      loadDashboard();
    }));
    document.getElementById("btnLoadDemo").addEventListener("click", (e) => handleLoadDemo("DEMO-SAMPLE-001", e.currentTarget));
    document.getElementById("btnLoadHackerDemo").addEventListener("click", (e) => handleLoadDemo("DEMO-HACKER-002", e.currentTarget));
    document.getElementById("btnRefreshDash").addEventListener("click", () => { refreshInvestigationsList(state.activeInvId); loadDashboard(); });

    const dz = document.getElementById("dropZone");
    const fi = document.getElementById("fileInput");
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fi.click(); }
    });
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => { e.preventDefault(); dz.classList.remove("dragover"); if (e.dataTransfer.files.length) setSelectedFile(e.dataTransfer.files[0]); });
    fi.addEventListener("change", () => { if (fi.files.length) setSelectedFile(fi.files[0]); });
    document.getElementById("btnClearFile").addEventListener("click", () => { fi.value = ""; setSelectedFile(null); });
    document.getElementById("btnStartUpload").addEventListener("click", startUpload);
    document.getElementById("btnCancelUpload").addEventListener("click", () => { if (state.uploadXhr) state.uploadXhr.abort(); });
    document.getElementById("btnRunAnalysisAfterUpload").addEventListener("click", () => runVolatilityAnalysis(state.activeInvId));
    document.getElementById("btnVerifyAfterUpload").addEventListener("click", () => verifyInvIntegrity(state.activeInvId));

    document.getElementById("btnUploadDemoJson").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const input = document.getElementById("demoJsonInput");
      if (!input.files || !input.files.length) { showToast("Choose a .json demo fixture file first.", "warn"); return; }
      btn.disabled = true;
      btn.textContent = "Loading...";
      try {
        const res = await Api.uploadDemoJson(input.files[0]);
        showToast(res.message, "success");
        input.value = "";
        await refreshInvestigationsList(res.investigation.id);
        navigate("malware");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Load JSON Fixture";
      }
    });

    document.querySelectorAll("[data-an-tab]").forEach((btn) => btn.addEventListener("click", () => {
      document.querySelectorAll("[data-an-tab]").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.anTab}`).classList.add("active");
    }));
    document.getElementById("analysisSearch").addEventListener("input", () => { if (state.activeDetail) renderAnalysisTables(state.activeDetail); });
    document.getElementById("btnExpandAll").addEventListener("click", () => {
      document.querySelectorAll("#pstreeContainer .tree-children").forEach((el) => el.classList.remove("collapsed"));
      document.querySelectorAll("#pstreeContainer .tree-toggle").forEach((el) => (el.textContent = "−"));
    });
    document.getElementById("btnCollapseAll").addEventListener("click", () => {
      document.querySelectorAll("#pstreeContainer .tree-children").forEach((el) => el.classList.add("collapsed"));
      document.querySelectorAll("#pstreeContainer .tree-toggle").forEach((el) => (el.textContent = "+"));
    });
    document.getElementById("btnVerifyIntegrity").addEventListener("click", () => verifyInvIntegrity(state.activeInvId));
    document.getElementById("btnRunVolAnalysis").addEventListener("click", () => runVolatilityAnalysis(state.activeInvId));
    document.getElementById("btnOpenMalwareMod").addEventListener("click", () => navigate("malware"));
    document.getElementById("btnOpenHackerMod").addEventListener("click", () => navigate("hacker"));
    document.getElementById("btnGoToReport").addEventListener("click", () => navigate("reports"));

    ["threatScopeSelect", "threatModuleSelect", "threatSeveritySelect", "threatReviewSelect"].forEach((id) => {
      document.getElementById(id).addEventListener("change", loadThreats);
    });
    document.getElementById("btnRefreshThreats").addEventListener("click", loadThreats);
    document.getElementById("closeReviewModal").addEventListener("click", () => document.getElementById("reviewModal").classList.add("hidden"));
    document.getElementById("cancelReviewBtn").addEventListener("click", () => document.getElementById("reviewModal").classList.add("hidden"));
    document.getElementById("saveReviewBtn").addEventListener("click", saveReviewModal);

    document.getElementById("btnGenerateSummary").addEventListener("click", () => sendAiPrompt(""));
    document.querySelectorAll(".chip-btn").forEach((c) => c.addEventListener("click", () => sendAiPrompt(c.dataset.prompt)));
    document.getElementById("aiForm").addEventListener("submit", (e) => { e.preventDefault(); sendAiPrompt(document.getElementById("aiQuestionInput").value.trim()); });

    document.getElementById("btnGenerateReport").addEventListener("click", handleGenerateReport);
    document.getElementById("btnRefreshReports").addEventListener("click", loadReportsPage);
    document.getElementById("historySearch").addEventListener("input", loadHistory);
    ["historySource", "historySeverity", "historyStatus"].forEach((id) => document.getElementById(id).addEventListener("change", loadHistory));
    document.getElementById("btnRefreshHistory").addEventListener("click", loadHistory);
  }

  async function init() {
    bindEvents();
    await loadSystemStatus();
    await refreshInvestigationsList();
    await loadDashboard();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

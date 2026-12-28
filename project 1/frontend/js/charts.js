/* ============================================================
   Zero-dependency SOC Canvas Charts (Crisp DPI, works offline)
   ============================================================ */

const Charts = (() => {
  function prepCanvas(canvas, logicalW, logicalH) {
    if (!canvas) return null;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = logicalW * dpr;
    canvas.height = logicalH * dpr;
    canvas.style.width = `${logicalW}px`;
    canvas.style.height = `${logicalH}px`;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, logicalW, logicalH);
    return ctx;
  }

  function roundRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  function drawDoughnut(canvas, legendEl, data) {
    const W = 200, H = 200;
    const ctx = prepCanvas(canvas, W, H);
    if (!ctx) return;
    const entries = [
      { label: "High Risk", value: data.High || 0, color: "#ef4444" },
      { label: "Medium Risk", value: data.Medium || 0, color: "#f59e0b" },
      { label: "Low Risk", value: data.Low || 0, color: "#38bdf8" },
    ];
    const total = entries.reduce((acc, e) => acc + e.value, 0);
    const cx = W / 2, cy = H / 2, r = 74, lw = 24;

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(148, 163, 184, 0.16)";
      ctx.lineWidth = lw;
      ctx.stroke();
    } else {
      let start = -Math.PI / 2;
      entries.forEach((e) => {
        if (e.value <= 0) return;
        const slice = (e.value / total) * Math.PI * 2;
        ctx.beginPath();
        ctx.arc(cx, cy, r, start, start + slice);
        ctx.strokeStyle = e.color;
        ctx.lineWidth = lw;
        ctx.stroke();
        start += slice;
      });
    }

    ctx.fillStyle = "#f1f5f9";
    ctx.font = "700 28px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(String(total), cx, cy - 6);
    ctx.fillStyle = "#94a3b8";
    ctx.font = "500 11px Segoe UI, sans-serif";
    ctx.fillText("Total Alerts", cx, cy + 16);

    if (legendEl) {
      legendEl.innerHTML = entries
        .map((e) => {
          const pct = total ? Math.round((e.value / total) * 100) : 0;
          return `<div class="legend-item">
            <span class="legend-swatch" style="background:${e.color}"></span>
            <span>${e.label}</span>
            <strong style="margin-left:auto;padding-left:12px">${e.value} (${pct}%)</strong>
          </div>`;
        })
        .join("");
    }
  }

  function drawTimelineStackedBar(canvas, timeline) {
    const W = 520, H = 225;
    const ctx = prepCanvas(canvas, W, H);
    if (!ctx) return;

    if (!timeline || timeline.length === 0) {
      ctx.fillStyle = "#64748b";
      ctx.font = "500 13px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("No analysed scans yet. Upload a dump or load Demo Mode fixtures.", W / 2, H / 2);
      return;
    }

    const pad = { top: 20, right: 16, bottom: 44, left: 36 };
    const plotW = W - pad.left - pad.right;
    const plotH = H - pad.top - pad.bottom;
    const maxVal = Math.max(4, ...timeline.map((t) => (t.high || 0) + (t.medium || 0) + (t.low || 0)));

    ctx.strokeStyle = "rgba(148,163,184,0.12)";
    ctx.lineWidth = 1;
    ctx.font = "500 11px Segoe UI, sans-serif";
    ctx.fillStyle = "#64748b";
    ctx.textAlign = "right";
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + (plotH * i) / 4;
      const val = Math.round(maxVal * (1 - i / 4));
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(W - pad.right, y);
      ctx.stroke();
      ctx.fillText(String(val), pad.left - 8, y + 4);
    }

    const slotW = plotW / timeline.length;
    const barW = Math.min(44, slotW * 0.56);

    timeline.forEach((item, idx) => {
      const x = pad.left + idx * slotW + (slotW - barW) / 2;
      let cursorY = pad.top + plotH;

      if (item.status === "error") {
        ctx.fillStyle = "rgba(239,68,68,0.28)";
        ctx.strokeStyle = "#ef4444";
        ctx.lineWidth = 1.5;
        ctx.setLineDash([4, 3]);
        ctx.fillRect(x, pad.top + plotH - 28, barW, 28);
        ctx.strokeRect(x, pad.top + plotH - 28, barW, 28);
        ctx.setLineDash([]);
        ctx.fillStyle = "#fca5a5";
        ctx.font = "700 9.5px Segoe UI, sans-serif";
        ctx.textAlign = "center";
        ctx.fillText("ERR", x + barW / 2, pad.top + plotH - 11);
      } else {
        [
          { val: item.low || 0, color: "#38bdf8" },
          { val: item.medium || 0, color: "#f59e0b" },
          { val: item.high || 0, color: "#ef4444" },
        ].forEach((seg) => {
          if (seg.val <= 0) return;
          const h = (seg.val / maxVal) * plotH;
          ctx.fillStyle = seg.color;
          ctx.fillRect(x, cursorY - h, barW, h);
          cursorY -= h;
        });
      }

      ctx.fillStyle = item.is_demo ? "#fcd34d" : item.status === "error" ? "#fca5a5" : "#94a3b8";
      ctx.font = "500 10px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText((item.label || item.id).slice(0, 12), x + barW / 2, H - 22);
      if (item.is_demo) {
        ctx.font = "600 9px Segoe UI, sans-serif";
        ctx.fillText("DEMO", x + barW / 2, H - 9);
      } else if (item.status === "error") {
        ctx.font = "600 9px Segoe UI, sans-serif";
        ctx.fillText("FAILED", x + barW / 2, H - 9);
      }
    });
  }

  function drawCategoryBars(canvas, catData) {
    const W = 380, H = 235;
    const ctx = prepCanvas(canvas, W, H);
    if (!ctx) return;

    const entries = [
      { key: "parent_child", label: "Parent-Child", color: "#8b5cf6" },
      { key: "process_name", label: "Malware Name", color: "#ef4444" },
      { key: "file_path", label: "File Path", color: "#f97316" },
      { key: "powershell", label: "PowerShell", color: "#ec4899" },
      { key: "cmdline", label: "CmdLine", color: "#a855f7" },
      { key: "malfind", label: "Malfind RWX", color: "#dc2626" },
      { key: "dll", label: "Susp. DLL", color: "#eab308" },
      { key: "network", label: "Network C2", color: "#38bdf8" },
    ];
    const maxVal = Math.max(1, ...entries.map((e) => catData[e.key] || 0));
    const leftPad = 104, rightPad = 32, barMaxW = W - leftPad - rightPad;
    const rowH = 26, startY = 12;

    entries.forEach((e, i) => {
      const y = startY + i * rowH;
      const val = catData[e.key] || 0;
      const barW = Math.max(val > 0 ? 5 : 0, (val / maxVal) * barMaxW);

      ctx.fillStyle = "#cbd5e1";
      ctx.font = "500 11px Segoe UI, sans-serif";
      ctx.textAlign = "right";
      ctx.fillText(e.label, leftPad - 10, y + 13);

      ctx.fillStyle = "rgba(148,163,184,0.12)";
      roundRect(ctx, leftPad, y + 3, barMaxW, 13, 5);
      ctx.fill();

      if (barW > 0) {
        ctx.fillStyle = e.color;
        roundRect(ctx, leftPad, y + 3, barW, 13, 5);
        ctx.fill();
      }

      ctx.fillStyle = "#f1f5f9";
      ctx.font = "700 11px Segoe UI, sans-serif";
      ctx.textAlign = "left";
      ctx.fillText(String(val), leftPad + barMaxW + 8, y + 13);
    });
  }

  return { drawDoughnut, drawTimelineStackedBar, drawCategoryBars };
})();

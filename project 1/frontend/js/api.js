/* ============================================================
   API Client Layer (Strictly same-origin, zero secrets in browser)
   ============================================================ */

const Api = (() => {
  async function request(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (options.body && typeof options.body === "object" && !(options.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }
    const resp = await fetch(url, { ...options, headers });
    let data = {};
    try {
      data = await resp.json();
    } catch {
      data = {};
    }
    if (!resp.ok) {
      const err = new Error(data.error || data.message || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  return {
    getSystemStatus: () => request("/api/system/status"),
    getDashboard: (source = "all") => request(`/api/dashboard?source=${encodeURIComponent(source)}`),

    // Demo Mode (Synthetic JSON Fixtures — strictly separated from real uploads)
    listDemoScenarios: () => request("/api/demo/scenarios"),
    loadDemoSample: (scenario_id = "DEMO-SAMPLE-001") =>
      request("/api/demo/load", { method: "POST", body: { scenario_id } }),
    uploadDemoJson: (file) => {
      const form = new FormData();
      form.append("file", file);
      return request("/api/demo/upload-json", { method: "POST", body: form });
    },

    listInvestigations: (params = {}) => {
      const q = new URLSearchParams();
      if (params.search) q.set("search", params.search);
      if (params.source) q.set("source", params.source);
      if (params.severity) q.set("severity", params.severity);
      if (params.status) q.set("status", params.status);
      return request(`/api/investigations?${q.toString()}`);
    },
    getInvestigation: (id) => request(`/api/investigations/${encodeURIComponent(id)}`),
    verifyIntegrity: (id) => request(`/api/investigations/${encodeURIComponent(id)}/verify`, { method: "POST" }),
    runAnalysis: (id) => request(`/api/investigations/${encodeURIComponent(id)}/analyze`, { method: "POST" }),
    deleteInvestigation: (id) => request(`/api/investigations/${encodeURIComponent(id)}`, { method: "DELETE" }),

    listFindings: (params = {}) => {
      const q = new URLSearchParams();
      if (params.investigation_id) q.set("investigation_id", params.investigation_id);
      if (params.severity) q.set("severity", params.severity);
      if (params.review_status) q.set("review_status", params.review_status);
      if (params.source) q.set("source", params.source);
      if (params.module) q.set("module", params.module);
      return request(`/api/findings?${q.toString()}`);
    },
    updateFinding: (id, review_status, analyst_notes) =>
      request(`/api/findings/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: { review_status, analyst_notes },
      }),

    aiAnalyze: (invId, question = "") =>
      request(`/api/ai/analyze/${encodeURIComponent(invId)}`, {
        method: "POST",
        body: { question },
      }),
    getAiHistory: (invId) => request(`/api/ai/history/${encodeURIComponent(invId)}`),

    listReports: (source = "all") => request(`/api/reports?source=${encodeURIComponent(source)}`),
    generateReport: (invId) => request(`/api/reports/generate/${encodeURIComponent(invId)}`, { method: "POST" }),

    uploadWithProgress(file, onProgress) {
      return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        const form = new FormData();
        form.append("file", file);

        const startedAt = Date.now();
        xhr.open("POST", "/api/upload", true);

        xhr.upload.addEventListener("progress", (evt) => {
          if (evt.lengthComputable && typeof onProgress === "function") {
            const elapsed = Math.max(0.1, (Date.now() - startedAt) / 1000);
            onProgress({
              loaded: evt.loaded,
              total: evt.total,
              percent: Math.round((evt.loaded / evt.total) * 100),
              speedBps: evt.loaded / elapsed,
            });
          }
        });

        xhr.onload = () => {
          let payload = {};
          try {
            payload = JSON.parse(xhr.responseText || "{}");
          } catch {
            payload = {};
          }
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(payload);
          } else {
            const err = new Error(payload.error || `Upload failed (${xhr.status})`);
            err.status = xhr.status;
            reject(err);
          }
        };

        xhr.onerror = () => reject(new Error("Network error during upload. Ensure Flask backend is running."));
        xhr.onabort = () => reject(new Error("Upload cancelled by user."));

        xhr.send(form);
        if (typeof onProgress === "function") onProgress({ xhr });
      });
    },
  };
})();

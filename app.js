(() => {
  const PII_PATTERNS = {
    email: /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/i,
    phone: /^(\+?\d[\d\s\-().]{7,16}\d)$/,
    pan_in: /^[A-Z]{5}\d{4}[A-Z]$/,
    ipv4: /^(\d{1,3}\.){3}\d{1,3}$/,
    card_like: /^(?:\d[ -]*?){13,16}$/
  };

  const SAMPLE_CSV = `customer_id,full_name,email,phone,age,annual_spend,post_outcome_score,outcome
101,Asha Rao,asha.rao@example.com,+91-9876543210,29,14500,0.92,1
102,Ravi Nair,ravi.nair@example.com,+91-9123456789,41,4200,0.12,0
103,Meera Das,,+91-9988776655,34,19800,0.89,1
104,Kiran Sen,kiran.sen@example.com,,26,3100,0.08,0
104,Kiran Sen,kiran.sen@example.com,,26,3100,0.08,0
105,Neha Verma,neha.v@example.com,+91-9001122334,38,22400,0.95,1
106,Arjun Mehta,,+91-9445566778,45,6700,0.18,0
107,Priya Iyer,priya.iyer@example.com,+91-9556677889,,16300,0.86,1`;

  let state = {
    name: "",
    rows: [],
    columns: [],
    flagged: {}
  };

  const $ = (id) => document.getElementById(id);

  function parseCSV(text) {
    const lines = text.trim().split(/\r?\n/).filter(Boolean);
    if (!lines.length) return { columns: [], rows: [] };
    const splitLine = (line) => {
      const out = []; let cur = ""; let q = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === '"') q = !q;
        else if (ch === ',' && !q) { out.push(cur.trim()); cur = ""; }
        else cur += ch;
      }
      out.push(cur.trim());
      return out;
    };
    const columns = splitLine(lines[0]);
    const rows = lines.slice(1).map((line) => {
      const vals = splitLine(line);
      const obj = {};
      columns.forEach((c, idx) => obj[c] = vals[idx] ?? "");
      return obj;
    });
    return { columns, rows };
  }

  function isNull(v) {
    return v === null || v === undefined || String(v).trim() === "" || ["na", "null", "nan", "none"].includes(String(v).trim().toLowerCase());
  }

  function inferType(col) {
    const nonNull = state.rows.map(r => r[col]).filter(v => !isNull(v));
    if (!nonNull.length) return "empty";
    const nums = nonNull.filter(v => !Number.isNaN(Number(v)));
    return nums.length / nonNull.length >= 0.8 ? "numeric" : "text";
  }

  function countDupes() {
    const seen = new Set();
    let dupes = 0;
    for (const r of state.rows) {
      const key = JSON.stringify(r);
      if (seen.has(key)) dupes++;
      else seen.add(key);
    }
    return dupes;
  }

  function pearson(colA, colB) {
    const pairs = [];
    for (const r of state.rows) {
      if (isNull(r[colA]) || isNull(r[colB])) continue;
      const a = Number(r[colA]), b = Number(r[colB]);
      if (!Number.isNaN(a) && !Number.isNaN(b)) pairs.push([a, b]);
    }
    if (pairs.length < 3) return null;
    const n = pairs.length;
    const meanA = pairs.reduce((s, p) => s + p[0], 0) / n;
    const meanB = pairs.reduce((s, p) => s + p[1], 0) / n;
    let num = 0, denA = 0, denB = 0;
    for (const [a, b] of pairs) {
      const da = a - meanA, db = b - meanB;
      num += da * db; denA += da * da; denB += db * db;
    }
    if (denA === 0 || denB === 0) return null;
    return num / Math.sqrt(denA * denB);
  }

  function scanPII() {
    const hits = {};
    for (const col of state.columns) {
      const colHits = {};
      for (const r of state.rows) {
        const raw = r[col];
        if (isNull(raw)) continue;
        const s = String(raw).trim();
        for (const [label, rx] of Object.entries(PII_PATTERNS)) {
          if (rx.test(s)) colHits[label] = (colHits[label] || 0) + 1;
        }
      }
      if (Object.keys(colHits).length > 0) hits[col] = colHits;
    }
    return { pii_columns: hits, total_flagged_columns: Object.keys(hits).length };
  }

  function getSummary() {
    const cols = state.columns.map(col => {
      const nulls = state.rows.filter(r => isNull(r[col])).length;
      return {
        column: col,
        type: inferType(col),
        null_count: nulls,
        null_pct: state.rows.length ? Number(((nulls / state.rows.length) * 100).toFixed(1)) : 0
      };
    });
    return {
      dataset: state.name,
      rows: state.rows.length,
      columns_count: state.columns.length,
      duplicate_rows: countDupes(),
      columns: cols,
      flagged: state.flagged
    };
  }

  function checkLeakage(targetCol) {
    if (!targetCol || !state.columns.includes(targetCol)) {
      return { error: "Target column not found." };
    }
    const correlations = [];
    for (const col of state.columns) {
      if (col === targetCol) continue;
      if (inferType(col) !== "numeric") continue;
      const r = pearson(col, targetCol);
      if (r === null) continue;
      correlations.push({
        column: col,
        r: Number(r.toFixed(4)),
        abs_r: Number(Math.abs(r).toFixed(4)),
        risk: Math.abs(r) >= 0.85 ? "HIGH" : Math.abs(r) >= 0.6 ? "MODERATE" : "LOW"
      });
    }
    correlations.sort((a, b) => b.abs_r - a.abs_r);
    return { target: targetCol, correlations };
  }

  function flagColumns(columns, reason) {
    columns.forEach(c => {
      if (state.columns.includes(c)) state.flagged[c] = reason;
    });
    render();
    return { flagged: state.flagged };
  }

  function exportRedactedCSV(mode = "mask") {
    if (!state.rows.length) return { status: "empty" };
    const flaggedSet = new Set(Object.keys(state.flagged));
    const keepCols = mode === "drop" ? state.columns.filter(c => !flaggedSet.has(c)) : state.columns;
    const out = [keepCols.join(",")];
    for (const r of state.rows) {
      out.push(keepCols.map(c => {
        const val = (mode === "mask" && flaggedSet.has(c)) ? "[REDACTED]" : String(r[c] ?? "");
        return val.includes(",") ? `"${val.replace(/"/g, '""')}"` : val;
      }).join(","));
    }
    const blob = new Blob([out.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `redacted_${state.name || "dataset"}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    return { status: "downloaded", mode, redacted_columns: [...flaggedSet], rows: state.rows.length };
  }

  function render() {
    const summary = getSummary();
    const pii = scanPII();
    const target = $("targetSelect").value;
    const leak = target ? checkLeakage(target) : { correlations: [] };
    const leakMap = {};
    (leak.correlations || []).forEach(c => leakMap[c.column] = c);

    $("kpiRows").textContent = summary.rows;
    $("kpiCols").textContent = summary.columns_count;
    $("kpiDupes").textContent = summary.duplicate_rows;
    $("kpiPII").textContent = pii.total_flagged_columns;
    $("datasetName").textContent = state.name ? `Loaded locally: ${state.name} (never uploaded)` : "No dataset loaded.";

    const tbody = $("auditBody");
    if (!summary.columns.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">Waiting for data...</td></tr>';
      return;
    }
    tbody.innerHTML = summary.columns.map(c => {
      const p = pii.pii_columns[c.column];
      const pText = p ? Object.entries(p).map(([k, v]) => `${k} (${v})`).join(", ") : "None";
      const l = leakMap[c.column];
      const lText = l ? `${l.abs_r} (${l.risk})` : "—";
      const isFlagged = Boolean(state.flagged[c.column]);
      let badge = '<span class="pill ok">Clean</span>';
      if (p || (l && l.risk === "HIGH") || isFlagged) badge = `<span class="pill bad">${isFlagged ? "Flagged" : "Critical"}</span>`;
      else if (c.null_pct >= 20 || (l && l.risk === "MODERATE")) badge = '<span class="pill warn">Review</span>';
      return `<tr><td><strong>${c.column}</strong></td><td>${c.type}</td><td>${c.null_pct}%</td><td>${pText}</td><td>${lText}</td><td>${badge}</td></tr>`;
    }).join("");
  }

  function populateTargetSelect() {
    const sel = $("targetSelect");
    const prev = sel.value;
    sel.innerHTML = '<option value="">Target column (leakage check)</option>';
    state.columns.filter(c => inferType(c) === "numeric").forEach(c => {
      const opt = document.createElement("option");
      opt.value = c;
      opt.textContent = `Target: ${c}`;
      sel.appendChild(opt);
    });
    if (prev && state.columns.includes(prev)) sel.value = prev;
    else if (state.columns.includes("outcome")) sel.value = "outcome";
  }

  function loadData(name, parsed) {
    state = { name, rows: parsed.rows, columns: parsed.columns, flagged: {} };
    const pii = scanPII();
    Object.keys(pii.pii_columns).forEach(c => state.flagged[c] = "PII detected");
    populateTargetSelect();
    const target = $("targetSelect").value;
    if (target) {
      checkLeakage(target).correlations.forEach(c => {
        if (c.risk === "HIGH") state.flagged[c.column] = `Leakage |r|=${c.abs_r}`;
      });
    }
    render();
    logMsg(`Loaded "${name}" (${state.rows.length} rows, ${state.columns.length} cols). Auto-flagged: ${Object.keys(state.flagged).join(", ") || "none"}.`);
  }

  function logMsg(msg) {
    const el = $("chatLog");
    el.textContent += `\n\n${msg}`;
    el.scrollTop = el.scrollHeight;
  }

  function localAnswer(q) {
    const s = q.toLowerCase();
    if (!state.rows.length && !s.includes("license") && !s.includes("mit") && !s.includes("cc-by")) {
      return "Load a CSV/JSON dataset first (or click 'Load Sample Dataset') so I can run deterministic local audits.";
    }
    if (s.includes("pii")) {
      const res = scanPII();
      return `[website_scan_pii_risks] Flagged ${res.total_flagged_columns} columns: ` + JSON.stringify(res.pii_columns, null, 2);
    }
    if (s.includes("leak")) {
      const target = $("targetSelect").value || "outcome";
      const res = checkLeakage(target);
      return `[website_check_target_leakage] Target="${target}": ` + JSON.stringify(res.correlations, null, 2);
    }
    if (s.includes("license") || s.includes("mit") || s.includes("cc-by") || s.includes("gpl") || s.includes("apache")) {
      return `[Peer preview: LicenseLens] Cross-origin call configured at https://ramo9892.github.io/licenselens/licenselens_checker. Attach the official runtime/ folder + API key to trigger the live consent card!`;
    }
    return `[website_get_dataset_summary] ` + JSON.stringify(getSummary(), null, 2);
  }

  // Expose for site-actions.js
  window.DataGuardApp = { getSummary, scanPII, checkLeakage, flagColumns, exportRedactedCSV };

  $("loadSampleBtn").onclick = () => loadData("sample_customer_leads.csv", parseCSV(SAMPLE_CSV));
  $("runAuditBtn").onclick = () => { render(); logMsg("Audit refreshed."); };
  $("targetSelect").onchange = () => render();
  $("exportMaskBtn").onclick = () => {
    const cols = Object.keys(state.flagged);
    if (!state.rows.length) return alert("Load a dataset first.");
    const ok = confirm(`Export redacted CSV?
Flagged columns to mask with [REDACTED]:
${cols.join(", ") || "None"}`);
    if (ok) logMsg(JSON.stringify(exportRedactedCSV("mask")));
  };
  $("fileInput").onchange = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        if (file.name.toLowerCase().endsWith(".json")) {
          const arr = JSON.parse(reader.result);
          const rows = Array.isArray(arr) ? arr : [arr];
          const columns = rows.length ? [...new Set(rows.flatMap(Object.keys))] : [];
          loadData(file.name, { columns, rows });
        } else {
          loadData(file.name, parseCSV(String(reader.result)));
        }
      } catch (err) {
        alert("Failed to parse file: " + err.message);
      }
    };
    reader.readAsText(file);
  };
  $("chatSend").onclick = () => {
    const q = $("chatInput").value.trim();
    if (!q) return;
    logMsg(`You: ${q}`);
    logMsg(`DataGuard: ${localAnswer(q)}`);
    $("chatInput").value = "";
  };
  $("chatInput").onkeydown = (e) => { if (e.key === "Enter") $("chatSend").click(); };
  $("saveKeyBtn").onclick = () => {
    localStorage.setItem("dg_router_url", $("routerUrl").value.trim());
    localStorage.setItem("dg_model_name", $("modelName").value.trim());
    if ($("apiKey").value.trim()) localStorage.setItem("dg_api_key", $("apiKey").value.trim());
    logMsg("BYOK settings saved to origin-scoped localStorage (never sent to peer sites).");
  };
  $("clearKeyBtn").onclick = () => {
    localStorage.removeItem("dg_api_key");
    $("apiKey").value = "";
    logMsg("API key cleared from localStorage.");
  };
})();

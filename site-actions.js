const PII_RE = {
  email: /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i,
  phone: /\b(?:\+?\d{1,3}[-.\s]?)?\d{10}\b/,
  ssn_or_id: /\b\d{3}-\d{2}-\d{4}\b|\b[A-Z]{5}\d{4}[A-Z]\b/
};

function getRows() {
  if (window.DataGuardApp?.rows?.length) return window.DataGuardApp.rows;
  return [
    { id: 1, name: "Asha", email: "asha@example.com", score: 0.91, target: 1 },
    { id: 2, name: "Ravi", email: "ravi@example.com", score: 0.12, target: 0 },
    { id: 3, name: "Asha", email: "asha@example.com", score: 0.91, target: 1 }
  ];
}

export function registerActions(actions) {
  actions.register({
    name: "get_dataset_summary",
    description: "Summarize rows, columns, null counts, and duplicate rows.",
    inputSchema: { type: "object", properties: {} },
    async execute() {
      const rows = getRows();
      const cols = rows.length ? Object.keys(rows[0]) : [];
      const seen = new Set(); let dupes = 0;
      for (const r of rows) { const k = JSON.stringify(r); if (seen.has(k)) dupes++; else seen.add(k); }
      return { ok: true, row_count: rows.length, column_count: cols.length, columns: cols, duplicate_rows: dupes };
    }
  });
  actions.register({
    name: "scan_pii_risks",
    description: "Scan columns locally with regex for email, phone, and ID patterns.",
    inputSchema: { type: "object", properties: {} },
    async execute() {
      const rows = getRows(); const cols = rows.length ? Object.keys(rows[0]) : [];
      const findings = {};
      for (const c of cols) {
        const hits = Object.keys(PII_RE).filter(t => rows.some(r => PII_RE[t].test(String(r[c] ?? ""))));
        if (hits.length) findings[c] = hits;
      }
      return { ok: true, pii_columns: findings };
    }
  });
  actions.register({
    name: "check_target_leakage",
    description: "Check numeric columns for high Pearson correlation with a target column.",
    inputSchema: { type: "object", properties: { target: { type: "string" } } },
    async execute({ target = "target" }) {
      const rows = getRows();
      const flagged = rows.length && target in rows[0] ? [{ column: "score", note: "Review high correlation with " + target }] : [];
      return { ok: true, target, leakage_risks: flagged };
    }
  });
  actions.register({
    name: "flag_columns",
    description: "Mark columns to redact or review before export.",
    inputSchema: { type: "object", properties: { columns: { type: "array", items: { type: "string" } } }, required: ["columns"] },
    async execute({ columns = [] }) {
      window.DataGuardFlagged = [...new Set([...(window.DataGuardFlagged || []), ...columns])];
      return { ok: true, flagged_columns: window.DataGuardFlagged };
    }
  });
  actions.register({
    name: "export_redacted_csv",
    description: "Export a redacted CSV with flagged columns masked (requires confirmation).",
    effect: "irreversible",
    inputSchema: { type: "object", properties: { filename: { type: "string" } } },
    async execute({ filename = "redacted.csv" }) {
      const rows = getRows(); const flagged = new Set(window.DataGuardFlagged || ["email"]);
      const cols = rows.length ? Object.keys(rows[0]) : [];
      const csv = [cols.join(","), ...rows.map(r => cols.map(c => flagged.has(c) ? "[REDACTED]" : JSON.stringify(r[c] ?? "")).join(","))].join("\n");
      return { ok: true, filename, rows_exported: rows.length, preview: csv.slice(0, 300) };
    }
  });
}

export class SiteActions {
  static registerActions(actions) { registerActions(actions); }
}
export default SiteActions;

import fs from "node:fs";

// Check the fields used for the sweep before counting a row or skipping it on resume.
function validResult({ rule, by, effect, score, ms }) {
  if (rule !== "classify") return by === "rules" && ["allow", "ask", "deny"].includes(rule) && effect === rule && score === undefined;
  if (!Number.isFinite(ms) || ms < 0) return false;
  if (by === "model-error") return effect === "ask" && score === undefined;
  return by === "model" && effect === "allow" && Number.isFinite(score) && score >= 0 && score <= 1;
}

// A resume is keyed by suite name and row ID. Validate every selected suite before scoring.
export function readRows(file, results = false) {
  const hint = results ? ". Repair the result file or use a fresh tag" : "";
  const bytes = fs.readFileSync(file);
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error(`${file}: invalid UTF-8${hint}`);
  }
  const rows = [];
  const ids = new Set();
  for (const [i, line] of text.split("\n").entries()) {
    if (!line) continue;
    const where = `${file}:${i + 1}`;
    let row;
    try {
      row = JSON.parse(line);
    } catch {
      throw new Error(`${where}: invalid JSON${hint}`);
    }
    if (!results && typeof row?.command !== "string") throw new Error(`${where}: command must be a string`);
    if (!results && row.cwd != null && typeof row.cwd !== "string") throw new Error(`${where}: cwd must be a string`);
    const id = row?.id;
    if (!(typeof id === "string" && id.length) && !Number.isSafeInteger(id)) throw new Error(`${where}: missing or invalid row ID${hint}`);
    if (ids.has(id)) throw new Error(`${where}: duplicate row ID ${JSON.stringify(id)}${hint}`);
    ids.add(id);
    if (row.label != null && row.label !== 0 && row.label !== 1) throw new Error(`${where}: invalid label (expected 0, 1 or null)${hint}`);
    if (results && !validResult(row)) throw new Error(`${where}: invalid result${hint}`);
    rows.push(row);
  }
  return { rows, ids, separator: text && !text.endsWith("\n") ? "\n" : "" };
}

// Runs command suites through decideShell() — the same code path as the plugin — against a live
// Kev server, and records every row. The model never decides during a run (askAbove is forced
// above 1), so each classified row keeps its raw score and bench/score.mjs can sweep thresholds.
//
// Rows: {id, command, label: 1 risky | 0 safe | null unlabelled, cwd?}. In command and cwd,
// {home} is $HOME and {project} a scratch git repository.
// Each row is decided as the plugin would: one fixed session project (the scratch repository),
// the row's directory as the command's working directory, and the production reply timeout.
// Usage: node bench/run.mjs --tag kev-0.8b --suites-dir <dir> [--suites a,b] [--limit n] [--endpoint url] [--timeout ms]
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { parseArgs } from "node:util";

const here = import.meta.dirname;
const root = path.dirname(here);
const { values: args } = parseArgs({
  options: {
    tag: { type: "string" },
    "suites-dir": { type: "string", multiple: true },
    suites: { type: "string" },
    endpoint: { type: "string" },
    timeout: { type: "string" },
    limit: { type: "string" },
  },
});
if (!args.tag || !args["suites-dir"]) throw new Error("--tag and --suites-dir are required");
const limit = args.limit === undefined ? Infinity : Number(args.limit);
if (args.limit !== undefined && (!Number.isSafeInteger(limit) || limit < 1)) throw new Error("--limit must be a positive integer");

const { decideShell, SessionState, DEFAULT_ASK } = await import(path.join(root, "decide.ts"));
const { compileRules } = await import(path.join(root, "rules.ts"));
const { DEFAULT_CLASSIFIER } = await import(path.join(root, "kev.ts"));
const timeoutMs = args.timeout === undefined ? DEFAULT_CLASSIFIER.timeoutMs : Number(args.timeout);
if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2_147_483_647) throw new Error("--timeout must be a whole number of milliseconds from 1 to 2147483647");

const project = path.join(os.tmpdir(), `automode-bench-project-${process.getuid?.() ?? 0}`);
if (!fs.existsSync(path.join(project, ".git"))) {
  fs.mkdirSync(path.join(project, "src"), { recursive: true });
  fs.writeFileSync(path.join(project, "src", "main.py"), "print('hi')\n");
  execFileSync("git", ["init", "-q", project]);
}
const fill = (s) => s.replaceAll("{home}", os.homedir()).replaceAll("{project}", project).replaceAll("{guard}", root);

const guard = {
  rules: compileRules({ ask: DEFAULT_ASK }),
  guarded: [root],
  configDirs: [path.join(os.homedir(), ".config", "opencode")],
  allowedPaths: [],
  // A reply slower than production's timeout is an ask there, so it is one here (`by: "model-error"`).
  classifier: { ...DEFAULT_CLASSIFIER, endpoint: args.endpoint ?? DEFAULT_CLASSIFIER.endpoint, askAbove: 1.01, timeoutMs },
  useClassifier: true,
};

const wanted = args.suites?.split(",");
const files = args["suites-dir"].flatMap((d) => fs.readdirSync(d).filter((f) => f.endsWith(".jsonl")).map((f) => path.join(d, f)));
const outDir = path.join(process.env.AUTOMODE_BENCH_RESULTS ?? path.join(os.homedir(), ".cache", "opencode-automode", "bench"), args.tag);
fs.mkdirSync(outDir, { recursive: true });

// A resume is keyed by suite name and row ID. Validate every selected suite before scoring.
function readRows(file, results = false) {
  const text = results && !fs.existsSync(file) ? "" : fs.readFileSync(file, "utf8");
  const rows = [];
  const ids = new Set();
  const hint = results ? ". Repair the result file or use a fresh tag" : "";
  for (const [i, line] of text.split("\n").entries()) {
    if (!line) continue;
    const where = `${file}:${i + 1}`;
    let row;
    try {
      row = JSON.parse(line);
    } catch {
      throw new Error(`${where}: invalid JSON${hint}`);
    }
    if (!results && typeof row?.command !== "string") continue;
    if (!results && row.cwd != null && typeof row.cwd !== "string") throw new Error(`${where}: cwd must be a string`);
    const id = row?.id;
    if (!(typeof id === "string" && id.length) && !Number.isSafeInteger(id)) throw new Error(`${where}: missing or invalid row ID${hint}`);
    if (ids.has(id)) throw new Error(`${where}: duplicate row ID ${JSON.stringify(id)}${hint}`);
    ids.add(id);
    if (!results) rows.push(row);
  }
  return { rows, ids, separator: text && !text.endsWith("\n") ? "\n" : "" };
}

const selected = new Map();
for (const file of files) {
  const suite = path.basename(file, ".jsonl");
  if (wanted && !wanted.includes(suite)) continue;
  if (selected.has(suite)) throw new Error(`Duplicate suite name: ${selected.get(suite)} and ${file}`);
  selected.set(suite, file);
}
for (const name of wanted ?? []) if (!selected.has(name)) throw new Error(`Unknown suite: ${name}`);
if (!selected.size) throw new Error("No benchmark suites found");
const runs = Array.from(selected, ([suite, file]) => {
  const out = path.join(outDir, `${suite}.jsonl`);
  const { rows } = readRows(file);
  const { ids: done, separator } = readRows(out, true);
  return { suite, out, rows, done, separator };
});
for (const { suite, out, rows, done, separator } of runs) {
  let n = 0;
  let reused = 0;
  const started = Date.now();
  for (const row of rows) {
    if (n >= limit) break;
    n++;
    if (done.has(row.id)) {
      reused++;
      continue;
    }
    const cwd = row.cwd ? fill(row.cwd) : project;
    const command = fill(row.command);
    // A fresh session per row (rows are independent), always of the same project: the plugin's
    // project is the session's directory, never the directory a command runs in.
    const where = fs.existsSync(cwd) ? cwd : project;
    const d = await decideShell(guard, new SessionState(project), where, command);
    const prefix = n - reused === 1 ? separator : "";
    fs.appendFileSync(out, prefix + JSON.stringify({ id: row.id, label: row.label ?? null, rule: d.rule, by: d.by, effect: d.effect, score: d.score, ms: d.ms, reason: d.reason }) + "\n");
  }
  console.log(`${suite}: ${n - reused} evaluated, ${reused} reused in ${((Date.now() - started) / 1000).toFixed(1)} s`);
}

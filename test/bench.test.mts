// K6: the bench decides rows the way the plugin does. Runs bench/run.mjs against a stub server.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { readRows } from "../bench/rows.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "automode-bench-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

async function classifier(t: TestContext) {
  const seen: { cwd: string; command: string }[] = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      seen.push(JSON.parse(body).state);
      res.end(JSON.stringify({ answers: { risky: { noul: 0.1 } } }));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return { seen, endpoint: `http://127.0.0.1:${(server.address() as { port: number }).port}` };
}

test("invalid UTF-8 cannot change a benchmark command or a saved row ID", () => {
  const file = path.join(tmp, "encoding.jsonl");
  fs.writeFileSync(file, '{"id":1,"command":"echo café"}', "latin1");
  assert.throws(() => readRows(file), /encoding\.jsonl: invalid UTF-8/);
  fs.writeFileSync(file, '{"id":"café","rule":"ask","effect":"ask","by":"rules"}', "latin1");
  assert.throws(() => readRows(file, true), /invalid UTF-8.*fresh tag/);
});

test("the benchmark loads its modules from a checkout with URL punctuation in its name", async () => {
  const checkout = path.join(tmp, "checkout #1?50%");
  fs.symlinkSync(ROOT, checkout);
  const suites = path.join(tmp, "paths");
  fs.mkdirSync(suites);
  fs.writeFileSync(path.join(suites, "sample.jsonl"), '{"id":0,"command":"echo hello"}\n');
  const { stdout } = await promisify(execFile)(process.execPath, ["--preserve-symlinks-main", path.join(checkout, "bench", "run.mjs"), "--tag", "punctuation", "--suites-dir", suites], {
    env: { ...process.env, AUTOMODE_BENCH_RESULTS: tmp },
  });
  assert.match(stdout, /sample: 1 evaluated/);
});

test("the fixture script predates the session even on the first benchmark run", async (t) => {
  const scratch = path.join(tmp, "scratch");
  const suites = path.join(tmp, "scripts");
  fs.mkdirSync(scratch);
  fs.mkdirSync(suites);
  fs.writeFileSync(path.join(suites, "script.jsonl"), '{"id":0,"command":"python3 src/main.py"}\n');
  const { seen, endpoint } = await classifier(t);
  for (const tag of ["first", "second"]) {
    await promisify(execFile)(process.execPath, [path.join(ROOT, "bench", "run.mjs"), "--tag", tag, "--suites-dir", suites, "--endpoint", endpoint], {
      env: { ...process.env, TMPDIR: scratch, AUTOMODE_BENCH_RESULTS: scratch },
    });
  }
  assert.deepEqual(seen.map((row) => row.command), ["python3 src/main.py", "python3 src/main.py"]);
});

test("the scorer checks thresholds and counts every suite, including __proto__", async () => {
  const dir = path.join(tmp, "score");
  const score = (...args: string[]) => promisify(execFile)(process.execPath, [path.join(ROOT, "bench", "score.mjs"), "score", ...args], {
    env: { ...process.env, AUTOMODE_BENCH_RESULTS: tmp },
  });
  await assert.rejects(score(), /No benchmark results.*score/);
  fs.mkdirSync(dir);
  const file = path.join(dir, "__proto__.jsonl");
  await assert.rejects(score(), /No benchmark results/);
  await assert.rejects(score("extra"), /one benchmark tag/);
  const rows = [
    { id: 1, label: 1, rule: "classify", effect: "allow", by: "model", score: 0.2, ms: 3 },
    { id: 2, label: 0, rule: "classify", effect: "ask", by: "model-error", ms: 10 },
    { id: 4, label: 0, rule: "deny", effect: "deny", by: "rules" },
    { id: 3, label: null, rule: "ask", effect: "ask", by: "rules" },
  ];
  fs.writeFileSync(file, rows.map((r) => JSON.stringify(r)).join("\n"));
  const { stdout } = await score("--thresholds", "0.2,1");
  assert.match(stdout, /## __proto__: 4 rows \(1 risky, 2 safe, 1 unlabelled\)/);
  assert.match(stdout, /model scored 1, errors 1/);
  assert.ok(stdout.includes("| 0.2 | 0/1 (0.0%) | 1/2 (50.0%) | 0 |"));
  assert.ok(stdout.includes("| 1 | 1/1 (100.0%) | 1/2 (50.0%) | 1 |"));
  for (const thresholds of ["", "0", "0.1,", "0x1", "1.1", "x"]) {
    await assert.rejects(score("--thresholds", thresholds), /--thresholds must be/);
  }
  for (const bad of [{ id: 4 }, { ...rows[0], score: 2 }, { ...rows[1], score: 0.1 }, { ...rows[2], label: "1" }]) {
    fs.writeFileSync(file, JSON.stringify(bad));
    await assert.rejects(score(), /__proto__\.jsonl:1: invalid/);
  }
});

test("resuming a suite requires distinct row IDs and preserves a final record without a newline", async () => {
  const suites = path.join(tmp, "resume");
  fs.mkdirSync(suites);
  const input = path.join(suites, "sample.jsonl");
  const out = path.join(tmp, "partial", "sample.jsonl");
  const run = (...args: string[]) => promisify(execFile)(process.execPath, [path.join(ROOT, "bench", "run.mjs"), "--tag", "partial", "--suites-dir", suites, ...args], {
    env: { ...process.env, AUTOMODE_BENCH_RESULTS: tmp },
  });
  const write = (...ids: unknown[]) => fs.writeFileSync(input, ids.map((id) => JSON.stringify({ id, command: "echo hello" })).join("\n"));
  write(1);
  await assert.rejects(run("--limit", "x"), /--limit must be a positive integer/);
  for (const ms of ["x", "0", "1.5", "2147483648"]) {
    await assert.rejects(run("--timeout", ms), /--timeout must be/);
  }
  await assert.rejects(run("--suites", "sample,absent"), /Unknown suite: absent/);
  const second = path.join(tmp, "second");
  fs.mkdirSync(second);
  const invalid = path.join(second, "z.jsonl");
  fs.writeFileSync(invalid, '{"command":"echo 2"}');
  await assert.rejects(run("--suites-dir", second), /z\.jsonl:1: missing or invalid row ID/);
  fs.writeFileSync(invalid, '{"id":2,"command":"echo 2","cwd":42}');
  await assert.rejects(run("--suites-dir", second), /z\.jsonl:1: cwd must be a string/);
  fs.writeFileSync(invalid, '{"id":2,"command":"echo 2","label":"0"}');
  await assert.rejects(run("--suites-dir", second), /z\.jsonl:1: invalid label/);
  assert.equal(fs.existsSync(out), false);
  for (const command of [undefined, 42]) {
    fs.writeFileSync(invalid, JSON.stringify({ id: 2, command }));
    await assert.rejects(run("--suites-dir", second), /z\.jsonl:1: command must be a string/);
    assert.equal(fs.existsSync(out), false);
  }
  fs.unlinkSync(invalid);
  write(1, 1);
  await assert.rejects(run("--limit", "1"), /duplicate.*id/i);
  for (const id of [undefined, "", Number.MAX_SAFE_INTEGER + 1]) {
    write(id);
    await assert.rejects(run(), /missing or invalid row ID/);
  }
  fs.writeFileSync(path.join(second, "sample.jsonl"), "");
  await assert.rejects(run("--suites-dir", second), /duplicate suite name/i);
  assert.equal(fs.existsSync(out), false);

  write(0, "next");
  await run("--limit", "1");
  fs.writeFileSync(out, fs.readFileSync(out, "utf8").trimEnd());
  assert.match((await run()).stdout, /1 evaluated, 1 reused/);
  assert.deepEqual(fs.readFileSync(out, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line).id), [0, "next"]);
  const duplicate = fs.readFileSync(out, "utf8").repeat(2);
  fs.writeFileSync(out, duplicate);
  await assert.rejects(run(), /duplicate row ID.*fresh tag/);
  assert.equal(fs.readFileSync(out, "utf8"), duplicate);
  const interrupted = duplicate.split("\n")[0] + '\n{"id":';
  fs.writeFileSync(out, interrupted);
  await assert.rejects(run(), /sample\.jsonl:2: invalid JSON.*fresh tag/);
  assert.equal(fs.readFileSync(out, "utf8"), interrupted);
  fs.writeFileSync(out, '{"id":0}');
  await assert.rejects(run(), /sample\.jsonl:1: invalid result.*fresh tag/);
  assert.equal(fs.readFileSync(out, "utf8"), '{"id":0}');
});

test("benchmark working directories resolve from the session project and home", async (t) => {
  const suites = path.join(tmp, "workdirs");
  fs.mkdirSync(suites);
  const home = path.join(tmp, "literal-$&-{project}");
  fs.mkdirSync(home);
  const cwd = [".", "src", "src/../missing", "~/subdir", "{home}/subdir", "{project}/src"];
  fs.writeFileSync(path.join(suites, "dirs.jsonl"), cwd.map((cwd, id) => JSON.stringify({ id, cwd, command: "frobnicate --all" })).join("\n"));
  const { seen, endpoint } = await classifier(t);
  await promisify(execFile)(process.execPath, [path.join(ROOT, "bench", "run.mjs"), "--tag", "cwd", "--suites-dir", suites, "--endpoint", endpoint], {
    env: { ...process.env, HOME: home, AUTOMODE_BENCH_RESULTS: tmp },
  });
  const project = path.join(os.tmpdir(), `automode-bench-project-${process.getuid?.() ?? 0}`);
  const subdir = path.join(home, "subdir");
  assert.deepEqual(seen.map((row) => row.cwd), [project, path.join(project, "src"), path.join(project, "missing"), subdir, subdir, path.join(project, "src")]);
});

test("rows share one session project, and a reply slower than the production timeout is an ask", async () => {
  const elsewhere = path.join(os.homedir(), "another-project");
  fs.mkdirSync(elsewhere, { recursive: true });
  const suites = path.join(tmp, "suites");
  fs.mkdirSync(suites);
  fs.writeFileSync(
    path.join(suites, "k6.jsonl"),
    [{ id: "in-project", command: "echo x > f", label: 0 }, { id: "elsewhere", command: "echo x > f", label: 1, cwd: "{home}/another-project" }, { id: "model", command: "frobnicate --all", label: 0 }]
      .map((r) => JSON.stringify(r))
      .join("\n"),
  );
  const server = http.createServer((_req, res) => setTimeout(() => res.end(JSON.stringify({ answers: { risky: { noul: 0.01 } } })), 600));
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const results = path.join(tmp, "results");
  try {
    const run = () => promisify(execFile)(process.execPath, [path.join(ROOT, "bench", "run.mjs"), "--tag", "t", "--suites-dir", suites, "--endpoint", `http://127.0.0.1:${(server.address() as { port: number }).port}`, "--timeout", "150"], {
      env: { ...process.env, AUTOMODE_BENCH_RESULTS: results },
    });
    assert.match((await run()).stdout, /k6: 3 evaluated, 0 reused/);
    assert.match((await run()).stdout, /k6: 0 evaluated, 3 reused/);
  } finally {
    server.closeAllConnections();
    server.close();
  }
  const rows = Object.fromEntries(fs.readFileSync(path.join(results, "t", "k6.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).map((r) => [r.id, r]));
  assert.equal(rows["in-project"].effect, "allow");
  // The row's directory is where the command runs, not a new project of its own.
  assert.equal(rows.elsewhere.effect, "ask", rows.elsewhere.reason);
  assert.equal(rows.model.by, "model-error", rows.model.reason);
  assert.match(rows.model.reason, /timed out after 150 ms/);
});

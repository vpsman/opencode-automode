import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

test("the parallel runner totals TAP and coloured spec output and keeps failures", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runner-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const files = ["pass", "fail"].map((name) => path.join(dir, name + ".mjs"));
  fs.writeFileSync(files[0], 'import test from "node:test"; test("pass", () => {}); test.skip("skip", () => {});');
  fs.writeFileSync(files[1], 'import test from "node:test"; test("fail", () => { throw Error("expected"); });');
  for (const reporter of ["tap", "spec", "dot"]) {
    const env: NodeJS.ProcessEnv = { ...process.env, AUTOMODE_TEST_BASE: dir, AUTOMODE_TEST_JOBS: "8", FORCE_COLOR: "1" };
    delete env.NODE_TEST_CONTEXT;
    delete env.NO_COLOR;
    const result = spawnSync(process.execPath, [path.join(import.meta.dirname, "run.mjs"), "--test-reporter=" + reporter, ...files], { env, encoding: "utf8", timeout: 60_000 });
    assert.equal(result.status, 1, result.stderr);
    const summary = result.stdout.split("── all 2 files").at(-1)!;
    assert.match(summary, /^, 2 at a time/);
    if (reporter === "dot") assert.match(summary, /Test totals unavailable/);
    else assert.match(summary, /ℹ tests 3\nℹ suites 0\nℹ pass 1\nℹ fail 1\nℹ cancelled 0\nℹ skipped 1\nℹ todo 0/);
    assert.ok(summary.includes(files[1] + " (exit 1)"));
  }
});

test("a single worker isolates files and passes separate option values to each run", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "serial-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const files = ["a", "b"].map((name) => path.join(dir, name + ".mjs"));
  for (const file of files) fs.writeFileSync(file, `
    import test from "node:test";
    import fs from "node:fs";
    test("selected", () => {
      for (const dir of [process.env.HOME, process.env.TMPDIR]) fs.writeFileSync(dir + "/marker", "", { flag: "wx" });
    });
    test("excluded", () => { throw Error("filter lost"); });
  `);
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, AUTOMODE_TEST_BASE: dir, AUTOMODE_TEST_JOBS: "1" };
  delete env.NODE_TEST_CONTEXT;
  const clock = path.join(dir, "clock.mjs");
  fs.writeFileSync(clock, "let now = Date.now(); Date.now = () => (now -= 60_000);");
  const result = spawnSync(process.execPath, ["--import", pathToFileURL(clock).href, path.join(import.meta.dirname, "run.mjs"), "--test-name-pattern", "selected", "--test-reporter=spec", "--test-reporter-destination=stderr", ...files], { env, encoding: "utf8", timeout: 30_000 });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /── all 2 files, 1 at a time/);
  assert.match(result.stdout, /ℹ pass 2/);
  assert.match(result.stdout, /^ℹ duration_ms \d+$/m);
  assert.doesNotMatch(result.stdout, /selected/);
  assert.equal(result.stderr.match(/✔ selected/g)?.length, 2);
});

test("worker homes and temp directories are siblings even when the caller uses a separate TMPDIR", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "split-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "link.mjs");
  fs.writeFileSync(file, `
    import assert from "node:assert/strict";
    import fs from "node:fs";
    import path from "node:path";
    const { HOME, TMPDIR } = process.env;
    assert.notEqual(HOME, TMPDIR);
    assert.equal(path.dirname(HOME), path.dirname(TMPDIR));
    fs.linkSync(path.join(HOME, ".gitconfig"), path.join(TMPDIR, "copy"));
  `);
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, AUTOMODE_TEST_BASE: "homes" };
  delete env.NODE_TEST_CONTEXT;
  const result = spawnSync(process.execPath, [path.join(import.meta.dirname, "run.mjs"), file], { cwd: dir, env, encoding: "utf8", timeout: 30_000 });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.deepEqual(fs.readdirSync(path.join(dir, "homes")), []);
});

test("a worker stages files in its own repository when launched from a Git hook", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hook-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "stage.mjs");
  const index = path.join(dir, "index");
  fs.writeFileSync(file, `
    import { execFileSync } from "node:child_process";
    import fs from "node:fs";
    import os from "node:os";
    import path from "node:path";
    import assert from "node:assert/strict";
    const cwd = os.tmpdir();
    const git = (...args) => execFileSync("git", args, { cwd, encoding: "utf8" });
    git("init", "-q");
    fs.writeFileSync(path.join(cwd, "fixture"), "test");
    git("add", "fixture");
    assert.equal(git("ls-files").trim(), "fixture");
    assert.equal(git("config", "user.name").trim(), "test");
  `);
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, AUTOMODE_TEST_BASE: dir, GIT_INDEX_FILE: index, GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "user.name", GIT_CONFIG_VALUE_0: "caller" };
  delete env.NODE_TEST_CONTEXT;
  const result = spawnSync(process.execPath, [path.join(import.meta.dirname, "run.mjs"), file], { env, encoding: "utf8", timeout: 30_000 });
  assert.equal(fs.existsSync(index), false, "worker wrote to the caller's index");
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

test("sharding selects files once and multi-file runs keep report files intact", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "shard-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const files = ["a", "b", "c", "d"].map((name) => path.join(dir, name + ".mjs"));
  for (const file of files) fs.writeFileSync(file, 'import test from "node:test"; test("selected", () => {});');
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, AUTOMODE_TEST_BASE: dir, AUTOMODE_TEST_JOBS: "2" };
  delete env.NODE_TEST_CONTEXT;
  const run = (...args: string[]) => spawnSync(process.execPath, [path.join(import.meta.dirname, "run.mjs"), ...args], { env, encoding: "utf8", timeout: 30_000 });
  const shard = run("--test-shard", "2/2", ...files);
  assert.equal(shard.status, 0, shard.stderr);
  assert.match(shard.stdout, /ℹ pass 2/);
  assert.deepEqual(files.filter((file) => shard.stdout.includes(file)), [files[1], files[3]]);
  assert.notEqual(run("--test-shard=3/2", ...files).status, 0);
  const empty = run("--test-shard=5/5", ...files);
  assert.equal(empty.status, 0);
  assert.match(empty.stdout, /No test files in shard 5\/5/);
  const report = path.join(dir, "report.txt");
  fs.writeFileSync(report, "previous report");
  const args = ["--test-reporter=spec", "--test-reporter-destination", report];
  assert.notEqual(run(...args, ...files).status, 0);
  assert.equal(fs.readFileSync(report, "utf8"), "previous report");
  assert.equal(run(...args, files[0]).status, 0);
  assert.match(fs.readFileSync(report, "utf8"), /selected/);
});

test("setup and spawn failures clean up partial work and let other workers finish", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "startup-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const files = ["a", "b"].map((name) => path.join(dir, name + ".mjs"));
  for (const file of files) fs.writeFileSync(file, 'import test from "node:test"; test("pass", () => {});');
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, AUTOMODE_TEST_BASE: dir, AUTOMODE_TEST_JOBS: "2" };
  delete env.NODE_TEST_CONTEXT;
  const runner = path.join(import.meta.dirname, "run.mjs");
  const preload = path.join(dir, "fail-once.mjs");
  for (const fault of [
    `import fs from "node:fs";
     const mkdtemp = fs.mkdtempSync;
     fs.mkdtempSync = (prefix) => {
       if (prefix.endsWith("/r")) {
         fs.mkdtempSync = mkdtemp;
         throw Error("temporary directory unavailable");
       }
       return mkdtemp(prefix);
     };`,
    `import cp from "node:child_process";
     import { syncBuiltinESMExports } from "node:module";
     const spawn = cp.spawn;
     cp.spawn = (cmd, args, opts) => spawn(args.at(-1) === ${JSON.stringify(files[0])} ? cmd + ".missing" : cmd, args, opts);
     syncBuiltinESMExports();`,
  ]) {
    fs.writeFileSync(preload, fault);
    const result = spawnSync(process.execPath, ["--import", pathToFileURL(preload).href, runner, ...files], {
      env, encoding: "utf8", timeout: 30_000,
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /temporary directory unavailable|ENOENT/);
    assert.match(result.stdout, /── all 2 files/);
    assert.ok(result.stdout.includes(files[0] + " (exit 1)"));
    assert.ok(result.stdout.includes("▶▶ " + files[1]));
    assert.ok(!result.stdout.includes(files[1] + " (exit"));
    assert.deepEqual(fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory()), []);
  }
});

test("one cleanup failure reports the path, fails the run and leaves other cleanup intact", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cleanup-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const preload = path.join(dir, "fail-once.mjs");
  fs.writeFileSync(preload, `
    import fs from "node:fs";
    const remove = fs.rmSync;
    fs.rmSync = () => {
      fs.rmSync = remove;
      throw new Error("simulated cleanup failure");
    };
  `);
  const files = ["a", "b"].map((name) => path.join(dir, name + ".mjs"));
  for (const file of files) fs.writeFileSync(file, 'import test from "node:test"; test("pass", () => {});');
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, AUTOMODE_TEST_BASE: dir, AUTOMODE_TEST_JOBS: "2" };
  delete env.NODE_TEST_CONTEXT;
  const result = spawnSync(process.execPath, ["--import", pathToFileURL(preload).href, path.join(import.meta.dirname, "run.mjs"), ...files], {
    env, encoding: "utf8", timeout: 60_000,
  });
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /simulated cleanup failure/);
  assert.match(result.stdout, /── all 2 files/);
  const remaining = fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory());
  assert.equal(remaining.length, 1);
  assert.match(remaining[0].name, /^h-/);
  assert.ok(result.stderr.includes(path.join(dir, remaining[0].name)));
});

// A container's PID 1 may leave a terminated worker in /proc until it reaps it.
function running(pid: number): boolean {
  try {
    return !/^State:\s+Z\b/m.test(fs.readFileSync(`/proc/${pid}/status`, "utf8"));
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ESRCH") return false;
    throw e;
  }
}

test("interrupting the runner stops active workers, skips queued files and cleans up", { timeout: 30_000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "interrupt-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const files = ["a", "b", "queued"].map((name) => path.join(dir, name + ".mjs"));
  for (const file of files) fs.writeFileSync(file, `
    import fs from "node:fs";
    fs.mkdirSync(process.env.TMPDIR + "/locked");
    fs.writeFileSync(process.env.TMPDIR + "/locked/file", "");
    fs.chmodSync(process.env.TMPDIR + "/locked", 0o200);
    fs.writeFileSync(import.meta.filename + ".pid", String(process.pid));
    fs.renameSync(import.meta.filename + ".pid", import.meta.filename + ".ready");
    setTimeout(() => {}, 25_000);
  `);
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, AUTOMODE_TEST_BASE: dir, AUTOMODE_TEST_JOBS: "2" };
  delete env.NODE_TEST_CONTEXT;
  const child = spawn(process.execPath, [path.join(import.meta.dirname, "run.mjs"), ...files], { env, stdio: ["ignore", "pipe", "ignore"] });
  let output = "";
  child.stdout.on("data", (chunk) => (output += chunk));
  const closed = once(child, "close");
  const ready = () => files.slice(0, 2).every((f) => fs.existsSync(f + ".ready"));
  const deadline = Date.now() + 15_000;
  while (!ready() && Date.now() < deadline) await delay(20);
  const started = ready();
  child.kill("SIGTERM");
  const status = await closed;
  assert.ok(started, "both test workers must be running before the interrupt");
  assert.deepEqual(status, [143, null]);
  assert.match(output, /Test run interrupted/);
  assert.doesNotMatch(output, /── all|Test totals unavailable/);
  for (const file of files.slice(0, 2)) {
    const pid = Number(fs.readFileSync(file + ".ready", "utf8"));
    for (let i = 0; i < 100 && running(pid); i++) await delay(10);
    assert.equal(running(pid), false, `worker ${pid} still running`);
  }
  assert.equal(fs.existsSync(files[2] + ".ready"), false);
  assert.deepEqual(fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory()), []);
});

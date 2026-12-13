// Runs the test files with a throwaway home: nothing is read from or written to the real
// $HOME, the global git config, the user's runtime directory or their ssh agent.
//
// The home cannot live in /tmp (the rules treat temp directories as writable project space), so
// it is made under ~/.cache/automode-tests (or $AUTOMODE_TEST_BASE) and removed after. The name
// must not hold "opencode-automode": a default ask rule matches that, so every tested command that
// expands $HOME would ask for that reason alone.
//
// Several files run at once, each in a process of its own with a home and a temp directory of its
// own (the files keep state in both: the plugin's state directory, its resume file, the session
// moments, the scratch repositories the sandbox plans scan): $AUTOMODE_TEST_JOBS of them (default:
// half the processors, at most 8). Each file's output is printed whole when it is over, and the
// counts of all of them at the end. AUTOMODE_TEST_JOBS=1 runs them one after another, as before.
// Usage: node test/run.mjs [test files...]
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { stripVTControlCharacters } from "node:util";

const root = path.dirname(import.meta.dirname);
const base = path.resolve(process.env.AUTOMODE_TEST_BASE || path.join(os.homedir(), ".cache", "automode-tests"));
fs.mkdirSync(base, { recursive: true });

// A test interrupted while checking an unreadable directory cannot restore its mode.
// Only repair directories in this worker's throwaway trees, leaving files and links alone.
function removeTree(dir) {
  const options = { recursive: true, force: true, maxRetries: 5, retryDelay: 20 };
  try {
    fs.rmSync(dir, options);
  } catch (e) {
    if (e.code !== "EACCES") throw e;
    const restore = (d) => {
      fs.chmodSync(d, 0o700);
      for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
        if (entry.isDirectory()) restore(path.join(d, entry.name));
      }
    };
    restore(dir);
    fs.rmSync(dir, options);
  }
}

let cleanupStatus = 0;
// A throwaway home and a separate temp directory for one process.
function world(created) {
  const home = fs.mkdtempSync(path.join(base, "h-"));
  created.push(home);
  const dirs = { config: path.join(home, ".config"), state: path.join(home, ".local", "state"), data: path.join(home, ".local", "share"), cache: path.join(home, ".cache"), run: path.join(home, "run") };
  for (const d of Object.values(dirs)) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  // What a real home has that the tests look for: ssh keys and config, and a global git identity.
  fs.mkdirSync(path.join(home, ".ssh"), { mode: 0o700 });
  for (const [name, text] of Object.entries({ id_ed25519: "not a real key\n", "id_ed25519.pub": "ssh-ed25519 AAAA test\n", known_hosts: "", config: "" })) {
    fs.writeFileSync(path.join(home, ".ssh", name), text, { mode: 0o600 });
  }
  fs.writeFileSync(path.join(home, ".gitconfig"), "[user]\n\tname = test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n");
  // Git fixtures rename and hard-link files between these directories. Keep them on
  // the same mount even when the caller's TMPDIR is a bind mount on the same device.
  const tmp = fs.mkdtempSync(path.join(base, "r"));
  created.push(tmp);
  const env = { ...process.env, HOME: home, TMPDIR: tmp, XDG_CONFIG_HOME: dirs.config, XDG_STATE_HOME: dirs.state, XDG_DATA_HOME: dirs.data, XDG_CACHE_HOME: dirs.cache, XDG_RUNTIME_DIR: dirs.run };
  // Git hooks export repository state, including the caller's index, even across a change of directory.
  for (const name of Object.keys(env)) if (/^(SSH_|GIT_|OPENCODE|AUTOMODE_(?!TEST_))/.test(name)) delete env[name];
  env.GIT_CONFIG_GLOBAL = path.join(home, ".gitconfig");
  env.GIT_CONFIG_NOSYSTEM = "1";
  // Under `npm test` npm hands down its prefix and where the user's and machine's npmrc files are; the
  // decision for an `npx` reads the user's one (decide.ts, npxReading), so they go as well.
  for (const name of Object.keys(env)) if (/^npm_config_(userconfig|globalconfig|prefix)$/i.test(name)) delete env[name];
  return env;
}

// Options for node's test runner (`--test-name-pattern=…`) go to every file's run.
const options = [];
const given = [];
let shard;
const takesValue = new Set([
  "--import", "--require", "--env-file", "--env-file-if-exists", "--conditions", "--loader", "--experimental-loader", "--disable-warning",
  "--test-name-pattern", "--test-skip-pattern", "--test-reporter", "--test-reporter-destination",
  "--test-timeout", "--test-shard", "--test-isolation", "--experimental-test-isolation",
  "--test-coverage-branches", "--test-coverage-exclude", "--test-coverage-functions",
  "--test-coverage-include", "--test-coverage-lines", "--test-global-setup", "--test-random-seed",
  "--test-rerun-failures", "--experimental-test-tag-filter", "--test-concurrency",
]);
for (let i = 2; i < process.argv.length; i++) {
  let arg = process.argv[i];
  if (arg === "--") {
    given.push(...process.argv.slice(i + 1));
    break;
  }
  if (arg === "-r") arg = "--require";
  if (arg === "-C") arg = "--conditions";
  if (takesValue.has(arg)) {
    const value = process.argv[++i];
    if (value === undefined || value.startsWith("--")) throw new Error(`Missing value for ${arg}. Use ${arg}=VALUE`);
    arg += `=${value}`;
  }
  if (arg.startsWith("--test-shard=")) {
    if (shard) throw new Error("Specify --test-shard only once");
    const value = arg.slice("--test-shard=".length);
    const [index, total] = value.split("/").map(Number);
    if (!/^[1-9]\d*\/[1-9]\d*$/.test(value) || !Number.isSafeInteger(total) || index > total) throw new Error("Expected --test-shard=index/total with 1 <= index <= total");
    shard = { index, total };
  } else if (arg.startsWith("-")) options.push(arg);
  else given.push(arg);
}
const all = given.length ? given : fs.readdirSync(path.join(root, "test")).filter((f) => f.endsWith(".test.mts")).sort().map((f) => path.join("test", f));
// Each worker only sees one file. Shard the full list here and never open a shared report for writing in multiple workers.
const files = shard ? all.filter((_, i) => i % shard.total === shard.index - 1) : all;
if (!files.length && shard) {
  console.log(`No test files in shard ${shard.index}/${shard.total}`);
  process.exit(0);
}
if (!files.length) throw new Error("No test files selected");
if (files.length > 1) {
  for (const arg of options) {
    if (arg.startsWith("--test-reporter-destination=") && !/^--test-reporter-destination=(stdout|stderr)$/.test(arg)) {
      throw new Error("For multiple files, use stdout or stderr as the reporter destination, or redirect the runner's output");
    }
    if (arg.startsWith("--test-rerun-failures=")) throw new Error("--test-rerun-failures requires a single test file");
  }
}
const requested = Number(process.env.AUTOMODE_TEST_JOBS) || Math.min(8, (os.availableParallelism?.() ?? os.cpus().length) / 2);
const jobs = Math.min(files.length, Math.max(1, Math.floor(requested)));

// Keep workers in the foreground group so a group signal also reaches their children.
// On a direct interrupt, let each worker stop its test and close before cleaning up.
const active = new Set();
let interrupted = 0;
function interrupt(signal) {
  const stop = interrupted ? "SIGKILL" : "SIGTERM";
  interrupted ||= signal === "SIGINT" ? 130 : 143;
  for (const child of active) child.kill(stop);
}
process.on("SIGINT", interrupt);
process.on("SIGTERM", interrupt);

// Give each file a fresh world even when only one worker is available.
async function run(file, live) {
  const created = [];
  let child;
  let out = "";
  let err = "";
  try {
    const env = world(created);
    // Keep an option with a missing value from consuming the filename and starting automatic test discovery.
    child = spawn(process.execPath, ["--test", "--test-concurrency=1", ...options, "--", file], { cwd: root, env, stdio: live ? "inherit" : ["ignore", "pipe", "pipe"] });
    active.add(child);
    // A failed spawn can have no pipes. Wait for close even after an error so cleanup
    // never races a worker that is still running or draining its output.
    let failed = false;
    child.on("error", (error) => {
      failed = true;
      console.error(`Worker error for ${file}:`, error);
    });
    if (!live) {
      child.stdout?.setEncoding("utf8").on("data", (s) => (out += s));
      child.stderr?.setEncoding("utf8").on("data", (s) => (err += s));
    }
    const [code, signal] = await new Promise((resolve) => child.once("close", (...args) => resolve(args)));
    return { status: failed ? 1 : code ?? 1, signal, out, err };
  } catch (error) {
    console.error(`Could not start ${file}:`, error);
    return { status: 1, out, err };
  } finally {
    active.delete(child);
    for (const dir of created) {
      try {
        removeTree(dir);
      } catch (e) {
        console.error(`Could not remove ${dir}:`, e);
        cleanupStatus = 1;
      }
    }
  }
}

let status = 0;
if (files.length === 1) {
  const r = await run(files[0], true);
  status = r.status;
  if (interrupted) process.stdout.write("\nTest run interrupted.\n");
} else {
  const counts = { tests: 0, suites: 0, pass: 0, fail: 0, cancelled: 0, skipped: 0, todo: 0 };
  let complete = true;
  const failed = [];
  const queue = [...files];
  const started = performance.now();
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      for (let file = queue.shift(); !interrupted && file !== undefined; file = queue.shift()) {
        const r = await run(file, false);
        process.stdout.write(`\n▶▶ ${file}\n${r.out}`);
        if (r.err) process.stderr.write(r.err);
        // Node's spec and TAP reporters prefix the same totals with ℹ and # respectively.
        const totals = new Map();
        for (const [, key, n] of stripVTControlCharacters(r.out + "\n" + r.err).matchAll(/^[ℹ#] (\w+) (\d+)$/gm)) totals.set(key, Number(n));
        for (const key of Object.keys(counts)) {
          if (totals.has(key)) counts[key] += totals.get(key);
          else complete = false;
        }
        if (r.status !== 0) {
          status = 1;
          failed.push(`${file} (exit ${r.signal ?? r.status})`);
        }
      }
    }),
  );
  if (interrupted) process.stdout.write("\nTest run interrupted.\n");
  else {
    process.stdout.write(`\n── all ${files.length} files, ${jobs} at a time ──\n`);
    if (complete) {
      for (const [key, n] of Object.entries(counts)) process.stdout.write(`ℹ ${key} ${n}\n`);
    } else process.stdout.write("Test totals unavailable (at least one file had no complete spec or TAP summary).\n");
    process.stdout.write(`ℹ duration_ms ${Math.round(performance.now() - started)}\n`);
    if (failed.length) process.stdout.write(`✖ files that failed:\n${failed.map((f) => `✖ ${f}`).join("\n")}\n`);
  }
}
process.exitCode = interrupted || status || cleanupStatus;

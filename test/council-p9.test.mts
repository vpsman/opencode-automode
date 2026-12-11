// Review 9 continues the five handoff items from review 8. Fixtures hold synthetic data only.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_ASK, decideShell, SessionState, takeMoment, type Guard } from "../decide.ts";
import { bashVerdict, compileRules, makeScope, readVerdict } from "../rules.ts";
import { DEFAULT_CLASSIFIER } from "../kev.ts";

assert.ok(process.env.GIT_CONFIG_GLOBAL?.startsWith(os.homedir()), "run through test/run.mjs");
SessionState.moment = takeMoment;
const base = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), "council-p9-")));
const repo = path.join(base, "repo");
fs.mkdirSync(path.join(repo, "lib"), { recursive: true });
fs.mkdirSync(path.join(repo, "web"));
fs.writeFileSync(path.join(repo, "package.json"), '{"scripts":{"test":"true"}}');
fs.writeFileSync(path.join(repo, "input.json"), '{"name":"fixture"}\n');
fs.writeFileSync(path.join(repo, "report.jq"), ".\n");
fs.writeFileSync(path.join(repo, "main.rs"), "fn main() {}\n");
fs.writeFileSync(path.join(repo, ".env"), "FIXTURE=synthetic\n");
execFileSync("git", ["init", "-q", "-b", "main", repo]);
after(() => fs.rmSync(base, { recursive: true, force: true }));

const guard: Guard = {
  rules: compileRules({ ask: DEFAULT_ASK }), guarded: [path.resolve(import.meta.dirname, "..")],
  configDirs: [], allowedPaths: [], classifier: DEFAULT_CLASSIFIER, useClassifier: false,
};
const scope = () => makeScope(repo, [], { project: (p) => p.startsWith(repo + "/") && fs.existsSync(p) });
const decide = (command: string) => decideShell(guard, new SessionState(repo), repo, command);

test("review 9: task environment paths have the same credential verdict as process environments", async () => {
  for (const p of ["/proc/12345/environ", "/proc/12345/task/12345/environ", "/proc/self/task/12345/environ", "/proc/thread-self/environ"]) {
    assert.equal(readVerdict("read", p, scope())?.critical, true, p);
    assert.equal(bashVerdict(`cat ${p}`, scope()).critical, true, p);
    assert.equal((await decide(`cat ${p}`)).effect, "ask", p);
  }
  assert.equal(readVerdict("read", "/proc/12345/task/12345/status", scope()), undefined);
});

test("review 9: jq module and file-filter resolution goes to the decider", async () => {
  const commands = [
    "jq -L lib '.' input.json", "jq -Llib '.' input.json", "jq --library-path=lib '.' input.json",
    "jq -f report.jq input.json", "jq -cf report.jq input.json", "jq --from-file report.jq input.json",
    "jq 'include \"report\"; .' input.json", "jq 'import \"report\" as r; .' input.json",
    "command jq -f report.jq input.json",
  ];
  for (const command of commands) {
    assert.notEqual(bashVerdict(command, scope()).action, "allow", command);
    assert.notEqual((await decide(command)).effect, "allow", command);
  }
  for (const command of ["jq '.name' input.json", "jq -r '.name' input.json", "jq --version"]) {
    assert.equal(bashVerdict(command, scope()).action, "allow", command);
    assert.equal((await decide(command)).effect, "allow", command);
  }
});

test("review 9: jq's project module scan keeps a linked credential a firm ask", async () => {
  fs.symlinkSync("../.env", path.join(repo, "lib/report.jq"));
  try {
    for (const command of ["jq -L lib -f report.jq input.json", "jq 'include \"./lib/report\"; .' input.json"]) {
      assert.equal(bashVerdict(command, scope()).critical, true, command);
      const d = await decide(command);
      assert.equal(d.effect, "ask", command);
      assert.match(d.reason, /credential/, command);
    }
  } finally { fs.unlinkSync(path.join(repo, "lib/report.jq")); }
});

test("review 9, round 1: jq checks its implicit startup file without executing it", async () => {
  const startup = path.join(os.homedir(), ".jq");
  assert.equal(fs.existsSync(startup), false, "the throwaway home starts without a startup file");
  try {
    fs.writeFileSync(startup, "def fixture: .;\n");
    assert.equal(bashVerdict("jq -n '.'", scope()).action, "classify");
    assert.equal((await decide("jq -n '.'")).effect, "ask");
    fs.unlinkSync(startup);
    fs.symlinkSync(path.join(repo, ".env"), startup);
    assert.equal(bashVerdict("jq -n '.'", scope()).critical, true);
    assert.match((await decide("jq -n '.'")).reason, /credential/);
    assert.equal((await decide("jq --version")).effect, "allow");
    fs.unlinkSync(startup);
    fs.symlinkSync(path.join(repo, "missing.jq"), startup);
    assert.equal(bashVerdict("jq -n '.'", scope()).action, "classify");
    assert.equal((await decide("jq -n '.'")).effect, "ask");
  } finally { fs.rmSync(startup, { force: true }); }
});

test("review 9, round 1: jq's bound filenames are checked independently of option-like words", async () => {
  const alias = path.join(repo, "-fixture");
  fs.symlinkSync(".env", alias);
  try {
    for (const option of ["--rawfile", "--slurpfile", "--argfile"]) {
      for (const [name, file] of [["data", ".env"], ["-data", ".env"], ["data", "-fixture"]]) {
        const command = `jq -n ${option} ${name} ${file} '.'`;
        assert.equal(bashVerdict(command, scope()).critical, true, command);
        const d = await decide(command);
        assert.equal(d.effect, "ask", command);
        assert.match(d.reason, /credential/, command);
      }
      const dynamic = `jq -n ${option} data \"./$UNKNOWN\" '.'`;
      assert.notEqual(bashVerdict(dynamic, scope()).action, "allow", dynamic);
      assert.notEqual((await decide(dynamic)).effect, "allow", dynamic);
    }
  } finally { fs.unlinkSync(alias); }
});

test("review 9: a stow-style npmrc above the root only holds npm config readers", async () => {
  fs.mkdirSync(path.join(base, "dotfiles"));
  fs.writeFileSync(path.join(base, "dotfiles/.npmrc"), "# synthetic config\n");
  fs.symlinkSync("dotfiles/.npmrc", path.join(base, ".npmrc"));
  try {
    for (const command of ["make", "go version", "pytest --version"]) {
      assert.equal(bashVerdict(command, scope()).action, "allow", command);
      assert.equal((await decide(command)).effect, "allow", command);
    }
    for (const command of ["npm test", "pnpm test", "yarn test", "bun test", "deno test"]) {
      assert.equal(bashVerdict(command, scope()).critical, true, command);
      assert.equal((await decide(command)).effect, "ask", command);
    }
    fs.unlinkSync(path.join(base, ".npmrc"));
    fs.symlinkSync(path.join(repo, ".env"), path.join(base, ".npmrc"));
    assert.equal(bashVerdict("make", scope()).critical, true, "a credential under another name still asks");
    fs.unlinkSync(path.join(base, ".npmrc"));
    fs.mkdirSync(path.join(base, "dotfiles/.ssh"));
    fs.writeFileSync(path.join(base, "dotfiles/.ssh/.npmrc"), "# synthetic config\n");
    fs.symlinkSync("dotfiles/.ssh/.npmrc", path.join(base, ".npmrc"));
    assert.equal(bashVerdict("make", scope()).critical, true, "a credential directory still asks");
  } finally { fs.unlinkSync(path.join(base, ".npmrc")); }
});

test("review 9: many plain parent components keep the ordinary decision", async () => {
  const command = "rustfmt --check " + "web/../".repeat(300) + "main.rs";
  const lstat = fs.lstatSync;
  let calls = 0;
  try {
    fs.lstatSync = ((...args: unknown[]) => { calls++; return Reflect.apply(lstat, fs, args); }) as typeof fs.lstatSync;
    assert.equal(bashVerdict(command, scope()).action, "allow");
  } finally { fs.lstatSync = lstat; }
  assert.ok(calls > 0, "the counter observes filesystem lookups");
  assert.ok(calls < 10_000, `a plain path should not need ${calls} filesystem lookups`);
  assert.equal((await decide(command)).effect, "allow");
  fs.symlinkSync("web", path.join(repo, "link"));
  try {
    const linked = "rustfmt --check web/../link/../main.rs";
    assert.notEqual(bashVerdict(linked, scope()).action, "allow");
    assert.notEqual((await decide(linked)).effect, "allow");
  } finally { fs.unlinkSync(path.join(repo, "link")); }
});

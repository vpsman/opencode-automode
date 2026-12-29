// opencode-automode: auto mode for opencode 2.x permission prompts, fully local.
//
// Flow for a shell tool call:
//   tool.execute.before   print the command in one plain spelling (canon.ts), decide on the
//                         printed text (Pi's rules, then Kev for what they leave open) and
//                         remember the decision by tool call. What cannot be printed asks.
//   shell.create.before   if the decision is allow, swap the shell for sandbox/bin/<shell>, a
//                         link to sandbox/lockwrite. It runs the real shell inside a sandbox:
//                         writes only to the project, the allowed paths, temp dirs, a few
//                         devices and `sandboxWritable` (no build cache by default); git
//                         directories read-only; local sockets of other services and
//                         credential files hidden. The shell is handed the printed text, the
//                         text that was judged, in place of the command opencode passed
//                         (AUTOMODE_COMMAND; with the sandbox off the plugin sets
//                         event.command). opencode's own rules and prompts see the command
//                         as issued, and the decision log holds both. Commands that ask are
//                         not sandboxed: what you approve runs as issued. Under a shell that
//                         is not bash (dash included) nothing is allowed without a prompt.
//   permission.evaluate   apply the decision. An allow whose shell was not swapped asks instead,
//                         so a missing or broken sandbox never widens what runs.
// opencode 2.2.7 fires the three in that order for one call (core/src/tool.ts, shell.ts,
// tool/plugin/shell.ts), and hands create.before the child's whole environment. It runs the
// tool calls of one message at the same time, each in a fiber of its own (SessionStep.attempt),
// so the hooks of two calls interleave; and create.before carries no call id, so a shell cannot
// be told from the shell of an identical command. A shell is therefore sandboxed only when
// every identical call in flight is an allow.
//   tool.execute.after    the call is over: it leaves the queue, and what it was approved to
//                         create is no longer expected.
//   permission.asked / permission.replied (events)   which prompt belongs to which call, and
//                         the user's answer: an approval is what makes a new repository expected.
// edit and read only ever tighten (guard and opencode config files, credential files).
// opencode `deny` rules never reach the hook, so they always win. Any error asks.
//
// "Always allow" in opencode's prompt is mirrored into the plugin's allow rules (persisted),
// for plain word patterns only.

import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Plugin } from "@opencode/plugin";
import { compileRules, compilePattern, isRootLike, within } from "./rules.ts";
import { checkouts, closeGitSnapshot, decideFile, decideRead, decideShell, EXPECT_MS, expectedRepos, gitDirectories, gitOnly, gitWriteDirectories, gitMaintainDirectories, gitStateTampered, gitTampered, mirrorable, noteGitCall, projectRoots, pushCandidate, pushDestinations, quarantineGitFiles, quarantineHg, watchHg, closeHgWatch, realish, resolveWorkdir, sandboxBreaks, SessionState, unseenWrites, usesSsh, type Decision, type Expected, type GitCall, type Guard, markEverywhere, momentFile } from "./decide.ts";
import { envKept, envStringProblem, gitElsewhere, mercurialRepos, opencodePathDirs, plan, realpath, Scan, addPluginWritable, shellOwn, type Plan } from "./sandbox.ts";
import { loadConfig, readSettingsText, type Config } from "./config.ts";
import { bentEnv, bentPath, localeOk, pathFinds, pathHas, shellAlsoKeeps, shellCdpath, tempDirs, writableXdgPath } from "./guard.ts";
import { canonical } from "./canon.ts";

// A command that holds the word `git` as a program's name (broad on purpose: `.git` and
// `git.txt` are not it).
const HOLDS_GIT = /(^|[^\w.-])git($|[^\w.-])/;
// (Council project review 10, round 27, Sol: with the sandbox off nothing outlives a command to
// carry its AUTOMODE_CALL token, which tells whether the call still runs: a command that empties
// or replaces its environment (`exec -c`, `env -i`, `env -u`, naming the variable), or hands its
// work to a process tree of another's (`systemd-run`, `at`, `tmux`, `screen`, `setpriv
// --reset-env`), may drop it and count as over while it runs, so a write or an edit beside it
// would not wait for it. Read bluntly from the printed text; over-reading only asks.)
// (Council project review 10, round 38, Opus: env reads a long option by any prefix that names
// one, `--ignore-e`, `--un`, `--sp`: any long option that starts as those three do counts.)
const DROPS_TOKEN = /AUTOMODE_CALL|(^|[^\w.-])exec\b[^;&|\n]*\s-[a-zA-Z]*c|(^|[^\w.-])env\b[^;&|\n]*\s(-[a-zA-Z]*[iuS]|-(?=\s|$)|--[ius])|(^|[^\w.-])(systemd-run|at|batch|tmux|screen|setpriv|daemonize|start-stop-daemon)($|[^\w.-])/;
// A command that holds `cd` or `pushd` as a word (as broad): the builtins that look a directory
// up in CDPATH.
const HOLDS_CD = /(^|[^\w.-])(cd|pushd)($|[^\w.-])/;

const HERE = path.dirname(fileURLToPath(import.meta.url));
const HOME = os.homedir();
// An empty XDG variable counts as unset, as in sandbox.ts and the XDG specification.
const CONFIG_DIR = path.join(process.env.XDG_CONFIG_HOME || path.join(HOME, ".config"), "opencode");
const CONFIG_FILE = path.join(CONFIG_DIR, "automode.json");
const STATE_DIR = path.join(process.env.XDG_STATE_HOME || path.join(HOME, ".local", "state"), "opencode-automode");
const ALWAYS_FILE = path.join(STATE_DIR, "always.json");
const LOG_FILE = path.join(STATE_DIR, "decisions.jsonl");
// Touched by the user to resume auto-allow after a pause (see gitTampered).
const RESUME_FILE = path.join(STATE_DIR, "resume");
// An empty file bound over hidden files inside the sandbox.
const COVER_FILE = path.join(STATE_DIR, "empty");
const LOCKWRITE = path.join(HERE, "sandbox", "lockwrite");
const WRAPPER_DIR = path.join(HERE, "sandbox", "bin");
// Shells the wrapper stands in for (sandbox/bin/<name>). opencode passes `-c <command>`.
const WRAPPABLE = new Set(["bash", "sh"]);
// What a shell really is decides whether it is wrapped (round 3, finding 37): the checks model
// bash's syntax. `bash` and `sh` are wrapped when they really are bash, after every symbolic
// link (/etc/alternatives included). zsh, busybox, mksh, ksh, yash and anything else read syntax
// the checks never saw, so an allow under them asks ("its shell could not be sandboxed").
//
// dash was wrapped too, on the strength of its syntax being a subset of bash's (round 3). It is
// not what the checks read: three rounds of round 4 each found text dash takes another way than
// bash (`.?` matches `..` there, `a+=x cmd` runs a command called `a+=x`, `~:` is not expanded,
// a descriptor of two digits is an argument), and the printed text is bash's reading. Finding 15
// offered "a difference asks, or ends the wrapping of that shell"; the maintainer took the
// second. Under dash nothing is allowed without a prompt, and the prompt says so.
const REALLY: Record<string, string[]> = { bash: ["bash"], sh: ["bash"] };
const wrappable = (shell: string) => ((Object.hasOwn(REALLY, path.basename(shell)) ? REALLY[path.basename(shell)] : undefined) ?? []).includes(path.basename(realpath(shell)));

// The state directory holds every command the agent ran: private to the user, and hidden from
// sandboxed commands (see the plan's hidePaths).
function stateDir() {
  fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(STATE_DIR, 0o700);
}

function appendDecision(text: string) {
  stateDir();
  // Rotation can change the log between decisions. Check and write the same open file.
  const { O_WRONLY, O_CREAT, O_APPEND, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  const fd = fs.openSync(LOG_FILE, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK, 0o600);
  try {
    if (!fs.fstatSync(fd).isFile()) return;
    fs.fchmodSync(fd, 0o600);
    fs.appendFileSync(fd, text);
  } finally {
    fs.closeSync(fd);
  }
}

// "Always allow" patterns, per project: { "<project realpath>": ["git status *", ...] }.
function loadAlwaysFile(forUpdate = false): Record<string, string[]> {
  try {
    const text = readSettingsText(ALWAYS_FILE, forUpdate);
    if (text === undefined) return {};
    const data = JSON.parse(text);
    if (typeof data !== "object" || data === null || Array.isArray(data)) throw new Error("expected a project map");
    return data;
  } catch (e) {
    if (forUpdate) throw e;
    console.error(`[opencode-automode] could not read ${ALWAYS_FILE}, ignoring saved choices: ${String(e)}`);
    return {};
  }
}

function loadAlways(project: string, data = loadAlwaysFile()): string[] {
  const list = data[project];
  return Array.isArray(list) ? list.filter((x): x is string => typeof x === "string" && mirrorable(x)) : [];
}

function saveAlways(project: string, additions: string[]): string[] {
  const data = loadAlwaysFile(true);
  data[project] = [...new Set([...loadAlways(project, data), ...additions])];
  // A short write must leave the previous choices intact.
  const tmp = `${ALWAYS_FILE}.${randomUUID()}.tmp`;
  try {
    stateDir();
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { mode: 0o600, flush: true });
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, ALWAYS_FILE);
  } catch (e) {
    fs.rmSync(tmp, { force: true });
    throw e;
  }
  return data[project];
}

// The full printed text is internal. Only log the clipped command and, when different, what runs.
function log(config: Config, { printed: _, ...entry }: Record<string, unknown>) {
  if (!config.log) return;
  try {
    appendDecision(JSON.stringify({ time: new Date().toISOString(), ...entry }) + "\n");
  } catch {
    // Logging must never change a decision.
  }
}

function resolveShell(shell: string): string | undefined {
  if (path.isAbsolute(shell)) return shell;
  for (const dir of (process.env.PATH ?? "/usr/bin:/bin").split(":")) {
    const p = path.join(dir, shell);
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return p;
    } catch {
      // keep looking
    }
  }
  return undefined;
}

function selftest(): string | undefined {
  try {
    execFileSync(LOCKWRITE, ["--selftest"], { stdio: ["ignore", "pipe", "pipe"], timeout: 5000, env: { PATH: process.env.PATH ?? "/usr/bin:/bin" } });
    for (const shell of WRAPPABLE) fs.accessSync(path.join(WRAPPER_DIR, shell), fs.constants.X_OK);
    return undefined;
  } catch (e) {
    const err = e as { stderr?: Buffer; message: string };
    return err.stderr?.toString().trim() || err.message;
  }
}

const errorMessage = (e: unknown) => (e instanceof Error ? e.message : typeof e === "string" ? e : "unknown error");

// By code points, so a character is never cut in half (round 39, Sol).
const clip = (text: string, max = 4000) => {
  const chars = Array.from(text);
  return chars.length > max ? `${chars.slice(0, max).join("")} ... (${chars.length} chars)` : text;
};
const callKey = (messageID: string, id: string) => `${messageID}\u0000${id}`;
// lockwrite takes its lists newline-separated; plan() reports a path with a newline as a problem.
const joined = (paths: string[]) => paths.join("\n");
// A call waits this long for its shell. opencode creates the shell right after the tool hook
// returns, so anything older belongs to a call that never got one.
const WRAP_WINDOW_MS = 15_000;
// Calls that run at the same time (round 3, findings 18 and 36). A call may still run from its
// decision until its tool call is over and no process of it is left: a call run in the
// background, or moved there, ends its tool call while its process runs. Every shell the plugin
// sees gets `AUTOMODE_CALL=<token>` in its environment, and the processes that carry it show
// whether the call still runs: lockwrite's outer process lives as long as the sandboxed command,
// and an unsandboxed command's processes inherit it. A started call counts until its tool
// call ends, even if it loses the marker. An unstarted call expires after an hour.
const NEVER_STARTED_MS = 3_600_000;

// The AUTOMODE_CALL tokens of every process whose environment this user can read; undefined when
// /proc cannot be listed (then every call counts as running).
function runningTokens(): Set<string> | undefined {
  let pids: string[];
  try {
    pids = fs.readdirSync("/proc").filter((name) => /^\d+$/.test(name));
  } catch {
    return undefined;
  }
  const tokens = new Set<string>();
  for (const pid of pids) {
    let environ: string;
    try {
      environ = fs.readFileSync(`/proc/${pid}/environ`, "latin1");
    } catch {
      continue; // gone, or another user's
    }
    for (const entry of environ.split("\0")) if (entry.startsWith("AUTOMODE_CALL=")) tokens.add(entry.slice("AUTOMODE_CALL=".length));
  }
  return tokens;
}

interface Call {
  command: string;
  cwd: string;
  sessionID: string;
  decision: Decision;
  sandbox?: Plan;
  exposeSsh?: boolean;
  // A shell for this command and directory was sandboxed while the call was waiting for one.
  wrapped?: boolean;
  // A shell for this command and directory was left as it is while the call was waiting for
  // one, and it may have been this call's: an allow asks instead.
  unsure?: boolean;
  // With the sandbox off: the shell for this command was handed the printed text in place of the
  // command (round 4, finding 16). An allow whose shell was not asks instead.
  rewritten?: boolean;
  // The shell that came for this command is dash and the printed text relies on bash.
  dash?: boolean;
  // The sandbox could not be handed the command or its environment in one string each.
  tooLong?: string;
  // Its shell inherits this variable of git's own, which points git at another repository or
  // configuration than the one judged (gitElsewhere in sandbox.ts).
  gitEnv?: string;
  // That variable is this process's own and the shell does not have it (or has another value
  // of it): the checks' git reads configuration the shell's git does not.
  gitEnvLacks?: boolean;
  // Its shell's CDPATH is not the one the checks followed its `cd` by ("": the shell has none).
  cdpath?: string;
  // Its shell's PATH holds an entry the session can write (in the project, a temp directory, empty
  // or relative) that opencode's own does not: the safe list was judged by opencode's.
  bentPath?: string;
  // A variable the checks read from opencode's own environment (PATH for a folded heredoc `cat`,
  // PROGRAM_ENV for the safe list) that its shell has otherwise, in a way that matters.
  envDiffers?: string;
  // permission.evaluate was applied, or the tool call is over: it waits for no shell.
  settled?: boolean;
  // Where the command would create repositories, when it asks; and the approval of that.
  expects?: string[];
  expecting?: Expected;
  at: number;
  // The AUTOMODE_CALL tokens of the shells that may be this call's.
  tokens: string[];
  // A plain `git push` the feature-branch check looks at: from the start of its decision, other
  // calls that could change what it sends ask.
  push?: boolean;
  // Allowed with a writable .git: even a reader can run an external diff or textconv.
  mover?: boolean;
  // Allowed with a writable `.git` (a git-only call): when it is over, the operation state it
  // left is checked against its subcommands (round 3, finding 33).
  gitCall?: GitCall;
  hgWatch?: Map<string, number>;
  decided?: boolean;
  // When its process could start: an allow when its permission was applied, an ask when the user
  // approved it. An allow that asks after all (its shell was not sandboxed) counts as an ask.
  started?: number;
  downgraded?: boolean;
  rejected?: boolean;
  // tool.execute.after.
  ended?: number;
}

// Council project review 10, round 29, Sol: one opencode server runs an instance of the plugin
// for each location it serves, and two locations may hold the same files (a directory and one
// inside it, two worktrees of one repository): what a session of one wrote there runs in a
// session of the other. One record of what was written serves every instance in the process
// whose checkouts overlap another's, as it serves every session of one instance.
// (Round 30, Sol: a location that overlaps several records, a parent seen after two children,
// joins them all: their contents are merged into one, and every session of each takes it.)
interface Shared {
  roots: string[];
  state: SessionState;
  adopt: (from: SessionState) => void;
}
const RECORDS = new Set<Shared>();
const shareRecord = (s: SessionState, from: SessionState) => {
  s.files = from.files;
  s.touched = from.touched;
  s.unlisted = from.unlisted;
  s.worktree = from.worktree;
  s.record = from.record;
};
const mergeRecord = (into: SessionState, from: SessionState) => {
  for (const [file, origin] of from.files) if (!into.files.has(file)) into.files.set(file, origin);
  for (const file of from.touched) into.touched.add(file);
  for (const dir of from.unlisted) if (!into.unlisted.includes(dir)) into.unlisted.push(dir);
  into.worktree.push(...from.worktree);
  // (A decision of either side that began before this counts the record as grown.)
  into.record.writes += from.record.writes + 1;
};
const checkoutsOf = (dir: string): string[] => {
  const found = checkouts(dir);
  return [...new Set([...found, dir].map(realish))];
};
const overlap = (a: string[], b: string[]) => a.some((x) => b.some((y) => within(x, y) || within(y, x)));

export default Plugin.define({
  id: "opencode-automode",
  async setup(ctx) {
    const loaded = loadConfig(CONFIG_FILE, ctx.options);
    const config: Config = loaded.config;
    if (!config.enabled) return async () => {};
    // Which of bash's own variables a shell of this instance is handed (the shell hook below
    // takes the others out): the guard reads CDPATH for a relative `cd` only where the shell has it.
    shellAlsoKeeps(config.sandboxKeepEnv);
    // With settings that cannot be used as written, nothing is auto-allowed.
    const configProblem = loaded.problem ? `automode settings are invalid, so nothing is auto-allowed: ${loaded.problem}` : undefined;
    if (configProblem) console.error(`[opencode-automode] ${configProblem}`);
    try {
      stateDir();
      if (!fs.existsSync(COVER_FILE)) fs.writeFileSync(COVER_FILE, "", { mode: 0o400 });
    } catch {
      // Without the cover file hidden files read as /dev/null.
    }
    try {
      const logFile = fs.lstatSync(LOG_FILE, { throwIfNoEntry: false });
      if (logFile?.isFile()) fs.chmodSync(LOG_FILE, 0o600);
      if (config.log && logFile?.isSymbolicLink()) console.error(`[opencode-automode] ${LOG_FILE} is a symbolic link. Decisions will not be logged while it is linked.`);
    } catch {
      // Each append checks the log again.
    }
    try {
      const choices = fs.lstatSync(ALWAYS_FILE, { throwIfNoEntry: false });
      if (choices?.isFile()) fs.chmodSync(ALWAYS_FILE, 0o600);
      if (choices?.isSymbolicLink()) console.error(`[opencode-automode] ${ALWAYS_FILE} is a symbolic link. Saved choices are read-only.`);
    } catch {
      // loadAlways reports unreadable choices independently of permission changes.
    }
    const cover = () => {
      try {
        const st = fs.statSync(COVER_FILE);
        return st.isFile() && st.size === 0 ? COVER_FILE : undefined;
      } catch {
        return undefined;
      }
    };
    const project = ctx.location.directory;
    const projectKey = realpath(project);
    let always = loadAlways(projectKey);
    const sandboxProblem = config.sandbox ? selftest() : undefined;
    const sandboxReady = config.sandbox && !sandboxProblem;
    if (sandboxProblem) console.error(`[opencode-automode] sandbox unavailable, nothing will be auto-allowed: ${sandboxProblem}`);

    const makeGuard = (): Guard => ({
      rules: compileRules(config.rules),
      picked: always.map(compilePattern),
      guarded: [HERE, CONFIG_FILE, STATE_DIR],
      configDirs: [CONFIG_DIR],
      allowedPaths: config.allowedPaths,
      writable: config.sandboxWritable,
      classifier: config.classifier,
      useClassifier: !configProblem && config.useClassifier,
      sshHosts: config.sshHosts,
      sshReadOnlySudo: config.sshReadOnlySudo,
      allowFeatureBranchPush: config.allowFeatureBranchPush,
      resumeFile: RESUME_FILE,
    });
    // A decision that would run without a prompt becomes a prompt while the settings are invalid.
    // (Council project review 10, round 26, Sol: an allowedPaths or sandboxWritable entry was
    // checked where it led when the settings were read; one that does not exist yet, under /tmp,
    // may become a link to the home directory, which the rules and the plan would then take as
    // writable. Where each leads is checked again at every decision.)
    // (Round 27, Opus: and one that becomes a link to any other place, such as ~/.config, made
    // that place writable. Where each entry leads when the settings are read is kept, and every
    // allow waits while one leads anywhere else.)
    const configuredWritable = [...config.allowedPaths, ...config.sandboxWritable];
    const ledTo = new Map(configuredWritable.map((p) => [p, realish(p)]));
    const wideNow = (): string | undefined => {
      for (const [p, was] of ledTo) {
        const real = realish(p);
        if (isRootLike(real)) return `automode settings are invalid, so nothing is auto-allowed: ${p} leads to ${real}, which is /, a top-level directory, or your home or above`;
        if (real !== was) return `automode settings are invalid, so nothing is auto-allowed: ${p} now leads to ${real}, not to ${was} as when the settings were read`;
      }
      return undefined;
    };
    const held = (decision: Decision): Decision => {
      if (configProblem && decision.by === "no-model") return { ...decision, reason: configProblem };
      if (decision.effect !== "allow") return decision;
      const problem = configProblem ?? wideNow();
      return problem ? { ...decision, effect: "ask", reason: problem } : decision;
    };
    const paused = new Set<SessionState>();
    const decide = async (s: SessionState, cwd: string, command: string, scan?: Scan): Promise<Decision> => {
      let decision: Decision;
      try {
        decision = held(await decideShell(guard, s, cwd, command, stop.signal, scan));
      } finally {
        if (stop.signal.aborted) closeGitSnapshot(s);
      }
      if (stop.signal.aborted) return decision;
      if (s.tampered && !paused.has(s)) {
        paused.add(s);
        console.error(`[opencode-automode] auto-allow paused: ${s.tampered.reason}. To resume after checking: touch ${RESUME_FILE}`);
      } else if (!s.tampered) paused.delete(s);
      return decision;
    };
    let guard = makeGuard();
    // Council project review 1, round 4: the places a call can write, which the plugin's own git
    // leaves out of its PATH (sandbox.ts, pluginPath).
    // (Council project review 10, round 23, Opus: each directory as configured and where it leads,
    // as for the project. The plan makes where it leads writable, and PATH may name that.)
    // Keep configured names and their current destinations. Checks that know the
    // session also cover its other checkouts. Temp directories are implicit for
    // program lookup, but never a reason to rename a repository outside the project.
    const writableDirs = (roots: string[] = []) => {
      const dirs = [project, ...roots, ...configuredWritable];
      return [...new Set([...dirs, ...dirs.map(realpath)])];
    };
    const under = (dirs: string[]) => (p: string) => dirs.some((dir) => within(p, dir));

    const sessions = new Map<string, SessionState>();
    let shared: Shared | undefined;
    let retiredPause: SessionState["tampered"];
    const session = (id: string) => {
      let s = sessions.get(id);
      // (B8-5: with its id, so that the moment it is measured from outlives a restart.)
      if (!s) {
        s = new SessionState(project, id, config.scanLimits);
        // Council project review 1: one record of what was written for every session of the
        // project. A subagent's session, or a second one, runs what another session wrote.
        let first = shared?.state;
        if (!shared) {
          const roots = checkoutsOf(project);
          const joined = [...RECORDS].filter((r) => overlap(r.roots, roots));
          first = joined[0]?.state;
          for (const r of joined.slice(1)) {
            const old = r.state.record;
            if (!first || old === first.record) continue;
            mergeRecord(first, r.state);
            for (const q of RECORDS) if (q.state.record === old) q.adopt(first);
          }
          shared = {
            roots, state: s,
            adopt(from) {
              if (!sessions.size) shareRecord(this.state, from);
              for (const o of sessions.values()) shareRecord(o, from);
            },
          };
          RECORDS.add(shared);
        }
        if (first) shareRecord(s, first);
        // Round 2: a session an earlier process saw (opencode restarted) may have written
        // anywhere in the project then: the project is marked whole, as for an approved call
        // the checks could not read.
        if (s.resumed) markEverywhere(s, configuredWritable);
        // Round 3: while another session is paused, a new one starts paused: its baseline would
        // be the tree with what the pause is about in it.
        let paused = retiredPause;
        for (const other of sessions.values()) {
          if (other.tampered && (!paused || other.tampered.at > paused.at)) paused = other.tampered;
        }
        if (!sessions.size) shared.state = s;
        if (paused) s.tampered = { ...paused };
        retiredPause = undefined;
        sessions.set(id, s);
      }
      return s;
    };
    // (Council project review 10, round 24, Opus: a subagent's session is new to this process
    // even when the session that started it was seen by an earlier one; and its first call may
    // come before any of that session's. A session counts as resumed when one it descends from
    // was seen by an earlier process, as that one counts itself. A lookup that fails counts the
    // same way.)
    const lineage = new Map<string, Promise<void>>();
    const inherit = (id: string): Promise<void> => {
      let known = lineage.get(id);
      if (!known) {
        known = (async () => {
          const get = (ctx as { session?: { get?: (input: { sessionID: string }) => Promise<{ parentID?: string; fork?: { sessionID?: string } } | undefined> } }).session?.get;
          if (typeof get !== "function") return;
          const s = session(id);
          if (s.resumed) return;
          const mark = () => markEverywhere(s, configuredWritable);
          // (Round 25, Opus: a fork carries the conversation it was forked from as well.)
          const seen = new Set([id]);
          const queue = [id];
          while (queue.length) {
            if (seen.size > 64) return mark();
            let info: { parentID?: string; fork?: { sessionID?: string } } | undefined;
            try {
              info = await get.call((ctx as { session?: unknown }).session, { sessionID: queue.shift()! });
            } catch {
              if (stop.signal.aborted) return;
              return mark();
            }
            if (stop.signal.aborted) return;
            for (const up of [info?.parentID, info?.fork?.sessionID]) {
              if (!up || seen.has(up)) continue;
              if (sessions.get(up)?.resumed ?? fs.existsSync(momentFile(up))) return mark();
              seen.add(up);
              queue.push(up);
            }
          }
        })();
        lineage.set(id, known);
      }
      return known;
    };

    // Decisions by tool call, and allowed calls waiting for their shell to be created.
    const calls = new Map<string, Call>();
    // A shell's "Always allow" patterns belong to its request, even without a tool source.
    const prompts = new Map<string, { key?: string; save?: string[]; sessionID?: string }>();
    // B10-9: an edit the plugin asked about, by its tool call: what records its writes as the
    // session's once the user approves it (opencode's reply, or the edit completing), as an
    // approved shell call's are. A failed edit may still have a reply in flight.
    const editAsks = new Map<string, { sessionID: string; record: () => void }>();
    // (Council project review 10, round 42, Sol: opencode 2.2.7 hands a file tool's permission its
    // path with every backslash made a slash, and the tool then works on the path as given: on
    // Linux `a\b` is one name in the project, and `a/b` another. The file tool calls, by their
    // tool call, that name a path with a backslash in it; each goes when its tool call ends.)
    const slashed = new Map<string, string>();
    const rememberEdit = (key: string, sessionID: string, record: () => void) => {
      editAsks.set(key, { sessionID, record });
    };
    const editSettled = (key: string, approved: boolean) => {
      const edit = editAsks.get(key);
      if (!edit) return;
      editAsks.delete(key);
      try {
        if (approved) edit.record();
      } finally {
        retire(edit.sessionID);
      }
    };
    const fileEnded = (key: string, sessionID: string, outcome: "completed" | "failed" | "aborted" | "await-event") => {
      if (slashed.get(key) === sessionID) slashed.delete(key);
      // The error hook can overtake a queued permission.asked. Only the ordered
      // event stream can tell whether a failed edit still has a reply coming.
      if (outcome === "await-event" || editAsks.get(key)?.sessionID !== sessionID) return;
      // OpenCode 2.6.0 removes an interrupted permission wait without publishing
      // a reply. A normal failure can still be followed by a pending reply.
      if (outcome !== "completed") {
        for (const [id, prompt] of prompts) {
          if (prompt.key !== key || (prompt.sessionID !== undefined && prompt.sessionID !== sessionID)) continue;
          if (outcome === "failed") return;
          prompts.delete(id);
        }
      }
      editSettled(key, outcome === "completed");
    };
    const unseen = new Map<string, { at: number; decision: Decision }>();
    const toWrap = new Map<string, Call[]>();
    const wrapKey = (command: string, cwd: string) => `${path.resolve(cwd)}\u0000${command}`;
    // The calls for one command and directory that still wait for their shell.
    const waiting = (key: string) => (toWrap.get(key) ?? []).filter((c) => !c.settled && Date.now() - c.at < WRAP_WINDOW_MS);
    const bound = <K, V>(map: Map<K, V>, max: number) => {
      while (map.size > max) map.delete(map.keys().next().value!);
    };

    // Calls that may still run, in every session of this plugin (sessions in one directory share
    // it, so this is per checkout).
    const live = new Set<Call>();
    // A deletion can arrive during an asynchronous hook or before a shell has
    // finished. Keep the snapshot while hooks or live calls still need it.
    const unanswered = (call: Call) => asks(call) && call.started === undefined && call.ended === undefined && !call.rejected;
    const deleted = new Set<string>();
    const busy = new Map<string, number>();
    const retire = (id: string) => {
      if (!deleted.has(id) || busy.has(id) || [...live].some((c) => c.sessionID === id)) return;
      const s = sessions.get(id);
      if (s?.snapshot) {
        closeGitSnapshot(s);
        s.snapshot = undefined;
      }
      // A late approval still needs its owner and the shared write record,
      // even after an unanswered shell expires from the live set.
      let waiting = false;
      for (const [key, call] of calls) {
        if (call.sessionID !== id) continue;
        if (unanswered(call)) {
          waiting = true;
          continue;
        }
        call.settled = true;
        calls.delete(key);
      }
      for (const key of unseen.keys()) if (key.startsWith(id + "\u0000")) unseen.delete(key);
      if (waiting || [...editAsks.values()].some((edit) => edit.sessionID === id)) return;
      deleted.delete(id);
      lineage.delete(id);
      if (!s) return;
      paused.delete(s);
      if (s.tampered && (!retiredPause || s.tampered.at > retiredPause.at)) retiredPause = s.tampered;
      sessions.delete(id);
      // The write record belongs to the project even between sessions.
      if (shared?.state === s) shared.state = sessions.values().next().value ?? s;
    };
    const during = async (id: string, hook: () => Promise<void>) => {
      busy.set(id, (busy.get(id) ?? 0) + 1);
      try {
        await hook();
      } finally {
        const left = busy.get(id)! - 1;
        if (left) busy.set(id, left);
        else busy.delete(id);
        if (deleted.has(id)) {
          retire(id);
          scheduleRetirement();
        }
      }
    };
    const nonce = `${process.pid}.${Date.now().toString(36)}`;
    let shells = 0;
    // A plant the per-call check renamed pauses every session, each naming what that pause names
    // (a resume takes in what was named, and nothing else unseen).
    const pauseAll = (reason: string, from: SessionState) => {
      for (const other of sessions.values()) other.tampered = { reason, at: Date.now(), named: from.tampered?.named, held: from.tampered?.held };
    };
    const stop = new AbortController();
    const releaseHg = (call: Call) => {
      if (call.hgWatch) closeHgWatch(call.hgWatch);
      call.hgWatch = undefined;
    };
    const checkHg = (call: Call, final = false) => {
      if (!call.hgWatch) return;
      try {
        const owner = session(call.sessionID);
        const reason = quarantineHg(owner, call.hgWatch);
        if (reason) {
          pauseAll(reason, owner);
          log(config, { sessionID: call.sessionID, action: "mercurial", reason });
          if (stop.signal.aborted) console.error(`[opencode-automode] shutdown: ${reason}`);
        }
      } finally {
        if (final) releaseHg(call);
      }
    };
    // A call that is over: an approved command's window closes, and what it made joins the
    // baseline now rather than at its session's next decision, so that no other session waits.
    const finish = (c: Call) => {
      live.delete(c);
      // No process of the call is left: the next decision marks the files its git commands
      // changed in the work tree, and no longer the whole repository (round 4, finding 4).
      for (const change of c.decision.worktree ?? []) change.done = true;
      checkHg(c, true);
      if (c.gitCall) {
        c.gitCall.done = true;
        // The per-call check once more (its completion hook came while a background process of
        // it still ran, or never came): a plant is renamed, and every session pauses.
        const planted = quarantineGitFiles(session(c.sessionID), sessions.values(), c.gitCall);
        if (planted) pauseAll(planted, session(c.sessionID));
        try {
          gitStateTampered(session(c.sessionID));
        } catch {
          // the next decision checks again
        }
      }
      if (c.expecting) c.expecting.done = true;
      // Council project review 1, round 3: the layout check for every allowed call that is over,
      // not only an approved one that expected a repository. What a call planted pauses every
      // session now, and not at its own session's next decision: a subagent's session may make
      // none, and a session that starts later would take the tree as it then is for its baseline.
      // (An ask is checked here once it is approved and expected a repository, and otherwise at
      // its session's next decision.)
      if (!c.expecting && c.decision.effect !== "allow") return;
      try {
        const s = session(c.sessionID);
        const before = s.tampered;
        const found = gitTampered(s, RESUME_FILE);
        if (found && !before && s.tampered) pauseAll(found, s);
      } catch {
        // the next decision checks again
      }
    };
    let retirement: NodeJS.Timeout | undefined;
    let delay = 1000;
    const resetBackoff = () => {
      clearTimeout(retirement);
      retirement = undefined;
      delay = 1000;
    };
    const scheduleRetirement = () => {
      const pending = [...live].some((c) => (c.ended !== undefined && c.hgWatch?.size) || deleted.has(c.sessionID));
      if (!pending || stop.signal.aborted) {
        resetBackoff();
      } else if (!retirement) {
        retirement = setTimeout(() => {
          retirement = undefined;
          delay = Math.min(delay * 2, 15_000);
          backgroundSweep();
        }, delay);
        retirement.unref();
      }
    };
    // A background job can outlive its tool call. Neither a timer error nor a
    // failed exit check should stop the host from handling subsequent events.
    const backgroundSweep = (completed?: Call) => {
      try {
        sweep(completed);
      } catch (e) {
        console.error(`[opencode-automode] background completion check: ${errorMessage(e)}`);
        scheduleRetirement();
      }
    };
    const sweep = (completed?: Call) => {
      let procs: Set<string> | undefined | null = null;
      const running = (c: Call) => {
        if (procs === null) procs = runningTokens();
        return !procs || c.tokens.some((t) => procs!.has(t));
      };
      try {
        for (const c of [...live]) {
          const alive = !c.rejected && (c.ended !== undefined
            ? running(c)
            : c.started !== undefined || Date.now() - c.at < NEVER_STARTED_MS || running(c));
          if (!alive) finish(c);
        }
      } finally {
        for (const id of deleted) retire(id);
        scheduleRetirement();
        // execute.after and the terminal event both check a background job even
        // if another call failed to retire. A finished job has no watch left.
        if (completed) checkHg(completed);
      }
    };
    const toolEnded = (call: Call) => {
      call.settled = true;
      call.ended = Date.now();
      if (call.hgWatch && delay > 1000) resetBackoff();
    };
    // New-repository windows that are open: an approved command may be creating one.
    const windows = () => [...sessions.values()].flatMap((x) => x.expecting).filter((e) => Date.now() - e.at < EXPECT_MS);
    // Whether a call could write in one of these directories: its sandbox's writable roots, or
    // anywhere when it runs unsandboxed.
    const reaches = (c: Call, dirs: string[]) => !c.sandbox || dirs.some((d) => c.sandbox!.rw.some((r) => within(d, r) || within(r, d)));
    const asks = (c: Call) => c.decision.effect === "ask" || !!c.downgraded;
    const pushNote = (call: Call) => {
      const push = [...live].find((c) => c !== call && c.push && (!c.decided || (c.decision.effect === "allow" && !c.downgraded)));
      return push ? ` (a checked push is still running: ${clip(push.command, 80)}; approved, this runs outside the sandbox, and if it moves HEAD or a branch before the push finishes, the push sends that instead)` : "";
    };
    // Why an allowed call must ask because of what may run beside it.
    const besides = (call: Call, background: boolean): string | undefined => {
      const others = [...live].filter((c) => c !== call);
      if (call.push) {
        if (background) return "a push run in the background could send another branch than the one checked, if HEAD moves before it runs";
        const mover = others.find((c) => c.decided && (c.mover || asks(c)));
        if (mover) return `another call may still be running ${asks(mover) ? "that you were asked about" : "with a writable .git"} (${clip(mover.command, 80)}): it could move HEAD or a branch, so the push could send another branch than the one checked`;
      }
      if (call.mover) {
        const push = others.find((c) => c.push && (!c.decided || c.decision.effect === "allow"));
        if (push) return `a checked push may still be running (${clip(push.command, 80)}), and this call gets a writable .git, with which it could move HEAD or a branch under it`;
      }
      // Council project review 1, round 4: a call allowed earlier (in the same message, in the
      // background, in another session) is judged by the record as it was then. A write now could
      // change what it runs once it gets there: the write asks while one may still be running.
      if (call.decision.writes) {
        const runner = others.find((c) => c.decided && c.decision.effect === "allow" && c.decision.runsCode);
        if (runner) return `another allowed call that runs programs of the project may still be running (${clip(runner.command, 80)}), and what this call writes could change what that runs after it was judged`;
      }
      // (Round 6, the other way round: an allowed write decided before this call may not have run
      // yet, and this call was judged on the files as they are now.)
      if (call.decision.runsCode) {
        const writer = others.find((c) => c.decided && c.decision.effect === "allow" && c.decision.writes);
        if (writer) return `another allowed call that writes may still be running (${clip(writer.command, 80)}), and this call, which runs programs of the project, was judged on the files as they were before that write`;
      }
      const open = windows().find((e) => reaches(call, e.dirs));
      if (open) return `an approved command may still be creating a repository in ${open.dirs[0]}, and this call could write there`;
      return undefined;
    };

    // (Council project review 10, rounds 35 and 36, Sol: what approving an ask whose writes no
    // check read records: an ask the decision threw on, an allow turned into an ask after the
    // decision (it then runs unsandboxed and as issued), an edit whose check threw. The project
    // and every place a call can write are marked whole, as decide.ts withApproval marks such an
    // ask; where the marking throws too, the root is marked, so that every program after it goes
    // to the model.)
    const markApproved = (id: string) => () => {
      let s: SessionState | undefined;
      try {
        s = session(id);
        markEverywhere(s, configuredWritable);
      } catch {
        if (s && !s.unlisted.includes("/")) s.unlisted.push("/");
      }
      if (s) s.record.writes++;
    };

    // (Round 45, Sol) A variable of opencode's own environment that names a place a call can write
    // (guard.ts bentEnv): opencode's own git and rg read it.
    const opencodeEnvBent = (s: SessionState) => {
      // (Round 46, Sol: and git's counted configuration, which overrides its config files, the
      // snapshot's own `core.fsmonitor=false` among them: `core.fsmonitor` naming a project file
      // runs it. Any is enough to ask.)
      const count = process.env.GIT_CONFIG_COUNT?.trim();
      if (count && count !== "0") return `GIT_CONFIG_COUNT=${count}`;
      if (process.env.GIT_CONFIG_PARAMETERS) return `GIT_CONFIG_PARAMETERS=${process.env.GIT_CONFIG_PARAMETERS}`;
      // On a first edit, let decideFile take the snapshot with its own Scan so it
      // walks the tree only once. The environment check only needs checkout names.
      const writable = under([...writableDirs(s.roots ?? checkoutsOf(project)), ...tempDirs()]);
      return writableXdgPath(writable) ?? bentEnv(writable);
    };

    // A host can fail partway through setup. Unwind the registrations we already
    // have, keeping the original setup error even if a disposer also fails.
    const dropWritable = addPluginWritable((p) => under(writableDirs())(p));
    type Registration = { dispose(): Promise<void> };
    const hooks: Registration[] = [];
    async function register(start: () => Promise<Registration>) {
      try {
        hooks.push(await start());
      } catch (error) {
        await dispose().catch((e) => console.error(`[opencode-automode] cleanup failed: ${String(e)}`));
        throw error;
      }
    }

    await register(() => ctx.tool.hook("execute.before", (event) => during(event.sessionID, async () => {
      if (stop.signal.aborted) return;
      if (event.tool !== "shell" && event.tool !== "bash") {
        const given = event.input as { path?: unknown; filePath?: unknown; patchText?: unknown } | undefined;
        const named = [given?.path, given?.filePath, ...(typeof given?.patchText === "string" ? given.patchText.split("\n").filter((line) => line.trimStart().startsWith("***")) : [])];
        if (named.some((p) => typeof p === "string" && p.includes("\\"))) slashed.set(callKey(event.messageID, event.id), event.sessionID);
        return;
      }
      const input = event.input as { command?: unknown; workdir?: unknown; background?: unknown } | undefined;
      if (typeof input?.command !== "string") return;
      const command = input.command;
      // opencode resolves workdir against the session directory without following symlinks.
      const cwd = typeof input.workdir === "string" && input.workdir ? resolveWorkdir(project, input.workdir) : project;
      const started = performance.now();
      const at = Date.now();
      await inherit(event.sessionID);
      if (stop.signal.aborted) return;
      const s = session(event.sessionID);
      const call: Call = { command, cwd, sessionID: event.sessionID, decision: { effect: "ask", by: "rules", rule: "ask", reason: "deciding" }, at, tokens: [] };
      sweep();
      // A push holds its mark from here, through the dry run, until it is over. The mark is
      // read from the text that would run (the printed one), as the decision is: `git pu\⏎sh`
      // and `git push # note` are pushes too (found by the round 4 cross-check).
      try {
        const early = canonical(command);
        if (config.allowFeatureBranchPush && pushCandidate("ask" in early ? command : early.text, cwd)) call.push = true;
      } catch {
        call.push = true;
      }
      live.add(call);
      // The walks of this call: the decision and the plan share them (round 3, finding 40).
      // It is told the allowed paths, so that every caller splits the roots alike (finding 30).
      const scan = new Scan(config.allowedPaths, config.scanLimits);
      let decision: Decision;
      try {
        decision = await decide(s, cwd, command, scan);
      } catch (e) {
        // (Round 35, Sol: an ask the decision threw on: its approval marks, markApproved.)
        decision = { effect: "ask", by: "rules", rule: "ask", reason: `automode failed, asking instead: ${errorMessage(e)}`, approve: markApproved(event.sessionID) };
      }
      if (stop.signal.aborted) return;
      // Council project review 1, round 9: an edit or a write recorded between the decision and
      // now (the call is not yet marked decided, so the hold-back does not see it).
      if (decision.effect === "allow" && decision.runsCode && decision.recordAt !== undefined && s.record.writes !== decision.recordAt) {
        decision = { ...decision, effect: "ask", reason: "would be allowed, but a write was recorded while this call was being decided, and it runs programs of the project" };
      }
      call.decision = decision;
      call.at = Date.now();
      // An allow is an allow of the printed text (round 4, finding 16): that text is what runs,
      // so it is what the sandbox checks read. Without it nothing is allowed.
      if (decision.effect === "allow" && decision.printed === undefined) call.decision = decision = { ...decision, effect: "ask", reason: "would be allowed, but the command was not printed back, so what would run is not what was judged" };
      const run = decision.printed ?? command;
      // Allowed must mean it can work: what the sandbox would only make fail asks instead.
      // (A command too long for the one environment string the wrapper is handed it in is
      // caught where the shell is made, with the names of the variables it keeps.)
      const broken = decision.effect === "allow" && sandboxReady ? sandboxBreaks(run, cwd, s, configuredWritable, config.allowedPaths, scan) : undefined;
      // B8-9, the opposite case: with the sandbox off, an archive or a patch asks (the names it
      // writes are inside the file; decide.ts, unseenWrites).
      const blind = decision.effect === "allow" && !config.sandbox ? unseenWrites(run) : undefined;
      if (broken) call.decision = { ...decision, effect: "ask", reason: `would be allowed, but it cannot work in the sandbox: ${broken}` };
      else if (blind) call.decision = { ...decision, effect: "ask", reason: `would be allowed, but ${blind}` };
      else if (decision.effect === "allow" && sandboxReady) {
        try {
          const roots = projectRoots(s);
          call.exposeSsh = usesSsh(run, cwd, s, { guard });
          const gitWritable = gitOnly(run);
          call.mover = gitWritable;
          const p = plan(
            {
              projectRoots: roots,
              allowedPaths: config.allowedPaths,
              cacheDirs: config.sandboxWritable,
              gitWritable,
              // The repositories a git-only call works in: where its git commands end, and where
              // a push goes when that is on this machine.
              gitCwds: gitWritable ? gitDirectories(run, cwd) : [],
              // Those where a command writes its git directory: outside the writable roots it
              // would only fail, so it asks.
              gitWriteCwds: gitWritable ? gitWriteDirectories(run, cwd) : [],
              // Those where a command works on every worktree of the repository (`git gc`).
              gitMaintainCwds: gitWritable ? gitMaintainDirectories(run, cwd) : [],
              gitPushTo: gitWritable ? pushDestinations(run, cwd) : [],
              exposeSsh: call.exposeSsh,
              keepSockets: config.sandboxKeepSockets,
              showPaths: config.sandboxShowPaths,
              hidePaths: [...config.sandboxHidePaths, STATE_DIR],
              project,
            },
            scan,
          );
          if (p.problem) throw new Error(p.problem);
          call.sandbox = p;
        } catch (e) {
          call.decision = { ...decision, effect: "ask", reason: `would be allowed, but the sandbox could not be prepared: ${errorMessage(e)}` };
        }
      }
      // Unsandboxed (the sandbox switched off), an allowed git call can move anything.
      if (call.decision.effect === "allow" && !config.sandbox) call.mover = HOLDS_GIT.test(run);
      // (Council project review 10, round 44, Opus; Mythos's design: opencode runs git and rg by
      // its own PATH outside any sandbox; with the sandbox off nothing holds a directory of that
      // PATH a call could write, so where there is one no call is allowed. sandbox.ts,
      // opencodePathDirs, holds them for sandboxed calls.)
      // (Round 45, Sol: and git and rg read opencode's own environment, where a variable may name a
      // place a call can write, a library the loader loads (LD_PRELOAD), git's programs or config,
      // rg's config: nothing holds that, sandbox or not, so no call is allowed.)
      if (call.decision.effect === "allow") {
        const named = opencodeEnvBent(s);
        if (named !== undefined) call.decision = { ...call.decision, effect: "ask", reason: `would be allowed, but opencode's own environment has ${clip(named, 200)}, which could affect programs or files opencode uses outside the sandbox. Check the setting and writable directories before allowing calls` };
      }
      if (call.decision.effect === "allow" && !config.sandbox) {
        const top = realpath(project);
        // (Round 45, Opus: opencode's spawns take its PATH as it is: `~/bin` is a directory under
        // the one git runs in, not the home directory, as bash would read it.)
        const relative = (process.env.PATH ?? "").split(":").find((e) => !path.isAbsolute(e));
        // (Round 46, Sol: and each entry as the plan walks it, links and `..` and all, nothing made.)
        const rw = [...new Set([...writableDirs(s.roots), ...tempDirs()].map(realpath))];
        const walked = opencodePathDirs(rw, process.env.PATH, false);
        const bent = relative !== undefined ? relative || "an empty entry" : walked.ro[0] ?? bentPath(under(rw));
        if (bent !== undefined) call.decision = { ...call.decision, effect: "ask", reason: `would be allowed, but opencode's own PATH holds ${bent}, a directory a call can write, and with the sandbox off nothing keeps a call from putting a program there that opencode runs itself (git, for its snapshots, and rg), outside any sandbox. Start opencode without it to have calls allowed` };
        else if (walked.problems.length) call.decision = { ...call.decision, effect: "ask", reason: `would be allowed, but ${walked.problems[0]}. Start opencode without it to have calls allowed` };
        // (Round 46, Sol: and a Mercurial repository, whose hooks opencode's own hg runs.)
        const hg = call.decision.effect === "allow" ? mercurialRepos([project, top]) : [];
        if (hg.length) call.decision = { ...call.decision, effect: "ask", reason: `would be allowed, but ${hg[0]}` };
      }
      if (call.decision.effect === "allow" && !config.sandbox && DROPS_TOKEN.test(run)) call.decision = { ...call.decision, effect: "ask", reason: "would be allowed, but with the sandbox off it may empty its environment or hand its work to another process tree, which would hide from the plugin that it still runs, and a write or an edit beside it would not wait for it" };
      if (call.decision.effect === "allow") {
        const reason = besides(call, input.background === true);
        if (reason) call.decision = { ...call.decision, effect: "ask", reason: `would be allowed, but ${reason}` };
      }
      if (call.decision.effect !== "allow") call.mover = false;
      // (Round 36, Sol: an allow this hook turned into an ask has no recorder of its own; every
      // ask the decision makes has one, decide.ts withApproval.)
      if (call.decision.effect === "ask" && !call.decision.approve) call.decision = { ...call.decision, approve: markApproved(event.sessionID) };
      // An approved prompt runs unsandboxed: it could move HEAD under a checked push. Say so.
      if (call.decision.effect === "ask") call.decision = { ...call.decision, reason: call.decision.reason + pushNote(call) };
      call.decided = true;
      if (call.decision.effect === "deny") live.delete(call);
      // Every call is queued, asks too, until its permission is evaluated or it is over.
      const key = wrapKey(command, cwd);
      call.at = Date.now();
      toWrap.set(key, [...waiting(key), call]);
      // (Council project review 10, round 40, Opus: a command whose shell had not come yet lost
      // its place once 200 other commands followed, and its shell then got no marker. Only keys
      // no call waits under any longer go; a call waits for the window at most.)
      if (toWrap.size > 200) for (const k of [...toWrap.keys()]) if (!waiting(k).length) toWrap.delete(k);
      // If the user approves it, what it creates is expected, where it said it would create it.
      if (call.decision.effect === "ask" && !s.tampered) call.expects = expectedRepos(command, cwd);
      calls.set(callKey(event.messageID, event.id), call);
      // A call that may still run stays in the table whatever its size: its completion hook must
      // find it, for the check of what it left in the git directories it could write (round 4,
      // finding 21). The oldest calls that are over go first.
      // (Round 38, Sol: and so does a prompt not yet answered, which the sweep may have retired:
      // its approval must still find the call.)
      for (const [key, old] of calls) {
        if (calls.size <= 500) break;
        if (!live.has(old) && !unanswered(old)) calls.delete(key);
      }
      const { printed } = call.decision;
      log(config, { sessionID: event.sessionID, tool: event.tool, command: clip(command), cwd, ...call.decision, ...(call.decision.effect === "allow" && printed !== undefined && printed !== command ? { runs: clip(printed) } : {}), totalMs: Math.round(performance.now() - started) });
    })));

    // The user approved the prompt for this call: from now until the call is over, a repository
    // may appear where the command named one.
    // An allowed call that may still run and could write there makes the window expect nothing:
    // what appears may be that call's (finding 36). Calls decided later ask while it is open.
    const approved = (call: Call | undefined) => {
      if (!call) return;
      call.started ??= Date.now();
      // (Council project review 10, round 37, Opus: a prompt left unanswered past
      // NEVER_STARTED_MS was retired by the sweep; approved, it runs now, and a push or an edit
      // beside it must see it again: from now it counts as started, kept while it runs.
      // Round 38, Sol: an approval learned from the completion too, of a call whose background
      // process may live on: the sweep retires it once no process of it is left.)
      if (!call.rejected) live.add(call);
      // What the approved command writes is the session's writing, as an allowed command's is
      // (round 4, finding 4): the decision recorded it for this moment. It runs once.
      try {
        call.decision.approve?.();
      } catch {
        // A late approval can need a new snapshot. If it cannot be opened,
        // record the whole project and keep handling subsequent events.
        markApproved(call.sessionID)();
      }
      if (!call.expects || call.expecting) return;
      sweep();
      const expecting: Expected = { dirs: call.expects, at: Date.now() };
      if ([...live].some((c) => c !== call && c.decided && c.decision.effect === "allow" && !c.downgraded && reaches(c, expecting.dirs))) expecting.tainted = true;
      call.expecting = expecting;
      session(call.sessionID).expecting.push(expecting);
      // The approval was learned only when the call completed, and no process of it is left
      // (the sweep above retired it before it had an approval to close): its window closes
      // here, or every later call would ask until the approval ran out (round 4, finding 21).
      if (call.ended !== undefined && !live.has(call)) finish(call);
    };

    await register(() => ctx.tool.hook("execute.after", (event) => during(event.sessionID, async () => {
      if (stop.signal.aborted) return;
      const key = callKey(event.messageID, event.id);
      const call = calls.get(key);
      if (!call) return fileEnded(key, event.sessionID, event.status === "completed" ? "completed" : "await-event");
      toolEnded(call);
      // A command the plugin asked about only runs to the end when the user approved it. This
      // also covers an approval whose event has not arrived yet.
      // (Round 36, Sol: and a call the permission hook turned into an ask, whose decision is
      // still the allow.)
      if (event.status === "completed" && (call.decision.effect === "ask" || call.downgraded)) approved(call);
      // The per-call check, before the result goes back (opencode awaits this hook), also for a
      // call whose background process lives on: a plant is renamed, and every session pauses.
      if (call.gitCall) {
        const planted = quarantineGitFiles(session(call.sessionID), sessions.values(), call.gitCall);
        if (planted) pauseAll(planted, session(call.sessionID));
      }
      sweep(call);
    })));

    await register(() => ctx.shell.hook("create.before", (event) => {
      if (stop.signal.aborted) return;
      // Whether the shell runs as judged: in the sandbox, or (the sandbox off) as the printed text.
      let placed = false;
      const place = () => {
        // No shell the plugin sees inherits bash's own variables that change how a command is read
        // (BASH_ENV, SHELLOPTS, CDPATH and the like; shellOwn in sandbox.ts): the rules judged the
        // command as a bash with default settings reads it, whether it then runs in the sandbox,
        // with the sandbox off, or after a prompt (round 4, finding 29, sixth pass). opencode
        // builds the child's environment from the event after this hook. `sandboxKeepEnv` names
        // the ones that are yours to keep.
        for (const name of Object.keys(event.env)) if (shellOwn(name) && !config.sandboxKeepEnv.includes(name)) delete event.env[name];
        // (Project review 7, from review 6, Neon: a NODE_COMPILE_CACHE the shell's environment sets
        // and the plugin's does not moves node's code cache where the sandbox does not cover it,
        // and a later node outside the sandbox runs what a call left there. The shell gets the
        // plugin's own, which the sandbox covers, or none: node's default in the temp directory.)
        if (event.env.NODE_COMPILE_CACHE !== process.env.NODE_COMPILE_CACHE) {
          if (process.env.NODE_COMPILE_CACHE === undefined) delete event.env.NODE_COMPILE_CACHE;
          else event.env.NODE_COMPILE_CACHE = process.env.NODE_COMPILE_CACHE;
        }
        // create.before gets the raw workdir; opencode resolves it against the session directory.
        const key = wrapKey(event.command, resolveWorkdir(project, event.cwd));
        // Calls whose shell never came (the tool failed first, or opencode denied it) drop out,
        // so they cannot take the place of a later identical command.
        const queue = waiting(key);
        // Council project review 1, round 8: a call of this command and directory that is no longer
        // waiting (decided more than the window ago) and not settled may be this shell's: it is left
        // as it is, and that call's allow asks.
        for (const c of calls.values()) if (!c.settled && !queue.includes(c) && wrapKey(c.command, c.cwd) === key) c.unsure = true;
        if (!queue.length) return void toWrap.delete(key);
        toWrap.set(key, queue);
        // Marks the processes of this shell, whichever of the waiting calls it belongs to.
        const token = `${nonce}.${++shells}`;
        for (const c of queue) c.tokens.push(token);
        const shell = resolveShell(event.shell);
        const kind = shell ? path.basename(shell) : "";
        // Which of the waiting calls this shell belongs to cannot be known. It is sandboxed only
        // when that makes no difference: every one of them is an allow of the same session, of the
        // same printed text (identical commands print alike).
        const call = queue.at(-1)!;
        const run = call.decision.printed;
        const allAllowed = queue.every((c) => c.decision.effect === "allow" && !c.unsure && c.decision.printed === run) && run !== undefined && new Set(queue.map((c) => c.sessionID)).size === 1;
        const modelled = !!shell && WRAPPABLE.has(kind) && wrappable(shell);
        // The printed text is bash's reading of the command, and dash's can differ: under dash no
        // allow stands (it is not `modelled`), and the prompt names the reason.
        if (shell && path.basename(realpath(shell)) === "dash") for (const c of queue) c.dash = true;
        // A shell that inherits one of git's own variables that point it at another repository or
        // another configuration (`GIT_DIR`, `GIT_CONFIG_COUNT`, ...; gitElsewhere in sandbox.ts):
        // a git command in it was judged for the repository in its directory, and would work
        // somewhere else. The variable is the user's own setting, so it stays; the shell is left
        // as it is and a call that holds a git command asks, saying which variable (round 4,
        // finding 21, seventh pass). `sandboxKeepEnv` naming it changes nothing here: the checks
        // cannot judge git as that variable makes it work.
        // The other way round too (eighth pass): a variable that names the configuration git
        // reads, set for this process and not for the shell (opencode hands a shell its session's
        // environment), makes the checks' git read one file and the shell's git another.
        const elsewhere = gitElsewhere(event.env);
        if (elsewhere && queue.some((c) => HOLDS_GIT.test(c.decision.printed ?? c.command))) {
          for (const c of queue) {
            c.unsure = true;
            c.gitEnv = elsewhere;
            c.gitEnvLacks = event.env[elsewhere] === undefined;
          }
          event.env.AUTOMODE_CALL = token;
          return;
        }
        // CDPATH as the shell has it (ninth pass). Where `sandboxKeepEnv` names it the shell keeps
        // its own, which is its session's and need not be this process's: the checks followed a
        // `cd src` to `./src` by this process's CDPATH (guard.ts, shellCdpath), and the shell
        // would look `src` up somewhere else, or the other way round. A call that holds a `cd`
        // is then not run as decided: the shell is left as it is and the call asks, saying why,
        // as for a variable of git's that differs. (Not named there, the variable was taken out
        // above, and the two agree.)
        const cdpath = event.env.CDPATH || undefined;
        if (config.sandboxKeepEnv.includes("CDPATH") && cdpath !== shellCdpath() && queue.some((c) => HOLDS_CD.test(c.decision.printed ?? c.command))) {
          for (const c of queue) {
            c.unsure = true;
            c.cdpath = cdpath ?? "";
          }
          event.env.AUTOMODE_CALL = token;
          return;
        }
        // PATH as the shell has it (B10's reading): the checks judge a program's name by opencode's
        // own PATH (guard.ts, bentPath); a shell whose PATH holds an entry the session can write
        // that opencode's does not may find another program under an allowed name.
        const shellPath = event.env.PATH;
        if (shellPath !== process.env.PATH && queue.some((c) => c.decision.effect === "allow")) {
          const inProject = under(writableDirs());
          const bent = bentPath(inProject, shellPath ?? "");
          if (bent !== undefined && bentPath(inProject) === undefined) {
            for (const c of queue) {
              c.unsure = true;
              c.bentPath = bent;
            }
            event.env.AUTOMODE_CALL = token;
            return;
          }
        }
        // Council project review 1, round 2: what else the checks read from opencode's own
        // environment. A folded `"$(cat <<EOF ...)"` is the command as written only where the
        // shell's PATH finds the real cat; and the safe list holds by the variables that name a
        // program or a file it loads (PROGRAM_ENV), as by PATH above: one the shell has that names
        // a place the session can write, where opencode's own names none, is not what was judged.
        if (queue.some((c) => c.decision.effect === "allow")) {
          const inProject = under(writableDirs());
          const catOdd = shellPath !== process.env.PATH && queue.some((c) => c.decision.folded) && (pathFinds("cat", undefined, inProject, () => false, shellPath ?? "") !== undefined || !pathHas("cat", shellPath ?? ""));
          const shellBent = bentEnv(inProject, event.env);
          // (Round 10: and a locale whose charset can read a `\` as part of a character.)
          const locale = ["LC_ALL", "LC_CTYPE", "LANG"].find((n) => event.env[n] !== undefined && !localeOk(event.env[n]!));
          const name = catOdd ? "PATH" : shellBent !== undefined && bentEnv(inProject) === undefined ? shellBent.slice(0, shellBent.indexOf("=")) : locale;
          if (name) {
            for (const c of queue) {
              c.unsure = true;
              c.envDiffers = name;
            }
            event.env.AUTOMODE_CALL = token;
            return;
          }
        }
        if (!config.sandbox && allAllowed && modelled) {
          // No wrapper to hand the text to: the shell is given the printed text as its command.
          // opencode builds the shell's arguments from the event after this hook.
          event.command = run!;
          event.env.AUTOMODE_CALL = token;
          for (const c of queue) c.rewritten = true;
          placed = true;
          return;
        }
        if (!allAllowed || !modelled || !queue.every((c) => c.sandbox)) {
          // Left as it is. It may be the shell of any of them, so none may run on an allow.
          for (const c of queue) c.unsure = true;
          event.env.AUTOMODE_CALL = token;
          return;
        }
        // The plan made last is the freshest.
        const sandbox = call.sandbox!;
        if (!call.exposeSsh && !config.sandboxKeepSockets.length) delete event.env.SSH_AUTH_SOCK;
        // Only variables that plainly hold no credential pass. They are removed here, and lockwrite
        // drops everything not on the list as well, whatever environment it was started with.
        const { keep, dropped } = envKept(event.env, config.sandboxKeepEnv);
        // The wrapper is handed the command and the names it may keep as one environment string
        // each. One that the kernel would refuse fails the exec (E2BIG): the shell is left as it
        // is, and the call asks, saying why (round 4, finding 24, sixth pass).
        const tooLong = envStringProblem("AUTOMODE_COMMAND", run!) ?? envStringProblem("AUTOMODE_ENV_KEEP", joined(keep));
        if (tooLong) {
          for (const c of queue) {
            c.unsure = true;
            c.tooLong = tooLong;
          }
          event.env.AUTOMODE_CALL = token;
          return;
        }
        for (const name of dropped) delete event.env[name];
        if (dropped.length) log(config, { command: clip(call.command, 200), envDropped: dropped });
        event.env.AUTOMODE_ENV_KEEP = joined(keep);
        // lockwrite drops every AUTOMODE_* variable from the command's environment; its own process
        // keeps this one for as long as the command runs.
        event.env.AUTOMODE_CALL = token;
        event.env.AUTOMODE_SHELL = shell!;
        // What was judged is what runs: lockwrite runs this text in place of its `-c` argument.
        event.env.AUTOMODE_COMMAND = run!;
        event.env.AUTOMODE_RW = joined(sandbox.rw);
        event.env.AUTOMODE_RO = joined(sandbox.ro);
        event.env.AUTOMODE_REOPEN = joined(sandbox.reopen);
        event.env.AUTOMODE_HIDE = joined(sandbox.hide);
        event.env.AUTOMODE_PIN = joined(sandbox.pin);
        event.env.AUTOMODE_TMPFS = joined(sandbox.tmpfs);
        const coverFile = cover();
        if (coverFile) event.env.AUTOMODE_COVER = coverFile;
        event.shell = path.join(WRAPPER_DIR, kind);
        for (const c of queue) c.wrapped = true;
        placed = true;
      };
      place();
      // (Council project review 10, round 43, Sol: a shell left as it is runs only after the
      // permission prompt its call is asked at, and opencode asks none for a call in which it
      // finds no command: a `cd` into a directory, a declaration, an assignment or a lone
      // redirection, `cd src > .git/config`, ran without one (opencode 2.2.7 and 2.5.1, shell
      // parse and permissions). It is handed a first line that opencode reads as a command, so the
      // call is always asked about; the line does nothing.)
      if (!placed) event.command = `true automode\n${event.command}`;
    }));

    const apply = (event: { effect: string; message?: string }, decision: Decision) => {
      event.effect = decision.effect;
      if (decision.effect !== "allow") event.message = `automode: ${decision.reason}`;
    };

    await register(() => ctx.permission.hook("evaluate", (event) => during(event.sessionID, async () => {
      if (stop.signal.aborted) return;
      const base = { sessionID: event.sessionID, action: event.action, before: event.effect };
      try {
        await inherit(event.sessionID);
        if (stop.signal.aborted) return;
        // (Council project review 10, round 47, Opus: opencode looks a new session's project up by
        // running hg, outside any sandbox, where it finds a `.hg` (2.2.7 and 2.5.1 project.ts,
        // hgDiscover), and runs it for its status and diff: in a Mercurial repository, what is
        // not a shell call, an edit or a read asks too (those ask by the plan's problem), and a
        // subagent asks while an allowed call that writes may still be making one.)
        if (event.effect === "allow" && event.action !== "shell" && event.action !== "edit" && event.action !== "read") {
          const hg = mercurialRepos([project, realpath(project)]);
          const writer = event.action === "subagent" ? [...live].find((c) => c.decided && c.decision.effect === "allow" && !c.downgraded && c.decision.writes) : undefined;
          if (hg.length || writer) {
            const decision: Decision = { effect: "ask", by: "rules", rule: "ask", reason: hg.length ? hg[0] : `a new session makes opencode look for its project's repository, running hg where it finds a .hg, and another allowed call that writes may still be running (${clip(writer!.command, 80)})` };
            apply(event, decision);
            log(config, { ...base, ...decision });
            return;
          }
        }
        if (event.action === "shell") {
          const call = event.source ? calls.get(callKey(event.source.messageID, event.source.id)) : undefined;
          if (!call) {
            // A schedule's `if`/`until` check. This request is its approval, and the check later
            // runs outside any sandbox (opencode spawns it directly, with its whole environment).
            // Whoever created the schedule, it is judged like any command and can at most ask.
            if (event.metadata?.unattended === true) {
              const run = typeof event.metadata.run === "string" ? event.metadata.run : event.resources.join("\n");
              const decision = await decide(session(event.sessionID), project, run);
              if (stop.signal.aborted) return;
              if (decision.effect === "allow") {
                decision.effect = "ask";
                decision.reason = `a scheduled check runs unsandboxed (${decision.reason || "rules allow it"})`;
              }
              apply(event, decision);
              log(config, { ...base, command: clip(run), schedule: true, ...decision });
              return;
            }
            // A scheduled check's later runs re-ask on every slot; reuse a recent answer.
            const cacheKey = `${event.sessionID}\u0000${event.resources.join("\n")}`;
            const cached = unseen.get(cacheKey);
            if (cached && Date.now() - cached.at < 300_000) {
              apply(event, cached.decision);
              return;
            }
            // Not a tool call this plugin saw start. Judge the statements
            // opencode split out; nothing here can be sandboxed, so an allow becomes an ask.
            // (Whether or not the sandbox is on: a schedule's later checks come this way, and
            // a schedule is never auto-allowed.)
            const decision = await decide(session(event.sessionID), project, event.resources.join("\n"));
            if (stop.signal.aborted) return;
            if (decision.effect === "allow") {
              decision.effect = "ask";
              decision.reason = `would be allowed (${decision.reason || "rules"}), but this is not a tool call the plugin saw start, so it cannot be sandboxed`;
            }
            apply(event, decision);
            unseen.set(cacheKey, { at: Date.now(), decision });
            bound(unseen, 200);
            log(config, { ...base, command: clip(event.resources.join("\n")), unseen: true, ...decision });
            return;
          }
          const decision = { ...call.decision };
          const changed = session(call.sessionID).tampered;
          if (decision.effect === "allow" && changed) {
            decision.effect = "ask";
            decision.reason = `auto-allow paused for this session: ${changed.reason}. Check what is there; approving this prompt does not resume. To resume, run \`touch ${RESUME_FILE}\` in your own terminal.`;
          }
          call.settled = true;
          // An allow stands only when its shell runs the text that was judged: inside the
          // wrapper, or, with the sandbox off, as the command the shell was handed.
          // `unsure` counts with the sandbox off as well: a shell that came later for the same
          // command and was left as written may be this call's (round 4 cross-check).
          const sandboxMiss = decision.effect === "allow" && (call.unsure || (config.sandbox ? !call.wrapped : !call.rewritten));
          if (sandboxMiss) {
            decision.effect = "ask";
            const would = `would be allowed (${decision.reason || "rules"})`;
            decision.reason = call.dash
              ? `${would}, but the shell here is dash: the checks read a command as bash reads it, and dash reads some commands another way, so nothing runs without a prompt under dash. Set opencode's shell to bash to have commands allowed`
              : call.gitEnv && call.gitEnvLacks
                ? `${would}, but its shell does not inherit ${call.gitEnv}, which opencode's own environment sets: the checks read git's configuration as that variable says, and git in this shell would read another. Start opencode and its sessions with the same value (or with none), or approve this to run it as it is`
              : call.gitEnv
                ? `${would}, but its shell inherits ${call.gitEnv}, which makes git work in another repository or with another configuration than the one that was judged (the checks read the repository in the command's directory). Unset it where opencode is started, or approve this to run it as it is; naming it in sandboxKeepEnv keeps it for sandboxed shells and does not change this`
              : call.bentPath !== undefined
                ? `${would}, but its shell's PATH holds ${clip(call.bentPath, 200)}, a directory the session can write, which opencode's own PATH does not: the checks judged the programs it names by opencode's PATH, and this shell may find others under the same names. Start opencode and its sessions with the same PATH, or approve this to run it as it is`
              : call.envDiffers !== undefined
                ? `${would}, but its shell's ${call.envDiffers} is not opencode's own, which the checks judged it by (${call.envDiffers === "PATH" ? 'a "$(cat <<EOF ...)" is printed as its text only where PATH finds the real cat, and this one may not' : /^(LANG|LC_)/.test(call.envDiffers) ? "a charset other than UTF-8 can read a backslash as part of a character" : "it names a place the session can write, through which a program may run or load what the session wrote"}). Start opencode and its sessions with the same ${call.envDiffers}, or approve this to run it as it is`
              : call.cdpath !== undefined
                ? `${would}, but its shell ${call.cdpath ? `has CDPATH=${clip(call.cdpath, 200)}` : "has no CDPATH"} and opencode's own environment ${shellCdpath() ? `has ${clip(shellCdpath()!, 200)}` : "has none"} (sandboxKeepEnv keeps the shell's): bash looks the directory of a cd up in CDPATH, and the checks followed this command's cd as opencode's own environment says, so it may lead somewhere else in this shell. Start opencode and its sessions with the same CDPATH (or with none), or approve this to run it as it is`
              : call.tooLong
                ? `${would}, but the sandbox cannot be handed it: ${call.tooLong} (128 KiB for the command as it runs, and for the names of the environment variables it keeps)`
              : !config.sandbox
                ? `${would}, but its shell could not be handed the text that was judged (a shell other than bash, or an identical command issued at the same time that was not allowed)`
                : !sandboxReady
                  ? `${would}, but the sandbox is unavailable: ${sandboxProblem}`
                  : call.wrapped
                    ? `${would}, but an identical command issued at the same time was not, and their shells cannot be told apart. If you approve this one it may still run sandboxed`
                    : `${would}, but its shell could not be sandboxed`;
          }
          if (decision.effect === "allow" && !call.hgWatch) {
            try {
              call.hgWatch = watchHg(session(call.sessionID), configuredWritable);
            } catch (e) {
              decision.effect = "ask";
              decision.reason = `cannot check for a new Mercurial repository after this call: ${errorMessage(e)}`;
            }
          }
          // The record of what is in the git directories the call may write, before it starts.
          // Without it nothing could be compared when the call is over: it asks instead.
          if (decision.effect === "allow" && call.sandbox && !call.gitCall) {
            try {
              call.gitCall = noteGitCall(session(call.sessionID), call.decision.printed ?? call.command, call.sandbox.gitDirs, call.sandbox.gitWatch);
            } catch (e) {
              decision.effect = "ask";
              decision.reason = `would be allowed (${decision.reason || "rules"}), but a git directory it could write cannot be looked into, so what it leaves there could not be checked: ${errorMessage(e)}`;
            }
          }
          if (decision.effect === "allow") {
            call.started ??= Date.now();
            live.add(call);
          } else if (call.decision.effect === "allow") {
            releaseHg(call);
            call.downgraded = true;
            // (Round 36, Sol: approved, it runs unsandboxed and as issued, by a shell the checks
            // did not judge (a PATH that finds another program): markApproved.)
            call.decision = { ...call.decision, approve: markApproved(call.sessionID) };
            decision.reason += pushNote(call);
            // Correct the earlier allow with the same reason the prompt shows.
            log(config, { ...base, command: clip(call.command), effect: decision.effect, reason: decision.reason, sandboxMiss: sandboxMiss || undefined });
          }
          apply(event, decision);
          return;
        }
        // B10-9: an edit that asks records, when approved, what it writes from the resource that
        // asked on (that one by its own decision's record, the rest as decided then).
        const fileOf = (resource: string) => (path.isAbsolute(resource) ? resource : path.resolve(project, resource));
        const editAsked = (from: number, first?: Decision) => {
          if (event.action !== "edit" || !event.source) return;
          rememberEdit(callKey(event.source.messageID, event.source.id), event.sessionID, () => {
            try {
              first?.approve?.();
              for (const resource of event.resources.slice(first ? from + 1 : from)) decideFile(guard, session(event.sessionID), project, fileOf(resource))?.approve?.();
            } catch {
              // (Round 36: a check that throws at the approval: markApproved.)
              markApproved(event.sessionID)();
            }
          });
          // (Council project review 10, round 40, Opus: not bounded. A bound dropped the oldest
          // edit still waiting for its answer once 200 later ones asked, and its approval then
          // recorded nothing. Keep unanswered edits until reply, success or cancellation.)
        };
        if ((event.action === "edit" || event.action === "read") && event.source && slashed.has(callKey(event.source.messageID, event.source.id))) {
          const decision: Decision = { effect: "ask", by: "rules", rule: "ask", reason: "its path holds a backslash, which opencode (2.2.7) checks as a slash while the tool uses the name as given: the file checked may not be the one it touches" };
          apply(event, decision);
          log(config, { ...base, ...decision });
          // Approved, it may have written anywhere the name leads: as an approved shell call.
          if (event.action === "edit") rememberEdit(callKey(event.source.messageID, event.source.id), event.sessionID, markApproved(event.sessionID));
          return;
        }
        if (event.action === "edit") {
          // An edit could build a repository where an approved command may be creating one.
          sweep();
          const open = windows();
          for (const resource of event.resources) {
            const target = realish(fileOf(resource));
            const dir = open.flatMap((e) => e.dirs).find((d) => within(target, d));
            if (dir) {
              const decision: Decision = { effect: "ask", by: "rules", rule: "ask", reason: `edit inside ${dir}, where an approved command may still be creating a repository` };
              apply(event, decision);
              log(config, { ...base, target, ...decision });
              editAsked(0);
              return;
            }
          }
          // Council project review 1, round 5: as for a shell call that writes (besides).
          const runner = [...live].find((c) => c.decided && c.decision.effect === "allow" && c.decision.runsCode);
          if (runner) {
            const decision: Decision = { effect: "ask", by: "rules", rule: "ask", reason: `another allowed call that runs programs of the project may still be running (${clip(runner.command, 80)}), and this edit could change what that runs after it was judged` };
            apply(event, decision);
            log(config, { ...base, ...decision });
            editAsked(0);
            return;
          }
          // (Council project review 10, round 26, Opus: an allowed call that writes may still be
          // running, and the edit tool writes outside the sandbox: a link that call makes on the
          // edit's path after the edit was judged, `ln -s ~/.bashrc d` before an edit of `d`, or `d
          // -> .git/hooks` before one of `d/pre-commit`, would send the edit where no check looked.
          // The edit asks while a call that could write on its path may still be running.)
          // (Round 27, Sol: and where each leads, as the plan's writable roots are resolved: an edit
          // named through a link to the project, or a project opened through one.)
          const dirs = event.resources.flatMap((r) => [path.dirname(fileOf(r)), realish(path.dirname(fileOf(r)))]);
          const writer = [...live].find((c) => c.decided && c.decision.effect === "allow" && !c.downgraded && c.decision.writes && reaches(c, dirs));
          if (writer) {
            const decision: Decision = { effect: "ask", by: "rules", rule: "ask", reason: `another allowed call that writes may still be running (${clip(writer.command, 80)}), and a link it makes on this edit's path would send the edit somewhere no check looked at` };
            apply(event, decision);
            log(config, { ...base, ...decision });
            editAsked(0);
            return;
          }
          // (Council project review 10, round 45, Sol: opencode runs git, for its snapshots, and rg
          // with its own environment, outside any sandbox. Where a variable of it names a place a
          // call can write (LD_PRELOAD, GIT_CONFIG_GLOBAL, RIPGREP_CONFIG_PATH...), an edit there
          // changes what they load: every edit asks, as every call does. Before the file verdicts,
          // which record an allowed edit's write as made.)
          const named = opencodeEnvBent(session(event.sessionID));
          if (named !== undefined) {
            const decision: Decision = { effect: "ask", by: "rules", rule: "ask", reason: `opencode's own environment has ${clip(named, 200)}, which could affect programs or files opencode uses outside the sandbox. Check the setting and writable directories before allowing edits` };
            apply(event, decision);
            log(config, { ...base, ...decision });
            editAsked(0);
            return;
          }
        }
        if (event.action === "edit" || event.action === "read") {
          for (const [at, resource] of event.resources.entries()) {
            const target = fileOf(resource);
            const decision =
              event.action === "edit" ? decideFile(guard, session(event.sessionID), project, target) : decideRead(guard, session(event.sessionID), project, target);
            // Tighten only: a file verdict never turns opencode's ask into an allow.
            if (decision && decision.effect !== "allow") {
              apply(event, decision);
              log(config, { ...base, target, ...decision });
              if (decision.effect === "ask") editAsked(at, decision);
              return;
            }
          }
        }
      } catch (e) {
        if (stop.signal.aborted) return;
        const error = errorMessage(e);
        const reason = `automode failed, asking instead: ${error}`;
        const prompted = event.effect === "allow";
        if (prompted) {
          event.effect = "ask";
          event.message = reason;
        }
        // (Round 36, Sol: what this ask's approval records: an edit's, by its tool call, and a
        // shell call's that was allowed, as a downgraded one's: markApproved.)
        if (event.effect === "ask" && event.source) {
          const key = callKey(event.source.messageID, event.source.id);
          const shell = event.action === "shell" ? calls.get(key) : undefined;
          if (shell && shell.decision.effect === "allow") {
            releaseHg(shell);
            shell.downgraded = true;
            shell.decision = { ...shell.decision, approve: markApproved(shell.sessionID) };
          } else if (event.action === "edit") {
            rememberEdit(key, event.sessionID, markApproved(event.sessionID));
          }
        }
        log(config, { ...base, error, effect: event.effect, reason: prompted ? reason : undefined });
      }
    })));

    // (Council project review 10, round 39, Opus: a prompt still waiting for its answer is kept
    // past the bound, as the call table keeps its call: its reply must find the call, or an
    // approval would be learned only at the call's completion.)
    const trimPrompts = (deletedSession?: string) => {
      for (const [id, { key, save, sessionID }] of prompts) {
        if (deletedSession === undefined) {
          if (prompts.size <= 200) break;
          if (save) continue;
        } else if (sessionID !== deletedSession) continue;
        const c = key && calls.get(key);
        if ((c && unanswered(c)) || (key && editAsks.has(key))) continue;
        prompts.delete(id);
      }
    };
    void (async () => {
      try {
        for await (const raw of ctx.event.subscribe({ types: ["permission.asked", "permission.replied", "shell.exited", "session.deleted", "session.tool.success", "session.tool.failed"], signal: stop.signal })) {
          if (stop.signal.aborted) return;
          const event = raw as { type: string; location?: { directory?: unknown } | null; data?: Record<string, unknown> };
          // (Council project review 10, round 28, Sol: opencode (2.5.1) hands a plugin's
          // subscription every location's events, so an instance saw another project's prompts
          // and replies, and saved that project's "Always allow" here. Only this project's count;
          // one that names no location is no prompt of a session here.)
          const at = event.location?.directory;
          // OpenCode 2.5.1 publishes deletions without a location. Only a
          // session ID already known to this instance can retire anything.
          const unlocatedDeletion = event.type === "session.deleted" && event.location == null;
          if (!unlocatedDeletion && (typeof at !== "string" || (at !== project && realish(at) !== projectKey))) continue;
          if (event.type === "shell.exited") {
            backgroundSweep();
            continue;
          }
          const data = event.data ?? {};
          if (event.type === "session.deleted") {
            const id = data.sessionID;
            if (typeof id !== "string") continue;
            trimPrompts(id);
            if (sessions.has(id) || busy.has(id) || lineage.has(id)) {
              deleted.add(id);
              backgroundSweep();
            }
            continue;
          }
          // A terminal tool event can still arrive when execute.after was skipped.
          // A failure before permission evaluation has no reply to wait for.
          // After evaluation, keep outstanding prompts unless the edit was aborted.
          if (event.type === "session.tool.success" || event.type === "session.tool.failed") {
            if (typeof data.assistantMessageID !== "string" || typeof data.id !== "string" || typeof data.sessionID !== "string") continue;
            const key = callKey(data.assistantMessageID, data.id);
            const call = calls.get(key);
            if (!call) {
              const error = data.error as { type?: unknown } | undefined;
              fileEnded(key, data.sessionID, event.type === "session.tool.success" ? "completed" : error?.type === "aborted" ? "aborted" : "failed");
              continue;
            }
            if (call.ended !== undefined || call.sessionID !== data.sessionID) continue;
            if (call.started === undefined && (call.settled || event.type !== "session.tool.failed")) continue;
            toolEnded(call);
            backgroundSweep(call);
            continue;
          }
          if (event.type === "permission.asked" && (data.action === "shell" || data.action === "edit") && typeof data.id === "string") {
            const source = data.source as { type?: unknown; messageID?: unknown; id?: unknown } | undefined;
            const key = source?.type === "tool" && typeof source.messageID === "string" && typeof source.id === "string" ? callKey(source.messageID, source.id) : undefined;
            const save = data.action === "shell" && Array.isArray(data.save) ? data.save.filter((x): x is string => typeof x === "string") : [];
            const sessionID = typeof data.sessionID === "string" ? data.sessionID : undefined;
            if (key || save.length) prompts.set(data.id, { key, sessionID, save: save.length ? save : undefined });
            trimPrompts();
          } else if (event.type === "permission.replied" && typeof data.requestID === "string") {
            const { key: asked, save } = prompts.get(data.requestID) ?? {};
            prompts.delete(data.requestID);
            if (asked && editAsks.has(asked)) editSettled(asked, data.reply === "once" || data.reply === "always");
            if (asked && (data.reply === "once" || data.reply === "always")) approved(calls.get(asked));
            else if (asked && data.reply === "reject") {
              const rejected = calls.get(asked);
              if (rejected) {
                rejected.rejected = true;
                if (deleted.has(rejected.sessionID)) backgroundSweep();
              }
            }
            if (data.reply === "always" && save) {
              // Kept per project, used like a prompt's session pick (never over a firm ask), and
              // only for plain patterns that do not wrap another program.
              const plain = save.filter(mirrorable);
              if (plain.length) {
                try {
                  always = saveAlways(projectKey, plain);
                  guard = makeGuard();
                } catch (e) {
                  console.error(`[opencode-automode] could not save Always allow to ${ALWAYS_FILE}: ${String(e)}`);
                  continue;
                }
              }
              log(config, { action: "shell", always: plain, ignored: save.filter((p) => !plain.includes(p)) });
            }
          }
        }
      } catch (e) {
        if (!stop.signal.aborted) console.error(`[opencode-automode] event stream ended: ${errorMessage(e)}`);
      }
    })();

    return dispose;

    async function dispose() {
      if (stop.signal.aborted) return;
      stop.abort();
      resetBackoff();
      for (const c of live) {
        try {
          checkHg(c, true);
        } catch (e) {
          console.error(`[opencode-automode] shutdown check failed: ${String(e)}`);
        }
      }
      if (shared) RECORDS.delete(shared);
      const errors: unknown[] = [];
      for (const s of sessions.values()) {
        try {
          closeGitSnapshot(s);
        } catch (e) {
          errors.push(e);
        }
      }
      sessions.clear();
      calls.clear();
      live.clear();
      toWrap.clear();
      for (const hook of hooks.reverse()) {
        try {
          await hook.dispose();
        } catch (e) {
          errors.push(e);
        }
      }
      dropWritable();
      if (errors.length === 1) throw errors[0];
      if (errors.length) throw new AggregateError(errors, "automode cleanup failed");
    }
  },
});

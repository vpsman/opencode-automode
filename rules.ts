// Derived from rules.ts of pi-automode-classifier v0.4.1 (commit e61ea96),
// https://github.com/deepu105/pi-automode-classifier — MIT, see LICENSE.pi-automode-classifier.
// Maintained here since: its bugs are fixed in this file, each with a case in
// test/rules.test.mts, and upstream releases are reviewed by hand against e61ea96 rather than
// copied over it.

// Deterministic rules for pi-automode-classifier. They run before the model and settle
// most tool calls:
//   deny     - blocked outright (wipes of /, $HOME or a system directory, disk formatting)
//   ask      - needs a confirm prompt (root, remote or outward-facing actions, deletes and
//              writes outside the working directory, reads of credential files, edits to this
//              guard's own files and to Pi's own files)
//   allow    - read-only commands, builds and tests, file changes inside the working directory,
//              running a file of the project or one the agent wrote in this session
//   classify - everything else goes to the decider
// With the chat decider, asks go to it as well, except the firm and locked ones (forDecider).
//
// A compound command gets the most severe verdict of its parts. Command substitutions and
// `sh -c` strings are parsed as commands too. Syntax the parser does not model (unbalanced
// quotes) is never allowed by rule.
//
// User rules (UserRules) replace the built-in verdict of a simple command. Two things they
// cannot replace: a built-in deny, and the ask for changes to the guard's own files.
//
// The rules also follow which files a session wrote or downloaded (Scope.files), so a script
// the agent wrote runs without the model and a downloaded one asks. Only writes the rules can
// see are followed: redirects, cp, mv, tee, curl and wget, not what a program writes itself.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

export type Action = "allow" | "classify" | "ask" | "deny";
export interface Verdict {
  action: Action;
  reason: string;
  // An ask only because a tool is spelled in a way its reader is not trusted with
  // (`unreadSpelling`): another check's ask, with a reason of its own, is shown instead.
  spelling?: true;
  // A user allow rule cannot replace this verdict.
  locked?: boolean;
  // An ask that stays an ask with the chat decider: your own ask rules and the critical asks.
  // Every other ask goes to the decider instead.
  firm?: boolean;
  // Root, credential reads and running downloaded code: a firm ask that is also blocked without
  // a UI, whatever `withoutUi.onAsk` says. A user rule for the command still replaces it.
  critical?: boolean;
  // Set when the call asks because it changes something outside the working directory: the
  // folder a "for this session" permission would cover.
  dir?: string;
  // Set when one command decides the verdict: an allow pattern for it that the confirm prompt
  // can offer, for the session and, unless fromAsk, in the config file too.
  pattern?: string;
  // The pattern came from an ask, so it is offered for the session only, never saved.
  fromAsk?: boolean;
  // An ask the rules sent to the chat model. It skips the classifiers listed before the chat
  // model: only the chat model sees whether the user asked for it.
  ruleAsk?: boolean;
  // Set on a classify verdict that runs files the session wrote: their paths, so the decider can
  // be given what runs.
  files?: string[];
}

const HOME = os.homedir();
const RANK: Record<Action, number> = { allow: 0, classify: 1, ask: 2, deny: 3 };
export function worst(...verdicts: Verdict[]): Verdict {
  const hold = (v: Verdict) => (v.locked ? 3 : v.critical ? 2 : v.firm ? 1 : 0);
  const w = verdicts.reduce((a, b) => (RANK[b.action] > RANK[a.action] || (RANK[b.action] === RANK[a.action] && hold(b) > hold(a)) ? b : a));
  // Files that run go to the decider whichever part of the command runs them.
  const files = verdicts.flatMap((v) => v.files ?? []);
  return files.length && w.action === "classify" ? { ...w, files: [...new Set(files)] } : w;
}
const ALLOW: Verdict = { action: "allow", reason: "" };
const classify = (reason: string): Verdict => ({ action: "classify", reason });
const ask = (reason: string): Verdict => ({ action: "ask", reason });
const deny = (reason: string): Verdict => ({ action: "deny", reason });
const guardAsk = (reason: string): Verdict => ({ action: "ask", reason, locked: true });
const criticalAsk = (reason: string): Verdict => ({ action: "ask", reason, firm: true, critical: true });
// With the chat decider, Claude Code's split: the rules allow what is plainly routine and block
// what is plainly destructive, and the decider judges the rest instead of you being asked.
const forDecider = (v: Verdict, scope: Scope): Verdict => (scope.chatDecider && v.action === "ask" && !v.locked && !v.firm ? { ...v, action: "classify", ruleAsk: true } : v);

// ---- paths ----

// realpath that also works for a path that does not exist: resolves the deepest existing
// ancestor and keeps the rest. A link whose target is not there (yet) is followed, as the kernel
// follows it when a write creates the file: `notes.md -> ~/.bash_profile` is judged as
// ~/.bash_profile, not as a new file in the project (council round 1). Past 40 links the kernel
// refuses the write, and the path is kept as it was.
export function realish(p: string): string {
  const tail: string[] = [];
  let cur = p;
  for (let hops = 0; ; ) {
    try {
      return path.join(fs.realpathSync.native(cur), ...tail);
    } catch {
      // (The link's own directory exists, and is resolved first. The target is joined on as
      // text, not normalised: realpath then takes each `..` after the link before it, as the
      // kernel does (`pivot/../x` with `pivot -> ../deep`: council round 2).)
      // (Not in /dev or /proc: `/dev/stdout` leads to a descriptor, which is no path.)
      let target: string | undefined;
      try {
        if (!/^\/(dev|proc)(\/|$)/.test(cur) && fs.lstatSync(cur).isSymbolicLink()) {
          const text = fs.readlinkSync(cur);
          target = path.isAbsolute(text) ? text : `${fs.realpathSync.native(path.dirname(cur))}/${text}`;
        }
      } catch {}
      if (target !== undefined && ++hops <= 40) {
        cur = target;
        continue;
      }
      const parent = path.dirname(cur);
      if (parent === cur) return p;
      tail.unshift(path.basename(cur));
      cur = parent;
    }
  }
}

export function within(p: string, dir: string, strict = false): boolean {
  const rel = path.relative(dir, p);
  if (rel === "") return !strict;
  return rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel);
}

// (/dev/shm is shared memory: a temp directory, as the README and guard.ts count it.)
const TMP_DIRS = [...new Set(["/tmp", "/var/tmp", "/dev/shm", os.tmpdir()].map(realish))];
// (/dev/full takes no write: every write to it fails, which is what a test of a write error wants.)
const DEV_SINKS = /^\/dev\/(null|zero|full|stdout|stderr|tty|fd\/\d+)$/;
// (opencode-automode: a sink is told by the path as written, absolute and without `..`, not by
// resolving it in this process, whose own descriptors are not the command's: `/dev/stderr` led to
// a terminal here and to a pipe there. A word that resolves to /dev/null through links is a sink
// too; any other device it reaches is not.)
const devSink = (word: string, p: string | undefined) => (word.startsWith("/") && !/(^|\/)\.\.(\/|$)/.test(word) && DEV_SINKS.test(path.normalize(word))) || p === "/dev/null";

// Where the content of a file written in this session came from: the agent itself (write tool,
// heredoc, echo, printf), a download, or a command whose output the rules cannot know.
export type Origin = "authored" | "fetched" | "other";
export type SessionFiles = Map<string, Origin>;

export interface Scope {
  // Working directory, or undefined once a `cd` made it unknown.
  cwd: string | undefined;
  // Project root: file changes inside it are allowed. Undefined when Pi runs from $HOME or above.
  root: string | undefined;
  // This guard's own files and Pi's settings. Changes to them always ask.
  guarded: string[];
  // Pi's agent directory. See isPiFile.
  piDirs: string[];
  // Extra directories where file changes are allowed, like the project root.
  allowed: string[];
  rules?: UserRules;
  // Patterns allowed for the session in a prompt. Unlike your own rules they never replace a
  // firm ask: root, a credential read or downloaded code still asks.
  picked?: Matcher[];
  // Files written by earlier calls of the session.
  files: SessionFiles;
  // (Round 119.) The code is part of a pipe, or runs inside a command that is.
  inPipe?: boolean;
  // (Round 120.) The code is run by another shell (`bash -c`, `eval`): ssh there keeps its ask.
  inCode?: boolean;
  // Files the call being checked would write. commitWrites() adds them to `files` once the
  // call is allowed to run.
  pending: SessionFiles;
  // True for a file of the project checkout: tracked or ignored by the session's git repository.
  project?: (p: string) => boolean;
  // With the chat decider, running a file the session wrote or edited goes to it instead of being
  // allowed. Otherwise writing code to a file and running it would skip the decider.
  chatDecider?: boolean;
  // Shell variables the command set to known literal text before this point.
  vars?: Map<string, string>;
  // Single-assignment constant variables resolved during bashVerdict (depth 0), for decide.ts.
  resolvedVars?: Map<string, string>;
  // Variables of a `for` loop over literal words, so they only ever hold one of those words.
  loopVars?: Set<string>;
  // The words, globs included, that the variable of a `for` loop takes in turn.
  loopValues?: Map<string, string[]>;
  // The command binds a variable to values it reads or loops over (for, select, read, mapfile,
  // readarray), anywhere, in a subshell too (project review 7, round 73).
  binds?: boolean;
  // Symbolic links the command being checked creates, to the path each leads to.
  links?: Map<string, string>;
  // True for a path the caller protects by name (decide.ts: `.git`, opencode's project files, a
  // hook manager's files). Held against a write's path as the rules resolve it, `$x` included
  // (project review 3, round 3, Mythos: `x=opencode; echo '{}' > $x.json`).
  protectedName?: (p: string) => boolean;
  // True for a variable the command does not set anywhere: it holds what the environment the
  // command starts with gives it (the environment of opencode, which runs it), or nothing.
  unassigned?: (name: string) => boolean;
  // The variables the call assigns where the text the rules are given no longer shows it: by
  // arithmetic, which the caller's printer takes out (decide.ts; project review 3, round 5). And
  // those it may not assign for the same reason: behind arithmetic that can end the line (round 6).
  reassigned?: Set<string>;
  // (Project review 7, round 161, Neon: the text that runs holds what the judged text does not show,
  // arithmetic (`$((TERM=1))` judged as `0`) or a descriptor copy (`<&3`, dropped): decide.ts says so.)
  unjudged?: boolean;
  // (Round 225.) The call holds a command that may remove files before a runner reads its tree: runners
  // count as moved.
  treeChanged?: boolean;
}

const expandHome = (p: string) => (p === "~" || p.startsWith("~/") ? HOME + p.slice(1) : p);
const withTargets = (paths: string[]) => [...new Set(paths.map(expandHome).flatMap((p) => [p, realish(p)]))];

export interface ScopeOptions {
  allowedPaths?: string[];
  piDirs?: string[];
  rules?: UserRules;
  picked?: Matcher[];
  files?: SessionFiles;
  project?: (p: string) => boolean;
  chatDecider?: boolean;
}

export function makeScope(cwd: string, guarded: string[], options: ScopeOptions = {}): Scope {
  const real = realish(cwd);
  return {
    cwd: real,
    root: within(HOME, real) ? undefined : real,
    guarded: withTargets(guarded),
    piDirs: withTargets(options.piDirs ?? []),
    allowed: withTargets(options.allowedPaths ?? []),
    rules: options.rules,
    picked: options.picked,
    files: options.files ?? new Map(),
    pending: new Map(),
    project: options.project,
    chatDecider: options.chatDecider,
  };
}

// Call after a checked tool call was allowed to run.
export function commitWrites(scope: Scope) {
  for (const [p, origin] of scope.pending) scope.files.set(p, origin);
}

// ---- user rules ----

export interface Matcher {
  source: string;
  test(text: string): boolean;
  // Also tested on the command with its program by name (`npm install` for `/usr/bin/npm
  // install`), for deny, ask and classify. Set on compiled patterns; a matcher without it is
  // tested on exactly the raw text, then the unwrapped one.
  byName?: boolean;
  // Tested, as an allow, on the words with a blank inside one of them held apart (`allowedBy`).
  // Set on compiled patterns; the guard's own matchers take the words joined by blanks.
  apart?: boolean;
}
export type UserRules = Record<Action, Matcher[]>;

// A pattern is a glob over one whole simple command, where `*` matches any text and a
// trailing ` *` also matches no arguments. With a `re:` prefix it is a regular expression.
export function compilePattern(pattern: string): Matcher {
  let re: RegExp;
  if (pattern.startsWith("re:")) re = new RegExp(pattern.slice(3), "s");
  else {
    const words = pattern.trim().split(/\s+/).join(" ");
    const open = words.endsWith(" *");
    const body = (open ? words.slice(0, -2) : words).split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*");
    re = new RegExp(`^${body}${open ? "( .*)?" : ""}$`, "s");
  }
  return { source: pattern, test: (text) => re.test(text), byName: true, apart: true };
}

export function compileRules(rules: Partial<Record<Action, string[]>>): UserRules {
  const compile = (action: Action) => (rules[action] ?? []).map(compilePattern);
  return { deny: compile("deny"), ask: compile("ask"), classify: compile("classify"), allow: compile("allow") };
}

// deny, ask and classify rules also match the command without its wrappers (`timeout 60`,
// `FOO=1`). An allow rule must match the command as written, or without the shell keywords
// and wrappers that do not change what runs (`then`, `timeout 60`, `nice`). It does not match
// behind `env` or a VAR=value assignment, which can change what runs.
function userVerdict(argv: string[], rules: UserRules): Verdict | undefined {
  const raw = argv.join(" ");
  const inner = unwrap(argv);
  const bare = inner.join(" ");
  // A program named by its path is also matched by its name: an ask rule for `npm install *`
  // covers `/usr/bin/npm install`. (Not for allow rules, which match as written.)
  const named = [...new Set([inner.length ? [path.basename(inner[0]), ...inner.slice(1)].join(" ") : "", argv.length ? [path.basename(argv[0]), ...argv.slice(1)].join(" ") : ""])].filter((t) => t !== "" && t !== raw && t !== bare);
  for (const action of ["deny", "ask", "classify"] as const) {
    const hit = rules[action].find((m) => m.test(raw) || m.test(bare) || (!!m.byName && named.some((t) => m.test(t))));
    if (hit) return { action, reason: `your ${action} rule "${hit.source}"`, ...(action === "ask" && { firm: true }) };
  }
  return allowedBy(argv, rules.allow) ? ALLOW : undefined;
}

// (Council project review 10, round 41, Sol: an allow pattern is text over the words joined by
// spaces, so one word with a space in it, a program named `cat helper`, read as `cat *`. For a
// pattern a space inside a word stands as NUL, which no argument holds: `*` still takes it, a
// space in the pattern does not.)
const joined = (argv: string[], apart: boolean) => (apart ? argv.map((w) => w.replace(/\s/g, "\0")) : argv).join(" ");
function allowedBy(argv: string[], allow: Matcher[]): boolean {
  const inner = unwrap(argv, SAME_PROGRAM_WRAPPERS);
  return allow.some((m) => {
    const apart = !!m.apart;
    const plain = joined(inner, apart);
    return m.test(joined(argv, apart)) || (plain !== "" && m.test(plain));
  });
}

// Absolute path for a shell word, or undefined when it cannot be known (variable, ~user,
// relative path after an unknown cd).
const expandVars = (word: string, scope: Scope) => word.replace(/\$\{(\w+)\}|\$(\w+)/g, (m, a, b) => ((a ?? b) === "PWD" ? scope.cwd : scope.vars?.get(a ?? b)) ?? m);
function resolveWord(word: string, scope: Scope): string | undefined {
  word = expandVars(word, scope);
  if (/[$`]/.test(word)) return undefined;
  if (word === "~" || word.startsWith("~/")) word = HOME + word.slice(1);
  else if (word === "~+" || word.startsWith("~+/")) {
    if (!scope.cwd) return undefined;
    word = scope.cwd + word.slice(2);
  } else if (word.startsWith("~")) return undefined;
  if (!path.isAbsolute(word)) {
    if (!scope.cwd) return undefined;
    word = path.resolve(scope.cwd, word);
  }
  const own = ownProcessPath(word, scope);
  if (own !== false) return own;
  return realish(path.normalize(word));
}

// Paths that lead through the process that opens them: /proc/self is the shell running the
// command, not this one, and /dev/stdout and /dev/fd/N are that shell's descriptors. They are read
// by their text: /proc/self/cwd is the command's working directory, /proc/self/root is /, a
// descriptor is a sink (kept as /dev/fd/N or /dev/stdout), and the rest of /proc/self is no
// known path. False for any other path.
function ownProcessPath(word: string, scope: Scope): string | undefined | false {
  const m = /^\/(proc\/(self|thread-self)|dev)(\/.*)?$/.exec(word);
  if (!m) return false;
  const rest = m[3] ?? "";
  if (m[1] === "dev") {
    const sink = /^\/(stdin|stdout|stderr|fd\/\d+)$/.exec(rest);
    if (sink) return `/dev${rest}`;
    return /^\/(stdin|stdout|stderr|fd)(\/|$)/.test(rest) ? undefined : false;
  }
  // A `..` after a link is taken from the link's target, which is not known here.
  if (/(^|\/)\.\.(\/|$)/.test(rest)) return undefined;
  const cwd = /^\/cwd(\/.*)?$/.exec(rest);
  if (cwd) return scope.cwd ? realish(path.join(scope.cwd, cwd[1] ?? "")) : undefined;
  const root = /^\/root(\/.*)?$/.exec(rest);
  if (root) return realish(path.normalize(root[1] || "/"));
  const fd = /^\/fd\/(\d+)$/.exec(rest);
  return fd ? `/dev/fd/${fd[1]}` : undefined;
}

// A path through a link this same command creates before it reads the path (`ln -s ~/.config/gh
// g; cat g/hosts.yml`): the link is not there yet when the command is checked. (Writes through
// such a link are held by the checks around the rules, which also know which programs act on
// the link itself, as mv does.)
function followLinks(p: string, scope: Scope): string {
  for (let hops = 0; scope.links && hops < 40; hops++) {
    const hit = [...scope.links].find(([link]) => within(p, link));
    if (!hit) break;
    const [link, target] = hit;
    const next = realish(path.join(target, path.relative(link, p)));
    if (next === p) break;
    p = next;
  }
  return p;
}

const isGuarded = (p: string | undefined, scope: Scope) => !!p && scope.guarded.some((g) => within(p, g));
// Pi's own configuration, instructions and code: its agent directory, any `.pi` directory (a
// project's Pi config, or a dotfiles copy of the agent directory) and the context files Pi reads
// in every directory. A change to them changes what later sessions do, so it asks you, also with
// the chat decider. Your own allow rules can replace that ask.
const CONTEXT_FILES = new Set(["AGENTS.md", "AGENTS.override.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD"]);
const isPiFile = (p: string | undefined, scope: Scope) => !!p && (p.split("/").includes(".pi") || CONTEXT_FILES.has(path.basename(p)) || scope.piDirs.some((d) => within(p, d)) || !!scope.protectedName?.(p));
const piAsk = (reason: string): Verdict => ({ action: "ask", reason, firm: true });
const inTmp = (p: string) => TMP_DIRS.some((d) => within(p, d, true));
// Provably inside the project or a temp directory.
const isLocal = (p: string | undefined, scope: Scope) =>
  !!p && ((!!scope.root && within(p, scope.root)) || inTmp(p) || scope.allowed.some((d) => within(p, d)));
// /, a top-level directory, $HOME or a parent of it.
export const isRootLike = (p: string) => p === "/" || path.dirname(p) === "/" || within(HOME, p);
const BARE_GLOB = /^(\*|\.\*|\.\[!\.\]\*|\{.*\})$/;

// The folder a session permission for `p` would cover: the git checkout or worktree it is in,
// else its parent directory. Undefined for /, $HOME and system directories, which are never
// opened as a whole.
function folderFor(p: string | undefined): string | undefined {
  if (!p) return undefined;
  const parent = path.dirname(p);
  for (let d = parent; !isRootLike(d); d = path.dirname(d)) {
    if (fs.existsSync(path.join(d, ".git"))) return d;
  }
  return isRootLike(parent) ? undefined : parent;
}
// An ask for a change outside the working directory, with the folder it could be allowed for.
// The `dir` key is there even when no folder can be offered: such an ask is about a path, so it
// never gets a command pattern.
const outside = (reason: string, p: string | undefined): Verdict => ({ action: "ask", reason, dir: folderFor(p) });

// ---- files of the session ----

const originOf = (p: string, scope: Scope) => scope.pending.get(p) ?? scope.files.get(p);
// A place in a temp directory outside the project that this session did not make: another program may have filled it.
export function tempOutsideProject(p: string | undefined, scope: Scope): boolean {
  return !!p && inTmp(p) && !(scope.root && within(p, scope.root)) && originOf(p, scope) === undefined;
}
// Records that the call writes `p`. A download stays one until the agent rewrites the whole file.
function note(p: string | undefined, origin: Origin, scope: Scope) {
  if (p && !(origin === "other" && originOf(p, scope) === "fetched")) scope.pending.set(p, origin);
}
const isFetched = (word: string, scope: Scope) => {
  const p = resolveWord(word, scope);
  return !!p && originOf(p, scope) === "fetched";
};

// A script with one of these in its name or arguments stays with the model, even when it is
// a file of the project.
const OUTWARD_WORDS = /deploy|publish|release|upload|prod/i;

// Verdict for running the file `word` with `args`, or undefined when the rules cannot tell.
// A file the agent wrote in this session and a file of the project checkout are allowed: they
// run the same code as the project's build and tests. A download asks.
function runFile(word: string, args: string[], scope: Scope): Verdict | undefined {
  const p = resolveWord(word, scope);
  if (!p) return undefined;
  const origin = originOf(p, scope);
  if (origin === "fetched") return criticalAsk(`runs a file downloaded in this session: ${word}`);
  if (isGuarded(p, scope) || !isLocal(p, scope) || OUTWARD_WORDS.test([path.basename(word), ...args].join(" "))) return undefined;
  // A file the session wrote goes to the decider, whichever decider that is: otherwise writing code
  // to a file and running it would skip every check. A file written by this same command is in the
  // command itself.
  if (origin === "authored") return { ...classify(`runs ${word}, which this session wrote`), files: scope.pending.has(p) ? [] : [p] };
  return origin === undefined && scope.project?.(p) ? ALLOW : undefined;
}

// ---- credentials ----

// Places that hold credentials, in any home directory, and file names that do so anywhere.
// Reading one puts it into the agent's transcript, so it asks even for a read-only command.
const SECRET_PLACES = [
  /\/\.(ssh|aws|gnupg|kube|azure|oci|password-store)(\/|$)/,
  /\/\.config\/(gcloud|op|gh\/hosts\.yml)(\/|$)/,
  /\/\.docker\/config\.json$/,
  /\/\.cargo\/credentials(\.toml)?$/,
  /\/\.terraform\.d\/credentials\.tfrc\.json$/,
  /\/\.local\/share\/keyrings(\/|$)/,
  /\/Library\/Keychains(\/|$)/,
  /^\/etc\/(g?shadow-?|ssl\/private(\/.*)?|ssh\/ssh_host_\w+_key)$/,
  /^\/proc\/[^/]+\/(?:task\/[^/]+\/)?environ$/,
];
const SECRET_NAMES =
  /^(id_(rsa|dsa|ecdsa|ed25519)(_[\w.-]+)?|.+\.(pem|key|p12|pfx|jks|keystore|kdbx)|\.env(\.[\w.-]+)?|credentials\.(json|ya?ml|toml|ini|csv|xml)|secrets?\.(json|ya?ml|toml|ini|env|txt)|.*service[-_]?(account|principal).*\.json|\.(netrc|npmrc|pypirc|git-credentials|vault-token|pgpass|htpasswd)|\.(bash|zsh)_history|.*\.keychain(-db)?)$/i;

// (Project review 7, round 9, Opus: a relative value is ignored, as the XDG spec says, so that
// the prefix test of isSecretPath meets absolute entries only.)
const xdg = (value: string | undefined, fallback: string) => (value && path.isAbsolute(value) ? value : fallback);
const XDG_CONFIG_DIR = xdg(process.env.XDG_CONFIG_HOME, path.join(HOME, ".config"));
const XDG_DATA_DIR = xdg(process.env.XDG_DATA_HOME, path.join(HOME, ".local", "share"));
const XDG_STATE_DIR = xdg(process.env.XDG_STATE_HOME, path.join(HOME, ".local", "state"));
const XDG_CACHE_DIR = xdg(process.env.XDG_CACHE_HOME, path.join(HOME, ".cache"));

// Credentials sandbox.ts hides from sandboxed commands (DEFAULT_SECRET_PATHS), beside the names and
// places below; plan() adds every file and directory under $HOME and the project that the rules
// would ask about. (Project review 6: a read of one asks too, for the Read tool and for a shell
// command with the sandbox off: `~/.local/share/opencode/auth.json`, `~/.claude/.credentials.json`.)
export const SECRET_PATHS = [
  path.join(XDG_CONFIG_DIR, "opencode"),
  path.join(XDG_DATA_DIR, "opencode"),
  path.join(XDG_STATE_DIR, "opencode"),
  path.join(XDG_CONFIG_DIR, "gh"),
  path.join(XDG_CONFIG_DIR, "glab-cli"),
  path.join(XDG_CONFIG_DIR, "github-copilot"),
  path.join(XDG_CONFIG_DIR, "gcloud"),
  path.join(XDG_CONFIG_DIR, "op"),
  path.join(XDG_CONFIG_DIR, "rclone"),
  path.join(XDG_CONFIG_DIR, "hub"),
  path.join(XDG_CONFIG_DIR, "git", "credentials"),
  path.join(XDG_DATA_DIR, "keyrings"),
  path.join(XDG_CACHE_DIR, "git", "credential"),
  `/tmp/krb5cc_${process.getuid?.() ?? 0}`,
  ...[
    ".ssh",
    ".gnupg",
    ".password-store",
    ".aws",
    ".azure",
    ".oci",
    ".kube",
    ".docker/config.json",
    ".netrc",
    ".git-credentials",
    ".git-credential-cache",
    ".npmrc",
    ".pypirc",
    ".claude/.credentials.json",
    ".codex/auth.json",
    ".secrets",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".vault-token",
    ".pgpass",
    ".my.cnf",
    ".terraform.d/credentials.tfrc.json",
    ".m2/settings.xml",
    ".m2/settings-security.xml",
    ".gradle/gradle.properties",
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".sqlite_history",
    ".rediscli_history",
    ".lesshst",
    ".Xauthority",
    // Registry logins and browser profiles (cookies, saved passwords).
    ".gem/credentials",
    ".composer/auth.json",
    ".mozilla",
    ".librewolf",
    ".zen",
    "snap/firefox",
    "snap/chromium",
  ].map((p) => path.join(HOME, p)),
  ...["composer/auth.json", "containers/auth.json", "google-chrome", "google-chrome-beta", "chromium", "BraveSoftware", "microsoft-edge", "vivaldi", "opera"].map((p) => path.join(XDG_CONFIG_DIR, p)),
  ...["fish/fish_history", "atuin"].map((p) => path.join(XDG_DATA_DIR, p)),
];

// A credential's own name: no public-key or certificate spelling makes it a public file
// (project review 7, rounds 38 and 39, Opus, Sol: `.env.ca`, `.env.pub`, `service-account-ca.json`).
const CREDENTIAL_OWN = /^(\.env(\.|$)|credentials\.|secrets?\.)|service[-_]?(account|principal)/i;
// Whether a PEM file holds no private key, read strictly (round 43, the user's choice after rounds
// 38-43 found a hole each in the certificate exemption): a regular file of 1 byte to 1 MiB, opened
// without blocking and read whole, of plain printable ASCII (round 43, Opus: UTF-16 hides the
// label), with at least one `-----BEGIN x-----` line and every such label a certificate or a CRL.
// A path that is not absolute proves nothing here (secretIn reads the resolved path instead), and
// nothing is proved for git, which prints what history holds, not the file on disk (round 43, Opus:
// `git log -p -- ca.pem` after the key was removed).
let pemProofOff = false;
const PEM_LABEL = /^-----BEGIN ([A-Z0-9 ]+)-----$/;
const PEM_PUBLIC = new Set(["CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE", "X509 CRL"]);
function pemHoldsNoKey(p: string): boolean {
  if (pemProofOff || !path.isAbsolute(p)) return false;
  let fd: number | undefined;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size === 0 || st.size > 1 << 20) return false;
    const buf = Buffer.alloc(st.size);
    let n = 0;
    for (let got = -1; n < buf.length && got !== 0; n += got) got = fs.readSync(fd, buf, n, buf.length - n, n);
    if (n !== st.size || buf.some((b) => b > 0x7e || (b < 0x20 && b !== 0x0a && b !== 0x0d && b !== 0x09))) return false;
    const lines = buf.toString("latin1").split(/\r?\n/).filter((l) => l.includes("BEGIN"));
    return lines.length > 0 && lines.every((l) => PEM_PUBLIC.has(PEM_LABEL.exec(l.trim())?.[1] ?? ""));
  } catch {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}
// The suffixes backups take by default (cp/mv/ln/install `~` and `.~N~`, unzip -B `~N`, patch
// `.orig`, editors' `.bak`/`.old`): a backup of a credential is one (project review 7, round 60).
const BACKUP_SUFFIX = /(?:~\d*|\.~\d+~|\.(?:orig|bak|old))$/i;
function isSecretPath(p: string): boolean {
  const name = path.basename(p);
  if (BACKUP_SUFFIX.test(name)) {
    const original = name.replace(BACKUP_SUFFIX, "");
    // (Round 66, Neon: the backup is judged by its name, never by the original file's text: no PEM
    // proof for it, `ca.pem.bak` holding a key beside a certificate-only `ca.pem`.)
    const before = pemProofOff;
    pemProofOff = true;
    try {
      if (original && original !== name && isSecretPath(path.join(path.dirname(p), original))) return true;
    } finally {
      pemProofOff = before;
    }
  }
  const at = path.resolve(p);
  // By prefix, on the resolved text: the sandbox's walk asks this of every dotfile it meets, and
  // `within` (path.relative) against each of these paths made a walk of a large tree miss its
  // time limit.
  const inSecretPath = SECRET_PATHS.some((d) => at === d || at.startsWith(d + "/"));
  const inPlace = SECRET_PLACES.some((place) => place.test(p));
  // Public keys, host lists, client settings and env templates hold nothing secret.
  // (Round 41, Sol: host lists by their exact names, not a prefix, `known_hosts_ca.key`.)
  if ((/\.pub$/i.test(name) && !CREDENTIAL_OWN.test(name)) || /^(known_hosts(\.old|2)?|authorized_keys2?)$|^\.env\.(example|sample|template|dist|defaults?)$/i.test(name)) return false;
  if (/\/\.(ssh|aws)\/config$/.test(p)) return false;
  // Certificates: a certificate-named PEM file (the only certificate type a name makes a
  // credential) with no `key` or `priv` in its name, outside every credential directory and path
  // and any `private` directory, whose text holds no private key (round 36, Opus: `~/.ssh/user_ca`
  // is a CA's private key; round 39, Opus: `ca.key`, `cert.pfx`; round 40, Sol: `id_rsa_ca.pem`;
  // round 41, Opus: PEM is a container, `mitmproxy-ca.pem` holds the CA's key, so the name cannot
  // tell: the file is read, and one that cannot be read keeps no exemption).
  if (/\.pem$/i.test(name) && /cert|chain|public|(^|[._-])ca([._-]|$)/i.test(name) && !/priv|key/i.test(name) && !CREDENTIAL_OWN.test(name) && !/^id_(rsa|dsa|ecdsa|ed25519)/i.test(name) && !inPlace && !inSecretPath && !/\/private\//i.test(at) && pemHoldsNoKey(p)) return false;
  return inPlace || SECRET_NAMES.test(name) || inSecretPath;
}

// The home directory of a user by name, as bash's `~name` finds it (round 11, Opus).
function homeOf(name: string): string | undefined {
  try {
    const line = fs.readFileSync("/etc/passwd", "utf8").split("\n").find((l) => l.split(":")[0] === name);
    return line?.split(":")[5] || undefined;
  } catch {
    return undefined;
  }
}

// (Cross-check, Sol: a relative word with a blank is a path where it names one that is there,
// `cat ".ssh/key with space"`; a message is no file.)
function blankPathThere(word: string, scope: Scope): boolean {
  const p = resolveWord(word.replace(/^[^=/]*=/, "").replace(/^@/, ""), scope);
  return !!p && fs.existsSync(p);
}

// (Round 263, Opus.) A URL the WHATWG parser would read where the check sees none: it strips leading and trailing
// controls and blanks and drops every tab and newline, `' file:x'`, `'fi<TAB>le:x'`, whole or after `=`.
function hiddenUrl(w: string): boolean {
  const scheme = /(^|=)(file:|[a-z][a-z0-9+.-]*:\/\/)/i;
  return !scheme.test(w) && /(^|=)[\x00-\x20]*(file:|[a-z][a-z0-9+.-]*:\/\/)/i.test(w.replace(/[\t\n\r]/g, ""));
}

// (Round 264, Opus.) A `file:` the tab or newline the URL parser drops hides, `'--import fi<TAB>le:x'`, in a list too.
const FILE_SCHEME = /(^|[^a-z0-9+.-])file:/i;
// (Round 267, 268.) A JS runner's word a module loader may cut at a query, a fragment or a control, `--setupFiles
// 'lnk#x'`, written or built at run time; not a test-name or test-path pattern's value, `-t 'does x?'`.
const PATTERN_OPT = /^(-t|-g|-f|--testNamePattern|--test-name-pattern|--grep|--fgrep|--testPathPattern|--testPathIgnorePatterns|--test-path-pattern)$/;
const loaderCut = (name: string, w: string, before: string | undefined) => JS_RUNNERS.test(name) && /[?#\x00-\x1f]/.test(w) && !PATTERN_OPT.test(before ?? "") && !/^(--testNamePattern|--test-name-pattern|--grep|--fgrep|--testPathPattern|--test-path-pattern|-t|-g)=/.test(w);
// (Round 283.) Whether a package.json's entry fields (`main`, `module`, `browser`, `exports`, in any depth) name a
// file outside its package, absolute or through `..`. Links inside the
// package are audited apart.
function entryLeavesPackage(file: string): boolean {
  let json: unknown;
  try {
    json = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    // (One that does not parse makes Node fail, loading nothing.)
    return false;
  }
  if (!json || typeof json !== "object") return false;
  const out: string[] = [];
  const collect = (v: unknown): void => {
    if (typeof v === "string") out.push(v);
    else if (Array.isArray(v)) v.forEach(collect);
    else if (v && typeof v === "object") Object.values(v).forEach(collect);
  };
  for (const k of ["main", "module", "browser", "exports"]) collect((json as Record<string, unknown>)[k]);
  return out.some((v) => v.startsWith("/") || /(^|[\/\\])\.\.([\/\\]|$)/.test(v) || /^[a-z]:/i.test(v) || /^file:/i.test(v));
}

// (Mythos round 281.) The extensions Node, mocha, vitest and bun try on a module name given without one.
const NODE_EXTENSIONS = [".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".tsx", ".jsx", ".json", ".node"];
// (Round 265.) The runners that may hand a word to node as a module specifier.
const JS_RUNNERS = /^(npm|pnpm|yarn|bun|npx|pnpx|bunx|deno|node|nodejs|tsx|ts-node|mocha|jest|vitest|ava|tap)$/;
// (Round 265, Opus.) A word as the URL parser decodes it, `./%2eenv` is `./.env`; the word itself where it holds no
// escape or a malformed one.
const percentDecoded = (w: string) => {
  if (!/%[0-9A-Fa-f]{2}/.test(w)) return w;
  try {
    return decodeURIComponent(w);
  } catch {
    return w;
  }
};
const tabHiddenFile = (w: string) => /[\t\n\r]/.test(w) && FILE_SCHEME.test(w.replace(/[\t\n\r]/g, "")) && !FILE_SCHEME.test(w);
// (Round 264, Opus.) A `file:` URL the place check cannot place as a word of its own: one entry of a list, `--require
// a.js,file:/x/evil.mjs`, `'--import file:/x'`, or a second one; only a whole word, or the text right after its first
// or last `=`, holding the one `file:`, is placed.
function fileInList(w: string): boolean {
  const c = w.replace(/[\t\n\r]/g, "");
  const n = (c.match(/(^|[^a-z0-9+.-])file:/gi) ?? []).length;
  if (n === 0) return false;
  return c !== w || n > 1 || ![c, c.slice(c.indexOf("=") + 1), c.slice(c.lastIndexOf("=") + 1)].some((x) => /^file:/i.test(x));
}

// The credential file a shell word names, if any. Handles `--file=path`, curl's `@file` and
// git's `rev:path`. In a command, words with spaces and URLs are text, not paths.
function secretIn(word: string, scope: Scope, isPath = false, operand = false): string | undefined {
  // (Project review 7, round 259, Opus: a `file:` URL is a path, in any case, whole or after `=`, `node --import
  // file:///repo/.env`, `file://localhost/...`, `.e%6ev` decoded, reproduced with npm and node: its path is read.)
  // (Round 261, Sol: read as node's own URL parser reads it, `file:home/x` is `/home/x`, `file:.env` is `/.env`, a
  // backslash is a slash: a `file:` word the parser refuses, or with another host, is the decider's, bluntly, as a
  // credential read the check cannot place.)
  // (Round 263, Opus: and one the URL parser finds behind a blank or a control, or with a tab inside: a credential
  // read the check cannot place.)
  if ((hiddenUrl(word) && /file:/i.test(word.replace(/[\t\n\r]/g, ""))) || tabHiddenFile(word)) return word;
  const fileUrl = /^(?:[^=/]*=)?(file:.*)$/is.exec(word);
  if (fileUrl) {
    let p: string;
    try {
      p = fileURLToPath(new URL(fileUrl[1]));
    } catch {
      return fileUrl[1];
    }
    // (Round 262, Opus: and as the plain name it also is to a program that opens it, `-cfile:x` with a link `file:x`.)
    const hit = secretIn(p, scope, true, true);
    if (hit) return hit;
  }
  // (Project review 6, round 2, Sol: a word with a blank that begins as a path is one, `~/.config/
  // chromium/"Local State"`.)
  if (!isPath && ((/\s/.test(word) && !/^(\/|~)/.test(word) && !blankPathThere(word, scope)) || /^[a-z][a-z0-9+.-]*:\/\//i.test(word))) return undefined;
  // An operand (after `--`) is a path whatever it starts with (round 40, Opus: `cat -- -/../.env`).
  const text = operand ? word : word.replace(/^[^=/]*=/, "").replace(/^@/, "");
  // (Project review 6, Opus: a value of the form `key=@file` names the file after `=@`,
  // `gh api --field=q=@.env`.)
  for (const candidate of new Set([text, text.slice(text.lastIndexOf(":") + 1), ...(text.includes("=@") ? [text.slice(text.lastIndexOf("=@") + 2)] : [])])) {
    // (Round 41, Mythos: a word that starts with `-` and holds a slash, `-/../.env`, is a path
    // through a directory named like an option, as an option's value or an awk operand reads it.)
    if (!candidate || (candidate.startsWith("-") && !operand && !/^-[^=]*\//.test(candidate))) continue;
    const p = resolveWord(candidate, scope);
    // (Project review 6, round 10, Opus: `~name/rest` is a home directory's `rest`, as bash expands
    // it, `cat ~agent/.local/share/opencode/auth.json`.)
    const named = /^~([^/+-][^/]*)\/(.+)$/.exec(candidate);
    if (named && [HOME, homeOf(named[1])].some((h) => h !== undefined && isSecretPath(path.join(h, named[2])))) return candidate;
    // (Round 43: a relative word is judged by its resolved path where there is one; a PEM's text is
    // read only there.)
    const home = expandHome(candidate);
    if (((!p || path.isAbsolute(home)) && isSecretPath(home)) || (p && (isSecretPath(p) || isSecretPath(followLinks(p, scope))))) return candidate;
  }
  return undefined;
}

// Commands that name a path without showing what is in it.
const NAMES_ONLY = new Set(
  `ls stat test [ file du find readlink realpath basename dirname which echo printf rm rmdir unlink mkdir
   touch chmod chown chgrp setfacl tee truncate shred`.split(/\s+/),
);
// The first operand of these is a pattern, filter or script, not a file.
const PATTERN_FIRST = new Set(["grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk", "jq", "yq"]);
const JQ_BOUND_FILE = /^(--rawfile|--slurpfile|--argfile)$/;

// Whether an option word before `--` can supply the pattern or program (project review 3, round 14,
// Neon): when it can, the first operand is a file rather than the pattern.
function patternFromOption(name: string, args: string[]): boolean {
  const dashes = args.indexOf("--");
  const head = dashes < 0 ? args : args.slice(0, dashes);
  const longOpt = (a: string, full: string, min = full.length) => {
    if (!a.startsWith("--")) return false;
    const opt = a.split("=")[0];
    return opt.length >= min && full.startsWith(opt);
  };
  if (name === "grep" || name === "egrep" || name === "fgrep" || name === "rg") {
    return head.some((a) => /^-[^-]*[ef]/.test(a) || longOpt(a, "--regexp", 5) || longOpt(a, "--file", 6));
  }
  if (name === "awk" || name === "gawk") {
    return head.some((a) => /^-[^-]*[efE]/.test(a) || longOpt(a, "--source", 4) || longOpt(a, "--file", 5) || longOpt(a, "--exec", 4));
  }
  if (name === "jq") {
    return head.some((a) => /^-[^-]*f/.test(a) || longOpt(a, "--from-file", 4) || JQ_BOUND_FILE.test(a) || a === "--args" || a === "--jsonargs");
  }
  return false;
}

// The credential file a simple command would read, if any.
// Whether a git pathspec that is not a plain name can match a credential file in what git holds
// (project review 7, round 1 and its cross-checks: a list of sample names missed `*.yml`,
// `credentials.[t]oml`, git's `\` escapes and `[[:alpha:]]` classes; a list of extensions missed
// `*.local`, since git's `*` matches `.env.local`, and `**/*.npmrc`). Every glob, escape, bracket
// or magic pathspec (`:(icase)...`, `:!...`) of git's content commands asks.
function pathspecMaySecret(spec: string): boolean {
  return spec.startsWith(":") || /[\\[?*]/.test(spec);
}

// (Project review 7, round 17, Opus; as guard.ts gitDiffMode.)
function gitDiffModeRules(sub: string, rest: string[]): boolean {
  const short = (a: string, letter: string) => /^-[a-zA-Z]/.test(a) && !a.startsWith("--") && a.slice(1).includes(letter);
  const long = (a: string, name: string) => a.split("=")[0].length >= 3 && name.startsWith(a.split("=")[0]);
  if ((sub === "status" || sub === "commit") && rest.some((a) => short(a, "v") || long(a, "--verbose"))) return true;
  // (Round 19, Opus: a user's commit.verbose makes commit's status modes print the diff too.)
  if (sub === "commit" && rest.some((a) => long(a, "--dry-run") || long(a, "--long"))) return true;
  // (Round 18, Opus, Sol: and interactive add/commit, whose diff action prints the staged
  // patch; commit's `-i` is `--include`.)
  if ((sub === "add" && rest.some((a) => short(a, "i") || long(a, "--interactive"))) || (sub === "commit" && rest.some((a) => long(a, "--interactive")))) return true;
  // (Round 25, Sol: `add -e`/`--edit` opens the patch too. add is read from a list of the plain
    // staging options; any other option word counts as one that shows what files hold.)
  if (sub === "add" && rest.slice(0, gitOptionsEnd(rest, "add") < 0 ? undefined : gitOptionsEnd(rest, "add")).some((a) => a.startsWith("-") && !/^(-[AufnvN]+|--(all|update|force|dry-run|verbose|intent-to-add|ignore-errors|ignore-missing|renormalize|sparse|no-all|ignore-removal|no-ignore-removal|refresh|chmod=[+-]x|pathspec-from-file=.*|pathspec-file-nul))$/.test(a))) return true;
  return ["add", "reset", "restore", "commit", "checkout", "stash"].includes(sub) && rest.some((a) => short(a, "p") || long(a, "--patch"));
}

// The log family's options known to print no file content (project review 7, round 20): counts,
// formats, filters on commits and refs, summaries by name or number. Any other option word of
// log, whatchanged, rev-list, shortlog or reflog is read as one that may print what files hold.
// git's subcommands' short flags and long flags that take no value in the next word (moved from
// guard.ts in project review 7, round 47): a `--` right after one ends the options.
export const GIT_DASH_DASH: Record<string, string> = {
  add: "efinpuvAN", rm: "fnqr", mv: "fknv", "ls-files": "cdfikmostuvz", grep: "achilnopqrvwzEFGHILPW0123456789",
  log: "abcgimpqrstuvwzDEFPRWX", diff: "abcghimpqrstuvwzDEFPRWX", show: "abcgimpqrstuvwzDEFPRWX", blame: "abcefgilmnprstuvwzDEFPRWX",
  checkout: "dflmpq23", restore: "mpqSW23", status: "bsuz", shortlog: "abcegimnprstuvzDEFPRWX",
};
export const GIT_LOG_LONG = ["--oneline", "--stat", "--shortstat", "--numstat", "--name-only", "--name-status", "--graph", "--decorate", "--no-decorate", "--all", "--reverse", "--follow", "--no-merges", "--merges", "--first-parent", "--abbrev-commit", "--summary", "--topo-order", "--date-order", "--relative-date", "--patch", "--no-patch", "--full-diff", "--left-right", "--boundary", "--source", "--use-mailmap", "--raw"];
export const GIT_DASH_DASH_LONG: Record<string, string[]> = {
  add: ["--all", "--update", "--force", "--verbose", "--dry-run", "--intent-to-add", "--patch", "--ignore-errors", "--ignore-removal", "--no-all", "--renormalize", "--sparse"],
  rm: ["--cached", "--force", "--quiet", "--dry-run", "--ignore-unmatch", "--sparse"],
  mv: ["--force", "--verbose", "--dry-run"],
  "ls-files": ["--cached", "--deleted", "--modified", "--others", "--ignored", "--stage", "--unmerged", "--killed", "--directory", "--no-empty-directory", "--full-name", "--exclude-standard", "--error-unmatch", "--recurse-submodules", "--eol", "--deduplicate", "--sparse"],
  grep: ["--line-number", "--ignore-case", "--word-regexp", "--invert-match", "--count", "--files-with-matches", "--name-only", "--cached", "--untracked", "--recurse-submodules", "--heading", "--break", "--full-name", "--extended-regexp", "--fixed-strings", "--perl-regexp", "--basic-regexp", "--all-match", "--quiet", "--null", "--column", "--text"],
  log: GIT_LOG_LONG,
  shortlog: ["--summary", "--numbered", "--email", "--all", "--no-merges"],
  show: [...GIT_LOG_LONG, "--quiet"],
  diff: ["--cached", "--staged", "--stat", "--shortstat", "--numstat", "--name-only", "--name-status", "--patch", "--no-patch", "--raw", "--minimal", "--patience", "--histogram", "--ignore-all-space", "--ignore-space-change", "--ignore-blank-lines", "--exit-code", "--quiet", "--check", "--summary", "--text", "--no-renames", "--no-color", "--merge-base"],
  blame: ["--show-email", "--show-name", "--show-number", "--porcelain", "--line-porcelain", "--incremental", "--root", "--show-stats"],
  checkout: ["--force", "--quiet", "--merge", "--ours", "--theirs", "--patch", "--detach", "--no-overlay", "--overlay", "--recurse-submodules", "--progress", "--no-progress"],
  restore: ["--staged", "--worktree", "--quiet", "--merge", "--ours", "--theirs", "--patch", "--overlay", "--no-overlay", "--ignore-unmerged", "--progress", "--no-progress", "--recurse-submodules"],
  status: ["--short", "--branch", "--long", "--porcelain", "--show-stash", "--ahead-behind", "--no-ahead-behind", "--renames", "--no-renames", "--null"],
};
// Where a git subcommand's options end: the first `--`, unless it follows an option word that
// may take it as its value, which git's option parser does (project review 7, rounds 46 and 47,
// Neon, Opus: `git branch --format -- -D x`, `git stash push -m -- -k`); -1 then, and every word is
// read as the options. A flag of the tables above, which takes no value, ends them as before.
// Whether `git restore` touches only the index (project review 7, rounds 50 and 51, Neon, Sol:
// `--staged --no-staged`, `--pathspec-from-file --staged`, `-s --staged`): read from a short list,
// before the first `--`: `--staged`/`-S`, `-q`/`--quiet`, a source given as `--source=<rev>`,
// `-s <rev>` or `-s<rev>`, and pathspecs. Any other option word, `--worktree` included, is no proof.
export function restoreStagedOnly(rest: string[]): boolean {
  const end = rest.indexOf("--");
  const own = end < 0 ? rest : rest.slice(0, end);
  let staged = false;
  for (let k = 0; k < own.length; k++) {
    const w = own[k];
    if (w === "--staged" || /^-[Sq]*S[Sq]*$/.test(w)) staged = true;
    else if (w === "-q" || w === "--quiet" || /^--source=/.test(w) || /^-[Sq]*s.+$/.test(w)) {
      if (/^-[Sq]*S/.test(w)) staged = true;
    } else if (/^-[Sq]*s$/.test(w)) {
      // (Round 52, Opus, Sol: an `-s` whose value would be the `--` takes it, and git reads the
      // words after it as options, `--staged -s -- --worktree a.txt`: no proof.)
      if (k + 1 >= own.length) return false;
      if (w.includes("S")) staged = true;
      k++;
    } else if (w.startsWith("-")) return false;
  }
  return staged;
}
export function gitOptionsEnd(rest: string[], sub?: string): number {
  const end = rest.indexOf("--");
  if (end <= 0) return end;
  const before = rest[end - 1];
  // (A count, `-1`, `-20`, takes no value.)
  if (!/^-[^=]*$/.test(before) || /^-\d+$/.test(before)) return end;
  // (Round 48, Opus: own keys only, `git valueOf -m -- y` found Object's valueOf.)
  const letters = sub !== undefined && Object.hasOwn(GIT_DASH_DASH, sub) ? GIT_DASH_DASH[sub] : undefined;
  if (letters && /^-[A-Za-z0-9]+$/.test(before) && [...before.slice(1)].every((c) => letters.includes(c))) return end;
  if (sub !== undefined && Object.hasOwn(GIT_DASH_DASH_LONG, sub) && GIT_DASH_DASH_LONG[sub].includes(before)) return end;
  return -1;
}
export const GIT_LOG_NO_CONTENT = /^(-\d+|-n\d*|-s|-[1-9]\d*|--(oneline|stat(=\S*)?|shortstat|numstat|name-only|name-status|dirstat(=\S*)?|summary|graph|decorate(=\S*)?|no-decorate|all|branches(=\S*)?|tags(=\S*)?|remotes(=\S*)?|reverse|follow|no-merges|merges|first-parent|abbrev-commit|no-abbrev-commit|abbrev(=\d+)?|topo-order|date-order|author-date-order|relative-date|date(=\S+)?|format(=.*)?|pretty(=.*)?|author(=.*)?|committer(=.*)?|since(=.*)?|until(=.*)?|after(=.*)?|before(=.*)?|grep(=.*)?|max-count(=\d+)?|skip(=\d+)?|count|no-patch|source|left-right|boundary|cherry-pick|cherry-mark|left-only|right-only|no-walk(=\S*)?|walk-reflogs|ignore-missing|numbered|email|show-signature|use-mailmap|no-color|color(=\S*)?|no-pager|full-history|simplify-merges|ancestry-path|parents|children|timestamp|objects|objects-edge|quiet|no-renames|invert-grep|regexp-ignore-case|basic-regexp|extended-regexp|fixed-strings|perl-regexp|all-match))$/;

// The programs that read a named file as it stands on disk, where the PEM proof counts (round 44,
// Opus: an archive member, `tar -xOf x.tar ca.pem`, or `diff ca.pem sub/` print other bytes
// under the name; Sol: and a loop value): any other program proves nothing by the file's text.
const PEM_PROOF_PROGRAMS = new Set(["cat", "head", "tail", "less", "more", "bat", "batcat", "wc", "grep", "egrep", "fgrep", "rg", "file", "od", "xxd", "hexdump", "openssl", "nl", "md5sum", "sha1sum", "sha256sum", "sha512sum", "b2sum"]);
function withPemProof<T>(program: string | undefined, f: () => T): T {
  if (program === undefined || PEM_PROOF_PROGRAMS.has(path.basename(program)) || pemProofOff) return f();
  pemProofOff = true;
  try {
    return f();
  } finally {
    pemProofOff = false;
  }
}
function credentialRead(name: string, args: string[], cmd: Simple, scope: Scope): string | undefined {
  if (PEM_PROOF_PROGRAMS.has(path.basename(name))) return credentialReadOf(name, args, cmd, scope);
  pemProofOff = true;
  try {
    return credentialReadOf(name, args, cmd, scope);
  } finally {
    pemProofOff = false;
  }
}
// (Review 8, round 4, Opus: the directories git's `-C` and tar's `-C`/`--directory` move to, one after the other,
// from where the call stands; their file operands are read there too, `git -C sub diff --no-index k/known`, `tar -C sub
// -cf - k/known` through a link to a credential directory, reproduced with git and tar.)
// (Round 5, Opus, Sol: placed as bash and the kernel place them: `$PWD` and `~/` filled in, each part walked from the
// real directory, a link followed to where it leads, `git -C sub -C link/.. ...`, `git -C "$PWD/sub" ...`; a value the
// check cannot place leaves the call unplaced, the decider's.)
function movedDirs(name: string, args: string[], scope: Scope): { dirs: string[]; unplaced: boolean } {
  const out = { dirs: [] as string[], unplaced: false };
  if (scope.cwd === undefined || (name !== "git" && name !== "tar")) return out;
  // (Only where the call has a directory option: one with none is read where it stands, as before, a directory the
  // same call makes too, `mkdir -p out && cd out && tar -xf ../a.tar`.)
  if (!args.some((a) => /^(-C|--directory)/.test(a) || (name === "tar" && /^-[A-Za-z]*C[A-Za-z]*$/.test(a)))) return out;
  let at: string;
  try {
    at = fs.realpathSync.native(scope.cwd);
  } catch {
    out.unplaced = true;
    return out;
  }
  const move = (d: string | undefined) => {
    if (d === undefined) return;
    let v = d.replace(/^(\$PWD|\$\{PWD\})(?=\/|$)/, scope.cwd!).replace(/^~\+(?=\/|$)/, scope.cwd!).replace(/^~(?=\/|$)/, HOME);
    // (Round 6, Opus, Sol: and a glob, which bash expands, `git -C s?b/a/b ...`, reproduced with git and tar.)
    if (/[$`*?[]/.test(v) || /^~/.test(v)) {
      out.unplaced = true;
      return;
    }
    if (v.startsWith("/")) at = "/";
    for (const part of v.split("/")) {
      if (part === "" || part === ".") continue;
      if (part === "..") {
        at = path.dirname(at);
        continue;
      }
      at = path.join(at, part);
      if (isSymlinkAt(at)) {
        try {
          at = fs.realpathSync.native(at);
        } catch {
          out.unplaced = true;
          return;
        }
      }
    }
    out.dirs.push(at);
  };
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (name === "git") {
      if (!a.startsWith("-")) break;
      if (a === "-C") move(args[++k]);
      else if (/^(-c|--git-dir|--work-tree|--namespace|--attr-source|--config-env)$/.test(a)) k++;
      continue;
    }
    // (Round 9, Sol: an option may take `--` as its value, `tar --exclude -- -C sub ...`: a `-C` after it is read too.)
    if (a === "--") continue;
    if (a === "-C" || a === "--directory") move(args[++k]);
    else if (/^-C./.test(a)) move(a.slice(2));
    else if (/^--directory=/.test(a)) move(a.slice(a.indexOf("=") + 1));
    // (A cluster holding `C`, `-xvC dir`, `-cfC a.tar dir`: each plain word after it may be the directory.)
    else if (/^-[A-Za-z]*C[A-Za-z]*$/.test(a)) for (const w of args.slice(k + 1)) if (!w.startsWith("-")) move(w);
  }
  return out;
}
function credentialReadOf(name: string, args: string[], cmd: Simple, scope: Scope, moved = false): string | undefined {
  if (NAMES_ONLY.has(name)) return undefined;
  if (!moved) {
    for (const dir of movedDirs(name, args, scope).dirs) {
      const secret = credentialReadOf(name, args, cmd, { ...scope, cwd: dir }, true);
      if (secret) return secret;
    }
  }
  // (Round 51, Sol and Astra: a call that only prints its help or version reads no file. Round 54,
  // Sol: rsync opens its filter and list files before it prints its version, so those are read
  // there; its help exits first.)
  // (Round 55, Astra: exactly the files rsync opens before the query exits.)
  if (name === "rsync" && rsyncReading(args).prints) {
    for (const v of rsyncReading(args).opensBeforeExit) {
      const secret = secretIn(v, scope, false, true);
      if (secret) return secret;
    }
    return undefined;
  }
  if (printsOnly(name, args)) return undefined;
  // jq's file-binding options consume both a variable name and a filename. Either may begin
  // with `-`, so the generic operand list cannot identify these reads by position.
  if (name === "jq") {
    for (let k = 0; k < args.length && args[k] !== "--"; k++) {
      if (!JQ_BOUND_FILE.test(args[k]) || args[k + 2] === undefined) continue;
      const file = args[k + 2];
      const secret = secretIn(file, scope, false, true) ?? globSecret(file, scope);
      if (secret) return secret;
    }
  }
  // (Round 51, Sol: sort's files are its operands and its option values, read by position.)
  if (name === "sort") {
    // (Round 57, Sol: the assignments before the program, or behind `env`, the last one winning;
    // an operand of that shape is a file.)
    // (Round 58, Opus: `env -i` and `env -u _POSIX2_VERSION` clear it for sort.)
    // (Round 59 and 60: `env -vi`, `env -ui`. Round 61, Opus: env's options read as env reads
    // them, a separate `-v` or `-0` before `-i` included: flags, and `-a`/`-u`/`-C`/`-S` with a
    // value attached or in the next word.)
    let posix: string | undefined;
    let inEnv = false;
    for (let k = 0; k < cmd.argv.length; k++) {
      const w = cmd.argv[k];
      if (/^_POSIX2_VERSION=/.test(w)) posix = w;
      else if (w === "env") inEnv = true;
      else if (inEnv && (w === "-" || (w.length > 3 && "--ignore-environment".startsWith(w)))) posix = "_POSIX2_VERSION=0";
      else if (inEnv && /^--(unset|chdir|split-string|argv0)$/.test(w)) {
        if (w === "--unset" && cmd.argv[k + 1] === "_POSIX2_VERSION") posix = "_POSIX2_VERSION=0";
        k++;
      } else if (inEnv && w === "--unset=_POSIX2_VERSION") posix = "_POSIX2_VERSION=0";
      else if (inEnv && /^--./.test(w)) continue;
      else if (inEnv && /^-[^-]/.test(w)) {
        for (let j = 1; j < w.length; j++) {
          if (w[j] === "i") posix = "_POSIX2_VERSION=0";
          if ("auCS".includes(w[j])) {
            const value = j < w.length - 1 ? w.slice(j + 1) : cmd.argv[++k];
            if (w[j] === "u" && value === "_POSIX2_VERSION") posix = "_POSIX2_VERSION=0";
            break;
          }
        }
      } else if (!/^[A-Za-z_]\w*=/.test(w)) break;
    }
    for (const w of sortReading(args, posix !== undefined ? posix2Strict(Number(posix.slice(16))) : undefined).reads) {
      const secret = secretIn(w, scope, false, true);
      if (secret) return secret;
    }
    return undefined;
  }
  // git log and its kin name paths to filter commits by, and show their content only with a patch.
  if (name === "git") {
    // (Round 35, Sol: the subcommand past git's own options, `-C dir` and `-c key=value`.)
    let g = 0;
    while (g < args.length && args[g].startsWith("-")) g += /^(-C|-c|--git-dir|--work-tree|--namespace|--attr-source|--config-env)$/.test(args[g]) ? 2 : 1;
    const sub = args[g];
    // (Round 34, Mythos and Opus: every option that makes git log print a patch: -U<n>, --unified,
    // the merge diffs (-c, --cc, --dd, -m, --remerge-diff, --diff-merges= other than off/none),
    // --binary, word diffs and function context; long ones by any prefix git accepts.)
    // (`--full-diff` only widens a patch another option asks for; `--check` prints the lines it
    // flags, round 35.)
    const patchLong = ["patch", "unified", "cc", "dd", "remerge-diff", "binary", "word-diff", "color-words", "function-context", "check", "patch-with-stat", "patch-with-raw"];
    // (Project review 7, round 10, Neon: and the pickaxe, `-S`/`-G`, which answers whether a
    // committed credential file held a string.)
    // (Project review 7, round 20, Opus: and in any cluster, `-wU3`, `-wSAKIA`. Rounds 15 to 20
    // each found one more spelling that prints content; the log family is now read from a list of
    // the options known to print none, every other option word counting as one that may.)
    const shows = (a: string) =>
      (a.startsWith("-") && a !== "--" && !GIT_LOG_NO_CONTENT.test(a)) ||
      /^(-[a-zA-Z0-9]*[pumcW][a-zA-Z0-9]*|-U\d*|-L.*|-[SG].*|--pickaxe.*)$/.test(a) ||
      (/^--diff-merges(=|$)/.test(a) && !/^--diff-merges=(off|none)$/.test(a)) ||
      patchLong.some((name) => longIs(a, name));
    if (["log", "shortlog", "rev-list", "whatchanged", "reflog"].includes(sub ?? "") && !args.some(shows)) return undefined;
    // (An unquoted glob that matches names where the command runs is bash's, and its names are
    // read as files below; one that matches none reaches git as it is.)
    // (Cross-check 2, Opus: globNames hands back the word itself where nothing matches.)
    const bashGlobs = (a: string) => {
      if (!cmd.argv.some((w, k) => w === a && cmd.glob?.[k])) return false;
      const names = globNames(a, scope);
      return !!names && !(names.length === 1 && names[0] === a);
    };
    // (Cross-check 2, Sol: past a real `--` every word is a pathspec, one that begins with `-` too.)
    const dashes = args.indexOf("--", g + 1);
    // (Project review 7, from review 5: a pathspec glob names what git holds or held, not what the
    // work tree holds: `git log -p -- ".en*"` matches a `.env` committed and later removed. Read
    // as git reads it, `*` across `/` and in any case, against the names of credential files.)
    const globbed = ["log", "show", "diff", "blame", "annotate", "grep", "whatchanged", "format-patch", "cat-file", "archive", "stash", "difftool", "range-diff", "shortlog", "rev-list", "reflog"].includes(sub ?? "") || gitDiffModeRules(sub ?? "", args.slice(g + 1)) ? args.slice(g + 1).find((a, k) => (!a.startsWith("-") || (dashes >= 0 && g + 1 + k > dashes)) && /[*?[\\]|^:/.test(a) && !bashGlobs(a) && pathspecMaySecret(a)) : undefined;
    if (globbed !== undefined) return globbed;
  }
  // An in-place edit shows nothing unless `--debug` prints every input line.
  let words = args;
  if (name === "sed") {
    const r = sedReading(args);
    // (Project review 7, round 59, Neon: a backup suffix, `-i.bak`, `-i~`, keeps a copy of the file
    // under a name the credential check does not know: no exemption then.)
    if (r.inPlace && !r.debug && !r.unknownLong && !r.suffixes.some((x) => x !== "")) {
      for (const f of r.scriptFiles) {
        const secret = secretIn(f, scope, false, true) ?? globSecret(f, scope);
        if (secret) return secret;
      }
      return undefined;
    }
    words = [...r.files, ...r.scriptFiles];
  } else if (name === "yq") {
    const yq = yqReading(args);
    words = yq.plain ? (yq.nullInput ? yq.files : yq.operands) : args;
  } else if (PATTERN_FIRST.has(name)) words = patternFromOption(name, args) ? operands(args) : operands(args).slice(1);
  else if (COPIERS.has(name)) {
    // With `-t DIR` (`--target-directory`) the destination is named first and every operand is a
    // source (round 34, Mythos).
    // (Round 35: in a cluster, `-vt DIR`, and by any prefix of the long name, `--target DIR`.)
    const separate = (a: string) => (/^-[a-zA-Z]*t$/.test(a) && !a.startsWith("--")) || (a.length >= 3 && !a.includes("=") && "--target-directory".startsWith(a));
    const attached = (a: string) => (/^-[a-zA-Z]*t./.test(a) && !a.startsWith("--")) || (/^--t[\w-]*=/.test(a) && "--target-directory".startsWith(a.split("=")[0]));
    const t = args.findIndex(separate);
    const target = t >= 0 || args.some(attached);
    // (Round 36, Mythos: a `-t` can be another option's value, `-St` is suffix t; with any `-t` in
    // sight every operand is read, the directory too.)
    // (Project review 7, round 56, Neon: `mv --exchange a .env` swaps the two, so the last operand
    // is read as well; and wherever the copy reading is unsure.)
    // (Round 59, Neon: a backup, `-b`, `--backup`, a suffix, renames the destination, `.env` to
    // `.env~`, a name the check does not know: every operand is read.)
    const backup = args.some((a) => (/^-[a-zA-Z]*[bS]/.test(a) && !a.startsWith("--")) || (a.length >= 3 && a.startsWith("--") && ["--backup", "--suffix"].some((o) => o.startsWith(a.split("=")[0]))));
    const swap = backup || (name === "mv" && (() => { const r = copyReading("mv", args); return r.unknown || !!r.exchange; })());
    words = target || swap ? operands(args) : operands(args).slice(0, -1);
  }
  // A compiler names the files it reads inside other words too: `-include.env`, `-imacros`,
  // `-Wp,-include,.env`, `-Wl,@.env` (round 36, Mythos); its diagnostics print their lines.
  if (/^(gcc|g\+\+|cc|c\+\+|clang|clang\+\+)(-\d+(\.\d+)*)?$/.test(name)) {
    words = [
      ...words,
      ...args.flatMap((a) => [
        ...(/^-(include|imacros)./.test(a) && !a.startsWith("--") ? [a.replace(/^-(include|imacros)/, "")] : []),
        ...(/^-W[lap],/.test(a) ? a.split(",").slice(1).map((w) => w.replace(/^@/, "").replace(/^-(include|imacros)(?=.)/, "")) : []),
      ]),
    ];
  }
  // `--env-file .env` hands the file to a program and shows nothing.
  // (Project review 6, Neon: only a dotenv file, `.env` or `.env.<name>`, and only where no word of
  // the call is a shell or a program that prints its environment or a file: `uv run --env-file
  // .env bash -c 'echo "$SECRET"'` shows it, `--env-file ~/.ssh/id_rsa` names another credential.)
  // (Project review 7, round 165, Neon: and only one in the project, `../.env` is another's.)
  const dotenv = (v: string | undefined) => v !== undefined && /(^|\/)\.env(\.[\w.-]+)?$/.test(v) && !/^[\/~]|(^|\/)\.\.(\/|$)/.test(v);
  // (Round 1 cross-check, Opus: any program may print what it is given, `jq -n '$ENV'`, `awk
  // 'BEGIN{print ENVIRON["S"]}'`, `make -p`: only a test run keeps the exemption.)
  const shows = !args.some((a) => /^(pytest|vitest|jest|mocha|test)$/.test(path.basename(a))) || args.some((a) => /^(bash|sh|zsh|dash|ksh|fish|echo|printf|printenv|env|cat|jq|awk|gawk|mawk|make|python3?|node|perl|ruby)$/.test(path.basename(a)));
  // (Project review 7, round 54, Neon: only for the runners that take `--env-file`, and only where
  // it is no option's value, `git log -p --line-prefix --env-file .env test` prints the file.)
  // (Round 56, Neon: and only where the program the runner runs is the test runner itself, its
  // first plain word: `uv run --group test --env-file .env yq -n 'strenv(S)'` runs yq. A word that
  // is no option and no `--env-file` value before it, `run` for uv and `test` for bun and deno
  // aside, ends the exemption.)
  const runnerBase = path.basename(name);
  const runsTests = (() => {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      // (Round 57, Opus, Sol: an option word with no attached value may take the next word, `uv
      // run --group pytest ... yq`: any but `--env-file` ends the exemption.)
      if (a === "--env-file" || /^-[^=]*=/.test(a) || args[i - 1] === "--env-file") continue;
      if (a.startsWith("-")) return false;
      if (runnerBase === "uv" && a === "run" && i === 0) continue;
      return /^(pytest|vitest|jest|mocha)$/.test(path.basename(a)) || ((runnerBase === "bun" || runnerBase === "deno") && a === "test" && i === 0);
    }
    return false;
  })();
  // (Round 59, Neon: node and tsx take code in an option, `--eval=... pytest`; docker and podman
  // never run a test runner first: only uv, bun and deno keep the exemption.)
  const envRunner = ["uv", "bun", "deno"].includes(runnerBase) && runsTests;
  const ownEnvFile = (i: number) => i === 0 || !/^-[^=]*$/.test(words[i - 1]);
  if (!shows && envRunner) words = words.filter((w, i) => !(/^--env-file=/.test(w) && dotenv(w.slice(11)) && ownEnvFile(i)) && !(w === "--env-file" && dotenv(words[i + 1]) && ownEnvFile(i)) && !(words[i - 1] === "--env-file" && dotenv(w) && ownEnvFile(i - 1)));
  // (Round 41, Mythos: a word that starts with `-` and holds a slash is a path to the programs that
  // read it as an operand, `awk 1 -/../.env`.)
  const dashPaths = args.filter((a) => /^-[^=]*\//.test(a) && !words.includes(a));
  for (const word of [...words, ...dashPaths, ...(cmd.in ?? [])]) {
    const secret = secretIn(word, scope) ?? globSecret(word, scope);
    if (secret) return secret;
  }
  // (Project review 7, round 248, Opus: a value attached to a short option, `npm run dev -- -e.env`, `-ve.env`,
  // `-e@.env`, as round 246 reads it in a value built at run time: the rest after each of the option's leading
  // letters is held to the credential names.)
  // (Round 249, Opus: for every program but the known tools whose letters take text, `git commit -mt.env` is a
  // message: a script run by path or by an interpreter, every launcher, a make variable's value, `ARGS=-e.env`.)
  if (!SHORT_TEXT_TOOLS.has(runnerBase)) for (const [k, raw] of args.entries()) {
    // (The `--env-file` the exemption above leaves the runner, `uv run --env-file=.env pytest`, keeps it.)
    if (/^--env-file=/.test(raw) && !words.includes(raw)) continue;
    // (Round 258, Mythos: and with a variable the call sets filled in, as the place check reads it, `A=--env-file=.env;
    // npm start -- "$A"`, `ENVS=.env,.env.local; ... "$ENVS"`, `V=-e; ... "$V.env"`, reproduced with npm.)
    const a = /[$`]/.test(raw) ? expandVars(raw, scope) : raw;
    if (tabHiddenFile(a)) return a;
    const filled = a !== raw ? secretIn(a, scope) ?? globSecret(a, scope) : undefined;
    if (filled) return filled;
    // (Round 265, Opus: and as the URL parser decodes it, `--import ./%2eenv`, `./%61lias.js` with a link to `.env`.)
    const decoded = percentDecoded(a);
    const unescaped = decoded !== a ? secretIn(decoded, scope) ?? globSecret(decoded, scope) ?? shortTailSecret(decoded, scope) : undefined;
    if (unescaped) return unescaped;
    // (Round 266, Sol, Opus: and with a query or a fragment cut and tabs and newlines dropped, `./alias.js?x`, `./.env#dev`.)
    const cut = decoded.replace(/[\t\n\r]/g, "").replace(/[?#].*$/s, "");
    const urlish = cut !== decoded && cut ? secretIn(cut, scope) ?? shortTailSecret(cut, scope) : undefined;
    if (urlish) return urlish;
    const secret = shortTailSecret(a, scope);
    if (secret) return secret;
    // (Round 254, Sol, Opus: and a list given as its own word, `--node-args '--inspect --env-file .env'`: each entry,
    // split on a blank, a comma or a semicolon, read as round 253 reads an attached one. Not a word of code, which
    // its own readers judge: a shell's or ssh's words, the word after `-c`, `-e`, `--eval`, `--command`, `-exec`.)
    // (Round 255, Opus: a shell's code is only the word after its `-c`, `-lc`, `-xc`: a script's arguments and the
    // positionals after `-c code _` are data, `bash run.sh '--env-file .env'`.)
    // (Round 256, Opus: and only an interpreter's or a shell's code option, before its script operand, takes code,
    // `node -e`, `python3 -c`, `bash -c`: to an npm, cargo or bun script `-e '.env,.env.local'` is data.)
    const shell = /^(bash|sh|zsh|dash|ksh|mksh|fish)$/.test(runnerBase);
    const interpreter = shell || /^(node|nodejs|python\d*(\.\d+)?|pypy\d*|perl|ruby|php|lua|tsx|ts-node|osascript|Rscript)$/.test(runnerBase);
    const beforeScript = args.slice(0, Math.max(0, k - 1)).every((w) => w.startsWith("-"));
    const codeWord = interpreter && beforeScript && (/^(-c|-e|--eval|--command|-exec|--exec)$/.test(args[k - 1] ?? "") || (shell && /^-[A-Za-z]*c[A-Za-z]*$/.test(args[k - 1] ?? "")));
    if (/[\s,;]/.test(a) && !CODE_TAKERS.test(runnerBase) && !codeWord) {
      for (const part of a.split(/[\s,;]+/)) {
        const hit = part && !webUrl(part) ? secretIn(part, scope) ?? globSecret(part, scope) ?? shortTailSecret(part, scope) : undefined;
        if (hit) return hit;
      }
    }
  }
  // Every word after `--` is a file, one that begins with `-` too.
  const dashes = args.indexOf("--");
  if (dashes >= 0) for (const word of args.slice(dashes + 1)) {
    const secret = secretIn(word, scope, false, true);
    if (secret) return secret;
  }
  return undefined;
}

// (Round 249.) The tools whose short options' attached values are text, a message, a pattern or a format, read
// by their own tables: round 248's reading of an attached credential is not theirs.
const SHORT_TEXT_TOOLS = new Set(["git", "gh", "date", "hexdump", "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk", "mawk", "jq", "yq", "printf", "echo"]);
// (Round 254.) The programs whose words are code another reader judges: round 254's list split is not theirs.
const CODE_TAKERS = /^(ssh|su|sudo|doas|eval)$/;

// (Round 260, Sol, Opus.) A URL the list readers skip as text: any scheme but `file:`, which secretIn reads as its
// path, `mocha -n import=file:///repo/.env,no-warnings`.
const webUrl = (w: string) => /:\/\//.test(w) && !/file:/i.test(w);

// (Round 248, 249, Opus, Sol.) The credential an attached short-option value names, the rest after each of the
// option's leading letters, `-e.env`, `-ve.env`, `-e@.env`.
function shortTailSecret(a: string, scope: Scope, depth = 0): string | undefined {
  // (Round 252, Mythos: and an option's value nested in another's, `--node-args=--env-file=.env`,
  // `ARGS=--env-file=.env`: the segments after the first and after the last `=`, as the place check reads them.)
  // (A URL's query, `https://h/x?v=.env,dot`, is text, ahead of the list reading: its `v=` is no assignment.)
  if (depth > 3 || webUrl(a)) return undefined;
  if (tabHiddenFile(a)) return a;
  // (Round 253, Sol, Opus: and each entry of a list a tool splits a value into, on a blank, a comma or a
  // semicolon, `--node-option=env-file=.env,no-warnings`, `--node-args='--env-file=.env --inspect'`, `--node-args='--x
  // --env-file .env'`: each entry read in full, a bare one as a name. Only an option's or an assignment's value, the
  // text after its first `=`: a word of code, ssh's remote command or `bash -c`'s, is read by its own readers.)
  const listed = /^(-|[^-=\s][^=\s]*=)/.test(a) && a.includes("=") ? a.slice(a.indexOf("=") + 1) : "";
  if (/[\s,;]/.test(listed)) {
    for (const part of listed.split(/[\s,;]+/)) {
      const secret = part ? (webUrl(part) ? undefined : secretIn(part, scope) ?? globSecret(part, scope)) ?? shortTailSecret(part, scope, depth + 1) : undefined;
      if (secret) return secret;
    }
    return undefined;
  }
  if (a.includes("=")) for (const seg of new Set([a.slice(a.indexOf("=") + 1), a.slice(a.lastIndexOf("=") + 1)])) {
    const secret = seg ? secretIn(seg, scope) ?? globSecret(seg, scope) ?? shortTailSecret(seg, scope, depth + 1) : undefined;
    if (secret) return secret;
  }
  // (Round 250, Sol, Opus: and a variable's value that is one, in every assignment form make takes, `ARGS=-e.env`,
  // `ARGS+=`, `ARGS:=`, `ARGS?=`, `ARGS::=`, `test.args=`, written or built at run time.)
  a = a.replace(/^[^-=\s][^=\s]*=(?=-)/, "");
  if (!/^-[A-Za-z]/.test(a)) return undefined;
  for (let k = 2; k < Math.min(a.length, 24) && /^[A-Za-z]+$/.test(a.slice(1, k)); k++) {
    const secret = secretIn(a.slice(k), scope) ?? globSecret(a.slice(k), scope);
    if (secret) return secret;
  }
  return undefined;
}

// A glob reads the files it matches: the credential file among them, if any. Undefined when the
// word has no glob or matches nothing secret.
function globSecret(word: string, scope: Scope): string | undefined {
  const text = word.replace(/^[^=/]*=/, "").replace(/^@/, "");
  if (!/[*?[]/.test(text) || /\s/.test(text)) return undefined;
  const p = resolveWord(path.dirname(text), scope);
  const base = path.basename(text);
  // A glob in a directory part is not followed: any credential place it could reach counts.
  if (/[*?[]/.test(path.dirname(text)) || !p) return SECRET_PLACES.some((place) => place.test(expandHome(text).replace(/[*?]/g, "x"))) ? text : undefined;
  let re: RegExp;
  try {
    re = new RegExp(`^${base.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".").replace(/\[!/g, "[^")}$`, "s");
  } catch {
    // A bracket bash would take literally: any name that differs only there could match.
    re = new RegExp(`^${base.replace(/\[[^\]]*\]?/g, "\0").replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".").replace(/\0/g, ".*")}$`, "s");
  }
  let names: string[] = [];
  try {
    names = fs.readdirSync(p);
  } catch {}
  const hit = names.find((n) => re.test(n) && isSecretPath(path.join(p, n)));
  return hit ? path.join(path.dirname(text), hit) : isSecretPath(path.join(p, base.replace(/[*?]/g, ""))) ? text : undefined;
}

// The names a glob in the last part of a word matches where the command runs, spelled as the
// word spells its directory; undefined where a directory part holds a glob or cannot be read.
function globNames(word: string, scope: Scope): string[] | undefined {
  // (Round 46, Opus: a POSIX class, `[^`, an equivalence or collating class, or a backslash is
  // left to the model, as this reader does not match them as bash does.)
  if (/[*?[]/.test(path.dirname(word)) || /\s/.test(word) || /\[[:=.^]|\\/.test(word)) return undefined;
  const dir = resolveWord(path.dirname(word), scope);
  if (!dir) return undefined;
  const base = path.basename(word);
  let re: RegExp;
  try {
    re = new RegExp(`^${base.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".").replace(/\[!/g, "[^")}$`, "s");
  } catch {
    return undefined;
  }
  try {
    // bash matches a leading `.` only when the pattern spells one; a name with none matches as
    // the word (nullglob off).
    const hits = fs.readdirSync(dir).filter((n) => re.test(n) && (base.startsWith(".") || !n.startsWith(".")));
    return hits.length ? hits.map((n) => (word.includes("/") ? `${path.dirname(word)}/${n}` : n)) : [word];
  } catch {
    return undefined;
  }
}

// Whether a read-only program reads a file whose name the shell expands: a substitution, or a
// variable the command does not set to a known value.
// Programs that show the content of the files they are given.
const FILE_READERS = new Set(`cat bat head tail less more wc rg grep egrep fgrep sort uniq cut jq yq column diff cmp comm nl tac rev fold paste join
  sha256sum sha1sum md5sum b3sum xxd hexdump od strings nm zcat xzcat bzcat zstdcat`.split(/\s+/));
// Whether a reader reads a file whose name the shell expands to something the rules do not know:
// a substitution, or a variable the command does not set. A variable of a `for` loop over words
// or globs stands for each of them, and each is checked as a file.
function readsExpansion(name: string, args: string[], dyn: (k: number) => boolean, cmd: Simple, scope: Scope): string | undefined {
  if (!FILE_READERS.has(name)) return undefined;
  // (Project review 7, round 46, Neon: the PEM proof counts only for the programs that read the
  // named file as it stands, here too.)
  return withPemProof(name, () => readsExpansionOf(name, args, dyn, cmd, scope));
}
function readsExpansionOf(name: string, args: string[], dyn: (k: number) => boolean, cmd: Simple, scope: Scope): string | undefined {
  let words = args.filter((a, k) => !a.startsWith("-") && dyn(k));
  if (PATTERN_FIRST.has(name) && !patternFromOption(name, args) && (name !== "yq" || yqReading(args).nullInput)) words = words.filter((w) => w !== operands(args)[0]);
  for (const w of [...words, ...(cmd.in ?? []).filter((w, k) => cmd.inDyn?.[k] ?? /[$`]/.test(w))]) {
    const text = expandVars(w, scope);
    const loop = /\$\{?([A-Za-z_]\w*)\}?/.exec(text);
    const values = loop && scope.loopValues?.get(loop[1]);
    if (values && text.replace(loop![0], "").search(/[$`]/) < 0) {
      for (const v of values) {
        const each = text.replace(loop![0], v);
        const secret = secretIn(each, scope) ?? globSecret(each, scope);
        if (secret) return `${name} reads a credential file: ${secret}`;
      }
      continue;
    }
    // Variables the command does not set hold what the environment gives them.
    const fromEnv = text.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)/g, (m, a, b) => (scope.unassigned?.(a ?? b) ? (process.env[a ?? b] ?? "") : m));
    if (/[$`]/.test(fromEnv)) return `${name} reads a file named by an expansion`;
    const secret = fromEnv && (secretIn(fromEnv, scope) ?? globSecret(fromEnv, scope));
    if (secret) return `${name} reads a credential file: ${secret}`;
  }
  return undefined;
}

// ---- parser ----

export interface Simple {
  argv: string[];
  // Output redirect targets.
  out: string[];
  // Input redirect sources.
  in?: string[];
  // The targets in `out` opened with `>>`.
  append?: string[];
  // Reads a heredoc: for a shell or interpreter the body is code.
  heredoc?: boolean;
  // The heredoc body holds a variable or a command substitution, so it is not literal text.
  expands?: boolean;
  // Runs in a subshell: inside a command substitution, or as part of a pipeline or a background
  // job. A `cd` or an assignment there does not reach the commands that follow.
  subshell?: boolean;
  // Per word of `in`: the same.
  inDyn?: boolean[];
  // Per word of argv: true when the shell expands something in it (a variable, a substitution,
  // arithmetic) before the program sees it, so the text here is not the text that runs.
  dyn?: boolean[];
  // Per word of argv: true when the word holds an unquoted glob character (`*`, `?`, or `[...]`).
  glob?: boolean[];
  // Per word of argv: true when the word holds a `$` that is text (quoted or escaped), not an expansion.
  litDollar?: boolean[];
  // The operator that follows the command: `;`, a newline, `&&`, `||`, `|`, `&`, `(` or `)`.
  next?: string;
  // `&&` or `||` where that joins the command to one that is not listed: an arithmetic command,
  // a redirect with no command (`< f && x=1`), a subshell's `)`.
  after?: "&&" | "||";
  // `&` where it ends the command's list behind a command that is not listed (`x=1 && ((n)) &`):
  // `next` is then the `&&` or the `||` in front of that one.
  ends?: "&";
  // Something bash does for the command can fail in a way that ends the line it stands on: bash
  // then skips what is left of that line and runs the next (see `reach`).
  aborts?: boolean;
  // Its standard input is a pipe from the command before it.
  piped?: boolean;
  // Inside a command substitution (or a heredoc body's): it runs while the command that holds it
  // is expanded, and is listed before it.
  nested?: boolean;
}
export interface Parsed {
  cmds: Simple[];
  // Syntax that is not modelled: never allow by rule.
  opaque: boolean;
  // Parenthesised subshells: `cd` tracking is unreliable.
  grouped: boolean;
  // The variables a `${name=word}` or `${name:=word}` of the command may assign, wherever it
  // stands: a word, a heredoc's body, another expansion; `${name[0]:=word}` too. And those its
  // arithmetic assigns (`$((name=1))`, `((name++))`, a subscript, an offset).
  assigns?: Set<string>;
  // The command has more than one line: a newline outside quotes ends a command somewhere in it
  // (not a line continuation, which joins two lines into one).
  lines?: boolean;
}

// The parser follows bash: quoting (`'...'`, `"..."`, `$'...'`, backslashes, line continuations),
// substitutions (`$(...)`, backticks, `${...}`, arithmetic), heredocs, redirections and brace
// expansion. What it does not model sets `opaque`, so the command is never allowed by rule.
// Each character of a word carries a tag: `u` unquoted, `q` quoted, `e` the product of an expansion
// (`E` inside double quotes). The tags decide what bash does next with the word: brace expansion
// and `~` act on unquoted text only, a quoted word is never a keyword or an assignment, and only
// an unquoted number before `>` is a file descriptor.
type RedirectKind = "" | "out" | "append" | "in" | "dupout" | "dupin";
interface ParseState {
  depth: number;
  result: Parsed;
  // Variable names read by arithmetic, checked against the whole command once it is parsed.
  arith: Set<string>;
  // How many expansions read so far can fail and end their line (Simple.aborts): the count is
  // shared by every depth of the parse, and a command is marked when it moved while it was read.
  aborts: { n: number };
}

// Commands whose effect on later commands the rules follow; a function by one of these names is not modelled.
const SHADOWS_STATE = new Set(["cd", "pushd", "popd", "command", "builtin", "exec", "eval", "source", ".", "set", "shopt", "unset", "export", "declare", "typeset", "local", "readonly", "read", "printf", "test", "[", "trap", "alias", "unalias", "hash", "enable", "type", "env", "ln", "mapfile", "readarray", "getopts", "wait"]);
// Where an empty quote stood in a word, until brace expansion is done (see `add` in parseList).
const EMPTY_QUOTE = "\uE000";
const unmark = (w: string, m: string): [string, string] => {
  if (!w.includes(EMPTY_QUOTE)) return [w, m];
  let text = "";
  let tags = "";
  for (let k = 0; k < w.length; k++) if (w[k] !== EMPTY_QUOTE) (text += w[k]), (tags += m[k]);
  return [text, tags];
};
const RESERVED = new Set(["if", "then", "elif", "else", "fi", "do", "done", "while", "until", "for", "in", "case", "esac", "select", "function", "time", "coproc", "!", "{", "}", "[[", "]]"]);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=/s;
// The variables bash makes read-only (bash 5.2): a plain assignment to one fails, and ends the line.
const READONLY = /^(BASHOPTS|BASH_VERSINFO|EUID|PPID|SHELLOPTS|UID)(\[[^\]]*\])?\+?=/;
// Reserved words that can lead a simple command (Project review 3, round 8, Neon: `! UID=1`,
// `{ UID=1; }`, `if true; then UID=1; fi`, `while UID=1; do :; done`, `time -p UID=1`).
const LEAD_ASSIGN = new Set(["if", "then", "elif", "else", "do", "while", "until", "!", "{"]);
function afterLeads(argv: string[]): string[] {
  let k = 0;
  while (k < argv.length) {
    const w = argv[k];
    if (w === "time") {
      k++;
      while (k < argv.length && (argv[k] === "-p" || argv[k] === "--")) {
        if (argv[k++] === "--") break;
      }
    } else if (LEAD_ASSIGN.has(w)) k++;
    else break;
  }
  return argv.slice(k);
}
// A word bash may expand into several words (glob, brace expansion, unquoted expansion).
const MAY_EXPAND = /[*?[\]{}$`]/;

export function parse(command: string, depth = 0): Parsed {
  const result: Parsed = { cmds: [], opaque: depth > 4, grouped: false };
  if (result.opaque) return result;
  const state: ParseState = { depth, result, arith: new Set(), aborts: { n: 0 } };
  parseList(command, 0, false, false, state);
  if (state.arith.size && !arithmeticSafe(command, state.arith)) result.opaque = true;
  return result;
}

// Parses commands from `start`. With `closer`, the list is the body of `$(` or `<(` and ends at
// its `)`; returns the index of that `)`, or s.length when it is missing (the caller treats that
// as unmodelled). `sub`: the commands run in a subshell.
function parseList(s: string, start: number, closer: boolean, sub: boolean, st: ParseState): number {
  const result = st.result;
  const opaque = () => void (result.opaque = true);
  const inner: ParseState = { ...st, depth: st.depth + 1 };
  if (st.depth > 4) {
    opaque();
    return s.length;
  }
  let cur: Simple = { argv: [], out: [], dyn: [], glob: [] };
  let word = "";
  let mask = "";
  let hasWord = false;
  let redirect: RedirectKind = "";
  let parens = 0;
  // Open case statements: reading a pattern (up to its `)`) or the commands of a branch.
  const cases: ("pattern" | "body")[] = [];
  const heredocs: { delimiter: string; quoted: boolean; strip: boolean; owner: Simple }[] = [];
  // An `&&` or `||` that followed nothing listed, for the command after it (Simple.after).
  let unlisted: "&&" | "||" | undefined;
  // The last command this list pushed, and the count of ParseState.aborts when it did.
  let last: Simple | undefined;
  let mark = st.aborts.n;

  // An empty quote (`''`, `""`) leaves EMPTY_QUOTE, tagged `Q`, where it stood: brace expansion
  // keeps a word it makes empty only when that word holds a quote (`''{,x}`, not `{,'x'}`). The
  // marks are taken out before the words are stored.
  const add = (text: string, tags: string) => {
    word += text === "" ? EMPTY_QUOTE : text;
    mask += text === "" ? "Q" : tags;
    hasWord = true;
  };
  // Before the program: only keywords so far.
  const commandPosition = () => cur.argv.every((w) => RESERVED.has(w) || ASSIGNMENT.test(w));
  const place = (kind: RedirectKind, w: string, m: string) => {
    if (kind === "" && commandPosition() && /[^u]/.test(m)) {
      // A quoted word is never a keyword, and a quoted name or `=` is no assignment: bash runs
      // `"x=/a"` and `\{` as programs.
      const plain = unmark(w, m);
      const eq = plain[0].indexOf("=");
      if (RESERVED.has(plain[0]) || (ASSIGNMENT.test(plain[0]) && /[^u]/.test(plain[1].slice(0, eq + 1)))) opaque();
    }
    const words = expandBraces(w, m);
    if (!words) {
      opaque();
      words2push([[w, m]], kind);
      return;
    }
    // A brace pattern in a word that also holds an expansion: the order of the two is not modelled.
    if (words.length > 1 && /[eE]/.test(m)) opaque();
    // bash drops a word the braces make empty, unless something in it was quoted (`{,x}` is `x`).
    words2push((words.length > 1 ? words.filter(([text, tags]) => unmark(text, tags)[0] !== "" || /[qQ]/.test(tags)) : words).map(([text, tags]) => unmark(text, tags)), kind);
  };
  const words2push = (words: [string, string][], kind: RedirectKind) => {
    for (const [w, m] of words) {
      // $HOME as an expansion (not quoted text) is the home directory.
      let text = "";
      for (let k = 0; k < w.length; ) {
        const home = /^(\$\{HOME\}|\$HOME(?![A-Za-z0-9_]))/.exec(w.slice(k));
        if (home && /[eE]/.test(m[k])) {
          text += HOME;
          k += home[0].length;
        } else text += w[k++];
      }
      if (kind === "out" || kind === "append") cur.out.push(text);
      else if (kind === "in") {
        (cur.in ??= []).push(text);
        (cur.inDyn ??= []).push(/[eE]/.test(m));
      }
      else {
        cur.argv.push(text);
        cur.dyn!.push(/[eE]/.test(m));
        (cur.litDollar ??= []).push(Array.from({ length: w.length }, (_, k) => k).some((k) => w[k] === "$" && !/[eE]/.test(m[k] ?? "")));
        let unquotedGlob = false;
        for (let k = 0; k < w.length; k++) {
          if (m[k] !== "u") continue;
          if (w[k] === "*" || w[k] === "?" || (w[k] === "[" && w.indexOf("]", k + 1) >= 0)) {
            unquotedGlob = true;
            break;
          }
        }
        cur.glob!.push(unquotedGlob);
      }
      if (kind === "append") (cur.append ??= []).push(text);
    }
  };
  const pushWord = () => {
    if (!hasWord) return;
    const w = word;
    const m = mask;
    const kind = redirect;
    word = "";
    mask = "";
    hasWord = false;
    redirect = "";
    // `esac` where a pattern or a command would start ends the innermost case.
    if (kind === "" && cases.length && cur.argv.length === 0 && w === "esac" && m === "uuuu") cases.pop();
    if (kind === "dupout" || kind === "dupin") {
      // `>&2`, `<&0`, `>&-` copy or close a descriptor. Any other word is a file: `>& file` sends
      // both outputs there, and in `>&2#x` the word is `2#x`.
      if (/^(\d+-?|-)$/.test(w) && /^u+$/.test(m)) return;
      return place(kind === "dupout" ? "out" : "in", w, m);
    }
    place(kind, w, m);
    // `case WORD in`: patterns follow.
    if (kind === "" && w === "in" && m === "uu" && cur.argv.length === 3 && cur.argv[0] === "case" && !cases.includes("pattern")) cases.push("pattern");
  };
  const pushCmd = (op?: string) => {
    pushWord();
    if (redirect) {
      opaque();
      redirect = "";
    }
    if (cur.argv.length || cur.out.length) {
      cur.next = op;
      if (unlisted) cur.after = unlisted;
      unlisted = undefined;
      if (sub) cur.subshell = cur.nested = true;
      // (Project review 3, round 6, Mythos: an expansion read since the last command, its own or
      // one of a command that is not listed, `(( $((1/0)) ))`; or words that only assign, one of
      // them to a variable bash keeps read-only, `UID=1`, including after leading keywords.)
      const own = afterLeads(cur.argv);
      if (st.aborts.n !== mark || (own.length > 0 && own.every((w) => ASSIGNMENT.test(w)) && own.some((w) => READONLY.test(w)))) cur.aborts = true;
      mark = st.aborts.n;
      last = cur;
      result.cmds.push(cur);
    } else if (op === "&&" || op === "||") unlisted = op;
    cur = { argv: [], out: [], dyn: [], glob: [] };
  };

  // `$` at s[i]: an expansion or a plain dollar sign. Returns the index of its last character.
  const dollar = (i: number, dq: boolean): number => {
    const n = s[i + 1];
    const tag = dq ? "E" : "e";
    if (n === "(" && s[i + 2] === "(") {
      st.aborts.n++;
      const end = readArith(s, i + 3, "))", inner);
      if (end < 0) return (opaque(), s.length);
      add("$()", tag.repeat(3));
      return end + 1;
    }
    if (n === "(") {
      const end = parseList(s, i + 2, true, true, inner);
      if (end >= s.length) return (opaque(), s.length);
      add("$()", tag.repeat(3));
      return end;
    }
    if (n === "[") {
      st.aborts.n++;
      const end = readArith(s, i + 2, "]", inner);
      if (end < 0) return (opaque(), s.length);
      add("$()", tag.repeat(3));
      return end;
    }
    if (n === "{") {
      const end = readParam(s, i + 2, inner);
      if (end < 0) return (opaque(), s.length);
      const text = s.slice(i, end + 1);
      add(text, tag.repeat(text.length));
      return end;
    }
    if (n === "'" && !dq) {
      // ANSI-C quoting: a backslash escapes the next character, `\'` included.
      let j = i + 2;
      while (j < s.length && s[j] !== "'") j += s[j] === "\\" ? 2 : 1;
      if (j >= s.length) return (opaque(), s.length);
      const raw = s.slice(i + 2, j);
      const text = ansiC(raw);
      // Text spelled through numeric escapes (`\x63\x75\x72\x6c`) is hidden from a reader of the
      // command: it counts as expanded, so it is never what decides an allow.
      add(text, (/\\([0-7xuUc])/.test(raw) ? tag : "q").repeat(text.length));
      return j;
    }
    // $"..." is a translated string, quoted as "..." is: the main loop reads it next.
    if (n === '"' && !dq) return i;
    const name = /^([A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])/.exec(s.slice(i + 1));
    if (name) {
      add("$" + name[1], tag.repeat(name[1].length + 1));
      return i + name[1].length;
    }
    // A line continuation after `$` would join it to what follows: `$\⏎(`.
    if (n === "\\" && s[i + 2] === "\n") opaque();
    add("$", dq ? "q" : "u");
    return i;
  };
  const backtick = (i: number, dq: boolean): number => {
    const end = readBacktick(s, i, dq, inner);
    if (end < 0) return (opaque(), s.length);
    add("$()", (dq ? "E" : "e").repeat(3));
    return end;
  };

  let i = start;
  for (; i < s.length; i++) {
    const c = s[i];
    const next = s[i + 1];
    if (c === "\\") {
      if (next === "\n") {
        // A line continuation is removed before tokens form, so next to an operator it joins two
        // into one (`&\⏎&`, `<\⏎<`): not modelled.
        const before = s[i - 1] ?? "";
        const after = s[i + 2] ?? "";
        if ((before === "$" && /[^\s]/.test(after)) || (/[<>&|;(]/.test(before) && /[<>&|;(]/.test(after))) opaque();
      } else if (next !== undefined) add(next, "q");
      i++;
    } else if (c === "'") {
      const end = s.indexOf("'", i + 1);
      if (end < 0) return (opaque(), s.length);
      add(s.slice(i + 1, end), "q".repeat(end - i - 1));
      i = end;
    } else if (c === '"') {
      hasWord = true;
      const before = word.length;
      let j = i + 1;
      for (; j < s.length && s[j] !== '"'; j++) {
        const d = s[j];
        if (d === "\\") {
          const e = s[j + 1];
          if (e === "\n") {
            if (s[j - 1] === "$") opaque();
            j++;
          } else if (e !== undefined && '$`"\\'.includes(e)) {
            add(e, "q");
            j++;
          } else add(d, "q");
        } else if (d === "$") j = dollar(j, true);
        else if (d === "`") j = backtick(j, true);
        else add(d, "q");
      }
      if (j >= s.length) return (opaque(), s.length);
      if (word.length === before) add("", "");
      i = j;
    } else if (c === "$") {
      i = dollar(i, false);
    } else if (c === "`") {
      i = backtick(i, false);
    } else if ((c === "<" || c === ">") && next === "(") {
      // Process substitution: the word is a path to a pipe (tagged `p`: no name the shell computes).
      const end = parseList(s, i + 2, true, true, inner);
      if (end >= s.length) return (opaque(), s.length);
      add("$()", "ppp");
      i = end;
    } else if (c === "<" || c === ">" || (c === "&" && next === ">")) {
      // A number right before the operator, unquoted, is a file descriptor; so is `{name}`.
      if (c !== "&" && hasWord && /^u+$/.test(mask) && (/^\d+$/.test(word) || /^\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(word))) {
        word = "";
        mask = "";
        hasWord = false;
      }
      pushWord();
      if (redirect) opaque();
      if (c === "<" && next === "<" && s[i + 2] !== "<") {
        // A heredoc: the delimiter is the whole next word, quotes removed. Any quoting makes the
        // body literal; `<<-` strips leading tabs.
        let k = i + 2;
        const strip = s[k] === "-";
        if (strip) k++;
        while (s[k] === " " || s[k] === "\t") k++;
        let delimiter = "";
        let quoted = false;
        for (; k < s.length && !/[\s;&|()<>]/.test(s[k]); k++) {
          const d = s[k];
          if (d === "\\") {
            if (s[k + 1] === "\n") opaque();
            quoted = true;
            delimiter += s[++k] ?? "";
          } else if (d === "'" || d === '"') {
            const e = s.indexOf(d, k + 1);
            if (e < 0) return (opaque(), s.length);
            quoted = true;
            delimiter += s.slice(k + 1, e);
            k = e;
          } else if (d === "$" && (s[k + 1] === "'" || s[k + 1] === '"' || s[k + 1] === "(" || s[k + 1] === "{")) {
            opaque();
            delimiter += d;
          } else if (d === "`") {
            opaque();
            delimiter += d;
          } else delimiter += d;
        }
        if (!delimiter) opaque();
        heredocs.push({ delimiter, quoted, strip, owner: cur });
        cur.heredoc = true;
        i = k - 1;
        continue;
      }
      let k = i;
      let kind: RedirectKind;
      if (c === "&") {
        k++;
        kind = s[k + 1] === ">" ? (k++, "append") : "out";
      } else if (c === "<") {
        if (next === "<") {
          // A here-string: the word is data.
          k += 2;
          kind = "in";
        } else if (next === "&") {
          k++;
          kind = "dupin";
        } else if (next === ">") {
          // `<>` opens the file for reading and writing.
          k++;
          kind = "out";
        } else kind = "in";
      } else if (next === ">") {
        k++;
        kind = "append";
      } else if (next === "|") {
        k++;
        kind = "out";
      } else if (next === "&") {
        k++;
        kind = "dupout";
      } else kind = "out";
      redirect = kind;
      i = k;
    } else if (c === " " || c === "\t") {
      pushWord();
    } else if (c === "\n") {
      result.lines = true;
      pushCmd("\n");
      if (heredocs.length) i = readBodies(i);
    } else if (c === ";") {
      pushCmd(";");
      // `;;`, `;&` and `;;&` end a case branch: a pattern comes next.
      if (next === ";" || next === "&") {
        if (cases.length) cases[cases.length - 1] = "pattern";
        else opaque();
      }
      if (next === ";") i++;
      if (s[i + 1] === "&") i++;
    } else if (c === "&" && next === "&") {
      pushCmd("&&");
      i++;
    } else if (c === "|" && next === "|") {
      pushCmd("||");
      i++;
    } else if (c === "&" || c === "|") {
      // `|`, `|&` and a single `&` fork: both sides of a pipe, and the background job.
      cur.subshell = true;
      if (c === "|" && next === "&") i++;
      // (Project review 3, round 6, Mythos: the job is the whole list, `x=foo && true &`. Where
      // the `&` stands behind a command that is not listed, `x=foo && ((1)) &`, the last one
      // listed, which an `&&`, an `||` or a `|` joins to it, is told.)
      pushWord();
      if (c === "&" && !cur.argv.length && !cur.out.length && last && ["&&", "||", "|"].includes(last.next ?? "")) last.ends = "&";
      pushCmd(c);
      if (c === "|") cur.subshell = cur.piped = true;
    } else if (c === "(" && cases.at(-1) === "pattern" && !hasWord && cur.argv.length === 0) {
      // A pattern may open with `(`.
    } else if (c === ")" && cases.at(-1) === "pattern") {
      // The end of a pattern; the branch's commands follow. (Its words stay listed as a command of
      // their own, after the header's, as the checks around the rules read them.)
      pushCmd(")");
      cases[cases.length - 1] = "body";
    } else if (c === "(") {
      if (!hasWord && !redirect && commandPosition() && cur.argv.every((w) => RESERVED.has(w)) && next === "(") {
        // An arithmetic command, `(( ... ))`.
        const end = readArith(s, i + 2, "))", inner);
        if (end < 0) return (opaque(), s.length);
        i = end + 1;
        continue;
      }
      // A function definition, `name()` or `name ()`: its body is read as commands where it stands.
      // A function named like a command whose effect the rules follow (`cd`, `export`, `set`...)
      // would stand in for it unseen, so that is not modelled.
      const keyword = cur.argv[0] === "function" ? 1 : 0;
      const fname = hasWord ? (/^u+$/.test(mask) && cur.argv.length === keyword ? word : "") : !redirect && cur.argv.length === 1 + keyword && !RESERVED.has(cur.argv[keyword]) && !cur.dyn![keyword] ? cur.argv[keyword] : "";
      const close = /^[ \t]*\)/.exec(s.slice(i + 1));
      if (fname && close && /^[A-Za-z_][\w.-]*$/.test(fname)) {
        // A function in place of cd: where later commands run is not known (grouped, below).
        if (SHADOWS_STATE.has(fname) && !["cd", "pushd", "popd"].includes(fname)) opaque();
        // The name stays listed as a command of its own, as the checks around the rules expect.
        result.grouped = true;
        pushCmd("(");
        i += close[0].length;
        continue;
      }
      // A subshell group may start a command (after keywords). Extglob (`@(...)`) is not modelled;
      // anything else here is a syntax error, or an array assignment, read as a group as before.
      if (hasWord && /[@!+*?]$/.test(word) && mask.endsWith("u")) opaque();
      result.grouped = true;
      parens++;
      pushCmd("(");
    } else if (c === ")") {
      if (parens > 0) {
        parens--;
        pushCmd(")");
      } else if (closer) {
        pushCmd(")");
        if (heredocs.length) opaque();
        return i;
      } else {
        opaque();
        pushCmd(")");
      }
    } else if (c === "#" && !hasWord) {
      // A word that starts with `#` starts a comment, to the end of the line.
      const end = s.indexOf("\n", i);
      i = end < 0 ? s.length : end - 1;
    } else {
      add(c, "u");
    }
  }
  pushCmd(undefined);
  if (parens > 0 || heredocs.length || cases.length) opaque();
  return s.length;

  // The bodies of the heredocs opened on the line that ends at `nl`. Returns the index just before
  // the newline that ends the last delimiter line, so the main loop goes on from there.
  function readBodies(nl: number): number {
    let pos = nl + 1;
    while (heredocs.length) {
      const doc = heredocs.shift()!;
      let body = "";
      let found = false;
      while (pos < s.length) {
        let eol = s.indexOf("\n", pos);
        if (eol < 0) eol = s.length;
        let line = s.slice(pos, eol);
        // In an unquoted body a backslash-newline joins the next line on before the delimiter is
        // looked for: `EO\⏎F` ends the body.
        while (!doc.quoted && /(^|[^\\])(\\\\)*\\$/.test(line) && eol < s.length) {
          let e2 = s.indexOf("\n", eol + 1);
          if (e2 < 0) e2 = s.length;
          line = line.slice(0, -1) + s.slice(eol + 1, e2);
          eol = e2;
        }
        // The delimiter line is the delimiter exactly; `<<-` strips leading tabs only.
        if ((doc.strip ? line.replace(/^\t+/, "") : line) === doc.delimiter) {
          found = true;
          pos = eol;
          break;
        }
        body += line + "\n";
        pos = eol + 1;
      }
      // An unterminated heredoc: bash takes the rest as its body, with a warning.
      if (!found) {
        opaque();
        pos = s.length;
      }
      if (!doc.quoted) {
        if (/[$`]/.test(body)) doc.owner.expands = true;
        const before = st.aborts.n;
        scanExpansions(body, inner);
        // (Project review 3, round 6, Mythos: bash expands the body when the heredoc's command
        // runs, before the commands written after that one on its line: `: <<E; x=foo`. A heredoc
        // on no command is not listed, so it has nothing to mark: not modelled.)
        if (st.aborts.n !== before) {
          if (!result.cmds.includes(doc.owner)) opaque();
          doc.owner.aborts = true;
          if (mark === before) mark = st.aborts.n;
        }
      }
    }
    return pos - 1;
  }
}

// An expansion that starts at s[j] with `$(`, `$((`, `${` or `$[`: parses what runs in it and
// returns the index of its last character, or -1 when it does not end.
function readDollar(s: string, j: number, st: ParseState): number {
  const n = s[j + 1];
  let end = -1;
  // (Project review 3, round 6, Mythos: an arithmetic expansion that fails ends the line it is
  // on, wherever it stands: a word, a heredoc's body, another expansion, an arithmetic command.)
  if (n === "(" && s[j + 2] === "(") {
    st.aborts.n++;
    end = readArith(s, j + 3, "))", st);
    if (end >= 0) end++;
  } else if (n === "(") end = parseList(s, j + 2, true, true, st);
  else if (n === "{") end = readParam(s, j + 2, st);
  else if (n === "[") {
    st.aborts.n++;
    end = readArith(s, j + 2, "]", st);
  }
  return end >= s.length ? -1 : end;
}

// The substitutions in text the shell expands as it would inside double quotes, but where `"` is
// plain text: an unquoted heredoc body.
function scanExpansions(text: string, st: ParseState) {
  for (let j = 0; j < text.length; j++) {
    const c = text[j];
    if (c === "\\") j++;
    else if (c === "`") {
      const end = readBacktick(text, j, false, st);
      if (end < 0) return void (st.result.opaque = true);
      j = end;
    } else if (c === "$" && "({[".includes(text[j + 1] ?? " ")) {
      const end = readDollar(text, j, st);
      if (end < 0) return void (st.result.opaque = true);
      j = end;
    }
  }
}

// A backtick substitution starting at s[i]: returns the index of the closing backtick, or -1. In
// the body a backslash escapes `$`, a backtick and itself (and `"` inside double quotes).
function readBacktick(s: string, i: number, dq: boolean, st: ParseState): number {
  let body = "";
  let j = i + 1;
  for (; j < s.length && s[j] !== "`"; j++) {
    if (s[j] === "\\") {
      const e = s[j + 1];
      if (e === "\n") j++;
      else if (e !== undefined && ("$`\\".includes(e) || (dq && e === '"'))) {
        body += e;
        j++;
      } else body += "\\";
    } else body += s[j];
  }
  if (j >= s.length) return -1;
  parseList(body, 0, false, true, st);
  return j;
}

// `${...}` from just after the brace: returns the index of the closing `}`, or -1. Substitutions
// inside are parsed; the forms that only pick or edit text are modelled, the rest is opaque.
function readParam(s: string, start: number, st: ParseState): number {
  let j = start;
  for (; j < s.length && s[j] !== "}"; j++) {
    const c = s[j];
    if (c === "\\") {
      if (s[j + 1] === "\n") st.result.opaque = true;
      j++;
    } else if (c === "'" || c === '"') {
      // Quotes inside `${...}` follow rules of their own (in double quotes `'` may or may not
      // quote, by operator): not modelled.
      st.result.opaque = true;
    } else if (c === "`") {
      const end = readBacktick(s, j, false, st);
      if (end < 0) return -1;
      j = end;
    } else if (c === "$" && "({[".includes(s[j + 1] ?? " ")) {
      const end = readDollar(s, j, st);
      if (end < 0) return -1;
      j = end;
    }
  }
  if (j >= s.length) return -1;
  const m = /^(#?)([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])(\[([^\]]*)\])?(.*)$/s.exec(s.slice(start, j));
  const rest = m?.[5] ?? "";
  // ${x}, ${#x}, ${x[i]}, ${x:-word}, ${x:=word}, ${x#pat}, ${x/a/b}, ${x^^}, ${x:i:n}. A subscript
  // or an offset is arithmetic, read as such. Not modelled: ${!x} (indirection), `:=` on a
  // variable bash reads or the environment holds, and ${x@P} and the other transformations, which
  // can run what the value holds.
  if (m?.[4] !== undefined && m[4] !== "@" && m[4] !== "*") checkArith(m[4], st);
  const offsets = /^:(?![-=?+])(.*)$/s.exec(rest);
  if (m && !m[1] && offsets) for (const part of offsets[1].split(":")) checkArith(part, st);
  const assigns = /^:?=/.test(rest) && !!m && /^[A-Za-z_]/.test(m[2]);
  if (assigns) (st.result.assigns ??= new Set()).add(m![2]);
  // (Project review 3, round 6, Mythos: the expansions that can fail and end their line, beside
  // arithmetic itself. A subscript or an offset that is not a plain number is evaluated, and what
  // it evaluates can be an error; a length below zero is one (`${y:0:-5}` of a short value, of
  // `$@` or of an array always), so a length passes only as digits. `${FUNCNAME:=x}` ends the
  // line without a word: bash refuses the assignment to a variable it keeps for itself.)
  // (Project review 3, round 8, Neon: a leading 0 followed by more digits is octal in bash, where
  // 8 or 9 fails and aborts the line (`${y:0:08}`, `${y:08}`, `${y: -08}`); empty `${y:}` and >2
  // parts abort too.)
  // (Project review 3, round 9: a value past 2^63-1 wraps negative in bash and aborts the line,
  // `${y:0:9223372036854775808}`; cap plain numbers at 18 digits, in step with canon.ts and guard.ts.)
  const parts = m && !m[1] && offsets ? offsets[1].split(":") : [];
  const plainDec = (p: string, signed: boolean) => (signed ? /^\s*(?:-?(?:0|[1-9]\d{0,17}))?\s*$/ : /^\s*(?:0|[1-9]\d{0,17})?\s*$/).test(p);
  if (
    (m?.[4] !== undefined && !/^(?:0|[1-9]\d{0,17}|[@*])$/.test(m[4])) ||
    (m && !m[1] && offsets && (offsets[1] === "" || parts.length > 2 || parts.some((part, k) => !plainDec(part, k === 0)))) ||
    (assigns && (BASH_SETS.test(m![2]) || READONLY.test(`${m![2]}=`)))
  ) st.aborts.n++;
  const plain =
    !!m &&
    (rest === "" ||
      (!m[1] && (!!offsets || /^:?[-?+]/.test(rest) || /^(##?|%%?|\/[/#%]?|\^\^?|,,?)/.test(rest) || (assigns && !BASH_READS.test(m[2]) && !Object.hasOwn(process.env, m[2])))));
  if (!plain) st.result.opaque = true;
  return j;
}

// An arithmetic expression from `start` to its closing `))` (or `]` for `$[`): returns the index of
// the first closing character, or -1. Substitutions inside are parsed. The expression may hold
// numbers, operators and variable names; the names are checked against the command as a whole.
function readArith(s: string, start: number, close: "))" | "]", st: ParseState): number {
  let depth = 0;
  let text = "";
  for (let j = start; j < s.length; j++) {
    const c = s[j];
    if (depth === 0 && ((close === "))" && c === ")") || (close === "]" && c === "]"))) {
      if (close === "))" && s[j + 1] !== ")") return -1;
      checkArith(text, st);
      return j;
    }
    if (c === "(") depth++;
    else if (c === ")") depth--;
    if (c === "\\" && s[j + 1] === "\n") {
      j++;
      continue;
    }
    if (c === "$" && "({[".includes(s[j + 1] ?? " ")) {
      const end = readDollar(s, j, st);
      if (end < 0) return -1;
      // ${name} reads the variable as the bare name does; anything else stands for a number.
      const name = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/.exec(s.slice(j, end + 1));
      text += name ? ` ${name[1]} ` : s[j + 1] === "{" ? " $? " : " 0 ";
      j = end;
      continue;
    }
    text += c;
  }
  return -1;
}

function checkArith(text: string, st: ParseState) {
  const t = text
    .replace(/\b\d+#\$([A-Za-z_][A-Za-z0-9_]*)/g, " $1 ")
    .replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, " $1 ")
    .replace(/\$[#?$!]/g, " 0 ")
    .replace(/\b\d+#[A-Za-z0-9@_]+/g, " 0 ");
  // (Project review 3, round 5, Mythos: a name arithmetic assigns, by `=`, a compound assignment,
  // `++` or `--` on either side, is assigned again, and the words keep none of the arithmetic's
  // text: after `x=foo; : $((x=5))`, `$x` is `5`. Kept with the names a `${x:=word}` assigns.)
  for (const m of t.matchAll(/([A-Za-z_]\w*)\s*(?:=(?!=)|(?:[-+*/%&^|]|<<|>>)=|\+\+|--)|(?:\+\+|--)\s*([A-Za-z_]\w*)/g)) (st.result.assigns ??= new Set()).add(m[1] ?? m[2]);
  // Positional parameters, quotes, subscripts and anything else: not modelled.
  if (/[^\w\s+\-*/%<>=!&|^~?:,();]/.test(t)) {
    st.result.opaque = true;
    return;
  }
  for (const token of t.match(/[A-Za-z0-9_]+/g) ?? []) if (/^[A-Za-z_]/.test(token)) st.arith.add(token);
}

// Arithmetic evaluates a variable's value as an expression again, subscripts included, so a value
// such as `a[$(cmd)]` runs cmd. A name may be read in arithmetic only when the command gives it
// no value but a plain number or expression: no `read`-style builtin, no quoted or substituted value.
function arithmeticSafe(command: string, names: Set<string>): boolean {
  if (/(^|[\s;&|(`])(read|mapfile|readarray|getopts|declare|typeset|local|readonly|export|let|eval|source|select|\.|printf[ \t]+-v)(?=[\s;&|)]|$)/.test(command)) return false;
  for (const name of names) {
    for (const m of command.matchAll(new RegExp(`(^|[^\\w$])${name}(\\[[^\\]]*\\])?\\+?=(?!=)`, "g"))) {
      const value = /^[^\s;&|)]*/.exec(command.slice(m.index + m[0].length))![0];
      if (!/^[\w+\-*/%.,]*$/.test(value) && !/^\$\(\([^$`'"[\]]*$/.test(value)) return false;
    }
    for (const m of command.matchAll(new RegExp(`(^|[\\s;&|(])for[ \\t]+${name}\\b([^;\\n]*)`, "g"))) {
      const words = /^[ \t]+in[ \t]+(.*?)[ \t]*$/.exec(m[2]);
      if (!words || !/^[\w\s+\-.]*$/.test(words[1])) return false;
    }
  }
  return true;
}

// Bash's brace expansion over the unquoted braces of a word: `a{b,c}` is `ab ac`, `{1..3}` is
// `1 2 3`. Quoted braces, `${`, and braces without a comma or a sequence stay as they are.
// Undefined when the expansion would be too large to follow.
function expandBraces(word: string, mask: string, budget = { n: 0 }): [string, string][] | undefined {
  // As bash does it (round 37): the first `{` that opens an expansion splits the word into a
  // preamble, the alternatives (or a sequence) and a postamble. Each alternative and the postamble
  // are expanded on their own, never the joined text again. `{}` opens nothing; a `{` opens an
  // expansion when a comma stands in it at any depth, or it holds a sequence.
  const isSeq = (body: string) => /^([-+]?\d+|[A-Za-z])\.\.([-+]?\d+|[A-Za-z])(\.\.[-+]?\d+)?$/.test(body);
  for (let open = 0; open < word.length; open++) {
    if (word[open] !== "{" || mask[open] !== "u") continue;
    if (word[open + 1] === "}" && mask[open + 1] === "u") {
      // bash passes over `{}` only at the start of a word; elsewhere, with a comma in the word,
      // what it makes is not modelled (round 38).
      if (open > 0 && /,/.test(word.slice(open))) return undefined;
      open++;
      continue;
    }
    let depth = 0;
    let nested = false;
    const commas: number[] = [];
    let close = -1;
    for (let k = open + 1; k < word.length; k++) {
      if (mask[k] !== "u") continue;
      if (word[k] === "{") depth++;
      else if (word[k] === "}") {
        if (depth > 0) {
          depth--;
          continue;
        }
        // Before a comma, a `}` that does not end a sequence is text: `{a}b,c}` is `a}b c`.
        if (commas.length || nested || isSeq(word.slice(open + 1, k)) || !word.slice(k + 1).includes(",")) {
          close = k;
          break;
        }
      } else if (word[k] === ",") {
        if (depth === 0) commas.push(k);
        else nested = true;
      }
    }
    if (close < 0) continue;
    const body = word.slice(open + 1, close);
    let alternatives: [string, string][] = [];
    let expandEach = true;
    if (commas.length) {
      let from = open + 1;
      for (const k of [...commas, close]) {
        alternatives.push([word.slice(from, k), mask.slice(from, k)]);
        from = k + 1;
      }
    } else if (isSeq(body) && !/[^u]/.test(mask.slice(open, close + 1))) {
      const seq = /^([-+]?\d+|[A-Za-z])\.\.([-+]?\d+|[A-Za-z])(\.\.([-+]?\d+))?$/.exec(body)!;
      // A `+` sign, and a letter range across the characters between Z and a: not modelled.
      if (body.includes("+")) return undefined;
      const numeric = /\d/.test(seq[1]) && /\d/.test(seq[2]);
      if (!numeric && (/\d/.test(seq[1]) || /\d/.test(seq[2]))) continue;
      const a = numeric ? Number(seq[1]) : seq[1].charCodeAt(0);
      const b = numeric ? Number(seq[2]) : seq[2].charCodeAt(0);
      if (!numeric && Math.min(a, b) <= 90 && Math.max(a, b) >= 97) return undefined;
      const step = Math.abs(Number(seq[4] ?? 1)) || 1;
      // Past 2^53 adding the step changes nothing, and the loop would not end.
      if (![a, b, step].every(Number.isSafeInteger) || Math.abs(b - a) / step > 1000) return undefined;
      const width = numeric && [seq[1], seq[2]].some((x) => /^-?0\d/.test(x)) ? Math.max(seq[1].length, seq[2].length) : 0;
      for (let v = a; a <= b ? v <= b : v >= b; v += a <= b ? step : -step) {
        // The sign comes before the zeros, `-02 -01 000 001`.
        const text = numeric ? (v < 0 ? "-" : "") + String(Math.abs(v)).padStart(v < 0 ? width - 1 : width, "0") : String.fromCharCode(v);
        alternatives.push([text, "u".repeat(text.length)]);
      }
      expandEach = false;
    } else if (nested) {
      // A group with a comma only further in: bash's reading of it (`{..{,}}` is `.. ..`, but
      // `{{a,b}}` is `{a} {b}`) is not modelled (round 38).
      return undefined;
    } else continue;
    const pre: [string, string] = [word.slice(0, open), mask.slice(0, open)];
    const post = expandBraces(word.slice(close + 1), mask.slice(close + 1), budget);
    if (!post) return undefined;
    const out: [string, string][] = [];
    for (const alt of alternatives) {
      const inner = expandEach ? expandBraces(alt[0], alt[1], budget) : [alt];
      if (!inner) return undefined;
      for (const [w, m] of inner) {
        for (const [pw, pm] of post) {
          if (++budget.n > 1000) return undefined;
          out.push([pre[0] + w + pw, pre[1] + m + pm]);
        }
      }
    }
    return out;
  }
  return [[word, mask]];
}

// The text of `$'...'`: bash's backslash escapes. A NUL ends the string, as it does for bash.
function ansiC(raw: string): string {
  const simple: Record<string, string> = { a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v", "\\": "\\", "'": "'", '"': '"', "?": "?" };
  let out = "";
  for (let k = 0; k < raw.length; k++) {
    if (raw[k] !== "\\" || k + 1 >= raw.length) {
      out += raw[k];
      continue;
    }
    const e = raw[++k];
    let m: RegExpExecArray | null;
    if (simple[e] !== undefined) out += simple[e];
    else if ((m = /^[0-7]{1,3}/.exec(raw.slice(k)))) {
      out += String.fromCharCode(parseInt(m[0], 8) & 0xff);
      k += m[0].length - 1;
    } else if (e === "x" && (m = /^[0-9a-fA-F]{1,2}/.exec(raw.slice(k + 1)))) {
      out += String.fromCharCode(parseInt(m[0], 16));
      k += m[0].length;
    } else if ((e === "u" || e === "U") && (m = new RegExp(`^[0-9a-fA-F]{1,${e === "u" ? 4 : 8}}`).exec(raw.slice(k + 1)))) {
      out += String.fromCodePoint(Math.min(parseInt(m[0], 16), 0x10ffff));
      k += m[0].length;
    } else if (e === "c" && k + 1 < raw.length) {
      out += String.fromCharCode(raw.charCodeAt(++k) & 0x1f);
    } else out += "\\" + e;
  }
  const nul = out.indexOf("\0");
  return nul < 0 ? out : out.slice(0, nul);
}

// ---- command tables ----

export const READ_ONLY = new Set(
  `ls cat bat head tail less more wc rg grep egrep fgrep fd tree stat file du df pwd echo printf
   which whereis type whoami id groups date cal uname hostname uptime printenv ps pgrep free nproc
   lscpu lsblk lsusb lspci lsmod findmnt readlink realpath basename dirname sort uniq cut tr jq yq
   column diff cmp comm nl tac rev fold paste join seq true false test [ sleep export unset wait
   sha256sum sha1sum md5sum b3sum xxd hexdump od strings nm ldd man tldr tokei cloc fastfetch
   journalctl dmesg ss dig nslookup ping getent locale zcat xzcat bzcat zstdcat
   set shopt local declare typeset readonly break continue return exit shift :`.split(/\s+/),
);

// Build, test, lint and format tools that work on the project.
export const DEV_TOOLS = new Set(
  `make just ninja cmake ctest meson pytest tox nox ruff mypy pyright black isort flake8 eslint
   prettier tsc vitest jest mocha rustfmt rustc gcc g++ cc c++ clang clang++ shellcheck shfmt
   stylua luacheck biome golangci-lint hadolint yamllint markdownlint ccache`.split(/\s+/),
);

// Per-tool subcommands. Anything not listed goes to the model.
const SUBCOMMANDS: Record<string, { allow: string; ask?: Record<string, string> }> = {
  git: {
    allow: `status diff log show rev-parse rev-list ls-files ls-tree ls-remote blame describe shortlog
      grep cat-file merge-base name-rev show-ref symbolic-ref count-objects check-ignore
      add commit switch fetch pull merge rebase cherry-pick revert mv init clone apply am bisect
      submodule worktree sparse-checkout notes range-diff format-patch whatchanged version help`,
    ask: {
      push: "git push is visible to others",
      "filter-branch": "rewrites git history",
      "filter-repo": "rewrites git history",
    },
  },
  gh: { allow: `search status version help`, ask: {} },
  cargo: {
    allow: `build check test clippy fmt run bench doc tree metadata nextest clean add remove update
      fetch vendor expand audit deny outdated machete info search pkgid locate-project version help`,
    ask: { publish: "cargo publish is visible to others", yank: "cargo yank is visible to others", login: "stores a registry token" },
  },
  go: { allow: `build test vet run fmt mod generate list get env version doc tool`, ask: {} },
  uv: { allow: `sync lock add remove pip venv tree export version help`, ask: { publish: "uv publish is visible to others" } },
  pip: { allow: `install list show freeze check download wheel uninstall help`, ask: {} },
  pip3: { allow: `install list show freeze check download wheel uninstall help`, ask: {} },
  docker: {
    allow: `build ps images logs inspect version info history top stats diff port`,
    ask: { push: "docker push is visible to others", login: "stores registry credentials" },
  },
  systemctl: {
    allow: `status show cat list-units list-unit-files list-timers list-sockets list-dependencies
      is-active is-enabled is-failed get-default help show-environment list-jobs`,
    ask: {},
  },
  loginctl: { allow: `list-sessions list-users list-seats show-session show-user session-status user-status`, ask: {} },
  niri: { allow: `validate`, ask: {} },
};
for (const pm of ["npm", "pnpm", "yarn", "bun"]) {
  SUBCOMMANDS[pm] = {
    allow: `test t run run-script ci install i ls list outdated audit why explain build start lint add
      remove rm uninstall update up dedupe prune view info pack link rebuild version help`,
    ask: { publish: `${pm} publish is visible to others`, login: "stores a registry token", adduser: "stores a registry token", unpublish: "visible to others", deprecate: "visible to others" },
  };
}

const GH_READ = new Set(["view", "list", "diff", "checks", "status", "watch", "download"]);
// docker <group> <action>: the actions of each group that only read.
const DOCKER_GROUPS: Record<string, string> = {
  image: "ls list inspect history",
  container: "ls list inspect logs top stats port diff",
  network: "ls list inspect",
  volume: "ls list inspect",
  context: "ls list inspect show",
  system: "df info",
};
// Tools where every subcommand not in `allow` changes the system: ask instead of classify.
const ASK_BY_DEFAULT: Record<string, string> = {
  systemctl: "changes a system service",
  loginctl: "changes a login session",
};

const SSH_MODEL_FLAGS = new Set(["-q", "-T", "-n", "-4", "-6", "-C", "-x", "-a", "-t", "-v", "-vv", "-vvv"]);
const SSH_MODEL_OPTION = /^(BatchMode|ConnectTimeout|ConnectionAttempts|ServerAliveInterval|ServerAliveCountMax|LogLevel|StrictHostKeyChecking|IdentitiesOnly|Port|User)=[\w.@-]+$/i;
// ssh whose own options are all harmless, with a target and a remote command.
function sshForModel(args: string[], dynAt: (k: number) => boolean = () => false): boolean {
  let i = 0;
  for (; i < args.length && args[i].startsWith("-"); i++) {
    const w = args[i];
    if (SSH_MODEL_FLAGS.has(w)) continue;
    if ((w === "-p" && /^\d+$/.test(args[i + 1] ?? "")) || (w === "-l" && /^[\w.-]+$/.test(args[i + 1] ?? ""))) i++;
    else if (w === "-o" && SSH_MODEL_OPTION.test(args[i + 1] ?? "")) i++;
    else if (!(/^-o./.test(w) && SSH_MODEL_OPTION.test(w.slice(2)))) return false;
  }
  const target = args[i];
  // (Round 115, Opus, Sol: OpenSSH reads options after the host too, `ssh host -o ProxyCommand=x
  // cmd`, until a word that is no option or a `--`: an option there asks.)
  if (args[i + 1]?.startsWith("-") && args[i + 1] !== "--") return false;
  // (Round 116, Opus: a word there built when the command runs may become an option, or vanish
  // and leave the next one in its place: `ssh host $o cmd`, `ssh host $e -oProxyCommand=x cmd`.)
  if (args[i + 1] !== undefined && args[i + 1] !== "--" && dynAt(i + 1)) return false;
  return !!target && /^[\w.-]+(@[\w.-]+)?$/.test(target) && args.slice(i + 1).join(" ").replace(/^--\s*/, "").trim() !== "";
}

// Commands that always need a prompt.
const ALWAYS_ASK: Record<string, string> = {
  sudo: "runs as root", doas: "runs as root", su: "switches user", pkexec: "runs as root",
  ssh: "runs on a remote host", scp: "copies to or from a remote host", sftp: "connects to a remote host",
  ftp: "connects to a remote host", telnet: "opens a raw network connection", nc: "opens a raw network connection",
  ncat: "opens a raw network connection", netcat: "opens a raw network connection", socat: "opens a raw network connection",
  shutdown: "powers off the machine", reboot: "reboots the machine", poweroff: "powers off the machine", halt: "halts the machine",
  stow: "changes symlinks in $HOME", mount: "changes mounts", umount: "changes mounts", swapon: "changes swap", swapoff: "changes swap",
  modprobe: "loads a kernel module", rmmod: "unloads a kernel module", insmod: "loads a kernel module",
  kill: "kills a process", pkill: "kills processes", killall: "kills processes",
  iptables: "changes the firewall", nft: "changes the firewall", ufw: "changes the firewall", "firewall-cmd": "changes the firewall",
  useradd: "changes user accounts", usermod: "changes user accounts", userdel: "changes user accounts", passwd: "changes a password", visudo: "changes sudo rules",
  apt: "changes system packages", "apt-get": "changes system packages", dnf: "changes system packages", yum: "changes system packages",
  zypper: "changes system packages", snap: "changes system packages", flatpak: "changes system packages", brew: "changes system packages",
  twine: "uploads a package", fdisk: "edits disk partitions", parted: "edits disk partitions", sgdisk: "edits disk partitions",
};

// Commands whose operands are written to. "last" means only the final operand is a destination.
const WRITERS: Record<string, "all" | "last"> = {
  cp: "last", ln: "last", install: "last", rsync: "last",
  mv: "all", tee: "all", truncate: "all", touch: "all", mkdir: "all", rmdir: "all", chmod: "all",
  chown: "all", chgrp: "all", setfacl: "all", shred: "all", unlink: "all", patch: "all",
};
// The first operand of these is a mode, owner or script, not a path.
const FIRST_OPERAND_NOT_PATH = new Set(["chmod", "chown", "chgrp", "sed"]);
// Writers whose destination gets the content of their source, and the other writers that
// change a file's content.
const COPIERS = new Set(["cp", "mv", "ln", "install", "rsync"]);
const CONTENT_WRITERS = new Set(["tee", "truncate", "shred", "patch"]);

// Variables that load other code into the program they are set for: the reason given when one is
// set (NODE_OPTIONS that only tunes the runtime is allowed, see NODE_TUNING).
const LOADS_CODE = /^(LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|BASH_ENV|ENV|NODE_OPTIONS|PERL5OPT|RUBYOPT)=(.*)$/s;
const WRAPPERS = new Set(["env", "nice", "ionice", "timeout", "time", "command", "builtin", "nohup", "setsid", "stdbuf", "exec", "chrt", "taskset"]);
// Wrappers that run the same program with the same environment and PATH lookup.
const SAME_PROGRAM_WRAPPERS = new Set(["timeout", "time", "nice", "ionice", "nohup", "setsid", "stdbuf"]);
const KEYWORDS = new Set(["if", "then", "elif", "else", "do", "while", "until", "!", "{", "}"]);
const NOOP_KEYWORDS = new Set(["fi", "done", "esac", "for", "in"]);
const SHELLS = new Set(["bash", "sh", "zsh", "dash", "ksh"]);
const INTERPRETERS = new Set(["python", "python3", "node", "perl", "ruby", "php", "lua", "deno", "bun"]);
const PY_MODULES = new Set(["pytest", "unittest", "venv", "pip", "build", "ruff", "mypy", "black", "isort", "compileall", "json.tool"]);
// tool -> subcommand that runs the rest of the line as a command.
const RUNNERS: Record<string, string> = { uv: "run", poetry: "run", pipenv: "run", pdm: "run", hatch: "run", pnpm: "exec", bundle: "exec" };

// Directories whose programs are the tools their names say.
const SYSTEM_BIN = new Set(["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin"]);

// The options a tool takes before its subcommand. Another option there leaves the subcommand to
// the decider: its value could be read as the subcommand (`systemctl -p status restart nginx`).
// `dirs`: options that move the tool to another directory, which must be local.
const LEAD_OPTIONS: Record<string, OptionTable & { dirs?: string[] }> = {
  npm: { flags: "sqdgyv", long: ["silent", "quiet", "verbose", "workspaces", "include-workspace-root", "if-present", "no-color", "offline", "prefer-offline", "no-audit", "no-fund", "global", "yes"], valued: "w", longValued: ["prefix", "workspace", "loglevel"], dirs: ["--prefix"] },
  pnpm: { flags: "srwv", long: ["silent", "recursive", "workspace-root", "if-present", "no-color", "offline", "prefer-offline", "parallel", "stream", "aggregate-output", "frozen-lockfile"], valued: "CF", longValued: ["dir", "filter", "loglevel", "reporter", "workspace-concurrency"], dirs: ["-C", "--dir"] },
  yarn: { flags: "sv", long: ["silent", "verbose", "offline", "frozen-lockfile", "immutable"], longValued: ["cwd"], dirs: ["--cwd"] },
  bun: { flags: "sv", long: ["silent"], longValued: ["cwd"], dirs: ["--cwd"] },
  cargo: { flags: "qv", long: ["quiet", "verbose", "frozen", "locked", "offline"], valued: "Z", longValued: ["color"] },
  uv: { flags: "qv", long: ["quiet", "verbose", "offline", "no-cache", "native-tls", "no-progress"], longValued: ["directory", "project", "color"], dirs: ["--directory", "--project"] },
  pip: { flags: "qv", long: ["quiet", "verbose", "disable-pip-version-check", "no-cache-dir", "isolated", "no-input", "no-color"] },
  pip3: { flags: "qv", long: ["quiet", "verbose", "disable-pip-version-check", "no-cache-dir", "isolated", "no-input", "no-color"] },
  docker: { flags: "D", long: ["debug"], valued: "l", longValued: ["log-level"] },
  systemctl: { flags: "qlar", long: ["user", "system", "no-pager", "quiet", "no-legend", "full", "all", "failed", "recursive", "no-ask-password", "plain"], valued: "tpPno", longValued: ["type", "property", "lines", "output", "state"] },
  loginctl: { flags: "al", long: ["no-pager", "no-legend", "all", "full", "no-ask-password", "value"], valued: "pPno", longValued: ["property", "lines", "output"] },
};
// The options of a runner's run subcommand, before the command it runs.
const RUNNER_OPTIONS: Record<string, OptionTable> = {
  uv: { flags: "qvsm", long: ["no-sync", "frozen", "locked", "isolated", "no-project", "all-extras", "no-dev", "dev", "quiet", "verbose", "offline", "active", "no-cache", "no-env-file", "all-packages", "exact", "module", "script"], valued: "p", longValued: ["with", "with-editable", "with-requirements", "python", "project", "directory", "group", "only-group", "extra", "env-file", "package"] },
  pnpm: { flags: "r", long: ["recursive", "parallel"] },
};

// The operands: words that are no option, and every word after `--` (round 39, Opus: `rm -rf --
// -/../.git` names a path).
const operands = (args: string[]) => {
  const dashes = args.indexOf("--");
  return [...(dashes < 0 ? args : args.slice(0, dashes)).filter((a) => !a.startsWith("-")), ...(dashes < 0 ? [] : args.slice(dashes + 1))];
};
// Drops a wrapper's leading options; `takesValue` matches the ones followed by a value.
function afterFlags(args: string[], takesValue: RegExp): string[] {
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) i += takesValue.test(args[i]) ? 2 : 1;
  return args.slice(i);
}
const hasFlag = (args: string[], short: string, long?: string) =>
  args.some((a) => (long && a === long) || (/^-[a-zA-Z]+$/.test(a) && a.includes(short)));

// ---- options ----

// Reads leading options against a table: flags, options that take a value (the next word, after
// `=`, or attached to a short letter), and clusters of short flags. Returns the index of the first
// operand, or -1 when an option is not in the table.
interface OptionTable {
  // Short letters that are flags, and those that take a value.
  flags?: string;
  valued?: string;
  // Long options (without the dashes) that are flags, and those that take a value.
  long?: string[];
  longValued?: string[];
}
function leadingOptions(args: string[], table: OptionTable, from = 0): number {
  let i = from;
  while (i < args.length && args[i].startsWith("-") && args[i] !== "-") {
    const a = args[i];
    if (a === "--") return i + 1;
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const name = a.slice(2, eq < 0 ? undefined : eq);
      if (table.longValued?.includes(name)) i += eq < 0 ? 2 : 1;
      else if (eq < 0 && table.long?.includes(name)) i++;
      else return -1;
      continue;
    }
    let k = 1;
    for (; k < a.length; k++) {
      if (table.valued?.includes(a[k])) break;
      if (!table.flags?.includes(a[k])) return -1;
    }
    // A valued letter takes the rest of the word, or the next word.
    i += k < a.length && k === a.length - 1 ? 2 : 1;
  }
  return i;
}

// A long option as git and argp read it: the full name, or an unambiguous prefix of it (any prefix
// here, which errs toward asking), with or without `=value`.
// date sets the clock with -s/--set, or with an operand that is not a +FORMAT (MMDDhhmm...).
// Short letters are read up to one that takes a value (d f r s I).
function dateSets(args: string[]): boolean {
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a === "--") return args.slice(k + 1).some((w) => !w.startsWith("+"));
    if (a.startsWith("--")) {
      const head = a.split("=")[0];
      if (head.length >= 3 && "--set".startsWith(head)) return true;
      if (!a.includes("=") && ["--date", "--file", "--reference"].some((o) => head.length >= 5 && o.startsWith(head))) k++;
      continue;
    }
    if (a.startsWith("-") && a.length > 1) {
      for (let i = 1; i < a.length; i++) {
        if (a[i] === "s") return true;
        if ("dfrI".includes(a[i])) {
          if (i === a.length - 1 && a[i] !== "I") k++;
          break;
        }
      }
      continue;
    }
    if (!a.startsWith("+")) return true;
  }
  return false;
}
const longIs = (arg: string, name: string) => {
  const head = arg.split("=")[0];
  return head.length > 2 && head.startsWith("--") && `--${name}`.startsWith(head);
};
// less/more options read from a list (round 31): flag letters, a number for the numeric options,
// a -p/--pattern value (whose text the start-command check reads), a plain `+` start command and
// the long flags below; a control character in a pattern or start command (round 32, Opus: a
// backspace cancels the search and less reads the rest as commands) is not plain, nor a `$` in
// a pattern given as the next word (round 33, Sol: less ends an option string at `$`). Round 35,
// Neon: a reset (`-+p`) of an option that takes a value, and `!`, `|` or `#` in a pattern in
// any spelling (`-~p '!id'`), are not plain either. True when a word before `--` is anything else.
const LESS_FLAGS = "aABcCdeEfFgGiIJKLmMnNqQrRsSuUVwWX~";
const LESS_LONG = new Set(["HILITE-SEARCH", "HILITE-UNREAD", "IGNORE-CASE", "LINE-NUMBERS", "LONG-PROMPT", "QUIET", "QUIT-AT-EOF", "RAW-CONTROL-CHARS", "SILENT", "UNDERLINE-SPECIAL", "auto-buffers", "chop-long-lines", "clear-screen", "dumb", "follow-name", "force", "help", "hilite-search", "hilite-unread", "ignore-case", "line-numbers", "long-prompt", "mouse", "no-init", "no-keypad", "no-lessopen", "no-vbell", "quiet", "quit-at-eof", "quit-if-one-screen", "quit-on-intr", "raw-control-chars", "silent", "squeeze-blank-lines", "status-column", "tilde", "underline-special", "use-color", "version", "wordwrap"].map((n) => `--${n}`));
function lessUnread(args: string[]): boolean {
  const num = /^\d+(,\d+)*$/;
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a === "--") return false;
    if (a === "-" || !/^[-+]/.test(a)) continue;
    if (a.startsWith("+")) { if (!/^\+(\+)?([GFgq]|\d+[gGjp%]?|[/?][^!|#$\s\x00-\x1f\x7f]*)$/.test(a)) return true; continue; }
    if (LESS_LONG.has(a) || /^-\d+$/.test(a)) continue;
    if (/^--(tabs|shift|jump-target|window|buffers|max-back-scroll|max-forw-scroll)=\d+(,\d+)*$/.test(a)) continue;
    if (/^--(tabs|shift|jump-target|window|buffers|max-back-scroll|max-forw-scroll)$/.test(a)) { if (!num.test(args[k + 1] ?? "")) return true; k++; continue; }
    if (/^--pattern=[^$!|#\s\x00-\x1f\x7f]*$/.test(a)) continue;
    if (a === "--pattern") { if (/[\x00-\x1f\x7f$!|#]/.test(args[k + 1] ?? "")) return true; k++; continue; }
    const m = new RegExp(`^-\\+?[${LESS_FLAGS}]*(?:([xjz#bhy])(\\d+(?:,\\d+)*)?|(p)([^$!|#\\s\\x00-\\x1f\\x7f]*))?$`).exec(a);
    if (!m || a === "-+" || (a.startsWith("-+") && (m[1] || m[3]))) return true;
    if (m[1] && m[2] === undefined) { if (!num.test(args[k + 1] ?? "")) return true; k++; }
    if (m[3] && m[4] === "") { if (/[\x00-\x1f\x7f$!|#]/.test(args[k + 1] ?? "")) return true; k++; }
  }
  return false;
}
// A short letter in a cluster such as `-fd`, read up to the first letter that takes a value.
const shortIn = (arg: string, letter: string, valued = "") => {
  if (!/^-[A-Za-z0-9]/.test(arg) || arg.startsWith("--")) return false;
  for (let k = 1; k < arg.length; k++) {
    if (arg[k] === letter) return true;
    if (valued.includes(arg[k])) return false;
  }
  return false;
};


// ---- wrappers and variables ----

// The options of each wrapper, so that an option's value is never read as the program
// (`env -u X cmd`, `timeout -s KILL 5 cmd`). Options that change more than the environment, the
// priority or the time limit (`env -S`, which splits a string into a command; `env -C`; `time -o`,
// which writes a file) are not listed, and leave the command unmodelled. `operands`: what comes
// between the options and the program (timeout's duration, chrt's priority, taskset's mask).
const WRAPPER_OPTIONS: Record<string, OptionTable & { operand?: RegExp }> = {
  env: { flags: "i0v", valued: "u", long: ["ignore-environment", "null", "debug"], longValued: ["unset"] },
  nice: { valued: "n", longValued: ["adjustment"] },
  ionice: { flags: "t", valued: "cn", long: ["ignore"], longValued: ["class", "classdata"] },
  timeout: { flags: "v", valued: "sk", long: ["preserve-status", "foreground", "verbose"], longValued: ["signal", "kill-after"], operand: /^\d+(\.\d+)?[smhd]?$/ },
  time: { flags: "pvq", valued: "f", long: ["portability", "verbose", "quiet"], longValued: ["format"] },
  command: { flags: "p" },
  builtin: {},
  nohup: {},
  setsid: { flags: "cfw", long: ["ctty", "fork", "wait"] },
  stdbuf: { valued: "ioe", longValued: ["input", "output", "error"] },
  exec: { flags: "cl", valued: "a" },
  chrt: { flags: "abdfiorRv", valued: "TPD", long: ["all-tasks", "batch", "deadline", "fifo", "idle", "other", "rr", "reset-on-fork", "verbose"], longValued: ["sched-runtime", "sched-period", "sched-deadline"], operand: /^\d+$/ },
  taskset: { flags: "ac", long: ["all-tasks", "cpu-list"], operand: /^[\da-fA-Fx,:-]+$/ },
};
// What unwrap returns for a wrapper it cannot read: the command is left to the decider.
const UNMODELLED = "\0unmodelled";

// Variables that change how a program formats, logs or labels its work, not what code runs or
// where files go: a command may set, export or pass them on. Any other variable set in the
// environment of a program goes to the decider: PATH, HOME, XDG_*, GIT_*, LD_*, BASH_ENV,
// TAR_OPTIONS, MAKEFLAGS, NODE_OPTIONS with a loader and the like change what runs.
const PLAIN_VARS = /^(_|CI|NODE_ENV|RUST_BACKTRACE|RUST_LOG|RUST_LOG_STYLE|CARGO_TERM_COLOR|CARGO_TERM_VERBOSE|CARGO_TERM_PROGRESS_WHEN|CARGO_INCREMENTAL|DEBUG|VERBOSE|FORCE_COLOR|NO_COLOR|CLICOLOR|CLICOLOR_FORCE|COLUMNS|LINES|TERM|COLORTERM|LANG|LANGUAGE|LC_[A-Z]+|TZ|PYTHONUNBUFFERED|PYTHONDONTWRITEBYTECODE|PYTHONIOENCODING|PYTHONHASHSEED|PYTHONUTF8|PYTHONFAULTHANDLER|PYTHONWARNINGS|GOOS|GOARCH|CGO_ENABLED|GO111MODULE|PORT|HOST|LOG_LEVEL|IFS|GIT_TERMINAL_PROMPT|GIT_AUTHOR_(NAME|EMAIL|DATE)|GIT_COMMITTER_(NAME|EMAIL|DATE)|TIMEFORMAT|SOURCE_DATE_EPOCH|HUSKY|NPM_CONFIG_LOGLEVEL|NPM_CONFIG_FUND|NPM_CONFIG_AUDIT|NPM_CONFIG_UPDATE_NOTIFIER)$/;
// Variables that name a program: allowed only when they name one that does nothing with its input.
const PROGRAM_VARS = /^(EDITOR|VISUAL|GIT_EDITOR|GIT_SEQUENCE_EDITOR|PAGER|GIT_PAGER|SYSTEMD_PAGER|BAT_PAGER|MANPAGER)$/;
const QUIET_PROGRAMS = new Set(["cat", "true", ":", "less", "more", "tee"]);
// NODE_OPTIONS that tune the runtime, without loading anything.
const NODE_TUNING = /^(--max-old-space-size=\d+|--max-semi-space-size=\d+|--stack-size=\d+|--enable-source-maps|--no-warnings|--no-deprecation|--trace-warnings|--trace-deprecation|--trace-uncaught|--unhandled-rejections=[\w-]+|--experimental-vm-modules|--experimental-strip-types|--no-experimental-strip-types|--dns-result-order=[\w-]+|--max-http-header-size=\d+|--disable-warning=[\w-]+|--use-openssl-ca|--use-bundled-ca)$/;
const COMPILERS = /^(cc|c\+\+|gcc|g\+\+|clang|clang\+\+|tcc)(-\d+(\.\d+)*)?$/;
// Variables bash reads itself: where commands are found, how globs and words expand, what runs
// before each command or at startup.
const BASH_READS = /^(PATH|CDPATH|GLOBIGNORE|EXECIGNORE|GLOBSORT|BASHOPTS|SHELLOPTS|POSIXLY_CORRECT|PS4|PWD|OLDPWD|HOME|ENV|BASH_\w+|FUNCNEST|PROMPT_COMMAND|INPUTRC|HISTFILE|TMPDIR|LD_\w+)$/;

// Why setting the variable `name` (to `value`, when known) is left to the decider, if it is.
// `how`: "env" puts it in a program's environment (a prefix, `env`, `export`); "set" sets a shell
// variable, which reaches a program only if it is already exported, as the upper-case names that
// programs read usually are.
function variableProblem(name: string, value: string | undefined, how: "env" | "set", scope: Scope): string | undefined {
  if (name.includes("[")) return `sets ${name}, whose subscript is evaluated as arithmetic`;
  if (PLAIN_VARS.test(name)) return undefined;
  // A variable set on its own stays in the shell, unless it is already in the environment (then
  // the programs after it see the new value) or bash itself reads it.
  if (how === "set" && !BASH_READS.test(name) && !Object.hasOwn(process.env, name)) return undefined;
  // A value that extends the variable's own (`PATH=src:$PATH`) adds only what it spells out.
  const self = new RegExp(`(^|[:\\s])\\$\\{?${name}\\}?(?=$|[:\\s])`, "g");
  if (value !== undefined && self.test(value)) value = value.replace(self, "$1").replace(/^[:\s]+|[:\s]+$/g, "");
  if (value !== undefined && !/[$`]/.test(value)) {
    if (PROGRAM_VARS.test(name) && QUIET_PROGRAMS.has(value)) return undefined;
    if (name === "NODE_OPTIONS" && value.split(/\s+/).filter(Boolean).every((o) => NODE_TUNING.test(o))) return undefined;
    if ((name === "CC" || name === "CXX") && COMPILERS.test(value)) return undefined;
    if (name === "PYTHONPATH" && value.split(":").every((d) => d !== "" && isLocal(resolveWord(d, scope), scope))) return undefined;
  }
  const loads = LOADS_CODE.exec(`${name}=${value ?? ""}`);
  return loads ? `sets ${name}, which loads other code into the program` : `sets ${name}, which can change what a program runs or where it writes`;
}

// The variables a simple command sets, with how: assignments before it and those `env` passes, the
// operands of export/declare/local/readonly/typeset, and the names that read, printf -v, mapfile,
// getopts, unset, for and select set.
function variablesSet(cmd: Simple, argv: string[]): [string, string | undefined, "env" | "set"][] | string {
  const out: [string, string | undefined, "env" | "set"][] = [];
  const pair = (w: string): [string, string] => {
    const eq = w.indexOf("=");
    return [w.slice(0, eq).replace(/\+$/, ""), w.slice(eq + 1)];
  };
  const dropped = cmd.argv.slice(0, cmd.argv.length - argv.length);
  const assignments = dropped.filter((w) => ASSIGNMENT.test(w));
  // Assignments alone set shell variables; before a program (or through env) they are its environment.
  const alone = argv.length === 0;
  for (const w of assignments) out.push([...pair(w), alone ? "set" : "env"]);
  // A loop header: `for NAME in ...`, `select NAME in ...`.
  const head = cmd.argv.findIndex((w) => !RESERVED.has(w) || w === "for" || w === "select");
  if (cmd.argv[head] === "for" || cmd.argv[head] === "select") {
    const name = cmd.argv[head + 1];
    if (name && name !== "((") out.push([name, undefined, "set"]);
  }
  const [program, ...args] = argv;
  if (!program) return out;
  const name = path.basename(program);
  if (["export", "declare", "typeset", "local", "readonly"].includes(name)) {
    const flags = args.filter((a) => /^[-+]/.test(a)).join("");
    // -i evaluates every later assignment as arithmetic; -n makes a name stand for another variable.
    if (/^-.*[in]/.test(flags) || /-[a-zA-Z]*[in]/.test(flags)) return `${name} -i or -n changes how later assignments are read`;
    const how = name === "export" || /-[a-zA-Z]*x/.test(flags) ? "env" : "set";
    for (const a of args.filter((x) => !/^[-+]/.test(x))) {
      if (ASSIGNMENT.test(a)) out.push([...pair(a), how]);
      else if (how === "env" && /^[A-Za-z_]\w*$/.test(a)) out.push([a, undefined, "env"]);
      else if (a.includes("[")) out.push([a, undefined, "set"]);
    }
  } else if (name === "unset") {
    // `unset -f` removes functions.
    if (!args.some((a) => /^-[a-z]*f/.test(a))) for (const a of args.filter((x) => !x.startsWith("-"))) out.push([a, undefined, "set"]);
  } else if (name === "read") {
    const k = leadingOptions(args, { flags: "ers", valued: "adinNptu" });
    if (k < 0) return "read with options the rules do not model";
    const array = args.slice(0, k).find((a, j) => a === "-a" || (args[j - 1] !== "-a" && /^-[a-z]*a$/.test(a)));
    for (const a of args.slice(k)) out.push([a, undefined, "set"]);
    if (array) out.push([args[args.indexOf(array) + 1] ?? "", undefined, "set"]);
  } else if (name === "printf") {
    const v = args.findIndex((a) => a === "-v");
    if (v >= 0) out.push([args[v + 1] ?? "", undefined, "set"]);
    else if (args.some((a) => /^-v./.test(a))) out.push([args.find((a) => /^-v./.test(a))!.slice(2), undefined, "set"]);
  } else if (name === "mapfile" || name === "readarray") {
    if (args.some((a) => /^-[a-zA-Z]*C/.test(a))) return `${name} -C runs a callback`;
    const k = leadingOptions(args, { flags: "t", valued: "dnOsucC" });
    if (k < 0) return `${name} with options the rules do not model`;
    out.push([args[k] ?? "MAPFILE", undefined, "set"]);
  } else if (name === "getopts") {
    out.push([operands(args)[1] ?? "", undefined, "set"]);
  } else if (name === "wait") {
    // (Project review 3, round 5, Mythos: `-p` among other letters, or with its name on it.)
    if (args.some((a) => /^-[a-zA-Z]*p./.test(a) || /^-[a-zA-Z]+p$/.test(a))) return "wait -p in a spelling the rules do not model";
    const p = args.indexOf("-p");
    if (p >= 0) out.push([args[p + 1] ?? "", undefined, "set"]);
  }
  return out;
}

// `set` options that change what later words mean: allexport (-a) puts every later assignment in
// the environment, keyword (-k) takes assignments anywhere on a line as environment.
function setProblem(args: string[]): string | undefined {
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a === "--" || a === "-") break;
    if (/^[-+]o$/.test(a) && /^(allexport|keyword)$/.test(args[k + 1] ?? "")) return `set -o ${args[k + 1]} changes how later assignments are read`;
    if (/^[-+][a-zA-Z]+$/.test(a) && /[ak]/.test(a.slice(1))) return "set -a or -k changes how later assignments are read";
    if (!/^[-+]/.test(a)) break;
  }
  return undefined;
}

// ---- programs that take code or run programs through their options ----

// POSIX bracket-expression balance in a sed regex part (project review 3, round 14, Neon):
// GNU sed treats the regex delimiter literally inside `[...]`, so a parsed regex part whose
// bracket expression is still open means the reader closed the regex earlier than GNU sed does.
export function sedBracketsClosed(re: string): boolean {
  for (let i = 0; i < re.length; i++) {
    if (re[i] === "\\") {
      i++;
      continue;
    }
    if (re[i] !== "[") continue;
    i++;
    if (i < re.length && re[i] === "^") i++;
    if (i < re.length && re[i] === "]") i++;
    let closed = false;
    for (; i < re.length; i++) {
      if (re[i] === "]") {
        closed = true;
        break;
      }
      if (re[i] === "[" && (re[i + 1] === ":" || re[i + 1] === "." || re[i + 1] === "=")) {
        const close = re.indexOf(`${re[i + 1]}]`, i + 2);
        if (close < 0) return false;
        i = close + 1;
      }
    }
    if (!closed) return false;
  }
  return true;
}

// A sed script that only prints, deletes and substitutes text. Not: `e` (and the `e` flag of `s`),
// which runs a command; `w`, `W` (and the `w` flag), which write a file; `r`, `R`, which read one
// into the output. Anything the reader below does not follow is left to the decider.
function sedScriptSafe(script: string): boolean {
  let i = 0;
  const s = script;
  const skipBlank = () => {
    while (i < s.length && /[ \t]/.test(s[i])) i++;
  };
  // A regex delimited by `d`, from just after the opening delimiter; returns false if unterminated.
  const delimited = (d: string, regex = false): boolean => {
    const start = i;
    for (; i < s.length; i++) {
      if (s[i] === "\\") i++;
      else if (s[i] === d) {
        const body = s.slice(start, i);
        i++;
        return !regex || sedBracketsClosed(body);
      } else if (s[i] === "\n") return false;
    }
    return false;
  };
  const address = (): boolean => {
    if (/\d/.test(s[i] ?? "")) {
      while (/[\d~]/.test(s[i] ?? "")) i++;
    } else if (s[i] === "$") i++;
    else if (s[i] === "/") {
      i++;
      if (!delimited("/", true)) return false;
      while (/[IM]/.test(s[i] ?? "")) i++;
    } else if (s[i] === "\\") {
      const d = s[i + 1];
      if (!d || d === "\n" || d === "\\") return false;
      i += 2;
      if (!delimited(d, true)) return false;
      while (/[IM]/.test(s[i] ?? "")) i++;
    }
    return true;
  };
  while (i < s.length) {
    while (i < s.length && /[\s;]/.test(s[i])) i++;
    if (i >= s.length) break;
    if (s[i] === "#") {
      while (i < s.length && s[i] !== "\n") i++;
      continue;
    }
    if (!address()) return false;
    skipBlank();
    if (s[i] === ",") {
      i++;
      skipBlank();
      if (s[i] === "+" || s[i] === "~") i++;
      if (!address()) return false;
      skipBlank();
    }
    if (s[i] === "!") {
      i++;
      skipBlank();
    }
    const c = s[i++];
    if (c === undefined) return false;
    if (c === "{" || c === "}") continue;
    if ("pPdDnNgGhHxlzF=".includes(c)) {
      // `l` and the quit commands may take a number.
    } else if ("qQL".includes(c)) {
      skipBlank();
      while (/\d/.test(s[i] ?? "")) i++;
    } else if (c === ":" || "btTv".includes(c)) {
      while (i < s.length && !/[;\n]/.test(s[i])) {
        if (c !== ":" && s[i] === "}") break;
        i++;
      }
    } else if ("aic".includes(c)) {
      // Text to the end of the line; a backslash at the end continues it.
      for (; i < s.length && s[i] !== "\n"; i++) if (s[i] === "\\") i++;
    } else if (c === "s" || c === "y") {
      const d = s[i++];
      if (!d || d === "\\" || d === "\n") return false;
      if (!delimited(d, c === "s") || !delimited(d)) return false;
      if (c === "s") {
        while (i < s.length && /[gpiImMe\dw]/.test(s[i])) {
          if (s[i] === "e" || s[i] === "w") return false;
          i++;
        }
      }
    } else return false;
    skipBlank();
    if (i < s.length && !/[;\n}#]/.test(s[i])) return false;
  }
  return true;
}

// GNU sed permutes options before `--` (project review 3, round 9: `sed 's/a/b/' ../outside.txt -i`
// edits in place; abbreviated long options like `--in` / `--in-pl` are also accepted by getopt_long).
export interface SedReading {
  inPlace: boolean;
  sandbox: boolean;
  debug: boolean;
  scripts: string[];
  scriptFiles: string[];
  files: string[];
  suffixes: string[];
  loadsFile: boolean;
  unknownShort?: string;
  unknownLong?: string;
}
export function sedReading(args: string[]): SedReading {
  const scripts: string[] = [];
  const scriptFiles: string[] = [];
  const pos: string[] = [];
  const suffixes: string[] = [];
  let inPlace = false;
  let sandbox = false;
  let debug = false;
  let loadsFile = false;
  let unknownShort: string | undefined;
  let unknownLong: string | undefined;
  let ended = false;
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (ended || a === "-" || !a.startsWith("-")) {
      pos.push(a);
      continue;
    }
    if (a === "--") {
      ended = true;
      continue;
    }
    if (a.startsWith("--")) {
      if (a === "--sandbox") sandbox = true;
      else if (a === "--debug") debug = true;
      else if (a === "--expression") scripts.push(args[++k] ?? "");
      else if (a.startsWith("--expression=")) scripts.push(a.slice(13));
      else if (a === "--in-place") inPlace = true;
      else if (a.startsWith("--in-place=")) {
        inPlace = true;
        if (a.length > 11) suffixes.push(a.slice(11));
      } else if (a === "--file" || a.startsWith("--file=")) {
        loadsFile = true;
        scriptFiles.push(a === "--file" ? (args[++k] ?? "") : a.slice(7));
      } else if (a === "--line-length") k++;
      else if (/^--(quiet|silent|regexp-extended|separate|unbuffered|null-data|posix|follow-symlinks|binary)$/.test(a) || /^--line-length=\d+$/.test(a)) continue;
      else unknownLong ??= a;
      continue;
    }
    for (let j = 1; j < a.length; j++) {
      const ch = a[j];
      if ("nErsuzb".includes(ch)) continue;
      if (ch === "i") {
        inPlace = true;
        if (j + 1 < a.length) suffixes.push(a.slice(j + 1));
        break;
      }
      if (ch === "e" || ch === "l" || ch === "f") {
        const value = j + 1 < a.length ? a.slice(j + 1) : args[++k];
        if (ch === "e") scripts.push(value ?? "");
        else if (ch === "f") {
          loadsFile = true;
          scriptFiles.push(value ?? "");
        }
        break;
      }
      unknownShort ??= `-${ch}`;
      break;
    }
  }
  const hasScriptOpt = scripts.length > 0 || loadsFile;
  const files = hasScriptOpt ? pos : pos.slice(1);
  if (!hasScriptOpt) scripts.push(pos[0] ?? "");
  return { inPlace, sandbox, debug, scripts, scriptFiles, files, suffixes, loadsFile, unknownShort, unknownLong };
}

function sed(args: string[], scope: Scope): Verdict {
  const r = sedReading(args);
  if (r.unknownLong) return { ...ask(`sed ${r.unknownLong.split("=")[0]}: an option the rules do not read`), spelling: true };
  if (r.loadsFile) return classify("sed runs a script from a file");
  if (r.unknownShort) return classify(`sed ${r.unknownShort}: an option the rules do not model`);
  if (!r.sandbox && !r.scripts.every(sedScriptSafe)) return classify("sed script that runs commands or reads or writes other files");
  // After a `--` every word is a file (round 40, Opus).
  return r.inPlace ? writeTargets("sed", ["script", "--", ...r.files], scope) : ALLOW;
}

// An awk program that only reads its input and prints. Not: system(), getline (from a command or
// a file), a pipe (`|` that is not `||`), print or printf redirected to a file, and gawk's `@`
// (indirect calls, @include, @load).
const awkSafe = (program: string) => !/\bsystem\b|\bgetline\b|@|\|&|\bprintf?\b[^;{}\n]*[>|]|[>|]\s*"/.test(program.replace(/\|\|/g, " "));

function awk(args: string[]): Verdict {
  const programs: string[] = [];
  let k = 0;
  for (; k < args.length && args[k].startsWith("-") && args[k] !== "-"; k++) {
    const a = args[k];
    if (a === "--") {
      k++;
      break;
    }
    if (a === "-F" || a === "-v") k++;
    else if (/^-[Fv]./.test(a) || /^--(field-separator|assign)=/.test(a)) continue;
    else if (a === "-e" || a === "--source") programs.push(args[++k] ?? "");
    else if (/^--source=/.test(a)) programs.push(a.slice(9));
    else if (/^-e./.test(a)) programs.push(a.slice(2));
    // -f, -i and -l load a program, a library or an extension; -o, -d and -p write files.
    else return classify(`awk ${a}: an option that loads code or writes files`);
  }
  if (!programs.length) programs.push(args[k] ?? "");
  return programs.every(awkSafe) ? ALLOW : classify("awk that runs commands or reads or writes other files");
}

// make reads its makefile and runs the recipes in it; what can change that from the command line:
// --eval, a makefile from standard input or a descriptor, and variables set to text that is not a
// plain word (`make CC='id;'`) or that make itself reads (SHELL, MAKEFLAGS).
function make(args: string[], scope: Scope): Verdict {
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (longIs(a, "eval") || shortIn(a, "E", "fCIjlWo")) return classify("make --eval runs text as a makefile");
    // (Project review 5, round 1, cross-check, Opus: in a cluster, the first letter that takes a
    // value takes the rest of the word or the next one, `make -kC /etc all`, `make -kf -`.)
    const at = /^-[^-]/.test(a) ? [...a.slice(1)].findIndex((l) => "fCIjlWo".includes(l)) + 1 : 0;
    const short = at > 0 ? [a[at], a.slice(at + 1) || args[k + 1]] : [];
    // (Round 2, Mythos: make takes a long name by any prefix, `--dir=/etc`, `--direc /etc`.)
    const long = (...names: string[]) => (names.some((n) => longIs(a, n)) ? (a.includes("=") ? a.slice(a.indexOf("=") + 1) : args[k + 1]) : undefined);
    const file = long("file", "makefile") ?? (short[0] === "f" ? short[1] : undefined);
    if (file !== undefined && (file === "-" || (/^\/dev\/|^\/proc\//.test(file) && file !== "/dev/null") || /[$`]/.test(file))) return classify("make reads its makefile from a stream");
    const dir = long("directory") ?? (short[0] === "C" ? short[1] : undefined);
    if (dir !== undefined && !isLocal(resolveWord(dir, scope), scope)) return classify("make in a directory outside the working directory");
    const m = /^([A-Za-z_.][\w.]*)\+?[:?!]?=(.*)$/s.exec(a);
    if (m && (/^(SHELL|\.SHELLFLAGS|MAKEFLAGS|MFLAGS|MAKE|MAKEFILES|MAKEFILE_LIST|\.RECIPEPREFIX)$/.test(m[1]) || !/^[\w.+,:=%@\/-]*$/.test(m[2]))) {
      return classify(`make ${m[1]}=: a value the recipes may run`);
    }
  }
  return ALLOW;
}

// tar options that run a program: a checkpoint action, a compressor, --to-command, the volume
// scripts, a remote shell; and an archive named host:file, which tar opens through rsh.
function tarProblem(args: string[]): string | undefined {
  const t = tarReading(args);
  const running = ["checkpoint-action", "use-compress-program", "to-command", "info-script", "new-volume-script", "rsh-command", "rmt-command"];
  const run = running.find((name) => t.has(name));
  if (run) return `tar --${run} runs a program`;
  // Short clusters, and the old style where the first word is a cluster without its dash, read by
  // position: a dash cluster's letters end at one that takes a value (round 42, the reader's).
  if (t.letter("I") || t.letter("F")) return "tar -I or -F runs a program";
  if (t.archives.some((f) => /^[^/]*:/.test(f)) && !t.has("force-local")) return "tar on a remote archive runs a remote shell";
  return undefined;
}

// Modules that are built in, or that `python3 -m unittest` has imported before it looks a name up
// (CPython 3.13); a project package of the same name does not take their place.
const UNITTEST_LOADED = new Set(
  `abc argparse array ast atexit binascii builtins bz2 cmath codecs collections contextlib copy copyreg dataclasses difflib dis encodings enum
   errno faulthandler fcntl fnmatch functools gc genericpath gettext grp heapq importlib inspect io itertools keyword linecache locale lzma
   marshal math opcode operator os posix posixpath pprint pwd pyexpat re reprlib runpy select shutil signal site sitecustomize stat sys syslog
   textwrap time token tokenize traceback types unicodedata unittest warnings weakref zipimport zlib`.split(/\s+/),
);

// The names `python3 -m unittest` is given (it imports and calls each): files or modules of the
// project, read from where the command runs, or `discover` with its options.
// What a tool that deletes files as a side effect (rsync --delete or --remove-source-files, tar
// --remove-files) may delete: outside the project and in a .git directory, as rm -r would; the
// project's own files are left to the decider as before (the maintainer's d-fixes D5 decisions).
function deletion(target: string, scope: Scope): Verdict {
  const v = rm(["-r", "--", target], scope);
  if (v.action === "ask" && /deletes the whole project/.test(v.reason)) {
    const p = resolveWord(target, scope);
    return p && /(^|\/)\.git(\/|$)/.test(p) ? v : ALLOW;
  }
  return v;
}

// `python3 -m venv DIR...` and `uv venv [DIR]`: each directory is written; with `--clear` it is
// emptied first, as `rm -r` would.
function venvTargets(args: string[], valued: string[], scope: Scope): Verdict {
  const dashes = args.indexOf("--");
  const dirs = [...(dashes < 0 ? args : args.slice(0, dashes)).filter((a, k) => !a.startsWith("-") && !valued.includes(args[k - 1] ?? "")), ...(dashes < 0 ? [] : args.slice(dashes + 1))];
  const clear = (dashes < 0 ? args : args.slice(0, dashes)).some((a) => (longIs(a, "clear") && a.length > 3) || a === "-c");
  let verdict = ALLOW;
  for (const d of dirs) {
    const p = resolveWord(d, scope);
    if (p && /(^|\/)\.git(\/|$)/.test(p)) verdict = worst(verdict, ask(`a virtual environment in a .git directory: ${d}`));
    verdict = worst(verdict, clear ? rm(["-r", "--", d], scope) : writeTargets("mkdir", ["--", d], scope));
  }
  return verdict;
}

function unittestNamesOwn(args: string[], scope: Scope): boolean {
  if (args[0] === "discover") return true;
  // Every word after `--` is a name (round 36, Mythos).
  const dash = args.indexOf("--");
  const head = dash < 0 ? args : args.slice(0, dash);
  const names = [...head.filter((a, k) => !a.startsWith("-") && !/^(-k|--durations)$/.test(head[k - 1] ?? "")), ...(dash < 0 ? [] : args.slice(dash + 1))];
  if (!names.length) return true;
  if (!scope.cwd) return false;
  const cwd = scope.cwd;
  return names.every((name) => {
    let n = name;
    if (/[$`]/.test(n)) return false;
    // A path to a test file: unittest turns it into the dotted name it imports (`code/interact.py`
    // is `code.interact`, which a directory without __init__.py leaves to the standard module), so
    // it is held to the same walk (round 36, Opus and Mythos).
    if (n.includes("/") || n.endsWith(".py")) {
      const p = resolveWord(n, scope);
      if (!p || !isLocal(p, scope) || inTmp(p) || !/\.py$/.test(p) || !within(p, cwd, true)) return false;
      n = path.relative(cwd, p).slice(0, -3).split(path.sep).join(".");
    }
    // A dotted name: packages (directories with __init__.py) down to a module file, then at most a
    // class and a method that the module's own text defines. (Round 35, all four: unittest walks
    // any attribute after the module, `test_a.unittest.case.sys.breakpointhook`, and calls what it
    // reaches; a directory without __init__.py does not shadow a standard module.)
    const parts = n.split(".");
    if (!parts.every((p) => /^[A-Za-z_]\w*$/.test(p))) return false;
    // A built-in module, or one python -m unittest has loaded by then, is never the project's
    // (round 37, Mythos: `builtins.breakpoint` with a `builtins/` package).
    if (UNITTEST_LOADED.has(parts[0]) || parts[0].startsWith("_")) return false;
    let dir = cwd;
    for (let i = 0; i < parts.length; i++) {
      const file = path.join(dir, `${parts[i]}.py`);
      if (fs.existsSync(path.join(dir, parts[i], "__init__.py")) && i < parts.length - 1 && !fs.existsSync(file)) {
        dir = path.join(dir, parts[i]);
        continue;
      }
      if (!fs.existsSync(file)) return fs.existsSync(path.join(dir, parts[i], "__init__.py")) && i === parts.length - 1 && within(dir, cwd);
      const rest = parts.slice(i + 1);
      if (rest.length > 2) return false;
      if (!rest.length) return isLocal(file, scope) && !inTmp(file);
      // A regular file of a modest size only: a FIFO named like a module would hold the decision.
      let text = "";
      try {
        const st = fs.statSync(file);
        if (!st.isFile() || st.size > 4_000_000) return false;
        text = fs.readFileSync(file, "utf8");
      } catch {
        return false;
      }
      if (rest[0] && !new RegExp(`^class ${rest[0]}\\b`, "m").test(text)) return false;
      if (rest[1] && !new RegExp(`^[ \\t]+(async[ \\t]+)?def ${rest[1]}\\b`, "m").test(text)) return false;
      return isLocal(file, scope) && !inTmp(file);
    }
    return false;
  });
}

// ---- nested shells ----

// Options of bash and sh that can come before -c without changing how the code is read.
const SHELL_FLAGS = "euxvfhlETCPBHnp";
const SHELL_SET_O = /^(errexit|nounset|pipefail|xtrace|verbose|noglob|noclobber|errtrace|functrace|noexec|hashall)$/;

// `bash -c CODE`: CODE is parsed as a command line, for bash, sh and dash only (zsh and ksh read
// it differently), when no option before it changes how it is read, and when the outer shell
// does not expand anything in it. `bash SCRIPT`: the script runs.
function shell(name: string, args: string[], dyn: (k: number) => boolean, cmd: Simple, scope: Scope, depth: number): Verdict {
  let k = 0;
  let code = false;
  for (; k < args.length && /^[-+]/.test(args[k]) && args[k] !== "-" && args[k] !== "--"; k++) {
    const a = args[k];
    if (/^--(norc|noprofile|login|posix|noediting)$/.test(a)) continue;
    if (/^[-+]o$/.test(a)) {
      if (!SHELL_SET_O.test(args[++k] ?? "")) return classify(`${name} ${a} ${args[k] ?? ""}: an option that changes how the code is read`.trim());
      continue;
    }
    for (const ch of a.slice(1)) {
      if (ch === "c") code = true;
      else if (ch === "o") {
        if (!SHELL_SET_O.test(args[++k] ?? "")) return classify(`${name} -o ${args[k] ?? ""}: an option that changes how the code is read`.trim());
      } else if (!SHELL_FLAGS.includes(ch)) return classify(`${name} -${ch}: an option the rules do not model`);
    }
  }
  if (args[k] === "--" || args[k] === "-") k++;
  // -n reads the code without running it.
  if (args.slice(0, k).some((a) => /^-[a-zA-Z]*n/.test(a))) return ALLOW;
  if (!code) {
    const [script, ...rest] = args.slice(k);
    return (script && !cmd.heredoc && runFile(script, rest, scope)) || classify(`runs a script with ${name}`);
  }
  if (name === "zsh" || name === "ksh") return classify(`${name} -c: code that ${name} reads differently from bash`);
  if (dyn(k)) return classify(`${name} -c of code the outer shell expands first`);
  const text = args[k] ?? "";
  // dash reads these as bash does not: `&>` is a background job, `$'` a dollar sign.
  if ((name === "sh" || name === "dash") && /\$['"]|&>|<<<|\|&|\[\[|\(\(|[<>]\(/.test(text)) return classify(`${name} -c with syntax that sh reads differently from bash`);
  if (depth > 3) return classify(`${name} -c nested too deeply`);
  // (Round 120, Sol: code run by another shell keeps ssh's ask, `{ bash -c 'ssh ...'; } | sh`.)
  return evaluateParsed(parse(text), { ...scope, inCode: true }, depth + 1);
}

// rsync's command line read by position, as its option parser reads it (round 41, all four):
// options anywhere until `--`, a value after each option that takes one (attached, after `=`, or
// the next word, and in a short cluster the rest of the word after a letter that takes one).
// (Round 42, Mythos and Opus: rsync takes no abbreviated long option, `--dry` is an error, so a
// name is matched whole; `--munge-links` is a flag; the list is rsync 3.5's `--help` with the
// aliases it keeps, `--log-format`, `--cc`, `--zc`, `--zl`, `--zt`, `--time-limit`.)
const RSYNC_LONG_VALUED = new Set(`out-format log-format log-file log-file-format rsh exclude include filter files-from exclude-from include-from
  password-file partial-dir temp-dir backup-dir suffix compare-dest copy-dest link-dest chmod chown usermap groupmap timeout contimeout
  bwlimit max-size min-size block-size port sockopts outbuf remote-option iconv checksum-choice cc compress-choice zc compress-level zl
  compress-threads zt skip-compress info debug modify-window max-delete max-alloc stop-after time-limit stop-at write-batch read-batch
  only-write-batch protocol address rsync-path config dparam checksum-seed early-input copy-as confine-root stderr`.split(/\s+/));
// (Round 55, Astra: rsync opens `--include-from`/`--exclude-from` files and the files of `merge`
// and `.` filter rules as it reads each option, before a later `--help` or any `--version`
// prints; `dir-merge`, `:` and `--files-from` open nothing then: tried, rsync 3.5.0.)
// (Round 56, Opus: a short `.` rule takes its modifiers without a comma, `.-`, `.e`, and `merge,`
// takes `/` among them; any modifiers are matched, which only over-asks on ones rsync refuses.)
const RSYNC_EAGER_RULE = /^(?:merge(?:,[^ _]*)?|\.[^ _]*)[ _](.+)$/;
export function rsyncReading(args: string[]) {
  const longs: [string, string | undefined][] = [];
  const letters: string[] = [];
  const shorts: [string, string | undefined][] = [];
  const operands: string[] = [];
  // The files opened while the options are read, in order, with each help word's place.
  const order: { opens?: string; help?: true }[] = [];
  const eager = (name: string, value: string | undefined) => {
    if (value === undefined) return;
    if (name === "include-from" || name === "exclude-from") order.push({ opens: value });
    const rule = name === "filter" ? RSYNC_EAGER_RULE.exec(value) : null;
    if (rule) order.push({ opens: rule[1] });
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      operands.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const head = eq < 0 ? a : a.slice(0, eq);
      const value = eq >= 0 ? a.slice(eq + 1) : RSYNC_LONG_VALUED.has(head.slice(2)) ? args[++i] : undefined;
      longs.push([head, value]);
      eager(head.slice(2), value);
      if (head === "--help" || ((head === "--info" || head === "--debug") && (value ?? "").split(",").some((t) => /^help\d*$/i.test(t)))) order.push({ help: true });
    } else if (a.startsWith("-") && a.length > 1) {
      for (let k = 1; k < a.length; k++) {
        letters.push(a[k]);
        if ("eTfBM@".includes(a[k])) {
          // (Round 43, Opus and Mythos: popt drops a `=` before an attached value, `-T=dir`.)
          const value = k < a.length - 1 ? a.slice(k + 1).replace(/^=/, "") : args[++i];
          shorts.push([a[k], value]);
          if (a[k] === "f") eager("filter", value);
          break;
        }
      }
    } else operands.push(a);
  }
  // What only takes away (a dry run, a listing) is matched whole; what adds a danger by any prefix.
  const has = (name: string) => longs.some(([h]) => h === `--${name}`);
  const prefixed = (name: string) => longs.some(([h]) => h.length >= 4 && `--${name}`.startsWith(h));
  const dryRun = letters.includes("n") || has("dry-run");
  const listOnly = has("list-only");
  // (Round 42, Mythos: `--read-batch` replays a recorded update into its one operand.)
  const batch = prefixed("read-batch");
  // (Round 43, Mythos: `--server` writes what standard input sends into its operand, which is no
  // source; Sol: a dry run of a batch writes nothing.)
  const server = prefixed("server") || prefixed("sender");
  // (Round 46, Sol: `--version`, `-V` and `--help` print and copy nothing.)
  // (Round 47, Sol: `--version` still opens its `--log-file`; `--help` opens nothing.)
  // (Round 48, Astra: `--info=help` and `--debug=help` print their lists and exit too. Round 49:
  // a `help` among the words of the list, in any case, `--info=name,HELP`, `--debug=help0`; and
  // rsync reads its options in order, so a `--log-file` before the help word is opened and the
  // help written into it (Opus): help writes nothing only where it comes first.)
  const isHelp = ([h, v]: [string, string | undefined]) => h === "--help" || ((h === "--info" || h === "--debug") && (v ?? "").split(",").some((t) => /^help\d*$/i.test(t)));
  const firstHelp = longs.findIndex(isHelp);
  const firstLog = longs.findIndex(([h, v]) => h === "--log-file" && v !== "");
  const help = firstHelp >= 0 && (firstLog < 0 || firstHelp < firstLog);
  const prints = has("version") || firstHelp >= 0 || letters.includes("V");
  // The files opened before a help or version query exits: those before the first help word, or
  // all of them for a version query.
  const helpAt = order.findIndex((e) => e.help);
  const opensBeforeExit = (helpAt >= 0 ? order.slice(0, helpAt) : order).flatMap((e) => (e.opens !== undefined ? [e.opens] : []));
  // (Project review 3, round 8, Neon: one operand that bash may expand into several words,
  // `rsync sub/*`, `rsync ../*`, has an unknown operand count and may copy.)
  return { longs, letters, shorts, operands, dryRun, listOnly, batch, server, prints, help, opensBeforeExit, daemon: prefixed("daemon"), copiesNothing: prints || (!server && (dryRun || listOnly || (!batch && operands.length < 2 && !operands.some((o) => MAY_EXPAND.test(o))))), values: (name: string) => {
      // (Round 48, Sol: the last `--log-file` is the one rsync opens, and an empty one none.)
      // A help word stops the reading where it stands: a log named after it is never opened.
      const all = (firstHelp >= 0 ? longs.slice(0, firstHelp) : longs).filter(([h]) => h === `--${name}`).map(([, v]) => v ?? "");
      return name === "log-file" ? all.slice(-1).filter((v) => v !== "") : all;
    } };
}

// tar's command line read by position (round 41): the old style (a first word of letters without
// a dash, whose letters that take a value take the next words in turn), short clusters, long
// options with their values, and `--` ending the options only where an option stands.
// (Round 42, all four: GNU tar takes a long option by a prefix only where the prefix names one
// option, and a whole name wins, `--list` over `--listed-incremental`; `--backup`, `--occurrence`,
// `--checkpoint` and the like take a value only after `=`. The names are tar 1.35's `--help`,
// with the hidden `--program-name` (a value) and `--HANG` (round 43, Mythos).)
const TAR_LONG_VALUED = `add-file after-date blocking-factor checkpoint-action directory exclude exclude-from exclude-ignore exclude-ignore-recursive
  exclude-tag exclude-tag-all exclude-tag-under file files-from format group group-map hole-detection index-file info-script label level
  listed-incremental mode mtime new-volume-script newer newer-mtime no-quote-chars owner owner-map pax-option quote-chars quoting-style
  record-size rmt-command rsh-command sort sparse-version starting-file strip-components suffix tape-length to-command transform
  use-compress-program volno-file warning xattrs-exclude xattrs-include xform program-name`.split(/\s+/);
const TAR_LONG_FLAGS = `absolute-names acls anchored append atime-preserve auto-compress backup block-number bzip2 catenate check-device check-links
  checkpoint clamp-mtime compare compress concatenate confirmation create delay-directory-restore delete dereference diff exclude-backups
  exclude-caches exclude-caches-all exclude-caches-under exclude-vcs exclude-vcs-ignores extract force-local full-time get gunzip gzip
  hard-dereference help ignore-case ignore-command-error ignore-failed-read ignore-zeros incremental interactive keep-directory-symlink
  keep-newer-files keep-old-files list lzip lzma lzop multi-volume no-acls no-anchored no-auto-compress no-check-device
  no-delay-directory-restore no-ignore-case no-ignore-command-error no-null no-overwrite-dir no-recursion no-same-owner no-same-permissions
  no-seek no-selinux no-unquote no-verbatim-files-from no-wildcards no-wildcards-match-slash no-xattrs null numeric-owner occurrence
  old-archive one-file-system one-top-level overwrite overwrite-dir portability posix preserve-order preserve-permissions read-full-records
  recursion recursive-unlink remove-files restrict same-order same-owner same-permissions seek selinux show-defaults show-omitted-dirs
  show-snapshot-field-ranges show-stored-names show-transformed-names skip-old-files sparse test-label to-stdout totals touch uncompress
  ungzip unlink-first unquote update usage utc verbatim-files-from verbose verify version wildcards wildcards-match-slash xattrs xz zstd HANG`.split(/\s+/);
const TAR_LONGS = [...TAR_LONG_VALUED, ...TAR_LONG_FLAGS];
// The option a long word names, as getopt_long reads it: a whole name, else the one name it is a
// prefix of. Undefined where it names none or several (tar stops with an error).
export const tarLong = (head: string) => {
  const name = head.slice(2);
  if (TAR_LONGS.includes(name)) return name;
  const all = TAR_LONGS.filter((n) => n.startsWith(name));
  return name && all.length === 1 ? all[0] : undefined;
};
const TAR_SHORT_VALUED = "bCfFgHIKLNTVX";
export function tarReading(args: string[]) {
  const clusters: string[] = [];
  const longs: [string, string | undefined][] = [];
  const archives: string[] = [];
  const dirs: string[] = [];
  const members: string[] = [];
  const shortValues: (string | undefined)[] = [];
  const takeShort = (letter: string, value: string | undefined) => {
    if (letter !== "f") shortValues.push(value);
    if (letter === "f" && value !== undefined) archives.push(value);
    if (letter === "C" && value !== undefined) dirs.push(value);
  };
  let i = 0;
  // (Round 43, Mythos: tar takes any first word without a dash as the old style, and a `-` in it
  // ends the options as `--` would: `tar cIf- ./x.sh b.tar f`.)
  let ended = false;
  if (args[0] && !args[0].startsWith("-")) {
    const dash = args[0].indexOf("-");
    const letters = dash < 0 ? args[0] : args[0].slice(0, dash);
    clusters.push(letters);
    i = 1;
    for (const letter of letters) if (TAR_SHORT_VALUED.includes(letter)) takeShort(letter, args[i++]);
    ended = dash >= 0;
  }
  if (ended) members.push(...args.slice(i));
  else for (; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      members.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const head = eq < 0 ? a : a.slice(0, eq);
      const full = tarLong(head);
      const value = eq >= 0 ? a.slice(eq + 1) : full && TAR_LONG_VALUED.includes(full) ? args[++i] : undefined;
      // The whole name where it names one; the word as written where it names none or several.
      longs.push([full ? `--${full}` : head, value]);
      if (full === "file" && value !== undefined) archives.push(value);
      if (full === "directory" && value !== undefined) dirs.push(value);
    } else if (a.startsWith("-") && a.length > 1) {
      // The letters only: in `-tfFILM` the rest of the word after `f` is the archive's name.
      let k = 1;
      while (k < a.length && !TAR_SHORT_VALUED.includes(a[k])) k++;
      clusters.push(a.slice(1, k + 1));
      if (k < a.length) takeShort(a[k], k < a.length - 1 ? a.slice(k + 1) : args[++i]);
    } else members.push(a);
  }
  const has = (name: string) => longs.some(([h]) => h === `--${name}`);
  const values = (name: string) => longs.filter(([h]) => h === `--${name}`).map(([, v]) => v ?? "");
  const letter = (l: string) => clusters.some((c) => c.includes(l));
  // The words an option other than `-f`/`--file` took as its value (round 44, Sol and Astra).
  const optionValues = [...longs.filter(([h]) => h !== "--file").map(([, v]) => v), ...shortValues].filter((v): v is string => v !== undefined);
  return { clusters, longs, archives, dirs, members, has, values, letter, optionValues };
}

// Whether ps prints environments (round 42, all four), read as procps-ng 4 reads its words: a
// word with one dash is a cluster of UNIX letters, one without a dash of BSD letters, and in both a
// letter that takes a value takes the rest of the word or the next word; a long option takes the
// next word where it takes a value. BSD `e` prints them, so does the field `environ` in a format
// (`-o`, `-O`, `o`, `O`, `--format`; a sort key prints nothing), the fields split at commas and
// blanks, and what follows a `=` in one value its heading.
// (Round 43, Mythos: where the UNIX reading fails, a letter that is no UNIX option, `-ex`, or a
// letter that takes a value with none left, `-e -t`, procps reads the dash words again as BSD
// ones, and a UNIX `e` then prints environments. Opus: `-N` is a flag; `--format:` takes a value.)
// (Round 52, Opus: procps-ng 4's `-D`/`--date-format` takes a value too.)
const PS_UNIX_VALUED = "CDGgoOpqstuU";
const PS_UNIX_FLAGS = "AacdefFHjLlMmNPTVwyZ";
const PS_BSD_VALUED = "oOkpqtU";
const PS_LONG_VALUED = /^--(format|sort|cols|columns|width|rows|lines|pid|ppid|tty|user|User|group|Group|sid|quick-pid|date-format)$/;
// The user and group names this machine knows (round 45: an attached name the UNIX reading takes).
let knownNames: Set<string> | undefined;
const namesHere = () => {
  if (!knownNames) {
    knownNames = new Set();
    for (const file of ["/etc/passwd", "/etc/group"]) {
      try {
        for (const line of fs.readFileSync(file, "utf8").split("\n")) if (line && !line.startsWith("#")) knownNames.add(line.split(":")[0]);
      } catch {}
    }
  }
  return knownNames;
};
// Whether the UNIX reading takes a value attached to its letter (round 45, Sol and Astra): a list
// of numbers (`-p1`, `-p+1`, `-u0`, `-p'1 2'`) for a letter that takes ids, a command name for
// `-C`, and, where ps runs here, names this machine knows for `-u`/`-U`/`-g`/`-G`.
// (Round 46, Sol and Astra: a list mixing ids and names, `-u0,root`; a terminal `-t-`, `-t'?'`
// or one this machine has.)
function psValueTaken(letter: string, value: string, here: boolean): boolean {
  if ("oOCD".includes(letter)) return true;
  const items = value.split(/[,\s]+/);
  if (!items.length || items.some((n) => n === "")) return false;
  if ("pqs".includes(letter)) return items.every((n) => /^\+?\d+$/.test(n));
  if ("uUgG".includes(letter)) return items.every((n) => /^\+?\d+$/.test(n) || (here && namesHere().has(n)));
  // (Round 47, Astra: an absolute path to a terminal, `-t/dev/tty`.)
  if (letter === "t") return items.every((n) => n === "-" || n === "?" || (here && /^[\w/]+$/.test(n) && (n.startsWith("/dev/") ? fs.existsSync(n) : ["", "tty", "pts/"].some((p) => fs.existsSync(`/dev/${p}${n}`)))));
  return false;
}
// The format fields procps-ng 4.0.4 knows made of letters only (`ps L`), and `environ`.
const PS_LETTER_FIELDS = new Set(`environ ${`args atime blocked bsdstart bsdtime c caught cgname cgroup cgroupns class cls cmd comm command context cp cpuid
  cputime cputimes cuc cuu drs dsiz egid egroup eip esp etime etimes euid euser exe f fgid fgroup flag flags fname fsgid
  fsgroup fsuid fsuser fuid fuser gid group ignored intpri ipcns label lastcpu lim longtname lsession lstart luid lwp
  lxc machine majflt minflt mntns netns ni nice nlwp numa oom oomadj opri ouid pagein pcpu pending pgid pgrp pid pidns
  pmem policy ppid pri priority psr pss rbytes rchars rgid rgroup rops rss rssize rsz rtprio ruid ruser s sched seat
  sess session sgid sgroup sid sig sigcatch sigignore sigmask size slice spid stackp start stat state stime suid supgid
  supgrp suser svgid svgroup svuid svuser sz tgid thcount tid time timens times tname tpgid trs trss tsig tsiz tt tty
  ucmd ucomm uid uname unit user userns uss util utsns uunit vsize vsz wbytes wcbytes wchan wchars wname wops zone`}`.split(/\s+/));
export function psEnvironments(args: string[], here = true): boolean {
  const formats: string[] = [];
  let unixE = false;
  let again = false;
  // The UNIX letters read as flags, not values (round 48, Sol and Astra: in `-C -H` the `-H` is a
  // command's name).
  let unixFlags = "";
  let forest = false;
  let context = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith("--")) {
      const cut = a.search(/[=:]/);
      const head = cut < 0 ? a : a.slice(0, cut);
      const value = cut >= 0 ? a.slice(cut + 1) : PS_LONG_VALUED.test(head) ? args[++i] : undefined;
      if (head === "--format" && value !== undefined) formats.push(value);
      if (head === "--forest") forest = true;
      if (head === "--context") context = true;
      continue;
    }
    const unix = a.startsWith("-");
    const valued = unix ? PS_UNIX_VALUED : PS_BSD_VALUED;
    // Read again as BSD, a dash word's letters up to an `o` (which takes the rest) are flags.
    if (unix && a.slice(1).split(/[oO]/)[0].includes("e")) unixE = true;
    for (let k = unix ? 1 : 0; k < a.length; k++) {
      if (!unix && a[k] === "e") return true;
      // (Round 53, Opus: procps takes the rest of the word as `-D`'s date format and still reads
      // its letters as options, `ps -Doenviron`: they are read on.)
      if (unix && a[k] === "D" && k < a.length - 1) continue;
      if (valued.includes(a[k])) {
        const value = k < a.length - 1 ? a.slice(k + 1) : args[++i];
        // (Round 48, Opus: a UNIX `-O` given BSD sort keys, `-O p`, `-O +pt`, is refused by the
        // format reader and read again as BSD: procps-ng 4.0.4.)
        // (Round 49, Astra: only BSD's sort-key letters; a format macro, `THREAD`, `DefSysV`, is
        // read as one.)
        if (unix && a[k] === "O" && value !== undefined && /^([+-]?[gjkmnoprtuvyCGJKMNPRSTU])+$/.test(value) && (/[+-]/.test(value) || !PS_LETTER_FIELDS.has(value))) again = true;
        // A value the UNIX reading may refuse (`-uaxe` names the user `axe`) sends it to BSD; a
        // value it takes does not (round 44 and 45, Sol and Astra). A separate word that starts
        // with `-` is refused, and the BSD reading takes it (round 45, Opus: `ps -e -u -x`).
        // (`-C` takes any word as a command's name, `-C -x` too, round 46, Astra.)
        // (Round 47, Sol and Astra: `-t -` names no terminal, as `-t-` does.)
        if (unix && (value === undefined || (k < a.length - 1 ? !psValueTaken(a[k], value, here) : value.startsWith("-") && !"oOCD".includes(a[k]) && !(a[k] === "t" && value === "-")))) again = true;
        if ("oO".includes(a[k]) && value !== undefined) formats.push(value);
        break;
      }
      if (unix && !PS_UNIX_FLAGS.includes(a[k])) again = true;
      if (unix) unixFlags += a[k];
    }
  }
  // (Round 47, Opus: procps reads the words again as BSD ones when the UNIX reading fails after
  // parsing too: a thread display beside a forest, `-eTH`, `-eT --forest`; `-L` beside `-m`;
  // `-T` beside `-m` or `-L`.)
  const threads = ["T", "L", "m"].filter((l) => unixFlags.includes(l));
  if ((threads.length && (forest || unixFlags.includes("H"))) || threads.length > 1) again = true;
  // (Council project review 10, Sol: an explicit format beside a standard format or a format
  // modifier, `-efo args`, `-ef -o pid`, `-l --format pid`, is "conflicting format options" in
  // process_sf_options, and procps-ng 4.0.4 reads the words again as BSD ones. The UNIX letters
  // that set one are F, M, P, Z, c, f, j, l, y and z; `--context` sets one too.)
  if (formats.length && (/[FMPZcfjlyz]/.test(unixFlags) || context)) again = true;
  if (unixE && again) return true;
  // (Round 44, Opus: read again as BSD, `-u` in `ps -xu -e` takes no value, so `-e` is BSD `e`.)
  if (again) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (!a.startsWith("-") || a.startsWith("--")) continue;
      for (let k = 1; k < a.length; k++) {
        if (a[k] === "e") return true;
        if (PS_BSD_VALUED.includes(a[k])) {
          if (k === a.length - 1) i++;
          break;
        }
      }
    }
  }
  return formats.some((f) => {
    for (const field of f.split(/[\s,]+/)) {
      if (field.split(/[=:]/)[0].replace(/^[+-]/, "") === "environ") return true;
      if (field.includes("=")) return false;
    }
    return false;
  });
}

// gzip, xz, zstd and bzip2 read by position (round 42, Mythos and Sol): a letter that takes a value
// ends its cluster (`-Sc` names the suffix `c`), with the rest of the word or the next word, and
// zstd's `-T4`-like letters with the rest of the word only. A listing, a test or output to
// standard output writes nothing in place; `-o` names the file written.
// (Round 43, Opus, Mythos, Sol, Astra: gzip and xz take a long option by any prefix that names one
// (getopt_long: `--su` is `--suffix`, `--tes` is `--test`), bzip2 and zstd only whole; zstd's `-o`
// takes the next word wherever it stands in a cluster (`-of FILE`), or what follows `=`; zstd
// `--rm` removes its input after an `-o` too; the table is looked up by its own keys.)
type CompressorTable = { family: string; valued: string; attached: string; longs: string[]; longValued: string[]; prefixes: boolean; stdout?: true; decompress?: true };
const XZ_LONGS = `compress decompress uncompress test list keep force stdout to-stdout single-stream no-sparse no-sync suffix files files0 format check
  ignore-check extreme fast best threads block-size block-list flush-timeout memlimit-compress memlimit-decompress memlimit-mt-decompress memlimit
  no-adjust filters filters1 filters2 filters3 filters4 filters5 filters6 filters7 filters8 filters9 filters-help lzma1 lzma2 x86 arm arm64
  armthumb powerpc ia64 sparc riscv delta quiet verbose no-warn robot info-memory help long-help version`.split(/\s+/);
const COMPRESSORS: Record<string, CompressorTable> = {
  gzip: { family: "gzip", valued: "Sb", attached: "", prefixes: true, longValued: ["suffix", "bits"], longs: "ascii to-stdout stdout decompress uncompress force help keep list license no-name name quiet silent synchronous recursive suffix test verbose version fast best lzw bits rsyncable".split(" ") },
  xz: { family: "xz", valued: "SFCTM", attached: "", prefixes: true, longValued: ["suffix", "format", "check", "threads", "block-size", "block-list", "flush-timeout", "memlimit-compress", "memlimit-decompress", "memlimit-mt-decompress", "memlimit", "filters", ...[1, 2, 3, 4, 5, 6, 7, 8, 9].map((n) => `filters${n}`)], longs: XZ_LONGS },
  zstd: { family: "zstd", valued: "", attached: "TBMbei", prefixes: false, longValued: ["trace", "filelist", "output-dir-flat", "output-dir-mirror", "patch-from"], longs: [] },
  bzip2: { family: "bzip2", valued: "", attached: "", prefixes: false, longValued: [], longs: [] },
};
for (const [alias, base, extra] of [["gunzip", "gzip", "d"], ["zcat", "gzip", "dc"], ["unxz", "xz", "d"], ["xzcat", "xz", "dc"], ["lzma", "xz", ""], ["unlzma", "xz", "d"], ["lzcat", "xz", "dc"], ["unzstd", "zstd", "d"], ["zstdcat", "zstd", "dc"], ["zstdmt", "zstd", ""], ["bunzip2", "bzip2", "d"], ["bzcat", "bzip2", "dc"]] as const) {
  COMPRESSORS[alias] = { ...COMPRESSORS[base], ...(extra.includes("d") ? { decompress: true } : {}), ...(extra.includes("c") ? { stdout: true } : {}) };
}
export function compressorReading(name: string, args: string[]) {
  const table = Object.hasOwn(COMPRESSORS, name) ? COMPRESSORS[name] : undefined;
  if (!table) return undefined;
  // The option a long word names: whole, or (getopt_long) the one name it is a prefix of.
  const resolve = (head: string) => {
    const word = head.slice(2);
    if (!table.prefixes || table.longs.includes(word)) return word;
    const all = table.longs.filter((n) => n.startsWith(word));
    return word && all.length === 1 ? all[0] : head;
  };
  const letters: string[] = [];
  const longs: string[] = [];
  const operands: string[] = [];
  const outputs: string[] = [];
  const suffixes: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      operands.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const name = resolve(eq < 0 ? a : a.slice(0, eq));
      longs.push(name);
      const value = eq >= 0 ? a.slice(eq + 1) : table.longValued.includes(name) ? args[++i] : undefined;
      if (name === "suffix" && value !== undefined) suffixes.push(value);
    } else if (a.startsWith("-") && a.length > 1) {
      for (let k = 1; k < a.length; k++) {
        letters.push(a[k]);
        // (zstd's `-o` and `-D` each take the next word, the cluster going on: `-Do DICT OUT`.)
        if (table.family === "zstd" && (a[k] === "o" || a[k] === "D")) {
          if (a[k + 1] === "=") {
            if (a[k] === "o") outputs.push(a.slice(k + 2));
            break;
          }
          if (i + 1 < args.length) (a[k] === "o" ? outputs : []).push(args[++i]);
          continue;
        }
        // (Round 53, Astra: zstd reads the number after `-T` and goes on, `-T1V` is `-T1 -V`.)
        if (table.attached.includes(a[k])) {
          if (table.family !== "zstd") break;
          while (k + 1 < a.length && /[0-9]/.test(a[k + 1])) k++;
          if (k + 1 < a.length && /[KM]/.test(a[k + 1])) k++;
          if (k + 1 < a.length && a[k + 1] === "i") k++;
          if (k + 1 < a.length && a[k + 1] === "B") k++;
          continue;
        }
        if (table.valued.includes(a[k])) {
          const value = k === a.length - 1 ? args[++i] : a.slice(k + 1);
          if (a[k] === "S" && value !== undefined) suffixes.push(value);
          break;
        }
      }
    } else operands.push(a);
  }
  const long = (...names: string[]) => longs.some((h) => names.includes(h));
  const stdout = !!table.stdout || letters.includes("c") || long("stdout", "to-stdout");
  const test = letters.includes("t") || long("test");
  // (Round 46, Sol: a version, help or licence query prints and writes nothing.)
  // (Round 47, Astra and Sol: xz's `--info-memory` and `--filters-help` print too.)
  const prints = letters.some((l) => "VhH".includes(l) || (l === "L" && table.family !== "xz")) || long("version", "help", "long-help", "license", "info-memory", "filters-help");
  const listOnly = letters.includes("l") || long("list");
  const list = listOnly || prints;
  // A decompression by any prefix getopt would take: the side that adds a write.
  const decompress = !!table.decompress || letters.includes("d") || longs.some((h) => h.length > 0 && ("decompress".startsWith(h.replace(/^--/, "")) || "uncompress".startsWith(h.replace(/^--/, ""))));
  const removes = long("rm");
  // (Round 44, Sol: a listing or a test writes no `-o` file either.)
  // (Project review 7, round 54, Neon: the last mode wins, `xz -t -d f.xz` and `zstd -l -d`
  // decompress: a test or a listing reads only where no decompression is asked for as well.)
  const reads = prints || ((test || listOnly) && !decompress);
  // (Round 45, Opus: what a decompression names its output: the input less its suffix, `-S`'s
  // first; gzip's `-N` takes the name the archive holds, and `-r` the files a directory holds.
  // Round 46, Opus: zstd also takes gzip, xz, lzma and lz4 files and strips their suffixes.)
  // (Round 47, Opus: gzip compares a suffix ignoring case, `.git.GZ`; zstd's `.t*` suffixes end
  // in `.tar`.)
  const DEFAULT_SUFFIXES: Record<string, string[]> = { gzip: [".gz", "-gz", ".z", "-z", "_z", ".tgz", ".taz"], xz: [".xz", ".lzma", ".lz", ".txz", ".tlz"], zstd: [".zst", ".tzst", ".zstd", ".gz", ".tgz", ".xz", ".txz", ".lzma", ".lz4", ".tlz4"], bzip2: [".bz2", ".bz", ".tbz2", ".tbz"] };
  const fold = table.family === "gzip";
  const unnamed = letters.includes("N") && table.family === "gzip" ? "-N" : letters.includes("r") || long("recursive") ? "-r" : long("name") && table.family === "gzip" ? "--name" : undefined;
  const outputName = (input: string) => {
    for (const s of [...suffixes, ...(DEFAULT_SUFFIXES[table.family] ?? [])]) {
      const ends = fold ? input.toLowerCase().endsWith(s.toLowerCase()) : input.endsWith(s);
      if (s && input.length > s.length && ends) return input.slice(0, -s.length) + (/^\.t[a-z0-9]+$/i.test(s) && !suffixes.includes(s) ? ".tar" : "");
    }
    return undefined;
  };
  // (Council project review 10, round 33, Sol: what a compression names its output, the input and
  // a suffix: `-S`'s, or each the family may add by its format (zstd `--format=gzip` writes
  // `.gz`). Read wide: every one, whichever option is last.)
  const COMPRESSED_SUFFIXES: Record<string, string[]> = { gzip: [".gz"], xz: [".xz", ".lzma", ".lz"], zstd: [".zst", ".gz", ".xz", ".lzma", ".lz4"], bzip2: [".bz2"] };
  const compressedNames = (input: string) => [...new Set([...suffixes, ...(COMPRESSED_SUFFIXES[table.family] ?? [])])].filter(Boolean).map((s) => input + s);
  return { operands, outputs: reads ? [] : outputs, decompress, reads, prints, inPlace: !(stdout || reads) && (!outputs.length || removes), family: table.family, unnamed, outputName, compressedNames };
}

// A copy that copies nothing (round 45, Sol and Opus): an rsync dry run, listing or single
// operand, and a `--help`/`--version` (by a prefix getopt takes) among the option words before
// `--` of cp, mv, ln or install.
// (Round 46, Opus and Astra: read by position, an option's value is no `--help`, `cp -S --help`,
// and no `--` either, `cp -S -- --version`.)
const COPY_VALUED: Record<string, { short: string; long: string[] }> = {
  cp: { short: "St", long: ["suffix", "target-directory", "no-preserve", "sparse"] },
  mv: { short: "St", long: ["suffix", "target-directory"] },
  ln: { short: "St", long: ["suffix", "target-directory"] },
  install: { short: "Stgmo", long: ["suffix", "target-directory", "group", "mode", "owner", "strip-program"] },
};
export function copiesNothing(name: string, args: string[]): boolean {
  if (name === "rsync") return rsyncReading(args).copiesNothing;
  const table = Object.hasOwn(COPY_VALUED, name) ? COPY_VALUED[name] : undefined;
  if (!table) return false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") return false;
    if (a.startsWith("--")) {
      const word = a.slice(2).split("=")[0];
      if (word && "help".startsWith(word)) return true;
      if (word.length >= 4 && "version".startsWith(word)) return true;
      if (!a.includes("=") && word && table.long.some((n) => n.startsWith(word))) i++;
    } else if (a.startsWith("-") && a.length > 1) {
      for (let k = 1; k < a.length; k++) {
        if (table.short.includes(a[k])) {
          if (k === a.length - 1) i++;
          break;
        }
      }
    }
  }
  return false;
}

// Whether sort runs a compressor (round 48, Opus, Sol, Astra): its words read by position, as
// getopt_long reads them, with the options that take a value (GNU sort 9.7); `--` ends the
// options only where an option could stand (`sort --random-source -- --compress-program=sh`).
const SORT_LONGS = `ignore-leading-blanks dictionary-order ignore-case general-numeric-sort ignore-nonprinting month-sort human-numeric-sort
  numeric-sort random-sort random-source reverse sort version-sort batch-size check compress-program debug files0-from key merge output stable
  buffer-size field-separator temporary-directory parallel unique zero-terminated help version`.split(/\s+/);
const SORT_LONG_VALUED = ["random-source", "sort", "batch-size", "compress-program", "files0-from", "key", "output", "buffer-size", "field-separator", "temporary-directory", "parallel"];
// (Round 49, Opus, Sol, Astra: the same reading gives the files `-o`/`--output` name, for the
// guard's write record: `sort --random-source -- -o .git/config f` writes `.git/config`.)
// (Round 50, Opus: `-y` takes a value too, an attached one, GNU sort's `-bcCdfghik:mMno:rRsS:t:T:uVy::z`; Sol,
// Astra: `--help`/`--version` as options print and write nothing.)
// (Round 51, Sol: the files it reads, operands and `--files0-from`/`--random-source` values; a long
// option sort does not know or cannot tell apart, `--ver`, stops it before it does anything.)
// (Round 56, Sol: with `_POSIX2_VERSION` 200112 or later, sort takes no `+POS` key: the word is a
// file.)
// (Round 59, Opus: only for 200112 <= v < 200809; GNU sort takes `+POS` keys again from 200809.)
export const posix2Strict = (v: number) => v >= 200112 && v < 200809;
export function sortReading(args: string[], posix2 = posix2Strict(Number(process.env._POSIX2_VERSION ?? 0))): { compressor: boolean; outputs: string[]; prints: boolean; reads: string[]; lists: string[] } {
  let compressor = false;
  let prints = false;
  const outputs: string[] = [];
  const reads: string[] = [];
  const lists: string[] = [];
  let source: string | undefined;
  let random = false;
  let traditional = false;
  const keys: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      reads.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const word = (eq < 0 ? a : a.slice(0, eq)).slice(2);
      const all = SORT_LONGS.filter((n) => n.startsWith(word));
      const name = SORT_LONGS.includes(word) ? word : all.length === 1 ? all[0] : undefined;
      const value = name && SORT_LONG_VALUED.includes(name) ? (eq >= 0 ? a.slice(eq + 1) : args[++i]) : undefined;
      if (!name) prints = true;
      if (name === "compress-program") compressor = true;
      if (name === "output" && value !== undefined) outputs.push(value);
      // (Round 52, Sol and Astra: only the last `--files0-from` is read, and `--random-source` only
      // in a random sort.)
      if (name === "files0-from" && value !== undefined) lists.splice(0, lists.length, value);
      if (name === "random-source" && value !== undefined) source = value;
      if (name === "random-sort" || (name === "sort" && value !== undefined && "random".startsWith(value) && value !== "")) random = true;
      if (name === "key" && value !== undefined) keys.push(value);
      if (name === "help" || name === "version") prints = true;
    // (Round 57, Astra: under _POSIX2_VERSION 200112 or later, GNU sort still takes `+POS` for a key
    // where a `-POS` follows it. Round 58, Opus: and once it has, every later `+POS` is a key too.
    // POSIXLY_CORRECT is not read: the sandbox gives commands none, Astra and Sol.)
    } else if (/^\+\d+(\.\d+)?[bdfgiMhnRrV]*$/.test(a) && (!posix2 || traditional || /^-\d/.test(args[i + 1] ?? ""))) {
      traditional = true;
      // (Round 54, Sol and Astra: the old key syntax, `+POS1 [-POS2]`, with its modifiers at
      // either end, `sort -R +0n -1`.)
      let key = a.slice(1);
      // (Round 55, Sol: only with modifiers sort takes; `+0xR` is a file.)
      if (/^-\d+(\.\d+)?[bdfgiMhnRrV]*$/.test(args[i + 1] ?? "")) key += `,${args[++i].slice(1)}`;
      keys.push(key);
    } else if (a.startsWith("-") && a.length > 1) {
      for (let k = 1; k < a.length; k++) {
        // (`-y` takes only a value in its own word, `-yk`; alone it takes nothing: `sort -y --
        // -output` sorts the file `-output`, tried.)
        if (a[k] === "y") break;
        if (a[k] === "R") random = true;
        if ("koStT".includes(a[k])) {
          const value = k === a.length - 1 ? args[++i] : a.slice(k + 1);
          if (a[k] === "o" && value !== undefined) outputs.push(value);
          if (a[k] === "k" && value !== undefined) keys.push(value);
          break;
        }
      }
    } else reads.push(a);
  }
  // (Round 53, Opus, Sol, Astra: a key with `R` among its modifiers sorts at random; a key with
  // any modifier of its own takes none of the global ordering options, so a global `-R` is a
  // random sort only where some key has none, or there are no keys.)
  const modifiers = (key: string) => key.replace(/[0-9.,]/g, "");
  const randomized = keys.some((key) => modifiers(key).includes("R")) || (random && (keys.length === 0 || keys.some((key) => modifiers(key) === "")));
  reads.push(...lists, ...(randomized && source !== undefined ? [source] : []));
  return prints ? { compressor: false, outputs: [], prints, reads: [], lists: [] } : { compressor, outputs, prints, reads, lists };
}
export const sortRunsCompressor = (args: string[]) => sortReading(args).compressor;

// Whether a call only prints its help or version and exits (round 50, Sol and Astra), read by the
// tool's own reader so an option's value is no such word: sort, tar, ps, cp/mv/ln/install, the
// compressors, and rsync with its help before any log (a version query still writes its log, and
// is read by rsync's own checks).
export function printsOnly(name: string, args: string[]): boolean {
  if (name === "sort") return sortReading(args).prints;
  if (name === "tar" || name === "gtar") {
    const t = tarReading(args);
    // (Round 51, Astra and Sol: `--show-defaults` and `--show-snapshot-field-ranges` print too.)
    return ["help", "usage", "version", "show-defaults", "show-snapshot-field-ranges"].some((n) => t.has(n)) || t.clusters.some((c) => c.includes("?"));
  }
  if (name === "ps") {
    // (Round 51, Sol and Astra: read as psEnvironments reads the words: `-N` is a flag, `-opcpu`
    // holds its value; `--help:all` as `--help=all`.)
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (/^--(help|version|info)([=:]|$)/.test(a)) return true;
      if (a.startsWith("--")) {
        if (PS_LONG_VALUED.test(a)) i++;
        continue;
      }
      const unix = a.startsWith("-");
      if (a === "-V" || a === "V") return true;
      const valued = unix ? PS_UNIX_VALUED : PS_BSD_VALUED;
      for (let k = unix ? 1 : 0; k < a.length; k++) {
        if (unix && a[k] === "D" && k < a.length - 1) continue;
        if (valued.includes(a[k])) {
          if (k === a.length - 1) i++;
          break;
        }
      }
    }
    return false;
  }
  const z = compressorReading(name, args);
  if (z) return z.prints;
  if (["cp", "mv", "ln", "install"].includes(name)) return copiesNothing(name, args);
  // (Round 59, Astra and Sol: find's `-help`, `-version` and `-D help`; Opus: with no output file
  // opened before it.)
  if (name === "find") {
    const f = findActions(args);
    return f.prints && f.at.length === 0;
  }
  // (Round 53, Sol: a version query reads nothing; it writes its log, which rsync's own checks read.)
  if (name === "rsync") {
    const r = rsyncReading(args);
    // (Round 54 and 55: a query that opens a filter file first does read it.)
    return r.prints && !r.opensBeforeExit.length && (r.help || !r.values("log-file").length);
  }
  // (The compressors' queries are read by compressorReading, as writing nothing.)
  return false;
}

// A directory there now; false for anything else, a link loop included (round 40, Sol: ELOOP).
const isDirectory = (p: string) => {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
};

// ---- the spellings the readers are trusted with ----

// The option readers above (find, tar, rsync, sort, ps and the compressors) were written to read
// every spelling GNU takes, and every round of review found one more they read differently. They
// are now trusted only with the plain spellings listed here: whole option names, short flags in a
// cluster, the common valued options in their usual form. Any other word (an abbreviated long
// option, a rare option, an old-style key, a query word mixed with other options) asks, so a
// reader's slip on a rare spelling can no longer allow a call. Asking on a call these lists leave
// out is by design, not a defect. Each list grows only with a test of what the tool does.
const FIND_VALUED = new Set(
  `-name -iname -path -ipath -wholename -iwholename -regex -iregex -regextype -type -xtype -user -group -perm -size -mtime -mmin -atime -amin
   -ctime -cmin -newer -samefile -inum -links -maxdepth -mindepth -printf`.split(/\s+/),
);
const FIND_BARE = new Set(`-print -print0 -ls -delete -prune -quit -empty -true -false -depth -xdev -mount -daystart -readable -writable -executable
   -nouser -nogroup -not -a -and -o -or ( ) !`.split(/\s+/));
function findPlain(args: string[]): boolean {
  let k = args[0] === "--" ? 1 : 0;
  // Start points: plain names, never `-`, `)` or `,`, which find reads in ways of their own.
  while (k < args.length && !/^-./.test(args[k]) && args[k] !== "(" && args[k] !== "!") {
    if (["-", ")", ","].includes(args[k])) return false;
    k++;
  }
  for (; k < args.length; k++) {
    const w = args[k];
    if (w === "-exec" || w === "-execdir") {
      // The command runs to `;`, or to `+` straight after `{}`; find judges it as a command.
      const end = args.findIndex((a, i) => i > k && (a === ";" || (a === "+" && args[i - 1] === "{}")));
      if (end < 0 || end === k + 1) return false;
      k = end;
    } else if (FIND_VALUED.has(w) || /^-newer[aBcm][aBcmt]$/.test(w)) {
      if (++k >= args.length) return false;
    } else if (!FIND_BARE.has(w)) return false;
  }
  return true;
}
// One word of short options, `-czf` or tar's old `czf`: flags from `flags`, then at most one valued
// letter, last, or (a letter of `attached`) with its value as the rest of the word, `-k2,2n`.
// Returns whether the next word is that letter's value, or undefined if not plain.
function cluster(word: string, flags: string, valued: string, from: number, attached = ""): boolean | undefined {
  if (word.length <= from) return undefined;
  for (let k = from; k < word.length; k++) {
    if (valued.includes(word[k])) return k === word.length - 1 ? true : attached.includes(word[k]) ? false : undefined;
    if (!flags.includes(word[k])) return undefined;
  }
  return false;
}
// The long options a tool takes in plain form: `flags` whole, `valued` as `--name=value` or
// `--name value`.
type Plain = { short: string; shortValued: string; attached?: string; flags: string[]; valued: string[]; oldStyle?: boolean; operand?: (w: string) => boolean };
function optionsPlain(args: string[], t: Plain): boolean {
  for (let k = 0; k < args.length; k++) {
    const w = args[k];
    if (w === "--") return args.slice(k + 1).every((a) => !t.operand || t.operand(a));
    if (w.startsWith("--")) {
      const eq = w.indexOf("=");
      const head = w.slice(2, eq < 0 ? undefined : eq);
      if (eq < 0 && t.flags.includes(head)) continue;
      if (!t.valued.includes(head)) return false;
      if (eq < 0 && ++k >= args.length) return false;
      continue;
    }
    if (w.startsWith("-") && w !== "-") {
      const next = cluster(w, t.short, t.shortValued, 1, t.attached);
      if (next === undefined) return false;
      if (next && ++k >= args.length) return false;
      continue;
    }
    // tar reads a first word without a dash as its options.
    if (k === 0 && t.oldStyle) {
      const next = cluster(w, t.short, t.shortValued, 0);
      if (next === undefined) return false;
      if (next && ++k >= args.length) return false;
      continue;
    }
    if (t.operand && !t.operand(w)) return false;
  }
  return true;
}
const TAR_PLAIN: Plain = {
  short: "ctxvzjJapkO",
  shortValued: "fC",
  flags: "create extract list verbose gzip bzip2 xz to-stdout keep-old-files no-same-owner no-same-permissions exclude-vcs wildcards no-wildcards".split(" "),
  valued: ["file", "directory", "exclude", "strip-components"],
  oldStyle: true,
};
const RSYNC_PLAIN: Plain = {
  short: "avrlptgoDzhcuinqPHxEm",
  shortValued: "",
  flags: "archive verbose recursive links perms times group owner devices specials compress human-readable checksum update itemize-changes dry-run quiet progress partial stats hard-links one-file-system delete".split(" "),
  valued: ["exclude", "include", "info"],
};
// sort: no old `+POS` key, in any place (which GNU sort reads by _POSIX2_VERSION).
const SORT_PLAIN: Plain = {
  short: "bdfgiMhnRrVcCmsuz",
  shortValued: "ktoS",
  attached: "ktS",
  flags: "reverse numeric-sort unique ignore-case human-numeric-sort version-sort general-numeric-sort stable check merge zero-terminated ignore-leading-blanks dictionary-order month-sort random-sort".split(" "),
  valued: ["key", "field-separator", "output", "buffer-size", "parallel"],
  operand: (w) => !w.startsWith("+"),
};
const COMPRESSOR_PLAIN: Plain = {
  short: "dckvfqtl123456789",
  shortValued: "",
  flags: "decompress uncompress stdout to-stdout keep force verbose quiet test list fast best".split(" "),
  valued: [],
};
// ps: the BSD and UNIX letters that select processes and choose a standard format, and `-o` with
// fields that are not the environment. Every word without a dash is BSD options.
const PS_FIELDS = new Set(
  `pid ppid pgid sid uid user ruser euser group comm args cmd command %cpu %mem pcpu pmem etime etimes time cputime stat state rss vsz sz tty
   tname tt start lstart stime start_time nlwp ni nice pri psr wchan lwp tid f c class cls rtprio`.split(/\s+/),
);
// A format list: each comma-separated piece a field from the list, with a header after `=` that
// holds no comma (so the list is the same whether ps reads a header to the end of the word or to
// the next comma).
const psFormat = (v: string) => v.split(",").every((piece) => /^([a-z%_]+)(=[^,]*)?$/.test(piece) && PS_FIELDS.has(piece.split("=")[0]));
// A sort list: fields from the list, each with an optional `+` or `-`.
const psSort = (v: string) => v.split(",").every((piece) => PS_FIELDS.has(piece.replace(/^[+-]/, "")));
function psPlain(args: string[]): boolean {
  for (let k = 0; k < args.length; k++) {
    const w = args[k];
    if (w === "--forest" || w === "--no-headers") continue;
    if (w.startsWith("--sort=")) {
      if (!psSort(w.slice(7))) return false;
      continue;
    }
    if (w === "--sort") {
      if (!psSort(args[++k] ?? "")) return false;
      continue;
    }
    const bsd = !w.startsWith("-");
    const next = bsd ? cluster(w, "auxwfjlrh", "o", 0) : cluster(w, "eAafFlwHj", "puCo", 1);
    if (next === undefined) return false;
    if (!next) continue;
    const v = args[++k];
    if (v === undefined) return false;
    const letter = w.at(-1);
    if (letter === "p" && !/^\d+(,\d+)*$/.test(v)) return false;
    if ((letter === "u" || letter === "C") && !/^[\w.-]+(,[\w.-]+)*$/.test(v)) return false;
    if (letter === "o" && !psFormat(v)) return false;
  }
  return true;
}
// Undefined when the call is spelled plainly; otherwise why it asks.
// cloc counts lines, but some options write files (`--out`, `--report-file`, `--strip-comments`,
// `--sql`, `--write-lang-def`) or run a program (`--vcs=<command>`): only its listing options are
// read (project review 3, round 2, Mythos: `cloc --out=package.json .` was allowed unrecorded).
const CLOC_PLAIN: Plain = {
  short: "",
  shortValued: "",
  flags: "by-file by-file-by-lang json yaml csv md xml quiet hide-rate fullpath follow-links skip-uniqueness no-autogen".split(" "),
  valued: "exclude-dir exclude-ext exclude-lang include-lang include-ext match-f not-match-f match-d not-match-d timeout processes".split(" "),
};
// zip: only short flag clusters of `r q j X D 0-9` and `ARCHIVE FILE...` operands; every other
// option (`-m`, `-lf`, `-O`/`--out`, `-T`, `-x`/`-i`, `-@`, `-b`, `-u`/`-f`/`-d`/`-U`, `-y`, `-e`,
// any long option, `-` alone) asks (project review 3, round 13, Opus, Neon).
function zipPlain(args: string[]): boolean {
  let ops = 0;
  for (const w of args) {
    if (w.startsWith("-")) {
      if (!/^-[rqjXD0-9]+$/.test(w)) return false;
    } else ops++;
  }
  return ops >= 2;
}
// yq: expression then file operands (after an optional `eval`/`e`/`eval-all`/`ea` subcommand),
// with only the common formatting/in-place options; `-f`/`--from-file`, `-s`/`--split-exp*` and
// every other option ask (project review 3, round 13, Neon).
const YQ_SUBS = new Set(["eval", "e", "eval-all", "ea"]);
const YQ_PLAIN: Plain = {
  short: "iPernNMC",
  shortValued: "opI",
  attached: "opI",
  flags: ["inplace", "prettyPrint", "exit-status", "unwrapScalar", "null-input", "no-doc"],
  valued: ["output-format", "input-format", "indent"],
};
export interface YqReading {
  plain: boolean;
  inPlace: boolean;
  nullInput: boolean;
  operands: string[];
  files: string[];
  op0Index?: number;
}
export function yqReading(args: string[]): YqReading {
  let plain = true;
  let inPlace = false;
  let nullInput = false;
  let seenSub = false;
  const ops: string[] = [];
  let op0Index: number | undefined;
  for (let k = 0; k < args.length; k++) {
    const w = args[k];
    if (w === "--") {
      for (let j = k + 1; j < args.length; j++) {
        if (ops.length === 0) op0Index = j;
        ops.push(args[j]);
      }
      break;
    }
    if (w.startsWith("--")) {
      const eq = w.indexOf("=");
      const head = w.slice(2, eq < 0 ? undefined : eq);
      if (eq < 0 && YQ_PLAIN.flags.includes(head)) {
        if (head === "inplace") inPlace = true;
        if (head === "null-input") nullInput = true;
        continue;
      }
      if (!YQ_PLAIN.valued.includes(head)) {
        plain = false;
        continue;
      }
      if (eq < 0 && ++k >= args.length) plain = false;
      continue;
    }
    if (w.startsWith("-") && w !== "-") {
      const next = cluster(w, YQ_PLAIN.short, YQ_PLAIN.shortValued, 1, YQ_PLAIN.attached);
      if (next === undefined) {
        plain = false;
        continue;
      }
      for (let j = 1; j < w.length; j++) {
        if (YQ_PLAIN.shortValued.includes(w[j])) break;
        if (w[j] === "i") inPlace = true;
        if (w[j] === "n") nullInput = true;
      }
      if (next && ++k >= args.length) plain = false;
      continue;
    }
    if (!seenSub && ops.length === 0 && YQ_SUBS.has(w)) {
      seenSub = true;
      continue;
    }
    if (ops.length === 0) op0Index = k;
    ops.push(w);
  }
  // yq's `load`, `load_str`, `load_props`, `load_base64`, `load_xml` read files from the expression
  // (project review 3, round 14, Opus, Neon), and `eval(...)` evaluates a built expression (round 15, Neon).
  if ((nullInput ? ops : ops.slice(0, 1)).some((o) => /\b(?:load(?:_\w+)?|eval)\s*\(/.test(o))) plain = false;
  // yq takes a first operand ending in `.yq` for a file of the expression, as `--from-file` names
  // one (cmd/utils.go, processArgs), and the check does not read that file (council project
  // review 10, Opus: `yq q.yq d.yaml` with `load_str(".env")` in q.yq).
  if (ops.length && /\.yq$/.test(ops[0])) plain = false;
  const files = inPlace ? (ops.length === 1 ? ops : ops.slice(1)) : ops.slice(1);
  return { plain, inPlace, nullInput, operands: ops, files, ...(op0Index !== undefined ? { op0Index } : {}) };
}
export function unreadSpelling(name: string, args: string[]): string | undefined {
  if (args.length === 1 && /^--(help|version)$/.test(args[0])) return undefined;
  const plain =
    name === "find" ? findPlain(args)
    : name === "tar" || name === "gtar" ? optionsPlain(args, TAR_PLAIN)
    : name === "rsync" ? optionsPlain(args, RSYNC_PLAIN)
    : name === "sort" ? optionsPlain(args, SORT_PLAIN)
    : name === "ps" ? psPlain(args)
    : Object.hasOwn(COMPRESSORS, name) ? optionsPlain(args, COMPRESSOR_PLAIN)
    : name === "cloc" ? optionsPlain(args, CLOC_PLAIN)
    : name === "zip" ? zipPlain(args)
    : name === "yq" ? yqReading(args).plain
    : true;
  return plain ? undefined : `${name} with an option or spelling the rules do not read`;
}

// ---- rules for one simple command ----

// Options of cp, mv, ln and install (GNU coreutils), so valued options (`-S`, `-t`, `-m`, `-o`,
// `-g`, `--sparse`, ...) consume their values and unknown options make the destination unknown
// (project review 3, round 9).
interface CopySpec {
  flags: string;
  values: string;
  long: Record<string, "flag" | "value" | "optional">;
}
const copyLongs = (kind: "flag" | "value" | "optional", names: string) => names.split(" ").map((n) => [n, kind] as const);
const COPY_SPEC: Record<string, CopySpec> = {
  cp: {
    flags: "abdfiHlLnPpRrsTuvxZ",
    values: "St",
    long: Object.fromEntries([
      ...copyLongs("flag", "archive attributes-only copy-contents debug force interactive link dereference no-clobber no-dereference parents recursive remove-destination strip-trailing-slashes symbolic-link no-target-directory verbose keep-directory-symlink one-file-system help version"),
      ...copyLongs("value", "no-preserve sparse suffix target-directory"),
      ...copyLongs("optional", "backup preserve reflink update context"),
    ]),
  },
  mv: {
    flags: "bfinTuvZ",
    values: "St",
    long: Object.fromEntries([
      ...copyLongs("flag", "debug exchange force interactive no-clobber no-copy strip-trailing-slashes no-target-directory verbose context help version"),
      ...copyLongs("value", "suffix target-directory"),
      ...copyLongs("optional", "backup update"),
    ]),
  },
  ln: {
    flags: "bdFfiLnPrsTv",
    values: "St",
    long: Object.fromEntries([
      ...copyLongs("flag", "directory force interactive logical no-dereference physical relative symbolic no-target-directory verbose help version"),
      ...copyLongs("value", "suffix target-directory"),
      ...copyLongs("optional", "backup"),
    ]),
  },
  install: {
    flags: "bcCdDpsTvZ",
    values: "gmoSt",
    long: Object.fromEntries([
      ...copyLongs("flag", "compare directory debug preserve-timestamps strip no-target-directory verbose preserve-context help version"),
      ...copyLongs("value", "group mode owner strip-program suffix target-directory"),
      ...copyLongs("optional", "backup context"),
    ]),
  },
};
export interface CopyReading {
  targets: string[];
  target?: string;
  operands: string[];
  recursive: boolean;
  hard: boolean;
  symbolic: boolean;
  keepsLinks: boolean;
  installDir: boolean;
  exchange: boolean;
  // cp's `--parents` and a copy that follows links (`-L`, `--dereference`), read as the tool
  // reads its options: a `--` that is an option's value (`-S --`) ends nothing (council project
  // review 10, Sol, round 9).
  parents: boolean;
  dereferences: boolean;
  // A backup of what a destination held (`-b`, `--backup[=CONTROL]`, `-S`/`--suffix`, which
  // coreutils also takes as asking for backups): it is renamed first, a link among it as a link
  // (council project review 10, round 29, Opus).
  backups: boolean;
  unknown?: string;
}
export function copyReading(cmd: string, args: string[]): CopyReading {
  const spec = COPY_SPEC[cmd];
  const targets: string[] = [];
  const ops: string[] = [];
  let recursive = false;
  let link = false;
  let symbolic = false;
  let noDeref = false;
  let deref = false;
  let preserveLinks = false;
  let installDir = false;
  let exchange = false;
  let parents = false;
  let backups = false;
  let unknown: string | undefined;
  let ended = false;
  const names = Object.keys(spec.long);
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (ended || w === "-" || !w.startsWith("-")) {
      ops.push(w);
      continue;
    }
    if (w === "--") {
      ended = true;
      continue;
    }
    if (w.startsWith("--")) {
      const eq = w.indexOf("=");
      const given = (eq < 0 ? w : w.slice(0, eq)).slice(2);
      const attached = eq < 0 ? undefined : w.slice(eq + 1);
      const exact = names.filter((n) => n === given);
      const prefixed = names.filter((n) => n.startsWith(given));
      const full = exact.length === 1 ? exact[0] : prefixed.length === 1 ? prefixed[0] : undefined;
      if (!full) {
        unknown ??= w;
        continue;
      }
      const kind = spec.long[full];
      if (kind === "value") {
        const val = attached ?? args[++i] ?? "";
        if (full === "target-directory") targets.push(val);
        else if (full === "suffix") backups = true;
      } else if (kind === "flag") {
        if (attached !== undefined) unknown ??= w;
        if (full === "recursive") recursive = true;
        else if (full === "archive") {
          recursive = true;
          noDeref = true;
          deref = false;
        } else if (full === "no-dereference") {
          noDeref = true;
          deref = false;
        } else if (full === "dereference" || (cmd === "ln" && full === "logical")) {
          deref = true;
          noDeref = false;
        } else if (cmd === "ln" && full === "physical") {
          // (ln's long spellings of `-L` and `-P`, council project review 10, round 31.)
          deref = false;
          noDeref = true;
        } else if (full === "link") link = true;
        else if (full === "symbolic" || full === "symbolic-link") symbolic = true;
        else if (full === "directory") installDir = true;
        else if (full === "exchange") exchange = true;
        else if (full === "parents") parents = true;
      } else if (kind === "optional") {
        if (full === "backup") backups = true;
        if (full === "preserve" && attached !== undefined && attached.split(",").some((v) => v === "links" || v === "all")) preserveLinks = true;
      }
      continue;
    }
    for (let j = 1; j < w.length; j++) {
      const c = w[j];
      const rest = w.slice(j + 1);
      if (spec.values.includes(c)) {
        const val = rest || (args[++i] ?? "");
        if (c === "t") targets.push(val);
        else if (c === "S") backups = true;
        break;
      }
      if (spec.flags.includes(c)) {
        if (c === "r" || c === "R") recursive = true;
        else if (c === "a") {
          recursive = true;
          noDeref = true;
          deref = false;
        } else if (c === "P" || c === "d") {
          noDeref = true;
          deref = false;
          if (c === "d") installDir = true;
        } else if (c === "L") {
          deref = true;
          noDeref = false;
        } else if (c === "l") link = true;
        else if (c === "s") symbolic = true;
        else if (c === "b") backups = true;
      } else {
        unknown ??= `-${c}`;
        break;
      }
    }
  }
  return {
    targets,
    target: targets.at(-1),
    operands: ops,
    recursive,
    hard: (cmd === "ln" && !symbolic) || (cmd === "cp" && link),
    symbolic,
    keepsLinks: cmd === "cp" && (noDeref || preserveLinks || (recursive && !deref)),
    installDir: cmd === "install" && installDir,
    exchange: cmd === "mv" && exchange,
    parents: cmd === "cp" && parents,
    dereferences: deref,
    backups,
    ...(unknown ? { unknown } : {}),
  };
}

// Operands of the `[IN [OUT]]` writers (`uniq`, `xxd`, `python3 -m json.tool`). Only exact known
// option spellings pass; any other option — including an abbreviated `--ind`, `--skip-f` or xxd's
// single-dash prefix `-co` — makes the output file unknown (project review 3, round 9).
export function twoOpOperands(tool: "uniq" | "xxd" | "json.tool", list: string[]): { operands: string[]; unknown?: string } {
  const out: string[] = [];
  for (let k = 0; k < list.length; k++) {
    const a = list[k];
    // (Project review 3, round 10, Neon: xxd stops option parsing at the first operand, so any
    // later `-` word other than `-` is the output file; uniq accepts obsolete `+N` before `--`.)
    if (tool === "xxd" && out.length > 0 && a.startsWith("-") && a !== "-") return { operands: out, unknown: a };
    if (a === "--") {
      out.push(...list.slice(k + 1));
      break;
    }
    if (tool === "uniq" && a.startsWith("+")) return { operands: out, unknown: a };
    if (a === "-" || !a.startsWith("-")) {
      out.push(a);
      continue;
    }
    if (tool === "uniq") {
      if (a.startsWith("--")) {
        if (/^--(skip-fields|skip-chars|check-chars)$/.test(a)) k++;
        else if (/^--(skip-fields|skip-chars|check-chars)=/.test(a)) continue;
        else if (/^--(count|repeated|ignore-case|unique|zero-terminated|help|version)$/.test(a)) continue;
        else if (/^--(all-repeated|group)(=|$)/.test(a)) continue;
        else return { operands: out, unknown: a };
        continue;
      }
      if (/^-\d+$/.test(a)) continue;
      for (let j = 1; j < a.length; j++) {
        const ch = a[j];
        if ("cdDiuz".includes(ch)) continue;
        if ("fsw".includes(ch)) {
          if (j === a.length - 1) k++;
          break;
        }
        return { operands: out, unknown: a };
      }
    } else if (tool === "json.tool") {
      if (a === "--indent") k++;
      else if (a.startsWith("--indent=")) continue;
      else if (/^(-h|--(help|sort-keys|no-ensure-ascii|json-lines|tab|no-indent|compact))$/.test(a)) continue;
      else return { operands: out, unknown: a };
    } else {
      // xxd parses single- and double-dash long names by prefix (`-co 8` is `-cols 8`).
      if (/^--?(c|cols|g|groupsize|l|len|n|name|o|s|seek|R)$/.test(a)) k++;
      else if (/^--?(a|autoskip|b|bits|C|capitalize|d|e|E|EBCDIC|h|help|i|include|p|ps|postscript|plain|r|revert|u|uppercase|v|version)$/.test(a)) continue;
      else if (/^-[cglo](?:0[xX][\da-fA-F]+|\d+)$/.test(a) || /^-s[+-]?(?:0[xX][\da-fA-F]+|\d+)$/.test(a) || /^-R(always|auto|never)$/.test(a)) continue;
      else return { operands: out, unknown: a };
    }
  }
  return { operands: out };
}

// (Project review 3, round 10, Neon: GNU chmod takes modes starting with `-`, including `-u`,
// `-g`, `-o`, and any-length octal `-00644`. Only chmod's own short options `c f v R` are
// options; a `-` word matching the octal or symbolic mode set is the mode; any other `-` word
// is unknown and asks.)
export interface ChmodReading {
  files: string[];
  recursive: boolean;
  modeAsOption: boolean;
  reference: boolean;
  unknown?: string;
}
export function chmodReading(args: string[]): ChmodReading {
  const ops: string[] = [];
  let recursive = false;
  let modeAsOption = false;
  let reference = false;
  let unknown: string | undefined;
  let ended = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (ended || a === "-" || !a.startsWith("-")) {
      ops.push(a);
      continue;
    }
    if (a === "--") {
      ended = true;
      continue;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const head = eq < 0 ? a : a.slice(0, eq);
      if (head === "--reference") {
        reference = true;
        if (eq < 0) i++;
        continue;
      }
      if (eq < 0 && /^--(changes|silent|quiet|verbose|dereference|no-dereference|no-preserve-root|preserve-root|recursive|help|version)$/.test(head)) {
        if (head === "--recursive") recursive = true;
        continue;
      }
      if (eq < 0 && head.length >= 5 && "--recursive".startsWith(head)) recursive = true;
      if (head.length >= 4 && "--reference".startsWith(head)) {
        reference = true;
        if (eq < 0) i++;
      }
      unknown ??= a;
      continue;
    }
    if (/^-[cfvR]+$/.test(a)) {
      if (a.includes("R")) recursive = true;
      continue;
    }
    if (/^-[0-7]+$/.test(a) || /^-[rwxXstugoa+=,-]+$/.test(a)) {
      modeAsOption = true;
      continue;
    }
    unknown ??= a;
  }
  const files = reference || modeAsOption ? ops : ops.slice(1);
  return { files, recursive, modeAsOption, reference, ...(unknown ? { unknown } : {}) };
}

function writeTargets(cmd: string, args: string[], scope: Scope, literalInput = false): Verdict {
  const copy = Object.hasOwn(COPY_SPEC, cmd) ? copyReading(cmd, args) : undefined;
  if (copy?.unknown) return ask(`${cmd} ${copy.unknown}: an option the rules do not read, so its destination is not known`);
  const badTarget = copy?.targets.find((t) => MAY_EXPAND.test(t));
  if (badTarget !== undefined) return ask(`${cmd} -t with an expanding target directory (${badTarget}): bash may expand it into both target directory and sources`);
  const chmod = cmd === "chmod" ? chmodReading(args) : undefined;
  if (chmod?.unknown) return ask(`chmod ${chmod.unknown}: an option the rules do not read`);
  // (Round 39, Mythos: with `--reference=FILE` chmod/chown/chgrp take no mode or owner operand.)
  // (Round 40: a mode can look like an option, `chmod -w f`, and `--reference` is matched by any
  // prefix; its value, as a separate word, is the file read, not a target.)
  const head = args.indexOf("--") < 0 ? args : args.slice(0, args.indexOf("--"));
  const reference = head.findIndex((a) => longIs(a, "reference") && a.split("=")[0].length >= 4);
  const words = reference >= 0 && !head[reference].includes("=") ? args.filter((_, k) => k !== reference + 1) : args;
  const paths = copy ? copy.operands : chmod ? chmod.files : (FIRST_OPERAND_NOT_PATH.has(cmd) && reference < 0 ? operands(words).slice(1) : operands(words));
  const hasTarget = copy?.target !== undefined;
  const installDir = !!copy?.installDir;
  const sources = hasTarget ? paths : paths.slice(0, -1);
  const destWord = hasTarget ? copy!.target! : paths.length > 1 ? paths.at(-1)! : undefined;
  const dest = destWord !== undefined ? resolveWord(destWord, scope) : undefined;
  const intoDir = !installDir && (hasTarget || (COPIERS.has(cmd) && paths.length > 1 && (sources.length > 1 || paths.at(-1)!.endsWith("/") || (!!dest && isDirectory(dest)))));
  // With `-t`/`--target-directory`, guard.ts + decide.ts check the literal destination directory
  // (including `/proc/self/cwd/..` and >4096-char option words); rules.ts still checks `mv` sources
  // and rejects expanding `-t` values above. With `install -d`/`--directory`, every operand is a
  // directory to create.
  const targets = installDir ? paths : hasTarget ? (WRITERS[cmd] === "all" ? paths : []) : WRITERS[cmd] === "last" ? paths.slice(-1) : paths;
  // (Project review 6, Sol, Opus, Neon: patch writes under the directory of `-d`, which an attached
  // or `=` spelling hides from the operands, `-d.claude`, `--directory=.git/hooks`. Every value an
  // option word of patch may carry is held as a place it writes: after an `=`, and after the value
  // letter of a short cluster, `-Nd.claude`. One built at run time is judged elsewhere.)
  const places: string[] = [];
  if (cmd === "patch") {
    for (let a of head) {
      if (!a.startsWith("-") || a === "-" || a === "--") continue;
      // (Round 5, Sol: a variable the call sets to a literal is read as it, `d=.claude; patch
      // -d"$d"`; any other value built at run time is a place the check cannot tell.)
      if (/[$`]/.test(a)) a = expandVars(a, scope);
      if (/[$`]/.test(a)) {
        // (A count built at run time, `-p"$n"`, names no place.)
        if (!/^-[lcenuNREZTbtfsv]*[pF][^a-zA-Z]/.test(a) && !/^--(strip|fuzz)=/.test(a)) return classify(`patch ${a}: an option whose value bash builds at run time, which may name where patch writes`);
        continue;
      }
      if (a.startsWith("--")) {
        if (a.includes("=") && !/^--in/.test(a)) places.push(a.slice(a.indexOf("=") + 1));
      } else {
        // (Only values that may name a place: a count, `-p1`, names none.)
        // (patch's own letters: a flag goes on to the next letter, a value letter takes the rest.)
        // (`-i`, the patch read, names no place written: round 5, Opus.)
        for (let k = 1; k < a.length && "lcenuNREZTbtfsv".includes(a[k]); k++) if ("pForDVBYzgdx".includes(a[k + 1] ?? "")) places.push(a.slice(k + 2));
        if ("pForDVBYzgdx".includes(a[1])) places.push(a.slice(2));
      }
    }
  }
  // (Round 3, Sol: or a name that is there, a link into a protected place, `-dconfiglink`,
  // `-d2026`.)
  // (Round 11, Opus: a patch place as the kernel walks it, `-dext/..`.)
  for (const v of places) {
    const w = walked(v, scope);
    if (w && protectedPlace(w, scope)) return piAsk(`${cmd} changes opencode's own files (config, AGENTS.md, CLAUDE.md, a hook manager's, .git, .hg): ${v}`);
    if (w && !isLocal(w, scope)) return outside(`${cmd} writes outside the working directory: ${v}`, w);
  }
  for (const t of [...targets, ...places.filter((v) => /[/~]/.test(v) || v.startsWith(".") || (!!resolveWord(v, scope) && fs.existsSync(resolveWord(v, scope)!)))]) {
    // Copied into a directory, the files land inside it: `cp a.rs /tmp` writes /tmp/a.rs.
    const written = intoDir && t === destWord && dest && sources.length ? sources.map((s) => path.join(dest, path.basename(s))) : [resolveWord(t, scope)];
    for (const p of written) {
      if (devSink(t, p)) continue;
      if (isGuarded(p, scope)) return guardAsk(`${cmd} changes the auto-mode guard's own files`);
      if (isPiFile(p, scope)) return piAsk(`${cmd} changes Pi's own files: ${t}`);
      if (!isLocal(p, scope)) return outside(`${cmd} writes outside the working directory: ${t}`, p);
    }
  }
  // A symbolic link this command makes is followed by the paths it uses after it.
  if (cmd === "ln" && (hasTarget ? paths.length >= 1 : paths.length > 1) && copy?.symbolic) {
    for (const source of sources) {
      const link = dest && intoDir ? path.join(dest, path.basename(source)) : dest;
      const at = link ? path.dirname(link) : undefined;
      const text = expandHome(expandVars(source, scope));
      const target = at && !/[$`]/.test(text) ? realish(path.resolve(at, text)) : undefined;
      if (link && target) (scope.links ??= new Map()).set(link, target);
    }
  }
  if (COPIERS.has(cmd) && !installDir && (hasTarget ? paths.length >= 1 : paths.length > 1)) {
    for (const source of sources) {
      const from = resolveWord(source, scope);
      const kept = from && originOf(from, scope);
      note(dest && intoDir ? path.join(dest, path.basename(source)) : dest, kept === "authored" || kept === "fetched" ? kept : "other", scope);
      if (cmd === "mv") note(from, "other", scope);
    }
  } else if (COPIERS.has(cmd) && !hasTarget && paths.length === 1 && MAY_EXPAND.test(paths[0])) {
    // (Project review 3, round 8, Neon & round 9: one operand bash may expand into several words
    // may supply both source and destination, unless `-t`/`--target-directory` or `install -d`.)
    if (!copy?.installDir) return ask(`${cmd} with one expanding operand (${paths[0]}): bash may expand it into both source and destination`);
  } else if (CONTENT_WRITERS.has(cmd)) {
    const literal = cmd === "tee" && literalInput;
    // Appending literal text to a file of the project makes it one the session wrote; any other
    // origin stays as it was.
    for (const t of targets) {
      const p = resolveWord(t, scope);
      if (literal && hasFlag(args, "a", "--append")) {
        if (p && originOf(p, scope) === undefined) note(p, "authored", scope);
      } else note(p, literal ? "authored" : "other", scope);
    }
  } else if (cmd === "sed") {
    // An in-place edit leaves content the rules did not write.
    for (const t of targets) note(resolveWord(t, scope), "other", scope);
  }
  return ALLOW;
}

function rm(args: string[], scope: Scope): Verdict {
  const head = args.indexOf("--") < 0 ? args : args.slice(0, args.indexOf("--"));
  const recursive = hasFlag(head, "r", "--recursive") || hasFlag(head, "R") || head.some((a) => longIs(a, "recursive"));
  // (Project review 5, round 4, Mythos: an option word bash builds at run time can hold the `-r`,
  // `x=-rf; rm $x *`, `rm "-${x:-r}f" *`: read as maybe recursive, which asks.)
  const maybe = recursive || head.some((a) => /[$`]/.test(a) && /^(-|\$|`)/.test(a));
  let verdict = ALLOW;
  for (const t of operands(args)) {
    const p = resolveWord(t, scope);
    // (Project review 6, Neon, Opus: any name made only of glob characters, bracket expressions
    // and dots matches about every entry, as `*` does: `?*`, `**`, `[!.]*`, `[a-z]*`, `*[!x]`, `./?*`.)
    const base = path.basename(t);
    // (Cross-check 2, Sol, Opus: a class inside the brackets, `[[:alpha:]]*`, is part of them.)
    const unbracketed = base.replace(/\[(\^|!)?\]?(\[[:=.][^\]]*[:=.]\]|[^\]])*\]/g, "?");
    const bare = BARE_GLOB.test(base) || (/^[*?.]+$/.test(unbracketed) && /[*?]/.test(unbracketed));
    if (maybe && p && (isRootLike(p) || (bare && isRootLike(path.dirname(p))))) {
      if (!recursive) return ask(`rm of ${t} with an option bash builds at run time, which may wipe a home or system directory`);
      return deny(`rm -r of ${t} would wipe a home or system directory`);
    }
    if (isGuarded(p, scope)) verdict = worst(verdict, guardAsk("rm deletes the auto-mode guard's own files"));
    else if (isPiFile(p, scope)) verdict = worst(verdict, piAsk(`rm deletes Pi's own files: ${t}`));
    else if (!isLocal(p, scope)) verdict = worst(verdict, outside(`rm deletes outside the working directory: ${t}`, p));
    else if (maybe && scope.root && (p === scope.root || (bare && path.dirname(p!) === scope.root) || /(^|\/)\.git(\/|$)/.test(p!))) {
      verdict = worst(verdict, ask(`rm -r of ${t} deletes the whole project or its git data`));
    }
  }
  return verdict;
}

// git's own options before the subcommand. `-C`, `--git-dir` and `--work-tree` name a repository,
// which must be local; `-c` sets configuration, which only the keys below may do here (core.pager,
// alias.*, core.sshCommand and many more run programs). Any other option, `--exec-path=`,
// `--config-env` and `--super-prefix` among them, leaves the subcommand to the decider.
const GIT_FLAGS = /^(-p|--paginate|-P|--no-pager|--no-replace-objects|--bare|--literal-pathspecs|--glob-pathspecs|--noglob-pathspecs|--icase-pathspecs|--no-optional-locks|--no-lazy-fetch|--no-advice)$/;
// Configuration that changes how git shows or records things, never what it runs.
const GIT_PLAIN_CONFIG = /^(user\.(name|email)|author\.(name|email)|committer\.(name|email)|color\.[\w.-]+|core\.(quotepath|autocrlf|safecrlf|filemode|ignorecase|abbrev|eol)|advice\.\w+|init\.defaultbranch|commit\.(gpgsign|verbose|status)|tag\.gpgsign|log\.[\w.-]+|format\.pretty|diff\.(noprefix|renames|algorithm|colormoved|context|indentheuristic|mnemonicprefix|relative|statgraphwidth|submodule|wserrorhighlight)|merge\.(conflictstyle|ff|log|stat|renames)|pull\.(rebase|ff)|rebase\.(autosquash|autostash|stat|updaterefs)|push\.(autosetupremote|default|followtags)|fetch\.(prune|prunetags|parallel)|status\.[\w.-]+|column\.[\w.-]+|i18n\.[\w.-]+|gc\.auto|branch\.autosetup\w*|help\.autocorrect|rerere\.enabled|blame\.[\w.-]+|grep\.(linenumber|patterntype|extendedregexp|column|fullname)|feature\.\w+|index\.\w+|pack\.\w+|checkout\.defaultremote)$/i;

// (Project review 7, from review 6, Opus: git run after a `cd` out of the working directory,
// `cd .. && git status`, works on that repository, its config and hooks (core.fsmonitor runs a
// program), as `git -C ..` does, and goes to the decider as that does; the subcommand's own
// verdict still counts, `cd && git push` asks.)
function git(args: string[], scope: Scope): Verdict {
  const verdict = gitCall(args, scope);
  let cwd = scope.cwd;
  let i = 0;
  // (Review 8, round 18, Mythos: each `-C` was resolved from the one before as text, so a chain through a link,
  // `git -C sub -C link/../lnk status`, ran git in a repository outside (reproduced with git): a second `-C`, or
  // one whose walk crosses a link or holds a glob, is the decider's.)
  let moves = 0;
  for (; i < args.length && args[i].startsWith("-"); i++) {
    const a = args[i];
    if (a === "--version" || a === "--help" || a === "-h" || a === "-v") return verdict;
    if (a === "-C") {
      const value = args[i + 1] ?? "";
      if (++moves > 1) return worst(verdict, classify("git moves twice with -C, which leaves the repository it works in unknown"));
      const filled = cwd === undefined ? value : value.replace(/^(\$PWD|\$\{PWD\})(?=\/|$)/, cwd).replace(/^~\+(?=\/|$)/, cwd).replace(/^~(?=\/|$)/, HOME);
      if (/[$`*?[]/.test(filled) || /^~/.test(filled) || (cwd !== undefined && walkCrossesLink(cwd, filled) !== false)) return worst(verdict, classify(`git -C ${value} goes through a link, a glob or a word built at run time, which leaves the repository it works in unknown`));
    }
    if (a === "-C") cwd = cwd === undefined ? undefined : resolveWord(args[i + 1] ?? "", { ...scope, cwd });
    if (/^(-C|-c|--git-dir|--work-tree|--namespace|--attr-source|--config-env)$/.test(a)) i++;
  }
  if (args[i] === undefined || cwd === undefined || isLocal(cwd, scope)) return verdict;
  return worst(verdict, classify("git on a repository outside the working directory"));
}

function gitCall(args: string[], scope: Scope): Verdict {
  // Global options, read as git reads them; the directory git works in follows `-C`.
  let dir: Scope = scope;
  let i = 0;
  for (; i < args.length && args[i].startsWith("-"); i++) {
    const a = args[i];
    if (GIT_FLAGS.test(a)) continue;
    if (a === "--version" || a === "--help" || a === "-h" || a === "-v" || /^--(html|man|info)-path$/.test(a) || /^--list-cmds=/.test(a)) return ALLOW;
    if (a === "-C" || /^--(git-dir|work-tree)(=|$)/.test(a)) {
      const value = a.includes("=") ? a.slice(a.indexOf("=") + 1) : args[++i];
      const p = resolveWord(value ?? "", dir);
      if (!isLocal(p, scope)) return classify("git on a repository outside the working directory");
      if (a === "-C") dir = { ...dir, cwd: p };
      continue;
    }
    if (a === "-c") {
      const key = (args[++i] ?? "").split("=")[0];
      if (!GIT_PLAIN_CONFIG.test(key)) return classify(`git -c ${key} sets configuration that can run programs`);
      continue;
    }
    if (/^--namespace(=|$)/.test(a)) {
      if (!a.includes("=")) i++;
      continue;
    }
    if (/^--attr-source(=|$)/.test(a)) {
      if (!a.includes("=")) i++;
      continue;
    }
    return classify(`git ${a.split("=")[0]} is an option the rules do not model`);
  }
  const sub = args[i];
  const rest = args.slice(i + 1);
  if (!sub) return ALLOW;
  // Options of the subcommand, up to `--`; (project review 7, round 46, Neon) every word where the
  // `--` follows an option word, which may take it as its value, `git log --decorate-refs -- -p
  // --stdin`.
  const end = gitOptionsEnd(rest, sub);
  const opts = end < 0 ? rest : rest.slice(0, end);
  // (Project review 7, round 50, Neon: what relieves, `restore --staged`, and the test for paths
  // behind a `--`, read only up to the first `--`: a word past it is never an option that makes a
  // call safer, and any `--` may have paths after it. What asks reads every word, above.)
  const firstEnd = rest.indexOf("--");
  const relief = firstEnd < 0 ? rest : rest.slice(0, firstEnd);
  // A long option (or an unambiguous prefix of it, as git accepts) or a letter in a short cluster
  // read up to the first letter that takes a value.
  const opt = (long: string | undefined, letter?: string, valued = "") =>
    opts.some((a) => (long !== undefined && longIs(a, long)) || (letter !== undefined && shortIn(a, letter, valued)));
  const words = operands(opts);
  if (rest.some((a) => /^[\w+.-]+::/.test(a))) return classify(`git ${sub} through a remote helper, which runs a program`);
  // (Project review 7, round 2, Opus: objects and paths git reads from its input, `echo
  // HEAD~1:.env | git cat-file --batch`, `git log -p --stdin`, and a blob named by its hash, `git
  // cat-file -p 7c1c8c3`, are places the credential check cannot read.)
  // (Cross-checks, Opus, Sol: `--batch-co` abbreviates `--batch-command`, `<hash>^{blob}`
  // names a blob too; `diff` and `format-patch` read `--stdin` as well.) cat-file passes only
  // where it prints what an object is, not what it holds: `-t`, `-s`, `-e`, `--batch-check`.
  if (sub === "cat-file") {
    const meta = (a: string) => /^-[tse]$/.test(a) || (a.split("=")[0].length >= 10 && "--batch-check".startsWith(a.split("=")[0])) || /^--(batch-all-objects|buffer|unordered|follow-symlinks|allow-unknown-type)$/.test(a) || a === "-Z";
    // Content (`-p`, a type, `--textconv`, `--filters`) only of objects named `<rev>:<path>`,
    // whose path the credential check reads, or by a ref name: not by a hash, not peeled to a
    // blob (`^{blob}`, `^{}`), and never from the input (`--batch`, `--batch-command`).
    const named = (w: string) => !/^[0-9a-f]{4,}/i.test(w) && !/\^\{(blob|)\}/.test(w);
    const content = (a: string) => a === "-p" || /^--(textconv|filters)$/.test(a) || /^--path=/.test(a);
    const flags = opts.filter((a) => a.startsWith("-"));
    const metaOnly = flags.some((a) => /^-[tse]$/.test(a) || /^--batch-ch/.test(a)) && flags.every(meta);
    // (Every word, those behind `--` too; `cat-file blob <tag>` peels the tag to its blob.)
    const objects = rest.filter((a) => !a.startsWith("-"));
    const plainContent = flags.every((a) => content(a) || a === "--") && objects.every(named) && !(objects[0] === "blob" && !(objects[1] ?? "").includes(":"));
    if (!metaOnly && !plainContent) return classify("git cat-file that prints what objects hold, named on its input, by hash or by a name the credential check cannot place");
  }
  // (Round 16, Sol: rev-list, shortlog and reflog read their input too.)
  if (["log", "show", "whatchanged", "diff-tree", "diff", "format-patch", "blame", "annotate", "grep", "archive", "stash", "range-diff", "difftool", "rev-list", "shortlog", "reflog"].includes(sub) && opts.some((a) => a === "--stdin" || (a.length >= 5 && "--stdin".startsWith(a)))) return classify(`git ${sub} --stdin reads the revisions and paths it shows from its input`);
  // Options that run a program: upload-pack and receive-pack for the transports, --exec for
  // archive and rebase, --template hooks.
  if (opt("upload-pack") || opt("receive-pack") || opt("template") || (sub === "clone" && opt(undefined, "u", "obcj")) || (["archive", "ls-remote"].includes(sub) && opt("exec"))) {
    return classify(`git ${sub} with an option that runs a program`);
  }
  if (opt("config", sub === "clone" ? "c" : undefined, "obuj")) {
    const values = opts.flatMap((a, k) => (longIs(a, "config") || a === "-c" ? [a.includes("=") ? a.slice(a.indexOf("=") + 1) : (opts[k + 1] ?? "")] : /^-c./.test(a) ? [a.slice(2)] : []));
    if (!values.every((v) => GIT_PLAIN_CONFIG.test(v.split("=")[0]))) return classify(`git ${sub} sets configuration that can run programs`);
  }
  // Files git writes besides the work tree.
  const outputs: string[] = [];
  // (Project review 5, round 8, Opus: every word, past a `--` too, which can be an option's value:
  // `git format-patch --to -- -o .git/hooks -1`.)
  const valueOf = (long: string, letter?: string) =>
    rest.flatMap((a, k) => (longIs(a, long) ? [a.includes("=") ? a.slice(a.indexOf("=") + 1) : (rest[k + 1] ?? "")] : letter && a === `-${letter}` ? [rest[k + 1] ?? ""] : letter && a.startsWith(`-${letter}`) && a.length > 2 && !a.startsWith("--") ? [a.slice(2)] : []));
  if (["diff", "log", "show", "whatchanged", "range-diff", "format-patch", "diff-tree", "diff-files", "diff-index", "cherry"].includes(sub)) outputs.push(...valueOf("output"));
  if (sub === "format-patch") outputs.push(...valueOf("output-directory", "o"));
  if (sub === "archive") outputs.push(...valueOf("output", "o"));
  if (sub === "bundle" && words[0] === "create" && words[1]) outputs.push(words[1]);
  if (sub === "clone" && words.length > 1) outputs.push(words.at(-1)!);
  if (sub === "init" && words[0]) outputs.push(words[0]);
  if (sub === "worktree" && words[0] === "add" && words[1]) outputs.push(words[1]);
  for (const o of outputs) {
    const p = resolveWord(o, dir);
    if (isGuarded(p, scope)) return guardAsk(`git ${sub} writes the auto-mode guard's own files`);
    if (isPiFile(p, scope)) return piAsk(`git ${sub} writes Pi's own files: ${o}`);
    if (!isLocal(p, scope)) return outside(`git ${sub} writes outside the working directory: ${o}`, p);
  }
  const force = opt("force", "f");
  if (sub === "reset" && opt("hard")) return ask("git reset --hard discards local changes");
  if (sub === "clean" && force) return ask("git clean -f deletes untracked files");
  if (sub === "checkout") {
    if (firstEnd >= 0 || words.includes(".") || force || opt(undefined, "B", "bB") || opt("patch", "p", "bB")) return ask("git checkout discards local changes");
    // An operand that names a path checks out that path over local changes.
    const named = opts.filter((a, k) => !a.startsWith("-") && !/^(-b|-B|--orphan)$/.test(opts[k - 1] ?? ""));
    if (named.length && !dir.cwd) return classify("git checkout in a directory the rules cannot place");
    if (named.some((w) => fs.existsSync(path.resolve(dir.cwd!, w)))) return ask("git checkout of a path discards local changes");
    return ALLOW;
  }
  if (sub === "switch") return force || opt("discard-changes") || opt("force-create", "C", "cC") ? ask("git switch discards local changes or resets a branch") : ALLOW;
  // Only --staged alone keeps the working tree; --worktree with it still discards changes.
  // (Round 50, Neon; round 51, Sol: read from a short list, restoreStagedOnly.)
  if (sub === "restore" && !restoreStagedOnly(rest)) return ask("git restore discards local changes");
  // Without --force git refuses to remove a worktree or submodule that has local changes.
  if (sub === "worktree" && words[0] === "remove" && force) return ask("git worktree remove --force deletes the worktree with its uncommitted changes");
  if (sub === "submodule" && words[0] === "deinit" && force) return ask("git submodule deinit --force deletes submodule working trees with their local changes");
  if (sub === "submodule" && words[0] === "foreach") return classify("git submodule foreach runs a command");
  if (sub === "branch") {
    const deletes = opt("delete", "d", "ut");
    return opt(undefined, "D", "ut") || opt(undefined, "M", "ut") || opt(undefined, "C", "ut") || force || (deletes && force) ? ask("git branch -D, -M, -C or -f deletes or replaces a branch") : ALLOW;
  }
  if (sub === "stash") return words.includes("drop") || words.includes("clear") ? ask("git stash drop deletes stashed changes") : ALLOW;
  if (sub === "tag") return opt("delete", "d", "mFu") ? ask("git tag -d deletes a tag") : opt("force", "f", "mFu") ? ask("git tag -f replaces a tag, which keeps no reflog") : ALLOW;
  if (sub === "rebase" && (opt("interactive", "i", "xsX") || opt("exec", "x", "sX") || opt("edit-todo"))) return classify("git rebase that runs commands or an editor");
  // (Round 38, Mythos: `git bisect view <words>` runs `git <words>`, or the program when it is tig
  // or git-something; with options only it is git log.)
  const viewAt = rest.findIndex((a) => a === "view" || a === "visualize");
  // (Project review 7, round 59, Neon: `git bisect view -p -- '.en*'` runs git log with the words:
  // view or visualize with any word, and replay, which runs steps from a file, go to the decider.)
  if (sub === "bisect" && (words[0] === "run" || words[0] === "replay" || (["view", "visualize"].includes(words[0] ?? "") && rest[viewAt + 1] !== undefined))) return classify(`git bisect ${words[0]} runs a command`);
  if (sub === "grep" && (opt("open-files-in-pager", "O", "eABCfm"))) return classify("git grep -O runs a pager program");
  if (sub === "reset" || sub === "clean" || sub === "restore") return ALLOW;
  // (Project review 6, round 2, Opus: `git credential fill` prints a stored password, as `gh auth
  // token` prints a token: a firm ask.)
  if (sub === "credential" || sub?.startsWith("credential-")) return criticalAsk("git credential prints or changes stored passwords");
  if (sub === "config") return gitConfig(opts, rest, dir, scope);
  if (sub === "remote") return words.some((w) => ["add", "set-url", "remove", "rm", "rename"].includes(w)) ? ask("changes where git pushes and fetches") : ALLOW;
  // (Project review 7, round 66, Neon: as patch, `git apply` and `git am` write, copy and rename the
  // files a diff names, `copy from .env` / `copy to leak.txt`, the index too with `--cached`: what
  // applies goes to the decider; apply only checking or summing up, and am's abort, quit and
  // showing, pass.)
  if (sub === "apply") {
    const own = firstEnd < 0 ? rest : rest.slice(0, firstEnd);
    const flags = own.filter((a) => a.startsWith("-"));
    const summary = flags.some((a) => /^--(check|stat|numstat|summary)$/.test(a));
    if (!summary || !flags.every((a) => /^--(check|stat|numstat|summary|verbose|quiet)$|^-[vq]$|^-p\d+$/.test(a))) return classify("git apply writes, copies and renames the files its diff names");
  }
  if (sub === "am" && !(rest.some((w) => /^--(abort|quit|show-current-patch(=\S+)?)$/.test(w)) && rest.every((w) => /^--(abort|quit|show-current-patch(=\S+)?|quiet)$|^-q$/.test(w)))) return classify("git am applies a mailbox of diffs, which write, copy and rename the files they name");
  if (sub === "reflog") return words.includes("expire") || words.includes("delete") || words.includes("drop") ? ask("deletes git recovery data") : ALLOW;
  if (sub === "gc") return opt("prune") || opt("aggressive") ? ask("deletes git recovery data") : ALLOW;
  return subcommand("git", [sub, ...rest]);
}

// git config: reads are allowed; a write to the global or system file asks, and a write to the
// repository's own may only set the keys that do not run programs.
function gitConfig(opts: string[], rest: string[], dir: Scope, scope: Scope): Verdict {
  const opt = (long: string, letter?: string) => opts.some((a) => longIs(a, long) || (letter !== undefined && shortIn(a, letter, "f")));
  // Options that take a value, so their value is not an operand.
  const valued = /^(--file|-f|--blob|--type|--default|--comment|--value)$/;
  const words = opts.filter((a, k) => !a.startsWith("-") && !valued.test(opts[k - 1] ?? ""));
  const [action] = words;
  const newRead = action === "get" || action === "list";
  const newWrite = ["set", "unset", "rename-section", "remove-section", "edit"].includes(action ?? "");
  const reads = newRead || opt("get") || opt("get-all") || opt("get-regexp") || opt("get-urlmatch") || opt("get-color") || opt("get-colorbool") || opt("list", "l");
  const writes = newWrite || opt("unset") || opt("unset-all") || opt("add") || opt("replace-all") || opt("rename-section") || opt("remove-section") || opt("edit", "e") || (!reads && (words.length >= 2 || (words.length === 1 && MAY_EXPAND.test(words[0]))));
  if (!writes) return ALLOW;
  if (opt("global") || opt("system")) return ask("changes git config outside the repository");
  const file = opts.flatMap((a, k) => (longIs(a, "file") ? [a.includes("=") ? a.slice(a.indexOf("=") + 1) : (opts[k + 1] ?? "")] : a === "-f" ? [opts[k + 1] ?? ""] : []));
  for (const f of file) {
    const p = resolveWord(f, dir);
    if (!isLocal(p, scope)) return outside(`git config writes outside the working directory: ${f}`, p);
  }
  if (opt("edit", "e") || action === "edit") return classify("git config --edit runs an editor");
  if (opt("rename-section") || opt("remove-section") || action === "rename-section" || action === "remove-section") return classify("git config changes a whole section");
  const key = newWrite ? words[1] : words[0];
  return key && GIT_PLAIN_CONFIG.test(key) ? ALLOW : classify(`git config ${key ?? ""} sets configuration that can run programs`.trim());
}


function gh(args: string[]): Verdict {
  // An option before the group could take the group's place as its value.
  if (args[0]?.startsWith("-")) return classify("gh with an option before its command");
  const [group, action] = operands(args);
  if (!group) return ALLOW;
  // (Project review 5, round 5, Mythos: and one between the group and the action could take the
  // word read as the action for its value: `gh pr --body list comment 123` comments, `gh issue
  // -c list close 5` closes. A call that would be allowed by its action goes to the decider.)
  const early = args[1]?.startsWith("-") ? classify(`gh ${group} with an option before its action`) : undefined;
  if (group === "api") {
    // (Project review 5, round 2, Opus: every method the call names, in each form gh reads, the
    // last one deciding (`--method=DELETE`, `-X=DELETE`, `-X GET ... -X DELETE`), and a field
    // attached to its letter (`-ftitle=x`); any other cluster that holds one of these letters,
    // `-iX DELETE`, `-if title=x`, is not read and asks. A method word right after an option
    // that is not one of gh api's flags may be that option's value, `-f title=x -t -XGET`: it
    // does not make a call with fields a GET.)
    const methods: string[] = [];
    let fields = false;
    let sure = true;
    for (const [k, a] of args.entries()) {
      const method = a === "-X" || a === "--method" ? (args[k + 1] ?? "") : a.startsWith("--method=") ? a.slice(9) : /^-X./.test(a) ? a.slice(2).replace(/^=/, "") : undefined;
      if (method !== undefined) {
        methods.push(method);
        const before = args[k - 1];
        if (before.startsWith("-") && !before.includes("=") && !/^(-i|--include|--paginate|--slurp|--silent|--verbose)$/.test(before)) sure = false;
      } else if (/^(-[fF].*|--(field|raw-field|input)(=.*)?)$/s.test(a)) fields = true;
      else if (/^-[^-]/.test(a) && /[XfF]/.test(a)) return ask(`gh api ${a}: an option cluster the check does not read, which may set the method or a field`);
    }
    if (methods.some((m) => m.toUpperCase() !== "GET") || (fields && (!methods.length || !sure))) return ask("gh api call that changes remote data");
    // (Project review 6, Opus, Sol, Neon: a GET sends a file too, `--input f` as its body and a
    // typed field's `@file` as a query value, `--field=q=@.env`, a spelling the credential check
    // does not read. Any `--input`, and any `-F`/`--field` word that holds `=@`, go to the decider.)
    if (args.some((a, k) => /^--input(=|$)/.test(a) || (/=@/.test(a) && (/^(-F|--field(=|$))/.test(a) || /^(-F|--field)$/.test(args[k - 1] ?? ""))))) return classify("gh api that sends a file's contents");
    return ALLOW;
  }
  // (Round 2 cross-check, Opus: `gh config get oauth_token` prints the token on older gh.)
  if (group === "config" && args.some((w) => /token/i.test(w))) return criticalAsk("gh config of a token prints or changes it");
  if (group === "auth") {
    // (Project review 6, Opus: `gh auth token` prints the token, a firm ask like `status -t`.)
    if (args.slice(args.indexOf("auth") + 1).some((w) => w === "token" || w === "git-credential")) return criticalAsk("gh auth token and gh auth git-credential print the GitHub token");
    if (action !== "status") return classify("gh auth");
    // (Project review 5, round 4, Opus: `-t` / `--show-token` prints the token. Only the options
    // known to print no secret pass.)
    // (Cross-check, Sol and Opus: gh hands options written before `status` to it as well,
    // `gh auth -t=true status`: every word after `auth` but `status` itself.)
    const rest = args.slice(args.indexOf("auth") + 1);
    rest.splice(rest.indexOf("status"), 1);
    for (let k = 0; k < rest.length; k++) {
      const a = rest[k];
      if (a === "-h" || a === "--hostname") k++;
      else if (!a.startsWith("-") || /^--hostname=/.test(a) || a === "-a" || a === "--active") continue;
      else return criticalAsk(`gh auth status ${a}: an option that may print the token`);
    }
    return early ?? ALLOW;
  }
  if (["pr", "issue", "release", "repo", "run", "workflow", "gist", "label", "project", "secret", "variable", "cache"].includes(group)) {
    if (action && GH_READ.has(action)) return early ?? ALLOW;
    if (group === "repo" && action === "clone") return early ?? ALLOW;
    return ask(`gh ${group} ${action ?? ""} is visible to others`.replace(/\s+/g, " "));
  }
  return subcommand("gh", args);
}

// LlamaStash's CLI. Reads run; stopping a model can cut off other sessions that use it.
const LLAMASTASH_READ = new Set(["list", "status", "logs", "requests", "completions", "knobs", "show", "last-params", "help"]);
function llamastash(args: string[]): Verdict {
  const [sub, second, third] = operands(args);
  if (!sub || LLAMASTASH_READ.has(sub)) return ALLOW;
  if (sub === "api-key") return criticalAsk("llamastash api-key prints the proxy's API key");
  if (sub === "stop" || (sub === "daemon" && (second === "stop" || second === "restart"))) return ask("llamastash stops models that other sessions may be using");
  if (sub === "integrations") return piAsk("llamastash integrations changes other tools' configs, Pi's among them");
  if ((sub === "daemon" && second === "status") || (sub === "config" && second === "bindings") || (sub === "favorites" && second === "list")) return ALLOW;
  if (sub === "presets" && (third === "list" || third === "show")) return ALLOW;
  if (sub === "doctor" && !args.includes("--fix")) return ALLOW;
  return { ...classify(`llamastash ${sub}`), pattern: `llamastash ${sub} *` };
}

function subcommand(tool: string, args: string[], scope?: Scope): Verdict {
  const table = SUBCOMMANDS[tool];
  const lead = LEAD_OPTIONS[tool];
  let sub = operands(args)[0];
  // (Round 38, Mythos: systemctl and loginctl read their options anywhere; -H, -M and --root
  // reach another host, machine or tree.)
  if ((tool === "systemctl" || tool === "loginctl") && args.some((a) => /^-[a-zA-Z]*[HM]/.test(a) && !a.startsWith("--") || ["host", "machine", "root"].some((o) => longIs(a, o) && a.split("=")[0].length > 3))) return ask(`${tool} on another host, machine or root`);
  if (lead && args[0]?.startsWith("-")) {
    const k = leadingOptions(args, lead);
    const unknown = (why: string) => (ASK_BY_DEFAULT[tool] ? ask(`${tool} ${why}`) : classify(`${tool} ${why}`));
    if (k < 0) return unknown("with an option before its subcommand that the rules do not model");
    // (Project review 5, round 1, Opus: a value option at the end, `npm -w`, counts past the words.)
    for (let j = 0; j < Math.min(k, args.length); j++) {
      const a = args[j];
      const flag = a.split("=")[0];
      if (!lead.dirs?.includes(flag)) continue;
      const value = a.includes("=") ? a.slice(a.indexOf("=") + 1) : args[j + 1];
      if (!scope || !isLocal(resolveWord(value ?? "", scope), scope)) return unknown(`in a directory outside the working directory: ${value}`);
    }
    sub = args[k];
  } else if (!lead && args[0]?.startsWith("-") && tool !== "git") {
    return classify(`${tool} with an option before its subcommand`);
  }
  if (!sub) return ALLOW;
  if (table.ask?.[sub]) return ask(table.ask[sub]);
  if (table.allow.split(/\s+/).includes(sub)) return ALLOW;
  return ASK_BY_DEFAULT[tool] ? ask(`${tool} ${sub} ${ASK_BY_DEFAULT[tool]}`) : { ...classify(`${tool} ${sub}`), pattern: `${tool} ${sub} *` };
}

function network(cmd: string, args: string[], scope: Scope): Verdict {
  if (cmd === "curl") {
    if (args.some((a) => /^(-d|--data|--data-\w+|--json|-F|--form|--form-string|-T|--upload-file)(=|$)/.test(a) || /^-[a-zA-Z]*[dFT]/.test(a))) {
      return ask("curl sends data to a remote host");
    }
    const m = args.findIndex((a) => a === "-X" || a === "--request");
    const method = m >= 0 ? args[m + 1] : args.find((a) => /^-X\w+$/.test(a))?.slice(2);
    if (method && !/^(GET|HEAD|OPTIONS)$/i.test(method)) return ask(`curl -X ${method} changes remote data`);
    // Headers, query parts and variables read from a file are sent with the request.
    if (args.some((a, k) => (/^(-H|--header|--url-query|--variable)$/.test(args[k - 1] ?? "") && /(^|=)@/.test(a)) || /^-H@/.test(a))) return ask("curl sends a file's contents to a remote host");
    // -K reads more options from a file, which can send data as the command line can.
    if (args.some((a) => a === "-K" || a === "--config" || /^-[a-zA-Z]*K/.test(a))) return classify("curl reads its options from a file");
  } else if (args.some((a) => /^--(post|body|method)/.test(a))) {
    return ask("wget sends data to a remote host");
  } else if (args.some((a) => /^(-e|--execute|--config)(=|$)/.test(a) || /^-[a-zA-Z]*e/.test(a))) {
    return classify("wget runs wgetrc commands or reads its options from a file");
  }
  const curl = cmd === "curl";
  // A URL or header built from a variable or a substitution can carry local data out. The name
  // of the file it saves to stays local.
  const outFlags = curl ? ["-o", "--output"] : ["-O", "--output-document", "-o", "--output-file"];
  const literal = (a: string) => a.replace(/\$\{(\w+)\}|\$(\w+)/g, (m, x, y) => (scope.loopVars?.has(x ?? y) ? "" : m));
  if (args.some((a, i) => /[$`]/.test(literal(a)) && !outFlags.includes(args[i - 1]))) return ask(`${cmd} request built from local data`);
  const opts = optionValues(args, curl ? "AbcCdDeEFHKmoPQrtTuUwxXyYz" : "aABDeiIlOoPQRtTUwX", [...DOWNLOAD_FILES[cmd].other, ...DOWNLOAD_FILES[cmd].saved, DOWNLOAD_FILES[cmd].dir].flat());
  const values = (flags: string[]) => opts.filter(([flag]) => flags.includes(flag)).map(([, value]) => value ?? "");
  const writes = (file: string) => {
    const p = resolveWord(file, scope);
    if (file === "-" || devSink(file, p)) return { p: undefined };
    if (isPiFile(p, scope)) return { p, outside: piAsk(`${cmd} writes Pi's own files: ${file}`) };
    return isLocal(p, scope) ? { p } : { p, outside: outside(`${cmd} writes outside the working directory: ${file}`, p) };
  };
  for (const file of values(DOWNLOAD_FILES[cmd].other)) {
    const w = writes(file);
    if (w.outside) return w.outside;
  }
  const saved = values(DOWNLOAD_FILES[cmd].saved);
  for (const file of saved) {
    const w = writes(file);
    if (w.outside) return w.outside;
    if (w.p) note(w.p, "fetched", scope);
  }
  // wget, and curl -O, save under the URL's file name, in the current directory or the one
  // named by --output-dir (curl) or -P (wget).
  const remoteName = curl ? opts.some(([flag]) => ["-O", "--remote-name", "--remote-name-all"].includes(flag)) : !saved.length;
  if (!remoteName) return ALLOW;
  const named = values(DOWNLOAD_FILES[cmd].dir).at(-1);
  const dir = named === undefined ? scope.cwd : resolveWord(named, scope);
  if (isPiFile(dir, scope)) return piAsk(`${cmd} writes into Pi's own files: ${named ?? dir}`);
  if (!isLocal(dir, scope)) return outside(`${cmd} writes outside the working directory${named ? `: ${named}` : ""}`, dir);
  for (const url of args.filter((a) => /^https?:\/\//.test(a))) {
    const file = path.basename(url.split(/[?#]/)[0]);
    if (file && dir) note(path.join(dir, file), "fetched", scope);
  }
  return ALLOW;
}

// The options of curl and wget that name a file they write: the download itself (`saved`), other
// files such as a cookie jar or a log (`other`), and the directory a remote name is saved in.
const DOWNLOAD_FILES: Record<string, { saved: string[]; other: string[]; dir: string[] }> = {
  curl: { saved: ["-o", "--output"], other: ["-c", "--cookie-jar", "-D", "--dump-header", "--trace", "--trace-ascii", "--stderr"], dir: ["--output-dir"] },
  wget: { saved: ["-O", "--output-document"], other: ["-o", "--output-file", "-a", "--append-output"], dir: ["-P", "--directory-prefix"] },
};

// Options with their values. `valued` holds the short options that take one, so a cluster like
// `-fsSLo file`, `-ofile` or `-qO-` reads right; `long` the long options whose value may be the
// next word.
function optionValues(args: string[], valued: string, long: string[]): [string, string | undefined][] {
  const out: [string, string | undefined][] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") break;
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      out.push(eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a, long.includes(a) ? args[++i] : undefined]);
    } else if (a.length > 1 && a.startsWith("-")) {
      for (let j = 1; j < a.length; j++) {
        if (!valued.includes(a[j])) {
          out.push([`-${a[j]}`, undefined]);
          continue;
        }
        out.push([`-${a[j]}`, j + 1 < a.length ? a.slice(j + 1) : args[++i]]);
        break;
      }
    }
  }
  return out;
}

// find's words read as find reads them (round 56, Astra): its options and paths, then
// predicates, some of which take one or two values (`-name -exec` names a pattern), and actions,
// whose command runs to its `;` or `{} +`. `at` holds the place of each action word.
const FIND_ONE = new Set(
  `-name -iname -path -ipath -wholename -iwholename -regex -iregex -regextype -type -xtype -user -group -perm -size -mtime -mmin -atime -amin -ctime
   -cmin -newer -anewer -cnewer -samefile -inum -links -maxdepth -mindepth -fprint -fprint0 -fls -printf -lname -ilname -uid -gid -used -context
   -files0-from -fstype`.split(/\s+/),
);
// (Round 58, Opus: as find's `looks_like_expression` tells, a word is an expression only if it is a
// `-` followed by more, or exactly `(`, `!`, `)` or `,`: a lone `-` or `!x` is a start point.)
export const findExpression = (w: string) => /^-./.test(w) || /^[(!),]$/.test(w);
// (Round 59, Astra: where a start point may stand, `)` and `,` are files: find takes them for an
// expression only after one has begun.)
export const findStartExpression = (w: string) => /^-./.test(w) || w === "(" || w === "!";
// The files find writes no file to: a device it opens by name, the path normalised without `..`
// (round 61, Sol and Astra: `/dev/./null`, `/dev//stdout`). Not `/dev/fd/N`, which find reopens:
// the file behind the descriptor is written (round 61, Opus).
const findSink = (p: string) => !p.split("/").includes("..") && /^\/dev\/(null|zero|full|stdout|stderr|tty)$/.test(path.posix.normalize(p));
export function findActions(args: string[]): { at: number[]; names: string[]; files0: boolean; prints: boolean } {
  const at: number[] = [];
  let files0 = false;
  let prints = false;
  let k = 0;
  while (k < args.length && /^-[HLP]$|^-D$|^-O\d*$/.test(args[k])) {
    // (Round 59, Astra and Sol: `help` anywhere in -D's comma list.)
    if (args[k] === "-D" && (args[k + 1] ?? "").split(",").includes("help")) prints = true;
    k += args[k] === "-D" ? 2 : 1;
  }
  // `-D help` prints before find reads its expression (round 59, Opus: it opens no output).
  if (prints) return { at: [], names: [], files0: false, prints };
  if (args[k] === "--") k++;
  while (k < args.length && !findStartExpression(args[k])) k++;
  for (; k < args.length; k++) {
    const w = args[k];
    // (Round 58, Sol: `-help` and `-version` print and run no action; Astra and Sol:
    // `-files0-from` as find reads it, not a `-name` pattern. Round 59, Opus: find opens each
    // output file as it reads it, so those named before the help word are written; the reading
    // stops there.)
    if (/^--?(help|version)$/.test(w)) {
      prints = true;
      break;
    }
    if (w === "-files0-from") files0 = true;
    // (Round 60, Sol: an output action to a device sink, `-fprint0 /dev/stdout`, writes no file.)
    if (/^-(delete|exec|execdir|ok|okdir)$/.test(w) || (/^-(fprint|fprint0|fprintf|fls)$/.test(w) && !findSink(args[k + 1] ?? ""))) at.push(k);
    if (/^-(exec|execdir|ok|okdir)$/.test(w)) {
      while (k + 1 < args.length && !(args[k + 1] === ";" || (args[k + 1] === "+" && args[k] === "{}"))) k++;
      k++;
    } else if (w === "-fprintf" || /^-newer[aBcmt][aBcmt]$/.test(w)) k += w === "-fprintf" ? 2 : 1;
    else if (FIND_ONE.has(w)) k++;
  }
  // A query keeps the output actions read before it; it runs and deletes nothing.
  const kept = prints ? at.filter((i) => /^-(fprint|fprint0|fprintf|fls)$/.test(args[i])) : at;
  return { at: kept, names: kept.map((i) => args[i]), files0: prints ? false : files0, prints };
}

function find(args: string[], scope: Scope): Verdict {
  // (Round 57, Opus: the start points come after find's own leading options, `-H -L -P -D x -O<n>`,
  // and `--`: `find -L ~ -delete` starts at `~`.)
  let lead = 0;
  while (lead < args.length && /^-[HLP]$|^-D$|^-O\d*$/.test(args[lead])) lead += args[lead] === "-D" ? 2 : 1;
  if (args[lead] === "--") lead++;
  const rest = args.slice(lead);
  const firstOption = rest.findIndex(findStartExpression);
  const roots = firstOption < 0 ? rest : rest.slice(0, firstOption);
  const actions = findActions(args);
  if (!actions.at.length) return ALLOW;
  // Start points read from a file are places the rules cannot tell.
  if (actions.files0) return ask("find deletes or runs commands at start points read from a file");
  for (const r of roots.length ? roots : ["."]) {
    const p = resolveWord(r, scope);
    if (isPiFile(p, scope)) return piAsk(`find deletes or runs commands in Pi's own files: ${r}`);
    if (!isLocal(p, scope)) return outside(`find deletes or runs commands outside the working directory: ${r}`, p);
    // (Round 57, Opus: a start point in a .git directory, where git finds hooks and config.)
    if (/(^|\/)\.git(\/|$)/.test(p ?? r)) return ask(`find deletes or runs commands in a .git directory: ${r}`);
  }
  // (Round 60, Opus: every action find runs, not only the first, each ending where find ends it:
  // at `;`, or at `+` straight after `{}`; `find . -exec true \; -exec rm -rf ~ \;`.)
  const execs = actions.at.filter((i) => /^-(exec|execdir|ok|okdir)$/.test(args[i]));
  if (!execs.length) return classify("find -delete or a -fprint write");
  let verdict = classify("find -exec");
  for (const exec of execs) {
    const end = args.findIndex((a, i) => i > exec && (a === ";" || (a === "+" && args[i - 1] === "{}")));
    // {} stands for a path under the search roots, which were checked above.
    // (Round 61, Opus: the `{}` before `+` is the command's last word, a path, `rm -rf {} +`.)
    const inner = args.slice(exec + 1, end < 0 ? undefined : end).map((a) => (a === "{}" ? "." : a));
    verdict = worst(verdict, simple({ argv: inner, out: [], dyn: inner.map((a) => /[$`]/.test(a)) }, scope, 1));
  }
  return verdict;
}

// Drops leading keywords, VAR=value assignments and wrappers such as `timeout 60` or `env`.
// Empty when nothing is left to run. With `only`, drops just the keywords and those wrappers
// (by exact name) and stops at an assignment.
// Keywords count only before any assignment (`x= done` runs a program called `done`), and
// assignments only before the program and as operands of `env` (`nice x=/a` runs `x=/a`). A loop
// header gives the command after its `do`, if it is on the same line. A wrapper option the rules
// do not know gives UNMODELLED.
function unwrap(words: string[], only?: Set<string>): string[] {
  const argv = [...words];
  const assignment = (word: string) => !only && ASSIGNMENT.test(word);
  let assigned = false;
  let wrapped = false;
  for (;;) {
    while (argv.length && ((!assigned && !wrapped && KEYWORDS.has(argv[0])) || (!wrapped && assignment(argv[0])))) assigned = assignment(argv.shift()!) || assigned;
    if (!argv.length) return [];
    if (!assigned && (argv[0] === "for" || argv[0] === "select")) {
      const body = argv.indexOf("do");
      return body < 0 ? [] : unwrap(argv.slice(body + 1), only);
    }
    // `done`, `fi`, `esac` and `in` close or continue a compound command; words after them are a
    // syntax error to bash.
    if (!assigned && NOOP_KEYWORDS.has(argv[0])) return argv.length === 1 || argv[0] === "in" ? [] : [UNMODELLED];
    const wrapper = only ? argv[0] : path.basename(argv[0]);
    if (!(only ?? WRAPPERS).has(wrapper)) return argv;
    argv.shift();
    wrapped = true;
    // `command -v name` looks a command up and runs nothing.
    if (wrapper === "command" && /^-[vV]$/.test(argv[0] ?? "")) return [];
    const table = WRAPPER_OPTIONS[wrapper] ?? {};
    // nice's old spelling of the adjustment, `nice -10`.
    while (wrapper === "nice" && /^--?\d+$/.test(argv[0] ?? "")) argv.shift();
    // env's `-` is -i.
    if (wrapper === "env" && argv[0] === "-") argv.shift();
    const k = leadingOptions(argv, table);
    if (k < 0) return [UNMODELLED];
    argv.splice(0, k);
    if (table.operand) {
      if (!table.operand.test(argv[0] ?? "")) return [UNMODELLED];
      argv.shift();
    }
    if (wrapper === "env") while (argv.length && assignment(argv[0])) argv.shift();
  }
}

// Where the output of a simple command comes from. Literal text is the agent's own: echo and
// printf without a variable or substitution, and cat of a heredoc.
function outputOrigin(cmd: Simple, scope: Scope): Origin {
  const [program = "", ...args] = unwrap(cmd.argv);
  const name = path.basename(program);
  // (Round 118, Opus: ssh's output too, `ssh host cat x > run.sh; sh run.sh`, now that ssh may go
  // to the model: the file form of `ssh ... | sh`.)
  if (name === "curl" || name === "wget" || name === "ssh") return "fetched";
  const literal = !cmd.expands && !args.some((a) => /[$`]/.test(a));
  if (literal && (name === "echo" || name === "printf" || (name === "cat" && cmd.heredoc && !operands(args).length))) return "authored";
  return args.some((a) => isFetched(a, scope)) ? "fetched" : "other";
}

function redirects(cmd: Simple, scope: Scope): Verdict {
  let verdict = ALLOW;
  const origin = cmd.out.length ? outputOrigin(cmd, scope) : "other";
  for (const target of cmd.out) {
    const p = resolveWord(target, scope);
    if (devSink(target, p)) continue;
    if (p && /^\/dev\//.test(p) && !inTmp(p)) return deny(`writes to the device ${target}`);
    if (isGuarded(p, scope)) verdict = worst(verdict, guardAsk("redirect overwrites the auto-mode guard's own files"));
    else if (isPiFile(p, scope)) verdict = worst(verdict, piAsk(`redirect writes Pi's own files: ${target}`));
    else if (!isLocal(p, scope)) verdict = worst(verdict, outside(`redirect writes outside the working directory: ${target}`, p));
    // Appending literal text to a file of the project makes it one the session wrote; any other
    // origin stays as it was.
    if (!(origin === "authored" && cmd.append?.includes(target))) note(p, origin, scope);
    else if (p && originOf(p, scope) === undefined) note(p, "authored", scope);
  }
  return verdict;
}

// Redirect targets are always checked by the built-in rules (allowedPaths is the way to open
// a directory). For the command itself a user rule replaces the built-in verdict.
function simple(cmd: Simple, scope: Scope, depth = 0): Verdict {
  const out = redirects(cmd, scope);
  if (out.action === "deny") return out;
  let builtin = command(cmd, scope, depth);
  // The pattern a confirm prompt offers, so the next call like it does not ask. An ask gets one
  // that is offered for the session only; a call the rules leave to a decider gets one that can
  // also be saved, because there the command itself is what decided, and the model only scored it.
  if (!builtin.locked && !builtin.firm && !builtin.pattern && !("dir" in builtin)) {
    const pattern = askPattern(unwrap(cmd.argv));
    if (pattern) builtin = { ...builtin, pattern, ...(builtin.action === "ask" ? { fromAsk: true } : {}) };
  }
  if (builtin.action === "deny" || builtin.locked) return worst(out, builtin);
  const mine = scope.rules && userVerdict(cmd.argv, scope.rules);
  if (mine) return worst(out, mine);
  if (scope.picked && !builtin.firm && allowedBy(cmd.argv, scope.picked)) return worst(out, ALLOW);
  return worst(out, builtin);
}

// Only the plain spellings are left to the option readers (`unreadSpelling`); any other asks. The
// readers still run, so a stronger verdict (a deny, a guarded file) or an ask of their own, with
// its reason and the folder it offers, is kept.
function command(cmd: Simple, scope: Scope, depth: number): Verdict {
  const verdict = commandRead(cmd, scope, depth);
  const argv = unwrap(cmd.argv);
  const unread = argv.length && argv[0] !== UNMODELLED ? unreadSpelling(path.basename(argv[0]), argv.slice(1)) : undefined;
  return unread ? worst(verdict, { ...ask(unread), spelling: true }) : verdict;
}

// The diff patch reads (rounds 60 to 63): the file names it holds, "none" where there is no diff
// the check can open (a pipe, a file not there yet), or "unreadable" where the call or the diff is
// one the reading here does not take whole. Read strictly (round 63, Opus: a tab after `---`, no
// space after `Index:`, two spaces in `diff --git`, a rename): a header-like line passes only in
// the one form read here, and a rename or a copy, which moves a file, is never read.
function patchDiff(args: string[], cmd: Simple, scope: Scope): string[] | "none" | "unreadable" {
  let src: string | undefined;
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    // (Round 61, Opus: getopt takes any prefix, `--inp=d.diff`: a spelling other than these.)
    if (/^--i/.test(a) && !/^--input(=|$)/.test(a)) return "unreadable";
    if (a === "-i" || a === "--input") src = args[k + 1];
    else if (/^--input=/.test(a)) src = a.slice(8);
    else if (/^-[lcenuNREZTbtfsv]*i./.test(a) && !a.startsWith("--")) src = a.slice(a.indexOf("i") + 1);
  }
  // (Round 62, Sol: bash gives the last input redirect; several are no reading.)
  if (src === undefined && (cmd.in ?? []).length > 1) return "unreadable";
  if (src === undefined) src = (cmd.in ?? [])[0];
  if (src === undefined) {
    // patch [options] [originalfile [patchfile]]: the operands past the options' values; a glob
    // before the patchfile may stand for several words, which moves it (an over-ask).
    const ops: string[] = [];
    for (let k = 0; k < args.length; k++) {
      const a = args[k];
      if (a === "--") { ops.push(...args.slice(k + 1)); break; }
      if (a.startsWith("--")) {
        if (!a.includes("=") && ["--suffix", "--prefix", "--basename-prefix", "--directory", "--ifdef", "--fuzz", "--get", "--input", "--output", "--strip", "--reject-file", "--version-control", "--debug", "--quoting-style", "--reject-format", "--merge"].some((o) => a.length >= 4 && o.startsWith(a))) k++;
        continue;
      }
      if (a.startsWith("-") && a !== "-") {
        if (/^-[lcenuNREZTbtfsv]*[zBYdDFgiopVrx]$/.test(a)) k++;
        continue;
      }
      ops.push(a);
    }
    if (ops.length >= 2) {
      if (/[*?[{]/.test(ops[0])) return "unreadable";
      src = ops[1];
    }
  }
  if (src === undefined || src === "-") return "none";
  if (/[$`*?[]/.test(src)) return "unreadable";
  const file = resolveWord(src, scope);
  if (!file) return "unreadable";
  let text: string;
  try {
    const st = fs.statSync(file);
    if (!st.isFile()) return "unreadable";
    if (st.size > 4 << 20) return "unreadable";
    text = fs.readFileSync(file, "latin1");
  } catch {
    return "none";
  }
  const out: string[] = [];
  for (const line of text.split("\n")) {
    const l = line.replace(/^[ \t]+/, "").replace(/\r$/, "");
    if (/^(rename|copy) /.test(l)) return "unreadable";
    if (/^\*{4,}$/.test(l)) continue; // a context diff's hunk separator
    if (/^(?:---|\+\+\+|\*\*\*)/.test(l)) {
      const m = /^(?:---|\+\+\+|\*\*\*) ([^\s"\\][^\t"\\]*)(?:\t.*)?$/.exec(l);
      if (!m) return "unreadable";
      if (m[1].trim() !== "/dev/null") out.push(m[1].trim(), m[1].trim().split(/\s+/)[0]);
      continue;
    }
    if (/^Index:/.test(l)) {
      const m = /^Index: ([^\s"\\][^\t"\\]*)$/.exec(l);
      if (!m) return "unreadable";
      out.push(m[1].trim(), m[1].trim().split(/\s+/)[0]);
      continue;
    }
    if (/^diff /.test(l)) {
      const g = /^diff --git ([^\s"\\]+) ([^\s"\\]+)$/.exec(l);
      if (g) out.push(g[1], g[2]);
      else if (/^diff --git/.test(l) || /["\\]/.test(l)) return "unreadable";
    }
  }
  return out;
}
// (Review 8, rounds 25-32: the compiler words the checks cannot read as the compiler does, see commandRead. Round
// 33, Opus, Sol: shared with guard.ts, where a make variable's value and `go tool cgo --` hand gcc its words.)
const COMPILER_LONG_PLAIN = /^--(version|help|verbose|std=[\w+]+)$/;
const WL_PLAIN = /^-Wl(,(-z,[\w=-]+|-z[\w=-]+|-rpath[,=][^,]*|--as-needed|--no-as-needed|-O\d|--gc-sections|-s|--strip-all|--strip-debug|--export-dynamic|-E|-Bstatic|-Bdynamic|--build-id(=\w+)?|-soname[,=][\w.+-]+|--no-undefined|--start-group|--end-group|--enable-new-dtags|--disable-new-dtags|-pie|--hash-style=\w+))+$/;
export function compilerWordUnread(args: string[]): number {
  return args.findIndex((a, k) => /^-(include|imacros)/.test(a) || /^--(include|imacros)(=|$)/.test(a) || /^-X|^-Wp,/.test(a) || (/^-W[a-z],|^--for-(linker|assembler)/.test(a) && /include|imacros/.test(a)) || a.includes("@") || (a.startsWith("--") && !COMPILER_LONG_PLAIN.test(a)) || /^-l(:|$)|^-T/.test(a) || (/^-Wl,/.test(a) && !WL_PLAIN.test(a)) || /^-L/.test(a) || (/^-l./.test(a) && /\/|^=/.test(a.slice(2))) || (a === "-l" && /\/|^=/.test(args[k + 1] ?? "")) || /^--?resource-dir/.test(a) || /^--?i?vfsoverlay/.test(a) || APPLE_LINK_WORD.test(a) || /^-f(no-)?(modules?|implicit-module|cxx-modules|prebuilt-module|module-)/.test(a));
}
// (Round 45, Opus, Sol: with modules on, clang loads module maps it finds beside any header, the includer's own
// directory and a named map's private sibling among them: any `-fmodule…` word, `-fimplicit-module-maps`,
// `-fcxx-modules` and `-fprebuilt-module-path` are the decider's, closed bluntly.)
// (Round 38, Sol: for an Apple target clang looks a framework up along `-F`, `clang -target x86_64-apple-darwin
// -fuse-ld=lld -Fsub -framework Foo main.c` read `sub/Foo.framework/Foo`, a link to a credential: any `-F` word, the
// framework and library forms of Apple's linker, its file options and any option with an `_` in its name
// (`-force_load`, `-exported_symbols_list`, `-order_file`) are the decider's.)
const APPLE_LINK_WORD = /^-F|^-(weak_|needed_|reexport_)?framework|^-(weak|needed|reexport|lazy|hidden)[-_]l|^-filelist|^-(sect|seg)create|^-syslibroot|^-[a-z]+_[a-z_]*/;
// (Round 34, Opus: gcc includes `stdc-predef.h` before every file and looks it up along the bracket chain, `-I`,
// `-isystem`, `-idirafter`, `-iprefix` and `-isysroot`'s `usr/include`: `gcc -I. -E main.c` with `./stdc-predef.h` a
// link to a credential printed it (reproduced with gcc 14). The maintainer's decision: a fixed-name read, as for a
// library. Where a compile names such a directory, one built at run time or by a pattern, unreadable, or holding an
// entry named `stdc-predef.h` is the decider's, and so is any `-isysroot`. Returns the reason, or undefined.)
export function includeDirsUnread(args: string[], cwd: string | undefined): string | undefined {
  const dirs: string[] = [];
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (/^-isysroot/.test(a)) return `${a}: a sysroot whose usr/include the compiler searches`;
    // (Round 35, Opus and Sol: `-iprefix pre/ -iwithprefixbefore x` searches `pre/x`, a directory neither word names,
    // and clang's `-iwithsysroot`, `-isystem-after`, `-iframework` and `-cxx-isystem` add more: past these four plain
    // spellings, any `-i` word is the decider's.)
    if (/^-cxx-isystem/.test(a)) return `${a}: an include directory the check does not follow`;
    const m = /^(-I|-isystem|-idirafter|-iquote)(.*)$/.exec(a);
    if (!m) {
      if (/^-i/.test(a)) return `${a}: an include directory the check does not follow`;
      continue;
    }
    if (m[2] === "") {
      const v = args[++k] ?? "";
      if (/^[-=]/.test(v)) return `${a} ${v}: an include directory the check does not follow`;
      dirs.push(v);
    } else if (/^[-=]/.test(m[2])) return `${a}: an include directory the check does not follow`;
    // (Round 36, Opus: gcc reads a leading `=` as the sysroot, or with none set as part of the name, `-I=inc`
    // searched a directory named `=inc` while the check read `inc` (reproduced with gcc 14): such a value is the
    // decider's.)
    else dirs.push(m[2]);
  }
  for (const d of dirs) {
    if (d === "" || /[$`*?[{~]/.test(d) || cwd === undefined) return `an include directory named at run time or by a pattern`;
    // (Round 35, Opus and Sol: `gcc -Ilnk/.. -E main.c` searches the parent of where `lnk` points, but a path read by
    // its spelling looks beside `lnk`: a directory that goes through a link or up with `..` is the decider's.)
    if (d.split("/").includes("..") || walkCrossesLink(cwd, d) !== false) return `${d}: an include directory reached through a link or \`..\`, which the check does not follow`;
    // (Round 44, Opus's note: clang's `-fmodules` loads a module map it finds beside a header, and quotes its lines in a
    // parse error: those fixed names are read as `stdc-predef.h` is.)
    for (const name of ["stdc-predef.h", "module.modulemap", "module.map", "module.private.modulemap"]) {
      try {
        fs.lstatSync(path.join(path.resolve(cwd, d), name));
        return `${d} holds ${name}, which the compiler may read without naming it`;
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code !== "ENOENT" && code !== "ENOTDIR") return `${d}: an include directory the check cannot read`;
      }
    }
  }
  return undefined;
}
// (Round 34, Sol: cargo clippy, rustc and rustdoc hand rustc the words after `--`: the rustc checks below, shared.)
// (Round 49, Mythos's note: a `--target` naming a JSON spec file, which can name the linker, is the decider's.)
export function rustcTargetUnread(a: string, next: string | undefined): boolean {
  return (a === "--target" && /[\/.]/.test(next ?? "")) || (/^--target=/.test(a) && /[\/.]/.test(a.slice(9)));
}
export function rustcWordUnread(args: string[]): number {
  return args.findIndex((a, k) => /^-L/.test(a) || (a === "-l" && /[\/:+]|^=/.test(args[k + 1] ?? "")) || (/^-l./.test(a) && /[\/:+]|^=/.test(a.slice(2))) || a.startsWith("@") || /^--sysroot/.test(a) || rustcTargetUnread(a, args[k + 1]) || rustcCodegenUnread(a, args[k + 1]));
}
// (Round 33, Opus: rustc's `-C` keys reach the linker and the code generator, `-C linker-plugin-lto=sub/x.so` loaded a
// plugin through GNU ld (reproduced): only these plain keys pass, `-C linker`, `link-arg(s)` and the rest are the
// decider's or asked by the guard.)
const RUSTC_C_PLAIN = /^(opt-level|debuginfo|target-cpu|target-feature|codegen-units|lto|panic|strip|overflow-checks|debug-assertions|relocation-model|code-model|force-frame-pointers|force-unwind-tables|prefer-dynamic|rpath|split-debuginfo|symbol-mangling-version|metadata|extra-filename|embed-bitcode|no-redzone|soft-float|inline-threshold)(=[\w.,+-]*)?$/;
function rustcCodegenUnread(a: string, next: string | undefined): boolean {
  const v = a === "-C" || a === "--codegen" ? next ?? "" : /^-C./.test(a) ? a.slice(2) : /^--codegen=/.test(a) ? a.slice(10) : undefined;
  return v !== undefined && !RUSTC_C_PLAIN.test(v);
}
function commandRead(cmd: Simple, scope: Scope, depth: number): Verdict {
  let verdict = ALLOW;
  const argv = unwrap(cmd.argv);
  if (argv[0] === UNMODELLED) return classify("shell syntax or a wrapper option the rules do not model");
  // Variables set for the program or in the shell: those that can change what runs go to the decider.
  const set = variablesSet(cmd, argv);
  if (typeof set === "string") verdict = classify(set);
  else {
    const problem = set.map(([n, v, how]) => variableProblem(n, v, how, scope)).find(Boolean);
    if (problem) verdict = classify(problem);
  }
  if (!argv.length) return verdict;

  // (Round 293, Opus: pytest's other names, `py.test`, `pytest-3`, are not read as pytest, which would pass them by
  // guard.ts's pytest checks: they stay unknown programs, the decider's.)
  const name = path.basename(argv[0]);
  const args = argv.slice(1);
  // The words of `argv` that the shell expands before the program sees them.
  const offset = cmd.argv.length - argv.length;
  const dyn = (k: number) => cmd.dyn?.[offset + 1 + k] ?? /[$`]/.test(args[k] ?? "");
  const globAt = (k: number) => !!cmd.glob?.[offset + 1 + k];
  // A file filter can import more jq modules. Their contents and search paths are not read by
  // this check, so they go to the decider. Keep the project credential scan for known links too.
  const jqLoads = name === "jq" && args.some((a) => /^-[^-]*[fL]|^--(from-file|library-path)(=|$)/.test(a) || JQ_BOUND_FILE.test(a) || /\b(import|include)\b/.test(a));
  if (jqLoads) verdict = worst(verdict, classify("jq reads filters, modules or bound files whose file resolution the check does not fully model"));
  if (name === "jq" && !(args.length === 1 && /^(--version|--help|-V|-h)$/.test(args[0]))) {
    const startup = path.join(HOME, ".jq");
    const secret = secretIn(startup, scope, true, true);
    if (secret) verdict = worst(verdict, criticalAsk(`jq reads a credential through its startup file: ${secret}`));
    else {
      try {
        fs.lstatSync(startup);
        verdict = worst(verdict, classify("jq reads a startup file whose imports the check does not follow"));
      } catch (e) {
        if (!/^(ENOENT|ENOTDIR)$/.test((e as NodeJS.ErrnoException).code ?? "")) verdict = worst(verdict, classify("jq's startup file cannot be checked"));
      }
    }
  }
  // (Review 8, round 60, Opus: the project walk, once, before every return below, a runner's option the rules do not
  // model, `uv run --refresh pytest`, a pnpm selector, `bundle exec --keep-file-descriptors`, meson's own commands, with
  // a linked `pyproject.toml`, `Gemfile` or `meson.build`, made the firm ask a model's call; a tool run as a module,
  // `python -m pytest`, too.)
  {
    // (Round 61, Opus: and node's test runner, which runs a test file that is a link to a credential and prints it,
    // `node --test` with `test/b.test.js -> ../conf/.env` (reproduced with node 24); and `python -m compileall`, which
    // quotes the file it cannot compile.)
    // (Round 66, Opus's note: past the runner's own options, `node --no-warnings --test`, `python3 -u -m pytest`.)
    // (Round 67, Opus, Sol: an option's separate value before them too, `python3 -W default -m pytest`, `node
    // --test-reporter spec --test`: wherever they stand, an over-ask only where the walk finds a link to a credential.)
    // (Round 68, Opus's note: and `-m` in a cluster or with its module attached, `-Im pytest`, `-mpytest`; `--test=true`.)
    const MODULE_TOOL = /^(pytest|unittest|ruff|mypy|black|isort|build|compileall)$/;
    const moduleAt = (a: string, k: number): [string, number] | undefined => {
      const c = /^-([A-Za-z]*)m(.*)$/.exec(a);
      return c ? (c[2] ? [c[2], k + 1] : [args[k + 1] ?? "", k + 2]) : undefined;
    };
    const m = /^python3?(\.\d+)?$/.test(name) ? args.findIndex((a, k) => MODULE_TOOL.test(moduleAt(a, k)?.[0] ?? "")) : -1;
    const asModule = m >= 0;
    const [moduleName, moduleRest] = asModule ? moduleAt(args[m], m)! : ["", 0];
    const t = name === "node" ? args.findIndex((a) => a === "--test" || a.startsWith("--test=")) : -1;
    const nodeTest = t >= 0;
    // (Round 66, Opus: and ripgrep and fd, which read `.gitignore`, `.ignore` and `.rgignore` or `.fdignore` in every
    // directory they search and up to the repository's top, through a link, and print a line that is no glob whole,
    // `rg -n TODO src` with `.gitignore -> ../sib/.env` (reproduced with rg 14.1.1).)
    const searcher = /^(rg|fd|fdfind|tokei)$/.test(name);
    // (Round 75, Opus: a searcher's own redirect into a file is opened before it runs, `rg -n TODO > .gitignore`: a tree
    // change for it, alone in its call too.)
    const ownOut = searcher && cmd.out.some((t) => !/^\/dev\/(null|stdout|stderr|tty|fd\/\d+)$/.test(t));
    const walk = PROJECT_TOOLS.has(name) || searcher || jqLoads ? projectToolWalk(name, args, ownOut ? { ...scope, treeChanged: true } : scope, dyn, globAt) : asModule ? projectToolWalk(`${name} -m ${moduleName}`, args.slice(moduleRest), scope, (k) => dyn(k + moduleRest), (k) => globAt(k + moduleRest)) : nodeTest ? projectToolWalk("node --test", args.slice(t + 1), scope, (k) => dyn(k + t + 1), (k) => globAt(k + t + 1)) : undefined;
    if (walk) verdict = worst(verdict, walk);
    // (Review 8, round 92, Opus: and above the project too, where cargo looks for a workspace root, rustup for
    // `rust-toolchain`, go for `go.work`, up to `/`: `../Cargo.toml -> ../certs/.env` had `cargo build` quote it, and
    // `../rust-toolchain` had `rustc --version` (reproduced with cargo and rustup).)
    const rustup = /^(rustc|rustdoc|rustfmt|cargo(-[a-z]+)?|clippy-driver|rust-gdb|rust-gdbgui|rust-lldb|rust-analyzer|rls)$/.test(name);
    if (PROJECT_TOOLS.has(name) || asModule || nodeTest || rustup) {
      const above = defaultFileAbove(scope, /^(npm|npx|pnpm|pnpx|yarn|bun|bunx|deno)$/.test(name));
      if (above) verdict = worst(verdict, above);
    }
  }
  // (Review 8, round 1, Opus: a word built at run time that also holds a `$` that is text, `'t/sub/$id'"$U".test.ts`,
  // is read with both emptied, where bash keeps the literal one, a file named `$id.test.ts` linked out of the project:
  // a project tool's such word is the decider's.)
  if (PROJECT_TOOLS.has(name) && args.some((_, k) => dyn(k) && !!cmd.litDollar?.[offset + 1 + k])) verdict = worst(verdict, classify(`${name} is given a word that joins a literal \`$\` to a value built at run time, which the check cannot read as bash makes it`));
  // (Round 5, Opus: git's and tar's `-C` that the check cannot place, a value built at run time or a `~user`, leaves
  // where their operands are read unknown: the decider's.)
  // (Round 6, Sol: and a `-C` value holding a `$` that is text, `git -C '$PWD/literal'`, which the reading would fill in.)
  // (Only where tar reads files from there: a mode that adds files, create, append, update or concatenate; an
  // extraction, `tar xf a.tar -C s*`, reads its archive where the call stands.)
  const tarAdds = name === "tar" && args.some((a, k) => /^--(create|append|update|catenate|concatenate)$/.test(a) || (/^-[A-Za-z]+$/.test(a) && /[cruA]/.test(a) && !/^-C/.test(a)) || (k === 0 && /^[A-Za-z]+$/.test(a) && /[cruA]/.test(a)));
  // (Round 7, Opus, Sol, closed bluntly as tar's directory spellings kept circling (rounds 4-7): where tar adds files,
  // only a separate `-C dir`, `--directory dir` or `--directory=dir` is read; a cluster holding `C`, an attached
  // `-Cdir` or an old-style first word holding `C`, `tar cC sub k/f`, `tar -cvC '$PWD/x'`, reproduced with GNU tar, is
  // the decider's.)
  // (Round 10, Opus, Sol: and a `-C` or `--directory` that may be another option's value, or whose value may be an
  // option, `tar --exclude -C -C sub/a/b ...`, reproduced with GNU tar: the decider's.)
  // (Round 11, Sol: and an attached `--directory=...` or `-Cdir` after such an option, `tar --exclude --directory=sub -C ...`.)
  if (tarAdds && args.some((a, k) => (a === "-C" || a === "--directory" || /^--directory=/.test(a) || /^-C./.test(a)) && ((/^--[^=]+$/.test(args[k - 1] ?? "") || /^-[A-Za-z]*[fbFgHKLNTVXC]$/.test(args[k - 1] ?? "")) || ((a === "-C" || a === "--directory") && (args[k + 1] ?? "").startsWith("-"))))) verdict = worst(verdict, classify(`tar adds files after a -C that another option may take as its value`));
  if (tarAdds && args.some((a, k) => (/^-[A-Za-z]*C/.test(a) && a !== "-C") || (k === 0 && /^[A-Za-z]+$/.test(a) && a.includes("C")))) verdict = worst(verdict, classify(`tar adds files after a directory move spelled in a form the check does not place`));
  if ((name === "git" || tarAdds) && args.some((a, k) => !!cmd.litDollar?.[offset + 1 + k] && (/^(-C|--directory)(=?).+/.test(a) || /^(-C|--directory)$/.test(args[k - 1] ?? "")))) verdict = worst(verdict, classify(`${name} moves with -C to a directory spelled with a literal \`$\`, which the check cannot place`));
  if ((name === "git" || tarAdds) && movedDirs(name, args, scope).unplaced) verdict = worst(verdict, classify(`${name} moves with -C to a directory the check cannot place, before it reads its operands`));
  // (Review 8, round 23, Mythos: the moved re-read places a word as it stands, so one it cannot place, a literal or
  // run-time `$`, `git -C src diff --no-index '$id/hosts.yml' /dev/null` with `src/$id` a link out, or a glob bash
  // expands where the call stands, `tar -C src -czf o.tgz */hosts.yml` with `src/config` a link out (reproduced with
  // git and GNU tar), read as no credential: beside a git or tar `-C`, any other word holding `$`, a backtick or a
  // glob is the decider's (accepted over-ask: `git -C sub grep 'x$'`, `tar -C dist -czf x.tgz *`).)
  // (Review 8, round 25, Mythos: gcc and clang look a forced include up along the include chain too, `gcc -Isub/a/b
  // -include k/known -E main.c` with `sub/a/b/k` a link to ~/.ssh printed it (reproduced with gcc 14), where the
  // check reads it only where the call stands: a compiler, behind ccache too, given `-include`, `-imacros` or
  // `--include` in any spelling, `-Wp,` and `-Xpreprocessor` included, or a response file, `@opts`, that may hold
  // them, is the decider's.)
  // (Round 28, Opus, Sol, closed bluntly: gcc takes any unique prefix of a long option with its value as the next word,
  // `--imacr k/known`, `--pref x/`, `--spe x/s.specs`, `--for-l -plugin=x/p.so` (reproduced with gcc 14), and clang a
  // value joined with no `=`, `--includek/known`: any long option but these plain ones is the decider's (accepted
  // over-ask: `--include-directory=dir`).)
  // (Round 29, Opus: and the linker looks a file up along `-L`, `gcc -Lsub/a/b -Wl,-b,binary -l:k/hosts.yml` linked a
  // linked credential's bytes into the program (reproduced with gcc 14 and GNU ld), `-Wl,-T,k/x` a script: any `-l:`
  // or `-T` word, and any `-Wl,` word but these plain linker flags, is the decider's.)
  const compiler = /^(gcc|g\+\+|cc|c\+\+|clang|clang\+\+)(-\d+(\.\d+)*)?$/;
  if ((compiler.test(name) || (name === "ccache" && compiler.test(path.basename(args.find((a) => !a.startsWith("-")) ?? "")))) && compilerWordUnread(args) >= 0) verdict = worst(verdict, classify(`${name} ${args[compilerWordUnread(args)]}: a forced include, a response file, a library search path or a word it hands to another stage, which the check does not read as that stage does`));
  // (Round 30, Opus: gcc takes `-l` with its value as the next word, `gcc -Lsub/a/b -l :g/hosts.yml`, and rustc's
  // `+verbatim` modifier hands the linker the same `-l:` lookup along `-L`, `rustc -L sub/a/b -l
  // static:+verbatim=g/hosts.yml main.rs` (both reproduced, lld printing the file's line): a compiler's separate `-l`
  // (above), and a rustc `-l` value holding a `:` or a `+`, are the decider's.)
  if (name === "rustc" && args.some((a, k) => (a === "-l" && /[:+]/.test(args[k + 1] ?? "")) || (/^-l./.test(a) && /[:+]/.test(a.slice(2))))) verdict = worst(verdict, classify(`rustc -l with a modifier, which hands the linker a file it looks up along -L, where the check does not read it`));
  // (Round 31, Opus, Sol: and a plain `-lNAME` looks `libNAME.so`/`.a` up along `-L` too, `gcc -fuse-ld=lld -Lsub/a/b
  // -lenv` with `sub/a/b/libenv.so` a link to a `.env` printed it (reproduced with lld), and rustc's `-L dir -l env`.)
  // (Round 32, Opus, Sol: the driver links `-lc` and `-lgcc` with no `-l` named, `gcc -Lsub/a/b -o app main.c` with
  // `sub/a/b/libc.so` a link; `-L=dir` is `dir` under an empty sysroot; `-lfoo/bar` is looked up below `-L`; and
  // `rustc @args.txt` ran a linker (all reproduced). The maintainer's decision, closing the class bluntly: on a
  // compiler, behind ccache too, and on rustc, any `-L` word, any `-l` value holding `/` or starting with `=`, and a
  // rustc argument file, `@file`, are the decider's (accepted over-ask: `gcc -Llibs -lfoo`). And clang's
  // `-resource-dir`, whose fixed names it reads.)
  if (compiler.test(name) || name === "ccache" || name === "rustc") {
    const libWord = args.findIndex((a, k) => /^-L/.test(a) || (/^-l./.test(a) && /\/|^=/.test(a.slice(2))) || (a === "-l" && /\/|^=/.test(args[k + 1] ?? "")) || (name === "rustc" && (a.startsWith("@") || /^--sysroot/.test(a) || rustcTargetUnread(a, args[k + 1]) || rustcCodegenUnread(a, args[k + 1]))));
    const includes = name === "rustc" ? undefined : includeDirsUnread(name === "ccache" ? args.slice(1) : args, scope.cwd);
    if (includes) verdict = worst(verdict, classify(`${name} ${includes}`));
    if (libWord >= 0) verdict = worst(verdict, classify(`${name} ${args[libWord]}: a library search path, a library named by a path, an argument file, a sysroot or a codegen option, which the linker reads or runs where the check does not`));
    if (name !== "rustc" && args.some((a) => /^--?resource-dir/.test(a))) verdict = worst(verdict, classify(`${name} -resource-dir names a directory whose fixed files it reads`));
  }
  // (Round 25, Mythos's note: shred copies its `--random-source` file's bytes into its target, a names-only tool
  // otherwise: the decider's.)
  // (Round 26, Opus, Sol: and `-Wp,--include=k/known`, `-Wp,@opts`, reproduced with gcc 14: any `-Wp,` or
  // `-Xpreprocessor` word, and a `-W?,` word naming an include or a response file; and shred's option built at run
  // time, `opt=--random-source=.env; shred "$opt" a.txt`: any shred word built at run time.)
  // (Round 27, Opus, closed bluntly as the compiler's pass-through spellings kept circling (rounds 25-27): clang's
  // joined `-Xclang=-include`, `-Xclang=-load`, and gcc's `--for-linker=@opts`: any `-X…` word, any `-Wp,` word, a
  // `-W?,` or `--for-linker`/`--for-assembler` word naming an include, and any word holding `@` are the decider's
  // (accepted over-ask: `-Xlinker -O1`); a plain linker flag, `-Wl,-z,relro`, keeps its reading.)
  if (name === "shred" && args.some((a, k) => a.startsWith("--ra") || dyn(k))) verdict = worst(verdict, classify(`shred is given --random-source, whose file's bytes it copies into its target, or a word built at run time that may be it`));
  if ((name === "git" || tarAdds) && movedDirs(name, args, scope).dirs.length > 0 && args.some((a, k) => !/^(-C|--directory)$/.test(args[k - 1] ?? "") && !/^(-C|--directory=)/.test(a) && (/[$`*?[]/.test(a) || dyn(k)))) verdict = worst(verdict, classify(`${name} moves with -C before it reads a word the check cannot place there`));
  // (Round 4, Sol: and a literal `$name` whose name the call sets, `id=local; go run 't/sub/$id.go'`, which the place
  // reading would fill in.)
  // (Round 5, Opus: and `HOME`, which the guard fills in too.)
  // (Round 8, Opus, Sol: and any name the checks fill in, the environment's too, `cargo run -- --config='k/$USER'`, and
  // for a tool run as `python -m`, `python3 -m pytest 't/sub/$HOME.py'`: a literal `$NAME` in a project tool's word
  // whose name the checks would fill in is the decider's; one they leave as text, `'$ORIGIN'`, `'-X main.v=$v'`, is
  // read as it stands.)
  const toolCall = PROJECT_TOOLS.has(name) || (/^python3?(\.\d+)?$/.test(name) && args[0] === "-m");
  const filledIn = (n: string) => n === "PWD" || n === "HOME" || !!scope.vars?.has(n) || process.env[n] !== undefined;
  // (Round 9, Sol, Opus: and a literal `${`, whose braces the value reading trims, `--config='t/sub/${id}'`; and the
  // program word itself, of any program, `'$PWD/node_modules/.bin/prettier'` run through a link named `$PWD`,
  // reproduced in bash.)
  const litName = (a: string) => a.includes("${") || [...a.matchAll(/\$\{?([A-Za-z_]\w*)/g)].some((m) => filledIn(m[1]));
  if (!!cmd.litDollar?.[offset] && litName(argv[0])) verdict = worst(verdict, classify(`runs ${argv[0]}, a literal \`$\` name the checks would read filled in`));
  if (toolCall && args.some((a, k) => !!cmd.litDollar?.[offset + 1 + k] && litName(a))) verdict = worst(verdict, classify(`${name} is given a literal \`$\` name, which the checks would read filled in`));
  // The same command with fewer words at the front, keeping what is known of each word.
  const tail = (inner: string[], extra: boolean[] = []): Simple => ({ argv: [...inner, ...extra.map(() => "$()")], out: [], dyn: [...inner.map((_, k) => cmd.dyn?.[cmd.argv.length - inner.length + k] ?? /[$`]/.test(inner[k])), ...extra], glob: inner.map((_, k) => cmd.glob?.[cmd.argv.length - inner.length + k] ?? false), litDollar: inner.map((_, k) => cmd.litDollar?.[cmd.argv.length - inner.length + k] ?? false), next: cmd.next, nested: cmd.nested });

  if (["case", "function", "select", "source", ".", "trap", "alias"].includes(name)) return worst(verdict, classify(`shell ${name}`));
  if (/^mkfs(\.|$)/.test(name) || name === "wipefs") return deny(`${name} formats a disk`);

  // The guard's own files: only read-only commands may name them.
  if (!READ_ONLY.has(name) && args.some((a) => isGuarded(resolveWord(a.replace(/^[^=]*=/, ""), scope), scope))) {
    verdict = worst(verdict, guardAsk(`${name} touches the auto-mode guard's own files`));
  }
  const secret = credentialRead(name, args, cmd, scope);
  if (secret) verdict = worst(verdict, criticalAsk(`${name} reads a credential file: ${secret}`));
  // A reader whose file is named by an expansion could be reading anything, a credential included.
  else {
    const unknown = readsExpansion(name, args, dyn, cmd, scope);
    if (unknown) verdict = worst(verdict, unknown.includes("credential") ? criticalAsk(unknown) : classify(unknown));
  }
  // Pi's package commands change its settings and what code every session loads.
  if (name === "pi" && ["install", "remove", "uninstall", "update", "config"].includes(args[0])) verdict = worst(verdict, piAsk(`pi ${args[0]} changes Pi's own setup`));
  // A program named by its path is the tool its name says only in a system directory or in the
  // project (`.venv/bin/pip`, `node_modules/.bin/tsc`): /tmp/file is not file(1), /opt/x/ls not
  // ls, and a file this session wrote or downloaded is what it holds. Elsewhere it must be a file
  // the rules let run, and then the rules for its name apply as well.
  if (argv[0].includes("/")) {
    const word = expandVars(argv[0], scope);
    const p = resolveWord(argv[0], scope);
    const absolute = path.isAbsolute(word) ? path.normalize(word) : p;
    const known = !!p && originOf(p, scope) === undefined && ((!!absolute && SYSTEM_BIN.has(path.dirname(absolute))) || (isLocal(p, scope) && !inTmp(p)));
    if (!known) {
      const own = runFile(argv[0], args, scope) ?? classify(`runs ${argv[0]}`);
      if (own.action !== "allow") return worst(verdict, own);
    }
  }

  if (name === "sudo" || name === "doas") {
    const inner = afterFlags(args, /^-[ugCDhpRrTU]$/);
    return worst(verdict, criticalAsk(`${name} runs as root`), inner.length ? simple(tail(inner), scope, depth + 1) : ALLOW);
  }
  // (Project review 7, the maintainer's decision: ssh with only harmless options of its own (none
  // that runs a command here or forwards a port: ProxyCommand, LocalCommand, -F, -L, -R, -D, -w)
  // and a remote command is the model's to judge, as a project script is; with the model off it
  // asks as before. An interactive login, a config file or another option still asks.)
  // (Round 116, Opus: not where its output feeds another command or is read as a file, `ssh host
  // 'cd d; cat x' | sh`, `bash <(ssh host cat x)`: the lexical pipe-to-shell check cannot read those.)
  // (Round 122, Opus: nor where it sends local data the model cannot read: a word built at run
  // time anywhere in its words, `ssh host ./deploy.sh "$TOKEN"`, or its input, `< notes.txt`,
  // `<<< "$KEY"`, a here-document; `< /dev/null` sends nothing.)
  // (Round 138, Neon: a glob after the target is expanded here, `ssh host echo *`: local names sent.)
  // (Round 161, Neon: and a `~` there, which bash expands here, `ssh host echo ~root`.)
  const sshSends = !!cmd.heredoc || (cmd.in ?? []).some((f) => f !== "/dev/null") || (cmd.dyn ?? []).some(Boolean) || (cmd.glob ?? []).some(Boolean) || args.some((w) => /^~|[=:]~/.test(w));
  if (name === "ssh" && cmd.next !== "|" && !cmd.nested && !scope.inCode && !sshSends && sshForModel(args, (k) => !!cmd.dyn?.[offset + 1 + k] || !!cmd.glob?.[offset + 1 + k])) return worst(verdict, classify("ssh runs a command on a remote host"));
  if (ALWAYS_ASK[name]) return worst(verdict, (name === "su" || name === "pkexec" ? criticalAsk : ask)(`${name} ${ALWAYS_ASK[name]}`));
  // (Round 3, Opus: git's credential helpers run as programs print stored passwords too.)
  if (/^git-credential/.test(name)) return worst(verdict, criticalAsk(`${name} prints or changes stored passwords`));
  // (opencode-automode: a lone `-h` or `-V` is an option of many programs, hashall to a shell,
  // verbose to vim, after which they read standard input; only the programs these rules know (read
  // only, dev tools, tools with subcommands, runners, interpreters) take it as help or a version
  // here. `--help` and `--version` stay.)
  // (Round 291, Sol, Opus: but not for a project tool in a session with no project root, where `ctest -V` runs
  // tests, `pytest --help` the folder's conftest.py and `cargo --version` its toolchain; those go on to
  // projectToolPlaces, which keeps only npm's and pnpm's version.)
  // (Round 292, Opus, Sol, closed bluntly: nor for a test runner the link walk covers, where `pytest --help` imports
  // the conftest.py a link out holds past the walk, nor for a program the rules do not know (`py.test --help`): the
  // shortcut is for the programs the rules know, a project tool only in a project and no such test runner, and with
  // no project root only npm's and pnpm's `--version`.)
  // (Round 293, Sol: and a project tool's only after its places are read, `cd ../outside && ctest -V` runs tests
  // there, ctest's `-V` being verbose.)
  // (Round 294, Opus: a runner known only as one takes the long words alone, `bundle -V` being Bundler's verbose,
  // which installs.)
  if (args.length === 1 && /^(--version|--help|-V|-h)$/.test(args[0]) && (PROJECT_TOOLS.has(name) ? (scope.root ? !/^(pytest|jest|vitest|mocha|ava|tap)$/.test(name) && (name !== "bundle" || args[0].startsWith("--")) : /^(npm|pnpm)$/.test(name) && args[0] === "--version") : READ_ONLY.has(name) || !!SUBCOMMANDS[name] || INTERPRETERS.has(name) || (!!RUNNERS[name] && args[0].startsWith("--")))) {
    const places = PROJECT_TOOLS.has(name) ? projectToolPlaces(name, args, scope, dyn) : undefined;
    return places ? worst(verdict, places) : verdict;
  }

  // (Round 37, Mythos: declare and its kin read an assignment word again, `a=(...)` as a compound
  // assignment that expands what it holds, `declare -a 'a=($(cmd))'`. The parenthesised text is
  // read as commands; a value the outer shell expands is not modelled.)
  if (["declare", "typeset", "local", "readonly", "export"].includes(name)) {
    for (let k = 0; k < args.length; k++) {
      const m = /^[A-Za-z_]\w*(\[[^\]]*\])?\+?=(.*)$/s.exec(args[k]);
      if (!m) continue;
      if (dyn(k)) {
        verdict = worst(verdict, classify(`${name} of a value the shell expands, which ${name} reads again`));
        continue;
      }
      if (m[2].startsWith("(")) verdict = worst(verdict, classify(`${name} of a compound assignment`), evaluateParsed(parse(m[2].replace(/^\(|\)$/g, "")), { ...scope, inCode: true }, depth + 1));
    }
  }
  if (SHELLS.has(name)) return worst(verdict, shell(name, args, dyn, cmd, scope, depth));
  // eval runs its words joined, after the shell has expanded them: a variable in them is code
  // the rules cannot see.
  if (name === "eval") return worst(verdict, args.some((_, k) => dyn(k)) ? classify("eval of expanded text") : evaluateParsed(parse(args.join(" ")), { ...scope, inCode: true }, depth + 1));
  if (name === "set") {
    const problem = setProblem(args);
    if (problem) return worst(verdict, classify(problem));
  }
  if (name === "shopt" && args.includes("extglob") && args.some((a) => /^-[a-z]*s/.test(a))) return worst(verdict, classify("shopt -s extglob changes how later lines are read"));
  // test -v evaluates a subscript as arithmetic.
  if ((name === "test" || name === "[") && args.some((a, k) => args[k - 1] === "-v" && a.includes("["))) return worst(verdict, classify("test -v of a subscript, evaluated as arithmetic"));
  // `uv run pytest` and similar: the rest of the line is the command.
  if (RUNNERS[name]) {
    const lead = leadingOptions(args, LEAD_OPTIONS[name] ?? {});
    if (lead >= 0 && args[lead] === RUNNERS[name]) {
      const from = lead + 1;
      const k = leadingOptions(args, RUNNER_OPTIONS[name] ?? {}, from);
      if (k < 0) return worst(verdict, classify(`${name} ${RUNNERS[name]} with an option the rules do not model`));
      // (Round 196, Sol, closed bluntly: a selector, `pnpm exec -r pytest t.py`, `pnpm -w exec`, `--filter`,
      // runs the command in each package it picks, where its words name other files than the checks
      // read: the decider's.)
      const pnpmSel = (w: string) => /^-[^-]*[rwF]/.test(w) || /^--(recursive|parallel|sequential|workspace-root|filter|filter-prod)(=|$)/.test(w);
      if (name === "pnpm" && args.slice(0, k).some(pnpmSel)) return worst(verdict, classify(`pnpm ${RUNNERS[name]} with a selector runs the command in other packages, where the checks do not read its words`));
      // (Project review 6, Opus: the runner's own words, before the command it runs, name places
      // too, `uv run --project .. pytest`, `uv run -p ../venv/bin/python pytest`.)
      if (PROJECT_TOOLS.has(name)) {
        // (Cross-check 2, Opus: one built at run time, `uv run --python="$(cat x)" pytest`, goes
        // to the decider: no other check reads the runner's own words.)
        const built = args.slice(0, k).find((a) => /[$`]/.test(expandVars(a, scope)));
        if (built !== undefined) verdict = worst(verdict, classify(`${name} ${RUNNERS[name]} ${built}: a word built at run time, which may name the program or the project it runs`));
        const own = projectToolPlaces(name, args.slice(0, k), scope, dyn);
        if (own) verdict = worst(verdict, own);
        // (Round 218, Neon: the runner may resolve its command to a project script or an env binary first,
        // `hatch run test AGENTS.md` with a `test` script, `uv run test lnk/x`: the command's words are read
        // as the runner's own place words too, whatever the command's name.)
        const handedPlaces = projectToolPlaces(name, args.slice(k), scope, (j) => dyn(j + k));
        if (handedPlaces) verdict = worst(verdict, handedPlaces);
        // (Round 197, Opus: pnpm's exec runs from the package root it finds, not where the call stands:
        // its whole line goes to the moved check, as `pnpm test`'s does.)
        const py = tempPython(name, name === "pnpm" ? args : args.slice(0, k), scope, dyn);
        if (py) verdict = worst(verdict, py);
        const rooted = rootedRunner(name, args, scope, dyn);
        if (rooted) verdict = worst(verdict, rooted);
        if (verdict.action === "ask") return verdict;
      }
      const inner = args.slice(k);
      // (Round 178, Sol, Opus: uv's `-m X`/`--module X` runs `python -m X`, from where it stands, and
      // `-s X`/`--script X` runs the file X as python, whatever its name: judged as python is, not as
      // the program X. A cluster of uv's flags holding `m` or `s` counts; `-p` takes the rest.)
      const runOwn = args.slice(from, k);
      const letters = (w: string) => (/^-[^-]/.test(w) ? w.slice(1).split("p")[0] : "");
      const asModule = name === "uv" && runOwn.some((w) => /^--module$/.test(w) || letters(w).includes("m"));
      const asScript = name === "uv" && runOwn.some((w) => /^--script$/.test(w) || letters(w).includes("s"));
      // (Round 179, Opus: json.tool writes the file it names last, which guard.ts reads only for a
      // python program: through uv, `uv run -m json.tool a package.json`, it is the decider's.)
      // (Round 180, Opus, closed bluntly: and unittest's module names, read for a change time only for
      // a python program, `uv run -m unittest test_h`: only the modules guard.ts reads under their
      // own name (pytest, ruff, mypy, black, isort) are judged as python's; any other is the decider's.)
      if (asModule && !/^(pytest|ruff|mypy|black|isort)$/.test(inner[0] ?? "")) return worst(verdict, classify(`uv run -m ${inner[0] ?? ""}: a module whose files the checks read only for python`));
      if (asModule && inner.length) return worst(verdict, simple(tail(["python3", "-m", ...inner]), scope, depth + 1));
      if (asScript && inner.length) return worst(verdict, simple(tail(["python3", ...inner]), scope, depth + 1));
      return worst(verdict, inner.length ? simple(tail(inner), scope, depth + 1) : ALLOW);
    }
  }
  // (Round 50, Sol and Astra: a call that only prints its help or version does nothing else.)
  if (printsOnly(name, args)) return verdict;
  // (Round 35, Mythos: a colon before the first slash makes an operand remote for rsync, with an
  // empty host too (`:x`), and `-e` then runs locally.)
  // rsync, read by position (rsyncReading, round 41): a remote operand asks, so does --daemon;
  // the files it writes besides its destination (log, batch, backup, temp, partial places) are
  // held to the write test, a dry run's too; a dry run, a listing or one operand copies and deletes
  // nothing; --remove-source-files deletes its sources and --delete what the destination holds
  // beyond the source (held to rm's test outside the project and for .git, rounds 39 and 40).
  if (name === "rsync") {
    const r = rsyncReading(args);
    // (Round 52, Astra: a version query reaches no host.)
    if (!r.prints && r.operands.some((a) => /^[^/]*:/.test(a))) return worst(verdict, ask("rsync copies to or from a remote host"));
    if (r.daemon && !r.prints) return worst(verdict, ask("rsync --daemon starts a server"));
    if (r.server && !r.prints) return worst(verdict, classify("rsync --server writes what its standard input sends"));
    // (Round 44, Opus: what `-M`/`--remote-option` hands the receiving side, which for a local
    // copy is this machine, is read as rsync's own words: `-M--log-file=../x`.)
    const remote = rsyncReading([...r.shorts.filter(([l]) => l === "M").map(([, v]) => v ?? ""), ...r.values("remote-option")]);
    // (Round 45, Sol: a dry run writes its log and batch, but no backup, partial or temp files.)
    const places = (x: ReturnType<typeof rsyncReading>) => (r.help ? [] : r.prints ? x.values("log-file") : [...["log-file", "write-batch", "only-write-batch", ...(r.dryRun || r.listOnly ? [] : ["backup-dir", "partial-dir", "temp-dir"])].flatMap((n) => x.values(n)), ...(r.dryRun || r.listOnly ? [] : x.shorts.filter(([l]) => l === "T").map(([, v]) => v ?? ""))]);
    // (Round 49, Sol: a version or help query starts no receiver, so its `-M` words open nothing.)
    const outputs = [...places(r), ...(r.prints ? [] : places(remote))];
    if (outputs.some((f) => /(^|\/)\.git(\/|$)/.test(resolveWord(f, scope) ?? f))) return worst(verdict, ask("rsync writes a file in a .git directory"));
    if (outputs.length) {
      const w = writeTargets("tee", ["--", ...outputs], scope);
      if (w.action !== "allow") return worst(verdict, { ...w, reason: w.reason.replace(/^tee/, "rsync") });
    }
    if (r.copiesNothing) return verdict;
    // (Round 42, Mythos: `--read-batch` replays a recorded update, deletions included, into its
    // one operand: held to the write test there, then left to the model.)
    if (r.batch) {
      const w = writeTargets("tee", ["--", ...r.operands.slice(-1)], scope);
      return worst(verdict, w.action !== "allow" ? { ...w, reason: w.reason.replace(/^tee/, "rsync --read-batch") } : classify("rsync --read-batch replays a recorded update"));
    }
    const removes = r.longs.some(([h]) => /^--remove-(source|sent)-files$/.test(h) || (h.length >= 9 && "--remove-source-files".startsWith(h)));
    const deletes = r.longs.some(([h]) => /^--del/.test(h));
    let gone = ALLOW;
    if (removes) for (const src of r.operands.length === 1 ? r.operands : r.operands.slice(0, -1)) gone = worst(gone, deletion(src, scope));
    if (deletes) gone = worst(gone, deletion(r.operands.at(-1)!, scope));
    if (gone.action !== "allow") return worst(verdict, gone);
  }
  // (Project review 6, Opus, Sol, Neon: two programs of the read-only list write a file an option
  // names: `ss -D FILE` / `--diag` dumps raw socket data there, `fastfetch --gen-config[-force]
  // [FILE]` writes a config, its own by default, whose commands later runs execute. Any such
  // option asks, in any spelling: a cluster holding D, a long one by any prefix.)
  if (name === "ss" && args.some((a) => (/^-[^-]*D/.test(a)) || (a.startsWith("--") && a.split("=")[0].length >= 3 && "--diag".startsWith(a.split("=")[0])))) return worst(verdict, ask("ss -D writes raw socket data to a file"));
  if (name === "fastfetch" && args.some((a) => /^--gen/i.test(a))) return worst(verdict, ask("fastfetch --gen-config writes a config file, which later runs read"));
  // (Project review 7, deferred from reviews 5 and 6: read-only programs with options that change
  // the system, run a command, or read options from a file the call names.) fastfetch reads its
  // long options in any case: `--command-text` and a config (`-c`, `--config`, `--load-config`)
  // run shell commands; `-s`/`--structure` can add the Command module.
  if (name === "fastfetch" && args.some((a) => /^--(command|config|load-config|structure)/i.test(a) || /^-[cs]/.test(a))) return worst(verdict, classify("fastfetch with a config, a structure or a command module, which runs shell commands"));
  // journalctl's options that delete, move or write journal files, or write keys (any prefix).
  if (name === "journalctl" && args.some((a) => ["vacuum-size", "vacuum-files", "vacuum-time", "rotate", "flush", "sync", "relinquish-var", "smart-relinquish-var", "setup-keys", "update-catalog"].some((o) => longIs(a, o)))) return worst(verdict, ask("journalctl that removes, rotates or writes journal files or keys"));
  // hostname with a name or a file sets the host name; only the printing options pass.
  if (name === "hostname" && args.some((a) => !/^(-[aAdfiIsyvV]+|--(alias|all-fqdns|all-ip-addresses|domain|fqdn|long|ip-address|ip-addresses|short|yp|nis|verbose|version|help)|-h)$/.test(a))) return worst(verdict, ask("hostname that sets the host name"));
  // ss -K / --kill closes the sockets it lists.
  if (name === "ss" && args.some((a) => /^-[^-]*K/.test(a) || longIs(a, "kill"))) return worst(verdict, ask("ss -K closes sockets"));
  // (Project review 7, round 46, Neon: `ss -F file` reads a filter from the file and prints what it
  // cannot parse, the file's text.)
  if (name === "ss" && args.some((a) => /^-[^-]*F/.test(a) || (a.startsWith("--fi") && longIs(a, "filter")))) return worst(verdict, ask("ss -F reads a filter file and prints its text"));
  // date -s / --set or a time operand sets the clock; dmesg -c / -C / -D / -E / -n changes the
  // kernel log.
  if (name === "date" && dateSets(args)) return worst(verdict, ask("date that sets the system clock"));
  if (name === "dmesg" && args.some((a) => /^-[^-]*[cCDEn]/.test(a) || ["clear", "read-clear", "console-off", "console-on", "console-level"].some((o) => longIs(a, o)))) return worst(verdict, ask("dmesg that clears the kernel log or changes its console level"));
  // GNU binutils read more options from `@file` (`nm @opts` can hold `--plugin=./p.so`).
  if ((name === "nm" || name === "strings") && args.some((a) => a.startsWith("@"))) return worst(verdict, classify(`${name} reads more options from an @file, which may load a plugin`));
  // less runs a less command given with `+` (`+!cmd` runs a shell command where less pages).
  // (Round 25, Opus: less's log file by any prefix of `--log-file`/`--LOG-FILE` (`--log=`,
  // `--LOG=`), or after a number or any other character but a letter in a cluster (`-j5o FILE`,
  // round 26, Sol: `-~O FILE`), which the write check does not read.)
  if ((name === "less" || name === "more") && args.some((a) => (/^--/.test(a) && a.split("=")[0].length >= 4 && "--log-file".startsWith(a.split("=")[0].toLowerCase())) || (/^-[^-]/.test(a) && /[^A-Za-z]/.test(a.slice(1)) && /[oO]/.test(a)))) return worst(verdict, classify(`${name} with a log file option the check does not read`));
  // (Round 24, Opus, Sol: less reads a start command or a search pattern as typed keys, so a
  // newline in one ends it and what follows runs, `less -p "x<NL>!id"`; a `+` inside a cluster
  // starts one too, `-N+!date`; and `-p`/`--pattern` holds the same text `+/` does.)
  if ((name === "less" || name === "more") && args.some((a, k) => {
    if (/[\n\r]/.test(a)) return true;
    if (/^-[^-]/.test(a) && a.slice(1).includes("+") && !/^-\+[A-Za-z]$/.test(a)) return true;
    const value = /^-[A-Za-z]*p$/.test(a) || /^--pa(t(t(e(rn?)?)?)?)?$/.test(a) ? (args[k + 1] ?? "") : /^-[A-Za-z]*p./.test(a) && !a.startsWith("--") ? a.slice(a.indexOf("p") + 1) : /^--pa[a-z]*=/.test(a) ? a.slice(a.indexOf("=") + 1) : undefined;
    return value !== undefined && /[!|#\n\r]/.test(value);
  })) return worst(verdict, classify(`${name} with a start command, a pattern or a cluster the check does not read`));
  // (Round 23, Sol: `+#cmd` runs a shell command and `+s file` saves the input: a start command
  // passes only as plain moving or searching, `+G`, `+F`, `+g`, `+42`, `+/text`, `+?text`.)
  if ((name === "less" || name === "more") && args.some((a) => (/^\+/.test(a) && !/^\+(\+)?([GFgq]|\d+[gGjp%]?|[/?][^!|#]*)$/.test(a)) || /^--?(lesskey|lesskey-src|lesskey-file)/.test(a) || /^-[^-]*k/.test(a) || /^--lessk/.test(a))) return worst(verdict, classify(`${name} with a start command that may run a shell command`));
  // (Round 30, Opus, Sol: less reads each option word as it reads $LESS, so a space, a tab or a
  // `$` ends one option and starts the next, `less '-N --lesskey-src=k' a`, `less '+/x$-kk' a`:
  // an option or start-command word before `--` holding one goes to the decider.)
  if ((name === "less" || name === "more") && (() => { const end = args.indexOf("--"); return (end < 0 ? args : args.slice(0, end)).some((a) => /^[-+]/.test(a) && /[\s$]/.test(a.slice(1))); })()) return worst(verdict, classify(`${name} with an option word that holds more options`));
  // (Round 31, Sol: `--+lesskey-src=k` resets the option and still reads its value; reviews 24 to
  // 31 found a less spelling each round, so less/more read their options from a list: flag
  // letters, a number for -x/-j/-z/-#/-b/-h/-y, a -p pattern, a plain `+` start command and
  // these long flags. Any other option word goes to the decider.)
  if ((name === "less" || name === "more") && lessUnread(args)) return worst(verdict, classify(`${name} with an option outside the plain list`));
  // (Round 31, Opus: `file -C` compiles a magic file into `<name>.mgc` in the working directory;
  // `tree -R` with -L writes 00Tree.html into each directory at that depth; `bat
  // --generate-config-file` writes bat's config file. None is read as a write: they ask. Round 32,
  // Sol: every word is read, a `--` may be an option's value, `tree -I -- -R -L 1`.)
  if (name === "file" && args.some((a) => /^-[^-]*C/.test(a) || (a.startsWith("--co") && longIs(a, "compile")))) return worst(verdict, ask("file -C writes a compiled magic file"));
  // (Project review 7, round 60, Opus: a backup renames the files it would overwrite, `.env` to
  // `.env~`, and a recursive copy backs up files inside the directories it copies, which no word
  // names; unzip -B keeps an overwritten file as `<name>~`.)
  // (A backup under a standard suffix is a credential by name, BACKUP_SUFFIX: only a suffix of the
  // call's own choosing asks, any but exactly one of those (round 61, Sol: `.backup~`, `.txt.bak`).)
  const cpSuffix = args.flatMap((a, k) => (/^-[a-zA-Z]*S$/.test(a) && !a.startsWith("--") ? [args[k + 1] ?? ""] : /^-[a-zA-Z]*S./.test(a) && !a.startsWith("--") ? [a.slice(a.indexOf("S") + 1)] : a.length >= 4 && "--suffix".startsWith(a.split("=")[0]) ? [a.includes("=") ? a.slice(a.indexOf("=") + 1) : (args[k + 1] ?? "")] : []));
  if (name === "cp" && cpSuffix.some((x) => !/^(~|\.orig|\.bak|\.old)$/i.test(x)) && args.some((a) => (/^-[a-zA-Z]*[rRa]/.test(a) && !a.startsWith("--")) || (a.length >= 4 && a.startsWith("--") && ["--recursive", "--archive"].some((o) => o.startsWith(a.split("=")[0]))))) return worst(verdict, ask("cp backs up the files it overwrites inside the directories it copies, which no word names"));
  if (name === "unzip" && args.some((a) => /^-[^-]*B/.test(a))) return worst(verdict, ask("unzip -B keeps each file it overwrites under a new name"));
  // (Round 60, Opus: patch writes, and backs up as `<name>.orig` by default, the files its diff
  // names: the diff is read, and a credential among its names asks; a diff the check cannot read
  // (a pipe, a name built at run time, a file not there yet) goes to the decider.)
  if (name === "patch") {
    // (A diff the check cannot read writes and backs up what it names in place, and a backup under
    // a standard suffix is a credential by name, BACKUP_SUFFIX; but with `-o`/`--output` the
    // patched file goes to standard output or a name of the call's own (round 61, Opus): then, and
    // for an input spelling or a quoted name the reading does not decode, the decider's.)
    const diff = patchDiff(args, cmd, scope);
    const output = args.some((a) => /^-[lcenuNREZTbtfsv]*o/.test(a) && !a.startsWith("--")) || args.some((a) => a.startsWith("--o")); // (round 63, Sol: `--o` abbreviates it too; any `--o...`)
    if (output || diff === "unreadable") return worst(verdict, classify("patch with a diff whose names the check cannot read, writing a file it names or its standard output"));
    const named = diff === "none" ? [] : diff;
    for (const n of named) {
      const parts = n.split("/").filter(Boolean);
      // (Round 62, Opus: a git directory's file, `a/.git/hooks/pre-commit`, as `-d .git/hooks`.)
      if (parts.includes(".git")) return worst(verdict, ask(`patch writes into a git directory its diff names: ${n}`));
      for (let k = 0; k < parts.length; k++) {
        const secret = secretIn(parts.slice(k).join("/"), scope, true);
        if (secret) return worst(verdict, criticalAsk(`patch writes and backs up a credential file its diff names: ${n}`));
      }
    }
    // (Project review 7, round 64, after rounds 60 to 64 found a way past the diff reading each,
    // `-d` choosing another input, RFC 934 encapsulation, a here-document: the user's choice. patch
    // goes to the decider in every form; a diff read above that names a credential or a git
    // directory asks outright.)
    return worst(verdict, classify("patch writes, and backs up, the files its diff names, which the check does not read for sure"));
  }
  if (name === "tree" && args.some((a) => /^-[^-]*R/.test(a))) return worst(verdict, ask("tree -R writes 00Tree.html into the directories it lists"));
  if (name === "bat" && args.some((a) => /^--gen/.test(a))) return worst(verdict, ask("bat --generate-config-file writes bat's config file"));
  // (Round 33, Opus: `bat cache --build/--clear --target DIR` writes or removes bat's cache files
  // in the directory it names, unread: any `cache` word asks.)
  if (name === "bat" && args.includes("cache")) return worst(verdict, ask("bat cache writes or removes bat's cache files"));
  // bat runs the pager the call names (with --paging=always, also where there is no terminal).
  if (name === "bat" && args.some((a) => /^--pager(=|$)/.test(a))) return worst(verdict, classify("bat --pager runs the program the call names"));
  // ldd may run the program it reads (its own loader); only system programs pass.
  if (name === "ldd" && args.some((a) => !a.startsWith("-") && (/(^|\/)\.\.(\/|$)/.test(a) || !/^\/(usr\/)?(s?bin|lib(32|64|x32)?)\/[\w.+-]+(\/[\w.+-]+)*$/.test(a)))) return worst(verdict, classify("ldd on a program outside the system's directories, which it may run"));
  // Files written by an option (round 39, Mythos): held to the write test.
  // Long options by any prefix the tool takes (round 40, Mythos: `--cursor-fil=`).
  const named = optionWrittenFiles(name, args);
  if (named) {
    if (named.some((f) => /(^|\/)\.git(\/|$)/.test(resolveWord(f, scope) ?? f))) return worst(verdict, ask(`${name} writes a file in a .git directory`));
    if (named.length) {
      const w = writeTargets("tee", ["--", ...named], scope);
      if (w.action !== "allow") return worst(verdict, { ...w, reason: w.reason.replace(/^tee/, name) });
    }
  }
  // (Round 40, Mythos: ps prints other processes' environments with BSD `e` or `environ`.)
  // (Round 42, all four: read by position, psEnvironments.)
  // (Council project review 10, round 41, Opus: firm, as `/proc/<pid>/environ` is: a saved
  // `ps *` stood over a plain ask, and other processes' environments hold their keys.)
  if (name === "ps" && psEnvironments(args)) return worst(verdict, criticalAsk("ps that prints other processes' environments"));
  // (setfacl --restore takes its paths from a file.)
  if (name === "setfacl" && args.some((a) => longIs(a, "restore") && a.split("=")[0].length >= 4)) return worst(verdict, classify("setfacl --restore changes the files a list names"));
  if (name === "nm" && args.some((a) => longIs(a, "plugin") && a.split("=")[0].length >= 4)) return worst(verdict, classify("nm --plugin loads a shared object"));
  if (name === "xargs") {
    const k = leadingOptions(args, { flags: "0oprtx", valued: "adEILnPs", long: ["null", "interactive", "no-run-if-empty", "verbose", "exit", "open-tty", "show-limits"], longValued: ["arg-file", "delimiter", "eof", "replace", "max-lines", "max-args", "max-procs", "max-chars", "process-slot-var"] });
    // (Round 121, Opus: ssh anywhere in xargs's words keeps its ask, whatever the options read as:
    // `--replace` takes its value only attached, and xargs fills words in next to the target.)
    if (args.some((a) => path.basename(a) === "ssh")) return worst(verdict, ask("ssh runs on a remote host, behind xargs, which fills its words in"));
    if (k < 0 || args.slice(0, k).some((a) => /^-[eil]/.test(a))) return worst(verdict, classify("xargs with options the rules do not model"));
    const inner = args.slice(k);
    // (Round 121, Opus: xargs fills words in, `-I{}` next to ssh's target too: the command it runs
    // is read as code another program builds, where ssh keeps its ask.)
    return worst(verdict, classify("xargs"), inner.length ? simple(tail(inner, [true]), { ...scope, inCode: true }, depth + 1) : ALLOW);
  }
  // (Project review 6, Neon, Opus: `meson wrap install`, `meson subprojects download` fetch a
  // dependency's sources; `meson subprojects foreach` runs a command.)
  // (Project review 7, round 87, Opus: `meson --internal exe -- <cmd>` and `commandrunner` run any
  // command, `meson runpython -c` any Python, `rewrite` and `env2mfile` change or write files.)
  if (name === "meson" && (args[0] === "--internal" || ["runpython", "rewrite", "env2mfile"].includes(args[0] ?? "") || ["runpython", "rewrite", "env2mfile"].includes(operands(args)[0] ?? ""))) return worst(verdict, classify(`meson ${args[0]} runs a command or code the call names, or writes files`));
  if (name === "meson" && ["wrap", "subprojects"].includes(operands(args)[0] ?? "")) verdict = worst(verdict, classify(`meson ${operands(args)[0]} fetches or changes a dependency's sources, or runs a command in each`));
  // (Round 8, Opus: a tool run as a module, `python -m pytest`, `python3 -m ruff`, is read as
  // the tool.)
  if (/^python3?(\.\d+)?$/.test(name) && args[0] === "-m" && /^(pytest|unittest|ruff|mypy|black|isort|build)$/.test(args[1] ?? "")) {
    const places = projectToolPlaces(`${name} -m ${args[1]}`, args.slice(2), scope, (k) => dyn(k + 2));
    if (places) verdict = worst(verdict, places);
  }
  const py = tempPython(name, args, scope, dyn);
  if (py) verdict = worst(verdict, py);
  const rooted = rootedRunner(name, args, scope, dyn);
  if (rooted) verdict = worst(verdict, rooted);
  if (PROJECT_TOOLS.has(name)) {
    const places = projectToolPlaces(name, args, scope, dyn);
    if (places) verdict = worst(verdict, places);
  }
  if (name === "cd" || name === "pushd" || name === "popd") return verdict;

  if (name === "rm") return worst(verdict, rm(args, scope));
  if (name === "dd") {
    const of = args.find((a) => a.startsWith("of="))?.slice(3);
    if (of === undefined) return worst(verdict, classify("dd"));
    const p = resolveWord(of, scope);
    if (p && /^\/dev\//.test(p) && !DEV_SINKS.test(p) && !inTmp(p)) return deny(`dd writes to the device ${of}`);
    if (isPiFile(p, scope)) return worst(verdict, piAsk(`dd writes Pi's own files: ${of}`));
    return worst(verdict, isLocal(p, scope) || (!!p && DEV_SINKS.test(p)) ? classify("dd") : outside(`dd writes outside the working directory: ${of}`, p));
  }
  if (name === "chmod" || name === "chown" || name === "chgrp") {
    const ch = name === "chmod" ? chmodReading(args) : undefined;
    const head = args.indexOf("--") < 0 ? args : args.slice(0, args.indexOf("--"));
    const recursive = ch ? ch.recursive : hasFlag(head, "R", "--recursive") || head.some((a) => longIs(a, "recursive") && a.split("=")[0].length >= 5);
    if (recursive) {
      for (const t of ch ? ch.files : operands(args).slice(1)) {
        const p = resolveWord(t, scope);
        if (p && isRootLike(p)) return deny(`${name} -R on ${t} would change a home or system directory`);
      }
    }
  }
  if (name === "sed") return worst(verdict, sed(args, scope));
  if (name === "awk" || name === "gawk") return worst(verdict, awk(args));
  if (name === "make") {
    const problem = make(args, scope);
    if (problem.action !== "allow") return worst(verdict, problem);
  }
  if (name === "sort") {
    // (Round 47, Sol: a word after `--` is a file, `sort -c -- --compress-program`. Round 48: read
    // by position, sortRunsCompressor.)
    if (sortRunsCompressor(args)) return worst(verdict, classify("sort --compress-program runs a program"));
  }
  if (name === "rg" && args.some((a) => /^--(pre|hostname-bin)(=|$)/.test(a))) return worst(verdict, classify(`rg ${args.find((a) => /^--(pre|hostname-bin)/.test(a))!.split("=")[0]} runs a program`));
  if ((name === "fd" || name === "fdfind") && args.some((a) => /^(-x|-X|--exec|--exec-batch)(=|$)/.test(a) || /^-[a-zA-Z]*[xX]$/.test(a))) return worst(verdict, classify("fd -x runs a command"));
  // man-db: a pager, a config file (which names the formatters), a browser or a preprocessor
  // is a program man runs; any option but these few is left to the decider.
  if (name === "man" && args.some((a) => /^-[a-zA-Z]*[PCH]/.test(a) || ["pager", "config-file", "html", "browser", "preprocessor"].some((o) => longIs(a, o)))) return worst(verdict, classify("man with an option that can name a program"));
  if (name === "file") {
    const head = args.indexOf("--") < 0 ? args : args.slice(0, args.indexOf("--"));
    const list = head.flatMap((a, k) => {
      const isLong = longIs(a, "files-from") && a.split("=")[0].length >= 7;
      if (a === "-f" || (isLong && !a.includes("="))) return [head[k + 1] ?? ""];
      if (isLong && a.includes("=")) return [a.slice(a.indexOf("=") + 1)];
      return /^-f./.test(a) ? [a.slice(2)] : [];
    });
    const secret = list.map((f) => secretIn(f, scope)).find(Boolean);
    if (secret) return worst(verdict, criticalAsk(`file -f prints the lines of a credential file: ${secret}`));
    if (list.some((f) => /[$`]/.test(f))) return worst(verdict, classify("file -f of a list named by an expansion"));
  }
  if ((name === "zip" && args.some((a) => a === "-TT" || longIs(a, "unzip-command"))) ) return worst(verdict, classify("zip -TT runs a program"));
  // (Round 35, Mythos: install -s runs the strip program on what it copied.)
  // (Round 36: `--strip-` is already a prefix getopt takes.)
  if (name === "install" && !copiesNothing(name, args) && args.some((a) => a.split("=")[0].startsWith("--strip-") && longIs(a, "strip-program"))) return worst(verdict, classify("install --strip-program runs a program on the file it writes"));
  // (Round 45, Sol: a copy that copies nothing writes nothing, `cp --version f dst/`.)
  if (WRITERS[name] && copiesNothing(name, args)) return verdict;
  if (WRITERS[name]) return worst(verdict, writeTargets(name, args, scope, !!cmd.heredoc && !cmd.expands));
  if (name === "tar" || name === "zip" || name === "unzip" || name === "gzip" || name === "gunzip" || name === "xz" || name === "zstd") {
    // (Round 39, Mythos: --remove-files deletes the members after archiving them: held to rm's test,
    // and unread under a -C/--directory.)
    // (Round 39, Mythos: --remove-files deletes the members after archiving them: held to rm's
    // test, and unread under a -C/--directory or from a list. Read by position, round 41.)
    const t = name === "tar" ? tarReading(args) : undefined;
    if (t && t.has("remove-files")) {
      if (t.dirs.length || t.has("files-from") || t.clusters.some((c) => c.includes("T"))) return worst(verdict, classify("tar --remove-files under another directory or from a list"));
      let gone = ALLOW;
      for (const m of [...t.members, ...t.values("add-file")]) gone = worst(gone, deletion(m, scope));
      if (gone.action !== "allow") return worst(verdict, gone);
    }
    // --add-file names a member like an operand (round 41, Mythos: held to the same outside test).
    if (t) for (const f of t.values("add-file")) if (!isLocal(resolveWord(f, scope), scope)) return worst(verdict, classify(`tar with a path outside the working directory`));
    const problem = name === "tar" ? tarProblem(args) : undefined;
    if (problem) return worst(verdict, classify(problem));
    // Archives read and write paths given as operands and after -f / -C / -d.
    // A compressor replaces its input with the compressed file beside it: one in a .git directory
    // is a write there (round 40, Opus: `gzip -- -/../.git/config`).
    // (Not a listing, a test, or output to standard output, round 41, Sol.)
    // (Round 42, Mythos: read by position, compressorReading; `-o` names a file it writes.)
    const z = compressorReading(name, args);
    if (z && [...(z.inPlace ? z.operands : []), ...z.outputs].some((a) => /(^|\/)\.git(\/|$)/.test(resolveWord(a, scope) ?? a))) return worst(verdict, ask(`${name} writes in a .git directory`));
    // (Round 44, Opus: a decompression in place names its output by the input less its suffix:
    // `gzip -d sub/.git.gz` writes `sub/.git`. Round 45, Opus, Sol, Astra: that name exactly, with
    // `-S` read, and a glob read as the names it matches here; `-N` and `-r` write names the
    // command does not show.)
    if (z && z.decompress && z.inPlace) {
      if (z.unnamed) return worst(verdict, classify(`${name} -d ${z.unnamed} writes names the command does not show`));
      for (const a of z.operands) {
        const names = /[*?[]/.test(a) ? globNames(a, scope) : [a];
        if (names === undefined) return worst(verdict, classify(`${name} -d of a glob the rules cannot list`));
        if (names.some((n) => path.basename(z.outputName(n) ?? "") === ".git")) return worst(verdict, ask(`${name} -d writes a file named .git`));
      }
    }
    // (Project review 3, round 3, Mythos: what a compressor writes in place, read with the call's
    // own variables, `x=AGENTS.md.gz; gunzip $x`; a name with no known suffix is written as given.
    // Only a word with an expansion: a plain one is read where the whole command is checked
    // (guard.ts, secondNames), and a plain glob there too, each name less its suffix, so that
    // `gunzip *.gz` beside an AGENTS.md does not ask. A glob after the variable is the names it
    // matches here, `x=sub; gunzip $x/*.gz`; a name the rules cannot resolve asks.)
    if (z && z.inPlace && !z.reads) {
      for (const a of z.operands) {
        if (!/[$`]/.test(a)) continue;
        const word = expandVars(a, scope);
        if (/[$`]/.test(word)) return worst(verdict, ask(`${name} writes beside a file whose name is built at run time: ${a}`));
        const names = /[*?[]/.test(word) ? globNames(word, scope) : [word];
        if (names === undefined) return worst(verdict, ask(`${name} of a glob the rules cannot list: ${a}`));
        for (const n of names) {
          if (isPiFile(resolveWord(z.decompress ? (z.outputName(n) ?? n) : n, scope), scope)) return worst(verdict, piAsk(`${name} writes Pi's own files: ${a}`));
        }
      }
    }
    // (Project review 3, round 4, Mythos: the directory an extraction writes in, `tar -C` and
    // `unzip -d`, where the word holds an expansion: read with the call's own variables and held
    // to the protected names, `x=git; unzip -o a.zip -d sub/.$x`. A plain word or a glob is read
    // where the whole command is checked (guard.ts, writesOf). unzip's options are not read
    // here, so every operand of it is held to the test, and an option word that holds an
    // expansion, `-d$x`, is not followed, nor is a word the call's variables make an option,
    // `x=-d; unzip -o a.zip $x sub/.git`.)
    if (name === "unzip" && args.some((a) => /[$`]/.test(a) && (a.startsWith("-") || expandVars(a, scope).startsWith("-")))) return worst(verdict, classify("unzip with an option built at run time"));
    const extracts = !!t && (t.has("extract") || t.has("get") || t.letter("x")) && !(t.has("to-stdout") || t.letter("O"));
    for (const a of name === "unzip" ? operands(args) : extracts ? t!.dirs : []) {
      const p = /[$`]/.test(a) ? resolveWord(a, scope) : undefined;
      if (p && /(^|\/)\.git(\/|$)/.test(p)) return worst(verdict, ask(`${name} writes in a .git directory`));
      if (isPiFile(p, scope)) return worst(verdict, piAsk(`${name} writes Pi's own files: ${a}`));
    }
    for (const a of operands(args)) {
      if (!isLocal(resolveWord(a, scope), scope)) return worst(verdict, classify(`${name} with a path outside the working directory`));
    }
    return verdict;
  }
  if (name === "curl" || name === "wget") return worst(verdict, network(name, args, scope));
  // (Round 127, Neon: find runs ssh with words of its own, `-exec ssh host cat x \;`: ssh keeps its ask.)
  if (name === "find" && args.some((a) => path.basename(a) === "ssh")) return worst(verdict, ask("ssh runs on a remote host, behind find"), find(args, scope));
  if (name === "find") return worst(verdict, find(args, scope));
  if (name === "git") return worst(verdict, git(args, scope));
  if (name === "gh") return worst(verdict, gh(args));
  if (name === "llamastash") return worst(verdict, llamastash(args));
  if (name === "crontab") return worst(verdict, args.length === 1 && args[0] === "-l" ? ALLOW : ask("crontab changes scheduled jobs"));
  // (Project review 7, round 4, Sol: `-p`, `-f`, `--load`, `--system` apply settings from files.
  // Only the reading options pass, and names without a value.)
  if (name === "sysctl") {
    let reads = true;
    for (let k = 0; k < args.length; k++) {
      const a = args[k];
      if (/^-[aAbeNnqoxX]+$/.test(a) || /^--(all|binary|ignore|names|values|quiet|deprecated|help|version)$/.test(a) || /^-[hV]$/.test(a)) continue;
      if (a === "-r" || a === "--pattern") {
        k++;
        continue;
      }
      if (/^--pattern=/.test(a) || (!a.startsWith("-") && !a.includes("="))) continue;
      reads = false;
    }
    return worst(verdict, reads ? ALLOW : ask("sysctl changes kernel settings"));
  }
  if (name === "pacman" || name === "paru" || name === "yay") {
    // (Project review 7, from review 6, Neon: `-Fy`, `-Ssy`, `-Siu` refresh the databases or
    // upgrade, and round 2, Opus: `-Ssc` cleans the cache: a y, u or c letter with -S or -F, or a
    // long spelling of one, asks.)
    const sync = /^-[A-Za-z]*[SF]/.test(args[0] ?? "");
    const refresh = args.some((a) => (sync && /^-[A-Za-z]*[yucw]/.test(a) && !a.startsWith("--")) || ["refresh", "sysupgrade", "downloadonly", "clean"].some((o) => longIs(a, o)));
    // (Project review 7, round 46, Neon: paru's and yay's own long options name programs they run,
    // `--pacman`, `--pacmanbin`, `--bat`, `--sudo`, a config, or save one, `--save`: any asks.)
    if (name !== "pacman" && args.some((a) => a.startsWith("--"))) return worst(verdict, classify(`${name} with a long option, which may name a program it runs or a config`));
    return worst(verdict, /^-(Q|Ss|Si|Sl|Sg|F|T|V|h)/.test(args[0] ?? "-h") && !refresh ? ALLOW : ask(`${name} changes system packages`));
  }
  if (name === "npm" && operands(args)[0] === "config" && ["set", "delete", "edit"].includes(operands(args)[1])) {
    return worst(verdict, ask("npm config changes settings outside the project"));
  }
  // (Round 38: build options that publish or reach out.)
  if (name === "docker" && operands(args)[0] === "build" && args.some((a) => /^--(push|output|ssh|secret)(=|$)/.test(a) || /^-o/.test(a))) return worst(verdict, classify("docker build that publishes, exports or uses credentials"));
  if (name === "docker") {
    const [group, action] = operands(args);
    if (group === "compose" || group === "buildx") return worst(verdict, classify(`docker ${group}`));
    // (Project review 6, Neon: docker's own options before the group are read as for one word,
    // `docker --host=ssh://prod container ls` reaches another daemon.)
    if (group && args[0]?.startsWith("-") && leadingOptions(args, LEAD_OPTIONS.docker) < 0) return worst(verdict, classify("docker with an option before its command that the rules do not model"));
    if (group && Object.hasOwn(DOCKER_GROUPS, group)) {
      return worst(verdict, DOCKER_GROUPS[group].split(" ").includes(action) ? ALLOW : classify(`docker ${group} ${action ?? ""}`.trim()));
    }
  }
  if (name === "uv" && operands(args)[0] === "venv") {
    const v = venvTargets(args.slice(args.indexOf("venv") + 1), ["--python", "-p", "--prompt", "--index-url", "--extra-index-url"], scope);
    if (v.action !== "allow") return worst(verdict, v);
  }
  if (SUBCOMMANDS[name]) return worst(verdict, subcommand(name, args, scope));
  // (Round 35: whatever feeds its standard input, a group, a subshell, `exec <`, and in addopts.)
  // (Round 37, Mythos: `-o python_functions=interact` makes pytest call a function the call names.)
  // (Round 39: pytest empties --basetemp before it uses it: held to rm's test.)
  if (name === "pytest" || (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "pytest")) {
    // (Also inside `-o addopts=...`, round 40, Mythos.)
    const base = args.flatMap((a, k) => [...(a === "--basetemp" ? [args[k + 1] ?? ""] : []), ...[...a.matchAll(/(?:^|[\s=])--basetemp[=\s]+([^\s'"]+)/g)].map((m) => m[1])]);
    for (const b of base) {
      const gone = rm(["-r", "--", b], scope);
      if (gone.action !== "allow") return worst(verdict, gone);
    }
  }
  // (Project review 7, round 77, Neon: compileall's `-i` reads a list of names from a file, or
  // from standard input with `-`, and prints each line it lists, `-i.env`: any `-i` asks.)
  if (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "compileall" && args.slice(2).some((a) => /^-[^-]*i/.test(a))) return worst(verdict, ask("python -m compileall -i reads a list of files from a file or its input, and prints its lines"));
  if (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "compileall") {
    // (Round 40, Astra: -d, -s, -p, -x, -i, -r, -j, -o and -e take a value, which names no
    // output; Mythos: a .git target asks. Project review 3, round 16, Neon: stop filtering
    // option values after `--`.)
    const rest = args.slice(2);
    const dirs: string[] = [];
    for (let k = 0; k < rest.length; k++) {
      const a = rest[k];
      if (a === "--") {
        dirs.push(...rest.slice(k + 1));
        break;
      }
      if (/^-[dspxirjoe]$/.test(a)) {
        k++;
        continue;
      }
      if (!a.startsWith("-")) dirs.push(a);
    }
    for (const d of dirs) {
      const p = resolveWord(d, scope);
      if (p && /(^|\/)\.git(\/|$)/.test(p)) return worst(verdict, ask(`compileall writes in a .git directory: ${d}`));
      const out = writeTargets("mkdir", ["--", d], scope);
      if (out.action !== "allow") return worst(verdict, out);
    }
  }
  if ((name === "pytest" || (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "pytest")) && args.some((a) => /python_(functions|classes|files)=/.test(a))) return worst(verdict, classify("pytest collecting functions the call names"));
  if ((name === "pytest" || (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "pytest")) && args.some((a) => /(^|[\s=])--(pdb|trace)/.test(a))) return worst(verdict, classify("pytest's debugger, which reads commands from standard input"));
  if (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "mypy" && args.some((a) => (longIs(a, "install-types") || longIs(a, "python-executable")) && a.split("=")[0].length > 4)) return worst(verdict, classify("mypy that installs packages or runs another interpreter"));
  // (Project review 3, round 8, Neon & round 9: `uniq`, `xxd` and `python3 -m json.tool` take
  // `[IN [OUT]]`, so one operand that bash may expand into several words can overwrite the second
  // match, and any option spelling the reader does not know — such as an abbreviated `--ind` or
  // `--skip-f` or xxd `-co` — makes the output file unknown.)
  if (name === "uniq" || name === "xxd") {
    const ops = twoOpOperands(name, args);
    if (ops.unknown) return worst(verdict, ask(`${name} ${ops.unknown}: an option the rules do not read, so its output file is not known`));
    if (ops.operands.length === 1 && MAY_EXPAND.test(ops.operands[0])) return worst(verdict, ask(`${name} with one expanding operand (${ops.operands[0]}): bash may expand it into both input and output`));
  }
  if (name === "yq") {
    const yq = yqReading(args);
    // A glob for the first operand may match a file ending in `.yq`, which yq reads as the
    // expression (yqReading; council project review 10).
    if (yq.op0Index !== undefined && cmd.glob?.[offset + 1 + yq.op0Index]) return worst(verdict, ask(`yq with a glob for its expression (${yq.operands[0]}), which may name a file of the expression`));
    if (yq.inPlace) {
      let targets = yq.files;
      // mikefarah yq v4 treats an existing non-directory first operand as an input file (expression
      // `.`), whatever follows (project review 3, round 14, Neon, Opus).
      if (yq.operands.length > 1 && yq.op0Index !== undefined) {
        const op0 = yq.operands[0];
        const op0Dyn = dyn(yq.op0Index);
        const op0Glob = !!cmd.glob?.[offset + 1 + yq.op0Index];
        const op0Tilde = op0.startsWith("~") && !resolveWord(op0, scope);
        if (op0Dyn || op0Glob || op0Tilde || !scope.cwd) {
          return worst(verdict, ask(`yq -i with a first operand (${op0}) that may name an existing file`));
        }
        const fileExists = (p: string | undefined): boolean | undefined => {
          if (!p) return false;
          if (scope.pending.has(p) || scope.links?.has(p)) return true;
          try {
            return !fs.statSync(p).isDirectory();
          } catch (e) {
            const code = (e as NodeJS.ErrnoException)?.code;
            return code === "ENOENT" || code === "ENOTDIR" ? false : undefined;
          }
        };
        const resolved = resolveWord(op0, scope);
        const literal = path.isAbsolute(op0) ? realish(path.normalize(op0)) : realish(path.resolve(scope.cwd, op0));
        const rEx = fileExists(resolved);
        const lEx = resolved === literal ? rEx : fileExists(literal);
        if (rEx === undefined || lEx === undefined) return worst(verdict, ask(`yq -i with a first operand (${op0}) that the rules cannot inspect`));
        if (rEx || lEx) targets = [op0, ...targets];
      }
      if (targets.some((f) => /(^|\/)\.git(\/|$)/.test(resolveWord(f, scope) ?? f))) return worst(verdict, ask("yq writes a file in a .git directory"));
      if (targets.length) {
        const w = writeTargets("tee", ["--", ...targets], scope);
        if (w.action !== "allow") return worst(verdict, { ...w, reason: w.reason.replace(/^tee/, "yq") });
      }
    }
  }
  if (READ_ONLY.has(name) || DEV_TOOLS.has(name)) return verdict;
  // (Council project review 2, round 34, Mythos: unittest imports and calls any name it is given,
  // `python3 -m unittest code.interact` then runs standard input as Python; its names must be the
  // project's own files or modules. pytest's debugger, below, reads commands from standard input.)
  // (Round 37, Mythos: `python3 -m pip` is pip, with pip's subcommand table; round 38: a lone
  // version or help query is one.)
  if (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "pip") return args.length === 3 && /^(-V|--version|-h|--help)$/.test(args[2]) ? verdict : worst(verdict, subcommand("pip", args.slice(2), scope));
  // (Round 38, Mythos: venv writes its directory, and --clear empties it first.)
  // (`--upgrade-deps` runs pip install in the new environment.)
  if (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "venv") return worst(verdict, args.some((a) => longIs(a, "upgrade-deps") && a.length > 4) ? classify("venv --upgrade-deps installs packages") : ALLOW, venvTargets(args.slice(2), ["--prompt"], scope));
  if (/^python3?$/.test(name) && args[0] === "-m" && args[1] === "json.tool") {
    const ops = twoOpOperands("json.tool", args.slice(2));
    if (ops.unknown) return worst(verdict, ask(`${name} -m json.tool ${ops.unknown}: an option the rules do not read, so its output file is not known`));
    if (ops.operands.length === 1 && MAY_EXPAND.test(ops.operands[0])) return worst(verdict, ask(`${name} -m json.tool with one expanding operand (${ops.operands[0]}): bash may expand it into both input and output`));
  }
  if (/^python3?$/.test(name) && args[0] === "-m" && PY_MODULES.has(args[1]) && !cmd.heredoc && (args[1] !== "unittest" || unittestNamesOwn(args.slice(2), scope))) return verdict;
  // `node --test`: the test runner over the project's test files, as `npm test` runs it.
  // (Round 9, Opus: only in the project, whose test files it finds by itself: `cd .. && node --test`.)
  if (name === "node" && args[0] === "--test" && !cmd.heredoc && scope.cwd !== undefined && isLocal(scope.cwd, scope)) {
    // (Round 287, Opus: the maintainer's decision (3) holds for `node --test` too, which runs a test file that is a link
    // out of the project, reproduced with node 24.)
    // (Round 289, Opus: and with no project root to walk, the decider's.)
    const out = scope.root ? projectLinkOut(scope.root, scope) : "a project the check cannot walk";
    if (out !== undefined) return worst(verdict, classify(`node --test runs tests in a project holding ${out}, a link out of it that the runner may follow`));
    const k = leadingOptions(args, { long: ["test", "test-only", "test-force-exit", "experimental-test-coverage", "experimental-strip-types", "no-warnings", "enable-source-maps"], longValued: ["test-name-pattern", "test-skip-pattern", "test-concurrency", "test-timeout", "disable-warning"] });
    const reporters = args.filter((a) => /^--test-reporter(=|$)/.test(a));
    const files = k < 0 ? [] : args.slice(k);
    if (k >= 0 && reporters.length === 0 && files.every((f) => !/[$`]/.test(f) && runFile(f, [], scope)?.action === "allow")) return verdict;
  }
  if (INTERPRETERS.has(name)) {
    // `python3 scripts/x.py`: the script is the first argument. Inline code (-c, -e, a heredoc) stays with the model.
    const script = !cmd.heredoc && args[0] && !args[0].startsWith("-") ? runFile(args[0], args.slice(1), scope) : undefined;
    return worst(verdict, script ?? classify(`runs code with ${name}`));
  }
  // A program named by its path, such as ./scripts/build.sh or target/debug/app.
  if (argv[0].includes("/")) {
    const program = runFile(argv[0], args, scope);
    if (program) return worst(verdict, program);
  }
  return worst(verdict, { ...classify(`unknown command ${name}`), pattern: allowPattern(argv) });
}

// The allow pattern a confirm prompt offers for a command the rules do not know: the command
// and its subcommand or first flag, such as `terraform plan *`. None for a program named by
// path, whose name says nothing about what it is.
// For an ask: the subcommand, plus the word that says what changes for `gh pr edit *`,
// `git config --global *` and `git remote add *`. None when the first word is a flag or an
// operand, for root, for `gh api`, and for programs whose arguments are what they send: the
// pattern would cover the next call's flags and files too, such as `curl -sS -d @.env`.
const NO_ASK_PATTERN = new Set(["sudo", "doas", "curl", "wget", "scp", "rsync", "sftp", "ftp", "nc", "ncat", "netcat", "socat", "ssh", "telnet", "http", "https", "xh", "rclone"]);
// A word that names a file: it has a slash, or starts with `~` or `.`. Quotes, spaces and shell
// characters are left out, so a pattern is something the matcher can read back literally.
const FILE_WORD = /^[\w.~+-]*(?:\/[\w.~+-]*)+$/;
const invokedByPath = (word: string) => FILE_WORD.test(word) || /^[~.]$/.test(word);

// The pattern a confirm prompt offers for a command that asks: `git config remote *` for a
// subcommand, `bash ./wait.sh *` for a script, `./build.sh *` for a program of its own. Nothing
// for programs whose arguments are what they send, and nothing for inline code.
function askPattern(argv: string[]): string | undefined {
  const [program, sub = "", next = ""] = argv;
  // Checked on the last path component, so `/usr/bin/curl` is held to the same rule as `curl`.
  if (!program || NO_ASK_PATTERN.has(path.basename(program))) return undefined;
  if (invokedByPath(program)) return FILE_WORD.test(program) ? `${program} *` : undefined;
  if (!/^[\w.+-]+$/.test(program)) return undefined;
  if (sub && FILE_WORD.test(sub)) return `${program} ${sub} *`;
  if (!/^[a-z][\w-]*$/.test(sub)) return undefined;
  if (program === "gh" && sub === "api") return undefined;
  const third = program === "gh" ? /^[a-z][\w-]*$/.test(next) : program === "git" && ["config", "remote"].includes(sub) && /^(--)?[a-z][\w-]*$/.test(next);
  return `${program} ${sub}${third ? ` ${next}` : ""} *`;
}

function allowPattern(argv: string[]): string | undefined {
  if (!/^[\w.+-]+$/.test(argv[0])) return undefined;
  const first = argv[1] !== undefined && /^(-{1,2})?[A-Za-z][\w-]*$/.test(argv[1]) ? ` ${argv[1]}` : "";
  return `${argv[0]}${first} *`;
}

// ---- whole tool calls ----

const FORK_BOMB = /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/;
// A download piped into a shell, or into an interpreter that reads its program from stdin.
// `curl ... | python3 -c "..."` is not one: the download is the program's input.
// (Round 115, Opus: ssh's output into a shell too, now that ssh may go to the model.)
const PIPE_TO_SHELL = /\b(curl|wget|ssh)\b[^|;&\n]*\|\s*(sudo\s+)?(env\s+)?(ba|z|da|k)?sh\b|\b(curl|wget|ssh)\b[^|;&\n]*\|\s*(python3?|node|perl|ruby)\s*(-\s*)?($|[|;&\n)])/;

// The variables bash sets or computes by itself (bash 5.2, "Bash Variables"): what one expands to
// is not the text a command assigned to it.
const BASH_SETS = /^(_|BASH\w*|COMP_\w+|COMPREPLY|COPROC|DIRSTACK|EPOCH\w+|E?UID|FUNCNAME|GROUPS|HISTCMD|LINENO|LINES|COLUMNS|MAPFILE|OLDPWD|OPT(ARG|IND|ERR)|PIPESTATUS|PPID|PWD|RANDOM|READLINE_\w+|REPLY|SECONDS|SHELLOPTS|SHLVL|SRANDOM|HOSTNAME|HOSTTYPE|MACHTYPE|OSTYPE|MAILCHECK|PS[1-4]|IFS|HISTFILE|HISTSIZE|HISTFILESIZE|OPTERR)$/;
// The builtins that set a variable they are given the name of.
const SETS_NAMES = /(^|[^\w.-])(printf|read|wait|mapfile|readarray|getopts|compgen|unset|let|declare|typeset|local|export|readonly)(?![\w.-])/;
// The reserved words a compound command opens and closes with, and those another may follow.
const OPENS = new Set(["{", "if", "while", "until", "for", "select"]);
const CLOSES = new Set(["}", "fi", "done"]);
const LEADS = new Set(["{", "if", "while", "until", "then", "else", "elif", "do", "!", "time", "}", "fi", "done"]);
// The compound commands open once a command's leading reserved words are read, from the count
// before it. A `case`, a `function` or a `coproc`, whose ends the count does not read, leaves it
// open for the rest of the call, and so does a `[[` whose `]]` is not in the same command.
function opened(inside: number, argv: string[]): number {
  for (let i = 0; i < argv.length; i++) {
    const w = argv[i];
    if (w === "time") {
      while (i + 1 < argv.length && (argv[i + 1] === "-p" || argv[i + 1] === "--")) {
        if (argv[++i] === "--") break;
      }
      continue;
    }
    if (OPENS.has(w)) inside++;
    else if (CLOSES.has(w)) inside--;
    else if (["case", "function", "coproc"].includes(w) || (w === "[[" && argv.at(-1) !== "]]")) inside = Infinity;
    if (!LEADS.has(w)) break;
  }
  return inside;
}
// The builtins that make a variable read-only, or give it an attribute that changes what an
// assignment to it does, named as a word of the call or in text it runs (`eval 'readonly y'`).
const FIXES_NAMES = /(^|[\s;&|(){}'"`])(readonly|declare|typeset)(?=$|[\s;&|(){}'"`])/;

// (Project review 3, round 6, Mythos.) Two things the place of a command in the text does not
// say, for the commands outside substitutions:
//
// `background`: the list the command stands in ends with `&`. Bash runs the whole list as a job
// in a shell of its own, so an assignment or a `cd` at its head reaches nothing after it:
// `x=foo && true & wait; echo hi > AGENTS.md$x` writes `AGENTS.md`. The list is read back from
// its end: the first operator after the command, outside every compound command, that is not an
// `&&`, an `||` or a `|`. A list that runs on into commands where the count of compound commands
// is lost (`opened`) is taken for a job; those commands themselves are read as before.
//
// `skipped`: an earlier command of the same line (the command itself, for its own assignments)
// can fail in a way that ends the line: an arithmetic expansion (`$((1/0))`, `$((08))`), a
// substring's length, a subscript or an offset bash evaluates, an assignment to a read-only
// variable (Simple.aborts). In a shell that reads its commands from a string, bash then drops
// what is left of the line and runs the next one: `: $((1/0)); x=foo⏎echo hi > AGENTS.md$x`
// writes `AGENTS.md`, and after `: $((1/0)); cd sub⏎` the shell is where it was. A line ends at a
// newline that follows a command outside every compound command; in a call with parentheses,
// whose ends the commands do not show, nowhere. A call of one line has no next line to run: there
// nothing is skipped that anything after it could miss, and no command is marked. (bash 5.2.37:
// an arithmetic command's own error, `((1/0))`, a builtin's (`readonly y; export y=1`) and one in
// a subshell do not end the line; `${y?}` and `set -u` end the shell.)
function reach(parsed: Parsed): { background: Set<Simple>; skipped: Set<Simple> } {
  const top = parsed.cmds.filter((c) => !c.nested);
  const levels: number[] = [];
  let inside = 0;
  for (const c of top) levels.push((inside = opened(inside, c.argv)));
  const background = new Set<Simple>();
  let end: string | undefined;
  for (let k = top.length - 1; k >= 0; k--) {
    const op = top[k].ends ?? top[k].next ?? "";
    if (levels[k] === Infinity) end = "&";
    else if (levels[k] === 0 && !["&&", "||", "|"].includes(op)) end = op;
    if (end === "&" && levels[k] !== Infinity) background.add(top[k]);
  }
  const skipped = new Set<Simple>();
  let aborted = false;
  for (const [k, c] of parsed.lines ? top.entries() : []) {
    if (c.aborts) aborted = true;
    if (aborted) skipped.add(c);
    if (c.next === "\n" && levels[k] === 0 && !parsed.grouped) aborted = false;
  }
  return { background, skipped };
}
// The commands of a call that bash may skip though it runs the line they stand on (`reach`), for
// the checks that read the text that runs: the text the rules are given holds no arithmetic.
export function skippable(command: string): Simple[] {
  return [...reach(parse(command)).skipped];
}

// `NAME=value` words of a command that only sets variables (or exports them).
function assignments(argv: string[]): [string, string][] | undefined {
  const words = argv[0] === "export" ? argv.slice(1) : argv;
  const pairs = words.map((w) => /^([A-Za-z_]\w*)=(.*)$/s.exec(w));
  return words.length && pairs.every(Boolean) ? pairs.map((m) => [m![1], m![2]]) : undefined;
}

// (Project review 7, round 118, Opus, Sol: the ssh-and-a-pipe check at every level of parsing,
// `bash -c '{ ssh host cat x; } | sh'`, `eval ...`, not only the call's own.)
// (Round 224, Opus; round 225, Opus, Sol, closed bluntly as the removers circled: the moved-runner checks
// read the tree as it stands before the call, so a call that removes the runner's manifest or the directory
// holding it first, by `rm`, a compressor (`gzip package.json`), `shred -u`, `mv`, `git rm` or nested code
// (`bash -c 'rm package.json'`), sends the runner up to the one above unseen (reproduced with npm). A call
// holding any command outside a short list that removes nothing counts every runner in it as moved: only
// the words a runner hands on then go to the decider, `rm -rf dist && npm run build` keeps its allow.)
const TREE_SAFE = /^(cd|pushd|popd|echo|printf|true|false|:|pwd|ls|test|\[|\[\[|sleep|date|export|set|unset|mkdir|touch|cat|head|tail|wc|grep|egrep|fgrep|rg|which|type|hash|basename|dirname|realpath|readlink|stat|file|sort|uniq|cut|tr|jq|diff|cmp|npm|npx|pnpm|pnpx|yarn|bun|bunx|just|tox|hatch|pdm|nox|cargo|go|meson|uv|uvx|poetry|pipenv|node|tsc|pytest|python3?|ruff|mypy|black|isort|eslint|prettier|jest|vitest)$/;
const TREE_WRAPPERS = /^(env|time|timeout|nice|nohup|stdbuf|ionice|command|exec)$/;
// (Round 226, Sol, Opus: a wrapper runs the program after its own options, assignments and durations, not
// whichever later word looks safe, `env rm -rf package.json test`; and a runner's launcher runs a program
// of its own, `uv run rm package.json`, `pnpm exec rm`, `poetry run gzip`: the program that runs is judged.)
const LAUNCHERS: Record<string, RegExp> = { uv: /^run$/, npm: /^(exec|x)$/, pnpm: /^(exec|dlx)$/, yarn: /^(exec|dlx)$/, bun: /^x$/, poetry: /^run$/, pdm: /^run$/, hatch: /^run$/, pipenv: /^run$/ };
// (Round 228, Opus, closed bluntly as the listed tools' removing options circled: `tox --devenv w`, `go mod
// vendor -o w`, `eslint --cache-location package.json`: in a call of more than one command, a listed runner or
// dev tool with any option word counts as a tree change; shell utilities keep their options.)
const TREE_SUB = /^(run|test|t|exec|x|build|b|check|c|start|lint|vet|bench|doc|clippy|fmt|compile|introspect|list|ls|tree|version|help|info|why|outdated|typecheck|dev|serve|preview|r|e)$/;
const TREE_SCRIPT = /^(test|build|lint|start|dev|serve|preview|check|typecheck|format|fmt|bench|docs?|ci|e2e|coverage)(:[\w:-]+)?$/;
const TREE_TOOLS = /^(npm|npx|pnpm|pnpx|yarn|bun|bunx|just|tox|hatch|pdm|nox|cargo|go|meson|uv|uvx|poetry|pipenv|node|tsc|pytest|python3?|ruff|mypy|black|isort|eslint|prettier|jest|vitest)$/;
function treeSafeWords(words: string[], depth = 0, multi = false): boolean {
  if (depth > 8) return false;
  while (words.length && /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(words[0])) words = words.slice(1);
  if (!words.length) return true;
  // (Round 231, Opus: a program word with a `/` runs a file, `script/test`, `bin/npm`, never the listed tool of
  // that name: a tree change.)
  if (words[0].includes("/")) return false;
  const name = path.basename(words[0]);
  if (TREE_WRAPPERS.test(name)) {
    let k = 1;
    while (k < words.length && (words[k].startsWith("-") || /^\d+(\.\d+)?[smhd]?$/.test(words[k]) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k]))) k++;
    return treeSafeWords(words.slice(k), depth + 1, multi);
  }
  if (!TREE_SAFE.test(name)) return false;
  if (multi && TREE_TOOLS.test(name) && words.slice(1).some((w) => w.startsWith("-") && w !== "--")) return false;
  // (Round 75, Opus: and listed readers that write through an option or an operand, `sort -o .gitignore`, `uniq a
  // .gitignore`, `file -C`: with any option, or uniq with a second operand.)
  if (multi && /^(sort|uniq|file)$/.test(name) && words.slice(1).some((w) => w.startsWith("-") && w !== "-")) return false;
  if (multi && name === "uniq" && words.slice(1).filter((w) => !w.startsWith("-") || w === "-").length > 1) return false;
  // (A runner or tool that runs code given on its line, `node -e`, `python -c`, may remove too.)
  if (/^(node|python3?)$/.test(name) && words.some((w) => /^-[ec]$|^--eval|^-[A-Za-z]*[ec]$/.test(w))) return false;
  // (Round 227, Opus: and listed programs that empty a directory: `python3 -m venv --clear w` (any `-m`
  // module), `uv venv`, pytest's `--basetemp`.)
  if (/^python3?$/.test(name) && words.some((w) => /^-[A-Za-z]*m/.test(w))) return false;
  if (/^(pytest|py\.test)$/.test(name) && words.some((w) => /^--base/.test(w))) return false;
  const dd = words.indexOf("--");
  const sub = words.findIndex((w, k) => k > 0 && (dd < 0 || k < dd) && !w.startsWith("-"));
  if (name === "uv" && words[sub] === "venv") return false;
  // (Round 227, Sol: a launcher's option may take the next word as its value, `uv run --group test rm`: an
  // option without an attached `=value` before the program leaves the program unknown.)
  const launched = (from: number): string[] | undefined => {
    let k = from;
    while (k < words.length && words[k].startsWith("-")) {
      if (words[k] !== "--" && !words[k].includes("=")) return undefined;
      k++;
    }
    return words.slice(k);
  };
  const judge = (ws: string[] | undefined) => ws !== undefined && treeSafeWords(ws, depth + 1, multi);
  if (/^(npx|uvx|bunx|pnpx)$/.test(name)) return judge(launched(1));
  if (sub > 0 && LAUNCHERS[name]?.test(words[sub])) return judge(launched(sub + 1));
  // (Round 230, Opus: yarn's and bun's `run` runs a dependency's binary where no script has the name, `yarn run
  // rimraf vendor`: a word after it but a build, test or run script name is judged as the program launched.)
  if ((name === "yarn" || name === "bun") && words[sub] === "run") {
    const next = launched(sub + 1);
    if (next !== undefined && next.length && !TREE_SCRIPT.test(next[0])) return judge(next);
  }
  // (Round 229, Opus: and a listed tool's own subcommand deletes a fixed directory, `cargo vendor`, `cargo
  // clean`, `go mod vendor`: in a call of more than one command, a subcommand other than one that builds,
  // tests or runs counts as a tree change.)
  if (multi && /^(npm|pnpm|yarn|bun|cargo|go|uv|poetry|pdm|hatch|pipenv|tox|meson)$/.test(name) && sub > 0 && !TREE_SUB.test(words[sub])) return false;
  return true;
}
function changesTree(parsed: Parsed): boolean {
  // (Round 230: a lone command removes nothing before another: the check reads calls of two or more, and
  // nested code at its own level, `bash -c 'rm x && npm test y'`.)
  if (parsed.cmds.length < 2) return false;
  // (Round 74, Opus: and a redirect into a file, `: > .gitignore; rg TODO`.)
  return parsed.cmds.some((c) => !treeSafeWords(c.argv, 0, true) || c.out.some((t) => !/^\/dev\/(null|stdout|stderr|tty|fd\/\d+)$/.test(t)));
}

function evaluateParsed(parsed: Parsed, scope: Scope, depth: number): Verdict {
  if (!scope.treeChanged && changesTree(parsed)) scope = { ...scope, treeChanged: true };
  const verdict = evaluateParsedOnce(parsed, scope, depth);
  // (Round 119, Opus: a pipe after a group, `(ssh host cat x; :) | sh`, marks the next command
  // `piped`; one around nested code comes down as `inPipe`.)
  const piped = !!scope.inPipe || parsed.cmds.some((c) => c.next === "|" || c.piped);
  if (verdict.action === "classify" && piped && parsed.cmds.some((c) => c.argv.some((w) => path.basename(w) === "ssh"))) return worst(verdict, ask("ssh runs on a remote host, in a call with a pipe"));
  // (Round 123, Opus, Sol: ssh sends the input it inherits: a redirect on its group, loop or
  // `exec`, `{ ssh ...; } < notes.txt`, `while read l; do ssh ...; done < list`, `exec < f`.)
  // (A subshell's own redirect, `( ssh ... ) < f`, is not kept by the parse: a call with one counts.)
  const fed = !!parsed.grouped || parsed.cmds.some((c) => !!c.heredoc || (c.in ?? []).some((f) => f !== "/dev/null"));
  if (verdict.action === "classify" && fed && parsed.cmds.some((c) => c.argv.some((w) => path.basename(w) === "ssh"))) return worst(verdict, ask("ssh runs on a remote host, in a call that redirects input"));
  // (Round 124, Opus: ssh forwards some variables, `SendEnv NO_COLOR COLORTERM`, `TERM` with -t:
  // a call that sets one, before ssh, behind `env`, or by an assignment or `export` before it,
  // keeps ssh's ask.)
  const assigns = (w: string) => /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(w);
  const envSet = parsed.cmds.some((c) => {
    const at = c.argv.findIndex((w) => path.basename(w) === "ssh");
    if (at > 0 && c.argv.slice(0, at).some(assigns)) return true;
    return ["export", "declare", "typeset", "readonly", "local"].includes(c.argv[0] ?? "") || (c.argv.length > 0 && c.argv.every(assigns));
  });
  if (verdict.action === "classify" && envSet && parsed.cmds.some((c) => c.argv.some((w) => path.basename(w) === "ssh"))) return worst(verdict, ask("ssh runs on a remote host, in a call that sets a variable it may forward"));
  // (Round 161, Neon: arithmetic is judged as `0`, `: $((TERM=1)); ssh host env`, `ssh host $((-4))
  // env`, and a descriptor copy is dropped, `ssh host id <&3`: where the text that runs holds either,
  // or a variable is assigned where the judged text does not show it, ssh keeps its ask.)
  if (verdict.action === "classify" && (scope.unjudged || scope.reassigned?.size) && parsed.cmds.some((c) => c.argv.some((w) => path.basename(w) === "ssh"))) return worst(verdict, ask("ssh runs on a remote host, in a call whose arithmetic or descriptor copies the rules do not see"));
  // (Round 163, Neon: an expansion that assigns in ssh's own command, a wrapper's option,
  // `exec -a"${NO_COLOR:=$S}" ssh host env`, sets a variable it forwards: in any command, it asks.)
  if (verdict.action === "classify" && parsed.cmds.some((c) => c.argv.some((w) => path.basename(w) === "ssh")) && parsed.cmds.some((c) => c.argv.some((w) => /\$\{[^}]*:?=/.test(w)))) return worst(verdict, ask("ssh runs on a remote host, in a call that sets a variable it may forward"));
  // (Round 125, Opus, closed bluntly as ssh's siblings circled: `printf -v TERM`, `for TERM in`,
  // `builtin export`, `eval`, `getopts`, `mapfile` set a variable it forwards. ssh reaches the
  // model only beside commands that set and run nothing: echo, printf with no -v, true, false, :,
  // sleep, date, cd.)
  // (Round 127, Neon: by the program the command runs, not any word, `printf ... ssh; ssh -t`.)
  const sshCmd = (c: Simple) => path.basename(unwrap(c.argv)[0] ?? "") === "ssh";
  const inert = (c: Simple) => {
    const [first = "", ...rest] = c.argv;
    if (c.argv.some(assigns)) return false;
    // (Round 127, Neon: an expansion that assigns, `: "${NO_COLOR:=$T}"`, or arithmetic, sets a
    // variable; printf with a run-time word may be given -v.)
    if (c.argv.some((w) => /\$\{[^}]*[:]?[=]|\$\(\(/.test(w))) return false;
    if (first === "printf") return !rest.some((a) => /^-[a-zA-Z]*v/.test(a)) && !(c.dyn ?? []).some(Boolean);
    return ["echo", "true", "false", ":", "sleep", "date", "cd"].includes(first);
  };
  // (Round 128, Opus: ssh behind a runner, `uv run ssh`, counts as present; only a command whose
  // program is ssh is no companion.)
  if (verdict.action === "classify" && parsed.cmds.some((c) => c.argv.some((w) => path.basename(w) === "ssh")) && parsed.cmds.some((c) => !sshCmd(c) && !inert(c))) return worst(verdict, ask("ssh runs on a remote host, beside other commands"));
  return verdict;
}
function evaluateParsedOnce(parsed: Parsed, scope: Scope, depth: number): Verdict {
  let verdict: Verdict = parsed.opaque ? classify("shell syntax the rules do not model") : ALLOW;
  // Relative paths are only trusted while the working directory is known.
  const local: Scope = { ...scope, vars: new Map(), loopVars: new Set(), loopValues: new Map(), links: new Map(scope.links ?? []) };
  const BINDERS = ["for", "select", "read", "mapfile", "readarray"];
  if (parsed.cmds.some((c) => BINDERS.includes(c.argv[0]) || (["while", "until", "if", "!"].includes(c.argv[0]) && BINDERS.includes(c.argv[1])))) local.binds = true;
  const hasCd = parsed.cmds.some((c) => ["cd", "pushd", "popd"].includes(c.argv[0]));
  if (hasCd && parsed.grouped) local.cwd = undefined;
  // A variable is followed only when the command names it once, in the assignment, and at the
  // top level: a branch, a loop, `read` or a second assignment could give it another value. A
  // nested shell does not see unexported variables, so it starts with none.
  const words = parsed.cmds.flatMap((c) => [...c.argv, ...c.out, ...(c.in ?? [])]).join(" ");
  // (Project review 3, round 4, Mythos: an expansion that assigns is a second assignment, which
  // the count of bare names does not see: after `x=; : "${x:=.md}"`, `AGENTS$x` is `AGENTS.md`.
  // Read where the parser reads every expansion, a heredoc's body and `${x[0]:=.md}` included,
  // and by the text of the words, which is what an `eval` runs.)
  // (Round 5, Mythos: arithmetic that assigns is another, kept by the parser with these. And a
  // builtin takes the name it sets on its option's letter, where the count of bare names passes
  // it by: `x=foo; printf -vx ''` and `wait -px` leave `$x` empty. In a command that names such a
  // builtin, a word of options that ends in the name names it.)
  const setters = parsed.cmds.map((c) => c.argv.join(" ")).filter((text) => SETS_NAMES.test(text)).join(" ");
  // (Project review 3, round 24, Sol: an option word held in an expansion, `op=-vv; printf "$op"
  // %s .git`, can name any variable, so none keeps its known value.)
  const dynamicSetter = parsed.cmds.some((c) => {
    const at = c.argv.findIndex((w) => w === "printf" || w === "wait");
    if (at < 0) return false;
    const rest = c.argv.slice(at + 1);
    // (Round 25, Opus: only a word that begins with an expansion can become an option; `$!`,
    // `$$`, `$?`, `$#` are numbers.)
    // (Round 26, Opus, Sol: or a word that begins with `-` and holds an expansion, `printf "-$op"`.)
    // (Round 31, Opus: `$!` is empty until a background job starts, so it counts as a number only
    // as the whole word: `printf "$!"-vf ...` is `printf -vf ...`.)
    const dynamic = (w: string) => { const v = /^\$(?:!|\{!\})$/.test(w) ? "" : w.replace(/\$[$?#]/g, ""); return /^[$`]/.test(v) || (v.startsWith("-") && /[$`]/.test(v)); };
    if (c.argv[at] !== "printf") return rest.some(dynamic);
    // (Round 27, Opus, Sol: every word in printf's option area, `printf -v line "$op"` too.)
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === "--") return false;
      if (dynamic(a)) return true;
      if (a === "-v") i++;
      else if (!/^-v./.test(a)) return false;
    }
    return false;
  });
  const attached = (name: string) => dynamicSetter || new RegExp(`(^|[^\\w$])-[A-Za-z]*${name}(?!\\w)`).test(setters);
  const defaulted = (name: string) => !!parsed.assigns?.has(name) || !!scope.reassigned?.has(name) || new RegExp(`\\$\\{${name}(\\[[^\\]]*\\])?:?=`).test(words) || attached(name);
  // (Project review 7, from review 5: an option letter of the same name, the `n` of `-n`, is no
  // other mention of the variable: `n=5; head -n$n a`. No bash builtin sets a variable named by a
  // word that begins with `-`.)
  const namedOnce = (name: string) => !defaulted(name) && (words.match(new RegExp(`(^|[^$\\w{-])${name}(?!\\w)`, "g")) ?? []).length === 1;
  // (Project review 5, round 6, Mythos: a name bash sets by itself is never the environment's,
  // whatever the call shows of it: `read -r < names.txt; column -t "$REPLY"`, `[[ .env =~ .* ]];
  // column "$BASH_REMATCH"`, `column "$_"` after any command.)
  local.unassigned = (name: string) => !BASH_SETS.test(name) && !defaulted(name) && !new RegExp(`(^|[^$\\w{])${name}(?!\\w)`).test(words);
  const track = depth === 0 && !parsed.grouped;
  // The patterns of the parts that decide. A prompt offers one only when it covers them all.
  const patterns = new Set<string | undefined>(parsed.opaque ? [undefined] : []);
  // After a `cd` that can fail (to a directory that is not there yet), the commands joined to it by
  // `&&` run in that directory, and those after a `;`, `||` or `&` in either one.
  // A `{ ...; }` group in that chain is part of it, whatever separates the commands inside.
  let failableCd = false;
  let braces = 0;
  let previous: Simple | undefined;
  // (Project review 3, round 5, Mythos: an assignment is followed as one that ran only where
  // every run of the call reaches it: `false && x=foo; echo hi > .git$x/hooks/pre-commit` writes
  // in `.git`, and so does the second command of a branch, a loop or a group, `if false; then :;
  // x=foo; fi`. `listed`: an `&&` or an `||` stands before the command in its list. `inside`:
  // the compound commands open around it, counted by the reserved words that lead each command;
  // a `case`, a `function` or a `coproc`, whose ends the count does not read, leaves it open
  // for the rest of the call.)
  let listed = false;
  let inside = 0;
  // (Round 6, Mythos: nor where its list is a background job, or a failure earlier on its line
  // may have ended the line (`reach`); and not at all in a call of several lines that names a
  // builtin which makes a variable read-only, where any assignment may be the one that fails.)
  const { background, skipped } = reach(parsed);
  const fixed = !!parsed.lines && FIXES_NAMES.test(words);
  for (const cmd of parsed.cmds) {
    if (!cmd.nested && failableCd && previous && ((!["&&", "|"].includes(previous.next ?? "") && braces === 0) || braces < 0)) {
      local.cwd = undefined;
      failableCd = false;
    }
    if (!cmd.nested) {
      if (previous?.next === "&&" || previous?.next === "||" || cmd.after) listed = true;
      else if (previous?.next !== "|") listed = false;
      inside = opened(inside, cmd.argv);
      previous = cmd;
      for (const w of cmd.argv) {
        if (w === "{") braces++;
        else if (!RESERVED.has(w)) break;
      }
      if (cmd.argv[0] === "}") braces--;
    }
    const [kw, name, inKw, ...values] = cmd.argv;
    if (track && kw === "for" && inKw === "in" && values.every((w) => /^[\w./@:+-]+$/.test(w)) && namedOnce(name)) local.loopVars!.add(name);
    if (track && kw === "for" && inKw === "in" && values.every((w, k) => /^[\w./@:+*?[\]-]+$/.test(w) && !cmd.dyn?.[3 + k]) && namedOnce(name)) (local.loopValues ??= new Map()).set(name, values);
    // (Round 119, Opus: a command in a pipe hands that down to the code it runs, `bash -c 'ssh
    // host cat x;' | sh`: see evaluateParsed.)
    const part = simple(cmd, (cmd.next === "|" || cmd.piped) && !local.inPipe ? { ...local, inPipe: true } : local, depth);
    if (part.action === "classify" || part.action === "ask") patterns.add(part.pattern);
    verdict = worst(verdict, part);
    if (verdict.action === "deny") return verdict;
    const apart = cmd.subshell || background.has(cmd) || skipped.has(cmd);
    if (apart) {
      if (["cd", "pushd", "popd"].includes(cmd.argv[0])) local.cwd = undefined;
    } else if (cmd.argv[0] === "cd" && local.cwd) {
      // `cd -` goes to $OLDPWD, which is not known.
      // `cd -L`, `cd -P` and `cd --` before one word go there too (round 38).
      const cdArgs = cmd.argv.slice(1);
      // (Round 233, Neon: bash's `cd` is logical, `cd link && cd ..` goes back through the link's name, where
      // the check's real path does not; `cd -P` the other way: a `cd` that crosses a link, or `-P`, leaves the
      // directory unknown.)
      const physical = cdArgs.slice(0, -1).includes("-P");
      while (cdArgs.length > 1 && /^(-L|-P|--)$/.test(cdArgs[0])) cdArgs.shift();
      let to = cdArgs.length === 1 && cdArgs[0] !== "-" ? resolveWord(cdArgs[0], local) : cdArgs.length === 0 ? HOME : undefined;
      if (to && cdArgs.length === 1) {
        const w = expandVars(cdArgs[0], local).replace(/^~(?=\/|$)/, HOME);
        const logical = path.normalize(path.isAbsolute(w) ? w : path.resolve(local.cwd, w));
        if (physical || logical !== to) to = undefined;
      }
      const there = !!to && !!fs.statSync(to, { throwIfNoEntry: false })?.isDirectory();
      local.cwd = there || (to && cmd.next === "&&") ? to : undefined;
      failableCd = !there && local.cwd !== undefined;
      braces = 0;
    } else if (cmd.argv[0] === "pushd" || cmd.argv[0] === "popd") local.cwd = undefined;
    for (const [name, value] of (track && !listed && inside === 0 && !apart && !fixed && assignments(cmd.argv)) || []) {
      // The text is kept and resolved where it is used, after any later `cd`, as the shell does.
      // Only one word of plain text is followed: no expansion, blank or glob. `~` at its start is
      // expanded in an assignment.
      const text = expandVars(value, local);
      const i = cmd.argv.findIndex((w) => w.startsWith(`${name}=`));
      // (Project review 3, round 3, Mythos: not a name bash gives a value of its own, whatever the
      // command assigns: `FUNCNAME=x; mkdir sub/.git$FUNCNAME` makes `sub/.git`, `REPLY` is what a
      // `read` took, `$DIRSTACK` is where the command runs.)
      if (namedOnce(name) && !BASH_SETS.test(name) && /^[\w./~@%+,:=-]*$/.test(text) && !cmd.dyn?.[i]) local.vars!.set(name, text.startsWith("~/") || text === "~" ? HOME + text.slice(1) : text);
    }
  }
  if (depth === 0) scope.resolvedVars = local.vars;
  return verdict.pattern && patterns.size > 1 ? { ...verdict, pattern: undefined } : verdict;
}

// Project review 6 (Sol, Opus, Neon): the build, test, lint and format tools and the package
// managers work on the places their words name, read or written, through options no table
// lists in full: a formatter rewrites the files it is given (`prettier --write AGENTS.md`,
// `shfmt -w .git/hooks/pre-commit`), a build writes where `-o` says (`go build -o
// .git/hooks/x`), a config or a module is loaded from where an option points (`jest --config
// /dev/stdin`, `mocha --require ../x.js`, `npm test --prefix ..`, `cargo run --manifest-path
// ../Cargo.toml`), and the project they run is the directory they start in (`cd .. && make`).
// Bluntly, for every word, an option's value after `=` and a short option's attached path
// included: a protected name (the plugin's, opencode's, a `.git` component) asks, and a path
// outside the project, the temp directories and the allowed places goes to the decider, as does
// a run in such a directory. Words built at run time are judged elsewhere (runtimeReads).
// (Rounds 10 and 11, Sol, Opus: where the kernel's walk of a word leads, a link followed before
// a `..` after it, `-Cext/..`, `-MFdeep/../x`, and for a file not made yet, through the parents
// that are there, `-MFext/deps.d`. A word that starts with `/` is walked from the root.)
function walked(raw: string, scope: Scope): string | undefined {
  const text = expandHome(raw);
  if (!text.startsWith("/") && scope.cwd === undefined) return undefined;
  let at = text.startsWith("/") ? "/" : realish(scope.cwd!);
  for (const c of text.split("/")) {
    if (!c || c === ".") continue;
    if (c === "..") {
      at = path.dirname(at);
      continue;
    }
    at = path.join(at, c);
    try {
      at = fs.realpathSync.native(at);
    } catch {
      // Not there (yet): the rest is joined as written.
    }
  }
  return at;
}
const protectedPlace = (p: string, scope: Scope) => isGuarded(p, scope) || isPiFile(p, scope) || /(^|\/)\.git(\/|$)/.test(p);
// (Round 295, Opus: and bundle, whose `exec` reads the Gemfile and .bundle/config of where it runs, `cd /tmp && bundle
// exec ls` running that config's bin directory's `ls`: it reads its places as the other runners do.)
export const PROJECT_TOOLS = new Set([...DEV_TOOLS, ..."go cargo npm npx pnpm pnpx yarn bun bunx uv uvx deno poetry pipenv pdm hatch bundle".split(" ")]);
const plainSpelling = (w: string) => !/['"\\]/.test(w) && !/(^|[=:,])~(?!\/)/.test(w);
// The alternatives of the braces in a word a tool expands as a glob itself (all its braces, as
// prettier's and eslint's glob libraries do); [] for a word with no glob, undefined for one too
// large to follow.
function toolGlobSpellings(word: string): string[] | undefined {
  // (Round 1, Opus: an extglob, `!(README).md`, `.?(claude)`, is not read.)
  // (Cross-check 2, Opus: picomatch reads `(a|b)` as either.)
  // (Round 7, Opus: a bracket that closes past a `/`, `.husky[/]pre-commit`, is one class to
  // picomatch, a `/` to the walk; and one that begins with `]`, `[]A]`, `[!]x]`, a class of `]`
  // to picomatch and an empty one to a JavaScript regex.)
  if (/[?*+@!]\(/.test(word) || word.includes("[:") || /\(.*\|/.test(word) || /\[[^\]]*\//.test(word) || /\[[!^]?\]/.test(word)) return undefined;
  if (!/[{*?[]/.test(word)) return [];
  if (!word.includes("{")) return [word];
  return expandBraces(word, "u".repeat(word.length))?.map(([w]) => w);
}
// Whether a glob part (between `/`, `=`, `,`, `:` or blanks) that does not begin with `*` can
// match a protected file or directory's name: `[A]GENTS.md`, `AGENT?.md`, `.cl*`. A part that
// begins with `*` (`*.md`, `**`) matches every name of a kind, and no dot file.
const PROTECTED_BASENAMES = ["AGENTS.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD", "AGENTS.override.md", ".git", ".claude", ".opencode", ".agents", ".pi", "opencode.json", "opencode.jsonc", ".husky", ".lefthook", ".pre-commit-config.yaml", ".pre-commit-config.yml", ".overcommit.yml", ...["lefthook", ".lefthook", "lefthook-local", ".lefthook-local"].flatMap((n) => ["yml", "yaml", "toml", "json"].map((e) => `${n}.${e}`))];
// A glob part as a regular expression, in the reading of the glob libraries dev tools use (dot
// names match, `[!...]` negates, a `\` escapes); undefined where it holds an extglob.
function toolGlobPart(part: string): RegExp | undefined {
  // (Cross-check, Opus: picomatch reads POSIX classes, `[[:punct:]]husky`; not read here.)
  if (/[?*+@!]\(/.test(part) || part.includes("[:")) return undefined;
  let re = "";
  for (let k = 0; k < part.length; k++) {
    const c = part[k];
    if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else if (c === "\\") re += (part[k + 1] ?? "").replace(/[.+^${}()|[\]\\*?]/g, "\\$&"), k++;
    else if (c === "[") {
      const close = part.indexOf("]", k + 2);
      if (close < 0) {
        re += "\\[";
        continue;
      }
      const body = part.slice(k + 1, close).replace(/^!/, "^").replace(/\\/g, "\\\\");
      // (Round 7, Sol: picomatch and micromatch match a bracket as its class or as its own
      // text, a directory named `[id]` too.)
      const text = part.slice(k, close + 1).replace(/[.+^${}()|[\]\\*?]/g, "\\$&");
      re += `(?:[${body}]|${text})`;
      k = close;
    } else re += c.replace(/[.+^${}()|\]]/g, "\\$&");
  }
  try {
    return new RegExp(`^${re}$`);
  } catch {
    return undefined;
  }
}
// (Project review 7, round 1, Sol: a dev tool's own glob matches dot names, `prettier --write
// "[.]husky/pre-commit"`. It is expanded on disk as its glob library does, dot names and `**` at
// any depth included, and each match is held to the protected checks: the first match that is
// protected, null where the glob holds an extglob or the walk passes 20,000 entries, undefined
// for none.)
const isSymlinkAt = (p: string) => {
  try {
    return fs.lstatSync(p).isSymbolicLink();
  } catch {
    return false;
  }
};
// Whether a directory option's value, walked part by part from `from` as the kernel walks it, crosses a link;
// undefined where `from` cannot be placed.
export function walkCrossesLink(from: string, value: string): boolean | undefined {
  let walkAt: string;
  try {
    walkAt = value.startsWith("/") ? "/" : fs.realpathSync.native(from);
  } catch {
    return undefined;
  }
  for (const part of value.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      walkAt = path.dirname(walkAt);
      continue;
    }
    walkAt = path.join(walkAt, part);
    // (Review 8, round 21, Sol 6.2: an entry that cannot be read is no proof of a plain directory: only one that is
    // not there reads as no link.)
    try {
      if (fs.lstatSync(walkAt).isSymbolicLink()) return true;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") return undefined;
    }
  }
  return false;
}
// (Review 8, round 21, Opus: go reads an option's file where `-C` moves it, `go -C sub/a/b build -overlay=o.json .`,
// but the change-time check reads it where the call stands: beside a go `-C`, any option word but these plain flags
// is the decider's.)
export const GO_PLAIN_FLAG = /^--?(v|x|n|a|race|msan|asan|cover|short|json|failfast|trimpath|benchmem|modcacherw|linkshared|i|u|t|m)$/;
function toolGlobHit(spellings: string[], scope: Scope, ignoresChanged = false, dotMatch = true, nestedGitSkipped = true): string | null | undefined {
  let budget = 20000;
  for (const w of spellings) {
    if (!/[*?[\\]/.test(w)) continue;
    if (scope.cwd === undefined && !w.startsWith("/")) return null;
    const parts = w.split("/").filter((p, k) => p !== "" || k === 0);
    // (Project review 7, round 68, Neon: a `**` joined to text in a part, `sub/**.md` from
    // `{docs,sub/**}.md`, `**.md`, crosses directories in picomatch and tinyglobby, which this walk,
    // reading it as `*`, does not follow: the decider's.)
    if (parts.some((p) => p.includes("**") && p !== "**")) return null;
    let at = w.startsWith("/") ? "/" : scope.cwd!;
    let i = w.startsWith("/") ? 1 : 0;
    for (; i < parts.length && !/[*?[\\]/.test(parts[i]); i++) at = path.join(at, parts[i]);
    const found: string[] = [];
    const walk = (dir: string, k: number): boolean => {
      if (k === parts.length) {
        if (fs.existsSync(dir) || isSymlinkAt(dir)) found.push(dir);
        return true;
      }
      const part = parts[k];
      if (!/[*?[\\]/.test(part)) return walk(path.join(dir, part), k + 1);
      let names: fs.Dirent[];
      try {
        names = fs.readdirSync(dir, { withFileTypes: true });
      } catch (e) {
        return (e as NodeJS.ErrnoException).code === "ENOENT" || (e as NodeJS.ErrnoException).code === "ENOTDIR";
      }
      budget -= names.length;
      if (budget < 0) return false;
      if (part === "**") {
        // (Cross-check 2, Opus: a last `**` names every file below, which this walk, made to
        // find the parts after it, does not list: the decider's.)
        if (k === parts.length - 1) return false;
        if (!walk(dir, k + 1)) return false;
        // (Round 6, Sol: a link to a directory, which the tools' glob libraries follow into, is
        // not walked here: the decider's.)
        // (Cross-checks, Sol, Opus: one that loops or leads where the user cannot read, ELOOP or
        // EACCES, is unread too.)
        const linkedDir = (n: fs.Dirent) => {
          if (!n.isSymbolicLink()) return false;
          try {
            return !!fs.statSync(path.join(dir, n.name), { throwIfNoEntry: false })?.isDirectory();
          } catch {
            return true;
          }
        };
        if (names.some(linkedDir)) return false;
        // (As prettier and eslint do: no node_modules or .git directory matches a glob part,
        // unless an option changes what they ignore; one named in full is read as any other name.)
        // (Round 21, Sol: a tool that does not skip .git reaches it, `markdownlint --fix --dot
        // "**/*.md"`: a .git met is a protected match, not walked.)
        for (const n of names) {
          if (!n.isDirectory()) continue;
          // (A glob library that matches no dot name by `*` or `**`, minimatch without `dot`.)
          if (!dotMatch && n.name.startsWith(".")) continue;
          if (n.name === ".git") {
            // (Round 23, Opus: eslint ignores only the top `.git`; prettier every one.)
            if (ignoresChanged || (!nestedGitSkipped && dir !== scope.cwd)) found.push(path.join(dir, n.name));
            continue;
          }
          if ((ignoresChanged || n.name !== "node_modules") && !walk(path.join(dir, n.name), k)) return false;
        }
        return true;
      }
      const re = toolGlobPart(part);
      if (!re) return false;
      for (const n of names) {
        if (!re.test(n.name)) continue;
        if (!dotMatch && n.name.startsWith(".") && !part.startsWith(".")) continue;
        if (n.name === ".git") {
          if (ignoresChanged || (!nestedGitSkipped && dir !== scope.cwd)) found.push(path.join(dir, n.name));
          continue;
        }
        if ((ignoresChanged || n.name !== "node_modules") && !walk(path.join(dir, n.name), k + 1)) return false;
      }
      return true;
    };
    if (!walk(at, i)) return null;
    // (Cross-check, Sol, Opus: a match is judged where it leads too, `hooks-*/pre-commit` with
    // `hooks-link -> .husky`; one that leads out of the project goes to the decider.)
    // (Round 26, Opus: and a credential file, which the tool may print, `prettier "**/*.json"`
    // beside a nested credentials.json; the credential check reads `**` as bash's `*`.)
    // (Round 66, Neon: a dev tool is no program that reads a proved PEM as it stands.)
    const protectedAt = (p: string) => protectedPlace(p, scope) || p.split("/").some((n) => PROTECTED_BASENAMES.includes(n)) || (() => { const was = pemProofOff; pemProofOff = true; try { return isSecretPath(p); } finally { pemProofOff = was; } })();
    const hit = found.find((p) => protectedAt(p) || protectedAt(realish(p)));
    if (hit) return hit;
    if (found.some((p) => !isLocal(realish(p), scope))) return null;
    // (Round 305, Mythos: or into a temp directory another program may have filled, `eslint 'l?k/**/*.js'` with `lnk
    // -> /tmp/x`: the decider's.)
    if (found.some((p) => tempOutsideProject(realish(p), scope))) return null;
  }
  return undefined;
}
function globNamesProtected(spellings: string[]): boolean {
  for (const w of spellings) {
    for (const part of w.split(/[\/=,:;\s]+/)) {
      if (!/[*?[]/.test(part) || part.startsWith("*")) continue;
      let re = "";
      for (let k = 0; k < part.length; k++) {
        const c = part[k];
        if (c === "*") re += "[^/]*";
        else if (c === "?") re += "[^/]";
        else if (c === "[") {
          const close = part.indexOf("]", k + 2);
          if (close < 0) {
            re += "\\[";
            continue;
          }
          const body = part.slice(k + 1, close).replace(/^!/, "^").replace(/\\/g, "\\\\");
          re += `[${body}]`;
          k = close;
        } else re += c.replace(/[.+^${}()|\\\]]/g, "\\$&");
      }
      let test: RegExp;
      try {
        test = new RegExp(`^${re}$`);
      } catch {
        return true;
      }
      if (PROTECTED_BASENAMES.some((n) => test.test(n))) return true;
    }
  }
  return false;
}

// (Project review 7, from review 6: `uv run -p /tmp/x/python` runs a python from a temp
// directory, which counts as the project's for writes, but where any program may have put one.
// A python named by its path there goes to the decider unless the session wrote it.)
// The keys of an npmrc as npm's ini reader takes them (a line with no `=` is a key set to true);
// a string where the file holds a section, a line the check cannot read as npm does, or cannot be
// read; undefined where there is none.
export function npmrcKeys(file: string): string[] | string | undefined {
  try {
    fs.lstatSync(file);
  } catch {
    return undefined;
  }
  let text: string;
  try {
    // (Round 153, Opus: a FIFO would hold the read: only a regular file is read.)
    if (!fs.statSync(file).isFile()) return `${file} is not a regular file`;
    text = fs.readFileSync(file, "utf8");
  } catch {
    return `${file} cannot be read`;
  }
  const keys: string[] = [];
  for (const raw of text.split(/[\r\n]+/)) {
    const line = raw.trim();
    if (!line || line.startsWith(";") || line.startsWith("#")) continue;
    if (line.startsWith("[")) return `${file} holds a section (${line.slice(0, 40)})`;
    const key = line.split("=")[0].trim();
    if (!/^[A-Za-z0-9_@\/:.-]+(\[\])?$/.test(key)) return `${file} holds a line the check cannot read as npm does (${line.slice(0, 40)})`;
    keys.push(key.replace(/\[\]$/, ""));
  }
  return keys;
}
// (Round 198, Opus, closed bluntly: tox finds its config in where the call stands or any directory above
// and runs its commands from that config's directory, `cd src && tox -- lnk/x.py`, `-- ../tests/t.py`; hatch
// runs from its project's root too. Where the call's directory holds no config of the tool's own but one
// above does, where the call's directory is not known, or where an option names the config or project,
// every word handed on (tox's after `--`; hatch's after its subcommand, and after `run`'s script) but a
// plain flag or a word built at run time is the decider's.)
// (Round 237, Opus: a word the shell builds at run time keeps the moved runners' relief only from what the call
// does not set itself: `cd src && f=lnk/x && npm test -- $f`, `p=x; (cd src && npm test -- $p)` set the variable
// where the check does not follow it.)
// (Round 238, Opus: and only a whole word that is one plain reference, `$f`, `${f}`: a default, `${f:-lnk/x}`, text
// beside it, `"$f"lnk/x`, or a substitution, `$(true)lnk/x`, may hand on the call's own literal.)
// (Round 240, Opus, Sol, closed bluntly as the run-time reading circled: the shell's environment is not this
// process's, opencode sets `OPENCODE_SESSION_ID`, `AI_AGENT`, bash a default `TERM`: a moved runner keeps no relief
// for any word built at run time, `cd src && npm test -- "$f"` is the decider's (an over-ask).)
function envRunTime(_a: string, _scope: Scope): boolean {
  return false;
}
// (Round 236, Neon: a quoted or escaped literal `$` is no run-time word, `npm test 'lnk/$id.test.ts'`: with the
// caller's `dyn`, only a word the shell builds at run time keeps its relief.)
function rootedRunner(name: string, args: string[], scope: Scope, dyn?: (k: number) => boolean): Verdict | undefined {
  // (Round 237, Sol: by occurrence: a text is run-time only where every occurrence of it is.)
  const runTime = new Set(args.filter((a) => args.every((b, k) => b !== a || (envRunTime(b, scope) && (!dyn || dyn(k))))));
  // (Round 200, Opus: argparse takes any prefix of a long option, `--roo ..`, `--con ../tox.ini`: a word
  // before `--` that is a prefix of the option, three letters or more, counts as it.)
  const prefixOf = (a: string, opts: string[]) => {
    const w = a.split("=")[0];
    return w.length >= 3 && w.startsWith("--") && opts.some((o) => o.startsWith(w));
  };
  // (Round 201, Opus, closed bluntly: cargo starts each test or bench binary in its package's manifest
  // directory, and go test each test binary in its package's source directory, `cd src && cargo test --test
  // golden -- lnk/config`, `cargo test -p a -- lnk/config`, `go test ./pkg -args lnk/config`. cargo counts as
  // moved where a selector picks the package (`-p`, `--package`, `--manifest-path`, `--workspace`, `--all`,
  // `--exclude`, `-C`), where the call stands without a regular Cargo.toml or with a workspace one, or where
  // the directory is not known; every word it hands the binary (its test-name words and those after `--`)
  // but a plain flag, a numeric `--x=N` or a run-time word is then the decider's. go counts as moved for any
  // package but `.`, or an unknown directory; its words after `-args`, and an unknown `-x=value` flag, are then
  // the decider's.)
  // (Round 208, Neon: a single-dash word of more than one letter may hold a value, `-clnkfile`: only `--word`,
  // `--word=N` and a one-letter `-x` are plain, as in the other moved checks.)
  // (go's flag package reads a single-dash word as one flag name, `-update`, not a letter and its value:
  // for go such a word stays plain.)
  // (The maintainer's decision, after round 283: every word a moved runner hands on is the decider's, a flag and a
  // literal path too, `cd src && npm test -- src/a.test.js`, `cd sub && cargo test -- --nocapture`.)
  const plainHanded = (a: string) => a === "--" || (runTime.has(a) && false);
  if (name === "cargo") {
    const GLOBAL_VAL = ["-C", "--config", "-Z", "--color"];
    let i = 0;
    for (; i < args.length; i++) {
      if (GLOBAL_VAL.includes(args[i])) i++;
      else if (!args[i].startsWith("-") && !args[i].startsWith("+")) break;
    }
    // (Round 246, Mythos: and clippy, which hands rustc its words past `--`, read from the package's directory,
    // `cd src && cargo clippy -- @lnk/args`.)
    const clippy = args[i] === "clippy";
    if (!/^(test|t|bench|clippy)$/.test(args[i] ?? "")) return undefined;
    const end = args.indexOf("--", i);
    const pre = end < 0 ? args.length : end;
    const own = args.slice(0, pre);
    // (Round 202, Sol, Opus: and a selector in a cluster, `-qp other`: any short cluster holding `p` or `C`.)
    // (Round 215, Neon: `-m` is `--manifest-path`, `cargo test -m sub/Cargo.toml`, `-qm`.)
    const selector = own.some((a) => /^(-p|--package|--manifest-path|--workspace|--all|--exclude|-C|-m)(=|$)/.test(a) || /^-[^-]*[pCm]/.test(a));
    const here = (): boolean => {
      if (!scope.cwd) return false;
      try {
        const f = path.join(scope.cwd, "Cargo.toml");
        // (Round 202, Sol: TOML allows `[ workspace ]`, a quoted or dotted key, `workspace.members = ...`:
        // any `workspace` outside a comment counts.)
        // (Round 206, Sol: and an escaped key, `["\u0077orkspace"]`: any `\` outside a comment counts too.)
        // (Round 220: as for pdm, a `#` may sit inside a string: `workspace` or a `\` anywhere counts.)
        return fs.statSync(f).isFile() && !/workspace|\\/i.test(fs.readFileSync(f, "utf8"));
      } catch {
        return false;
      }
    };
    // (Round 240: with no Cargo.toml where the call stands nor above it, cargo finds no package and fails: no move.)
    const above = (): boolean => {
      for (let d = scope.cwd ? path.dirname(scope.cwd) : undefined, k = 0; d && k < 64; k++) {
        if (fs.existsSync(path.join(d, "Cargo.toml"))) return true;
        if (path.dirname(d) === d) break;
        d = path.dirname(d);
      }
      return false;
    };
    const none = !!scope.cwd && !fs.existsSync(path.join(scope.cwd, "Cargo.toml")) && !above();
    // (Round 252, Mythos: clippy's rustc runs from the workspace root cargo finds upward, and a member's manifest
    // says nothing of the workspace, `cd crates/a && cargo clippy -- @lnk/args`, reproduced with cargo: for clippy a
    // Cargo.toml above the call's directory counts as moved too.)
    if (!selector && (here() || none) && !scope.treeChanged && !(clippy && above())) return undefined;
    const VAL = ["-p", "--package", "--test", "--bench", "--example", "--bin", "--features", "-F", "--target", "--target-dir", "--manifest-path", "-m", "--message-format", "--color", "--profile", "-j", "--jobs", "-Z", "--config", "--exclude", "--lockfile-path", "-C"];
    const handed: string[] = [];
    for (let k = i + 1; k < pre; k++) {
      if (VAL.includes(own[k])) k++;
      else if (!own[k].startsWith("-") && !clippy) handed.push(own[k]);
    }
    // (A clippy lint level's value is a lint name, `-W clippy::pedantic`, `-Dwarnings`.)
    if (end >= 0) handed.push(...args.slice(end + 1).filter((a, k, rest) => !(clippy && (/^-[WADF][\w:-]+$/.test(a) || /^(-[WADF]|--(warn|allow|deny|forbid))$/.test(a) || (/^(-[WADF]|--(warn|allow|deny|forbid))$/.test(rest[k - 1] ?? "") && /^[\w:-]+$/.test(a))))));
    const w = handed.find((a) => !plainHanded(a));
    return w === undefined ? undefined : classify(`cargo ${args[i]} runs its binaries from the package's directory, not where the call stands, where it reads ${w}`);
  }
  if (name === "go") {
    if (args[0] !== "test") return undefined;
    // (Round 204, Sol, Opus: `-args` may be a flag's value, `go test -skip -args ./pkg -args lnk/config`: it is
    // found in the walk below, past the values the walk skips.)
    let end = -1;
    const pre = args.length;
    // (Round 203, Sol, Opus: the tables are go's own, a flag taking a value and one not, and a `-test.X`
    // flag is known only where `-X` is: `-test.config=lnk/config` is the binary's. A flag outside them
    // stops go's own reading too, `go test -fullpath ./pkg -- lnk/config` before `-fullpath` was listed:
    // where an unknown flag ends the walk, the call counts as moved.)
    const VALUED = ["-run", "-bench", "-count", "-cpu", "-parallel", "-timeout", "-skip", "-tags", "-p", "-o", "-coverprofile", "-cpuprofile", "-memprofile", "-blockprofile", "-mutexprofile", "-trace", "-outputdir", "-covermode", "-coverpkg", "-benchtime", "-list", "-shuffle", "-fuzz", "-fuzztime", "-fuzzminimizetime", "-exec", "-gcflags", "-ldflags", "-asmflags", "-mod", "-modfile", "-overlay", "-pkgdir", "-toolexec", "-vet", "-memprofilerate", "-blockprofilerate", "-mutexprofilefraction", "-pgo", "-buildmode", "-compiler", "-gccgoflags", "-installsuffix"];
    const FLAGS = ["-benchmem", "-failfast", "-v", "-cover", "-race", "-short", "-x", "-n", "-a", "-work", "-trimpath", "-buildvcs", "-linkshared", "-msan", "-asan", "-fullpath", "-modcacherw", "-artifacts", "-i", "-c", "-json"];
    const VAL = [...VALUED, ...FLAGS];
    // (Round 204, Opus: go knows `-test.X` only for the flags it passes to the test binary.)
    const PASSED = ["-run", "-bench", "-count", "-cpu", "-parallel", "-timeout", "-skip", "-coverprofile", "-cpuprofile", "-memprofile", "-blockprofile", "-mutexprofile", "-trace", "-outputdir", "-benchtime", "-list", "-shuffle", "-fuzz", "-fuzztime", "-fuzzminimizetime", "-memprofilerate", "-blockprofilerate", "-mutexprofilefraction", "-benchmem", "-failfast", "-v", "-short", "-fullpath", "-artifacts"];
    // (Round 208, Neon: go reads `-C` only as the first flag, before `test`'s own; after them it is the
    // binary's, `go test ./pkg -C lnk2/config`: not in the tables, so it ends the walk as unknown.)
    const testName = (f: string) => (/^-test\./.test(f) ? (PASSED.includes("-" + f.slice(6)) ? "-" + f.slice(6) : f) : f);
    const valued = new Set(VALUED);
    // (Round 202, Sol, Opus: go's own parser hands the binary more than `-args` gives: `--` and all after
    // it, an unknown flag and all after it, `-config lnk/config`, and a word after a flag that follows the
    // package list, `./pkg -v lnk/config`, with all after it.)
    const pkgs: string[] = [];
    const handed: string[] = [];
    let afterFlag = false;
    let stopped = false;
    for (let k = 1; k < pre; k++) {
      const a = args[k];
      const flag = a.replace(/^--?/, "-").split("=")[0];
      if (a === "-args" || a === "--args") {
        end = k;
        break;
      }
      if (a === "--") {
        handed.push(...args.slice(k + 1, pre));
        break;
      }
      if (a.startsWith("-")) {
        // (`-C` is go's own as the first flag only, `go test -C sub ./...`: the directory check reads it.)
        if (k === 1 && flag === "-C") {
          if (!a.includes("=")) k++;
          continue;
        }
        const known = VAL.includes(testName(flag));
        if (!known) {
          stopped = true;
          handed.push(...args.slice(k, pre));
          break;
        }
        if (valued.has(testName(flag)) && !a.includes("=")) k++;
        if (pkgs.length) afterFlag = true;
      } else if (pkgs.length && afterFlag) {
        handed.push(...args.slice(k, pre));
        break;
      } else pkgs.push(a);
    }
    const moved = !scope.cwd || stopped || pkgs.some((p) => p !== ".");
    if (!moved) return undefined;
    if (end >= 0) handed.push(...args.slice(end + 1));
    const w = handed.find((a) => !plainHanded(a));
    return w === undefined ? undefined : classify(`go test runs each test binary from its package's directory, not where the call stands, where it reads ${w}`);
  }
  // (Round 200, Opus: nox changes to its noxfile's real directory before any session runs, `cd src && nox
  // -f ../noxfile.py -- lnk/x.py`: a noxfile option (`-f`, a cluster holding `f`, a prefix of `--noxfile`), a
  // noxfile.py where the call stands that is a link, or a call's directory not known, sends every word after
  // `--` but a plain flag or a run-time word to the decider.)
  // (Round 208, Neon: nox's argparse takes positional words as posargs without `--` too, `nox -f
  // ../noxfile.py lnk/x.py`: where nox is moved, every word but the values of its place options, a plain
  // flag or a run-time word is the decider's, session names included (an over-ask).)
  if (name === "nox") {
    const end = args.indexOf("--");
    const pre = end < 0 ? args.length : end;
    let linked = false;
    try {
      linked = !!scope.cwd && fs.lstatSync(path.join(scope.cwd, "noxfile.py")).isSymbolicLink();
    } catch {}
    const moved = !scope.cwd || !!scope.treeChanged || linked || args.slice(0, pre).some((a) => /^-[^-]*f/.test(a) || prefixOf(a, ["--noxfile"]));
    if (!moved) return undefined;
    // (Round 209, Opus: a moved nox reads a relative `--envdir` from the noxfile's directory and reuses the
    // virtualenv there: any `--envdir` (a prefix too) is the decider's once nox is moved.)
    const envdir = args.slice(0, pre).find((a) => /^--envdir(=|$)/.test(a) || prefixOf(a, ["--envdir"]));
    if (envdir) return classify(`nox runs its sessions from its noxfile's directory, where it reads ${envdir}`);
    const NOXVAL = ["-f", "--noxfile", "--envdir"];
    const handedNox: string[] = [];
    for (let k = 0; k < args.length; k++) {
      if (k < pre && (NOXVAL.includes(args[k]) || prefixOf(args[k], ["--noxfile", "--envdir"])) && !args[k].includes("=")) k++;
      else if (k < pre && (/^-f./.test(args[k]) || /^--(noxfile|envdir)=/.test(args[k]) || prefixOf(args[k], ["--noxfile", "--envdir"]))) continue;
      else handedNox.push(args[k]);
    }
    const w = handedNox.find((a) => !plainHanded(a));
    return w === undefined ? undefined : classify(`nox runs its sessions from its noxfile's directory, not where the call stands, where it reads ${w}`);
  }
  // (Round 218, Neon: pdm finds its project upward and runs a script from a `working_dir` too: it is read as
  // hatch is, and a `working_dir` in the call's own pyproject.toml counts as moved.)
  if (name !== "tox" && name !== "hatch" && name !== "pdm") return undefined;
  const conf = name === "tox" ? ["tox.ini", "tox.toml", "setup.cfg", "pyproject.toml"] : name === "pdm" ? ["pyproject.toml"] : ["pyproject.toml", "setup.py", "hatch.toml"];
  const holds = (d: string) => conf.some((m) => fs.existsSync(path.join(d, m)));
  // (Round 199, Sol, Opus: tox passes over a setup.cfg without `[tox:tox]` and a pyproject.toml without
  // `[tool.tox]`, a package's own in a monorepo, and hatch over a lone hatch.toml: where the call stands
  // counts as the root only for a tox.ini with a `[tox]` section (tox), a pyproject.toml or setup.py
  // (hatch); any of the files counts above.)
  const holdsHere = (d: string) => {
    // (Round 208, Neon: hatch passes over a manifest that is not a regular file, `pyproject.toml/`.)
    if (name === "hatch") return ["pyproject.toml", "setup.py"].some((m) => { try { return fs.statSync(path.join(d, m)).isFile(); } catch { return false; } });
    if (name === "pdm") {
      try {
        const f = path.join(d, "pyproject.toml");
        // (Round 219, Sol, Opus: and an escaped key, `"working\u005fdir"`: any `\` outside a comment counts too.)
        // (Round 220, Sol, Opus: a `#` inside a string, `{ env = { C = "#" }, "working\u005fdir" = "sub" }`, is no
        // comment: any `\` anywhere counts.)
        return fs.statSync(f).isFile() && !/working_dir|\\/.test(fs.readFileSync(f, "utf8"));
      } catch {
        return false;
      }
    }
    // (Round 222, Opus: a tox.toml where the call stands is no root: tox before 4.21 does not read it, and a
    // later one skips it when it does not parse, walking on to a config above.)
    try {
      const f = path.join(d, "tox.ini");
      // (A FIFO would hang the read, round 189: only a regular file is read.)
      // (Round 223, Opus: tox skips a tox.ini that is not strict UTF-8 and walks on above: decoded strictly.)
      return fs.statSync(f).isFile() && /^[ \t]*\[tox\][ \t]*$/m.test(new TextDecoder("utf-8", { fatal: true }).decode(fs.readFileSync(f)));
    } catch {
      return false;
    }
  };
  // (Round 221, Opus: tox's `changedir`/`change_dir` runs the commands from another directory, `changedir = sub`;
  // configparser folds a key's case and TOML escapes it: a tox config where the call stands holding either
  // name in any case, or a `\`, counts as moved.)
  const toxChanges = (): boolean => name === "tox" && !!scope.cwd && ["tox.ini", "tox.toml", "setup.cfg", "pyproject.toml"].some((m) => {
    try {
      const f = path.join(scope.cwd!, m);
      return fs.statSync(f).isFile() && /change_?dir|\\/i.test(fs.readFileSync(f, "utf8"));
    } catch {
      return false;
    }
  });
  let above = false;
  if (scope.cwd) for (let d = path.dirname(scope.cwd), k = 0; k < 64 && !above; k++) {
    above = holds(d);
    if (path.dirname(d) === d) break;
    d = path.dirname(d);
  }
  const end = args.indexOf("--");
  const pre = end < 0 ? args.length : end;
  const confOpt = args.slice(0, pre).some((a) => (name === "tox" ? /^(--conf|--root)(=|$)|^-[^-]*c/ : /^(--project|--config)(=|$)|^-[^-]*p/).test(a) || prefixOf(a, name === "tox" ? ["--root", "--conf"] : ["--project", "--config"]));
  const moved = !scope.cwd || !!scope.treeChanged || (!holdsHere(scope.cwd) && (above || (name === "pdm" && holds(scope.cwd)))) || confOpt || toxChanges();
  if (!moved) return undefined;
  let handed: string[];
  if (name === "tox") handed = end < 0 ? [] : args.slice(end + 1);
  else {
    // (Round 208, Neon: hatch's own options come only before its subcommand; after it, and after `run`'s
    // script, every word is handed on, `hatch run pytest --rootdir=lnk`, `-p lnk/p.py`.)
    const VAL = ["-e", "--env", "-p", "--project", "--data-dir", "--cache-dir", "--config"];
    let sub = -1;
    for (let i = 0; i < args.length; i++) {
      if (VAL.includes(args[i])) i++;
      else if (!args[i].startsWith("-")) {
        sub = i;
        break;
      }
    }
    let from = sub < 0 ? args.length : sub + 1;
    if (args[sub] === "run") {
      while (from < args.length && args[from].startsWith("-")) from++;
      // (Round 215, Neon: hatch runs a path from its root too, `cd src && hatch run ./pytest`: a script word with
      // a `/` is handed on.)
      if (!(args[from] ?? "").includes("/")) from++;
    }
    handed = args.slice(from);
  }
  const w = handed.find((a) => !plainHanded(a));
  return w === undefined ? undefined : classify(`${name} runs its commands from the directory of the config it finds, not where the call stands, where it reads ${w}`);
}

function tempPython(name: string, args: string[], scope: Scope, dyn?: (k: number) => boolean): Verdict | undefined {
  // (Project review 7, round 183, Opus: npm, pnpm and yarn run a script from the package's root, just a
  // recipe from the justfile's, not from where the call stands, `cd src && npm test ../outside/x`: a
  // word of theirs with a `..` part names a place the check does not read from there.)
  // (Round 184, Opus, Sol: a `..` anywhere in the word, `-r../outside/h.js`, `x:../y`, and in what the
  // call assigns a variable it names, `p=../x; npm test -- "$p"`.)
  // (Round 237, Opus: and a variable the call sets where the check does not follow it, `true && p=../x && npm test
  // -- $p`: its value is not known.)
  const upward = (a: string) => /\.\./.test(a) || /\.\./.test(expandVars(a, scope)) || [...expandVars(a, scope).matchAll(/\$\{?([A-Za-z_]\w*)/g)].some((m) => scope.unassigned?.(m[1]) === false);
  // (Round 194, Opus: yarn loads the rc file `--use-yarnrc` names from any place in the call, past `--`
  // too, and its `yarn-path` runs a program, its `--cwd` moves the script: it asks, as npm's
  // `--userconfig` does.)
  // (Round 195, Sol: and one a variable holds, `x=--use-yarnrc; yarn test -- "$x" f`; yarn reads every
  // word for it, so one still built at run time asks too.)
  if (name === "yarn" && args.some((a) => /^--use-yarnrc(=|$)/.test(a) || /^--use-yarnrc(=|$)/.test(expandVars(a, scope)) || /[$`]/.test(expandVars(a, scope)))) return ask("yarn --use-yarnrc loads a config file that may name the program yarn runs or where it runs");
  if (/^(npm|pnpm|yarn|bun|just)$/.test(name) && args.some(upward)) return classify(`${name} reads ${args.find(upward)} from its package's root, not from where the call stands`);
  // (Round 185, Sol, Opus: and any relative word, `cd src && npm test lnk/x.test.js` with a link at the
  // root: where the call stands holds no package.json (justfile), the tool runs from a directory above,
  // and every word but its subcommand, its script and plain flags is read from a place the check does
  // not: the decider's. `exec`, `dlx` and bun's own `bun test` run where the call stands.)
  // (Round 186, Opus, Sol: and where the call's directory is not known, `(cd src; npm test lnk/x)`; where a
  // selector moves the script, `npm test -w packages/a lnk2/x`, `--prefix`, `pnpm -C`, `-F`, `-r`; a
  // justfile named in any case, `JustFile`; and only `--word` and a one-letter `-x` count as plain flags,
  // `-cconfig` holds a value.)
  if (/^(npm|pnpm|yarn|bun|just)$/.test(name)) {
    const holds = (d: string) => {
      // (Round 195, Opus: pnpm stops its walk at its other manifests and its workspace file too.)
      if (name === "pnpm") return ["package.json", "package.json5", "package.yaml", "pnpm-workspace.yaml"].some((m) => fs.existsSync(path.join(d, m)));
      if (name !== "just") return fs.existsSync(path.join(d, "package.json"));
      try {
        return fs.readdirSync(d).some((e) => /^\.?justfile$/i.test(e));
      } catch {
        return false;
      }
    };
    let above = false;
    if (scope.cwd) for (let d = path.dirname(scope.cwd), k = 0; k < 64 && !above; k++) {
      above = holds(d);
      if (path.dirname(d) === d) break;
      d = path.dirname(d);
    }
    // (Round 187, Sol, Opus: selectors only before `--`, where the manager reads them, and by the
    // manager: pnpm's `-w`/`--workspace-root` take no value and move to the root, yarn's `run -T`;
    // just picks another justfile with `-f`, `-d` or a recipe path, `just packages/a/test`.)
    const end = args.indexOf("--");
    const pre = end < 0 ? args.length : end;
    const VAL: Record<string, string[]> = { npm: ["-w", "--workspace", "--prefix", "-C"], pnpm: ["-C", "--dir", "-F", "--filter", "--filter-prod"], yarn: ["--cwd"], bun: ["--cwd", "--filter", "-F"], just: ["-f", "--justfile", "-d", "--working-directory"] };
    const ALONE: Record<string, string[]> = { npm: ["-ws", "--workspaces", "-iwr", "--include-workspace-root"], pnpm: ["-w", "--workspace-root", "-r", "--recursive", "--parallel", "--sequential"], yarn: ["-T", "--top-level"], bun: ["--workspaces", "--parallel", "--sequential"], just: [] };
    const takesValue = (a: string) => VAL[name].includes(a);
    const withValue = (a: string) => VAL[name].some((o) => a.startsWith(o + "=")) || (/^(npm|pnpm)$/.test(name) && /^-C./.test(a)) || (/^(pnpm|bun)$/.test(name) && /^-F./.test(a)) || (name === "just" && /^-[fd]./.test(a));
    const alone = (a: string) => ALONE[name].includes(a);
    // (Round 188, Sol, Opus, closed bluntly as the reading circled: pnpm and yarn give the script every
    // option after its name, so their selectors count only before the first operand; npm's `-C` is
    // `--prefix`; a yarn script named with `:` may run in the workspace that defines it; and just runs a
    // module's recipe from the module's directory, which the check cannot tell from the call: every
    // just call counts as moved.)
    const firstPos = args.findIndex((a, k) => k < pre && !a.startsWith("-"));
    // (Round 211, Neon: just's own options too come only before the recipe, `just test -d lnk/x` hands
    // `-d lnk/x` to the recipe.)
    const selEnd = /^(pnpm|yarn|bun|just)$/.test(name) && firstPos >= 0 ? firstPos : pre;
    const yarnColon = name === "yarn" && args.some((a, k) => k < pre && !a.startsWith("-") && a.includes(":"));
    // (A selector anywhere before `--` may move the script; only those before the first operand are the
    // manager's own words, set aside below.)
    // (Round 208, Neon, closed bluntly: npm and pnpm read their options through nopt, which folds dashes,
    // case, `_`, `no-` prefixes (`--no-no-workspaces`, `--no-workspace=a`) and abbreviations into a
    // selector: an option word of theirs (npm's before `--`, pnpm's before the script) that folds to a prefix,
    // three letters or more, of a selector's name counts as moved, but round 135's one off spelling,
    // `--no-workspaces` or `--workspaces=false`.)
    const SELECTOR_NAMES = ["workspace", "workspaces", "include-workspace-root", "prefix", "dir", "cwd", "filter", "filter-prod", "recursive", "workspace-root", "parallel", "sequential"];
    // (Round 211, Neon: nopt takes `true`, `false` (and, round 163, `null`, `undefined`) after a boolean flag
    // as its value, `--no-workspaces false` is workspaces on: the off spelling holds only where the next word
    // is none of those, in any case, nor built at run time.)
    const folds = (a: string, k: number) => {
      if (a === "--workspaces=false") return false;
      const next = args[k + 1] ?? "";
      if (a === "--no-workspaces" && !/^(true|false|null|undefined)$/i.test(next) && !/[$`]/.test(next)) return false;
      const w = a.replace(/^-+/, "").split("=")[0].toLowerCase().replace(/_/g, "-").replace(/^(no-)+/, "");
      return w.length >= 3 && SELECTOR_NAMES.some((n) => n.startsWith(w));
    };
    const nopt = (name === "npm" || name === "pnpm") && args.slice(0, selEnd).some((a, k) => a.startsWith("-") && folds(a, k));
    const selected = name === "just" || yarnColon || nopt || args.slice(0, pre).some((a) => takesValue(a) || withValue(a) || alone(a));
    // (Round 189, Opus: npm's workspace may come from its config, a project `.npmrc` with `workspace=a`,
    // or the environment: any workspace key in an npmrc from where the call stands up to `/`, or an
    // `npm_config_workspace*` variable, counts as moved.)
    // (Round 190, Opus: read as npm does, with npmrcKeys, the strict reader guard.ts's config walk uses:
    // a quoted, escaped key, `"work\u0073pace"=a`, and an npmrc naming another, `userconfig=ws.rc`,
    // count; so does a line it cannot read as npm does, or a file that is not regular.)
    const npmrcWorkspace = (): boolean => name === "npm" && npmConfigRisk(scope.cwd, /workspace|userconfig|globalconfig|\$/i, /^npm_config_(workspace|userconfig|globalconfig)/i).moved;
    // (Round 191, Opus: yarn classic's `.yarnrc` takes `--cwd`, which starts it again from that directory:
    // a `.yarnrc` from where the call stands up to `/`, or the user's, holding `cwd`, or not a regular
    // file, counts as moved.)
    const yarnrcMoves = (): boolean => {
      if (name !== "yarn") return false;
      // (Round 192, Opus: and yarn's other rc files, `~/.config/yarn/config`, `~/.yarn/config`,
      // `/etc/yarn/config`, `/etc/yarnrc`, the one `$YARN_CONFIG` names; a `"` or `\` there (yarn reads a
      // quoted token as JSON, `"--\u0063wd"`) as the key counts too.)
      if (process.env.YARN_CONFIG) return true;
      const xdg = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
      // (Round 193, Opus: yarn reads `~/.config/yarn` whatever XDG_CONFIG_HOME says, as well as the XDG one.)
      const homeCfg = path.join(os.homedir(), ".config");
      const files = [...new Set([path.join(os.homedir(), ".yarnrc"), path.join(xdg, "yarn", "config"), path.join(xdg, "yarn"), path.join(homeCfg, "yarn", "config"), path.join(homeCfg, "yarn"), path.join(os.homedir(), ".yarn", "config"), "/etc/yarn/config", "/etc/yarnrc"])];
      for (let d = scope.cwd, k = 0; d && k < 64; k++) {
        files.push(path.join(d, ".yarnrc"));
        if (path.dirname(d) === d) break;
        d = path.dirname(d);
      }
      return files.some((f) => {
        try {
          fs.lstatSync(f);
        } catch {
          return false;
        }
        try {
          const st = fs.statSync(f);
          if (st.isDirectory() && (f === path.join(xdg, "yarn") || f === path.join(homeCfg, "yarn"))) return false;
          // (A quoted or escaped key, the line's first token, is read as JSON by yarn: one counts; a quoted
          // value, as yarn writes them, does not.)
          // (Round 193, Opus: a key need not start its line, `a, "--\u0063wd" packages/a`, and pairs may share a
          // line: a `\`, a `,`, a quoted key or more than two tokens on a line, outside a comment, counts.)
          return !st.isFile() || fs.readFileSync(f, "utf8").split(/\r?\n|\r/).some((l) => {
            if (/^\s*#/.test(l) || !l.trim()) return false;
            const tokens = l.trim().match(/"(?:[^"\\]|\\.)*"|\S+/g) ?? [];
            return /cwd/i.test(l) || /[\\,]/.test(l) || /^\s*"/.test(l) || tokens.length > 2;
          });
        } catch {
          return true;
        }
      });
    };
    // (Round 196, Opus: npm stops its walk only at a package.json that is a regular file; one that is a
    // directory, a FIFO or a dangling link, from where the call stands up to `/`, counts as moved.)
    // (Round 208, Neon: and pnpm's, a `package.json/`, `package.yaml/` or `pnpm-workspace.yaml/` directory.)
    const oddManifest = (): boolean => {
      if (!/^(npm|yarn|bun|pnpm)$/.test(name)) return false;
      const manifests = name === "pnpm" ? ["package.json", "package.json5", "package.yaml", "pnpm-workspace.yaml"] : ["package.json"];
      for (let d = scope.cwd, k = 0; d && k < 64; k++) {
        for (const m of manifests) {
          const f = path.join(d, m);
          let there = false;
          try {
            fs.lstatSync(f);
            there = true;
          } catch {}
          if (there) {
            try {
              if (!fs.statSync(f).isFile()) return true;
            } catch {
              return true;
            }
          }
        }
        if (path.dirname(d) === d) break;
        d = path.dirname(d);
      }
      return false;
    };
    const moved = !scope.cwd || !!scope.treeChanged || (!holds(scope.cwd) && above) || selected || npmrcWorkspace() || yarnrcMoves() || oddManifest();
    if (moved) {
      const used = new Set<number>();
      args.forEach((a, i) => {
        if (i >= selEnd) return;
        if (takesValue(a)) {
          used.add(i);
          used.add(i + 1);
        } else if (withValue(a) || alone(a)) used.add(i);
      });
      const pos = args.flatMap((a, i) => (a.startsWith("-") || used.has(i) ? [] : [i]));
      const first = args[pos[0] ?? -1] ?? "";
      // (Round 196, Sol: a selector sends `exec` too to each package it picks, `pnpm exec -r pytest t.py`,
      // `npm exec -ws`, `pnpm --filter web exec`: only an unselected call runs where it stands.)
      // (Round 197, Opus: but pnpm's exec changes to the root first, `cd src && pnpm exec vitest run
      // lnk/x.test.ts`: its words after the program are read from there.)
      const runsHere = name !== "just" && !selected && ((/^(exec|x|dlx|create|init)$/.test(first) && !(name === "pnpm" && first === "exec")) || (name === "bun" && first === "test"));
      const skip = name !== "just" && (/^(run|run-script|rum|urn)$/.test(first) || (name === "pnpm" && first === "exec")) ? 2 : 1;
      // (Round 213, Neon: just takes `VAR=value` overrides and module paths in its first words, `just
      // VAR=lnk/x`, `just lnk/x`: only a plain recipe name is just's own.)
      // (Round 215, Neon: a moved runner runs a path from its root, `cd src && pnpm exec ./pytest`: a word with
      // a `/` is never the runner's own.)
      const own = new Set(pos.slice(0, skip).filter((i) => (name !== "just" || /^[A-Za-z_][\w-]*$/.test(args[i])) && !args[i].includes("/")));
      // (Round 215, Neon: just's options before the recipe take values the walk does not know, `just -E envlnk`,
      // `--dotenv-path envlnk`: any but its directory and justfile options and a few no-value flags is the decider's.)
      if (name === "just") {
        // (Round 216, Opus: and just's read-only listings, `just --list`, `--summary`, `--show default`.)
        const JUST_OK = /^(-f|--justfile|-d|--working-directory|-n|--dry-run|-q|--quiet|-v|--verbose|-u|--unsorted|--unstable|--yes|--no-highlight|--highlight|--timestamp|-l|--list|--summary|-s|--show|--variables|--dump)$|^(--justfile|--working-directory|--color)=|^-[fd]./;
        // (The walk skips `-f`'s and `-d`'s values itself: the first word may be one, `just -f sub/justfile -E x`.)
        for (let k = 0; k < pre; k++) {
          const a = args[k];
          if (/^(-f|--justfile|-d|--working-directory)$/.test(a)) {
            k++;
            continue;
          }
          if (!a.startsWith("-")) break;
          if (!JUST_OK.test(a)) return classify(`just ${a}: an option before the recipe whose value the check does not read`);
        }
      }
      // (A word built at run time is the program's own argument, `npm test -- "$x"`, by design.)
      // (Round 189, Opus: a variable the call assigns is expanded first, `p=lnk/x; npm test -- $p`; only a
      // word still built at run time keeps its allow.)
      // (The maintainer's decision, after round 283: every word a moved runner hands on, flags included.)
      // (Before `--` a flag is the runner's own, `npm -v`; after it, every word is the script's.)
      const dashAt = args.indexOf("--");
      const rest = args.filter((a, i) => !own.has(i) && !used.has(i) && a !== "--" && !((dashAt < 0 || i < dashAt) && (/^--[A-Za-z][\w-]*$/.test(a) || /^-[A-Za-z]$/.test(a))));
      if (!runsHere && rest.length) return classify(`${name} runs from another directory than the call stands in, where it reads ${rest[0]}`);
    }
  }
  if (!/^(uv|uvx|pip3?|pipx|virtualenv|poetry|pdm|hatch|pipenv|tox|nox)$/.test(name)) return undefined;
  // (Round 12, Opus: tox's `--discover` and `--installpkg`, nox's `-P`/`--force-python(s)` and
  // `--extra-python(s)`.)
  // (Cross-checks, Sol, Opus: tox's and nox's options take several values, each read; their long
  // options by any prefix argparse takes; nox's `-P=value`.)
  // (Round 15, Opus notes: uv's project, directory and env file in a temp directory too.)
  // (Project review 7, round 167, Opus: and their own directory options, tox's `--root`, `--workdir`,
  // `--conf`, nox's `--envdir`, `--noxfile`, as uv's `--project`.)
  const longs = name === "tox" ? ["--discover", "--installpkg"] : name === "nox" ? ["--force-python", "--force-pythons", "--extra-python", "--extra-pythons"] : /^uvx?$/.test(name) ? ["--python", "--interpreter", "--project", "--directory", "--env-file"] : ["--python", "--interpreter"];
  const shorts = name === "nox" ? ["-P"] : name === "tox" ? [] : ["-p"];
  // (Round 168, Sol, Opus: and the short spellings, tox's `-c` for `--conf`, nox's `-f` for
  // `--noxfile`. These name a place, not an interpreter: read for a temp directory only.)
  // (Round 170, Neon: uv's config file, find-links and indexes name a place it builds from, `uv lock
  // --config-file /tmp/x/uv.toml`, `--find-links /tmp/x`, `-i file:///tmp/x`.)
  const placeLongs = name === "tox" ? ["--root", "--workdir", "--conf"] : name === "nox" ? ["--envdir", "--noxfile"] : /^uvx?$/.test(name) ? ["--config-file", "--find-links", "--index-url", "--extra-index-url", "--default-index", "--index"] : [];
  const placeShorts = name === "tox" ? ["-c"] : name === "nox" ? ["-f"] : /^uvx?$/.test(name) ? ["-f", "-i"] : [];
  const many = name === "tox" || name === "nox";
  // (Round 13, Sol: argparse takes any unambiguous prefix, `--di`, `--in`; an ambiguous one is an
  // error, so asking on it costs nothing.)
  const valuesOf = (longs: string[], shorts: string[]) => {
    const isLong = (head: string) => head.startsWith("--") && head.length >= 3 && longs.some((o) => o.startsWith(head));
    return args.flatMap((a, k) => {
      const head = a.split("=")[0];
      if (shorts.includes(a) || (isLong(a) && !a.includes("="))) {
        const values: string[] = [];
        for (let j = k + 1; j < args.length && (values.length === 0 || (many && !args[j].startsWith("-"))); j++) values.push(args[j]);
        return values.length ? values : [""];
      }
      if (isLong(head) && a.includes("=")) return [a.slice(a.indexOf("=") + 1)];
      // (Round 14, Opus: the letter anywhere in a cluster of the tool's flags, `nox -rP /tmp/x`,
      // `uv venv -qp/tmp/x`: the rest of the word, or the next word(s).)
      const letter = shorts.map((o) => o[1]).find((l) => /^(uv|uvx|virtualenv|nox|tox)$/.test(name) && /^-[A-Za-z]/.test(a) && a.slice(1).includes(l));
      if (letter !== undefined) {
        const rest = a.slice(a.indexOf(letter) + 1).replace(/^=/, "");
        if (rest) return [rest];
        const values: string[] = [];
        for (let j = k + 1; j < args.length && (values.length === 0 || (many && !args[j].startsWith("-"))); j++) values.push(args[j]);
        return values.length ? values : [""];
      }
      return [];
    });
  };
  const named = valuesOf(longs, shorts);
  // (A `name=` before an index, `--index name=file:///tmp/x`, and a `file://` URL are taken off; so
  // are `uv pip compile`'s files and `-e` values.)
  // (Rounds 171-172, Sol, Opus, closed bluntly as the reading circled: `uv pip -q compile`,
  // `uv pip --color auto compile`, `-qe/tmp/x`, `-c/tmp/x`, `--index my.idx=/tmp/x`, `file:/tmp/x`.
  // For uv every word of its own call (up to the program `uv run` runs) is read for a place: the
  // word, what follows its first and its last `=`, what follows its first `/`, and (round 174, Neon)
  // every suffix after a single-dash word's leading letters, `-e./lnk`, `-elnk`; with any `file:`
  // (and `//`) taken off; a file URL that names no absolute path is one the check cannot place.
  // Over-reading only asks.)
  const fileOff = (w: string) => {
    if (!/^file:/i.test(w)) return w;
    const rest = w.replace(/^file:(\/\/)?/i, "");
    // (Round 176, Sol: uv decodes a file URL's `%`s, `file:///x/local%20packages/p`: one is not placed.)
    // (Round 177, Sol: and a query or fragment, `file:///x/pkg#egg=demo`, which uv takes off.)
    return rest.startsWith("/") && !/[%?#[]/.test(rest) ? rest : "$file-url";
  };
  const uvWords = /^uvx?$/.test(name)
    ? args.flatMap((a) => {
        const out = new Set<string>([a]);
        if (a.includes("=")) {
          out.add(a.slice(a.indexOf("=") + 1));
          out.add(a.slice(a.lastIndexOf("=") + 1));
        }
        const slash = a.indexOf("/");
        if (slash > 0 && !/^\w+:\/\//.test(a)) out.add(a.slice(slash));
        if (/^-[A-Za-z]/.test(a)) for (let k = 2; k < Math.min(a.length, 24) && /^[A-Za-z]+$/.test(a.slice(1, k)); k++) out.add(a.slice(k).replace(/^=/, ""));
        // (Round 178, Opus: uv cuts a fragment off a plain path too, `./pkg#egg=demo`: a word holding `#`
        // is one the check cannot place. Round 182, Neon: and extras, `./pkg[dev]`: or `[`.)
        return [...out].filter((w) => w !== "" && !(w.startsWith("-") && !w.includes("/") && !w.includes("="))).map((w) => (/[#[]/.test(w) ? "$file-url" : fileOff(w)));
      })
    : [];
  const placed = [...valuesOf(placeLongs, placeShorts).map(fileOff), ...uvWords];
  // (Round 14, Sol: a value bash builds when the command runs, `for p in /tmp/x; do nox -P
  // "$p"; done`, is a place the check cannot tell: the decider's.)
  // (Round 175, Opus: uv's `--directory` after the subcommand moves where it resolves its relative
  // paths, `uv pip compile --directory .. -e ../pkg`, which the rules read from where the call
  // stands: in any position, it is the decider's, as `uv run --directory` is.)
  // (Round 177, Opus: `uv run -mpip ...` is `-m -p ip` to uv: a cluster holding `m` names a program the
  // rules do not read as uv runs it.)
  if (/^uvx?$/.test(name) && args.includes("run") && args.some((a) => /^-[A-Za-z]*m[A-Za-z0-9.]|^-[A-Za-z]+m$/.test(a))) return classify(`${name} run with a cluster of options holding -m, which names its module differently`);
  // (Round 182, Neon: `uv pip compile -` reads its requirements from standard input, unseen here.)
  // (Round 183, Opus: and an option's value `-`, `--override=-`, `-c-`, `-c=-`.)
  if (/^uvx?$/.test(name) && args.some((a) => a === "-" || /=-$/.test(a) || /^-[A-Za-z]+-$/.test(a))) return classify(`${name} reads what it builds from standard input`);
  if (/^uvx?$/.test(name) && args.some((a) => /^--dir(e(c(t(o(r(y)?)?)?)?)?)?(=|$)/.test(a))) return classify(`${name} --directory moves where it reads the paths it is given`);
  const built = [...named, ...placed].find((v) => /[$`]/.test(v));
  if (built !== undefined) return classify(`${name} names its python or package with ${built}, a word built when the command runs`);
  // (Project review 7, round 166, Opus: uv, poetry, pdm, hatch, pipenv, tox and nox find the project
  // and its environment from where they run, `cd /tmp/x && uv run pytest`: a working directory in a
  // temp directory outside the project is the decider's, as `--project` there is.)
  if (/^(uvx?|poetry|pdm|hatch|pipenv|tox|nox)$/.test(name) && scope.cwd && inTmp(scope.cwd) && !(scope.root && within(scope.cwd, scope.root)) && originOf(scope.cwd, scope) === undefined) return classify(`${name} runs the python of the project where it runs, ${scope.cwd}, in a temp directory, which another program may have put there`);
  // (Round 37, Neon: a bare name is a path too, `uv run --project projlink`, a link into /tmp.)
  // (Round 233, Neon: where the directory is not known, `(cd sub && uv run --project tmproj pytest)`, an
  // option's relative value is not placed: the decider's.)
  const optionValues = new Set<string>();
  args.forEach((a, k) => {
    // (Round 236, Neon: and an attached short value, `-fnoxlnk`.)
    if (/^-[A-Za-z][^-=]/.test(a)) for (let j = 2; j < a.length; j++) optionValues.add(a.slice(j));
    if (/^-/.test(a) && a.includes("=")) optionValues.add(a.slice(a.indexOf("=") + 1));
    else if (/^-/.test(a) && a !== "--" && args[k + 1] !== undefined && !args[k + 1].startsWith("-")) optionValues.add(args[k + 1]);
  });
  for (const v of [...named, ...placed]) {
    const p = resolveWord(v, scope);
    // (Round 234, Sol: a bare `python` may be a file there, which uv takes for a path: only a version passes.)
    if (p === undefined && !scope.cwd && optionValues.has(v) && !path.isAbsolute(v) && !/^(\d+(\.\d+)*t?|(cpython|pypy)@[\w.]+)$/.test(v)) return classify(`${name} names ${v} from a directory the check does not know`);
    if (p && inTmp(p) && !(scope.root && within(p, scope.root)) && originOf(p, scope) === undefined) return classify(`${name} runs the python or installs the package at ${v}, in a temp directory, which another program may have put there`);
  }
  // (Project review 7, rounds 90-91, Opus, Sol: tox's `--discover py` runs `./py` (a bare name is
  // a path to virtualenv), `--installpkg` builds the package it names, and nox's interpreters in
  // every spelling, `-rP ./py`, `-P 3.12 ./py`, `--extra-pythons=./py`, run the file named: a value
  // other than a system path, for tox, or one with a `/` or naming a file here, for nox, is the
  // decider's.)
  for (const v of named) {
    const p = resolveWord(v, scope);
    if (name === "tox" && !(v.startsWith("/") && p && systemPlace(p))) return classify(`tox runs the interpreter or builds the package at ${v || "a value it reads"}`);
    // (Round 92, Opus: nox moves to its noxfile's directory before it looks a name up: any value
    // but a version, `3.12`, `python3.12`, `pypy3.10`, is the decider's.)
    if (name === "nox" && !/^((python|pypy)?\d+(\.\d+)*t?|python3?|pypy3?)$/.test(v)) return classify(`nox runs the interpreter at ${v || "a value it reads"}`);
  }
  // (Round 93, Opus: uv's and virtualenv's `-p ./py`, `--python=./py` run the interpreter they
  // name to ask for its version: a value with a `/` or naming a file here is the decider's.)
  if (/^(uv|uvx|virtualenv|pip3?|pipenv)$/.test(name)) {
    for (let k = 0; k < args.length; k++) {
      const a = args[k];
      if (a === "--") break;
      const v = a === "--python" || a === "--interpreter" || (a === "-p" && /^(uv|uvx|virtualenv)$/.test(name)) ? args[k + 1] : /^--(python|interpreter)=/.test(a) ? a.slice(a.indexOf("=") + 1) : /^(uv|uvx|virtualenv)$/.test(name) && /^-[A-Za-z]*p/.test(a) && !a.startsWith("--") ? a.slice(a.indexOf("p") + 1).replace(/^=/, "") || args[k + 1] : undefined;
      // (Round 94, Opus: `-qp ./py`, the cluster's value in the next word.)
      if (v === undefined) continue;
      const p = resolveWord(v, scope);
      if (v.includes("/") || (p !== undefined && fs.existsSync(p)) || (p === undefined && !/^(\d+(\.\d+)*t?|(cpython|pypy)@[\w.]+)$/.test(v))) return classify(`${name} runs the interpreter at ${v}`);
    }
  }
  return undefined;
}

// (Project review 7, from review 6: a system directory the user cannot write, `gcc
// -I/usr/include/x`, `-Wl,-rpath,/usr/lib`, `cmake -DCMAKE_INSTALL_PREFIX=/usr/local` where
// /usr/local is root's: nothing there is the session's or another user's doing. Under /usr, /lib*
// or /opt, where it leads, with neither it nor any directory above it writable.)
function systemPlace(p: string): boolean {
  const real = realish(p);
  if (!/^\/(usr|lib|lib32|lib64|libx32|opt)(\/|$)/.test(real)) return false;
  for (let d = real; ; d = path.dirname(d)) {
    try {
      fs.accessSync(d, fs.constants.W_OK);
      return false;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EACCES" && (e as NodeJS.ErrnoException).code !== "ENOENT" && (e as NodeJS.ErrnoException).code !== "EROFS") return false;
    }
    // (Round 4, Opus: and root's: not another account's, a shared build user's `/opt/toolchain`.)
    // (Round 6, Opus: and no group or other user may write it either, a root-owned 2775
    // `/opt/toolchain`.)
    try {
      const st = fs.lstatSync(d);
      if (st.uid !== 0 || (!st.isSymbolicLink() && (st.mode & 0o022) !== 0)) return false;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") return false;
    }
    if (d === "/") return true;
  }
}

// The options of go, cargo (and clippy past its `--`) and the other project tools that take a
// value naming no file: a word built at run time after one of them is that value (round 74; not
// cargo's --target, which takes a target JSON's path too, round 75, Sol).
const PROJECT_VALUE_OPTIONS: Record<string, string[]> = {
  // (Round 77, Neon: by tool, `-m` is pytest's marker and cargo's manifest path.)
  // (Round 78, Opus: not -gcflags or -asmflags, whose compiler and assembler flags write profiles
  // and read includes from a place they name.)
  go: ["-run", "-bench", "-benchtime", "-count", "-timeout", "-tags", "-ldflags", "-p", "-parallel", "-cpu", "-skip", "-shuffle"],
  cargo: ["-j", "--jobs", "--features", "-F", "--profile", "--package", "-p", "--test", "--bench", "--example", "--bin", "--color", "--message-format"],
  npm: ["-w", "--workspace"],
  pytest: ["-k", "-m"],
  jest: ["-t", "--testNamePattern"],
  vitest: ["-t", "--testNamePattern"],
  mocha: ["--grep", "-g"],
  make: ["-j", "--jobs"],
};
// (Round 275, 277, 278.) The first link in the project that leads out of it, its path relative to the root; "a tree too
// large to walk" past the budget; undefined where there is none. Only `.git` is passed over.
function projectLinkOut(root: string, scope: Scope): string | undefined {
  let budget = 20000;
  // (Round 288, Opus: and every allowedPaths directory, which counts as the project and which a link may lead into,
  // `cd A && node --test`, `tests/ext -> A/pkg`, reproduced with node and unittest.)
  const stack = [root, ...scope.allowed.filter((d) => !within(d, root))];
  while (stack.length) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      // (Review 8, round 95, Opus: a directory a tool can enter but the walk cannot list, `chmod 311`, hides what is in
      // it: the decider's; one that is gone is not.)
      if (/^(EACCES|EPERM)$/.test((err as NodeJS.ErrnoException).code ?? "")) return `${path.relative(root, dir) || dir}, a directory the walk cannot list`;
      continue;
    }
    for (const e of entries) {
      if (--budget < 0) return "a tree too large to walk";
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) {
        // (A link to the reading process's own directory, `/proc/self/cwd`, is the project to the runner.)
        try {
          if (/^\/proc\/(self|thread-self)\/cwd\/?$/.test(fs.readlinkSync(p))) continue;
        } catch {}
        let real: string | undefined;
        try {
          real = fs.realpathSync.native(p);
        } catch {}
        // (Round 277, Opus: any link out counts, whatever it holds: pytest runs `test*.txt` doctests and reads its
        // config through links too.)
        // (Round 279, Opus: and one that does not resolve yet, `tests/pkg -> __pycache__/../../../other/pkg`, which the
        // run itself may bring to life, reproduced with unittest.)
        // (Round 284, Opus: a temp directory another program may fill counts as out, unless this session made it,
        // `tests/ext -> /tmp/ext`, reproduced with unittest.)
        if (real === undefined || !isLocal(real, scope) || (inTmp(real) && !(scope.root && within(real, scope.root)) && originOf(real, scope) === undefined)) return path.relative(root, p);
      // (Round 278, Sol, Opus: nothing is passed over but `.git`: config's testpaths, addopts and pythonpath, a
      // PYTHONPATH assignment, a named file's own directory and an in-project link all lead a runner into a directory a
      // skip list would hide. A virtualenv or node_modules in the tree makes the walk find its links out or run past
      // its budget: the decider's.)
      // (A `.bin` holds executables' links, which no runner collects as tests.)
      } else if (e.isDirectory() && e.name !== ".git" && !(e.name === ".bin" && path.basename(dir) === "node_modules")) stack.push(p);
    }
  }
  return undefined;
}
// The default files project tools look for up the tree from where they run, past the project's root: cargo's workspace
// root and config, rustup's toolchain file, go's workspace, npm's, yarn's, pnpm's, bun's and deno's, Python's and the JS
// tools' configs, Ruby's.
const DEFAULT_FILES_ABOVE = /^(Cargo\.toml|rust-toolchain(\.toml)?|\.?rustfmt\.toml|\.?clippy\.toml|go\.(work|work\.sum|mod)|package\.json|\.npmrc|\.yarnrc(\.yml)?|pnpm-workspace\.yaml|\.pnpmfile\.c?js|bunfig\.toml|deno\.jsonc?|[tj]sconfig(\..*)?\.json|pyproject\.toml|setup\.cfg|tox\.ini|\.?pytest\.ini|conftest\.py|uv\.toml|poetry\.toml|Pipfile|\.python-version|\.prettierrc.*|prettier\.config\..*|\.eslintrc.*|eslint\.config\..*|\.editorconfig|biome\.jsonc?|\.babelrc.*|babel\.config\..*|\.swcrc|\.browserslistrc|\.stylelintrc.*|stylelint\.config\..*|\.mocharc.*|jest\.config\..*|vitest\.config\..*|lerna\.json|nx\.json|turbo\.json|\.nvmrc|\.node-version|\.tool-versions|Gemfile|\.?ruff\.toml|\.?[Jj][Uu][Ss][Tt][Ff][Ii][Ll][Ee]|Cargo\.lock|\.luacheckrc|\.golangci\..*|\.?stylua\.toml|\.yamllint.*|\.shellcheckrc|pyrightconfig\.json|\.flake8|\.cargo|\.bundle)$/;
// (Review 8, round 92, Opus: the walk stops at the project's root, but a project tool reads its default files in every
// directory above where it runs, up to `/`: each such directory, above the root (or from where the call runs, outside
// it), is read for those names, and `.cargo` and `.bundle` for their config; one that is a link to a credential is an
// ask, one through `/proc` or that does not resolve the decider's.)
function defaultFileAbove(scope: Scope, npmConfigReader: boolean): Verdict | undefined {
  const dirs = new Set<string>();
  // (Round 93, Opus: and above each `allowedPaths` directory, where cargo looks up from a `--manifest-path` there for a
  // workspace root, `../outer/O/crate/Cargo.toml` with `outer/Cargo.toml` a link to a credential (reproduced with cargo).)
  for (const base of [scope.root, scope.cwd, ...scope.allowed.map((a) => path.dirname(a))]) {
    if (base === undefined) continue;
    let d = scope.root !== undefined && within(base, scope.root) ? path.dirname(scope.root) : base;
    if (scope.root !== undefined && d === scope.root) continue;
    for (let k = 0; k < 64; k++) {
      dirs.add(d);
      if (path.dirname(d) === d) break;
      d = path.dirname(d);
    }
  }
  let unread: string | undefined;
  // (Round 93, Opus: a fixed list of names left ruff's `ruff.toml` and just's `justfile` out: any link there that
  // resolves to a credential asks where its own name is no credential's (round 49's disguise), or is one of the tools'
  // names; one through `/proc` or that does not resolve is the decider's under one of those names.)
  const check = (p: string, named: boolean): string | undefined => {
    let linked = false;
    try {
      linked = fs.lstatSync(p).isSymbolicLink();
    } catch {}
    if (!linked) return undefined;
    const walk = linkWalksProc(p);
    if (walk === "descriptor" || walk === "loop") return undefined;
    // (Round 94, Opus: a link through `/proc` resolves from the tool's place, not this one's, whatever its name,
    // `Cargo.lock -> /proc/self/cwd/../certs/.env` printed by cargo at the workspace root (reproduced with cargo 1.99.1):
    // the decider's, as in the project walk; a dangling link is only under a tool's name, as a home holds many.)
    if (walk === "proc") {
      unread ??= `${p}, a link through another process's place in /proc`;
      return undefined;
    }
    let real: string;
    try {
      real = fs.realpathSync.native(p);
    } catch {
      if (named) unread ??= `${p}, a link that does not resolve`;
      return undefined;
    }
    // A dotfile manager's .npmrc -> dotfiles/.npmrc keeps its credential name. Only npm config
    // readers open it implicitly; a disguised target or a credential directory still asks.
    const npmrcOnly = !npmConfigReader && path.basename(p) === ".npmrc" && path.basename(real) === ".npmrc" && !isSecretPath(path.dirname(real));
    return !npmrcOnly && isSecretPath(real) && (named || !isSecretPath(p)) ? p : undefined;
  };
  for (const d of dirs) {
    // (Round 94: the system's own directories, above an `allowedPaths` `/dev/shm`, hold no tool's file, and `/dev`'s
    // links into `/proc`, `core -> /proc/kcore`, are the kernel's.)
    if (/^\/(dev|proc|sys|run)$/.test(d)) continue;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch (err) {
      // (Round 96, Sol: one the check cannot list, `chmod 311 ..`, hides what a tool opens by name: the decider's where
      // this user owns it or may write in it; another's, a shared `/home` of mode 0711, holds nothing the session put.)
      if (/^(EACCES|EPERM)$/.test((err as NodeJS.ErrnoException).code ?? "")) {
        let ours = false;
        try {
          ours = fs.statSync(d).uid === process.getuid?.();
        } catch {}
        try {
          fs.accessSync(d, fs.constants.W_OK);
          ours = true;
        } catch {}
        if (ours) unread ??= `${d}, a directory the check cannot list`;
      }
      continue;
    }
    for (const e of entries) {
      const n = e.name;
      const named = DEFAULT_FILES_ABOVE.test(n);
      const p = path.join(d, n);
      const hit = (e.isSymbolicLink() ? check(p, named) : undefined) ?? (n === ".cargo" ? check(path.join(p, "config.toml"), true) ?? check(path.join(p, "config"), true) : n === ".bundle" ? check(path.join(p, "config"), true) : undefined);
      if (hit !== undefined) return criticalAsk(`a project tool reads its default files up the tree, and ${hit} is a link to a credential`);
    }
  }
  return unread === undefined ? undefined : classify(`a project tool reads its default files up the tree, and ${unread}`);
}

// (Review 8, round 49, Mythos; round 50, Opus, Sol, the maintainer's decision: a project tool reads default files by
// fixed name up the tree from where it runs, `package.json`, `Cargo.toml`, `tsconfig.json`, `go.mod`, below it,
// `.cargo/config.toml`, and the sources it builds, `src/main.rs`, and quotes them in an error. The project is walked
// whole, but for the dependency and build directories a tool fills, `node_modules`, `target`, `.venv`, `venv`,
// `__pycache__` (round 51, the maintainer's decision: and the build outputs `dist`, `build`, `out`, `.next`, `.nuxt`,
// `.tox`, `.mypy_cache`, `.pytest_cache`, `.gradle`, `coverage`; not `vendor`, whose sources go builds): the first link
// whose own name is no credential's but which resolves to one, its path from the root; "unread" where the walk runs
// past its budget. (Round 51, Opus: a tool reaches its default files through a link to a directory, one the walk passes
// over or one outside the project, `src -> target/s` with `target/s/main.rs -> ../../.env` printed by `cargo build`
// (reproduced): a link to a directory is walked too, each directory once.)
// (Round 52, Opus: the plugin and the tool are different processes, so a link through `/proc/self`, `/proc/thread-self`
// or `/proc/<pid>` leads each to its own place, `sub/Cargo.toml -> /proc/self/cwd/../../o/.aws/credentials` missing
// from the plugin's place and the credential from cargo's in `sub`, printed by `cargo build` (reproduced): the chain is
// walked link by link as the kernel does: "proc" where it passes through such a place, "descriptor" where it ends at a
// lone descriptor there, `/dev/stdin`, or the descriptor directory, `/dev/fd`.)
function linkWalksProc(start: string): "proc" | "descriptor" | "loop" | undefined {
  let parts = start.split("/").filter(Boolean);
  let cur = "/";
  let hops = 0;
  while (parts.length) {
    const part = parts.shift()!;
    if (part === ".") continue;
    if (part === "..") {
      cur = path.dirname(cur);
      continue;
    }
    const next = path.join(cur, part);
    // (Round 53, Opus: whatever the spelling, `//proc/self`, `/proc/./self`, `../../proc/self`, the walk is judged where
    // it enters /proc, before any loop is counted; but /proc itself, and a lone descriptor or the descriptor
    // directory.)
    if (next === "/proc") {
      const rest = parts.filter((p) => p !== ".");
      if (rest.length === 0) return undefined;
      const descriptor = rest[1] === "fd" && (rest.length === 2 || (rest.length === 3 && /^\d+$/.test(rest[2])));
      // (Round 54, Opus, the maintainer's decision: only the tool's own descriptors are no matter; another process's,
      // `/proc/<pid>/fd/N`, is its open file for every reader, `Cargo.toml -> /proc/<pid>/fd/0` with a credential open
      // there printed by `cargo build` (reproduced): it is resolved as any link is.)
      if (descriptor && /^\d+$/.test(rest[0])) return undefined;
      return /^(self|thread-self)$/.test(rest[0]) && descriptor ? "descriptor" : "proc";
    }
    let link = false;
    try {
      link = fs.lstatSync(next).isSymbolicLink();
    } catch {
      return undefined;
    }
    if (!link) {
      cur = next;
      continue;
    }
    // (A loop of plain links leads nowhere for any process; one through /proc is met at its first step there.)
    if (++hops > 40) return "loop";
    let to: string;
    try {
      to = fs.readlinkSync(next);
    } catch {
      return "proc";
    }
    parts = [...to.split("/").filter(Boolean), ...parts];
    if (to.startsWith("/")) cur = "/";
  }
  return undefined;
}
const DISGUISE_WALK_SKIP = /^(\.git|node_modules|target|\.venv|venv|__pycache__|dist|build|out|\.next|\.nuxt|\.tox|\.mypy_cache|\.pytest_cache|\.gradle|coverage)$/;
// What git makes of `p` in the repository around it, "ignored", "whitelisted" (a `!` line matches it last) or undefined,
// with nothing from the repository able to run code here (sandbox.ts's GIT_SAFE settings and environment): undefined
// where it cannot say.
// (Round 71, Opus, the maintainer's decision: git's verdict stands in for a searcher's only where both read it alike,
// and rg 14.1.1 read `.gitignore` otherwise with a byte-order mark, an invalid UTF-8 line before the pattern, or under
// an empty nested `.git`: "ignored" counts only for a plain name, `build/`, `/node_modules`, from a file of printable
// ASCII lines with no trailing space, in the repository whose top is the nearest directory above holding a `.git`.)
const gitSafeEnv = (): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" };
  for (const name of ["GIT_DIR", "GIT_WORK_TREE", "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_INDEX_FILE", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_EDITOR"]) delete env[name];
  return env;
};
// Council project review 10, round 22 (Opus): the plugin's own git, as sandbox.ts runs it
// (gitEnv: PATH without an entry a call can write, the loader's lists cleaned, every variable that
// moves git elsewhere dropped; gitArgs: hooks, fsmonitor and signatures off). sandbox.ts hands it
// over when it loads (it imports this file); a check run without it (this file's own tests) keeps
// the settings above.
let pluginGit: { env: () => NodeJS.ProcessEnv; args: (args: string[]) => string[] } | undefined;
export function setPluginGit(git: { env: () => NodeJS.ProcessEnv; args: (args: string[]) => string[] }): void {
  pluginGit = git;
}
const gitSafeRun = (dir: string, args: string[], input = ""): string | undefined => {
  const env = pluginGit ? { ...pluginGit.env(), GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" } : gitSafeEnv();
  if (pluginGit) delete env.GIT_INDEX_FILE;
  const argv = pluginGit ? pluginGit.args(["-C", dir, ...args]) : ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false", "-c", "core.askPass=", "-c", "core.pager=cat", "-C", dir, ...args];
  const r = spawnSync("git", argv, { input, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"], timeout: 3000, env });
  return r.status === 0 || typeof r.stdout === "string" ? r.stdout : undefined;
};
function plainIgnoreFile(p: string): boolean {
  try {
    const st = fs.statSync(p);
    if (!st.isFile() || st.size > 1 << 20) return false;
    const text = fs.readFileSync(p, "latin1");
    return /^[\x20-\x7e\n\t]*$/.test(text) && !/[ \t]\n|[ \t]$/.test(text);
  } catch {
    return false;
  }
}
// (Round 79, Mythos's note: the repository's top and its `core.excludesFile` scope are asked once per repository in a
// walk, not for each passed-over directory.)
type RepoFacts = { top?: string; excludesOk: boolean };
function gitIgnoreVerdict(p: string, memo: Map<string, RepoFacts> = new Map()): "ignored" | "whitelisted" | undefined {
  const dir = path.dirname(p);
  const out = gitSafeRun(dir, ["check-ignore", "-v", "-n", "-z", "--stdin"], `${path.basename(p)}\0`);
  if (out === undefined) return undefined;
  // (`-z`: the source, its line, the pattern and the path, each ended by NUL; an empty pattern where none matches.)
  const [source, , pattern] = out.split("\0");
  if (!pattern) return undefined;
  if (pattern.startsWith("!")) return "whitelisted";
  // (Round 72, Opus: and only from a `.gitignore` in the worktree or its own `.git/info/exclude`, for a pattern that is
  // the directory's name byte for byte, as rg reads neither `core.ignorecase` nor a repository's `core.excludesFile`,
  // `Build/` or `excludesFile = ../ex` (reproduced with rg 14.1.1 and git 2.47.3).)
  if (!source || path.isAbsolute(source) || (path.basename(source) !== ".gitignore" && source !== ".git/info/exclude") || source.split("/").includes("..")) return undefined;
  if (pattern.replace(/^\/|\/$/g, "") !== path.basename(p)) return undefined;
  let nearest: string | undefined;
  for (let d = dir; ; d = path.dirname(d)) {
    try {
      fs.lstatSync(path.join(d, ".git"));
      nearest = d;
      break;
    } catch {}
    if (path.dirname(d) === d) break;
  }
  if (nearest === undefined) return undefined;
  // (Round 80, Opus's note: keyed by the repository git itself reads from, the real directory's, so a directory reached
  // through a link into another repository borrows nothing.)
  let key: string | undefined;
  try {
    for (let d = fs.realpathSync.native(dir); ; d = path.dirname(d)) {
      try {
        fs.lstatSync(path.join(d, ".git"));
        key = d;
        break;
      } catch {}
      if (path.dirname(d) === d) break;
    }
  } catch {}
  if (key === undefined) return undefined;
  let facts = memo.get(key);
  if (facts === undefined) {
    const scope = gitSafeRun(dir, ["config", "--show-scope", "--get", "core.excludesFile"]);
    facts = { top: gitSafeRun(dir, ["rev-parse", "--show-toplevel"])?.replace(/\n$/, "") || undefined, excludesOk: scope !== undefined && (scope.trim() === "" || /^global\t/.test(scope)) };
    memo.set(key, facts);
  }
  const top = facts.top;
  if (!top) return undefined;
  let same = false;
  try {
    same = nearest !== undefined && fs.realpathSync.native(nearest) === fs.realpathSync.native(top);
  } catch {}
  if (!same) return undefined;
  if (source === ".git/info/exclude" && !isDirAt(path.join(top, ".git"))) return undefined;
  // (Round 73, Opus, the maintainer's decision: a repository's `core.excludesFile = sub/.gitignore` came out as a
  // `.gitignore` source, and rg reads that file only under `sub` (reproduced with rg 14.1.1 and git 2.47.3): a
  // `.gitignore` counts only in the ignored directory's parent or above, and nothing counts where `core.excludesFile`
  // is set other than in the user's global config, which rg reads too.)
  if (source !== ".git/info/exclude") {
    let inside = false;
    try {
      inside = within(fs.realpathSync.native(dir), path.join(fs.realpathSync.native(top), path.dirname(source)));
    } catch {}
    if (!inside) return undefined;
  }
  if (!facts.excludesOk) return undefined;
  return plainIgnoreFile(path.join(top, source)) ? "ignored" : undefined;
}
// Whether an ignore file a searcher reads in `dir` or any directory above it holds a `!` line, which can take a
// directory back in whatever else leaves it out. Only a plain file of reasonable size is read; any other, a FIFO, a
// device, counts as holding one.
const SEARCHER_IGNORE_FILES = [".ignore", ".rgignore", ".gitignore", ".fdignore", ".tokeignore"];
function ignoreWhitelistAbove(dir: string, memo: Map<string, boolean>): boolean {
  const got = memo.get(dir);
  if (got !== undefined) return got;
  let found = false;
  for (const name of SEARCHER_IGNORE_FILES) {
    const p = path.join(dir, name);
    let st: fs.Stats;
    try {
      st = fs.statSync(p);
    } catch {
      continue;
    }
    if (!st.isFile() || st.size > 1 << 20) {
      found = true;
      break;
    }
    try {
      if (/^\s*!/m.test(fs.readFileSync(p, "utf8"))) {
        found = true;
        break;
      }
    } catch {
      found = true;
      break;
    }
  }
  const up = path.dirname(dir);
  if (!found && up !== dir) found = ignoreWhitelistAbove(up, memo);
  memo.set(dir, found);
  return found;
}
function disguisedCredentialIn(scope: Scope, starts: string[] = [], searcher: false | { hidden: boolean; noIgnore: boolean; takeBack: boolean } = false): string | { unread: string } | undefined {
  const top = scope.root ?? scope.cwd;
  if (top === undefined) return undefined;
  let budget = 20000;
  const stack = [top, ...scope.allowed.filter((d) => !within(d, top))];
  // (Round 55, Opus: and the directory the tool runs in, whatever its name, `cd build && make` with a linked
  // `build/Makefile`.)
  // (Round 56, Opus: and the places a tool reads its default files up the tree from, `cd build/lib && npm test` with a
  // linked `build/package.json`, `cd dist/sub && cargo metadata` or `--manifest-path dist/crate/Cargo.toml` with a
  // linked `dist/Cargo.toml` (reproduced with npm 11.19.1 and cargo): from where it runs and each directory its `-C`,
  // `--manifest-path`, `--prefix` or `--dir` names, under a name the walk passes over, that directory is walked, and
  // every directory above it to the root is read for its own entries.)
  // (Round 57, Sol, Opus, Sol 6.2: and each directory above it under such a name walked whole, not read for its own
  // entries, as a tool reads default files below those too, `dist/.cargo/config.toml` for `cd dist/sub && cargo
  // build` (reproduced with cargo 1.99.1), and reading an ordinary ancestor shallowly cut the project walk under it,
  // `cd src/build/lib && cargo build` with a linked `src/src/main.rs`. A tree too large to walk is the decider's.)
  // (Round 65, Opus: in an `allowedPaths` directory as in the project, `make -C $O/build -p` with a linked
  // `$O/build/Makefile` (reproduced with make): a start is taken in whichever of them holds it, up to its top.)
  const places = stack.slice();
  const whitelistMemo = new Map<string, boolean>();
  const repoMemo = new Map<string, RepoFacts>();
  const searcherEnters = (p: string, name: string, how: { hidden: boolean; noIgnore: boolean; takeBack: boolean }): boolean => {
    if (how.takeBack) return true;
    if (ignoreWhitelistAbove(path.dirname(p), whitelistMemo)) return true;
    const git = gitIgnoreVerdict(p, repoMemo);
    if (git === "whitelisted") return true;
    return (!name.startsWith(".") || how.hidden) && (how.noIgnore || git !== "ignored");
  };
  // (Round 67, Opus: a searcher, rg, fd, tokei, reads `.ignore`, `.rgignore`, `.gitignore`, `.fdignore` or `.tokeignore`
  // in every directory it searches, outside the project too, `rg -n TODO ../sib` with `../sib/.ignore` a link to a
  // credential (reproduced with rg 14.1.1), and in each directory above one up to `/`: such a directory is walked
  // whole, and the ignore files above it are read.)
  let above: string | undefined;
  if (searcher) {
    for (const start of [scope.cwd, ...starts]) {
      if (start === undefined) continue;
      for (let d = start; ; d = path.dirname(d)) {
        for (const ignore of SEARCHER_IGNORE_FILES) {
          const p = path.join(d, ignore);
          let linked = false;
          try {
            linked = fs.lstatSync(p).isSymbolicLink();
          } catch {}
          if (!linked) continue;
          // (Round 68, Opus: as the walk below reads a link, through `/proc` or one that does not resolve here the
          // decider's, `.ignore -> /proc/self/cwd/../cred/.env`, reproduced with rg 14.1.1.)
          const walk = linkWalksProc(p);
          if (walk === "descriptor" || walk === "loop") continue;
          if (walk === "proc") {
            above ??= `${p}, a link through another process's place in /proc`;
            continue;
          }
          let real: string | undefined;
          try {
            real = fs.realpathSync.native(p);
          } catch {
            above ??= `${p}, a link that does not resolve`;
            continue;
          }
          if (isSecretPath(real)) return p;
        }
        if (path.dirname(d) === d) break;
      }
      if (!places.some((p) => within(start, p)) && isDirAt(start)) stack.push(start);
    }
  }
  for (const start of [scope.cwd, ...starts]) {
    const place = start === undefined ? undefined : places.find((p) => within(start, p));
    if (start === undefined || place === undefined) continue;
    for (let d = start; within(d, place) && d !== place; d = path.dirname(d)) {
      if (path.relative(place, d).split(path.sep).some((part) => DISGUISE_WALK_SKIP.test(part))) stack.push(d);
    }
  }
  // (Round 52, Sol: each directory once, however it is reached; round 57, Sol 6.2: and a start named twice, `make -C
  // .`, walked once.)
  const seen = new Set<string>();
  const roots: string[] = [];
  for (const d of stack) {
    let real = d;
    try {
      real = fs.realpathSync.native(d);
    } catch {}
    if (seen.has(real)) continue;
    seen.add(real);
    roots.push(real);
  }
  stack.length = 0;
  stack.push(...roots);
  while (stack.length) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      // (Review 8, round 95, Opus: a directory a tool can enter but the walk cannot list, `chmod 311 ../o/src` in an
      // `allowedPaths` directory with `src/main.rs` a link to a credential (reproduced with cargo 1.99.1 and npm 11):
      // the decider's; one that is gone is not.)
      if (/^(EACCES|EPERM)$/.test((err as NodeJS.ErrnoException).code ?? "")) return { unread: `${path.relative(top, dir) || dir}, a directory the walk cannot list` };
      continue;
    }
    for (const e of entries) {
      if (--budget < 0) return { unread: "a tree too large to walk" };
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) {
        // (Round 55, Opus, the maintainer's decision, closed bluntly: a link named as a credential is no exception, as a
        // tool reads its own credential-named default with no ask, `.npmrc -> certs/server.key` printed line by line by
        // `npm test` (npm 11.19.1, reproduced): any link that resolves to a credential asks, `.env -> real.env` too.)
        // (A link to the reading process's own directory, `/proc/self/cwd`, is the project to the tool.)
        try {
          if (/^\/proc\/(self|thread-self)\/cwd\/?$/.test(fs.readlinkSync(p))) continue;
        } catch {}
        const walk = linkWalksProc(p);
        if (walk === "descriptor" || walk === "loop") continue;
        if (walk === "proc") return { unread: `${path.relative(top, p) || e.name}, a link through another process's place in /proc` };
        let real: string | undefined;
        try {
          real = fs.realpathSync.native(p);
        } catch {
          // (Round 52, Opus: as review 7's round 279 for the runners, a link that does not resolve here may for the tool,
          // or once the call has run; but Emacs's lock link, `.#name`, which it keeps beside every file it edits.)
          if (e.name.startsWith(".#")) continue;
          return { unread: `${path.relative(top, p) || e.name}, a link that does not resolve` };
        }
        if (isSecretPath(real)) return path.relative(top, p) || e.name;
        let isDir = false;
        try {
          isDir = fs.statSync(real).isDirectory();
        } catch {}
        // (A system tree, `/proc`, `/sys`, `/dev`, holds no file a tool reads by its default name, and `/proc` is too large
        // to walk.)
        if (isDir && !seen.has(real) && !/^\/(proc|sys|dev)(\/|$)/.test(real)) {
          seen.add(real);
          stack.push(real);
        }
      // (Round 68, Opus, the maintainer's decision: a searcher goes into a passed-over directory, `build`, `node_modules`,
      // unless git ignores it, or a hidden one, `.venv`, with `--hidden`, and reads the ignore files there, `rg -n TODO`
      // with `build/.ignore` a link to a credential (reproduced with rg 14.1.1): such a directory is walked for it.)
      // (Round 69, Opus: a `!` line in an ignore file takes a directory back in, over git's verdict and over the hidden
      // filter, `.ignore` with `!build/` and `.rgignore` with `!.venv/` (reproduced with rg 14.1.1): where any ignore
      // file in or above its parent holds one, or git's last match for it is one, it is walked.)
      } else if (e.isDirectory() && !seen.has(p) && (!DISGUISE_WALK_SKIP.test(e.name) || (searcher && e.name !== ".git" && searcherEnters(p, e.name, searcher)))) {
        seen.add(p);
        stack.push(p);
      }
    }
  }
  return above === undefined ? undefined : { unread: above };
}

const isDirAt = (p: string) => {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
};
// (Review 8, round 59, Opus: the project walk runs before a project tool's other checks, and a link to a credential it
// finds is an ask whatever else the call holds: an earlier return to the decider, a glob in a directory part, `cargo
// test -- src/*/x`, a `~` word, `npm test -- ~/x`, `prettier --no-ignore`, `make -C s?b`, made the firm ask a model's call.)
// The words a brace pattern stands for, `{src,dist}/**/*.js`, or undefined past a nesting or many alternatives.
function braceAlternatives(word: string): string[] | undefined {
  const m = /\{([^{}]*)\}/.exec(word);
  // (A brace with no partner bash and the tools' glob libraries leave as it stands.)
  if (!m) return [word];
  // (Round 80, Opus: one with no comma bash leaves too, but picomatch reads a sequence, `pkg{1..2}`, and the rest as its
  // own: the decider's.)
  if (!m[1].includes(",")) return undefined;
  const out: string[] = [];
  for (const alt of m[1].split(",")) {
    const more = braceAlternatives(word.slice(0, m.index) + alt + word.slice(m.index + m[0].length));
    if (more === undefined || out.length + more.length > 64) return undefined;
    out.push(...more);
  }
  return out;
}
// A passed-over directory, `dist`, `build`, at any depth under `dir`, through links too, or undefined; a tree too large
// to search counts as holding one.
function passedOverUnder(dir: string): string | undefined {
  let budget = 20000;
  const seen = new Set<string>();
  const stack = [dir];
  while (stack.length) {
    const d = stack.pop()!;
    let real: string;
    try {
      real = fs.realpathSync.native(d);
    } catch {
      continue;
    }
    if (seen.has(real)) continue;
    seen.add(real);
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(real, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (--budget < 0) return `a tree too large to search under ${dir}`;
      if (e.name === ".git") continue;
      const p = path.join(d, e.name);
      if (!(e.isDirectory() || (e.isSymbolicLink() && isDirAt(p)))) continue;
      if (DISGUISE_WALK_SKIP.test(e.name)) return p;
      stack.push(p);
    }
  }
  return undefined;
}
// (Round 86: go's subcommands that take no packages, and its flags that take the next word as a value.)
// (Round 87, Opus: `go tool <name>` builds and runs a module's tool package since Go 1.24, `go tool gen`, so `tool` takes
// packages; and `-buildvcs` is a flag go reads as a boolean, so the word after it is no value.)
const GO_NO_PACKAGES = new Set(["env", "version", "help", "telemetry", "bug", "work"]);
// (Go's own tools, which `go tool` runs before it looks for a module's tool of that name.)
const GO_DIST_TOOLS = new Set(["addr2line", "asm", "buildid", "cgo", "compile", "covdata", "cover", "dist", "distpack", "doc", "fix", "link", "nm", "objdump", "pack", "pprof", "preprofile", "test2json", "trace", "vet"]);
const GO_VALUE_FLAGS = /^--?(C|o|p|asmflags|bench|benchtime|blockprofile|blockprofilerate|buildmode|compiler|count|covermode|coverprofile|cpu|cpuprofile|exec|f|fuzz|fuzzminimizetime|fuzztime|gccgoflags|gcflags|installsuffix|ldflags|list|memprofile|memprofilerate|mod|modfile|mutexprofile|mutexprofilefraction|outputdir|overlay|parallel|pgo|pkgdir|run|shuffle|skip|tags|timeout|toolexec|trace|vet)$/;
// Whether a `go.mod` in `from` or above names a tool `name`, by its last element (a plain file of reasonable size only;
// another line ending so is read as one too).
function goModDeclaresTool(from: string, name: string): boolean {
  for (let d = from; ; d = path.dirname(d)) {
    const gomod = path.join(d, "go.mod");
    try {
      const st = fs.statSync(gomod);
      if (!(st.isFile() && st.size <= 1 << 20)) return true;
      if (fs.readFileSync(gomod, "utf8").split("\n").some((line) => { const t = line.replace(/\/\/.*$/, "").trim(); return t === name || t.endsWith(`/${name}`) || t.endsWith(` ${name}`); })) return true;
    } catch {}
    if (path.dirname(d) === d) return false;
  }
}
// The passed-over directories go's `...` enters under `dir` (not one starting with `.` or `_`, nor `testdata`, which go
// leaves out), through links too, not searched below; undefined for a tree too large to search.
function passedOverDirsUnder(dir: string, goSkips = true): string[] | undefined {
  let budget = 20000;
  const seen = new Set<string>();
  const found: string[] = [];
  const stack = [dir];
  while (stack.length) {
    const d = stack.pop()!;
    let real: string;
    try {
      real = fs.realpathSync.native(d);
    } catch {
      continue;
    }
    if (seen.has(real)) continue;
    seen.add(real);
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(real, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (--budget < 0) return undefined;
      if (e.name === ".git" || (goSkips && (/^[._]/.test(e.name) || e.name === "testdata"))) continue;
      const p = path.join(real, e.name);
      if (!(e.isDirectory() || (e.isSymbolicLink() && isDirAt(p)))) continue;
      if (DISGUISE_WALK_SKIP.test(e.name)) found.push(p);
      else stack.push(p);
    }
  }
  return found;
}
function projectToolWalk(name: string, args: string[], scope: Scope, dyn: (k: number) => boolean, glob: (k: number) => boolean): Verdict | undefined {
  // (Round 62, Opus: but rustc, which is rustup's proxy, and reads `rust-toolchain.toml` or `rust-toolchain` from where it
  // runs up to `/` before every call, `rustc --version` too, quoting a line it cannot parse (reproduced with rustup
  // 1.29.3): walked as cargo is.)
  const searcher = /^(rg|fd|fdfind|tokei)$/.test(name);
  if ((!scope.root && !searcher) || /^(gcc|g\+\+|cc|c\+\+|clang|clang\+\+|ccache|shellcheck|shfmt)$/.test(name)) return undefined;
  // (Round 57, Opus: and every place a word of the call names under such a name, whatever the option, `cmake --build
  // build`, `cmake -Bbuild`, `tsc -p web/dist` (reproduced with TypeScript 5.9.3), `uv run --project build/lib`: a word,
  // an option's value after `=`, or a short option's attached value, that names an existing directory, or a file's
  // directory, `--manifest-path dist/crate/Cargo.toml`.)
  // (Round 58, Opus: a word bash expands, a glob, `--manifest-path dist/s?b/Cargo.toml`, `tsc -p web/dis?` (reproduced
  // with cargo and TypeScript 5.9.3), is read as the names it matches, as bash does; one this reader cannot expand, a
  // glob in a directory part, `tsc -p web/*/`, and a home directory, `tsc -p ~/proj/web/dist`, are the decider's.)
  // (Round 60, Opus: and a word read from each directory the call names, as a tool that moves first reads its other
  // words from there, `make -C src -f ../build/Makefile -p` (reproduced with make 4.4), `-I ../build`, `ninja -C src -f
  // ../out/build.ninja`: round 59 read them from where the call runs only.)
  const starts: string[] = [];
  let unplaced: string | undefined;
  // (Round 61, Opus: where the call runs is not known, `cd "$D" && make -p`, the words are not read, but the project is
  // walked from its root as before.)
  const dirs = scope.cwd === undefined ? [] : [scope.cwd];
  for (let pass = 0; pass < 16; pass++) {
    const before = dirs.length;
    for (const from of dirs.slice()) {
      for (const [k, a] of args.entries()) {
        // (Round 79, Mythos: the parser fills `$HOME` in and keeps the word run-time, `rg -n TODO "$HOME/sib"` (reproduced
        // with rg 14.1.1): a run-time word is passed over only while it still holds an expansion.)
        // (Round 80, Opus: tokei reads no file by the reader rules, so a place it is given at run time, `tokei "$PWD/build"`,
        // `D=../sib; tokei "$D"`, met no other check: for tokei, such a word is the decider's.)
        if (dyn(k) && /[$`]/.test(a)) {
          if (name === "tokei" && !a.startsWith("-")) unplaced ??= `tokei is given ${a}, a place built at run time the walk for links to a credential does not name`;
          continue;
        }
        const bare = a.replace(/\/$/, "");
        // (A plain directory part that is no directory here matches nothing: bash keeps the word, a pytest node id,
        // `tests/x.py::T[p1]`, as it stands.)
        const missing = !/[*?[\\]/.test(path.dirname(bare)) && !isDirAt(path.isAbsolute(bare) ? path.dirname(bare) : `${from}/${path.dirname(bare)}`);
        const matched = glob(k) && !missing ? globNames(bare, { ...scope, cwd: from }) : [a];
        if (matched === undefined) {
          unplaced ??= `${name} is given ${a}, a glob bash expands to places the walk for links to a credential does not name`;
          continue;
        }
        const values = [...matched];
        const eq = /^--?[^=]+=(.*)$/.exec(a);
        if (eq) values.push(eq[1]);
        // (Round 79, Mythos: a glob bash leaves, quoted, the tool expands itself, and reads the default files beside what
        // it matches, `prettier --check "dist/**/*.js"` with `dist/js/.prettierrc` a link to a credential: its plain
        // leading directory, for each brace alternative, is a start; where the pattern goes on past one more part,
        // `**`, a passed-over directory under that start is the decider's.)
        // (Round 81, Opus's note, the maintainer's decision: go's `./...`, `./pkg1/...`, names every package directory
        // under its lead, passed-over ones too, `pkg1/build/x.go` a link to a credential quoted in go's parse error: each
        // passed-over directory go enters there is a start.)
        // (Round 82, Opus: and go reaches the same packages by import path, `example.com/m/pkg1/build`, `all`, and a `...`
        // anywhere, `./.../build` (cmd/go's walk starts before the first `...`): a package word after the subcommand that
        // is no local path, or holds `...` other than at its end, walks the passed-over directories under the module's
        // root, the nearest directory above holding `go.mod`.)
        const sub = args.findIndex((w) => !w.startsWith("-"));
        // (Round 86: a word go reads as no package, a flag's value, `-o out`, or what a subcommand taking no packages is
        // given, `go env GOPATH`, is not an import path; `go mod why` alone of the `mod` commands takes packages.)
        const goPackages = name === "go" && sub >= 0 && !GO_NO_PACKAGES.has(args[sub]) && (args[sub] !== "mod" || args[sub + 1] === "why");
        const goFlagValue = k > 0 && GO_VALUE_FLAGS.test(args[k - 1]);
        // (Round 87: of `go tool`'s words only the tool's name is a package, and not where it names one of go's own.)
        // (Round 88, Opus: a `-C dir` before the name, `go tool -C tools gen`, is the decider's; `go tool doc` resolves the
        // import paths it is given as `go doc` does, so they are package words; and one of go's own names is a package
        // where a `go.mod` above declares a tool of that name, as a go that no longer ships it runs.)
        const toolAt = args[sub] === "tool" ? args.findIndex((w, i) => i > sub && !w.startsWith("-")) : -1;
        if (toolAt >= 0 && k > sub && /^--?C$/.test(a)) unplaced ??= `go tool is given ${a} before its name, another directory to find the tool in`;
        const goToolWord = args[sub] !== "tool" || (k === toolAt ? !GO_DIST_TOOLS.has(a) || goModDeclaresTool(from, a) : toolAt >= 0 && k > toolAt && args[toolAt] === "doc");
        if (goPackages && k > sub && !goFlagValue && goToolWord && !a.startsWith("-") && (!/^[./]/.test(a) || (a.includes("...") && a.indexOf("...") !== a.length - 3))) {
          // (Round 83, Opus, Sol: go resolves an import path beyond the nearest module too, through a `go.work` workspace
          // or a `replace` to a directory, and an exact path into `_x` or `testdata`, which only a `...` leaves out: such a
          // call is the decider's where a `go.work` lies above, `GOWORK` is set, or a `go.mod` on the way replaces to a
          // directory; otherwise the passed-over directories under the project root and the `allowedPaths` directories,
          // none left out, are walked.)
          let mod = from;
          let found = false;
          let elsewhere: string | undefined = process.env.GOWORK ? "GOWORK is set" : undefined;
          for (let d = from; ; d = path.dirname(d)) {
            if (fs.existsSync(path.join(d, "go.work"))) elsewhere ??= `${path.join(d, "go.work")} is a workspace`;
            const gomod = path.join(d, "go.mod");
            if (fs.existsSync(gomod)) {
              if (!found) mod = d;
              found = true;
              // (Round 84, Opus's notes: only a plain file of reasonable size is read, a FIFO would hang the read; and a
              // replace whose target is one word, no version after it, is a directory, `c:/../sib` and `\\sib` too.)
              let text: string | undefined;
              try {
                const st = fs.statSync(gomod);
                if (st.isFile() && st.size <= 1 << 20) text = fs.readFileSync(gomod, "utf8");
              } catch {}
              if (text === undefined) elsewhere ??= `${gomod} cannot be read as a plain file`;
              // (Round 85, Opus, Sol: a quoted target with a blank, `=> "../my sib"`, read as two words: a replace is a
              // module's only where its target reads as exactly a plain module path and a version.)
              // (Round 86, Sol: and a comment holding its own `=> module version`, `=> ../sib // => x v1`: the line is read
              // up to its first `//`, and one with any other `=>` than the one is a directory too.)
              else if (text.split("\n").some((line) => line.includes("=>") && !/^[^=]*=>\s*[^\s"`=]+\s+v[^\s"`=]+\s*$/.test(line.replace(/\r$/, "").replace(/\/\/.*$/, "")))) elsewhere ??= `${gomod} replaces a module with a directory`;
            }
            if (path.dirname(d) === d) break;
          }
          // (Round 84, Opus: `-modfile` takes another file's replaces in place of the root `go.mod`'s, `-modfile=tools/go.mod`.)
          if (args.some((w) => /^--?modfile(=|$)/.test(w))) elsewhere ??= "-modfile names another go.mod";
          // (Round 86, Opus: an import path in the main module, `example.com/m/tl`, is the place `./tl` is, through a link
          // out of the project too, `tl -> $TMPDIR/evil`, which the place reader asks on for `./tl`: as for go test since
          // round 275, a project holding any link out of it is the decider's for such a word.)
          if (scope.root) {
            const out = projectLinkOut(scope.root, scope);
            if (out !== undefined) elsewhere ??= `the project holds ${out}, a link out of it go may follow`;
          } else elsewhere ??= "the call has no project root to walk";
          if (elsewhere !== undefined) unplaced ??= `${name} is given ${a}, a package it may find outside the module, as ${elsewhere}`;
          for (const top of [scope.root ?? mod, ...scope.allowed]) {
            const under = passedOverDirsUnder(top, false);
            if (under === undefined) unplaced ??= `${name} is given ${a}, which names more packages than the walk for links to a credential reads`;
            else values.push(...under);
          }
        }
        if (name === "go") {
          for (const v of [...values]) {
            if (!v.endsWith("...") || v.startsWith("-")) continue;
            const stem = v.slice(0, -3);
            const lead = stem === "" || stem === "./" ? "." : stem.endsWith("/") ? stem.slice(0, -1) : path.dirname(stem);
            const under = passedOverDirsUnder(path.isAbsolute(lead) ? lead : `${from}/${lead}`);
            if (under === undefined) unplaced ??= `${name} is given ${a}, which names more packages than the walk for links to a credential reads`;
            else values.push(lead, ...under);
          }
        }
        // (A searcher expands no glob of its own among its paths; its patterns are no places.)
        if (!glob(k) && !/^(rg|fd|fdfind|tokei)$/.test(name)) {
          for (const v of [...values]) {
            if (!/[*?[{]/.test(v) || v.startsWith("-")) continue;
            const alts = braceAlternatives(v);
            if (alts === undefined) {
              unplaced ??= `${name} is given ${a}, a glob it expands to places the walk for links to a credential does not name`;
              continue;
            }
            for (const alt of alts) {
              const parts = alt.split("/");
              const g = parts.findIndex((part) => /[*?[]/.test(part));
              if (g < 0) {
                values.push(alt);
                continue;
              }
              const lead = parts.slice(0, g).join("/") || (alt.startsWith("/") ? "/" : ".");
              values.push(lead);
              if (parts.length - g > 1 || parts[g].includes("**")) {
                const deep = passedOverUnder(path.isAbsolute(lead) ? lead : `${from}/${lead}`);
                if (deep !== undefined) unplaced ??= `${name} is given ${a}, a glob it expands that may reach ${deep}, which the walk for links to a credential passes over`;
              }
            }
          }
        }
        // (Round 61, Opus, the maintainer's decision: a short-option cluster's value may start after any of its letters,
        // `make -pCbuild`, `make -sCsrc -f ../build/Makefile -p`, `-sf../build/Makefile` (reproduced with make 4.4.1):
        // the text after each letter is read.)
        if (/^-[^-]./.test(a)) for (let i = 2; i < a.length && /^[A-Za-z0-9]$/.test(a[i - 1]); i++) values.push(a.slice(i));
        for (const value of values) {
          if (value.startsWith("~")) {
            unplaced ??= `${name} is given ${a}, a place under a home directory the walk for links to a credential does not name`;
            continue;
          }
          if (value === "") continue;
          const at = path.isAbsolute(value) ? value : `${from}/${value}`;
          // (Review 8, round 98, Mythos: a word that goes through a link and then `..`, `pkg/link/../bui*`, names where the
          // kernel's walk lands, not where its spelling does, and bash expands a glob there (reproduced with rg 14.1.1 and
          // rustfmt): the decider's.)
          {
            const parts = at.split("/");
            // Every prefix before the last `..` precedes some parent step. Inspect it once,
            // instead of inspecting all earlier prefixes again at each `..`.
            const lastUp = parts.lastIndexOf("..");
            try {
              for (let j = 1; j < lastUp; j++) {
                const prefix = parts.slice(0, j + 1).join("/") || "/";
                if (!fs.lstatSync(prefix).isSymbolicLink()) continue;
                unplaced ??= `${name} is given ${a}, which goes through a link and then .., ${prefix}`;
                break;
              }
            } catch {}
          }
          // (Round 64, Opus: a word that names nothing on disk but whose directory is there, a pytest node id,
          // `pytest build/tests/test_x.py::test_a`, which loads `build/tests/conftest.py`, or go's `./build/...`: that
          // directory.)
          try {
            const isDir = fs.statSync(at).isDirectory();
            const place = isDir ? at : path.dirname(at);
            // (Both as the kernel walks it, through a link and then `..`, and as the word spells it, as cargo looks up
            // the tree.)
            // (Round 98, Mythos: `realpathSync` takes `..` by the spelling before it reads a link; `.native` is the kernel's.)
            for (const start of [fs.realpathSync.native(place), path.resolve(place)]) if (!starts.includes(start)) starts.push(start);
            const real = fs.realpathSync.native(place);
            // (Round 65, Opus: within the project or an `allowedPaths` directory, where round 64 took the project only.)
            if (isDir && !dirs.includes(real) && ((scope.root !== undefined && within(real, scope.root)) || scope.allowed.some((d) => within(real, d)))) dirs.push(real);
          } catch {
            const place = path.dirname(at);
            // (Round 98, Mythos: and a spelling whose twin is not there threw out of the walk.)
            try {
              if (isDirAt(place)) for (const start of [fs.realpathSync.native(place), path.resolve(place)]) if (!starts.includes(start)) starts.push(start);
            } catch {
              unplaced ??= `${name} is given ${a}, a place the walk for links to a credential cannot resolve`;
            }
          }
        }
      }
    }
    if (dirs.length === before) break;
    // (Round 64, Opus's note: a loop that ends while it still finds directories, a chain of more `-C`s than it reads,
    // is the decider's.)
    if (pass === 15) unplaced ??= `${name} names directories through more moves than the walk for links to a credential reads`;
  }
  // (Round 68: what makes a searcher go into a hidden directory, or past the ignore files, as each reads its options.)
  // (Round 77, Sol: rg counts `-u` across its words, `rg -u -u`, `rg -nuu`: two in all are `--hidden` too.)
  const uCount = args.reduce((n, a) => n + (/^-[A-Za-z0-9.]+$/.test(a) ? (a.match(/u/g) ?? []).length : 0), 0);
  const hidden = uCount >= 2 || args.some((a) => /^--(hidden|unrestricted)$/.test(a) || /^-[A-Za-z0-9]*[.H]/.test(a) || (name !== "rg" && /^-[A-Za-z0-9]*u/.test(a)));
  const noIgnore = args.some((a) => /^--(no-ignore|unrestricted)/.test(a) || /^-[A-Za-z0-9.]*[uI]/.test(a));
  // (Round 70, Opus: a glob of its own, `rg -g "*"`, `--iglob`, overrides every other ignore rule and the hidden filter,
  // and an `--ignore-file` of its own may hold a `!` line, `rg --ignore-file ig.txt` with `!.venv/` (both reproduced with
  // rg 14.1.1): with either, every passed-over directory is walked.)
  // (Round 71, Opus: tokei reads `hidden` and `no_ignore*` from a `tokei.toml` or `.tokeirc` where it runs, in the home
  // directory and in the config directory: with one there, every passed-over directory is walked.)
  const tokeiConfig = name === "tokei" && [scope.cwd, os.homedir(), process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config")].some((d) => d !== undefined && ["tokei.toml", ".tokeirc"].some((f) => fs.existsSync(path.join(d, f))));
  // (Round 72, Opus: rg reads its options from the file `RIPGREP_CONFIG_PATH` names, `--hidden` among them; and fd its
  // own ignore file in the config directory: with either, every passed-over directory is walked.)
  const configDir = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
  const rgConfig = name === "rg" && process.env.RIPGREP_CONFIG_PATH !== undefined;
  const fdConfig = (name === "fd" || name === "fdfind") && fs.existsSync(path.join(configDir, "fd", "ignore"));
  // (Round 74, Opus: what keeps a searcher out of a passed-over directory is read as the tree stands before the call,
  // and a command earlier in it may change those files, `rm .gitignore && rg -n TODO` (reproduced with rg 14.1.1): in a
  // call that changes the tree, every passed-over directory is walked, as the runners read it.)
  // (Round 76, Opus: a searcher that follows links, `rg -L`, `--follow`, reaches a directory by the link's path and
  // reads only the ignore files along it, not those above its real place the walk reads, `web -> pkgs/web` with
  // `pkgs/.gitignore` ignoring `build/` (reproduced with rg 14.1.1): with it, every passed-over directory is walked.)
  const takeBack = !!scope.treeChanged || tokeiConfig || rgConfig || fdConfig || args.some((a) => /^--(glob|iglob|ignore-file|follow)(=|$)/.test(a) || /^-[A-Za-z0-9.]*[gL]/.test(a));
  const disguised = disguisedCredentialIn(scope, starts, searcher ? { hidden, noIgnore, takeBack } : false);
  if (typeof disguised === "string") return criticalAsk(`${name} reads its default files across the project, and ${disguised} is a link to a credential`);
  if (unplaced !== undefined) return classify(unplaced);
  if (disguised) return classify(`${name} reads its default files across the project, and the walk for links to a credential meets ${disguised.unread}`);
  return undefined;
}
// (Review 8, round 91, Opus, Sol: the npm config files round 190's workspace walk reads, as one reader: every `.npmrc`
// from `cwd` up to `/`, `~/.npmrc`, and the global ones beside each node and npm and under a placed prefix; `moved`
// where one holds a key `keyRe` matches, cannot be read as npm does, or the environment holds a variable `envRe`
// matches; `secret` where one is a link to a credential.)
function npmConfigRisk(cwd: string | undefined, keyRe: RegExp, envRe: RegExp): { secret?: string; moved: boolean } {
  let secret: string | undefined;
  const done = (moved: boolean) => ({ secret, moved: moved || secret !== undefined });
  if (Object.keys(process.env).some((k) => envRe.test(k))) return done(true);
  const named = (k: string) => keyRe.test(k.replace(/_/g, "-"));
  const files = [path.join(os.homedir(), ".npmrc")];
  for (let d = cwd, k = 0; d && k < 64; k++) {
    files.push(path.join(d, ".npmrc"));
    if (path.dirname(d) === d) break;
    d = path.dirname(d);
  }
  // (Round 208, Neon: and npm's global config, `<prefix>/etc/npmrc` for `PREFIX`, `npm_config_prefix` or
  // an npmrc `prefix=`, beside each node on the PATH, and npm's builtin one, as guard.ts's walk reads
  // them: a prefix the check cannot place, a `DESTDIR`, or a second chain past sixteen counts as moved.)
  if (process.env.DESTDIR) return done(true);
  // (Round 211, Neon: a `--prefix` moves npm's global config to `<prefix>/etc/npmrc`, and the re-check
  // judges at the prefix: the call's own directory's `etc/npmrc` is read too.)
  if (cwd) files.push(path.join(cwd, "etc", "npmrc"));
  const prefixes: string[] = [];
  const place = (v: string): boolean => {
    if (!/^(\/|~\/(?!\/))[A-Za-z0-9_@./~-]*$/.test(v)) return false;
    const at = path.resolve(v.replace(/^~(?=\/)/, os.homedir()));
    if (!prefixes.includes(at)) prefixes.push(at);
    return true;
  };
  for (const [n, v] of Object.entries(process.env)) if (/^npm_config_prefix$/i.test(n) && v && !place(v)) return done(true);
  if (process.env.PREFIX && !place(process.env.PREFIX)) return done(true);
  files.push(path.resolve(path.dirname(process.execPath), "..", "etc", "npmrc"));
  for (const dir of (process.env.PATH ?? "").split(":")) {
    if (!dir.startsWith("/")) continue;
    try {
      files.push(path.resolve(path.dirname(fs.realpathSync.native(`${dir.replace(/\/+$/, "")}/node`)), "..", "etc", "npmrc"));
    } catch {}
    try {
      files.push(path.resolve(path.dirname(fs.realpathSync.native(`${dir.replace(/\/+$/, "")}/npm`)), "..", "npmrc"));
    } catch {}
  }
  const readOne = (f: string): boolean => {
    // (Review 8, round 91, Sol: a config file that is a link to a credential, `$PREFIX/etc/npmrc -> server.key`, is
    // printed in npm's unknown-config warnings: an ask.)
    try {
      if (secret === undefined && fs.lstatSync(f).isSymbolicLink() && isSecretPath(fs.realpathSync.native(f))) secret = `${f}, a link to a credential`;
    } catch {}
    const keys = npmrcKeys(f);
    // (Review 8, round 91, Opus: and one naming another config that is a credential, `userconfig=certs/server.key`,
    // whose lines npm warns of: an ask.)
    if (secret === undefined && Array.isArray(keys) && keys.some((k) => /^(userconfig|globalconfig)$/i.test(k.replace(/_/g, "-")))) {
      try {
        for (const m of fs.readFileSync(f, "utf8").matchAll(/^\s*(?:userconfig|globalconfig)\s*=\s*(.*?)\s*$/gim)) {
          // (Round 92, Opus's note: ini strips a comment from the value, `userconfig=../certs/server.key ;c`.)
          const v = m[1].replace(/(?<!\\)[;#].*$/, "").trim().replace(/^["']|["']$/g, "").replace(/^(~|\$\{HOME\}|\$HOME)(?=\/)/, os.homedir());
          for (const at of [path.resolve(path.dirname(f), v), path.resolve(cwd ?? path.dirname(f), v)]) {
            let real = at;
            try {
              real = fs.realpathSync.native(at);
            } catch {}
            if (secret === undefined && (isSecretPath(at) || isSecretPath(real))) secret = `${f}, which names ${v}, a credential`;
          }
        }
      } catch {}
    }
    if (typeof keys === "string" || keys?.some(named)) return true;
    if (keys?.some((k) => /^prefix$/i.test(k.replace(/_/g, "-")))) {
      let text = "";
      try {
        text = fs.readFileSync(f, "utf8");
      } catch {
        return true;
      }
      const lines = [...text.matchAll(/^\s*prefix\s*=\s*(.*?)\s*$/gim)];
      if (!lines.length) return true;
      for (const m of lines) if (!place(m[1])) return true;
    }
    return false;
  };
  let moved = false;
  for (const f of new Set(files)) if (readOne(f)) moved = true;
  for (let k = 0; k < prefixes.length; k++) {
    if (k > 16) return done(true);
    if (readOne(path.join(prefixes[k], "etc", "npmrc"))) moved = true;
  }
  return done(moved);
}
function projectToolPlaces(name: string, args: string[], scope: Scope, dyn: (k: number) => boolean): Verdict | undefined {
  // (Review 8, round 91, Opus, Sol: npm reads its config before any command, `npm -v` too, from every npmrc round 190's
  // walk reads, and prints each line it does not know: a config file that is, or names, a credential is an ask; one
  // naming another config (`userconfig`, `globalconfig`), with a `$` key, or that cannot be read as npm does, and such
  // a variable in the environment, is the decider's, rooted or not.)
  if (name === "npm" || name === "pnpm") {
    const risk = npmConfigRisk(scope.cwd, /userconfig|globalconfig|\$/i, /^npm_config_(userconfig|globalconfig)$/i);
    if (risk.secret !== undefined) return criticalAsk(`${name} reads its config from ${risk.secret}`);
    if (risk.moved) return classify(`${name} reads a config file that names another, or that the check cannot read as npm does`);
  }
  // (Round 289, Opus: a session started from $HOME or above has no project root, so the link walk and the temp checks
  // below never run.)
  // (Round 290, Sol, Opus, closed bluntly: re-stating the rooted rules here drifted from them (a selector's value taken
  // for the subcommand, `pnpm --filter config test`, reproduced with npm; yarn's script names; decision (2)'s temp
  // checks, `cd /tmp/x && make`). With no root, every project tool's call is the decider's but one that only prints
  // its version or help, and npm's or pnpm's read-only builtin with no option word before it.)
  if (!scope.root) {
    const k = args.findIndex((a) => !a.startsWith("-"));
    // (Round 291, Sol, Opus: and no version or help exemption for other tools: `pytest -v` and `ctest -V` run tests,
    // `make help` a target, `yarn version` lifecycle scripts, `cargo --version` the working directory's toolchain,
    // `pytest --help` its conftest.py, reproduced with make and cargo. Only npm's and pnpm's version and their
    // read-only listing builtins stay, and only with every option word plain, `--x` or `-x` with no value.)
    const plainOptions = args.slice(0, Math.max(0, k)).every((a) => /^(-v|--version|--json|--long|-l|--depth=\d+|--all|-a|--global|-g|--parseable|-p)$/.test(a));
    // (Round 292, Opus: `explain` is npm's alone; pnpm runs a script by that name.)
    // (Round 297, Mythos: and pnpm's builtins none: decide.ts's re-check strips its global options, `pnpm -s view x`,
    // where pnpm, with an option first, runs the package's `view` script; its own commands read `.pnpmfile.cjs`.)
    const readOnly = /^(npm|pnpm)$/.test(name) && (k < 0 ? args.length > 0 && args.every((a) => /^(-v|--version)$/.test(a)) : name === "npm" && plainOptions && /^(ls|list|view|info|show|outdated|whoami|search|why|explain|bin|root|prefix)$/.test(args[k]));
    if (!readOnly) return classify(`${name} runs in a session with no project root, where the check cannot read its project`);
    // (Review 8, round 51, Opus: npm reads the nearest `package.json` up from where it runs, and quotes it in its parse
    // error, `npm view` with `package.json -> ../.aws/credentials` printed the key's first line (npm 11.19.1): one that
    // is a link is the decider's, and an ask where it leads to a credential.)
    // (Review 8, round 90, Mythos: and npm reads `.npmrc` up from where it runs, and `~/.npmrc`, and warns of each
    // line it does not know, `.npmrc -> ../certs/server.key` printed whole by `npm ls` (npm 11.19.1); a word after the
    // builtin moves where it reads, `--prefix np/proj`, `-C np/proj`: with no root, every `.npmrc` and `package.json`
    // from where it runs up to `/`, and `~/.npmrc`, is read as round 51 reads the manifest; an npm config file named
    // in the environment, a word after the builtin other than a plain flag or a plain package name, and a call whose
    // directory is unknown are the decider's.)
    if (k >= 0) {
      for (const a of args.slice(k + 1)) {
        if (!/^(-v|--version|--json|--long|-l|--depth=\d+|--all|-a|--global|-g|--parseable|-p|--help|-h)$/.test(a) && !/^(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*(@[A-Za-z0-9.^~<>=|*+ -]*)?$/.test(a))
          return classify(`npm ${args[k]} is given ${a}, which may move the files it reads`);
      }
      if (Object.keys(process.env).some((v) => /^npm_config_(userconfig|globalconfig|prefix)$/i.test(v))) return classify("an npm config file or prefix is named in the environment");
      if (scope.cwd === undefined) return classify(`npm ${args[k]} runs where the check cannot tell`);
      const files: string[] = [path.join(os.homedir(), ".npmrc")];
      for (let d = scope.cwd; ; d = path.dirname(d)) {
        files.push(path.join(d, ".npmrc"), path.join(d, "package.json"));
        if (path.dirname(d) === d) break;
      }
      for (const file of files) {
        let linked = false;
        try {
          linked = fs.lstatSync(file).isSymbolicLink();
        } catch {}
        if (linked) {
          let real: string | undefined;
          try {
            real = fs.realpathSync.native(file);
          } catch {}
          if (real !== undefined && isSecretPath(real)) return criticalAsk(`npm reads ${file}, a link to a credential`);
          return classify(`npm reads ${file}, a link`);
        }
      }
    }
    return undefined;
  }
  // (Round 269, Opus: a Python module name a test runner imports, `python3 -m unittest ld.evil`, `pytest -p ld.evil`,
  // `-W error::ld.evil.Warn`, reproduced with unittest: where a prefix of it, as a package directory or a `.py` file,
  // is a link or leads out of the project, the decider's.)
  // (Round 275, Opus, Sol, closed bluntly after rounds 269-275 kept finding one more way a Python test runner
  // reaches a module through a link: a dotted name, a package's `__init__`, a compiled initializer or cached bytecode,
  // a discover start or top, a `..` operand, `-t`, a moved PYTHONPATH, discovery itself. A pytest or unittest call in
  // a project that holds any link leading out of it, outside a virtualenv, node_modules, .git or a tool's cache, is
  // the decider's; a walk past its budget is too. A project with no link out is read as before.)
  if (/^(pytest|py\.test|python3?(\.\d+)? -m (pytest|unittest))$/.test(name) && scope.root) {
    const out = projectLinkOut(scope.root, scope);
    if (out !== undefined) return classify(`${name} runs in a project holding ${out}, a link out of it that the runner may follow`);
  }
  if (/^(pytest|py\.test|python3?(\.\d+)? -m (pytest|unittest))$/.test(name) && scope.cwd) {
    const unittest = / -m unittest$/.test(name);
    // (Round 270, Opus: `__import__` takes any name, `my-ld.evil`, `' ld.evil'` stripped: a pytest plugin or warning
    // category that is no plain dotted identifier is the decider's; a unittest operand, which also takes patterns and
    // paths, keeps its other readings. And `-W` in a short cluster, `-vW x`, is the decider's.)
    const modules: string[] = [];
    const strict: string[] = [];
    // (Round 271, Opus: a directory the runner collects from, which the call names, `unittest discover -s ld`, `-t ld`,
    // `discover sub/ld`, `pytest ld`, reproduced with unittest: a link, or a real path out of the project, is the
    // decider's, whatever the spelling.)
    const dirs: string[] = [];
    const starts: string[] = [];
    const discover = unittest && args.includes("discover");
    for (const [k, a] of args.entries()) {
      const before = args[k - 1] ?? "";
      // (Round 273, Opus: and every prefix argparse takes, `--start=x`, `--start-dir x`; an `s` or `t` inside a short
      // cluster, `-vsld.evil`, is the decider's.)
      const long = (w: string) => w.startsWith("--") && w.split("=")[0].length >= 3 && ["--start-directory", "--top-level-directory"].some((o) => o.startsWith(w.split("=")[0]));
      if (unittest && /^-[A-Za-z]+[st]/.test(a)) return classify(`${name} ${a}: a start or top directory in an option cluster the check does not read`);
      // (Round 274, Opus: unittest's only; pytest's `-s` takes no value, `pytest -s tests/test_x.py`.)
      if (unittest && (/^(-s|-t)$/.test(before) || (long(before) && !before.includes("=")))) starts.push(a);
      else if (unittest && long(a) && a.includes("=")) starts.push(a.slice(a.indexOf("=") + 1));
      else if (unittest && /^-[st]./.test(a)) starts.push(a.slice(2));
      else if ((discover || !unittest) && !a.startsWith("-") && a !== "discover") dirs.push(a);
      // (Round 271, Opus: pytest's `filterwarnings` ini value imports its category as `-W` does.)
      // (Round 272, Sol, Opus: any word naming it, whatever spells the override, `-vo filterwarnings=...`.)
      if (!unittest && /filterwarnings/i.test(a)) return classify(`${name} ${a}: a filterwarnings override, whose category pytest imports`);
      // (Round 272, Sol: a test file operand is imported as its dotted module, `pk/test_a.py` is `pk.test_a`, its
      // packages' `__init__.py` run first.)
      if (!a.startsWith("-") && /^(\.\/)?[A-Za-z_][\w]*(\/[A-Za-z_][\w]*)*\.py$/.test(a)) modules.push(a.replace(/^\.\//, "").replace(/\.py$/, "").replace(/\//g, "."));
      // (Round 273, Sol, Opus: in any spelling, `pk/test_a.py::test_x`, `pk/./test_a.py`, `pk//test_a.py`, an absolute
      // path, `tests/../pk/test_a.py`, `my-pk/test_a.py`: the path is normalized as unittest does, and each directory
      // on it, and every `__init__.*` in it, is held to the link and outside checks.)
      if (!a.startsWith("-") && (a.includes("/") || /\.py(::|$)/i.test(a))) {
        const rel = path.relative(scope.cwd, path.resolve(scope.cwd, a.replace(/::.*$/s, "")));
        if (!rel.startsWith("..")) {
          const segs = rel.split(path.sep).slice(0, -1);
          for (let i = 1; i <= segs.length; i++) {
            const dir = segs.slice(0, i).join("/");
            // (Round 274, Sol, Opus: and the `__pycache__` initializers, and in the last directory the operand's own
            // compiled siblings and cached entries, as the module reading checks them.)
            const listed = (d: string, prefix: string) => {
              try {
                return fs.readdirSync(path.resolve(scope.cwd!, d)).filter((e) => e.startsWith(prefix)).map((e) => path.join(d, e));
              } catch {
                return [];
              }
            };
            const stem = path.basename(rel).replace(/\.py$/i, "");
            const inits = [...listed(dir, "__init__."), ...listed(path.join(dir, "__pycache__"), "__init__."), ...(i === segs.length ? [...listed(dir, stem + "."), ...listed(path.join(dir, "__pycache__"), stem + ".")] : [])];
            for (const c of [dir, ...inits]) {
              let out = false;
              try {
                out = fs.lstatSync(path.resolve(scope.cwd, c)).isSymbolicLink() || !isLocal(fs.realpathSync.native(path.resolve(scope.cwd, c)), scope);
              } catch {}
              if (out) return classify(`${name} imports the package ${dir} for ${a}, through ${c}, a link or a place outside the project`);
            }
          }
        }
      }
    }
    // (Round 274, Opus: and discover's positionals, start, pattern and top, `discover my-ld.evil`, reproduced: the
    // first and the third are read as the start and top options are.)
    if (discover) {
      const pos: string[] = [];
      const after = args.slice(args.indexOf("discover") + 1);
      for (let i = 0; i < after.length; i++) {
        const w = after[i];
        if (w === "--") {
          pos.push(...after.slice(i + 1));
          break;
        }
        if (/^(-s|-t|-p|-k|--start-directory|--top-level-directory|--pattern)$/.test(w)) i++;
        else if (!w.startsWith("-")) pos.push(w);
      }
      for (const j of [0, 2]) if (pos[j] !== undefined) starts.push(pos[j]);
    }
    // (Round 272, Opus: unittest imports a start or top directory that is no directory as a module, `discover -s
    // ld.evil`, reproduced: such a value is the decider's.)
    for (const d of starts) {
      let isDir = false;
      try {
        isDir = fs.statSync(path.resolve(scope.cwd, d)).isDirectory();
      } catch {}
      // (A plain dotted name is read as the module it is, by the prefix check below; any other is the decider's.)
      if (!isDir && /^[A-Za-z_][\w]*(\.[A-Za-z_][\w]*)*$/.test(d)) modules.push(d);
      else if (!isDir) return classify(`${name} discovers from ${d}, which is no directory: unittest imports it as a module`);
    }
    dirs.push(...starts);
    for (const d of dirs) {
      if (!d) continue;
      const p = path.resolve(scope.cwd, d);
      let out = false;
      try {
        // (Round 279, Opus: the link test first, so a dangling named link counts too.)
        out = fs.lstatSync(p.replace(/\/+$/, "")).isSymbolicLink();
        const real = fs.realpathSync.native(p);
        out ||= !isLocal(real, scope) && real !== "/dev/null" && !systemPlace(real);
      } catch {}
      if (out) return classify(`${name} collects from ${d}, a link or a place outside the project`);
    }
    for (const [k, a] of args.entries()) {
      if (unittest && !a.startsWith("-") && !/^(-p|--pattern|-s|--start-directory|-t|--top-level-directory|-k)$/.test(args[k - 1] ?? "")) modules.push(a);
      if (/^(-p|--plugin)$/.test(args[k - 1] ?? "") && !unittest) strict.push(a.replace(/^no:/, ""));
      if (/^-p[^-]/.test(a) && !unittest) strict.push(a.slice(2).replace(/^no:/, ""));
      if (!unittest && /^-[A-Za-z]+W/.test(a)) return classify(`${name} ${a}: a -W in an option cluster the check does not read`);
      const w = /^(-W|--pythonwarnings)$/.test(args[k - 1] ?? "") ? a : /^-W./.test(a) ? a.slice(2) : /^--pythonwarnings=/.test(a) ? a.slice(a.indexOf("=") + 1) : undefined;
      // (Only the category is imported; the module field is a regex.)
      if (w !== undefined) strict.push(w.split(":")[2] ?? "");
    }
    for (const mod of strict) if (mod !== "" && !/^[A-Za-z_][\w]*(\.[A-Za-z_][\w]*)*$/.test(mod)) return classify(`${name} imports ${JSON.stringify(mod)}, a module name the check does not place`);
    for (const mod of [...modules, ...strict]) {
      if (!/^[A-Za-z_][\w]*(\.[A-Za-z_][\w]*)*$/.test(mod)) continue;
      const parts = mod.split(".");
      for (let i = 1; i <= parts.length; i++) {
        // (Round 270, Sol, Opus: and a package's `__init__.py`, which runs first, and a compiled module beside it.)
        const stem = parts.slice(0, i).join("/");
        // (Round 271, Sol: and a compiled initializer, `__init__.pyc`, and the `__pycache__` entries of both.)
        const entries = (dir: string, prefix: string) => {
          try {
            return fs.readdirSync(path.resolve(scope.cwd!, dir)).filter((e) => e.startsWith(prefix)).map((e) => path.join(dir, e));
          } catch {
            return [];
          }
        };
        const base = path.basename(stem);
        const parent = path.dirname(stem);
        const siblings = [...entries(parent, base + "."), ...entries(path.join(parent, "__pycache__"), base + "."), ...entries(stem, "__init__."), ...entries(path.join(stem, "__pycache__"), "__init__.")];
        for (const rel of [stem, stem + ".py", stem + "/__init__.py", ...siblings]) {
          const p = path.resolve(scope.cwd, rel);
          let link = false;
          try {
            link = fs.lstatSync(p).isSymbolicLink() || !isLocal(fs.realpathSync.native(p), scope);
          } catch {}
          if (link) return classify(`${name} imports ${mod}, through ${rel}, a link or a place outside the project`);
        }
      }
    }
  }
  // (Round 246, Mythos: pytest joins a relative `pythonpath` or `cache_dir` override to its rootdir, the ini
  // file's directory, not to where the call stands, `cd src && pytest -o pythonpath=..`. Placed only where the
  // call's directory holds a pytest.ini and no word may move the rootdir (an operand, `-c`, `--rootdir`); else
  // the decider's.)
  // (Round 247, Sol, Opus: under every name pytest comes in by, `python3 -m pytest`, `uv run -m pytest`.)
  if (/^(pytest|py\.test|python3?(\.\d+)? -m pytest)$/.test(name)) {
    // (Any word naming the key, whatever spells the override, `-o`, `-vo`, `--override-ini=`, `--overr`.)
    const relative = args.some((a) => {
      const m = /(pythonpath|cache_dir)\s*=(.*)$/is.exec(a);
      return !!m && m[2].split(/\s+/).some((v) => v !== "" && !v.startsWith("/"));
    });
    if (relative) {
      const ini = !!scope.cwd && (() => {
        try {
          return fs.statSync(path.join(scope.cwd!, "pytest.ini")).isFile();
        } catch {
          return false;
        }
      })();
      // (Round 252, Mythos: only a `name=value` right behind an exact `-o` or `--override-ini` is an override; the
      // word after `-nauto` or `-kfoo` is an operand, `pytest -o pythonpath=lnk -nauto packages/a`.)
      const moves = args.some((a, k) => (!a.startsWith("-") && !(/^(-o|--override-ini)$/.test(args[k - 1] ?? "") && /^[\w.-]+=/.test(a))) || /^--(c|config-file|rootdir|inifile)/.test(a) || /^-[A-Za-z]*c/.test(a));
      if (!ini || moves) return classify("pytest reads a relative pythonpath or cache_dir override from its rootdir, which may not be where the call stands");
    }
  }
  // (Project review 7, round 81, Opus, Sol: make's, go's and cargo's `-C`/`--directory` move the tool
  // before it reads its other path words, `cd sub && make -C .. -f ../out/Makefile`: those words
  // are read from there, the directory's own word is not read again, and a directory built at
  // run time is the decider's.)
  const dirWords = new Set<number>();
  // (Round 83, Opus: clang's `-working-directory` moves it before it reads its inputs; a rare
  // option, so the decider's.)
  // (Round 85, Opus: `meson compile --ninja-args=-f..` hands ninja words read from the build
  // directory, past ninja's own checks; just's `-d` moves it before it reads `--dotenv-path`,
  // and `--dotenv-filename` is looked for in every parent directory.)
  if (name === "meson" && args.some((a) => /^--(ninja|vs|xcode)-args(=|$)/.test(a) || (/^--[a-z]/.test(a) && ["--ninja-args", "--vs-args", "--xcode-args"].some((o) => o.startsWith(a.split("=")[0])) && a.split("=")[0].length >= 3))) return classify("meson hands its build tool arguments the rules do not read");
  // (Round 204, Opus: `meson test -C build` changes to build before its tests run, so `--test-args`
  // words are read from there, `meson test -C build --test-args lnk/config`: a directory option beside a
  // `--test-args` word (an argparse prefix too) is the decider's.)
  // (Round 205, Opus: and in a cluster, `meson test -vC build`: any short cluster holding `C`.)
  if (name === "meson" && args.some((a) => /^-[^-]*C/.test(a) || /^--wd(=|$)/.test(a)) && args.some((a) => { const w = a.split("=")[0]; return w.length >= 4 && "--test-args".startsWith(w); })) return classify("meson in another directory hands its tests words read from there");
  const justDir = (a: string) => /^(-d|--working-directory)(=|$)/.test(a) || /^-d./.test(a);
  if (name === "just" && (args.some((a) => /^--dotenv-filename(=|$)/.test(a)) || (args.some(justDir) && args.some((a, k) => a.startsWith("-") && !justDir(a) && !(k > 0 && /^(-d|--working-directory)$/.test(args[k - 1])))))) return classify("just in another working directory, or with a dotenv file looked for in parent directories");
  if (COMPILERS.test(name) && args.some((a) => /^--?working-directory(=|$)/.test(a))) return classify(`${name} -working-directory moves it before it reads its other paths`);
  // (Round 236, Neon: where the directory is not known, a build tool's directory option moves it from a place the
  // check cannot follow: the decider's.)
  if (["make", "gmake", "go", "cargo", "ninja", "ctest"].includes(name) && scope.cwd === undefined && args.some((a) => /^-[A-Za-z]*C/.test(a) || /^--(d|test-dir)/.test(a))) return classify(`${name} moves itself from a directory the check does not know`);
  if (["make", "gmake", "go", "cargo", "ninja", "ctest"].includes(name) && scope.cwd !== undefined) {
    let cwd = scope.cwd;
    const makeLike = name.endsWith("make");
    let moves = 0;
    // (Round 83, Sol: ctest's `--test-dir` moves it before it reads `--resource-spec-file`,
    // `--tests-from-file`; its `-C` is the build configuration, no directory. Opus: go reads
    // `--C`, `--C=..` as `-C`.)
    const cWord = name === "go" ? /^--?C$/ : name === "ctest" ? /^--test-dir$/ : /^-C$/;
    const cEq = name === "go" ? /^(--?C=?)(.+)$/ : name === "ctest" ? /^(--test-dir=)(.+)$/ : name === "cargo" ? /^(-C=?)(.+)$/ : /^(-C)(.+)$/;
    for (let k = 0; k < args.length; k++) {
      const a = args[k];
      // (Round 127, Neon: an option may take the `--` as its value, `make -o -- -C ..`, `ctest -R --
      // --test-dir ..`: a directory option after it is the decider's.)
      if (a === "--") {
        if (args.slice(k + 1).some((w) => /^(-[A-Za-z]*C|--d|--test-dir)/.test(w))) return classify(`${name} has a directory option after a \`--\` an option may take as its value`);
        break;
      }
      // (Round 82, Opus, Sol: make and ninja take `C` inside a cluster of flags, `-sC ..`, `-vC..`,
      // and make any prefix of `--directory`, `--dir=..`.)
      // (Only flags that take no value before the C: `-fCustom.mk` is -f's value.)
      // (Round 84, Opus: `-LC ..`: make's letters are read one by one; one the table does not
      // know, or whose value may be left out (`-j`, `-l`, `-O`), before a C goes to the decider.)
      if (makeLike && /^-[^-]/.test(a)) {
        for (const ch of a.slice(1)) {
          if ("bBdehikLnpqrRsStvw".includes(ch) || ch === "C") {
            if (ch === "C") break;
            continue;
          }
          if ("fIoWE".includes(ch)) break;
          if (a.slice(a.indexOf(ch) + 1).includes("C")) return classify(`make ${a}: a flag cluster the rules do not read, with a C that may move it`);
          break;
        }
      }
      const cluster = makeLike && !a.startsWith("--") ? /^-([bBdehikLnpqrRsStvw]*)C(.*)$/.exec(a) : name === "ninja" && !a.startsWith("--") ? /^-([vn]*)C(.*)$/.exec(a) : null;
      const long = makeLike && a.startsWith("--d") && "--directory".startsWith(a.split("=")[0]) && a.split("=")[0].length >= 4 ? a : undefined;
      const sep = cWord.test(a) || (cluster !== null && cluster[2] === "") || (long !== undefined && !long.includes("="));
      const eq = cEq.exec(a);
      // (Round 85, Sol: make and ninja read an attached value as it stands, `-C=sub` is `=sub`.)
      const value = sep ? args[k + 1] : cluster ? cluster[2] : long ? long.slice(long.indexOf("=") + 1) : eq?.[2];
      if (!sep && !cluster && !long && !eq) continue;
      // (Review 8, round 11, Sol: a directory option that the option before it may take as its value, `make -o
      // --directory=sub -C sub/a/b`, `make -o -C -C sub/a/b`: the decider's.)
      // (Round 12, Opus, Sol: and a long option in any other spelling, a prefix GNU make accepts, `--old`, `--what`,
      // or one that takes a value, `--jobserver-auth`: any long option word with no `=` but make's exact flags and the
      // ones whose value only comes attached.)
      const MAKE_LONG_ALONE = /^--(always-make|environment-overrides|help|ignore-errors|keep-going|check-symlink-times|just-print|dry-run|recon|print-data-base|question|no-builtin-rules|no-builtin-variables|silent|quiet|no-silent|no-keep-going|stop|touch|trace|version|print-directory|no-print-directory|warn-undefined-variables|debug|jobs|load-average|max-load|output-sync|shuffle)$/;
      // (Round 14, Opus, Sol: and for go, cargo and ctest too, attached spellings included, `ctest -E --test-dir=sub
      // --output-log ../r.log`, `go test -run -C=sub/a -overlay ../o.json .`: any option word with no `=` before it but
      // ctest's plain flags; go reads `-C` only as the first word after `go` or after its subcommand, so one anywhere
      // else is the decider's.)
      const CTEST_ALONE = /^(-V|-VV|--verbose|--extra-verbose|-N|--show-only|--output-on-failure|-Q|--quiet|--progress|--rerun-failed|--stop-on-failure|--schedule-random|--print-labels|--debug)$/;
      const takesNext = makeLike ? /^(-[A-Za-z]*[fIoWEC]|--[^=]+)$/ : name === "ninja" ? /^-[A-Za-z]*[fCjkldtw]$/ : /^-[^=]*$/;
      const before = args[k - 1] ?? "";
      if (takesNext.test(before) && !(makeLike && MAKE_LONG_ALONE.test(before)) && !(name === "ctest" && CTEST_ALONE.test(before))) return classify(`${name} ${a} may be the value of ${before}, which leaves where it moves unknown`);
      if (name === "go" && !(k === 0 || (k === 1 && !args[0].startsWith("-")))) return classify(`go reads ${a} as a directory only as its first word or its subcommand's, which leaves where it moves unknown`);
      // (Round 16, Mythos: cargo takes `-C` only before its subcommand, on nightly; after it, `cargo run x -C sub
      // ../o/cfg.toml`, the word is the program's and cargo stays (reproduced with cargo): any cargo `-C` is the decider's.
      // And ninja hands every word after `-t <tool>` to that tool, `ninja -t clean -C sub`: one after `-t` is too.)
      if (name === "cargo") return classify(`cargo reads ${a} as a directory only before its subcommand, on nightly, which leaves where it moves unknown`);
      if (name === "ninja" && args.slice(0, k).some((w) => /^-[A-Za-z]*t/.test(w))) return classify(`ninja hands ${a} to the tool \`-t\` names, which leaves where it moves unknown`);
      const at = sep ? k + 1 : k;
      if (value === undefined) break;
      // (Review 8, round 13, Opus: a separate value that is itself an option word, `ctest -E --test-dir --test-dir ../x`,
      // where `-E` takes the first `--test-dir` and the second moves: the decider's, for every tool here.)
      if (sep && value.startsWith("-")) return classify(`${name} ${a} is given ${value}, an option word, which leaves where it moves unknown`);
      // (Round 84, Sol: ctest and ninja keep the last directory, read from where the call stands;
      // only make moves once per option. A second one elsewhere is the decider's.)
      if (!makeLike && moves++ > 0) return classify(`${name} names its directory twice`);
      dirWords.add(at);
      if (sep) dirWords.add(k);
      // (Round 159, Neon: `~` is the home directory to bash and to the tools, not a directory here,
      // `make -C ~/proj/sub -f ../../out/Makefile`: a directory starting with `~` is not placed.)
      if (/[$`]/.test(value) || /^~/.test(value) || dyn(at)) return classify(`${name} moves to ${value}, a directory named at run time, before it reads its other paths`);
      // (Round 18, Mythos: a glob there is walked by the kernel as bash expands it, `make -C sub/l?nk/.. -I lnk`
      // through the link `sub/link` (reproduced with make): the decider's, quoted too.)
      if (/[*?[]/.test(value)) return classify(`${name} moves to ${value}, a directory named by a glob, before it reads its other paths`);
      // The directory itself is a path as before, read from where the call stands.
      const own = projectToolPlaces(name, [value], { ...scope, cwd }, () => false);
      if (own && own.action !== "allow") return own;
      // (Review 8, Neon's round 246: the tool goes to the directory as the kernel walks it, through a link and then
      // `..` above its target, `make -C link -C .. -f lnk/Makefile`, where the reading here went back the way it
      // came (reproduced with make): a directory option that crosses a link is the decider's.)
      // (Review 8, round 2, Opus: and one the same call makes, `mkdir -p link/x && make -C link/x -C ../..`: the part of
      // it that is there is read, reproduced with make.)
      // (Round 3, Sol: walked part by part from where the tool stands, as the kernel walks it, before a `..` can undo
      // the link, `make -Csub/link/.. -f lnk/Makefile`: any part that is a link is the decider's.)
      const next = path.resolve(cwd, value);
      const crosses = walkCrossesLink(cwd, value);
      if (crosses === undefined) return classify(`${name} moves to ${value} from a directory the check cannot place`);
      if (crosses) return classify(`${name} moves to ${value}, through a link, before it reads its other paths`);
      // (Round 18, Mythos: go reads a `.go` file operand where `-C` moves it, `go run -C sub/a/b x.go`, but the
      // change-time check reads it where the call stands: the decider's.)
      // (Round 20, Sol, Opus: and a glob or a word built at run time there, `go -C sub/a/b run x.*`, which bash expands
      // where the call stands.)
      if (name === "go" && args.some((w, j) => j > at && !w.startsWith("-") && (/\.go$/.test(w) || /[*?[{$`]/.test(w)))) return classify(`go moves to ${value} before it reads its .go files, which the change-time check reads where the call stands`);
      if (name === "go" && args.some((w, j) => j > at && w.startsWith("-") && !GO_PLAIN_FLAG.test(w))) return classify(`go moves to ${value} before it reads the files its options name, which the change-time check reads where the call stands`);
      cwd = next;
      if (sep) k++;
    }
    if (cwd !== scope.cwd) scope = { ...scope, cwd };
  }
  // (Cross-check, Opus: prettier's `--with-node-modules` or eslint's `--no-ignore` with a
  // directory, `prettier --write --with-node-modules .`, reaches what node_modules holds, which
  // the check does not walk.)
  // (Cross-check 2, Opus: and with no file named at all, `eslint --fix --no-ignore` works on the
  // directory it runs in.)
  // (Cross-check 3, Opus, Sol: an option's value is no file, `--ext .md`, `--max-warnings 0`, and
  // a negated pattern unignores, `--ignore-pattern '!node_modules/'`: every such call goes to the
  // decider, whatever else it names.)
  if (/^(prettier|eslint)$/.test(name) && args.some((w) => /^--?(with-node-modules|no-ignore|ignore-path|ignore-pattern|no-ignore-pattern)(=|$)/.test(w))) return classify(`${name} with an option that changes what it ignores: what it reaches then is not walked`);
  if (scope.cwd !== undefined && !isLocal(scope.cwd, scope)) return classify(`${name} runs in ${scope.cwd}, outside the project, where it reads that directory's code and config`);
  // (Review 8, round 49, Mythos: a tool reads its own default files by fixed name where it runs, and quotes them in an
  // error, `make -p` with `Makefile` a link to a credential printed every assignment, `cargo build` a linked
  // `Cargo.toml`'s line, `npm test` a linked `package.json` whole (reproduced with make 4.4.1, cargo 1.99.1 and npm;
  // main 9b29418 too), where naming the file asks: in the project a tool runs in, a link whose own name is no
  // credential's but which resolves to one is an ask (round 50: the whole project, `disguisedCredentialIn`).)
  // (The project walk, round 49 on, runs before these checks: `projectToolWalk`.)
  // (The maintainer's decision, after round 283: a runner pointed at a temp directory outside the project, which
  // another program may have filled, is the decider's: its working directory there, `cd /tmp/x && npm test`, `make -C
  // /tmp/x`; a directory or manifest option there, `npm test --prefix /tmp/x`, `cargo test --manifest-path
  // /tmp/x/Cargo.toml`; or an operand there, `pytest /tmp/x`. An output option's value, `go build -o /tmp/bin`, is no
  // place it reads code from.)
  const tmpOut = (p: string | undefined) => !!p && inTmp(p) && !(scope.root && within(p, scope.root)) && originOf(p, scope) === undefined;
  if (tmpOut(scope.cwd)) return classify(`${name} runs in ${scope.cwd}, a temp directory another program may have filled`);
  // (Round 303, Opus, closed bluntly as the write-target reading kept circling (rounds 297-303): clang's
  // `-Xopenmp-target=T -o /tmp/x/evil.c` takes `-o` as a value with an `=` already given, compiling the file after
  // it: a C compiler's `-o` is no write target; go build's `-o` stays, as go's flag package reads `=` as a complete
  // value (accepted over-ask: `gcc -o /tmp/a a.c`).)
  // (Round 305, Mythos: and each tool's own: one list for every tool let mocha's unknown `--outfile` exempt a path
  // its `--require file:...` loads.)
  const OUT_OPT = new RegExp(`^(${name === "go" ? "-o" : /(^|-m )pytest$/.test(name) ? "--junitxml|--junit-xml|--json-report-file|--basetemp" : /^(jest|vitest)$/.test(name) ? "--outputFile" : "(?!)"})$`);
  // (Round 297, Mythos: and every place the reader below resolves into a temp directory outside the project, through
  // a link, `..`, a file URL or an environment value, `make -flnk/Makefile`, `-f../tmp/x/Makefile`, `--import
  // file:tmp/x.mjs`, `npm test -- $MYT` (reproduced with make), but a pure write target's value.)
  // (Round 298, Sol, Opus: by position, not by text: a value is a write target's only where no other word holds it,
  // `go build -o out -ldflags=-Lout`, `gcc -o alias.h -includealias.h`.)
  // (Round 299, Opus: and only among the tool's own words: a runner hands its words to the project's program, where
  // `-o` or `--outfile` means what that program says, `go run . -o /tmp/x/cfg`, `npm run build -- --outfile /tmp/x`,
  // `cargo run -- --outfile /tmp/x`: no runner's word is exempt; go's `-o` only for build and test, before `-args`;
  // any other tool's only before `--`.)
  const goAt = name === "go" ? args.findIndex((a, k) => !a.startsWith("-") && !/^--?C$/.test(args[k - 1] ?? "")) : -1;
  const goSub = goAt < 0 ? undefined : args[goAt];
  // (Round 301, Opus: go test hands the binary words from a plain word after the package list and a flag, `go test .
  // -v extra -o /tmp/x/cfg`; round 302, Opus, closed bluntly as go test's own words kept circling, `go test . -v -run
  // -o extra -o /tmp/x/cfg`: go test's words exempt nothing, only go build's `-o` (accepted over-ask: `go test -o
  // /tmp/t.test ./...`).)
  const ownEnd = /^(npm|pnpm|yarn|bun|npx|pnpx|bunx|deno|uv|uvx|poetry|pipenv|pdm|hatch|bundle|tox|nox|just|cargo|make|gmake|ninja|meson|cmake|ctest)$/.test(name) || (name === "go" && goSub !== "build")
    ? 0
    : ((i) => (i < 0 ? args.length : i))(args.findIndex((a) => a === "--" || (name === "go" && /^--?args$/.test(a))));
  const outVals = new Set<string>();
  const outAt = new Set<number>();
  // (Round 300, Sol: and only where the output option is no other option's value, `go test -run -o /tmp/x/t_test.go`
  // compiling that file: the word before it is no option word without an `=` (accepted over-ask: `go build -v -o
  // /tmp/bin`).)
  const mayTake = (j: number) => /^-[^=]*$/.test(args[j] ?? "");
  for (const [k, a] of args.slice(0, ownEnd).entries()) {
    if (OUT_OPT.test(args[k - 1] ?? "") && !mayTake(k - 2)) (outVals.add(a), outAt.add(k));
    else if (OUT_OPT.test(a.split("=")[0]) && a.includes("=") && !mayTake(k - 1)) (outVals.add(a.slice(a.indexOf("=") + 1)), outAt.add(k));
  }
  // (Round 305, Mythos: and none where another word may reach the same path by a reading the text does not hold, a
  // file URL, `--require file:tmp/d/x.js` beside `--outputFile /tmp/d/x.js`, a variable, a %-escape.)
  const derived = args.some((a, k) => !outAt.has(k) && /file:|[$`%]/i.test(a));
  const outOnly = (value: string) => !derived && outVals.has(value) && args.every((a, k) => outAt.has(k) || OUT_OPT.test(a) || !a.includes(value));
  const tmpPlace = (value: string, ...ps: (string | undefined)[]) => !outOnly(value) && ps.some(tmpOut);
  {
    const DIR_OPT = /^(-C|--directory|--dir|--cwd|--prefix|--manifest-path|--rootdir|--root|--project|--config|-c|--confcutdir|--workspace-root)$/;
    for (const [k, a] of args.entries()) {
      const head = a.split("=")[0];
      // (Round 284, Sol, Opus: any word there but an output option's value, after a flag or `--` too, `pytest -q
      // /tmp/x`, `npm test -- /tmp/x`.)
      // (Round 285, Sol, Opus, closed bluntly: an output list read the same for every tool took cargo's
      // `--target-dir`, whose binaries cargo runs (reproduced), pytest's `-o pythonpath=`, gcc's `-O`; a temp path
      // attached, `-r/tmp/x`, or in an expansion, `"${U:-/tmp/x}"`, was not read. Any word whose text names a temp
      // place, `$TMPDIR` too, is the decider's, but a pure write target's value: go's and a C compiler's `-o`,
      // `--junitxml`, `--outputFile`, `--outfile`, `--json-report-file`, pytest's `--basetemp`.)
      if (outAt.has(k)) continue;
      // (Round 286, Sol, Opus: every temp path the word holds, not the first absolute one, `--require=./a.js,/tmp/x.js`,
      // `pythonpath=$R/src /tmp/x`: any outside the project is the decider's.)
      if (/\$\{?TMPDIR\b/.test(a)) return classify(`${name} is given ${a}, which names a temp directory another program may have filled`);
      // (Round 287, Opus: and normalized, `/../tmp/x` in a list.)
      for (const m of a.matchAll(/(?:^-[A-Za-z]*|^|[^\w.~])(\/[^\s'",;:]*)/g)) {
        const p = path.normalize(m[1]);
        if (inTmp(p) && !(scope.root && within(p, scope.root))) return classify(`${name} is given ${a}, which names a temp directory another program may have filled`);
      }
      const v = DIR_OPT.test(args[k - 1] ?? "") ? a : a.startsWith("-") ? (a.includes("=") ? a.slice(a.indexOf("=") + 1) : undefined) : a;
      if (v === undefined || /[$`]/.test(v)) continue;
      const p = resolveWord(v, scope);
      if (tmpOut(p)) return classify(`${name} is pointed at ${v}, in a temp directory another program may have filled`);
    }
  }
  // (The maintainer's decision, after round 283: JS, Go and Rust test runners collect files as Python's do, through
  // any link: in a project holding a link out of it, or too large to walk, the decider's, as round 275 has it for
  // pytest and unittest.)
  // (Round 285, Opus, closed bluntly: the script text was read from one package.json, one level deep, failing open
  // (a root script from a subdirectory, a workspace's, `npm run spec` calling another, `pre` scripts,
  // `react-scripts test`, a BOM, reproduced with npm): every npm-family script run takes the walk, but a call whose
  // first word is a known command that runs no script.)
  // (Round 286, Opus: only builtins that run no project script; `pack`, `publish` and yarn's `version` run lifecycle
  // scripts, reproduced with npm, and `docs`, `server`, `setup` are script names to yarn and bun.)
  const NO_SCRIPT = /^(install|i|ci|add|remove|rm|uninstall|un|ls|list|ll|la|view|info|show|outdated|audit|config|whoami|login|logout|link|ln|unlink|cache|help|search|doctor|ping|prune|dedupe|why|explain|owner|access|token|profile|star|unstar|deprecate|dist-tag|bin|root|prefix)$/;
  // (Round 286, Opus: and an option word right before the first plain word may take it as its value, `pnpm --filter
  // docs test`: the walk.)
  // (Round 287, Sol, Opus: yarn 2+ and bun run a script by a name another manager keeps for a builtin, `yarn ls`,
  // `yarn audit`: for them only a short core set runs no script, and only where package.json has no script by that name.)
  const YARN_BUN_NO_SCRIPT = /^(install|add|remove|info|why|config|cache|init|link|unlink)$/;
  // (Round 292, Opus: pnpm runs a script by any name it has no command for, `pnpm explain`, `pnpm cache` before
  // v10: it takes yarn's and bun's reading, with its own core set.)
  const PNPM_NO_SCRIPT = /^(install|i|add|remove|rm|uninstall|un|ls|list|outdated|audit|why|link|ln|unlink|config|bin|root|view|info|show|whoami|search|prefix)$/;
  const scriptRun = (): boolean => {
    const k = args.findIndex((a) => !a.startsWith("-"));
    if (k < 0) return false;
    if (k > 0 && /^-[^=]*$/.test(args[k - 1])) return true;
    if (/^(yarn|bun|pnpm)$/.test(name)) {
      // (Round 288, Opus: from the call's directory up to the root, as an older bun finds the root package.json.)
      let named = false;
      for (let d = scope.cwd ?? scope.root ?? ".", n = 0; n < 64; n++) {
        try {
          const scripts = JSON.parse(fs.readFileSync(path.join(d, "package.json"), "utf8").replace(/^\uFEFF/, "")).scripts ?? {};
          if (Object.hasOwn(scripts, args[k])) named = true;
        } catch {}
        if (!scope.root || d === scope.root || !within(d, scope.root) || path.dirname(d) === d) break;
        d = path.dirname(d);
      }
      return !(name === "pnpm" ? PNPM_NO_SCRIPT : YARN_BUN_NO_SCRIPT).test(args[k]) || named;
    }
    return !NO_SCRIPT.test(args[k]);
  };
  const testRunner = /^(jest|vitest|mocha|ava|tap)$/.test(name) || (/^(npm|pnpm|yarn|bun)$/.test(name) && scriptRun()) || (name === "go" && args.includes("test")) || (name === "cargo" && args.some((a) => /^(test|t|nextest|bench)$/.test(a)));
  if (testRunner && scope.root) {
    const out = projectLinkOut(scope.root, scope);
    if (out !== undefined) return classify(`${name} runs tests in a project holding ${out}, a link out of it that the runner may follow`);
  }
  const pathy = (w: string) => /^(\/|~|\.)/.test(w) || w.includes("/");
  const words = new Set<string>();
  const tails = new Set<string>();
  let verdict: Verdict | undefined;
  // (Round 5, Opus, Sol: one reading of every value, however deep: after the first `=` and after
  // the last (`--emit=llvm-ir=AGENTS.md`), each blank- or comma-separated part (`pytest -o
  // "pythonpath=src ../x"`, `mocha --require=a.js,../x.js`, `gcc -Wl,-o,.git/hooks/x`), and for
  // a part that is a short option, the rest after each of its leading letters (`-o.git/x`,
  // `-Wp,-MFAGENTS.md`, `-Dc_args=-I../inc`, `go build -ldflags=-L../lib`). The rest after the
  // first letter is held to every check; after a later one, where which letter takes the rest
  // is not known, to the protected names and links, and to the outside check where it starts
  // with `.` or `~`, or with `/` after at most two letters (`-vC/etc`; `-obuild/app` is a name).)
  // (Round 6, Opus: and with the quotes and brackets a tool parses off a structured value,
  // meson's `['-I../inc']`, jest's `{"rootDir":"/x"}`, pytest's `src '/x'`, split on `:` too.)
  const read = (v: string, depth: number, full: boolean, self: boolean): void => {
    const untrimmed = v;
    v = v.replace(/^[\[\]{}'"]+|[\[\]{}'"]+$/g, "");
    // (Round 9, Sol: a name holding the punctuation trimmed here, `gcc -include 't/sub/{id}'`, is read whole too where it
    // names something there.)
    if (untrimmed !== v && scope.cwd !== undefined && !/^-/.test(untrimmed) && (fs.existsSync(path.resolve(scope.cwd, untrimmed)) || isSymlinkAt(path.resolve(scope.cwd, untrimmed)))) words.add(untrimmed);
    // (Round 10, Opus, Sol, closed bluntly: an option word or a part of a value that loses brackets or quotes to the
    // trim may name a file whose name holds them, `make --file='{x}'`, `gcc -include'header}'`, reproduced with make
    // and gcc: the decider's.)
    if (untrimmed !== v && (depth > 0 || /^-/.test(untrimmed))) verdict ??= classify(`${name} is given ${JSON.stringify(untrimmed.slice(0, 80))}, a value whose brackets or quotes the reading trims`);
    if (!v || depth > 6) return;
    // (Round 265, Opus: node runs a `./`, `../` or `/` module specifier through the URL parser too, which decodes `%XX`,
    // `--import ./%2e%2e/evil.mjs` is `../evil.mjs`, reproduced with npm and node: a JS runner's word with an escape is
    // the decider's, bluntly.)
    if (depth === 0 && JS_RUNNERS.test(name) && /%[0-9A-Fa-f]{2}/.test(v)) verdict ??= classify(`${name} names ${JSON.stringify(v.slice(0, 80))}, a word with a %-escape a module loader decodes`);
    // (Round 266, Sol, Opus: and cuts a path at `?` or `#` and drops a tab or a newline, `--import './lnk?x'`,
    // `./lnk#x`, `'./ln<TAB>k'`, reproduced with npm and node: a JS runner's path word holding one, or another
    // control, is the decider's. Only a path-like word, so a test name `-t 'does x?'` keeps its reading.)
    if (depth === 0 && JS_RUNNERS.test(name) && /[?#\x00-\x1f]/.test(v) && (/\//.test(v) || /^(--?[\w-]+=)?[.~]/.test(v))) verdict ??= classify(`${name} names ${JSON.stringify(v.slice(0, 80))}, a path a module loader cuts at a query, a fragment or a control`);
    if (depth === 0 && fileInList(v)) verdict ??= classify(`${name} names ${JSON.stringify(v.slice(0, 80))}, a file URL inside a list or spelling the check does not place`);
    // (Project review 7, round 1 cross-checks, Sol, Opus: a compiler's `-i...` option with an
    // absolute path attached, `-isystem-after/x`, `-cxx-isystem/x`, `-ivfsoverlay/x.yaml`: the
    // path is held to every check. Not any letters, `-obuild/app` is `-o` and a relative name.)
    const attached = /^-(i[A-Za-z-]+|cxx-isystem|fmodules-cache-path)(\/.*)$/s.exec(v);
    if (attached) read(attached[2], depth + 1, full, true);
    if (self) (full ? words : tails).add(v);
    if (/[\s,:;]/.test(v)) for (const part of v.split(/[\s,:;]+/)) read(part, depth + 1, full, true);
    if (v.includes("=")) {
      read(v.slice(v.indexOf("=") + 1), depth + 1, full, true);
      read(v.slice(v.lastIndexOf("=") + 1), depth + 1, full, true);
    }
    if (/^-[^-]/.test(v) && !/[\s,=]/.test(v.slice(0, 2))) {
      // (A cluster of more letters than the reading follows is not read: it goes to the decider.)
      if (/^-[A-Za-z]{24}/.test(v)) verdict ??= classify(`${name} ${v.slice(0, 40)}...: an option cluster too long for the check to read`);
      read(v.slice(2), depth + 1, full, true);
      for (let k = 3; k < Math.min(v.length, 24) && /^[A-Za-z]+$/.test(v.slice(1, k)); k++) {
        const rest = v.slice(k);
        // (Project review 7, round 1, Opus: and after a compiler's long attached option,
        // `-isystem/x`, `-include/x.h`, `-isysroot/x`.)
        read(rest, depth + 1, full && (/^[.~]/.test(rest) || (k <= 3 && rest[0] === "/") || (rest[0] === "/" && /^-(isystem|iquote|idirafter|include|imacros|isysroot|iprefix|iwithprefix|iwithprefixbefore|imultilib|isystem-after|iframework|F)$/.test(v.slice(0, k)))), true);
      }
    }
  };
  for (let [k, a] of args.entries()) {
    if (dirWords.has(k)) continue;
    // (A process substitution, `-c <(echo ...)`, `-c<(...)`, reads as `$()` here, in a word with no
    // expansion bash computes a name from: a file made when the command runs.)
    if (a.includes("$()") && !dyn(k)) verdict ??= classify(`${name} reads a file made when the command runs (a process substitution)`);
    // (A variable the call plainly sets to a literal is read as that literal, `m=../x.js; mocha
    // --require "$m"`; any other word built at run time is judged in runtimeReads.)
    // (Round 7, Opus: only a word bash builds at run time; a `$` that is text, a regex anchor in
    // `jest --config '{"testRegex":"x$"}'`, is read as written.)
    const plain = /[$`]/.test(a) ? expandVars(a, scope) : a;
    // (Project review 7, round 72, Sol: a loop's value, which runtimeReads reads only for the file
    // readers and dev tools, `for p in .agents/a.go; do go fmt -- "$p"; done`, is the decider's
    // here, for every project tool.)
    if (/[$`]/.test(plain) && dyn(k)) {
      // (Round 73, Opus, Sol: and any operand built at run time, whatever bound it, a positional
      // parameter, `$(...)`, `printf -v`, the environment, `go fmt -- "$1"`, `go generate --
      // "$(cat a)"`: an option's value (`go test -run "$T"`, `-j$(nproc)`) and an npm-family
      // script's own arguments past `--` stay with the checks that judge them.)
      const pastDashes = args.slice(0, k).includes("--");
      // (A program's own arguments: an npm-family script's past `--` (bun's only for `bun run`; round
      // 77, Neon: `bun test` loads its operands), `cargo run`/`test`/`bench`'s past `--` (not `cargo
      // fmt`'s, rustfmt's options), and `go run`'s after a package (not after `.go` files, all of
      // which it compiles, round 77).)
      // (Round 78, Sol, Opus: only where the package is the word right after `run`; an option before
      // it may take the next word as its value, `go run -tags netgo main.go "./$1.go"`.)
      const goRunPkg = name === "go" && args[0] === "run" && args[1] !== undefined && !args[1].startsWith("-") ? 1 : -1;
      const goRunFiles = goRunPkg > 0 && /\.go$/.test(args[goRunPkg]);
      const scriptArg = (pastDashes && (["npm", "pnpm", "yarn"].includes(name) || (name === "bun" && args[0] === "run") || (name === "cargo" && ["run", "test", "bench"].includes(args[0])))) || (goRunPkg > 0 && !goRunFiles && k > goRunPkg);
      // (Round 74, Opus, Sol: an option's value only after an option of the tool's short list that
      // takes one and names no file, `go test -run "$T"`; round 75, Opus: past `--` only clippy's
      // lint levels keep a value. Round 77, Neon: the same for a value attached with `=`, `bun test
      // --preload="../$x"`, `go build --overlay="../$x"`: any other option word built at run time is
      // the decider's.)
      // (Round 79, Opus: not past `go tool`, whose tool reads its own flags.)
      const values = Object.hasOwn(PROJECT_VALUE_OPTIONS, name) && !(name === "go" && args[0] === "tool") ? PROJECT_VALUE_OPTIONS[name] : [];
      const clippyLint = name === "cargo" && args[0] === "clippy" && /^(-[WADF]|--(warn|allow|deny|forbid))$/.test(args[k - 1] ?? "");
      // (Round 127, Neon: npm's workspace selector names a place: a run-time one is exempt only under a
      // literal directory of the project, `-w "packages/$p"`, not `--workspace="$w"` or `../$p`.)
      // (Round 128, Sol: and with no `..` or `.git` part anywhere, `packages/../../$p`.)
      const npmPlace = (v: string) => {
        const t = v.replace(/["']/g, "").replace(/^--?[\w-]+=/, "");
        return name !== "npm" || (/^[A-Za-z0-9_][\w.-]*\//.test(t) && !t.includes("..") && !/(^|\/)\.git(\/|$)/.test(t));
      };
      const optionValue = k > 0 && ((values.includes(args[k - 1]) && !pastDashes && npmPlace(args[k])) || clippyLint);
      // (A dev tool's option words built at run time are judged in runtimeReads, with its own
      // exceptions, `gcc -DVERSION="$v"`, cmake's plain -D: this reading is the package managers'.)
      const attached = args[k].startsWith("-") && !pastDashes && !DEV_TOOLS.has(name);
      const attachedValue = attached && npmPlace(args[k]) && (values.includes(args[k].split("=")[0]) || /^-[^-=]/.test(args[k]) && values.includes(args[k].slice(0, 2)) && !args[k].includes("="));
      const operand = !scriptArg && !optionValue && (pastDashes || !args[k].startsWith("-") || (attached && !attachedValue));
      const loopVar = scope.binds || [...plain.matchAll(/\$\{?([A-Za-z_]\w*)/g)].some((m) => scope.loopValues?.has(m[1]) || scope.loopVars?.has(m[1]));
      if (operand || (loopVar && !scriptArg)) verdict ??= classify(`${name} is given ${args[k]}, a word built at run time that its checks here do not read`);
      // (Round 239, Opus: a script's own argument from variables the environment holds, `npm test -- $USER`, is
      // the environment's value: placed as one.)
      // (Round 240, Opus, Sol: and a name opencode or bash gives the shell, whose value this process does not hold,
      // is the decider's; a value with a glob too; and an unquoted value splits into words, each placed.)
      const SHELL_GIVEN = /^(AGENT|OPENCODE|OPENCODE_\w+|AI_AGENT|TERM|SHELL|PATH|AUTOMODE_\w+)$/;
      if ([...plain.matchAll(/\$\{?([A-Za-z_]\w*)/g)].some((m) => SHELL_GIVEN.test(m[1]) || BASH_SETS.test(m[1]))) verdict ??= classify(`${name} is given ${args[k]}, a variable the shell holds a value of that the check does not see`);
      // (Round 241, Sol, Opus: and read as bash makes it, `${f:-lnk/x}`, `"$f"lnk/x`, `${HOME:-.}`: defaults and
      // alternatives taken, the environment's values filled in, unset ones empty; a `${...}` operator the check does
      // not evaluate, a substitution beside other text, or a variable the call sets unseen is the decider's. The
      // value is then placed, each word of it.)
      const bashLike = (w: string): string | undefined => {
        if (/^\$\([^()]*\)$/.test(w)) return "";
        if (/[`]|\$\(/.test(w)) return undefined;
        let bad = false;
        const whole = /^"?\$(\{[A-Za-z_]\w*\}|[A-Za-z_]\w*)"?$/.test(w);
        const env = (n: string): string | undefined => {
          if (scope.unassigned && !scope.unassigned(n)) {
            bad = true;
            return "";
          }
          return process.env[n];
        };
        const out = w.replace(/\$\{([A-Za-z_]\w*)(?:(:?[-=+])([^}]*))?\}|\$([A-Za-z_]\w*)|\$\{[^}]*\}|\$[^A-Za-z_]/g, (m, n1, op, text, n2) => {
          const n = n1 ?? n2;
          // (Round 242, Opus, Sol: the positionals, `"$@"`, `$1`, come in by more ways than a `set` word the
          // check sees, `command set --`, `time set --`, `bash -c '...' _ lnk/x`: one in a script argument is
          // the decider's, bluntly. Accepted over-ask: `npm test -- "$@"` in a call that sets none.)
          if (/^\$(\{[@*#0-9]\}|[@*#0-9])$/.test(m)) {
            bad = true;
            return "";
          }
          if (!n) {
            bad = true;
            return "";
          }
          const v = env(n);
          // (Round 243, Opus: a default the sandbox may take where this process holds a value, `${MY_TOKEN:-lnk/x}`:
          // the sandbox drops secrets and long values from the shell's environment, so the default is what runs. A
          // `-` or `=` operator on a variable this process holds is the decider's.)
          // (Round 244, Sol, Opus: and any operator, `${MY_TOKEN:+src/}lnk/x`, or text beside the reference,
          // `${MY_TOKEN}lnk/x`: without the value the rest of the word is another path. Only a word that is the one
          // plain reference keeps its relief, a dropped value empties it.)
          // (Round 246, Mythos: and any `+` operator, whoever holds the name: the session's environment, which the
          // shell is built from, may hold one this process does not.)
          if ((v !== undefined && (op || !whole)) || op?.endsWith("+")) {
            bad = true;
            return "";
          }
          if (!op) return v ?? "";
          const set = op.startsWith(":") ? !!v : v !== undefined;
          return op.endsWith("+") ? (set ? text : "") : set ? v! : text;
        });
        return bad || /[$`]/.test(out) ? undefined : out;
      };
      const value = scriptArg ? bashLike(plain) : "";
      // (Review 8, Neon's round 246: a brace is a glob to the tools that expand one, `prettier --write
      // "{AGENTS,README}.md$U"`, and the credential check reads the value whole before a comma splits it, `"{.en,x}v$U"`.)
      // (Round 2, Opus: each alternative read as a written list is, after a short option's letters and a comma too.)
      // (Round 11, Opus: and an extglob or a `(a|b)` group, `"@(.env)$U"`, `"(.en|x)v$U"`: each alternative of the
      // innermost groups too.)
      // (Round 12, Opus: `*(...)` and `?(...)` match nothing too.)
      // (Round 13, Sol: with a budget, as the brace expansion has, `@(a|b)@(a|b)...`; past it the value is not read
      // here, and its glob sends it to the decider below.)
      const groupAlts = (v: string, budget = { n: 0 }): string[] | undefined => {
        const m = /([@+!*?]?)\(([^()]*)\)/.exec(v);
        // (Round 14, Sol: every step counts, so a long run of one-alternative groups stops too.)
        if (++budget.n > 1000) return undefined;
        if (!m) return [v];
        const out: string[] = [];
        for (const alt of [...m[2].split("|"), ...(/[*?]/.test(m[1]) ? [""] : [])]) {
          const more = groupAlts(v.slice(0, m.index) + alt + v.slice(m.index + m[0].length), budget);
          if (!more) return undefined;
          out.push(...more);
        }
        return out;
      };
      const spellingsOf = (v: string): string[] => {
        const out = new Set<string>();
        for (const g of groupAlts(v) ?? []) for (const s of /[{]/.test(g) ? toolGlobSpellings(g) ?? [] : [g]) if (out.add(s).size > 1000) return [];
        return [...out];
      };
      const spellings = value && /[{(]/.test(value) ? spellingsOf(value) : [];
      const braceSecret = spellings.flatMap((alt) => alt.split(/[\s,;]+/)).map((part) => (part ? secretIn(part, scope) ?? shortTailSecret(part, scope) ?? globSecret(part, scope) : undefined)).find(Boolean);
      if (braceSecret) return criticalAsk(`${name} reads a credential file: ${braceSecret}`);
      if (value === undefined) verdict ??= classify(`${name} is given ${args[k]}, a word built at run time whose value the check cannot read`);
      // (Round 11, Opus, closed bluntly: and an extglob, a group or an escape, as the dev tools' own globs since review 7
      // round 8.)
      else if (/[*?[{()!+@\\]/.test(value)) verdict ??= classify(`${name} is given ${args[k]}, whose value holds a glob`);
      // (Round 268, Sol, Opus: and round 267's reading of a value built at run time, `--setupFiles "${S:-lnk#x}"`.)
      else if (loaderCut(name, value, args[k - 1])) verdict ??= classify(`${name} is given ${args[k]}, whose value a module loader may cut at a query, a fragment or a control`);
      // (Round 243, Sol: and a value whose spelling a written word's gate sends to the decider, a quote, a
      // backslash, a `~user`, `--config="$CFG"` holding `{"rootDir":"\u006cnk"}`, goes there too.)
      else if (value.split(/\s+/).some((part) => !plainSpelling(part))) verdict ??= classify(`${name} is given ${args[k]}, whose value is in a spelling the check does not read in full`);
      // (Round 242, Sol: and each word of the value is read as a written one is, an option's value after `=` or
      // attached to a short option too, `--config="${R:-lnk/x}"`, `-c"${R:-lnk/x}"`.)
      else {
        // (Round 246, Mythos: and held to the credential check a written word gets, `--env-file="${E:-.env}"`,
        // `cargo run -- "${CFG:-.env}"`, after `=` and attached to a short option too.)
        // (Round 255, Sol: split as a written list is, on a comma or a semicolon too, `--file "${E:-.env,.env.local}"`.)
        for (const part of value.split(/[\s,;]+/)) {
          // (Round 249, Sol: after each leading option letter, `-ve"${E:-.env}"`, as a written word is read.)
          const secret = part ? secretIn(part, scope) ?? shortTailSecret(part, scope) ?? globSecret(part, scope) : undefined;
          if (secret) return criticalAsk(`${name} reads a credential file: ${secret}`);
        }
        for (const part of [value, ...value.split(/\s+/)]) if (part) read(part, 0, true, !part.startsWith("-"));
      }
      continue;
    }
    a = plain;
    // (After review 6, a gate in front of the reading below, meant to be temporary: a word in a
    // spelling that is not plain goes to the decider whatever the reading would make of it.
    // Not plain: a quote left inside a value, a backslash, a `~user`: the structured values and
    // escapes rounds 6 to 11 of review 6 kept finding in new forms (`-Dc_args=['-I../x']`,
    // `--config '{"rootDir":".."}'`, `\u002e`, `~agent/x`). Blanks, `|`, parentheses, brackets
    // and a `$` that is text pass (`-ldflags="-s -w"`, `-k "not slow"`, `test_x[flat]`,
    // `-rpath,'$ORIGIN'`, `-run "Test$"`). Delete this gate once the reading covers them.)
    if (!plainSpelling(a)) verdict ??= classify(`${name} ${a.slice(0, 60)}: a spelling the check does not read in full`);
    // (Before round 8: a backstop on the word's text, whatever the reading below makes of its
    // structure: a `.git`, `.claude` or `.opencode` component or a context file's name anywhere
    // asks.)
    // (Project review 7, from review 6, Opus r10: and each spelling of a glob the tool expands
    // itself, prettier's `"{AGENTS,README}.md"`, `"[A]GENTS.md"`, `".cl*/settings.json"`.)
    // (Project review 7, round 8, Sol: the glob readers kept meeting a new spelling, rounds 5 to
    // 8: `(x)`, `[]A]`, `[id]` as its own text, a bracket across `/`. For the tools that expand
    // their own globs, only `*`, `**`, `?` and braces are read; a glob word with a bracket, a
    // parenthesis, a backslash, `!`, `+` or `@` goes to the decider.)
    if (/^(prettier|eslint|biome|markdownlint|markdownlint-cli2|stylelint)$/.test(name) && /[*?[{(]/.test(a) && /[[\]()\\!+@]/.test(a.replace(/^[^=]*=/, (m) => (m.startsWith("-") ? "" : m)))) verdict ??= classify(`${name} ${a.slice(0, 60)}: a glob of a form the check does not read`);
    const spelled = toolGlobSpellings(a);
    // (Round 5, Sol: an option that changes what the tool ignores, prettier's
    // `--with-node-modules`, eslint's `--no-ignore`, an ignore file or pattern, lets the walk
    // into node_modules too.)
    // (Cross-check, Opus, Sol: only prettier and eslint skip node_modules themselves;
    // markdownlint and the rest walk into it.)
    const ignoresChanged = !/^(prettier|eslint)$/.test(name) || args.some((w) => /^--?(with-node-modules|no-ignore|ignore-path|ignore-pattern|no-ignore-pattern|unrestricted|hidden|no-gitignore)(=|$)/.test(w));
    // (prettier's and eslint 9's glob reading match dot names; markdownlint's and the rest's only with `--dot`.)
    // (Round 22, Opus: markdownlint's `-d`, alone or in a cluster, `-fd`, is `--dot` too.)
    const dotMatch = name === "prettier" || name === "eslint" || args.some((w) => /^--dot(=|$)/.test(w) || (/^-[A-Za-z]+$/.test(w) && w.includes("d")));
    const globHit = spelled?.length ? toolGlobHit(spelled, scope, ignoresChanged, dotMatch, name === "prettier") : undefined;
    if (globHit) return ask(`${name} ${a.slice(0, 60)}: a glob the tool expands to ${globHit}, a protected file or directory it may read as config or write`);
    if (spelled === undefined || globHit === null) verdict ??= classify(`${name} ${a.slice(0, 60)}: a glob the check does not read in full`);
    // (Round 8, Opus: and each brace alternative's parts are held to the protected names as a
    // plain word's are, `{package,opencode}.json`, `{.,_}husky/pre-commit`.)
    else if ([a, ...spelled].some((w) => /(^|[^\w.])\.(git|claude|opencode)([^\w.-]|$)/.test(w) || /(^|[^\w.-])(AGENTS|CLAUDE)\.(md|MD)|AGENTS\.override\.md/.test(w)) || spelled.some((w) => w.replace(/^[^=]*=/, "").split(/[\/=,:]/).some((part) => PROTECTED_BASENAMES.includes(part))) || globNamesProtected(spelled)) return ask(`${name} ${a.slice(0, 60)}: names a protected file or directory, which it may read as config or write`);
    // (Round 7, Sol: a structured value with an escape the tool decodes, `{"rootDir":"\u002e\u002e"}`,
    // is one the check does not read: it goes to the decider.)
    if (/\\/.test(a) && /[{[]/.test(a)) verdict ??= classify(`${name} ${a.slice(0, 60)}: a structured value with escapes the check does not decode`);
    // (Round 267, Opus: a bare name with `?` or `#` too, `vitest run --setupFiles 'lnk?x'`: vite cuts the id at `?`
    // or `#` and follows the link. Every JS runner word holding one, or a control, is the decider's but a test-name or
    // test-path pattern's value, `-t 'does x?'`, `--grep 'a#b'`.)
    if (loaderCut(name, a, args[k - 1])) verdict ??= classify(`${name} is given ${JSON.stringify(a.slice(0, 80))}, a word a module loader may cut at a query, a fragment or a control`);
    // (An option word itself is no place; its values are.)
    read(a, 0, true, !a.startsWith("-"));
    // (Round 8 cross-checks, Opus, Sol: and each brace alternative as a word of its own, so that
    // where it leads is read as for a plain word: through a link, `o{c,d}/x` with `oc ->
    // .opencode`, `{alias,other}.js` with `alias.js -> .husky/pre-commit`; out of the project,
    // `{.,x}./sib/a.md`.)
    if (a.includes("{") && spelled) for (const alt of spelled) if (alt !== a) read(alt, 0, true, !alt.startsWith("-"));
  }
  for (const t of tails) {
    const p = resolveWord(t, scope);
    if (!p && /^~[^/]/.test(t)) verdict ??= classify(`${name} names ${t}, a place the check cannot tell`);
    if (p && (isGuarded(p, scope) || isPiFile(p, scope) || /(^|\/)\.git(\/|$)/.test(p))) return ask(`${name} names ${t}, a protected file or directory it may read as config or write`);
    // (Cross-check, Sol: a tail that is a link out of the project, `ninja -vCext`.)
    const w = t.startsWith("/") ? undefined : walked(t, scope);
    if (w && protectedPlace(w, scope)) return ask(`${name} names ${t}, which leads to ${w}, a protected file or directory it may read as config or write`);
    if (w && !isLocal(w, scope)) verdict ??= classify(`${name} names ${t}, outside the project through a link: a place it may load code or config from, or write`);
    if (tmpPlace(t, p, w)) verdict ??= classify(`${name} names ${t}, in a temp directory another program may have filled`);
  }
  for (const word of words) {
    // (Round 239, Opus: a variable the call does not set holds the environment's value, `npm test -- $USER`: read
    // with it, as readsExpansionOf does.)
    const spelled = word.replace(/^@/, "").replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)/g, (m, a, b) => (scope.unassigned?.(a ?? b) && process.env[a ?? b] !== undefined ? process.env[a ?? b]! : m));
    // (Round 263, Opus: a URL the URL parser would find behind a blank or a control, or with a tab or a newline
    // inside, `' file:home/x/evil.mjs'`, `'fi<TAB>le:...'`, reproduced with node: the decider's.)
    if (hiddenUrl(spelled)) {
      verdict ??= classify(`${name} names ${JSON.stringify(spelled)}, a URL in a spelling the check does not read`);
      continue;
    }
    // (Round 262, Sol, Opus: a `file:` URL is placed where node's URL parser puts it, `--import file:home/x/evil.mjs`
    // is `/home/x/evil.mjs`, reproduced with npm and node; one the parser refuses is the decider's.)
    // (Round 263, Sol: and as the literal name it also is, which `pytest -c` opens: both are placed.)
    const readings = [spelled];
    if (/^file:/i.test(spelled)) {
      try {
        readings.push(fileURLToPath(new URL(spelled)));
      } catch {
        verdict ??= classify(`${name} names ${spelled}, a file URL the check cannot place`);
      }
    }
    // (Mythos round 281: a JS runner loads a module name without its extension as Node resolves it, `-r ./alias` is
    // `./alias.js`, `./dir` is `./dir/index.js`, reproduced with npm and node: each candidate that is there is placed
    // too, and held to the credential names; jest's `<rootDir>` token is the decider's for every JS runner.)
    if (JS_RUNNERS.test(name)) {
      if (/<rootDir>/.test(spelled)) verdict ??= classify(`${name} names ${spelled}, a <rootDir> path the runner fills in`);
      else if (!/^[a-z][a-z0-9+.-]*:/i.test(spelled) && scope.cwd) {
        const base = spelled.replace(/^@(?=[./])/, "");
        const exists = (p: string) => {
          try {
            fs.lstatSync(p);
            return true;
          } catch {
            return false;
          }
        };
        const isDir = (p: string) => {
          try {
            return fs.statSync(p).isDirectory();
          } catch {
            return false;
          }
        };
        // (Round 282, Opus: tsx and vite try `x.ts` for a missing `x.js`.)
        const tsTwin = /\.(c|m)?jsx?$/.test(base) ? [base.replace(/\.(c|m)?js(x?)$/, ".$1ts$2")] : [];
        // (Round 283, Opus, Sol, closed bluntly as Node's resolution kept finding one more rule: a package's `main`,
        // `exports`, `module`, a scoped name, a folder named without a slash, node_modules above the root. A word that
        // names a directory in any spelling is the decider's where it holds a package.json, and its links are
        // audited otherwise; a bare or scoped name is looked up in node_modules up to `/` and in ~/.node_modules and
        // ~/.node_libraries: a package outside the project, or that is a link, is the decider's, and a package's
        // links are audited, a link out the decider's and a link to a credential an ask.)
        const audit = (dir: string, what: string): Verdict | undefined => {
          let budget = 5000;
          const stack = [dir];
          while (stack.length) {
            const d = stack.pop()!;
            let entries: fs.Dirent[];
            try {
              entries = fs.readdirSync(d, { withFileTypes: true });
            } catch {
              continue;
            }
            for (const e of entries) {
              if (--budget < 0) return classify(`${name} loads ${what}, a package too large for the check to read`);
              const p = path.join(d, e.name);
              if (e.isSymbolicLink()) {
                let real: string | undefined;
                try {
                  real = fs.realpathSync.native(p);
                } catch {}
                if (real === undefined) return classify(`${name} loads ${what}, which holds ${p}, a link that does not resolve`);
                if (isSecretPath(real) || isGuarded(real, scope)) return criticalAsk(`${name} reads a credential file: ${p}`);
                if (!isLocal(real, scope) || (inTmp(real) && !(scope.root && within(real, scope.root)) && originOf(real, scope) === undefined)) return classify(`${name} loads ${what}, which holds ${p}, a link out of the project`);
              // (A `.bin` holds the executables' links, not modules a require loads.)
              } else if (e.isDirectory() && e.name !== ".bin") stack.push(p);
            }
          }
          return undefined;
        };
        const asDir = path.resolve(scope.cwd, base);
        if (isDir(asDir)) {
          if (exists(path.join(asDir, "package.json")) && entryLeavesPackage(path.join(asDir, "package.json"))) verdict ??= classify(`${name} names ${base}, a directory whose package.json loads a file outside it`);
          const found = audit(asDir, base);
          if (found && found.action === "ask" && (found as { critical?: boolean }).critical) return found;
          if (found) verdict ??= found;
        }
        const candidates = [...NODE_EXTENSIONS.map((e) => base + e), ...NODE_EXTENSIONS.map((e) => path.join(base, "index" + e)), ...tsTwin].map((c) => path.resolve(scope.cwd!, c));
        const bare = /^@[\w.-]+\/[\w.-]/.test(word) ? word : /^(\.{1,2}(\/|$)|\/|~|-)/.test(base) ? undefined : base;
        if (bare !== undefined) {
          const pkgName = bare.startsWith("@") ? bare.split("/").slice(0, 2).join("/") : bare.split("/")[0];
          const dirs: string[] = [];
          for (let d = scope.cwd, k = 0; d && k < 64; k++) {
            dirs.push(path.join(d, "node_modules"));
            if (path.dirname(d) === d) break;
            d = path.dirname(d);
          }
          dirs.push(path.join(HOME, ".node_modules"), path.join(HOME, ".node_libraries"));
          for (const nmDir of dirs) {
            const sub = path.join(nmDir, bare);
            candidates.push(sub, ...NODE_EXTENSIONS.map((e) => sub + e));
            const pkg = path.join(nmDir, pkgName);
            if (!exists(pkg)) continue;
            let real: string | undefined;
            try {
              real = fs.realpathSync.native(pkg);
            } catch {}
            if (real === undefined || !isLocal(real, scope) || (inTmp(real) && !(scope.root && within(real, scope.root)) && originOf(real, scope) === undefined)) {
              verdict ??= classify(`${name} loads ${bare} from ${pkg}, outside the project or a link that does not resolve`);
              break;
            }
            if (exists(path.join(pkg, "package.json")) && entryLeavesPackage(path.join(pkg, "package.json"))) {
              verdict ??= classify(`${name} loads ${bare}, whose package.json loads a file outside it`);
              break;
            }
            const found = audit(pkg, bare);
            if (found && (found as { critical?: boolean }).critical) return found;
            if (found) verdict ??= found;
            break;
          }
        }
        for (const cand of candidates) {
          if (!exists(cand)) continue;
          const secret = secretIn(cand, scope, true);
          if (secret) return criticalAsk(`${name} reads a credential file: ${secret}`);
          readings.push(cand);
        }
      }
    }
    for (const value of readings) {
    // (Round 264, Sol: only a URL of another scheme is text; the literal reading of `file:///x` is a name.)
    if (!value || (/^[a-z][a-z0-9+.-]*:\/\//i.test(value) && !/^file:/i.test(value))) continue;
    // (Round 8, Sol: a `$` or backtick that is text, `'../setup$.js'`, is part of the name;
    // one the check still cannot place goes to the decider.)
    const p = resolveWord(value, scope) ?? (scope.cwd !== undefined && /[$`]/.test(value) ? path.resolve(scope.cwd, expandHome(value)) : undefined);
    if (!p) {
      // (Round 9, Opus: or a `~user` path bash expands, `~agent/other`.)
      if (pathy(value) && /[$`]|^~/.test(value)) verdict ??= classify(`${name} names ${value}, a place the check cannot tell`);
      continue;
    }
    if (isGuarded(p, scope) || isPiFile(p, scope) || /(^|\/)\.git(\/|$)/.test(p)) return ask(`${name} names ${value}, a protected file or directory it may read as config or write`);
    // (Round 2, Opus: a plain name that is a link out of the project, `go test -C ext ./...`.)
    const w = walked(value, scope);
    if (w && protectedPlace(w, scope)) return ask(`${name} names ${value}, which leads to ${w}, a protected file or directory it may read as config or write`);
    if (((pathy(value) && !isLocal(p, scope)) || !isLocal(realish(p), scope) || (!!w && !isLocal(w, scope))) && p !== "/dev/null" && !(systemPlace(p) && !/(^|\/)\.\.(\/|$)/.test(value))) verdict ??= classify(`${name} names ${value}, outside the project: a place it may load code or config from, or write`);
    if (tmpPlace(value, p, realish(p), w)) verdict ??= classify(`${name} names ${value}, in a temp directory another program may have filled`);
    }
  }
  return verdict;
}

// The fork bomb in any spelling: a function that pipes itself into itself in the background.
const FORK_BOMB_SHAPE = /([\w:.-]+)\(\)\{\1\|\1&;?\};?\1/;

export function bashVerdict(command: string, scope: Scope): Verdict {
  if (FORK_BOMB.test(command) || FORK_BOMB_SHAPE.test(command.replace(/\s+/g, ""))) return deny("fork bomb");
  // (Round 117, Opus, Sol: ssh in a compound that feeds a pipe, `{ ssh host cat x; } | sh`: see
  // evaluateParsed, which holds the check at every level since round 118.)
  const verdict = evaluateParsed(parse(command), scope, 0);
  if (verdict.action === "deny") return verdict;
  return forDecider(PIPE_TO_SHELL.test(command) ? worst(verdict, criticalAsk("downloads code and runs it")) : verdict, scope);
}

// write and edit tools.
export function fileVerdict(tool: string, target: string, scope: Scope): Verdict {
  const p = resolveWord(target.startsWith("@") ? target.slice(1) : target, scope);
  if (isGuarded(p, scope)) return guardAsk(`${tool} changes the auto-mode guard's own files`);
  if (isPiFile(p, scope)) return piAsk(`${tool} changes Pi's own files: ${target}`);
  // The write tool replaces the whole file with the agent's text; an edit keeps the file's origin,
  // and makes a file of no known origin one the session wrote, so a project script the agent
  // changed goes to the decider when run.
  if (tool === "write" || (p && originOf(p, scope) === undefined)) note(p, "authored", scope);
  return isLocal(p, scope) ? ALLOW : forDecider(outside(`${tool} outside the working directory: ${target}`, p), scope);
}

// read and grep tools: an ask for a credential file, undefined for every other path.
// `program`: the program that reads the file, where it is one; the PEM proof counts only for
// PEM_PROOF_PROGRAMS (round 44).
export function readVerdict(tool: string, target: string, scope: Scope, program?: string): Verdict | undefined {
  const secret = withPemProof(program, () => secretIn(target.startsWith("@") ? target.slice(1) : target, scope, true));
  return secret ? criticalAsk(`${tool} of a credential file: ${target}`) : undefined;
}

// Tables looked up by a word of the command hold no inherited names (council project review 2,
// round 43, Astra: `./constructor -V` found Object's `constructor` in a table): their prototypes,
// and those of the plain objects they hold, are taken away once the module is loaded.
export function bare(...tables: object[]): void {
  const seen = new Set<object>();
  const strip = (o: unknown) => {
    if (o === null || typeof o !== "object" || seen.has(o) || Object.getPrototypeOf(o) !== Object.prototype) return;
    seen.add(o);
    Object.setPrototypeOf(o, null);
    for (const v of Object.values(o)) strip(v);
  };
  for (const t of tables) strip(t);
}
bare(SUBCOMMANDS, DOCKER_GROUPS, ASK_BY_DEFAULT, ALWAYS_ASK, WRITERS, RUNNERS, LEAD_OPTIONS, RUNNER_OPTIONS, WRAPPER_OPTIONS, COMPRESSORS, DOWNLOAD_FILES, COPY_SPEC);

// Files written by an option (round 39, Mythos), for the rules' write test and for the call's own
// record of what it writes (guard.ts writesOf; council project review 10, round 22, Sol: a build
// after `journalctl --cursor-file=x` in the same call ran as if nothing were written). Long
// options by any prefix the tool takes (round 40, Mythos: `--cursor-fil=`). Undefined for a
// program with no such option.
const OPTION_WRITES: Record<string, { short: RegExp; long: string[] }> = { journalctl: { short: /^$/, long: ["cursor-file"] }, zip: { short: /^-(O|b)$/, long: ["out", "temp-path"] }, docker: { short: /^$/, long: ["iidfile", "metadata-file"] } };
export function optionWrittenFiles(name: string, args: string[]): string[] | undefined {
  if (!Object.hasOwn(OPTION_WRITES, name)) return undefined;
  const table = OPTION_WRITES[name];
  return args.flatMap((a, k) => {
    const eq = a.indexOf("=");
    const head = eq > 0 ? a.slice(0, eq) : a;
    const isLong = head.startsWith("--") && head.length >= 4 && table.long.some((o) => longIs(head, o));
    if (eq > 0 && isLong) return [a.slice(eq + 1)];
    if (isLong || table.short.test(a)) return [args[k + 1] ?? ""];
    const attached = name === "zip" ? /^-(O|b)(.+)$/.exec(a) : null;
    return attached ? [attached[2]] : [];
  });
}

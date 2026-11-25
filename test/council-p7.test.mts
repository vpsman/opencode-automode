// Council project review 7: the items earlier reviews left open (docs/council-p5-todo.md), closed
// before the review's first round. Read-only programs with options that change the system, run a
// command or read options from a file; a build tool's `--` that is an option's value; git run
// outside the project, and git's content commands with a path named at run time or a pathspec
// glob; a dev tool's own glob spellings of a protected name; a python named in a temp directory.
// And the over-asks relieved: a `--` after a long flag that takes no value, an option letter with
// the name of a variable, pytest's expressions, cmake's build type, system directories.
// Run: node test/run.mjs test/council-p7.test.mts.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_ASK, decideShell, SessionState, takeMoment, type Guard } from "../decide.ts";
SessionState.moment = takeMoment;
import { compileRules } from "../rules.ts";
import { DEFAULT_CLASSIFIER } from "../kev.ts";

assert.ok(process.env.GIT_CONFIG_GLOBAL?.startsWith(os.homedir()), "run through test/run.mjs, which supplies a throwaway $HOME");
const base = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), "council-p7-")));
const repo = path.join(base, "repo");
const guard: Guard = {
  rules: compileRules({ ask: DEFAULT_ASK }),
  guarded: [path.resolve(import.meta.dirname, "..")],
  configDirs: [path.join(os.homedir(), ".config", "opencode")],
  allowedPaths: [],
  classifier: DEFAULT_CLASSIFIER,
  useClassifier: false,
  sshHosts: [],
  allowFeatureBranchPush: false,
};

before(() => {
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  for (const f of ["a", "b", "a.txt", "src/a.ts", "AGENTS.md", "README.md"]) fs.writeFileSync(path.join(repo, f), "x\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
});
after(() => fs.rmSync(base, { recursive: true, force: true }));

const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
const all = async (effect: string, commands: string[]) => {
  for (const command of commands) assert.equal(await decide(command), effect, command);
};

test("read-only programs: options that change the system, run a command or read more options ask", async () => {
  await all("ask", [
    "journalctl --vacuum-time=1s",
    "journalctl --vacuum-size=1K",
    "journalctl --rotate",
    "journalctl --rot",
    "journalctl --flush",
    "journalctl --setup-keys",
    "hostname foo",
    "hostname -F f",
    "hostname -b x",
    'hostname "$x"',
    "ss -K dst 1.2.3.4",
    "ss -tK",
    "ss --kill",
    'x=-K; ss "$x"',
    "date -s 2020-01-01",
    "date -us x",
    "date --set=x",
    "date --s=x",
    "date 010101012020",
    'date "$x"',
    "dmesg -C",
    "dmesg -c",
    "dmesg --clear",
    "dmesg -n1",
    "pacman -Fy",
    "pacman -Ssy foo",
    "pacman -Si foo --refresh",
    'pacman -Ss "$x"',
    "fastfetch --command-text 'rm x'",
    "fastfetch --COMMAND-TEXT x",
    "fastfetch -c x.jsonc",
    "fastfetch --config x.jsonc",
    "fastfetch --structure Command",
    "fastfetch --GEN-CONFIG",
    "nm @opts.txt a.o",
    "strings @opts a.o",
    "less '+!id' a.txt",
    "bat --pager 'sh' --paging=always a.txt",
    "ldd ./a.out",
    "ldd /usr/lib/../../tmp/x",
    'findmnt -F "$f"',
  ]);
  await all("allow", [
    "journalctl -u x --since today",
    "journalctl -n 20 --no-pager",
    "hostname",
    "hostname -I",
    "hostname --fqdn",
    "ss -tlnp",
    "ss -f inet",
    "date",
    "date +%s",
    "date -d yesterday +%F",
    "date -u -d @0",
    "date -Iseconds",
    "date -r a",
    "date -ds",
    "dmesg",
    "dmesg -T",
    "pacman -Ss foo",
    "pacman -Qu",
    "pacman -F ls",
    "fastfetch",
    "fastfetch --logo none",
    "nm -C a",
    "less +G a.txt",
    "less -N a",
    "bat -p a",
    "ldd /usr/bin/ls",
    "findmnt",
  ]);
});

test("a build tool's `--` that is an option's value ends nothing; clang's one-dash toolchain asks", async () => {
  await all("ask", ["ctest -R -- -S x.cmake", "just --dotenv-path -- --shell ./evil recipe", "clang -gcc-toolchain /tmp/x a.c", "gcc -gcc-install-dir /tmp/x a.c"]);
  await all("allow", ["ctest -R foo", "just build", "cargo test --release -- --nocapture", "cmake --build b --verbose -- -j4", "rustfmt --files-with-diff src/a.ts"]);
});

test("git run outside the project goes to the decider, as `git -C ..` does", async () => {
  await all("ask", ["cd .. && git status", "cd .. && git add -A", "cd / && git log", "(cd .. && git commit -am x)", 'cd .. && git -C "$OLDPWD" status', "cd && git push", "cd .. && git push"]);
  await all("allow", ["git status", "cd src && git status", "cd .. && git --version"]);
});

test("git's content commands: a path named at run time behind `--`, and a pathspec glob that can match a credential", async () => {
  await all("ask", [
    'git log -p -- "$f"',
    'git log -u -- "$f"',
    'git diff -- "$f"',
    'git diff --stat -p -- "$f"',
    'git blame -- "$f"',
    'git grep x -- "$p"',
    'git show -- "$f"',
    'for f in a .env; do git log -p -- "$f"; done',
    'git log -p -- ".en*"',
    'git log -p -- "src/*"',
    'git diff -- "*"',
    'git show -- ":(icase).ENV"',
  ]);
  await all("allow", [
    'git log -1 -- "$f"',
    'git log --oneline -- "$f"',
    'git diff --stat -- "$f"',
    'git diff --name-only -- "$f"',
    'git show --stat -- "$f"',
    'git add -- "$f"',
    'git status -- "$f"',
    'for f in a b; do git log -p -- "$f"; done',
    'git log -p -- "*.ts"',
    'git diff -- "*.md"',
    "git branch --list 'feat/*' 'fix/*'",
    "git diff -- src/a.ts",
    // (bash's own glob, which matches names here: those names are read as files.)
    "git grep -n x -- *",
  ]);
  assert.equal(await decide("git log -p -- *.env"), "ask", "a glob that matches nothing here reaches git as it is");
});

test("a dev tool's own glob that spells a protected name asks", async () => {
  await all("ask", ['prettier --write "{AGENTS,README}.md"', 'prettier --write "[A]GENTS.md"', 'prettier --write "AGENT?.md"', 'prettier --write ".cl*/settings.json"', 'eslint --fix "{.claude,src}/**/*.js"']);
  await all("allow", ['prettier --write "src/*.ts"', 'prettier --write "src/**/*.{ts,tsx}"', 'eslint "src/**/*.ts"', 'pytest "tests/test_x.py::test_a[flat]"', "eslint --ext .ts,.tsx src"]);
});

test("a python named by its path in a temp directory goes to the decider", async () => {
  await all("ask", ["uv run -p /tmp/x/python pytest", "uv run --python=/tmp/x/python pytest", "uv venv -p /tmp/x/python", "virtualenv -p /tmp/x/py v"]);
  await all("allow", ["uv run -p3.12 pytest", "uv run pytest"]);
});

test("over-asks relieved: long flags before `--`, option letters, pytest expressions, cmake's build type, system directories", async () => {
  await all("allow", [
    'wc --lines -- "$f"',
    'du --summarize -- "$dir"',
    'git restore --staged -- "$f"',
    'git log --follow -- "$f"',
    'git add --all -- "$f"',
    'git ls-files --others -- "$f"',
    'git status --short -- "$f"',
    'journalctl --no-pager -- "$x"',
    "n=5; head -n$n a",
    'n=5; head -n "$n" a',
    'pytest -k "$k"',
    'pytest -m "$m" src',
    'uv run pytest -k "$k"',
    'cmake -DCMAKE_BUILD_TYPE="$t" -B build',
    "gcc -I/usr/include/x a.c",
    "gcc -Wl,-rpath,/usr/lib a.c",
  ]);
  await all("ask", [
    'wc --lin -- "$f"',
    'du --exclude -- --files0-from=.env',
    'n="5 .env"; head -n$n a',
    "n=.env; head -n1 \"$n\"",
    "pytest -k $k",
    'cmake -DCMAKE_C_FLAGS="$t" -B build',
    'cmake -DCMAKE_C_COMPILER="$t" -B build',
    "gcc -I/home/x a.c",
    "gcc -I/usr/../home/x a.c",
  ]);
});

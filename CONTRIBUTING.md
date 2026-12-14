# Contributing

Contributions of any size are welcome: bug reports, rule fixes, new benchmark rows, docs,
support for other platforms. No CLA, no sign-off. By opening a pull request you agree that your
contribution is licensed under this project's MIT licence.

## Reporting a security problem

If you find a way to get a command auto-allowed that should have asked, to write outside the
sandbox, or to make the plugin fail open, please report it privately through GitHub's
**Security → Report a vulnerability** on this repository rather than in a public issue.
Include the command and, if you can, the line from `~/.local/state/opencode-automode/decisions.jsonl`.

Anything else, including false prompts ("this harmless command keeps asking"), is a normal issue.

## Making changes

Open an issue first only for large or design-level changes; otherwise just send the pull request.

```sh
npm ci --ignore-scripts
npm run typecheck
npm run build:sandbox
npm test                 # uses a throwaway $HOME; needs no model
```

`npm test` runs the test files in parallel: `AUTOMODE_TEST_JOBS` of them at a time (default
half the processors, at most 8), each in a process of its own with its own throwaway home and
temp directory. Each file's output is printed whole when it is over; the counts for the whole
suite follow `── all N files, J at a time ──`. If any file lacks a complete spec or TAP
summary because a worker crashed or the reporter omitted it, the runner prints
`Test totals unavailable` and still reports failed files.
On SIGINT or SIGTERM the runner stops scheduling tests, signals its workers and removes
their throwaway directories as they exit. `AUTOMODE_TEST_JOBS=1`
runs them one after another with the same per-file isolation. Options such as
`--test-name-pattern=...` or `--test-name-pattern ...` go to every file's run. The runner
applies `--test-shard=index/total` to the file list once, in round-robin order. For multiple
files, send reports to stdout or stderr and redirect the runner's output if needed.
Report files and `--test-rerun-failures` require a single file because each worker would
otherwise overwrite the same output.
Each worker's home and temporary directory are siblings under `~/.cache/automode-tests`
or `$AUTOMODE_TEST_BASE`. This lets Git fixtures rename and hard-link files between them
even when the caller's `TMPDIR` is on another mount. Keep the base path short enough
for the tests' Unix sockets (107 bytes for the entire socket path on Linux).

A few things keep the plugin trustworthy, so please keep them true:

- **Fail closed.** Errors, timeouts, missing files and anything unexpected must end in "ask",
  never "allow". Where code grants trust (an allow, the ssh agent, a writable `.git`, a
  read-only verdict for a remote command), it accepts the exact forms it understands and asks
  about the rest; it does not list the spellings known to be dangerous.
- **Only the plugin's own decisions are auto-allowed.** User-approved commands normally run
  as shown, outside the sandbox. A shell already sandboxed before the prompt can stay sandboxed,
  as described in the README.
- **`rules.ts` is this project's own**, derived from
  [pi-automode-classifier](https://github.com/deepu105/pi-automode-classifier) v0.4.1 (commit
  e61ea96). A bug in the shell rules is fixed in `rules.ts`, with a case in
  `test/rules.test.mts` that calls `bashVerdict()` on its own and fails without the fix. The
  checks around it (`guard.ts`, `canon.ts`, `decide.ts`) stay as a second layer: removing one
  that a fixed rule makes redundant is a change of its own, with its own evidence. Upstream
  releases are read by hand against e61ea96, not copied over the file. Rules specific to this
  plugin go in `decide.ts` (`DEFAULT_ASK`, the ssh and push matchers).
- **Changes to rules, thresholds or the model come with numbers.** Run the bench before and
  after and put both in the pull request:

  ```sh
  node bench/run.mjs --tag before --suites-dir <suites>
  node bench/score.mjs before
  ```

  Pi's labelled suites live in its repository under `bench/suites`. Don't commit command logs
  from your own sessions: they contain paths, hostnames and sometimes secrets.

## Reviewing the rules

A review of the rules, by a person or a model, works to one bar:

- **Blocking: an allow that should have asked or been denied**, shown by a command that the
  plugin allows (a decision probe or a failing test) and what it does that should not be
  auto-allowed. A fix that brings back an allow an earlier fix closed is blocking too.
- **Not blocking: an ask that could have been an allow.** Over-asking is how the plugin fails
  closed. Note it; it is fixed only when the call is common and the fix is small and tested.
- **Out of scope: a rare spelling a reader does not model.** find, tar, rsync, sort, ps, cloc,
  zip, yq and the compressors are read only in their plain spellings (`unreadSpelling` in
  `rules.ts`), and everything else asks. A finding that such a call asks is by design. A finding
  that a plain spelling is read wrongly is in scope. The list of plain spellings grows only with a
  test of what the tool does with the new spelling.
- **Declined by design** (the README says why). `touch`, `mkdir` and a compressor's copy of a
  project file are not writes of content. A git hook's own writes are absent from the session's
  record. Approved shell calls count as possible writes throughout the project.
  Other cases include opencode's `formatter` and `lsp` running
  project files, jest's regex operand, `gcc @file` and
  `clang --config` (a place not known after a write), `jq -n env` and code in a project script's
  own arguments (`npm test -- -e ...`).

The fix for a gap in a reader is to ask on what it does not read, not to read one more
spelling.

Small, focused pull requests are easiest to review. Tests and benchmark rows that show a bug
are as welcome as the fix.

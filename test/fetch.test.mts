import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

test("fetch stops on a failed or incomplete extraction and can retry", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fetch-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const stub = (name: string, script: string) => fs.writeFileSync(path.join(dir, name), "#!/bin/sh\n" + script + "\n", { mode: 0o755 });
  stub("uname", 'case "$1" in -s) echo Linux;; -m) echo x86_64;; esac');
  stub("curl", 'test "$2" = -o && touch "$3"');
  stub("sha256sum", "cat >/dev/null");
  const fetch = () => spawnSync("sh", [path.resolve(import.meta.dirname, "../scripts/fetch.sh")], {
    env: { ...process.env, PATH: dir + ":" + process.env.PATH, OPENCODE_AUTOMODE_HOME: "local install" },
    cwd: dir,
    encoding: "utf8", timeout: 10_000,
  });
  const extract = 'mkdir -p "$4/llama-$4" && touch "$4/llama-$4/llama-server" && chmod +x "$4/llama-$4/llama-server"';
  for (const script of [extract + "\nexit 2", "exit 0"]) {
    stub("tar", script);
    const failed = fetch();
    assert.ok(failed.status && failed.status > 0, failed.stdout);
    assert.doesNotMatch(failed.stdout, /fetch.sh: done/);
    assert.deepEqual(fs.readdirSync(path.join(dir, "local install", "models")), []);
  }
  stub("tar", extract);
  const retry = fetch();
  assert.equal(retry.status, 0, retry.stderr);
  assert.match(retry.stdout, /fetch.sh: done/);
});

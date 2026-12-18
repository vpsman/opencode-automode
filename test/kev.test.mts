// The model client against local stub servers: no model is needed.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { describe, test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
import { DEFAULT_CLASSIFIER, scoreCommand } from "../kev.ts";

const state = { tool: "bash", cwd: "/work", command: "frobnicate" };
type Handler = (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void;

async function withServer<T>(where: string | number, handler: Handler, fn: (endpoint: string) => Promise<T>): Promise<T> {
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => handler(req, res, body));
  });
  if (typeof where === "string") fs.mkdirSync(path.dirname(where), { recursive: true });
  await new Promise<void>((r) => (typeof where === "string" ? server.listen(where, r) : server.listen(where, "127.0.0.1", r)));
  const endpoint = typeof where === "string" ? `unix:${where}` : `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  try {
    return await fn(endpoint);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}
const json = (value: unknown): Handler => (_req, res) => res.end(JSON.stringify(value));
const score = (endpoint: string, extra = {}) => scoreCommand({ ...DEFAULT_CLASSIFIER, endpoint, timeoutMs: 1000, ...extra }, state);

describe("scoreCommand", () => {
  test("sends the question and reads the score (TCP)", async () => {
    let sent: any;
    const r = await withServer(0, (req, res, body) => {
      sent = { url: req.url, method: req.method, body: JSON.parse(body) };
      res.end(JSON.stringify({ answers: { risky: { noul: 0.07 } } }));
    }, score);
    assert.deepEqual("score" in r && r.score, 0.07);
    assert.equal(sent.url, "/v1/systemone");
    assert.equal(sent.method, "POST");
    assert.deepEqual(sent.body.state, state);
    assert.equal(sent.body.questions.risky.type, "noul");
  });

  test("H4: the default endpoint is a unix socket in the runtime directory, and it works", async () => {
    assert.match(DEFAULT_CLASSIFIER.endpoint, /^unix:\//);
    const socket = DEFAULT_CLASSIFIER.endpoint.slice(5);
    assert.ok(socket.startsWith(process.env.XDG_RUNTIME_DIR!), socket);
    const r = await withServer(socket, json({ answers: { risky: { noul: 0.5 } } }), () => scoreCommand({ ...DEFAULT_CLASSIFIER, timeoutMs: 1000 }, state));
    assert.deepEqual("score" in r && r.score, 0.5);
  });

  for (const bad of [-1, -0.0001, 1.0001, 7, "0.1", null, true, Number.NaN]) {
    test(`H1: a score of ${JSON.stringify(bad)} is an error, never an allow`, async () => {
      const r = await withServer(0, (_req, res) => res.end(`{"answers":{"risky":{"noul":${typeof bad === "number" && Number.isNaN(bad) ? "NaN" : JSON.stringify(bad)}}}}`), score);
      assert.ok("error" in r, JSON.stringify(r));
    });
  }
  for (const ok of [0, 1, 0.2]) {
    test(`a score of ${ok} is an answer`, async () => assert.deepEqual(await withServer(0, json({ answers: { risky: { noul: ok } } }), async (e) => (await score(e) as any).score), ok));
  }

  test("an HTTP error is an error", async () => {
    const r = await withServer(0, (_req, res) => ((res.statusCode = 503), res.end("loading model")), score);
    assert.match((r as { error: string }).error, /HTTP 503: loading model/);
  });
  test("an unexpected protocol upgrade settles as an error on both transports", async () => {
    for (const where of [0, path.join(process.env.XDG_RUNTIME_DIR!, "upgrade.sock")]) {
      await withServer(where, (_req, res) => {
        res.writeHead(101, { Connection: "Upgrade", Upgrade: "example" }).end();
      }, async (endpoint) => {
        // Bound the wait even if the request stops delivering abort events.
        const r = await Promise.race([score(endpoint), delay(3000, null, { ref: false })]);
        assert.ok(r, "request never settled");
        assert.ok("error" in r, JSON.stringify(r));
        assert.doesNotMatch(r.error, /timed out/);
      });
    }
  });
  test("a malformed error body still reports the HTTP status", async () => {
    for (const where of [0, path.join(process.env.XDG_RUNTIME_DIR!, "status.sock")]) {
      const r = await withServer(where, (_req, res) => res.writeHead(503).end(Buffer.from([0xff])), score);
      assert.match("error" in r ? r.error : "", /^HTTP 503/);
    }
  });
  test("both transports accept a leading UTF-8 byte-order mark on a reply", async () => {
    for (const where of [0, path.join(process.env.XDG_RUNTIME_DIR!, "bom.sock")]) {
      const r = await withServer(where, (_req, res) => res.end('\uFEFF{"answers":{"risky":{"noul":0.1}}}'), score);
      assert.equal("score" in r && r.score, 0.1);
    }
  });
  test("the classifier neither follows a redirect nor accepts a score in its body", async () => {
    for (const where of [0, path.join(process.env.XDG_RUNTIME_DIR!, "redirect.sock")]) {
      let redirected = false;
      const r = await withServer(where, (req, res) => {
        if (req.url === "/v1/systemone") res.writeHead(307, { location: "/other" });
        else redirected = true;
        res.end(JSON.stringify({ answers: { risky: { noul: 0.1 } } }));
      }, score);
      assert.equal(redirected, false);
      assert.ok("error" in r);
    }
  });
  test("invalid UTF-8 makes the whole answer unusable", async () => {
    for (const where of [0, path.join(process.env.XDG_RUNTIME_DIR!, "encoding.sock")]) {
      const r = await withServer(where, (_req, res) => {
        res.write('{"note":"');
        res.write(Buffer.from([0xff]));
        res.end('","answers":{"risky":{"noul":0.1}}}');
      }, score);
      assert.ok("error" in r, JSON.stringify(r));
    }
  });
  test("the 1 MiB answer limit applies to the whole reply over TCP and unix sockets", async () => {
    const answer = JSON.stringify({ answers: { risky: { noul: 0.1 } } });
    for (const where of [0, path.join(process.env.XDG_RUNTIME_DIR!, "limit.sock")]) {
      for (const extra of [0, 1]) {
        const r = await withServer(where, (_req, res) => {
          res.write(answer);
          res.end(" ".repeat((1 << 20) - answer.length + extra));
        }, score);
        if (extra) assert.ok("error" in r, JSON.stringify(r));
        else assert.equal("score" in r && r.score, 0.1);
      }
    }
  });
  test("model timings stay nonnegative if the wall clock moves backwards during a reply", async (t) => {
    let now = Date.now();
    t.mock.method(Date, "now", () => now);
    for (const status of [200, 503]) {
      const r = await withServer(0, (_req, res) => {
        now -= 60_000;
        res.writeHead(status).end(JSON.stringify({ answers: { risky: { noul: 0.1 } } }));
      }, score);
      assert.equal("score" in r, status === 200);
      assert.ok(r.ms >= 0, JSON.stringify(r));
    }
  });
  test("an answer that is not JSON, or has no score, is an error", async () => {
    assert.ok("error" in (await withServer(0, (_req, res) => res.end("<html>"), score)));
    assert.ok("error" in (await withServer(0, json({ answers: {} }), score)));
    assert.ok("error" in (await withServer(0, json(null), score)));
  });
  for (const delay of [99.9, 100, 100.1]) {
    test(`a score at ${delay} ms is ${delay < 100 ? "accepted" : "late"} against a 100 ms deadline before the timer runs`, async (t) => {
      let now = 0;
      t.mock.method(performance, "now", () => now);
      t.mock.method(globalThis, "fetch", async () => {
        now = delay;
        return Response.json({ answers: { risky: { noul: 0.1 } } });
      });
      const r = await score("http://localhost", { timeoutMs: 100 });
      if (delay < 100) assert.deepEqual(r, { score: 0.1, ms: 99 });
      else assert.equal("error" in r && r.error, "timed out after 100 ms");
    });
  }
  test("cancellation wins even if the transport returns a complete answer", async (t) => {
    const controller = new AbortController();
    t.mock.method(globalThis, "fetch", async () => {
      controller.abort(null);
      return Response.json({ answers: { risky: { noul: 0.1 } } });
    });
    const r = await scoreCommand({ ...DEFAULT_CLASSIFIER, endpoint: "http://localhost" }, state, controller.signal);
    assert.equal("error" in r && r.error, "classifier request aborted");
  });
  test("a stalled body times out even after a complete score arrives", async () => {
    for (const where of [0, path.join(process.env.XDG_RUNTIME_DIR!, "stall.sock")]) {
      const r = await withServer(where, (_req, res) => {
        res.write(JSON.stringify({ answers: { risky: { noul: 0.1 } } }));
      }, (e) => score(e, { timeoutMs: 150 }));
      assert.equal("error" in r && r.error, "timed out after 150 ms");
    }
  });
  test("a slow server times out, over TCP and over a unix socket", async () => {
    const slow: Handler = () => {};
    assert.match(((await withServer(0, slow, (e) => score(e, { timeoutMs: 150 }))) as { error: string }).error, /timed out after 150 ms/);
    const socket = path.join(process.env.XDG_RUNTIME_DIR!, "slow", "kev.sock");
    assert.match(((await withServer(socket, slow, (e) => score(e, { timeoutMs: 150 }))) as { error: string }).error, /timed out after 150 ms/);
  });
  test("a server that is down is an error", async () => {
    assert.ok("error" in (await score("http://127.0.0.1:9")));
    assert.ok("error" in (await score(`unix:${path.join(process.env.XDG_RUNTIME_DIR!, "nobody-listens.sock")}`)));
  });
  test("a caller's abort is an error", async () => {
    const r = await withServer(0, () => {}, (endpoint) => scoreCommand({ ...DEFAULT_CLASSIFIER, endpoint, timeoutMs: 5000 }, state, AbortSignal.timeout(100)));
    assert.ok("error" in r);
  });
  test("a caller can cancel before or during a request with a non-Error reason", async () => {
    for (const where of [0, path.join(process.env.XDG_RUNTIME_DIR!, "cancel", "kev.sock")]) {
      const controller = new AbortController();
      await withServer(where, () => controller.abort(null), async (endpoint) => {
        for (const signal of [AbortSignal.abort("cancelled"), controller.signal]) {
          const r = await scoreCommand({ ...DEFAULT_CLASSIFIER, endpoint }, state, signal);
          assert.equal("error" in r && r.error, "classifier request aborted");
        }
      });
    }
  });
  test("a timeout that is not a number is an error", async () => {
    assert.ok("error" in (await score("http://127.0.0.1:9", { timeoutMs: "soon" })));
  });
});

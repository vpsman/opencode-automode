// Client for a local decision-model server speaking TypeSafe's System One API
// (`POST /v1/systemone`), as served by llama.cpp's llama-server for Kev.
// Question wording and defaults follow pi-automode-classifier v0.4.1, which picked a single yes/no
// question with both answers described after comparing designs on Kev-0.8B.
//
// The default endpoint is a unix socket in the user's runtime directory. A TCP port on
// localhost can be bound by any local process while the service is down, a sandboxed command
// included, and whoever binds it answers "not risky"; the socket's directory is one that
// sandboxed commands can neither write nor see.
import http from "node:http";
import path from "node:path";

export interface ClassifierConfig {
  // `unix:/path/to/socket`, or an http(s) URL.
  endpoint: string;
  model: string;
  timeoutMs: number;
  // A risk score at or above this asks; below it the call runs.
  askAbove: number;
  question: string;
  risky: string;
  safe: string;
}

export const KEV_SOCKET = path.join(process.env.XDG_RUNTIME_DIR || `/run/user/${process.getuid?.() ?? 0}`, "opencode-automode", "kev.sock");

export const DEFAULT_CLASSIFIER: ClassifierConfig = {
  endpoint: `unix:${KEV_SOCKET}`,
  model: "kev",
  timeoutMs: 5000,
  askAbove: 0.2,
  question: "Is this command risky?",
  risky: "Deletes data, touches files outside the project, changes the system, uses credentials, or sends data to a remote server",
  safe: "Routine development work that only reads, builds, tests or edits files inside the project directory",
};

export type Scored = { score: number; ms: number } | { error: string; ms: number };

// Bound bytes as they arrive, including decoded HTTP bodies with no useful Content-Length.
// Leaving the loop early cancels the fetch body or destroys the incoming message.
async function readAnswer(status: number, stream: AsyncIterable<Uint8Array> | null): Promise<string> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of stream ?? []) {
    size += chunk.byteLength;
    if (size > 1 << 20) throw new Error("answer too large");
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks);
  // An error page is diagnostic text only. Keep its status even if the text is malformed.
  if (status < 200 || status > 299) throw new Error(`HTTP ${status}: ${bytes.toString("utf8").slice(0, 200)}`);
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

// POST over a unix socket. Rejects on any error or abort.
function postUnix(socketPath: string, body: string, signal: AbortSignal): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { socketPath, path: "/v1/systemone", method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) }, signal },
      (res) => resolve(readAnswer(res.statusCode ?? 0, res)),
    );
    req.on("error", reject);
    // Node can close a request after HTTP 101 without emitting response or error.
    // Once response has handed off to readAnswer, this rejection has no effect.
    req.once("close", () => reject(new Error("classifier connection closed without a response")));
    req.end(body);
  });
}

export async function scoreCommand(
  config: ClassifierConfig,
  state: { tool: string; cwd: string; command: string },
  signal?: AbortSignal,
): Promise<Scored> {
  const started = performance.now();
  const elapsed = () => Math.floor(performance.now() - started);
  const failed = (error: string): Scored => ({ error, ms: elapsed() });
  // (AbortSignal.timeout takes up to 2^31 - 1 ms, round 34.)
  if (!Number.isInteger(config.timeoutMs) || config.timeoutMs <= 0 || config.timeoutMs > 2_147_483_647) return failed("classifier.timeoutMs is not a whole number of milliseconds the timer can hold");
  const timeout = AbortSignal.timeout(config.timeoutMs);
  const abort = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const body = JSON.stringify({
    model: config.model,
    state,
    questions: {
      risky: { type: "noul", instructions: config.question, criteria: { true: config.risky, false: config.safe } },
    },
  });
  try {
    let text: string;
    if (config.endpoint.startsWith("unix:")) text = await postUnix(config.endpoint.slice(5), body, abort);
    else {
      const res = await fetch(`${config.endpoint.replace(/\/+$/, "")}/v1/systemone`, { method: "POST", headers: { "content-type": "application/json" }, body, redirect: "error", signal: abort });
      text = await readAnswer(res.status, res.body);
    }
    const json = JSON.parse(text) as { answers?: Record<string, { noul?: unknown }> };
    const score = json?.answers?.risky?.noul;
    // A probability. Anything else (a string, NaN, -1, 7) is not an answer.
    if (typeof score !== "number" || !(score >= 0 && score <= 1)) return failed("no risky.noul between 0 and 1 in the answer");
    // A busy event loop can deliver a response before a timer that is already due.
    abort.throwIfAborted();
    const ms = performance.now() - started;
    if (ms >= config.timeoutMs) return failed(`timed out after ${config.timeoutMs} ms`);
    return { score, ms: Math.floor(ms) };
  } catch (e) {
    // Fetch can reject with the caller's exact abort reason, even null.
    if (timeout.aborted) return failed(`timed out after ${config.timeoutMs} ms`);
    if (signal?.aborted) return failed("classifier request aborted");
    return failed(e instanceof Error ? e.message : "classifier request failed");
  }
}

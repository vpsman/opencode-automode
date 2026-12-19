// Settings: ~/.config/opencode/automode.json merged with the plugin's options in opencode's
// config. Everything is checked. A file that cannot be read, a wrong type or an unknown key is a
// problem, and with a problem the plugin auto-allows nothing: silently falling back to defaults
// would drop `enabled: false` and the user's own ask and deny rules.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { compilePattern, isRootLike, realish, type Action } from "./rules.ts";
import { DEFAULT_CLASSIFIER, type ClassifierConfig } from "./kev.ts";
import { DEFAULT_ASK } from "./decide.ts";
import { DEFAULT_CACHE_DIRS, DEFAULT_SCAN_LIMITS } from "./sandbox.ts";

export interface Config {
  enabled: boolean;
  useClassifier: boolean;
  classifier: ClassifierConfig;
  rules: Partial<Record<Action, string[]>>;
  allowedPaths: string[];
  sshHosts: string[];
  sshReadOnlySudo: boolean;
  allowFeatureBranchPush: boolean;
  sandbox: boolean;
  sandboxWritable: string[];
  sandboxKeepSockets: string[];
  sandboxShowPaths: string[];
  sandboxHidePaths: string[];
  sandboxKeepEnv: string[];
  log: boolean;
  // How far the sandbox's scan of each writable root may go: directory entries, and milliseconds.
  scanLimits: { entries: number; ms: number };
}

const HOME = os.homedir();
const expandHome = (p: string) => (p === "~" ? HOME : p.startsWith("~/") ? path.join(HOME, p.slice(2)) : p);

const BOOLEANS = ["enabled", "useClassifier", "sshReadOnlySudo", "allowFeatureBranchPush", "sandbox", "log"] as const;
const LISTS = ["allowedPaths", "sshHosts", "sandboxWritable", "sandboxKeepSockets", "sandboxShowPaths", "sandboxHidePaths", "sandboxKeepEnv"] as const;
// Directories these open for writing: never /, a top-level directory, $HOME or one above it.
const WRITABLE_LISTS = ["allowedPaths", "sandboxWritable"];
const ACTIONS: Action[] = ["allow", "ask", "deny", "classify"];
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStrings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string" && x.length > 0);

export const defaults = (): Config => ({
  enabled: true,
  useClassifier: true,
  classifier: { ...DEFAULT_CLASSIFIER },
  rules: { ask: [...DEFAULT_ASK] },
  allowedPaths: [],
  sshHosts: [],
  sshReadOnlySudo: false,
  allowFeatureBranchPush: false,
  sandbox: true,
  sandboxWritable: [...DEFAULT_CACHE_DIRS],
  sandboxKeepSockets: [],
  sandboxShowPaths: [],
  sandboxHidePaths: [],
  sandboxKeepEnv: [],
  log: true,
  scanLimits: { ...DEFAULT_SCAN_LIMITS },
});

// The settings in `raw` applied over `config`; every problem found is added to `problems`.
// `optional`: no value at all is fine (opencode passes null when the plugin has no options). A
// settings file that holds `null` is not a settings file.
function apply(config: Config, raw: unknown, where: string, problems: string[], optional = false) {
  if (optional && (raw === undefined || raw === null)) return;
  if (!isObject(raw)) return void problems.push(`${where} must be an object`);
  const bad = (key: string, want: string) => void problems.push(`${where}: "${key}" must be ${want}`);
  for (const [key, value] of Object.entries(raw)) {
    if ((BOOLEANS as readonly string[]).includes(key)) {
      if (typeof value === "boolean") config[key as (typeof BOOLEANS)[number]] = value;
      else bad(key, "true or false");
    } else if ((LISTS as readonly string[]).includes(key)) {
      if (!isStrings(value)) bad(key, "a list of strings");
      else if (key === "sshHosts" && !value.every((h) => /^[\w.-]+(@[\w.-]+)?$/.test(h))) bad(key, "a list of host names, each optionally with a user (user@host)");
      else if (key === "sandboxKeepEnv" && !value.every((n) => /^[A-Za-z_]\w*$/.test(n))) bad(key, "a list of variable names");
      else if (key === "sshHosts" || key === "sandboxKeepEnv") config[key] = value;
      else {
        // A relative path would mean something else in every project and every working directory.
        const paths = value.map(expandHome);
        const relative = paths.find((p) => !path.isAbsolute(p));
        // (Council project review 10, round 26, Sol: and where it leads, a link to the home
        // directory, as the rules and the plan take it.)
        const wide = WRITABLE_LISTS.includes(key) ? paths.find((p) => isRootLike(path.resolve(p)) || isRootLike(realish(path.resolve(p)))) : undefined;
        if (relative !== undefined) bad(key, `a list of absolute paths (or ~/...); ${JSON.stringify(relative)} is relative`);
        else if (wide !== undefined) bad(key, `a list of directories below your home or elsewhere; ${JSON.stringify(wide)} is, or leads to, /, a top-level directory, or your home or above`);
        else config[key as Exclude<(typeof LISTS)[number], "sshHosts" | "sandboxKeepEnv">] = paths;
      }
    } else if (key === "rules") {
      if (!isObject(value) || !Object.entries(value).every(([action, list]) => ACTIONS.includes(action as Action) && isStrings(list))) {
        bad(key, "an object with allow, ask, deny and classify lists of patterns");
        continue;
      }
      for (const [action, list] of Object.entries(value) as [Action, string[]][]) {
        for (const pattern of list) {
          try {
            compilePattern(pattern);
          } catch (e) {
            problems.push(`${where}: rules.${action} pattern ${JSON.stringify(pattern)} is not valid: ${(e as Error).message}`);
          }
        }
        // Added to what is there already: the plugin options do not replace the file's rules.
        config.rules[action] = [...new Set([...(config.rules[action] ?? (action === "ask" ? DEFAULT_ASK : [])), ...list])];
      }
    } else if (key === "scanLimits") {
      if (!isObject(value)) {
        bad(key, "an object");
        continue;
      }
      for (const [name, v] of Object.entries(value)) {
        if (name === "entries") {
          if (Number.isInteger(v) && (v as number) >= 10_000 && (v as number) <= 100_000_000) config.scanLimits.entries = v as number;
          else bad("scanLimits.entries", "a whole number between 10000 and 100000000");
        } else if (name === "ms") {
          if (Number.isInteger(v) && (v as number) >= 100 && (v as number) <= 120_000) config.scanLimits.ms = v as number;
          else bad("scanLimits.ms", "a whole number of milliseconds between 100 and 120000");
        } else problems.push(`${where}: unknown setting "scanLimits.${name}"`);
      }
    } else if (key === "classifier") {
      if (!isObject(value)) {
        bad(key, "an object");
        continue;
      }
      for (const [name, v] of Object.entries(value)) {
        if (name === "askAbove") {
          if (typeof v === "number" && v > 0 && v <= 1) config.classifier.askAbove = v;
          else bad("classifier.askAbove", "a number above 0 and at most 1");
        } else if (name === "timeoutMs") {
          // (Council project review 2, round 33: a whole number, as AbortSignal.timeout takes.)
          if (Number.isInteger(v) && (v as number) >= 100 && (v as number) <= 120_000) config.classifier.timeoutMs = v as number;
          else bad("classifier.timeoutMs", "a whole number of milliseconds between 100 and 120000");
        } else if (name === "endpoint") {
          if (typeof v === "string" && /^(unix:\/|https?:\/\/)\S+$/.test(v)) config.classifier.endpoint = v;
          else bad("classifier.endpoint", "unix:/path/to/socket or an http(s) URL");
        } else if (name === "model" || name === "question" || name === "risky" || name === "safe") {
          if (typeof v === "string" && v) config.classifier[name] = v;
          else bad(`classifier.${name}`, "a string");
        } else problems.push(`${where}: unknown setting "classifier.${name}"`);
      }
    } else problems.push(`${where}: unknown setting "${key}"`);
  }
}

export interface Loaded {
  config: Config;
  // Set when the settings could not be used as written. Nothing is auto-allowed then.
  problem?: string;
}

// Replacement characters could change a rule or the project a saved choice belongs to.
export function readSettingsText(file: string, forUpdate = false): string | undefined {
  const entry = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!entry) {
    // ENOENT also covers a broken link in a parent directory. Check that the
    // nearest existing entry actually resolves before treating settings as absent.
    let dir = path.dirname(file);
    while (!fs.lstatSync(dir, { throwIfNoEntry: false }) && dir !== path.dirname(dir)) dir = path.dirname(dir);
    if (!fs.statSync(dir).isDirectory()) throw new Error(`${dir} is not a directory`);
    return undefined;
  }
  // An atomic rename would replace a link instead of updating its target.
  if (forUpdate && entry.isSymbolicLink()) throw new Error("cannot replace a symbolic link");
  const target = entry.isSymbolicLink() ? fs.statSync(file) : entry;
  if (!target.isFile()) throw new Error("expected a regular file");
  // Preserve a leading BOM for JSON.parse as readFileSync did. Classifier replies strip it like fetch.
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(fs.readFileSync(file));
}

export function loadConfig(configFile: string, options: unknown): Loaded {
  const config = defaults();
  const problems: string[] = [];
  let text: string | undefined;
  try {
    text = readSettingsText(configFile);
  } catch (e) {
    problems.push(`${configFile} cannot be read: ${(e as Error).message}`);
  }
  if (text !== undefined) {
    try {
      apply(config, JSON.parse(text), configFile, problems);
    } catch (e) {
      problems.push(`${configFile} is not valid JSON: ${(e as Error).message}`);
    }
  }
  apply(config, options, "plugin options", problems, true);
  return problems.length ? { config: defaults(), problem: problems.join("; ") } : { config };
}

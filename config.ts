/**
 * Resolved configuration for the decision-model plugin.
 *
 * Every field has a default; users override via the plugin `options` object in
 * opencode.jsonc. See DESIGN.md §4 for the full table.
 */

export type Mode = "enforce" | "shadow";

export interface CacheOptions {
  enabled: boolean;
  ttlHours: number;
  maxEntries: number;
}

export interface AuditOptions {
  enabled: boolean;
  /** Overrides the default ~/.local/share/opencode/decision-model/audit.jsonl */
  path?: string;
}

export interface DecisionModelOptions {
  /** "shadow" logs verdicts without changing effect; "enforce" rewrites ask → allow. */
  mode: Mode;
  ollayaUrl: string;
  apiKey?: string;
  model: string;
  /** Expected immutable Ollaya model digest; missing or changed means ask. */
  modelDigest?: string;
  /** Passed to Ollaya keep_alive: -1 keeps weights resident until the server stops. */
  keepAlive: number | string;
  timeoutMs: number;
  /** Composite safety bar; a request auto-approves only if min(dimensions) ≥ threshold. */
  threshold: number;
  /** Stricter bar for MCP tool calls. */
  mcpThreshold: number;
  /** Actions the judge may auto-approve. "mcp" covers any `<server>_<tool>` action. */
  actions: string[];
  /** Extra regex strings added to the static hard-ask floor (case-insensitive). */
  hardAsk: string[];
  cache: CacheOptions;
  audit: AuditOptions;
  maxStateChars: number;
}

/** Actions built into OpenCode; anything else is treated as an MCP tool. */
const BUILTIN_ACTIONS = new Set([
  "read",
  "edit",
  "glob",
  "grep",
  "shell",
  "subagent",
  "skill",
  "question",
  "webfetch",
  "websearch",
  "external_directory",
  "execute",
]);

export const DEFAULTS: DecisionModelOptions = {
  mode: "shadow",
  ollayaUrl: "http://localhost:11435",
  model: "winnow:e4b",
  keepAlive: -1,
  timeoutMs: 45_000,
  threshold: 0.85,
  mcpThreshold: 0.9,
  actions: ["shell", "edit", "webfetch", "external_directory", "mcp"],
  hardAsk: [],
  cache: { enabled: true, ttlHours: 24 * 7, maxEntries: 2000 },
  audit: { enabled: true },
  maxStateChars: 6000,
};

export function resolveOptions(raw: unknown): DecisionModelOptions {
  const o = (raw ?? {}) as Record<string, unknown>;
  const num = (v: unknown, fallback: number) =>
    typeof v === "number" && Number.isFinite(v) && v > 0 ? v : fallback;

  const options: DecisionModelOptions = {
    mode: o.mode === "enforce" ? "enforce" : "shadow",
    ollayaUrl:
      typeof o.ollayaUrl === "string" ? o.ollayaUrl.replace(/\/$/, "")
      : typeof process.env.OLLAYA_URL === "string" && process.env.OLLAYA_URL ? process.env.OLLAYA_URL.replace(/\/$/, "")
      : DEFAULTS.ollayaUrl,
    apiKey: typeof o.apiKey === "string" ? o.apiKey : process.env.OLLAYA_API_KEY,
    model:
      typeof o.model === "string" ? o.model
      : typeof process.env.DECIDER_MODEL === "string" && process.env.DECIDER_MODEL ? process.env.DECIDER_MODEL
      : DEFAULTS.model,
    modelDigest:
      typeof o.modelDigest === "string" ? o.modelDigest.toLowerCase()
      : typeof process.env.DECIDER_DIGEST === "string" && process.env.DECIDER_DIGEST ? process.env.DECIDER_DIGEST.toLowerCase()
      : undefined,
    keepAlive: (typeof o.keepAlive === "number" || typeof o.keepAlive === "string" ? o.keepAlive : DEFAULTS.keepAlive) as number | string,
    timeoutMs: num(o.timeoutMs, DEFAULTS.timeoutMs),
    threshold: clamp01(o.threshold, DEFAULTS.threshold),
    mcpThreshold: clamp01(o.mcpThreshold, DEFAULTS.mcpThreshold),
    actions: Array.isArray(o.actions)
      ? o.actions.filter((a): a is string => typeof a === "string")
      : DEFAULTS.actions,
    hardAsk: Array.isArray(o.hardAsk)
      ? o.hardAsk.filter((a): a is string => typeof a === "string")
      : DEFAULTS.hardAsk,
    cache: {
      enabled: o.cache === undefined ? DEFAULTS.cache.enabled : !((o.cache as CacheOptions)?.enabled === false),
      ttlHours: num((o.cache as CacheOptions)?.ttlHours, DEFAULTS.cache.ttlHours),
      maxEntries: num((o.cache as CacheOptions)?.maxEntries, DEFAULTS.cache.maxEntries),
    },
    audit: {
      enabled: o.audit === undefined ? DEFAULTS.audit.enabled : !((o.audit as AuditOptions)?.enabled === false),
      path: typeof (o.audit as AuditOptions)?.path === "string" ? (o.audit as AuditOptions).path : undefined,
    },
    maxStateChars: num(o.maxStateChars, DEFAULTS.maxStateChars),
  };
  return options;
}

/** An action is MCP-shaped when it is not one of OpenCode's built-in actions. */
export function isMcpAction(action: string): boolean {
  return !BUILTIN_ACTIONS.has(action);
}

/** Does `options.actions` cover this event action? */
export function actionEnabled(options: DecisionModelOptions, action: string): boolean {
  const mcp = isMcpAction(action);
  if (mcp) return options.actions.includes("mcp");
  return options.actions.includes(action);
}

function clamp01(v: unknown, fallback: number): number {
  const n = typeof v === "number" ? v : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.min(1, Math.max(0, n));
}

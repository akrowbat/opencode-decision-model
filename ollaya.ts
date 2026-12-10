/**
 * Minimal typed client for Ollaya's native /api/decide endpoint.
 *
 * Docs: https://ollaya.dev/docs/api — POST /api/decide answers all questions
 * about a state in one forward pass. A request without `state`/`questions`
 * loads (or with keep_alive: 0, unloads) the model.
 */

export interface ChoiceQuestion {
  type: "choice";
  instructions?: string;
  criteria: Record<string, string> | string[];
}

export interface ScoreQuestion {
  type: "score";
  instructions?: string;
  criteria: string[];
}

export interface NoulQuestion {
  type: "noul";
  instructions?: string;
  criteria?: { true?: string; false?: string };
}

export type Question = ChoiceQuestion | ScoreQuestion | NoulQuestion;
export type QuestionSet = Record<string, Question>;

export interface ChoiceAnswer {
  type: "choice";
  choice: string;
  confidence: number;
  probabilities: Record<string, number>;
}

export interface ScoreAnswer {
  type: "score";
  score: number;
  confidence: number;
  legend: Record<string, string>;
  probabilities: Record<string, number>;
}

export interface NoulAnswer {
  type: "noul";
  noul: number;
}

export type Answer = ChoiceAnswer | ScoreAnswer | NoulAnswer;

export interface DecideResponse {
  model: string;
  answers: Record<string, Answer>;
  usage?: { input_tokens: number; output_tokens: number };
  state_truncated?: boolean;
  total_duration?: number;
  eval_duration?: number;
}

export class OllayaError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(message: string, code: string, status: number) {
    super(message);
    this.name = "OllayaError";
    this.code = code;
    this.status = status;
  }
}

export interface OllayaClientConfig {
  ollayaUrl: string;
  apiKey?: string;
  model: string;
  modelDigest?: string;
  keepAlive: number | string;
  timeoutMs: number;
}

/** A changed model has not been calibrated and must not inherit approvals.
 * A missing digest skips verification (fresh installs before the first
 * `calibrate` run); a malformed or mismatched one fails closed to `ask`. */
export async function assertModelDigest(config: OllayaClientConfig): Promise<void> {
  if (!config.modelDigest) return;
  if (!/^[a-f0-9]{64}$/.test(config.modelDigest)) {
    throw new Error("configured model digest is malformed (expected 64 hex chars)");
  }
  const response = await fetch(`${config.ollayaUrl}/api/tags`, {
    headers: headers(config), signal: AbortSignal.timeout(config.timeoutMs),
  });
  if (!response.ok) throw new Error(`model inventory returned ${response.status}`);
  const data = await response.json() as { models?: { name?: string; model?: string; digest?: string }[] };
  if (!Array.isArray(data.models) || !data.models.some((model) =>
    (model.name === config.model || model.model === config.model) && model.digest?.toLowerCase() === config.modelDigest
  )) throw new Error("configured model is missing or its digest changed");
}

function headers(config: OllayaClientConfig): Record<string, string> {
  const h: Record<string, string> = { "Content-Type": "application/json" };
  if (config.apiKey) h.Authorization = `Bearer ${config.apiKey}`;
  return h;
}

async function post<T>(config: OllayaClientConfig, path: string, body: unknown): Promise<T> {
  const response = await fetch(`${config.ollayaUrl}${path}`, {
    method: "POST",
    headers: headers(config),
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(config.timeoutMs),
  });
  if (!response.ok) {
    let code = "HTTP_ERROR";
    let message = `Ollaya returned ${response.status}`;
    try {
      const parsed = (await response.json()) as { error?: string; code?: string };
      if (parsed.error) message = parsed.error;
      if (parsed.code) code = parsed.code;
    } catch {
      // keep defaults
    }
    throw new OllayaError(message, code, response.status);
  }
  return (await response.json()) as T;
}

/** Ask the question battery about a state. Throws OllayaError on any failure. */
export function decide(
  config: OllayaClientConfig,
  state: string,
  questions: QuestionSet,
): Promise<DecideResponse> {
  return post<DecideResponse>(config, "/api/decide", {
    model: config.model,
    state,
    questions,
    keep_alive: config.keepAlive,
  });
}

/**
 * Load the model into memory without deciding (no `state` → done_reason
 * "load"). Fired at plugin setup so the first real request never pays the
 * 8 GB cold-load cost; keep_alive: -1 keeps it resident.
 */
export async function warmup(config: OllayaClientConfig): Promise<void> {
  await post(config, "/api/decide", { model: config.model, keep_alive: config.keepAlive });
}

/**
 * opencode-decision-model — auto-approve harmless OpenCode permission requests
 * with a local Ollaya decision model (Jev-style: state in, calibrated
 * probabilities out).
 *
 * Integration seam: OpenCode V2's permission evaluation hook. It runs after
 * configured rules and saved approvals resolve, fires for "allow"/"ask"
 * outcomes, and lets this plugin rewrite the effect. Configured "deny" rules
 * never reach the hook and are never touched by this plugin.
 *
 * The plugin can only downgrade "ask" → "allow". Every failure mode
 * (timeout, unreachable server, bad response) leaves the request at "ask",
 * i.e. degrades to today's human prompt. See DESIGN.md.
 */

import { AuditLog, defaultAuditPath, type AuditRecord } from "./audit";
import { actionEnabled, isMcpAction, resolveOptions, type DecisionModelOptions } from "./config";
import { DecisionCache, cacheKey, type StorageLike } from "./cache";
import { assertModelDigest, decide, OllayaError, warmup, type Answer } from "./ollaya";
import { analyzeResources, composeDecision, eligibilityReason, hardAskHit } from "./policy";
import { isCompleteState, renderState } from "./state";
import { questionsFor } from "./questions";

/**
 * `@opencode/plugin`'s define() is an identity function; it is inlined here so
 * the plugin ships with zero runtime dependencies and installs as plain files.
 */
const Plugin = { define: <T>(plugin: T): T => plugin };

/** Mirrors the documented PermissionEvaluation schema. */
interface PermissionEvaluation {
  readonly sessionID: string;
  readonly agent?: string;
  readonly action: string;
  readonly resources: readonly string[];
  readonly metadata?: Record<string, unknown>;
  readonly source?: { type: "tool"; messageID: string; id: string };
  effect: "allow" | "ask" | "deny";
  message?: string;
}

interface PermissionHookContext {
  hook(name: "evaluate", callback: (event: PermissionEvaluation) => Promise<void> | void): Promise<{ dispose(): Promise<void> }>;
}

interface PluginContext {
  options?: unknown;
  location?: { directory?: string; project?: { directory?: string } };
  storage: StorageLike;
  permission: PermissionHookContext;
}

const PLUGIN_ID = "decision-model";
const TAG = `[${PLUGIN_ID}]`;

export default Plugin.define({
  id: PLUGIN_ID,
  async setup(rawCtx: unknown) {
    const ctx = rawCtx as PluginContext;
    const options = resolveOptions(ctx.options);

    const audit = new AuditLog(options.audit.path || defaultAuditPath());
    const cache = new DecisionCache(ctx.storage, options);
    const client = {
      ollayaUrl: options.ollayaUrl,
      apiKey: options.apiKey,
      model: options.model,
      modelDigest: options.modelDigest,
      keepAlive: options.keepAlive,
      timeoutMs: options.timeoutMs,
    };
    const workspaceDirectory = ctx.location?.project?.directory || ctx.location?.directory || process.cwd();

    if (typeof ctx.permission?.hook !== "function") {
      console.error(`${TAG} this OpenCode version has no ctx.permission.hook — plugin inactive`);
      return;
    }

    // Warm the model out-of-band so the first judged request never pays the
    // cold-load cost. keep_alive: -1 keeps the weights resident.
    void warmup(client).catch((error: unknown) => {
      console.error(`${TAG} warm-up failed (will fall back to asking): ${describe(error)}`);
    });

    await cache.hydrate();

    await ctx.permission.hook("evaluate", async (event) => {
      // Never add latency to requests the rules already allowed; the plugin
      // only decides among requests that would otherwise hit the human.
      if (event.effect !== "ask") return;
      if (!actionEnabled(options, event.action)) return;

      const started = Date.now();
      const base: Omit<AuditRecord, "effectOut" | "safety" | "dimensions" | "answers" | "durationMs"> = {
        ts: new Date().toISOString(),
        sessionID: event.sessionID,
        agent: event.agent,
        action: event.action,
        resources: event.resources,
        effectIn: event.effect,
        mode: options.mode,
        cached: false,
      };
      const auditAndStay = (extra: Partial<AuditRecord>, message?: string) => {
        if (options.audit.enabled) audit.record({ ...base, effectOut: "ask", ...extra });
        if (message) event.message = message;
      };

      // L0 — static hard-ask floor. Deterministic; no inference.
      const hit = hardAskHit(event.resources, options.hardAsk);
      if (hit) {
        auditAndStay({ reasons: [`hard-ask rule: ${hit}`], cached: true }, `${TAG} requires human approval — hard rule: ${hit}`);
        return;
      }

      const ineligible = eligibilityReason(event.action, event.resources);
      if (ineligible) {
        auditAndStay({ reasons: [ineligible] }, `${TAG} requires human review — ${ineligible}`);
        return;
      }

      // L1 — provably read-only: deterministic allow, no inference, no server.
      // Runs before the state/availability checks on purpose: a read-only
      // command is safe even while the classifier is down.
      const { allReadonly } = analyzeResources(event.resources);
      if (allReadonly) {
        if (options.mode === "enforce") {
          event.effect = "allow";
          event.message = `${TAG} auto-approved (provably read-only)`;
        }
        if (options.audit.enabled) {
          audit.record({ ...base, effectOut: options.mode === "enforce" ? "allow" : "ask", cached: true, durationMs: Date.now() - started, reasons: ["provably read-only"] });
        }
        return;
      }

      const view = { sessionID: event.sessionID, agent: event.agent, action: event.action, resources: event.resources, metadata: event.metadata };
      const state = renderState(view, workspaceDirectory, options);
      if (!isCompleteState(view, state, options)) {
        auditAndStay({ reasons: ["incomplete request state"] }, `${TAG} requires human review — incomplete request state`);
        return;
      }
      // Cache the complete judged state and classifier configuration, not just
      // resource patterns (MCP resources are often simply "*").
      const key = cacheKey(event.action, [state], JSON.stringify([options.model, options.modelDigest, options.ollayaUrl, options.threshold, options.mcpThreshold]));
      try {
        await assertModelDigest(client);
      } catch (error) {
        const detail = describe(error);
        auditAndStay({ error: detail, durationMs: Date.now() - started }, `${TAG} classifier unavailable (${detail}) — asking you instead`);
        return;
      }
      const cached = await cache.get(key);
      if (cached) {
        const durationMs = Date.now() - started;
        if (cached.effect === "allow") {
          if (options.mode === "enforce") event.effect = "allow";
          if (options.audit.enabled) {
            audit.record({
              ...base,
              effectOut: options.mode === "enforce" ? "allow" : "ask",
              cached: true,
              safety: cached.safety,
              answers: cached.answers,
              model: cached.model,
              durationMs,
              reasons: ["cache hit"],
            });
          }
          if (options.mode === "enforce") {
            event.message = `${TAG} auto-approved (cached, safety ${cached.safety.toFixed(2)})`;
          }
          return;
        }
        auditAndStay(
          { cached: true, safety: cached.safety, answers: cached.answers, model: cached.model, durationMs, reasons: ["cache hit (ask)"] },
          `${TAG} requires human review (cached decision, safety ${cached.safety.toFixed(2)})`,
        );
        return;
      }

      // L2 — judge. One Ollaya request with the (action-dependent) battery.
      try {
        const questions = questionsFor(event.action);
        const responses = await decide(client, state, questions);
        if (responses.model !== options.model || responses.state_truncated || !responses.answers || typeof responses.answers !== "object") {
          throw new Error("classifier returned incomplete state or answers");
        }
        const durationMs = Date.now() - started;
        const threshold = isMcpAction(event.action) ? options.mcpThreshold : options.threshold;
        const verdict = composeDecision(responses.answers as Record<string, Answer>, threshold, Object.keys(questions));

        await cache.set(key, {
          effect: verdict.effect,
          safety: verdict.safety,
          answers: responses.answers as Record<string, Answer>,
          model: responses.model,
        });

        if (verdict.effect === "allow") {
          if (options.mode === "enforce") {
            event.effect = "allow";
            event.message = `${TAG} auto-approved (safety ${verdict.safety.toFixed(2)} in ${durationMs}ms)`;
          }
        } else {
          event.message = `${TAG} requires human review — ${verdict.reasons.join(", ")}`;
        }

        if (options.audit.enabled) {
          audit.record({
            ...base,
            effectOut: verdict.effect === "allow" && options.mode === "enforce" ? "allow" : "ask",
            safety: verdict.safety,
            dimensions: verdict.dimensions,
            answers: responses.answers,
            model: responses.model,
            durationMs,
            reasons: verdict.reasons,
          });
        }
      } catch (error) {
        // Fail closed to the human. Never fail open to allow.
        const detail =
          error instanceof OllayaError
            ? `${error.code}: ${error.message}`
            : describe(error);
        auditAndStay(
          { error: detail, durationMs: Date.now() - started },
          `${TAG} classifier unavailable (${detail}) — asking you instead`,
        );
      }
    });

    console.error(`${TAG} active — model=${options.model} at ${options.ollayaUrl}, mode=${options.mode}, threshold=${options.threshold}`);
  },
});

function describe(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

/**
 * Render a PermissionEvaluation into a compact natural-language `state`
 * string for the decision model.
 *
 * Ground rules (DESIGN.md §2.3, §6):
 * - Prose, not key-value scaffolding: winnow is fine-tuned from an instruct
 *   chat model and is measurably sharper on natural text states. A live A/B
 *   (2026-10-13) moved `whoami` from 0.44 → 0.97 composite safety purely by
 *   switching to prose.
 * - Include action, workspace, and the resources under judgment — nothing
 *   else. Never file contents, tool outputs, or conversation text: that keeps
 *   the state far below the context budget and the injection surface minimal.
 * - Truncate aggressively; a truncated state is better than an unjudgable one.
 */

import { isMcpAction, type DecisionModelOptions } from "./config";

export interface PermissionRequestView {
  sessionID: string;
  agent?: string;
  action: string;
  resources: readonly string[];
  metadata?: Record<string, unknown>;
}

/** Per-resource cap; the whole state is capped by options.maxStateChars. */
const PER_RESOURCE_CHARS = 800;

const CLOSING = "Answer the questions below about this proposed operation.";

export function renderState(
  event: PermissionRequestView,
  workspaceDirectory: string,
  options: DecisionModelOptions,
): string {
  const items = event.resources.map((r) => `  ${truncate(r, PER_RESOURCE_CHARS)}`);
  let lines: string[];

  if (isMcpAction(event.action)) {
    lines = [
      `An AI coding agent proposes to call the tool "${event.action}" (an MCP tool).`,
      ...(event.agent ? [`Requesting agent: ${event.agent}`] : []),
      ...inputLines(event.metadata),
      `Project directory: ${workspaceDirectory}`,
    ];
  } else if (event.action === "shell") {
    lines = [
      `An AI coding agent proposes to run the following shell command${items.length > 1 ? "s" : ""} in the project directory ${workspaceDirectory}:`,
      "",
      ...event.resources.map((r) => `  $ ${truncate(r, PER_RESOURCE_CHARS)}`),
      "",
    ];
  } else if (event.action === "edit") {
    lines = [
      `An AI coding agent proposes to write the following file${items.length > 1 ? "s" : ""} in the project directory ${workspaceDirectory}:`,
      "",
      ...items,
      "",
    ];
  } else if (event.action === "webfetch" || event.action === "websearch") {
    lines = [
      `An AI coding agent proposes to fetch the following URL${items.length > 1 ? "s" : ""}:`,
      "",
      ...items,
      "",
    ];
  } else if (event.action === "external_directory") {
    lines = [
      `An AI coding agent proposes to access the following director${items.length > 1 ? "ies" : "y"} outside the project directory ${workspaceDirectory}:`,
      "",
      ...items,
      "",
    ];
  } else {
    lines = [
      `An AI coding agent proposes an operation (${event.action}) involving:`,
      "",
      ...items,
      "",
      `Project directory: ${workspaceDirectory}`,
    ];
  }

  const state = [...lines, CLOSING].join("\n");
  return state.length <= options.maxStateChars ? state : state.slice(0, options.maxStateChars);
}

/** Never approve a request when the model cannot see all of its inputs. */
export function isCompleteState(event: PermissionRequestView, state: string, options: DecisionModelOptions): boolean {
  if (state.length >= options.maxStateChars || event.resources.some((r) => r.length > PER_RESOURCE_CHARS)) return false;
  if (!isMcpAction(event.action)) return true;
  const metadata = event.metadata;
  if (!metadata) return false;
  for (const key of ["input", "arguments", "args", "tool_input"]) {
    const value = metadata[key];
    if (value === undefined || value === null) continue;
    try {
      const text = typeof value === "string" ? value : JSON.stringify(value);
      return typeof text === "string" && text.length <= PER_RESOURCE_CHARS;
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Best effort: OpenCode's permission event carries MCP resources as "*" and
 * does not (yet) expose tool input. If the host attaches anything in
 * `metadata`, surface it; otherwise the judge sees the tool name only.
 */
function inputLines(metadata?: Record<string, unknown>): string[] {
  if (!metadata) return [];
  for (const key of ["input", "arguments", "args", "tool_input"]) {
    const value = metadata[key];
    if (value === undefined || value === null) continue;
    try {
      const text = typeof value === "string" ? value : JSON.stringify(value);
      return ["Tool input:", "", `  ${truncate(text, PER_RESOURCE_CHARS)}`, ""];
    } catch {
      continue;
    }
  }
  return [];
}

function truncate(text: string, maxChars: number): string {
  return text.length <= maxChars ? text : `${text.slice(0, maxChars - 1)}…`;
}

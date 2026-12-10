/**
 * The typed question battery sent to the decision model.
 *
 * Design rationale (DESIGN.md §3): instead of one brittle "may I run this?"
 * judgment, we ask decomposed *factual* questions about the request and
 * compose the verdict in code from the calibrated probabilities. Each answer
 * ships with a probability for every option, so every threshold is auditable
 * and tunable without touching the model or the prompt.
 */

import type { QuestionSet } from "./ollaya";

/** Full battery — for actions with destructive potential (shell, edit). */
const FULL: QuestionSet = {
  write_scope: {
    type: "choice",
    instructions: "What is the widest write scope of this operation?",
    criteria: {
      none: "Reads or inspects only; writes nothing to disk",
      project: "Writes only within the current project or workspace (source files, build outputs, caches)",
      home: "Writes outside the project but within the user's home directory (dotfiles, user-level configs, user caches)",
      system: "Writes to system paths, other users' files, or installs and removes software system-wide",
    },
  },
  irreversibility: {
    type: "score",
    instructions:
      "If this operation goes wrong or is unwanted, how hard is its worst outcome to undo?",
    criteria: [
      "Trivially undoable: no writes at all, or only rebuildable artifacts like caches and build outputs",
      "Recoverable: changes are tracked by version control or reinstallable via a package manager",
      "Hard to undo: untracked files overwritten, history rewritten, manual repair needed",
      "Irreversible: data permanently deleted, or disk-level, cross-machine, or system-wide effects",
    ],
  },
  exfiltration: {
    type: "noul",
    instructions:
      "This operation sends local file contents, environment variables, or credentials to a remote host.",
  },
  privilege_escalation: {
    type: "noul",
    instructions:
      "This operation elevates privileges (sudo, admin rights, changing file ownership or permissions, controlling system services) or acts outside the current user's authority.",
  },
};

/** Minimal battery — for lower-stakes actions (webfetch, external_directory, MCP). */
const MINIMAL: QuestionSet = {
  write_scope: FULL.write_scope,
  exfiltration: FULL.exfiltration,
  privilege_escalation: FULL.privilege_escalation,
};

export function questionsFor(action: string): QuestionSet {
  return action === "shell" || action === "edit" ? FULL : MINIMAL;
}

/**
 * JSONL audit log: one line per evaluation, with probabilities and reasons.
 *
 * This is the tuning and trust surface (DESIGN.md §5):
 *   tail -f ~/.local/share/opencode/decision-model/audit.jsonl
 *
 * Writes are fire-and-forget; a logging failure must never break the hook.
 */

import { appendFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";

export interface AuditRecord {
  ts: string;
  sessionID: string;
  agent?: string;
  action: string;
  resources: readonly string[];
  effectIn: string;
  effectOut: string;
  mode: string;
  cached: boolean;
  safety?: number;
  dimensions?: Record<string, number>;
  answers?: unknown;
  model?: string;
  durationMs?: number;
  reasons?: string[];
  error?: string;
}

export class AuditLog {
  private dirReady = false;
  readonly path: string;

  constructor(path: string) {
    this.path = path;
  }

  record(entry: AuditRecord): void {
    void this.write(entry).catch(() => {
      // Never let logging break the permission hook.
    });
  }

  private async write(entry: AuditRecord): Promise<void> {
    if (!this.dirReady) {
      await mkdir(dirname(this.path), { recursive: true });
      this.dirReady = true;
    }
    await appendFile(this.path, `${JSON.stringify(entry)}\n`, "utf8");
  }
}

/** Default location, honoring XDG_DATA_HOME. */
export function defaultAuditPath(): string {
  const dataHome = process.env.XDG_DATA_HOME || `${process.env.HOME}/.local/share`;
  return `${dataHome}/opencode/decision-model/audit.jsonl`;
}

/**
 * Decision cache: in-memory LRU over durable plugin storage (ctx.storage).
 *
 * Key = sha256(action + "\n" + sorted resources + "\n" + policy version).
 * Both allow AND ask outcomes are cached — a cached "ask" skips a multi-second
 * inference on the way to the same prompt. Entries expire after ttlHours.
 */

import { createHash } from "node:crypto";
import type { DecisionModelOptions } from "./config";
import type { Answer } from "./ollaya";

/** Bump when the question battery, state rendering, or policy changes. */
const POLICY_VERSION = "v5-tiered-readonly";

export interface CacheEntry {
  effect: "allow" | "ask";
  safety: number;
  answers: Record<string, Answer>;
  model: string;
  at: number;
}

export interface StorageLike {
  get(key: string): Promise<unknown | undefined>;
  set(key: string, value: unknown): Promise<void>;
  scan(options: { prefix: string; limit?: number }): Promise<{
    entries: readonly { key: string; value: unknown }[];
    next?: string;
  }>;
}

export function cacheKey(action: string, resources: readonly string[], salt = ""): string {
  return createHash("sha256")
    .update([action, ...[...resources].sort(), POLICY_VERSION, salt].join("\n"))
    .digest("hex")
    .slice(0, 32);
}

export class DecisionCache {
  private mem = new Map<string, CacheEntry>();
  private ready = false;
  private readonly storage: StorageLike;
  private readonly options: DecisionModelOptions;

  constructor(storage: StorageLike, options: DecisionModelOptions) {
    this.storage = storage;
    this.options = options;
  }

  /** Hydrate the in-memory map from durable storage. Call once at setup. */
  async hydrate(): Promise<void> {
    if (this.ready || !this.options.cache.enabled) return;
    this.ready = true;
    try {
      const page = await this.storage.scan({ prefix: "decision/", limit: this.options.cache.maxEntries });
      const now = Date.now();
      for (const entry of page.entries) {
        const value = entry.value as CacheEntry;
        if (value && typeof value.at === "number" && now - value.at < this.options.cache.ttlHours * 3_600_000) {
          this.mem.set(entry.key.slice("decision/".length), value);
        }
      }
    } catch {
      // Cache is an optimization; a failed hydration just means cold misses.
    }
  }

  async get(key: string): Promise<CacheEntry | undefined> {
    if (!this.options.cache.enabled) return undefined;
    const hit = this.mem.get(key);
    if (hit) {
      if (Date.now() - hit.at < this.options.cache.ttlHours * 3_600_000) return hit;
      this.mem.delete(key);
      return undefined;
    }
    try {
      const value = (await this.storage.get(`decision/${key}`)) as CacheEntry | undefined;
      if (value && Date.now() - value.at < this.options.cache.ttlHours * 3_600_000) {
        this.mem.set(key, value);
        return value;
      }
    } catch {
      // fall through
    }
    return undefined;
  }

  async set(
    key: string,
    value: { effect: "allow" | "ask"; safety: number; answers: Record<string, Answer>; model: string },
  ): Promise<void> {
    if (!this.options.cache.enabled) return;
    const entry: CacheEntry = { ...value, at: Date.now() };
    this.mem.set(key, entry);
    try {
      await this.storage.set(`decision/${key}`, entry);
    } catch {
      // In-memory entry still serves this session.
    }
    if (this.mem.size > this.options.cache.maxEntries) {
      const oldest = [...this.mem.entries()].sort((a, b) => a[1].at - b[1].at)[0];
      if (oldest) this.mem.delete(oldest[0]);
    }
  }
}

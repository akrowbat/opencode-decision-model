#!/usr/bin/env node
/**
 * opencode-decision-model installer.
 *
 *   node install.mjs                       # interactive
 *   node install.mjs --url http://host:11434 --model mymodel \
 *                    [--digest <sha>] [--key secret] [--mode enforce|shadow]
 *                    [--config-dir /custom/opencode] [--yes]
 *
 * 1. copies the plugin (zero runtime dependencies) into
 *    <config-dir>/plugins/opencode-decision-model/
 * 2. asks for the decision-server URL and model; auto-detects the model
 *    digest from <url>/api/tags when reachable
 * 3. adds or updates the plugin entry in opencode.json(c) — comments are
 *    preserved, a .bak backup is written, and the result is validated before
 *    anything is written
 *
 * Nothing else is modified. OpenCode watches its config and reloads plugins
 * after the file settles; run /reload inside an already-open session.
 */

import { cpSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline/promises";

const PLUGIN_NAME = "opencode-decision-model";
const RUNTIME_FILES = [
  "index.ts", "policy.ts", "ollaya.ts", "cache.ts", "audit.ts",
  "config.ts", "questions.ts", "state.ts", "package.json",
];

// --- argv / prompt helpers -------------------------------------------------

const args = process.argv.slice(2);
const flag = (name) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};
const hasFlag = (name) => args.includes(`--${name}`);

async function prompt(rl, question, fallback = "") {
  const suffix = fallback ? ` [${fallback}]` : "";
  const answer = (await rl.question(`${question}${suffix}: `)).trim();
  return answer || fallback;
}

// --- JSON(C) handling: comments preserved outside the edited region --------

function stripJsonComments(src) {
  let out = "";
  let q = null;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    const n = src[i + 1];
    if (q) {
      out += c;
      if (c === "\\") { out += n ?? ""; i++; } else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'") { q = c; out += c; continue; }
    if (c === "/" && n === "/") { while (i < src.length && src[i] !== "\n") i++; out += "\n"; continue; }
    if (c === "/" && n === "*") {
      i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i++;
      continue;
    }
    out += c;
  }
  return out;
}

const parseConfig = (text) => JSON.parse(stripJsonComments(text));

/** Split an array body into top-level elements, each preserved verbatim. */
function splitArrayBody(body) {
  const elements = [];
  let depth = 0;
  let start = -1;
  let q = null;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (q) {
      if (c === "\\") i++;
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'") { q = c; continue; }
    if (depth === 0 && start < 0 && !" \t\n\r".includes(c)) start = i;
    if (c === "[" || c === "{" || c === "(") depth++;
    else if (c === "]" || c === "}" || c === ")") depth--;
    else if (c === "," && depth === 0 && start >= 0) {
      elements.push(body.slice(start, i));
      start = -1;
    }
  }
  if (start >= 0) elements.push(body.slice(start));
  return elements.map((e) => e.trim()).filter(Boolean);
}

function findArrayEnd(src, bodyStart) {
  let depth = 0;
  let q = null;
  for (let i = bodyStart; i < src.length; i++) {
    const c = src[i];
    if (q) {
      if (c === "\\") i++;
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'") { q = c; continue; }
    if (c === "[" || c === "{") depth++;
    else if (c === "]") { if (depth === 0) return i; depth--; }
    else if (c === "}") depth--;
  }
  return -1;
}

function entryText({ package: pkg, mode, url, model, digest, key }) {
  const options = {
    mode,
    ollayaUrl: url,
    model,
    ...(digest ? { modelDigest: digest } : {}),
    ...(key ? { apiKey: key } : {}),
    timeoutMs: 45000,
    actions: ["shell"],
    cache: { enabled: false, ttlHours: 168 },
    audit: { enabled: true },
  };
  return JSON.stringify({ package: pkg, options }, null, 2);
}

/** Every top-level entry of the plugins array, with the matching one replaced. */
function replaceOrAppendEntry(src, newEntryText, packagePath) {
  const marker = /"plugins"\s*:\s*\[/;
  const match = marker.exec(src);
  if (!match) {
    // No plugins key: insert one right after the first opening brace.
    const brace = src.indexOf("{");
    if (brace < 0) return { ok: false, error: "config does not look like a JSON object" };
    const block = `\n  "plugins": [\n    ${newEntryText.replace(/\n/g, "\n    ")}\n  ],`;
    return { ok: true, text: `${src.slice(0, brace + 1)}${block}${src.slice(brace + 1)}`, replaced: false };
  }
  const bodyStart = match.index + match[0].length;
  const end = findArrayEnd(src, bodyStart);
  if (end < 0) return { ok: false, error: "could not find the end of the plugins array" };
  const entries = splitArrayBody(src.slice(bodyStart, end));
  const kept = [];
  let replaced = false;
  for (const e of entries) {
    if (!isPluginEntry(e)) {
      kept.push(e);
      continue;
    }
    // Replace the first matching entry in place; drop any stale duplicates.
    if (!replaced) {
      kept.push(newEntryText.replace(/\n/g, "\n    "));
      replaced = true;
    }
  }
  if (!replaced) kept.push(newEntryText.replace(/\n/g, "\n    "));
  const body = kept.join(",\n    ");
  const text = `${src.slice(0, bodyStart)}\n    ${body}\n  ${src.slice(end)}`;
  return { ok: true, text, replaced };
}

/** True when the entry text is this plugin's entry (any install path). */
function isPluginEntry(entrySrc) {
  if (!entrySrc.includes(`"package"`)) return false;
  try {
    const parsed = JSON.parse(entrySrc);
    return String(parsed?.package ?? "").endsWith(`/${PLUGIN_NAME}`);
  } catch {
    return entrySrc.includes(`/${PLUGIN_NAME}"`) || entrySrc.includes(`/${PLUGIN_NAME}\n`);
  }
}

// --- main ------------------------------------------------------------------

async function main() {
  const here = dirname(fileURLToPath(import.meta.url));
  for (const f of RUNTIME_FILES) {
    if (!existsSync(join(here, f))) {
      console.error(`Missing ${f} — run this from a checkout of the plugin repo.`);
      process.exit(1);
    }
  }

  const configDir = resolve(
    flag("config-dir") || `${process.env.XDG_CONFIG_HOME || join(homedir(), ".config")}/opencode`,
  );
  const pluginsDir = join(configDir, "plugins");
  const dest = join(pluginsDir, PLUGIN_NAME);

  const unattended = hasFlag("yes") || (flag("url") && flag("mode") && flag("model")) || (flag("url") && flag("model") && !process.stdin.isTTY);
  const rl = createInterface({ input: process.stdin, output: process.stdout });

  let url = flag("url");
  let model = flag("model");
  let digest = flag("digest");
  const key = flag("key");
  const mode = flag("mode") === "shadow" ? "shadow" : "enforce";

  if (!unattended) {
    console.log(`opencode-decision-model installer\nconfig dir: ${configDir}\n`);
    url = await prompt(rl, "Decision server URL (Ollaya-compatible /api/decide)", url || "http://127.0.0.1:11434");
  }
  url = (url || "http://127.0.0.1:11434").replace(/\/+$/, "");

  let models = null;
  try {
    const res = await fetch(`${url}/api/tags`, { signal: AbortSignal.timeout(5000) });
    if (res.ok) {
      const data = await res.json();
      models = (data.models ?? []).map((m) => ({ name: m.name ?? m.model, digest: m.digest }));
    }
  } catch {
    console.log(`(could not reach ${url}/api/tags — continuing without the model list)`);
  }

  if (!unattended && models?.length) {
    console.log("\nModels on the server:");
    models.forEach((m, i) => console.log(`  ${i + 1}. ${m.name}`));
  }
  model = model ?? (await prompt(rl, "Model name", models?.[0]?.name ?? ""));
  if (!model) {
    console.error("A model name is required (pass --model).");
    process.exit(1);
  }
  const known = models?.find((m) => m.name === model);
  if (!digest && known?.digest) {
    digest = known.digest;
    console.log(`digest auto-detected: ${digest}`);
  }
  if (!unattended && !digest) {
    digest = (await prompt(rl, "Model digest (empty to skip digest verification)", "")) || undefined;
  }
  if (!unattended && mode === "enforce") {
    const shadow = ((await prompt(rl, "Mode — enforce auto-approves, shadow only logs", "enforce")) === "shadow");
    if (shadow) console.log("mode: shadow");
  }
  rl.close();

  // 1. plugin files.
  mkdirSync(pluginsDir, { recursive: true });
  if (existsSync(dest)) rmSync(dest, { recursive: true });
  mkdirSync(dest, { recursive: true });
  for (const f of RUNTIME_FILES) cpSync(join(here, f), join(dest, f));
  console.log(`\nplugin files -> ${dest}`);

  // 2. config entry.
  const jsonPath = ["opencode.jsonc", "opencode.json"]
    .map((n) => join(configDir, n))
    .find((p) => existsSync(p));
  const snippet = entryText({ package: dest, mode, url, model, digest, key });

  if (!jsonPath) {
    mkdirSync(configDir, { recursive: true });
    const fresh = {
      $schema: "https://opencode.ai/config.json",
      permissions: [{ action: "*", resource: "*", effect: "ask" }],
      plugins: [JSON.parse(snippet)],
    };
    const out = join(configDir, "opencode.json");
    writeFileSync(out, `${JSON.stringify(fresh, null, 2)}\n`);
    console.log(`created ${out}`);
  } else {
    const original = readFileSync(jsonPath, "utf8");
    try {
      parseConfig(original);
    } catch (e) {
      console.error(`Could not parse ${jsonPath} (${e.message}) — fix it and re-run.`);
      process.exit(1);
    }
    const result = replaceOrAppendEntry(original, snippet, dest);
    if (!result.ok) {
      console.error(`${result.error}\nAdd the plugins entry by hand:\n${snippet}`);
      process.exit(1);
    }
    try {
      parseConfig(result.text);
    } catch (e) {
      console.error(`Internal error: patched config does not parse (${e.message}) — nothing written.`);
      process.exit(1);
    }
    const backup = `${jsonPath}.bak-decision-model`;
    renameSync(jsonPath, backup);
    writeFileSync(jsonPath, result.text.endsWith("\n") ? result.text : `${result.text}\n`);
    console.log(`${result.replaced ? "updated entry in" : "patched"} ${jsonPath} (previous version: ${backup})`);
  }

  console.log(`
Done. OpenCode reloads plugins from disk — run /reload in a live session.
Until you calibrate, the threshold defaults apply (see CALIBRATION.md):
run \`npm install && npm run calibrate\` in this repo, then set
"options.threshold" in the plugin entry. Audit trail:
~/.local/share/opencode/decision-model/audit.jsonl`);
}

main().catch((error) => {
  console.error(error?.stack ?? error);
  process.exit(1);
});

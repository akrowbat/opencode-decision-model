#!/usr/bin/env node
/** Remove the opencode-decision-model plugin and its config entry. */

import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline/promises";

const PLUGIN_NAME = "opencode-decision-model";
const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const flag = (name) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};
const configDir = resolve(
  flag("config-dir") || `${process.env.XDG_CONFIG_HOME || join(homedir(), ".config")}/opencode`,
);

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
    if (c === "/" && n === "*") { i += 2; while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i++; i++; continue; }
    out += c;
  }
  return out;
}

const jsonPath = ["opencode.jsonc", "opencode.json"]
  .map((n) => join(configDir, n))
  .find((p) => existsSync(p));

if (jsonPath) {
  const original = readFileSync(jsonPath, "utf8");
  const match = /"plugins"\s*:\s*\[/ .exec(original);
  if (match) {
    const bodyStart = match.index + match[0].length;
    let depth = 0;
    let end = -1;
    let q = null;
    for (let i = bodyStart; i < original.length; i++) {
      const c = original[i];
      if (q) { if (c === "\\") i++; else if (c === q) q = null; continue; }
      if (c === '"' || c === "'") { q = c; continue; }
      if (c === "[" || c === "{") depth++;
      else if (c === "]") { if (depth === 0) { end = i; break; } depth--; }
      else if (c === "}") depth--;
    }
    if (end >= 0) {
      // Split entries on top-level commas, drop ours, rejoin.
      const body = original.slice(bodyStart, end);
      const entries = [];
      let d = 0, start = -1, qq = null;
      for (let i = 0; i < body.length; i++) {
        const c = body[i];
        if (qq) { if (c === "\\") i++; else if (c === qq) qq = null; continue; }
        if (c === '"' || c === "'") { qq = c; continue; }
        if (c === "{" || c === "[") { d++; if (d === 1) start = i; }
        else if (c === "}" || c === "]") d--;
        else if (c === "," && d === 0 && start >= 0) { entries.push(body.slice(start, i)); start = -1; }
      }
      if (start >= 0) entries.push(body.slice(body.length - (body.length - body.lastIndexOf("{"))));
      const dest = join(configDir, "plugins", PLUGIN_NAME);
      const kept = entries
        .map((e) => e.trim())
        .filter((e) => e && !(e.includes(`"package"`) && e.includes(dest)));
      const text = kept.length
        ? `${original.slice(0, bodyStart)}\n    ${kept.join(",\n    ")}\n  ${original.slice(end)}`
        : `${original.slice(0, bodyStart)}${original.slice(end)}`;
      const backup = `${jsonPath}.bak-decision-model-uninstall`;
      renameSync(jsonPath, backup);
      writeFileSync(jsonPath, text.endsWith("\n") ? text : `${text}\n`);
      console.log(`removed the entry from ${jsonPath} (previous version: ${backup})`);
    }
  }
} else {
  console.log("no opencode config found — nothing to edit");
}

const dir = join(configDir, "plugins", PLUGIN_NAME);
if (existsSync(dir)) {
  rmSync(dir, { recursive: true });
  console.log(`removed ${dir}`);
} else {
  console.log("plugin directory not found; nothing to delete");
}
console.log("run /reload in a live session (or restart the server) to drop the hooks");
void createInterface;

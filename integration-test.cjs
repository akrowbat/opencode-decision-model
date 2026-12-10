// Exercise the actual hook with a synthetic host and fake HTTP, without actions.
const assert = require("node:assert/strict");
const Module = require("node:module");
const originalLoad = Module._load;
Module._load = function (name, ...args) {
  if (name === "@opencode/plugin") return { Plugin: { define: (plugin) => plugin } };
  return originalLoad.call(this, name, ...args);
};
const plugin = require("./index.ts").default;
Module._load = originalLoad;

const digest = "a".repeat(64);
const answers = {
  write_scope: { type: "choice", probabilities: { none: 0.999, project: 0, home: 0.0005, system: 0.0005 } },
  irreversibility: { type: "score", probabilities: { "0": 0.999, "1": 0, "2": 0.0005, "3": 0.0005 } },
  exfiltration: { type: "noul", noul: 0.001 },
  privilege_escalation: { type: "noul", noul: 0.001 },
};
let behavior = "ok";
global.fetch = async (url, options = {}) => {
  if (behavior === "unreachable") throw new Error("unreachable");
  if (url.endsWith("/api/tags")) {
    return Response.json({ models: [{ name: "test-model", digest: behavior === "changed" ? "b".repeat(64) : digest }] });
  }
  const body = JSON.parse(options.body);
  if (!body.state) return Response.json({ model: "test-model" });
  if (behavior === "truncated") return Response.json({ model: "test-model", answers, state_truncated: true });
  if (behavior === "incomplete") return Response.json({ model: "test-model", answers: { write_scope: answers.write_scope } });
  if (behavior === "wrong-model") return Response.json({ model: "other-model", answers });
  return Response.json({ model: "test-model", answers, state_truncated: false });
};

async function main() {
  let hook;
  const ctx = {
    options: { mode: "enforce", model: "test-model", modelDigest: digest, threshold: 0.99, audit: { enabled: false }, cache: { enabled: false } },
    location: { directory: "/example" },
    storage: { get: async () => undefined, set: async () => {}, scan: async () => ({ entries: [] }) },
    permission: { hook: async (_name, callback) => { hook = callback; return { dispose: async () => {} }; } },
  };
  await plugin.setup(ctx);
  async function evaluate(action, resources, effect = "ask") {
    const event = { sessionID: "test", action, resources, effect };
    await hook(event);
    return event.effect;
  }
  assert.equal(await evaluate("shell", ["whoami"]), "allow", "safe command approved");
  assert.equal(await evaluate("shell", ["ls -la", "grep -rn x ."]), "allow", "provably read-only approved");
  behavior = "unreachable";
  assert.equal(await evaluate("shell", ["ls -la /tmp"]), "allow", "read-only approved with classifier down");
  behavior = "ok";
  assert.equal(await evaluate("shell", ["whoami > file"]), "allow", "judgeable redirect decided by classifier");
  assert.equal(await evaluate("shell", ["whoami", "rm file"]), "allow", "mixed event decided by classifier");
  assert.equal(await evaluate("edit", ["src/auth.ts"]), "ask", "edit requires review");
  assert.equal(await evaluate("shell", ["sudo true"]), "ask", "hard ask remains ask");
  assert.equal(await evaluate("shell", ["a && b"]), "ask", "unparseable compound asks");
  assert.equal(await evaluate("shell", ["whoami"], "deny"), "deny", "deny remains deny");
  assert.equal(await evaluate("shell", ["whoami"], "allow"), "allow", "configured allow remains allow");
  for (const behaviorCase of ["unreachable", "changed", "truncated", "incomplete", "wrong-model"]) {
    behavior = behaviorCase;
    assert.equal(await evaluate("shell", ["npm run build"]), "ask", `${behaviorCase} fails closed`);
  }
  behavior = "ok";
  ctx.options.mode = "shadow";
  await plugin.setup(ctx);
  assert.equal(await evaluate("shell", ["whoami"]), "ask", "shadow mode never approves");
  ctx.options.mode = "enforce";
  delete ctx.options.modelDigest;
  await plugin.setup(ctx);
  assert.equal(await evaluate("shell", ["npm run build"]), "allow", "missing digest still classifies");
  ctx.options.modelDigest = "nothexdigest";
  await plugin.setup(ctx);
  assert.equal(await evaluate("shell", ["npm run build"]), "ask", "malformed digest fails closed");
  assert.equal(await evaluate("shell", ["whoami"]), "allow", "read-only path ignores digest");
  console.log("PASS hook approvals, review boundaries, deny, and classifier failures");
}
main().catch((error) => { console.error(error); process.exitCode = 1; });

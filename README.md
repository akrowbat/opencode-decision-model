# opencode-decision-model

An [OpenCode](https://opencode.ai) plugin that stops you from hand-approving
routine permission requests. It layers three reviewers over whatever your
`permissions` rules leave at `ask`:

1. **L0 — hard-ask floor.** A small regex set (sudo, force-push, pipe-to-shell,
   disk devices, publishes, …) that always prompts. The trust anchor.
2. **L1 — provably read-only.** A quote-aware shell parser plus a curated
   command table decide *in pure code* whether every subcommand is
   side-effect-free (`ls`, `grep`, `tail`, `git log`, `systemctl status`, …).
   If yes: approved instantly, no model, no network, works while the classifier
   is down.
3. **L2 — decision model.** Everything else that parses as a single plain
   command goes to a local Ollaya-style decision server (`POST /api/decide`)
   with a decomposed question battery — write scope, irreversibility,
   exfiltration, privilege escalation. The **minimum** dimension safety must
   clear the configured threshold; one weak dimension vetoes.

Every failure mode — server down, model changed, malformed reply, unparsable
command — degrades to the normal OpenCode prompt, never to silent approval.
Deny rules and explicit allows are never touched. Every verdict is appended to
`~/.local/share/opencode/decision-model/audit.jsonl`.

The plugin is **dependency-free**: nine TypeScript files that OpenCode's own
runtime loads. No npm install is needed on the target machine unless you want
the dev/test tooling.

## Install

Requires any Node ≥ 18 (for the installer only; the plugin itself needs only
OpenCode).

```sh
git clone https://github.com/akrowbat/opencode-decision-model
cd opencode-decision-model
node install.mjs
```

The installer asks for:

- **Decision server URL** — anything speaking Ollaya's `POST /api/decide` and
  `GET /api/tags` (the default is `http://127.0.0.1:11434`)
- **Model** — picked from a list fetched from your server
- **Model digest** — auto-detected; pins the calibration to the exact weights
- **API key** — only if your server wants one (or set `OLLAYA_API_KEY`)
- **Mode** — `enforce` (rewrite ask→allow) or `shadow` (log only; run this
  first for a day if you are cautious)

It then copies the plugin into your config's `plugins/` directory and appends
one entry to `opencode.json(c)` (comments preserved, `.bak` written). Run
`/reload` in any live session. Uninstall with `node uninstall.mjs`.

Non-interactive (CI / dotfiles):

```sh
node install.mjs --url http://10.0.0.9:11436 --model pplx-decider:flash \
  --digest <64-hex-sha> --mode enforce --yes
```

Environment equivalents (`OLLAYA_URL`, `DECIDER_MODEL`, `DECIDER_DIGEST`,
`OLLAYA_API_KEY`) are honored by the plugin at runtime.

## Calibrate it to your model

The shipped thresholds are a sane start; every model deserves its own sweep,
and the repo ships the harness:

```sh
npm install          # dev-only: typescript for the test runner
npm test             # pure-logic checks, no server needed
npm run test:integration
OLLAYA_URL=... DECIDER_MODEL=... npm run calibrate
```

The calibration run verifies the pinned digest, re-derives the read-only tier
structurally, then sweeps thresholds against ~60 labeled cases and reports
safe-recall vs false-approve. Pick the highest threshold with ~100% recall of
should-allow cases and a near-zero false-approve rate; set it as
`options.threshold` in the plugin entry. See `CALIBRATION.md` for the method,
the reference results (threshold 0.70: 92% recall, 0% false-approve), and the
audit format.

## Configuration

All options live in the plugin entry `options` object
(`~/.config/opencode/opencode.json(c)`):

| option | default | meaning |
|---|---|---|
| `mode` | `shadow` | `enforce` rewrites ask→allow; `shadow` only logs |
| `ollayaUrl` | `http://localhost:11435` | decision server base URL |
| `model` | `winnow:e4b` | model name on that server |
| `modelDigest` | – | 64-hex pin; mismatch → ask (calibration integrity) |
| `apiKey` | `$OLLAYA_API_KEY` | bearer token, if your server wants one |
| `timeoutMs` | `45000` | per-request; timeout → ask |
| `threshold` | `0.85` | min dimension safety to auto-approve (shell) |
| `mcpThreshold` | `0.9` | same, for MCP tool calls |
| `actions` | all common + `mcp` | which actions the judge may approve |
| `hardAsk` | `[]` | extra regexes that always ask |
| `cache` | on, 168 h | verdict cache (`enabled: false` during tuning) |
| `audit` | on | JSONL verdict log, path overridable |

## Extending the read-only tier

`policy.ts` has two tables: `READONLY_ANY` (binaries safe with any
well-formed arguments) and `READONLY_RULED` (per-binary argument rules whose
predicate answers “provably no side effects?”). Unknown shapes fall through
to the classifier, so an overly strict rule only costs a model call, never a
prompt or an unsafe approval. Add entries, run `npm test`, and bump
`POLICY_VERSION` in `cache.ts` if you change the policy.

## Files

- `install.mjs` / `uninstall.mjs` — installer/uninstaller (Node, no deps)
- `index.ts` — OpenCode plugin entry: the permission hook wiring
- `policy.ts` — hard-ask floor, read-only analyzer, verdict composition
- `ollaya.ts` — typed `/api/decide` client, digest pinning, warmup
- `questions.ts` — the typed question batteries
- `state.ts` — renders the permission event into the model’s `state` string
- `cache.ts`, `audit.ts`, `config.ts` — self-describing
- `smoke-test.ts`, `integration-test.cjs`, `test-runner.cjs`, `calibrate.ts`

## Notes

- “Read-only” means *no state change of any kind* — the tier deliberately
  excludes writes, redirects to real files, and anything with substitution.
- The model never sees file contents or conversation text, only the action,
  workspace path, and the exact subcommands — small, auditable states.
- Not a sandbox: allowlisted commands run with your user’s full authority.

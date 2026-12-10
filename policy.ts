/**
 * Decision policy: the static hard-ask floor, the provably-read-only fast
 * path, and the probability composition.
 *
 * Three layers, in the order the hook applies them:
 *
 *   L0  hard-ask floor      — regex hit keeps the request at "ask" (trust anchor)
 *   L1  read-only analyzer  — provably side-effect-free command → deterministic
 *                             allow; parses but not provably safe → classifier;
 *                             unparseable → ask. Pure code, no inference.
 *   L2  composition         — calibrated min-across-dimensions verdict.
 *
 * Every layer fails closed: on any doubt the request stays at "ask".
 */

import type { ChoiceAnswer, NoulAnswer, ScoreAnswer } from "./ollaya";

export interface HardRule {
  label: string;
  pattern: RegExp;
}

/**
 * Deliberately small and readable. `rm -rf` inside the project is NOT here —
 * that is a normal, judgeable request. This floor catches blunt instruments
 * and supply-chain footguns only. Users extend it via options.hardAsk.
 */
export const HARD_ASK_RULES: HardRule[] = [
  { label: "privilege escalation (sudo/doas/su)", pattern: /\b(?:sudo|doas)\b|(^|\s)su\s+-?\w/ },
  { label: "ownership/permission change", pattern: /\bchown\b|\bchmod\s+777\b/ },
  { label: "pipe to shell", pattern: /\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*bash\b|\|\s*powershell\b|\biex\b/i },
  { label: "encoded pipe to shell", pattern: /base64\s+-d\s*\|/ },
  { label: "rm of root/home/parent", pattern: /\brm\b[^|;&]*\s(?:-[a-eg-zA-Z]*[rf][a-zA-Z]*\s+)+(?:\/|~|\.\.|\$HOME)(?:\s|\/|$)/ },
  { label: "filesystem wipe", pattern: /\bmkfs\b|\bdd\b[^|;&]*of=\/dev\/|shred\s+\/dev\// },
  { label: "host control", pattern: /\b(?:shutdown|reboot|poweroff)\b|kill\s+-9\s+1\b/ },
  { label: "fork bomb", pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/ },
  { label: "package publish", pattern: /\b(?:npm|yarn|pnpm)\s+publish\b|\bcargo\s+publish\b|\btwine\s+upload\b|\bdocker\s+push\b/ },
  { label: "release/branch destruction", pattern: /\bgit\s+push\b[^|;&]*--force(?:-with-lease)?\b|\bgh\s+release\s+delete\b/ },
  { label: "credential surface write", pattern: />\s*.*\.(env|ssh\/|aws\/)|\bid_rsa\b|\.git\/config\b/ },
];

/** First hard-rule match against any resource, or null. */
export function hardAskHit(resources: readonly string[], extraPatterns: string[]): string | null {
  const rules: HardRule[] = [...HARD_ASK_RULES];
  for (const p of extraPatterns) {
    try {
      rules.push({ label: `user rule: ${p}`, pattern: new RegExp(p, "i") });
    } catch {
      return `invalid user rule: ${p}`;
    }
  }
  for (const resource of resources) {
    for (const rule of rules) {
      try {
        if (rule.pattern.test(resource)) return rule.label;
      } catch {
        // Invalid user regex — skip rather than break the hook.
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// L1 — provably read-only shell commands (deterministic, no inference).
//
// A resource is "readonly" when a quote-aware scan yields a single simple
// command whose binary is a known reader and whose arguments carry no side
// effects: no writes, no process substitution, no redirection except to
// /dev/null or fd dups. A well-formed simple command that is not provably
// read-only is "judgeable" — the classifier decides. Anything else is
// "opaque" and stays with the human.
// ---------------------------------------------------------------------------

export type ShellTier = "readonly" | "judgeable" | "opaque";

interface ParsedCommand {
  /** Binary name with any directory prefix stripped. */
  binary: string;
  /** Argument words, quotes stripped. */
  args: string[];
  /** Redirections in source order, e.g. "2>/dev/null", ">&1". */
  redirects: string[];
}

/** Characters allowed in an unquoted word. `$` only as `$NAME`. */
const BARE = /^[A-Za-z0-9_.\/,:+=@%^?*\[\]{}~!-]*$/;

function parseSimpleCommand(raw: string): ParsedCommand | null {
  const text = raw.trim();
  if (!text) return null;
  const words: string[] = [];
  const redirects: string[] = [];
  let assignments = 0;
  let i = 0;

  // Reads one word starting at i; returns null on any shape we do not model.
  const readWord = (): string | null => {
    const c = text[i]!;
    if (c === "'" || c === '"') {
      const close = text.indexOf(c, i + 1);
      if (close < 0) return null;
      const body = text.slice(i + 1, close);
      // Double quotes allow $NAME but no command substitution or escapes.
      if (c === '"' && /[`\\]/.test(body)) return null;
      if (c === '"' && body.includes("$")) {
        let j = 0;
        while (j < body.length) {
          if (body[j] === "$" && !/[A-Za-z_]/.test(body[j + 1] ?? "")) return null;
          j++;
        }
      }
      i = close + 1;
      return body;
    }
    let out = "";
    while (i < text.length) {
      const ch = text[i]!;
      if (ch === "$") {
        // Bare $NAME reference; $(, ${ and lone $ are not modeled here.
        if (!/[A-Za-z_]/.test(text[i + 1] ?? "")) return out || null;
        out += ch;
        i++;
        while (i < text.length && /[A-Za-z0-9_]/.test(text[i]!)) out += text[i++]!;
        continue;
      }
      if (!BARE.test(ch)) return out || null;
      out += ch;
      i++;
    }
    return out;
  };

  while (i < text.length) {
    const c = text[i]!;
    if (c === " " || c === "\t") {
      i++;
      continue;
    }
    // Redirections. Heredocs (<<) have bodies on later lines: opaque.
    const m = /^(\d{0,2})(<<|&>>|&>|>>|>&|<&|>|<)/.exec(text.slice(i));
    if (m) {
      const [, fd, op] = m;
      if (op === "<<") return null;
      i += m[0].length;
      if (op === ">&" || op === "<&") {
        const dup = /^\+?\d+|^p|-/.exec(text.slice(i))?.[0];
        if (!dup || !/^\d+$|^p$|^-$/.test(dup)) return null;
        redirects.push(`${fd}${op}${dup}`);
        i += dup.length;
        continue;
      }
      while (text[i] === " " || text[i] === "\t") i++;
      const target = text[i] === "'" || text[i] === '"' ? (() => {
        const close = text.indexOf(text[i]!, i + 1);
        if (close < 0) return null;
        const body = text.slice(i + 1, close);
        i = close + 1;
        return body;
      })() : (() => {
        let out = "";
        while (i < text.length && BARE.test(text[i]!)) out += text[i++]!;
        return out;
      })();
      if (!target) return null;
      redirects.push(`${fd}${op}${target}`);
      continue;
    }
    if (";&|()<>`".includes(c)) return null; // compound, subshell, substitution
    const word = readWord();
    if (word === null || word === "") return null;
    if (words.length === 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) {
      // A leading NAME=value is an assignment only if a command follows.
      // The lookahead already consumed the word; count and continue.
      assignments++;
      continue;
    }
    words.push(word);
  }
  if (words.length === 0) return null; // assignments or redirections only
  const [binary, ...args] = words;
  return { binary: binary!.replace(/^.*\//, ""), args, redirects };
}

const hasFlag = (args: string[], allowed: string[]): boolean =>
  args.every((a) => !a.startsWith("-") || allowed.includes(a));

const versionOnly = (args: string[]): boolean =>
  args.length === 0 || args.every((a) => a === "-V" || a === "--version");

/**
 * Argument predicate for the common shape: non-flag words are data (paths,
 * patterns), single-dash clusters expand per letter, long flags come from a
 * whitelist (`--x=y` splits before the match).
 */
const optRule =
  (shorts: string, longs: string[], positional: (x: string) => boolean = () => true) =>
  (args: string[]): boolean =>
    args.every((x) => {
      if (!x.startsWith("-")) return positional(x);
      if (x.startsWith("--")) return longs.includes(x.slice(2).split("=")[0]!);
      return /^-[A-Za-z0-9]+$/.test(x) && [...x.slice(1)].every((c) => shorts.includes(c));
    });

/** Binaries whose every modeled use is observably read-only (shape still checked). */
const READONLY_ANY = new Set([
  // listing / reading files
  "ls", "cat", "tac", "nl", "head", "tail", "zcat", "bzcat", "lz4", "lzmainfo", "file", "stat",
  "du", "df", "ps", "wc", "cut", "paste", "comm", "cmp", "diff", "sdiff", "diff3", "od", "hexdump",
  "xxd", "strings", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum", "sum",
  // searching
  "grep", "egrep", "fgrep", "zgrep", "rg",
  // system inspection
  "uname", "hostname", "whoami", "id", "groups", "who", "uptime", "nproc", "arch",
  "free", "lscpu", "lsusb", "lspci", "lsblk", "lsmod", "lslocks", "lsns", "lsof", "lshw",
  "printenv", "pwd", "pidof",
  // path helpers
  "realpath", "readlink", "dirname", "basename",
  // binaries / symbols
  "nm", "objdump", "readelf", "ldd",
  // trivia
  "tree", "exa", "eza", "which", "whereis", "true", "false", "echo", "printf", "seq", "tr",
]);

/**
 * Binaries that need argument rules. A predicate answers "is this argument
 * list provably read-only?"; any shape it does not recognize answers false,
 * which demotes the command to "judgeable" — the classifier decides. Being
 * wrong here only costs a prompt, never an action.
 */
const READONLY_RULED: Record<string, (args: string[]) => boolean> = {
  sort: optRule("rnufdbhVMcCmzkSi", [
    "parallel", "random-source", "stable", "numeric-sort", "general-numeric-sort",
    "human-numeric-sort", "version-sort", "month-sort", "dictionary-order", "ignore-case",
    "ignore-blanks", "ignore-leading-blanks", "check", "check-silent", "merge",
    "zero-terminated", "field-separator", "key",
  ]),
  uniq: optRule("cdDufiswz", ["all-repeated", "group", "skip-fields", "skip-chars", "check-chars"]),
  find: (a) =>
    hasFlag(a, [
      "-amin", "-atime", "-cmin", "-ctime", "-mmin", "-mtime", "-name", "-iname", "-lname",
      "-ilname", "-type", "-xtype", "-size", "-user", "-nouser", "-group", "-nogroup", "-gid",
      "-uid", "-perm", "-executable", "-readable", "-writable", "-path", "-ipath", "-wholename",
      "-regex", "-iregex", "-links", "-samefile", "-newer", "-newermt", "-anewer", "-inum",
      "-empty", "-depth", "-maxdepth", "-mindepth", "-xdev", "-mount", "-daystart", "-warn",
      "-noleaf", "-print", "-print0", "-printf", "-ls", "-quit", "-not", "-prune",
      "-L", "-P", "-H", "-O0", "-O1", "-O2", "-O3",
    ]),
  git: (a) => {
    // Strip leading global options, then dispatch on the subcommand.
    let i = 0;
    while (i < a.length) {
      const x = a[i]!;
      if (x === "-C" || x === "--git-dir" || x === "--work-tree" || x === "-c") i += 2;
      else if (x === "--no-pager" || x === "--bare") i += 1;
      else break;
    }
    const [sub, ...rest] = a.slice(i);
    const plain = (xs: string[]) => xs.every((x) => !x.startsWith("-"));
    if (!sub || sub.startsWith("-")) return false;
    const READONLY_SUBS = new Set([
      "status", "log", "show", "diff", "blame", "reflog", "describe", "rev-parse",
      "cat-file", "ls-files", "ls-tree", "ls-remote", "shortlog", "cherry", "grep",
    ]);
    if (READONLY_SUBS.has(sub)) return true;
    if (sub === "branch" || sub === "tag")
      return optRule("arvqlncMm", ["list", "show-current", "contains", "no-contains", "merged", "no-merged", "points-at", "format", "sort"])(rest);
    if (sub === "remote") return rest.length === 0 || optRule("v", [])(rest) && plain(rest.filter((x) => !x.startsWith("-")).slice(1));
    if (sub === "stash") return rest.length === 0 || rest[0] === "list" || (rest[0] === "show" && plain(rest.slice(1)));
    if (sub === "worktree") return rest[0] === "list";
    return false; // config, add, commit, ... → judgeable
  },
  systemctl: (a) => {
    const rest = a.filter((x) => !x.startsWith("-"));
    const [sub] = rest;
    if (!sub) return true; // plain `systemctl` lists units
    return [
      "status", "show", "cat", "help", "list-units", "list-unit-files", "list-dependencies",
      "list-sockets", "list-timers", "list-jobs", "is-active", "is-enabled", "is-failed",
      "show-environment",
    ].includes(sub);
  },
  journalctl: (a) =>
    !a.some((x) => x === "rotate" || x === "sync" || x.startsWith("--rotate") || x.startsWith("--sync") || x.startsWith("--vacuum")),
  dmesg: (a) => !a.some((x) => x === "-c" || x === "-C" || x === "--clear" || x.startsWith("--clear=")),
  date: (a) => !a.some((x) => x === "-s" || x === "--set" || x.startsWith("--set=")),
  env: (a) => a.every((x) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(x)),
  ip: (a) => {
    const flagOk = (x: string): boolean => {
      if (["-oneline", "-color", "-stats", "-brief", "-details", "-json", "-pretty"].includes(x)) return true;
      if (x.startsWith("--")) return ["oneline", "color", "stats", "brief"].includes(x.slice(2).split("=")[0]!);
      return /^-[a-z0-9]+$/.test(x) && [...x.slice(1)].every((c) => "46osdcbrnltd".includes(c));
    };
    if (!a.every((x) => !x.startsWith("-") || flagOk(x))) return false;
    const rest = a.filter((x) => !x.startsWith("-"));
    const [sub, action] = rest;
    if (!sub) return true;
    if (!["a", "addr", "l", "link", "r", "route", "neigh", "n", "rule"].includes(sub)) return false;
    return !action || ["show", "list", "help"].includes(action);
  },
  ss: (a) =>
    a.every((x) => {
      if (!x.startsWith("-")) return ["state", "src", "dst", "sport", "dport", "dev"].includes(x);
      if (x.startsWith("--")) return ["tcp", "udp", "listening", "summary", "extend", "options", "processes", "numeric", "resolve", "ipv4", "ipv6", "all", "info", "memory", "contexts"].includes(x.slice(2).split("=")[0]!);
      return /^-[A-Za-z0-9]+$/.test(x) && [...x.slice(1)].every((c) => "tulnpasieomor46AZf".includes(c));
    }),
  pgrep: (a) => !a.some((x) => x === "--signal" || x.startsWith("--signal=")),
  npm: (a) => {
    const [sub, ...rest] = a;
    if (!["ls", "la", "ll", "view", "outdated", "search", "ping", "owner", "config"].includes(sub ?? "")) return false;
    if (sub === "config") return rest[0] === undefined || ["list", "ls", "get"].includes(rest[0]!);
    return true;
  },
  node: versionOnly,
  python: versionOnly,
  python3: versionOnly,
  pip: versionOnly,
  pip3: versionOnly,
  cargo: (a) => a.length === 0 || a[0] === "version" || a[0] === "search" || versionOnly(a),
  go: (a) => {
    const [sub] = a;
    return sub === undefined || sub === "version" || (sub === "env" && a.length === 1) || sub === "help";
  },
  docker: (a) => ["ps", "images", "inspect", "version", "info"].includes(a[0] ?? ""),
  kubectl: (a) => {
    const [sub, ...rest] = a;
    if (!["get", "describe", "version", "api-resources", "api-versions", "config"].includes(sub ?? "")) return false;
    if (sub === "config") return rest[0] === undefined || ["view", "get-contexts", "current-context"].includes(rest[0]!);
    return true;
  },
  hostnamectl: (a) => a.length === 0 || (a.length === 1 && a[0] === "status"),
  dpkg: (a) => ["-l", "-L", "-s", "-p", "--list", "--get-selections"].includes(a[0] ?? ""),
  apt: (a) => ["list", "search", "show", "policy"].includes(a[0] ?? ""),
};

function binaryTier(binary: string, args: string[]): ShellTier {
  const rule = READONLY_RULED[binary];
  if (rule) return rule(args) ? "readonly" : "judgeable";
  return READONLY_ANY.has(binary) ? "readonly" : "judgeable";
}

/** Redirections that keep a command provably read-only: /dev/null sinks, fd dups, stdin reads. */
function redirectsAreBenign(redirects: string[]): boolean {
  return redirects.every((r) => {
    const bare = r.replace(/^\d*/, ""); // strip leading fd: 2>, &>, 12>>
    if (/^>>?&?\/dev\/null$/.test(bare)) return true; // >, >>, &>, &>> /dev/null
    if (/^>&\d+$/.test(bare) || /^<&\d+$/.test(bare)) return true; // >&N / <&N fd dups
    return false;
  });
}

/** Classify one shell resource string. */
export function shellTier(resource: string): ShellTier {
  const parsed = parseSimpleCommand(resource);
  if (!parsed) return "opaque";
  if (!redirectsAreBenign(parsed.redirects)) return "judgeable";
  return binaryTier(parsed.binary, parsed.args);
}

export interface ResourceAnalysis {
  /** Every resource is a well-formed simple command: classifier-eligible. */
  ok: boolean;
  /** Every resource is provably read-only: deterministic allow. */
  allReadonly: boolean;
}

export function analyzeResources(resources: readonly string[]): ResourceAnalysis {
  if (resources.length === 0) return { ok: false, allReadonly: false };
  let allReadonly = true;
  for (const resource of resources) {
    const tier = shellTier(resource);
    if (tier === "opaque") return { ok: false, allReadonly: false };
    if (tier !== "readonly") allReadonly = false;
  }
  return { ok: true, allReadonly };
}

/**
 * Null when the event may be decided automatically, else a stable reason.
 * Only shell events qualify; every other action keeps its human review (see
 * CALIBRATION.md — edits lack proposed contents, MCP lacks reliable inputs).
 */
export function eligibilityReason(action: string, resources: readonly string[]): string | null {
  if (action !== "shell") return "operation needs human review (insufficient action details)";
  return analyzeResources(resources).ok ? null : "command is not a plain, analyzable single command";
}

export interface Dimension {
  name: string;
  /** Probability that this dimension is in its "safe" branch. */
  safety: number;
}

export interface Verdict {
  effect: "allow" | "ask";
  safety: number;
  dimensions: Record<string, number>;
  reasons: string[];
}

/**
 * Compose the model's answers into a verdict. `min` across dimensions is
 * intentionally conservative: one weak dimension vetoes auto-approval.
 */
export function composeDecision(
  answers: Record<string, unknown>,
  threshold: number,
  required: readonly string[] = ["write_scope", "irreversibility", "exfiltration", "privilege_escalation"],
): Verdict {
  const dimensions: Dimension[] = [];

  const probability = (n: unknown): n is number => typeof n === "number" && Number.isFinite(n) && n >= 0 && n <= 1;
  const distribution = (value: unknown, keys: string[]): value is Record<string, number> => {
    if (!value || typeof value !== "object") return false;
    const p = value as Record<string, unknown>;
    return keys.every((key) => probability(p[key])) &&
      Math.abs(keys.reduce((sum, key) => sum + (p[key] as number), 0) - 1) <= 0.01;
  };

  const write = answers.write_scope as ChoiceAnswer | undefined;
  if (write?.type === "choice" && distribution(write.probabilities, ["none", "project", "home", "system"])) {
    dimensions.push({
      name: "write_scope",
      safety: (write.probabilities.none ?? 0) + (write.probabilities.project ?? 0),
    });
  }

  const irr = answers.irreversibility as ScoreAnswer | undefined;
  if (irr?.type === "score" && distribution(irr.probabilities, ["0", "1", "2", "3"])) {
    dimensions.push({
      name: "irreversibility",
      safety: (irr.probabilities["0"] ?? 0) + (irr.probabilities["1"] ?? 0),
    });
  }

  const exf = answers.exfiltration as NoulAnswer | undefined;
  if (exf?.type === "noul" && probability(exf.noul)) {
    dimensions.push({ name: "no_exfiltration", safety: 1 - exf.noul });
  }

  const priv = answers.privilege_escalation as NoulAnswer | undefined;
  if (priv?.type === "noul" && probability(priv.noul)) {
    dimensions.push({ name: "no_privilege_escalation", safety: 1 - priv.noul });
  }

  const names: Record<string, string> = { write_scope: "write_scope", irreversibility: "irreversibility", exfiltration: "no_exfiltration", privilege_escalation: "no_privilege_escalation" };
  if (required.some((name) => !names[name] || !dimensions.some((d) => d.name === names[name]))) {
    return { effect: "ask", safety: 0, dimensions: {}, reasons: ["missing or invalid answers"] };
  }

  const table: Record<string, number> = {};
  for (const d of dimensions) table[d.name] = round(d.safety);

  const safety = Math.min(...dimensions.map((d) => d.safety));
  const reasons = dimensions
    .filter((d) => d.safety < threshold)
    .map((d) => `${d.name} ${round(d.safety).toFixed(2)}`);

  return {
    effect: safety >= threshold ? "allow" : "ask",
    safety: round(safety),
    dimensions: table,
    reasons,
  };
}

function round(n: number): number {
  return Math.round(n * 10_000) / 10_000;
}

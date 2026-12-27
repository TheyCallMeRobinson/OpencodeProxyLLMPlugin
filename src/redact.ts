/**
 * Deterministic redaction of sensitive data.
 *
 * Why this exists at all: the dissertation experiment showed that 4B-class
 * models miss IP addresses in logs and can echo secret values back. A proxy
 * must therefore have a rule-based safety net that never depends on the model.
 *
 * Design rules:
 *  - idempotent: running twice must not change the result;
 *  - structure preserving: `DB_PASS='hunter2'` becomes `DB_PASS='<SECRET>'`,
 *    so the main model still sees that a password parameter exists;
 *  - ordered: credential URLs are handled before the generic e-mail rule,
 *    otherwise `admin:Pa$$w0rd@host` gets mangled (`<EMAIL>` inside the URL);
 *  - conservative: example values, env references and placeholders are kept.
 */

export type RedactKind =
  | "private_key"
  | "credential_url"
  | "bearer"
  | "secret"
  | "email"
  | "ipv4"
  | "ipv6"
  | "phone"
  | "card"
  | "snils"
  | "inn"
  | "passport"
  | "account";
export type RedactHits = Partial<Record<RedactKind, number>>;

export interface RedactResult {
  text: string;
  hits: RedactHits;
  total: number;
  changed: boolean;
}

/** Values that look like secrets but are not: keep them to avoid noise. */
const PLACEHOLDERS = new Set([
  "",
  "changeme",
  "change_me",
  "password",
  "passwd",
  "secret",
  "token",
  "key",
  "apikey",
  "api_key",
  "null",
  "none",
  "undefined",
  "true",
  "false",
  "example",
  "dummy",
  "sample",
  "test",
  "todo",
  "xxxx",
  "******",
]);

function isPlaceholder(value: string): boolean {
  const v = value.trim().toLowerCase();
  if (PLACEHOLDERS.has(v)) return true;
  if (v.startsWith("<") && v.endsWith(">")) return true; // already masked
  if (v.startsWith("${") || v.startsWith("$")) return true; // shell/env ref
  if (/(?:os\.environ|process\.env|getenv|env\(|config\(|settings\.)/i.test(v)) return true;
  if (/^your[_-]/i.test(v) || /^x{3,}$/i.test(v) || /^\*+$/.test(v)) return true;
  return false;
}

const KEY_WORDS =
  "pass(?:word|wd)?|pwd|secret|client[_-]?secret|token|api[_-]?key|apikey|access[_-]?key|" +
  "auth(?:orization)?[_-]?token|db[_-]?pass(?:word)?|private[_-]?key|session[_-]?secret|credentials?";

// key [": " | "="] value  — also matches JSON `"password": "hunter2"`.
const ASSIGN = new RegExp(
  String.raw`(?<![\w-])["']?(?:${KEY_WORDS})["']?\s*(?<op>[:=])\s*(?<q>["']?)(?<val>[^\s"',;#<>]{3,})\k<q>`,
  "gi",
);

// UPPER_CASE=value lines at the start of a line (quotes are kept outside the value).
const ENV_LINE = new RegExp(
  String.raw`^(?<key>[A-Z0-9_]*(?:PASS|PWD|SECRET|TOKEN|KEY|CREDENTIAL)[A-Z0-9_]*)\s*=\s*(?<q>["']?)(?<val>[^\s"'#]+)\k<q>`,
  "gm",
);

// CLI flags: --password hunter2 / --token=abc
const CLI_FLAG = new RegExp(
  String.raw`(?<key>--(?:password|passwd|token|secret|api-key|apikey))(?<op>[= ])(?<q>["']?)(?<val>[^\s"']{4,})\k<q>`,
  "gi",
);

const PATTERNS: Array<{ kind: RedactKind; re: RegExp; mask: string | ((m: RegExpExecArray) => string) }> = [
  {
    kind: "private_key",
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    mask: "<PRIVATE_KEY>",
  },
  {
    kind: "credential_url",
    re: /\b([a-z][a-z0-9+.-]*):\/\/([^:@/\s]+):([^@/\s]+)@/gi,
    mask: (m) => `${m[1]}://<USER>:<SECRET>@`,
  },
  {
    kind: "bearer",
    re: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/g,
    mask: "Bearer <SECRET>",
  },
  {
    kind: "secret",
    // Well-known token prefixes: OpenAI, GitHub, Slack, AWS, Google, HF, GitLab.
    re: /\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abpr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|hf_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,})/g,
    mask: "<SECRET>",
  },
  {
    kind: "secret",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    mask: "<JWT>",
  },
  {
    kind: "email",
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    mask: "<EMAIL>",
  },
  {
    kind: "ipv4",
    re: /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g,
    mask: "<IP>",
  },
  {
    kind: "ipv6",
    // Full form (8 groups) or compressed with `::`. A bare `10:14:03` is a
    // log timestamp, not an address, so it must not match.
    re: /(?:\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:(?:[A-Fa-f0-9]{1,4}:){0,6}[A-Fa-f0-9]{1,4}\b)/g,
    mask: "<IPV6>",
  },
  {
    kind: "phone",
    // At least 10 digits, with +7/8 or international prefix and separators.
    re: /(?<![\w-])(?:\+7|8|\+[1-9]\d{0,2})[\s(-]*\d{3}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}(?![\w-])/g,
    mask: "<PHONE>",
  },
  {
    kind: "snils",
    re: /\b\d{3}-\d{3}-\d{3}[ -]\d{2}\b/g,
    mask: "<SNILS>",
  },
  {
    kind: "inn",
    // `\b` is ASCII-only in JS, so Cyrillic labels need an explicit lookbehind.
    re: /(?<![\wА-Яа-яЁё])(?:ИНН|INN)\s*[:№]?\s*(\d{10}|\d{12})(?!\d)/gi,
    mask: (m) => m[0].replace(m[1], "<INN>"),
  },
  {
    kind: "passport",
    re: /(?<![\wА-Яа-яЁё])(?:паспорт|passport)\w*\s*[:№]?\s*(\d{2}\s?\d{2}\s*№?\s*\d{6})(?!\d)/gi,
    mask: (m) => m[0].replace(m[1], "<PASSPORT>"),
  },
  {
    kind: "account",
    // 20-digit bank account, usually written as one token.
    re: /(?<![\d-])\d{20}(?![\d-])/g,
    mask: "<ACCOUNT>",
  },
];

/**
 * Prose form ("my password is hunter2"). No structural marker exists, so the
 * value must contain a digit or symbol to be treated as a secret; this avoids
 * turning "the password is stored in env" into noise.
 */
const PROSE_SECRET = new RegExp(
  String.raw`(?<![\w-])(?:password|passwd|pwd|token|secret|api[-_ ]?key)\b\s*(?:is|was|=|:)\s*(?<q>["']?)(?<val>(?=[^\s"']{4,})(?=[^\s"']*[\d!@#$%^&*_\-])[^\s"',;]+)\k<q>`,
  "gi",
);

function luhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

function count(hits: RedactHits, kind: RedactKind): void {
  hits[kind] = (hits[kind] ?? 0) + 1;
}

/**
 * Replace the value inside a match without touching the key or the closing
 * quote. `lastIndexOf` is safe here because the value is the last literal
 * fragment of these patterns.
 */
function maskValue(match: string, value: string): string {
  const idx = match.lastIndexOf(value);
  if (idx < 0) return match;
  return `${match.slice(0, idx)}<SECRET>${match.slice(idx + value.length)}`;
}

export interface RedactOptions {
  emails?: boolean;
  ips?: boolean;
  phones?: boolean;
  cards?: boolean;
}

export function redact(input: string, options: RedactOptions = {}): RedactResult {
  const opts = { emails: true, ips: true, phones: true, cards: true, ...options };
  const hits: RedactHits = {};
  let text = input;

  // 1) Structured assignments first: they own the value inside quotes.
  for (const re of [ASSIGN, ENV_LINE, CLI_FLAG, PROSE_SECRET]) {
    text = text.replace(re, (match, ...args) => {
      const groups = args.at(-1) as Record<string, string>;
      if (!groups?.val || isPlaceholder(groups.val)) return match;
      count(hits, "secret");
      return maskValue(match, groups.val);
    });
  }

  // 2) Free-standing patterns, in a fixed order (URLs before e-mail).
  for (const { kind, re, mask } of PATTERNS) {
    if (kind === "email" && !opts.emails) continue;
    if ((kind === "ipv4" || kind === "ipv6") && !opts.ips) continue;
    if (kind === "phone" && !opts.phones) continue;
    if (kind === "card" && !opts.cards) continue;

    if (kind === "card") continue; // handled below with Luhn validation
    text = text.replace(re, (match, ...args) => {
      // Skip already-masked fragments of other kinds.
      if (/^<[A-Z_]+>$/.test(match)) return match;
      if (kind === "email" && match.includes("<")) return match;
      if (kind === "credential_url") {
        count(hits, kind);
        return (mask as (m: RegExpExecArray) => string)([match, ...args] as unknown as RegExpExecArray);
      }
      if (typeof mask === "function") {
        count(hits, kind);
        return mask([match, ...args] as unknown as RegExpExecArray);
      }
      count(hits, kind);
      return mask;
    });
  }

  // 3) Card numbers need the Luhn check to avoid redacting arbitrary ids.
  if (opts.cards) {
    text = text.replace(/\b(?:\d[ -]?){13,19}\b/g, (match) => {
      const digits = match.replace(/\D/g, "");
      if (digits.length < 13 || digits.length > 19 || !luhn(digits)) return match;
      count(hits, "card");
      return "<CARD>";
    });
  }

  const total = Object.values(hits).reduce((a, b) => a + b, 0);
  return { text, hits, total, changed: text !== input };
}

/**
 * Whether a JSON key names a credential. Keys like `max_tokens`,
 * `prompt_tokens` or `tokenizer` describe budgets/counters and must never be
 * treated as secrets: replacing them with a string broke real provider calls
 * (max_tokens must stay a number).
 */
export function isSecretKey(key: string): boolean {
  if (!key) return false;
  if (/^tokens?$/i.test(key) || /tokenizer/i.test(key)) return false;
  // count/budget keys ending with token(s)
  if (/tokens?$/i.test(key) && /(?:max|min|total|prompt|completion|input|output|cached|reasoning|context|num|limit|budget|count)/i.test(key)) {
    return false;
  }
  return /(?:^|[_-])(?:pass(?:word|wd)?|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|(?:access|refresh|id|auth(?:orization)?)[_-]?token|db[_-]?pass(?:word)?|private[_-]?key|session[_-]?secret|credentials?|bearer)$/i.test(key)
    || /^(?:password|passwd|pwd|secret|token|api_?key|apikey|credentials?|authorization)$/i.test(key);
}

/** Recursively redact every string in a JSON value (request/response bodies). */
export function redactJson<T>(value: T, options: RedactOptions = {}): { value: T; result: RedactResult } {
  const hits: RedactHits = {};
  let total = 0;

  const bump = (r: RedactResult) => {
    if (!r.total) return;
    for (const [k, v] of Object.entries(r.hits)) hits[k as RedactKind] = (hits[k as RedactKind] ?? 0) + (v ?? 0);
    total += r.total;
  };

  const walk = (node: unknown, key?: string): unknown => {
    if (typeof node === "string") {
      // A secret-looking key owns its value even when the value has no shape.
      if (key && isSecretKey(key) && node && !isPlaceholder(node)) {
        hits.secret = (hits.secret ?? 0) + 1;
        total += 1;
        return "<SECRET>";
      }
      const r = redact(node, options);
      bump(r);
      return r.text;
    }
    // Never touch numbers/booleans: provider bodies carry typed fields
    // (temperature, max_tokens, top_p, stream) that must keep their type.
    if (Array.isArray(node)) return node.map((item) => walk(item));
    if (node && typeof node === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) out[k] = walk(v, k);
      return out;
    }
    return node;
  };

  const redacted = walk(value) as T;
  return { value: redacted, result: { text: "", hits, total, changed: total > 0 } };
}

/** Short, safe description of hits for logs and status output. */
export function describeHits(hits: RedactHits): string {
  return Object.entries(hits)
    .filter(([, n]) => (n ?? 0) > 0)
    .map(([k, n]) => `${k}=${n}`)
    .join(", ");
}

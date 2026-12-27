/**
 * Configuration for the local-LLM proxy plugin.
 *
 * Values come from three layers, later layers win:
 *   1. built-in defaults;
 *   2. `options` of the plugin entry in opencode.json(c);
 *   3. `PROXY_LLM_*` environment variables.
 *
 * Invalid values never throw: the plugin logs a warning and falls back to the
 * default, so a typo cannot lock the user out of their editor.
 */

export type ProxyMode = "off" | "redact" | "balanced" | "aggressive";
export type LocalProtocol = "ollama" | "openai";
/**
 * Who decides what is sensitive:
 *  - "rules": only deterministic regex/parser rules (v1 behaviour);
 *  - "llm": the local model decides; rules are only a fallback when it fails;
 *  - "hybrid": the local model finds semantic sensitive data, rules also mask
 *    known formats (default in this branch).
 */
export type PiiDetection = "rules" | "llm" | "hybrid";

export interface LocalModelConfig {
  /** Ollama: `http://127.0.0.1:11434`; OpenAI-compatible: `http://host:port/v1`. */
  baseURL: string;
  protocol: LocalProtocol;
  /** Model name exactly as the runtime reports it. */
  model: string;
  apiKey?: string;
  numCtx: number;
  temperature: number;
  timeoutMs: number;
  keepAlive: string;
  /** Extra models to expose through the auto-registered provider. */
  models: string[];
}

export interface ProxyConfig {
  enabled: boolean;
  mode: ProxyMode;
  /** Provider ids to intercept. `*` means every provider except the local one. */
  intercept: string[];
  /** Providers that are already local and must not be proxied again. */
  excludeProviders: string[];
  /** Model ids (`provider/model` or plain id) that are never intercepted. */
  excludeModels: string[];
  local: LocalModelConfig;
  /** Register an OpenAI-compatible provider for the local model. */
  registerProvider: boolean;
  providerID: string;
  /**
   * Context window advertised to OpenCode for the local provider. It can be
   * larger than `local.numCtx` (the runtime KV budget): the proxy only sends
   * short, self-contained requests to the local model.
   */
  providerContextLimit: number;
  /** Let the local model serve a request itself when it is confident. */
  answerLocally: boolean;
  /** Generate session titles with the local model instead of a paid one. */
  titleLocally: boolean;
  /** Minimum confidence (0..1) for a local answer. */
  localConfidence: number;
  /** Do not run the local model at all on prompts shorter than this. */
  minCharsForCompression: number;
  /** Keep the rewrite only if it is at most this share of the original. */
  compressTargetRatio: number;
  /** Redact the raw JSON request body as a last line of defence. */
  guardHttpBody: boolean;
  /** Deterministic PII/secret redaction. */
  redactSecrets: boolean;
  /** Who decides what counts as sensitive data (rules | llm | hybrid). */
  piiDetection: PiiDetection;
  /** Max characters of recent messages sent to the local sensitivity check. */
  sensitivityMaxChars: number;
  /** Size of one chunk for the sensitivity LLM call. */
  sensitivityChunkChars: number;
  /** Max chunks per request. */
  sensitivityMaxChunks: number;
  /** How many latest messages to scan with the local sensitivity model. */
  sensitivityMessages: number;
  /** Remove tool schemas when a request is served by the local model. */
  stripToolsWhenLocal: boolean;
  /** Expose proxy tools to the model. */
  tools: boolean;
  logLevel: "silent" | "info" | "debug";
}

const DEFAULTS: ProxyConfig = {
  enabled: true,
  mode: "balanced",
  intercept: ["*"],
  excludeProviders: ["ollama", "lmstudio", "llamacpp", "vllm"],
  excludeModels: [],
  local: {
    baseURL: "http://127.0.0.1:11434",
    protocol: "ollama",
    model: "qwen3:4b-instruct-2507-q4_K_M",
    numCtx: 8192,
    temperature: 0,
    timeoutMs: 20_000,
    keepAlive: "30m",
    models: [],
  },
  registerProvider: true,
  providerID: "local-proxy",
  providerContextLimit: 32768,
  answerLocally: true,
  titleLocally: true,
  localConfidence: 0.7,
  minCharsForCompression: 400,
  compressTargetRatio: 0.6,
  guardHttpBody: true,
  redactSecrets: true,
  piiDetection: "hybrid",
  sensitivityMaxChars: 4000,
  sensitivityChunkChars: 2500,
  sensitivityMaxChunks: 4,
  sensitivityMessages: 3,
  stripToolsWhenLocal: true,
  tools: true,
  logLevel: "info",
};

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function bool(value: unknown, fallback: boolean): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const v = value.trim().toLowerCase();
    if (["1", "true", "yes", "on"].includes(v)) return true;
    if (["0", "false", "no", "off"].includes(v)) return false;
  }
  return fallback;
}

function num(value: unknown, fallback: number, min: number, max: number): number {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function str(value: unknown, fallback: string): string {
  return typeof value === "string" && value.trim() ? value.trim() : fallback;
}

function list(value: unknown, fallback: string[]): string[] {
  if (Array.isArray(value)) {
    // An explicit empty array is meaningful ("exclude nothing").
    return value.filter((v): v is string => typeof v === "string").map((v) => v.trim()).filter(Boolean);
  }
  if (typeof value === "string" && value.trim()) {
    return value.split(",").map((v) => v.trim()).filter(Boolean);
  }
  return fallback;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value)
    ? (value as T)
    : fallback;
}

/** Build the effective config. `options` is `ctx.options`, env is `process.env`. */
export function resolveConfig(
  options: Readonly<Record<string, unknown>> = {},
  env: NodeJS.ProcessEnv = process.env,
): ProxyConfig {
  const o = asRecord(options);
  const local = asRecord(o.local);

  const envBase = env.PROXY_LLM_BASE_URL;
  const envModel = env.PROXY_LLM_MODEL;
  const envProtocol = env.PROXY_LLM_PROTOCOL;

  const protocol = oneOf<LocalProtocol>(
    envProtocol ?? local.protocol,
    ["ollama", "openai"],
    DEFAULTS.local.protocol,
  );

  // For OpenAI-compatible servers the API lives under /v1; normalize so users
  // can paste either form.
  let baseURL = str(envBase ?? local.baseURL, DEFAULTS.local.baseURL).replace(/\/+$/, "");
  if (protocol === "openai" && !/\/v\d+$/.test(baseURL)) baseURL += "/v1";

  return {
    enabled: bool(env.PROXY_LLM_ENABLED ?? o.enabled, DEFAULTS.enabled),
    mode: oneOf<ProxyMode>(env.PROXY_LLM_MODE ?? o.mode, ["off", "redact", "balanced", "aggressive"], DEFAULTS.mode),
    intercept: list(o.intercept, DEFAULTS.intercept),
    excludeProviders: list(o.excludeProviders, DEFAULTS.excludeProviders),
    excludeModels: list(o.excludeModels, DEFAULTS.excludeModels),
    local: {
      baseURL,
      protocol,
      model: str(envModel ?? local.model, DEFAULTS.local.model),
      apiKey: typeof local.apiKey === "string" ? local.apiKey : undefined,
      numCtx: num(env.PROXY_LLM_NUM_CTX ?? local.numCtx, DEFAULTS.local.numCtx, 512, 1_048_576),
      temperature: num(local.temperature, DEFAULTS.local.temperature, 0, 2),
      timeoutMs: num(env.PROXY_LLM_TIMEOUT_MS ?? local.timeoutMs, DEFAULTS.local.timeoutMs, 1_000, 600_000),
      keepAlive: str(local.keepAlive, DEFAULTS.local.keepAlive),
      models: list(local.models, []),
    },
    registerProvider: bool(o.registerProvider, DEFAULTS.registerProvider),
    providerID: str(o.providerID, DEFAULTS.providerID),
    providerContextLimit: num(o.providerContextLimit, DEFAULTS.providerContextLimit, 2_048, 1_048_576),
    answerLocally: bool(env.PROXY_LLM_ANSWER_LOCALLY ?? o.answerLocally, DEFAULTS.answerLocally),
    titleLocally: bool(o.titleLocally, DEFAULTS.titleLocally),
    localConfidence: num(o.localConfidence, DEFAULTS.localConfidence, 0, 1),
    minCharsForCompression: num(o.minCharsForCompression, DEFAULTS.minCharsForCompression, 0, 1_000_000),
    compressTargetRatio: num(o.compressTargetRatio, DEFAULTS.compressTargetRatio, 0.1, 1),
    guardHttpBody: bool(o.guardHttpBody, DEFAULTS.guardHttpBody),
    redactSecrets: bool(o.redactSecrets, DEFAULTS.redactSecrets),
    piiDetection: oneOf<PiiDetection>(
      env.PROXY_LLM_PII_DETECTION ?? o.piiDetection,
      ["rules", "llm", "hybrid"],
      DEFAULTS.piiDetection,
    ),
    sensitivityMaxChars: num(env.PROXY_LLM_SENSITIVITY_MAX_CHARS ?? o.sensitivityMaxChars, DEFAULTS.sensitivityMaxChars, 200, 50_000),
    sensitivityChunkChars: num(o.sensitivityChunkChars, DEFAULTS.sensitivityChunkChars, 200, 12_000),
    sensitivityMaxChunks: num(o.sensitivityMaxChunks, DEFAULTS.sensitivityMaxChunks, 1, 32),
    sensitivityMessages: num(o.sensitivityMessages, DEFAULTS.sensitivityMessages, 1, 20),
    stripToolsWhenLocal: bool(o.stripToolsWhenLocal, DEFAULTS.stripToolsWhenLocal),
    tools: bool(o.tools, DEFAULTS.tools),
    logLevel: oneOf(env.PROXY_LLM_LOG_LEVEL ?? o.logLevel, ["silent", "info", "debug"], DEFAULTS.logLevel),
  };
}

/** True when the given provider/model is in scope for the proxy. */
export function shouldIntercept(
  config: ProxyConfig,
  providerID: string,
  modelID: string | undefined,
): boolean {
  if (!config.enabled || config.mode === "off") return false;
  if (providerID === config.providerID) return false;
  if (config.excludeProviders.includes(providerID)) return false;
  const ref = modelID ? `${providerID}/${modelID}` : providerID;
  if (config.excludeModels.some((e) => e === ref || e === modelID)) return false;
  if (config.intercept.includes("*")) return true;
  return config.intercept.some((p) => p === providerID || ref.startsWith(`${p}/`));
}

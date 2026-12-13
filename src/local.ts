/**
 * Minimal client for a local model.
 *
 * Supports Ollama's native API and any OpenAI-compatible endpoint. The proxy
 * must never take the editor down, so every failure becomes `null` and the
 * caller falls back to deterministic behaviour.
 *
 * Calls are serialized: a second concurrent request would either load a copy
 * of the model or compete for the same GPU/KV cache, which on an 8 GB laptop
 * is exactly how you get a 30-second stall.
 */

import type { LocalModelConfig } from "./config.ts";

export interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface ChatRequest {
  messages: ChatMessage[];
  maxTokens?: number;
  temperature?: number;
  /** Ask the runtime for JSON output when it supports that. */
  json?: boolean;
  timeoutMs?: number;
}

export interface ChatResponse {
  text: string;
  latencyMs: number;
  model: string;
}

export interface LocalModelStats {
  calls: number;
  failures: number;
  lastLatencyMs: number;
  lastError?: string;
}

type Logger = (level: "info" | "debug" | "warn", message: string) => void;

/** Extract the first JSON object from a model reply, tolerating code fences. */
export function parseJsonLoose(text: string): unknown {
  const trimmed = text.trim().replace(/^```(?:json)?/i, "").replace(/```$/, "").trim();
  try {
    return JSON.parse(trimmed);
  } catch {
    // fall through
  }
  const start = trimmed.indexOf("{");
  const end = trimmed.lastIndexOf("}");
  if (start >= 0 && end > start) {
    try {
      return JSON.parse(trimmed.slice(start, end + 1));
    } catch {
      return undefined;
    }
  }
  return undefined;
}

export class LocalModel {
  private readonly cfg: LocalModelConfig;
  private readonly log: Logger;
  private readonly signal: AbortSignal | undefined;
  private queue: Promise<unknown> = Promise.resolve();
  readonly stats: LocalModelStats = { calls: 0, failures: 0, lastLatencyMs: 0 };
  private healthy: boolean | undefined;
  private lastHealthCheck = 0;

  constructor(cfg: LocalModelConfig, log: Logger, signal?: AbortSignal) {
    this.cfg = cfg;
    this.log = log;
    this.signal = signal;
  }

  get model(): string {
    return this.cfg.model;
  }

  /** Ask the runtime whether it is up. Result is cached for 15 seconds. */
  async available(): Promise<boolean> {
    const now = Date.now();
    if (this.healthy !== undefined && now - this.lastHealthCheck < 15_000) return this.healthy;
    this.lastHealthCheck = now;
    const url =
      this.cfg.protocol === "ollama"
        ? `${this.cfg.baseURL}/api/tags`
        : `${this.cfg.baseURL}/models`;
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(1_500) });
      this.healthy = res.ok;
      if (!res.ok) this.log("warn", `local model endpoint returned ${res.status}`);
    } catch (error) {
      this.healthy = false;
      this.log("warn", `local model is unreachable at ${this.cfg.baseURL}: ${String(error)}`);
    }
    return this.healthy;
  }

  /** Serialized chat call. Returns `null` on any failure. */
  async chat(request: ChatRequest): Promise<ChatResponse | null> {
    const run = () => this.chatUnlocked(request);
    const next = this.queue.then(run, run);
    // Keep the chain alive even when a call fails.
    this.queue = next.catch(() => undefined);
    return next;
  }

  private async chatUnlocked(request: ChatRequest): Promise<ChatResponse | null> {
    const timeout = request.timeoutMs ?? this.cfg.timeoutMs;
    const started = Date.now();
    try {
      const text =
        this.cfg.protocol === "ollama"
          ? await this.callOllama(request, timeout)
          : await this.callOpenAI(request, timeout);
      const latencyMs = Date.now() - started;
      this.stats.calls += 1;
      this.stats.lastLatencyMs = latencyMs;
      this.log("debug", `local call ok in ${latencyMs} ms (${text.length} chars)`);
      return { text, latencyMs, model: this.cfg.model };
    } catch (error) {
      this.stats.calls += 1;
      this.stats.failures += 1;
      this.stats.lastError = String(error);
      this.log("warn", `local call failed: ${String(error)}`);
      return null;
    }
  }

  private timeoutSignal(timeout: number): AbortSignal {
    const signals = [AbortSignal.timeout(timeout)];
    if (this.signal) signals.push(this.signal);
    return AbortSignal.any(signals);
  }

  private async callOllama(request: ChatRequest, timeout: number): Promise<string> {
    const body = {
      model: this.cfg.model,
      messages: request.messages,
      stream: false,
      keep_alive: this.cfg.keepAlive,
      ...(request.json ? { format: "json" } : {}),
      options: {
        temperature: request.temperature ?? this.cfg.temperature,
        seed: 42,
        num_ctx: this.cfg.numCtx,
        num_predict: request.maxTokens ?? 512,
      },
    };
    const res = await fetch(`${this.cfg.baseURL}/api/chat`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: this.timeoutSignal(timeout),
    });
    if (!res.ok) throw new Error(`ollama ${res.status}: ${(await res.text()).slice(0, 200)}`);
    const data = (await res.json()) as { message?: { content?: string } };
    return data.message?.content ?? "";
  }

  private async callOpenAI(request: ChatRequest, timeout: number): Promise<string> {
    const body = {
      model: this.cfg.model,
      messages: request.messages,
      stream: false,
      temperature: request.temperature ?? this.cfg.temperature,
      seed: 42,
      max_tokens: request.maxTokens ?? 512,
      ...(request.json ? { response_format: { type: "json_object" } } : {}),
    };
    const res = await fetch(`${this.cfg.baseURL}/chat/completions`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(this.cfg.apiKey ? { authorization: `Bearer ${this.cfg.apiKey}` } : {}),
      },
      body: JSON.stringify(body),
      signal: this.timeoutSignal(timeout),
    });
    if (!res.ok) throw new Error(`openai-compatible ${res.status}: ${(await res.text()).slice(0, 200)}`);
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    return data.choices?.[0]?.message?.content ?? "";
  }
}

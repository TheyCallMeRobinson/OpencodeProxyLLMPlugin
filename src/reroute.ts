/**
 * Translate an outgoing provider request into an OpenAI-compatible chat request
 * for the local model (Ollama /v1/chat/completions).
 *
 * OpenCode's `model.resolve` hook cannot switch providers ("A model from
 * another provider fails as unavailable"), so a local answer is implemented as
 * a transparent reroute at the HTTP layer: the harness still talks to the
 * selected provider, but the request never leaves the machine.
 */

/** Plain text of a message content: string or an array of text parts only. */
function contentText(content: unknown): string | undefined {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    if (content.length === 0) return "";
    const parts: string[] = [];
    for (const part of content) {
      if (!part || typeof part !== "object") return undefined;
      const p = part as Record<string, unknown>;
      if (p.type !== "text" || typeof p.text !== "string") return undefined; // media / tool parts
      parts.push(p.text);
    }
    return parts.join("\n");
  }
  return undefined;
}

export interface LocalRerouteOptions {
  model: string;
  /** Replace the original system prompt (used for local primary answers). */
  systemOverride?: string;
}

/**
 * Build an OpenAI chat-completions body for the local model, or `undefined`
 * when the request cannot be translated safely (tools, tool results, media).
 */
export function buildLocalBody(body: unknown, options: LocalRerouteOptions): Record<string, unknown> | undefined {
  if (!body || typeof body !== "object") return undefined;
  const src = body as Record<string, unknown>;
  if (!Array.isArray(src.messages)) return undefined;

  const systemParts: string[] = [];
  const topSystem = contentText(src.system); // Anthropic-style top-level system
  if (topSystem) systemParts.push(topSystem);

  const messages: Array<{ role: string; content: string }> = [];
  for (const raw of src.messages) {
    if (!raw || typeof raw !== "object") return undefined;
    const message = raw as Record<string, unknown>;
    const role = message.role;
    if (role !== "user" && role !== "assistant" && role !== "system") return undefined;
    if (Array.isArray(message.tool_calls) && message.tool_calls.length > 0) return undefined;
    const text = contentText(message.content);
    if (text === undefined) return undefined;
    if (role === "system") {
      systemParts.push(text);
      continue;
    }
    messages.push({ role, content: text });
  }
  if (!messages.some((m) => m.role === "user")) return undefined;

  const systemText = options.systemOverride ?? systemParts.join("\n\n");
  if (systemText) messages.unshift({ role: "system", content: systemText });

  const out: Record<string, unknown> = {
    model: options.model,
    messages,
    stream: Boolean(src.stream),
  };
  if (typeof src.max_tokens === "number") out.max_tokens = src.max_tokens;
  else if (typeof src.max_completion_tokens === "number") out.max_tokens = src.max_completion_tokens;
  if (typeof src.temperature === "number") out.temperature = src.temperature;
  return out;
}

/** Chat-completions endpoint for the configured local base URL. */
export function localChatEndpoint(baseURL: string): string {
  const base = baseURL.replace(/\/+$/, "");
  return /\/v1$/.test(base) ? `${base}/chat/completions` : `${base}/v1/chat/completions`;
}

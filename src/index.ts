/**
 * OpenCode proxy plugin — a local model in front of a paid provider.
 *
 * Flow (see README for the diagram):
 *   1. the harness admits a user prompt;
 *   2. before the request is resolved, the local model classifies it and may
 *      decide that it can answer alone;
 *   3. before the request is dispatched, the local model condenses it and
 *      deterministic rules redact secrets;
 *   4. a paid model receives only the cleaned, condensed request.
 *
 * Everything degrades gracefully: if the local model is down, the request is
 * still redacted and forwarded.
 */

import { Model, Plugin, Provider } from "@opencode/plugin";
import { appendFileSync } from "node:fs";
import { resolveConfig, shouldIntercept, type ProxyConfig } from "./config.ts";
import { LocalModel } from "./local.ts";
import { decide, enrichAnswer, estimateTokens, type Plan } from "./policy.ts";
import { describeHits, redact, redactJson } from "./redact.ts";
import { buildLocalBody, localChatEndpoint } from "./reroute.ts";
import { applySensitiveItems, detectSensitive, redactTextWithPolicy, type SensitiveItem } from "./sensitivity.ts";
import { ProxyState } from "./state.ts";

type Level = "info" | "debug" | "warn";

const SYSTEM_NOTE =
  "The user request below was condensed by a local proxy before reaching you. " +
  "All identifiers, numbers and file paths were preserved. " +
  "If a detail is missing and matters, ask for it instead of guessing.";

const LOCAL_NOTE =
  "You are currently serving as the local fallback of a coding harness. " +
  "Answer concisely and only from what you know. " +
  "If the request needs repository access, tools or fresh facts, say so briefly " +
  "and suggest switching to the main model with /proxy-escalate.";

/** Minimal system prompt for local requests: the full harness prompt is large
 *  and would not fit into a small on-device context window. */
const LOCAL_SYSTEM =
  "Ты — небольшая локальная модель внутри среды разработки. " +
  "Отвечай кратко и только из общих знаний, без выдуманных фактов. " +
  "Если для ответа нужен доступ к репозиторию, инструменты или свежие данные, " +
  "скажи об этом одним предложением и предложи переключиться на основную модель через /proxy-escalate.";

function fnv1a(text: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(36);
}

function textParts(message: any): Array<{ index: number; text: string }> {
  const content = message?.content;
  if (!Array.isArray(content)) return [];
  const parts: Array<{ index: number; text: string }> = [];
  content.forEach((part: any, index: number) => {
    if (part && part.type === "text" && typeof part.text === "string") {
      parts.push({ index, text: part.text });
    }
  });
  return parts;
}

function messageRole(message: any): string {
  return typeof message?.role === "string" ? message.role : "";
}

function collectMessagesText(messages: readonly any[]): string {
  return messages
    .map((m) => textParts(m).map((p) => p.text).join("\n"))
    .filter(Boolean)
    .join("\n");
}

export default Plugin.define({
  id: "opencode-proxy-llm",
  async setup(ctx) {
    const config: ProxyConfig = resolveConfig(ctx.options as Record<string, unknown>);

    const log = (level: Level, message: string) => {
      if (config.logLevel === "silent") return;
      if (level === "debug" && config.logLevel !== "debug") return;
      const line = `[proxy-llm] ${message}`;
      if (level === "warn") console.warn(line);
      else console.log(line);
      // Optional file trace: plugin stdout is not always visible in the
      // OpenCode server log, which makes setup problems hard to diagnose.
      const trace = process.env.PROXY_LLM_TRACE_FILE;
      if (trace) {
        try {
          appendFileSync(trace, `${new Date().toISOString()} ${level} ${message}\n`);
        } catch {
          // never fail because of tracing
        }
      }
    };
    log("info", "setup start");

    if (!config.enabled || config.mode === "off") {
      log("info", "disabled (enabled=false or mode=off)");
      return;
    }

    const abort = new AbortController();
    const local = new LocalModel(config.local, log, abort.signal);
    const state = new ProxyState(ctx.storage as any);
    await state.load();

    // Cache of classification results so that retries and repeated steps of
    // one turn do not call the local model again.
    const planCache = new Map<string, { plan: Plan; ts: number }>();
    const cacheKey = (sessionID: string, text: string) => `${sessionID}:${text.length}:${fnv1a(text)}`;
    const cacheGet = (key: string): Plan | undefined => {
      const hit = planCache.get(key);
      if (!hit) return undefined;
      if (Date.now() - hit.ts > 120_000) {
        planCache.delete(key);
        return undefined;
      }
      return hit.plan;
    };
    const cacheSet = (key: string, plan: Plan) => {
      if (planCache.size > 200) planCache.clear();
      planCache.set(key, { plan, ts: Date.now() });
    };

    // ---------------------------------------------------------------------
    // Local provider
    // ---------------------------------------------------------------------
    if (config.registerProvider) {
      try {
        await ctx.provider.transform((editor) => {
          if (editor.get(config.providerID)) return; // user manages it manually
          const providerID = config.providerID as any;
          const ids = [...new Set([config.local.model, ...config.local.models])];
          const models = ids.map((id) => {
            const base = Model.Info.default(providerID, id as any) as any;
            return {
              ...base,
              id,
              modelID: id,
              name: id,
              capabilities: { ...base.capabilities, tools: false, input: ["text"], output: ["text"] },
              cost: [],
              limit: { context: config.providerContextLimit, output: 4_096 },
            };
          });
          const baseURL = config.local.baseURL.endsWith("/v1")
            ? config.local.baseURL
            : `${config.local.baseURL}/v1`;
          editor.add({
            info: {
              ...(Provider.Info.empty(providerID) as any),
              name: "Local proxy model",
              activation: "enabled",
              package: "@opencode/ai/providers/openai-compatible",
              settings: {
                baseURL,
                ...(config.local.apiKey ? { apiKey: config.local.apiKey } : {}),
                timeout: false,
              },
            },
            models,
          } as any);
        });
        log("info", `provider "${config.providerID}" exposes model "${config.local.model}"`);
      } catch (error) {
        log("warn", `could not register local provider: ${String(error)}`);
      }
    }

    log("info", "provider stage done");

    // ---------------------------------------------------------------------
    // Redaction for outgoing requests (context, title, compaction, generate).
    //   piiDetection="rules"  — deterministic rules only;
    //   piiDetection="hybrid" — local LLM finds semantic sensitive data,
    //                           rules also mask known formats;
    //   piiDetection="llm"    — local LLM decides, rules only as fallback.
    // ---------------------------------------------------------------------
    const effectivePiiMode = () =>
      config.mode === "redact" || config.mode === "off" ? "rules" : config.piiDetection;

    const applyRulesToEvent = (event: any): void => {
      if (!config.redactSecrets) return;
      const hits: Record<string, number> = {};
      const redactText = (text: string): string => {
        const result = redact(text);
        if (result.total) {
          for (const [k, v] of Object.entries(result.hits)) hits[k] = (hits[k] ?? 0) + (v ?? 0);
        }
        return result.text;
      };

      if (Array.isArray(event.system)) {
        event.system = event.system.map((part: any) =>
          typeof part?.text === "string" ? { ...part, text: redactText(part.text) } : part);
      }
      if (Array.isArray(event.messages)) {
        event.messages = event.messages.map((message: any) => {
          const content = Array.isArray(message?.content)
            ? message.content.map((part: any) =>
                part && part.type === "text" && typeof part.text === "string"
                  ? { ...part, text: redactText(part.text) }
                  : part)
            : message?.content;
          return content === message?.content ? message : { ...message, content };
        });
      }

      if (Object.keys(hits).length) {
        state.recordSecrets(hits);
        log("debug", `redacted (rules) ${describeHits(hits)}`);
      }
    };

    // Small cache so the same text (e.g. title + primary request) is not sent
    // to the local sensitivity model twice within two minutes.
    const sensitivityCache = new Map<string, { items: SensitiveItem[]; ts: number }>();

    const applySensitivityToEvent = async (event: any): Promise<boolean> => {
      if (!config.redactSecrets) return true;
      if (!(await local.available())) return false;

      const msgs: any[] = Array.isArray(event.messages) ? event.messages : [];
      const budget = config.sensitivityMaxChars;
      let used = 0;
      let allOk = true;
      let anyCall = false;
      let totalLatency = 0;
      const hits: Record<string, number> = {};

      for (let mi = msgs.length - 1; mi >= 0 && msgs.length - mi <= config.sensitivityMessages; mi--) {
        if (used >= budget) break;
        const message = msgs[mi];
        if (!message || !Array.isArray(message.content)) continue;
        const parts = [...message.content];
        let changed = false;

        for (let pi = 0; pi < parts.length; pi++) {
          if (used >= budget) break;
          const part: any = parts[pi];
          if (!part || part.type !== "text" || typeof part.text !== "string" || !part.text.trim()) continue;

          const remaining = budget - used;
          const slice = part.text.slice(0, remaining);
          used += slice.length;

          const key = `${slice.length}:${fnv1a(slice)}`;
          let items: SensitiveItem[] | undefined;
          const cached = sensitivityCache.get(key);
          if (cached && Date.now() - cached.ts < 120_000) {
            items = cached.items;
          } else {
            anyCall = true;
            const res = await detectSensitive(slice, local, {
              chunkChars: config.sensitivityChunkChars,
              maxChunks: config.sensitivityMaxChunks,
            });
            totalLatency += res.latencyMs;
            if (res.ok) {
              items = res.items;
              sensitivityCache.set(key, { items, ts: Date.now() });
            } else {
              allOk = false;
            }
          }

          if (items && items.length) {
            const masked = applySensitiveItems(part.text, items);
            if (masked.total > 0) {
              parts[pi] = { ...part, text: masked.text };
              changed = true;
              for (const [k, v] of Object.entries(masked.hits)) hits[k] = (hits[k] ?? 0) + (v ?? 0);
            }
          }
        }

        if (changed) msgs[mi] = { ...message, content: parts };
      }

      if (anyCall) state.recordLocalCall(totalLatency, !allOk);
      if (Object.keys(hits).length) {
        const prefixed: Record<string, number> = {};
        for (const [k, v] of Object.entries(hits)) prefixed[`llm_${k}`] = v;
        state.recordSecrets(prefixed);
        log("debug", `redacted (llm) ${describeHits(hits as any)}`);
      }
      return allOk;
    };

    const applyRedaction = async (event: any): Promise<void> => {
      if (!config.redactSecrets) return;
      const piiMode = effectivePiiMode();
      if (piiMode === "rules") {
        applyRulesToEvent(event);
        return;
      }
      const llmOk = await applySensitivityToEvent(event);
      if (piiMode === "hybrid") {
        applyRulesToEvent(event);
        return;
      }
      // piiMode === "llm": rules only as a fallback if the local model failed
      if (!llmOk) {
        log("warn", "LLM sensitivity check failed → fallback to deterministic rules");
        applyRulesToEvent(event);
      }
    };

    // ---------------------------------------------------------------------
    // Hook 1: remember the admitted prompt.
    // ---------------------------------------------------------------------
    const promptHook = await ctx.session.hook("prompt", (event) => {
      const text = typeof event.prompt.text === "string" ? event.prompt.text : "";
      if (!text) return;
      state.setLastUserText(event.sessionID, text);
      state.setLocalRedirect(event.sessionID, false);
    });

    // ---------------------------------------------------------------------
    // Hook 2: route the request (local escape hatch or external model).
    // ---------------------------------------------------------------------
    const resolveHook = await ctx.session.hook("experimental.model.resolve", async (event) => {
      try {
        if (event.kind !== "primary") return;
        if (!shouldIntercept(config, event.model.providerID, event.model.id)) return;

        const sessionID = event.sessionID;
        const text = state.getLastUserText(sessionID);
        if (!text) return;

        const forcedRoute = state.takeForcedRoute(sessionID);
        const forcedExternal = state.takeForcedExternal(sessionID);

        // Tool-driven continuations resolve the model again for the same user
        // turn. Classify once: repeated plans would re-apply compression notes
        // and waste a local call.
        if (!forcedRoute && !forcedExternal && state.alreadyPlanned(sessionID, text)) return;

        let plan: Plan | undefined;
        const key = cacheKey(sessionID, text);
        if (forcedRoute === "local") {
          plan = {
            route: "local",
            action: "pass",
            confidence: 1,
            reason: "forced by user",
            source: "forced",
            latencyMs: 0,
          };
        } else if (forcedRoute === "external" || forcedExternal) {
          plan = {
            route: "external",
            action: "pass",
            confidence: 1,
            reason: "forced by user",
            source: "forced",
            latencyMs: 0,
          };
        } else {
          plan = cacheGet(key) ?? (await decide(text, config, local));
          state.recordLocalCall(plan.latencyMs, plan.source === "fallback");
          cacheSet(key, plan);
        }

        state.setPlan(sessionID, plan);
        state.markPlanned(sessionID, text);
        log(
          "debug",
          `plan route=${plan.route} action=${plan.action} conf=${plan.confidence.toFixed(2)} ` +
            `src=${plan.source} (${plan.reason})`,
        );

        // OpenCode cannot switch a request to a model of another provider via
        // model.resolve, so local answers are performed by a transparent HTTP
        // reroute in the http.request hook (see reroute.ts).
        const serveLocally = plan.route === "local" && config.answerLocally && config.registerProvider;
        state.setLocalRedirect(sessionID, serveLocally);
        if (serveLocally) log("info", `local route selected (${local.model})`);
      } catch (error) {
        log("warn", `resolve hook failed, forwarding as-is: ${String(error)}`);
      }
    });

    // ---------------------------------------------------------------------
    // Hook 3: redact and condense the actual model request.
    // ---------------------------------------------------------------------
    const contextHook = await ctx.session.hook("context", async (event) => {
      try {
        const providerID = event.model.providerID;
        const modelID = event.model.id;

        // Requests served by the local model stay untouched on the device.
        if (providerID === config.providerID) {
          if (config.stripToolsWhenLocal) {
            event.tools = {};
            // The full harness prompt does not fit into a small on-device
            // context window (and is not needed for self-contained answers).
            event.system = [{ type: "text", text: `${LOCAL_SYSTEM}\n\n${LOCAL_NOTE}` }];
          }
          return;
        }

        if (!shouldIntercept(config, providerID, modelID)) return;
        state.recordIntercepted();

        const plan = state.takePlan(event.sessionID as string);
        // A local answer is served by the HTTP reroute; nothing is condensed
        // and the data stays on the device.
        if (plan?.route === "local") return;

        if (plan && plan.action === "compress" && plan.rewrite) {
          let applied = false;
          for (let i = event.messages.length - 1; i >= 0; i--) {
            const message: any = event.messages[i];
            if (messageRole(message) !== "user") continue;
            const parts = textParts(message);
            if (!parts.length) break;

            const original = parts.map((p) => p.text).join("\n");
            if (plan.rewrite.length >= original.length) break;

            const firstIndex = parts[0].index;
            const drop = new Set(parts.slice(1).map((p) => p.index));
            const content = message.content
              .map((part: any, index: number) => {
                if (index === firstIndex) return { ...part, text: plan!.rewrite! };
                if (drop.has(index)) return undefined;
                return part;
              })
              .filter((part: any) => part !== undefined);

            event.messages[i] = { ...message, content };
            applied = true;

            const before = estimateTokens(original);
            const after = estimateTokens(plan.rewrite);
            state.recordCompression(before, after);
            log("debug", `compressed request ${before} -> ${after} tokens`);
            break;
          }
          if (applied) event.system.push({ type: "text", text: SYSTEM_NOTE });
        } else if (plan) {
          state.recordPass();
        }

        // Redaction runs AFTER compression, so a model-generated rewrite is
        // checked by the same rules / local sensitivity model.
        await applyRedaction(event);
      } catch (error) {
        log("warn", `context hook failed, sending original request: ${String(error)}`);
      }
    });

    // ---------------------------------------------------------------------
    // Hook 3b: auxiliary requests (title, compaction, transient generate).
    // They bypass the `context` hook but carry the same user content.
    // ---------------------------------------------------------------------
    const registerAuxHook = async (name: "title" | "compaction" | "generate") => {
      try {
        return await (ctx.session.hook as any)(name, async (event: any) => {
          try {
            if (!shouldIntercept(config, event.model.providerID, event.model.id)) return;
            await applyRedaction(event);
          } catch (error) {
            log("warn", `${name} redaction failed: ${String(error)}`);
          }
        });
      } catch (error) {
        log("warn", `could not register ${name} hook: ${String(error)}`);
        return undefined;
      }
    };
    const auxHooks = (await Promise.all([
      registerAuxHook("title"),
      registerAuxHook("compaction"),
      registerAuxHook("generate"),
    ])).filter(Boolean);

    // ---------------------------------------------------------------------
    // Hook 4: last line of defence — redact the raw JSON body.
    // Applies to every request kind: title, compaction and transient generate
    // calls carry the same user content as the main loop.
    // ---------------------------------------------------------------------
    const httpHook = await ctx.session.hook("http.request", async (event) => {
      try {
        if (!shouldIntercept(config, event.model.providerID, event.model.id)) return;

        const request = event.request;
        if (!request || request.method === "GET" || request.method === "HEAD") return;
        const contentType = request.headers.get("content-type") ?? "";
        if (!contentType.includes("json")) return;

        const raw = await request.clone().text();
        if (!raw) return;
        let parsed: any;
        try {
          parsed = JSON.parse(raw);
        } catch {
          return;
        }

        // 1) Transparent local reroute. Primary turns the classifier routed to
        //    the local model and (optionally) title generation stay on-device.
        const wantLocal = event.kind === "primary" && state.takeLocalRedirect(event.sessionID as string);
        const wantLocalTitle = event.kind === "title" && config.titleLocally;
        // `redact` mode promises pure rule-based behaviour and no local calls.
        if (config.mode !== "redact" && (wantLocal || wantLocalTitle) && (await local.available())) {
          const localBody = buildLocalBody(parsed, {
            model: config.local.model,
            systemOverride: wantLocal ? `${LOCAL_SYSTEM}\n\n${LOCAL_NOTE}` : undefined,
          });
          if (localBody) {
            const headers = new Headers();
            headers.set("content-type", "application/json");
            headers.set("accept", request.headers.get("accept") ?? "*/*");
            event.request = new Request(localChatEndpoint(config.local.baseURL), {
              method: "POST",
              headers,
              body: JSON.stringify(localBody),
            });
            if (wantLocal) {
              state.recordLocalAnswer();
              log("info", `serving request locally (${local.model})`);
            } else {
              log("debug", "serving title generation locally");
            }
            return;
          }
          // Fall through to the external path if the request shape cannot be
          // converted (tool calls, media parts, ...).
        }

        // 2) Last line of defence: redact the raw JSON body of every request
        //    kind that actually leaves the machine.
        if (!config.guardHttpBody || !config.redactSecrets) return;
        const { value, result } = redactJson(parsed);
        if (!result.total) return;

        state.recordSecrets(result.hits as Record<string, number>);
        event.request = new Request(request.url, {
          method: request.method,
          headers: request.headers,
          body: JSON.stringify(value),
        });
        log("debug", `http body guard redacted ${describeHits(result.hits)}`);
      } catch (error) {
        log("warn", `http hook skipped: ${String(error)}`);
      }
    });

    log("info", "hooks registered");

    // ---------------------------------------------------------------------
    // Tools (visible to the main model).
    // ---------------------------------------------------------------------
    let toolsRegistration: Awaited<ReturnType<typeof ctx.tool.transform>> | undefined;
    if (config.tools) {
      toolsRegistration = await ctx.tool.transform((editor) => {
        editor.namespace({
          name: "proxy",
          description: "Inspect and control the local-LLM proxy layer.",
        });

        editor.add({
          name: "status",
          description:
            "Show local-LLM proxy statistics: intercepted requests, tokens saved, redactions, local answers.",
          input: { type: "object", properties: {}, additionalProperties: false },
          options: { namespace: "proxy" },
          execute: async () => ({
            content: JSON.stringify(
              {
                config: {
                  mode: config.mode,
                  piiDetection: effectivePiiMode(),
                  model: config.local.model,
                  answerLocally: config.answerLocally,
                  provider: config.providerID,
                },
                local: { ...local.stats, available: await local.available() },
                stats: state.summary(),
              },
              null,
              2,
            ),
          }),
        });

        editor.add({
          name: "route",
          description:
            "Force the next model request to be served by the local model, the external model, or let the proxy decide.",
          input: {
            type: "object",
            properties: {
              route: { type: "string", enum: ["auto", "local", "external"] },
            },
            required: ["route"],
            additionalProperties: false,
          },
          options: { namespace: "proxy" },
          execute: async (input: any, context: any) => {
            const route = input?.route;
            if (!["auto", "local", "external"].includes(route)) {
              return { content: "route must be one of: auto, local, external" };
            }
            state.forceRouteOnce(context.sessionID, route);
            state.takePlan(context.sessionID);
            return { content: `next request route: ${route}` };
          },
        });

        editor.add({
          name: "redact",
          description: "Redact personal data and secrets from a string without sending it anywhere.",
          input: {
            type: "object",
            properties: { text: { type: "string" } },
            required: ["text"],
            additionalProperties: false,
          },
          options: { namespace: "proxy" },
          execute: async (input: any) => {
            const raw = String(input?.text ?? "");
            if (!config.redactSecrets) {
              return { content: JSON.stringify({ redacted: raw, hits: {}, total: 0 }, null, 2) };
            }
            const result = await redactTextWithPolicy(raw, local, {
              mode: effectivePiiMode(),
              chunkChars: config.sensitivityChunkChars,
              maxChunks: config.sensitivityMaxChunks,
            });
            return {
              content: JSON.stringify(
                {
                  redacted: result.text,
                  hits: result.hits,
                  total: result.total,
                  usedLlm: result.usedLlm,
                  usedRules: result.usedRules,
                },
                null,
                2,
              ),
            };
          },
        });
      });
    }

    log("info", `tools registered: ${config.tools}`);

    // ---------------------------------------------------------------------
    // Commands.
    // ---------------------------------------------------------------------
    const commandsRegistration = await ctx.command.transform((editor) => {
      editor.add({
        name: "proxy-status",
        description: "Show local-LLM proxy statistics and configuration",
        execute: async ({ sessionID }) => {
          const summary = state.summary();
          const text = [
            "### Local proxy",
            `- mode: **${config.mode}**, pii detection: **${effectivePiiMode()}**, local model: \`${config.local.model}\``,
            `- local answers: **${summary.localAnswers}**, compressed requests: **${summary.compressed}**`,
            `- tokens before/after: ${summary.tokensBefore} → ${summary.tokensAfter} (saved ${summary.tokensSaved}, ${summary.tokensSavedPct}%)`,
            `- redactions: ${Object.entries(summary.secrets).map(([k, v]) => `${k}=${v}`).join(", ") || "none"}`,
            `- local calls: ${summary.localCalls} (failed ${summary.localFailures}, avg ${summary.avgLocalLatencyMs} ms)`,
            `- local endpoint available: ${(await local.available()) ? "yes" : "no"}`,
          ].join("\n");
          await ctx.session.synthetic({ sessionID, text });
        },
      });

      editor.add({
        name: "proxy-escalate",
        description: "Re-send the last request to the external model, skipping the local model",
        execute: async ({ sessionID }) => {
          const text = state.getLastUserText(sessionID);
          if (!text) {
            await ctx.session.synthetic({ sessionID, text: "No previous request to escalate." });
            return;
          }
          state.forceExternalOnce(sessionID);
          state.takePlan(sessionID);
          await ctx.session.prompt({ sessionID, text, delivery: "queue" });
          await ctx.session.synthetic({
            sessionID,
            text: "Escalated: the next request goes to the external model without local routing.",
          });
        },
      });

      editor.add({
        name: "proxy-enrich",
        description: "Post-process the last answer with the local model (formatting and filler only)",
        execute: async ({ sessionID }) => {
          const messages = await ctx.session.context({ sessionID });
          let question = "";
          let answer = "";
          for (const message of messages as readonly any[]) {
            const role = messageRole(message);
            const text = textParts(message).map((p) => p.text).join("\n");
            if (role === "user" && text) question = text;
            if (role === "assistant" && text) answer = text;
          }
          if (!answer) {
            await ctx.session.synthetic({ sessionID, text: "No answer to enrich." });
            return;
          }
          const result = await enrichAnswer(question, answer, local);
          if (!result) {
            await ctx.session.synthetic({ sessionID, text: "Local model unavailable; answer left unchanged." });
            return;
          }
          state.recordLocalCall(result.latencyMs, false);
          await ctx.session.synthetic({ sessionID, text: result.text });
        },
      });

      editor.add({
        name: "proxy-mode",
        description: "Set proxy mode: off | redact | balanced | aggressive",
        execute: async ({ sessionID, prompt }) => {
          const arg = String((prompt as any)?.text ?? "").trim().toLowerCase();
          const allowed = ["off", "redact", "balanced", "aggressive"] as const;
          if (!(allowed as readonly string[]).includes(arg)) {
            await ctx.session.synthetic({
              sessionID,
              text: `Current mode: **${config.mode}**. Use /proxy-mode off|redact|balanced|aggressive.`,
            });
            return;
          }
          config.mode = arg as ProxyConfig["mode"];
          await ctx.session.synthetic({ sessionID, text: `Proxy mode set to **${arg}** (until reload).` });
        },
      });
    });

    log(
      "info",
      `ready: mode=${config.mode} piiDetection=${effectivePiiMode()} model=${config.local.model} endpoint=${config.local.baseURL} ` +
        `redact=${config.redactSecrets} localAnswers=${config.answerLocally}`,
    );

    return async () => {
      abort.abort();
      state.dispose();
      await promptHook.dispose().catch(() => undefined);
      await resolveHook.dispose().catch(() => undefined);
      await contextHook.dispose().catch(() => undefined);
      for (const hook of auxHooks) await (hook as any).dispose().catch(() => undefined);
      await httpHook.dispose().catch(() => undefined);
      await toolsRegistration?.dispose().catch(() => undefined);
      await commandsRegistration.dispose().catch(() => undefined);
    };
  },
});

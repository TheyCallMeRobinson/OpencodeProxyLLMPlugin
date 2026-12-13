import { test } from "node:test";
import assert from "node:assert/strict";
import { resolveConfig, shouldIntercept } from "../src/config.ts";
import { decide, estimateTokens } from "../src/policy.ts";
import { parseJsonLoose, type LocalModel } from "../src/local.ts";

function fakeLocal(reply: string | null, available = true): LocalModel {
  return {
    available: async () => available,
    chat: async () =>
      reply === null ? null : { text: reply, latencyMs: 12, model: "fake" },
    stats: { calls: 0, failures: 0, lastLatencyMs: 0 },
    model: "fake",
  } as unknown as LocalModel;
}

test("config defaults", () => {
  const cfg = resolveConfig({});
  assert.equal(cfg.mode, "balanced");
  assert.equal(cfg.local.protocol, "ollama");
  assert.equal(cfg.providerID, "local-proxy");
  assert.equal(cfg.redactSecrets, true);
});

test("config normalizes openai base urls and env overrides", () => {
  const cfg = resolveConfig(
    { local: { protocol: "openai", baseURL: "http://127.0.0.1:8080" } },
    { PROXY_LLM_MODEL: "qwen3:4b", PROXY_LLM_MODE: "aggressive" } as NodeJS.ProcessEnv,
  );
  assert.equal(cfg.local.baseURL, "http://127.0.0.1:8080/v1");
  assert.equal(cfg.local.model, "qwen3:4b");
  assert.equal(cfg.mode, "aggressive");
  assert.doesNotThrow(() => resolveConfig({ mode: "nonsense" as never }));
});

test("shouldIntercept respects provider scope and exclusions", () => {
  const cfg = resolveConfig({ excludeModels: ["openai/o3"] });
  assert.equal(shouldIntercept(cfg, "anthropic", "claude"), true);
  assert.equal(shouldIntercept(cfg, "local-proxy", "qwen3"), false);
  assert.equal(shouldIntercept(cfg, "ollama", "qwen3"), false, "local providers are excluded by default");
  assert.equal(shouldIntercept(cfg, "openai", "o3"), false);
  const narrow = resolveConfig({ intercept: ["anthropic"] });
  assert.equal(shouldIntercept(narrow, "openai", "gpt"), false);
  const proxied = resolveConfig({ intercept: ["ollama"], excludeProviders: [] });
  assert.equal(shouldIntercept(proxied, "ollama", "qwen3"), true);
});

test("parseJsonLoose tolerates fences and prose", () => {
  assert.deepEqual(parseJsonLoose('```json\n{"a":1}\n```'), { a: 1 });
  assert.deepEqual(parseJsonLoose('Sure: {"a":1} done'), { a: 1 });
  assert.equal(parseJsonLoose("no json"), undefined);
});

test("short prompts skip the local model", async () => {
  const cfg = resolveConfig({ minCharsForCompression: 100 });
  let called = false;
  const local = { available: async () => true, chat: async () => ((called = true), null) } as unknown as LocalModel;
  const plan = await decide("hi", cfg, local);
  assert.equal(called, false);
  assert.equal(plan.source, "skipped");
});

test("unavailable local model degrades to pass-through", async () => {
  const cfg = resolveConfig({ minCharsForCompression: 10 });
  const plan = await decide("Please write a very long request about code", cfg, fakeLocal(null, false));
  assert.equal(plan.route, "external");
  assert.equal(plan.source, "fallback");
});

test("classifier result is parsed and low confidence is downgraded", async () => {
  const cfg = resolveConfig({ minCharsForCompression: 10, localConfidence: 0.7 });
  const text = "Explain in one sentence what a transformer attention head does, no repo needed.";
  const high = await decide(
    text,
    cfg,
    fakeLocal('{"route":"local","confidence":0.9,"reason":"general","rewrite":null}'),
  );
  assert.equal(high.route, "local");
  assert.equal(high.action, "pass");

  const low = await decide(
    text,
    cfg,
    fakeLocal('{"route":"local","confidence":0.4,"reason":"unsure","rewrite":null}'),
  );
  assert.equal(low.route, "external");
});

test("rewrite is accepted only when it actually shrinks the request", async () => {
  const cfg = resolveConfig({ minCharsForCompression: 10, compressTargetRatio: 0.6 });
  const text =
    "Please, if you can, and only if it is not too much trouble, explain how HTTP keep-alive works in general terms.";

  const ok = await decide(
    text,
    cfg,
    fakeLocal(`{"route":"external","confidence":0.9,"reason":"general","rewrite":"Explain HTTP keep-alive."}`),
  );
  assert.equal(ok.action, "compress");
  assert.equal(ok.rewrite, "Explain HTTP keep-alive.");

  const bad = await decide(
    text,
    cfg,
    fakeLocal(`{"route":"external","confidence":0.9,"reason":"general","rewrite":"${text} plus more words"}`),
  );
  assert.equal(bad.action, "pass");
  assert.equal(bad.rewrite, undefined);
});

test("invalid model output falls back instead of throwing", async () => {
  const cfg = resolveConfig({ minCharsForCompression: 10 });
  const plan = await decide("Some reasonably long request text for the proxy.", cfg, fakeLocal("not json"));
  assert.equal(plan.route, "external");
  assert.equal(plan.source, "fallback");
});

test("forced external short-circuits the model", async () => {
  const cfg = resolveConfig({ minCharsForCompression: 10 });
  let called = false;
  const local = { available: async () => true, chat: async () => ((called = true), null) } as unknown as LocalModel;
  const plan = await decide("Some reasonably long request text for the proxy.", cfg, local, { forceExternal: true });
  assert.equal(called, false);
  assert.equal(plan.source, "forced");
});

test("token estimate is monotonic", () => {
  assert.ok(estimateTokens("hello world") < estimateTokens("hello world hello world"));
});

test("a rewrite that changes an identifier is rejected", async () => {
  const cfg = resolveConfig({ minCharsForCompression: 10 });
  const original =
    "В репозитории упал тест после обновления шлюза, лог: 2026-11-21 10:14:03 ERROR timeout for order 8812 в payment_gateway.py, нужно найти причину и предложить исправление.";
  const reply = JSON.stringify({
    route: "external",
    confidence: 0.9,
    reason: "needs repo",
    rewrite: "Упал тест после обновления шлюза, лог: 2026-11-14 10:14:03 ERROR timeout for order 8812 в payment_gateway.py, найти причину.",
  });
  const plan = await decide(original, cfg, fakeLocal(reply));
  assert.equal(plan.action, "pass");
  assert.equal(plan.rewrite, undefined);
  assert.ok(plan.rejectedIdentifiers?.includes("2026-11-21"));
});

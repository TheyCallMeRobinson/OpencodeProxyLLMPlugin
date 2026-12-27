import { test } from "node:test";
import assert from "node:assert/strict";
import type { LocalModel } from "../src/local.ts";
import {
  applySensitiveItems,
  canonicalKind,
  detectSensitive,
  markerForKind,
  redactTextWithPolicy,
  sanitizeItems,
  splitForSensitivity,
} from "../src/sensitivity.ts";

function makeLocal(build: (source: string) => unknown, available = true, calls?: { n: number }): LocalModel {
  return {
    available: async () => available,
    chat: async (request: any) => {
      if (calls) calls.n += 1;
      const user = request.messages.find((m: any) => m.role === "user")?.content ?? "";
      const match = String(user).match(/<text>\n([\s\S]*)\n<\/text>/);
      const source = match ? match[1] : "";
      const result = build(source);
      if (result === null) return { text: "not json at all", latencyMs: 3, model: "fake" };
      return { text: JSON.stringify({ sensitive: result }), latencyMs: 3, model: "fake" };
    },
    stats: { calls: 0, failures: 0, lastLatencyMs: 0 },
    model: "fake",
  } as unknown as LocalModel;
}

test("kind mapping", () => {
  assert.equal(canonicalKind("Password"), "secret");
  assert.equal(canonicalKind("e-mail"), "email");
  assert.equal(canonicalKind("full_name"), "name");
  assert.equal(canonicalKind("weird"), "sensitive");
  assert.equal(markerForKind("password"), "<SECRET>");
  assert.equal(markerForKind("name"), "<NAME>");
  assert.equal(markerForKind("address"), "<ADDRESS>");
  assert.equal(markerForKind("unknown"), "<SENSITIVE>");
});

test("sanitizeItems rejects non-exact, generic and placeholder values", () => {
  const source = "Клиент Анна Смирнова, почта anna.smirnova@example.com, пароль hunter.";
  const items = sanitizeItems([
    { text: "Анна Смирнова", kind: "name" },
    { text: "anna.smirnova@example.com", kind: "e-mail" },
    { text: "hunter", kind: "password" },
    { text: "user", kind: "other" },
    { text: "<SECRET>", kind: "secret" },
    { text: "нет такого текста", kind: "name" },
    { text: "Клиент Анна Смирнова, почта anna.smirnova@example.com, пароль hunter.", kind: "other" },
  ], source);
  assert.deepEqual(items.map((i) => i.text).sort(), [
    "anna.smirnova@example.com",
    "hunter",
    "Анна Смирнова",
  ].sort());
  assert.equal(items.find((i) => i.text === "Анна Смирнова")?.kind, "name");
});

test("sanitizeItems locates normalised phone/card values", () => {
  const source = "Мобильный: +7 (999) 123-45-67, карта 4111 1111 1111 1111.";
  const items = sanitizeItems([
    { text: "+79991234567", kind: "phone" },
    { text: "4111111111111111", kind: "card" },
  ], source);
  assert.deepEqual(items, [
    { text: "+7 (999) 123-45-67", kind: "phone" },
    { text: "4111 1111 1111 1111", kind: "card" },
  ]);
});

test("applySensitiveItems masks longest first and counts hits", () => {
  const text = "Пишите на test@example.com или test@example.com; Иванов Иван Иванович — клиент.";
  const res = applySensitiveItems(text, [
    { text: "Иванов", kind: "name" },
    { text: "Иванов Иван Иванович", kind: "name" },
    { text: "test@example.com", kind: "email" },
  ]);
  assert.equal(res.text, "Пишите на <EMAIL> или <EMAIL>; <NAME> — клиент.");
  assert.deepEqual(res.hits, { name: 1, email: 1 });
  assert.equal(res.total, 2);
});

test("splitForSensitivity respects the chunk limit and keeps content", () => {
  const text = Array.from({ length: 40 }, (_, i) => `строка ${i} с некоторым текстом для проверки разбиения`).join("\n");
  const chunks = splitForSensitivity(text, 300);
  assert.ok(chunks.length > 1);
  for (const chunk of chunks) assert.ok(chunk.length <= 300, `chunk length ${chunk.length}`);
  assert.equal(chunks.join("").replace(/\s+/g, " ").trim(), text.replace(/\s+/g, " ").trim());
});

test("detectSensitive returns sanitized items from the local model", async () => {
  const source = "Меня зовут Анна Смирнова, телефон +7 999 123-45-67, пароль hunter.";
  const local = makeLocal((src) => [
    { text: "Анна Смирнова", kind: "name" },
    { text: "+7 999 123-45-67", kind: "phone" },
    { text: "hunter", kind: "password" },
    { text: "телефон", kind: "other" },
    { text: "отсутствует", kind: "name" },
  ]);
  const res = await detectSensitive(source, local, { chunkChars: 500, maxChunks: 2 });
  assert.equal(res.ok, true);
  assert.deepEqual(res.items.map((i) => i.text).sort(), ["+7 999 123-45-67", "hunter", "Анна Смирнова"].sort());
});

test("detectSensitive reports failure on invalid JSON and splits long input", async () => {
  const bad = await detectSensitive("Анна Смирнова, пароль hunter", makeLocal(() => null));
  assert.equal(bad.ok, false);
  assert.equal(bad.items.length, 0);

  const calls = { n: 0 };
  const long = "Анна Смирнова пишет: ".repeat(120);
  const local = makeLocal(() => [{ text: "Анна Смирнова", kind: "name" }], true, calls);
  const res = await detectSensitive(long, local, { chunkChars: 300, maxChunks: 10 });
  assert.ok(calls.n > 1, "long text must be chunked");
  assert.equal(res.ok, true);
  assert.equal(res.items[0].text, "Анна Смирнова");
});

test("redactTextWithPolicy: rules vs llm vs hybrid", async () => {
  const source = "Клиент Анна Смирнова, e-mail anna.smirnova@example.com, пароль hunter, IP 10.0.0.5.";
  const local = makeLocal(() => [
    { text: "Анна Смирнова", kind: "name" },
    { text: "hunter", kind: "password" },
  ]);

  const rules = await redactTextWithPolicy(source, local, { mode: "rules" });
  assert.equal(rules.usedLlm, false);
  assert.equal(rules.usedRules, true);
  assert.ok(rules.text.includes("Анна Смирнова"), "rules do not know names");
  assert.ok(rules.text.includes("hunter"), "rules miss a letters-only password in prose");
  assert.ok(!rules.text.includes("anna.smirnova@example.com"));
  assert.ok(!rules.text.includes("10.0.0.5"));

  const llm = await redactTextWithPolicy(source, local, { mode: "llm" });
  assert.equal(llm.usedLlm, true);
  assert.equal(llm.usedRules, false);
  assert.ok(!llm.text.includes("Анна Смирнова"));
  assert.ok(!llm.text.includes("hunter"));
  assert.ok(llm.text.includes("anna.smirnova@example.com"), "pure llm mode trusts the model");

  const hybrid = await redactTextWithPolicy(source, local, { mode: "hybrid" });
  assert.equal(hybrid.usedLlm, true);
  assert.equal(hybrid.usedRules, true);
  for (const secret of ["Анна Смирнова", "hunter", "anna.smirnova@example.com", "10.0.0.5"]) {
    assert.ok(!hybrid.text.includes(secret), `hybrid must mask ${secret}`);
  }
  assert.ok(hybrid.hits.llm_name === 1);
});

test("llm mode falls back to rules when the local model is unavailable", async () => {
  const source = "Клиент Анна Смирнова, e-mail anna.smirnova@example.com.";
  const local = makeLocal(() => null, false);
  const res = await redactTextWithPolicy(source, local, { mode: "llm" });
  assert.equal(res.usedLlm, false);
  assert.equal(res.usedRules, true);
  assert.ok(!res.text.includes("anna.smirnova@example.com"));
});

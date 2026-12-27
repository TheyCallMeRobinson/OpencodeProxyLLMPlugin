import { test } from "node:test";
import assert from "node:assert/strict";
import { buildLocalBody, localChatEndpoint } from "../src/reroute.ts";

test("openai-style body is converted for the local model", () => {
  const body = buildLocalBody({
    model: "claude-sonnet",
    stream: true,
    max_tokens: 512,
    temperature: 0.2,
    tools: [{ type: "function", function: { name: "read" } }],
    messages: [
      { role: "system", content: "You are a coding agent." },
      { role: "user", content: "Что такое HTTP keep-alive?" },
    ],
  }, { model: "qwen3:4b", systemOverride: "Short local prompt." });

  assert.ok(body);
  assert.equal(body.model, "qwen3:4b");
  assert.equal(body.stream, true);
  assert.equal(body.max_tokens, 512);
  assert.equal(body.temperature, 0.2);
  assert.equal((body as any).tools, undefined);
  assert.deepEqual(body.messages, [
    { role: "system", content: "Short local prompt." },
    { role: "user", content: "Что такое HTTP keep-alive?" },
  ]);
});

test("anthropic-style top-level system and text parts are understood", () => {
  const body = buildLocalBody({
    model: "claude",
    system: "Title system prompt",
    messages: [
      { role: "user", content: [{ type: "text", text: "Name this conversation." }] },
    ],
  }, { model: "qwen3:4b" });
  assert.ok(body);
  assert.deepEqual(body.messages, [
    { role: "system", content: "Title system prompt" },
    { role: "user", content: "Name this conversation." },
  ]);
});

test("requests with tool calls, tool results or media are not rewritten", () => {
  assert.equal(buildLocalBody({
    messages: [
      { role: "user", content: "hi" },
      { role: "tool", content: "result" },
    ],
  }, { model: "m" }), undefined);

  assert.equal(buildLocalBody({
    messages: [
      { role: "assistant", content: null, tool_calls: [{ id: "1" }] },
    ],
  }, { model: "m" }), undefined);

  assert.equal(buildLocalBody({
    messages: [
      { role: "user", content: [{ type: "media", media: {} }] },
    ],
  }, { model: "m" }), undefined);

  assert.equal(buildLocalBody({ input: "responses api" }, { model: "m" }), undefined);
});

test("local endpoint builder", () => {
  assert.equal(localChatEndpoint("http://127.0.0.1:11434"), "http://127.0.0.1:11434/v1/chat/completions");
  assert.equal(localChatEndpoint("http://127.0.0.1:11434/"), "http://127.0.0.1:11434/v1/chat/completions");
  assert.equal(localChatEndpoint("http://127.0.0.1:11434/v1"), "http://127.0.0.1:11434/v1/chat/completions");
});

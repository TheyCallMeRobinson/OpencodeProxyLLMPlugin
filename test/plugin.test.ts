/**
 * End-to-end smoke test of the plugin server part with a mocked OpenCode
 * context. No network: mode=redact keeps the local model out of the path.
 *
 * Run: node --test test/plugin.test.ts
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import plugin from "../src/index.ts";

const LONG =
  "Please review the deployment of order service. DB_PASS='hunter2secret' " +
  "mail ivan.petrov@company.ru, host 10.0.4.77, token sk-proj-abcdef1234567890abcdef. " +
  "Explain why the payment gateway times out after 30 seconds and what to change.";

function mockContext(options: Record<string, unknown>) {
  const hooks = new Map<string, (event: any) => unknown>();
  const tools: any[] = [];
  const commands: any[] = [];
  const storage = new Map<string, unknown>();
  let provider: any;

  const ctx: any = {
    options,
    location: { directory: "/tmp", project: { id: "p", directory: "/tmp", canonical: "/tmp" } },
    app: { version: "test" },
    storage: {
      get: async (key: string) => storage.get(key),
      set: async (key: string, value: unknown) => void storage.set(key, value),
    },
    provider: {
      transform: async (cb: (editor: any) => void) => {
        cb({
          get: () => undefined,
          add: (input: any) => {
            provider = input;
          },
        });
        return { dispose: async () => {} };
      },
    },
    session: {
      hook: async (name: string, cb: (event: any) => unknown) => {
        hooks.set(name, cb);
        return { dispose: async () => {} };
      },
      context: async () => [],
      synthetic: async () => {},
      prompt: async () => {},
    },
    tool: {
      transform: async (cb: (editor: any) => void) => {
        cb({ namespace: () => {}, add: (tool: any) => tools.push(tool) });
        return { dispose: async () => {} };
      },
    },
    command: {
      transform: async (cb: (editor: any) => void) => {
        cb({ add: (command: any) => commands.push(command) });
        return { dispose: async () => {} };
      },
    },
  };
  return { ctx, hooks, tools, commands, getProvider: () => provider };
}

test("plugin registers a local provider and the full hook set", async () => {
  const { ctx, hooks, tools, commands, getProvider } = mockContext({
    mode: "redact",
    local: { model: "qwen3:4b-instruct-2507-q4_K_M" },
  });
  const cleanup = await plugin.setup(ctx);

  const provider = getProvider();
  assert.ok(provider, "provider registered");
  assert.equal(provider.info.activation, "enabled");
  assert.equal(provider.models[0].id, "qwen3:4b-instruct-2507-q4_K_M");
  assert.equal(provider.models[0].capabilities.tools, false);

  for (const name of ["prompt", "experimental.model.resolve", "context", "http.request", "title", "compaction", "generate"]) {
    assert.ok(hooks.has(name), `hook ${name} registered`);
  }
  assert.deepEqual(tools.map((t) => t.name).sort(), ["redact", "route", "status"]);
  assert.deepEqual(commands.map((c) => c.name).sort(), [
    "proxy-enrich",
    "proxy-escalate",
    "proxy-mode",
    "proxy-status",
  ]);

  await cleanup?.();
});

test("secrets are removed from the outgoing request", async () => {
  const { ctx, hooks } = mockContext({ mode: "redact", answerLocally: false });
  const cleanup = await plugin.setup(ctx);

  const prompt = hooks.get("prompt")!;
  const resolve = hooks.get("experimental.model.resolve")!;
  const context = hooks.get("context")!;

  await prompt({ sessionID: "s1", messageID: "m1", prompt: { text: LONG }, delivery: "steer" });
  await resolve({
    sessionID: "s1",
    agent: "build",
    kind: "primary",
    model: { providerID: "anthropic", id: "claude-sonnet-5" },
  });

  const event: any = {
    sessionID: "s1",
    agent: "build",
    model: { providerID: "anthropic", id: "claude-sonnet-5" },
    kind: "primary",
    system: [{ type: "text", text: "You are a coding assistant." }],
    messages: [{ role: "user", content: [{ type: "text", text: LONG }] }],
    tools: { read: { description: "read", input: {} } },
    options: {},
  };
  await context(event);

  const sent = event.messages[0].content[0].text as string;
  for (const secret of ["hunter2secret", "ivan.petrov@company.ru", "10.0.4.77", "sk-proj"]) {
    assert.ok(!sent.includes(secret), `secret leaked: ${secret}`);
  }
  assert.match(sent, /DB_PASS='<SECRET>'/);
  assert.equal(event.system.length, 1, "no compression note in redact mode");
  assert.ok(event.tools.read, "tools kept for the external model");

  await cleanup?.();
});

test("raw JSON body guard redacts a last-chance leak", async () => {
  const { ctx, hooks } = mockContext({ mode: "redact" });
  const cleanup = await plugin.setup(ctx);

  const httpRequest = hooks.get("http.request")!;
  const body = JSON.stringify({
    model: "claude",
    messages: [{ role: "user", content: "my password is hunter2secret for a@b.ru" }],
  });
  const event: any = {
    sessionID: "s1",
    agent: "build",
    kind: "primary",
    model: { providerID: "anthropic", id: "claude-sonnet-5" },
    request: new Request("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    }),
  };
  await httpRequest(event);

  const sent = await event.request.text();
  assert.ok(!sent.includes("hunter2secret"));
  assert.ok(!sent.includes("a@b.ru"));
  assert.match(sent, /<SECRET>/);

  await cleanup?.();
});

test("auxiliary title requests are redacted before leaving", async () => {
  const { ctx, hooks } = mockContext({ mode: "redact" });
  const cleanup = await plugin.setup(ctx);

  const title = hooks.get("title")!;
  const event: any = {
    sessionID: "s1",
    model: { providerID: "anthropic", id: "claude-sonnet-5" },
    kind: "title",
    system: [{ type: "text", text: "You name conversations." }],
    messages: [{ role: "user", content: [{ type: "text", text: `Title this: ${LONG}` }] }],
    options: {},
  };
  await title(event);

  const sent = event.messages[0].content[0].text as string;
  for (const secret of ["hunter2secret", "ivan.petrov@company.ru", "10.0.4.77", "sk-proj"]) {
    assert.ok(!sent.includes(secret), `title request leaked: ${secret}`);
  }
  assert.match(sent, /<SECRET>/);

  await cleanup?.();
});

test("http body guard covers non-primary request kinds", async () => {
  const { ctx, hooks } = mockContext({ mode: "redact" });
  const cleanup = await plugin.setup(ctx);

  const httpRequest = hooks.get("http.request")!;
  const event: any = {
    sessionID: "s1",
    agent: "build",
    kind: "title",
    model: { providerID: "anthropic", id: "claude-sonnet-5" },
    request: new Request("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ messages: [{ role: "user", content: "token sk-proj-abcdef1234567890abcdef" }] }),
    }),
  };
  await httpRequest(event);

  const sent = await event.request.text();
  assert.ok(!sent.includes("sk-proj"));
  assert.match(sent, /<SECRET>/);

  await cleanup?.();
});

test("local provider requests are not intercepted or redacted", async () => {
  const { ctx, hooks } = mockContext({ mode: "balanced", answerLocally: false });
  const cleanup = await plugin.setup(ctx);

  const context = hooks.get("context")!;
  const event: any = {
    sessionID: "s1",
    agent: "build",
    model: { providerID: "local-proxy", id: "qwen3:4b-instruct-2507-q4_K_M" },
    kind: "primary",
    system: [{ type: "text", text: "sys" }],
    messages: [{ role: "user", content: [{ type: "text", text: "keep hunter2secret" }] }],
    tools: { read: { description: "read", input: {} } },
    options: {},
  };
  await context(event);

  assert.equal(event.messages[0].content[0].text, "keep hunter2secret");
  assert.deepEqual(event.tools, {}, "tools stripped for the local model");
  assert.equal(event.system.length, 1, "harness prompt replaced by the short local prompt");
  assert.match(event.system[0].text, /локальная модель/);
  assert.doesNotMatch(event.system[0].text, /coding assistant/);

  await cleanup?.();
});

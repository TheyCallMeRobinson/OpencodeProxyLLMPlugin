import { test } from "node:test";
import assert from "node:assert/strict";
import { redact, redactJson, describeHits } from "../src/redact.ts";

test("credential URL is masked without breaking the password into an e-mail", () => {
  const input = "DATABASE_URL = 'postgresql://admin:Pa$$w0rd@10.0.4.77:5432/prod'";
  const out = redact(input);
  assert.match(out.text, /postgresql:\/\/<USER>:<SECRET>@<IP>:5432\/prod/);
  assert.doesNotMatch(out.text, /Pa\$\$/);
  assert.doesNotMatch(out.text, /<EMAIL>@/);
  assert.equal(out.hits.credential_url, 1);
  assert.equal(out.hits.ipv4, 1);
});

test("assignment keeps the key and masks only the value", () => {
  const out = redact(`DB_PASS='hunter2secret'\nAPI_KEY="sk-proj-abcdef1234567890abcdef"`);
  assert.match(out.text, /DB_PASS='<SECRET>'/);
  assert.match(out.text, /API_KEY="<SECRET>"/);
  assert.doesNotMatch(out.text, /hunter2secret/);
  assert.doesNotMatch(out.text, /sk-proj/);
});

test("JSON key/value pairs are masked", () => {
  const out = redact(`{"user":"ivan","password":"s3cr3t-value","token":"abc12345"}`);
  assert.doesNotMatch(out.text, /s3cr3t-value/);
  assert.doesNotMatch(out.text, /abc12345/);
  assert.match(out.text, /"password":"<SECRET>"/);
});

test("UPPER_CASE env lines are masked", () => {
  const out = redact("export GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\nexport RETRY=3");
  assert.doesNotMatch(out.text, /ghp_/);
  assert.match(out.text, /export RETRY=3/);
});

test("placeholders and env references are preserved", () => {
  for (const value of ["changeme", "${DB_PASSWORD}", "os.environ['X']", "<SECRET>"]) {
    const out = redact(`PASSWORD=${value}`);
    assert.match(out.text, new RegExp(value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), `kept: ${value}`);
  }
});

test("timestamps are not mistaken for IPv6 addresses", () => {
  const out = redact("2026-11-21 10:14:03 ERROR PaymentError: gateway timeout");
  assert.doesNotMatch(out.text, /<IPV6>/);
  assert.match(out.text, /10:14:03/);
});

test("real IPv6 addresses are masked", () => {
  assert.match(redact("addr fe80::1ff:fe23:4567:890a end").text, /<IPV6>/);
  assert.match(redact("addr 2001:0db8:85a3:0000:0000:8a2e:0370:7334 end").text, /<IPV6>/);
});

test("phone numbers are masked", () => {
  const out = redact("Звоните: +7 (999) 123-45-67 или 8-800-555-35-35");
  assert.equal(out.hits.phone, 2);
  assert.doesNotMatch(out.text, /123-45-67/);
});

test("card numbers are validated with Luhn", () => {
  assert.match(redact("card 4111 1111 1111 1111").text, /<CARD>/);
  assert.doesNotMatch(redact("id 1234 5678 9012 3456").text, /<CARD>/);
});

test("private key blocks are removed entirely", () => {
  const out = redact("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----");
  assert.match(out.text, /<PRIVATE_KEY>/);
  assert.doesNotMatch(out.text, /MIIEow/);
});

test("Russian identifiers are masked with their label kept", () => {
  const out = redact("ИНН: 7707083893, СНИЛС 112-233-445 95");
  assert.match(out.text, /ИНН:\s*<INN>/);
  assert.match(out.text, /<SNILS>/);
});

test("redaction is idempotent", () => {
  const input = "password='hunter2' mail a@b.ru ip 10.0.0.1 url https://u:p@host/x";
  const once = redact(input).text;
  const twice = redact(once).text;
  assert.equal(twice, once);
});

test("redactJson walks nested values", () => {
  const { result } = redactJson({ a: ["mail a@b.ru", { password: "hunter2" }] });
  assert.ok(result.total >= 2);
});

test("redactJson never turns numeric protocol fields into secrets", () => {
  const body = {
    model: "deepseek-flash",
    stream: true,
    max_tokens: 512,
    max_completion_tokens: 1024,
    prompt_tokens: 10,
    temperature: 0.2,
    messages: [{ role: "user", content: "hello" }],
    tools: [{ type: "function", function: { name: "read", parameters: { type: "object" } } }],
  };
  const { value, result } = redactJson(body);
  assert.equal(result.total, 0);
  assert.deepEqual(value, body);
  assert.equal(typeof (value as any).max_tokens, "number");
});

test("redactJson still masks credential keys but keeps token counters", () => {
  const { value } = redactJson({
    password: "hunter2",
    access_token: "abc12345",
    api_key: "xyz98765",
    max_tokens: 512,
    max_completion_tokens: 256,
    input_tokens: 7,
  });
  assert.equal((value as any).password, "<SECRET>");
  assert.equal((value as any).access_token, "<SECRET>");
  assert.equal((value as any).api_key, "<SECRET>");
  assert.equal((value as any).max_tokens, 512);
  assert.equal((value as any).max_completion_tokens, 256);
  assert.equal((value as any).input_tokens, 7);
});

test("describeHits is stable", () => {
  assert.equal(describeHits({ email: 2, ipv4: 1 }), "email=2, ipv4=1");
});

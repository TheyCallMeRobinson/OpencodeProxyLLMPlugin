/**
 * Live check against a real local model (Ollama by default).
 *
 *   node scripts/live-check.ts [model]
 *
 * Prints the routing/compression plan for a simple and a repository-bound
 * request. Requires a running Ollama with the model pulled.
 */

import { resolveConfig } from "../src/config.ts";
import { LocalModel } from "../src/local.ts";
import { decide } from "../src/policy.ts";
import { redact } from "../src/redact.ts";

const model = process.argv[2] ?? "qwen3:4b-instruct-2507-q4_K_M";
const config = resolveConfig({
  mode: "balanced",
  local: { model, numCtx: 4096 },
  minCharsForCompression: 80,
  localConfidence: 0.7,
});

const log = (level: string, message: string) => console.log(`[${level}] ${message}`);
const local = new LocalModel(config.local, log);

const simple =
  "Объясни в двух-трёх предложениях, что такое HTTP keep-alive, зачем он нужен и чем отличается от обычного нового соединения на каждый запрос.";

const complex =
  "В репозитории order-service упал интеграционный тест test_create_order после обновления payment_gateway. " +
  "Нужно найти причину в файлах order_service.py и payment_gateway.py, предложить исправление и добавить регрессионный тест. " +
  "Вот лог: 2026-11-21 10:14:03 ERROR PaymentError: gateway timeout after 30s for order 8812.";

if (!(await local.available())) {
  console.error(`Local model is not reachable at ${config.local.baseURL}. Start Ollama and pull "${model}".`);
  process.exit(1);
}

console.log(`model: ${model}\nendpoint: ${config.local.baseURL}\n`);

for (const [name, text] of [
  ["simple", simple],
  ["repository-bound", complex],
] as const) {
  const started = Date.now();
  const plan = await decide(text, config, local);
  console.log(`--- ${name} (${text.length} chars, ${Date.now() - started} ms)`);
  console.log(JSON.stringify(plan, null, 2));
  if (plan.rewrite) {
    console.log(`rewrite -> ${plan.rewrite}`);
    console.log(`ratio: ${(plan.rewrite.length / text.length).toFixed(2)}`);
  }
  console.log();
}

const leaky =
  "DATABASE_URL='postgresql://admin:Pa$$w0rd@10.0.4.77:5432/prod'\n" +
  "my password is hunter2secret, write to ivan.petrov@company.ru";
const redacted = redact(leaky);
console.log("--- deterministic redaction");
console.log(redacted.text);
console.log(JSON.stringify(redacted.hits));

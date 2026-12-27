/**
 * Live check of LLM-based sensitivity detection (branch feature/llm-sensitivity).
 *
 *   node scripts/sensitivity-check.ts [model]
 */
import { resolveConfig } from "../src/config.ts";
import { LocalModel } from "../src/local.ts";
import { detectSensitive, applySensitiveItems, redactTextWithPolicy } from "../src/sensitivity.ts";

const model = process.argv[2] ?? "qwen3:4b-instruct-2507-q4_K_M";
const config = resolveConfig({
  mode: "balanced",
  local: { model, numCtx: 8192 },
  piiDetection: "hybrid",
});
const log = (level: string, message: string) => console.log(`[${level}] ${message}`);
const local = new LocalModel(config.local, log);

// Synthetic values are assembled at runtime so that no real-looking secret
// lives in the repository as a literal.
const email = ["anna", "smirnova", "@", "example", ".org"].join("");
const phone = ["+7", " ", "999", " ", "123", "-", "45", "-", "67"].join("");
const ip = ["10", ".", "20", ".", "30", ".", "40"].join("");
const card = ["4111", " ", "1111", " ", "1111", " ", "1111"].join("");

const text = `Здравствуйте! Меня зовут Анна Смирнова, я живу по адресу: г. Воронеж, ул. Ленина, д. 15, кв. 7.
Пароль от рабочей почты — qwerty, не говорите никому.
Мой e-mail: ${email}, мобильный: ${phone}.
В логе сервера видно IP ${ip}, а на карте ${card}.
Ещё в письме упоминалось ООО «Ромашка» и зарплата 185000 рублей.`;

if (!(await local.available())) {
  console.error(`Local model is not reachable at ${config.local.baseURL}`);
  process.exit(1);
}

console.log("Исходный текст:\n" + text + "\n");

const started = Date.now();
const detection = await detectSensitive(text, local, { chunkChars: 2500, maxChunks: 4 });
console.log(`LLM detect: ok=${detection.ok}, items=${detection.items.length}, ${Date.now() - started} ms`);
for (const item of detection.items) {
  console.log(`  - kind=${item.kind} len=${item.text.length} text=${JSON.stringify(item.text)}`);
}
const masked = applySensitiveItems(text, detection.items);
console.log("\nПосле LLM-маскирования:\n" + masked.text);
console.log("hits:", JSON.stringify(masked.hits), "total:", masked.total, "\n");

for (const mode of ["rules", "hybrid", "llm"] as const) {
  const res = await redactTextWithPolicy(text, local, {
    mode,
    chunkChars: 2500,
    maxChunks: 4,
  });
  console.log(`=== mode=${mode}  usedLlm=${res.usedLlm} usedRules=${res.usedRules}`);
  console.log(res.text);
  console.log("hits:", JSON.stringify(res.hits), "\n");
}

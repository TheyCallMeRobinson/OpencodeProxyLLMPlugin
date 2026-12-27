#!/usr/bin/env bash
# Reproducible live demo of the proxy plugin in OpenCode.
# Requires: ollama with qwen3:4b-instruct-2507-q4_K_M, opencode v2, python3, node.
set -euo pipefail

cd "$(dirname "$0")"
MODEL="qwen3:4b-instruct-2507-q4_K_M"
MOCK_PID=""

cleanup() {
  if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT

# 1) Ollama
if ! curl -fsS -m 2 http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
  echo "→ Ollama не запущен, запускаю 'ollama serve'..."
  setsid nohup ollama serve >/tmp/ollama-proxy-demo.log 2>&1 < /dev/null &
  for _ in $(seq 1 20); do
    sleep 1
    curl -fsS -m 2 http://127.0.0.1:11434/api/version >/dev/null 2>&1 && break
  done
fi
if ! curl -fsS -m 2 http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
  echo "✗ Ollama не отвечает на 127.0.0.1:11434. Запустите 'ollama serve' и повторите." >&2
  exit 1
fi
if ! ollama list 2>/dev/null | grep -q "$MODEL"; then
  echo "→ Скачиваю модель $MODEL..."
  ollama pull "$MODEL"
fi

# 2) Mock external LLM
if ! curl -fsS -m 2 http://127.0.0.1:11435/v1/models >/dev/null 2>&1; then
  echo "→ Запускаю mock внешней LLM на 127.0.0.1:11435..."
  python3 mock_external.py >/tmp/mock-external-proxy-demo.log 2>&1 &
  MOCK_PID=$!
  for _ in $(seq 1 15); do
    sleep 0.5
    curl -fsS -m 2 http://127.0.0.1:11435/v1/models >/dev/null 2>&1 && break
  done
fi
curl -fsS -m 2 http://127.0.0.1:11435/v1/models >/dev/null 2>&1 || { echo "✗ mock не поднялся" >&2; exit 1; }

: > external_requests.jsonl
rm -f trace_a.log trace_b.log

echo
echo "=== Прогон A: сложный запрос с синтетическими ПДн (ожидается route=external) ==="
PROXY_LLM_TRACE_FILE="$PWD/trace_a.log" \
  timeout 300 opencode run --standalone --model external-test/external-llm "$(cat prompt_a.txt)"

echo
echo "=== Прогон B: простой вопрос (ожидается route=local, ответ локальной модели) ==="
PROXY_LLM_TRACE_FILE="$PWD/trace_b.log" \
  timeout 300 opencode run --standalone --model external-test/external-llm "$(cat prompt_b.txt)"

echo
echo "=== ИТОГ ==="
REQ=$(wc -l < external_requests.jsonl | tr -d ' ')
echo "Запросов, ушедших во «внешнюю» LLM: $REQ (ожидается 1)"
if grep -Eq 'Pa\$\$w0rd|sk-proj|ivan\.petrov|10\.0\.4\.77|999\) 123' external_requests.jsonl; then
  echo "✗ ВНИМАНИЕ: в external_requests.jsonl есть сырые чувствительные данные!"
else
  echo "✓ Сырых чувствительных данных во внешних запросах нет"
fi
echo
echo "--- Ключевые строки trace_a.log ---"
grep -E "plan route|redacted|title|local route|serving" trace_a.log || true
echo "--- Ключевые строки trace_b.log ---"
grep -E "plan route|redacted|title|local route|serving" trace_b.log || true
echo
echo "Полные логи: $PWD/trace_a.log, $PWD/trace_b.log, $PWD/external_requests.jsonl"

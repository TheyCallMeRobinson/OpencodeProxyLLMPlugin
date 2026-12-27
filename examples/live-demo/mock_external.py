#!/usr/bin/env python3
"""
Mock of a paid external LLM with an OpenAI-compatible API.

It logs every request it receives (so we can inspect what actually left the
machine) and answers with a short text listing which redaction markers it saw.
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = os.environ.get(
    "MOCK_LOG",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "external_requests.jsonl"),
)
PORT = int(os.environ.get("MOCK_PORT", "11435"))


def extract_text(body):
    texts = []
    for msg in body.get("messages", []):
        content = msg.get("content")
        if isinstance(content, str):
            texts.append((msg.get("role"), content))
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "text":
                    texts.append((msg.get("role"), part.get("text", "")))
    return texts


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            self._json(200, {"object": "list", "data": [{
                "id": "external-llm", "object": "model", "created": 0, "owned_by": "mock"
            }]})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self._json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode())
        except Exception:
            self._json(400, {"error": "bad json"})
            return

        # Emulate real provider validation: typed parameters must keep their type.
        bad = [k for k in ("max_tokens", "max_completion_tokens") if k in body and body[k] is not None and not isinstance(body[k], int)]
        if bad:
            self._json(400, {"error": {"message": f"invalid type: {bad[0]} must be an integer", "type": "invalid_request_error"}})
            return

        # Log what the external provider actually received.
        texts = extract_text(body)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "stream": body.get("stream"),
                "model": body.get("model"),
                "roles": [r for r, _ in texts],
                "messages": [{"role": r, "text": t} for r, t in texts],
                "tools": [t.get("function", {}).get("name") for t in (body.get("tools") or [])],
            }, ensure_ascii=False) + "\n")

        joined = "\n".join(t for r, t in texts if r == "user")
        markers = sorted({m for m in ["<SECRET>", "<EMAIL>", "<IP>", "<PHONE>", "<JWT>", "<USER>"]
                          if m in joined})
        answer = (
            "Ответ mock-внешней-LLM. Я получил запрос длиной "
            f"{len(joined)} символов. Найденные маркеры редакции: "
            f"{', '.join(markers) if markers else 'нет'}. "
            f"Маркер пароля: {'<SECRET>' if '<SECRET>' in joined else 'НЕ НАЙДЕН'}."
        )

        now = int(time.time())
        if body.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            chunk = {
                "id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": now,
                "model": "external-llm",
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": answer},
                             "finish_reason": None}],
            }
            self.wfile.write(f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode())
            stop = {
                "id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": now,
                "model": "external-llm",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            }
            self.wfile.write(f"data: {json.dumps(stop, ensure_ascii=False)}\n\n".encode())
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
        else:
            self._json(200, {
                "id": "chatcmpl-mock", "object": "chat.completion", "created": now,
                "model": "external-llm",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": answer},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
            })


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    open(LOG, "w").close()
    print(f"mock external LLM on http://127.0.0.1:{PORT}/v1", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()

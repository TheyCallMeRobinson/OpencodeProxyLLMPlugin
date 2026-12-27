# Живой прогон плагина в OpenCode

Демонстрация схемы «harness → локальная модель → внешняя LLM» без трат на
платный API: вместо внешней модели поднимается локальный mock с
OpenAI-совместимым API, который **логирует каждый входящий запрос**. Так видно,
что именно покидает машину.

## Состав

- `opencode.json` — конфиг демо-проекта: провайдер `external-test/external-llm`
  (mock) и плагин с `answerLocally: true`, `minCharsForCompression: 120`.
  Поправьте путь `package`, если репозиторий лежит в другом месте.
- `mock_external.py` — mock внешней LLM (`http://127.0.0.1:11435/v1`), пишет
  запросы в `external_requests.jsonl`.
- `prompt_a.txt` — сложный запрос с синтетическими ПДн (пароль в URL, API-ключ,
  e-mail, IP, телефон, номер заказа).
- `prompt_b.txt` — простой самодостаточный вопрос про HTTP keep-alive.
- `results/` — логи последнего прогона: `trace_a.log`, `trace_b.log`,
  `external_requests.jsonl`.
- `run.sh` — автоматический прогон обоих сценариев с проверкой результата.

## Быстрый запуск

```bash
cd examples/live-demo
./run.sh
```

Скрипт сам поднимет Ollama (если нужно), mock внешней LLM, выполнит оба
запроса через OpenCode и напечатает итог: сколько запросов ушло наружу, нет ли
в них сырых секретов, какие решения приняла локальная модель.

## Запуск вручную

```bash
# 1. Ollama с локальной моделью
ollama serve &
ollama pull qwen3:4b-instruct-2507-q4_K_M

# 2. Mock внешней LLM (в отдельном терминале или в фоне)
python3 mock_external.py &

# 3. Прогон сложного запроса с ПДн
: > external_requests.jsonl
PROXY_LLM_TRACE_FILE=$PWD/trace_a.log \
  opencode run --standalone --model external-test/external-llm "$(cat prompt_a.txt)"

# 4. Прогон простого вопроса (должен уйти в локальную модель)
PROXY_LLM_TRACE_FILE=$PWD/trace_b.log \
  opencode run --standalone --model external-test/external-llm "$(cat prompt_b.txt)"

# 5. Что получила «внешняя» модель
cat external_requests.jsonl
```

## Ожидаемый результат

- В `trace_a.log`: `plan route=external action=pass conf=0.99`, затем
  `redacted secret=1, credential_url=1, email=1, ipv4=1, phone=1` и
  `serving title generation locally`.
- В `external_requests.jsonl` — ровно один запрос (основной), в тексте только
  маски: `postgresql://<USER>:<SECRET>@<IP>:5432/prod`, `<SECRET>`, `<EMAIL>`,
  `<PHONE>`; сырых значений нет.
- В `trace_b.log`: `plan route=local`, `serving request locally`; в
  `external_requests.jsonl` новых записей нет — простой вопрос обслужен
  `qwen3:4b`, заголовок сессии тоже сгенерирован локально.

## Зачем это в диссертации

Живой прогон показал, что служебные запросы harness (генерация заголовка,
компакция, транзиентная генерация) — отдельный канал утечки: в первой версии
плагина `title`-запрос ушёл во внешнюю модель сырым. Теперь редакция
применяется ко всем видам запросов, а заголовки генерируются локально.

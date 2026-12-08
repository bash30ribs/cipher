# CIPHER — On-Device Jarvis Assistant & Autonomous Verify Engine (v3.0)

> Privacy-first desktop control, **100% local Ollama inference**, Linux Wayland/Hyprland/PipeWire + macOS + Windows OS automation, and the **Antigravity ↔ CIPHER Autonomous Build-Run-Verify-Feedback Loop**.

---

## Key Capabilities in v3.0

- **100% On-Device LLM Privacy (`cipher_llm.py`)**: All AI chat and code-verification critique run locally over loopback Ollama (`http://127.0.0.1:11434`). Any non-loopback `CIPHER_OLLAMA_URL` is blocked by policy (`LocalPrivacyError`), with zero third-party API keys or cloud egress.
- **Autonomous Antigravity ↔ CIPHER Verify Loop (`cipher_loop.py`)**:
  1. Accepts a Git repository workspace, build goal, user acceptance script, verification commands (auto-detected `pytest`/`unittest`/`npm test` or explicit), and optional loopback HTTP launch probe.
  2. Invokes headless Antigravity (`agy -p --mode ... --sandbox --output-format stream-json`).
  3. Actually executes verification tests and starts/probes the live app on `127.0.0.1`.
  4. Evaluates outputs deterministically + via on-device Ollama critic (`mistral:latest`, `llama3.2:3b`, `deepseek-r1:32b`, etc.).
  5. If the outcome diverges from your script, sends structured failure diagnostics and exact logs back to `agy` to iterate automatically until passing or reaching `max_iterations`.
- **Fixed Desktop / Wayland / Security Stack (`server.py`, `docs/app.html`, `docs/index.html`)**:
  - Native Linux Wayland/Hyprland/PipeWire support (`wpctl`/`pactl` volume & mute, `grim` screenshots, `hyprctl` window management, cross-desktop app launcher without shell injection).
  - Bound to `127.0.0.1` by default with localhost-restricted CORS (zero wildcard `*` CORS).
  - `/health` requires no external `8.8.8.8` ping; frontend loads zero external Google Fonts; mic `MediaStream` tracks release cleanly; dynamic lists use `createElement`/`textContent` without unsafe `innerHTML` sinks.
- **Standalone + Stream / Strain Integration**: Run CIPHER solo via web UI (`/app`), CLI (`cipher_cli.py`), live SSE (`/api/v1/stream`), or embed directly in **Stream / Streamlit / Strain** Python apps via [cipher_stream.py](./cipher_stream.py).

---

## Quick Start (Standalone)

```bash
# 1. Start Ollama locally (ensure at least one model is pulled, e.g. llama3.2:3b)
ollama serve

# 2. Setup environment & start CIPHER on loopback 127.0.0.1:5000
cd "/home/ribs/For Ide/CIPHER"
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python server.py --host 127.0.0.1 --port 5000
```

Open `http://127.0.0.1:5000/app` in Chrome/Edge (or operate remotely via **Strain** on mobile).

---

## CLI Quick Reference (`cipher_cli.py`)

```bash
cd "/home/ribs/For Ide/CIPHER"

# Local Jarvis command or on-device LLM query
.venv/bin/python cipher_cli.py ask "calculate 25 * 4"
.venv/bin/python cipher_cli.py ask "answer this: summarize TCP vs UDP in two sentences"

# Inspect or switch configured local Ollama models
.venv/bin/python cipher_cli.py llm
.venv/bin/python cipher_cli.py llm --set-chat llama3.2:3b --set-critic mistral:latest

# Run autonomous Antigravity <-> CIPHER build-run-verify loop synchronously
.venv/bin/python cipher_cli.py loop \
  --workspace /path/to/git-repo \
  --goal "Add /status JSON endpoint" \
  --script "Run pytest and confirm GET http://127.0.0.1:8000/status returns OK" \
  --verify "pytest -q" \
  --start-cmd "python3 app.py" \
  --probe-url "http://127.0.0.1:8000/status" \
  --expected-text "OK"
```

---

## REST API v1 & Core Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/health` | `GET` | Service status, local Ollama availability, privacy metadata |
| `/api/v1/meta` | `GET` | Version (`3.0`), API version (`1`), local-only privacy guarantees |
| `/api/v1/llm/models` | `GET` | Installed local Ollama models & active chat/critic selections |
| `/api/v1/llm/config` | `POST` | Persist selected `chat_model` / `critic_model` (`0600` in `data/llm_config.json`) |
| `/api/v1/loops` | `GET` / `POST` | List or launch Antigravity ↔ CIPHER autonomous verification loops |
| `/api/v1/loops/<loop_id>` | `GET` | Inspect iteration status, command outputs, probe results, and critic feedback |
| `/api/v1/loops/<loop_id>/cancel` | `POST` | Cancel a queued or running loop |
| `/api/v1/stream` | `GET` / `POST` | Server-Sent Events (SSE) live telemetry & streaming command/LLM output |
| `/chat` · `/reset` | `POST` | Execute deterministic OS intents / local LLM chat or clear context |
| `/sysinfo` · `/sysstats` | `GET` | Hardware telemetry & live CPU/RAM/Battery gauges |
| `/traps` · `/traps/<name>/run\|close` | `GET/POST/DELETE` | Manage and execute multi-app/site workflow Traps |

---

## Stream & Framework Embedding (`cipher_stream.py`)

```python
from cipher_stream import CipherStreamClient

# Auto-selects running CIPHER HTTP/SSE server or executes in-process standalone
client = CipherStreamClient(mode="auto")
print(client.ask("calculate 25 * 4"))

for event in client.stream_ask("what time is it"):
    print(event)
```

---

## Tests

```bash
cd "/home/ribs/For Ide/CIPHER"
CIPHER_TESTING=1 .venv/bin/python -m unittest discover -s tests -p "test_*.py" -v
```

See [USER_GUIDE.md](./USER_GUIDE.md) for the complete architecture walkthrough, OS command catalog, Verification Loop recipe book, and Strain integration steps.

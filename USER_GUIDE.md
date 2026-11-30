# CIPHER v3.0 — Operator Manual & Technical Architecture

---

## 1. Overview & Privacy Guarantees

CIPHER is a dual-engine local workstation assistant:

1. **Deterministic Jarvis Controller**: Instantly executes OS actions (volume/mute, screenshots, app & URL launching, Traps, timers, math, clipboard, notes, system stats, window switching) on **Linux (Wayland/Hyprland/PipeWire + X11 fallback)**, **macOS**, and **Windows** without waiting on an AI model.
2. **On-Device AI + Antigravity Verify Loop**: Uses strictly loopback **Ollama** (`127.0.0.1:11434`) for conversational questions and automated QA verification of software built by Antigravity (`agy`).

### Why CIPHER Never Leaks Data
- **Zero Cloud LLM Dependency**: `google-genai` / Gemini API keys are completely removed.
- **Loopback Enforcement**: `validate_local_llm_url` only permits `127.0.0.1`, `::1`, or `localhost` (HTTP/HTTPS). Pointing `CIPHER_OLLAMA_URL` to any non-loopback host raises `LocalPrivacyError`.
- **Safe HTTP Defaults**: Binds to `127.0.0.1:5000` by default, accepts CORS only from `localhost` / `127.0.0.1` origins, strips `<think>...</think>` reasoning blocks cleanly for display, and stores local model preferences with `0600` permissions in `data/llm_config.json`.
- **Offline Web Assets**: Both `docs/index.html` and `docs/app.html` ship with zero external CDN links (no `fonts.googleapis.com` / `fonts.gstatic.com`), clean DOM construction (`createElement`/`textContent` instead of unsafe `innerHTML`), and automatic microphone stream teardown (`_releaseMicStream`).

---

## 2. Running CIPHER

### Local Web Console (`/app`)
```bash
cd "/home/ribs/For Ide/CIPHER"
.venv/bin/python server.py --host 127.0.0.1 --port 5000
```
Navigate to `http://127.0.0.1:5000/app`:
- Use voice (**Speak / Hey Cipher**) or type any OS command.
- Prefix a prompt with **`answer this:`** or **`ask ai:`** to bypass deterministic OS intents and query your local Ollama model directly.
- Open the **Control Center** (`🎛 TRAPS` or `⚙ BUILD` button in the header) to switch among **Traps**, **Verify Loop**, **History**, and **Specs**.

### Command Line Interface (`cipher_cli.py`)
Run without opening a browser:
```bash
cd "/home/ribs/For Ide/CIPHER"
.venv/bin/python cipher_cli.py ask "what is using my ram"
.venv/bin/python cipher_cli.py ask "answer this: write a 3-bullet deployment checklist"
.venv/bin/python cipher_cli.py llm --set-chat llama3.2:3b --set-critic mistral:latest
```

---

## 3. Antigravity ↔ CIPHER Autonomous Verify Loop

The Verify Loop eliminates manual "generate -> test -> notice mistake -> re-prompt" busywork, both at your desk and remotely from **Strain** on mobile.

### How Each Iteration Works
1. **Workspace Validation (`validate_project_workspace`)**: Verifies the target folder exists and resolves `git rev-parse --show-toplevel` to a dedicated repository (blocking `~` and `/`).
2. **Build Step (`agy`)**: Sends your goal, user acceptance script, test commands, and launch probe expectations to headless `agy -p --mode accept-edits --output-format stream-json --sandbox`.
3. **Deterministic Test Run**: Runs your explicit `--verify` commands, or auto-detects `pytest`, `unittest`, or `npm test` from the repository layout.
4. **Live App Probe (Optional)**: Starts `--start-cmd` in the background, probes `--probe-url` (loopback-only: `127.0.0.1` / `::1` / `localhost`), verifies HTTP status code & optional response substring, then tears down the child process group cleanly.
5. **Dual Verdict Gate**:
   - If any command exits non-zero or the HTTP probe fails, verdict is strictly `FAIL` regardless of what the LLM says.
   - Otherwise, CIPHER's local Ollama critic inspects the goal, script, actual test output tail, probe snippet, and `git diff --stat` and outputs JSON `{verdict, summary, issues, feedback_for_antigravity}`.
6. **Automatic Feedback Cycle**: On `FAIL`, CIPHER composes a targeted retry prompt containing exact failing stderr/stdout, probe mismatch, and critic feedback and re-invokes `agy` automatically (up to `max_iterations`, persisted in `data/loops.json`).

### Loopback-Safe Live Probe Example
```bash
cd "/home/ribs/For Ide/CIPHER"
.venv/bin/python cipher_cli.py loop \
  --workspace /home/ribs/Projects/billing-api \
  --goal "Fix /invoice endpoint tax rounding and ensure unit tests + server pass" \
  --script "1) All pytest tests pass. 2) GET http://127.0.0.1:8090/health returns HTTP 200 with TAX_ENGINE_READY." \
  --verify ".venv/bin/python -m pytest -q" \
  --start-cmd ".venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8090" \
  --probe-url "http://127.0.0.1:8090/health" \
  --expected-status 200 \
  --expected-text "TAX_ENGINE_READY" \
  --max-iterations 3
```

---

## 4. Operating CIPHER Remotely via Strain

1. Keep CIPHER running on loopback (`127.0.0.1:5000`), or pass `--with-cipher` to `strain serve`:
   ```bash
   cd "/home/ribs/For Ide/Strain"
   .venv/bin/strain serve --bind lan --port 8420 --tls --qr --with-cipher
   ```
2. Pair your phone with Strain (USB ADB, Wi-Fi HTTPS QR, or Cellular WireGuard).
3. Open **Jarvis & Loop** in the Strain PWA to run CIPHER commands, select Ollama models, trigger Traps, or start/monitor/cancel **Antigravity ↔ CIPHER Verify Loops** from anywhere.

Note that **Strain's `/api/v1/cipher/*` bridge rejects any non-loopback CIPHER URL**, ensuring remote mobile traffic always terminates over Strain's own TLS/WireGuard authentication barrier before touching localhost CIPHER.

---

## 5. Arch Linux Desktop Notes (Wayland / Hyprland / PipeWire)

- **Audio Volume & Mute**: Uses PipeWire `wpctl` (`@DEFAULT_AUDIO_SINK@`) first, falling back to `pactl` / `amixer`.
- **Screenshots**: Uses `grim` on Wayland (`$WAYLAND_DISPLAY` / `$XDG_SESSION_TYPE=wayland`), falling back safely when missing instead of crashing on X11-only tools.
- **Window Inspection / Focus**: Uses `hyprctl clients -j` and `hyprctl dispatch focuswindow` under Hyprland, falling back cleanly if `wmctrl` or macOS/Windows native APIs are active on other machines.
- **Screen Lock**: Supports `hyprlock`, `swaylock`, `loginctl lock-session` alongside desktop fallbacks.
- **Test Safety Flag**: Set `CIPHER_TESTING=1` during automated test runs so Trap execution returns dry-run results without launching real desktop windows or browsers.

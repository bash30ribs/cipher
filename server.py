import os
import re
import sys
import json
import time
import socket
import random
import ast
import operator
import platform
import subprocess
import webbrowser
import threading
from pathlib import Path
from datetime import datetime

def _has_pkg(name: str) -> bool:
    try:
        import importlib.util
        return importlib.util.find_spec(name) is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False

def _ensure_project_venv() -> None:
    """Re-exec with the project's .venv Python if dependencies aren't importable."""
    if os.environ.get("CIPHER_VENV_BOOTSTRAPPED") == "1":
        return
    if not sys.argv or sys.argv[0] in ("-c", "-"):
        return
    if all(_has_pkg(pkg) for pkg in ("dotenv", "flask", "flask_cors", "psutil", "requests", "pydantic")):
        return
    root = Path(__file__).resolve().parent
    candidates = [
        root / ".venv" / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python"),
        root / ".venv" / "bin" / "python3",
    ]
    venv_python = next((p for p in candidates if p.is_file()), None)
    if venv_python is None:
        return
    env = dict(os.environ, CIPHER_VENV_BOOTSTRAPPED="1")
    argv = [str(venv_python), *sys.argv]
    if os.name == "nt":
        raise SystemExit(subprocess.call(argv, env=env))
    os.execve(str(venv_python), argv, env)

# Only re-exec into local .venv when invoked directly as main script (never on framework import).

from dotenv import load_dotenv
import shutil as _shutil

from cipher_llm import (
    LocalPrivacyError,
    chat_completion as _local_llm_chat,
    list_local_models as _list_local_models,
    load_llm_settings as _load_llm_settings,
    resolve_model as _resolve_local_model,
    save_llm_settings as _save_llm_settings,
    stream_chat_completion as _local_llm_stream,
)
from cipher_loop import (
    LaunchProbeSpec,
    LoopManager,
    LoopRequest,
    WorkspaceGuardError,
)
from cipher_providers import (
    list_providers as _list_ai_providers,
    load_provider_settings as _load_provider_settings,
    provider_chat_completion as _provider_chat,
    save_provider_settings as _save_provider_settings,
    stream_provider_completion as _provider_stream,
)
from cipher_vault import (
    get_vault as _get_vault,
    redact_sensitive_text as _redact_secrets,
)

# ── Offline & Connectivity Helpers ───────────────────────────────────────────
def check_internet_connection(timeout: float = 1.0) -> bool:
    """Check if device has active internet access via fast DNS socket."""
    try:
        socket.setdefaulttimeout(timeout)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect(("8.8.8.8", 53))
        return True
    except Exception:
        return False

def is_offline_error(e: Exception) -> bool:
    """Detect if an exception is caused by lack of internet connectivity."""
    err_str = str(e).lower()
    offline_keywords = [
        "failed to resolve", "getaddrinfo failed", "name resolution", "connection error",
        "connection refused", "network is unreachable", "apiconnectionerror",
        "connectionreseterror", "nodename nor servname", "timed out", "timeout",
        "connection broken", "socket.gaierror", "cannot connect to host"
    ]
    return any(kw in err_str for kw in offline_keywords)

_SAFE_MATH_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}

def _eval_math_node(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    elif isinstance(node, ast.BinOp) and type(node.op) in _SAFE_MATH_OPS:
        left = _eval_math_node(node.left)
        right = _eval_math_node(node.right)
        if isinstance(node.op, ast.Pow) and right > 100:
            raise ValueError("Exponent too large")
        return _SAFE_MATH_OPS[type(node.op)](left, right)
    elif isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_MATH_OPS:
        return _SAFE_MATH_OPS[type(node.op)](_eval_math_node(node.operand))
    raise ValueError("Unsupported operation")

def safe_eval_math(expr_str: str):
    """Safely parse and evaluate basic math expression without eval()."""
    tree = ast.parse(expr_str.strip(), mode='eval')
    return _eval_math_node(tree.body)

try:
    import requests as _requests
except ImportError:
    _requests = None
try:
    import psutil as _psutil
    _psutil.cpu_percent(interval=None)  # prime non-blocking baseline so first /sysstats read isn't 0%
except ImportError:
    _psutil = None
try:
    import pyperclip as _pyperclip
except ImportError:
    _pyperclip = None

from flask import Flask, Response, request, jsonify, redirect, url_for
from flask_cors import CORS

# ── Load environment ──────────────────────────────────────────────────────────
load_dotenv()

# ── Flask & Loopback-Only CORS (zero third-party cross-site access) ──────────
_EXTRA_ORIGINS = [
    o.strip() for o in os.environ.get("CIPHER_ALLOWED_ORIGINS", "").split(",") if o.strip()
]
_CORS_ORIGINS = [
    r"http://127\.0\.0\.1(:\d+)?",
    r"http://localhost(:\d+)?",
    r"https://127\.0\.0\.1(:\d+)?",
    r"https://localhost(:\d+)?",
    r"https://bash30ribs\.github\.io",
    *_EXTRA_ORIGINS,
]
app = Flask(__name__, static_folder='docs', static_url_path='')


@app.after_request
def _add_local_pna_header(resp):
    """Allow Chromium Private Network Access preflights for trusted origins."""
    if request.headers.get("Access-Control-Request-Private-Network") == "true" and resp.headers.get("Access-Control-Allow-Origin"):
        resp.headers["Access-Control-Allow-Private-Network"] = "true"
    return resp


CORS(app, resources={r"/*": {"origins": _CORS_ORIGINS, "allow_private_network": True}})

# ── Chat history (in-memory, local-only) ─────────────────────────────────────
chat_history = []
chat_lock = threading.Lock()
loop_manager = LoopManager()

# ── OS detection ──────────────────────────────────────────────────────────────
OS = platform.system()  # 'Windows' | 'Darwin' | 'Linux'

# ── Cloud detection ───────────────────────────────────────────────────────────
IS_CLOUD = os.environ.get("RENDER") == "true" or os.environ.get("RAILWAY_ENVIRONMENT") is not None

# ── Known app launchers ───────────────────────────────────────────────────────
APP_MAP = {
    "notepad":    {"Windows": "notepad.exe",             "Darwin": "open -a TextEdit",              "Linux": "gedit"},
    "calculator": {"Windows": "calc.exe",                "Darwin": "open -a Calculator",            "Linux": "gnome-calculator"},
    "files":      {"Windows": "explorer.exe",            "Darwin": "open ~",                        "Linux": "nautilus"},
    "explorer":   {"Windows": "explorer.exe",            "Darwin": "open ~",                        "Linux": "nautilus"},
    "terminal":   {"Windows": "start cmd",               "Darwin": "open -a Terminal",              "Linux": "gnome-terminal"},
    "cmd":        {"Windows": "start cmd",               "Darwin": "open -a Terminal",              "Linux": "gnome-terminal"},
    "browser":    {"Windows": "start chrome",            "Darwin": "open -a 'Google Chrome'",       "Linux": "google-chrome"},
    "chrome":     {"Windows": "start chrome",            "Darwin": "open -a 'Google Chrome'",       "Linux": "google-chrome"},
    "edge":       {"Windows": "start msedge",            "Darwin": "open -a 'Microsoft Edge'",      "Linux": "microsoft-edge"},
    "firefox":    {"Windows": "start firefox",           "Darwin": "open -a Firefox",               "Linux": "firefox"},
    "spotify":    {"Windows": "start spotify",           "Darwin": "open -a Spotify",              "Linux": "spotify"},
    "vscode":     {"Windows": "code",                    "Darwin": "open -a 'Visual Studio Code'",  "Linux": "code"},
    "code":       {"Windows": "code",                    "Darwin": "open -a 'Visual Studio Code'",  "Linux": "code"},
    "vs code":    {"Windows": "code",                    "Darwin": "open -a 'Visual Studio Code'",  "Linux": "code"},
    "settings":   {"Windows": "start ms-settings:",     "Darwin": "open -a 'System Preferences'",  "Linux": "gnome-control-center"},
    "paint":      {"Windows": "mspaint",                 "Darwin": "open -a Preview",               "Linux": "kolourpaint"},
    "word":       {"Windows": "start winword",           "Darwin": "open -a 'Microsoft Word'",      "Linux": "libreoffice --writer"},
    "excel":      {"Windows": "start excel",             "Darwin": "open -a 'Microsoft Excel'",     "Linux": "libreoffice --calc"},
    "powerpoint": {"Windows": "start powerpnt",          "Darwin": "open -a 'Microsoft PowerPoint'","Linux": "libreoffice --impress"},
    "discord":    {"Windows": "start discord:",          "Darwin": "open -a Discord",              "Linux": "discord"},
    "slack":      {"Windows": "start slack:",            "Darwin": "open -a Slack",                "Linux": "slack"},
    "zoom":       {"Windows": "start zoommtg:",          "Darwin": "open -a zoom.us",              "Linux": "zoom"},
    "teams":      {"Windows": "start msteams:",          "Darwin": "open -a 'Microsoft Teams'",    "Linux": "teams"},
    "whatsapp":   {"Windows": "start whatsapp:",         "Darwin": "open -a WhatsApp",             "Linux": "whatsapp-desktop"},
    "telegram":   {"Windows": "start telegram:",         "Darwin": "open -a Telegram",             "Linux": "telegram-desktop"},
    "vlc":        {"Windows": "start vlc",               "Darwin": "open -a VLC",                  "Linux": "vlc"},
    "task manager":{"Windows": "start taskmgr",          "Darwin": "open -a 'Activity Monitor'",    "Linux": "gnome-system-monitor"},
    "taskmgr":    {"Windows": "start taskmgr",           "Darwin": "open -a 'Activity Monitor'",    "Linux": "gnome-system-monitor"},
    "control panel":{"Windows": "start control",         "Darwin": "open -a 'System Settings'",     "Linux": "gnome-control-center"},
    "powershell":   {"Windows": "start powershell",      "Darwin": "pwsh",                          "Linux": "pwsh"},
}

# ── Process names for closing apps via taskkill ───────────────────────────────
PROCESS_MAP = {
    "notepad":      "notepad.exe",
    "calculator":   "CalculatorApp.exe",
    "explorer":     "explorer.exe",
    "files":        "explorer.exe",
    "chrome":       "chrome.exe",
    "browser":      "chrome.exe",
    "edge":         "msedge.exe",
    "firefox":      "firefox.exe",
    "spotify":      "Spotify.exe",
    "vscode":       "Code.exe",
    "code":         "Code.exe",
    "word":         "WINWORD.EXE",
    "excel":        "EXCEL.EXE",
    "powerpoint":   "POWERPNT.EXE",
    "discord":      "Discord.exe",
    "slack":        "slack.exe",
    "zoom":         "Zoom.exe",
    "teams":        "Teams.exe",
    "whatsapp":     "WhatsApp.exe",
    "telegram":     "Telegram.exe",
    "vlc":          "vlc.exe",
    "paint":        "mspaint.exe",
    "task manager": "Taskmgr.exe",
    "obs":          "obs64.exe",
    "steam":        "steam.exe",
    "powershell":   "powershell.exe",
}

# ── Website shortcuts ─────────────────────────────────────────────────────────
SITE_MAP = {
    "youtube":       "https://www.youtube.com",
    "github":        "https://www.github.com",
    "gmail":         "https://mail.google.com",
    "google":        "https://www.google.com",
    "chatgpt":       "https://chat.openai.com",
    "claude":        "https://claude.ai",
    "gemini":        "https://gemini.google.com",
    "reddit":        "https://www.reddit.com",
    "twitter":       "https://twitter.com",
    "x":             "https://twitter.com",
    "linkedin":      "https://www.linkedin.com",
    "netflix":       "https://www.netflix.com",
    "instagram":     "https://www.instagram.com",
    "snapchat":      "https://web.snapchat.com",
    "tiktok":        "https://www.tiktok.com",
    "pinterest":     "https://www.pinterest.com",
    "twitch":        "https://www.twitch.tv",
    "whatsapp":      "https://web.whatsapp.com",
    "maps":          "https://maps.google.com",
    "drive":         "https://drive.google.com",
    "facebook":      "https://www.facebook.com",
    "amazon":        "https://www.amazon.com",
    "stackoverflow": "https://stackoverflow.com",
    "wikipedia":     "https://www.wikipedia.org",
    "naukri":        "https://www.naukri.com",
    "indeed":        "https://www.indeed.com",
    "leetcode":      "https://leetcode.com",
    "notion":        "https://www.notion.so",
    "figma":         "https://www.figma.com",
    "spotify":       "https://open.spotify.com",
    "quora":         "https://www.quora.com",
    "medium":        "https://medium.com",
    "canva":         "https://www.canva.com",
    "calendar":      "https://calendar.google.com",
    "meet":          "https://meet.google.com",
    "docs":          "https://docs.google.com",
    "sheets":        "https://sheets.google.com",
    "slides":        "https://slides.google.com",
    "hotstar":       "https://www.hotstar.com",
    "prime":         "https://www.primevideo.com",
    "prime video":   "https://www.primevideo.com",
}


# ── Helpers ───────────────────────────────────────────────────────────────────

def run_cmd(cmd) -> bool:
    """Run a command silently without shell injection where possible. Returns True on success."""
    try:
        if isinstance(cmd, (list, tuple)):
            subprocess.Popen(list(cmd), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.Popen(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception as e:
        print(f"[CIPHER] CMD error: {e}")
        return False


def _linux_launch_command(name: str) -> list[str] | None:
    """Resolve installed Linux desktop application commands safely without hardcoding missing GNOME bins."""
    aliases: dict[str, list[list[str]]] = {
        "terminal": [["kitty"], ["alacritty"], ["foot"], ["wezterm"], ["gnome-terminal"], ["konsole"], ["xterm"]],
        "cmd": [["kitty"], ["alacritty"], ["foot"], ["wezterm"], ["gnome-terminal"], ["konsole"], ["xterm"]],
        "browser": [["brave"], ["brave-origin"], ["google-chrome"], ["chromium"], ["firefox"]],
        "chrome": [["google-chrome"], ["chromium"], ["brave"]],
        "files": [["xdg-open", str(Path.home())], ["thunar"], ["dolphin"], ["nautilus"]],
        "explorer": [["xdg-open", str(Path.home())], ["thunar"], ["dolphin"], ["nautilus"]],
        "notepad": [["kate"], ["gedit"], ["mousepad"], ["nano"]],
        "calculator": [["gnome-calculator"], ["kcalc"], ["qalculate-gtk"]],
        "task manager": [["htop"], ["btop"], ["gnome-system-monitor"], ["ksysguard"]],
        "taskmgr": [["htop"], ["btop"], ["gnome-system-monitor"]],
    }
    term_env = os.environ.get("TERMINAL")
    if name in ("terminal", "cmd") and term_env and _shutil.which(term_env):
        return [term_env]
    for candidate in aliases.get(name, []):
        if _shutil.which(candidate[0]):
            return candidate
    return None


def universal_launch(app_name: str) -> dict:
    """Try to launch ANY installed app by name across Windows, macOS, and Linux."""
    if IS_CLOUD:
        return {"action": "open_app", "app": app_name, "status": "cloud_unsupported",
                "reply": "Launching local applications is only supported when running CIPHER locally on your device."}
    
    if OS == "Darwin":
        try:
            r = subprocess.run(["open", "-a", app_name], capture_output=True, timeout=5)
            if r.returncode == 0:
                return {"action": "open_app", "app": app_name, "status": "ok",
                        "reply": f"Opening {app_name.capitalize()}."}
        except Exception as e:
            print(f"[CIPHER] macOS launch error: {e}")
        return {"action": "open_app", "app": app_name, "status": "not_found",
                "reply": f"{app_name.capitalize()} wasn't found on your device. Make sure it's installed."}

    if OS == "Linux":
        import shutil
        app_bin = shutil.which(app_name.lower()) or shutil.which(app_name)
        if app_bin:
            try:
                subprocess.Popen([app_bin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return {"action": "open_app", "app": app_name, "status": "ok",
                        "reply": f"Opening {app_name.capitalize()}."}
            except Exception as e:
                print(f"[CIPHER] Linux binary launch error: {e}")
        try:
            r = subprocess.run(["gtk-launch", app_name], capture_output=True, timeout=5)
            if r.returncode == 0:
                return {"action": "open_app", "app": app_name, "status": "ok",
                        "reply": f"Opening {app_name.capitalize()}."}
        except Exception:
            pass
        return {"action": "open_app", "app": app_name, "status": "not_found",
                "reply": f"{app_name.capitalize()} wasn't found on your device. Make sure it's installed."}

    try:
        # Use powershell to check if the app exists before trying to launch
        check = subprocess.run(
            f'powershell -c "try {{ Start-Process \'\'{app_name}\'\'  -ErrorAction Stop; exit 0 }} catch {{ exit 1 }}"',
            shell=True, timeout=5,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
        )
        if check.returncode == 0:
            return {"action": "open_app", "app": app_name, "status": "ok",
                    "reply": f"Opening {app_name.capitalize()}."}

        # Also try via 'start' command (handles PATH + App Paths registry)
        result = subprocess.run(
            f'cmd /c start "" "{app_name}"',
            shell=True, timeout=3,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
        )
        # 'start' returns 0 even if app not found, check stderr
        stderr_text = result.stderr.decode(errors='replace').lower()
        if result.returncode == 0 and 'not found' not in stderr_text and 'cannot find' not in stderr_text:
            return {"action": "open_app", "app": app_name, "status": "ok",
                    "reply": f"Opening {app_name.capitalize()}."}

        return {"action": "open_app", "app": app_name, "status": "not_found",
                "reply": f"{app_name.capitalize()} wasn't found on your device. Make sure it's installed."}
    except subprocess.TimeoutExpired:
        # Timeout usually means app launched fine (it's running)
        return {"action": "open_app", "app": app_name, "status": "ok",
                "reply": f"Opening {app_name.capitalize()}."}
    except Exception as e:
        print(f"[CIPHER] Universal launch error: {e}")
        return {"action": "open_app", "app": app_name, "status": "not_found",
                "reply": f"{app_name.capitalize()} wasn't found on your device."}


def close_app(name: str) -> dict:
    """Close an app by name. Uses psutil to scan all running processes,
    falls back to taskkill on Windows."""
    if IS_CLOUD:
        return {"action": "close_app", "app": name,
                "reply": "Closing local applications is only supported when running CIPHER locally on your device."}
    name_lower = name.lower().strip()
    # Remove trailing noise words that user might say (e.g. "close chrome app" -> "chrome")
    name_lower = re.sub(r'\s+(app|application|program|software|window)$', '', name_lower).strip()

    process_filename = PROCESS_MAP.get(name_lower)
    if not process_filename and OS == "Windows":
        process_filename = name_lower.replace(" ", "") + ".exe"
    elif not process_filename:
        process_filename = name_lower

    print(f"[CIPHER] close_app: looking for '{name_lower}' / process='{process_filename}'")

    killed_any = False
    if _psutil:
        procs_to_kill = []
        for proc in _psutil.process_iter(['pid', 'name']):
            try:
                proc_name = (proc.info.get('name') or '').strip()
                if not proc_name:
                    continue
                pn_lower = proc_name.lower()
                match = (
                    pn_lower == process_filename.lower() or
                    pn_lower == name_lower + ".exe" or
                    pn_lower == name_lower
                )
                if match:
                    procs_to_kill.append(proc)
            except (_psutil.NoSuchProcess, _psutil.AccessDenied):
                pass

        for proc in procs_to_kill:
            try:
                proc.terminate()
                killed_any = True
            except (_psutil.NoSuchProcess, _psutil.AccessDenied):
                pass

        if killed_any:
            # Give processes 2s to terminate gracefully, then force-kill
            import time as _time
            _time.sleep(0.5)
            for proc in procs_to_kill:
                try:
                    if proc.is_running():
                        proc.kill()
                except (_psutil.NoSuchProcess, _psutil.AccessDenied):
                    pass
            return {"action": "close_app", "app": name, "reply": f"{name.capitalize()} has been closed."}

    # Fallback: taskkill on Windows
    if OS == "Windows" and process_filename:
        result = subprocess.run(
            f'taskkill /F /IM "{process_filename}" /T',
            shell=True, capture_output=True, text=True
        )
        print(f"[CIPHER] taskkill result: rc={result.returncode} stderr={result.stderr[:100]}")
        if result.returncode == 0 or "SUCCESS" in result.stdout.upper():
            return {"action": "close_app", "app": name, "reply": f"{name.capitalize()} has been closed."}
        # Try without exe extension — user might have said app name only
        bare_name = name_lower.replace(" ", "")
        result2 = subprocess.run(
            f'taskkill /F /IM "{bare_name}.exe" /T',
            shell=True, capture_output=True, text=True
        )
        if result2.returncode == 0 or "SUCCESS" in result2.stdout.upper():
            return {"action": "close_app", "app": name, "reply": f"{name.capitalize()} has been closed."}

    elif OS == "Darwin":
        try:
            r = subprocess.run(["osascript", "-e", f'tell application "{name}" to quit'], capture_output=True, timeout=3)
            if r.returncode == 0:
                return {"action": "close_app", "app": name, "reply": f"{name.capitalize()} has been closed."}
        except Exception:
            pass
        if process_filename:
            r = subprocess.run(f'pkill -f "{process_filename}"', shell=True, capture_output=True)
            if r.returncode == 0:
                return {"action": "close_app", "app": name, "reply": f"{name.capitalize()} has been closed."}

    elif OS == "Linux" and process_filename:
        safe_proc = re.sub(r'[^A-Za-z0-9._\-+]', '', process_filename)
        if safe_proc:
            r = subprocess.run(["pkill", "-x", safe_proc], capture_output=True)
            if r.returncode == 0:
                return {"action": "close_app", "app": name, "reply": f"{name.capitalize()} has been closed."}

    return {"action": "close_app", "app": name, "reply": f"Could not find a running process for '{name}'. Make sure it is open."}


def _hypr_clients() -> list[dict]:
    """Query Hyprland Wayland clients when running under Hyprland."""
    if not _shutil.which("hyprctl"):
        return []
    try:
        out = subprocess.check_output(["hyprctl", "clients", "-j"], text=True, timeout=3)
        data = json.loads(out)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def close_window_by_title(keyword: str) -> dict:
    """Close a window (e.g. browser tab/window) whose title contains keyword."""
    if IS_CLOUD:
        return {"action": "close_window",
                "reply": "Closing browser windows/tabs is only supported when running CIPHER locally on your device."}
    
    if OS == "Darwin":
        try:
            r = subprocess.run(["osascript", "-e", f'tell application "{keyword}" to quit'], capture_output=True, timeout=3)
            if r.returncode == 0:
                return {"action": "close_window", "title": keyword, "reply": f"Closing '{keyword}' application."}
            return {"action": "close_window", "reply": f"No application found matching '{keyword}'."}
        except Exception as e:
            return {"action": "close_window", "reply": f"Could not close '{keyword}': {e}"}

    if OS == "Linux":
        kw_low = keyword.lower()
        for client in _hypr_clients():
            title = str(client.get("title") or "")
            cls = str(client.get("class") or "")
            addr = str(client.get("address") or "")
            if addr and (kw_low in title.lower() or kw_low in cls.lower()):
                r = subprocess.run(["hyprctl", "dispatch", "closewindow", f"address:{addr}"], capture_output=True, timeout=3)
                if r.returncode == 0:
                    return {"action": "close_window", "title": title or cls, "reply": f"Closing '{title or keyword}' window."}
        if _shutil.which("wmctrl"):
            try:
                r = subprocess.run(["wmctrl", "-c", keyword], capture_output=True, timeout=3)
                if r.returncode == 0:
                    return {"action": "close_window", "title": keyword, "reply": f"Closing '{keyword}' window."}
            except Exception as e:
                return {"action": "close_window", "reply": f"Could not close '{keyword}': {e}"}
        return {"action": "close_window", "reply": f"No window found matching '{keyword}'."}

    try:
        import ctypes
        found_windows = []

        def enum_handler(hwnd, _):
            try:
                import ctypes
                length = ctypes.windll.user32.GetWindowTextLengthW(hwnd)
                if length > 0:
                    buf = ctypes.create_unicode_buffer(length + 1)
                    ctypes.windll.user32.GetWindowTextW(hwnd, buf, length + 1)
                    title = buf.value
                    if keyword.lower() in title.lower() and ctypes.windll.user32.IsWindowVisible(hwnd):
                        found_windows.append((hwnd, title))
            except:
                pass
            return True

        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_int, ctypes.c_int)
        ctypes.windll.user32.EnumWindows(WNDENUMPROC(enum_handler), 0)

        if found_windows:
            hwnd, title = found_windows[0]
            ctypes.windll.user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            return {"action": "close_window", "title": title, "reply": f"Closing '{keyword}' window."}
        return {"action": "close_window", "reply": f"No window found matching '{keyword}'."}
    except Exception as e:
        print(f"[CIPHER] close_window error: {e}")
        return {"action": "close_window", "reply": f"Could not close '{keyword}': {e}"}


def open_website(url: str, site_name: str = "") -> dict:
    """Open a URL in the default browser."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    if not site_name:
        # Derive a clean name from the URL
        site_name = url.replace("https://", "").replace("http://", "").replace("www.", "").split("/")[0].split(".")[0].capitalize()
    launched_locally = bool(not IS_CLOUD and not os.environ.get("CIPHER_TESTING"))
    if launched_locally:
        webbrowser.open(url)
    return {
        "action": "open_website",
        "url": url,
        "site_name": site_name,
        "server_opened": launched_locally,
        "status": "ok",
    }


def open_app(name: str) -> dict:
    """Open a known desktop application."""
    if IS_CLOUD:
        return {"action": "open_app", "app": name, "status": "cloud_unsupported",
                "reply": f"Opening local applications (like {name.capitalize()}) is only supported when running CIPHER locally on your device."}
    name = name.lower().strip()
    if OS == "Linux":
        resolved = _linux_launch_command(name)
        if resolved:
            if not os.environ.get("CIPHER_TESTING"):
                run_cmd(resolved)
            return {"action": "open_app", "app": name, "status": "ok"}
    cmd = APP_MAP.get(name, {}).get(OS)
    if cmd:
        if not os.environ.get("CIPHER_TESTING"):
            run_cmd(cmd)
        return {"action": "open_app", "app": name, "status": "ok"}
    return {"action": "open_app", "app": name, "status": "not_found"}


def get_system_info() -> dict:
    """Return real system information from this machine."""
    # ── Processor: read from registry on Windows for real CPU brand string ──
    processor = platform.processor() or platform.machine()
    if OS == "Windows":
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            )
            processor = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
            winreg.CloseKey(key)
        except Exception as e:
            print(f"[CIPHER] winreg CPU read failed: {e}")
    elif OS == "Darwin":
        try:
            import subprocess as _sp
            out = _sp.check_output(["sysctl", "-n", "machdep.cpu.brand_string"]).decode().strip()
            if out:
                processor = out
        except:
            pass
    elif OS == "Linux":
        try:
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if "model name" in line.lower():
                        processor = line.split(":", 1)[1].strip()
                        break
        except:
            pass

    # ── RAM: use psutil for accurate total ──
    ram_str = "Unknown"
    if _psutil:
        try:
            mem = _psutil.virtual_memory()
            ram_gb = round(mem.total / (1024 ** 3), 1)
            ram_str = f"{ram_gb} GB"
        except Exception as e:
            print(f"[CIPHER] psutil RAM read failed: {e}")

    # ── Hostname ──
    try:
        import socket
        hostname = socket.gethostname()
    except:
        hostname = "Unknown"

    gpu_info = get_gpu_stats()
    gpu_name = gpu_info.get("name") or ("Not detected" if not gpu_info.get("available") else "Unknown GPU")

    return {
        "os": f"{OS} {platform.release()}",
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": processor,
        "gpu": gpu_name,
        "ram": ram_str,
        "hostname": hostname,
        "python": sys.version.split()[0],
        "time": datetime.now().strftime("%H:%M:%S"),
        "date": datetime.now().strftime("%A, %B %d %Y"),
    }


_last_screenshot_time = 0
_screenshot_lock = threading.Lock()

def screenshot() -> dict:
    """Take a screenshot and save to Desktop. Supports Wayland (grim), X11, macOS, and Windows."""
    if IS_CLOUD:
        return {"action": "screenshot", "status": "error",
                "reply": "Taking screenshots is only supported when running CIPHER locally on your device."}
    global _last_screenshot_time
    with _screenshot_lock:
        now = time.time()
        if now - _last_screenshot_time < 10:
            remaining = round(10 - (now - _last_screenshot_time))
            return {"action": "screenshot", "status": "cooldown",
                    "reply": f"Screenshot taken just now. Please wait {remaining}s before taking another."}
        _last_screenshot_time = now
    desktop = Path.home() / "Desktop"
    desktop.mkdir(exist_ok=True)
    fname = desktop / f"cipher_screenshot_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
    if OS == "Linux":
        for tool in (["grim", str(fname)], ["scrot", str(fname)], ["gnome-screenshot", "-f", str(fname)]):
            if _shutil.which(tool[0]):
                try:
                    subprocess.run(tool, check=True, timeout=5)
                    return {"action": "screenshot", "path": str(fname), "status": "ok",
                            "reply": f"Screenshot saved to Desktop as {fname.name}."}
                except Exception:
                    continue
    elif OS == "Darwin":
        try:
            subprocess.run(["screencapture", str(fname)], check=True, timeout=5)
            return {"action": "screenshot", "path": str(fname), "status": "ok",
                    "reply": f"Screenshot saved to Desktop as {fname.name}."}
        except Exception:
            pass
    try:
        from PIL import ImageGrab
        img = ImageGrab.grab()
        img.save(fname)
        return {"action": "screenshot", "path": str(fname), "status": "ok",
                "reply": f"Screenshot saved to Desktop as {fname.name}."}
    except Exception as e:
        return {"action": "screenshot", "status": "error", "detail": str(e),
                "reply": f"Screenshot failed: {e}"}


def _windows_volume_action(action: str, value=None):
    """Execute a Windows pycaw COM volume operation safely inside any worker thread."""
    import comtypes
    from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume
    from comtypes import CLSCTX_ALL

    coinit_ok = False
    try:
        try:
            comtypes.CoInitialize()
            coinit_ok = True
        except OSError:
            # Already initialized (e.g. different COM apartment on main thread)
            pass

        speakers = AudioUtilities.GetSpeakers()
        if hasattr(speakers, "EndpointVolume"):
            ep = speakers.EndpointVolume
        else:
            interface = speakers.Activate(IAudioEndpointVolume._iid_, CLSCTX_ALL, None)
            ep = interface.QueryInterface(IAudioEndpointVolume)

        if action == "get":
            scalar = ep.GetMasterVolumeLevelScalar()
            muted = bool(ep.GetMute())
            return round(scalar * 100), muted
        if action == "set":
            ep.SetMasterVolumeLevelScalar(float(value), None)
            return True
        if action == "mute":
            ep.SetMute(1, None)
            return True
        if action == "unmute":
            ep.SetMute(0, None)
            return True
        return None
    finally:
        if coinit_ok:
            try:
                comtypes.CoUninitialize()
            except Exception:
                pass


def _get_windows_volume_endpoint():
    """Retrieve Windows master volume endpoint (initializes COM if needed)."""
    try:
        import comtypes
        from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume
        from comtypes import CLSCTX_ALL
        try:
            comtypes.CoInitialize()
        except OSError:
            pass
        speakers = AudioUtilities.GetSpeakers()
        if hasattr(speakers, "EndpointVolume"):
            return speakers.EndpointVolume
        interface = speakers.Activate(IAudioEndpointVolume._iid_, CLSCTX_ALL, None)
        return interface.QueryInterface(IAudioEndpointVolume)
    except Exception:
        return None


def _windows_set_volume(level: int) -> bool:
    """Set Windows master volume. Tries thread-safe pycaw first, then PowerShell COM fallback."""
    scalar = round(level / 100.0, 6)
    try:
        if _windows_volume_action("set", scalar):
            print(f"[Volume] pycaw -> {level}%")
            return True
    except Exception as e:
        print(f"[Volume] pycaw failed ({e}), using PowerShell...")
    # Method 2: PowerShell + inline C# (no extra packages needed)
    # IAudioEndpointVolume vtable after IUnknown (0-2):
    #   3:RegisterControlChangeNotify  4:UnregisterControlChangeNotify
    #   5:GetChannelCount  6:SetMasterVolumeLevel(dB)  7:GetMasterVolumeLevel(dB)
    #   8:SetMasterVolumeLevelScalar  <- 5 gap methods needed
    cs_type = (
        'using System; using System.Runtime.InteropServices;\n'
        '[ComImport,Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] class MMDev {}\n'
        '[Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]\n'
        'interface IMMEnum { int _x(); [PreserveSig] int GetDef(int a,int b,out IMMD d); }\n'
        '[Guid("D666063F-1587-4E43-81F1-B948E807363F"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]\n'
        'interface IMMD { [PreserveSig] int Act(ref Guid g,uint c,IntPtr p,[MarshalAs(UnmanagedType.IUnknown)] out object v); }\n'
        '[Guid("5CDF2C82-841E-4546-9722-0CF74078229A"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]\n'
        'interface IAEVol { int _1();int _2();int _3();int _4();int _5(); [PreserveSig] int SetScalar(float v,Guid g); }\n'
        'public static class VC {\n'
        '    public static void Set(float v) {\n'
        '        var e=(IMMEnum)(new MMDev()); IMMD d; e.GetDef(0,1,out d);\n'
        '        Guid g=new Guid("5CDF2C82-841E-4546-9722-0CF74078229A"); object ep; d.Act(ref g,23,IntPtr.Zero,out ep);\n'
        '        ((IAEVol)ep).SetScalar(v,Guid.Empty);\n'
        '    }\n'
        '}'
    )
    ps_script = f"Add-Type -TypeDefinition @'\n{cs_type}\n'@ -ErrorAction Stop\n[VC]::Set([float]{scalar})\n"
    try:
        tmp = Path(os.environ.get('TEMP', str(Path(__file__).parent))) / '_cv.ps1'
        tmp.write_text(ps_script, encoding='utf-8')
        r = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(tmp)],
            capture_output=True, text=True, timeout=12
        )
        try: tmp.unlink()
        except: pass
        if r.returncode == 0:
            print(f"[Volume] PowerShell -> {level}%")
            return True
        print(f"[Volume] PS error: {r.stderr[:200]}")
    except Exception as e:
        print(f"[Volume] PS exception: {e}")
    return False


def set_volume(level: int) -> dict:
    """Set system volume (0-100). Works on Windows/macOS/Linux."""
    if IS_CLOUD:
        return {"action": "set_volume", "level": level, "status": "error",
                "reply": "Volume control is only supported when running CIPHER locally on your device."}
    level = max(0, min(100, level))
    if OS == "Windows":
        ok = _windows_set_volume(level)
        reply = f"Volume set to {level}%." if ok else f"Volume command sent ({level}%) — if unchanged, run: pip install pycaw"
    elif OS == "Darwin":
        run_cmd(f"osascript -e 'set volume output volume {level}'")
        reply = f"Volume set to {level}%."
    elif OS == "Linux":
        if _shutil.which("wpctl"):
            run_cmd(["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", f"{level}%"])
        elif _shutil.which("pactl"):
            run_cmd(["pactl", "set-sink-volume", "@DEFAULT_SINK@", f"{level}%"])
        else:
            run_cmd(["amixer", "-q", "sset", "Master", f"{level}%"])
        reply = f"Volume set to {level}%."
    else:
        reply = f"Volume control not supported on {OS}."
    return {"action": "set_volume", "level": level, "status": "ok", "reply": reply}


def adjust_volume(delta: int) -> dict:
    """Increase or decrease system volume by `delta` percentage points cleanly."""
    if IS_CLOUD:
        return {"action": "set_volume", "status": "error",
                "reply": "Volume control is only supported when running CIPHER locally on your device."}
    cur = get_volume()
    if cur.get("status") == "ok" and isinstance(cur.get("level"), (int, float)):
        prev = int(cur["level"])
        new_level = max(0, min(100, prev + delta))
        if delta > 0 and cur.get("muted") and OS == "Windows":
            try:
                _windows_volume_action("unmute")
            except Exception:
                pass
        res = set_volume(new_level)
        if res.get("status") == "ok":
            verb = "increased" if delta > 0 else "decreased"
            if new_level == prev:
                res["reply"] = f"Volume is already at {new_level}%."
            else:
                res["reply"] = f"Volume {verb} from {prev}% to {new_level}%."
            res["previous"] = prev
        return res

    # Fallback when no direct mixer readout is available (skip hardware keypress in tests)
    step = abs(int(delta)) or 10
    if OS == "Windows" and not os.environ.get("CIPHER_TESTING"):
        try:
            import ctypes
            vk = 0xAF if delta > 0 else 0xAE  # VK_VOLUME_UP / VK_VOLUME_DOWN
            presses = max(1, round(step / 2))
            for _ in range(presses):
                ctypes.windll.user32.keybd_event(vk, 0, 0, 0)
                ctypes.windll.user32.keybd_event(vk, 0, 2, 0)
            return {"action": "set_volume", "delta": delta, "status": "ok",
                    "reply": f"Volume {'increased' if delta > 0 else 'decreased'}."}
        except Exception as e:
            return {"action": "set_volume", "status": "error", "reply": f"Could not adjust volume: {e}"}
    elif OS == "Linux" and _shutil.which("wpctl"):
        op = "+" if delta > 0 else "-"
        run_cmd(["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", f"{step}%{op}"])
        return {"action": "set_volume", "delta": delta, "status": "ok",
                "reply": f"Volume {'increased' if delta > 0 else 'decreased'} by {step}%."}
    return {"action": "set_volume", "status": "error", "reply": "Could not read or adjust system volume."}


def get_volume() -> dict:
    """Retrieve current system volume level and mute state."""
    if IS_CLOUD:
        return {"action": "get_volume", "status": "error", "reply": "Volume check is only supported when running CIPHER locally on your device."}
    if OS == "Windows":
        try:
            res = _windows_volume_action("get")
            if res is not None:
                level, muted = res
                mute_str = " (muted)" if muted else ""
                return {
                    "action": "get_volume",
                    "status": "ok",
                    "level": level,
                    "muted": muted,
                    "reply": f"Current system volume is {level}%{mute_str}."
                }
        except Exception as e:
            return {"action": "get_volume", "status": "error", "reply": f"Could not read volume: {e}"}
    elif OS == "Darwin":
        try:
            vol_out = subprocess.check_output(["osascript", "-e", "output volume of (get volume settings)"], text=True, timeout=3).strip()
            mute_out = subprocess.check_output(["osascript", "-e", "output muted of (get volume settings)"], text=True, timeout=3).strip()
            level = int(vol_out) if vol_out.isdigit() else 50
            muted = (mute_out.lower() == "true")
            mute_str = " (muted)" if muted else ""
            return {
                "action": "get_volume",
                "status": "ok",
                "level": level,
                "muted": muted,
                "reply": f"🔊 Current system volume is {level}%{mute_str}."
            }
        except Exception as e:
            return {"action": "get_volume", "status": "error", "reply": f"Could not read volume on macOS: {e}"}
    elif OS == "Linux":
        if _shutil.which("wpctl"):
            try:
                out = subprocess.check_output(["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"], text=True, timeout=3)
                wp_m = re.search(r"Volume:\s*([0-9.]+)", out)
                if wp_m:
                    level = max(0, min(150, round(float(wp_m.group(1)) * 100)))
                    muted = "[MUTED]" in out.upper()
                    mute_str = " (muted)" if muted else ""
                    return {
                        "action": "get_volume",
                        "status": "ok",
                        "level": level,
                        "muted": muted,
                        "reply": f"🔊 Current system volume is {level}%{mute_str}.",
                    }
                vol_m = re.search(r'\[(\d+)%\]', out)
                mute_m = re.search(r'\[(on|off)\]', out)
                if vol_m:
                    level = int(vol_m.group(1))
                    muted = (mute_m.group(1).lower() == "off") if mute_m else False
                    mute_str = " (muted)" if muted else ""
                    return {
                        "action": "get_volume",
                        "status": "ok",
                        "level": level,
                        "muted": muted,
                        "reply": f"🔊 Current system volume is {level}%{mute_str}.",
                    }
            except Exception:
                pass
        try:
            out = subprocess.check_output(["amixer", "sget", "Master"], text=True, timeout=3)
            vol_m = re.search(r'\[(\d+)%\]', out)
            mute_m = re.search(r'\[(on|off)\]', out)
            level = int(vol_m.group(1)) if vol_m else 50
            muted = (mute_m.group(1).lower() == "off") if mute_m else False
            mute_str = " (muted)" if muted else ""
            return {
                "action": "get_volume",
                "status": "ok",
                "level": level,
                "muted": muted,
                "reply": f"🔊 Current system volume is {level}%{mute_str}."
            }
        except Exception:
            try:
                out = subprocess.check_output(["pactl", "get-sink-volume", "@DEFAULT_SINK@"], text=True, timeout=3)
                vol_m = re.search(r'/ (\d+)% /', out)
                level = int(vol_m.group(1)) if vol_m else 50
                return {
                    "action": "get_volume",
                    "status": "ok",
                    "level": level,
                    "muted": False,
                    "reply": f"🔊 Current system volume is {level}%."
                }
            except Exception as e:
                return {"action": "get_volume", "status": "error", "reply": f"Could not read volume on Linux: {e}"}
    return {"action": "get_volume", "status": "error", "reply": f"Volume checking not supported on {OS}."}


# ── Weather ──────────────────────────────────────────────────────────────
def get_weather(city: str) -> dict:
    """Get weather via wttr.in (free, no API key needed)."""
    if not _requests:
        return {"action": "weather", "reply": "Weather unavailable: install requests."}
    try:
        clean_city = (city or "").strip()
        is_auto = not clean_city or clean_city.lower() == "auto"
        city_q = "" if is_auto else clean_city.replace(' ', '+')
        r = _requests.get(f"https://wttr.in/{city_q}?format=j1", timeout=5)
        r.raise_for_status()
        j = r.json()
        cur = j['current_condition'][0]
        desc = (cur['weatherDesc'][0]['value'] or "").strip()
        temp_c = cur['temp_C']
        feels = cur['FeelsLikeC']
        humidity = cur['humidity']
        wind = cur['windspeedKmph']
        display_city = clean_city.title()
        if is_auto:
            area = (j.get("nearest_area") or [{}])[0]
            area_vals = area.get("areaName") or [{}]
            display_city = (area_vals[0].get("value") or "Current Location").strip()
        reply = (f"Weather in {display_city}: {desc}, {temp_c}°C "
                 f"(feels like {feels}°C). Humidity {humidity}%, Wind {wind} km/h.")
        return {"action": "weather", "city": display_city, "reply": reply, "status": "ok"}
    except Exception as e:
        if is_offline_error(e):
            return {
                "action": "weather",
                "status": "offline",
                "reply": f"Weather service is unavailable while offline. All local desktop controls (apps, volume, notes, traps) remain active."
            }
        return {"action": "weather", "reply": f"Couldn't fetch weather for '{city}': {e}"}


# ── Clipboard ────────────────────────────────────────────────────────────
def clipboard_read() -> dict:
    if not _pyperclip:
        return {"action": "clipboard", "reply": "Clipboard unavailable: install pyperclip."}
    try:
        content = _pyperclip.paste()
        if not content.strip():
            return {"action": "clipboard", "reply": "Clipboard is empty."}
        short = content[:300] + ('...' if len(content) > 300 else '')
        return {"action": "clipboard", "reply": f"Clipboard: {short}"}
    except Exception as e:
        return {"action": "clipboard", "reply": f"Couldn't read clipboard: {e}"}

def clipboard_write(text: str) -> dict:
    if not _pyperclip:
        return {"action": "clipboard", "reply": "Clipboard unavailable: install pyperclip."}
    try:
        _pyperclip.copy(text)
        short = text[:80] + ('...' if len(text) > 80 else '')
        return {"action": "clipboard", "reply": f"Copied to clipboard: '{short}'"}
    except Exception as e:
        return {"action": "clipboard", "reply": f"Couldn't copy: {e}"}

def clipboard_clear() -> dict:
    if not _pyperclip:
        return {"action": "clipboard", "reply": "Clipboard unavailable: install pyperclip."}
    try:
        _pyperclip.copy("")
        return {"action": "clipboard", "status": "ok", "reply": "📋 Clipboard has been cleared."}
    except Exception as e:
        return {"action": "clipboard", "status": "error", "reply": f"Couldn't clear clipboard: {e}"}


# ── File / folder opener ──────────────────────────────────────────────────
FOLDER_MAP = {
    "downloads":  Path.home() / "Downloads",
    "documents":  Path.home() / "Documents",
    "desktop":    Path.home() / "Desktop",
    "pictures":   Path.home() / "Pictures",
    "music":      Path.home() / "Music",
    "videos":     Path.home() / "Videos",
    "appdata":    Path(os.environ.get("APPDATA", Path.home())),
    "temp":       Path(os.environ.get("TEMP", "/tmp")),
}
def open_folder(name: str) -> dict:
    if IS_CLOUD:
        return {"action": "open_folder", "reply": "Accessing local folders is only supported when running CIPHER locally on your device."}
    key = name.lower().strip()
    folder = FOLDER_MAP.get(key)
    if not folder:
        # Try it as a literal path
        folder = Path(name)
    if folder and folder.exists():
        if OS == "Windows":
            subprocess.Popen(f'explorer "{folder}"')
        elif OS == "Darwin":
            subprocess.Popen(["open", str(folder)])
        else:
            subprocess.Popen(["xdg-open", str(folder)])
        return {"action": "open_folder", "reply": f"Opening {folder.name or name} folder."}
    return {"action": "open_folder", "reply": f"Folder '{name}' not found."}


# ── Battery, CPU & GPU ─────────────────────────────────────────────────────
_GPU_CACHE = {"ts": 0.0, "data": None}
_GPU_LOCK = threading.Lock()
_CPU_CACHE = {"ts": 0.0, "val": None}
_CPU_LOCK = threading.Lock()


def _read_cpu_percent(force_refresh: bool = False) -> float:
    """Sample CPU utilization with a 1s TTL lock so concurrent polls never reset psutil deltas to 0%."""
    if not _psutil:
        return 0.0
    now = time.time()
    with _CPU_LOCK:
        if not force_refresh and _CPU_CACHE["val"] is not None and (now - _CPU_CACHE["ts"]) < 1.0:
            return float(_CPU_CACHE["val"])
        val = float(_psutil.cpu_percent(interval=0.2))
        _CPU_CACHE["ts"] = time.time()
        _CPU_CACHE["val"] = val
        return val


def get_gpu_stats(force_refresh: bool = False) -> dict:
    """Read live GPU utilization, VRAM, and temperature (NVIDIA + Linux/Windows fallback)."""
    now = time.time()
    with _GPU_LOCK:
        if not force_refresh and _GPU_CACHE["data"] is not None and (now - _GPU_CACHE["ts"]) < 2.0:
            return dict(_GPU_CACHE["data"])

    result = {
        "available": False,
        "name": None,
        "utilization_percent": None,
        "memory_used_mb": None,
        "memory_total_mb": None,
        "temperature_c": None,
    }

    nvidia_bin = _shutil.which("nvidia-smi")
    if nvidia_bin:
        try:
            out = subprocess.check_output(
                [
                    nvidia_bin,
                    "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                    "--format=csv,noheader,nounits",
                ],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=1.5,
            ).strip()
            if out:
                first = out.splitlines()[0]
                parts = [p.strip() for p in first.split(",")]
                if len(parts) >= 4:
                    def _num(val):
                        try:
                            return round(float(val), 1)
                        except (TypeError, ValueError):
                            return None
                    result["available"] = True
                    result["name"] = parts[0] or "NVIDIA GPU"
                    util = _num(parts[1])
                    result["utilization_percent"] = int(round(util)) if util is not None else None
                    result["memory_used_mb"] = int(round(_num(parts[2]))) if _num(parts[2]) is not None else None
                    result["memory_total_mb"] = int(round(_num(parts[3]))) if _num(parts[3]) is not None else None
                    result["temperature_c"] = _num(parts[4]) if len(parts) >= 5 else None
        except Exception:
            pass

    if not result["available"] and OS == "Linux":
        try:
            import glob
            for p in glob.glob("/sys/class/drm/card*/device/gpu_busy_percent"):
                raw = Path(p).read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    result["available"] = True
                    result["name"] = "Linux DRM GPU"
                    result["utilization_percent"] = int(raw)
                    break
        except Exception:
            pass

    if not result["available"] and OS == "Windows" and not os.environ.get("CIPHER_TESTING"):
        try:
            out = subprocess.check_output(
                [
                    "powershell", "-NoProfile", "-Command",
                    "(Get-CimInstance Win32_VideoController | Select-Object -First 1 -ExpandProperty Name)",
                ],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
            ).strip()
            if out:
                result["name"] = out
        except Exception:
            pass

    with _GPU_LOCK:
        _GPU_CACHE["ts"] = now
        _GPU_CACHE["data"] = dict(result)
    return result


def _collect_live_stats() -> dict:
    """Gather current CPU, RAM, GPU, Battery, and Disk metrics safely."""
    cpu = 0.0
    ram_used = 0.0
    ram_total = 0.0
    ram_percent = 0.0
    battery_data = {"present": False, "percent": 0, "charging": False}
    if _psutil:
        cpu = _read_cpu_percent()
        mem = _psutil.virtual_memory()
        _GiB = 1024 ** 3
        ram_used = round(mem.used / _GiB, 1)
        ram_total = round(mem.total / _GiB, 1)
        ram_percent = mem.percent
        bat = _psutil.sensors_battery()
        if bat:
            battery_data = {
                "present": True,
                "percent": round(bat.percent),
                "charging": bool(bat.power_plugged),
            }
    return {
        "cpu": cpu,
        "ram_used": ram_used,
        "ram_total": ram_total,
        "ram_percent": ram_percent,
        "gpu": get_gpu_stats(),
        "battery": battery_data,
        "disk": get_disk_space(),
        "uptime": get_system_uptime(),
    }


def _build_llm_system_prompt() -> str:
    """Build local-LLM system prompt enriched with real-time CPU/GPU/RAM/Disk telemetry."""
    base = (
        "You are CIPHER, a fast, privacy-first on-device Jarvis AI assistant running locally on the user's machine. "
        "Respond concisely, practically, and accurately. Use the live host telemetry below whenever the user asks about CPU, GPU, RAM, storage, battery, or system state."
    )
    try:
        st = _collect_live_stats()
        gpu = st.get("gpu") or {}
        if gpu.get("available") and gpu.get("utilization_percent") is not None:
            gpu_str = (
                f"{gpu.get('name')} ({gpu.get('utilization_percent')}% util, "
                f"VRAM {gpu.get('memory_used_mb')}/{gpu.get('memory_total_mb')} MiB, "
                f"{gpu.get('temperature_c')}°C)"
            )
        elif gpu.get("name"):
            gpu_str = gpu["name"]
        else:
            gpu_str = "Unavailable"
        disk = st.get("disk") or {}
        bat = st.get("battery") or {}
        bat_str = f"{bat.get('percent')}% ({'charging' if bat.get('charging') else 'on battery'})" if bat.get("present") else "AC / desktop"
        snapshot = (
            f"\n\nLive Host Telemetry ({OS} {platform.release()}): "
            f"CPU {st.get('cpu')}% | "
            f"RAM {st.get('ram_used')}/{st.get('ram_total')} GiB ({st.get('ram_percent')}%) | "
            f"GPU {gpu_str} | "
            f"Storage {disk.get('free_gb', '?')} GiB free ({disk.get('percent', '?')}% used) | "
            f"Power {bat_str}."
        )
        return base + snapshot
    except Exception:
        return base


def get_battery_cpu() -> dict:
    if not _psutil:
        return {"action": "battery_cpu", "reply": "psutil not installed. Run: pip install psutil"}
    try:
        st = _collect_live_stats()
        parts = [
            f"CPU: {st['cpu']}%",
            f"RAM: {st['ram_used']} GiB / {st['ram_total']} GiB ({st['ram_percent']}%)",
        ]
        gpu = st.get("gpu") or {}
        if gpu.get("available") and gpu.get("utilization_percent") is not None:
            vram = (
                f", VRAM {gpu['memory_used_mb']}/{gpu['memory_total_mb']} MiB"
                if gpu.get("memory_total_mb") else ""
            )
            temp = f", {gpu['temperature_c']}°C" if gpu.get("temperature_c") is not None else ""
            parts.append(f"GPU ({gpu['name']}): {gpu['utilization_percent']}%{vram}{temp}")
        elif gpu.get("name"):
            parts.append(f"GPU: {gpu['name']}")
        bat = st.get("battery") or {}
        if bat.get("present"):
            plug_status = "charging" if bat.get("charging") else "on battery"
            parts.append(f"Battery: {bat.get('percent')}% ({plug_status})")
        else:
            parts.append("Battery: not detected")
        disk = st.get("disk") or {}
        if disk.get("free_gb") is not None:
            parts.append(f"Storage: {disk['free_gb']} GiB free")

        reply = " | ".join(parts)
        if IS_CLOUD:
            reply = f"Cloud Server Stats: {reply} (Note: CIPHER is running in cloud mode)"
        return {"action": "battery_cpu", "reply": reply, "stats": st}
    except Exception as e:
        return {"action": "battery_cpu", "reply": f"Could not get system stats: {e}"}


# ── Disk Space & Storage ──────────────────────────────────────────────────
def _scan_top_home_folders(max_items: int = 5, budget_sec: float = 0.45) -> list[tuple[str, int]]:
    """Quick bounded scan of top-level user directories to surface biggest storage consumers."""
    items: list[tuple[str, int]] = []
    try:
        home = Path.home()
        if not home.exists():
            return []
        deadline = time.time() + budget_sec
        with os.scandir(home) as it:
            for entry in it:
                if time.time() > deadline:
                    break
                name = entry.name
                if name.startswith("."):
                    continue
                try:
                    if entry.is_file(follow_symlinks=False):
                        items.append((name, entry.stat().st_size))
                    elif entry.is_dir(follow_symlinks=False):
                        total = 0
                        seen = 0
                        for root, _, files in os.walk(entry.path):
                            for fname in files:
                                try:
                                    total += os.path.getsize(os.path.join(root, fname))
                                except OSError:
                                    pass
                                seen += 1
                                if seen >= 2500 or time.time() > deadline:
                                    break
                            if seen >= 2500 or time.time() > deadline:
                                break
                        if total > 0:
                            items.append((name, total))
                except OSError:
                    continue
        items.sort(key=lambda x: x[1], reverse=True)
        return items[:max_items]
    except Exception:
        return []


def get_disk_space() -> dict:
    if not _psutil:
        return {"action": "disk_space", "reply": "psutil not installed."}
    try:
        if OS == "Windows":
            drive = Path.home().drive or "C:"
            path = f"{drive}\\" if not drive.endswith("\\") else drive
        else:
            path = "/"
        usage = _psutil.disk_usage(path)
        _GiB = 1024 ** 3
        total_gb = round(usage.total / _GiB, 1)
        used_gb  = round(usage.used  / _GiB, 1)
        free_gb  = round(usage.free  / _GiB, 1)
        percent  = usage.percent

        lines = [f"💾 Storage ({path}): {used_gb} GB used / {total_gb} GB ({percent}% used, {free_gb} GB free)."]
        try:
            parts = _psutil.disk_partitions(all=False)
            if len(parts) > 1:
                lines.append("\nDrives / Mounts:")
                for pt in parts[:5]:
                    try:
                        du = _psutil.disk_usage(pt.mountpoint)
                        lines.append(
                            f"• {pt.mountpoint} — {round(du.used / _GiB, 1)}/{round(du.total / _GiB, 1)} GB ({du.percent}% used)"
                        )
                    except Exception:
                        continue
        except Exception:
            pass

        top_folders = _scan_top_home_folders()
        if top_folders:
            lines.append(f"\nTop Space Consumers in {Path.home().name}:")
            for idx, (fname, size_b) in enumerate(top_folders, 1):
                if size_b >= _GiB:
                    sz = f"{round(size_b / _GiB, 2)} GB"
                else:
                    sz = f"{round(size_b / (1024 ** 2))} MB"
                lines.append(f"{idx}. {fname} — {sz}")

        reply = "\n".join(lines)
        return {
            "action": "disk_space",
            "total_gb": total_gb,
            "used_gb": used_gb,
            "free_gb": free_gb,
            "percent": percent,
            "path": path,
            "top_folders": [{"name": k, "bytes": v} for k, v in top_folders],
            "reply": reply,
            "status": "ok"
        }
    except Exception as e:
        return {"action": "disk_space", "reply": f"Could not check disk space: {e}", "status": "error"}


# ── Timers & Countdowns ───────────────────────────────────────────────────
_ACTIVE_TIMERS = {}
_TIMER_LOCK = threading.Lock()

def set_timer(duration_seconds: int, label: str = "") -> dict:
    if duration_seconds <= 0:
        return {"action": "timer", "status": "error", "reply": "Timer duration must be positive."}
    if duration_seconds > 86400:
        return {"action": "timer", "status": "error", "reply": "Timer cannot exceed 24 hours."}
    
    end_time = time.time() + duration_seconds
    with _TIMER_LOCK:
        _ACTIVE_TIMERS["main"] = {
            "duration": duration_seconds,
            "end_time": end_time,
            "label": label or f"{duration_seconds}s",
            "started_at": time.time()
        }
    
    m, s = divmod(duration_seconds, 60)
    h, m = divmod(m, 60)
    parts = []
    if h > 0:
        parts.append(f"{h} hour{'s' if h > 1 else ''}")
    if m > 0:
        parts.append(f"{m} minute{'s' if m > 1 else ''}")
    if s > 0 or not parts:
        parts.append(f"{s} second{'s' if s > 1 else ''}")
    time_desc = " ".join(parts)
    return {
        "action": "timer",
        "subaction": "set",
        "duration": duration_seconds,
        "remaining": duration_seconds,
        "reply": f"⏱️ Timer set for {time_desc}."
    }

def get_timer_status() -> dict:
    with _TIMER_LOCK:
        timer = _ACTIVE_TIMERS.get("main")
        if not timer:
            return {"action": "timer", "subaction": "status", "reply": "No active timer."}
        rem = int(timer["end_time"] - time.time())
        if rem <= 0:
            return {"action": "timer", "subaction": "status", "remaining": 0, "reply": "⏱️ Timer has finished!"}
        m, s = divmod(rem, 60)
        h, m = divmod(m, 60)
        parts = []
        if h > 0:
            parts.append(f"{h}h")
        if m > 0:
            parts.append(f"{m}m")
        parts.append(f"{s}s")
        time_str = " ".join(parts)
        return {
            "action": "timer",
            "subaction": "status",
            "remaining": rem,
            "reply": f"⏱️ Timer: {time_str} remaining."
        }

def cancel_timer() -> dict:
    with _TIMER_LOCK:
        if "main" in _ACTIVE_TIMERS:
            del _ACTIVE_TIMERS["main"]
            return {"action": "timer", "subaction": "cancel", "reply": "⏱️ Timer cancelled."}
        return {"action": "timer", "subaction": "cancel", "reply": "No active timer to cancel."}

def parse_timer_seconds(text: str):
    t = text.lower().strip()
    hours = re.search(r'(\d+)\s*(?:hour|hr)s?', t)
    mins = re.search(r'(\d+)\s*(?:minute|min)s?', t)
    secs = re.search(r'(\d+)\s*(?:second|sec)s?', t)
    total = 0
    if hours:
        total += int(hours.group(1)) * 3600
    if mins:
        total += int(mins.group(1)) * 60
    if secs:
        total += int(secs.group(1))
    if total > 0:
        return total
    short_m = re.search(r'timer\s+(?:for\s+)?(\d+)\s*m\b', t)
    if short_m:
        return int(short_m.group(1)) * 60
    short_s = re.search(r'timer\s+(?:for\s+)?(\d+)\s*s\b', t)
    if short_s:
        return int(short_s.group(1))
    return None


# ── Network IP & Diagnostics ──────────────────────────────────────────────
def get_network_diagnostics() -> dict:
    hostname = socket.gethostname()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('10.255.255.255', 1))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_ip = "127.0.0.1"
        
    online = check_internet_connection()
    status_str = "Connected (Online)" if online else "Disconnected (Offline Mode)"
    reply = (
        f"🌐 Network Diagnostics:\n"
        f"• Local IP: {local_ip}\n"
        f"• Hostname: {hostname}\n"
        f"• Internet: {status_str}"
    )
    return {
        "action": "network_diagnostics",
        "local_ip": local_ip,
        "hostname": hostname,
        "online": online,
        "reply": reply,
        "status": "ok"
    }


# ── Recycle Bin Cleaner ───────────────────────────────────────────────────
def empty_recycle_bin() -> dict:
    if IS_CLOUD:
        return {"action": "empty_recycle_bin", "reply": "Recycle bin cleaning is only supported on a local device."}
    if OS == "Windows":
        try:
            cmd = 'powershell -NoProfile -Command "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"'
            subprocess.run(cmd, shell=True, capture_output=True, timeout=10)
            return {"action": "empty_recycle_bin", "status": "ok", "reply": "🗑️ Recycle Bin has been emptied."}
        except Exception as e:
            return {"action": "empty_recycle_bin", "status": "error", "reply": f"Could not empty Recycle Bin: {e}"}
    elif OS == "Darwin":
        try:
            subprocess.run(["osascript", "-e", 'tell application "Finder" to empty trash'], capture_output=True, timeout=10)
            return {"action": "empty_recycle_bin", "status": "ok", "reply": "🗑️ macOS Trash has been emptied."}
        except Exception as e:
            return {"action": "empty_recycle_bin", "status": "error", "reply": f"Could not empty Trash: {e}"}
    elif OS == "Linux":
        try:
            r = subprocess.run(["gio", "trash", "--empty"], capture_output=True, timeout=10)
            if r.returncode != 0:
                trash_files = Path.home() / ".local" / "share" / "Trash" / "files"
                if trash_files.exists():
                    import shutil
                    for item in trash_files.iterdir():
                        if item.is_dir():
                            shutil.rmtree(item, ignore_errors=True)
                        else:
                            item.unlink(missing_ok=True)
            return {"action": "empty_recycle_bin", "status": "ok", "reply": "🗑️ Linux Trash has been emptied."}
        except Exception as e:
            return {"action": "empty_recycle_bin", "status": "error", "reply": f"Could not empty Trash: {e}"}
    return {"action": "empty_recycle_bin", "reply": f"Trash cleaning is not supported on {OS}."}


# ── Desktop Folder Creator ────────────────────────────────────────────────
def create_desktop_folder(folder_name: str) -> dict:
    if IS_CLOUD:
        return {"action": "create_folder", "reply": "Desktop creation is only supported on a local device."}
    try:
        clean_name = re.sub(r'[\\/*?:"<>|]', '', folder_name).strip()
        if not clean_name:
            return {"action": "create_folder", "status": "error", "reply": "Please specify a valid folder name."}
        desktop = Path.home() / "Desktop"
        target = desktop / clean_name
        target.mkdir(parents=True, exist_ok=True)
        return {"action": "create_folder", "status": "ok", "reply": f"📁 Created folder '{clean_name}' on your Desktop."}
    except Exception as e:
        return {"action": "create_folder", "status": "error", "reply": f"Could not create folder: {e}"}


# ── System Uptime & Boot Time ─────────────────────────────────────────────
def get_system_uptime() -> dict:
    """Calculate operating system uptime and initial boot timestamp."""
    if not _psutil:
        return {"action": "uptime", "status": "error", "reply": "Uptime unavailable: install psutil."}
    try:
        boot_ts = _psutil.boot_time()
        boot_dt = datetime.fromtimestamp(boot_ts)
        uptime_sec = int(time.time() - boot_ts)
        days = uptime_sec // 86400
        hours = (uptime_sec % 86400) // 3600
        minutes = (uptime_sec % 3600) // 60
        parts = []
        if days > 0:
            parts.append(f"{days} day{'s' if days != 1 else ''}")
        if hours > 0:
            parts.append(f"{hours} hr{'s' if hours != 1 else ''}")
        parts.append(f"{minutes} min{'s' if minutes != 1 else ''}")
        uptime_str = ", ".join(parts)
        boot_str = boot_dt.strftime("%Y-%m-%d %I:%M %p")
        return {
            "action": "uptime",
            "status": "ok",
            "uptime_seconds": uptime_sec,
            "uptime_human": uptime_str,
            "boot_time": boot_str,
            "reply": f"⏱️ System Uptime: {uptime_str} (booted on {boot_str})."
        }
    except Exception as e:
        return {"action": "uptime", "status": "error", "reply": f"Could not determine system uptime: {e}"}


# ── Quick Notes ─────────────────────────────────────────────────────────────
NOTES_FILE = Path(__file__).parent / "notes.txt"
def save_note(text: str) -> dict:
    try:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M")
        with open(NOTES_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {text}\n")
        short = text[:80] + ('...' if len(text) > 80 else '')
        return {"action": "note", "reply": f"Note saved: '{short}'"}
    except Exception as e:
        return {"action": "note", "reply": f"Couldn't save note: {e}"}

def read_notes(n: int = 5) -> dict:
    try:
        if not NOTES_FILE.exists():
            return {"action": "note", "reply": "No notes saved yet. Say 'note: ...' to add one."}
        lines = NOTES_FILE.read_text(encoding="utf-8").strip().splitlines()
        if not lines:
            return {"action": "note", "reply": "Notes file is empty."}
        recent = lines[-n:]
        return {"action": "note", "reply": "Recent notes:\n" + "\n".join(recent)}
    except Exception as e:
        return {"action": "note", "reply": f"Couldn't read notes: {e}"}

def clear_notes() -> dict:
    try:
        if NOTES_FILE.exists():
            NOTES_FILE.write_text("", encoding="utf-8")
        return {"action": "note", "status": "ok", "reply": "📝 All saved notes have been cleared."}
    except Exception as e:
        return {"action": "note", "status": "error", "reply": f"Couldn't clear notes: {e}"}


# ── Offline Decision & Random Utilities ────────────────────────────────────
def flip_coin() -> dict:
    outcome = random.choice(["Heads", "Tails"])
    return {"action": "coin", "status": "ok", "result": outcome, "reply": f"🪙 Coin flip: {outcome}!"}

def roll_dice(sides: int = 6) -> dict:
    sides = max(2, sides)
    val = random.randint(1, sides)
    return {"action": "dice", "status": "ok", "sides": sides, "result": val, "reply": f"🎲 You rolled a {val} (d{sides})."}

def random_number(min_val: int = 1, max_val: int = 100) -> dict:
    if min_val > max_val:
        min_val, max_val = max_val, min_val
    val = random.randint(min_val, max_val)
    return {"action": "random_number", "status": "ok", "min": min_val, "max": max_val, "result": val, "reply": f"🔢 Random number between {min_val} and {max_val}: {val}."}


# ── Focus Mode ─────────────────────────────────────────────────────────────
DISTRACTION_SITES = ["youtube", "instagram", "twitter", "facebook", "reddit", "netflix", "tiktok"]
DISTRACTION_APPS  = ["spotify", "discord", "steam", "whatsapp"]
def focus_mode_on() -> dict:
    if IS_CLOUD:
        return {"action": "focus_mode", "reply": "Focus mode is only supported when running CIPHER locally on your device."}
    closed = []
    for site in DISTRACTION_SITES:
        r = close_window_by_title(site.capitalize())
        if "Closing" in r.get("reply", ""):
            closed.append(site)
    for app in DISTRACTION_APPS:
        r = close_app(app)
        if "closed" in r.get("reply", "").lower():
            closed.append(app)
    msg = f"Focus mode ON. Closed: {', '.join(closed)}." if closed else "Focus mode ON. No distractions were open."
    return {"action": "focus_mode", "reply": msg}

def focus_mode_off() -> dict:
    return {"action": "focus_mode", "reply": "Focus mode OFF. You're free to relax again."}


# ── Switch to window (tab switcher) ─────────────────────────────
def switch_to_window(keyword: str) -> dict:
    if IS_CLOUD:
        return {"action": "switch_window", "reply": "Window switching is only supported when running CIPHER locally on your device."}
    
    if OS == "Darwin":
        try:
            r = subprocess.run(["osascript", "-e", f'tell application "{keyword}" to activate'], capture_output=True, timeout=3)
            if r.returncode == 0:
                return {"action": "switch_window", "status": "ok", "reply": f"Switched to '{keyword}' application."}
            return {"action": "switch_window", "status": "not_found", "reply": f"Could not find or switch to application '{keyword}'."}
        except Exception as e:
            return {"action": "switch_window", "status": "error", "reply": f"Couldn't switch application on macOS: {e}"}

    if OS == "Linux":
        kw_low = keyword.lower()
        for client in _hypr_clients():
            title = str(client.get("title") or "")
            cls = str(client.get("class") or "")
            addr = str(client.get("address") or "")
            if addr and (kw_low in title.lower() or kw_low in cls.lower()):
                r = subprocess.run(["hyprctl", "dispatch", "focuswindow", f"address:{addr}"], capture_output=True, timeout=3)
                if r.returncode == 0:
                    return {"action": "switch_window", "status": "ok", "reply": f"Switched to '{title or keyword}' window."}
        try:
            if _shutil.which("wmctrl"):
                r = subprocess.run(["wmctrl", "-a", keyword], capture_output=True, timeout=3)
                if r.returncode == 0:
                    return {"action": "switch_window", "status": "ok", "reply": f"Switched to '{keyword}' window."}
            if _shutil.which("xdotool"):
                r2 = subprocess.run(["xdotool", "search", "--name", keyword, "windowactivate"], capture_output=True, timeout=3)
                if r2.returncode == 0:
                    return {"action": "switch_window", "status": "ok", "reply": f"Switched to '{keyword}' window."}
            return {"action": "switch_window", "status": "not_found", "reply": f"No window found matching '{keyword}'."}
        except Exception as e:
            return {"action": "switch_window", "status": "error", "reply": f"Couldn't switch window on Linux: {e}"}

    try:
        import ctypes
        found = []
        def enum_handler(hwnd, _):
            length = ctypes.windll.user32.GetWindowTextLengthW(hwnd)
            if length > 0 and ctypes.windll.user32.IsWindowVisible(hwnd):
                buf = ctypes.create_unicode_buffer(length + 1)
                ctypes.windll.user32.GetWindowTextW(hwnd, buf, length + 1)
                if keyword.lower() in buf.value.lower():
                    found.append(hwnd)
            return True
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_int, ctypes.c_int)
        ctypes.windll.user32.EnumWindows(WNDENUMPROC(enum_handler), 0)
        if found:
            hwnd = found[0]
            # Restore if minimized, then bring to front
            ctypes.windll.user32.ShowWindow(hwnd, 9)   # SW_RESTORE
            ctypes.windll.user32.SetForegroundWindow(hwnd)
            return {"action": "switch_window", "reply": f"Switched to '{keyword}' window."}
        return {"action": "switch_window", "reply": f"No window found matching '{keyword}'. Is it open?"}
    except Exception as e:
        return {"action": "switch_window", "reply": f"Couldn't switch window: {e}"}


# ── Background Apps ───────────────────────────────────────────────────────────
def get_running_apps() -> dict:
    """Get a list of currently running visible windows/apps across Windows, macOS, and Linux."""
    if IS_CLOUD:
        return {"action": "running_apps", "apps": [], "reply": "Retrieving background applications is only supported when running CIPHER locally on your device."}
    
    if OS == "Darwin":
        try:
            out = subprocess.check_output(
                ["osascript", "-e", 'tell application "System Events" to get name of (every process whose background only is false)'],
                text=True, timeout=3
            ).strip()
            apps = [a.strip() for a in out.split(",") if a.strip()]
            return {"action": "running_apps", "apps": apps, "reply": f"Found {len(apps)} running applications: {', '.join(apps[:5])}."}
        except Exception as e:
            return {"action": "running_apps", "apps": [], "reply": f"Couldn't get running applications on macOS: {e}"}

    if OS == "Linux":
        hypr = _hypr_clients()
        if hypr:
            apps = [str(c.get("title") or c.get("class") or "").strip() for c in hypr if c.get("title") or c.get("class")]
            if apps:
                return {"action": "running_apps", "apps": apps, "reply": f"Found {len(apps)} visible windows: {', '.join(apps[:5])}."}
        try:
            if _shutil.which("wmctrl"):
                out = subprocess.check_output(["wmctrl", "-l"], text=True, timeout=3)
                apps = []
                for line in out.splitlines():
                    parts = line.split(None, 3)
                    if len(parts) >= 4 and parts[3].strip():
                        apps.append(parts[3].strip())
                if apps:
                    return {"action": "running_apps", "apps": apps, "reply": f"Found {len(apps)} visible windows: {', '.join(apps[:5])}."}
        except Exception:
            pass
        if _psutil:
            apps = list(set(p.info['name'] for p in _psutil.process_iter(['name']) if p.info.get('name') and not p.info['name'].startswith('kworker')))[:10]
            return {"action": "running_apps", "apps": apps, "reply": f"Found {len(apps)} running applications."}
        return {"action": "running_apps", "apps": [], "reply": "Could not retrieve running applications on Linux."}

    try:
        import ctypes
        apps = []
        def enum_handler(hwnd, _):
            length = ctypes.windll.user32.GetWindowTextLengthW(hwnd)
            if length > 0 and ctypes.windll.user32.IsWindowVisible(hwnd):
                buf = ctypes.create_unicode_buffer(length + 1)
                ctypes.windll.user32.GetWindowTextW(hwnd, buf, length + 1)
                title = buf.value
                # Filter out default Windows 10/11 system windows
                ignore_titles = ["Program Manager", "Settings", "Microsoft Text Input Application", "Taskbar", "Snipping Tool"]
                if title not in ignore_titles and "cipher" not in title.lower() and "gemini" not in title.lower() and "default ime" not in title.lower() and "msctfime" not in title.lower():
                    apps.append(title)
            return True
            
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_int, ctypes.c_int)
        ctypes.windll.user32.EnumWindows(WNDENUMPROC(enum_handler), 0)
        
        unique_apps = list(set(apps))
        
        if not unique_apps:
            return {"action": "running_apps", "apps": [], "reply": "No background applications found."}
            
        return {"action": "running_apps", "apps": unique_apps, "reply": f"Found {len(unique_apps)} background applications."}
    except Exception as e:
        print(f"[CIPHER] get_running_apps error: {e}")
        return {"action": "running_apps", "apps": [], "reply": f"Couldn't get running applications."}


# ── Top Memory, CPU & GPU Processes ───────────────────────────────────────
def _fmt_bytes(num_bytes: int) -> str:
    if num_bytes >= 1024 ** 3:
        return f"{round(num_bytes / (1024 ** 3), 1)} GB"
    return f"{round(num_bytes / (1024 ** 2))} MB"


def get_top_processes(n: int = 6) -> dict:
    if not _psutil:
        return {"action": "top_processes", "reply": "psutil not installed."}
    try:
        proc_map = {}
        for p in _psutil.process_iter(['name', 'memory_info']):
            try:
                name = p.info.get('name')
                if not name:
                    continue
                mem_info = p.info.get('memory_info')
                if mem_info:
                    proc_map[name] = proc_map.get(name, 0) + mem_info.rss
            except Exception:
                pass

        sorted_procs = sorted(proc_map.items(), key=lambda x: x[1], reverse=True)[:n]
        mem = _psutil.virtual_memory()
        _GiB = 1024 ** 3
        header = f"Memory: {round(mem.used / _GiB, 1)} / {round(mem.total / _GiB, 1)} GiB ({mem.percent}% used)"
        lines = [f"{i}. {name} — {_fmt_bytes(rss)}" for i, (name, rss) in enumerate(sorted_procs, 1)]
        reply = f"{header}\n\n🧠 Top Memory-Consuming Apps:\n" + "\n".join(lines)
        return {
            "action": "top_processes",
            "processes": [{"name": k, "rss_bytes": v} for k, v in sorted_procs],
            "reply": reply,
            "status": "ok"
        }
    except Exception as e:
        return {"action": "top_processes", "reply": f"Could not list processes: {e}", "status": "error"}


def get_top_cpu_processes(n: int = 6) -> dict:
    """Measure live CPU utilization and pinpoint the top CPU-consuming applications."""
    if not _psutil:
        return {"action": "top_cpu_processes", "reply": "psutil not installed."}
    try:
        cores = _psutil.cpu_count(logical=True) or 1
        sampled = []
        for p in _psutil.process_iter(['pid', 'name', 'memory_info']):
            try:
                name = (p.info.get('name') or '').strip()
                if not name or name.lower() in ("system idle process", "idle") or p.info.get('pid') == 0:
                    continue
                p.cpu_percent(None)
                sampled.append(p)
            except Exception:
                continue

        time.sleep(0.2)
        total_cpu = _read_cpu_percent()

        agg = {}
        for p in sampled:
            try:
                raw_cpu = float(p.cpu_percent(None) or 0.0)
                name = (p.info.get('name') or '').strip()
                rss = p.info.get('memory_info').rss if p.info.get('memory_info') else 0
                cur = agg.get(name, {"raw_cpu": 0.0, "rss": 0})
                cur["raw_cpu"] += raw_cpu
                cur["rss"] += rss
                agg[name] = cur
            except Exception:
                continue

        ranked = sorted(agg.items(), key=lambda kv: (kv[1]["raw_cpu"], kv[1]["rss"]), reverse=True)[:n]
        lines = []
        top_list = []
        for idx, (name, info) in enumerate(ranked, 1):
            norm_pct = round(info["raw_cpu"] / cores, 1)
            raw_pct = round(info["raw_cpu"], 1)
            ram_str = _fmt_bytes(info["rss"])
            lines.append(f"{idx}. {name} — {norm_pct}% total CPU ({raw_pct}% core · {ram_str} RAM)")
            top_list.append({"name": name, "cpu_percent": norm_pct, "raw_cpu_percent": raw_pct, "rss_bytes": info["rss"]})

        reply = f"CPU: {total_cpu}% across {cores} logical cores\n\n⚡ Top CPU-Consuming Apps:\n" + (
            "\n".join(lines) if lines else "No active user processes detected."
        )
        return {
            "action": "top_cpu_processes",
            "cpu_percent": total_cpu,
            "cpu_cores": cores,
            "processes": top_list,
            "reply": reply,
            "status": "ok",
        }
    except Exception as e:
        return {"action": "top_cpu_processes", "reply": f"Could not inspect CPU processes: {e}", "status": "error"}


def get_gpu_detailed_usage() -> dict:
    """Inspect live GPU utilization, VRAM, temperature, and active GPU-bound processes."""
    gpu = get_gpu_stats(force_refresh=True)
    header_parts = []
    if gpu.get("name"):
        header_parts.append(f"GPU: {gpu['name']}")
    else:
        header_parts.append("GPU: Not detected")
    if gpu.get("utilization_percent") is not None:
        header_parts.append(f"Load: {gpu['utilization_percent']}%")
    if gpu.get("memory_total_mb"):
        header_parts.append(f"VRAM: {gpu.get('memory_used_mb') or 0}/{gpu['memory_total_mb']} MiB")
    if gpu.get("temperature_c") is not None:
        header_parts.append(f"Temp: {gpu['temperature_c']}°C")

    gpu_procs = []
    nvidia_bin = _shutil.which("nvidia-smi")
    if nvidia_bin:
        pmon_stats = {}
        try:
            pmon_out = subprocess.check_output(
                [nvidia_bin, "pmon", "-c", "1"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=1.5,
            )
            for pline in pmon_out.splitlines():
                pline = pline.strip()
                if not pline or pline.startswith("#"):
                    continue
                cols = pline.split()
                if len(cols) >= 6 and cols[1].isdigit():
                    pmon_stats[int(cols[1])] = {
                        "type": cols[2],
                        "sm": cols[3],
                        "mem": cols[4],
                    }
        except Exception:
            pass
        try:
            out = subprocess.check_output(
                [nvidia_bin, "--query-compute-apps=pid,process_name,used_memory", "--format=csv,noheader,nounits"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=1.5,
            ).strip()
            seen_pids = set()
            for line in out.splitlines():
                cols = [c.strip() for c in line.split(",")]
                if len(cols) >= 2 and cols[0].isdigit():
                    pid = int(cols[0])
                    if pid in seen_pids:
                        continue
                    seen_pids.add(pid)
                    pname = Path(cols[1]).name or cols[1]
                    vram = cols[2] if len(cols) > 2 else ""
                    vram_str = f"{vram} MiB VRAM" if vram.isdigit() else "Graphics/WDDM GPU context"
                    pm = pmon_stats.get(pid, {})
                    sm_str = f" · SM {pm['sm']}%" if pm.get("sm") not in (None, "-", "") else ""
                    rss_str = ""
                    if _psutil:
                        try:
                            rss_str = f" · {_fmt_bytes(_psutil.Process(pid).memory_info().rss)} host RAM"
                        except Exception:
                            pass
                    gpu_procs.append({"pid": pid, "name": pname, "vram": vram_str, "detail": f"{pname} (PID {pid}) — {vram_str}{sm_str}{rss_str}"})
        except Exception:
            pass

    lines = [" | ".join(header_parts)]
    if gpu_procs:
        lines.append("\n🎮 Active GPU / Display Consumers:")
        for idx, gp in enumerate(gpu_procs[:6], 1):
            lines.append(f"{idx}. {gp['detail']}")
    else:
        lines.append("\n🎮 Active GPU Consumers: None holding active CUDA/3D context right now (idle).")

    return {
        "action": "gpu_usage",
        "gpu": gpu,
        "processes": gpu_procs,
        "reply": "\n".join(lines),
        "status": "ok",
    }

# ── Intent router ─────────────────────────────────────────────────────────────


def route_intent(text: str):
    """
    Try to match a local OS intent before calling Gemini.
    Returns a dict result if handled locally, else None.

    COMMAND SEMANTICS (strictly enforced):
      'open X'         -> prefer browser / SITE_MAP first, then APP_MAP, never universal_launch
      'launch/start/run X' -> prefer APP_MAP / universal_launch (OS app), then SITE_MAP as fallback
    """
    global chat_history
    original = text
    t = text.lower().strip()
    # Remove trailing punctuation
    t = re.sub(r'[.!?]+$', '', t).strip()

    print(f"[CIPHER] Processing: {t}")

    # ── Detect verb intent ────────────────────────────────────────────
    has_open   = bool(re.search(r'\bopen\b', t))
    has_launch = bool(re.search(r'\b(?:launch|start|run)\b', t))

    # ── 'open X' branch: browser/website first ───────────────────────
    if has_open and not has_launch:
        # Extract the target name after 'open [the] ...'
        m = re.search(r'\bopen\s+(?:the\s+)?(.+?)\s*$', t)
        if m:
            raw = m.group(1).strip()
            # 1. Known site → always open in browser
            if raw in SITE_MAP:
                return open_website(SITE_MAP[raw], raw.capitalize())
            # 2. Multi-word site check (e.g. 'prime video')
            for site_name in sorted(SITE_MAP.keys(), key=len, reverse=True):
                if raw.startswith(site_name) or raw == site_name:
                    return open_website(SITE_MAP[site_name], site_name.capitalize())
            # 3. Known desktop app → launch it
            for app_name in sorted(APP_MAP.keys(), key=len, reverse=True):
                if raw == app_name or raw.startswith(app_name):
                    result = open_app(app_name)
                    if result['status'] in ('ok', 'cloud_unsupported'):
                        return result
            # 4. Looks like a URL/domain → open in browser
            if '.' in raw:
                return open_website(raw, raw.split('.')[0].capitalize())
            # 5. Unknown short name → try as website first (.com)
            if len(raw.split()) <= 2:
                return open_website(f"https://www.{raw}.com", raw.capitalize())

    # ── 'launch/start/run X' branch: OS app first ────────────────────
    if has_launch:
        m = re.search(r'\b(?:launch|start|run)\s+(?:the\s+)?(.+?)\s*$', t)
        if m:
            raw = m.group(1).strip()
            # 1. Known desktop app → launch
            for app_name in sorted(APP_MAP.keys(), key=len, reverse=True):
                if raw == app_name or raw.startswith(app_name):
                    result = open_app(app_name)
                    if result['status'] in ('ok', 'cloud_unsupported'):
                        return result
            # 2. Not in APP_MAP → try universal OS launcher
            if '.' not in raw and len(raw.split()) <= 3:
                return universal_launch(raw)
            # 3. If it looks like a web-only thing, fall back to browser
            if raw in SITE_MAP:
                return open_website(SITE_MAP[raw], raw.capitalize())

    # ── 'open' with launch verb also present (edge case) ────────────
    if has_open and has_launch:
        m = re.search(r'\b(?:open|launch|start|run)\s+(?:the\s+)?(.+?)\s*$', t)
        if m:
            raw = m.group(1).strip()
            if raw in SITE_MAP:
                return open_website(SITE_MAP[raw], raw.capitalize())
            for app_name in sorted(APP_MAP.keys(), key=len, reverse=True):
                if raw == app_name or raw.startswith(app_name):
                    result = open_app(app_name)
                    if result['status'] in ('ok', 'cloud_unsupported'):
                        return result
            return universal_launch(raw)

    open_trigger = has_open or has_launch

    # ── YouTube search ────────────────────────────────────────────────────────
    yt_patterns = [
        r'(?:search|play|find|look\s+up)\s+(.+?)\s+on\s+youtube',
        r'youtube\s+(?:search\s+for|search|for)\s+(.+)',
        r'play\s+(.+?)\s+(?:on\s+)?youtube',
        r'^play\s+(.+)',
    ]
    for pattern in yt_patterns:
        match = re.search(pattern, t)
        if match:
            query = match.group(1).strip().replace(" ", "+")
            return open_website(f"https://www.youtube.com/results?search_query={query}", f"YouTube: {match.group(1).strip()}")

    # ── Google search ─────────────────────────────────────────────────────────
    google_patterns = [
        r'(?:search|google)\s+(?:for\s+)?(.+)',
        r'look\s+up\s+(.+)',
        r'find\s+(.+?)\s+(?:on\s+)?google',
    ]
    for pattern in google_patterns:
        match = re.search(pattern, t)
        if match:
            query = match.group(1).strip()
            safe_kws = ['open', 'screenshot', 'volume', 'system', 'lock', 'mute']
            if not any(kw in query for kw in safe_kws):
                return open_website(f"https://www.google.com/search?q={query.replace(' ', '+')}", f"Google: {query}")

    # ── System info ───────────────────────────────────────────────────────────
    if any(kw in t for kw in ["system info", "system information", "what os", "my system", "about my computer", "computer info", "device info", "hardware info"]):
        info = get_system_info()
        return {
            "action": "system_info",
            "reply": (
                f"System: {info['os']}\n"
                f"Host: {info.get('hostname', 'Unknown')}\n"
                f"CPU: {info['processor']}\n"
                f"GPU: {info.get('gpu', 'Not detected')}\n"
                f"RAM: {info.get('ram', 'Unknown')}\n"
                f"Time: {info['time']}  |  Date: {info['date']}"
            ),
        }

    # ── Screenshot ────────────────────────────────────────────────────────────
    if any(kw in t for kw in ["screenshot", "screen shot", "take a screenshot", "capture screen"]):
        return screenshot()

    # ── Volume ────────────────────────────────────────────────────────────────
    vol_patterns = [
        r'set\s+(?:the\s+)?volume\s+(?:to\s+)?(\d+)',
        r'volume\s+(?:to\s+|at\s+|level\s+)?(\d+)',
        r'change\s+(?:the\s+)?volume\s+(?:to\s+)?(\d+)',
        r'(\d+)\s*(?:percent|%)\s*volume',
        r'volume\s+(?:to\s+)?(\d+)\s*(?:percent|%)?',
        r'set\s+(?:it\s+)?to\s+(\d+)\s*(?:percent|%)?(?:\s+volume)?',
        r'(?:make|put)\s+(?:the\s+)?volume\s+(?:at\s+)?(\d+)',
        r'(\d+)\s+volume',
    ]
    for pattern in vol_patterns:
        match = re.search(pattern, t)
        if match:
            return set_volume(int(match.group(1)))

    # Volume query
    if any(kw in t for kw in ["what is the volume", "what's the volume", "volume level", "how loud is it", "check volume", "current volume", "get volume", "is it muted"]):
        return get_volume()

    # Volume up/down (relative step with optional "by N")
    vol_up_m = re.search(r'\b(?:volume\s+up|increase\s+(?:the\s+)?volume|turn\s+(?:the\s+)?volume\s+up|turn\s+up(?:\s+the)?(?:\s+volume)?|raise\s+(?:the\s+)?volume|louder)\b(?:\s+by\s+(\d+))?', t)
    if vol_up_m:
        step = int(vol_up_m.group(1)) if vol_up_m.group(1) else 10
        return adjust_volume(max(1, min(100, step)))
    vol_dn_m = re.search(r'\b(?:volume\s+down|decrease\s+(?:the\s+)?volume|turn\s+(?:the\s+)?volume\s+down|turn\s+down(?:\s+the)?(?:\s+volume)?|lower\s+(?:the\s+)?volume|quieter|softer)\b(?:\s+by\s+(\d+))?', t)
    if vol_dn_m:
        step = int(vol_dn_m.group(1)) if vol_dn_m.group(1) else 10
        return adjust_volume(-max(1, min(100, step)))

    # ── Mute ──────────────────────────────────────────────────────────────────
    if "mute" in t and "unmute" not in t:
        if IS_CLOUD:
            return {"action": "mute", "status": "error", "reply": "Mute control is only supported when running CIPHER locally on your device."}
        if OS == "Darwin":
            run_cmd("osascript -e 'set volume output muted true'")
        elif OS == "Linux":
            if _shutil.which("wpctl"):
                run_cmd(["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "1"])
            elif _shutil.which("pactl"):
                run_cmd(["pactl", "set-sink-mute", "@DEFAULT_SINK@", "1"])
            else:
                run_cmd(["amixer", "-q", "sset", "Master", "mute"])
        elif OS == "Windows":
            try:
                _windows_volume_action("mute")
            except Exception:
                pass
        return {"action": "mute", "status": "ok", "reply": "Volume muted."}

    if "unmute" in t:
        if IS_CLOUD:
            return {"action": "unmute", "status": "error", "reply": "Volume control is only supported when running CIPHER locally on your device."}
        if OS == "Darwin":
            run_cmd("osascript -e 'set volume output muted false'")
        elif OS == "Linux":
            if _shutil.which("wpctl"):
                run_cmd(["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"])
            elif _shutil.which("pactl"):
                run_cmd(["pactl", "set-sink-mute", "@DEFAULT_SINK@", "0"])
            else:
                run_cmd(["amixer", "-q", "sset", "Master", "unmute"])
        elif OS == "Windows":
            try:
                _windows_volume_action("unmute")
            except Exception:
                pass
        return {"action": "unmute", "status": "ok", "reply": "Volume unmuted."}

    # ── Media Control (Play/Pause/Next/Prev) ──────────────────────────────────
    if any(kw in t for kw in ["pause music", "resume music", "play music", "pause song", "resume song", "play/pause", "pause playback"]):
        if IS_CLOUD:
            return {"action": "media_play_pause", "reply": "Media controls are only supported when running CIPHER locally on your device."}
        if OS == "Windows":
            import ctypes
            ctypes.windll.user32.keybd_event(0xB3, 0, 0, 0)  # VK_MEDIA_PLAY_PAUSE
            ctypes.windll.user32.keybd_event(0xB3, 0, 2, 0)
            return {"action": "media_play_pause", "reply": "Toggling playback."}
        elif OS == "Darwin":
            run_cmd("osascript -e 'tell application \"Music\" to playpause' 2>/dev/null || osascript -e 'tell application \"Spotify\" to playpause'")
            return {"action": "media_play_pause", "reply": "Toggling playback on macOS."}
        elif OS == "Linux":
            run_cmd("playerctl play-pause 2>/dev/null || xdotool key XF86AudioPlay")
            return {"action": "media_play_pause", "reply": "Toggling playback on Linux."}
        return {"action": "media_play_pause", "reply": f"Media controls not supported on {OS}."}

    if any(kw in t for kw in ["next song", "next track", "skip song", "skip track"]):
        if IS_CLOUD:
            return {"action": "media_next", "reply": "Media controls are only supported when running CIPHER locally on your device."}
        if OS == "Windows":
            import ctypes
            ctypes.windll.user32.keybd_event(0xB5, 0, 0, 0)  # VK_MEDIA_NEXT_TRACK
            ctypes.windll.user32.keybd_event(0xB5, 0, 2, 0)
            return {"action": "media_next", "reply": "Playing next track."}
        elif OS == "Darwin":
            run_cmd("osascript -e 'tell application \"Music\" to next track' 2>/dev/null || osascript -e 'tell application \"Spotify\" to next track'")
            return {"action": "media_next", "reply": "Playing next track on macOS."}
        elif OS == "Linux":
            run_cmd("playerctl next 2>/dev/null || xdotool key XF86AudioNext")
            return {"action": "media_next", "reply": "Playing next track on Linux."}
        return {"action": "media_next", "reply": f"Media controls not supported on {OS}."}

    if any(kw in t for kw in ["previous song", "previous track", "prev song", "prev track", "go back song"]):
        if IS_CLOUD:
            return {"action": "media_prev", "reply": "Media controls are only supported when running CIPHER locally on your device."}
        if OS == "Windows":
            import ctypes
            ctypes.windll.user32.keybd_event(0xB1, 0, 0, 0)  # VK_MEDIA_PREV_TRACK (0xB1)
            ctypes.windll.user32.keybd_event(0xB1, 0, 2, 0)
            return {"action": "media_prev", "reply": "Playing previous track."}
        elif OS == "Darwin":
            run_cmd("osascript -e 'tell application \"Music\" to previous track' 2>/dev/null || osascript -e 'tell application \"Spotify\" to previous track'")
            return {"action": "media_prev", "reply": "Playing previous track on macOS."}
        elif OS == "Linux":
            run_cmd("playerctl previous 2>/dev/null || xdotool key XF86AudioPrev")
            return {"action": "media_prev", "reply": "Playing previous track on Linux."}
        return {"action": "media_prev", "reply": f"Media controls not supported on {OS}."}

    # ── Date / time ───────────────────────────────────────────────────────────
    if any(kw in t for kw in ["what time", "what's the time", "current time", "time is it"]):
        return {"action": "time", "reply": f"It's {datetime.now().strftime('%H:%M:%S')}."}

    if any(kw in t for kw in ["what date", "what's today", "today's date", "what day"]):
        return {"action": "date", "reply": f"Today is {datetime.now().strftime('%A, %B %d, %Y')}."}

    # ── Lock Screen ───────────────────────────────────────────────────────────
    if any(kw in t for kw in ["lock computer", "lock screen", "lock my computer", "lock the computer"]):
        if IS_CLOUD:
            return {"action": "lock", "reply": "Locking the computer is only supported when running CIPHER locally on your device."}
        if OS == "Windows":
            run_cmd("rundll32.exe user32.dll,LockWorkStation")
        elif OS == "Darwin":
            run_cmd("pmset displaysleepnow")
        elif OS == "Linux":
            run_cmd("loginctl lock-session || xdg-screensaver lock || gnome-screensaver-command -l")
        return {"action": "lock", "reply": "Locking the screen."}

    # ── Clear Chat ────────────────────────────────────────────────────────────
    if any(t == kw for kw in ["clear chat", "clear screen", "reset chat", "start over", "close chat"]):
        chat_history = []
        return {"action": "clear", "reply": "Chat history cleared."}

    # ── Weather ──────────────────────────────────────────────────────
    if re.match(r'^(?:weather|temperature|forecast|how(?:\'s| is) the weather)(?:\s+(?:in|at|for|here|today|now|outside))?$', t):
        return get_weather("auto")
    weather_m = re.search(r'(?:weather|temperature|forecast|how(?:\'s| is) the weather)\s+(?:in|at|for)\s+([a-z\s]{2,})$', t)
    if not weather_m:
        weather_m = re.search(r'^(?:weather|temperature|forecast)\s+([a-z\s]{2,})$', t)
    if weather_m:
        city = weather_m.group(1).strip()
        if city and city not in {"in", "at", "for", "here", "today", "now", "the", "my", "outside"}:
            return get_weather(city)

    # ── Clipboard ─────────────────────────────────────────────────
    if any(kw in t for kw in ["clear clipboard", "empty clipboard", "erase clipboard", "clear my clipboard"]):
        return clipboard_clear()
    if any(kw in t for kw in ["what's in my clipboard", "read clipboard", "show clipboard", "clipboard content", "paste content"]):
        return clipboard_read()
    copy_m = re.search(r'(?:copy|copy this|copy text)\s+["\']?(.+?)["\']?\s*$', t)
    if copy_m:
        return clipboard_write(copy_m.group(1).strip())

    # ── Open folder ─────────────────────────────────────────────────
    folder_m = re.search(r'(?:open|show|go to)\s+(?:my\s+)?(?:the\s+)?(downloads?|documents?|desktop|pictures?|music|videos?|appdata|temp)(?:\s+folder)?', t)
    if folder_m:
        return open_folder(folder_m.group(1).rstrip('s'))  # normalize plural

    # ── Combined Hardware Overview vs Focused Resource Breakdown ───────
    if any(kw in t for kw in [
        "battery", "cpu and gpu", "hardware stats",
        "system stats", "system usage", "resource usage", "performance",
    ]):
        return get_battery_cpu()

    if any(kw in t for kw in [
        "cpu usage", "cpu load", "what is using my cpu", "what's using my cpu",
        "top cpu", "how much cpu", "cpu processes",
    ]) or t == "cpu":
        return get_top_cpu_processes(6)

    if any(kw in t for kw in [
        "gpu usage", "what is using my gpu", "what's using my gpu",
        "gpu", "vram", "graphics card", "how much gpu",
    ]):
        return get_gpu_detailed_usage()

    # ── Disk Space & Storage ──────────────────────────────────────────
    if any(kw in t for kw in ["disk space", "storage", "hard drive space", "free space", "storage info", "disk usage", "how much storage", "how much space", "free disk"]):
        return get_disk_space()

    # ── Top Memory Processes ──────────────────────────────────────────
    if any(kw in t for kw in [
        "top processes", "top apps", "what is using my ram", "what's using my ram",
        "what is using my memory", "memory hogs", "heavy apps", "ram usage details",
        "what is slowing down my pc", "ram heavy", "ram usage", "memory usage", "how much ram",
    ]):
        return get_top_processes(6)

    # ── Timers ────────────────────────────────────────────────────────
    if any(kw in t for kw in ["cancel timer", "stop timer", "clear timer", "delete timer"]):
        return cancel_timer()
    if any(kw in t for kw in ["check timer", "timer status", "timer remaining", "how much time left on timer"]):
        return get_timer_status()
    if "timer" in t:
        secs = parse_timer_seconds(t)
        if secs:
            return set_timer(secs)

    # ── Network IP / Diagnostics ──────────────────────────────────────────────
    if any(kw in t for kw in ["what is my ip", "my ip", "what's my ip", "local ip", "ip address", "network diagnostics", "network details"]):
        return get_network_diagnostics()

    # ── Empty Recycle Bin ─────────────────────────────────────────────────────
    if any(kw in t for kw in ["empty recycle bin", "clean recycle bin", "empty trash", "clear recycle bin", "clean trash"]):
        return empty_recycle_bin()

    # ── Create Desktop Folder ─────────────────────────────────────────────────
    create_folder_m = re.search(r'(?:create|make|new)\s+(?:a\s+)?folder\s+(?:named\s+|called\s+)?["\']?(.+?)["\']?(?:\s+on\s+desktop)?\s*$', t)
    if create_folder_m:
        folder_name = create_folder_m.group(1).strip()
        folder_name = re.sub(r'\s+on\s+desktop$', '', folder_name, flags=re.IGNORECASE).strip()
        if folder_name and folder_name.lower() not in ['on desktop', 'desktop']:
            return create_desktop_folder(folder_name)

    # ── System Uptime ─────────────────────────────────────────────────────────
    if any(kw in t for kw in ["system uptime", "what is my uptime", "how long has my pc been on", "when did my pc restart", "when was my pc turned on", "boot time", "uptime"]):
        return get_system_uptime()

    # ── Quick Notes ──────────────────────────────────────────────────
    if any(kw in t for kw in ["clear notes", "delete notes", "clear my notes", "delete my notes", "empty notes", "erase notes"]):
        return clear_notes()
    note_m = re.search(r'^note(?:s)?[:\s]+(.+)', t)
    if note_m:
        return save_note(note_m.group(1).strip())
    if any(kw in t for kw in ["show notes", "read notes", "my notes", "show my notes", "list notes"]):
        return read_notes()

    # ── Focus Mode ──────────────────────────────────────────────────
    if any(kw in t for kw in ["focus mode on", "enable focus", "start focus", "focus on", "do not disturb"]):
        return focus_mode_on()
    if any(kw in t for kw in ["focus mode off", "disable focus", "stop focus", "end focus"]):
        return focus_mode_off()

    # ── Background Apps ───────────────────────────────────────────────────────
    if any(kw in t for kw in ["background apps", "running apps", "what applications are running", "what's running", "apps running", "running applications"]):
        return get_running_apps()

    # ── Switch to window (tab switcher) ──────────────────────────────
    switch_m = re.search(r'(?:switch to|go to|bring up|show)\s+(?:the\s+)?([a-z0-9]+)\s+(?:tab|window|app)', t)
    if switch_m:
        return switch_to_window(switch_m.group(1))

    # ── Close browser tab by title ────────────────────────────────────────────
    # e.g. "close youtube tab", "close the linkedin window"
    close_tab_match = re.search(
        r'\bclose\b.+?\b([a-z0-9]+)\s+(?:tab|window|page)\b', t
    )
    if close_tab_match:
        keyword = close_tab_match.group(1)
        # If it's a known site, use the site name for better matching
        if keyword in SITE_MAP:
            site_url = SITE_MAP[keyword]
            site_hostname = site_url.replace("https://", "").replace("http://", "").replace("www.", "").split("/")[0]
            return close_window_by_title(site_hostname.split(".")[0].capitalize())
        return close_window_by_title(keyword)

    # ── Close app by name ─────────────────────────────────────────────────────
    # e.g. "close whatsapp", "close spotify", "close word", "close the chrome app"
    close_app_match = re.search(
        r'\b(?:close|quit|exit|kill)\b\s+(?:the\s+)?([a-z0-9\s]+?)(?:\s+(?:app|application|program|software|window|now))?\s*$', t
    )
    if close_app_match:
        target = close_app_match.group(1).strip()
        # Exclude cases that are already handled above (tabs/windows/browser)
        if not any(w in t for w in ['tab', 'window', 'page']):
            if target:  # Don't call with empty string
                return close_app(target)

    # ── Sleep / Stop Listening ────────────────────────────────────────────────
    SLEEP_KWS = [
        "cipher sleep", "go to sleep", "sleep cipher", "stop listening",
        "goodbye cipher", "bye cipher", "cipher goodbye", "take a break",
        "cipher stop", "stop cipher", "that's all", "thats all",
        "i'm done", "im done", "cipher rest", "go to rest", "sleep now",
    ]
    if any(kw in t for kw in SLEEP_KWS):
        return {
            "action": "sleep",
            "reply": "Going to sleep. Mic off. Click the mic icon to wake me up."
        }

    # ── Help / Commands ───────────────────────────────────────────────────────
    if any(t == kw for kw in ["help", "commands", "show commands", "what can you do", "list commands", "help me"]):
        return {
            "action": "help",
            "reply": (
                "Here are some commands you can ask me (all desktop controls work 100% offline!):\n"
                "• 'open <website>' (e.g. open youtube, open github)\n"
                "• 'launch <app>' (e.g. launch notepad, open calculator, open powershell)\n"
                "• 'set volume to <0-100>' or 'mute' / 'unmute'\n"
                "• 'take a screenshot' or 'lock screen'\n"
                "• 'system stats' or 'battery status'\n"
                "• 'calculate <expression>' (e.g. calculate 25 * 4, 150 / 3)\n"
                "• 'internet status' / 'check connection'\n"
                "• 'weather in <city>'\n"
                "• 'note: <text>' or 'read notes'\n"
                "• 'focus mode on' / 'focus mode off'\n"
                "• 'run trap <name>' (e.g. run trap beast)\n"
                "• 'answer this <question>' for AI answers"
            )
        }

    # ── Internet / Connection Status ──────────────────────────────────────────
    if any(kw in t for kw in ["internet status", "check internet", "am i online", "is internet working", "network status", "wifi status", "connection status"]):
        online = check_internet_connection()
        if online:
            return {"action": "network_status", "status": "online", "reply": "🌐 Internet is connected and active. Cloud AI & online voice recognition are available."}
        return {"action": "network_status", "status": "offline", "reply": "📡 You are currently offline. CIPHER Offline Desktop Engine is active — all local PC commands work without internet."}

    # ── Offline Math / Calculator ─────────────────────────────────────────────
    math_m = re.match(r'^(?:calculate|compute|solve|what is|how much is)\s+([0-9\.\s\+\-\*\/\(\)\%\^]+)$', t)
    if not math_m:
        if re.match(r'^\s*\(?\d+[\d\.\s\+\-\*\/\(\)\%]+\d\)?\s*$', t) and any(op in t for op in ['+', '-', '*', '/', '%']):
            math_m = re.match(r'^\s*(.+?)\s*$', t)
    if math_m:
        expr = math_m.group(1).strip()
        try:
            val = safe_eval_math(expr)
            if isinstance(val, float) and val.is_integer():
                val = int(val)
            return {"action": "calculator", "reply": f"Result: {expr} = {val}"}
        except Exception:
            pass

    # ── Coin Flip, Dice, Random Numbers ───────────────────────────────────────
    if any(kw in t for kw in ["flip a coin", "coin flip", "flip coin", "toss a coin", "heads or tails"]):
        return flip_coin()

    if "roll" in t and ("dice" in t or "die" in t or re.search(r'\bd\d+\b', t)):
        sides_m = re.search(r'\bd(\d+)\b|(\d+)\s*side', t)
        sides = int(sides_m.group(1) or sides_m.group(2)) if sides_m else 6
        return roll_dice(sides)

    rand_m = re.search(r'(?:pick|choose|random|generate)\s+(?:a\s+)?(?:random\s+)?number\s+(?:between\s+)?(\d+)\s+(?:and|to)\s+(\d+)', t)
    if rand_m:
        return random_number(int(rand_m.group(1)), int(rand_m.group(2)))

    # ── Basic Greetings ───────────────────────────────────────────────────────
    if any(t == kw for kw in ["hello", "hi", "hey cipher", "hey", "who are you", "what is cipher"]):
        return {
            "action": "greeting",
            "reply": "Hello! I am CIPHER, your desktop AI assistant. How can I help you today? Say 'help' to see available commands."
        }

    return None  # Not handled locally -> fall through to Local On-Device LLM


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return redirect("/app")


@app.route("/health", methods=["GET"])
def health():
    llm_info = _list_local_models(timeout=0.35)
    active_model = _resolve_local_model("chat", models_info=llm_info)
    prov_summary = _list_ai_providers(ollama_timeout=0.05)
    any_provider_ready = bool(
        llm_info["available"] or any(p.get("available") for p in prov_summary["providers"])
    )
    return jsonify({
        "status": "ok",
        "app": "CIPHER",
        "version": "3.0",
        "api_version": "1",
        "os": OS,
        "cloud": IS_CLOUD,
        "online": True,
        "local_llm": {
            "available": llm_info["available"],
            "endpoint": llm_info["endpoint"],
            "active_model": active_model,
            "model_count": len(llm_info["models"]),
        },
        "providers": prov_summary["providers"],
        "provider_settings": prov_summary["settings"],
        "vault": prov_summary["vault"],
        "ai_ready": any_provider_ready,
        "privacy": {
            "local_only": True,
            "third_party_cloud": False,
            "secret_redaction": True,
            "encrypted_vault": True,
        },
    })


@app.route("/api/v1/meta", methods=["GET"])
def api_v1_meta():
    llm_info = _list_local_models(timeout=0.35)
    prov_summary = _list_ai_providers(ollama_timeout=0.05)
    return jsonify({
        "ok": True,
        "api_version": "1",
        "app": "CIPHER",
        "version": "3.0",
        "os": OS,
        "workspace_root": str(Path(__file__).resolve().parent),
        "local_llm": llm_info,
        "settings": _load_llm_settings(),
        "providers": prov_summary["providers"],
        "provider_settings": prov_summary["settings"],
        "vault": prov_summary["vault"],
        "capabilities": [
            "jarvis-os",
            "local-ollama",
            "traps",
            "agy-verify-loop",
            "wayland-hyprland",
            "pipewire",
            "sse-stream",
            "stream-adapter",
            "multi-provider-relay",
            "encrypted-vault",
        ],
        "privacy": {
            "local_only": True,
            "third_party_cloud": False,
            "secret_redaction": True,
            "encrypted_vault": True,
        },
    })


_NO_CACHE_HEADERS = {"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"}


@app.route("/app")
@app.route("/app.html")
def serve_app():
    """Serve the app interface at http://127.0.0.1:5000/app."""
    html = (Path(__file__).parent / "docs" / "app.html").read_bytes()
    return Response(html, mimetype="text/html; charset=utf-8", headers=_NO_CACHE_HEADERS)


@app.route("/cipher.html")
def legacy_cipher_html():
    """Redirect legacy cipher.html requests to /app."""
    return redirect("/app")


@app.route("/landing")
def landing():
    """Serve the landing/docs page at http://127.0.0.1:5000/landing."""
    html = (Path(__file__).parent / "docs" / "index.html").read_bytes()
    return Response(html, mimetype="text/html; charset=utf-8", headers=_NO_CACHE_HEADERS)


@app.route("/cipher_logo.png")
def serve_logo():
    """Serve the logo cleanly without leaving open file descriptors."""
    img = (Path(__file__).parent / "docs" / "images" / "logo.png").read_bytes()
    return Response(img, mimetype="image/png")


@app.route("/favicon.ico")
def favicon():
    """Serve logo icon for browser favicon requests without open FD leaks."""
    img = (Path(__file__).parent / "docs" / "images" / "logo.png").read_bytes()
    return Response(img, mimetype="image/png")


@app.route("/docs/")
def serve_docs_index():
    """Serve docs landing page when accessed under /docs/."""
    html = (Path(__file__).parent / "docs" / "index.html").read_bytes()
    return Response(html, mimetype="text/html; charset=utf-8", headers=_NO_CACHE_HEADERS)


@app.route("/docs/<path:filename>")
def serve_docs_path(filename):
    """Serve static assets under /docs/... safely without open FD leaks."""
    import mimetypes
    docs_root = (Path(__file__).parent / "docs").resolve()
    target = (docs_root / filename).resolve()
    if not target.is_relative_to(docs_root) or not target.is_file():
        return jsonify({"error": "Not found"}), 404
    ctype, _ = mimetypes.guess_type(str(target))
    return Response(target.read_bytes(), mimetype=ctype or "application/octet-stream", headers=_NO_CACHE_HEADERS)


# ── Trap helpers ──────────────────────────────────────────────────────────────
TRAPS_FILE = Path(__file__).parent / "traps.json"

def load_traps() -> dict:
    try:
        if TRAPS_FILE.exists():
            return json.loads(TRAPS_FILE.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[CIPHER] traps load error: {e}")
    return {}

def save_traps(data: dict):
    try:
        TRAPS_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as e:
        print(f"[CIPHER] traps save error: {e}")

def execute_trap(trap: dict) -> dict:
    """Launch all apps + websites in a trap. Returns summary."""
    if IS_CLOUD:
        return {"action": "trap_run", "opened": [], "failed": [],
                "reply": "Traps are only supported when running CIPHER locally on your device."}
    opened, failed = [], []

    for app_name in trap.get("apps", []):
        name_lower = app_name.lower().strip()
        if name_lower in APP_MAP:
            res = open_app(name_lower)
            if res.get("status") == "ok":
                opened.append(app_name)
                continue
        result = universal_launch(app_name)
        if result.get("status") == "ok":
            opened.append(app_name)
        else:
            failed.append(app_name)

    for site in trap.get("sites", []):
        site_lower = site.lower().strip()
        url = SITE_MAP.get(site_lower, site if '.' in site else f"https://{site}.com")
        try:
            open_website(url, site)
            opened.append(site)
        except Exception:
            failed.append(site)

    parts = []
    if opened:
        parts.append(f"Opened: {', '.join(opened)}.")
    if failed:
        parts.append(f"Not found: {', '.join(failed)}.")
    reply = " ".join(parts) if parts else "Trap is empty."
    return {"action": "trap_run", "opened": opened, "failed": failed, "reply": reply}


@app.route("/traps", methods=["GET"])
def list_traps():
    return jsonify(load_traps())

@app.route("/traps", methods=["POST"])
def save_trap():
    data = request.get_json(silent=True) or {}
    name = data.get("name", "").strip().lower()
    if not name:
        return jsonify({"error": "Trap name required"}), 400
    traps = load_traps()
    traps[name] = {"name": data.get("name", name), "apps": data.get("apps", []), "sites": data.get("sites", [])}
    save_traps(traps)
    return jsonify({"status": "saved", "trap": traps[name]})

@app.route("/traps/<trap_name>", methods=["DELETE"])
def delete_trap(trap_name):
    traps = load_traps()
    key = trap_name.lower()
    if key in traps:
        del traps[key]
        save_traps(traps)
        return jsonify({"status": "deleted"})
    return jsonify({"error": "Trap not found"}), 404

@app.route("/traps/<trap_name>/run", methods=["POST"])
def run_trap_route(trap_name):
    traps = load_traps()
    trap = traps.get(trap_name.lower())
    if not trap:
        return jsonify({"error": f"Trap '{trap_name}' not found"}), 404
    result = execute_trap(trap)
    return jsonify(result)


def close_trap(trap: dict) -> dict:
    """Close all apps + browser windows associated with a trap."""
    if IS_CLOUD:
        return {"action": "trap_close", "closed": [], "not_found": [],
                "reply": "Traps are only supported when running CIPHER locally on your device."}
    closed, failed, not_open = [], [], []

    # Close apps via taskkill
    for app_name in trap.get("apps", []):
        name_lower = app_name.lower().strip()
        result = close_app(name_lower)
        if "closed" in result.get("reply", "").lower():
            closed.append(app_name)
        else:
            not_open.append(app_name)

    # Close browser windows/tabs by site title keyword
    for site in trap.get("sites", []):
        site_lower = site.lower().strip()
        # Resolve to readable keyword (e.g. "youtube" → "YouTube")
        keyword = site_lower.capitalize()
        if site_lower in SITE_MAP:
            url = SITE_MAP[site_lower]
            keyword = url.replace("https://", "").replace("http://", "").replace("www.", "").split("/")[0].split(".")[0].capitalize()
        result = close_window_by_title(keyword)
        if "Closing" in result.get("reply", ""):
            closed.append(site)
        else:
            not_open.append(site)

    parts = []
    if closed:
        parts.append(f"Closed: {', '.join(closed)}.")
    if not_open:
        parts.append(f"Already closed or not found: {', '.join(not_open)}.")
    reply = " ".join(parts) if parts else "Nothing was running from this trap."
    return {"action": "trap_close", "closed": closed, "not_found": not_open, "reply": reply}


@app.route("/traps/<trap_name>/close", methods=["POST"])
def close_trap_route(trap_name):
    traps = load_traps()
    trap = traps.get(trap_name.lower())
    if not trap:
        return jsonify({"error": f"Trap '{trap_name}' not found"}), 404
    result = close_trap(trap)
    return jsonify(result)


def _extract_ai_bypass(user_input: str, requested_provider: str | None = None) -> tuple[bool, str, str | None]:
    """Check for direct AI trigger prefixes (`ask gpt`, `ask claude`, `answer this`, etc.)."""
    m = re.match(
        r'^(?:answer\s+this|ask\s+(?:ai|cipher|gpt|chatgpt|claude|ollama)|ai\s+(?:ask|answer))\s*[:\-]?\s*(.+)',
        user_input, re.IGNORECASE
    )
    if not m:
        return False, user_input, requested_provider
    prefix = user_input[:m.start(1)].lower()
    clean_prompt = m.group(1).strip()
    prov = requested_provider
    if not prov:
        if "gpt" in prefix or "chatgpt" in prefix:
            prov = "openai" if os.environ.get("OPENAI_API_KEY", "").strip() else "auto"
        elif "claude" in prefix:
            if os.environ.get("ANTHROPIC_API_KEY", "").strip():
                prov = "anthropic"
            elif _shutil.which("claude"):
                prov = "claude_cli"
        elif "ollama" in prefix:
            prov = "ollama"
    return True, clean_prompt, prov


@app.route("/chat", methods=["POST"])
def chat():
    global chat_history
    data = request.get_json(silent=True) or {}
    user_input = (data.get("message") or "").strip()
    if not user_input:
        return jsonify({"error": "Empty message"}), 400

    print(f"[CIPHER] Received: {_redact_secrets(user_input)}")

    requested_provider = (data.get("provider") or "").strip().lower() or None
    bypassed, prompt_text, chosen_provider = _extract_ai_bypass(user_input, requested_provider)
    t_start = time.perf_counter()

    if not bypassed:
        local = route_intent(user_input)
        if local:
            print(f"[CIPHER] Local action: {local.get('action')}")
            reply = local.get("reply") or _build_local_reply(local)
            _get_vault().record(
                prompt=user_input,
                reply=reply,
                provider="local_os",
                action=local.get("action") or "local_os",
                latency_ms=(time.perf_counter() - t_start) * 1000.0,
            )
            return jsonify({"reply": reply, "action": local.get("action"), "meta": local})

        trap_match = re.match(r'^(?:run\s+|activate\s+|launch\s+)?trap\s+(\S+)$', user_input.lower().strip())
        if trap_match:
            trap_name = trap_match.group(1)
            traps = load_traps()
            trap = traps.get(trap_name)
            if trap:
                result = execute_trap(trap)
                _get_vault().record(
                    prompt=user_input,
                    reply=result["reply"],
                    provider="local_os",
                    action="trap_run",
                    latency_ms=(time.perf_counter() - t_start) * 1000.0,
                )
                return jsonify({"reply": result["reply"], "action": "trap_run", "meta": result})
            return jsonify({"reply": f"Trap '{trap_name}' doesn't exist. Create it in the Trap Manager.", "action": "trap_run"})
    user_input = prompt_text

    # 2. Query configured / fastest AI provider (OpenAI, Anthropic, Claude CLI, or Local Ollama)
    requested_model = (data.get("model") or "").strip() or None
    try:
        with chat_lock:
            chat_history.append({"role": "user", "content": user_input})
            if len(chat_history) > 24:
                chat_history[:] = chat_history[-24:]
            history_snapshot = list(chat_history)
        llm_res = _provider_chat(
            history_snapshot,
            provider=chosen_provider,
            model=requested_model,
            system_prompt=_build_llm_system_prompt(),
            use_cache=True,
        )
        reply = llm_res.get("content", "")
        with chat_lock:
            chat_history.append({"role": "assistant", "content": reply})
        return jsonify({
            "reply": reply,
            "action": "ai_provider" if not llm_res.get("local_only", True) else "local_llm",
            "provider": llm_res.get("provider"),
            "model": llm_res.get("model"),
            "cached": bool(llm_res.get("cached", False)),
            "latency_ms": llm_res.get("latency_ms"),
            "local_only": bool(llm_res.get("local_only", True)),
        })
    except LocalPrivacyError as exc:
        with chat_lock:
            if chat_history and chat_history[-1]["role"] == "user":
                chat_history.pop()
        return jsonify({"error": _redact_secrets(str(exc)), "reply": f"Blocked by local privacy guard: {_redact_secrets(str(exc))}"}), 403
    except Exception as e:
        with chat_lock:
            if chat_history and chat_history[-1]["role"] == "user":
                chat_history.pop()
        safe_err = _redact_secrets(str(e))
        return jsonify({
            "reply": (
                f"AI engine unreachable ({safe_err}).\n\n"
                "Configure OPENAI_API_KEY / ANTHROPIC_API_KEY in .env, sign in via `claude` CLI, "
                "or start local Ollama (`ollama serve`). All local OS controls work without AI."
            ),
            "action": "offline_mode",
            "offline": True,
            "error": safe_err,
        }), 200


@app.route("/api/v1/providers", methods=["GET", "POST"])
def api_v1_providers():
    if request.method == "GET":
        return jsonify({"ok": True, "api_version": "1", **_list_ai_providers()})
    data = request.get_json(silent=True) or {}
    try:
        saved = _save_provider_settings(
            preferred_provider=data.get("preferred_provider"),
            privacy_mode=data.get("privacy_mode"),
            cache_enabled=data.get("cache_enabled"),
        )
        return jsonify({"ok": True, "api_version": "1", "settings": saved, **_list_ai_providers()})
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.route("/api/v1/vault", methods=["GET", "DELETE"])
def api_v1_vault():
    vault = _get_vault()
    if request.method == "DELETE":
        cleared = vault.clear()
        return jsonify({"ok": True, "api_version": "1", "cleared_records": cleared, "stats": vault.stats()})
    try:
        limit = int(request.args.get("limit", 30))
    except (TypeError, ValueError):
        limit = 30
    return jsonify({
        "ok": True,
        "api_version": "1",
        "stats": vault.stats(),
        "recent": vault.list_recent(limit=limit),
    })


@app.route("/api/v1/llm/models", methods=["GET"])
def api_llm_models():
    info = _list_local_models(timeout=0.5)
    settings = _load_llm_settings()
    return jsonify({
        "ok": True,
        "api_version": "1",
        "available": info["available"],
        "endpoint": info["endpoint"],
        "models": info["models"],
        "chat_model": settings.get("chat_model") or _resolve_local_model("chat", models_info=info),
        "critic_model": settings.get("critic_model") or _resolve_local_model("critic", models_info=info),
        "error": info["error"],
    })


@app.route("/api/v1/llm/config", methods=["POST"])
def api_llm_config():
    data = request.get_json(silent=True) or {}
    saved = _save_llm_settings(
        chat_model=data.get("chat_model"),
        critic_model=data.get("critic_model"),
    )
    return jsonify({"ok": True, "api_version": "1", "settings": saved})


@app.route("/api/v1/loops", methods=["GET"])
def api_list_loops():
    jobs = [j.model_dump() for j in loop_manager.list_jobs()]
    return jsonify({"ok": True, "api_version": "1", "loops": jobs})


@app.route("/api/v1/loops", methods=["POST"])
def api_start_loop():
    data = request.get_json(silent=True) or {}
    run_sync = bool(data.pop("sync", False))
    try:
        probe_raw = data.get("launch_probe")
        probe = LaunchProbeSpec.model_validate(probe_raw) if probe_raw else None
        req = LoopRequest(
            workspace=data.get("workspace", ""),
            goal=data.get("goal", ""),
            user_script=data.get("user_script", ""),
            verify_commands=data.get("verify_commands") or [],
            launch_probe=probe,
            max_iterations=int(data.get("max_iterations", 3)),
            model=data.get("model"),
            mode=data.get("mode", "accept-edits"),
            sandbox=bool(data.get("sandbox", True)),
        )
        job = loop_manager.execute_sync(req) if run_sync else loop_manager.start_async(req)
        return jsonify({"ok": True, "api_version": "1", "loop": job.model_dump()})
    except (WorkspaceGuardError, ValueError) as exc:
        return jsonify({"ok": False, "api_version": "1", "error": str(exc)}), 422
    except Exception as exc:
        return jsonify({"ok": False, "api_version": "1", "error": str(exc)}), 400


@app.route("/api/v1/loops/<loop_id>", methods=["GET"])
def api_get_loop(loop_id):
    job = loop_manager.get_job(loop_id)
    if not job:
        return jsonify({"ok": False, "api_version": "1", "error": f"Unknown loop id: {loop_id}"}), 404
    return jsonify({"ok": True, "api_version": "1", "loop": job.model_dump()})


@app.route("/api/v1/loops/<loop_id>/cancel", methods=["POST"])
def api_cancel_loop(loop_id):
    ok = loop_manager.cancel_job(loop_id)
    if not ok:
        return jsonify({"ok": False, "api_version": "1", "error": f"Unknown loop id: {loop_id}"}), 404
    job = loop_manager.get_job(loop_id)
    return jsonify({"ok": True, "api_version": "1", "loop": job.model_dump() if job else None})


@app.route("/reset", methods=["POST"])
def reset_chat():
    global chat_history
    with chat_lock:
        chat_history = []
    return jsonify({"status": "Chat history cleared."})


@app.route("/sysinfo", methods=["GET"])
def sysinfo():
    return jsonify(get_system_info())


@app.route("/sysstats", methods=["GET"])
def sysstats():
    if not _psutil:
        return jsonify({"error": "psutil not installed"}), 500
    try:
        cpu = _read_cpu_percent()
        cpu_cores = _psutil.cpu_count(logical=True) or 0
        mem = _psutil.virtual_memory()
        _GiB = 1024 ** 3
        ram_used = round(mem.used / _GiB, 1)
        ram_total = round(mem.total / _GiB, 1)
        ram_percent = mem.percent
        
        battery = _psutil.sensors_battery()
        battery_data = {
            "present": False,
            "percent": 0,
            "charging": False
        }
        if battery:
            battery_data["present"] = True
            battery_data["percent"] = round(battery.percent)
            battery_data["charging"] = battery.power_plugged

        disk_info = get_disk_space()
        uptime_info = get_system_uptime()
        gpu_info = get_gpu_stats()

        return jsonify({
            "cpu": cpu,
            "cpu_cores": cpu_cores,
            "ram_used": ram_used,
            "ram_total": ram_total,
            "ram_percent": ram_percent,
            "gpu": gpu_info,
            "battery": battery_data,
            "disk": disk_info,
            "uptime": uptime_info
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def _sse_frame(event: str, payload: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"


@app.route("/api/v1/stream", methods=["GET", "POST"])
def api_v1_stream():
    """Server-Sent Events endpoint for Stream/Strain UIs and real-time integrations."""
    if request.method == "GET":
        once = request.args.get("once", "0").lower() in ("1", "true", "yes")
        try:
            interval = max(0.5, min(float(request.args.get("interval", 2.0)), 30.0))
        except (TypeError, ValueError):
            interval = 2.0
        max_ticks = 1 if once else 30

        def generate_telemetry():
            for idx in range(max_ticks):
                stats = {}
                if _psutil:
                    mem = _psutil.virtual_memory()
                    stats = {
                        "cpu": _read_cpu_percent(),
                        "cpu_cores": _psutil.cpu_count(logical=True) or 0,
                        "ram_percent": mem.percent,
                        "ram_used": round(mem.used / (1024 ** 3), 1),
                        "ram_total": round(mem.total / (1024 ** 3), 1),
                    }
                yield _sse_frame("telemetry", {
                    "tick": idx,
                    "os": OS,
                    "stats": stats,
                    "loops_active": sum(1 for j in loop_manager.list_jobs() if j.status in ("queued", "running")),
                })
                if idx + 1 < max_ticks:
                    time.sleep(interval)

        return Response(generate_telemetry(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})

    data = request.get_json(silent=True) or {}
    user_input = (data.get("message") or "").strip()
    if not user_input:
        return jsonify({"ok": False, "error": "Empty message"}), 400
    requested_model = (data.get("model") or "").strip() or None
    requested_provider = (data.get("provider") or "").strip().lower() or None
    bypassed, prompt_text, chosen_provider = _extract_ai_bypass(user_input, requested_provider)
    t_start = time.perf_counter()

    if not bypassed:
        local = route_intent(user_input)
        if local:
            reply = local.get("reply") or _build_local_reply(local)
            _get_vault().record(
                prompt=user_input,
                reply=reply,
                provider="local_os",
                action=local.get("action") or "local_os",
                latency_ms=(time.perf_counter() - t_start) * 1000.0,
            )
            def generate_local():
                yield _sse_frame("meta", {"action": local.get("action"), "local_only": True, "meta": local})
                yield _sse_frame("token", {"delta": reply})
                yield _sse_frame("done", {"reply": reply, "action": local.get("action"), "meta": local, "local_only": True})
            return Response(generate_local(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})

        trap_match = re.match(r'^(?:run\s+|activate\s+|launch\s+)?trap\s+(\S+)$', user_input.lower().strip())
        if trap_match:
            trap_name = trap_match.group(1)
            trap = load_traps().get(trap_name)
            result = execute_trap(trap) if trap else {"reply": f"Trap '{trap_name}' doesn't exist.", "action": "trap_run"}
            _get_vault().record(
                prompt=user_input,
                reply=result.get("reply", "Done."),
                provider="local_os",
                action="trap_run",
                latency_ms=(time.perf_counter() - t_start) * 1000.0,
            )
            def generate_trap():
                yield _sse_frame("meta", {"action": "trap_run", "local_only": True, "meta": result})
                yield _sse_frame("token", {"delta": result.get("reply", "Done.")})
                yield _sse_frame("done", {"reply": result.get("reply", "Done."), "action": "trap_run", "meta": result, "local_only": True})
            return Response(generate_trap(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})

    def generate_llm():
        with chat_lock:
            chat_history.append({"role": "user", "content": prompt_text})
            if len(chat_history) > 24:
                chat_history[:] = chat_history[-24:]
            history_snapshot = list(chat_history)
        try:
            final_reply = ""
            final_model = requested_model
            final_provider = chosen_provider
            local_only = True
            for ev in _provider_stream(
                history_snapshot,
                provider=chosen_provider,
                model=requested_model,
                system_prompt=_build_llm_system_prompt(),
                use_cache=True,
            ):
                if ev["type"] == "meta":
                    final_model = ev.get("model")
                    final_provider = ev.get("provider", final_provider)
                    local_only = bool(ev.get("local_only", local_only))
                    yield _sse_frame("meta", {
                        "action": "local_llm" if local_only else "ai_provider",
                        "provider": final_provider,
                        "model": final_model,
                        "cached": bool(ev.get("cached", False)),
                        "local_only": local_only,
                    })
                elif ev["type"] == "token":
                    yield _sse_frame("token", {"delta": ev["delta"], "provider": final_provider, "model": final_model})
                elif ev["type"] == "done":
                    final_reply = ev.get("content", "")
                    final_model = ev.get("model", final_model)
                    final_provider = ev.get("provider", final_provider)
                    local_only = bool(ev.get("local_only", local_only))
                    yield _sse_frame("done", {
                        "reply": final_reply,
                        "action": "local_llm" if local_only else "ai_provider",
                        "provider": final_provider,
                        "model": final_model,
                        "cached": bool(ev.get("cached", False)),
                        "latency_ms": ev.get("latency_ms"),
                        "local_only": local_only,
                    })
            with chat_lock:
                chat_history.append({"role": "assistant", "content": final_reply})
        except Exception as exc:
            with chat_lock:
                if chat_history and chat_history[-1]["role"] == "user":
                    chat_history.pop()
            yield _sse_frame("error", {"error": _redact_secrets(str(exc)), "offline": True})

    return Response(generate_llm(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})


# ── Helpers ───────────────────────────────────────────────────────────────────

def _build_local_reply(result: dict) -> str:
    action = result.get("action", "")
    status = result.get("status", "")
    if action == "open_website":
        site_name = result.get("site_name", "")
        if not site_name:
            url = result.get("url", "")
            site_name = url.replace("https://", "").replace("http://", "").replace("www.", "").split("/")[0].split(".")[0].capitalize()
        return f"Opening {site_name} in your browser."
    if action == "open_app":
        name = result.get("app", "the app").capitalize()
        if status == "not_found":
            return result.get("reply") or f"{name} wasn't found on your device. Make sure it's installed."
        return result.get("reply") or f"Opening {name}."
    if action == "screenshot":
        if status == "ok":
            return f"Screenshot saved to {result.get('path')}."
        return f"Screenshot failed: {result.get('detail')}"
    if action == "set_volume":
        return f"Volume set to {result.get('level')}%."
    if action in ("close_app", "close_window", "trap_run"):
        return result.get("reply", "Done.")
    return result.get("reply") or "Done."


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    _ensure_project_venv()
    import sys
    import argparse
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    parser = argparse.ArgumentParser(description="CIPHER On-Device Jarvis & Antigravity Orchestrator")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 5000)))
    parser.add_argument("--open", action="store_true", help="Open the console UI in the default browser after startup")
    ssl_group = parser.add_mutually_exclusive_group()
    ssl_group.add_argument("--ssl", action="store_true", default=False, help="Serve over ad-hoc HTTPS")
    ssl_group.add_argument("--no-ssl", action="store_false", dest="ssl", help="Serve over plain HTTP (default)")
    args = parser.parse_args()

    port = args.port
    host = args.host
    protocol = "https" if args.ssl else "http"
    print("="*36)
    print("   CIPHER  --  Desktop AI Engine   ")
    print(f"   OS: {OS}")
    print(f"   Port: {port}")
    print(f"   Protocol: {protocol.upper()}")
    print(f"   Time: {datetime.now().strftime('%H:%M:%S')}")
    if IS_CLOUD:
        print("   Mode: CLOUD (Action features disabled)")
    print("="*36)
    print()
    print(f"[CIPHER] Server starting on port {port}")
    print(f"[CIPHER] Open the app at: {protocol}://localhost:{port}/app")
    print(f"[CIPHER] API ready at:    {protocol}://localhost:{port}/chat")
    if args.open:
        threading.Timer(1.2, lambda: webbrowser.open(f"{protocol}://localhost:{port}/app")).start()
    if args.ssl:
        print("[CIPHER] NOTE: Your browser may warn you about an unsafe certificate.")
        print("         Click 'Advanced' -> 'Proceed to localhost' to continue.")
    print()
    if args.ssl:
        try:
            app.run(host=host, port=port, debug=False, ssl_context='adhoc')
        except Exception as e:
            print(f"[CIPHER] ERROR starting HTTPS server: {e}")
            print("         Falling back to HTTP...")
            app.run(host=host, port=port, debug=False)
    else:
        app.run(host=host, port=port, debug=False)
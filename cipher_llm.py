"""100% local on-device LLM engine for CIPHER (loopback Ollama only, zero third-party egress)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
PREFERRED_CHAT_MODELS = ("llama3.2:3b", "llama3.2:latest", "mistral:latest", "deepseek-r1:32b")
PREFERRED_CRITIC_MODELS = ("mistral:latest", "llama3.2:3b", "llama3.2:latest", "deepseek-r1:32b")
_THINK_RE = re.compile(r"<think>.*?</think>\s*", re.DOTALL | re.IGNORECASE)


class LocalPrivacyError(ValueError):
    """Raised when an LLM endpoint violates local loopback-only privacy policy."""


def validate_local_llm_url(raw_url: str | None = None) -> str:
    """Ensure the LLM endpoint strictly targets localhost / loopback (zero external network)."""
    url = (raw_url or os.environ.get("CIPHER_OLLAMA_URL") or DEFAULT_OLLAMA_URL).strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise LocalPrivacyError(f"Unsupported LLM scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise LocalPrivacyError("LLM URL host cannot be empty.")
    if host == "localhost":
        return url
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise LocalPrivacyError(
            f"Refusing non-local LLM host {host!r}. CIPHER enforces on-device loopback-only inference."
        ) from exc
    if not ip.is_loopback:
        raise LocalPrivacyError(
            f"Refusing non-loopback LLM IP {host!r}. No third-party or remote LLM egress is allowed."
        )
    return url


def _config_path(data_dir: Path | None = None) -> Path:
    base = data_dir or Path(os.environ.get("CIPHER_DATA_DIR") or (Path(__file__).resolve().parent / "data"))
    return base / "llm_config.json"


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def load_llm_settings(data_dir: Path | None = None) -> dict[str, Any]:
    """Load persisted local LLM model selection."""
    path = _config_path(data_dir)
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {
        "chat_model": os.environ.get("CIPHER_MODEL", ""),
        "critic_model": os.environ.get("CIPHER_CRITIC_MODEL", ""),
    }


def save_llm_settings(
    chat_model: str | None = None,
    critic_model: str | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Persist selected local Ollama models with 0600 permissions."""
    current = load_llm_settings(data_dir)
    if chat_model is not None:
        current["chat_model"] = chat_model.strip()
    if critic_model is not None:
        current["critic_model"] = critic_model.strip()
    _atomic_write_json(_config_path(data_dir), current)
    return current


def list_local_models(base_url: str | None = None, timeout: float = 2.0) -> dict[str, Any]:
    """Query loopback Ollama `/api/tags` for locally installed models."""
    endpoint = validate_local_llm_url(base_url)
    try:
        with requests.Session() as sess:
            resp = sess.get(f"{endpoint}/api/tags", timeout=timeout)
        resp.raise_for_status()
        raw_models = resp.json().get("models") or []
        models = [
            {
                "name": m.get("name", ""),
                "size_gb": round((m.get("size") or 0) / (1024**3), 2),
                "parameter_size": (m.get("details") or {}).get("parameter_size", ""),
                "capabilities": m.get("capabilities") or [],
            }
            for m in raw_models
            if isinstance(m, dict) and m.get("name")
        ]
        return {"available": True, "endpoint": endpoint, "models": models, "error": None}
    except Exception as exc:
        return {"available": False, "endpoint": endpoint, "models": [], "error": str(exc)}


def resolve_model(
    purpose: str = "chat",
    base_url: str | None = None,
    data_dir: Path | None = None,
    models_info: dict[str, Any] | None = None,
) -> str | None:
    """Pick the configured local model or best installed fallback."""
    settings = load_llm_settings(data_dir)
    configured = (settings.get("critic_model") if purpose == "critic" else settings.get("chat_model")) or ""
    info = models_info if models_info is not None else list_local_models(base_url=base_url)
    installed = [m["name"] for m in info.get("models", [])]
    if configured and (not installed or configured in installed):
        return configured
    preferred = PREFERRED_CRITIC_MODELS if purpose == "critic" else PREFERRED_CHAT_MODELS
    for cand in preferred:
        if cand in installed:
            return cand
    return installed[0] if installed else (configured or None)


def strip_thinking(text: str) -> str:
    """Remove `<think>...</think>` blocks emitted by reasoning models when replying to users."""
    cleaned = _THINK_RE.sub("", text).strip()
    return cleaned or text.strip()


def chat_completion(
    messages: list[dict[str, str]],
    model: str | None = None,
    system_prompt: str | None = None,
    format_json: bool = False,
    purpose: str = "chat",
    base_url: str | None = None,
    data_dir: Path | None = None,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Run 100% local chat inference on loopback Ollama (`/api/chat`)."""
    endpoint = validate_local_llm_url(base_url)
    chosen_model = model or resolve_model(purpose=purpose, base_url=endpoint, data_dir=data_dir)
    if not chosen_model:
        raise RuntimeError(
            "No local Ollama models found on 127.0.0.1:11434. Start Ollama (`ollama serve`) or pull a local model."
        )

    payload_msgs: list[dict[str, str]] = []
    if system_prompt:
        payload_msgs.append({"role": "system", "content": system_prompt})
    payload_msgs.extend(messages)

    body: dict[str, Any] = {
        "model": chosen_model,
        "messages": payload_msgs,
        "stream": False,
        "options": {"temperature": 0.1 if format_json else 0.4},
    }
    if format_json:
        body["format"] = "json"

    resp = requests.post(f"{endpoint}/api/chat", json=body, timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    raw_content = ((data.get("message") or {}).get("content") or "").strip()
    return {
        "model": chosen_model,
        "endpoint": endpoint,
        "content": strip_thinking(raw_content),
        "raw_content": raw_content,
        "local_only": True,
    }


def stream_chat_completion(
    messages: list[dict[str, str]],
    model: str | None = None,
    system_prompt: str | None = None,
    purpose: str = "chat",
    base_url: str | None = None,
    data_dir: Path | None = None,
    timeout: float = 90.0,
):
    """Stream 100% local Ollama tokens (`POST /api/chat` with `stream=True`).

    Yields dicts: ``{"type": "meta", ...}``, ``{"type": "token", "delta": str}``,
    and final ``{"type": "done", "model": ..., "content": ..., "local_only": True}``.
    """
    endpoint = validate_local_llm_url(base_url)
    chosen_model = model or resolve_model(purpose=purpose, base_url=endpoint, data_dir=data_dir)
    if not chosen_model:
        raise RuntimeError(
            "No local Ollama models found on 127.0.0.1:11434. Start Ollama (`ollama serve`) or pull a local model."
        )

    payload_msgs: list[dict[str, str]] = []
    if system_prompt:
        payload_msgs.append({"role": "system", "content": system_prompt})
    payload_msgs.extend(messages)

    body: dict[str, Any] = {
        "model": chosen_model,
        "messages": payload_msgs,
        "stream": True,
        "options": {"temperature": 0.4},
    }

    yield {"type": "meta", "model": chosen_model, "endpoint": endpoint, "local_only": True}

    chunks: list[str] = []
    in_think = False
    with requests.post(f"{endpoint}/api/chat", json=body, stream=True, timeout=timeout) as resp:
        resp.raise_for_status()
        for raw_line in resp.iter_lines(decode_unicode=True):
            if not raw_line:
                continue
            try:
                part = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            delta = ((part.get("message") or {}).get("content")) or ""
            if delta:
                chunks.append(delta)
                low = delta.lower()
                if "<think>" in low:
                    in_think = True
                if not in_think:
                    yield {"type": "token", "delta": delta, "model": chosen_model}
                if "</think>" in low:
                    in_think = False
            if part.get("done"):
                break

    raw_content = "".join(chunks).strip()
    yield {
        "type": "done",
        "model": chosen_model,
        "endpoint": endpoint,
        "content": strip_thinking(raw_content),
        "raw_content": raw_content,
        "local_only": True,
    }

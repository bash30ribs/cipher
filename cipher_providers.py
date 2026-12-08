"""Fast, opt-in multi-provider AI bridge for CIPHER (OpenAI, Anthropic, Claude CLI, Ollama).

Security & privacy design:
- Never reads or stores third-party keys in browser/frontend files.
- Keys come strictly from server-side environment / `.env`.
- Outbound prompts and error messages are passed through `redact_sensitive_text()` so local
  secrets/API keys/tokens are scrubbed before any external request or log entry.
- Reuses a pooled `requests.Session` for minimal TLS/connection latency and streams tokens
  directly via SSE.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Iterator

import requests

from cipher_llm import (
    LocalPrivacyError,
    chat_completion as _ollama_chat,
    list_local_models as _list_ollama_models,
    stream_chat_completion as _ollama_stream,
    strip_thinking,
)
from cipher_vault import get_vault, redact_sensitive_text


_HTTP_POOL = requests.Session()

DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_ANTHROPIC_MODEL = "claude-3-5-haiku-latest"
SUPPORTED_PROVIDERS = ("auto", "openai", "anthropic", "claude_cli", "ollama")


def _provider_config_path() -> Path:
    base = Path(os.environ.get("CIPHER_DATA_DIR") or (Path(__file__).resolve().parent / "data"))
    return base / "provider_config.json"


def load_provider_settings() -> dict[str, Any]:
    path = _provider_config_path()
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    "preferred_provider": data.get("preferred_provider", "auto"),
                    "privacy_mode": data.get("privacy_mode", "hybrid"),
                    "cache_enabled": bool(data.get("cache_enabled", True)),
                }
        except (OSError, json.JSONDecodeError):
            pass
    return {
        "preferred_provider": os.environ.get("CIPHER_PROVIDER", "auto").strip().lower() or "auto",
        "privacy_mode": os.environ.get("CIPHER_PRIVACY_MODE", "hybrid").strip().lower() or "hybrid",
        "cache_enabled": True,
    }


def save_provider_settings(
    preferred_provider: str | None = None,
    privacy_mode: str | None = None,
    cache_enabled: bool | None = None,
) -> dict[str, Any]:
    cur = load_provider_settings()
    if preferred_provider is not None:
        p = preferred_provider.strip().lower()
        if p not in SUPPORTED_PROVIDERS:
            raise ValueError(f"Unsupported provider {preferred_provider!r}. Choose from {SUPPORTED_PROVIDERS}.")
        cur["preferred_provider"] = p
    if privacy_mode is not None:
        m = privacy_mode.strip().lower()
        if m not in ("hybrid", "local_only"):
            raise ValueError("privacy_mode must be 'hybrid' or 'local_only'.")
        cur["privacy_mode"] = m
    if cache_enabled is not None:
        cur["cache_enabled"] = bool(cache_enabled)

    path = _provider_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return cur


def _has_openai_key() -> bool:
    return bool(os.environ.get("OPENAI_API_KEY", "").strip())


def _has_anthropic_key() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY", "").strip())


def _claude_cli_path() -> str | None:
    if os.environ.get("CIPHER_DISABLE_CLAUDE_CLI") == "1":
        return None
    return shutil.which("claude")


def list_providers(ollama_timeout: float = 0.35) -> dict[str, Any]:
    """Return status of all local & opt-in cloud AI providers (never exposes keys)."""
    settings = load_provider_settings()
    ollama_info = _list_ollama_models(timeout=ollama_timeout)
    claude_bin = _claude_cli_path()
    local_only_lock = settings.get("privacy_mode") == "local_only"

    providers = [
        {
            "id": "openai",
            "label": "OpenAI (ChatGPT API)",
            "available": _has_openai_key() and not local_only_lock,
            "configured": _has_openai_key(),
            "local_only": False,
            "default_model": os.environ.get("OPENAI_MODEL", DEFAULT_OPENAI_MODEL),
            "note": "Requires OPENAI_API_KEY in .env" if not _has_openai_key() else (
                "Disabled while local_only mode active" if local_only_lock else "API key configured"
            ),
        },
        {
            "id": "anthropic",
            "label": "Anthropic (Claude API)",
            "available": _has_anthropic_key() and not local_only_lock,
            "configured": _has_anthropic_key(),
            "local_only": False,
            "default_model": os.environ.get("ANTHROPIC_MODEL", DEFAULT_ANTHROPIC_MODEL),
            "note": "Requires ANTHROPIC_API_KEY in .env" if not _has_anthropic_key() else (
                "Disabled while local_only mode active" if local_only_lock else "API key configured"
            ),
        },
        {
            "id": "claude_cli",
            "label": "Claude CLI (Official)",
            "available": bool(claude_bin) and not local_only_lock,
            "configured": bool(claude_bin),
            "local_only": False,
            "default_model": "haiku",
            "note": "Installed on PATH (uses official `claude login`)" if claude_bin else "Official `claude` CLI not found on PATH",
        },
        {
            "id": "ollama",
            "label": "Local Ollama (On-Device)",
            "available": bool(ollama_info.get("available")) and bool(ollama_info.get("models")),
            "configured": True,
            "local_only": True,
            "default_model": (ollama_info.get("models") or [{}])[0].get("name"),
            "note": f"{len(ollama_info.get('models', []))} local model(s) ready" if ollama_info.get("available") else "Start `ollama serve`",
        },
    ]

    return {
        "settings": settings,
        "providers": providers,
        "vault": get_vault().stats(),
    }


def _resolve_provider(requested: str | None = None) -> str:
    settings = load_provider_settings()
    choice = (requested or settings.get("preferred_provider") or "auto").strip().lower()
    if settings.get("privacy_mode") == "local_only":
        return "ollama"
    if choice != "auto":
        return choice

    # Fastest available priority for "auto" hybrid mode:
    # pooled APIs (lowest TTFT) -> official Claude CLI -> local Ollama
    if _has_openai_key():
        return "openai"
    if _has_anthropic_key():
        return "anthropic"
    ollama_info = _list_ollama_models(timeout=0.35)
    if ollama_info.get("available") and ollama_info.get("models"):
        return "ollama"
    if _claude_cli_path():
        return "claude_cli"
    return "ollama"


def _scrub_messages(messages: list[dict[str, str]], system_prompt: str | None = None) -> tuple[str | None, list[dict[str, str]]]:
    safe_sys = redact_sensitive_text(system_prompt) if system_prompt else None
    safe_msgs = [
        {"role": m.get("role", "user"), "content": redact_sensitive_text(m.get("content", ""))}
        for m in messages
        if m.get("content")
    ]
    return safe_sys, safe_msgs


def _stream_openai(
    messages: list[dict[str, str]],
    model: str | None = None,
    system_prompt: str | None = None,
    timeout: float = 35.0,
) -> Iterator[dict[str, Any]]:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY is not configured in .env.")
    base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
    chosen = model or os.environ.get("OPENAI_MODEL", DEFAULT_OPENAI_MODEL).strip()
    safe_sys, safe_msgs = _scrub_messages(messages, system_prompt)
    payload_msgs = ([{"role": "system", "content": safe_sys}] if safe_sys else []) + safe_msgs

    yield {"type": "meta", "provider": "openai", "model": chosen, "local_only": False}

    chunks: list[str] = []
    with _HTTP_POOL.post(
        f"{base_url}/chat/completions",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={"model": chosen, "messages": payload_msgs, "stream": True, "temperature": 0.4},
        stream=True,
        timeout=timeout,
    ) as resp:
        resp.raise_for_status()
        for raw_line in resp.iter_lines(decode_unicode=True):
            if not raw_line or not raw_line.startswith("data:"):
                continue
            body = raw_line[5:].strip()
            if body == "[DONE]":
                break
            try:
                part = json.loads(body)
                delta = ((part.get("choices") or [{}])[0].get("delta") or {}).get("content") or ""
            except (json.JSONDecodeError, IndexError, AttributeError):
                continue
            if delta:
                chunks.append(delta)
                yield {"type": "token", "delta": delta, "provider": "openai", "model": chosen}

    content = "".join(chunks).strip()
    yield {"type": "done", "provider": "openai", "model": chosen, "content": content, "local_only": False}


def _stream_anthropic(
    messages: list[dict[str, str]],
    model: str | None = None,
    system_prompt: str | None = None,
    timeout: float = 35.0,
) -> Iterator[dict[str, Any]]:
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("ANTHROPIC_API_KEY is not configured in .env.")
    chosen = model or os.environ.get("ANTHROPIC_MODEL", DEFAULT_ANTHROPIC_MODEL).strip()
    safe_sys, safe_msgs = _scrub_messages(messages, system_prompt)
    # Anthropic expects alternating user/assistant turns without system inside `messages`
    anth_msgs = [m for m in safe_msgs if m["role"] in ("user", "assistant")]

    body: dict[str, Any] = {
        "model": chosen,
        "max_tokens": 1024,
        "messages": anth_msgs,
        "stream": True,
    }
    if safe_sys:
        body["system"] = safe_sys

    yield {"type": "meta", "provider": "anthropic", "model": chosen, "local_only": False}

    chunks: list[str] = []
    with _HTTP_POOL.post(
        "https://api.anthropic.com/v1/messages",
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
        json=body,
        stream=True,
        timeout=timeout,
    ) as resp:
        resp.raise_for_status()
        for raw_line in resp.iter_lines(decode_unicode=True):
            if not raw_line or not raw_line.startswith("data:"):
                continue
            raw_json = raw_line[5:].strip()
            try:
                ev = json.loads(raw_json)
            except json.JSONDecodeError:
                continue
            if ev.get("type") == "content_block_delta":
                delta = (ev.get("delta") or {}).get("text") or ""
                if delta:
                    chunks.append(delta)
                    yield {"type": "token", "delta": delta, "provider": "anthropic", "model": chosen}
            elif ev.get("type") == "message_stop":
                break

    content = "".join(chunks).strip()
    yield {"type": "done", "provider": "anthropic", "model": chosen, "content": content, "local_only": False}


def _stream_claude_cli(
    messages: list[dict[str, str]],
    model: str | None = None,
    system_prompt: str | None = None,
    timeout: float = 45.0,
) -> Iterator[dict[str, Any]]:
    claude_bin = _claude_cli_path()
    if not claude_bin:
        raise RuntimeError("Official `claude` CLI is not installed on PATH.")
    if os.environ.get("CIPHER_TESTING") == "1":
        raise RuntimeError("Claude CLI skipped under CIPHER_TESTING=1.")

    safe_sys, safe_msgs = _scrub_messages(messages, system_prompt)
    latest_user = next((m["content"] for m in reversed(safe_msgs) if m["role"] == "user"), "")
    chosen = model or "haiku"
    prompt = f"{safe_sys}\n\nUser: {latest_user}" if safe_sys else latest_user

    yield {"type": "meta", "provider": "claude_cli", "model": chosen, "local_only": False}
    proc = subprocess.run(
        [claude_bin, "-p", prompt, "--model", chosen],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if proc.returncode != 0:
        err = redact_sensitive_text((proc.stderr or proc.stdout or f"exit {proc.returncode}").strip())
        raise RuntimeError(f"Claude CLI failed ({err[:180]})")
    reply = strip_thinking(proc.stdout or "")
    yield {"type": "token", "delta": reply, "provider": "claude_cli", "model": chosen}
    yield {"type": "done", "provider": "claude_cli", "model": chosen, "content": reply, "local_only": False}


def stream_provider_completion(
    messages: list[dict[str, str]],
    provider: str | None = None,
    model: str | None = None,
    system_prompt: str | None = None,
    use_cache: bool = True,
) -> Iterator[dict[str, Any]]:
    """Stream AI completion via the selected or fastest available provider + record encrypted vault."""
    t0 = time.perf_counter()
    settings = load_provider_settings()
    vault = get_vault()
    latest_user = next((m.get("content", "") for m in reversed(messages) if m.get("role") == "user"), "")

    if use_cache and settings.get("cache_enabled", True) and len(messages) <= 2:
        hit = vault.lookup_cached(latest_user)
        if hit:
            dt = (time.perf_counter() - t0) * 1000.0
            yield {
                "type": "meta",
                "provider": hit.get("provider", "vault_cache"),
                "model": hit.get("model"),
                "cached": True,
                "local_only": True,
            }
            yield {"type": "token", "delta": hit["reply"], "provider": hit.get("provider"), "model": hit.get("model")}
            yield {
                "type": "done",
                "provider": hit.get("provider"),
                "model": hit.get("model"),
                "content": hit["reply"],
                "cached": True,
                "latency_ms": round(dt, 1),
                "local_only": True,
            }
            return

    resolved = _resolve_provider(provider)
    try:
        if resolved == "openai":
            gen = _stream_openai(messages, model=model, system_prompt=system_prompt)
        elif resolved == "anthropic":
            gen = _stream_anthropic(messages, model=model, system_prompt=system_prompt)
        elif resolved == "claude_cli":
            gen = _stream_claude_cli(messages, model=model, system_prompt=system_prompt)
        elif resolved == "ollama":
            def _ollama_wrapped():
                for ev in _ollama_stream(messages, model=model, system_prompt=system_prompt, purpose="chat", timeout=90.0):
                    ev_copy = dict(ev)
                    ev_copy["provider"] = "ollama"
                    yield ev_copy
            gen = _ollama_wrapped()
        else:
            raise ValueError(f"Unsupported provider: {resolved!r}")

        final_content = ""
        final_model = model
        local_only = resolved == "ollama"
        for ev in gen:
            if ev.get("type") == "done":
                final_content = ev.get("content", "")
                final_model = ev.get("model", final_model)
                local_only = bool(ev.get("local_only", local_only))
                dt = (time.perf_counter() - t0) * 1000.0
                vault.record(
                    prompt=latest_user,
                    reply=final_content,
                    provider=resolved,
                    model=final_model,
                    action="chat",
                    latency_ms=dt,
                    cached=False,
                )
                ev = {**ev, "latency_ms": round(dt, 1)}
            yield ev
    except LocalPrivacyError:
        raise
    except Exception as exc:
        raise RuntimeError(redact_sensitive_text(str(exc))) from exc


def provider_chat_completion(
    messages: list[dict[str, str]],
    provider: str | None = None,
    model: str | None = None,
    system_prompt: str | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Run synchronous multi-provider completion using the same fast path & encrypted vault."""
    result: dict[str, Any] = {}
    for ev in stream_provider_completion(
        messages=messages,
        provider=provider,
        model=model,
        system_prompt=system_prompt,
        use_cache=use_cache,
    ):
        if ev.get("type") == "done":
            result = ev
    if not result:
        raise RuntimeError("AI provider did not return a completion.")
    return result

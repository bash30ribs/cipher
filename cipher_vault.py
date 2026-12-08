"""Encrypted local knowledge & Q&A collector for CIPHER.

Every user/AI exchange saved for reuse and analytics is:
1. Scrubbed of API keys, Bearer tokens, JWTs, and inline credentials before storage.
2. Encrypted at rest using Fernet (AES-128-CBC + HMAC-SHA256) with a `0600` local key
   inside gitignored `data/`.
3. Indexed in memory for instant (<2ms) replay of repeated factual queries without extra
   network round-trips or API token spend.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{16,}\b"), "[REDACTED_ANTHROPIC_KEY]"),
    (re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{16,}\b"), "[REDACTED_OPENAI_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED_TOKEN]"),
    (
        re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]?([^\s'\"]{6,})['\"]?"),
        r"\1=[REDACTED_SECRET]",
    ),
]

# Prompts whose answers depend on live state must never be served from response cache.
_VOLATILE_PROMPT_RE = re.compile(
    r"\b(time|date|today|now|current|uptime|cpu|gpu|ram|memory|battery|disk|storage|"
    r"volume|weather|forecast|timer|note|notes|running apps|processes|ip|network|status)\b",
    re.IGNORECASE,
)


def redact_sensitive_text(text: str | None) -> str:
    """Scrub API keys, tokens, JWTs, and inline credentials from text."""
    if not text:
        return ""
    cleaned = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def _default_data_dir() -> Path:
    env_dir = os.environ.get("CIPHER_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parent / "data"


class EncryptedVault:
    """Thread-safe Fernet-encrypted append-only interaction store & fast lookup cache."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = Path(data_dir) if data_dir else _default_data_dir()
        self._vault_dir = self._data_dir / "vault"
        self._key_path = self._data_dir / ".vault.key"
        self._store_path = self._vault_dir / "interactions.enc"
        self._lock = threading.Lock()
        self._fernet: Fernet | None = None
        self._cache: dict[str, dict[str, Any]] = {}

    def _get_fernet(self) -> Fernet:
        if self._fernet is not None:
            return self._fernet
        env_key = os.environ.get("CIPHER_VAULT_KEY", "").strip()
        if env_key:
            self._fernet = Fernet(env_key.encode("utf-8"))
            return self._fernet

        self._data_dir.mkdir(parents=True, exist_ok=True)
        if self._key_path.is_file():
            raw = self._key_path.read_bytes().strip()
            self._fernet = Fernet(raw)
            return self._fernet

        key = Fernet.generate_key()
        fd, tmp_name = tempfile.mkstemp(prefix=".vault.key.", dir=str(self._data_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(key)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, self._key_path)
            try:
                os.chmod(self._key_path, 0o600)
            except OSError:
                pass
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

        self._fernet = Fernet(key)
        return self._fernet

    @staticmethod
    def _prompt_hash(prompt: str) -> str:
        norm = " ".join((prompt or "").lower().split())
        return hashlib.sha256(norm.encode("utf-8")).hexdigest()

    @staticmethod
    def is_cacheable_prompt(prompt: str) -> bool:
        text = (prompt or "").strip()
        if len(text) < 3 or len(text) > 500:
            return False
        return not bool(_VOLATILE_PROMPT_RE.search(text))

    def record(
        self,
        prompt: str,
        reply: str,
        provider: str,
        model: str | None = None,
        action: str = "chat",
        latency_ms: float | None = None,
        cached: bool = False,
    ) -> dict[str, Any]:
        """Redact secrets, encrypt, and append an interaction record safely."""
        safe_prompt = redact_sensitive_text(prompt)
        safe_reply = redact_sensitive_text(reply)
        prompt_hash = self._prompt_hash(safe_prompt)
        entry: dict[str, Any] = {
            "id": uuid.uuid4().hex[:12],
            "ts": datetime.now(timezone.utc).isoformat(),
            "ts_epoch": round(time.time(), 3),
            "prompt": safe_prompt,
            "reply": safe_reply,
            "provider": (provider or "unknown").strip(),
            "model": (model or "").strip() or None,
            "action": action,
            "latency_ms": round(float(latency_ms), 1) if latency_ms is not None else None,
            "cached": bool(cached),
            "prompt_sha256": prompt_hash,
            "prompt_chars": len(safe_prompt),
            "reply_chars": len(safe_reply),
        }

        with self._lock:
            f = self._get_fernet()
            self._vault_dir.mkdir(parents=True, exist_ok=True)
            token = f.encrypt(json.dumps(entry, ensure_ascii=False).encode("utf-8")).decode("ascii")
            created = not self._store_path.exists()
            with open(self._store_path, "a", encoding="utf-8") as handle:
                handle.write(token + "\n")
            if created:
                try:
                    os.chmod(self._store_path, 0o600)
                except OSError:
                    pass
            if (
                not cached
                and action != "error"
                and self.is_cacheable_prompt(safe_prompt)
                and safe_reply.strip()
            ):
                self._cache[prompt_hash] = dict(entry)
                if len(self._cache) > 256:
                    oldest_key = next(iter(self._cache))
                    self._cache.pop(oldest_key, None)

        return entry

    def lookup_cached(self, prompt: str, max_age_s: float = 1800.0) -> dict[str, Any] | None:
        """Return recent identical factual response from fast cache if valid."""
        safe_prompt = redact_sensitive_text(prompt)
        if not self.is_cacheable_prompt(safe_prompt):
            return None
        key = self._prompt_hash(safe_prompt)
        now = time.time()
        with self._lock:
            hit = self._cache.get(key)
            if hit and (now - float(hit.get("ts_epoch", 0))) <= max_age_s:
                return dict(hit)
            if hit:
                self._cache.pop(key, None)
        return None

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Decrypt and return the most recent vault entries (newest first)."""
        safe_limit = max(1, min(int(limit), 500))
        with self._lock:
            if not self._store_path.is_file():
                return []
            f = self._get_fernet()
            lines = self._store_path.read_text(encoding="utf-8").splitlines()

        entries: list[dict[str, Any]] = []
        for raw in reversed(lines):
            raw = raw.strip()
            if not raw:
                continue
            try:
                decoded = f.decrypt(raw.encode("ascii"))
                obj = json.loads(decoded.decode("utf-8"))
                if isinstance(obj, dict):
                    entries.append(obj)
            except (InvalidToken, json.JSONDecodeError, UnicodeDecodeError):
                continue
            if len(entries) >= safe_limit:
                break
        return entries

    def stats(self) -> dict[str, Any]:
        """Return safe aggregate vault telemetry without exposing raw secrets."""
        entries = self.list_recent(limit=500)
        providers: dict[str, int] = {}
        latencies: list[float] = []
        for item in entries:
            prov = item.get("provider") or "unknown"
            providers[prov] = providers.get(prov, 0) + 1
            if isinstance(item.get("latency_ms"), (int, float)):
                latencies.append(float(item["latency_ms"]))
        bytes_on_disk = self._store_path.stat().st_size if self._store_path.is_file() else 0
        return {
            "encrypted": True,
            "cipher": "Fernet (AES-128-CBC + HMAC-SHA256)",
            "secret_redaction": True,
            "total_records": len(entries),
            "bytes_on_disk": bytes_on_disk,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
            "providers": providers,
            "cache_entries": len(self._cache),
        }

    def clear(self) -> int:
        """Delete encrypted interaction log and clear in-memory cache."""
        with self._lock:
            count = 0
            if self._store_path.is_file():
                try:
                    count = sum(1 for ln in self._store_path.read_text(encoding="utf-8").splitlines() if ln.strip())
                except OSError:
                    count = 0
                self._store_path.unlink(missing_ok=True)
            self._cache.clear()
            return count


_GLOBAL_VAULT = EncryptedVault()


def get_vault() -> EncryptedVault:
    """Return the process-wide encrypted local vault instance."""
    global _GLOBAL_VAULT
    cur_env = os.environ.get("CIPHER_DATA_DIR", "").strip()
    if cur_env and Path(cur_env) != _GLOBAL_VAULT._data_dir:
        _GLOBAL_VAULT = EncryptedVault(Path(cur_env))
    return _GLOBAL_VAULT

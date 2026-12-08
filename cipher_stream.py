"""Lightweight Stream / Strain / Framework integration bridge for CIPHER v3.0.

Works both:
- **Standalone / Direct (`mode="direct"`)**: calls CIPHER's deterministic OS engine,
  local loopback Ollama LLM, traps, and Verify Loop in-process with zero HTTP overhead.
- **Remote / Microservice (`mode="http"`)**: connects over HTTP + Server-Sent Events
  to a running CIPHER server (or Strain loopback bridge).
- **Auto (`mode="auto"`, default)**: uses HTTP when the server is reachable and falls
  back seamlessly to in-process direct execution.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Iterator

import requests


DEFAULT_SERVER_URL = "http://127.0.0.1:5000"
_BYPASS_RE = re.compile(
    r"^(?:answer\s+this|ask\s+ai|ask\s+cipher|ai\s+ask|ai\s+answer)\s*[:\-]?\s*(.+)",
    re.IGNORECASE,
)


class CipherStreamClient:
    """Clean Python & streaming facade for binding CIPHER into external frameworks."""

    def __init__(
        self,
        base_url: str | None = None,
        mode: str = "auto",
        timeout: float = 15.0,
    ) -> None:
        self.base_url = (
            base_url or os.environ.get("CIPHER_SERVER_URL") or DEFAULT_SERVER_URL
        ).strip().rstrip("/")
        if mode not in ("auto", "direct", "http"):
            raise ValueError(f"Unsupported mode {mode!r}; expected 'auto', 'direct', or 'http'.")
        self.mode = mode
        self.timeout = timeout

    def _http_reachable(self) -> bool:
        if self.mode == "direct":
            return False
        try:
            resp = requests.get(f"{self.base_url}/health", timeout=0.6)
            return resp.status_code == 200 and (resp.json() or {}).get("app") == "CIPHER"
        except Exception:
            return False

    def use_http(self) -> bool:
        """Return True when configured to talk to the HTTP server."""
        if self.mode == "http":
            return True
        if self.mode == "direct":
            return False
        return self._http_reachable()

    def health(self) -> dict[str, Any]:
        """Inspect CIPHER service health & local Ollama status."""
        if self.use_http():
            resp = requests.get(f"{self.base_url}/health", timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()
        import server
        with server.app.test_client() as client:
            return client.get("/health").get_json()

    def meta(self) -> dict[str, Any]:
        """Return CIPHER API capabilities and privacy guarantees."""
        if self.use_http():
            resp = requests.get(f"{self.base_url}/api/v1/meta", timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()
        import server
        with server.app.test_client() as client:
            return client.get("/api/v1/meta").get_json()

    def stats(self) -> dict[str, Any]:
        """Return system CPU, memory, battery, disk, and uptime metrics."""
        if self.use_http():
            resp = requests.get(f"{self.base_url}/sysstats", timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()
        import server
        with server.app.test_client() as client:
            return client.get("/sysstats").get_json()

    def ask(self, message: str, model: str | None = None) -> dict[str, Any]:
        """Execute a deterministic OS command, trap, or local Ollama query."""
        text = (message or "").strip()
        if not text:
            raise ValueError("message must not be empty")

        if self.use_http():
            payload: dict[str, Any] = {"message": text}
            if model:
                payload["model"] = model
            resp = requests.post(f"{self.base_url}/chat", json=payload, timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()

        import server
        from cipher_llm import LocalPrivacyError
        from cipher_providers import provider_chat_completion

        bypassed, prompt_text, chosen_provider = server._extract_ai_bypass(text)
        if not bypassed:
            local = server.route_intent(prompt_text)
            if local:
                reply = local.get("reply") or server._build_local_reply(local)
                server._get_vault().record(prompt=text, reply=reply, provider="local_os", action=local.get("action") or "local_os")
                return {"reply": reply, "action": local.get("action"), "meta": local}
            trap_match = re.match(r"^(?:run\s+|activate\s+|launch\s+)?trap\s+(\S+)$", prompt_text.lower())
            if trap_match:
                trap = server.load_traps().get(trap_match.group(1))
                if trap:
                    res = server.execute_trap(trap)
                    return {"reply": res.get("reply", "Done."), "action": "trap_run", "meta": res}
                return {"reply": f"Trap '{trap_match.group(1)}' not found.", "action": "trap_run"}

        try:
            llm_res = provider_chat_completion(
                [{"role": "user", "content": prompt_text}],
                provider=chosen_provider,
                model=model,
                system_prompt=server._build_llm_system_prompt(),
            )
            return {
                "reply": llm_res.get("content", ""),
                "action": "local_llm" if llm_res.get("local_only", True) else "ai_provider",
                "provider": llm_res.get("provider"),
                "model": llm_res.get("model"),
                "cached": bool(llm_res.get("cached", False)),
                "local_only": bool(llm_res.get("local_only", True)),
            }
        except LocalPrivacyError as exc:
            return {"error": str(exc), "reply": f"Blocked by local privacy guard: {exc}"}
        except Exception as exc:
            return {"reply": f"AI engine unreachable ({server._redact_secrets(str(exc))}).", "action": "offline_mode", "offline": True}

    def stream_ask(self, message: str, model: str | None = None) -> Iterator[dict[str, Any]]:
        """Yield structured streaming events (`meta`, `token`, `done`, `error`)."""
        text = (message or "").strip()
        if not text:
            raise ValueError("message must not be empty")

        if self.use_http():
            payload: dict[str, Any] = {"message": text}
            if model:
                payload["model"] = model
            with requests.post(
                f"{self.base_url}/api/v1/stream",
                json=payload,
                stream=True,
                timeout=max(self.timeout, 90.0),
            ) as resp:
                resp.raise_for_status()
                cur_event = "message"
                for line in resp.iter_lines(decode_unicode=True):
                    if line is None:
                        continue
                    if line.startswith("event:"):
                        cur_event = line.split(":", 1)[1].strip()
                    elif line.startswith("data:"):
                        raw = line.split(":", 1)[1].strip()
                        try:
                            data = json.loads(raw)
                        except json.JSONDecodeError:
                            data = {"raw": raw}
                        yield {"event": cur_event, **data}
            return

        import server
        from cipher_llm import stream_chat_completion

        bypass = _BYPASS_RE.match(text)
        prompt_text = bypass.group(1).strip() if bypass else text
        if not bypass:
            local = server.route_intent(prompt_text)
            if local:
                reply = local.get("reply") or server._build_local_reply(local)
                yield {"event": "meta", "action": local.get("action"), "local_only": True, "meta": local}
                yield {"event": "token", "delta": reply}
                yield {"event": "done", "reply": reply, "action": local.get("action"), "meta": local, "local_only": True}
                return

        try:
            final_reply = ""
            final_model = model
            for ev in stream_chat_completion(
                [{"role": "user", "content": prompt_text}],
                model=model,
                system_prompt=server._build_llm_system_prompt(),
                purpose="chat",
            ):
                if ev["type"] == "meta":
                    final_model = ev.get("model")
                    yield {"event": "meta", "action": "local_llm", "model": final_model, "local_only": True}
                elif ev["type"] == "token":
                    yield {"event": "token", "delta": ev["delta"], "model": final_model}
                elif ev["type"] == "done":
                    final_reply = ev.get("content", "")
            yield {"event": "done", "reply": final_reply, "action": "local_llm", "model": final_model, "local_only": True}
        except Exception as exc:
            yield {"event": "error", "error": str(exc), "offline": True}

    def traps(self) -> dict[str, Any]:
        """List configured workflow Traps."""
        if self.use_http():
            resp = requests.get(f"{self.base_url}/traps", timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()
        import server
        return server.load_traps()

    def start_loop(
        self,
        workspace: str,
        goal: str,
        user_script: str = "",
        verify_commands: list[str] | None = None,
        max_iterations: int = 3,
        model: str | None = None,
        sync: bool = False,
    ) -> dict[str, Any]:
        """Launch an autonomous Antigravity <-> CIPHER verification loop."""
        payload = {
            "workspace": workspace,
            "goal": goal,
            "user_script": user_script,
            "verify_commands": verify_commands or [],
            "max_iterations": max_iterations,
            "model": model,
            "sync": sync,
        }
        if self.use_http():
            resp = requests.post(f"{self.base_url}/api/v1/loops", json=payload, timeout=max(self.timeout, 180.0 if sync else 15.0))
            resp.raise_for_status()
            return resp.json()
        import server
        with server.app.test_client() as client:
            return client.post("/api/v1/loops", json=payload).get_json()


def get_flask_app():
    """Return the CIPHER Flask WSGI application safely without process hijacking."""
    import server
    return server.app


def render_streamlit(client: CipherStreamClient | None = None) -> None:
    """Turnkey UI binding for Streamlit / Stream Python host apps."""
    import streamlit as st

    bridge = client or CipherStreamClient(mode="auto")
    st.subheader("CIPHER Console")
    cols = st.columns(3)
    try:
        st_data = bridge.stats()
        cols[0].metric("CPU", f"{st_data.get('cpu', 0)}%")
        cols[1].metric("Memory", f"{st_data.get('ram_percent', 0)}%")
        cols[2].metric("Storage Free", f"{(st_data.get('disk') or {}).get('free_gb', '--')} GB")
    except Exception:
        st.caption("System metrics unavailable in this environment.")

    prompt = st.text_input("Command or question", placeholder="calculate 25 * 4 or ask local AI...")
    if st.button("Run", type="primary") and prompt.strip():
        out_area = st.empty()
        acc = []
        for ev in bridge.stream_ask(prompt.strip()):
            if ev.get("event") == "token":
                acc.append(ev.get("delta", ""))
                out_area.markdown("".join(acc))
            elif ev.get("event") == "done" and not acc:
                out_area.markdown(ev.get("reply", "Done."))
            elif ev.get("event") == "error":
                st.error(ev.get("error", "Local LLM unreachable."))

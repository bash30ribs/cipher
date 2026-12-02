"""Autonomous CIPHER <-> Antigravity (`agy`) build, run, verify, and feedback orchestrator."""

from __future__ import annotations

import ipaddress
import json
import os
import shlex
import shutil
import signal
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import requests
from pydantic import BaseModel, Field

from cipher_llm import chat_completion

_FORBIDDEN_DIRS = {"/", "/etc", "/usr", "/var", "/boot", "/root", "/dev", "/proc", "/sys", "/tmp"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class WorkspaceGuardError(ValueError):
    """Raised when a workspace violates Git-tracked isolation boundaries."""


class LaunchProbeSpec(BaseModel):
    """Optional live product launch & HTTP verification config."""

    start_cmd: str
    probe_url: str
    expected_status: int = 200
    expected_text: str = ""
    startup_timeout_s: float = Field(default=12.0, ge=1.0, le=60.0)


class LoopRequest(BaseModel):
    """Input specification for an autonomous CIPHER <-> Antigravity verification loop."""

    workspace: str
    goal: str = Field(min_length=3)
    user_script: str = ""
    verify_commands: list[str] = Field(default_factory=list)
    launch_probe: LaunchProbeSpec | None = None
    max_iterations: int = Field(default=3, ge=1, le=6)
    model: str | None = None
    mode: str = "accept-edits"
    sandbox: bool = True


class CommandCheckResult(BaseModel):
    """Captured result from executing a verification command."""

    command: str
    returncode: int
    duration_ms: int
    stdout: str = ""
    stderr: str = ""
    passed: bool = False


class ProbeCheckResult(BaseModel):
    """Captured result from launching and probing a built app locally."""

    probe_url: str
    status_code: int | None = None
    body_snippet: str = ""
    error: str | None = None
    passed: bool = False


class LoopIteration(BaseModel):
    """Single build -> run -> verify -> feedback cycle."""

    iteration: int
    prompt_sent: str
    agy_returncode: int
    agy_summary: str = ""
    commands: list[CommandCheckResult] = Field(default_factory=list)
    probe: ProbeCheckResult | None = None
    git_diff_stat: str = ""
    verdict: str = "FAIL"  # PASS | FAIL
    critic_model: str | None = None
    critic_summary: str = ""
    issues: list[str] = Field(default_factory=list)
    feedback_for_antigravity: str = ""
    started_at: str = Field(default_factory=_utc_now_iso)
    finished_at: str = Field(default_factory=_utc_now_iso)


class LoopJob(BaseModel):
    """Tracked autonomous verification loop persisted locally."""

    id: str
    workspace: str
    goal: str
    user_script: str = ""
    verify_commands: list[str] = Field(default_factory=list)
    max_iterations: int = 3
    status: str = "queued"  # queued | running | passed | failed | cancelled
    current_iteration: int = 0
    iterations: list[LoopIteration] = Field(default_factory=list)
    final_summary: str = ""
    created_at: str = Field(default_factory=_utc_now_iso)
    finished_at: str | None = None


CmdExecFn = Callable[[list[str], Path, float], tuple[int, str, str]]
LlmEvalFn = Callable[..., dict[str, Any]]


def _default_cmd_exec(cmd: list[str], cwd: Path, timeout: float = 180.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        return 124, (exc.stdout or "") if isinstance(exc.stdout, str) else "", f"Timed out after {timeout}s"
    except OSError as exc:
        return 127, "", str(exc)


def validate_project_workspace(raw_path: str | Path, home_dir: Path | None = None) -> Path:
    """Ensure `raw_path` is a dedicated Git-tracked repository (never `/` or `~`)."""
    home = (home_dir or Path.home()).resolve()
    resolved = Path(raw_path).expanduser().resolve()
    if str(resolved) in _FORBIDDEN_DIRS or resolved == home:
        raise WorkspaceGuardError(f"Refusing protected directory {resolved}.")
    if not resolved.is_dir():
        raise WorkspaceGuardError(f"Workspace directory does not exist: {resolved}")

    res = subprocess.run(
        ["git", "-C", str(resolved), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        timeout=4.0,
        check=False,
    )
    if res.returncode != 0:
        raise WorkspaceGuardError(
            f"{resolved} is not inside a Git repository. Run `git -C {shlex.quote(str(resolved))} init` first."
        )
    repo_root = Path(res.stdout.strip()).resolve()
    if repo_root == home or str(repo_root) in _FORBIDDEN_DIRS:
        raise WorkspaceGuardError(
            f"Git root {repo_root} covers a protected directory. Initialize `.git` inside {resolved} itself."
        )
    return repo_root


def validate_loopback_probe_url(raw_url: str) -> str:
    """Allow probing ONLY loopback URLs (`127.0.0.1`, `::1`, `localhost`) for safety."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Probe URL must use http/https: {raw_url!r}")
    host = (parsed.hostname or "").strip().lower()
    if host == "localhost":
        return raw_url.strip()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"Launch probe URL must target localhost/127.0.0.1, got {host!r}") from exc
    if not ip.is_loopback:
        raise ValueError(f"Launch probe URL must target loopback IP, got {host!r}")
    return raw_url.strip()


def _shell_command(cmd_str: str) -> list[str]:
    """Parse simple commands directly into argv, or wrap compound shell strings cross-platform."""
    has_shell_ops = any(op in cmd_str for op in ("&&", "||", "|", ";", ">", "<"))
    if not has_shell_ops:
        parts = shlex.split(cmd_str, posix=(os.name != "nt"))
        cleaned: list[str] = []
        for p in parts:
            if len(p) >= 2 and ((p[0] == '"' and p[-1] == '"') or (p[0] == "'" and p[-1] == "'")):
                cleaned.append(p[1:-1])
            else:
                cleaned.append(p)
        if cleaned:
            return cleaned
    if os.name == "nt":
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd_str]
    return ["bash", "-lc", cmd_str]


def detect_verify_commands(repo_root: Path) -> list[str]:
    """Infer safe default verification commands from project files."""
    venv_win = repo_root / ".venv" / "Scripts" / "python.exe"
    venv_nix = repo_root / ".venv" / "bin" / "python"
    if venv_win.is_file():
        py = f'"{venv_win}"'
    elif venv_nix.is_file():
        py = shlex.quote(str(venv_nix))
    else:
        py = "python" if os.name == "nt" else "python3"
    if (repo_root / "tests").is_dir():
        if (repo_root / "pyproject.toml").is_file() or shutil.which("pytest"):
            return [f"{py} -m pytest -q"]
        return [f"{py} -m unittest discover -s tests -p \"test_*.py\" -v"]
    pkg = repo_root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8"))
            test_script = ((data.get("scripts") or {}).get("test") or "").strip()
            if test_script and "no test specified" not in test_script.lower():
                return ["npm test"]
        except Exception:
            pass
    return []


def _extract_agy_summary(stdout: str, stderr: str) -> str:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    texts: list[str] = []
    for ln in lines:
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                for key in ("result", "text", "message", "content"):
                    val = obj.get(key)
                    if isinstance(val, str) and val.strip():
                        texts.append(val.strip())
        except json.JSONDecodeError:
            texts.append(ln)
    joined = "\n".join(texts[-8:]) if texts else stderr.strip()
    return joined[:2500]


def _run_launch_probe(spec: LaunchProbeSpec, repo_root: Path) -> ProbeCheckResult:
    probe_url = validate_loopback_probe_url(spec.probe_url)
    popen_kwargs: dict[str, Any] = {
        "cwd": str(repo_root),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(_shell_command(spec.start_cmd), **popen_kwargs)
    deadline = time.monotonic() + spec.startup_timeout_s
    last_err: str | None = None
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out = (proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else "")[:1500]
                return ProbeCheckResult(
                    probe_url=probe_url,
                    error=f"App exited early with code {proc.returncode}: {out}",
                    passed=False,
                )
            try:
                resp = requests.get(probe_url, timeout=1.5, verify=False)
                snippet = resp.text[:1500]
                status_ok = resp.status_code == spec.expected_status
                text_ok = (not spec.expected_text) or (spec.expected_text in resp.text)
                if status_ok and text_ok:
                    return ProbeCheckResult(
                        probe_url=probe_url,
                        status_code=resp.status_code,
                        body_snippet=snippet,
                        passed=True,
                    )
                last_err = f"HTTP {resp.status_code} (expected {spec.expected_status})"
                if not text_ok:
                    last_err += f"; missing expected text {spec.expected_text!r}"
                return ProbeCheckResult(
                    probe_url=probe_url,
                    status_code=resp.status_code,
                    body_snippet=snippet,
                    error=last_err,
                    passed=False,
                )
            except Exception as exc:
                last_err = str(exc)
                time.sleep(0.25)
        return ProbeCheckResult(
            probe_url=probe_url,
            error=f"Timed out waiting for {probe_url}: {last_err}",
            passed=False,
        )
    finally:
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=5.0,
                    check=False,
                )
            except Exception:
                pass
            try:
                proc.kill()
                proc.wait(timeout=3.0)
            except Exception:
                pass
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                proc.wait(timeout=3.0)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    pass
        if proc.stdout:
            try:
                proc.stdout.close()
            except Exception:
                pass


def _parse_json_response(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = "\n".join(ln for ln in cleaned.splitlines() if not ln.strip().startswith("```")).strip()
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                obj = json.loads(cleaned[start : end + 1])
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                pass
    return {}


def _build_initial_prompt(req: LoopRequest, commands: list[str]) -> str:
    parts = [
        f"Build or update this project according to the user's goal:\n{req.goal.strip()}",
    ]
    if req.user_script.strip():
        parts.append(f"User acceptance script / requirements:\n{req.user_script.strip()}")
    if commands:
        parts.append("CIPHER will verify your work by running:\n" + "\n".join(f"- {c}" for c in commands))
    if req.launch_probe:
        parts.append(
            f"CIPHER will also start `{req.launch_probe.start_cmd}` and probe `{req.launch_probe.probe_url}` "
            f"(expecting HTTP {req.launch_probe.expected_status}"
            + (f" containing {req.launch_probe.expected_text!r}" if req.launch_probe.expected_text else "")
            + ")."
        )
    parts.append("Implement cleanly, test locally, and leave no broken imports or failing tests.")
    return "\n\n".join(parts)


def _build_retry_prompt(req: LoopRequest, prev: LoopIteration) -> str:
    failed_cmds = [
        f"- Command `{c.command}` failed (exit {c.returncode}):\n{(c.stderr or c.stdout)[-1000:]}"
        for c in prev.commands
        if not c.passed
    ]
    probe_note = ""
    if prev.probe and not prev.probe.passed:
        probe_note = f"- Live probe `{prev.probe.probe_url}` failed: {prev.probe.error}\n{prev.probe.body_snippet[:500]}"
    issues_txt = "\n".join(f"- {i}" for i in prev.issues)
    return (
        "CIPHER tested your previous implementation against the user's script and goal, and it FAILED.\n\n"
        f"Original goal:\n{req.goal.strip()}\n\n"
        + (f"User acceptance script:\n{req.user_script.strip()}\n\n" if req.user_script.strip() else "")
        + "What is wrong / mismatched according to CIPHER:\n"
        + f"{prev.feedback_for_antigravity or prev.critic_summary}\n"
        + (f"\nSpecific issues:\n{issues_txt}\n" if issues_txt else "")
        + (f"\nFailed command outputs:\n" + "\n".join(failed_cmds) + "\n" if failed_cmds else "")
        + (f"\n{probe_note}\n" if probe_note else "")
        + "\nFix every issue so the verification commands and expected behavior pass completely."
    )


def evaluate_iteration(
    req: LoopRequest,
    cmd_results: list[CommandCheckResult],
    probe_result: ProbeCheckResult | None,
    git_diff_stat: str,
    agy_summary: str,
    llm_fn: LlmEvalFn = chat_completion,
) -> tuple[str, str | None, str, list[str], str]:
    """Evaluate actual run results deterministically + via on-device Ollama critic."""
    cmds_ok = all(c.passed for c in cmd_results)
    probe_ok = probe_result is None or probe_result.passed
    hard_ok = cmds_ok and probe_ok

    deterministic_issues: list[str] = []
    for c in cmd_results:
        if not c.passed:
            deterministic_issues.append(f"`{c.command}` exited with code {c.returncode}")
    if probe_result and not probe_result.passed:
        deterministic_issues.append(f"Live probe failed ({probe_result.probe_url}): {probe_result.error}")

    evidence = {
        "goal": req.goal,
        "user_script": req.user_script,
        "deterministic_checks_passed": hard_ok,
        "commands": [
            {
                "command": c.command,
                "returncode": c.returncode,
                "passed": c.passed,
                "output_tail": (c.stdout + "\n" + c.stderr).strip()[-1500:],
            }
            for c in cmd_results
        ],
        "probe": probe_result.model_dump() if probe_result else None,
        "git_diff_stat": git_diff_stat[:1500],
        "agy_summary": agy_summary[:1500],
    }

    system_prompt = (
        "You are CIPHER's strict QA verification critic running locally on-device. "
        "Compare the user's goal & script against the REAL execution output and git diff. "
        "Return ONLY valid JSON with keys: "
        '{"verdict": "PASS" or "FAIL", "summary": "...", "issues": ["..."], "feedback_for_antigravity": "..."}. '
        "If deterministic_checks_passed is false, verdict MUST be FAIL."
    )

    try:
        llm_res = llm_fn(
            [{"role": "user", "content": json.dumps(evidence, ensure_ascii=False)}],
            model=req.model,
            system_prompt=system_prompt,
            format_json=True,
            purpose="critic",
            timeout=90.0,
        )
        parsed = _parse_json_response(llm_res.get("content", ""))
        model_used = llm_res.get("model")
        llm_verdict = str(parsed.get("verdict", "")).upper().strip()
        summary = str(parsed.get("summary") or "").strip()
        issues = [str(x) for x in (parsed.get("issues") or []) if str(x).strip()]
        feedback = str(parsed.get("feedback_for_antigravity") or "").strip()
    except Exception as exc:
        model_used = None
        llm_verdict = "PASS" if hard_ok else "FAIL"
        summary = f"Deterministic checks {'passed' if hard_ok else 'failed'} (local LLM critic skipped: {exc})."
        issues = []
        feedback = ""

    final_issues = deterministic_issues + [i for i in issues if i not in deterministic_issues]
    if not hard_ok:
        verdict = "FAIL"
        if not feedback:
            feedback = "Fix these failed checks: " + "; ".join(deterministic_issues)
        if not summary:
            summary = "Verification checks failed."
    elif llm_verdict == "FAIL":
        verdict = "FAIL"
        if not feedback:
            feedback = summary or "Implementation did not satisfy user acceptance script."
    else:
        verdict = "PASS"
        if not summary:
            summary = "All verification commands and spec checks passed."

    return verdict, model_used, summary, final_issues, feedback


class LoopManager:
    """Manages and persists autonomous CIPHER <-> Antigravity build-verify loops."""

    def __init__(
        self,
        data_dir: Path | None = None,
        cmd_exec: CmdExecFn = _default_cmd_exec,
        llm_fn: LlmEvalFn = chat_completion,
    ) -> None:
        self.data_dir = data_dir or Path(os.environ.get("CIPHER_DATA_DIR") or (Path(__file__).resolve().parent / "data"))
        self.loops_file = self.data_dir / "loops.json"
        self.cmd_exec = cmd_exec
        self.llm_fn = llm_fn
        self._lock = threading.Lock()
        self._cancel_flags: dict[str, threading.Event] = {}
        self._jobs: dict[str, LoopJob] = self._load_jobs()

    def _load_jobs(self) -> dict[str, LoopJob]:
        if not self.loops_file.is_file():
            return {}
        try:
            raw = json.loads(self.loops_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return {k: LoopJob.model_validate(v) for k, v in raw.items()}
        except Exception:
            pass
        return {}

    def _save_jobs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        payload = {k: v.model_dump() for k, v in self._jobs.items()}
        self.loops_file.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        try:
            os.chmod(self.loops_file, 0o600)
        except OSError:
            pass

    def list_jobs(self) -> list[LoopJob]:
        with self._lock:
            return sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)

    def get_job(self, job_id: str) -> LoopJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def cancel_job(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return False
            ev = self._cancel_flags.get(job_id)
            if ev:
                ev.set()
            if job.status in {"queued", "running"}:
                job.status = "cancelled"
                job.finished_at = _utc_now_iso()
                self._save_jobs()
            return True

    def execute_sync(self, req: LoopRequest, home_dir: Path | None = None) -> LoopJob:
        """Create and run an autonomous loop synchronously (ideal for CLI and tests)."""
        job = self._create_job(req, home_dir=home_dir)
        self._run_job(job.id, req)
        return self.get_job(job.id) or job

    def start_async(self, req: LoopRequest, home_dir: Path | None = None) -> LoopJob:
        """Create and launch an autonomous loop in a background thread."""
        job = self._create_job(req, home_dir=home_dir)
        t = threading.Thread(target=self._run_job, args=(job.id, req), daemon=True)
        t.start()
        return job

    def _create_job(self, req: LoopRequest, home_dir: Path | None = None) -> LoopJob:
        repo_root = validate_project_workspace(req.workspace, home_dir=home_dir)
        if req.launch_probe:
            validate_loopback_probe_url(req.launch_probe.probe_url)
        commands = [c.strip() for c in req.verify_commands if c.strip()] or detect_verify_commands(repo_root)
        job_id = uuid.uuid4().hex[:12]
        job = LoopJob(
            id=job_id,
            workspace=str(repo_root),
            goal=req.goal,
            user_script=req.user_script,
            verify_commands=commands,
            max_iterations=req.max_iterations,
            status="queued",
        )
        with self._lock:
            self._jobs[job_id] = job
            self._cancel_flags[job_id] = threading.Event()
            self._save_jobs()
        return job

    def _run_job(self, job_id: str, req: LoopRequest) -> None:
        with self._lock:
            job = self._jobs[job_id]
            job.status = "running"
            repo_root = Path(job.workspace)
            commands = list(job.verify_commands)
            cancel_ev = self._cancel_flags.setdefault(job_id, threading.Event())
            self._save_jobs()

        agy_bin = shutil.which("agy")
        prev_iter: LoopIteration | None = None

        try:
            for idx in range(1, req.max_iterations + 1):
                if cancel_ev.is_set():
                    with self._lock:
                        job.status = "cancelled"
                        job.finished_at = _utc_now_iso()
                        self._save_jobs()
                    return

                with self._lock:
                    job.current_iteration = idx
                    self._save_jobs()

                started_at = _utc_now_iso()
                prompt = _build_initial_prompt(req, commands) if prev_iter is None else _build_retry_prompt(req, prev_iter)

                if not agy_bin:
                    agy_rc, agy_out, agy_err = 127, "", "Antigravity CLI (`agy`) not found in PATH."
                else:
                    agy_cmd = [
                        agy_bin,
                        "-p",
                        prompt,
                        "--mode",
                        req.mode,
                        "--output-format",
                        "stream-json",
                    ]
                    if req.sandbox:
                        agy_cmd.append("--sandbox")
                    agy_rc, agy_out, agy_err = self.cmd_exec(agy_cmd, repo_root, 300.0)

                agy_summary = _extract_agy_summary(agy_out, agy_err)
                cmd_results: list[CommandCheckResult] = []
                for cmd_str in commands:
                    t0 = time.monotonic()
                    rc, out, err = self.cmd_exec(_shell_command(cmd_str), repo_root, 120.0)
                    dur = int((time.monotonic() - t0) * 1000)
                    cmd_results.append(
                        CommandCheckResult(
                            command=cmd_str,
                            returncode=rc,
                            duration_ms=dur,
                            stdout=out[-4000:],
                            stderr=err[-4000:],
                            passed=(rc == 0),
                        )
                    )

                probe_res = _run_launch_probe(req.launch_probe, repo_root) if req.launch_probe else None
                _, diff_stat, _ = self.cmd_exec(["git", "-C", str(repo_root), "diff", "--stat"], repo_root, 10.0)

                verdict, critic_model, summary, issues, feedback = evaluate_iteration(
                    req,
                    cmd_results,
                    probe_res,
                    diff_stat.strip(),
                    agy_summary,
                    llm_fn=self.llm_fn,
                )

                it = LoopIteration(
                    iteration=idx,
                    prompt_sent=prompt,
                    agy_returncode=agy_rc,
                    agy_summary=agy_summary,
                    commands=cmd_results,
                    probe=probe_res,
                    git_diff_stat=diff_stat.strip(),
                    verdict=verdict,
                    critic_model=critic_model,
                    critic_summary=summary,
                    issues=issues,
                    feedback_for_antigravity=feedback,
                    started_at=started_at,
                    finished_at=_utc_now_iso(),
                )
                prev_iter = it
                with self._lock:
                    job.iterations.append(it)
                    self._save_jobs()

                if verdict == "PASS":
                    with self._lock:
                        job.status = "passed"
                        job.final_summary = summary
                        job.finished_at = _utc_now_iso()
                        self._save_jobs()
                    return

            with self._lock:
                job.status = "failed"
                job.final_summary = prev_iter.critic_summary if prev_iter else "Loop completed without passing."
                job.finished_at = _utc_now_iso()
                self._save_jobs()
        except Exception as exc:
            with self._lock:
                job.status = "failed"
                job.final_summary = f"Loop execution error: {exc}"
                job.finished_at = _utc_now_iso()
                self._save_jobs()

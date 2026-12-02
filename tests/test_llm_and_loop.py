import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("CIPHER_TESTING", "1")

import sys
ROOT_DIR = Path(__file__).parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cipher_llm import LocalPrivacyError, strip_thinking, validate_local_llm_url
from cipher_loop import (
    LaunchProbeSpec,
    LoopManager,
    LoopRequest,
    WorkspaceGuardError,
    validate_loopback_probe_url,
    validate_project_workspace,
)
import server as cipher_server


def _init_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "dev@example.local"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Dev"], check=True)
    (path / "README.md").write_text("demo\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", "init"], check=True)


class TestLocalLlmPrivacyAndWayland(unittest.TestCase):
    def test_local_llm_url_blocks_remote_hosts(self):
        self.assertEqual(validate_local_llm_url("http://127.0.0.1:11434"), "http://127.0.0.1:11434")
        self.assertEqual(validate_local_llm_url("http://localhost:11434"), "http://localhost:11434")
        with self.assertRaises(LocalPrivacyError):
            validate_local_llm_url("https://api.openai.com/v1")
        with self.assertRaises(LocalPrivacyError):
            validate_local_llm_url("http://192.168.1.50:11434")

    def test_strip_thinking_cleans_reasoning_blocks(self):
        self.assertEqual(strip_thinking("<think>internal</think>\nFinal answer."), "Final answer.")

    def test_pipewire_wpctl_volume_and_hyprland_windows(self):
        with patch.object(cipher_server, "OS", "Linux"), \
             patch.object(cipher_server._shutil, "which", side_effect=lambda name: "/usr/bin/wpctl" if name == "wpctl" else None), \
             patch("subprocess.check_output", return_value="Volume: 0.65 [MUTED]\n"):
            res = cipher_server.get_volume()
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["level"], 65)
            self.assertTrue(res["muted"])

        fake_clients = json.dumps([{"address": "0xabc", "title": "Main Terminal", "class": "kitty"}])
        with patch.object(cipher_server, "OS", "Linux"), \
             patch.object(cipher_server._shutil, "which", side_effect=lambda name: "/usr/bin/hyprctl" if name == "hyprctl" else None), \
             patch("subprocess.check_output", return_value=fake_clients):
            apps = cipher_server.get_running_apps()
            self.assertEqual(apps["apps"], ["Main Terminal"])


class TestAutonomousVerifyLoop(unittest.TestCase):
    def test_workspace_and_probe_guardrails(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_home = tmp_path / "home"
            fake_home.mkdir()
            with self.assertRaises(WorkspaceGuardError):
                validate_project_workspace(fake_home, home_dir=fake_home)
            with self.assertRaises(ValueError):
                validate_loopback_probe_url("https://example.com/health")
            self.assertEqual(validate_loopback_probe_url("http://127.0.0.1:9999/health"), "http://127.0.0.1:9999/health")

    def test_multi_iteration_build_run_verify_feedback_loop_with_live_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            repo = home / "product"
            _init_repo(repo)
            (repo / "test_app.py").write_text(
                "import unittest\nfrom app import greet\nclass T(unittest.TestCase):\n"
                "    def test_greet(self):\n        self.assertEqual(greet(), 'READY_V2')\n",
                encoding="utf-8",
            )
            (repo / "app.py").write_text("def greet():\n    return 'OLD'\n", encoding="utf-8")

            # Choose a free port for live launch_probe verification
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]

            prompts_seen: list[str] = []
            turn = {"n": 0}

            def fake_exec(cmd, cwd, timeout=180.0):
                exe = Path(cmd[0]).name
                if exe == "agy":
                    turn["n"] += 1
                    prompt_idx = cmd.index("-p") + 1
                    prompts_seen.append(cmd[prompt_idx])
                    if turn["n"] == 1:
                        # Iteration 1 intentionally writes wrong output so CIPHER catches it
                        (repo / "app.py").write_text("def greet():\n    return 'WRONG'\n", encoding="utf-8")
                    else:
                        # Iteration 2 reads CIPHER feedback and produces the exact working app + server
                        (repo / "app.py").write_text(
                            "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
                            "def greet():\n    return 'READY_V2'\n"
                            "class H(BaseHTTPRequestHandler):\n"
                            "    def do_GET(self):\n"
                            "        self.send_response(200); self.end_headers(); self.wfile.write(b'LAUNCH_OK')\n"
                            "    def log_message(self, *a): pass\n"
                            f"if __name__ == '__main__':\n    HTTPServer(('127.0.0.1', {port}), H).serve_forever()\n",
                            encoding="utf-8",
                        )
                    return 0, json.dumps({"result": f"Applied iteration {turn['n']}"}), ""
                proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, check=False)
                return proc.returncode, proc.stdout, proc.stderr

            def fake_llm(messages, **kwargs):
                payload = json.loads(messages[0]["content"])
                if not payload["deterministic_checks_passed"]:
                    return {
                        "model": "llama3.2:3b",
                        "content": json.dumps({
                            "verdict": "FAIL",
                            "summary": "Unit test failed because greet() returned WRONG instead of READY_V2.",
                            "issues": ["greet() returned WRONG instead of READY_V2"],
                            "feedback_for_antigravity": "Change greet() to return 'READY_V2' and serve 'LAUNCH_OK' on HTTP GET.",
                        }),
                    }
                return {
                    "model": "llama3.2:3b",
                    "content": json.dumps({
                        "verdict": "PASS",
                        "summary": "Tests and live HTTP launch probe both matched the user script.",
                        "issues": [],
                        "feedback_for_antigravity": "",
                    }),
                }

            mgr = LoopManager(data_dir=tmp_path / "data", cmd_exec=fake_exec, llm_fn=fake_llm)
            py_cmd = f'"{sys.executable}"'
            req = LoopRequest(
                workspace=str(repo),
                goal="Build greet() returning READY_V2 and an HTTP server returning LAUNCH_OK.",
                user_script="Run unittest and verify live HTTP server responds 200 with LAUNCH_OK.",
                verify_commands=[f"{py_cmd} -m unittest test_app.py"],
                launch_probe=LaunchProbeSpec(
                    start_cmd=f"{py_cmd} app.py",
                    probe_url=f"http://127.0.0.1:{port}/",
                    expected_status=200,
                    expected_text="LAUNCH_OK",
                    startup_timeout_s=5.0,
                ),
                max_iterations=3,
            )
            with patch("shutil.which", side_effect=lambda x: "/usr/bin/agy" if x == "agy" else "/usr/bin/python3"):
                job = mgr.execute_sync(req, home_dir=home)

            self.assertEqual(job.status, "passed")
            self.assertEqual(len(job.iterations), 2)
            self.assertEqual(job.iterations[0].verdict, "FAIL")
            self.assertIn("READY_V2", prompts_seen[1])
            self.assertEqual(job.iterations[1].verdict, "PASS")
            self.assertTrue(job.iterations[1].probe.passed)

    def test_server_v1_endpoints_and_cors_privacy(self):
        client = cipher_server.app.test_client()
        meta = client.get("/api/v1/meta")
        self.assertEqual(meta.status_code, 200)
        self.assertTrue(meta.get_json()["privacy"]["local_only"])

        models = client.get("/api/v1/llm/models")
        self.assertEqual(models.status_code, 200)
        self.assertIn("models", models.get_json())

        # Cross-origin from untrusted external domain must not receive wildcard CORS header
        ext = client.get("/health", headers={"Origin": "https://evil-tracker.example"})
        self.assertNotEqual(ext.headers.get("Access-Control-Allow-Origin"), "*")
        self.assertIsNone(ext.headers.get("Access-Control-Allow-Origin"))

    def test_frontend_privacy_and_dom_hardening(self):
        docs_dir = Path(cipher_server.__file__).resolve().parent / "docs"
        app_html = (docs_dir / "app.html").read_text(encoding="utf-8")
        index_html = (docs_dir / "index.html").read_text(encoding="utf-8")

        for content in (app_html, index_html):
            self.assertNotIn("fonts.googleapis.com", content)
            self.assertNotIn("fonts.gstatic.com", content)
            self.assertNotIn("generativelanguage.googleapis.com", content)
            self.assertNotIn("GEMINI_API_KEY", content)

        self.assertIn("tab-builder", app_html)
        self.assertIn("startVerifyLoop", app_html)
        self.assertIn("_releaseMicStream", app_html)
        self.assertIn("createElement", app_html)
        self.assertNotIn('trap-list").innerHTML', app_html)
        self.assertNotIn("list.innerHTML = history.map", app_html)
        self.assertNotIn('container.innerHTML = "Loading specs..."', app_html)

    def test_loop_api_endpoints_and_config(self):
        client = cipher_server.app.test_client()
        bad = client.post("/api/v1/loops", json={"workspace": str(Path.home()), "goal": "nope"})
        self.assertEqual(bad.status_code, 422)

        lst = client.get("/api/v1/loops")
        self.assertEqual(lst.status_code, 200)
        self.assertTrue(lst.get_json()["ok"])

        missing = client.get("/api/v1/loops/does-not-exist")
        self.assertEqual(missing.status_code, 404)

        cancel_missing = client.post("/api/v1/loops/does-not-exist/cancel")
        self.assertEqual(cancel_missing.status_code, 404)

        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"CIPHER_DATA_DIR": tmp}):
                res = client.post(
                    "/api/v1/llm/config",
                    json={"chat_model": "llama3.2:3b", "critic_model": "mistral:latest"},
                )
                self.assertEqual(res.status_code, 200)
                self.assertEqual(res.get_json()["settings"]["chat_model"], "llama3.2:3b")


if __name__ == "__main__":
    unittest.main()

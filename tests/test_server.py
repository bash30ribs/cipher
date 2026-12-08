import json
import os
import unittest
from unittest.mock import patch, MagicMock
from pathlib import Path
import sys

os.environ.setdefault("CIPHER_TESTING", "1")

# Ensure root directory is on sys.path
ROOT_DIR = Path(__file__).parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from server import (
    app,
    route_intent,
    check_internet_connection,
    safe_eval_math,
    is_offline_error,
    get_disk_space,
    get_top_processes,
    set_timer,
    get_timer_status,
    cancel_timer,
    get_network_diagnostics,
    empty_recycle_bin,
    create_desktop_folder,
    get_volume,
    get_system_uptime,
    clear_notes,
    clipboard_clear,
    flip_coin,
    roll_dice,
    random_number,
    APP_MAP,
    switch_to_window,
    universal_launch,
)


class TestCipherServer(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_health_endpoint(self):
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data.get("status"), "ok")
        self.assertEqual(data.get("app"), "CIPHER")
        self.assertEqual(data.get("version"), "3.0")
        self.assertEqual(data.get("privacy", {}).get("local_only"), True)
        self.assertEqual(data.get("privacy", {}).get("third_party_cloud"), False)
        self.assertIn("os", data)

    def test_root_redirect(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers.get("Location", "").endswith("/app"))

    def test_legacy_cipher_redirect(self):
        res = self.client.get("/cipher.html")
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers.get("Location", "").endswith("/app"))

    def test_serve_app_page(self):
        res = self.client.get("/app")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"CIPHER", res.data)

    def test_serve_landing_page(self):
        res = self.client.get("/landing")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"CIPHER", res.data)

    def test_serve_logo(self):
        res = self.client.get("/cipher_logo.png")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.content_type, "image/png")

    def test_serve_favicon(self):
        res = self.client.get("/favicon.ico")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.content_type, "image/png")

    def test_serve_docs_routes(self):
        for route in ["/docs/", "/docs/index.html", "/docs/app.html"]:
            res = self.client.get(route)
            self.assertEqual(res.status_code, 200, f"Route failed: {route}")
            self.assertIn(b"CIPHER", res.data)
        bad = self.client.get("/docs/../server.py")
        self.assertEqual(bad.status_code, 404)

    def test_root_index_html_exists(self):
        root_idx = ROOT_DIR / "index.html"
        self.assertTrue(root_idx.exists(), "Root index.html must exist to prevent directory listing")
        html = root_idx.read_text(encoding="utf-8")
        self.assertIn("docs/index.html", html)

    def test_minimalist_ui_and_header_status_consistency(self):
        app_html = (ROOT_DIR / "docs" / "app.html").read_text(encoding="utf-8")
        landing_html = (ROOT_DIR / "docs" / "index.html").read_text(encoding="utf-8")
        root_html = (ROOT_DIR / "index.html").read_text(encoding="utf-8")

        for name, doc in [("docs/app.html", app_html), ("docs/index.html", landing_html), ("index.html", root_html)]:
            self.assertNotIn("bg-glow-orb", doc, f"Glossy orb leftover in {name}")
            self.assertNotIn("blur-orb", doc, f"Blur orb leftover in {name}")
            self.assertNotIn("fonts.googleapis.com", doc, f"External font link in {name}")

        self.assertIn('id="network-badge" class="net-badge muted"', app_html)
        self.assertIn('<span id="net-text">Checking</span>', app_html)
        self.assertIn('id="home-btn"', app_html)
        self.assertIn("sendCommand('weather')", app_html)
        self.assertNotIn("setPrompt('weather in ')", app_html)
        self.assertIn("dismissWelcome()", app_html)
        self.assertNotIn("hideWelcome()", app_html)
        self.assertIn('id="dashboard-inspector"', app_html)
        self.assertIn("inspectDashboardStat('cpu usage'", app_html)
        self.assertIn("inspectDashboardStat('gpu usage'", app_html)
        self.assertNotIn("stat-cpu-card\" onclick=\"sendCommand(", app_html)
        self.assertIn("--bg: #121316", app_html)
        self.assertNotIn("#4ade80", app_html)

    def test_sysinfo_endpoint(self):
        res = self.client.get("/sysinfo")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("os", data)
        self.assertIn("time", data)
        self.assertIn("date", data)

    def test_sysstats_endpoint(self):
        res = self.client.get("/sysstats")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("cpu", data)
        self.assertIn("ram_percent", data)
        self.assertIn("battery", data)

    def test_chat_empty_message(self):
        res = self.client.post("/chat", json={"message": ""})
        self.assertEqual(res.status_code, 400)

    def test_chat_reset(self):
        res = self.client.post("/reset")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("cleared", data.get("status", "").lower())

    def test_traps_crud(self):
        test_trap_name = "__ci_test_trap__"
        # 1. Create or save trap
        res = self.client.post(
            "/traps",
            json={"name": test_trap_name, "apps": ["notepad"], "sites": ["github"]},
        )
        self.assertEqual(res.status_code, 200)

        # 2. Verify list contains trap
        res = self.client.get("/traps")
        self.assertEqual(res.status_code, 200)
        traps = res.get_json()
        self.assertIn(test_trap_name, traps)

        # 3. Delete trap
        res = self.client.delete(f"/traps/{test_trap_name}")
        self.assertEqual(res.status_code, 200)

        # 4. Verify trap removed
        res = self.client.get("/traps")
        self.assertNotIn(test_trap_name, res.get_json())


class TestCipherIntents(unittest.TestCase):
    def test_time_intent(self):
        result = route_intent("what time is it")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "time")

    def test_date_intent(self):
        result = route_intent("what is today's date")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "date")

    def test_help_intent(self):
        result = route_intent("help")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "help")
        self.assertIn("commands", result.get("reply", "").lower())

    def test_greeting_intent(self):
        result = route_intent("hello")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "greeting")

    def test_sleep_intent(self):
        result = route_intent("cipher sleep")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "sleep")

    def test_open_website_intent(self):
        result = route_intent("open youtube")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "open_website")
        self.assertIn("youtube.com", result.get("url", ""))

    def test_search_intent(self):
        result = route_intent("search for machine learning")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "open_website")
        self.assertIn("google.com/search", result.get("url", ""))

    def test_math_intent(self):
        result = route_intent("calculate 25 * 4")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "calculator")
        self.assertIn("100", result.get("reply", ""))

    def test_network_status_intent(self):
        result = route_intent("check internet")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "network_status")
        self.assertIn("status", result)

    def test_disk_space_intent(self):
        result = route_intent("how much storage do I have")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "disk_space")
        self.assertIn("free_gb", result)

    def test_top_processes_intent(self):
        result = route_intent("what is using my ram")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "top_processes")
        self.assertIn("processes", result)

    def test_timer_lifecycle_intent(self):
        # Set timer
        set_res = route_intent("set a timer for 10 minutes")
        self.assertIsNotNone(set_res)
        self.assertEqual(set_res.get("action"), "timer")
        self.assertEqual(set_res.get("duration"), 600)

        # Status
        status_res = route_intent("check timer")
        self.assertIsNotNone(status_res)
        self.assertEqual(status_res.get("action"), "timer")
        self.assertGreater(status_res.get("remaining", 0), 0)

        # Cancel
        cancel_res = route_intent("cancel timer")
        self.assertIsNotNone(cancel_res)
        self.assertEqual(cancel_res.get("action"), "timer")

    def test_ip_diagnostics_intent(self):
        result = route_intent("what is my ip")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "network_diagnostics")
        self.assertIn("local_ip", result)

    def test_volume_query_intent(self):
        result = route_intent("what is the volume")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "get_volume")
        self.assertIn(result.get("status"), ["ok", "error"])
        if result.get("status") == "ok":
            self.assertIn("level", result)

        with patch("server.OS", "Linux"), \
             patch("server._shutil.which", return_value=None), \
             patch("subprocess.check_output", return_value="Front Left: Playback [55%] [on]"):
            mocked = route_intent("what is the volume")
            self.assertEqual(mocked.get("status"), "ok")
            self.assertEqual(mocked.get("level"), 55)

        with patch("server.get_volume", return_value={"status": "ok", "level": 60, "muted": False}), \
             patch("server.set_volume", side_effect=lambda lvl: {"action": "set_volume", "level": lvl, "status": "ok", "reply": f"Volume set to {lvl}%."}):
            up = route_intent("volume up")
            self.assertEqual(up.get("status"), "ok")
            self.assertEqual(up.get("level"), 70)
            down = route_intent("volume down")
            self.assertEqual(down.get("status"), "ok")
            self.assertEqual(down.get("level"), 50)
            up_20 = route_intent("increase volume by 20")
            self.assertEqual(up_20.get("level"), 80)

    def test_uptime_intent(self):
        result = route_intent("system uptime")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "uptime")
        self.assertIn("uptime_seconds", result)
        self.assertIn("boot_time", result)

    def test_clear_notes_intent(self):
        result = route_intent("clear notes")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "note")
        self.assertEqual(result.get("status"), "ok")

    def test_clear_clipboard_intent(self):
        result = route_intent("clear clipboard")
        self.assertIsNotNone(result)
        self.assertEqual(result.get("action"), "clipboard")

    def test_random_utilities_intents(self):
        # Coin flip
        c = route_intent("flip a coin")
        self.assertIsNotNone(c)
        self.assertEqual(c.get("action"), "coin")
        self.assertIn(c.get("result"), ["Heads", "Tails"])

        # Dice roll
        d = route_intent("roll a d20")
        self.assertIsNotNone(d)
        self.assertEqual(d.get("action"), "dice")
        self.assertEqual(d.get("sides"), 20)
        self.assertTrue(1 <= d.get("result") <= 20)

        # Random number
        rn = route_intent("pick a number between 10 and 20")
        self.assertIsNotNone(rn)
        self.assertEqual(rn.get("action"), "random_number")
        self.assertTrue(10 <= rn.get("result") <= 20)

    def test_weather_intent_auto_and_city(self):
        def fake_wttr_get(url, timeout=5):
            mock_resp = MagicMock()
            mock_resp.raise_for_status = MagicMock()
            is_tokyo = "tokyo" in url.lower()
            mock_resp.json.return_value = {
                "current_condition": [{
                    "weatherDesc": [{"value": "Clear "}],
                    "temp_C": "22",
                    "FeelsLikeC": "21",
                    "humidity": "48",
                    "windspeedKmph": "9",
                }],
                "nearest_area": [{
                    "areaName": [{"value": "Tokyo" if is_tokyo else "Bengaluru"}]
                }],
            }
            return mock_resp

        with patch("server._requests.get", side_effect=fake_wttr_get) as mock_get:
            bare_in = route_intent("weather in")
            self.assertIsNotNone(bare_in)
            self.assertEqual(bare_in.get("action"), "weather")
            self.assertEqual(bare_in.get("city"), "Bengaluru")
            self.assertIn("Weather in Bengaluru: Clear, 22", bare_in.get("reply", ""))
            self.assertEqual(mock_get.call_args_list[0].args[0], "https://wttr.in/?format=j1")

            bare = route_intent("weather")
            self.assertIsNotNone(bare)
            self.assertEqual(bare.get("city"), "Bengaluru")
            self.assertEqual(mock_get.call_args_list[1].args[0], "https://wttr.in/?format=j1")

            city_res = route_intent("weather in Tokyo")
            self.assertIsNotNone(city_res)
            self.assertEqual(city_res.get("city"), "Tokyo")
            self.assertEqual(mock_get.call_args_list[2].args[0], "https://wttr.in/tokyo?format=j1")


class TestCipherOfflineHelpers(unittest.TestCase):
    def test_check_internet_connection(self):
        res = check_internet_connection(timeout=0.5)
        self.assertIsInstance(res, bool)

    def test_safe_eval_math_operations(self):
        self.assertEqual(safe_eval_math("25 * 4"), 100)
        self.assertEqual(safe_eval_math("(12 + 8) * 3"), 60)
        self.assertEqual(safe_eval_math("150 / 2"), 75.0)
        self.assertEqual(safe_eval_math("10 - 4 + 2"), 8)

    def test_safe_eval_math_rejects_unsafe(self):
        with self.assertRaises(Exception):
            safe_eval_math("__import__('os').system('dir')")

    def test_is_offline_error(self):
        self.assertTrue(is_offline_error(Exception("Failed to resolve host")))
        self.assertTrue(is_offline_error(Exception("Network is unreachable")))
        self.assertTrue(is_offline_error(Exception("getaddrinfo failed")))
        self.assertFalse(is_offline_error(Exception("Invalid API key")))

    def test_get_disk_space(self):
        res = get_disk_space()
        self.assertEqual(res.get("status"), "ok")
        self.assertIn("total_gb", res)
        self.assertIn("free_gb", res)
        self.assertGreater(res.get("total_gb", 0), 0)

    def test_get_top_processes(self):
        res = get_top_processes(3)
        self.assertEqual(res.get("status"), "ok")
        self.assertIn("processes", res)
        self.assertIsInstance(res.get("processes"), list)

    def test_timer_functions(self):
        # Set
        s = set_timer(120, "study")
        self.assertEqual(s.get("action"), "timer")
        self.assertEqual(s.get("duration"), 120)

        # Status
        st = get_timer_status()
        self.assertEqual(st.get("action"), "timer")
        self.assertGreater(st.get("remaining", 0), 0)

        # Cancel
        c = cancel_timer()
        self.assertEqual(c.get("action"), "timer")

    def test_get_network_diagnostics(self):
        diag = get_network_diagnostics()
        self.assertEqual(diag.get("status"), "ok")
        self.assertIn("local_ip", diag)
        self.assertIn("hostname", diag)

    def test_get_volume_helper(self):
        res = get_volume()
        self.assertIn(res.get("status"), ["ok", "error"])
        if res.get("status") == "ok":
            self.assertIn("level", res)
            self.assertIn("muted", res)

    def test_get_system_uptime_helper(self):
        res = get_system_uptime()
        self.assertEqual(res.get("status"), "ok")
        self.assertIn("uptime_seconds", res)
        self.assertIn("uptime_human", res)
        self.assertIn("boot_time", res)
        self.assertGreaterEqual(res.get("uptime_seconds", -1), 0)

    def test_clear_notes_helper(self):
        res = clear_notes()
        self.assertEqual(res.get("status"), "ok")
        self.assertIn("cleared", res.get("reply", "").lower())

    def test_clear_clipboard_helper(self):
        res = clipboard_clear()
        self.assertIn(res.get("status"), ["ok", "error"])

    def test_random_utility_helpers(self):
        # Coin
        c = flip_coin()
        self.assertEqual(c.get("status"), "ok")
        self.assertIn(c.get("result"), ["Heads", "Tails"])

        # Dice
        d = roll_dice(6)
        self.assertEqual(d.get("status"), "ok")
        self.assertTrue(1 <= d.get("result") <= 6)

        # Random number
        rn = random_number(5, 10)
        self.assertEqual(rn.get("status"), "ok")
        self.assertTrue(5 <= rn.get("result") <= 10)


class TestCipherCrossPlatform(unittest.TestCase):
    def test_app_map_cross_platform_completeness(self):
        for app_name, os_dict in APP_MAP.items():
            for os_target in ["Windows", "Darwin", "Linux"]:
                self.assertIn(os_target, os_dict, f"Missing {os_target} launcher for {app_name}")
                self.assertTrue(bool(os_dict[os_target]), f"Empty {os_target} launcher command for {app_name}")

    def test_disk_space_cross_platform(self):
        with patch("server.OS", "Darwin"):
            d_res = get_disk_space()
            self.assertEqual(d_res.get("status"), "ok")
            self.assertEqual(d_res.get("path"), "/")

        with patch("server.OS", "Linux"):
            l_res = get_disk_space()
            self.assertEqual(l_res.get("status"), "ok")
            self.assertEqual(l_res.get("path"), "/")

    def test_empty_recycle_bin_cross_platform(self):
        with patch("server.OS", "Darwin"), patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            res = empty_recycle_bin()
            self.assertEqual(res.get("status"), "ok")
            self.assertIn("trash", res.get("reply", "").lower())

        with patch("server.OS", "Linux"), patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            res = empty_recycle_bin()
            self.assertEqual(res.get("status"), "ok")
            self.assertIn("trash", res.get("reply", "").lower())

    def test_switch_window_cross_platform(self):
        with patch("server.OS", "Darwin"), patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            res = switch_to_window("Spotify")
            self.assertEqual(res.get("status"), "ok")

        with patch("server.OS", "Linux"), \
             patch("server._shutil.which", side_effect=lambda name: "/usr/bin/wmctrl" if name == "wmctrl" else None), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            res = switch_to_window("Terminal")
            self.assertEqual(res.get("status"), "ok")

    def test_universal_launch_cross_platform(self):
        with patch("server.OS", "Darwin"), patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            res = universal_launch("Xcode")
            self.assertEqual(res.get("status"), "ok")

        with patch("server.OS", "Linux"), patch("shutil.which", return_value="/usr/bin/gimp"), patch("subprocess.Popen"):
            res = universal_launch("gimp")
            self.assertEqual(res.get("status"), "ok")

    def test_get_volume_cross_platform(self):
        with patch("server.OS", "Darwin"), patch("subprocess.check_output", side_effect=["65", "false"]):
            res = get_volume()
            self.assertEqual(res.get("status"), "ok")
            self.assertEqual(res.get("level"), 65)
            self.assertFalse(res.get("muted"))

        with patch("server.OS", "Linux"), patch("subprocess.check_output", return_value="Simple mixer control 'Master',0\nFront Left: Playback 45 [70%] [on]"):
            res = get_volume()
            self.assertEqual(res.get("status"), "ok")
            self.assertEqual(res.get("level"), 70)
            self.assertFalse(res.get("muted"))


class TestStreamIntegration(unittest.TestCase):
    def test_sse_stream_endpoints(self):
        client = app.test_client()
        tel = client.get("/api/v1/stream?once=1")
        self.assertEqual(tel.status_code, 200)
        self.assertIn("text/event-stream", tel.content_type)
        tel_body = tel.data.decode("utf-8")
        self.assertIn("event: telemetry", tel_body)

        chat_sse = client.post("/api/v1/stream", json={"message": "calculate 25 * 4"})
        self.assertEqual(chat_sse.status_code, 200)
        self.assertIn("text/event-stream", chat_sse.content_type)
        sse_body = chat_sse.data.decode("utf-8")
        self.assertIn("event: meta", sse_body)
        self.assertIn("event: token", sse_body)
        self.assertIn("event: done", sse_body)
        self.assertIn("100", sse_body)

    def test_cipher_stream_client_direct_mode(self):
        from cipher_stream import CipherStreamClient, get_flask_app

        self.assertIs(get_flask_app(), app)
        sc = CipherStreamClient(mode="direct")
        meta = sc.meta()
        self.assertEqual(meta.get("app"), "CIPHER")
        self.assertIn("sse-stream", meta.get("capabilities", []))

        ans = sc.ask("calculate 15 * 3")
        self.assertIn("45", ans.get("reply", ""))

        events = list(sc.stream_ask("calculate 6 + 7"))
        self.assertTrue(any(ev.get("event") == "done" and "13" in ev.get("reply", "") for ev in events))

    def test_gpu_telemetry_and_llm_prompt_enrichment(self):
        import server as cipher_server

        with patch("server._shutil.which", return_value="nvidia-smi"), \
             patch("subprocess.check_output", return_value="NVIDIA RTX 4060, 12, 512, 8188, 49.0\n"):
            gpu = cipher_server.get_gpu_stats(force_refresh=True)
            self.assertTrue(gpu["available"])
            self.assertEqual(gpu["name"], "NVIDIA RTX 4060")
            self.assertEqual(gpu["utilization_percent"], 12)
            self.assertEqual(gpu["memory_used_mb"], 512)

            intent = route_intent("cpu and gpu usage")
            self.assertIsNotNone(intent)
            self.assertEqual(intent.get("action"), "battery_cpu")
            self.assertIn("NVIDIA RTX 4060", intent.get("reply", ""))
            self.assertIn("CPU:", intent.get("reply", ""))

            prompt = cipher_server._build_llm_system_prompt()
            self.assertIn("Live Host Telemetry", prompt)
            self.assertIn("NVIDIA RTX 4060", prompt)

        res = app.test_client().get("/sysstats")
        self.assertEqual(res.status_code, 200)
        self.assertIn("gpu", res.get_json())


class TestVaultAndProviders(unittest.TestCase):
    def test_secret_redaction_and_encrypted_vault(self):
        import tempfile
        from cipher_vault import EncryptedVault, redact_sensitive_text

        dirty = (
            "use key sk-testsecret1234567890abcdef and sk-ant-abcdefghijklmnop1234 "
            "or ghp_abcdefghijklmnopqrstuvwxyz1234 and Bearer mysecrettoken123 password=SuperSecret99"
        )
        cleaned = redact_sensitive_text(dirty)
        self.assertNotIn("sk-testsecret", cleaned)
        self.assertNotIn("sk-ant-abc", cleaned)
        self.assertNotIn("ghp_abc", cleaned)
        self.assertNotIn("mysecrettoken123", cleaned)
        self.assertNotIn("SuperSecret99", cleaned)
        self.assertIn("[REDACTED_OPENAI_KEY]", cleaned)
        self.assertIn("[REDACTED_ANTHROPIC_KEY]", cleaned)
        self.assertIn("[REDACTED_GITHUB_TOKEN]", cleaned)
        self.assertIn("[REDACTED_SECRET]", cleaned)

        with tempfile.TemporaryDirectory() as tmp:
            vault = EncryptedVault(Path(tmp))
            vault.record(
                prompt="explain TCP using token sk-testsecret1234567890abcdef",
                reply="TCP provides reliable ordered byte delivery.",
                provider="openai",
                model="gpt-4o-mini",
                latency_ms=42.5,
            )
            enc_file = Path(tmp) / "vault" / "interactions.enc"
            self.assertTrue(enc_file.is_file())
            raw_disk = enc_file.read_text(encoding="utf-8")
            self.assertNotIn("TCP provides reliable", raw_disk)
            self.assertNotIn("sk-testsecret", raw_disk)

            recent = vault.list_recent()
            self.assertEqual(len(recent), 1)
            self.assertIn("TCP provides reliable", recent[0]["reply"])
            self.assertNotIn("sk-testsecret", recent[0]["prompt"])

            hit = vault.lookup_cached("explain TCP using token [REDACTED_OPENAI_KEY]")
            self.assertIsNotNone(hit)
            self.assertIsNone(vault.lookup_cached("what is my cpu usage right now"))

            st = vault.stats()
            self.assertTrue(st["encrypted"])
            self.assertEqual(st["total_records"], 1)
            self.assertEqual(vault.clear(), 1)
            self.assertEqual(vault.stats()["total_records"], 0)

    def test_provider_bridge_streaming_redaction_cache_and_endpoints(self):
        import tempfile
        import cipher_providers as cp

        with tempfile.TemporaryDirectory() as tmp:
            class FakeStreamResp:
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False
                def raise_for_status(self):
                    return None
                def iter_lines(self, decode_unicode=True):
                    yield 'data: {"choices":[{"delta":{"content":"Hello "}}]}'
                    yield 'data: {"choices":[{"delta":{"content":"from GPT!"}}]}'
                    yield 'data: [DONE]'

            captured_payloads = []
            def fake_post(url, headers=None, json=None, stream=True, timeout=35.0):
                captured_payloads.append(json)
                return FakeStreamResp()

            with patch.dict(os.environ, {
                "CIPHER_DATA_DIR": tmp,
                "OPENAI_API_KEY": "sk-dummy-secret-key-for-unit-test-only",
            }), patch.object(cp._HTTP_POOL, "post", side_effect=fake_post):
                cp.save_provider_settings(preferred_provider="openai", privacy_mode="hybrid", cache_enabled=True)
                res1 = cp.provider_chat_completion(
                    [{"role": "user", "content": "Say hi and hide sk-leakedtoken1234567890"}],
                    use_cache=True,
                )
                self.assertEqual(res1["content"], "Hello from GPT!")
                self.assertEqual(res1["provider"], "openai")
                self.assertFalse(res1.get("cached", False))
                sent_text = captured_payloads[0]["messages"][-1]["content"]
                self.assertNotIn("sk-leakedtoken", sent_text)
                self.assertIn("[REDACTED_OPENAI_KEY]", sent_text)

                # Identical question hits encrypted vault cache with zero extra HTTP call
                res2 = cp.provider_chat_completion(
                    [{"role": "user", "content": "Say hi and hide sk-leakedtoken1234567890"}],
                    use_cache=True,
                )
                self.assertTrue(res2.get("cached"))
                self.assertEqual(len(captured_payloads), 1)

                # Strict local_only blocks external provider routing
                cp.save_provider_settings(privacy_mode="local_only")
                self.assertEqual(cp._resolve_provider("openai"), "ollama")

                client = app.test_client()
                prov_res = client.get("/api/v1/providers")
                self.assertEqual(prov_res.status_code, 200)
                prov_json = prov_res.get_json()
                self.assertNotIn("sk-dummy-secret-key", json.dumps(prov_json))
                self.assertTrue(prov_json["vault"]["encrypted"])

                vault_res = client.get("/api/v1/vault")
                self.assertEqual(vault_res.status_code, 200)
                self.assertGreaterEqual(vault_res.get_json()["stats"]["total_records"], 1)

                del_res = client.delete("/api/v1/vault")
                self.assertEqual(del_res.status_code, 200)
                self.assertEqual(del_res.get_json()["stats"]["total_records"], 0)

    def test_cpu_sampler_uses_interval_and_caches(self):
        import server as srv

        calls = []

        class FakeMem:
            percent = 42.0
            used = 8 * (1024 ** 3)
            total = 16 * (1024 ** 3)

        class FakePsutil:
            @staticmethod
            def cpu_percent(interval=None):
                calls.append(interval)
                return 7.4

            @staticmethod
            def cpu_count(logical=True):
                return 16

            @staticmethod
            def virtual_memory():
                return FakeMem()

            @staticmethod
            def sensors_battery():
                return None

        try:
            with patch.object(srv, "_psutil", FakePsutil):
                first = srv._read_cpu_percent(force_refresh=True)
                second = srv._read_cpu_percent()
                self.assertEqual(first, 7.4)
                self.assertEqual(second, 7.4)
                self.assertEqual(calls, [0.2])

                res = srv.app.test_client().get("/sysstats")
                self.assertEqual(res.status_code, 200)
                payload = res.get_json()
                self.assertEqual(payload["cpu"], 7.4)
                self.assertEqual(payload["cpu_cores"], 16)
        finally:
            srv._CPU_CACHE["ts"] = 0.0
            srv._CPU_CACHE["val"] = None

    def test_focused_resource_consumers_and_no_cache_app_header(self):
        import server as srv

        app_res = srv.app.test_client().get("/app")
        self.assertEqual(app_res.status_code, 200)
        self.assertIn("no-store", app_res.headers.get("Cache-Control", ""))

        pna_res = srv.app.test_client().options(
            "/health",
            headers={
                "Origin": "https://bash30ribs.github.io",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Private-Network": "true",
            },
        )
        self.assertEqual(pna_res.headers.get("Access-Control-Allow-Origin"), "https://bash30ribs.github.io")
        self.assertEqual(pna_res.headers.get("Access-Control-Allow-Private-Network"), "true")

        cpu_res = route_intent("cpu usage")
        self.assertEqual(cpu_res.get("action"), "top_cpu_processes")
        self.assertIn("Top CPU-Consuming Apps", cpu_res.get("reply", ""))

        gpu_res = route_intent("gpu usage")
        self.assertEqual(gpu_res.get("action"), "gpu_usage")
        self.assertIn("GPU:", gpu_res.get("reply", ""))

        ram_res = route_intent("ram usage")
        self.assertEqual(ram_res.get("action"), "top_processes")
        self.assertIn("Top Memory-Consuming Apps", ram_res.get("reply", ""))

        disk_res = route_intent("disk space")
        self.assertEqual(disk_res.get("action"), "disk_space")
        self.assertIn("Storage (", disk_res.get("reply", ""))


if __name__ == "__main__":
    unittest.main()

"""Standalone CLI for CIPHER Jarvis commands, Local LLM, and Antigravity Verify Loop."""

from __future__ import annotations

import argparse
import json
import sys

from cipher_llm import chat_completion, list_local_models, save_llm_settings
from cipher_loop import LaunchProbeSpec, LoopManager, LoopRequest
from server import route_intent


def main() -> int:
    parser = argparse.ArgumentParser(prog="cipher", description="CIPHER On-Device Jarvis & Antigravity Orchestrator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    ask_p = sub.add_parser("ask", help="Run a local Jarvis OS command or private on-device LLM query")
    ask_p.add_argument("message", nargs="+")

    llm_p = sub.add_parser("llm", help="Inspect or switch on-device Ollama models")
    llm_p.add_argument("--set-chat", default=None)
    llm_p.add_argument("--set-critic", default=None)

    loop_p = sub.add_parser("loop", help="Run autonomous CIPHER <-> Antigravity build-run-verify loop")
    loop_p.add_argument("--workspace", "-w", required=True)
    loop_p.add_argument("--goal", "-g", required=True)
    loop_p.add_argument("--script", "-s", default="")
    loop_p.add_argument("--verify", "-v", action="append", default=[], help="Verification command (repeatable)")
    loop_p.add_argument("--start-cmd", default="")
    loop_p.add_argument("--probe-url", default="")
    loop_p.add_argument("--expected-status", type=int, default=200)
    loop_p.add_argument("--expected-text", default="")
    loop_p.add_argument("--max-iterations", type=int, default=3)
    loop_p.add_argument("--model", default=None)
    loop_p.add_argument("--no-sandbox", action="store_true")

    args = parser.parse_args()

    if args.cmd == "ask":
        text = " ".join(args.message).strip()
        import re
        bypass = re.match(r"^(?:answer\s+this|ask\s+ai|ask\s+cipher|ai\s+ask|ai\s+answer)\s*[:\-]?\s*(.+)", text, re.I)
        if bypass:
            text = bypass.group(1).strip()
        else:
            local = route_intent(text)
            if local:
                print(local.get("reply") or json.dumps(local, indent=2))
                return 0
        res = chat_completion([{"role": "user", "content": text}])
        print(f"[{res['model']}] {res['content']}")
        return 0

    if args.cmd == "llm":
        if args.set_chat or args.set_critic:
            saved = save_llm_settings(chat_model=args.set_chat, critic_model=args.set_critic)
            print(json.dumps(saved, indent=2))
        print(json.dumps(list_local_models(), indent=2))
        return 0

    if args.cmd == "loop":
        probe = None
        if args.start_cmd and args.probe_url:
            probe = LaunchProbeSpec(
                start_cmd=args.start_cmd,
                probe_url=args.probe_url,
                expected_status=args.expected_status,
                expected_text=args.expected_text,
            )
        req = LoopRequest(
            workspace=args.workspace,
            goal=args.goal,
            user_script=args.script,
            verify_commands=args.verify,
            launch_probe=probe,
            max_iterations=args.max_iterations,
            model=args.model,
            sandbox=not args.no_sandbox,
        )
        job = LoopManager().execute_sync(req)
        print(job.model_dump_json(indent=2))
        return 0 if job.status == "passed" else 1

    return 0


if __name__ == "__main__":
    sys.exit(main())

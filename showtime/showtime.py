#!/usr/bin/env python3
"""K-ARGUS presentation director: a local, non-privileged two-pack coordinator.

Starts the already-built visual demo server, serves the recorded challenge
dossier, and provides presenter handoff cues. Starting never runs tests.

Usage (from repository root):
  bash showtime/showtime.sh doctor    — verify packs and readiness
  bash showtime/showtime.sh rehearse  — rehearse both demo and lab
  bash showtime/showtime.sh start     — launch the presentation director
  bash showtime/showtime.sh stop      — stop running director and demo servers
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser

KIT = Path(__file__).resolve().parent
ROOT = KIT.parent
PAGE = KIT / "index.html"

# Slide order and speaker assignments
SLIDES = [
    {
        "n": 1,
        "speaker": "Yuvraj",
        "title": "K-ARGUS",
        "cue": "Introduce the team and describe the project in one clear sentence.",
        "handoff": "Continue directly into the problem.",
    },
    {
        "n": 2,
        "speaker": "Yuvraj",
        "title": "The problem",
        "cue": "Make the risk tangible: local intrusion, distributed uncertainty, risky autonomous response.",
        "handoff": "Hand over to Arpit for the solution.",
    },
    {
        "n": 3,
        "speaker": "Arpit",
        "title": "The solution",
        "cue": "Trace the source process, evidence custody, authenticated mesh and separate authority boundary.",
        "handoff": "Carry the architecture into technical depth.",
    },
    {
        "n": 4,
        "speaker": "Arpit → Ansh",
        "title": "Under the hood",
        "cue": "Arpit: explain the end-to-end connection. Ansh: unpack evidence independence, admission and limitations.",
        "handoff": "One handoff, within the slide: Arpit to Ansh.",
    },
    {
        "n": 5,
        "speaker": "Ayush",
        "title": "Work done / limits",
        "cue": "Distinguish real Rust–C++/local component work from Linux BPF and PEP-effect acceptance still pending.",
        "handoff": "Hand over to Shivam for this-semester deliverables.",
    },
    {
        "n": 6,
        "speaker": "Shivam",
        "title": "Phase II deliverables",
        "cue": "Extend the visual mesh into a tested system and an operator layer. Mark numerical targets as targets.",
        "handoff": "Continue into the closing slide.",
    },
    {
        "n": 7,
        "speaker": "Shivam",
        "title": "Thank you",
        "cue": "Close with the security principle: evidence is not authority, and local veto remains essential.",
        "handoff": "Invite questions; open the demo or challenge dossier as appropriate.",
    },
]


def discover(kit_dir: Path) -> dict:
    """Locate Set 1 (demo) and Set 2 (lab) supporting both short and legacy directory names."""
    root = kit_dir.resolve().parent
    first_candidates = [root / "demo", root / "K_ARGUS_DEMO"]
    second_candidates = [root / "lab", root / "K_ARGUS_FAULT_LAB"]

    visual = next(
        (
            c
            for c in first_candidates
            if all((c / name).is_file() for name in ("demo.py", "index.html"))
        ),
        None,
    )
    challenge = next(
        (
            c
            for c in second_candidates
            if all((c / name).is_file() for name in ("lab.py", "cases.json"))
        ),
        None,
    )

    return {
        "root": root,
        "visual": visual,
        "challenge": challenge,
        "repository_root": root if (root / "Cargo.toml").is_file() else None,
    }


def rehearsal_commands(packs: dict) -> list[tuple[str, list[str]]]:
    result = []
    if packs["visual"]:
        result.append(
            ("visual", [sys.executable, str(packs["visual"] / "demo.py"), "prepare"])
        )
    if packs["challenge"]:
        result.append(
            ("challenge", [sys.executable, str(packs["challenge"] / "lab.py"), "prepare"])
        )
    return result


def _run_command(argv: list[str], cwd: Path, timeout: int) -> int:
    try:
        return subprocess.run(argv, cwd=cwd, check=False, timeout=timeout).returncode
    except subprocess.TimeoutExpired:
        print(f"[BLOCKED] Rehearsal exceeded {timeout}s", file=sys.stderr)
        return 124
    except OSError as error:
        print(f"[BLOCKED] Could not execute rehearsal: {error}", file=sys.stderr)
        return 127


def run_rehearsal(packs: dict, executor=None) -> list[dict]:
    executor = executor or _run_command
    by_name = dict(rehearsal_commands(packs))
    results = []
    for name in ("visual", "challenge"):
        if name not in by_name:
            results.append({"name": name, "status": "BLOCKED", "exit_code": None})
            print(f"[BLOCKED] {name}: pack missing", flush=True)
            continue
        command = by_name[name]
        print(f"[START] Rehearsing {name} component tests...", flush=True)
        code = executor(command, packs["root"], 3600)
        status = (
            "PASSED"
            if code == 0
            else "BLOCKED"
            if code in (2, 124, 127)
            else "FAILED"
        )
        results.append({"name": name, "status": status, "exit_code": code})
        print(f"[{status}] {name} rehearsal", flush=True)
    return results


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def build_snapshot(
    packs: dict,
    visual_url: str | None,
    report_path: Path | None,
    error: str = "",
) -> dict:
    visual = packs.get("visual")
    challenge = packs.get("challenge")
    prepared = _read_json(visual / ".state" / "prepare.json") if visual else {}
    rehearsed = prepared.get("stages", {}) if isinstance(prepared.get("stages"), dict) else {}
    first_passes = sum(
        isinstance(item, dict) and item.get("status") == "PASSED"
        for item in rehearsed.values()
    )
    dossier = _read_json(challenge / ".state" / "report.json") if challenge else {}
    case_counts = dossier.get("counts", {}) if isinstance(dossier.get("counts"), dict) else {}
    report_ready = bool(report_path and report_path.is_file())

    return {
        "app": "K-ARGUS SHOWTIME",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "overall_claim": "NO_FULL_STACK_PROOF",
        "checkout_present": bool(packs.get("repository_root")),
        "visual": {
            "available": bool(visual_url),
            "url": visual_url,
            "fallback_available": bool(visual and (visual / "index.html").is_file()),
            "fallback_url": "/fallback/",
            "tests_passed": first_passes,
            "rehearsal_passed": first_passes,
            "rehearsal_total": len(rehearsed),
            "label": "LOCAL UI"
            if visual_url
            else "ILLUSTRATIVE FALLBACK"
            if visual
            else "BLOCKED",
        },
        "challenge": {
            "available": report_ready,
            "url": "/challenge/" if report_ready else None,
            "recorded_passes": int(case_counts.get("PASSED", 0)) if case_counts else 0,
            "recorded_total": len(dossier.get("cases", [])) if dossier else 0,
            "label": "RECORDED COMPONENT RESULTS"
            if report_ready
            else "NOT AVAILABLE",
        },
        "slides": SLIDES,
        "error": error,
        "truth_note": (
            "Local tests and synthetic diagrams are not a ten-host, "
            "live BPF or PEP-effect acceptance result."
        ),
    }


def make_director_handler(
    snapshot_fn,
    index_path: Path,
    report_path: Path | None,
    fallback_path: Path | None,
):
    class DirectorHandler(BaseHTTPRequestHandler):
        server_version = "KArgusShowtime/1.0"

        def log_message(self, fmt: str, *args):
            # Keep terminal quiet during the demo
            pass

        def _send(self, status: int, body: bytes, content_type: str):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self' 'unsafe-inline' data:; "
                "connect-src 'self'; object-src 'none'; base-uri 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, value: dict):
            self._send(
                status,
                json.dumps(value, ensure_ascii=False).encode("utf-8"),
                "application/json; charset=utf-8",
            )

        def _host_valid(self) -> bool:
            host = self.headers.get("Host", "").split(":", 1)[0].lower()
            return host in {"127.0.0.1", "localhost"}

        def do_GET(self):
            if not self._host_valid():
                return self._json(403, {"error": "LOOPBACK_ONLY"})
            path = urllib.parse.urlsplit(self.path).path
            if path in ("/", "/index.html"):
                return self._send(200, index_path.read_bytes(), "text/html; charset=utf-8")
            if path == "/api/director":
                return self._json(200, snapshot_fn())
            if path in ("/challenge", "/challenge/") and report_path and report_path.is_file():
                return self._send(200, report_path.read_bytes(), "text/html; charset=utf-8")
            if path in ("/fallback", "/fallback/") and fallback_path and fallback_path.is_file():
                return self._send(200, fallback_path.read_bytes(), "text/html; charset=utf-8")
            if path == "/health":
                return self._json(200, {"ok": True, "loopback": True})
            return self._json(404, {"error": "NOT_FOUND"})

        def do_POST(self):
            self._json(405, {"error": "DIRECTOR_IS_READ_ONLY"})

    return DirectorHandler


def _import_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot import {path.name}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def serve(packs: dict, no_browser: bool, port: int):
    visual_server = None
    visual_thread = None
    visual_url = None
    challenge_report = None
    messages = []

    if packs["visual"]:
        try:
            first = _import_module(packs["visual"] / "demo.py", "kargus_first_kit")
            first_runner = first.DemoRunner(
                first.resolve_repo(packs["visual"]), packs["visual"] / ".state"
            )
            visual_server = ThreadingHTTPServer(
                ("127.0.0.1", 0), first.make_handler(first_runner)
            )
            visual_thread = threading.Thread(
                target=visual_server.serve_forever, daemon=True, name="visual-room"
            )
            visual_thread.start()
            visual_url = f"http://127.0.0.1:{visual_server.server_port}"
        except Exception as error:
            messages.append(f"Visual server unavailable: {type(error).__name__}: {error}")
            if visual_server:
                visual_server.server_close()
                visual_server = None

    if packs["challenge"]:
        try:
            second = _import_module(packs["challenge"] / "lab.py", "kargus_second_kit")
            cases = second.load_cases(packs["challenge"] / "cases.json")
            lab = second.LabRunner(
                second.resolve_repo(packs["challenge"]),
                packs["challenge"] / ".state",
                cases,
            )
            challenge_report = lab.write_report()  # Re-render only; never runs tests.
        except Exception as error:
            messages.append(f"Challenge dossier unavailable: {type(error).__name__}: {error}")

    fallback = (packs["visual"] / "index.html") if packs["visual"] else None
    snapshot_fn = lambda: build_snapshot(
        packs, visual_url, challenge_report, " | ".join(messages)
    )
    director = ThreadingHTTPServer(
        ("127.0.0.1", port),
        make_director_handler(snapshot_fn, PAGE, challenge_report, fallback),
    )
    address = f"http://127.0.0.1:{director.server_port}"
    print(f"K-ARGUS SHOWTIME DIRECTOR: {address}", flush=True)
    if visual_url:
        print(f"  → Visual Room running on:    {visual_url}", flush=True)
    else:
        print("  → Visual Room:              UNAVAILABLE — fallback in director", flush=True)
    print(
        f"  → Challenge Dossier:        {'AVAILABLE at /challenge/' if challenge_report else 'UNAVAILABLE'}",
        flush=True,
    )
    for message in messages:
        print(f"[NOTICE] {message}", flush=True)
    print(
        "\nStarting never runs Cargo/C++ tests. Press Ctrl+C to stop all local servers.",
        flush=True,
    )

    if not no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(address)).start()
    try:
        director.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nStopping SHOWTIME...")
    finally:
        director.shutdown()
        director.server_close()
        if visual_server:
            visual_server.shutdown()
            visual_server.server_close()
        if visual_thread:
            visual_thread.join(timeout=3)
        print("All demo and director servers stopped.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="K-ARGUS faculty SHOWTIME / local two-pack director"
    )
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("doctor", help="Read-only readiness check")
    sub.add_parser("rehearse", help="Run both packs' offline preparation before the presentation")
    start = sub.add_parser("start", help="Launch both interfaces without rerunning component tests")
    start.add_argument("--no-browser", action="store_true")
    start.add_argument("--port", type=int, default=0)

    args = parser.parse_args(argv)
    packs = discover(KIT)

    if args.action == "doctor":
        report_file = (
            (packs["challenge"] / ".state" / "report.html")
            if packs["challenge"]
            else None
        )
        print(json.dumps(build_snapshot(packs, None, report_file), indent=2))
        return 0 if packs["visual"] and packs["challenge"] else 2

    if args.action == "rehearse":
        results = run_rehearsal(packs)
        return 0 if all(item["status"] == "PASSED" for item in results) else 1

    if args.action == "start":
        serve(packs, args.no_browser, args.port)
        return 0

    return 2


if __name__ == "__main__":
    # The old director is retained as source history; launch the shared origin.
    sys.path.insert(0, str(ROOT / "demo"))
    from suite_app import main as unified_main
    raise SystemExit(unified_main())


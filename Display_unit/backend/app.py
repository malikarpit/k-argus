#!/usr/bin/env python3
"""K-ARGUS unified local demo backend. ENG-01-B03/B05/B06 and DISPLAY-B01-B11."""
from __future__ import annotations
import argparse
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener
import uuid
import webbrowser
import zipfile

try:
    from .controller import Controller
    from .records import FORBIDDEN_FIELDS, redact, write_json
except ImportError:
    from controller import Controller
    from records import FORBIDDEN_FIELDS, redact, write_json

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / "Display_unit/.state/suite"
WEB = ROOT / "Display_unit/app"
VIEWS = {"presentation", "workloads", "investigation", "consequences", "authority", "lab", "runs", "environment"}
STATIC_MIME = {".js": "text/javascript", ".css": "text/css", ".json": "application/json"}
STATIC_PATTERN = re.compile(r"^/(?:src/[a-z0-9-]+\.js|styles/[a-z0-9-]+\.css|fixtures/[a-z0-9.-]+\.json)$")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address, controller):
        self.controller = controller
        self.session = secrets.token_urlsafe(32)
        self.slots = threading.BoundedSemaphore(64)
        super().__init__(address, Handler)

    @property
    def origin(self):
        return f"http://127.0.0.1:{self.server_port}"

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            body = b'{"error":"CONTROLLER_BUSY"}'
            try:
                request.settimeout(0.2)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Cache-Control: no-store\r\n"
                    b"Retry-After: 1\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
            except OSError:
                pass
            finally:
                request.close()
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def valid_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def send(self, code, data, content_type="application/json; charset=utf-8", headers=None):
        if not isinstance(data, bytes):
            data = json.dumps(redact(data), ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if not self.valid_host():
            return self.send(403, {"error": "LOOPBACK_HOST_REQUIRED"})
        path = urlsplit(self.path).path
        c = self.server.controller
        if path == "/api/v1/bootstrap":
            return self.send(200, {"session": self.server.session, **c.snapshot()})
        if path == "/api/v1/state":
            return self.send(200, c.snapshot())
        if path in {"/health", "/api/health"}:
            return self.send(200, {"ok": True, "scope": "controller only", "forbidden_fields": sorted(FORBIDDEN_FIELDS)})
        if path.startswith("/api/v1/runs/"):
            parts = path.strip("/").split("/")
            try:
                rid = str(uuid.UUID(parts[3]))
                record = c.store.snapshot(rid)
            except (KeyError, ValueError, IndexError):
                return self.send(404, {"error": "RUN_NOT_FOUND"})
            if len(parts) == 5 and parts[4] == "export":
                packet = c.store.state / "packets" / rid
                if record.get("packet") and packet.is_dir():
                    errors = c.packet_errors(rid)
                    if errors:
                        return self.send(409, {"error": "PACKET_INTEGRITY_FAILED", "details": errors})
                    output = io.BytesIO()
                    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                        for rel in ("project_manifest.json", f"records/runs/{rid}.json", "artifacts/raw/run.json"):
                            archive.write(packet / rel, rel)
                        if (packet / "artifacts/raw/incident.json").is_file():
                            archive.write(packet / "artifacts/raw/incident.json", "artifacts/raw/incident.json")
                    return self.send(
                        200,
                        output.getvalue(),
                        "application/zip",
                        headers={"Content-Disposition": f'attachment; filename="kargus-demo-{rid}.zip"'},
                    )
                return self.send(
                    200,
                    record,
                    headers={"Content-Disposition": f'attachment; filename="kargus-demo-{rid}.json"'},
                )
            return self.send(200, record)
        if path == "/api/v1/events":
            return self.events()
        if path.startswith("/api/"):
            return self.send(404, {"error": "UNKNOWN_API"})
        redirects = {"/fallback/": "/presentation", "/console/": "/investigation", "/challenge/": "/lab"}
        if path in redirects:
            return self.send(302, b"", headers={"Location": redirects[path]})
        if path == "/" or path.strip("/") in VIEWS:
            index_file = WEB / "index.html"
            if index_file.is_file():
                return self.send(200, index_file.read_bytes(), "text/html; charset=utf-8")
            return self.send(404, {"error": "STATIC_UI_NOT_FOUND"})
        if STATIC_PATTERN.fullmatch(path):
            target = (WEB / path.lstrip("/")).resolve()
            try:
                target.relative_to(WEB.resolve())
            except ValueError:
                return self.send(404, {"error": "NOT_FOUND"})
            if target.is_file():
                mime = STATIC_MIME.get(target.suffix, "application/octet-stream")
                return self.send(200, target.read_bytes(), f"{mime}; charset=utf-8")
        self.send(404, {"error": "NOT_FOUND"})

    def events(self):
        self.connection.settimeout(12)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        cursor = self.headers.get("Last-Event-ID", "")
        try:
            # Bounded stream lifetime permits clean shutdown and periodic reconnect.
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not self.server.controller.closed.is_set():
                entries, gap = self.server.controller.store.events_after(cursor)
                if gap:
                    self.wfile.write(b'event: gap\ndata: {"reason":"cursor no longer retained; refresh snapshot"}\n\n')
                for entry in entries:
                    self.wfile.write(f"id: {entry['id']}\ndata: {json.dumps(redact(entry))}\n\n".encode())
                    cursor = entry["id"]
                self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
                self.server.controller.closed.wait(1)
        except (OSError, TimeoutError):
            pass

    def do_POST(self):
        if (
            not self.valid_host()
            or self.headers.get("Origin") != self.server.origin
            or not secrets.compare_digest(self.headers.get("X-Kargus-Session", ""), self.server.session)
        ):
            return self.send(403, {"error": "SAME_ORIGIN_SESSION_REQUIRED"})
        self.connection.settimeout(5)
        path = urlsplit(self.path).path
        limit = 14 * 1024 * 1024 if path == "/api/v1/uploads" else 65536
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 0 or length > limit or self.headers.get_content_type() != "application/json":
                return self.send(413, {"error": "INVALID_BODY_SIZE_OR_TYPE"})
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError("JSON object required")
            if path == "/api/v1/shutdown":
                self.send(200, {"stopping": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            if path not in {"/api/v1/commands", "/api/v1/uploads"}:
                return self.send(404, {"error": "UNKNOWN_API"})
            command = "upload" if path.endswith("uploads") else body.get("command")
            payload = body.get("payload", {})
            if not isinstance(payload, dict):
                raise ValueError("payload object required")
            job = self.server.controller.submit(command, payload, body.get("request_id"))
            self.send(202, job)
        except BlockingIOError as e:
            self.send(409, {"error": str(e)})
        except (ValueError, TypeError, KeyError) as e:
            self.send(400, {"error": str(e)})
        except (OSError, TimeoutError) as e:
            self.send(503, {"error": str(e)})


def owned_server(state=STATE):
    try:
        data = json.loads((state / "server.json").read_text())
        parsed = urlsplit(data["url"])
        if parsed.hostname != "127.0.0.1" or parsed.scheme != "http" or not parsed.port:
            return None
        stamp = subprocess.run(["ps", "-p", str(data["pid"]), "-o", "lstart="], capture_output=True, text=True, check=False).stdout.strip()
        if not stamp or stamp != data["process_started"]:
            return None
        return data
    except (OSError, ValueError, KeyError):
        return None


def stop(state=STATE):
    data = owned_server(state)
    if not data:
        print("No owned suite controller is running.")
        return 0
    req = Request(
        data["url"] + "/api/v1/shutdown",
        data=b"{}",
        headers={"Origin": data["url"], "X-Kargus-Session": data["session"], "Content-Type": "application/json"},
    )
    opener = build_opener(ProxyHandler({}))
    with opener.open(req, timeout=5) as response:
        print(response.read().decode())
    return 0


def serve(no_browser=False, no_vm=False, port=0, view="presentation", controller_only=False, state=None):
    if controller_only:
        no_browser = True
    state_dir = state or STATE
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (state_dir / "launch.lock").open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            existing = owned_server(state_dir)
            if not existing:
                raise RuntimeError("Suite launch is already in progress; retry shortly")
            print(existing["url"])
            if not no_browser:
                webbrowser.open(existing["url"] + "/" + view)
            return 0
        controller = Controller(ROOT, state=state_dir / "suite")
        server = Server(("127.0.0.1", port), controller)
        started = subprocess.run(["ps", "-p", str(os.getpid()), "-o", "lstart="], capture_output=True, text=True, check=True).stdout.strip()
        write_json(
            state_dir / "server.json",
            {"pid": os.getpid(), "process_started": started, "url": server.origin, "session": server.session},
        )
        print(f"K-ARGUS unified suite: {server.origin}", flush=True)
        if no_vm:
            controller.environment = {"status": "NOT_STARTED", "reason": "VM autostart explicitly disabled for UI inspection", "readiness": {}}
        elif controller_only:
            controller.environment = {"status": "STOPPED", "reason": "Guest VM is not booted; send boot_vm to start isolated Linux services", "readiness": {}}
            threading.Thread(target=controller.probe_vm, daemon=True).start()
        else:
            controller.booting.set()
            threading.Thread(target=controller.boot, daemon=True).start()
        if not no_browser:
            webbrowser.open(server.origin + "/" + view)

        def shutdown(*_):
            threading.Thread(target=server.shutdown, daemon=True).start()

        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, shutdown)
            signal.signal(signal.SIGINT, shutdown)
        try:
            server.serve_forever(poll_interval=0.2)
        finally:
            controller.closed.set()
            server.server_close()
            # A running proof/upload must finish its bounded operation and seal
            # evidence before guest shutdown. If it cannot, retain the guest.
            deadline = time.monotonic() + 50
            while (controller.active or controller.booting.is_set()) and time.monotonic() < deadline:
                time.sleep(0.1)
            if controller.active or controller.booting.is_set():
                print("Operation unresolved; leaving guest running and retaining evidence.", flush=True)
            elif not no_vm and controller.environment.get("status") not in {"STOPPED", "NOT_STARTED"}:
                try:
                    controller.vm.stop()
                except Exception as e:
                    print(f"Guest cleanup requires attention; evidence preserved: {redact(str(e))}", flush=True)
            (state_dir / "server.json").unlink(missing_ok=True)
        return 0


def main():
    parser = argparse.ArgumentParser(description="One local K-ARGUS demonstration suite")
    parser.add_argument("action", choices=["start", "serve", "stop", "doctor", "prepare", "rehearse", "run"])
    parser.add_argument("case", nargs="?")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--no-vm", action="store_true", help="Explicit UI-only inspection; never claims native readiness")
    parser.add_argument("--controller-only", action="store_true", help="Start HTTP/SSE controller without opening browser; probe VM state without auto-booting")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--view", choices=sorted(VIEWS), default="presentation")
    args = parser.parse_args()
    if args.action == "stop":
        return stop()
    if args.action in {"start", "serve"}:
        return serve(args.no_browser, args.no_vm, args.port, args.view, args.controller_only)
    if args.action != "doctor":
        STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        command_lock = (STATE / "launch.lock").open("a+")
        try:
            fcntl.flock(command_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("The suite already owns a session. Use its Challenge Lab, or stop it before prepare/rehearse.")
    c = Controller(ROOT)
    if args.action == "doctor":
        try:
            n = c.vm.verify_isolation()
            c.environment = {"status": n["status"], "architecture": n["arch"], "isolation": "No host mounts or forwarded credentials"}
        except Exception as e:
            c.environment = {"status": "BLOCKED", "reason": str(e)}
        print(json.dumps(c.snapshot(), indent=2))
        return 0 if c.environment["status"] != "BLOCKED" else 2
    if args.action == "prepare":
        print(json.dumps(c.prepare(lambda s: print(s, flush=True)), indent=2))
        return 0
    failed = False
    challenges = c.challenges()
    if args.action == "run":
        challenges = [entry for entry in challenges if entry["id"] == args.case]
        if not challenges:
            raise ValueError("Unknown allowlisted challenge")
    for entry in challenges:
        job = c.submit("challenge", {"challenge": entry["id"]}, str(uuid.uuid4()))
        while c.active:
            time.sleep(0.1)
        result = c.jobs[job["id"]]["status"]
        print(entry["id"], result, flush=True)
        failed |= result != "PASSED"
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError) as error:
        print(f"BLOCKED: {redact(str(error))}", file=sys.stderr)
        sys.exit(2)

"""Instrumented disposable application. These are workload facts, not detector output."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import urlopen

DATA = Path("/var/lib/kargus-demo/workload")


def incident(recipe):
    outcomes = []
    if recipe == "benign":
        with urlopen("http://10.77.0.2:8082/", timeout=1) as response:
            response.read(512)
        outcomes.append({"operation": "baseline API to downstream request", "outcome": "COMPLETED"})
    if recipe in {"incident", "temp_exec", "fileless"}:
        p = subprocess.Popen(["/bin/sh", "-c", "/tmp/kargus-demo/payload"], close_fds=True)
        outcomes.append({"operation": "temporary executable", "pid": p.pid, "outcome": "STARTED"})
    if recipe in {"incident", "connect"}:
        s = socket.socket()
        s.settimeout(1)
        try:
            s.connect(("10.77.0.2", 8082))
            outcomes.append({"operation": "guest-only sink connection", "outcome": "CONNECTED"})
        except OSError as e:
            outcomes.append({"operation": "guest-only sink connection", "outcome": type(e).__name__})
        finally:
            s.close()
    if recipe in {"incident", "file_access"}:
        try:
            fd = os.open("/etc/shadow", os.O_RDONLY)
            os.close(fd)  # Never read credential contents, even if permissions are unexpected.
            result = "OPENED_WITHOUT_READING"
        except PermissionError:
            result = "PERMISSION_DENIED"
        outcomes.append({"operation": "sensitive-file open attempt", "outcome": result})
    if recipe == "fileless":
        fd = os.memfd_create("kargus-demo-sample", 0)
        os.write(fd, Path("/opt/kargus-demo/bin/payload").read_bytes())
        p = subprocess.Popen([f"/proc/self/fd/{fd}"], pass_fds=(fd,))
        os.close(fd)
        outcomes.append({"operation": "fileless execution", "pid": p.pid, "outcome": "STARTED"})
    return outcomes


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.server.server_port == 8080:
            with urlopen("http://10.77.0.2:8082/", timeout=1) as r:
                r.read(512)
        body = json.dumps({"pid": os.getpid(), "heartbeat": (DATA / "heartbeat").read_text() if (DATA / "heartbeat").exists() else None}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        recipe = self.path.removeprefix("/")
        if recipe not in {"incident", "temp_exec", "connect", "file_access", "fileless", "benign"}:
            self.send_error(400)
            return
        # This is a paced, controlled recipe: let the management client's
        # startup burst drain before generating the test transition. No event
        # is filtered and the broker's loss accounting remains authoritative.
        time.sleep(1)
        body = json.dumps(incident(recipe)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if sys.argv[1] == "worker":
    count = 0
    while True:
        count += 1
        tmp = DATA / "heartbeat.tmp"
        tmp.write_text(str(count))
        tmp.replace(DATA / "heartbeat")
        time.sleep(0.1)
else:
    HTTPServer(("10.77.0.2", 8080 if sys.argv[1] == "api" else 8082), Handler).serve_forever()

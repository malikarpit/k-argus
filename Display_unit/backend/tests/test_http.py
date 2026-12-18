import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

DIRECT_OPENER = build_opener(ProxyHandler({}))

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app as backend_app
from app import Server
from controller import Controller, PILLARS
from records import RunStore

ROOT = Path(__file__).resolve().parents[3]


class FakeController:
    def __init__(self, directory):
        self.store = RunStore(Path(directory), "test-source")
        self.closed = threading.Event()

    def snapshot(self):
        return {"runs": self.store.summaries(), "pillars": PILLARS}

    def submit(self, command, payload, request_id):
        if command != "refresh":
            raise ValueError("Command is not allowlisted")
        return {"id": "owned-job", "status": "RUNNING"}


class HTTPTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.controller = FakeController(self.directory.name)
        self.server = Server(("127.0.0.1", 0), self.controller)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = self.server.origin

    def tearDown(self):
        self.controller.closed.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
        self.directory.cleanup()

    def request(self, path, body=None, **headers):
        req = Request(self.base + path, data=body, headers=headers)
        try:
            with DIRECT_OPENER.open(req, timeout=3) as r:
                return r.status, r.read(), r.headers
        except HTTPError as e:
            try:
                return e.code, e.read(), e.headers
            finally:
                e.close()

    def test_unified_routes_and_real_static_fallback(self):
        for route in ("/presentation", "/lab", "/investigation", "/fallback/"):
            code, body, _ = self.request(route)
            self.assertEqual(code, 200)
            self.assertIn(b"/src/main.js", body)
        code, body, _ = self.request("/health")
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body)["ok"])
        code, body, _ = self.request("/api/v1/bootstrap")
        self.assertEqual(code, 200)
        boot = json.loads(body)
        self.assertEqual(boot["session"], self.server.session)
        self.assertEqual(len(boot["pillars"]), 4)
        self.assertEqual(self.request("/../records.py")[0], 404)
        self.assertEqual(self.request("/.state/server.json")[0], 404)

    def test_mutation_requires_origin_session_host_and_allowlist(self):
        body = json.dumps({"command": "refresh", "payload": {}, "request_id": "abcdefgh"}).encode()
        self.assertEqual(self.request("/api/v1/commands", body, **{"Content-Type": "application/json"})[0], 403)
        headers = {"Content-Type": "application/json", "Origin": self.base, "X-Kargus-Session": self.server.session}
        self.assertEqual(self.request("/api/v1/commands", body, **headers)[0], 202)
        headers["Origin"] = "http://attacker.invalid"
        self.assertEqual(self.request("/api/v1/commands", body, **headers)[0], 403)
        self.assertEqual(self.request("/api/v1/state", **{"Host": "attacker.invalid"})[0], 403)
        headers["Origin"] = self.base
        body = json.dumps({"command": "arbitrary_shell", "payload": {}, "request_id": "abcdefgh"}).encode()
        self.assertEqual(self.request("/api/v1/commands", body, **headers)[0], 400)

    def test_export_redaction_and_unknown_run(self):
        rid = self.controller.store.create("canary")
        self.controller.store.append(
            rid,
            {
                "message": "Bearer test-sensitive-material",
                "raw_manifest_sha256": "abc",
                "boot_sha256": "def",
                "target_anchor_sha256": "ghi",
                "workload_ack_sha256": "jkl",
            },
        )
        code, body, headers = self.request(f"/api/v1/runs/{rid}/export")
        self.assertEqual(code, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertNotIn(b"test-sensitive-material", body)
        exported = json.loads(body)
        self.assertEqual(exported["events"][0]["raw_manifest_sha256"], "[redacted]")
        self.assertEqual(exported["events"][0]["boot_sha256"], "[redacted]")
        self.assertEqual(self.request("/api/v1/runs/not-an-id")[0], 404)

    def test_slot_exhaustion_returns_503_instead_of_dropping_socket(self):
        self.assertGreaterEqual(self.server.request_queue_size, 64)
        for _ in range(64):
            self.assertTrue(self.server.slots.acquire(blocking=False))
        try:
            code, body, _ = self.request("/api/v1/state")
            self.assertEqual(code, 503)
            self.assertEqual(json.loads(body), {"error": "CONTROLLER_BUSY"})
        finally:
            for _ in range(64):
                self.server.slots.release()


class ControllerOnlyServeTest(unittest.TestCase):
    def test_controller_only_sets_stopped_without_opening_browser(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d)
            ready_to_stop = threading.Event()
            seen_url = []

            class StoppedVM:
                def info(self):
                    return {"name": "kargus-demo", "status": "Stopped"}

                def stop(self):
                    raise AssertionError("Should not stop an already stopped VM")

            orig_controller = backend_app.Controller

            def make_controller(root, state=None):
                c = orig_controller(root, state=state, vm=StoppedVM())
                return c

            orig_open = backend_app.webbrowser.open
            orig_print = print

            def capture_print(*args, **kwargs):
                line = " ".join(str(a) for a in args)
                if "http://127.0.0.1:" in line:
                    seen_url.append(line.split()[-1])
                    ready_to_stop.set()

            try:
                backend_app.Controller = make_controller
                backend_app.webbrowser.open = lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("browser opened"))
                with unittest.mock.patch("builtins.print", side_effect=capture_print):
                    t = threading.Thread(
                        target=backend_app.serve,
                        kwargs={"controller_only": True, "port": 0, "state": state},
                        daemon=True,
                    )
                    t.start()
                    self.assertTrue(ready_to_stop.wait(5))
                    url = seen_url[0]
                    with DIRECT_OPENER.open(url + "/api/v1/bootstrap", timeout=3) as resp:
                        boot = json.loads(resp.read())
                    self.assertEqual(boot["environment"]["status"], "STOPPED")
                    req = Request(
                        url + "/api/v1/shutdown",
                        data=b"{}",
                        headers={
                            "Origin": url,
                            "X-Kargus-Session": boot["session"],
                            "Content-Type": "application/json",
                        },
                    )
                    with DIRECT_OPENER.open(req, timeout=3) as resp:
                        self.assertEqual(json.loads(resp.read()), {"stopping": True})
                    t.join(5)
                    self.assertFalse(t.is_alive())
            finally:
                backend_app.Controller = orig_controller
                backend_app.webbrowser.open = orig_open


class JobTest(unittest.TestCase):
    def test_duplicate_request_cannot_repeat_or_change_an_operation(self):
        started = threading.Event()
        release = threading.Event()

        class VM:
            def invoke(self, *args, **kwargs):
                started.set()
                release.wait(3)
                return {"readiness": {}}

        with tempfile.TemporaryDirectory() as d:
            c = Controller(ROOT, state=Path(d), vm=VM())
            job = c.submit("refresh", {}, "request-12345")
            self.assertTrue(started.wait(1))
            self.assertEqual(c.submit("refresh", {}, "request-12345")["id"], job["id"])
            with self.assertRaises(ValueError):
                c.submit("refresh", {"changed": True}, "request-12345")
            with self.assertRaises(BlockingIOError):
                c.submit("reset", {}, "different-12345")
            release.set()
            deadline = time.monotonic() + 3
            while c.active and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIsNone(c.active)


if __name__ == "__main__":
    unittest.main()

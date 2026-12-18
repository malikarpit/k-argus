"""Single local suite coordinator. Security daemons remain independent of this UI."""
from __future__ import annotations
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import threading
import time
import uuid

try:
    from .records import RunStore, fingerprint, redact, revision, utc, write_json
    from .vm import DemoVM
except ImportError:
    from records import RunStore, fingerprint, redact, revision, utc, write_json
    from vm import DemoVM

SCENARIOS = [
    {"id": "benign", "name": "Benign baseline", "description": "Measure the disposable application before an incident."},
    {"id": "incident", "name": "Service compromise", "description": "A service spawns a shell, executes from /tmp, contacts a guest-only sink and attempts a protected-file open."},
    {"id": "temp_exec", "name": "Temporary payload", "description": "A harmless long-running executable exercises the temporary-directory detection rule."},
    {"id": "connect", "name": "Outbound attempt", "description": "Connect to the isolated guest sink. A connection alone may not match a threat rule."},
    {"id": "file_access", "name": "Credential access attempt", "description": "Attempt to open /etc/shadow without reading its contents; show the actual result."},
    {"id": "fileless", "name": "Fileless execution", "description": "Execute a harmless memfd sample; inspect actual kernel coverage."},
]

CHALLENGE_ORDER = (
    "evidence",
    "mesh",
    "support",
    "veto",
    "rogue_peer",
    "key_revocation",
    "immutable_relay",
    "expiry_gate",
    "wrong_scope",
    "ack_vs_effect",
    "consequences",
    "certificate",
    "tampering",
    "replay",
    "missing_ancestry",
)

RUST_CHALLENGES: dict[str, tuple[str, str, str | None]] = {
    "evidence": ("kargus-obs", "test_dsse_custody", "test_exact_received_bytes_verification"),
    "mesh": ("kargus-mesh", "test_two_node_mesh_c06_b04", "test_c06_b04_two_node_mtls_exchange_zero_action_authority"),
    "veto": ("kargus-pep", "test_c09_b04_target_veto_dry_run", None),
    "rogue_peer": ("kargus-mesh", "test_two_node_mesh_c06_b04", "test_c06_b04_spoofed_peer_rejected_without_admission"),
    "key_revocation": ("kargus-mesh", "test_two_node_mesh_c06_b04", "test_c06_b04_peer_key_rotation_and_revocation"),
    "immutable_relay": ("kargus-mesh", "test_daemon_relay", "immutable_relay_a_to_b_to_c_preserves_exact_bytes_and_zero_authority"),
    "expiry_gate": ("kargus-mesh", "test_daemon_relay", "relay_drops_expired_evidence_without_live_transmission"),
    "wrong_scope": ("kargus-pep", "test_c09_b04_target_veto_dry_run", "test_independent_negative_gate_wrong_scope"),
    "ack_vs_effect": ("kargus-pep", "test_c09_b04_target_veto_dry_run", "test_delivery_ack_is_not_admission_guarantee"),
    "tampering": ("kargus-obs", "test_adversarial_evidence", None),
    "replay": ("kargus-pep", "test_negative_matrix", None),
}

CPP_CHALLENGES: dict[str, str] = {
    "support": "kargus_c07_b02_tests",
    "consequences": "kargus_counterfactual_tests",
    "certificate": "kargus_c08_b04_tests",
    "missing_ancestry": "kargus_b0_tests",
}

PILLARS = [
    {
        "id": "provenance",
        "name": "Provenance & Evidence",
        "attack": "Spoofed, truncated, or tampered telemetry bytes injected between kernel observation and broker ingestion.",
        "invariant": "Ed25519 DSSE envelopes verify exact received bytes and reject tampered evidence before Zone 2 admission.",
        "challenges": ["evidence", "tampering"],
    },
    {
        "id": "mesh",
        "name": "Authenticated Mesh",
        "attack": "Rogue peer impersonation, revoked peer keys, mutated relay frames, or expired telemetry replay across nodes.",
        "invariant": "mTLS peers enforce identity, key revocation, immutable relay bytes, and expiry gates with zero remote execution authority.",
        "challenges": ["mesh", "rogue_peer", "key_revocation", "immutable_relay", "expiry_gate"],
    },
    {
        "id": "assessment",
        "name": "Assessment & Consequences",
        "attack": "Correlated single-source flooding, missing process ancestry, unsafe containment tradeoffs, or malformed action certificates.",
        "invariant": "Effective-support calculus, counterfactual safety gates, and strict certificate parsing bound assessment without granting actuation.",
        "challenges": ["support", "consequences", "certificate", "missing_ancestry"],
    },
    {
        "id": "enforcement",
        "name": "Authorization & Target PEP",
        "attack": "Out-of-scope capability tokens, delivery ACK spoofing, or replayed containment authorizations at the target PEP.",
        "invariant": "Target PEP independently validates signature, scope, nonce freshness, and target veto before any kernel actuation.",
        "challenges": ["veto", "wrong_scope", "ack_vs_effect", "replay"],
    },
]

PILLAR_BY_ID = {p["id"]: p for p in PILLARS}
CHALLENGE_PILLAR = {cid: p["id"] for p in PILLARS for cid in p["challenges"]}

ALLOWLISTED_COMMANDS = frozenset({
    "boot_vm",
    "stop_vm",
    "scenario",
    "challenge",
    "challenge_pillar",
    "compare",
    "proof",
    "fault",
    "reset",
    "refresh",
    "upload",
})

MAX_STRUCTURED_OBSERVATIONS = 160


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def cpp_binary(state_dir: Path, target: str) -> Path:
    """Locate a previously built C++ component-proof binary inside state_dir/cpp-build."""
    build = state_dir / "cpp-build"
    if build.exists():
        candidates = sorted(build.rglob(target))
        candidates = [p for p in candidates if p.is_file() and os.access(p, os.X_OK)]
        if candidates:
            return candidates[0]
    return build / target


def challenge_command(key: str, state_dir: Path) -> list[str]:
    """Return the exact allowlisted argv list for a component challenge."""
    if key in RUST_CHALLENGES:
        package, test_file, filter_name = RUST_CHALLENGES[key]
        cmd = [
            "cargo",
            "test",
            "--offline",
            "--locked",
            "-p",
            package,
            "--test",
            test_file,
        ]
        if filter_name:
            cmd.append(filter_name)
        return cmd + ["--", "--nocapture"]
    if key in CPP_CHALLENGES:
        return [str(cpp_binary(state_dir, CPP_CHALLENGES[key]))]
    raise ValueError(f"Unknown allowlisted challenge: {key!r}")


def ready(data):
    return all(data.get("readiness", {}).get(key) for key in ("vm", "bpf", "signed_ingress", "authority", "proof_pep", "normal_pep", "workloads"))


def _parse_assess_verified(assess_log: str):
    """Parse [VERIFIED_INGEST] records from assess logs without inventing absent fields."""
    if not isinstance(assess_log, str) or not assess_log.strip():
        return False, set(), set(), set()
    verified_event_ids: set[str] = set()
    verified_pid_kinds: set[tuple[int, str]] = set()
    verified_pid_details: set[tuple[int, str, str]] = set()
    for line in assess_log.splitlines():
        if "[VERIFIED_INGEST]" not in line:
            continue
        for ev_id in re.findall(r"ev(?:2)?-[A-Za-z0-9-]+", line):
            verified_event_ids.add(ev_id)
        m_ev = re.search(r"event_id=([^\s]+)", line)
        if m_ev:
            verified_event_ids.add(m_ev.group(1))
        m_exec = re.search(r"process event for PID (\d+)\b", line)
        if m_exec:
            verified_pid_kinds.add((int(m_exec.group(1)), "Exec"))
        m_conn = re.search(r"socket connect event for PID (\d+) \(([^)]+)\)", line)
        if m_conn:
            pid = int(m_conn.group(1))
            detail = m_conn.group(2)
            verified_pid_kinds.add((pid, "Connect"))
            verified_pid_details.add((pid, "Connect", detail))
        m_file = re.search(r"file open event for PID (\d+) \(([^ )]+)", line)
        if m_file:
            pid = int(m_file.group(1))
            detail = m_file.group(2)
            verified_pid_kinds.add((pid, "File"))
            verified_pid_details.add((pid, "File", detail))
        m_lc = re.search(r"lifecycle event .*? for PID (\d+)\b", line)
        if m_lc:
            verified_pid_kinds.add((int(m_lc.group(1)), "Lifecycle"))
        m_mmap = re.search(r"modality=mmap\b.*?\bpid=(\d+)\b", line)
        if m_mmap:
            verified_pid_kinds.add((int(m_mmap.group(1)), "Mmap"))
    return True, verified_event_ids, verified_pid_kinds, verified_pid_details


def _build_structured_observations(observations, assess_log: str):
    """Build bounded structured_observations safely from observations and assess logs."""
    has_assess, verified_ids, verified_pid_kinds, verified_pid_details = _parse_assess_verified(assess_log)
    structured = []
    for obs in (observations or [])[-MAX_STRUCTURED_OBSERVATIONS:]:
        if not isinstance(obs, dict):
            continue
        event_id = obs.get("event_id")
        kernel_sequence = obs.get("kernel_sequence")
        payload_map = obs.get("payload")
        kind = None
        payload = {}
        if isinstance(payload_map, dict) and payload_map:
            first_key, first_val = next(iter(payload_map.items()))
            kind = str(first_key)
            if isinstance(first_val, dict):
                payload = first_val
        anchor = payload.get("anchor")
        if not isinstance(anchor, dict):
            anchor = {}
        pid = anchor.get("host_pid")
        mnt_ns_id = anchor.get("mnt_ns_id")
        cgroup_id = anchor.get("cgroup_uuid")
        parent_pid = payload.get("parent_pid") if kind == "Exec" else None
        binary_path = (payload.get("binary_path") or None) if kind == "Exec" else None
        target_path = None
        remote_addr = None
        if kind == "File":
            target_path = payload.get("file_path") or None
        elif kind == "Mmap":
            target_path = payload.get("backing_path") or None
        elif kind == "Connect":
            target_path = payload.get("unix_path") or None
            remote_ip = payload.get("remote_ip")
            remote_port = payload.get("remote_port")
            if remote_ip:
                remote_addr = f"{remote_ip}:{remote_port}" if remote_port is not None else str(remote_ip)

        if not has_assess:
            verified_ingest = None
        elif event_id and event_id in verified_ids:
            verified_ingest = True
        elif pid is not None and kind == "Connect":
            detail = remote_addr or target_path
            verified_ingest = bool(detail and (pid, "Connect", detail) in verified_pid_details) or (pid, "Connect") in verified_pid_kinds
        elif pid is not None and kind == "File":
            verified_ingest = bool(target_path and (pid, "File", target_path) in verified_pid_details) or (pid, "File") in verified_pid_kinds
        elif pid is not None and kind in {"Exec", "Lifecycle", "Mmap"}:
            verified_ingest = (pid, kind) in verified_pid_kinds
        else:
            verified_ingest = False

        structured.append({
            "event_id": event_id,
            "kind": kind,
            "kernel_sequence": kernel_sequence,
            "pid": pid,
            "parent_pid": parent_pid,
            "binary_path": binary_path,
            "target_path": target_path,
            "remote_addr": remote_addr,
            "mnt_ns_id": mnt_ns_id,
            "cgroup_id": cgroup_id,
            "verified_ingest": verified_ingest,
        })
    return structured


class Controller:
    def __init__(self, root: Path, state=None, vm=None):
        self.root = root
        self.state = state or root / "Display_unit/.state/suite"
        self.source = fingerprint(root)
        self.commit = revision(root)
        self.store = RunStore(self.state, self.source)
        self.vm = vm or DemoVM(root)
        self.environment = {"status": "NOT_CHECKED", "reason": "Checking the dedicated guest", "readiness": {}}
        self.jobs, self.requests = {}, {}
        self.lock = threading.RLock()
        self.active = None
        self.closed = threading.Event()
        self.booting = threading.Event()
        self._polling = False
        self.cpu_baseline = (time.monotonic(), time.process_time())
        self.recorder = load_module(root / "tools/p13_recorder/p13_recorder.py", "demo_p13_recorder")

    def snapshot(self):
        with self.lock:
            baseline, cpu = self.cpu_baseline
            display = {
                "process_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024),
                "process_cpu_percent_since_start": 100 * (time.process_time() - cpu) / max(0.001, time.monotonic() - baseline),
                "scope": "Controller process only; excludes VM, browser and component-test children; peak RSS",
            }
            return {
                "version": "kargus.demo.v1",
                "generated": utc(),
                "source_fingerprint": self.source,
                "commit": self.commit,
                "environment": redact(self.environment),
                "active_job": self.active,
                "jobs": list(self.jobs.values())[-40:],
                "runs": self.store.summaries(),
                "scenarios": SCENARIOS,
                "challenges": self.challenges(),
                "pillars": PILLARS,
                "capabilities": self.capabilities(),
                "display_resources": display,
                "qualification": "Local demonstration; production and supported-x86_64 qualification unchanged",
            }

    def capabilities(self):
        records = self.store.summaries()
        register = json.loads((self.root / "Display_unit/backend/capabilities.json").read_text())["capabilities"]
        for capability in register:
            capability["implementation"] = ", ".join(capability["source"])
            capability["boundary"] = capability["integration_gap"]
            for field in ("component", "native"):
                matching = next((r for r in records if r["scenario"] == capability[field] and not r["stale"]), None)
                capability["fresh_" + field + "_evidence"] = {"run_id": matching["id"], "status": matching["status"]} if matching else None
        return register

    def challenges(self):
        return [
            {
                "id": k,
                "name": k.replace("_", " ").capitalize(),
                "kind": "COMPONENT",
                "pillar": CHALLENGE_PILLAR[k],
            }
            for k in CHALLENGE_ORDER
        ]

    def _boot_and_verify(self):
        prepared = json.loads((self.root / "Display_unit/.state/suite-prepared.json").read_text())
        if prepared.get("source_fingerprint") != self.source:
            raise RuntimeError("Preparation is stale for these source inputs. Run prepare before presenting live results.")
        with self.lock:
            self.environment = {"status": "STARTING", "reason": "Booting isolated Linux and starting real services", "readiness": {}}
        result = self.vm.start()
        if result.get("preparation", {}).get("artifacts") != prepared.get("guest", {}).get("artifacts"):
            raise RuntimeError("Guest artifact manifest differs from preparation; run prepare again")
        with self.lock:
            self.environment = {"status": "READY" if ready(result) else "DEGRADED", **result}
        return result

    def start_polling(self):
        with self.lock:
            if self._polling:
                return
            self._polling = True
        threading.Thread(target=self._poll_loop, daemon=True).start()

    def _poll_loop(self):
        while not self.closed.wait(10):
            with self.lock:
                status = self.environment.get("status")
            if self.active or self.booting.is_set() or status not in {"READY", "DEGRADED"}:
                continue
            try:
                result = self.vm.invoke("status")
                with self.lock:
                    if self.environment.get("status") in {"READY", "DEGRADED"}:
                        self.environment = {"status": "READY" if ready(result) else "DEGRADED", **result}
            except Exception as error:
                with self.lock:
                    if self.environment.get("status") in {"READY", "DEGRADED"}:
                        self.environment = {"status": "DEGRADED", "reason": str(error), "readiness": {}}

    def probe_vm(self):
        """Non-destructive startup probe for --controller-only mode."""
        try:
            info = self.vm.info()
            if info and info.get("status") == "Running":
                self.vm.verify_isolation()
                result = self.vm.invoke("status")
                with self.lock:
                    self.environment = {"status": "READY" if ready(result) else "DEGRADED", **result}
                self.start_polling()
                return
            reason = "Guest VM is not booted; send boot_vm to start isolated Linux services"
        except Exception as error:
            reason = f"Guest VM unavailable ({error}); send boot_vm after preparing the guest"
        with self.lock:
            self.environment = {"status": "STOPPED", "reason": reason, "readiness": {}}

    def boot(self):
        self.booting.set()
        try:
            self._boot_and_verify()
            self.booting.clear()
            self.start_polling()
        except Exception as e:
            with self.lock:
                self.environment = {"status": "BLOCKED", "reason": str(e), "readiness": {}}
            self.booting.clear()

    def submit(self, command, payload, request_id):
        if self.closed.is_set():
            raise BlockingIOError("Controller is shutting down; the current operation is being preserved")
        if self.booting.is_set():
            raise BlockingIOError("Guest startup is in progress; wait for Environment readiness")
        if command not in ALLOWLISTED_COMMANDS:
            raise ValueError("Command is not allowlisted")
        if not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9-]{8,80}", request_id):
            raise ValueError("request_id is required")
        if command == "scenario" and payload.get("scenario") not in {s["id"] for s in SCENARIOS}:
            raise ValueError("Unknown scenario")
        if command == "challenge" and payload.get("challenge") not in set(CHALLENGE_ORDER):
            raise ValueError("Unknown challenge")
        if command == "challenge_pillar" and payload.get("pillar") not in PILLAR_BY_ID:
            raise ValueError("Unknown pillar")
        parent = None
        if command in {"compare", "proof"} and payload.get("parent_run_id"):
            parent = self.store.snapshot(str(uuid.UUID(payload["parent_run_id"])))
        with self.lock:
            request = json.dumps({"command": command, "payload": payload}, sort_keys=True)
            if request_id in self.requests:
                previous, job_id = self.requests[request_id]
                if previous != request:
                    raise ValueError("request_id was already used for different inputs")
                return self.jobs[job_id]
            if self.active:
                raise BlockingIOError("Another operation is running")
            if len(self.jobs) >= 256:
                oldest = next(iter(self.jobs))
                del self.jobs[oldest]
                self.requests = {k: v for k, v in self.requests.items() if v[1] != oldest}
            kind = "COMPONENT" if command in {"challenge", "challenge_pillar"} else "BRIDGED" if command == "compare" else "LIVE"
            scenario_label = payload.get("scenario") or payload.get("challenge") or payload.get("pillar") or command
            rid = self.store.create(scenario_label, kind)
            if parent:
                self.store.update(
                    rid,
                    parent_run_id=parent.get("parent_run_id") or parent["id"],
                    processes=parent["processes"],
                    edges=parent["edges"],
                )
            jid = str(uuid.uuid4())
            self.jobs[jid] = {"id": jid, "run_id": rid, "command": command, "status": "RUNNING", "started": utc()}
            self.requests[request_id] = (request, jid)
            self.active = jid
            threading.Thread(target=self._perform, args=(jid, command, dict(payload)), daemon=True).start()
            return dict(self.jobs[jid])

    def _event(self, rid, stage, message, **extra):
        return self.store.append(rid, {"stage": stage, "message": message, **extra})

    def _perform(self, jid, command, p):
        rid = self.jobs[jid]["run_id"]
        outcome = "COMPLETED"
        try:
            if command == "boot_vm":
                try:
                    result = self._boot_and_verify()
                except Exception as boot_err:
                    with self.lock:
                        self.environment = {"status": "BLOCKED", "reason": str(boot_err), "readiness": {}}
                    raise
                self.start_polling()
                self._event(
                    rid,
                    "environment",
                    "Isolated guest booted and services started",
                    source="guest-controller",
                    readiness=result.get("readiness", {}),
                )
            elif command == "stop_vm":
                self.vm.stop()
                with self.lock:
                    self.environment = {
                        "status": "STOPPED",
                        "reason": "Guest VM stopped; evidence preserved",
                        "readiness": {},
                    }
                self._event(rid, "environment", "Guest VM stopped; evidence preserved", source="guest-controller")
            elif command == "challenge":
                outcome = self._challenge(rid, p["challenge"])
            elif command == "challenge_pillar":
                pillar = PILLAR_BY_ID[p["pillar"]]
                results = []
                all_passed = True
                for cid in pillar["challenges"]:
                    c_status = self._challenge(rid, cid)
                    results.append({"challenge": cid, "status": c_status})
                    if c_status != "PASSED":
                        all_passed = False
                outcome = "PASSED" if all_passed else "FAILED"
                self._event(
                    rid,
                    "component",
                    f"Completed {pillar['name']} pillar challenges",
                    source="test runner",
                    pillar=pillar["id"],
                    results=results,
                    outcome=outcome,
                )
            elif command == "scenario":
                self._event(rid, "workload", "Starting isolated workload", source="guest-controller")
                data = self.vm.invoke("run", {"recipe": p["scenario"]})
                self._ingest(rid, data)
                if not data.get("readiness", {}).get("signed_ingress"):
                    outcome = "PARTIAL"
                if p["scenario"] == "incident" and not data.get("logs", {}).get("auth"):
                    outcome = "PARTIAL"
                    self._event(rid, "authority", "No correlated authority response captured; incident chain is incomplete.", source="display collector", outcome="UNKNOWN")
            elif command == "compare":
                pid = int(p.get("pid", 0))
                if pid <= 0:
                    raise ValueError("Select a current application process before comparing consequences")
                current = self.vm.invoke("status")
                worker = next((item for item in current.get("processes", []) if item["label"] == "worker"), None)
                if not worker or worker["pid"] != pid:
                    self._event(rid, "assessment", "Dependency model is unknown for this process; select the current disposable worker.", kind="BRIDGED", outcome="UNKNOWN", source="scenario model adapter")
                    outcome = "PARTIAL"
                    return
                data = self.vm.execute([self.vm.lima, "shell", "--workdir=/tmp", "kargus-demo", "--",
                                        "/opt/kargus-demo/bin/kargus_demo_explain", str(pid), "1" if p.get("critical") else "0"])
                model = json.loads(data)
                model["bindings"] = [worker, *[item for item in current.get("processes", []) if item["label"] == "api"]]
                self.store.update(rid, model=model, decisions=model["actions"])
                self._event(rid, "assessment", model["assurance"], source="C++ CounterfactualEvaluator", kind="BRIDGED", model=model["model"])
            elif command == "proof":
                self._event(rid, "basis", "Explicit scenario basis supplied to a separate guest-only proof issuer. The original authority refusal remains unchanged.", kind="BRIDGED", source="scoped-proof harness")
                result = self.vm.invoke("proof", {"mode": p.get("mode", "normal")}, timeout=25)
                self.store.update(rid, effect=result)
                self._event(rid, "admission", "Separate scoped PEP receipt; admission is distinct from the measured effect", source="scoped target PEP",
                            receipt=result.get("minting"), outcome=result.get("minting", {}).get("outcome", "UNKNOWN"))
                self._event(rid, "effect", "Independent cgroup and heartbeat measurements", source="effect observer", result=result,
                            outcome="PASSED" if result.get("passed") else "FAILED")
                recovered = all(result.get(key) for key in ("thawed_observed", "heartbeat_resumed", "same_incarnation"))
                self._event(rid, "recovery", "Independent thaw, progress and incarnation measurements", source="effect observer",
                            outcome="PASSED" if recovered else "FAILED", method=result.get("recovery_method"))
                outcome = "PASSED" if result.get("passed") else "FAILED"
            elif command == "fault":
                result = self.vm.invoke("fault", p)
                with self.lock:
                    self.environment = {"status": "DEGRADED", **result}
                self._event(rid, "recovery", "Named guest service fault applied", source="guest-controller", component=p.get("component"), operation=p.get("operation"))
            elif command == "reset":
                result = self.vm.invoke("reset")
                with self.lock:
                    self.environment = {"status": "READY" if ready(result) else "DEGRADED", **result}
                self._event(rid, "environment", "Disposable services reset; historical runs preserved", source="guest-controller")
            elif command == "refresh":
                result = self.vm.invoke("status")
                with self.lock:
                    self.environment = {"status": "READY" if ready(result) else "DEGRADED", **result}
                self._event(rid, "environment", "Fresh guest state received", source="guest-controller", readiness=result.get("readiness", {}))
            elif command == "upload":
                result = self.vm.invoke("upload", p, timeout=45)
                self._ingest(rid, result)
                self._event(rid, "workload", result["coverage"], source="guest-runner", result=result)
                outcome = "COMPLETED" if result["exit_code"] == 0 else "FAILED"
        except Exception as e:
            outcome = "BLOCKED" if isinstance(e, (RuntimeError, OSError, subprocess.TimeoutExpired)) else "FAILED"
            self._event(rid, "operation", str(e), source="controller", outcome=outcome)
            self.store.update(rid, reason=str(e))
        finally:
            self.store.update(rid, status=outcome, finished=utc())
            try:
                self._seal(rid)
            except Exception as error:
                self.store.update(rid, reason=f"Run retained but packet sealing failed: {error}")
            with self.lock:
                self.jobs[jid].update(status=outcome, finished=utc())
                self.active = None

    def _seal(self, rid):
        """Use the canonical recorder. Sealing is integrity, not research validity."""
        packet = self.state / "packets" / rid
        p13 = self.recorder
        p13.init_root(packet)
        path = p13.new_run(packet, rid, "DEMO-SUITE-01", component="local-demo", scenario=self.store.snapshot(rid)["scenario"])
        record = p13.load_record(path)
        source = self.store.snapshot(rid)
        record["software"].update(commit=self.commit, build_id=self.source, repository="local K-ARGUS checkout")
        record["configuration"].update(configuration_id="guest-only-demo-v1", configuration_hash=self.source)
        record["stimulus"].update(stimulus_id=source["scenario"], safety_scope="Separate local guest; scoped proof has a supplied scenario basis; no release qualification")
        record["timing"].update(start_utc=source["created"], end_utc=source.get("finished"))
        record["status"].update(execution="ABORTED" if source["status"] == "BLOCKED" else "COMPLETED", validity="PENDING")
        record["observations"]["observed"] = [f"demo outcome={source['status']}; source kind={source['kind']}"]
        record["observations"]["unknown"] = ["Research validity and production qualification are not adjudicated by the demonstration."]
        artifact = packet / "artifacts/raw/run.json"
        shutil.copyfile(self.state / "runs" / rid / "run.json", artifact)
        artifact.chmod(0o444)
        p13.atomic_write_json(path, record)
        p13.add_artifact(packet, path, artifact, "raw", "sanitized-terminal-demo-snapshot")
        if source.get("parent_run_id"):
            context_artifact = packet / "artifacts/raw/incident.json"
            write_json(context_artifact, self.store.snapshot(source["parent_run_id"]))
            context_artifact.chmod(0o444)
            p13.add_artifact(packet, path, context_artifact, "raw", "linked-incident-distinct-run-and-provenance")
        sealed = p13.seal_run(packet, path)
        errors = p13.validate_record(sealed, packet)
        if errors:
            raise RuntimeError("; ".join(errors))
        self.store.update(rid, packet={"record_sha256": sealed["integrity"]["record_sha256"], "validity": "PENDING", "tool": "tools/p13_recorder"})

    def packet_errors(self, rid):
        packet = self.state / "packets" / rid
        try:
            record = self.recorder.load_record(packet / "records/runs" / (rid + ".json"))
            return self.recorder.validate_record(record, packet)
        except (OSError, ValueError) as error:
            return [str(error)]

    def _challenge(self, rid, key):
        argv = challenge_command(key, self.root / "Display_unit/.state")
        env = dict(os.environ, CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0", CARGO_TERM_COLOR="never")
        self._event(rid, "component", "Running allowlisted component challenge", source="test runner", challenge=key, command=argv)
        proc = subprocess.run(argv, cwd=self.root, env=env, capture_output=True, timeout=180, check=False)
        output = (proc.stdout + proc.stderr).decode(errors="replace")
        if argv[0] == "cargo":
            counts = re.findall(r"test result:\s*ok\.\s*(\d+) passed;\s*(\d+) failed", output)
            passed = proc.returncode == 0 and any(int(a) > 0 and int(b) == 0 for a, b in counts)
        else:
            passed = proc.returncode == 0 and ("[PASS]" in output or "PASSED" in output) and "[FAIL]" not in output
        status = "PASSED" if passed else "FAILED"
        self._event(
            rid,
            "component",
            "Fresh component result; no native system or release implication",
            source="test runner",
            challenge=key,
            outcome=status,
            exit_code=proc.returncode,
            output=output,
            command=argv,
        )
        return status

    def _ingest(self, rid, data):
        if data.get("collection_attempts"):
            self._event(rid, "workload", "Controlled recipe attempts; bounded native delivery/display may miss records. Repetition does not replace missing evidence.",
                        source="guest-controller", attempts=data["collection_attempts"], kind="BRIDGED")
        with self.lock:
            self.environment = {
                "status": "READY" if ready(data) else "DEGRADED",
                **{k: data[k] for k in ("architecture", "kernel", "boot_id", "services", "processes", "readiness", "network", "host_mounts", "sampled_at", "preparation", "bpf_link", "live_probes") if k in data},
            }
        processes = data.get("processes", [])
        by_pid = {p["pid"]: p for p in processes}
        for observation in data.get("observations", []):
            payloads = observation.get("payload") or {}
            if "Exec" not in payloads:
                continue
            payload = payloads["Exec"]
            anchor = payload.get("anchor") or {}
            pid = anchor.get("host_pid")
            if not pid:
                continue
            by_pid[pid] = {
                "id": "process:" + ":".join(str(anchor.get(k, "unknown")) for k in
                                            ("host_boot_uuid", "cgroup_uuid", "pidfd_birth_nsec", "host_pid", "mnt_ns_id")),
                "pid": pid,
                "label": Path(payload.get("binary_path") or "unknown").name,
                "parent_pid": payload.get("parent_pid"),
                "birth_ns": anchor.get("pidfd_birth_nsec"),
                "boot_id": anchor.get("host_boot_uuid"),
                "cgroup_id": anchor.get("cgroup_uuid"),
                "mount_namespace": anchor.get("mnt_ns_id"),
                "kind": "LIVE",
                "event_id": observation.get("event_id"),
            }
            by_pid[pid]["observed_parent_anchor"] = payload.get("parent_anchor")
        processes = list(by_pid.values())
        edges = []
        ids = {p["pid"]: p["id"] for p in processes}
        for p in processes:
            if p.get("parent_pid") in ids:
                parent_anchor = p.get("observed_parent_anchor") or {}
                parent = by_pid[p["parent_pid"]]
                complete = (
                    parent_anchor.get("pidfd_birth_nsec") == parent.get("birth_ns")
                    and parent_anchor.get("mnt_ns_id") == parent.get("mount_namespace")
                    and parent_anchor.get("host_boot_uuid") == parent.get("boot_id")
                )
                edges.append({
                    "from": ids[p["parent_pid"]],
                    "to": p["id"],
                    "kind": "LIVE",
                    "relationship": "OBSERVED" if complete else "INFERRED",
                    "type": "observed parent anchor" if complete else "observed parent PID; complete identity unresolved",
                })
        labels = {p["label"]: p["id"] for p in processes}
        for a, b in (("api", "worker"), ("api", "store")):
            if a in labels and b in labels:
                edges.append({"from": labels[a], "to": labels[b], "type": "declared application dependency", "kind": "BRIDGED"})
        assess_log = (data.get("logs") or {}).get("assess", "")
        structured_observations = _build_structured_observations(data.get("observations", []), assess_log)
        self.store.update(rid, processes=processes, edges=edges, structured_observations=structured_observations)
        for item in data.get("workload_outcomes", []):
            self._event(rid, "workload", item["operation"], source="workload observer", outcome=item["outcome"], details=item)
        for observation in data.get("observations", []):
            self._event(rid, "observation", "Native broker display copy; signed acceptance is a separate source", source="kargus-obs", details=observation,
                        correlation={"event_id": observation.get("event_id")})
        for name, text in (data.get("logs") or {}).items():
            for line in text.splitlines():
                event_ids = re.findall(r"ev(?:2)?-[A-Za-z0-9-]+", line)
                proposal = re.search(r'(?:ActionProposalObject |proposal_id=")([^\s"]+)', line)
                stage = "evidence" if name == "assess" and "[VERIFIED_INGEST]" in line else {"obs": "evidence", "assess": "assessment", "auth": "authority", "pep": "admission"}[name]
                self._event(
                    rid,
                    stage,
                    f"Captured {name} source log",
                    source=f"kargus-{name}",
                    output=line,
                    correlation={
                        "event_id": event_ids[0] if event_ids else None,
                        "proposal_id": proposal.group(1) if proposal else None,
                        "evidence_id": None,
                        "missing": "Any absent identifier was not emitted by this source",
                    },
                )
        if not data.get("observations"):
            self._event(rid, "observation", "No display samples captured in the bounded journal window; coverage is unknown", source="display collector", outcome="UNKNOWN")

    def prepare(self, progress):
        progress("Building host component proofs offline")
        host_build = self.root / "Display_unit/.state/cpp-build"
        commands = [
            ["cargo", "test", "--offline", "--locked", "--workspace", "--no-run"],
            ["cargo", "build", "--offline", "--locked", "-p", "kargus-crypto"],
            ["cmake", "-S", "services/kargus-assess", "-B", str(host_build), "-DCMAKE_BUILD_TYPE=Release",
             f"-DKARGUS_CRYPTO_LIB={self.root}/target/debug/libkargus_crypto.a"],
            ["cmake", "--build", str(host_build), "--target", "kargus_c07_b02_tests", "kargus_counterfactual_tests", "kargus_c08_b04_tests", "kargus_b0_tests", "-j", "2"],
        ]
        for argv in commands:
            progress("Preparing " + " ".join(argv[:6]))
            proc = subprocess.run(argv, cwd=self.root, capture_output=True, timeout=1200, check=False)
            output = redact((proc.stdout + proc.stderr).decode(errors="replace"))
            if proc.returncode:
                raise RuntimeError(output)
        source = fingerprint(self.root)
        result = self.vm.prepare(source, progress)
        result.update(prepared_at=utc(), commit=revision(self.root))
        write_json(self.root / "Display_unit/.state/suite-prepared.json", result)
        return result

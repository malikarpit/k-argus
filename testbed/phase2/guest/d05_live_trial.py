#!/usr/bin/env python3
"""Run one fixed, bounded D05/M1 workload behind a live systemd cgroup gate.

This is a local prototype helper, not an upload runner or security authority.
Invoke as root in the kargus-demo network namespace. It accepts fixed benign,
incident and mmap-coverage recipes and retains bounded logs and a receipt.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import selectors
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid

STATE = Path("/var/lib/kargus-demo/d05-trials")
NETNS = Path("/run/netns/kargus-demo")
FIXTURE = Path("/opt/kargus-demo/d05_controlled_workload.py")
PYTHON = Path("/usr/bin/python3")
MAX_LOG = 16_000
TRIAL_DEADLINE = 36
UNIT_PREFIX = "kargus-d05-"


def unit_argv(name: str, recipe: str, workspace: Path, port: int, gate: Path) -> list[str]:
    """Return a fixed systemd command; only recipe and private run paths vary."""
    if (recipe not in {"benign", "incident", "coverage"} or
            not re.fullmatch(r"kargus-d05-[0-9a-f]{32}", name) or
            not workspace.is_absolute() or not gate.is_absolute() or not 1 <= port <= 65535):
        raise ValueError("unsupported D05 trial")
    props = ("RuntimeMaxSec=30s", "TimeoutStopSec=2s", "KillMode=control-group",
             "MemoryMax=128M", "TasksMax=64", "CPUQuota=50%", "NoNewPrivileges=true",
             "CapabilityBoundingSet=", "AmbientCapabilities=", "ProtectSystem=strict",
             "ProtectHome=true", "ProtectProc=invisible", "PrivateTmp=true",
             f"NetworkNamespacePath={NETNS}", f"ReadOnlyPaths={workspace}",
             "InaccessiblePaths=/var/tmp /run/kargus-demo /var/lib/kargus-demo/auth "
             "/var/lib/kargus-demo/proof-authority /var/lib/kargus-demo/obs")
    args = ["systemd-run", "--quiet", "--wait", "--pipe", f"--unit={name}",
            f"--uid={pwd.getpwnam('_kd_work').pw_uid}"]
    args.extend(f"--property={item}" for item in props)
    args.extend((str(PYTHON), str(Path(__file__).resolve()), "--gate", recipe,
                 str(workspace), str(port), str(gate)))
    return args


def _command(argv: list[str], timeout: float = 2) -> str:
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"{Path(argv[0]).name} failed: {result.returncode}")
    return result.stdout.decode("utf-8", "strict").strip()


def _properties(name: str) -> dict[str, str]:
    raw = _command(["systemctl", "show", name, "--no-page", "--property=LoadState,ActiveState,SubState,MainPID,InvocationID,ControlGroup,MemoryMax,TasksMax,CPUQuotaPerSecUSec,RuntimeMaxUSec,KillMode"])
    return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)


def _process(pid: int) -> dict[str, object]:
    proc = Path(f"/proc/{pid}")
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
    cgroup = next(line[3:] for line in (proc / "cgroup").read_text().splitlines() if line.startswith("0::"))
    stat_fields = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
    return {"pid": pid, "start_ticks": int(stat_fields[19]),
            "uid": int(status["Uid"].split()[1]), "gid": int(status["Gid"].split()[1]),
            "cap_eff": status["CapEff"].strip(),
            "no_new_privs": int(status["NoNewPrivs"].strip()), "cgroup": cgroup,
            "netns_inode": (proc / "ns/net").stat().st_ino,
            "parent_pid": int(stat_fields[1]),
            "host_boot_uuid": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "cgroup_id": (Path("/sys/fs/cgroup") / cgroup.lstrip("/")).stat().st_ino,
            "mount_namespace": (proc / "ns/mnt").stat().st_ino,
            "clock_tick_hz": os.sysconf("SC_CLK_TCK")}


def _marker_snapshot(path: Path, uid: int, expected: dict[str, int] | None = None) -> dict[str, object]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        identity = {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
                    "mode": stat.S_IMODE(info.st_mode), "links": info.st_nlink}
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or
                stat.S_IMODE(info.st_mode) != 0o400 or info.st_nlink != 1 or
                (expected is not None and identity != expected)):
            raise RuntimeError("disposable marker identity changed")
        content = os.read(fd, 33)
        if content != b"untouched":
            raise RuntimeError("disposable marker content changed")
        return {"identity": identity, "sha256": hashlib.sha256(content).hexdigest()}
    finally:
        os.close(fd)


def _heartbeat(path: Path, uid: int) -> tuple[str, int]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > 64:
            raise RuntimeError("bystander heartbeat is not a bounded regular file")
        raw = os.read(fd, 65).decode("ascii", "strict").strip()
        if not raw.isdecimal():
            raise RuntimeError("bystander heartbeat is not a decimal counter")
        count = int(raw)
        if count < 1:
            raise RuntimeError("bystander heartbeat counter is invalid")
        return raw, count
    finally:
        os.close(fd)


def _check_transit_directory(path: Path, owner_uid: int) -> None:
    info = path.stat(follow_symlinks=False)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner_uid or
            stat.S_IMODE(info.st_mode) != 0o711):
        raise RuntimeError("path ancestor must be owner-controlled and traverse-only")


def _cgroup_snapshot(control_group: str) -> dict[str, object]:
    root = Path("/sys/fs/cgroup") / control_group.lstrip("/")
    if not root.is_dir() or root.is_symlink():
        raise RuntimeError("owned cgroup is unavailable")
    procs: list[int] = []
    nested: list[str] = []
    for parent, dirs, files in os.walk(root, followlinks=False):
        base = Path(parent)
        if base != root:
            nested.append(str(base.relative_to(root)))
        if "cgroup.procs" in files:
            procs.extend(int(item) for item in (base / "cgroup.procs").read_text().split())
    return {"path": str(root), "inode": root.stat().st_ino, "processes": sorted(procs),
            "nested_cgroups": sorted(nested), "memory_max": (root / "memory.max").read_text().strip(),
            "pids_max": (root / "pids.max").read_text().strip(),
            "cpu_max": (root / "cpu.max").read_text().strip()}


def _terminal(name: str, invocation: str, gate: dict[str, object]) -> dict[str, object]:
    props = _properties(name)
    original = gate["unit"]
    if props.get("LoadState") == "not-found":
        group = str(original["ControlGroup"])
        path = Path("/sys/fs/cgroup") / group.lstrip("/")
        return {"unit_terminal": True, "unit_unloaded": True, "processes": [],
                "nested_cgroups": [], "cgroup_absent": not path.exists()}
    if (props.get("InvocationID") != invocation or props.get("ActiveState") != "inactive" or
            props.get("SubState") != "dead"):
        raise RuntimeError("systemd unit did not reach its original terminal invocation")
    group = props.get("ControlGroup") or str(original["ControlGroup"])
    path = Path("/sys/fs/cgroup") / group.lstrip("/")
    if not path.exists():
        return {"unit_terminal": True, "processes": [], "nested_cgroups": [], "cgroup_absent": True}
    snapshot = _cgroup_snapshot(group)
    snapshot["unit_terminal"] = True
    return snapshot


def _check_gate(pid: int, props: dict[str, str], netns_inode: int, workload_uid: int,
                name: str) -> dict[str, object]:
    if props.get("ActiveState") != "active" or props.get("KillMode") != "control-group":
        raise RuntimeError("unit is not active with control-group cleanup")
    if (int(props.get("MainPID", "0")) != pid or not props.get("InvocationID") or
            props.get("ControlGroup") != f"/system.slice/{name}.service"):
        raise RuntimeError("gate identity does not match systemd invocation")
    cg = _cgroup_snapshot(props.get("ControlGroup", ""))
    process = _process(pid)
    if (process["uid"] != workload_uid or process["cap_eff"] != "0000000000000000" or
            process["no_new_privs"] != 1 or process["cgroup"] != props["ControlGroup"] or
            process["netns_inode"] != netns_inode or cg["processes"] != [pid] or
            cg["nested_cgroups"] or cg["memory_max"] != "134217728" or
            cg["pids_max"] != "64" or cg["cpu_max"].split() != ["50000", "100000"] or
            props.get("MemoryMax") != "134217728" or props.get("TasksMax") != "64" or
            props.get("RuntimeMaxUSec") not in {"30s", "30000000"}):
        raise RuntimeError("independent unit, cgroup, identity, or limit readback failed")
    return {"process": process, "unit": props, "cgroup": cg}


def _drain(selector, streams, logs, totals) -> None:
    for key, _ in selector.select(0):
        chunk = os.read(key.fd, 4096)
        if not chunk:
            selector.unregister(key.fileobj)
            continue
        label = streams[key.fd]
        totals[label] += len(chunk)
        room = max(0, MAX_LOG - len(logs[label]))
        logs[label].extend(chunk[:room])


def _gate(recipe: str, workspace: str, port: int, gate_socket: str) -> int:
    if recipe not in {"benign", "incident", "coverage"}:
        return 64
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(8)
    try:
        client.connect(gate_socket)
        client.sendall(f"READY {os.getpid()}\n".encode("ascii"))
        if client.recv(8) != b"GO\n":
            return 77
    except OSError:
        return 77
    finally:
        client.close()
    os.execv(str(PYTHON), [str(PYTHON), str(FIXTURE), recipe, workspace, str(port)])
    return 127


class Sink:
    def __init__(self) -> None:
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.server.settimeout(0.1)
        self.port = self.server.getsockname()[1]
        self.messages: list[dict[str, object]] = []
        self.errors: list[str] = []
        self.expected_cgroup = None
        self.expected_uid = None
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def witness(self, message: dict[str, object]) -> dict[str, object]:
        """Read the claimed live process independently while it waits for ACK."""
        pid = message.get("pid")
        if type(pid) is not int or pid <= 0 or self.expected_cgroup is None:
            raise ValueError("sink has no admitted process scope")
        fd = os.pidfd_open(pid)
        try:
            observed = _process(pid)
            alive = dict(line.split(":", 1) for line in
                         Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines() if ":" in line)
            if (int(alive.get("Pid", "-1")) != pid or
                    observed["cgroup"] != self.expected_cgroup or
                    observed["uid"] != self.expected_uid or
                    observed["parent_pid"] != message.get("ppid")):
                raise ValueError("sink process does not match the owned live scope")
            observed["pidfd_alive_at_readback"] = True
            return observed
        finally:
            os.close(fd)

    def _serve(self) -> None:
        deadline = time.monotonic() + 32
        while not self.stop.is_set() and time.monotonic() < deadline:
            try:
                peer, _ = self.server.accept()
            except TimeoutError:
                continue
            except OSError:
                if self.stop.is_set():
                    return
                raise
            with peer:
                peer.settimeout(1)
                data = bytearray()
                while len(data) <= 1024 and not data.endswith(b"\n"):
                    part = peer.recv(256)
                    if not part:
                        break
                    data.extend(part)
                if len(data) <= 1024 and data.endswith(b"\n"):
                    try:
                        message = json.loads(data)
                        message["process_witness"] = self.witness(message)
                        self.messages.append(message)
                        peer.sendall(b"K")
                    except (ValueError, OSError):
                        self.errors.append("SINK_PROCESS_WITNESS_REFUSED")
                else:
                    peer.sendall(b"N")

    def close(self) -> None:
        self.stop.set()
        self.server.close()
        self.thread.join(timeout=1)
        if self.thread.is_alive():
            raise RuntimeError("owned sink did not stop")


def _trial(recipe: str) -> dict[str, object]:
    if recipe not in {"benign", "incident", "coverage"}:
        raise ValueError("only benign and incident recipes are supported")
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("D05 live trial requires Linux guest root")
    if not NETNS.exists() or os.stat(NETNS).st_ino != os.stat("/proc/self/ns/net").st_ino:
        raise RuntimeError("invoke inside the fixed kargus-demo loopback namespace")
    for service in ("kargus-demo-obs.service", "kargus-demo-assess.service",
                    "kargus-demo-auth.service", "kargus-demo-pep.service",
                    "kargus-demo-proof-pep.service", "kargus-demo-api.service",
                    "kargus-demo-worker.service", "kargus-demo-store.service"):
        if _command(["systemctl", "is-active", "--quiet", service]) != "":
            raise RuntimeError("D04 observation/assessment/authority/PEP stack is not active")
    if _command(["ip", "route", "show", "default"]):
        raise RuntimeError("the fixed demo network namespace has an external default route")
    workload_uid = pwd.getpwnam("_kd_work").pw_uid
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    STATE.chmod(0o711)
    _check_transit_directory(STATE, 0)
    started = time.time_ns()
    run_id = uuid.uuid4().hex
    name = UNIT_PREFIX + run_id
    run_dir = STATE / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    run_dir.chmod(0o711)
    _check_transit_directory(run_dir, 0)
    workspace = run_dir / "workspace"
    workspace.mkdir(mode=0o700)
    os.chown(workspace, workload_uid, pwd.getpwnam("_kd_work").pw_gid)
    marker = workspace / "marker"
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as output:
        output.write(b"untouched")
        output.flush()
        os.fsync(output.fileno())
    os.chown(marker, workload_uid, pwd.getpwnam("_kd_work").pw_gid)
    marker_before = _marker_snapshot(marker, workload_uid)
    fixture_stat = FIXTURE.stat(follow_symlinks=False)
    if not stat.S_ISREG(fixture_stat.st_mode) or fixture_stat.st_uid != 0 or fixture_stat.st_nlink != 1:
        raise RuntimeError("fixed workload fixture is not a root-owned regular file")
    fixture_hash = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    ready_path = run_dir / "gate.sock"
    ready = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ready.bind(str(ready_path))
    ready.listen(1)
    ready.settimeout(8)
    os.chmod(ready_path, 0o666)
    sink = Sink()
    runner = None
    selector = selectors.DefaultSelector()
    logs = {"stdout": bytearray(), "stderr": bytearray()}
    totals = {"stdout": 0, "stderr": 0}
    invocation = None
    preflight: dict[str, object] = {}
    terminal: dict[str, object] = {}
    workload: dict[str, object] = {}
    initial_heartbeat = ""
    final_heartbeat = ""
    marker_after: dict[str, object] = {}
    bystander_identity: dict[str, object] = {}
    bystander_kept_live = False
    error = None
    status = "PARTIAL_OR_UNKNOWN_EFFECT"
    try:
        deadline = time.monotonic() + TRIAL_DEADLINE
        bystander_props = _properties("kargus-demo-worker.service")
        bystander_pid = int(bystander_props.get("MainPID", "0"))
        bystander_identity = _process(bystander_pid)
        heartbeat_path = STATE.parent / "workload/heartbeat"
        initial_heartbeat, heartbeat_count = _heartbeat(heartbeat_path, workload_uid)
        if (bystander_props.get("ActiveState") != "active" or not bystander_pid or
                bystander_identity["uid"] != workload_uid):
            raise RuntimeError("D04 worker bystander is not independently live")
        if os.stat(NETNS).st_ino != os.stat("/proc/self/ns/net").st_ino:
            raise RuntimeError("trial network namespace changed")
        runner = subprocess.Popen(unit_argv(name, recipe, workspace, sink.port, ready_path),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, close_fds=True)
        for label, stream in (("stdout", runner.stdout), ("stderr", runner.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        conn, _ = ready.accept()
        with conn:
            conn.settimeout(2)
            peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            peer_pid, peer_uid, _ = struct.unpack("3i", peer)
            ready_msg = conn.recv(128).decode("ascii", "strict").strip().split()
            if len(ready_msg) != 2 or ready_msg[0] != "READY" or int(ready_msg[1]) != peer_pid or peer_uid != workload_uid:
                raise RuntimeError("gate peer identity mismatch")
            props = _properties(name)
            invocation = props.get("InvocationID")
            preflight = {"process": _process(peer_pid), "unit": props,
                         "cgroup": _cgroup_snapshot(props["ControlGroup"])}
            preflight = _check_gate(peer_pid, props, os.stat(NETNS).st_ino, workload_uid, name)
            preflight["gate_peer_uid"] = peer_uid
            preflight["netns_inode"] = os.stat(NETNS).st_ino
            sink.expected_cgroup = props["ControlGroup"]
            sink.expected_uid = workload_uid
            preflight["release_boottime_ns"] = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            conn.sendall(b"GO\n")
        while runner.poll() is None and time.monotonic() < deadline:
            _drain(selector, {runner.stdout.fileno(): "stdout", runner.stderr.fileno(): "stderr"}, logs, totals)
            time.sleep(0.01)
        if runner.poll() is None:
            raise RuntimeError("trial exceeded external 36 second deadline")
        while selector.get_map() and time.monotonic() < deadline:
            _drain(selector, {runner.stdout.fileno(): "stdout", runner.stderr.fileno(): "stderr"}, logs, totals)
            if selector.get_map():
                time.sleep(0.01)
        if selector.get_map():
            raise RuntimeError("workload output remained open at the external deadline")
        logs["stdout"].decode("utf-8", "strict")
        workload = json.loads(logs["stdout"])
        if invocation is None:
            raise RuntimeError("systemd invocation identity was not captured")
        terminal = _terminal(name, invocation, preflight)
        time.sleep(0.12)
        final_heartbeat, final_count = _heartbeat(heartbeat_path, workload_uid)
        marker_after = _marker_snapshot(marker, workload_uid, marker_before["identity"])
        fixture_after = FIXTURE.stat(follow_symlinks=False)
        if (fixture_after.st_dev != fixture_stat.st_dev or fixture_after.st_ino != fixture_stat.st_ino or
                fixture_after.st_uid != fixture_stat.st_uid or fixture_after.st_nlink != fixture_stat.st_nlink or
                hashlib.sha256(FIXTURE.read_bytes()).hexdigest() != fixture_hash):
            raise RuntimeError("fixed workload fixture changed during the trial")
        bystander_after = _process(bystander_pid)
        bystander_final = _properties("kargus-demo-worker.service")
        if (final_count <= heartbeat_count or
                bystander_after["start_ticks"] != bystander_identity["start_ticks"] or
                bystander_after["cgroup"] == preflight["unit"]["ControlGroup"] or
                bystander_final.get("ActiveState") != "active" or
                int(bystander_final.get("MainPID", "0")) != bystander_pid):
            raise RuntimeError("owned bystander stopped or did not progress")
        bystander_kept_live = True
        if marker_after["sha256"] != marker_before["sha256"]:
            raise RuntimeError("disposable marker changed")
        if (runner.returncode != 0 or workload.get("recipe") != recipe or
                workload.get("outcome") == "PARTIAL_OR_UNKNOWN_EFFECT" or not sink.messages or
                len(sink.messages) != 1 or sink.errors or
                terminal["processes"] or terminal["nested_cgroups"] or
                not terminal.get("unit_terminal") or terminal.get("cgroup_absent") is False or
                any(total > MAX_LOG for total in totals.values())):
            raise RuntimeError("trial outcome, bounded logs, sink, or terminal cleanup failed")
        message = sink.messages[0]
        if recipe in {"benign", "coverage"}:
            if message.get("pid") != workload.get("pid") or message.get("ppid") != workload.get("ppid"):
                raise RuntimeError("benign loopback request does not match the workload process")
        else:
            child = json.loads(workload.get("child_output", "{}"))
            if child.get("pid") != message.get("pid") or child.get("ppid") != workload.get("pid"):
                raise RuntimeError("incident loopback request does not match the declared child")
        status = "PASS_D05_M1_SCENARIO"
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired, KeyError, json.JSONDecodeError) as exc:
        error = type(exc).__name__
    finally:
        # Stop only the exact invocation observed before gate release. A name
        # match alone is never enough to signal a systemd unit.
        if runner is not None and runner.poll() is None and invocation:
            try:
                current = _properties(name)
                if current.get("InvocationID") == invocation and current.get("ActiveState") == "active":
                    _command(["systemctl", "stop", name], timeout=4)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                status = "PARTIAL_OR_UNKNOWN_EFFECT"
        if runner is not None and runner.poll() is None:
            runner.kill()
            runner.wait(timeout=2)
        # Preserve a terminal proof even when an earlier scenario assertion failed.
        if invocation:
            try:
                terminal = _terminal(name, invocation, preflight)
            except (OSError, RuntimeError, subprocess.TimeoutExpired, KeyError):
                terminal = {"readback_error": True}
        selector.close()
        if runner is not None:
            for stream in (runner.stdout, runner.stderr):
                if stream:
                    stream.close()
        sink.close()
        ready.close()
        ready_path.unlink(missing_ok=True)
        for label, data in logs.items():
            fd = os.open(run_dir / f"{label}.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
        if (status == "PASS_D05_M1_SCENARIO" and
                (not terminal or terminal.get("processes") or terminal.get("nested_cgroups") or
                 terminal.get("cgroup_absent") is False)):
            status = "PARTIAL_OR_UNKNOWN_EFFECT"
            error = error or "cleanup_unverified"
        receipt = {"schema": "kargus.d05.live-trial.v1", "status": status, "run_id": run_id,
                   "recipe": recipe, "started_ns": started, "ended_ns": time.time_ns(),
                   "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                   "invocation_id": invocation, "preflight": preflight,
                   "fixture_sha256": fixture_hash,
                   "helper_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   "command": unit_argv(name, recipe, workspace, sink.port, ready_path),
                   "terminal_cgroup": terminal,
                   "bystander": {"identity": bystander_identity,
                                 "heartbeat_before": initial_heartbeat,
                                 "heartbeat_after": final_heartbeat,
                                 "kept_live": bystander_kept_live},
                   "sink": {"address": "127.0.0.1", "port": sink.port,
                            "messages": sink.messages, "errors": sink.errors},
                   "marker_before": marker_before, "marker_after": marker_after,
                   "workload": workload, "error": error,
                   "stdout_bytes": totals["stdout"], "stderr_bytes": totals["stderr"],
                   "stdout_sha256": hashlib.sha256(logs["stdout"]).hexdigest(),
                   "stderr_sha256": hashlib.sha256(logs["stderr"]).hexdigest()}
        fd = os.open(run_dir / "receipt.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as output:
            json.dump(receipt, output, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        directory_fd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    if status != "PASS_D05_M1_SCENARIO":
        raise RuntimeError(f"trial incomplete; retained receipt: {run_dir / 'receipt.json'}")
    return {"schema": "kargus.d05.live-trial.v1", "status": status, "run_id": run_id,
            "recipe": recipe, "receipt": str(run_dir / "receipt.json"),
            "stdout_sha256": hashlib.sha256(logs["stdout"]).hexdigest(),
            "stderr_sha256": hashlib.sha256(logs["stderr"]).hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("recipe", nargs="?", choices=("benign", "incident", "coverage"))
    parser.add_argument("--gate", nargs=4, metavar=("RECIPE", "WORKSPACE", "PORT", "SOCKET"))
    args = parser.parse_args()
    if args.gate:
        return _gate(args.gate[0], args.gate[1], int(args.gate[2]), args.gate[3])
    if args.recipe not in {"benign", "incident", "coverage"}:
        parser.error("one fixed recipe is required")
    result = _trial(args.recipe)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired, KeyError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "PARTIAL_OR_UNKNOWN_EFFECT", "error": type(exc).__name__}), file=sys.stderr)
        sys.exit(1)

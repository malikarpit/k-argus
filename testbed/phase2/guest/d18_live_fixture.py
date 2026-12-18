"""Run-owned guest fixture for the D18 normal AUTH delivery checkpoint.

Only an isolated guest's root supervisor may use this fixture. It mutates the
already witnessed disposable child for negative cases, never the token or its
signatures. The relay runs as the existing AUTH UID with zero added authority.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import threading
import time

from . import d05_live_trial as guest
from . import d18_live_delivery as delivery

MUTATIONS = ("target-exit", "target-restart", "target-move")
CASES = (*delivery.MODES, *MUTATIONS, "local-veto")


def snapshot_target(root, target):
    scope = json.loads((root / "scope.json").read_text())
    child = scope["processes"][1]
    before = guest._process(child["pid"])
    if (target["target_pid"] != child["pid"] or
            str(target["target_cgroup"]) != str(scope["cgroup"]["inode"]) or
            target["target_birth_ns"] * child["clock_tick_hz"] // 1_000_000_000 != child["start_ticks"] or
            before != child):
        raise ValueError("delivery target differs from the current witnessed child")
    return scope, child


def apply_change(root, target, scenario, handles):
    scope, child = snapshot_target(root, target)
    handle = os.pidfd_open(child["pid"])
    handles.append(handle)
    # Pin first and recheck, so the original numeric PID is never mutation authority.
    if guest._process(child["pid"]) != child:
        raise ValueError("target changed after pidfd acquisition")
    observed = {"scenario": scenario, "before": child}
    if scenario == "target-exit":
        signal.pidfd_send_signal(handle, signal.SIGTERM)
        if not select.select([handle], [], [], 2)[0]:
            raise TimeoutError("owned child did not exit before delivery")
        observed["old_pidfd_exited"] = True
    elif scenario == "target-restart":
        unit = "kargus-d17-" + root.name
        guest._command(["systemctl", "restart", unit], timeout=3)
        props = guest._properties(unit)
        new_pid = int(props.get("MainPID", "0"))
        if (props.get("ActiveState") != "active" or new_pid <= 1 or
                new_pid in [row["pid"] for row in scope["processes"]] or
                not select.select([handle], [], [], 1)[0]):
            raise ValueError("owned unit did not reach a distinct incarnation")
        deadline = time.monotonic() + 1
        while True:
            replacement = guest._process(new_pid)
            # systemctl restart can return while MainPID is still the privileged
            # launcher. Wait for its final unprivileged workload incarnation.
            if (replacement["uid"] == child["uid"] and replacement["gid"] == child["gid"] and
                    replacement["no_new_privs"] == 1 and replacement["cap_eff"] == "0000000000000000"):
                if guest._process(new_pid) == replacement:
                    break
            if time.monotonic() >= deadline:
                raise TimeoutError("replacement workload did not finish its UID/namespace transition")
            time.sleep(0.005)
        observed["replacement_parent"] = replacement
        observed["old_pidfd_exited"] = True
    elif scenario == "target-move":
        leaf = Path("/sys/fs/cgroup/system.slice") / ("kargus-d18-moved-" + root.name)
        leaf.mkdir()
        directory = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        handles.append((leaf, directory, handle, child["pid"]))
        fd = os.open("cgroup.procs", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            payload = str(child["pid"]).encode()
            if os.write(fd, payload) != len(payload):
                raise OSError("partial owned-child migration")
        finally:
            os.close(fd)
        after = guest._process(child["pid"])
        if (after["cgroup"] != "/system.slice/" + leaf.name or
                after["start_ticks"] != child["start_ticks"] or after["uid"] != child["uid"]):
            raise ValueError("owned child migration differed from the intended scope")
        observed["after"] = after
        observed["moved_inode"] = os.fstat(directory).st_ino
    else:
        raise ValueError("unsupported root mutation")
    return observed


def cleanup_handles(handles):
    errors = []
    for item in reversed(handles):
        try:
            if isinstance(item, tuple):
                leaf, directory, pidfd, pid = item
                if leaf.stat().st_ino != os.fstat(directory).st_ino:
                    raise ValueError("moved leaf identity changed")
                members = (leaf / "cgroup.procs").read_text().split()
                if any(int(member) != pid for member in members):
                    raise ValueError("unowned member in disposable moved leaf")
                if not select.select([pidfd], [], [], 0)[0]:
                    signal.pidfd_send_signal(pidfd, signal.SIGTERM)
                    if not select.select([pidfd], [], [], 2)[0]:
                        raise TimeoutError("moved child cleanup timed out")
                leaf.rmdir()
            else:
                os.close(item)
        except Exception as exc:
            errors.append(str(exc))
        finally:
            if isinstance(item, tuple):
                os.close(item[1])
    if errors:
        raise RuntimeError("D18 fixture cleanup incomplete: " + "; ".join(errors))


def post_delivery_state(change, reply):
    if change["scenario"] == "target-restart":
        expected = change["replacement_parent"]
    elif change["scenario"] == "target-move":
        expected = change["after"]
    else:
        return {"scenario": change["scenario"], "reply": reply,
                "old_pidfd_exited": change["old_pidfd_exited"],
                "observed_boottime_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)}
    actual = guest._process(expected["pid"])
    if actual != expected:
        raise ValueError("post-delivery replacement/moved process changed")
    leaf = Path("/sys/fs/cgroup") / actual["cgroup"].lstrip("/")
    directory = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(directory).st_ino != actual["cgroup_id"]:
            raise ValueError("post-delivery leaf inode changed")
        values = {}
        for name in ("cgroup.freeze", "cgroup.events"):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                values[name] = os.read(fd, 512).decode().strip()
            finally:
                os.close(fd)
        if values["cgroup.freeze"] != "0" or "frozen 0" not in values["cgroup.events"].splitlines():
            raise ValueError("post-delivery replacement/moved leaf is frozen or unknown")
        return {"scenario": change["scenario"], "reply": reply, "process": actual,
                "inode": os.fstat(directory).st_ino, "kernel_state": values,
                "observed_boottime_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)}
    finally:
        os.close(directory)


def finish_handles(root, thread, handles):
    if thread is not None and thread.is_alive():
        # The worker still owns this list. Do not close or act on its handles
        # concurrently; preserve the known scope for the outer guest supervisor.
        with (root / "fixture-cleanup.json").open("x") as output:
            os.chmod(output.fileno(), 0o600)
            json.dump({"restored": False, "reason": "mutation worker remains active",
                       "scope": str(root / "scope.json"),
                       "possible_moved_leaf": "/sys/fs/cgroup/system.slice/kargus-d18-moved-" + root.name}, output)
        raise RuntimeError("mutation worker remains active; outer reconciliation required")
    cleanup_handles(handles)


def stop_relay(relay):
    """Stop and reap the owned runuser session, including any relay child."""
    def group_exists():
        try:
            os.killpg(relay.pid, 0)
            return True
        except ProcessLookupError:
            return False
    if group_exists():
        os.killpg(relay.pid, signal.SIGTERM)
    try:
        relay.wait(timeout=2)
    except subprocess.TimeoutExpired:
        if group_exists():
            os.killpg(relay.pid, signal.SIGKILL)
        relay.wait(timeout=2)
    deadline = time.monotonic() + 2
    while group_exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    if group_exists():
        os.killpg(relay.pid, signal.SIGKILL)
        raise RuntimeError("owned relay session did not disappear; outer reconciliation required")


@contextmanager
def checkpoint(root, source, environment, scenario, auth_uid, auth_gid):
    if os.geteuid() != 0 or sys.platform != "linux" or scenario not in CASES:
        raise RuntimeError("D18 checkpoint requires the isolated Linux root supervisor")
    mode = scenario if scenario in delivery.MODES else "normal"
    gate_path = root / "delivery-gate.sock"
    listener, thread, relay = None, None, None
    errors, handles = [], []
    stopped = threading.Event()
    gate_identity = None
    try:
        if scenario in MUTATIONS:
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(gate_path))
            os.chown(gate_path, 0, auth_gid)
            os.chmod(gate_path, 0o660)
            gate_identity = gate_path.stat()
            listener.listen(1)
            listener.settimeout(0.1)
            def serve_gate():
                try:
                    accept_deadline = time.monotonic() + 12
                    while not stopped.is_set():
                        if time.monotonic() >= accept_deadline:
                            raise TimeoutError("root gate did not receive the delivery request")
                        try:
                            connection, _ = listener.accept()
                            break
                        except socket.timeout:
                            continue
                    else:
                        return
                    with connection:
                        deadline = time.monotonic() + 4
                        if delivery.peer_uid(connection) != auth_uid:
                            raise PermissionError("root gate client is not the enrolled AUTH relay")
                        target = json.loads(delivery.receive_frame(connection, deadline))
                        change = apply_change(root, target, scenario, handles)
                        with (root / "target-mutation.json").open("x") as output:
                            os.chmod(output.fileno(), 0o600)
                            json.dump(change, output, sort_keys=True)
                        delivery.send_frame(connection, b"DELIVER", deadline)
                        reply = json.loads(delivery.receive_frame(connection, deadline))
                        observation = post_delivery_state(change, reply)
                        with (root / "post-delivery-observation.json").open("x") as output:
                            os.chmod(output.fileno(), 0o600)
                            json.dump(observation, output, sort_keys=True)
                        delivery.send_frame(connection, b"OBSERVED", deadline)
                except Exception as exc:
                    errors.append(str(exc))
            thread = threading.Thread(target=serve_gate, daemon=True)
            thread.start()
        args = ["runuser", "-u", "_kd_auth", "--", "/usr/bin/env",
                "PYTHONPATH=" + environment["PYTHONPATH"],
                "PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=python", "PYTHONDONTWRITEBYTECODE=1",
                "/usr/bin/python3", "-m", "testbed.phase2.guest.d18_live_delivery",
                str(root / "delivery/pep.sock"), "/run/kargus-demo/normal-pep/pep.sock",
                str(source), mode]
        if listener is not None:
            args.extend(("--gate", str(gate_path)))
        with (root / "delivery.stdout").open("xb") as out, (root / "delivery.stderr").open("xb") as err:
            relay = subprocess.Popen(args, cwd=source, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                     start_new_session=True)
        deadline = time.monotonic() + 5
        while not (root / "delivery/pep.sock").is_socket():
            if relay.poll() is not None:
                raise RuntimeError("delivery checkpoint exited before readiness")
            if time.monotonic() >= deadline:
                raise TimeoutError("delivery checkpoint socket did not become ready")
            time.sleep(0.01)
        yield
        if relay.wait(timeout=5) != 0:
            raise RuntimeError("delivery checkpoint failed; retain delivery.stderr")
    finally:
        try:
            if relay is not None:
                stop_relay(relay)
            stopped.set()
            if listener is not None:
                listener.close()
            if thread is not None:
                thread.join(6)
                if thread.is_alive():
                    errors.append("root mutation gate thread remains active")
            if gate_identity is not None:
                current = gate_path.lstat()
                if (current.st_dev, current.st_ino) != (gate_identity.st_dev, gate_identity.st_ino):
                    errors.append("root gate socket changed; retained")
                else:
                    gate_path.unlink()
        finally:
            finish_handles(root, thread, handles)
        if errors:
            raise RuntimeError("D18 root gate failed: " + "; ".join(errors))

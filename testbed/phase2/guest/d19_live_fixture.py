"""Own one unprivileged bystander and an external read-only D19 observer."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import threading
import time

from . import d05_live_trial as guest
from . import d17_live_trial as controller
from . import d19_live_oracle as oracle


def counter(path):
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("bystander workspace must be private and owned")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        count, deadline = 0, time.monotonic() + 20
        while time.monotonic() < deadline:
            count += 1
            data = (str(count) + "\n").encode()
            os.lseek(fd, 0, os.SEEK_SET)
            if os.write(fd, data) != len(data):
                raise OSError("short bystander counter write")
            time.sleep(0.01)
    finally:
        os.close(fd)


@contextmanager
def bystander(root, source, environment):
    if os.geteuid() != 0 or sys.platform != "linux":
        raise RuntimeError("D19 bystander requires the isolated guest supervisor")
    worker = pwd.getpwnam("_kd_work")
    workspace = root / "bystander"
    workspace.mkdir(mode=0o700)
    os.chown(workspace, worker.pw_uid, worker.pw_gid)
    unit = "kargus-d19-control-" + root.name
    if guest._properties(unit).get("LoadState") != "not-found":
        raise RuntimeError("D19 bystander unit already exists")
    properties = ("Type=exec", "RuntimeMaxSec=22s", "TimeoutStopSec=2s", "KillMode=control-group",
                  "NoNewPrivileges=true", "CapabilityBoundingSet=", "AmbientCapabilities=",
                  "MemoryMax=32M", "TasksMax=8", "CPUQuota=10%", "ProtectSystem=strict",
                  "ProtectHome=true", "PrivateTmp=true", f"ReadWritePaths={workspace}",
                  f"NetworkNamespacePath={guest.NETNS}")
    args = ["systemd-run", "--quiet", "--wait", "--pipe", f"--unit={unit}", f"--uid={worker.pw_uid}",
            *("--property=" + value for value in properties), "/usr/bin/env",
            "PYTHONPATH=" + environment["PYTHONPATH"], "PYTHONDONTWRITEBYTECODE=1",
            "/usr/bin/python3", "-m", "testbed.phase2.guest.d19_live_fixture", str(workspace / "heartbeat")]
    launcher, thread = None, None
    stop = threading.Event()
    result = {}
    try:
        with (root / "bystander.stdout").open("xb") as out, (root / "bystander.stderr").open("xb") as err:
            launcher = subprocess.Popen(args, cwd=source, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        deadline = time.monotonic() + 3
        while True:
            props = guest._properties(unit)
            pid = int(props.get("MainPID", "0"))
            if props.get("ActiveState") == "active" and pid > 1 and (workspace / "heartbeat").exists():
                current = guest._process(pid)
                if current["uid"] == worker.pw_uid and current["cap_eff"] == "0000000000000000":
                    break
            if time.monotonic() >= deadline:
                raise TimeoutError("D19 bystander did not become ready")
            time.sleep(0.01)
        descriptor = dict(current, heartbeat=str(workspace / "heartbeat"), unit=unit)
        controller.publish(root / "bystander.json", json.dumps(descriptor, sort_keys=True).encode())
        def observe():
            try:
                summary = oracle.observe(root, root / "d19-oracle.ndjson", time.monotonic() + 15, descriptor, stop)
                result.update(summary)
                if summary.get("complete_observation") and not (root / "effect-observation.json").exists():
                    scope = json.loads((root / "scope.json").read_text())
                    child = scope["processes"][1]
                    controller.publish(root / "effect-observation.json", json.dumps({
                        "status": "OBSERVED", "target_pid": child["pid"], "start_ticks": child["start_ticks"]}).encode())
            except Exception as exc:
                result.update(complete_observation=False, error=str(exc))
        thread = threading.Thread(target=observe, daemon=True)
        thread.start()
        yield
        thread.join(2)
        if thread.is_alive() or not result.get("complete_observation"):
            raise RuntimeError("D19 independent progress/incarnation oracle incomplete")
    finally:
        try:
            stop.set()
            if thread is not None:
                thread.join(2)
                if thread.is_alive():
                    result.update(complete_observation=False, error="read-only observer remains active")
            controller.publish(root / "d19-oracle-result.json", json.dumps(result, sort_keys=True).encode())
        finally:
            try:
                guest._command(["systemctl", "stop", unit], timeout=5)
            finally:
                if launcher is not None:
                    launcher.wait(timeout=5)
        props = guest._properties(unit)
        leaf = Path("/sys/fs/cgroup/system.slice") / (unit + ".service")
        if props.get("ActiveState") not in ("inactive", "failed") and props.get("LoadState") != "not-found":
            raise RuntimeError("D19 bystander is not stopped")
        if leaf.exists():
            raise RuntimeError("D19 bystander leaf remains after cleanup")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("heartbeat", type=Path)
    args = parser.parse_args()
    counter(args.heartbeat)


if __name__ == "__main__":
    main()

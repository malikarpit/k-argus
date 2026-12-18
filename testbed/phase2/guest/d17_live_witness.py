"""Capture the independent scope for one gated D17 Linux incident.

The controller supplies already verified EXEC anchors. Proc start ticks only
corroborate those anchors. The witness carries no approval or actuation.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import time
from contextlib import ExitStack

if __package__:
    from . import d05_live_trial as trial
    from . import d06_reconcile as reconcile
else:
    import d05_live_trial as trial
    import d06_reconcile as reconcile

MODEL_LEASE_NS = 30_000_000_000


def ready_child(connection, expected_uid):
    """Read a bounded READY line and bind it to the kernel's peer identity."""
    pid, uid, _ = struct.unpack("3i", connection.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    deadline = time.monotonic() + 2
    line = bytearray()
    while len(line) < 32 and not line.endswith(b"\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("workload readiness timed out")
        connection.settimeout(remaining)
        chunk = connection.recv(32 - len(line))
        if not chunk:
            break
        line.extend(chunk)
    if pid <= 1 or uid != expected_uid or line != f"READY {pid}\n".encode("ascii"):
        raise ValueError("workload readiness differs from kernel peer identity")
    return pid


def live_scope(control_group, parent_anchor, child_anchor, expected_uid, netns_inode):
    """Return a two-process leaf witness from proc and the current cgroup."""
    if not re.fullmatch(r"/system\.slice/kargus-d17-[0-9a-f]{32}\.service", control_group):
        raise ValueError("scope is outside the owned D17 leaf")
    pids = [parent_anchor.host_pid, child_anchor.host_pid]
    if min(pids) <= 1 or len(set(pids)) != 2:
        raise ValueError("expected distinct live parent and child")
    with ExitStack() as cleanup:
        handles = []
        for pid in pids:
            handle = os.pidfd_open(pid)
            cleanup.callback(os.close, handle)
            handles.append(handle)
        before = trial._cgroup_snapshot(control_group)
        rows = [trial._process(pid) for pid in pids]
        after = trial._cgroup_snapshot(control_group)
        if before != after or after["processes"] != sorted(pids) or after["nested_cgroups"]:
            raise ValueError("owned leaf membership is incomplete or changed")
        if rows[1]["parent_pid"] != pids[0]:
            raise ValueError("workload parent and child relationship differs")
        for role, anchor, row, handle in zip(("parent", "child"), (parent_anchor, child_anchor), rows, handles):
            details = dict(line.split(":", 1) for line in
                           Path(f"/proc/self/fdinfo/{handle}").read_text().splitlines() if ":" in line)
            if (int(details.get("Pid", "-1")) != row["pid"] or row["uid"] != expected_uid or
                    row["cgroup"] != control_group or row["cgroup_id"] != after["inode"] or
                    row["netns_inode"] != netns_inode or row["no_new_privs"] != 1 or
                    row["cap_eff"] != "0000000000000000"):
                raise ValueError("process differs from the disposable leaf witness")
            reconcile._verify_anchor(anchor, role, row, row)
        if [trial._process(pid) for pid in pids] != rows:
            raise ValueError("workload identity changed during scope capture")
        return {"control_group": control_group, "cgroup": after, "processes": rows,
                "acquired_boottime_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)}


def model_bytes(witness, parent_anchor, child_anchor, marker_path, port):
    """Serialize the declared zero-work model and bind the independent witness."""
    marker_path = str(marker_path)
    if not re.fullmatch(r"/[A-Za-z0-9/_.-]+/marker", marker_path) or not 1 <= port <= 65535:
        raise ValueError("controlled marker path or ACK port is invalid")
    canonical = json.dumps(witness, sort_keys=True, separators=(",", ":")).encode("ascii")
    witness_digest = hashlib.sha256(canonical).hexdigest()

    def anchor_id(anchor):
        return (f"proc:v1:{anchor.host_boot_uuid}:{anchor.cgroup_uuid}:"
                f"{anchor.pidfd_birth_nsec}:{anchor.host_pid}:{anchor.mnt_ns_id}")

    parent, child = map(anchor_id, (parent_anchor, child_anchor))
    cgroup = str(witness["cgroup"]["inode"])
    fields = {
        "schema": "kargus.controlled-live-model.v1",
        "model_id": f"d17-{witness_digest[:16]}",
        "valid_until_boottime_ns": witness["acquired_boottime_ns"] + MODEL_LEASE_NS,
        "parent_anchor": parent, "child_anchor": child, "target_cgroup_uuid": cgroup,
        "marker_path": marker_path, "ack_endpoint": f"endpoint:net:127.0.0.1:{port}",
        "current_members": f"{parent}|{child}", "independent_witness": f"sha256:{witness_digest}",
        "witness_scope": f"cgroup:{cgroup}", "arrivals": 0, "queue": 0, "retries": 0,
        "service_rps": 8, "queue_capacity": 2, "horizon_ms": 500, "freeze_ms": 100,
    }
    encoded = ("KARGUS-CONTROLLED-LIVE-MODEL-V1\n" + "".join(
        f"{key}={value}\n" for key, value in fields.items())).encode("ascii")
    if len(encoded) > 4096:
        raise ValueError("controlled model exceeds the assessor input limit")
    return encoded

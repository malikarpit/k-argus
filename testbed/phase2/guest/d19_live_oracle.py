"""Finite external D19 identity, progress and isolation observations on Linux."""
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import time

IDENTITY = ("pid", "start_ticks", "uid", "gid", "host_boot_uuid",
            "mount_namespace", "time_namespace", "netns_inode", "cgroup", "cgroup_id")
ROLES = ("obs", "assess", "auth", "pep")


def process(pid):
    """Read kernel identity independently of workload/controller reports."""
    base = Path("/proc") / str(pid)
    fields = (base / "stat").read_text().rsplit(") ", 1)[1].split()
    status = dict(line.split(":", 1) for line in (base / "status").read_text().splitlines() if ":" in line)
    group = next(line[3:] for line in (base / "cgroup").read_text().splitlines() if line.startswith("0::"))
    return {"pid": pid, "start_ticks": int(fields[19]), "uid": int(status["Uid"].split()[1]),
            "gid": int(status["Gid"].split()[1]),
            "host_boot_uuid": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "mount_namespace": (base / "ns/mnt").stat().st_ino,
            "time_namespace": (base / "ns/time").stat().st_ino,
            "netns_inode": (base / "ns/net").stat().st_ino, "cgroup": group,
            "cgroup_id": (Path("/sys/fs/cgroup") / group.lstrip("/")).stat().st_ino}


def match(actual, expected):
    if any(actual[key] != expected[key] for key in IDENTITY if key in expected):
        raise ValueError("process incarnation, credentials, namespace or cgroup changed")


def counter(path, uid):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > 64:
            raise ValueError("heartbeat is not an owned bounded regular file")
        raw = os.read(fd, 65).strip()
        if not raw.isdigit() or int(raw) < 1:
            raise ValueError("heartbeat must be a positive counter")
        return int(raw)
    finally:
        os.close(fd)


def progress(root, child_uid, bystander_path, bystander_uid, started):
    heartbeat = root / "workload/heartbeat"
    if not started and not heartbeat.exists():
        return None
    return counter(heartbeat, child_uid), counter(bystander_path, bystander_uid)


def controls():
    result = subprocess.run(["systemctl", "show", *(f"kargus-demo-{role}.service" for role in ROLES),
                             "--property=Id,MainPID,ActiveState,ControlGroup"],
                            capture_output=True, text=True, check=True, timeout=1)
    found = {}
    for block in result.stdout.strip().split("\n\n"):
        fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        role = next((name for name in ROLES if fields.get("Id") == f"kargus-demo-{name}.service"), None)
        if role and fields.get("ActiveState") == "active":
            observed = process(int(fields["MainPID"]))
            if observed["cgroup"] != fields["ControlGroup"]:
                raise ValueError("control process differs from its unit")
            found[role] = observed
    return found


def terminal(samples, error=None):
    """Report only predicates actually observed, with missing rows explicit."""
    frozen = [row for row in samples if row["frozen"]]
    resumed = bool(frozen and any(not row["frozen"] and row["heartbeat"] > frozen[-1]["heartbeat"]
                                  for row in samples if row["boottime_ns"] > frozen[-1]["boottime_ns"]))
    stalled = len(frozen) >= 2 and len({row["heartbeat"] for row in frozen}) == 1
    bystander_progress = len(frozen) >= 2 and frozen[-1]["bystander_counter"] > frozen[0]["bystander_counter"]
    before = bool(frozen and any(not row["frozen"] and row["boottime_ns"] < frozen[0]["boottime_ns"] for row in samples))
    predicates = {"unfrozen_before": before, "frozen_progress_paused": stalled,
                  "same_incarnation_resumed": resumed, "bystander_progress_during_freeze": bystander_progress}
    return {"kind": "summary", "observed": predicates, "error": error,
            "complete_observation": error is None and all(predicates.values()),
            "gate_acceptance": "UNADJUDICATED"}


def observe(root, output, deadline, bystander, stop_event):
    """Observe at most20s. Bystander has expectedprocess and heartbeat_path."""
    bystander_path = Path(bystander["heartbeat_path"]) if "expectedprocess" in bystander else Path(bystander.get("heartbeat", "."))
    bystander = bystander.get("expectedprocess", bystander)
    deadline = min(deadline, time.monotonic() + 20)
    samples, handles = [], []
    error = None
    baseline, child, child_time = None, None, None
    bystander_baseline = None
    control_baseline = {}
    phase_seen = set()
    with output.open("x") as log:
        os.chmod(output, 0o600)
        def emit(row):
            if log.tell() > 1_000_000:
                raise ValueError("oracle output exceeded its bound")
            log.write(json.dumps(row, sort_keys=True) + "\n")
            log.flush()
        try:
            while not stop_event.is_set() and time.monotonic() < deadline:
                if child is None:
                    scope_path = root / "scope.json"
                    if not scope_path.exists() or not (root / "model.txt").exists():
                        time.sleep(0.002)
                        continue
                    scope = json.loads(scope_path.read_text())
                    child = scope["processes"][1]
                    model = dict(line.split("=", 1) for line in (root / "model.txt").read_text().splitlines()[1:])
                    anchor = model["child_anchor"].split(":")
                    if (anchor[:2] != ["proc", "v1"] or anchor[2] != child["host_boot_uuid"]
                            or anchor[3] != str(child["cgroup_id"]) or int(anchor[5]) != child["pid"]
                            or int(anchor[6]) != child["mount_namespace"]
                            or int(anchor[4]) * os.sysconf("SC_CLK_TCK") // 1_000_000_000 != child["start_ticks"]):
                        raise ValueError("model anchor does not match witnessed child")
                    for pid in (child["pid"], bystander["pid"]):
                        handles.append(os.pidfd_open(pid))
                    baseline = process(child["pid"])
                    match(baseline, child)
                    child_time = baseline["time_namespace"]
                    bystander_baseline = process(bystander["pid"])
                    match(bystander_baseline, bystander)
                    emit({"kind": "identity", "child": baseline, "signed_child_anchor": model["child_anchor"],
                          "bystander": process(bystander["pid"])})
                if any(select.select([fd], [], [], 0)[0] for fd in handles):
                    raise ValueError("pinned child or bystander exited before observation completed")
                current = process(child["pid"])
                match(current, child)
                if current["time_namespace"] != child_time:
                    raise ValueError("child time namespace changed")
                bystander_now = process(bystander["pid"])
                match(bystander_now, bystander_baseline)
                if bystander_now["cgroup_id"] == child["cgroup_id"]:
                    raise ValueError("bystander shares the containment leaf")
                leaf = Path("/sys/fs/cgroup") / child["cgroup"].lstrip("/")
                if leaf.stat().st_ino != child["cgroup_id"]:
                    raise ValueError("leaf inode changed")
                freeze = (leaf / "cgroup.freeze").read_text().strip()
                events = (leaf / "cgroup.events").read_text().splitlines()
                if freeze not in ("0", "1") or f"frozen {freeze}" not in events:
                    time.sleep(0.002)
                    continue
                counts = progress(root, child["uid"], bystander_path, bystander["uid"], bool(samples))
                if counts is None:
                    time.sleep(0.002)
                    continue
                row = {"boottime_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME),
                       "frozen": freeze == "1", "heartbeat": counts[0],
                       "bystander_counter": counts[1]}
                phase = "frozen" if row["frozen"] else ("after" if any(s["frozen"] for s in samples) else "before")
                if phase not in phase_seen:
                    actual_controls = controls()
                    required = set(ROLES if phase == "frozen" else ("obs", "assess", "pep"))
                    if not required.issubset(actual_controls):
                        raise ValueError("required control service is not active")
                    for role, expected in control_baseline.items():
                        if role in actual_controls:
                            match(actual_controls[role], expected)
                    control_baseline.update(actual_controls)
                    if (leaf / "cgroup.freeze").read_text().strip() != freeze or f"frozen {freeze}" not in (leaf / "cgroup.events").read_text().splitlines():
                        raise ValueError("freeze changed during control continuity readback")
                    if any(value["cgroup_id"] == child["cgroup_id"] for value in actual_controls.values()):
                        raise ValueError("control service shares containment leaf")
                    emit({"kind": "controls", "phase": phase, "processes": actual_controls})
                    phase_seen.add(phase)
                samples.append(row)
                if len(samples) == 1 or any(row[key] != samples[-2][key] for key in ("frozen", "heartbeat", "bystander_counter")):
                    emit({"kind": "sample", **row})
                summary = terminal(samples)
                if summary["complete_observation"] and phase_seen == {"before", "frozen", "after"}:
                    break
                time.sleep(0.002)
            if not terminal(samples)["complete_observation"]:
                error = "required observation sequence incomplete"
        except Exception as failure:
            error = f"{type(failure).__name__}: {failure}"
        finally:
            if error is None and child is not None:
                try:
                    match(process(child["pid"]), baseline)
                    if any(select.select([fd], [], [], 0)[0] for fd in handles):
                        raise ValueError("pinned identity exited before effect receipt")
                except Exception as failure:
                    error = f"{type(failure).__name__}: {failure}"
            for fd in handles:
                os.close(fd)
        summary = terminal(samples, error)
        summary["observed"]["control_phases"] = sorted(phase_seen)
        summary["complete_observation"] = summary["complete_observation"] and phase_seen == {"before", "frozen", "after"}
        emit(summary)
        if summary["complete_observation"]:
            marker = root / "effect-observation.json"
            partial = root / ".effect-observation.partial"
            try:
                with partial.open("x") as receipt:
                    os.chmod(partial, 0o600)
                    json.dump({"status": "OBSERVED", "target_pid": child["pid"],
                               "start_ticks": child["start_ticks"]}, receipt)
                os.link(partial, marker)
            finally:
                partial.unlink(missing_ok=True)
        return summary

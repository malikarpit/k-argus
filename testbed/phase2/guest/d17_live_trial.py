"""D17 validation handoff in an isolated Linux guest with prepared services."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

from . import d05_live_trial as guest
from . import d06_reconcile as reconcile
from . import d17_live_capture as capture
from . import d17_live_witness as witness
from .d17_live_approval import prepare_approval
from .d17_live_refusals import probe_refusals

AUTH_UNIT = "kargus-demo-auth.service"
AUTH_SOCKET = Path("/run/kargus-demo/normal/auth.sock")
PEP_SOCKET = Path("/run/kargus-demo/normal-pep/pep.sock")
RUNS = Path("/var/lib/kargus-demo/d17")
MAX_FRAME = 1_048_576


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("D17 deadline expired")
    return seconds


def receive_frame(stream, deadline):
    def receive(size):
        data = bytearray()
        while len(data) < size:
            stream.settimeout(remaining(deadline))
            part = stream.recv(size - len(data))
            if not part:
                raise EOFError("truncated D17 frame")
            data.extend(part)
        return bytes(data)

    size = int.from_bytes(receive(4), "big")
    if not 0 < size <= MAX_FRAME:
        raise ValueError("invalid D17 frame size")
    return receive(size)


def send_frame(stream, data, deadline):
    if not 0 < len(data) <= MAX_FRAME:
        raise ValueError("invalid D17 frame size")
    stream.settimeout(remaining(deadline))
    stream.sendall(struct.pack(">I", len(data)) + data)


def proposal_type(repo):
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
    with tempfile.TemporaryDirectory(prefix="kargus-d17-proto-") as temporary:
        descriptor = Path(temporary) / "proposal.pb"
        subprocess.run(["protoc", "--proto_path=.", "--include_imports", f"--descriptor_set_out={descriptor}",
                        "proto/kargus/v1/proposal.proto"], cwd=repo, check=True, timeout=5)
        pool = descriptor_pool.DescriptorPool()
        for item in descriptor_pb2.FileDescriptorSet.FromString(descriptor.read_bytes()).file:
            pool.AddSerializedFile(item.SerializeToString())
    return message_factory.GetMessageClass(pool.FindMessageTypeByName("kargus.v1.ActionProposalObject"))


def publish(path, data, mode=0o600, gid=0):
    fd, temporary = tempfile.mkstemp(prefix=".d17-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchown(output.fileno(), 0, gid)
            os.fchmod(output.fileno(), mode)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def listen(path, gid):
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        stream.bind(str(path))
        os.chown(path, 0, gid)
        os.chmod(path, 0o660)
        stream.listen(4)
        return stream
    except BaseException:
        stream.close()
        raise


def workload_command(unit, uid, workspace, port, gate):
    properties = ("RuntimeMaxSec=47s", "TimeoutStopSec=2s", "KillMode=control-group",
                  "MemoryMax=128M", "TasksMax=64", "CPUQuota=50%", "NoNewPrivileges=true",
                  "CapabilityBoundingSet=", "AmbientCapabilities=", "ProtectSystem=strict",
                  "ProtectHome=true", "ProtectProc=invisible", "PrivateTmp=true",
                  f"NetworkNamespacePath={guest.NETNS}", f"ReadWritePaths={workspace}",
                  "InaccessiblePaths=/var/lib/kargus-demo/auth /var/lib/kargus-demo/proof-authority /var/lib/kargus-demo/obs")
    return ["systemd-run", "--quiet", "--wait", "--pipe", f"--unit={unit}", f"--uid={uid}",
            *(f"--property={prop}" for prop in properties), sys.executable,
            str(Path(__file__).with_name("d17_live_workload.py")), str(workspace), str(port),
            "--hold-seconds", "30", "--gate-socket", str(gate)]


def delegate_freezer(scope, pep):
    cgroup = scope["cgroup"]
    directory = os.open(cgroup["path"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(directory).st_ino != cgroup["inode"]:
            raise ValueError("owned freezer cgroup changed")
        fd = os.open("cgroup.freeze", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or os.read(fd, 8).strip() != b"0":
                raise ValueError("expected a root-owned thawed freezer in the fresh leaf")
            os.fchown(fd, pep.pw_uid, pep.pw_gid)
            delegated = os.fstat(fd)
            if ((delegated.st_dev, delegated.st_ino) != (info.st_dev, info.st_ino) or
                    (delegated.st_uid, delegated.st_gid) != (pep.pw_uid, pep.pw_gid) or
                    not delegated.st_mode & stat.S_IWUSR or delegated.st_mode & 0o022):
                raise ValueError("exact-leaf freezer delegation did not preserve exclusive owner write access")
            # A root access() check does not establish the delegated user's DAC
            # access. Open without writing as that user before releasing GO.
            subprocess.run([
                "setpriv", "--reuid", str(pep.pw_uid), "--regid", str(pep.pw_gid),
                "--clear-groups", "--bounding-set=-all", "--inh-caps=-all",
                "--ambient-caps=-all", "--no-new-privs", sys.executable,
                "-m", "testbed.phase2.guest.d17_freezer_probe", cgroup["path"],
                str(info.st_dev), str(cgroup["inode"]), str(info.st_ino),
                str(pep.pw_uid), str(pep.pw_gid),
            ], cwd=Path(__file__).resolve().parents[3], check=True, timeout=2,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def release_child(gate, unit, group, uid, namespace, sink, files, key, messages, pep):
    gate.settimeout(8)
    connection, _ = gate.accept()
    with connection:
        deadline = time.monotonic() + 6
        child = witness.ready_child(connection, uid)
        props = guest._properties(unit)
        if (props.get("ControlGroup") != group or props.get("ActiveState") != "active"
                or props.get("KillMode") != "control-group" or not props.get("InvocationID")):
            raise RuntimeError("owned workload invocation differs")
        pids = {int(props["MainPID"]): "parent", child: "child"}
        cgroup_inode = str(guest._cgroup_snapshot(group)["inode"])

        def exec_role(kind, event):
            # systemd may exec its privileged launcher using the future MainPID
            # before installing the workload UID and final namespace. It is not
            # the workload's signed EXEC, even though the numeric PID matches.
            if kind != "exec" or event.exec.uid != uid or event.exec.anchor.cgroup_uuid != cgroup_inode:
                return None
            return pids.get(event.exec.anchor.host_pid)

        anchors = capture.wait_for(*files, key, messages, pids, exec_role, ("parent", "child"), deadline)
        parent, child = [anchors[role][0]["message"].exec.anchor for role in ("parent", "child")]
        observed = witness.live_scope(group, parent, child, uid, namespace)
        delegate_freezer(observed, pep)
        root = files[0].parent
        model = witness.model_bytes(observed, parent, child, root / "workload/marker", sink.port)
        publish(root / "scope.json", json.dumps(observed, sort_keys=True).encode())
        publish(root / "model.txt", model, 0o644)
        sink.expected_cgroup, sink.expected_uid = group, uid
        release = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        connection.settimeout(remaining(deadline))
        connection.sendall(b"GO\n")
        return parent, child, observed, model, release


def read_proposal(relay, expected_uid, schema, deadline):
    for _ in range(64):
        relay.settimeout(remaining(deadline))
        stream, _ = relay.accept()
        accepted = time.monotonic()
        try:
            _, uid, _ = struct.unpack("3i", stream.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if uid != expected_uid:
                raise PermissionError("relay peer is not the normal assessor")
            frame = receive_frame(stream, min(deadline, time.monotonic() + 1))
            parsed = schema.FromString(frame)
            if parsed.analytical_model_version.startswith("d17-controlled-live-v1;"):
                return stream, frame, parsed, accepted + 3.8
        except BaseException:
            stream.close()
            raise
        stream.close()
    raise RuntimeError("normal assessor produced no controlled proposal")


def relay_basis(connection, frame, schema, release_state, sink, files, key, messages,
                group, uid, namespace, encoder, auth_gid, deadline):
    parent, child, scope, model, release = release_state
    root = files[0].parent
    marker = root / "workload/marker"

    def incident_role(kind, event):
        if event.temporal.event_time_ns < release:
            return None
        if kind == "file" and event.file.file_path == str(marker):
            return "file"
        if kind == "connect" and event.connect.remote_ip == "127.0.0.1" and event.connect.remote_port == sink.port:
            return "connect"
        return None

    evidence = capture.wait_for(*files, key, messages, {child.host_pid}, incident_role, ("file", "connect"), deadline)
    heartbeat = root / "workload/heartbeat"
    while not heartbeat.exists():
        time.sleep(min(0.01, remaining(deadline)))
    guest._heartbeat(heartbeat, uid)
    current_scope = witness.live_scope(group, parent, child, uid, namespace)
    if current_scope["processes"] != scope["processes"] or current_scope["cgroup"] != scope["cgroup"]:
        raise RuntimeError("owned process scope changed before approval")
    if sink.errors or len(sink.messages) != 1:
        raise RuntimeError("expected one independently witnessed completed ACK")
    ack = dict(sink.messages[0], completed=True)
    publish(root / "ack.json", json.dumps(ack, sort_keys=True).encode())
    fields = dict(line.split("=", 1) for line in model.decode().splitlines()[1:])
    request = prepare_approval(
        proposal_bytes=frame, proposal_type=schema, evidence=tuple((row[1], row[2]) for row in evidence.values()),
        broker_public_key=key, messages=messages, model_bytes=model, parent_anchor=fields["parent_anchor"],
        child_anchor=fields["child_anchor"], cgroup_path=group, marker_path=str(marker), ack_port=sink.port,
        witness_id=fields["independent_witness"], ack=ack, boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME),
        unix_ns=time.time_ns())
    encoded = subprocess.run([str(encoder)], input=json.dumps(request).encode(), capture_output=True,
                             check=True, timeout=remaining(deadline)).stdout
    publish(root / "original.o4", frame)
    publish(root / "basis.json", encoded, 0o640, auth_gid)
    guest._command(["systemctl", "start", AUTH_UNIT], timeout=remaining(deadline))
    while not AUTH_SOCKET.is_socket():
        time.sleep(min(0.01, remaining(deadline)))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as authority:
        authority.settimeout(remaining(deadline))
        authority.connect(str(AUTH_SOCKET))
        send_frame(authority, frame, deadline)
        reply = receive_frame(authority, deadline)
    send_frame(connection, reply, deadline)
    refusals = probe_refusals(frame, schema, AUTH_SOCKET, time.monotonic() + 2)
    publish(root / "live-refusals.json", json.dumps(refusals, sort_keys=True).encode())


def await_effect_observation(root, child_pid, start_ticks):
    """Keep the target alive briefly for the independent read-only D19 oracle."""
    path = root / "effect-observation.json"
    deadline = time.monotonic() + 3
    while not path.exists():
        time.sleep(min(0.01, remaining(deadline)))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 1024:
            raise ValueError("effect observation is not a protected bounded root receipt")
        value = json.loads(os.read(fd, 1025))
    finally:
        os.close(fd)
    if (value.get("status") != "OBSERVED" or value.get("target_pid") != child_pid or
            value.get("start_ticks") != start_ticks):
        raise ValueError("effect observation does not bind the original workload incarnation")


def run(root, repo, public_key, encoder, pep_socket=PEP_SOCKET, await_observation=False):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("D17 requires the prepared isolated Linux guest")
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or not re.fullmatch(r"[0-9a-f]{32}", root.name) or root.parent != RUNS or root != root.resolve()):
        raise ValueError("D17 requires a protected absolute UUID-named run directory")
    namespace = guest.NETNS.stat().st_ino
    if Path("/proc/self/ns/net").stat().st_ino != namespace:
        raise RuntimeError("D17 must run in the owned demo network namespace")
    authority = pwd.getpwnam("_kd_auth")
    assessor = pwd.getpwnam("_kd_assess")
    pep = pwd.getpwnam("_kd_pep")
    worker = pwd.getpwnam("_kd_work")
    unit = "kargus-d17-" + root.name
    group = f"/system.slice/{unit}.service"
    if (guest._properties(AUTH_UNIT).get("ActiveState") != "inactive" or os.path.lexists(AUTH_SOCKET)
            or os.path.lexists(root / "basis.json")):
        raise RuntimeError("normal AUTH must be stopped before D17")
    command = guest._command(["systemctl", "show", AUTH_UNIT, "--property=ExecStart", "--value"])
    for parameter in (f"--basis-file {root / 'basis.json'} ", "--allowed-client-uid 0 ",
                      f"--pep-socket {pep_socket} "):
        if parameter not in command:
            raise RuntimeError("normal AUTH unit does not match the prepared D17 route")
    assess_command = guest._command(["systemctl", "show", "kargus-demo-assess.service",
                                    "--property=ExecStart", "--value"])
    for parameter in ("stdbuf -oL -eL ", f"--proposal-socket {root / 'relay.sock'} ",
                      f"--controlled-live-model {root / 'model.txt'} "):
        if parameter not in assess_command:
            raise RuntimeError("normal assessor lacks the prepared D17 route or flushed custody output")
    properties = guest._properties("kargus-demo-pep.service")
    pep_pid = int(properties.get("MainPID", "0"))
    if properties.get("ActiveState") != "active" or pep_pid <= 1:
        raise RuntimeError("normal target PEP must be prepared before D17")
    profile = Path(f"/proc/{pep_pid}/attr/current").read_text().strip()
    if profile != f"kargus-d17-{root.name} (enforce)":
        raise RuntimeError("normal PEP is missing the exact D17 leaf confinement profile")
    key = reconcile._bounded_read(public_key)
    if len(key) != 32:
        raise ValueError("expected enrolled broker public key")
    messages, schema = reconcile.load_messages(repo), proposal_type(repo)
    reconcile.blake3(b"")
    publish(root / "trial.started", b"one controlled trial\n")
    workspace = root / "workload"
    workspace.mkdir(mode=0o700)
    publish(workspace / "marker", b"D17 disposable marker\n", 0o444)
    os.chown(workspace, worker.pw_uid, worker.pw_gid)
    files = root / "producer.ndjson", root / "receiver.log"
    gate_path, relay_path = root / "gate.sock", root / "relay.sock"
    child_unit = None
    try:
        with (ThreadPoolExecutor(max_workers=1) as reader, closing(guest.Sink()) as sink,
              listen(gate_path, worker.pw_gid) as gate, listen(relay_path, assessor.pw_gid) as relay):
            if guest._properties(unit).get("LoadState") != "not-found":
                raise RuntimeError("D17 workload unit already exists")
            with (root / "workload.stdout").open("xb") as stdout, (root / "workload.stderr").open("xb") as stderr:
                child_unit = subprocess.Popen(workload_command(unit, worker.pw_uid, workspace, sink.port, gate_path),
                                               stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
            proposal_deadline = time.monotonic() + 15
            proposal = reader.submit(read_proposal, relay, assessor.pw_uid, schema, proposal_deadline)
            release_state = release_child(gate, unit, group, worker.pw_uid, namespace, sink, files, key, messages, pep)
            stream, frame, decoded, exchange_deadline = proposal.result(timeout=remaining(proposal_deadline))
            with stream:
                relay_basis(stream, frame, schema, release_state, sink, files, key, messages,
                            group, worker.pw_uid, namespace, encoder, authority.pw_gid, exchange_deadline)
            if await_observation:
                await_effect_observation(root, release_state[1].host_pid,
                                         release_state[2]["processes"][1]["start_ticks"])
            return {"status": "AUTH_RESPONSE_RECEIVED", "scope": "transport only",
                    "proposal_sha256": hashlib.sha256(frame).hexdigest(), "proposal_id": decoded.proposal_id,
                    "target_pid": release_state[1].host_pid}
    finally:
        try:
            if (root / "basis.json").is_file():
                guest._command(["systemctl", "stop", AUTH_UNIT], timeout=5)
        finally:
            if child_unit is not None:
                # This fresh UUID-named unit is owned by this trial and bounded
                # externally even if the controller exits before cleanup.
                stop_workload(unit, group, child_unit)


def stop_workload(unit, group, launcher):
    try:
        events = Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.events"
        deadline = time.monotonic() + 3
        while events.exists() and "frozen 1" in events.read_text().splitlines():
            time.sleep(min(0.02, remaining(deadline)))
    finally:
        try:
            guest._command(["systemctl", "stop", unit], timeout=5)
        finally:
            launcher.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("run_directory", "source_checkout", "broker_public_key", "basis_encoder"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--pep-socket", type=Path, default=PEP_SOCKET,
                        help="exact prepared AUTH delivery socket; never changes target admission")
    parser.add_argument("--await-effect-observation", action="store_true",
                        help="wait at most three seconds for the independent effect receipt before cleanup")
    args = parser.parse_args()
    print(json.dumps(run(args.run_directory, args.source_checkout, args.broker_public_key,
                         args.basis_encoder, args.pep_socket, args.await_effect_observation)))


if __name__ == "__main__":
    main()

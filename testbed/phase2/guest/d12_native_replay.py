"""D12/M1 read-only original-signer replay into the native process projection.

This is retained-packet verification, not live admission, effect or pass acceptance.
D06's independent workload/sink witnesses remain the expected physical facts.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from testbed.phase2.guest import d06_reconcile as d06


def process_id(anchor):
    return (f"proc:v1:{anchor.host_boot_uuid}:{anchor.cgroup_uuid}:"
            f"{anchor.pidfd_birth_nsec}:{anchor.host_pid}:{anchor.mnt_ns_id}")


def verify(packet: Path, binary: Path) -> dict:
    accounting = d06.reconcile_bundle(packet)
    expected = d06._json_file(packet / "expected.json")
    trial = d06._json_file(packet / "trial.json")
    witnesses = d06._witnesses(trial, expected)
    if expected["recipe"] != "incident" or "child" not in witnesses:
        raise ValueError("D12 native replay requires the independently witnessed incident packet")
    public = d06._bounded_read(packet / "public.key")
    signer = d06.blake3(public)[:16].hex()
    messages = d06.load_messages()
    events = []
    frames = bytearray()
    for index, line in enumerate(d06._lines(packet / "producer.ndjson"), 1):
        event, body = d06._decode_event(d06._record_object(line, index), index,
                                      public, signer, messages)
        events.append(event)
        frames += len(body).to_bytes(4, "little") + body
        if len(frames) > 64 * 1024 * 1024 or len(events) > 20000:
            raise ValueError("native replay input exceeds bound")
    with tempfile.TemporaryDirectory(prefix="kargus-d12-replay-") as temporary:
        path = Path(temporary) / "frames"
        path.write_bytes(frames)
        result = subprocess.run([str(binary.resolve()), "--replay",
                                 str((packet / "public.key").resolve()), str(path)],
                                capture_output=True, timeout=60, check=False)
        if result.returncode:
            raise ValueError(f"native original-frame replay failed: exit={result.returncode}")
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        if len(rows) != len(events):
            raise ValueError("native replay omitted or invented a frame")
        scoped = {"exec": 0, "marker": 0, "connect": 0, "child_lineage": 0}
        parent_ids = {process_id(d06._anchor_for_event(event)) for event in events
                      if d06._anchor_for_event(event).host_pid == witnesses["parent"]["pid"]
                      and d06._anchor_for_event(event).cgroup_uuid == str(expected["guest"]["cgroup_id"])
                      and d06._anchor_for_event(event).mnt_ns_id == witnesses["parent"]["mount_namespace"]}
        if len(parent_ids) != 1:
            raise ValueError("incident parent is not one canonical full-anchor process")
        parent_id = parent_ids.pop()
        child_ids = set()
        for event, row in zip(events, rows):
            anchor = d06._anchor_for_event(event)
            if row["event_id"] != event["event_id"] or row["process"] != process_id(anchor):
                raise ValueError("native projection lost original event or canonical identity")
            role = next((role for role, witness in witnesses.items()
                         if anchor.host_pid == witness["pid"] and
                         anchor.cgroup_uuid == str(expected["guest"]["cgroup_id"]) and
                         anchor.mnt_ns_id == witness["mount_namespace"]), None)
            if role is None:
                continue
            d06._verify_anchor(anchor, role, witnesses[role], expected["guest"])
            if role == "child":
                child_ids.add(row["process"])
                if event["kind"] == "exec":
                    scoped["exec"] += 1
                    if row["parent"] != parent_id:
                        raise ValueError("native exec lost the full-anchor FORK relationship")
                    scoped["child_lineage"] += 1
                elif event["kind"] == "file":
                    file = event["message"].file
                    if file.file_path == expected["guest"]["marker_path"]:
                        if f"file:v1:{file.device_id}:{file.inode}" not in row["dependencies"]:
                            raise ValueError("marker resource is disconnected from incident process")
                        scoped["marker"] += 1
                elif event["kind"] == "connect":
                    connect = event["message"].connect
                    if connect.remote_port == expected["guest"]["loopback_port"]:
                        if f"endpoint:net:{connect.remote_ip}:{connect.remote_port}" not in row["dependencies"]:
                            raise ValueError("socket endpoint is disconnected from incident process")
                        scoped["connect"] += 1
        if len(child_ids) != 1 or scoped != {"exec": 1, "marker": 1, "connect": 1, "child_lineage": 1}:
            raise ValueError(f"native incident assertions differ: {scoped}")
        # Negative controls use copies only. No retained signed input is changed.
        first_size = 4 + int.from_bytes(frames[:4], "little")
        controls = {"tamper": bytearray(frames[:first_size]),
                    "duplicate": frames[:first_size] * 2,
                    "truncated": frames[:first_size - 1]}
        controls["tamper"][-1] ^= 1
        refusals = {}
        for name, data in controls.items():
            path.write_bytes(data)
            rejected = subprocess.run([str(binary.resolve()), "--replay",
                                       str((packet / "public.key").resolve()), str(path)],
                                      capture_output=True, timeout=10, check=False)
            expected_exit = 2 if name == "truncated" else 3
            if rejected.returncode != expected_exit:
                raise ValueError(f"native negative {name} did not refuse as expected")
            refusals[name] = rejected.returncode
    return {"schema": "kargus.d12.native-replay.v1", "status": "PASS_RETAINED_SIGNED_INCIDENT_PROJECTION",
            "scope": "offline original signatures and canonical graph; not live freshness/admission or M1 closure",
            "records": len(events), "incident_assertions": scoped, "negative_refusals": refusals,
            "native_binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "original_frames_sha256": hashlib.sha256(frames).hexdigest(),
            "capture_accounting": accounting["outcome"],
            "input_sha256": {name: hashlib.sha256(d06._bounded_read(packet / name)).hexdigest()
                             for name in ("producer.ndjson", "receiver.log", "public.key", "expected.json",
                                          "trial.json", "receipt.json", "stdout.log", "stderr.log")},
            "oracle_sha256": {"d12_native_replay.py": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                              "d06_reconcile.py": hashlib.sha256(Path(d06.__file__).read_bytes()).hexdigest()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packet", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.packet, args.binary), indent=2))


if __name__ == "__main__":
    main()

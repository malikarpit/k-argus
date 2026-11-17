# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Create a root-owned D03 observer manifest from an active owned topology."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import uuid

import owned_topology_native as topology
from owned_node import Refusal, layout, process_identity, require


CGROUP_ROOT = Path("/sys/fs/cgroup")
ROUTE_ROOT = Path("/run/kargus-d03")
RECEIVER_UID_BASE = 62000


def inventory_dir(run: str, shard: str) -> Path:
    require(topology.RUN_ID.fullmatch(run) and shard in topology.PLACEMENT,
            "Invalid D03 run or shard", "INVALID_INPUT")
    return ROUTE_ROOT / f"{run}-{shard}"


def collect_roster(snapshot: dict, run: str, shard: str, boot: str) -> list[dict]:
    require(snapshot.get("schema") == topology.SCHEMA
            and snapshot.get("status") == "RUNNING"
            and snapshot.get("run") == run and snapshot.get("shard") == shard
            and snapshot.get("boot_id") == boot, "Unexpected active topology witness")
    rows = snapshot["nodes"]
    require([row.get("node_id") for row in rows] == topology.node_ids(shard),
            "Node placement differs from owned shard")
    named = set()
    cgroups = set()
    result = []
    for row in rows:
        name = row["node_id"]
        n = int(name.rsplit("-", 1)[1])
        owner = row["lifecycle"]
        run_id = owner["run_id"]
        require(topology.RUN_ID.fullmatch(run_id) and run_id not in named
                and owner["boot_id"] == boot and owner["state"] == "RUNNING"
                and owner["layout"] == layout(run_id), "Invalid owned leaf record")
        named.add(run_id)
        path = Path(owner["layout"]["cgroup"])
        relative = str(path.relative_to(CGROUP_ROOT))
        cgroup_id = owner["resources"]["cgroup"]["inode"]
        keeper = owner["process"]
        require(type(cgroup_id) is int and cgroup_id > 0 and cgroup_id not in cgroups
                and keeper["cgroup"] == "0::/" + relative
                and keeper["pid"] > 1 and keeper["start_ticks"] > 0,
                "Ambiguous live cgroup or keeper identity")
        cgroups.add(cgroup_id)
        result.append(dict(
            node_id=n, relative_cgroup_path=relative, cgroup_id=cgroup_id,
            keeper=keeper, cgroup_identity=owner["resources"]["cgroup"],
        ))
    return result


def verify_leaf(row: dict) -> None:
    path = CGROUP_ROOT / row["relative_cgroup_path"]
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        meta = os.fstat(fd)
        saved = row["cgroup_identity"]
        require(meta.st_dev == saved["device"] and meta.st_ino == row["cgroup_id"]
                and meta.st_uid == 0 and meta.st_nlink > 0, "Cgroup descriptor differs")
        members = os.open("cgroup.procs", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        with os.fdopen(members, "r") as stream:
            live_pids = stream.read(1024).split()
        keeper = row["keeper"]
        require(live_pids == [str(keeper["pid"])]
                and process_identity(keeper["pid"]) == keeper, "Live keeper changed")
    finally:
        os.close(fd)


def socket_peer(path: Path, expected_uid: int) -> dict:
    before = path.lstat()
    require(stat.S_ISSOCK(before.st_mode) and before.st_uid == expected_uid,
            "Receiver socket owner mismatch")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(1)
        sock.connect(str(path))
        pid, uid, gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    after = path.lstat()
    require((after.st_dev, after.st_ino, after.st_uid) ==
            (before.st_dev, before.st_ino, expected_uid)
            and uid == expected_uid and pid > 1, "Live receive peer changed")
    return {"pid": pid, "uid": uid, "gid": gid, "socket_inode": before.st_ino}


def route_manifest(roster, directory, boot):
    routes = []
    receipts = []
    seen_pids = set()
    for row in roster:
        verify_leaf(row)
        node_id = row["node_id"]
        endpoint = directory / f"rx{node_id:02}" / "obs.sock"
        uid = RECEIVER_UID_BASE + node_id
        peer = socket_peer(endpoint, uid)
        require(peer["pid"] not in seen_pids, "Receive endpoint process reused across nodes")
        seen_pids.add(peer["pid"])
        routes.append({key: row[key] for key in ("node_id", "relative_cgroup_path", "cgroup_id")}
                      | {"endpoint_path": str(endpoint), "expected_peer_uid": uid})
        receipts.append({"node_id": node_id, "receive_peer": peer, "keeper": row["keeper"]})
    return {"schema_version": 1, "host_boot_uuid": boot, "routes": routes}, receipts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run")
    parser.add_argument("shard", choices=topology.PLACEMENT)
    parser.add_argument("boot")
    args = parser.parse_args()
    try:
        require(sys.platform == "linux" and os.geteuid() == 0, "Owned Linux guest required",
                "DEPENDENCY_UNAVAILABLE")
        require(str(uuid.UUID(args.boot)) == args.boot and uuid.UUID(args.boot).int,
                "Invalid boot UUID", "INVALID_INPUT")
        directory = inventory_dir(args.run, args.shard)
        parent = ROUTE_ROOT.lstat()
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0
                and stat.S_IMODE(parent.st_mode) == 0o755, "Untrusted route parent")
        meta = directory.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0
                and stat.S_IMODE(meta.st_mode) == 0o755, "Untrusted route directory")
        snapshot = topology.operate(args.run, args.shard, args.boot, "status")
        rows = collect_roster(snapshot, args.run, args.shard, args.boot)
        manifest, receipts = route_manifest(rows, directory, args.boot)
        path = directory / "observer-routes.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w") as stream:
            json.dump(manifest, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps({"status": "LIVE_INVENTORY_READBACK", "run": args.run,
                          "shard": args.shard, "manifest": manifest, "witnesses": receipts},
                         sort_keys=True))
        return 0
    except (Refusal, ValueError, TypeError, KeyError, OSError) as error:
        print(json.dumps({"status": "REFUSED", "error": str(error)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

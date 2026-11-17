# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D02/M3 native Linux topology shard using the D02/M1 resource owner."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid

from owned_node import BASE, OwnedNode, Refusal, identity, require


SCHEMA = "kargus.testbed.owned-topology-shard.v1"
PLACEMENT = {"a": range(1, 6), "b": range(6, 11)}
RUN_ID = re.compile(r"[0-9a-f]{32}")


@contextmanager
def owner(run_id):
    node = OwnedNode(run_id)
    try:
        yield node
    finally:
        node.lock.close()


def node_ids(shard):
    return [f"node-{index:02d}" for index in PLACEMENT[shard]]


def read_plan(path, run, shard, boot, root_identity):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and stat.S_IMODE(info.st_mode) == 0o600, "Untrusted shard plan")
        raw = stream.read(4097)
    require(len(raw) <= 4096, "Shard plan exceeds bound", "RESOURCE_LIMIT")
    plan = json.loads(raw)
    require(isinstance(plan, dict)
            and plan.get("schema") == SCHEMA
            and plan.get("run") == run
            and plan.get("shard") == shard
            and plan.get("boot_id") == boot
            and plan.get("root_identity") == root_identity, "Shard scope mismatch")
    nodes = plan.get("nodes")
    require(isinstance(nodes, dict) and sorted(nodes) == node_ids(shard)
            and all(isinstance(value, str) and RUN_ID.fullmatch(value)
                    for value in nodes.values())
            and len(set(nodes.values())) == len(nodes), "Invalid child run inventory")
    return nodes


def create_plan(path, run, shard, boot, root_identity):
    nodes = {name: uuid.uuid4().hex for name in node_ids(shard)}
    for child in nodes.values():
        with owner(child) as node:
            require(not os.path.lexists(node.root), "Child run collision", "RESOURCE_LIMIT")
            node.preflight()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(dict(schema=SCHEMA, run=run, shard=shard, boot_id=boot,
                       root_identity=root_identity, nodes=nodes), stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return nodes


def operate(run, shard, expected_boot, action):
    require(sys.platform == "linux" and os.geteuid() == 0,
            "Owned Linux guest required", "DEPENDENCY_UNAVAILABLE")
    require(bool(RUN_ID.fullmatch(run)) and shard in PLACEMENT,
            "Invalid run identity or shard", "INVALID_INPUT")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(boot == expected_boot and str(uuid.UUID(boot)) == boot
            and uuid.UUID(boot).int != 0, "Actual guest boot mismatch")
    BASE.mkdir(mode=0o700, exist_ok=True)
    info = identity(BASE)
    require(info["uid"] == 0 and info["mode"] == 0o700, "Untrusted lifecycle registry")
    root = BASE / f"topology-{run}-{shard}"
    if action == "start" and not os.path.lexists(root):
        root.mkdir(mode=0o700)
    root_identity = identity(root)
    require(root_identity["uid"] == 0 and root_identity["mode"] == 0o700
            and root.is_dir(), "Untrusted shard directory")
    fd = os.open(root / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "a+") as lock:
        lock_info = os.fstat(lock.fileno())
        require(stat.S_ISREG(lock_info.st_mode) and lock_info.st_uid == 0
                and stat.S_IMODE(lock_info.st_mode) == 0o600, "Untrusted shard lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(identity(root) == root_identity, "Shard directory replaced")
        plan = root / "plan.json"
        if action == "start" and not os.path.lexists(plan):
            nodes = create_plan(plan, run, shard, boot, root_identity)
        else:
            nodes = read_plan(plan, run, shard, boot, root_identity)
        rows = []
        for name, child in sorted(nodes.items()):
            try:
                with owner(child) as node:
                    if action == "status" and not os.path.lexists(node.root):
                        lifecycle = node.stop()
                    else:
                        lifecycle = getattr(node, action)()
                rows.append({"node_id": name, "lifecycle": lifecycle})
            except (Refusal, OSError, ValueError) as error:
                rows.append({"node_id": name, "child_run": child,
                             "error_code": getattr(error, "code", "PARTIAL_OR_UNKNOWN_EFFECT")})
                if action == "start":
                    break
        states = {row.get("lifecycle", {}).get("state") for row in rows}
        status = "PARTIAL_OR_UNKNOWN"
        if len(rows) == len(nodes) and len(states) == 1:
            observed = next(iter(states))
            if observed in ("RUNNING", "STOPPED"):
                status = observed
        return dict(schema=SCHEMA, run=run, shard=shard, boot_id=boot, status=status, nodes=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "status", "stop"))
    parser.add_argument("run")
    parser.add_argument("shard", choices=PLACEMENT)
    parser.add_argument("boot")
    args = parser.parse_args()
    if not RUN_ID.fullmatch(args.run):
        parser.error("run must be 32 lowercase hexadecimal characters")
    try:
        result = operate(args.run, args.shard, args.boot, args.action)
    except (Refusal, OSError, ValueError) as error:
        result = {"schema": SCHEMA, "status": "REFUSED",
                  "error_code": getattr(error, "code", "PARTIAL_OR_UNKNOWN_EFFECT")}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] in ("RUNNING", "STOPPED") else 1


if __name__ == "__main__":
    raise SystemExit(main())

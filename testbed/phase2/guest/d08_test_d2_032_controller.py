# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D08/M3 TEST-D2-032 route planner and isolated PEP probe preflight.

This module prepares and validates the live route. It does not start services,
read signing keys, mint capabilities, or execute a PEP request by default.
"""
from __future__ import annotations

import errno
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import struct
import sys
import time
from typing import Any, Iterator, Mapping, Sequence

if __package__:
    from . import d06_reconcile
else:
    import d06_reconcile


NODES = tuple(f"node-{number:02d}" for number in range(1, 11))
MAX_PEP_FRAME = 1_048_576
MAX_PEP_REPLY = 65_536
PREFLIGHT_SCHEMA = "kargus.d08.test-d2-032.pep-client-preflight.v1"
CONNECTION_SCHEMA = "kargus.d08.test-d2-032.pep-client-connection.v1"
RESULT_SCHEMA = "kargus.d08.test-d2-032.pep-client-result.v1"
PEP_CONNECTION_ACK = b"PEP_CONNECTION_OK\n"
PEP_REQUEST_COMPLETE = b"PEP_REQUEST_COMPLETE\n"
OUTCOME_REJECTED_SIGNATURE_INVALID = 3
AUTH_DENIAL_ERRNOS = {errno.EACCES, errno.EPERM, errno.ENOENT}
MODULE_PATH = Path(__file__).resolve()
MODULE_SHA256 = hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest()
D06_HELPER_PATH = Path(d06_reconcile.__file__).resolve()
D06_HELPER_SHA256 = hashlib.sha256(D06_HELPER_PATH.read_bytes()).hexdigest()


class D08ControllerError(ValueError):
    """The D08 TEST-D2-032 route is incomplete or violates its role contract."""


def _one_arg(argv: Sequence[str], flag: str) -> str:
    positions = [index for index, value in enumerate(argv) if value == flag]
    if len(positions) != 1 or positions[0] + 1 >= len(argv):
        raise D08ControllerError(f"expected exactly one {flag} value")
    value = argv[positions[0] + 1]
    if not value or value.startswith("--"):
        raise D08ControllerError(f"invalid {flag} value")
    return value


def _absolute(path: str, label: str) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise D08ControllerError(f"{label} must be a normalized absolute path")
    return candidate


def _pinned_probe_script(route: Mapping[str, Any]) -> Path:
    try:
        current_hash = hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest()
        helper_hash = hashlib.sha256(D06_HELPER_PATH.read_bytes()).hexdigest()
    except OSError as exc:
        raise D08ControllerError("cannot verify the loaded D08 controller script") from exc
    if (route.get("probe_script_path") != str(MODULE_PATH) or
            route.get("probe_script_sha256") != MODULE_SHA256 or current_hash != MODULE_SHA256 or
            route.get("d06_helper_path") != str(D06_HELPER_PATH) or
            route.get("d06_helper_sha256") != D06_HELPER_SHA256 or helper_hash != D06_HELPER_SHA256):
        raise D08ControllerError("transient client source closure differs from the loaded D08 controller bytes")
    return MODULE_PATH


def auth_argv_with_live_basis(argv: Sequence[str], basis_path: str | Path) -> list[str]:
    """Add only the already-supported D08 live basis option to a D04 AUTH argv."""
    result = list(argv)
    if not result or any(not isinstance(value, str) for value in result):
        raise D08ControllerError("AUTH argv must be a non-empty string list")
    key_path = _absolute(_one_arg(result, "--key-file"), "AUTH key path")
    state_dir = _absolute(_one_arg(result, "--state-dir"), "AUTH state directory")
    socket_path = _absolute(_one_arg(result, "--socket-path"), "AUTH socket")
    _one_arg(result, "--allowed-client-uid")
    _one_arg(result, "--presenter-key-file")
    _one_arg(result, "--pep-socket")
    basis = _absolute(str(basis_path), "AUTH basis path")
    auth_dir = key_path.parent
    if state_dir.parent != auth_dir or socket_path.parent != auth_dir:
        raise D08ControllerError("AUTH key, state and socket must share the node-local AUTH directory")
    if basis.parent != auth_dir:
        raise D08ControllerError("D08 basis must stay in that node's AUTH directory")
    if "--basis-file" in result:
        current = _absolute(_one_arg(result, "--basis-file"), "existing AUTH basis path")
        if current != basis:
            raise D08ControllerError("AUTH argv already names a different live basis")
        return result
    result.extend(("--basis-file", str(basis)))
    return result


def build_node_routes(
    plans: Mapping[str, Mapping[str, Any]],
    auth_gids: Mapping[str, int], pep_gids: Mapping[str, int], pep_pids: Mapping[str, int],
    pep_socket_groups: Mapping[str, int],
    observer_key_hashes: Mapping[str, str], authority_key_hashes: Mapping[str, str],
    pep_socket_owners: Mapping[str, int], pep_socket_modes: Mapping[str, int],
) -> dict[str, dict[str, Any]]:
    """Freeze the D04 role/socket map and return per-node D08 AUTH argv."""
    maps = (plans, auth_gids, pep_gids, pep_pids, pep_socket_groups,
            observer_key_hashes, authority_key_hashes,
            pep_socket_owners, pep_socket_modes)
    if any(set(value) != set(NODES) for value in maps):
        raise D08ControllerError("D08 route requires exactly node-01 through node-10")
    output: dict[str, dict[str, Any]] = {}
    for node in NODES:
        plan = plans[node]
        if plan.get("node_id") != node:
            raise D08ControllerError(f"plan identity does not match {node}")
        uids = plan.get("uids")
        if not isinstance(uids, Mapping):
            raise D08ControllerError(f"{node} lacks role UIDs")
        try:
            role_uids = {name: int(uids[name]) for name in ("assess", "auth", "pep", "obs")}
        except (KeyError, TypeError, ValueError) as exc:
            raise D08ControllerError(f"{node} has invalid role UIDs") from exc
        if min(role_uids.values()) <= 0 or len(set(role_uids.values())) != len(role_uids):
            raise D08ControllerError(f"{node} role UIDs must be distinct non-root identities")
        auth_gid = auth_gids[node]
        if type(auth_gid) is not int or auth_gid <= 0:
            raise D08ControllerError(f"{node} AUTH service group must be a non-root account group")
        pep_gid, pep_pid, socket_gid = pep_gids[node], pep_pids[node], pep_socket_groups[node]
        if type(pep_gid) is not int or pep_gid <= 0 or type(pep_pid) is not int or pep_pid <= 1:
            raise D08ControllerError(f"{node} PEP process identity or service group is invalid")
        if type(socket_gid) is not int or socket_gid <= 0:
            raise D08ControllerError(f"{node} PEP socket group is invalid")
        argv = plan.get("argv")
        sockets = plan.get("sockets")
        if not isinstance(argv, Mapping) or not isinstance(sockets, Mapping):
            raise D08ControllerError(f"{node} lacks D04 argv or socket routes")
        auth_argv = list(argv.get("auth", ()))
        pep_argv = list(argv.get("pep", ()))
        assess_argv = list(argv.get("assess", ()))
        if int(_one_arg(assess_argv, "--allowed-peer-uid")) != role_uids["obs"]:
            raise D08ControllerError(f"{node} assessor peer allowlist is not the observer UID")
        if int(_one_arg(auth_argv, "--allowed-client-uid")) != role_uids["assess"]:
            raise D08ControllerError(f"{node} AUTH client allowlist is not the assessor UID")
        if int(_one_arg(pep_argv, "--allowed-client-uid")) != role_uids["auth"]:
            raise D08ControllerError(f"{node} PEP client allowlist is not the AUTH UID")
        observer_public = _absolute(str(plan.get("observer_public", "")), "observer public key")
        if _absolute(_one_arg(assess_argv, "--evidence-key-file"), "assessor evidence key") != observer_public:
            raise D08ControllerError(f"{node} assessor evidence pin differs from its D04 enrollment")
        auth_key = _absolute(_one_arg(auth_argv, "--key-file"), "AUTH key")
        pep_binary = _absolute(pep_argv[0] if pep_argv else "", "PEP binary")
        presenter_key = _absolute(_one_arg(auth_argv, "--presenter-key-file"), "AUTH presenter key")
        presenter_id = _one_arg(auth_argv, "--presenter-id")
        auth_state = _absolute(_one_arg(auth_argv, "--state-dir"), "AUTH state")
        auth_socket = _absolute(str(sockets.get("auth", "")), "AUTH socket")
        pep_socket = _absolute(str(sockets.get("pep", "")), "PEP socket")
        if (_absolute(_one_arg(auth_argv, "--socket-path"), "AUTH argv socket") != auth_socket or
                _absolute(_one_arg(auth_argv, "--pep-socket"), "AUTH PEP route") != pep_socket or
                _absolute(_one_arg(assess_argv, "--proposal-socket"), "assessor proposal route") != auth_socket or
                _absolute(_one_arg(pep_argv, "--socket-path"), "PEP argv socket") != pep_socket):
            raise D08ControllerError(f"{node} AUTH, assessor and PEP socket routes do not agree")
        auth_dir = auth_key.parent
        if auth_state.parent != auth_dir or auth_socket.parent != auth_dir:
            raise D08ControllerError(f"{node} AUTH paths do not share its private AUTH directory")
        observer_public_hash = str(observer_key_hashes[node])
        authority_public_hash = str(authority_key_hashes[node])
        if not re.fullmatch(r"[0-9a-f]{64}", observer_public_hash):
            raise D08ControllerError(f"{node} observer public-key digest is malformed")
        if not re.fullmatch(r"[0-9a-f]{64}", authority_public_hash):
            raise D08ControllerError(f"{node} AUTH public-key pin digest is malformed")
        socket_owner, socket_mode = pep_socket_owners[node], pep_socket_modes[node]
        if type(socket_owner) is not int or socket_owner < 0 or type(socket_mode) is not int:
            raise D08ControllerError(f"{node} PEP socket metadata is malformed")
        if (socket_owner != role_uids["pep"] or socket_gid != pep_gid or socket_mode != 0o660):
            raise D08ControllerError(f"{node} PEP socket owner, group or mode differs from the D04 contract")
        basis_path = auth_dir / f"d08-test-d2-032-{node}-basis.json"
        output[node] = {
            "node_id": node,
            "uids": role_uids,
            "auth_gid": auth_gid,
            "pep_gid": pep_gid,
            "pep_socket_group_gid": socket_gid,
            "pep_expected_pid": pep_pid,
            "pep_process": None,
            "pep_binary": str(pep_binary),
            "pep_argv": pep_argv,
            "probe_script_path": str(MODULE_PATH),
            "probe_script_sha256": MODULE_SHA256,
            "d06_helper_path": str(D06_HELPER_PATH),
            "d06_helper_sha256": D06_HELPER_SHA256,
            "auth_binary": str(_absolute(auth_argv[0], "AUTH binary")),
            "auth_process": None,
            "auth_directory": str(auth_dir),
            "auth_key_path": str(auth_key),
            "presenter_key_path": str(presenter_key),
            "presenter_id": presenter_id,
            "auth_state_directory": str(auth_state),
            "auth_socket": str(auth_socket),
            "pep_socket": str(pep_socket),
            "observer_public_key_path": str(observer_public),
            "observer_public_key_sha256": observer_public_hash,
            "authority_public_key_sha256": authority_public_hash,
            "pep_socket_owner_uid": socket_owner,
            "pep_socket_mode": socket_mode,
            "basis_path": str(basis_path),
            "auth_argv": auth_argv_with_live_basis(auth_argv, basis_path),
        }
    # Record sharing as observed in the map; never assume ten distinct evidence keys.
    by_digest: dict[str, list[str]] = {}
    for node, digest in observer_key_hashes.items():
        by_digest.setdefault(digest, []).append(node)
    for row in output.values():
        row["observer_key_groups"] = [sorted(group) for group in by_digest.values()]
    return output


def _read_proc_file(path: Path, limit: int = 65_536) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise D08ControllerError("cannot read the selected AUTH process identity") from exc
    try:
        data = os.read(fd, limit + 1)
        if len(data) > limit:
            raise D08ControllerError("AUTH process identity field exceeds its bound")
        return data
    finally:
        os.close(fd)


def _proc_start_ticks(data: bytes) -> int:
    try:
        fields = data.decode("ascii", "strict").rsplit(")", 1)[1].split()
        value = int(fields[19])
    except (UnicodeDecodeError, IndexError, ValueError) as exc:
        raise D08ControllerError("AUTH process start identity is malformed") from exc
    if value <= 0:
        raise D08ControllerError("AUTH process has no valid start identity")
    return value


def bind_live_auth_process(
    route: Mapping[str, Any], pid: int, proc_root: str | Path = "/proc"
) -> dict[str, Any]:
    """Bind a caller PID to the actual node AUTH executable, UID and basis argv."""
    if type(pid) is not int or pid <= 1:
        raise D08ControllerError("AUTH PID must be a live non-init PID")
    node = str(route.get("node_id", ""))
    if node not in NODES:
        raise D08ControllerError("AUTH process route has an unknown node")
    proc = Path(proc_root) / str(pid)
    expected_argv = route.get("auth_argv")
    expected_exe = _absolute(str(route.get("auth_binary", "")), "AUTH binary")
    expected_uid = int(route["uids"]["auth"])
    if not isinstance(expected_argv, list) or not expected_argv or expected_argv[0] != str(expected_exe):
        raise D08ControllerError(f"{node} D08 AUTH argv does not bind its binary")
    try:
        first_stat = _read_proc_file(proc / "stat")
        status = _read_proc_file(proc / "status").decode("ascii", "strict").splitlines()
        cmdline = _read_proc_file(proc / "cmdline")
        observed_exe = (proc / "exe").stat()
        expected_exe_stat = expected_exe.stat()
        second_cmdline = _read_proc_file(proc / "cmdline")
        second_exe = (proc / "exe").stat()
        second_stat = _read_proc_file(proc / "stat")
    except (OSError, UnicodeDecodeError) as exc:
        raise D08ControllerError(f"{node} AUTH process disappeared during identity binding") from exc
    if not stat.S_ISREG(expected_exe_stat.st_mode) or not expected_exe_stat.st_mode & 0o111:
        raise D08ControllerError(f"{node} pinned AUTH executable is not an executable regular file")
    status_fields = {key: value.strip() for row in status if ":" in row
                     for key, value in [row.split(":", 1)]}
    try:
        actual_uid = int(status_fields["Uid"].split()[1])
        actual_gid = int(status_fields["Gid"].split()[1])
        actual_caps = int(status_fields["CapEff"], 16)
        actual_argv = [part.decode("utf-8", "strict") for part in cmdline.split(b"\0") if part]
    except (KeyError, IndexError, UnicodeDecodeError, ValueError) as exc:
        raise D08ControllerError(f"{node} AUTH process status or argv is malformed") from exc
    start_ticks = _proc_start_ticks(first_stat)
    if (_proc_start_ticks(second_stat) != start_ticks or cmdline != second_cmdline or
            (observed_exe.st_dev, observed_exe.st_ino) != (second_exe.st_dev, second_exe.st_ino) or
            actual_uid != expected_uid or actual_gid != int(route["auth_gid"]) or actual_caps != 0 or
            actual_argv != expected_argv or
            (observed_exe.st_dev, observed_exe.st_ino) != (expected_exe_stat.st_dev, expected_exe_stat.st_ino)):
        raise D08ControllerError(f"{node} PID is not the pinned AUTH process with the fresh basis argv")
    bound = dict(route)
    bound["auth_process"] = {
        "pid": pid,
        "start_ticks": start_ticks,
        "effective_uid": actual_uid,
        "effective_gid": actual_gid,
        "effective_capabilities": "0",
        "executable_device": observed_exe.st_dev,
        "executable_inode": observed_exe.st_ino,
        "argv_sha256": hashlib.sha256(json.dumps(expected_argv, separators=(",", ":")).encode()).hexdigest(),
    }
    return bound


def bind_live_pep_process(route: Mapping[str, Any], proc_root: str | Path = "/proc") -> dict[str, Any]:
    """Bind D04's observed PEP socket PID to the planned live PEP process."""
    node = str(route.get("node_id", ""))
    pid = route.get("pep_expected_pid")
    if node not in NODES or type(pid) is not int or pid <= 1:
        raise D08ControllerError("PEP process route has an invalid node or D04 socket peer PID")
    proc = Path(proc_root) / str(pid)
    expected_argv = route.get("pep_argv")
    expected_exe = _absolute(str(route.get("pep_binary", "")), "PEP binary")
    expected_uid = int(route["uids"]["pep"])
    expected_gid = int(route["pep_gid"])
    if not isinstance(expected_argv, list) or not expected_argv or expected_argv[0] != str(expected_exe):
        raise D08ControllerError(f"{node} D04 PEP argv does not bind its binary")
    try:
        first_stat = _read_proc_file(proc / "stat")
        status = _read_proc_file(proc / "status").decode("ascii", "strict").splitlines()
        cmdline = _read_proc_file(proc / "cmdline")
        observed_exe = (proc / "exe").stat()
        expected_exe_stat = expected_exe.stat()
        second_cmdline = _read_proc_file(proc / "cmdline")
        second_exe = (proc / "exe").stat()
        second_stat = _read_proc_file(proc / "stat")
    except (OSError, UnicodeDecodeError) as exc:
        raise D08ControllerError(f"{node} PEP process disappeared during identity binding") from exc
    if not stat.S_ISREG(expected_exe_stat.st_mode) or not expected_exe_stat.st_mode & 0o111:
        raise D08ControllerError(f"{node} pinned PEP executable is not an executable regular file")
    status_fields = {key: value.strip() for row in status if ":" in row
                     for key, value in [row.split(":", 1)]}
    try:
        actual_uid = int(status_fields["Uid"].split()[1])
        actual_gid = int(status_fields["Gid"].split()[1])
        actual_caps = int(status_fields["CapEff"], 16)
        actual_argv = [part.decode("utf-8", "strict") for part in cmdline.split(b"\0") if part]
    except (KeyError, IndexError, UnicodeDecodeError, ValueError) as exc:
        raise D08ControllerError(f"{node} PEP process status or argv is malformed") from exc
    start_ticks = _proc_start_ticks(first_stat)
    if (_proc_start_ticks(second_stat) != start_ticks or cmdline != second_cmdline or
            (observed_exe.st_dev, observed_exe.st_ino) != (second_exe.st_dev, second_exe.st_ino) or
            actual_uid != expected_uid or actual_gid != expected_gid or actual_caps != 0 or
            actual_argv != expected_argv or
            (observed_exe.st_dev, observed_exe.st_ino) != (expected_exe_stat.st_dev, expected_exe_stat.st_ino)):
        raise D08ControllerError(f"{node} socket peer PID is not the pinned D04 PEP process")
    bound = dict(route)
    bound["pep_process"] = {
        "pid": pid,
        "start_ticks": start_ticks,
        "effective_uid": actual_uid,
        "effective_gid": actual_gid,
        "effective_capabilities": "0",
        "executable_device": observed_exe.st_dev,
        "executable_inode": observed_exe.st_ino,
        "argv_sha256": hashlib.sha256(json.dumps(expected_argv, separators=(",", ":")).encode()).hexdigest(),
    }
    return bound


def build_isolated_client_argv(
    route: Mapping[str, Any], unit_name: str,
    proc_root: str | Path = "/proc",
) -> list[str]:
    """Build the keyless AUTH-UID client unit; callers must check its receipt first."""
    node = str(route.get("node_id", ""))
    if node not in NODES or not re.fullmatch(r"kargus-d08-role-[a-z0-9-]{8,48}", unit_name):
        raise D08ControllerError("invalid D08 node or transient unit name")
    uids = route.get("uids")
    if not isinstance(uids, Mapping):
        raise D08ControllerError(f"{node} lacks role UIDs")
    auth_uid = int(uids["auth"])
    auth_gid = int(route["auth_gid"])
    pep_uid = int(uids["pep"])
    process = route.get("auth_process")
    if not isinstance(process, Mapping) or process.get("effective_uid") != auth_uid:
        raise D08ControllerError(f"{node} AUTH process has not been independently bound")
    auth_pid = int(process.get("pid", -1))
    current = bind_live_auth_process(route, auth_pid, proc_root)
    if current["auth_process"] != process:
        raise D08ControllerError(f"{node} AUTH process changed after identity binding")
    pep_process = route.get("pep_process")
    if not isinstance(pep_process, Mapping):
        raise D08ControllerError(f"{node} live PEP socket peer has not been bound")
    current_pep = bind_live_pep_process(route, proc_root)
    if current_pep["pep_process"] != pep_process:
        raise D08ControllerError(f"{node} PEP process changed after identity binding")
    if min(auth_uid, pep_uid, auth_gid) <= 0 or auth_pid <= 1:
        raise D08ControllerError(f"{node} transient client identity is invalid")
    auth_dir = _absolute(str(route["auth_directory"]), "AUTH directory")
    auth_key = _absolute(str(route["auth_key_path"]), "AUTH signing key")
    presenter_key = _absolute(str(route["presenter_key_path"]), "AUTH presenter key")
    auth_state = _absolute(str(route["auth_state_directory"]), "AUTH state directory")
    pep_socket = _absolute(str(route["pep_socket"]), "PEP socket")
    if any(path.parent != auth_dir for path in (auth_key, presenter_key, auth_state)):
        raise D08ControllerError(f"{node} protected AUTH paths escape its private directory")
    script = _pinned_probe_script(route)
    return [
        "systemd-run", "--quiet", "--pipe", "--wait", "--collect",
        f"--unit={unit_name}", f"--uid={auth_uid}", f"--gid={auth_gid}",
        f"--property=SupplementaryGroups={int(route['pep_gid'])}",
        "--property=PrivateMounts=yes", "--property=PrivatePIDs=yes",
        "--property=PrivateTmp=yes", "--property=ProtectSystem=strict",
        "--property=ProtectHome=yes", "--property=NoNewPrivileges=yes",
        "--property=CapabilityBoundingSet=", "--property=AmbientCapabilities=",
        "--property=RestrictAddressFamilies=AF_UNIX", "--property=UMask=0077",
        f"--property=InaccessiblePaths={auth_dir}", "--", sys.executable, str(script),
        "preflight-and-bind-connection", "--node", node, "--expected-uid", str(auth_uid),
        "--auth-host-pid", str(auth_pid), "--auth-key", str(auth_key),
        "--presenter-key", str(presenter_key), "--auth-state", str(auth_state),
        "--pep-socket", str(pep_socket), "--expected-gid", str(auth_gid),
        "--expected-pep-uid", str(pep_uid), "--expected-pep-gid", str(int(route["pep_gid"])),
        "--expected-pep-socket-owner", str(int(route["pep_socket_owner_uid"])),
        "--expected-pep-socket-group", str(int(route["pep_socket_group_gid"])),
        "--expected-pep-socket-mode", str(int(route["pep_socket_mode"])),
        "--expected-controller-sha256", str(route["probe_script_sha256"]),
        "--expected-d06-helper-sha256", str(route["d06_helper_sha256"]),
    ]


def _read_status() -> dict[str, str]:
    try:
        rows = Path("/proc/self/status").read_text(encoding="ascii").splitlines()
    except OSError as exc:
        raise D08ControllerError("cannot read isolated client process status") from exc
    result = {}
    for row in rows:
        key, separator, value = row.partition(":")
        if separator:
            result[key] = value.strip()
    if "CapEff" not in result or "NoNewPrivs" not in result:
        raise D08ControllerError("isolated client status omits required privilege fields")
    return result


def _open_probe(path: str, directory: bool) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if directory:
        flags |= getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return {"opened": False, "errno": exc.errno}
    else:
        os.close(fd)
        return {"opened": True, "errno": None}


def collect_preflight_receipt(
    *, node_id: str, expected_uid: int, expected_gid: int, auth_host_pid: int,
    auth_key: str, presenter_key: str, auth_state: str,
    pep_socket: str, expected_pep_uid: int, expected_pep_gid: int,
    expected_pep_socket_owner: int, expected_pep_socket_group: int, expected_pep_socket_mode: int,
) -> dict[str, Any]:
    """Collect only public isolation facts inside the transient client namespace."""
    if node_id not in NODES or os.geteuid() != expected_uid or os.getegid() != expected_gid:
        raise D08ControllerError("transient client is not the expected AUTH UID")
    status = _read_status()
    pid_prefix = Path("/proc") / str(auth_host_pid)
    try:
        socket_info = os.stat(pep_socket, follow_symlinks=False)
        socket_ok = stat.S_ISSOCK(socket_info.st_mode)
    except OSError:
        socket_info = None
        socket_ok = False
    return {
        "schema": PREFLIGHT_SCHEMA,
        "node_id": node_id,
        "euid": os.geteuid(),
        "egid": os.getegid(),
        "effective_capabilities": status["CapEff"],
        "no_new_privs": status["NoNewPrivs"] == "1",
        "auth_path_access": {
            "signing_key": _open_probe(auth_key, False),
            "presenter_key": _open_probe(presenter_key, False),
            "state_directory": _open_probe(auth_state, True),
        },
        "auth_host_process_visible": {
            "status": os.path.lexists(pid_prefix / "status"),
            "root": os.path.lexists(pid_prefix / "root"),
            "fd": os.path.lexists(pid_prefix / "fd"),
        },
        "pep_socket": {
            "is_socket": bool(socket_ok),
            "uid": socket_info.st_uid if socket_info else None,
            "gid": socket_info.st_gid if socket_info else None,
            "mode": stat.S_IMODE(socket_info.st_mode) if socket_info else None,
            "pep_role_uid": expected_pep_uid,
            "pep_role_gid": expected_pep_gid,
            "expected_owner_uid": expected_pep_socket_owner,
            "expected_group_gid": expected_pep_socket_group,
            "expected_mode": expected_pep_socket_mode,
        },
    }


def validate_preflight_receipt(
    value: Mapping[str, Any], node_id: str, expected_uid: int, expected_gid: int,
    expected_pep_uid: int, expected_pep_gid: int,
    expected_socket_owner: int, expected_socket_group: int, expected_socket_mode: int,
) -> None:
    """Fail closed unless every required AUTH-UID isolation fact is proven."""
    if value.get("schema") != PREFLIGHT_SCHEMA or value.get("node_id") != node_id:
        raise D08ControllerError("preflight receipt identity or schema mismatch")
    if (value.get("euid") != expected_uid or value.get("egid") != expected_gid or
            value.get("no_new_privs") is not True):
        raise D08ControllerError("preflight UID or NoNewPrivs check failed")
    try:
        caps = int(str(value.get("effective_capabilities")), 16)
    except (TypeError, ValueError) as exc:
        raise D08ControllerError("preflight CapEff is malformed") from exc
    if caps != 0:
        raise D08ControllerError("preflight client retains effective capabilities")
    path_access = value.get("auth_path_access")
    if not isinstance(path_access, Mapping) or set(path_access) != {"signing_key", "presenter_key", "state_directory"}:
        raise D08ControllerError("preflight does not cover all AUTH key and state paths")
    for label, result in path_access.items():
        if (not isinstance(result, Mapping) or result.get("opened") is not False or
                result.get("errno") not in AUTH_DENIAL_ERRNOS):
            raise D08ControllerError(f"preflight can access AUTH {label}")
    visible = value.get("auth_host_process_visible")
    if not isinstance(visible, Mapping) or any(visible.get(name) is not False for name in ("status", "root", "fd")):
        raise D08ControllerError("preflight can inspect the live AUTH process")
    pep = value.get("pep_socket")
    if (not isinstance(pep, Mapping) or pep.get("is_socket") is not True or
            pep.get("pep_role_uid") != expected_pep_uid or
            pep.get("pep_role_gid") != expected_pep_gid or
            pep.get("uid") != pep.get("expected_owner_uid") or
            pep.get("expected_owner_uid") != expected_socket_owner or
            pep.get("gid") != pep.get("expected_group_gid") or
            pep.get("expected_group_gid") != expected_socket_group or
            pep.get("uid") != expected_pep_uid or pep.get("gid") != expected_pep_gid or
            pep.get("mode") != expected_socket_mode or pep.get("expected_mode") != expected_socket_mode):
        raise D08ControllerError("preflight cannot verify the live D04 PEP socket owner, group and mode")


def decode_pep_reply(data: bytes) -> dict[str, Any]:
    """Decode public outcome metadata from a bounded D04 PEP reply."""
    if not 16 <= len(data) <= MAX_PEP_REPLY:
        raise D08ControllerError("PEP reply is outside its bounded size")
    return {
        "outcome_code": int.from_bytes(data[0:4], "big", signed=True),
        "confirmation_code": int.from_bytes(data[4:8], "big", signed=True),
        "latency_ns": int.from_bytes(data[8:16], "big"),
        "reply_sha256": hashlib.sha256(data).hexdigest(),
    }


def _socket_peer_credentials(stream: Any) -> tuple[int, int, int]:
    import socket

    peer_option = getattr(socket, "SO_PEERCRED", None)
    if peer_option is None:
        raise D08ControllerError("SO_PEERCRED is unavailable for the live PEP connection")
    try:
        data = stream.getsockopt(socket.SOL_SOCKET, peer_option, struct.calcsize("3i"))
        if len(data) != struct.calcsize("3i"):
            raise D08ControllerError("live PEP SO_PEERCRED response has an invalid size")
        return struct.unpack("3i", data)
    except OSError as exc:
        raise D08ControllerError("cannot read live PEP SO_PEERCRED") from exc


def verify_live_pep_socket(route: Mapping[str, Any], proc_root: str | Path = "/proc") -> dict[str, Any]:
    """Verify the D04 PEP socket still belongs to its pinned live process."""
    import socket

    process = route.get("pep_process")
    if not isinstance(process, Mapping):
        raise D08ControllerError("D04 PEP process identity has not been pinned")
    current = bind_live_pep_process(route, proc_root)
    if current["pep_process"] != process:
        raise D08ControllerError("D04 PEP process changed after socket-peer binding")
    path = _absolute(str(route["pep_socket"]), "PEP socket")
    try:
        info = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise D08ControllerError("cannot stat the live D04 PEP socket") from exc
    if (route["pep_socket_owner_uid"] != route["uids"]["pep"] or
            route["pep_socket_group_gid"] != route["pep_gid"] or
            route["pep_socket_mode"] != 0o660 or
            not stat.S_ISSOCK(info.st_mode) or info.st_uid != route["pep_socket_owner_uid"] or
            info.st_gid != route["pep_socket_group_gid"] or
            stat.S_IMODE(info.st_mode) != route["pep_socket_mode"]):
        raise D08ControllerError("live D04 PEP socket owner, group or mode changed")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(2)
            peer.connect(str(path))
            pid, uid, gid = _socket_peer_credentials(peer)
    except OSError as exc:
        raise D08ControllerError("cannot connect to the pinned live D04 PEP socket") from exc
    if (pid != process["pid"] or uid != route["uids"]["pep"] or gid != route["pep_gid"]):
        raise D08ControllerError("live D04 PEP socket peer credentials differ from its pinned process")
    return {"pid": pid, "uid": uid, "gid": gid, "start_ticks": process["start_ticks"],
            "executable_inode": process["executable_inode"],
            "socket_owner_uid": info.st_uid, "socket_group_gid": info.st_gid,
            "socket_mode": stat.S_IMODE(info.st_mode)}


def exchange_raw_pep_frame(
    stream: Any, frame: bytes, expected_peer_pid: int, expected_peer_uid: int, expected_peer_gid: int
) -> dict[str, Any]:
    """Send a single raw capability envelope over the live PEP's bounded UDS framing."""
    if not 0 < len(frame) <= MAX_PEP_FRAME:
        raise D08ControllerError("candidate capability envelope is outside its frame bound")
    peer_pid, peer_uid, peer_gid = _socket_peer_credentials(stream)
    if (peer_pid != expected_peer_pid or peer_uid != expected_peer_uid or peer_gid != expected_peer_gid):
        raise D08ControllerError("connected PEP SO_PEERCRED differs from the pinned PID namespace mapping")
    stream.sendall(struct.pack(">I", len(frame)) + frame)
    header = _recv_exact(stream, 4)
    size = int.from_bytes(header, "big")
    if not 16 <= size <= MAX_PEP_REPLY:
        raise D08ControllerError("PEP reply length is outside its bound")
    result = decode_pep_reply(_recv_exact(stream, size))
    result.update({"peer_pid": peer_pid, "peer_uid": peer_uid, "peer_gid": peer_gid})
    return result


def _recv_exact(stream: Any, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise D08ControllerError("PEP closed the bounded reply before completion")
        data.extend(part)
    return bytes(data)


def _read_proto_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    start = offset
    for shift in range(0, 70, 7):
        if offset >= len(data):
            raise D08ControllerError("truncated capability envelope protobuf")
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            raise D08ControllerError("capability envelope protobuf varint overflows")
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            length = offset - start
            if length > 1 and value < (1 << (7 * (length - 1))):
                raise D08ControllerError("capability envelope protobuf varint is not canonical")
            return value, offset
    raise D08ControllerError("capability envelope protobuf varint exceeds ten bytes")


def _read_proto_bytes(data: bytes, allowed_fields: set[int]) -> dict[int, list[bytes]]:
    result: dict[int, list[bytes]] = {}
    offset = 0
    while offset < len(data):
        tag, offset = _read_proto_varint(data, offset)
        field, wire_type = tag >> 3, tag & 7
        if field not in allowed_fields or wire_type != 2:
            raise D08ControllerError("capability envelope contains an unknown protobuf field")
        size, offset = _read_proto_varint(data, offset)
        end = offset + size
        if size > MAX_PEP_FRAME or end > len(data):
            raise D08ControllerError("capability envelope protobuf field exceeds its bound")
        result.setdefault(field, []).append(data[offset:end])
        offset = end
    return result


def _read_proto_message(data: bytes, field_wires: Mapping[int, int]) -> dict[int, list[int | bytes]]:
    """Parse a small bounded protobuf message and reject unknown or duplicate fields."""
    result: dict[int, list[int | bytes]] = {}
    offset = 0
    last_field = 0
    while offset < len(data):
        tag, offset = _read_proto_varint(data, offset)
        field, wire = tag >> 3, tag & 7
        if field <= last_field or field_wires.get(field) != wire:
            raise D08ControllerError("candidate O5 protobuf has an unknown field or wire type")
        last_field = field
        if field in result:
            raise D08ControllerError("candidate O5 protobuf repeats a singular field")
        if wire == 0:
            value, offset = _read_proto_varint(data, offset)
        elif wire == 2:
            size, offset = _read_proto_varint(data, offset)
            end = offset + size
            if size > MAX_PEP_FRAME or end > len(data):
                raise D08ControllerError("candidate O5 protobuf field exceeds its bound")
            value = data[offset:end]
            offset = end
        elif wire == 1:
            if offset + 8 > len(data):
                raise D08ControllerError("candidate O5 protobuf fixed64 field is truncated")
            value = data[offset:offset + 8]
            offset += 8
        elif wire == 5:
            if offset + 4 > len(data):
                raise D08ControllerError("candidate O5 protobuf fixed32 field is truncated")
            value = data[offset:offset + 4]
            offset += 4
        else:
            raise D08ControllerError("candidate O5 protobuf uses an unsupported wire type")
        result[field] = [value]
    return result


def _validate_o5_payload(payload: bytes) -> dict[int, list[int | bytes]]:
    # Field numbers and wire types are pinned to contracts/protobuf/kargus/v1/capability.proto.
    string_or_message = {1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 13, 15, 16, 17, 18, 20}
    varint = {6, 12, 14, 19, 21, 22, 23, 24}
    fields = _read_proto_message(payload, {**{key: 2 for key in string_or_message},
                                          **{key: 0 for key in varint}})
    # Field 24 is optional in proto3; omitted/zero denotes the documented legacy token.
    required = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 21, 22, 23}
    if not required.issubset(fields) or 13 not in fields:
        raise D08ControllerError("candidate payload is not a complete O5 capability token")
    try:
        for field in (1, 2, 3, 9, 13, 15):
            bytes(fields[field][0]).decode("utf-8", "strict")
        text_fields = {field: bytes(fields[field][0]).decode("utf-8", "strict")
                       for field in (1, 2, 3, 9, 13, 15)}
    except (UnicodeDecodeError, TypeError) as exc:
        raise D08ControllerError("candidate O5 string field is malformed") from exc
    uuid_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    if (not text_fields[1] or len(text_fields[1]) > 128 or not text_fields[2] or
            not text_fields[3] or not text_fields[9] or
            not re.fullmatch(uuid_pattern, text_fields[13]) or not text_fields[15]):
        raise D08ControllerError("candidate O5 identity fields are incomplete")
    if (len(fields[4][0]) != 32 or len(fields[7][0]) != 32 or
            not int(fields[6][0]) or not int(fields[12][0]) or not int(fields[14][0]) or
            int(fields[23][0]) != 1 or
            (19 in fields and not isinstance(fields[19][0], int))):
        raise D08ControllerError("candidate O5 key, digest or version fields are invalid")
    # Nested proto messages must themselves be valid protobuf byte streams.
    nested_wire_types = {
        5: {1: 2, 2: 2, 3: 0, 4: 0, 5: 0},  # ProcessAnchor
        8: {1: 0, 2: 0, 3: 0, 4: 0},       # ParameterBounds
        10: {1: 0, 2: 0},                   # FreshnessEpochs
        11: {1: 0, 2: 0},                   # ValidityWindow
        18: {1: 0, 2: 0, 3: 0, 4: 2, 5: 0}, # ClockQuality
        20: {1: 2, 2: 0, 3: 0},             # ChallengeCoordinate
    }
    for field, types in nested_wire_types.items():
        if field in fields:
            _read_proto_message(bytes(fields[field][0]), types)
    return fields


def _encode_proto_bytes(field: int, data: bytes) -> bytes:
    def varint(value: int) -> bytes:
        output = bytearray()
        while value > 0x7F:
            output.append((value & 0x7F) | 0x80)
            value >>= 7
        output.append(value)
        return bytes(output)
    return varint((field << 3) | 2) + varint(len(data)) + data


def _parse_capability_envelope(frame: bytes) -> tuple[str, bytes, str, bytes]:
    if not 0 < len(frame) <= MAX_PEP_FRAME:
        raise D08ControllerError("candidate capability envelope is outside its frame bound")
    fields = _read_proto_bytes(frame, {1, 2, 3})
    if (len(fields.get(1, [])) != 1 or len(fields.get(2, [])) != 1 or
            len(fields.get(3, [])) != 1):
        raise D08ControllerError("candidate must contain one type, payload and signature")
    try:
        payload_type = fields[1][0].decode("utf-8", "strict")
        signer_id = _read_proto_bytes(fields[3][0], {1, 2})
        key_id = signer_id[1][0].decode("ascii", "strict")
    except (UnicodeDecodeError, KeyError, IndexError) as exc:
        raise D08ControllerError("candidate capability signature metadata is malformed") from exc
    if len(signer_id.get(1, [])) != 1 or len(signer_id.get(2, [])) != 1:
        raise D08ControllerError("candidate must contain one signer ID and signature")
    payload, signature = fields[2][0], signer_id[2][0]
    if not re.fullmatch(r"[0-9a-f]{32}", key_id) or len(signature) != 64:
        raise D08ControllerError("candidate signer ID or Ed25519 signature length is invalid")
    canonical = (_encode_proto_bytes(1, payload_type.encode("utf-8")) +
                 _encode_proto_bytes(2, payload) +
                 _encode_proto_bytes(3, _encode_proto_bytes(1, key_id.encode("ascii")) +
                                     _encode_proto_bytes(2, signature)))
    if canonical != frame:
        raise D08ControllerError("candidate capability envelope is not canonical protobuf")
    return payload_type, payload, key_id, signature


def _read_public_key(path: str | Path, expected_sha256: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise D08ControllerError("cannot safely open the enrolled observer public key") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != 32:
            raise D08ControllerError("enrolled observer public key is not a fixed-width regular file")
        key = os.read(fd, 33)
        if len(key) != 32 or hashlib.sha256(key).hexdigest() != expected_sha256:
            raise D08ControllerError("enrolled observer public key differs from the frozen digest")
        return key
    finally:
        os.close(fd)


def verify_wrong_role_candidate(frame: bytes, route: Mapping[str, Any]) -> dict[str, Any]:
    """Verify the candidate is a valid O5 signed by this node's enrolled evidence key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    payload_type, payload, key_id, signature = _parse_capability_envelope(frame)
    if payload_type != "application/vnd.kargus.capability+proto":
        raise D08ControllerError("candidate payload type is not the canonical capability type")
    token_fields = _validate_o5_payload(payload)
    try:
        presenter_id = bytes(token_fields[3][0]).decode("utf-8", "strict")
    except (UnicodeDecodeError, TypeError) as exc:
        raise D08ControllerError("candidate O5 presenter identity is malformed") from exc
    if presenter_id != route.get("presenter_id"):
        raise D08ControllerError("candidate O5 presenter does not match this node's D04 AUTH identity")
    public_key = _read_public_key(str(route["observer_public_key_path"]),
                                  str(route["observer_public_key_sha256"]))
    expected_key_id = d06_reconcile.blake3(public_key)[:16].hex()
    if key_id != expected_key_id:
        raise D08ControllerError("candidate key ID does not map to the enrolled observer key")
    pae = d06_reconcile.dsse_pae(payload_type.encode("utf-8"), payload)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, pae)
    except (InvalidSignature, ValueError) as exc:
        raise D08ControllerError("candidate does not verify under the enrolled observer key") from exc
    return {
        "payload_type": payload_type,
        "presenter_spiffe_id": presenter_id,
        "signer_key_id": key_id,
        "signature_verified": True,
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
    }


def _read_result_line(stream: Any, deadline: float, buffered: bytearray) -> bytes:
    import selectors

    selector = selectors.DefaultSelector()
    try:
        selector.register(stream.fileno(), selectors.EVENT_READ)
        while b"\n" not in buffered:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise D08ControllerError("isolated PEP client exceeded its bounded output deadline")
            try:
                part = os.read(stream.fileno(), 4096)
            except BlockingIOError:
                continue
            if not part:
                raise D08ControllerError("isolated PEP client closed output before a complete result")
            buffered.extend(part)
            if len(buffered) > 2 * (64 * 1024 + 1):
                raise D08ControllerError("isolated PEP client output exceeds its combined bound")
    finally:
        selector.close()
    newline = buffered.index(b"\n")
    line = bytes(buffered[:newline + 1])
    del buffered[:newline + 1]
    if not line or len(line) > 64 * 1024 or not line.endswith(b"\n"):
        raise D08ControllerError("isolated PEP client emitted an invalid bounded result line")
    return line


def _write_stdin_bytes(stream: Any, message: bytes, deadline: float) -> None:
    import selectors

    descriptor = stream.fileno()
    current = os.get_blocking(descriptor)
    if current:
        os.set_blocking(descriptor, False)
    selector = selectors.DefaultSelector()
    view = memoryview(message)
    offset = 0
    try:
        selector.register(descriptor, selectors.EVENT_WRITE)
        while offset < len(view):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise D08ControllerError("isolated PEP client did not accept the bounded control message in time")
            try:
                offset += os.write(descriptor, view[offset:])
            except BlockingIOError:
                continue
    finally:
        selector.close()
        if current:
            os.set_blocking(descriptor, True)


def _json_line(line: bytes, label: str) -> dict[str, Any]:
    try:
        result = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise D08ControllerError(f"isolated PEP client {label} is invalid JSON") from exc
    if type(result) is not dict:
        raise D08ControllerError(f"isolated PEP client {label} is not an object")
    return result


def _validate_wrong_role_outcome(reply: Mapping[str, Any]) -> None:
    if reply.get("outcome_code") != OUTCOME_REJECTED_SIGNATURE_INVALID:
        raise D08ControllerError("live PEP did not reject the enrolled observer signer at AUTH signature check")


def _validate_isolated_client_argv(argv: Sequence[str], route: Mapping[str, Any],
                                   proc_root: str | Path) -> str:
    values = list(argv)
    separators = [index for index, value in enumerate(values) if value == "--"]
    units = [value.removeprefix("--unit=") for value in values if value.startswith("--unit=")]
    if len(separators) != 1 or len(units) != 1:
        raise D08ControllerError("isolated PEP client command is not one transient unit")
    separator = separators[0]
    if separator + 3 >= len(values) or values[separator + 1] != sys.executable:
        raise D08ControllerError("isolated PEP client executable is not the pinned interpreter")
    if values[separator + 2] != str(_pinned_probe_script(route)):
        raise D08ControllerError("isolated PEP client does not execute the pinned controller script")
    expected = build_isolated_client_argv(route, units[0], proc_root)
    if values != expected:
        raise D08ControllerError("isolated PEP client command differs from the reviewed AUTH-UID sandbox")
    return units[0]


def _systemd_main_pid(unit_name: str, deadline: float) -> int:
    systemctl = Path("/usr/bin/systemctl")
    if not systemctl.is_file():
        raise D08ControllerError("systemctl is unavailable for transient client PID binding")
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        try:
            result = subprocess.run(
                [str(systemctl), "show", "--property=MainPID", "--value", unit_name],
                check=True, capture_output=True, text=True, timeout=min(2, remaining),
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            value = int(result.stdout.strip())
            if value > 1:
                return value
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            if time.monotonic() >= deadline:
                raise D08ControllerError("cannot resolve the transient client's host PID") from exc
        time.sleep(min(.025, max(0, deadline - time.monotonic())))
    raise D08ControllerError("transient systemd unit did not publish a live MainPID")


def _pidfd_getfd(pidfd: int, target_fd: int) -> int:
    import ctypes
    import platform

    if platform.machine().lower() not in {"x86_64", "aarch64"}:
        raise D08ControllerError("host peer PID mapping is unsupported on this architecture")
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.syscall(ctypes.c_long(438), ctypes.c_int(pidfd), ctypes.c_int(target_fd), ctypes.c_uint(0))
    if result < 0:
        error = ctypes.get_errno()
        raise D08ControllerError(f"pidfd_getfd could not inspect the actual PEP connection (errno {error})")
    return int(result)


def _pidfd_alive(pidfd: int) -> bool:
    import select

    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    return not poller.poll(0)


def _verify_transient_probe_identity(
    pid: int, argv: Sequence[str], route: Mapping[str, Any], proc_root: str | Path = "/proc"
) -> dict[str, Any]:
    proc = Path(proc_root) / str(pid)
    expected_exe = _absolute(str(argv[0]), "transient client interpreter")
    try:
        first_stat = _read_proc_file(proc / "stat")
        status = _read_proc_file(proc / "status").decode("ascii", "strict").splitlines()
        cmdline = _read_proc_file(proc / "cmdline")
        executable = (proc / "exe").stat()
        expected = expected_exe.stat()
        pid_namespace = (proc / "ns/pid").stat().st_ino
        host_pid_namespace = (Path(proc_root) / "self/ns/pid").stat().st_ino
        second_stat = _read_proc_file(proc / "stat")
    except (OSError, UnicodeDecodeError) as exc:
        raise D08ControllerError("cannot bind systemd MainPID to the isolated client process") from exc
    fields = {key: value.strip() for row in status if ":" in row
              for key, value in [row.split(":", 1)]}
    try:
        uid = int(fields["Uid"].split()[1])
        gid = int(fields["Gid"].split()[1])
        caps = int(fields["CapEff"], 16)
        no_new_privs = int(fields["NoNewPrivs"])
        supplementary_groups = {int(value) for value in fields["Groups"].split()}
        actual_argv = [part.decode("utf-8", "strict") for part in cmdline.split(b"\0") if part]
    except (KeyError, IndexError, UnicodeDecodeError, ValueError) as exc:
        raise D08ControllerError("transient client process identity fields are malformed") from exc
    start_ticks = _proc_start_ticks(first_stat)
    if (_proc_start_ticks(second_stat) != start_ticks or actual_argv != list(argv) or
            (executable.st_dev, executable.st_ino) != (expected.st_dev, expected.st_ino) or
            uid != route["uids"]["auth"] or gid != route["auth_gid"] or caps != 0 or
            no_new_privs != 1 or int(route["pep_gid"]) not in supplementary_groups or
            pid_namespace == host_pid_namespace):
        raise D08ControllerError("systemd MainPID is not the pinned private-PID AUTH-UID client")
    return {"pid": pid, "start_ticks": start_ticks, "uid": uid, "gid": gid,
            "effective_capabilities": "0", "no_new_privs": no_new_privs,
            "pid_namespace_inode": pid_namespace, "argv_sha256": hashlib.sha256(
                json.dumps(list(argv), separators=(",", ":")).encode()).hexdigest()}


@contextmanager
def verified_transient_pep_connection(
    receipt: Mapping[str, Any], route: Mapping[str, Any], unit_name: str,
    process_argv: Sequence[str], deadline: float, proc_root: str | Path = "/proc",
) -> Iterator[tuple[dict[str, Any], Any]]:
    """Yield only a host-verified duplicate of the pinned client's actual PEP socket."""
    if (receipt.get("schema") != CONNECTION_SCHEMA or receipt.get("node_id") != route.get("node_id") or
            receipt.get("peer_pid") != 0 or receipt.get("peer_uid") != route["uids"]["pep"] or
            receipt.get("peer_gid") != route["pep_gid"] or type(receipt.get("socket_fd")) is not int or
            receipt["socket_fd"] <= 2):
        raise D08ControllerError("client SO_PEERCRED does not match the expected private-PID mapping")
    pid = _systemd_main_pid(unit_name, deadline)
    try:
        pidfd = os.pidfd_open(pid, 0)
    except (AttributeError, OSError) as exc:
        raise D08ControllerError("cannot pin the actual transient client process with pidfd") from exc
    duplicate = None
    connected = None
    try:
        client = _verify_transient_probe_identity(pid, process_argv, route, proc_root)
        if _systemd_main_pid(unit_name, deadline) != pid or not _pidfd_alive(pidfd):
            raise D08ControllerError("transient client changed or exited before its PEP connection was verified")
        duplicate = _pidfd_getfd(pidfd, int(receipt["socket_fd"]))
        try:
            import socket
            connected = socket.socket(fileno=duplicate)
            duplicate = None
            connected.settimeout(min(5, max(.001, deadline - time.monotonic())))
            peer_pid, peer_uid, peer_gid = _socket_peer_credentials(connected)
        except OSError as exc:
            raise D08ControllerError("cannot inspect SO_PEERCRED on the actual client connection") from exc
        if (peer_pid != route["pep_process"]["pid"] or peer_uid != route["uids"]["pep"] or
                peer_gid != route["pep_gid"]):
            raise D08ControllerError("actual candidate connection is not bound to the pinned D04 PEP PID")
        if _systemd_main_pid(unit_name, deadline) != pid or not _pidfd_alive(pidfd):
            raise D08ControllerError("transient client exited during actual PEP peer verification")
        proof = {"host_client": client, "client_peer_pid_namespace": 0,
                 "pep_pid": peer_pid, "pep_uid": peer_uid, "pep_gid": peer_gid,
                 "client_socket_fd": receipt["socket_fd"]}
        yield proof, connected
        if (_systemd_main_pid(unit_name, deadline) != pid or not _pidfd_alive(pidfd)):
            raise D08ControllerError("transient client exited or changed during the PEP request")
        _verify_transient_probe_identity(pid, process_argv, route, proc_root)
    finally:
        if connected is not None:
            connected.close()
        if duplicate is not None:
            os.close(duplicate)
        os.close(pidfd)


def run_isolated_client(
    argv: Sequence[str], candidate_frame: bytes, route: Mapping[str, Any], timeout_seconds: float = 10,
    proc_root: str | Path = "/proc",
) -> dict[str, Any]:
    """Run one bounded AUTH-UID test client and retain only redacted public output."""
    if not 0 < timeout_seconds <= 10:
        raise D08ControllerError("transient probe timeout is outside the ten-second bound")
    if not 0 < len(candidate_frame) <= MAX_PEP_FRAME:
        raise D08ControllerError("candidate capability envelope is outside its frame bound")
    candidate = verify_wrong_role_candidate(candidate_frame, route)
    node = str(route["node_id"])
    uids = route["uids"]
    pep_before = verify_live_pep_socket(route, proc_root)
    unit_name = _validate_isolated_client_argv(argv, route, proc_root)
    deadline = time.monotonic() + timeout_seconds
    process = None
    buffered = bytearray()
    try:
        process = subprocess.Popen(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        os.set_blocking(process.stdout.fileno(), False)
        first = _json_line(_read_result_line(process.stdout, deadline, buffered), "preflight")
        if first.get("schema") != PREFLIGHT_SCHEMA or first.get("node_id") != node:
            raise D08ControllerError("isolated PEP client preflight identity mismatch")
        validate_preflight_receipt(
            first, node, int(uids["auth"]), int(route["auth_gid"]), int(uids["pep"]),
            int(route["pep_gid"]), int(route["pep_socket_owner_uid"]),
            int(route["pep_socket_group_gid"]), int(route["pep_socket_mode"]))
        if process.stdin is None:
            raise D08ControllerError("isolated PEP client has no bounded control channel")
        connection = _json_line(_read_result_line(process.stdout, deadline, buffered), "connection")
        with verified_transient_pep_connection(
                connection, route, unit_name, argv[argv.index("--") + 1:], deadline, proc_root) as (proof, stream):
            _write_stdin_bytes(process.stdin, PEP_CONNECTION_ACK, deadline)
            reply = exchange_raw_pep_frame(
                stream, candidate_frame, int(route["pep_process"]["pid"]),
                int(uids["pep"]), int(route["pep_gid"]))
            _validate_wrong_role_outcome(reply)
            _write_stdin_bytes(process.stdin, PEP_REQUEST_COMPLETE, deadline)
        process.stdin.close()
        result = _json_line(_read_result_line(process.stdout, deadline, buffered), "result")
        remaining = deadline - time.monotonic()
        if remaining <= 0 or process.wait(timeout=remaining) != 0:
            raise D08ControllerError("isolated PEP client exited unsuccessfully")
        pep_after = verify_live_pep_socket(route, proc_root)
    except (OSError, subprocess.SubprocessError) as exc:
        raise D08ControllerError("isolated PEP client launch or bounded wait failed") from exc
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
                process.wait()
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
    if result.get("schema") != RESULT_SCHEMA or result.get("node_id") != node:
        raise D08ControllerError("isolated PEP client result identity mismatch")
    if (result.get("complete") is not True or result.get("socket_fd") != connection.get("socket_fd") or
            result.get("peer_pid") != 0 or result.get("peer_uid") != int(uids["pep"]) or
            result.get("peer_gid") != int(route["pep_gid"])):
        raise D08ControllerError("isolated PEP client completion does not match its verified connection")
    if (not isinstance(reply, Mapping) or type(reply.get("outcome_code")) is not int or
            type(reply.get("confirmation_code")) is not int or type(reply.get("latency_ns")) is not int or
            not re.fullmatch(r"[0-9a-f]{64}", str(reply.get("reply_sha256", "")))):
        raise D08ControllerError("isolated PEP result metadata is malformed")
    return {"schema": RESULT_SCHEMA, "node_id": node,
            "candidate_sha256": hashlib.sha256(candidate_frame).hexdigest(),
            "verified_candidate": candidate, "preflight": first, "pep_before": pep_before,
            "pep_after": pep_after, "pep_connection": proof, "pep_reply": dict(reply)}


def main() -> None:
    """Run only inside the reviewed transient AUTH-UID client unit."""
    import argparse
    import socket

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    probe = commands.add_parser("preflight-and-bind-connection")
    for name in ("node", "expected-uid", "expected-gid", "auth-host-pid", "auth-key", "presenter-key",
                 "auth-state", "pep-socket", "expected-pep-uid", "expected-pep-gid",
                 "expected-pep-socket-owner", "expected-pep-socket-group", "expected-pep-socket-mode",
                 "expected-controller-sha256", "expected-d06-helper-sha256"):
        probe.add_argument("--" + name, required=True)
    args = parser.parse_args()
    if (args.expected_controller_sha256 != MODULE_SHA256 or
            args.expected_d06_helper_sha256 != D06_HELPER_SHA256 or
            hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest() != args.expected_controller_sha256 or
            hashlib.sha256(D06_HELPER_PATH.read_bytes()).hexdigest() != args.expected_d06_helper_sha256):
        raise D08ControllerError("transient client source closure changed before preflight")
    receipt = collect_preflight_receipt(
        node_id=args.node, expected_uid=int(args.expected_uid), expected_gid=int(args.expected_gid),
        auth_host_pid=int(args.auth_host_pid),
        auth_key=args.auth_key, presenter_key=args.presenter_key, auth_state=args.auth_state,
        pep_socket=args.pep_socket, expected_pep_uid=int(args.expected_pep_uid),
        expected_pep_gid=int(args.expected_pep_gid),
        expected_pep_socket_owner=int(args.expected_pep_socket_owner),
        expected_pep_socket_group=int(args.expected_pep_socket_group),
        expected_pep_socket_mode=int(args.expected_pep_socket_mode),
    )
    validate_preflight_receipt(receipt, args.node, int(args.expected_uid), int(args.expected_gid),
                               int(args.expected_pep_uid), int(args.expected_pep_gid),
                               int(args.expected_pep_socket_owner), int(args.expected_pep_socket_group),
                               int(args.expected_pep_socket_mode))
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(5)
        stream.connect(args.pep_socket)
        peer_pid, peer_uid, peer_gid = _socket_peer_credentials(stream)
        if (peer_pid != 0 or peer_uid != int(args.expected_pep_uid) or
                peer_gid != int(args.expected_pep_gid)):
            raise D08ControllerError("private-PID PEP connection credentials do not match the planned role")
        connection = {"schema": CONNECTION_SCHEMA, "node_id": args.node, "peer_pid": peer_pid,
                      "peer_uid": peer_uid, "peer_gid": peer_gid, "socket_fd": stream.fileno()}
        print(json.dumps(connection, sort_keys=True, separators=(",", ":")), flush=True)
        if sys.stdin.buffer.read(len(PEP_CONNECTION_ACK)) != PEP_CONNECTION_ACK:
            raise D08ControllerError("host did not authorize the verified PEP connection")
        if sys.stdin.buffer.read(len(PEP_REQUEST_COMPLETE)) != PEP_REQUEST_COMPLETE:
            raise D08ControllerError("host did not complete the verified PEP request")
        if sys.stdin.buffer.read(1):
            raise D08ControllerError("unexpected bytes followed the PEP completion marker")
    print(json.dumps({"schema": RESULT_SCHEMA, "node_id": args.node, "socket_fd": connection["socket_fd"],
                      "peer_pid": peer_pid, "peer_uid": peer_uid, "peer_gid": peer_gid,
                      "complete": True}, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()

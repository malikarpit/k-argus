"""Run-owned, one-kernel D04/M2 stack controller for the disposable Linux demo guest."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
import uuid
from typing import Callable

ROOT = Path("/opt/kargus-demo")
REQUIRED_ARTIFACTS = ("kargus-obs", "kargus-assess", "kargus-auth", "kargus-pep", "kargus-mesh", "probe.o")
ACCOUNTS = {"obs": "_kd_obs", "assess": "_kd_assess", "auth": "_kd_auth", "pep": "_kd_pep", "mesh": "_kd_mesh", "work": "_kd_work"}
ROLE_LIMITS = {"obs": ("256M", 64), "assess": ("256M", 64), "auth": ("128M", 32),
               "pep": ("128M", 32), "mesh": ("128M", 32)}
MAX_CAPTURE_BYTES = 2 * 1024 * 1024
PINNED_DENY_MAP = "kargus_denied_cgroups_v2"
PINNED_LINKS = ("kargus_lsm_link", "kargus_lsm_socket_link", "kargus_lsm_file_link",
                "kargus_sched_fork_link", "kargus_sched_exit_link", "kargus_lsm_mmap_link")
KNOWN_PINNED_LINK_TYPES = {"tracing", "tracepoint", "raw_tracepoint", "lsm"}


def validate_identity(run_id: str, node: str) -> tuple[str, str]:
    if not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValueError("run ID must be 32 lowercase hexadecimal characters")
    if node not in {"a", "b"}:
        raise ValueError("node must be a or b")
    return run_id, node


def parse_peer_enrollment(raw: str, local_node: str) -> dict[str, str]:
    try:
        record = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as error:
        raise ValueError("peer enrollment is not valid JSON") from error
    if not isinstance(record, dict) or set(record) != {"schema", "node", "spiffe_id", "observer_public_key_hex"}:
        raise ValueError("peer enrollment has an unexpected field set")
    if record["schema"] != "kargus.d04.peer.v1" or record["node"] not in {"a", "b"} or record["node"] == local_node:
        raise ValueError("peer enrollment has an invalid or local node")
    if record["spiffe_id"] != f"spiffe://kargus.mesh/node/{record['node']}":
        raise ValueError("peer SPIFFE identity does not match the enrolled node")
    key = record["observer_public_key_hex"]
    if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("peer observer key must be 32 raw Ed25519 public bytes")
    return record


def parse_start_ticks(stat_line: str) -> int:
    try:
        fields = stat_line.rsplit(") ", 1)[1].split()
        value = int(fields[19])
    except (IndexError, ValueError) as error:
        raise ValueError("process start ticks are unavailable") from error
    if value <= 0:
        raise ValueError("process start ticks must be positive")
    return value


def artifact_inventory(binary_dir: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for name in REQUIRED_ARTIFACTS:
        path = binary_dir / name
        try:
            info = path.lstat()
        except OSError as error:
            raise ValueError(f"required artifact missing: {name}") from error
        if not stat.S_ISREG(info.st_mode) or (name != "probe.o" and not info.st_mode & 0o111):
            raise ValueError(f"required artifact has unsafe type or mode: {name}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if name == "probe.o" and not digest:
            raise ValueError("BPF object digest unavailable")
        result[name] = digest
    return result


def install_peer_public_key(enrollment_dir: Path, peer: dict[str, str]) -> Path:
    """Install the enrolled observer public key idempotently, never replacing conflicting bytes."""
    node = peer.get("node")
    if (peer.get("schema") != "kargus.d04.peer.v1" or node not in {"a", "b"}
            or peer.get("spiffe_id") != f"spiffe://kargus.mesh/node/{node}"
            or not re.fullmatch(r"[0-9a-f]{64}", peer.get("observer_public_key_hex", ""))):
        raise ValueError("invalid peer public-key record")
    directory = enrollment_dir.lstat()
    if not stat.S_ISDIR(directory.st_mode) or stat.S_ISLNK(directory.st_mode):
        raise RuntimeError("enrollment directory is not a real directory")
    target = enrollment_dir / "peer-observer.pub"
    public = bytes.fromhex(peer["observer_public_key_hex"])
    try:
        info = target.lstat()
    except FileNotFoundError:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as output:
            output.write(public); output.flush(); os.fsync(output.fileno())
        os.chown(target, os.geteuid(), os.getegid()); os.chmod(target, 0o644)
    else:
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != os.geteuid() or target.read_bytes() != public):
            raise RuntimeError("existing peer public-key file conflicts with host enrollment")
    return target


def service_specs(root: Path, node: str, peer: dict[str, str], accounts: dict[str, object],
                  observer_public: str, auth_public: str, presenter_public: str) -> dict[str, tuple[list[str], list[str]]]:
    """Return exact process argv and systemd limits for the five daemon roles."""
    b = root / "bin"
    state, runtime, logs = (root / name for name in ("state", "runtime", "logs"))
    pins = Path("/sys/fs/bpf") / f"kargus-{root.name}"
    paths = {role: state / role for role in ("obs", "assess", "auth", "pep", "mesh")}
    sockets = {"obs": runtime / "assess" / "obs.sock", "auth": runtime / "auth" / "auth.sock",
               "pep": runtime / "pep" / "pep.sock"}
    peer_key = root / "enrollment" / "peer-observer.pub"
    mesh_id = f"spiffe://kargus.mesh/node/{node}"
    args = {
        "pep": [str(b / "kargus-pep"), "--daemon", "--socket-path", str(sockets["pep"]),
                "--state-dir", str(paths["pep"]), "--auth-pubkey", auth_public,
                "--allowed-client-uid", str(accounts["auth"].pw_uid), "--node-id", node],
        "auth": [str(b / "kargus-auth"), "--daemon", "--socket-path", str(sockets["auth"]),
                 "--state-dir", str(paths["auth"]), "--key-file", str(paths["auth"] / "signing.key"),
                 "--allowed-client-uid", str(accounts["assess"].pw_uid), "--presenter-id", mesh_id,
                 "--presenter-key-file", str(paths["auth"] / "presenter.key"),
                 "--presenter-pubkey", presenter_public, "--pep-socket", str(sockets["pep"])],
        "assess": [str(b / "kargus-assess"), "--daemon", "--ipc-socket", str(sockets["obs"]),
                   "--allowed-peer-user", ACCOUNTS["obs"], "--evidence-key-file", str(root / "enrollment" / "observer.pub"),
                   "--proposal-socket", str(sockets["auth"]),
                   "--incident-projection-trace", "--local-ipc-version", "1"],
        "obs": [str(b / "kargus-obs"), "--bpf-obj", str(b / "probe.o"), "--allow-direct-bpf-load",
                "--socket-out", str(sockets["obs"]), "--socket-peer-user", ACCOUNTS["assess"],
                "--local-ipc-version", "1", "--key-file", str(paths["obs"] / "signing.key"),
                "--epoch-file", str(paths["obs"] / "epoch.state"), "--canonical-json", "--consume"],
        "mesh": [str(b / "kargus-mesh"), "--listen", "127.0.0.1:51820", "--spiffe-id", mesh_id,
                 "--cert", str(paths["mesh"] / "identity.crt"), "--key", str(paths["mesh"] / "identity.key"),
                 "--ca", str(paths["mesh"] / "mesh-ca.crt"), "--state-dir", str(paths["mesh"] / "receiver"),
                 "--allowed-peer", peer["spiffe_id"], "--peer-key", f"{peer['spiffe_id']}={peer_key}"],
    }
    properties: dict[str, list[str]] = {}
    for role, (memory, tasks) in ROLE_LIMITS.items():
        writable = [str(paths[role]), str(runtime / role)]
        peer_group = {"obs": "assess", "assess": "auth", "auth": "pep"}.get(role)
        capabilities = "CAP_BPF CAP_PERFMON CAP_NET_ADMIN" if role == "obs" else ""
        props = ["NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
                 "PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectControlGroups=yes",
                 "RestrictRealtime=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
                 f"MemoryMax={memory}", f"TasksMax={tasks}", "RuntimeMaxSec=300", "TimeoutStopSec=5",
                 "KillMode=control-group", "Restart=no", f"CapabilityBoundingSet={capabilities}",
                 f"AmbientCapabilities={capabilities}",
                 f"ReadWritePaths={' '.join(writable)}"]
        if peer_group:
            props.append(f"SupplementaryGroups={accounts[peer_group].pw_gid}")
        if role == "obs":
            props.extend([f"ReadWritePaths={paths[role]} {runtime / role} {pins}",
                          "RuntimeDirectory=kargus-obs", "RuntimeDirectoryMode=0700",
                          "RuntimeDirectoryPreserve=yes",
                          f"Environment=KARGUS_BPF_PIN_DIR={pins}",
                          f"Environment=KARGUS_EXPECTED_LSM_SHA256={hashlib.sha256((b / 'probe.o').read_bytes()).hexdigest()}"])
        if role == "assess":
            props.extend(["PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX"])
        elif role == "mesh":
            props.extend(["RestrictAddressFamilies=AF_UNIX AF_INET"])
        else:
            props.append("RestrictAddressFamilies=AF_UNIX")
        properties[role] = props
    return {role: (args[role], properties[role]) for role in args}


def require_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("D04 native guest setup requires root inside the isolated Linux VM")


def run(args: list[str], *, check: bool = True, timeout: int = 15, input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run([str(item) for item in args], input=input_bytes, capture_output=True,
                            timeout=timeout, check=False)
    if check and result.returncode:
        detail = result.stderr.decode(errors="replace")[-1600:]
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {detail}")
    return result


def command_diagnostic(args: list[str]) -> dict[str, object]:
    result = run(args, check=False)
    return {"command": args, "exit_code": result.returncode,
            "stdout": result.stdout.decode(errors="replace"),
            "stderr": result.stderr.decode(errors="replace")}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: object, mode: int = 0o600) -> None:
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    path.chmod(mode)


def read_status(pid: int) -> dict[str, str]:
    rows = {}
    for line in (Path("/proc") / str(pid) / "status").read_text().splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            rows[key] = value.strip()
    return rows


def process_witness(pid: int, proc_root: Path = Path("/proc")) -> dict[str, object]:
    proc = proc_root / str(pid)
    stat_line = (proc / "stat").read_text()
    start = parse_start_ticks(stat_line)
    cgroups = [line.split(":", 2)[2] for line in (proc / "cgroup").read_text().splitlines() if line.startswith("0::")]
    if len(cgroups) != 1:
        raise RuntimeError("unified cgroup identity unavailable")
    cgroup_path = Path("/sys/fs/cgroup") / cgroups[0].lstrip("/")
    status = read_status(pid)
    uid = status.get("Uid", "").split(); gid = status.get("Gid", "").split()
    if len(uid) < 2 or len(gid) < 2:
        raise RuntimeError("process credential identity unavailable")
    return {"pid": pid, "start_ticks": start, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "uid": int(uid[1]), "gid": int(gid[1]),
            "cgroup": cgroups[0], "cgroup_inode": cgroup_path.stat().st_ino,
            "mount_namespace_inode": (proc / "ns/mnt").stat().st_ino,
            "clock_tick_hz": os.sysconf("SC_CLK_TCK"),
            "cap_eff": status.get("CapEff"), "cap_bnd": status.get("CapBnd"),
            "no_new_privs": status.get("NoNewPrivs")}


def peer_credentials(path: Path) -> dict[str, int]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(1)
        sock.connect(str(path))
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        import struct
        pid, uid, gid = struct.unpack("3i", raw)
        return {"pid": pid, "uid": uid, "gid": gid}
    finally:
        sock.close()


def _ensure_account(name: str) -> object:
    try:
        return pwd.getpwnam(name)
    except KeyError:
        run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", name])
        return pwd.getpwnam(name)


def _secure_dir(path: Path, uid: int, gid: int, mode: int = 0o700) -> None:
    path.mkdir(parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise RuntimeError(f"unsafe run-owned directory: {path}")
    os.chown(path, uid, gid); os.chmod(path, mode)


def _key(seed_path: Path, public_path: Path, uid: int, gid: int) -> str:
    fd = os.open(seed_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(os.urandom(32)); output.flush(); os.fsync(output.fileno())
    os.chown(seed_path, uid, gid)
    der = run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
              input_bytes=bytes.fromhex("302e020100300506032b657004220420") + seed_path.read_bytes()).stdout
    raw = der[-32:]
    public_path.write_bytes(raw); public_path.chmod(0o644); os.chown(public_path, 0, 0)
    return raw.hex()


def _mesh_certificate(role_root: Path, spiffe_id: str, uid: int, gid: int) -> None:
    ca_key = role_root / "mesh-ca.key"; ca_cert = role_root / "mesh-ca.crt"
    leaf_key = role_root / "identity.key"; csr = role_root / "identity.csr"
    leaf_cert = role_root / "identity.crt"; ext = role_root / "identity.ext"
    run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", str(ca_key),
         "-out", str(ca_cert), "-days", "30", "-subj", "/CN=K-ARGUS D04 local mesh CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(leaf_key)])
    run(["openssl", "req", "-new", "-key", str(leaf_key), "-subj", "/CN=K-ARGUS D04 mesh node", "-out", str(csr)])
    ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=critical,URI:{spiffe_id}\n")
    run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
         "-set_serial", str(time.time_ns()), "-days", "7", "-extfile", str(ext), "-out", str(leaf_cert)])
    for path in (ca_key, leaf_key):
        path.chmod(0o600); os.chown(path, uid, gid)
    for path in (ca_cert, leaf_cert):
        path.chmod(0o644); os.chown(path, uid, gid)
    for path in (csr, ext):
        path.unlink(missing_ok=True)


def _base(run_id: str, node: str, root: Path = ROOT) -> Path:
    validate_identity(run_id, node)
    return root / f"d04-{run_id}-{node}"


def prepare(run_id: str, node: str, root: Path = ROOT) -> dict[str, object]:
    require_root(); base = _base(run_id, node, root)
    if not base.is_dir() or base.is_symlink() or base.stat().st_uid != 0:
        raise RuntimeError("host-staged node directory must be a real root-owned directory")
    allowed = {"bin", "peer-enrollment.json"}
    if any(item.name not in allowed for item in base.iterdir()):
        raise RuntimeError("refusing to adopt existing run state, keys, services or unknown files")
    binaries = artifact_inventory(base / "bin")
    peer_path = base / "peer-enrollment.json"
    if peer_path.exists():
        peer = parse_peer_enrollment(peer_path.read_text(), node)
    else:
        peer = None
    accounts = {role: _ensure_account(name) for role, name in ACCOUNTS.items()}
    for directory in ("state", "runtime", "logs", "enrollment", "evidence"):
        path = base / directory
        if path.exists():
            raise RuntimeError(f"refusing existing run-owned path: {path}")
        path.mkdir(mode=0o700)
    for role in ("obs", "assess", "auth", "pep", "mesh", "work"):
        path = base / "state" / role
        account = accounts[role]
        _secure_dir(path, account.pw_uid, account.pw_gid)
    for role in ("obs", "assess", "auth", "pep", "mesh"):
        path = base / "runtime" / role
        account = accounts[role]
        _secure_dir(path, account.pw_uid, account.pw_gid, 0o711)
    for role in ("obs", "assess", "auth", "pep", "mesh"):
        path = base / "logs" / role
        path.mkdir(mode=0o700)
    obs_root = Path("/run/kargus-obs")
    if not obs_root.exists():
        obs_root.mkdir(mode=0o700)
        os.chown(obs_root, accounts["obs"].pw_uid, accounts["obs"].pw_gid)
    obs_meta = obs_root.lstat()
    if (not stat.S_ISDIR(obs_meta.st_mode) or obs_meta.st_uid != accounts["obs"].pw_uid
            or stat.S_IMODE(obs_meta.st_mode) != 0o700):
        raise RuntimeError("global collector runtime directory has an unexpected owner or mode")
    bpffs = Path("/sys/fs/bpf")
    bpffs_meta = bpffs.stat()
    if not os.path.ismount(bpffs):
        raise RuntimeError("bpffs is not mounted")
    bpf_before = json.loads(run(["bpftool", "-j", "prog", "show"]).stdout)
    if any(str(row.get("name", "")).startswith("kargus_") for row in bpf_before):
        raise RuntimeError("pre-existing K-ARGUS programs require their owner to reconcile first")
    pins = bpffs / f"kargus-d04-{run_id}-{node}"
    pins.mkdir(mode=0o700)
    os.chown(pins, accounts["obs"].pw_uid, accounts["obs"].pw_gid)
    os.chown(bpffs, -1, accounts["obs"].pw_gid)
    os.chmod(bpffs, stat.S_IMODE(bpffs_meta.st_mode) | 0o010)
    os.chown(base, 0, 0); os.chmod(base, 0o755)
    for role in ("runtime", "state", "logs", "enrollment", "evidence"):
        os.chmod(base / role, 0o755)
    if peer is not None:
        install_peer_public_key(base / "enrollment", peer)
    observer_public = _key(base / "state/obs/signing.key", base / "state/obs/observer.pub",
                           accounts["obs"].pw_uid, accounts["obs"].pw_gid)
    public_copy = base / "enrollment" / "observer.pub"
    public_copy.write_bytes(bytes.fromhex(observer_public)); public_copy.chmod(0o644)
    auth_public = _key(base / "state/auth/signing.key", base / "state/auth/authority.pub",
                       accounts["auth"].pw_uid, accounts["auth"].pw_gid)
    presenter_public = _key(base / "state/auth/presenter.key", base / "state/auth/presenter.pub",
                            accounts["auth"].pw_uid, accounts["auth"].pw_gid)
    _mesh_certificate(base / "state/mesh", f"spiffe://kargus.mesh/node/{node}",
                      accounts["mesh"].pw_uid, accounts["mesh"].pw_gid)
    for directory in ("receiver",):
        _secure_dir(base / "state/mesh" / directory, accounts["mesh"].pw_uid, accounts["mesh"].pw_gid)
    for role in ("obs", "assess", "auth", "pep", "mesh"):
        for filename in ("stdout.log", "stderr.log"):
            path = base / "logs" / role / filename
            path.touch(mode=0o644); path.chmod(0o644)
    record = {"schema": "kargus.d04.native-stack.v1", "run_id": run_id, "node": node,
              "spiffe_id": f"spiffe://kargus.mesh/node/{node}", "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
              "artifacts": binaries, "uids": {role: account.pw_uid for role, account in accounts.items()},
              "gids": {role: account.pw_gid for role, account in accounts.items()},
              "observer_public_key_hex": observer_public, "authority_public_key_hex": auth_public,
              "presenter_public_key_hex": presenter_public, "peer": peer,
              "bpffs_preimage": {"uid": bpffs_meta.st_uid, "gid": bpffs_meta.st_gid,
                                 "mode": stat.S_IMODE(bpffs_meta.st_mode)},
              "pins": str(pins), "pins_directory_inode": pins.stat().st_ino,
              "bpftool_diagnostics": {"version": command_diagnostic(["bpftool", "version"]),
                                      "link_help": command_diagnostic(["bpftool", "link", "help"])},
              "units": {}, "next_generation": {role: 0 for role in ROLE_LIMITS},
              "prepared": True}
    write_json(base / "run.json", record)
    enrollment = {"schema": "kargus.d04.peer.v1", "node": node, "spiffe_id": record["spiffe_id"],
                  "observer_public_key_hex": observer_public}
    return {"prepared": True, "run_id": run_id, "node": node, "enrollment": enrollment,
            "artifacts": binaries, "boot_id": record["boot_id"], "uids": record["uids"],
            "bpftool_diagnostics": record["bpftool_diagnostics"],
            "private_keys_exported": False, "network_exchange": "NOT_RUN"}


def _load_record(base: Path) -> dict[str, object]:
    path = base / "run.json"
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("run record is not a protected regular file")
    record = json.loads(path.read_text())
    if record.get("schema") != "kargus.d04.native-stack.v1" or not record.get("prepared"):
        raise RuntimeError("run record schema or preparation state is invalid")
    return record


def _save_record(base: Path, record: dict[str, object]) -> None:
    tmp = base / "run.json.tmp"
    write_json(tmp, record)
    os.replace(tmp, base / "run.json")


def _unit_name(record: dict[str, object], role: str, generation: int) -> str:
    return f"kargus-d04-{record['run_id']}-{record['node']}-{role}-g{generation}.service"


def _launch(base: Path, record: dict[str, object], role: str, argv: list[str], props: list[str]) -> str:
    accounts = {name: pwd.getpwuid(uid) for name, uid in record["uids"].items()}
    generation = int(record["next_generation"][role]); record["next_generation"][role] = generation + 1
    unit = _unit_name(record, role, generation)
    output = base / "logs" / role / "stdout.log"; error = base / "logs" / role / "stderr.log"
    common = ["--quiet", "--unit", unit, "--uid", accounts[role].pw_name, "--gid", accounts[role].pw_name,
              "--property=StandardOutput=append:" + str(output), "--property=StandardError=append:" + str(error)]
    for prop in props:
        common.append("--property=" + prop)
    run(["systemd-run", *common, "--", *argv], timeout=20)
    record["units"][role] = unit
    _save_record(base, record)
    _wait_active(unit, 10)
    return unit


def _unit_status(unit: str) -> dict[str, str]:
    result = run(["systemctl", "show", unit, "-p", "ActiveState", "-p", "SubState", "-p", "MainPID",
                  "-p", "InvocationID", "-p", "Result", "-p", "ExecMainStatus"], check=False).stdout.decode()
    return dict(line.split("=", 1) for line in result.splitlines() if "=" in line)


def _wait_active(unit: str, timeout: float) -> dict[str, str]:
    deadline = time.monotonic() + timeout
    last = {}
    while time.monotonic() < deadline:
        last = _unit_status(unit)
        if last.get("ActiveState") == "active" and int(last.get("MainPID", "0")) > 1:
            return last
        if last.get("ActiveState") in {"failed", "inactive"} and last.get("Result") not in {"success", ""}:
            break
        time.sleep(0.05)
    raise RuntimeError(f"service failed bounded readiness: {unit}: {last}")


def _owned_bpf() -> dict[str, list[dict[str, object]]]:
    programs = json.loads(run(["bpftool", "-j", "prog", "show"]).stdout)
    links = json.loads(run(["bpftool", "-j", "link", "show"]).stdout)
    selected = [row for row in programs if str(row.get("name", "")).startswith("kargus_")]
    ids = {row.get("id") for row in selected}
    owned_links = [row for row in links if row.get("prog_id") in ids]
    return {"programs": selected, "links": owned_links}


def _result_error(code: str, command: list[str], result: subprocess.CompletedProcess,
                  detail: str) -> ValueError:
    return ValueError(json.dumps({"code": code, "detail": detail, "command": command,
                                  "exit_code": result.returncode,
                                  "stdout": result.stdout.decode(errors="replace"),
                                  "stderr": result.stderr.decode(errors="replace")}, sort_keys=True))


def validate_global_link_inventory(program_result: subprocess.CompletedProcess,
                                   link_result: subprocess.CompletedProcess) -> tuple[set[int], list[dict[str, object]]]:
    if program_result.returncode != 0:
        raise _result_error("GLOBAL_PROGRAM_ENUMERATION_FAILED", program_result.args,
                            program_result, "global program enumeration must exit 0")
    if link_result.returncode != 0:
        raise _result_error("GLOBAL_LINK_ENUMERATION_FAILED", link_result.args,
                            link_result, "global link enumeration must exit 0")
    try:
        programs = json.loads(program_result.stdout)
        links = json.loads(link_result.stdout)
    except (json.JSONDecodeError, TypeError) as error:
        result = program_result if not isinstance(locals().get("programs"), list) else link_result
        raise _result_error("GLOBAL_ENUMERATION_INVALID_JSON", result.args, result, str(error)) from error
    if not isinstance(programs, list) or not isinstance(links, list):
        raise ValueError("global bpftool program and link results must be JSON arrays")
    owner_programs = [row for row in programs if isinstance(row, dict)
                      and str(row.get("name", "")).startswith("kargus_")]
    ids = [row.get("id") for row in owner_programs]
    if (len(ids) != 6 or any(type(value) is not int or value <= 0 for value in ids)
            or len(set(ids)) != 6):
        raise ValueError("global enumeration must identify exactly six distinct K-ARGUS program IDs")
    owner_ids = set(ids)
    owner_links = [row for row in links if isinstance(row, dict) and row.get("prog_id") in owner_ids]
    if len(owner_links) != 6:
        raise ValueError("global enumeration must identify exactly six links owned by current K-ARGUS programs")
    link_ids = []
    for row in owner_links:
        if (type(row.get("id")) is not int or row["id"] <= 0
                or type(row.get("prog_id")) is not int or row["prog_id"] not in owner_ids
                or row.get("type") not in KNOWN_PINNED_LINK_TYPES):
            raise ValueError("global K-ARGUS link inventory contains an invalid ID, owner, or link type")
        link_ids.append(row["id"])
    if len(set(link_ids)) != 6:
        raise ValueError("global K-ARGUS link IDs are not unique")
    return owner_ids, owner_links


def verify_pinned_link_result(name: str, result: subprocess.CompletedProcess,
                              global_links: list[dict[str, object]],
                              owner_program_ids: set[int]) -> dict[str, object]:
    diagnostic: dict[str, object] = {
        "pin_name": name, "command": result.args, "raw_exit_code": result.returncode,
        "raw_stdout": result.stdout.decode(errors="replace"),
        "raw_stderr": result.stderr.decode(errors="replace"),
    }
    def refuse(reason: str) -> ValueError:
        return ValueError(json.dumps({**diagnostic, "rejection": reason}, sort_keys=True))
    if name not in PINNED_LINKS:
        raise refuse("unknown run-owned link name")
    if result.returncode not in {0, 255}:
        raise refuse("per-pin command exit must be 0 or the observed 255 compatibility case")
    if result.returncode == 255 and result.stderr:
        raise refuse("exit-255 compatibility requires empty stderr")
    try:
        row = json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError) as error:
        raise refuse(f"per-pin stdout is not complete JSON: {error}") from error
    if not isinstance(row, dict):
        raise refuse("per-pin JSON must be one complete link object")
    if "error" in row:
        raise refuse("per-pin JSON reports an inspection error")
    link_id, prog_id, link_type = row.get("id"), row.get("prog_id"), row.get("type")
    if type(link_id) is not int or link_id <= 0:
        raise refuse("per-pin JSON has no positive integer link ID")
    if type(prog_id) is not int or prog_id <= 0 or prog_id not in owner_program_ids:
        raise refuse("per-pin JSON program ID is not one of the six current K-ARGUS programs")
    if link_type not in KNOWN_PINNED_LINK_TYPES:
        raise refuse("per-pin JSON has an unknown link type")
    matches = [global_row for global_row in global_links
               if (global_row.get("id"), global_row.get("prog_id"), global_row.get("type"))
               == (link_id, prog_id, link_type)]
    if len(matches) != 1:
        raise refuse("per-pin link tuple does not exactly match one independently enumerated global link")
    diagnostic.update({"pinned_link": row,
                       "global_link_match": {"id": link_id, "prog_id": prog_id, "type": link_type},
                       "compatibility_exit_255": result.returncode == 255})
    return diagnostic


def _pinned_map_inventory(pins: Path, link_diagnostics: list[dict[str, object]] | None = None) -> list[dict[str, object]]:
    expected = {PINNED_DENY_MAP, *PINNED_LINKS}
    actual = {path.name for path in pins.iterdir()}
    if actual != expected:
        raise RuntimeError(f"BPF pin set differs from the six links and denied map: {sorted(actual)}")
    prog_command = ["bpftool", "-j", "prog", "show"]
    link_command = ["bpftool", "-j", "link", "show"]
    prog_result = run(prog_command, check=False)
    link_result = run(link_command, check=False)
    owner_ids, global_links = validate_global_link_inventory(prog_result, link_result)
    if link_diagnostics is not None:
        link_diagnostics.append({"global_programs": {"command": prog_command,
                                  "exit_code": prog_result.returncode,
                                  "stdout": prog_result.stdout.decode(errors="replace"),
                                  "stderr": prog_result.stderr.decode(errors="replace")},
                                "global_links": {"command": link_command,
                                  "exit_code": link_result.returncode,
                                  "stdout": link_result.stdout.decode(errors="replace"),
                                  "stderr": link_result.stderr.decode(errors="replace")}})
    pinned_link_ids = set()
    for name in PINNED_LINKS:
        command = ["bpftool", "-j", "link", "show", "pinned", str(pins / name)]
        result = run(command, check=False)
        diagnostic = verify_pinned_link_result(name, result, global_links, owner_ids)
        link_id = diagnostic["global_link_match"]["id"]
        if link_id in pinned_link_ids:
            raise ValueError("distinct pin names must refer to distinct owned links")
        pinned_link_ids.add(link_id)
        if link_diagnostics is not None:
            link_diagnostics.append(diagnostic)
    if pinned_link_ids != {row["id"] for row in global_links}:
        raise ValueError("six pinned links must cover the complete owned global link inventory")
    path = pins / PINNED_DENY_MAP
    command = ["bpftool", "-j", "map", "show", "pinned", str(path)]
    result = run(command, check=False)
    if result.returncode:
        diagnostic = {"code": "PINNED_MAP_LOOKUP_FAILED", "command": command,
                      "exit_code": result.returncode,
                      "stdout": result.stdout.decode(errors="replace"),
                      "stderr": result.stderr.decode(errors="replace")}
        raise RuntimeError(json.dumps(diagnostic, sort_keys=True))
    data = json.loads(result.stdout)
    maps = data if isinstance(data, list) else [data]
    if len(maps) != 1 or not isinstance(maps[0], dict) or not isinstance(maps[0].get("id"), int):
        raise RuntimeError("cannot identify exact denied-cgroups map")
    return [{"path": str(path), "id": maps[0]["id"], "inode": path.stat().st_ino}]


def _unpin_recorded_maps(pins: Path, recorded: list[dict[str, object]]) -> None:
    if pins != Path("/sys/fs/bpf") / pins.name or not pins.name.startswith("kargus-d04-"):
        raise RuntimeError("refusing to remove pins outside the exact D04 run directory")
    if {path.name for path in pins.iterdir()} != {PINNED_DENY_MAP}:
        raise RuntimeError("expected links to be released; refusing unknown or still-pinned objects")
    path = pins / PINNED_DENY_MAP
    result = run(["bpftool", "-j", "map", "show", "pinned", str(path)], check=False)
    if result.returncode:
        raise RuntimeError("recorded denied-cgroups map pin is no longer verifiable")
    data = json.loads(result.stdout)
    maps = data if isinstance(data, list) else [data]
    if len(maps) != 1 or not isinstance(maps[0], dict) or not isinstance(maps[0].get("id"), int):
        raise RuntimeError("cannot revalidate the exact denied-cgroups map")
    current = [{"path": str(path), "id": maps[0]["id"], "inode": path.stat().st_ino}]
    if current != recorded:
        raise RuntimeError("pinned BPF map IDs or inodes changed since startup")
    path.unlink()
    if any(pins.iterdir()):
        raise RuntimeError("run-owned BPF pin directory contains unrecorded entries")
    pins.rmdir()


def _listener_in_proc_net(pid: int, port: int) -> bool:
    wanted = f"{port:04X}"
    for proto in ("tcp", "tcp6"):
        path = Path("/proc") / str(pid) / "net" / proto
        if not path.exists():
            continue
        for line in path.read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) < 10 or fields[1].rsplit(":", 1)[1] != wanted or fields[3] != "0A":
                continue
            inode = fields[9]
            for fd in (Path("/proc") / str(pid) / "fd").iterdir():
                try:
                    if os.readlink(fd) == f"socket:[{inode}]":
                        return True
                except OSError:
                    continue
    return False


def status(run_id: str, node: str, root: Path = ROOT) -> dict[str, object]:
    require_root(); base = _base(run_id, node, root); record = _load_record(base)
    parse_peer_enrollment((base / "peer-enrollment.json").read_text(), node)
    roles: dict[str, object] = {}
    for role in ("obs", "assess", "auth", "pep", "mesh"):
        unit = record["units"].get(role)
        state = _unit_status(unit) if unit else {"ActiveState": "inactive", "MainPID": "0"}
        pid = int(state.get("MainPID", "0"))
        actual: dict[str, object] = {}
        if pid > 1 and Path("/proc", str(pid)).exists():
            actual = process_witness(pid)
            actual["binary_sha256"] = sha256(Path("/proc") / str(pid) / "exe")
            executable = os.readlink(Path("/proc") / str(pid) / "exe")
            actual["executable"] = executable
            expected_binary = f"kargus-{role}"
            actual["identity_valid"] = (actual["uid"] == int(record["uids"][role])
                                         and actual["gid"] == int(record["gids"][role])
                                         and actual["binary_sha256"] == record["artifacts"][expected_binary])
        roles[role] = {"unit": unit, "state": state, "process": actual,
                       "ready": state.get("ActiveState") == "active" and pid > 1
                       and bool(actual) and actual.get("identity_valid") is True}
    # The collector is the only hook owner; there is no competing loader attach.
    owned = _owned_bpf()
    obs_uid = int(record["uids"]["obs"])
    sockets = {}
    expected_server = {"assess": "assess", "auth": "auth", "pep": "pep"}
    for role, path in (("assess", base / "runtime/assess/obs.sock"),
                       ("auth", base / "runtime/auth/auth.sock"), ("pep", base / "runtime/pep/pep.sock")):
        info = path.lstat() if path.exists() else None
        creds = None
        if info and stat.S_ISSOCK(info.st_mode):
            try:
                creds = peer_credentials(path)
                server_role = expected_server[role]
                server_proc = roles[server_role]["process"]
                expected_uid = int(record["uids"][server_role])
                if (creds["pid"] != server_proc.get("pid") or creds["uid"] != expected_uid):
                    creds = None
            except OSError:
                pass
        expected_uid = int(record["uids"][expected_server[role]])
        expected_gid = int(record["gids"][expected_server[role]])
        valid_socket = bool(info and stat.S_ISSOCK(info.st_mode)
                            and info.st_uid == expected_uid and info.st_gid == expected_gid
                            and stat.S_IMODE(info.st_mode) == 0o660)
        sockets[role] = {"path": str(path), "exists": valid_socket,
                         "uid": info.st_uid if info else None, "mode": stat.S_IMODE(info.st_mode) if info else None,
                         "peercred": creds}
    collector_path = Path("/run/kargus-obs/collector.lock")
    collector = json.loads(collector_path.read_text()) if collector_path.exists() and collector_path.stat().st_size else None
    listener_owned = bool(roles["mesh"]["process"].get("pid")
                          and _listener_in_proc_net(int(roles["mesh"]["process"]["pid"]), 51820))
    socket_checks = {name: bool(sockets[name]["exists"] and sockets[name]["peercred"])
                     for name in ("assess", "auth", "pep")}
    collector_owned = bool(collector and collector.get("phase") == "ACTIVE"
                           and collector.get("pid") == roles["obs"]["process"].get("pid"))
    role_checks = {name: bool(item["ready"]) for name, item in roles.items()}
    zone_checks = {}
    # Zone 2/3 must remain unprivileged; observer retains only its declared BPF capabilities.
    for role in ("assess", "auth", "pep", "mesh"):
        proc = roles[role]["process"]
        zone_checks[f"{role}_unprivileged"] = bool(proc and proc.get("cap_eff") == "0000000000000000"
                                                    and proc.get("no_new_privs") == "1")
    zone_checks["assess_capability_bound_empty"] = bool(roles["assess"]["process"]
                                                         and roles["assess"]["process"].get("cap_bnd") == "0000000000000000")
    obs_process = roles["obs"]["process"]
    expected_obs_caps = (1 << 12) | (1 << 38) | (1 << 39)
    zone_checks["observer_declared_capabilities"] = bool(obs_process and obs_process.get("no_new_privs") == "1"
                                                          and obs_process.get("cap_eff") == f"{expected_obs_caps:016x}"
                                                          and obs_process.get("cap_bnd") == f"{expected_obs_caps:016x}")
    checks = {"roles": role_checks,
              "exact_six_programs": len(owned["programs"]) == 6,
              "exact_six_links": len(owned["links"]) == 6,
              "mesh_listener_owned": listener_owned,
              "sockets": socket_checks,
              "collector_pid_and_active": collector_owned,
              "privilege": zone_checks}
    failures = [f"role:{name}" for name, ok in role_checks.items() if not ok]
    failures.extend(name for name in ("exact_six_programs", "exact_six_links", "mesh_listener_owned",
                                      "collector_pid_and_active") if not checks[name])
    failures.extend(f"socket:{name}" for name, ok in socket_checks.items() if not ok)
    failures.extend(f"privilege:{name}" for name, ok in zone_checks.items() if not ok)
    ready = not failures
    return {"schema": "kargus.d04.native-status.v1", "run_id": run_id, "node": node,
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "roles": roles, "sockets": sockets, "collector_owner": collector,
            "owned_bpf": owned, "readiness": {"ready": bool(ready), "failures": failures, "checks": checks,
                                                "ready_roles": sum(bool(x["ready"]) for x in roles.values()),
                                                "expected_roles": 5, "loader_role": "observer-owned collector links; no separate attach"},
            "cross_guest_transport": "NOT_TESTED_D09_D10"}


def _wait_socket(path: Path, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and stat.S_ISSOCK(path.lstat().st_mode):
            return
        time.sleep(0.05)
    raise RuntimeError(f"socket readiness timed out: {path}")


def _matching_ingest(base: Path, pid: int) -> list[str]:
    log = (base / "logs/assess/stdout.log").read_text(errors="replace")[-MAX_CAPTURE_BYTES:]
    pattern = re.compile(r"\[VERIFIED_INGEST\].*\bPID\s+" + str(pid) + r"\b")
    return [line for line in log.splitlines() if pattern.search(line)]


def _marker(base: Path, run_id: str, node: str, record: dict[str, object]) -> dict[str, object]:
    unit = f"kargus-d04-{run_id}-{node}-marker-{uuid.uuid4().hex[:8]}.service"
    work = pwd.getpwnam(ACCOUNTS["work"])
    args = ["systemd-run", "--quiet", "--wait", "--unit", unit, "--uid", work.pw_name, "--gid", work.pw_name,
            "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=", "--property=AmbientCapabilities=",
            "--property=MemoryMax=16M", "--property=TasksMax=4", "--property=RuntimeMaxSec=10",
            "--property=TimeoutStopSec=2", "--", "/usr/bin/sleep", "2"]
    child = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 2
    witness = None
    while time.monotonic() < deadline:
        state = _unit_status(unit)
        pid = int(state.get("MainPID", "0"))
        if state.get("ActiveState") == "active" and pid > 1:
            witness = process_witness(pid)
            break
        time.sleep(0.025)
    stdout, stderr = child.communicate(timeout=12)
    if child.returncode:
        raise RuntimeError("controlled exec marker failed: " + stderr.decode(errors="replace")[-500:])
    if witness is None:
        raise RuntimeError("controlled exec marker process identity was not sampled while alive")
    deadline = time.monotonic() + 5
    matching: list[str] = []
    while time.monotonic() < deadline:
        matching = _matching_ingest(base, int(witness["pid"]))
        if matching:
            break
        time.sleep(0.05)
    if not matching:
        raise RuntimeError("actual assessor did not record signed observation for marker PID")
    logs = {}
    for role in ("obs", "assess"):
        path = base / "logs" / role / "stdout.log"
        raw = path.read_bytes()[-MAX_CAPTURE_BYTES:]
        capture = base / "evidence" / f"{role}-stdout.log"
        capture.write_bytes(raw); capture.chmod(0o600)
        logs[role] = {"path": str(capture), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    producer_text, producer_truncated = complete_log_tail(base / "logs/obs/stdout.log")
    receiver_text, receiver_truncated = complete_log_tail(base / "logs/assess/stdout.log")
    receipt = {"schema": "kargus.d04.marker-receipt.v1", "pid": witness["pid"],
               "process_witness": witness, "assessor_receipts": matching,
               "producer_log_tail": producer_text, "receiver_log_tail": receiver_text,
               "producer_log_truncated": producer_truncated,
               "receiver_log_truncated": receiver_truncated,
               "captures": logs,
               "private_keys_exported": False}
    marker_path = base / "evidence" / f"marker-{uuid.uuid4().hex}.json"
    write_json(marker_path, receipt)
    return receipt


def logs_text(path: Path) -> str:
    return path.read_text(errors="replace")[-MAX_CAPTURE_BYTES:]


def complete_log_tail(path: Path) -> tuple[str, bool]:
    raw = path.read_bytes()
    truncated = len(raw) > MAX_CAPTURE_BYTES
    tail = raw[-MAX_CAPTURE_BYTES:]
    if truncated:
        first_newline = tail.find(b"\n")
        tail = tail[first_newline + 1:] if first_newline >= 0 else b""
    last_newline = tail.rfind(b"\n")
    if last_newline >= 0:
        tail = tail[:last_newline + 1]
    else:
        tail = b""
    return tail.decode(errors="replace"), truncated


def poll_for_readiness(read_status, persist, *, timeout: float = 10.0, interval: float = 0.25,
                       clock=time.monotonic, sleep=time.sleep) -> tuple[dict[str, object], list[dict[str, object]]]:
    deadline = clock() + timeout
    snapshots: list[dict[str, object]] = []
    while True:
        snapshot = read_status()
        snapshots.append(snapshot)
        persist(snapshots)
        if snapshot.get("readiness", {}).get("ready") is True:
            return snapshot, snapshots
        remaining = deadline - clock()
        if remaining <= 0:
            failures = snapshot.get("readiness", {}).get("failures", [])
            raise TimeoutError(f"strict D04 readiness remained false after {len(snapshots)} snapshots: {failures}")
        sleep(min(interval, remaining))


def is_empty_recorded_pin_directory(pins: Path, expected_inode: int) -> bool:
    try:
        info = pins.lstat()
        return (stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                and info.st_ino == expected_inode and not any(pins.iterdir()))
    except FileNotFoundError:
        return False


def _remove_empty_prepared_pin_directory(pins: Path, expected_inode: int) -> None:
    if pins != Path("/sys/fs/bpf") / pins.name or not pins.name.startswith("kargus-d04-"):
        raise RuntimeError("refusing to remove a pins directory outside the exact D04 run path")
    if not is_empty_recorded_pin_directory(pins, expected_inode):
        raise RuntimeError("prepared pins directory changed or contains unknown objects")
    pins.rmdir()


def _wait_for_pin_inventory(pins: Path, persist, *, timeout: float = 10.0,
                            clock=time.monotonic, sleep=time.sleep) -> list[dict[str, object]]:
    deadline = clock() + timeout
    observations = []
    while True:
        link_diagnostics: list[dict[str, object]] = []
        try:
            inventory = _pinned_map_inventory(pins, link_diagnostics)
            observations.append({"inventory": inventory, "link_inspection": link_diagnostics})
            persist(observations)
            return inventory
        except (RuntimeError, ValueError, OSError) as error:
            error_text = str(error)
            try:
                detail = json.loads(error_text)
            except json.JSONDecodeError:
                detail = {"message": error_text}
            observations.append({"error": detail, "entries": sorted(path.name for path in pins.iterdir()),
                                 "link_inspection": link_diagnostics})
            persist(observations)
        remaining = deadline - clock()
        if remaining <= 0:
            raise TimeoutError(f"expected exact six links and deny map did not appear: {observations[-1]}")
        sleep(min(0.1, remaining))


def start(run_id: str, node: str, root: Path = ROOT) -> dict[str, object]:
    require_root(); base = _base(run_id, node, root); record = _load_record(base)
    peer = parse_peer_enrollment((base / "peer-enrollment.json").read_text(), node)
    install_peer_public_key(base / "enrollment", peer)
    record["peer"] = peer
    _save_record(base, record)
    if record.get("boot_id") != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        raise RuntimeError("prepared boot changed; prepare a fresh run after explicit cleanup")
    binaries = artifact_inventory(base / "bin")
    if binaries != record["artifacts"]:
        raise RuntimeError("staged binary changed after preparation")
    accounts = {role: pwd.getpwuid(uid) for role, uid in record["uids"].items()}
    specs = service_specs(base, node, peer, accounts, record["observer_public_key_hex"],
                         record["authority_public_key_hex"], record["presenter_public_key_hex"])
    # The collector owns the six actual links. No independent loader service is started.
    for role in ("pep", "auth", "assess", "mesh", "obs"):
        argv, props = specs[role]
        _launch(base, record, role, argv, props)
        if role in {"assess", "auth", "pep"}:
            socket_path = {"assess": base / "runtime/assess/obs.sock",
                           "auth": base / "runtime/auth/auth.sock", "pep": base / "runtime/pep/pep.sock"}[role]
            _wait_socket(socket_path)
        _save_record(base, record)
        if role == "obs":
            record["pinned_maps"] = _wait_for_pin_inventory(
                Path(record["pins"]),
                lambda snapshots: write_json(base / "evidence/pin-readiness.json", {"snapshots": snapshots}))
            if not record["pinned_maps"]:
                raise RuntimeError("observer did not create the expected pinned BPF maps")
            _save_record(base, record)
    status_before_marker, readiness_snapshots = poll_for_readiness(
        lambda: status(run_id, node, root),
        lambda snapshots: write_json(base / "evidence/readiness-wait.json", {"snapshots": snapshots}))
    marker = _marker(base, run_id, node, record)
    final = status(run_id, node, root)
    receipt = {"schema": "kargus.d04.start-receipt.v1", "status": final,
               "readiness_snapshots": readiness_snapshots, "signed_marker": marker,
               "cross_guest_transport": "NOT_TESTED_D09_D10"}
    write_json(base / "evidence/start-receipt.json", receipt)
    return receipt


def fault_assessor(run_id: str, node: str, root: Path = ROOT) -> dict[str, object]:
    require_root(); base = _base(run_id, node, root); record = _load_record(base)
    before = status(run_id, node, root)
    if not before["readiness"]["ready"]:
        raise RuntimeError("refusing assessor fault test unless the complete stack is ready")
    unit = record["units"]["assess"]
    run(["systemctl", "kill", "--kill-who=main", "--signal=SIGKILL", unit])
    deadline = time.monotonic() + 5
    after = {}
    while time.monotonic() < deadline:
        after = status(run_id, node, root)
        if not after["roles"]["assess"]["ready"]:
            break
        time.sleep(0.05)
    if after.get("roles", {}).get("assess", {}).get("ready"):
        raise RuntimeError("assessor did not become unready after exact-unit kill")
    other = ["obs", "auth", "pep", "mesh"]
    if any(not after["roles"][role]["ready"] for role in other):
        raise RuntimeError("assessor failure affected a sibling service")
    result = {"faulted_role": "assess", "unit": unit, "before": before, "after": after,
              "only_assessor_unready": True}
    write_json(base / "evidence/assessor-fault.json", result)
    return result


def restart_assessor(run_id: str, node: str, root: Path = ROOT) -> dict[str, object]:
    require_root(); base = _base(run_id, node, root); record = _load_record(base)
    previous = record["units"].get("assess")
    if not previous or _unit_status(previous).get("ActiveState") == "active":
        raise RuntimeError("restart requires the recorded assessor to be stopped or failed")
    if Path(base / "runtime/assess/obs.sock").exists():
        info = (base / "runtime/assess/obs.sock").lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != record["uids"]["assess"]:
            raise RuntimeError("refusing to remove a foreign assessor socket")
        (base / "runtime/assess/obs.sock").unlink()
    peer = parse_peer_enrollment((base / "peer-enrollment.json").read_text(), node)
    accounts = {role: pwd.getpwuid(uid) for role, uid in record["uids"].items()}
    specs = service_specs(base, node, peer, accounts, record["observer_public_key_hex"],
                         record["authority_public_key_hex"], record["presenter_public_key_hex"])
    argv, props = specs["assess"]
    new_unit = _launch(base, record, "assess", argv, props)
    _wait_socket(base / "runtime/assess/obs.sock")
    marker = _marker(base, run_id, node, record)
    current, snapshots = poll_for_readiness(
        lambda: status(run_id, node, root),
        lambda rows: write_json(base / "evidence/assessor-restart-readiness.json", {"snapshots": rows}))
    result = {"previous_unit": previous, "restarted_unit": new_unit, "status": current,
              "readiness_snapshots": snapshots, "signed_marker": marker}
    write_json(base / "evidence/assessor-restart.json", result)
    return result


def stop(run_id: str, node: str, root: Path = ROOT, *,
         after_quiesce: Callable[[], None] | None = None) -> dict[str, object]:
    require_root(); base = _base(run_id, node, root); record = _load_record(base)
    # Return bounded public role logs and marker witnesses to the host before VM teardown.
    logs: dict[str, object] = {}
    for role in ("obs", "assess", "auth", "pep", "mesh"):
        logs[role] = {}
        for stream in ("stdout", "stderr"):
            source = base / "logs" / role / f"{stream}.log"
            if not source.exists():
                continue
            raw = source.read_bytes()[-MAX_CAPTURE_BYTES:]
            logs[role][stream] = {"text": raw.decode(errors="replace"),
                                  "bytes": len(raw), "truncated": source.stat().st_size > MAX_CAPTURE_BYTES,
                                  "sha256": hashlib.sha256(raw).hexdigest()}
    marker_receipts = []
    for marker_path in sorted((base / "evidence").glob("marker-*.json")):
        marker_receipts.append(json.loads(marker_path.read_text()))
    diagnostic_evidence = {"bpftool": record.get("bpftool_diagnostics"), "pin_readiness": None}
    pin_readiness_path = base / "evidence/pin-readiness.json"
    if pin_readiness_path.exists():
        diagnostic_evidence["pin_readiness"] = json.loads(pin_readiness_path.read_text())
    errors = []
    for role in ("obs", "mesh", "assess", "auth", "pep"):
        unit = record["units"].get(role)
        if unit:
            result = run(["systemctl", "stop", unit], check=False, timeout=10)
            if result.returncode:
                errors.append({"unit": unit, "stderr": result.stderr.decode(errors="replace")[-500:]})
            state = _unit_status(unit)
            if state.get("ActiveState") != "inactive" or state.get("MainPID", "0") != "0":
                errors.append({"code": "UNIT_NOT_REAPED", "unit": unit, "state": state})
    owned_snapshots = []
    deadline = time.monotonic() + 2
    owned = _owned_bpf()
    owned_snapshots.append(owned)
    while (owned["programs"] or owned["links"]) and time.monotonic() < deadline:
        time.sleep(0.05)
        owned = _owned_bpf()
        owned_snapshots.append(owned)
    if owned["programs"] or owned["links"]:
        errors.append({"code": "OWNED_BPF_REMAINS", "snapshots": owned_snapshots,
                       "program_ids": [p.get("id") for p in owned["programs"]],
                       "link_ids": [p.get("id") for p in owned["links"]]})
    pins = Path(record["pins"])
    collector_path = Path("/run/kargus-obs/collector.lock")
    # Preserve this global inode and CLEAN record: replacing or deleting it could
    # detach a live broker from the singleton guard's persistent handoff history.
    collector = json.loads(collector_path.read_text()) if collector_path.exists() and collector_path.stat().st_size else None
    if collector and collector.get("phase") != "CLEAN":
        errors.append({"code": "COLLECTOR_NOT_CLEAN", "phase": collector.get("phase")})
    if record["units"].get("obs") and not collector:
        errors.append({"code": "COLLECTOR_RECEIPT_MISSING"})
    capture_error = None
    if not errors and after_quiesce is not None:
        try:
            after_quiesce()
        except Exception as error:
            capture_error = str(error)
    if not errors:
        try:
            recorded_maps = record.get("pinned_maps", [])
            if recorded_maps:
                _unpin_recorded_maps(pins, recorded_maps)
            else:
                _remove_empty_prepared_pin_directory(pins, int(record["pins_directory_inode"]))
        except Exception as error:
            errors.append({"code": "PIN_CLEANUP_FAILED", "detail": str(error)})
    if not errors:
        pre = record["bpffs_preimage"]
        bpffs = Path("/sys/fs/bpf")
        try:
            os.chown(bpffs, pre["uid"], pre["gid"]); os.chmod(bpffs, pre["mode"])
        except OSError as error:
            errors.append({"code": "BPFFS_METADATA_RESTORE_FAILED", "detail": str(error)})
    if not errors:
        for role in ("obs", "assess", "auth", "pep", "mesh", "work"):
            directory = base / "state" / role
            if directory.exists():
                shutil.rmtree(directory)
        for path in (base / "runtime", base / "logs", base / "enrollment"):
            if path.exists():
                shutil.rmtree(path)
    result = {"stopped": not errors, "errors": errors, "logs": logs,
              "collector_owner": collector, "owned_bpf_after": owned,
              "owned_bpf_snapshots": owned_snapshots,
              "diagnostic_evidence": diagnostic_evidence,
              "observer_public_key_hex": record["observer_public_key_hex"],
              "markers": marker_receipts,
              "private_keys_exported": False, "evidence_retained": str(base / "evidence"),
              "root_bin_retained_for_host_cleanup": True}
    if capture_error is not None:
        result["after_quiesce_error"] = capture_error
    write_json(base / "evidence/stop-receipt.json", result)
    if errors:
        raise RuntimeError("D04 native stack cleanup did not verify; see stop-receipt.json")
    if capture_error is not None:
        raise RuntimeError("D04 native stack stopped but stable capture failed; see stop-receipt.json")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "start", "status", "fault-assessor", "restart-assessor", "stop"))
    parser.add_argument("run_id")
    parser.add_argument("node", choices=("a", "b"))
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        value = {"prepare": prepare, "start": start, "status": status,
                 "fault-assessor": fault_assessor, "restart-assessor": restart_assessor,
                 "stop": stop}[args.action](args.run_id, args.node, args.root)
        print(json.dumps(value, sort_keys=True))
        return 0
    except Exception as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

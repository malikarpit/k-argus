"""Root-owned guest control helper. No host mounts, remote API or shell evaluation.

ENG-02-B04 / ENG-09-B05 / ENG-10-B04/B05. Never a production authority.
"""
from __future__ import annotations
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import time

ROOT = Path("/opt/kargus-demo")
STATE = Path("/var/lib/kargus-demo")
RUNTIME = Path("/run/kargus-demo")
GROUP = Path("/sys/fs/cgroup/kargus.slice/kargus-demo.slice/kargus-demo-worker.service")
RECIPES = {"benign", "incident", "temp_exec", "connect", "file_access", "fileless"}
COMPONENTS = {"obs": "_kd_obs", "assess": "_kd_assess", "auth": "_kd_auth", "pep": "_kd_pep",
              "proof-pep": "_kd_proofpep", "api": "_kd_work", "worker": "_kd_work", "store": "_kd_work"}


def run(args, timeout=15, data=None, check=True):
    p = subprocess.run([str(s) for s in args], input=data, capture_output=True, timeout=timeout, check=False)
    if check and p.returncode:
        raise RuntimeError(f"{args[0]} exit={p.returncode}: {p.stderr.decode(errors='replace')[-1800:]}")
    return p.stdout.decode(errors="replace").strip()


def uid(user):
    return pwd.getpwnam(user).pw_uid


def directory(path, user="root", mode=0o700):
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, mode)
    os.chown(path, uid(user), pwd.getpwnam(user).pw_gid)


def public_key(seed):
    # OpenSSL handles the Ed25519 operation; this prefix is PKCS#8 framing only.
    der = bytes.fromhex("302e020100300506032b657004220420") + seed.read_bytes()
    p = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der,
                       capture_output=True, check=True)
    return p.stdout[-32:]


def provision_key(folder, name, user):
    directory(folder, user)
    key = folder / name
    if not key.exists():
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(os.urandom(32))
            f.flush()
            os.fsync(f.fileno())
    os.chmod(key, 0o600)
    os.chown(key, uid(user), pwd.getpwnam(user).pw_gid)
    return key


def unit(name, user, command, extra=""):
    # Values are fixed, root-owned installation inputs; no browser text enters a unit.
    text = f"""[Unit]
Description=K-ARGUS isolated demonstration {name}
After=network.target
[Service]
Type=simple
User={user}
ExecStart={command}
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=false
ReadWritePaths=/run/kargus-demo /var/lib/kargus-demo
MemoryMax=256M
TasksMax=128
TimeoutStopSec=3
KillMode=control-group
{extra}
"""
    Path(f"/etc/systemd/system/kargus-demo-{name}.service").write_text(text)


def setup():
    if platform.system() != "Linux" or "bpf" not in Path("/sys/kernel/security/lsm").read_text().split(","):
        raise RuntimeError("Linux with active BPF LSM is required")
    for user in set(COMPONENTS.values()) | {"_kd_proofauth"}:
        try:
            pwd.getpwnam(user)
        except KeyError:
            run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", user])
    # DAC permits only the named IPC client; services still authenticate SO_PEERCRED.
    for client, server in (("_kd_obs", "_kd_assess"), ("_kd_assess", "_kd_auth"), ("_kd_auth", "_kd_pep"), ("_kd_proofauth", "_kd_proofpep")):
        run(["usermod", "-a", "-G", server, client])
    directory(STATE, mode=0o711)
    directory(RUNTIME, mode=0o755)
    for component, user in COMPONENTS.items():
        directory(STATE / component, user)
    directory(STATE / "workload", "_kd_work", 0o700)
    directory(STATE / "uploads", "root", 0o755)
    obs = provision_key(STATE / "obs", "signing.key", "_kd_obs")
    (ROOT / "obs.pub").write_bytes(public_key(obs))
    (ROOT / "obs.pub").chmod(0o644)
    auth = provision_key(STATE / "auth", "signing.key", "_kd_auth")
    normal_presenter = provision_key(STATE / "auth", "presenter.key", "_kd_auth")
    proof = provision_key(STATE / "proof-authority", "authority.key", "_kd_proofauth")
    provision_key(STATE / "proof-authority", "presenter.key", "_kd_proofauth")
    directory(STATE / "proof-authority/sequences", "_kd_proofauth")
    for name, user in (("normal", "_kd_auth"), ("assess", "_kd_assess"), ("proof", "_kd_proofpep")):
        directory(RUNTIME / name, user, 0o755)
    # Authority owns its socket directory. Separate PEP socket has a separate owner.
    directory(RUNTIME / "normal-pep", "_kd_pep", 0o755)
    unit("auth", "_kd_auth", f"{ROOT}/bin/kargus-auth --daemon --socket-path {RUNTIME}/normal/auth.sock --key-file {auth} --state-dir {STATE}/auth --allowed-client-uid {uid('_kd_assess')} --presenter-id spiffe://kargus.demo/normal-presenter --presenter-key-file {normal_presenter} --pep-socket {RUNTIME}/normal-pep/pep.sock")
    unit("pep", "_kd_pep", f"{ROOT}/bin/kargus-pep --daemon --socket-path {RUNTIME}/normal-pep/pep.sock --state-dir {STATE}/pep --auth-pubkey {public_key(auth).hex()} --allowed-client-uid {uid('_kd_auth')}")
    unit("proof-pep", "_kd_proofpep", f"{ROOT}/bin/kargus-pep --daemon --socket-path {RUNTIME}/proof/pep.sock --state-dir {STATE}/proof-pep --auth-pubkey {public_key(proof).hex()} --allowed-client-uid {uid('_kd_proofauth')}",
         "ProtectControlGroups=false\nAppArmorProfile=kargus-demo-proof-pep\nCapabilityBoundingSet=CAP_SYS_PTRACE\nAmbientCapabilities=CAP_SYS_PTRACE\nSystemCallFilter=~@debug process_vm_readv process_vm_writev ptrace")
    # Do not bind-mount GROUP with ReadWritePaths: crossing that additional
    # mount is correctly rejected by the PEP's RESOLVE_NO_XDEV resolver. Cgroupfs
    # remains kernel-mounted; DAC and AppArmor delegate only the two named files.
    # Cross-UID /proc namespace reads require ptrace-read permission. Confine
    # this proof-only PEP with an enforcing file allowlist and deny memory access;
    # no production unit or authority signing-key access is changed.
    profile = f"""#include <tunables/global>
profile kargus-demo-proof-pep flags=(attach_disconnected) {{
  #include <abstractions/base>
  capability sys_ptrace,
  network unix stream,
  ptrace (read) peer=unconfined,
  {ROOT}/bin/kargus-pep rix,
  {STATE}/proof-pep/ rw,
  {STATE}/proof-pep/** rwk,
  {RUNTIME}/proof/ rw,
  {RUNTIME}/proof/** rw,
  /proc/sys/kernel/random/boot_id r,
  /proc/[0-9]*/ r,
  /proc/[0-9]*/ns/ r,
  /proc/[0-9]*/{{stat,status,cgroup,timens_offsets}} r,
  /proc/[0-9]*/ns/{{mnt,time}} r,
  /sys/fs/cgroup/ r,
  /sys/fs/cgroup/** r,
  {GROUP}/{{cgroup.freeze,cgroup.events}} rw,
  deny /proc/[0-9]*/mem rw,
}}
"""
    Path("/etc/apparmor.d/kargus-demo-proof-pep").write_text(profile)
    run(["apparmor_parser", "-r", "/etc/apparmor.d/kargus-demo-proof-pep"])
    unit("assess", "_kd_assess", f"/usr/bin/stdbuf -oL -eL {ROOT}/bin/kargus-assess --daemon --ipc-socket {RUNTIME}/assess/obs.sock --allowed-peer-uid {uid('_kd_obs')} --evidence-key-file {ROOT}/obs.pub --proposal-socket {RUNTIME}/normal/auth.sock",
         "PrivateNetwork=true\nCapabilityBoundingSet=\nAmbientCapabilities=\nRestrictAddressFamilies=AF_UNIX")
    digest = hashlib.sha256((ROOT / "bin/kargus_lsm_exec.bpf.o").read_bytes()).hexdigest()
    unit("obs", "_kd_obs", f"{ROOT}/bin/kargus-obs --bpf-obj {ROOT}/bin/kargus_lsm_exec.bpf.o --consume --json --key-file {obs} --epoch-file {STATE}/obs/epoch --socket-out {RUNTIME}/assess/obs.sock --socket-peer-uid {uid('_kd_assess')}",
         f"Environment=KARGUS_EXPECTED_LSM_SHA256={digest}\nEnvironment=KARGUS_BPF_PIN_DIR=/sys/fs/bpf/kargus-demo\nCapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN\nAmbientCapabilities=CAP_BPF CAP_PERFMON CAP_NET_ADMIN\nReadWritePaths=/sys/fs/bpf/kargus-demo\nLimitMEMLOCK=infinity\nRuntimeDirectory=kargus-obs\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes")
    run(["ip", "netns", "add", "kargus-demo"], check=False)
    run(["ip", "-n", "kargus-demo", "link", "set", "lo", "up"])
    run(["ip", "-n", "kargus-demo", "addr", "replace", "10.77.0.2/32", "dev", "lo"])
    Path("/etc/systemd/system/kargus-demo.slice").write_text("[Unit]\nDescription=Disposable demo workloads\n[Slice]\nMemoryMax=512M\nTasksMax=256\n")
    directory(Path("/tmp/kargus-demo"), mode=0o755)
    shutil.copy2(ROOT / "bin/payload", "/tmp/kargus-demo/payload")
    for name in ("api", "worker", "store"):
        unit(name, "_kd_work", f"/usr/bin/python3 {ROOT}/workload.py {name}",
             "Slice=kargus-demo.slice\nNetworkNamespacePath=/run/netns/kargus-demo\nCapabilityBoundingSet=\nAmbientCapabilities=\nMemoryMax=128M\nCPUQuota=50%\nTasksMax=64\nRuntimeMaxSec=7200\nProtectProc=invisible\nInaccessiblePaths=/var/tmp /run/kargus-demo /var/lib/kargus-demo/auth /var/lib/kargus-demo/proof-authority /var/lib/kargus-demo/obs\nReadWritePaths=/var/lib/kargus-demo/workload")
    jconf = Path("/etc/systemd/journald.conf.d")
    jconf.mkdir(parents=True, exist_ok=True)
    (jconf / "kargus-demo.conf").write_text("[Journal]\nSystemMaxUse=40M\nRuntimeMaxUse=20M\n")
    run(["systemctl", "restart", "systemd-journald"], check=False)
    run(["journalctl", "--vacuum-size=20M"], check=False)
    run(["systemctl", "daemon-reload"])
    installed = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sorted(ROOT.rglob("*")) if p.is_file() and (p.parent == ROOT / "bin" or p.name in {"guest.py", "workload.py"})}
    manifest = {"architecture": platform.machine(), "kernel": platform.release(), "host_mounts": [], "installed": True,
                "artifacts": installed, "toolchains": {name: run(argv).splitlines()[0] for name, argv in
                    {"rust": ["runuser", "-u", "arpit", "--", "/home/arpit.guest/.cargo/bin/rustc", "--version"], "cmake": ["cmake", "--version"], "clang": ["clang", "--version"]}.items()}}
    (ROOT / "prepared.json").write_text(json.dumps(manifest, sort_keys=True))
    return manifest


def properties(name):
    raw = run(["systemctl", "show", f"kargus-demo-{name}.service", "--property=ActiveState,MainPID,InvocationID,ExecMainStartTimestampMonotonic,MemoryCurrent,CPUUsageNSec"], check=False)
    return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)


def anchor(pid):
    proc = Path(f"/proc/{pid}")
    fields = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
    group = next(s[3:] for s in (proc / "cgroup").read_text().splitlines() if s.startswith("0::"))
    return {"pid": pid, "parent_pid": int(fields[1]), "birth_ns": int(fields[19]) * 1_000_000_000 // os.sysconf("SC_CLK_TCK"),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "cgroup": group, "cgroup_id": Path("/sys/fs/cgroup" + group).stat().st_ino,
            "mount_namespace": (proc / "ns/mnt").stat().st_ino}


def journal(name, since=None, pattern=None, limit=180):
    args = ["journalctl", "-u", f"kargus-demo-{name}.service", "--no-pager", "-o", "cat", "-n", str(limit)]
    invocation = properties(name).get("InvocationID")
    if invocation and re.fullmatch(r"[0-9a-f]{32}", invocation):
        args.append(f"_SYSTEMD_INVOCATION_ID={invocation}")
    if since:
        args += ["--since", since]
    if pattern:
        args += ["--grep", pattern]
    return run(args, check=False)[-28000:]


def live_probes():
    """Read-only guest probes for worker progress, cgroup freeze state, and bystander API."""
    worker_heartbeat = None
    try:
        hb_text = (STATE / "workload/heartbeat").read_text().strip()
        if hb_text:
            worker_heartbeat = int(hb_text)
    except (OSError, ValueError):
        worker_heartbeat = None

    cgroup_frozen = None
    try:
        events_file = GROUP / "cgroup.events"
        if events_file.exists():
            cgroup_frozen = "frozen 1" in events_file.read_text()
    except OSError:
        cgroup_frozen = None

    api_bystander_ok = None
    api_status_code = None
    api_latency_ms = None
    try:
        p = subprocess.run(
            [
                "ip", "netns", "exec", "kargus-demo",
                "curl", "--silent", "--max-time", "0.5",
                "--output", "/dev/null",
                "--write-out", "%{http_code} %{time_total}",
                "http://10.77.0.2:8080/",
            ],
            capture_output=True,
            timeout=1.0,
            check=False,
        )
        out = p.stdout.decode(errors="replace").strip()
        parts = out.split()
        if len(parts) == 2 and parts[0].isdigit():
            code = int(parts[0])
            if code > 0:
                api_status_code = code
                api_bystander_ok = 200 <= code < 300
                try:
                    api_latency_ms = round(float(parts[1]) * 1000.0, 2)
                except ValueError:
                    api_latency_ms = None
            else:
                api_bystander_ok = False
    except subprocess.TimeoutExpired:
        api_bystander_ok = False
    except OSError:
        pass

    return {
        "worker_heartbeat": worker_heartbeat,
        "cgroup_frozen": cgroup_frozen,
        "api_bystander_ok": api_bystander_ok,
        "api_status_code": api_status_code,
        "api_latency_ms": api_latency_ms,
    }


def status():
    services = {name: properties(name) for name in COMPONENTS}
    processes = []
    for name in ("api", "worker", "store"):
        pid = int(services[name].get("MainPID", 0))
        if pid:
            try:
                processes.append({"id": f"process:{pid}", "label": name, **anchor(pid), "kind": "LIVE"})
            except (OSError, ValueError, StopIteration):
                pass
    assess_log = journal("assess", since="30 minutes ago", pattern=r"\[VERIFIED_INGEST\]", limit=1)
    link_info = {}
    try:
        lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
        fd = lib.bpf_obj_get(ctypes.c_char_p(b"/sys/fs/bpf/kargus-demo/kargus_lsm_link"))
        if fd >= 0:
            try:
                info = dict(line.split(":", 1) for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines() if ":" in line)
                prog_id = int(info.get("prog_id", "0").strip())
                prog_fd = lib.bpf_prog_get_fd_by_id(prog_id)
                if prog_fd >= 0:
                    try:
                        prog = dict(line.split(":", 1) for line in Path(f"/proc/self/fdinfo/{prog_fd}").read_text().splitlines() if ":" in line)
                        link_info = {"prog_id": prog_id, "link_id": int(info.get("link_id", "0")),
                                     "prog_type": int(prog.get("prog_type", "0")), "method": "libbpf BPF_OBJ_GET and kernel fdinfo"}
                    finally:
                        os.close(prog_fd)
            finally:
                os.close(fd)
    except (ValueError, OSError):
        pass
    return {"architecture": platform.machine(), "kernel": platform.release(), "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "sampled_at": time.time(),
            "preparation": json.loads((ROOT / "prepared.json").read_text()) if (ROOT / "prepared.json").exists() else None,
            "services": services, "processes": processes,
            "bpf_link": link_info,
            "live_probes": live_probes(),
            "readiness": {"vm": True, "bpf": link_info.get("prog_type") == 29 and services['obs'].get('ActiveState') == 'active',
                          "signed_ingress": "[VERIFIED_INGEST]" in assess_log and all(services[n].get('ActiveState') == 'active' for n in ('obs','assess')),
                          "authority": services['auth'].get('ActiveState') == 'active',
                          "proof_pep": services['proof-pep'].get('ActiveState') == 'active',
                          "normal_pep": services['pep'].get('ActiveState') == 'active',
                          "workloads": all(services[n].get('ActiveState') == 'active' and int(services[n].get('MainPID', 0)) > 0 for n in ('api','worker','store'))},
            "network": "loopback-only guest network namespace; no external route", "host_mounts": []}


def start():
    manifest = json.loads((ROOT / "prepared.json").read_text())
    for name, digest in manifest["artifacts"].items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise RuntimeError("Prepared guest artifact changed: " + name)
    # /run network namespaces and IPC directories disappear at a cold boot.
    # Recreate fixed installation state before starting the confined services.
    setup()
    for name in ("api", "worker", "store", "auth", "pep", "assess"):
        run(["systemctl", "restart", f"kargus-demo-{name}.service"])
    # Loader attests and pins the guest-compiled object before broker startup.
    pins = Path("/sys/fs/bpf/kargus-demo")
    if not pins.exists() or not any(pins.iterdir()):
        digest = hashlib.sha256((ROOT / "bin/kargus_lsm_exec.bpf.o").read_bytes()).hexdigest()
        run(["env", f"KARGUS_EXPECTED_LSM_SHA256={digest}", f"KARGUS_BPF_PIN_DIR={pins}",
             f"KARGUS_BPF_OBJ_PATH={ROOT}/bin/kargus_lsm_exec.bpf.o", ROOT / "bin/kargus-loader"])
    for p in [pins, *pins.iterdir()]:
        os.chown(p, uid("_kd_obs"), pwd.getpwnam("_kd_obs").pw_gid)
    bpffs = Path("/sys/fs/bpf")
    os.chown(bpffs, -1, pwd.getpwnam("_kd_obs").pw_gid)
    os.chmod(bpffs, stat.S_IMODE(bpffs.stat().st_mode) | 0o010)
    run(["systemctl", "start", "kargus-demo-obs.service"])
    # Only the proof PEP receives DAC delegation to this exact disposable cgroup.
    for name in ("cgroup.freeze", "cgroup.events"):
        os.chown(GROUP / name, uid("_kd_proofpep"), pwd.getpwnam("_kd_proofpep").pw_gid)
    run(["systemctl", "restart", "kargus-demo-proof-pep.service"])
    # A real exec canary after ingestion is running. It must appear in native logs.
    run(["runuser", "-u", "_kd_work", "--", "/bin/true"])
    time.sleep(1)
    return status()


def collect(recipe):
    if recipe not in RECIPES:
        raise ValueError("unknown scenario")
    since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 1))
    outcomes, attempts = [], []
    for attempt in range(1, 6 if recipe == "incident" else 2):
        p = run(["ip", "netns", "exec", "kargus-demo", "curl", "--fail", "--silent", "--max-time", "4", "-X", "POST", f"http://10.77.0.2:8080/{recipe}"])
        outcomes.extend({**item, "attempt": attempt} for item in json.loads(p))
        time.sleep(2)
        scopes = {str(p.stat().st_ino) for p in GROUP.parent.glob("kargus-demo-*.service") if p.is_dir()}
        captured = capture(since, scopes)
        attempts.append({"attempt": attempt, "correlated_authority_captured": bool(captured["logs"]["auth"])})
        if recipe != "incident" or captured["logs"]["auth"]:
            break
    return {**captured, "workload_outcomes": outcomes, "collection_attempts": attempts}


def capture(since, scopes=None, pids=None):
    """Sanitized display copies; source receivers retain verification authority."""
    observations = []
    pattern = ('"cgroup_uuid":"(' + '|'.join(sorted(scopes)) + ')"') if scopes else (
        '"host_pid":(' + '|'.join(str(p) for p in sorted(pids or [])) + ')[,}]')
    for line in journal("obs", since, pattern).splitlines():
        try:
            observation = json.loads(line)
            payload = next(iter((observation.get("payload") or {}).values()), {})
            anchor_data = payload.get("anchor") or {}
            if ((scopes and str(anchor_data.get("cgroup_uuid")) in scopes) or
                    (pids and anchor_data.get("host_pid") in pids)):
                observations.append(observation)
        except ValueError:
            pass
    observations.sort(key=lambda o: o.get("kernel_sequence", 0))
    exec_pids = {str(o["payload"]["Exec"]["anchor"]["host_pid"]) for o in observations if "Exec" in o.get("payload", {})}
    # Prioritize execution/proposal records so a high-rate heartbeat cannot
    # displace the incident chain from the bounded display window.
    selected = exec_pids or {str(p) for p in (pids or [])}
    pid_pattern = "|".join("PID " + pid + r"\b|:" + pid + ":|pid=" + pid + r"\b" for pid in selected) if selected else "NO_EXECUTION_PID_CAPTURED"
    assess = journal("assess", since, pid_pattern)
    proposal_ids = re.findall(r"ActionProposalObject (\S+)", assess)
    auth_pattern = "|".join(re.escape(i) for i in proposal_ids) if proposal_ids else "NO_PROPOSAL_CAPTURED"
    auth = journal("auth", since, auth_pattern)
    return {**status(), "observations": observations[-160:],
            "display_window": {"workload_samples": len(observations), "bounded_journal": True,
                               "retained_samples": min(len(observations), 160), "uncaptured_loss": "unknown; bounded display copy"},
            "logs": {"obs": "", "assess": assess, "auth": auth, "pep": ""}}


def heartbeat():
    return int((STATE / "workload/heartbeat").read_text())


def proof(mode="normal"):
    if mode not in {"normal", "expiry", "crash"}:
        raise ValueError("unknown proof mode")
    if GROUP.exists() and "frozen 1" in (GROUP / "cgroup.events").read_text():
        raise RuntimeError("A previous containment remains active; wait for its supervised recovery")
    # An independent proof session has one capability. The current production
    # conflict table fences subsequent same-policy actions; do not weaken it or
    # invent a new policy epoch to make a second action pass.
    run(["systemctl", "restart", "kargus-demo-proof-pep.service"])
    socket_deadline = time.monotonic() + 3
    while not (RUNTIME / "proof/pep.sock").is_socket():
        if time.monotonic() > socket_deadline:
            raise RuntimeError("Scoped PEP did not become ready")
        time.sleep(0.02)
    before = status()
    pid = int(before["services"]["worker"]["MainPID"])
    if pid <= 0:
        raise RuntimeError("disposable worker is not running")
    initial = anchor(pid)
    sample = ROOT / "proof-target.new"
    sample.write_text(f"{pid} {initial['mount_namespace']}\n")
    os.chown(sample, 0, pwd.getpwnam("_kd_proofauth").pw_gid)
    os.chmod(sample, 0o640)
    sample.replace(ROOT / "proof-target")
    helper = ["runuser", "-u", "_kd_proofauth", "--", str(ROOT / "bin/demo_presenter"), "present", str(pid)]
    h0 = heartbeat()
    time.sleep(0.3)
    if heartbeat() <= h0:
        raise RuntimeError("independent heartbeat is not progressing before containment")
    minted = json.loads(run(helper + ["freeze"]))
    deadline = time.monotonic() + 1
    while "frozen 1" not in (GROUP / "cgroup.events").read_text() and time.monotonic() < deadline:
        time.sleep(0.02)
    frozen = "frozen 1" in (GROUP / "cgroup.events").read_text()
    paused = heartbeat()
    time.sleep(0.35)
    stopped = heartbeat() == paused
    if mode == "crash":
        run(["systemctl", "kill", "--signal=SIGKILL", "kargus-demo-proof-pep.service"])
        run(["systemctl", "start", "kargus-demo-proof-pep.service"])
    deadline = time.monotonic() + 7
    while "frozen 0" not in (GROUP / "cgroup.events").read_text() and time.monotonic() < deadline:
        time.sleep(0.05)
    thawed = "frozen 0" in (GROUP / "cgroup.events").read_text()
    time.sleep(0.3)
    resumed = heartbeat() > paused
    same = anchor(pid) == initial
    result = {"scope": "separate guest-only proof", "basis": "SCENARIO", "kind": "LIVE", "mode": mode,
              "pid": pid, "cgroup": str(GROUP), "minting": minted, "frozen_observed": frozen,
              "recovery_method": "native PEP crash recovery" if mode == "crash" else "native lease expiry",
              "heartbeat_stopped": stopped, "thawed_observed": thawed, "heartbeat_resumed": resumed,
              "same_incarnation": same, "passed": all((frozen, stopped, thawed, resumed, same))}
    if not result["passed"]:
        result["reason"] = "Independent effect/recovery oracle failed; no success claim."
    return result


def upload(payload):
    name = payload.get("name", "")
    content = base64.b64decode(payload.get("content", ""), validate=True)
    if len(content) > 10 * 1024 * 1024 or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name):
        raise ValueError("invalid upload size or name")
    suffix = Path(name).suffix
    if suffix not in {".py", ".sh"}:
        expected = 183 if platform.machine() == "aarch64" else 62
        if content[:6] != b"\x7fELF\x02\x01" or len(content) < 20 or int.from_bytes(content[18:20], "little") != expected:
            raise ValueError("upload must be a script or matching Linux ELF executable")
    identifier = hashlib.sha256(content).hexdigest()
    path = STATE / "uploads" / (identifier + suffix)
    if not path.exists():
        path.write_bytes(content)
        path.chmod(0o755)
    interpreter = ["/usr/bin/python3"] if suffix == ".py" else ["/bin/sh"] if suffix == ".sh" else []
    args = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", f"--unit=kargus-demo-upload-{identifier[:12]}-{time.time_ns()}",
            "--uid=_kd_work", "--property=RuntimeMaxSec=30s", "--property=TimeoutStopSec=2s", "--property=KillMode=control-group",
            "--property=MemoryMax=128M", "--property=TasksMax=64", "--property=CPUQuota=50%", "--property=NoNewPrivileges=true",
            "--property=ProtectSystem=strict", "--property=ProtectHome=true", "--property=ProtectProc=invisible", "--property=CapabilityBoundingSet=",
            "--property=InaccessiblePaths=/var/tmp /run/kargus-demo /var/lib/kargus-demo/auth /var/lib/kargus-demo/proof-authority /var/lib/kargus-demo/obs",
            "--property=NetworkNamespacePath=/run/netns/kargus-demo", *interpreter, str(path)]
    since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 1))
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    tail = b""
    total = 0
    try:
        for chunk in iter(lambda: p.stdout.read(8192), b""):
            total += len(chunk)
            tail = (tail + chunk)[-16000:]
        code = p.wait(timeout=36)
    finally:
        p.stdout.close()
    # Uploaded processes have a separate transient cgroup. Filter by their
    # root-owned staged path, then collect all captured process IDs in that run.
    time.sleep(0.4)
    uploaded_pids = set()
    for line in journal("obs", since, re.escape(str(path))).splitlines():
        try:
            event = json.loads(line)
            payload_data = event.get("payload", {}).get("File", {})
            # The root staging writer is management activity, not an uploaded
            # workload. Anchor only processes observed reading this exact file.
            if payload_data.get("file_path") == str(path) and int(payload_data.get("open_flags", -1)) & os.O_ACCMODE == os.O_RDONLY:
                uploaded_pids.add(payload_data["anchor"]["host_pid"])
        except (ValueError, KeyError):
            pass
    captured = capture(since, pids=uploaded_pids)
    return {**captured, "sha256": identifier, "exit_code": code, "output": tail.decode(errors="replace"), "output_bytes_dropped": max(0, total-len(tail)),
            "coverage": "Bounded native display samples and execution result; missing correlation or an unmatched rule is not a benign verdict."}


def stop():
    if GROUP.exists() and "frozen 1" in (GROUP / "cgroup.events").read_text():
        deadline = time.monotonic() + 7
        while "frozen 1" in (GROUP / "cgroup.events").read_text():
            if time.monotonic() > deadline:
                raise RuntimeError("Scoped recovery remains unresolved; leaving guest running and preserving evidence")
            time.sleep(0.1)
    for name in reversed(list(COMPONENTS)):
        run(["systemctl", "stop", f"kargus-demo-{name}.service"])
    return {"stopped": True, "evidence_preserved": True}


def main():
    if os.geteuid() != 0:
        raise PermissionError("guest management requires the root-owned helper")
    action = sys.argv[1]
    data = sys.stdin.buffer.read(14 * 1024 * 1024 + 1)
    if len(data) > 14 * 1024 * 1024:
        raise ValueError("oversized request")
    p = json.loads(data or b"{}")
    if action == "setup": return setup()
    if action == "start": return start()
    if action == "status": return status()
    if action == "run": return collect(p.get("recipe"))
    if action == "proof": return proof(p.get("mode", "normal"))
    if action == "upload": return upload(p)
    if action == "stop": return stop()
    if action == "reset":
        stop()
        return start()
    if action == "fault":
        component, operation = p.get("component"), p.get("operation")
        if component not in {"obs", "assess", "auth", "pep", "proof-pep"} or operation not in {"stop", "restart"}:
            raise ValueError("fault operation is not allowlisted")
        run(["systemctl", operation, f"kargus-demo-{component}.service"])
        return status()
    raise ValueError("unknown operation")


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except Exception as error:
        print(json.dumps({"error": str(error)}))
        sys.exit(1)

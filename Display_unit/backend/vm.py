"""Owned Lima guest operations. No browser-supplied shell commands or mounts."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import time

try:
    from .records import redact
except ImportError:
    from records import redact

VM = "kargus-demo"
GUEST_SOURCE = "/home/arpit.guest/kargus-demo-source"


class DemoVM:
    def __init__(self, root: Path):
        self.root = root
        self.env = dict(os.environ, LIMA_HOME=str(root / ".lima"))
        self.lima = shutil.which("limactl") or "/opt/homebrew/bin/limactl"

    def execute(self, argv, timeout=30, data=None):
        p = subprocess.run(argv, env=self.env, cwd=self.root, input=data,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
        if timeout >= 600:
            logs = self.root / "Display_unit/.state/attempts"
            logs.mkdir(parents=True, exist_ok=True)
            (logs / f"native-build-{time.time_ns()}.log").write_text(redact((p.stdout + p.stderr).decode(errors="replace")))
        if p.returncode:
            raise RuntimeError(redact((p.stdout + p.stderr).decode(errors="replace")[-3000:]) or f"exit={p.returncode}")
        return p.stdout

    def inventory(self):
        data = self.execute([self.lima, "list", "--json"])
        return [json.loads(line) for line in data.splitlines() if line.strip()]

    def info(self):
        return next((n for n in self.inventory() if n["name"] == VM), None)

    def verify_isolation(self):
        n = self.info()
        if not n:
            raise RuntimeError("Demo VM is absent. Run prepare; launch never downloads an image.")
        c = n.get("config", {})
        if c.get("mounts") or c.get("ssh", {}).get("forwardAgent") or c.get("ssh", {}).get("loadDotSSHPubKeys"):
            raise RuntimeError("Demo VM isolation check failed: host mounts or forwarded credentials are enabled.")
        return n

    def start(self):
        n = self.verify_isolation()
        if n["status"] != "Running":
            self.execute([self.lima, "start", VM, "--tty=false"], timeout=120)
        return self.invoke("start", timeout=45)

    def invoke(self, operation, payload=None, timeout=45):
        if operation not in {"setup", "start", "status", "run", "proof", "fault", "stop", "upload", "reset"}:
            raise ValueError("unknown guest operation")
        self.verify_isolation()
        raw = self.execute([self.lima, "shell", "--workdir=/tmp", VM, "--", "sudo", "-n", "python3",
                            "/opt/kargus-demo/guest.py", operation], timeout=timeout,
                           data=json.dumps(payload or {}).encode())
        return json.loads(raw)

    def stop(self):
        n = self.info()
        if n and n["status"] == "Running":
            self.invoke("stop")
            self.execute([self.lima, "stop", VM, "--tty=false"], timeout=90)

    def prepare(self, source_fingerprint, progress):
        progress("Checking isolated guest image")
        n = self.info()
        if not n:
            old = next((n for n in self.inventory() if n["name"] == "kargus-vm"), None)
            if not old or old["status"] != "Stopped":
                raise RuntimeError("Offline preparation needs the stopped local kargus-vm image. The development VM will not be stopped automatically.")
            self.execute([self.lima, "clone", "kargus-vm", VM, "--mount-none", "--set",
                          '.provision = [] | .probes = [] | .ssh.forwardAgent = false | .ssh.loadDotSSHPubKeys = false | .hostResolver.enabled = false | .propagateProxyEnv = false | .portForwards = [{"guestPortRange": [1, 65535], "ignore": true}]'], timeout=120)
        self.verify_isolation()
        if self.info()["status"] != "Running":
            self.execute([self.lima, "start", VM, "--tty=false"], timeout=120)
        state = self.root / "Display_unit/.state"
        state.mkdir(parents=True, exist_ok=True)
        archive = state / "guest-source.tar.gz"
        progress("Copying source into guest-local storage; no host mounts")
        # Include exact local build inputs; exclude caches, evidence and credentials.
        with tarfile.open(archive, "w:gz") as tar:
            for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates", "services", "kernel", "contracts", "proto", "testbed", "tools", "Display_unit/backend/guest", "Display_unit/backend/native"):
                base = self.root / name
                entries = [base] if base.is_file() else sorted(base.rglob("*"))
                for p in entries:
                    rel = p.relative_to(self.root)
                    if any(s.startswith(".") or s.startswith("target") or s.startswith("build") or s in {"__pycache__", "node_modules"} for s in rel.parts[:-1]):
                        continue
                    if p.is_file() and not p.is_symlink() and p.stat().st_size <= 4 * 1024 * 1024:
                        tar.add(p, arcname=str(rel), recursive=False)
        self.execute([self.lima, "copy", str(archive), f"{VM}:/tmp/kargus-demo-source.tar.gz"], timeout=60)
        progress("Building Rust, C++ and BPF offline in the Linux guest")
        self.execute([self.lima, "shell", "--workdir=/tmp", VM, "--", "bash", "-c",
                      f"mkdir -p {GUEST_SOURCE} && tar -xzf /tmp/kargus-demo-source.tar.gz -C {GUEST_SOURCE} && bash {GUEST_SOURCE}/Display_unit/backend/guest/prepare.sh"], timeout=1200)
        progress("Installing dedicated guest identities and workload isolation")
        result = self.invoke("setup", timeout=60)
        progress("Stopping and fingerprinting the prepared offline image")
        self.stop()
        disk_hash = hashlib.sha256()
        with (self.root / ".lima" / VM / "disk").open("rb") as disk:
            for chunk in iter(lambda: disk.read(1024 * 1024), b""):
                disk_hash.update(chunk)
        configuration = (self.root / ".lima" / VM / "lima.yaml").read_bytes()
        return {"source_fingerprint": source_fingerprint, "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "vm": VM, "architecture": result["architecture"], "guest": result,
                "image": {"prepared_stopped_disk_sha256": disk_hash.hexdigest(), "mutable_after_boot": True},
                "vm_configuration_sha256": hashlib.sha256(configuration).hexdigest()}

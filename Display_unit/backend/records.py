"""Bounded, redacted demo read model. ENG-01-B05/B06; not an authority store."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import threading
import uuid

KINDS = {"LIVE", "BRIDGED", "COMPONENT", "RECORDED", "SYNTHETIC"}
MAX_EVENTS = 4096
MAX_RUN_BYTES = 8 * 1024 * 1024
FORBIDDEN_FIELDS = frozenset({
    "raw_manifest_sha256",
    "boot_sha256",
    "target_anchor_sha256",
    "workload_ack_sha256",
    "evidence_sha256",
    "signing_key",
    "bearer_token",
    "session_nonce",
})
FORBIDDEN_KEY_PATTERN = re.compile(r"private|seed|password|bearer|secret|signature|nonce|token$", re.I)


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def redact(value):
    if isinstance(value, dict):
        return {
            k: ("[redacted]" if (k in FORBIDDEN_FIELDS or FORBIDDEN_KEY_PATTERN.search(k)) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value[:256]]
    if isinstance(value, str):
        value = re.sub(r"-----BEGIN .*?PRIVATE KEY-----.*?-----END .*?PRIVATE KEY-----", "[redacted]", value, flags=re.S)
        value = re.sub(r"(?i)(bearer\s+)[\w.\-+/=]+", r"\1[redacted]", value)
        value = re.sub(r"(?i)((?:password|private_key|secret|signing_seed)\s*[=:]\s*)\S+", r"\1[redacted]", value)
        return value[-16000:]
    return value


def write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
    tmp.chmod(0o600)
    tmp.replace(path)


def fingerprint(root: Path):
    """Hash build and display inputs across backend, frontend, and native stacks."""
    digest = hashlib.sha256()
    paths = []
    for folder in (
        "Display_unit/backend",
        "Display_unit/app/src",
        "Display_unit/app/scripts",
        "crates",
        "services",
        "kernel",
        "contracts",
        "proto",
    ):
        base = root / folder
        if base.exists():
            paths.extend(base.rglob("*"))
    paths.extend(root.glob("Cargo.*"))
    paths.extend(root.glob("rust-toolchain*"))
    for path in sorted(set(paths)):
        rel = path.relative_to(root)
        if any(p.startswith(".") or p in {"target", "build", "__pycache__", "node_modules"} or p.startswith("build-") for p in rel.parts):
            continue
        if path.is_file() and not path.is_symlink() and (
            path.name in {"CMakeLists.txt", "Makefile"}
            or path.suffix in {".rs", ".toml", ".lock", ".cpp", ".hpp", ".h", ".c", ".proto", ".py", ".sh", ".html", ".css", ".js", ".mjs", ".json", ".yaml"}
        ):
            digest.update(str(rel).encode())
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def revision(root):
    r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=False)
    return r.stdout.strip() if r.returncode == 0 else "unknown"


class RunStore:
    def __init__(self, state: Path, source: str):
        self.state, self.source = state, source
        self.lock = threading.RLock()
        self.runs = {}
        self.generation = uuid.uuid4().hex
        self.sequence = 0
        self.stream = deque(maxlen=MAX_EVENTS)
        for p in sorted((state / "runs").glob("*/run.json"), key=lambda path: path.stat().st_mtime)[-100:]:
            try:
                r = json.loads(p.read_text())
                uuid.UUID(r["id"])
                if r.get("status") == "RUNNING":
                    r["status"] = "INTERRUPTED"
                    r["reason"] = "Controller restarted; effect state requires a fresh guest check."
                self.runs[r["id"]] = r
            except (OSError, ValueError, KeyError, TypeError):
                continue

    def create(self, scenario, kind="LIVE"):
        if kind not in KINDS:
            raise ValueError("invalid source kind")
        with self.lock:
            if sum(p.stat().st_size for p in self.state.rglob("*") if p.is_file()) > 512 * 1024 * 1024:
                raise ValueError("Run storage limit reached; export/archive completed runs before continuing.")
            run = {
                "id": str(uuid.uuid4()),
                "scenario": scenario,
                "kind": kind,
                "created": utc(),
                "status": "RUNNING",
                "source_fingerprint": self.source,
                "events": [],
                "dropped": 0,
                "processes": [],
                "edges": [],
                "structured_observations": [],
                "decisions": [],
                "effect": None,
                "bytes": 0,
            }
            self.runs[run["id"]] = run
            self._save(run)
            return run["id"]

    def _save(self, run):
        write_json(self.state / "runs" / run["id"] / "run.json", run)

    def append(self, run_id, event):
        with self.lock:
            run = self.runs[run_id]
            event = redact(dict(event))
            kind = event.setdefault("kind", run["kind"])
            if kind not in KINDS:
                raise ValueError("invalid provenance class")
            event.setdefault("at", utc())
            event.setdefault("source", "suite")
            event.setdefault("stage", "environment")
            event.setdefault("outcome", "OBSERVED")
            event.setdefault("correlation", {})
            event.setdefault("schema_version", "kargus.demo.record.v1")
            event.setdefault("source_generation", self.generation)
            event.setdefault("freshness", "captured at source; see at and run source fingerprint")
            self.sequence += 1
            event["id"] = f"{self.generation}:{self.sequence}"
            event["run_id"] = run_id
            size = len(json.dumps(event).encode())
            if len(run["events"]) >= MAX_EVENTS or run["bytes"] + size > MAX_RUN_BYTES:
                run["dropped"] += 1
            else:
                run["events"].append(event)
                run["bytes"] += size
                self.stream.append(event)
            self._save(run)
            return event

    def update(self, run_id, **fields):
        allowed = {
            "status",
            "reason",
            "processes",
            "edges",
            "structured_observations",
            "decisions",
            "effect",
            "model",
            "resources",
            "finished",
            "packet",
            "parent_run_id",
        }
        if not set(fields) <= allowed:
            raise ValueError("invalid run field")
        with self.lock:
            self.runs[run_id].update(redact(fields))
            self._save(self.runs[run_id])

    def snapshot(self, run_id):
        with self.lock:
            r = json.loads(json.dumps(self.runs[run_id]))
            r["stale"] = r["source_fingerprint"] != self.source
            return r

    def summaries(self):
        with self.lock:
            return [
                {k: r.get(k) for k in ("id", "scenario", "kind", "created", "status", "source_fingerprint", "dropped")}
                | {"stale": r["source_fingerprint"] != self.source}
                for r in sorted(self.runs.values(), key=lambda r: (r["created"], r["id"]), reverse=True)
            ]

    def events_after(self, cursor):
        with self.lock:
            if not cursor:
                return list(self.stream), False
            found = next((i for i, e in enumerate(self.stream) if e["id"] == cursor), None)
            return (list(self.stream)[found + 1:], False) if found is not None else (list(self.stream), True)

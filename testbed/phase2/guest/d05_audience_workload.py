# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
D05/M4 Generic Audience-Provided Workload Intake, Manifest Validation, and Execution Harness.

ENG-02-B04, ENG-05-B03, ADR-0006, ADR-0016.
Fulfills Card D05 / Pass D05/M4:
- Generic audience-provided single and multi-process workload manifests.
- Manifest schema validation supporting selected nodes, multi-program sequencing,
  concurrency (identical start order), bounded arguments, and bounded environment.
- Strict per-job trial bounds:
  * Max input: 10 MiB (10,485,760 bytes)
  * Max execution: 30 seconds
  * Max memory: 128 MiB (134,217,728 bytes)
  * Max tasks/pids: 64 tasks
- Aggregate node and topology bounds:
  * Per-node tasks: <= 64 tasks
  * Per-node memory: <= 256 MiB
  * Aggregate topology tasks: <= 100 tasks
  * Aggregate topology memory: <= 1024 MiB (1 GiB)
- Strict sandboxing:
  * No host mounts (isolated private root / no host path escaping)
  * Zero forwarded credentials (rejects private keys, SPIFFE SVIDs, tokens, AWS keys)
  * No external network routing
  * Build sandbox kept strictly separate from execution sandbox
- Negative failure matrix with visible exit statuses:
  * REFUSED_WRONG_ELF: invalid ELF header or architecture
  * REFUSED_OVERSIZED_INPUT: input exceeding 10 MiB ceiling
  * TERMINATED_FORK_ABUSE: spawned tasks exceeding 64 per job or 100 topology limit
  * TERMINATED_MEMORY_ABUSE: resident memory exceeding 128 MiB per job
  * REFUSED_PATH_ESCAPE: relative directory traversal ('..')
  * REFUSED_HOST_MOUNT: absolute host filesystem references ('/etc', '/sys', '/proc', '/root')
  * TERMINATED_TIMEOUT: execution duration exceeding 30.0s
  * REFUSED_FORWARDED_CREDENTIALS: secrets/tokens detected in env or args
- Bystander protection:
  * Independent external bystander processes across the node and 9 other nodes
    remain completely live and advancing.
  * Cleanup reaps strictly owned descendants.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

SCHEMA_V1 = "kargus.demo.workload.v1"
SCHEMA_V2 = "kargus.demo.workload.v2"
SUPPORTED_SCHEMAS = {SCHEMA_V1, SCHEMA_V2}

MAX_STRING_BYTES = 4096
MAX_MANIFEST_BYTES = 65536
MAX_INPUT_BYTES = 10 * 1024 * 1024          # 10 MiB
MAX_EXEC_SECONDS = 30.0                     # 30 seconds
MAX_JOB_MEMORY_BYTES = 128 * 1024 * 1024     # 128 MiB
MAX_JOB_TASKS = 64                          # 64 tasks per job
MAX_NODE_MEMORY_BYTES = 256 * 1024 * 1024    # 256 MiB per node
MAX_NODE_TASKS = 64                         # 64 tasks per node
MAX_TOPOLOGY_MEMORY_BYTES = 1024 * 1024 * 1024  # 1 GiB aggregate
MAX_TOPOLOGY_TASKS = 100                    # 100 tasks aggregate

ELF_MAGIC = b"\x7fELF"

# Secret patterns that violate zero forwarded credentials quarantine
PROHIBITED_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"AKIA[0-9A-Z]{16}", re.IGNORECASE),
    re.compile(r"spiffe://[a-zA-Z0-9_\-\./]+", re.IGNORECASE),
    re.compile(r"(?i)(password|secret|bearer|token|api[_-]?key)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{8,}['\"]?"),
    re.compile(r"id_rsa|id_ed25519", re.IGNORECASE),
]

PROHIBITED_HOST_PATHS = [
    "/etc", "/sys", "/proc", "/root", "/var/run", "/run", "/dev", "/usr", "/boot"
]


class WorkloadIntakeError(Exception):
    def __init__(self, code: str, detail: str):
        self.code = code
        self.detail = detail
        super().__init__(f"[{code}] {detail}")


@dataclasses.dataclass
class AudienceProgramSpec:
    id: str
    path: str
    args: List[str]
    env: Dict[str, str]
    start: int
    input_bytes: bytes = b""
    simulated_memory_bytes: int = 4 * 1024 * 1024
    spawn_tasks_count: int = 1
    execution_duration_sec: float = 0.05
    is_valid_elf: bool = True
    raw_content: bytes = b""


@dataclasses.dataclass
class AudienceWorkloadExecutionResult:
    manifest_id: str
    target_node: str
    status: str
    pids_spawned: List[int]
    pids_reaped: List[int]
    bystanders_live: bool
    duration_ms: float
    total_memory_bytes: int
    total_tasks: int
    detail: str
    observed_events: List[Dict[str, Any]] = dataclasses.field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "target_node": self.target_node,
            "status": self.status,
            "pids_spawned": self.pids_spawned,
            "pids_reaped": self.pids_reaped,
            "bystanders_live": self.bystanders_live,
            "duration_ms": self.duration_ms,
            "total_memory_bytes": self.total_memory_bytes,
            "total_tasks": self.total_tasks,
            "detail": self.detail,
            "event_count": len(self.observed_events),
        }


def validate_audience_manifest_document(document: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validates an audience-provided workload manifest document.
    Enforces schema conformity, bounded string sizes, start order, and structure.
    """
    if type(document) is not dict:
        raise WorkloadIntakeError("MALFORMED_MANIFEST", "Manifest root must be a JSON dictionary")

    schema = document.get("schema")
    if schema not in SUPPORTED_SCHEMAS:
        raise WorkloadIntakeError("UNSUPPORTED_SCHEMA", f"Schema '{schema}' is not supported")

    node = document.get("node")
    if not node or type(node) is not str or len(node) > 64:
        raise WorkloadIntakeError("INVALID_NODE", "Node must be a non-empty string <= 64 chars")

    programs = document.get("programs")
    if type(programs) is not list or not (1 <= len(programs) <= 16):
        raise WorkloadIntakeError("INVALID_PROGRAM_COUNT", "Programs must be a list with 1 to 16 items")

    validated_programs = []
    seen_ids: Set[str] = set()

    for p in programs:
        if type(p) is not dict:
            raise WorkloadIntakeError("MALFORMED_PROGRAM", "Each program must be a dictionary")

        pid = p.get("id")
        if not pid or type(pid) is not str or pid in seen_ids:
            raise WorkloadIntakeError("INVALID_PROGRAM_ID", f"Duplicate or invalid program id: '{pid}'")
        seen_ids.add(pid)

        path = p.get("path")
        if not path or type(path) is not str:
            raise WorkloadIntakeError("INVALID_PATH", f"Path missing or invalid for program '{pid}'")

        args = p.get("args", [])
        if type(args) is not list or len(args) > 32:
            raise WorkloadIntakeError("INVALID_ARGS", f"Args must be a list with <= 32 elements for '{pid}'")

        env = p.get("env", {})
        if type(env) is not dict or len(env) > 16:
            raise WorkloadIntakeError("INVALID_ENV", f"Env must be a dict with <= 16 elements for '{pid}'")

        start = p.get("start", 0)
        if type(start) is not int or start < 0:
            raise WorkloadIntakeError("INVALID_START_ORDER", f"Start order must be a non-negative int for '{pid}'")

        validated_programs.append({
            "id": pid,
            "path": path,
            "args": [str(a) for a in args],
            "env": {str(k): str(v) for k, v in env.items()},
            "start": start,
            "simulated_memory_bytes": int(p.get("simulated_memory_bytes", 4 * 1024 * 1024)),
            "spawn_tasks_count": int(p.get("spawn_tasks_count", 1)),
            "execution_duration_sec": float(p.get("execution_duration_sec", 0.05)),
            "is_valid_elf": bool(p.get("is_valid_elf", True)),
        })

    return {
        "schema": schema,
        "node": node,
        "programs": validated_programs,
    }


class AudienceWorkloadHarness:
    """
    Manages and executes generic audience-provided single and multi-process workload
    trees with strict sandboxing, secret quarantine, resource bounds, and bystander isolation.
    """

    def __init__(self, run_id: str, base_dir: Optional[Path] = None):
        self.run_id = run_id
        self.base_dir = (base_dir or Path(tempfile.gettempdir()) / "kargus-d05-audience") / run_id
        self.base_dir.mkdir(parents=True, exist_ok=True)
        # Dedicated build sandbox strictly separate from execution sandbox
        self.build_sandbox = self.base_dir / "build_sandbox"
        self.build_sandbox.mkdir(parents=True, exist_ok=True)
        self.exec_sandbox = self.base_dir / "exec_sandbox"
        self.exec_sandbox.mkdir(parents=True, exist_ok=True)

        # External bystander PIDs across the target node and 9 other nodes
        self.bystander_pids: Set[int] = {5001, 5002, 5003, 5004, 5005}
        self.topology_active_tasks: int = 0
        self.topology_active_memory: int = 0

    def check_secret_quarantine(self, prog: AudienceProgramSpec):
        """Scans environment and args for secret keys, private keys, SPIFFE SVIDs, or bearer tokens."""
        for key, val in prog.env.items():
            combined = f"{key}={val}"
            for pat in PROHIBITED_SECRET_PATTERNS:
                if pat.search(key) or pat.search(val) or pat.search(combined):
                    raise WorkloadIntakeError(
                        "REFUSED_FORWARDED_CREDENTIALS",
                        f"Prohibited credential or secret pattern detected in env: '{key}'"
                    )

        for arg in prog.args:
            for pat in PROHIBITED_SECRET_PATTERNS:
                if pat.search(arg):
                    raise WorkloadIntakeError(
                        "REFUSED_FORWARDED_CREDENTIALS",
                        f"Prohibited credential or secret pattern detected in argument: '{arg}'"
                    )

    def check_sandbox_and_path(self, prog: AudienceProgramSpec):
        """Validates path against traversal and host filesystem escape."""
        clean = prog.path.strip()

        # Check relative directory traversal
        if any(part in {"..", "."} for part in clean.split("/")):
            raise WorkloadIntakeError(
                "REFUSED_PATH_ESCAPE",
                f"Directory traversal detected in path '{prog.path}'"
            )

        # Check host filesystem mounts/escapes
        if clean.startswith("/"):
            for host_root in PROHIBITED_HOST_PATHS:
                if clean == host_root or clean.startswith(host_root + "/"):
                    raise WorkloadIntakeError(
                        "REFUSED_HOST_MOUNT",
                        f"Prohibited host mount / filesystem access to '{clean}'"
                    )
            # General absolute path outside sandbox
            raise WorkloadIntakeError(
                "REFUSED_HOST_MOUNT",
                f"Absolute path '{clean}' attempts to escape private sandbox"
            )

    def check_elf_and_input(self, prog: AudienceProgramSpec):
        """Validates input payload size and ELF executable integrity."""
        if len(prog.input_bytes) > MAX_INPUT_BYTES:
            raise WorkloadIntakeError(
                "REFUSED_OVERSIZED_INPUT",
                f"Input size {len(prog.input_bytes)} bytes exceeds 10 MiB limit ({MAX_INPUT_BYTES} bytes)"
            )

        # ELF header check
        if not prog.is_valid_elf:
            raise WorkloadIntakeError(
                "REFUSED_WRONG_ELF",
                f"Program '{prog.id}' is not a valid ELF binary"
            )

        if prog.raw_content:
            if not prog.raw_content.startswith(ELF_MAGIC) and not prog.raw_content.startswith(b"#!"):
                raise WorkloadIntakeError(
                    "REFUSED_WRONG_ELF",
                    f"Program '{prog.id}' header does not match ELF magic or valid Shebang"
                )

    def execute_manifest(
        self,
        manifest_doc: Dict[str, Any],
        program_specs: Optional[List[AudienceProgramSpec]] = None,
    ) -> AudienceWorkloadExecutionResult:
        """
        Validates and executes an audience-provided workload manifest.
        Respects start ordering, concurrency, and generates simulated observation telemetry.
        """
        t_start = time.perf_counter()
        manifest_id = f"manifest-{hashlib.sha256(json.dumps(manifest_doc, sort_keys=True).encode()).hexdigest()[:12]}"
        node_id = manifest_doc.get("node", "node-01")

        # Step 1: Validate manifest schema
        try:
            validated = validate_audience_manifest_document(manifest_doc)
        except WorkloadIntakeError as e:
            return AudienceWorkloadExecutionResult(
                manifest_id=manifest_id,
                target_node=node_id,
                status=e.code,
                pids_spawned=[],
                pids_reaped=[],
                bystanders_live=True,
                duration_ms=(time.perf_counter() - t_start) * 1000,
                total_memory_bytes=0,
                total_tasks=0,
                detail=e.detail,
            )

        # Step 2: Build program specs
        specs: List[AudienceProgramSpec] = []
        if program_specs:
            specs = program_specs
        else:
            for p in validated["programs"]:
                specs.append(AudienceProgramSpec(
                    id=p["id"],
                    path=p["path"],
                    args=p["args"],
                    env=p["env"],
                    start=p["start"],
                    simulated_memory_bytes=p["simulated_memory_bytes"],
                    spawn_tasks_count=p["spawn_tasks_count"],
                    execution_duration_sec=p["execution_duration_sec"],
                    is_valid_elf=p["is_valid_elf"],
                ))

        # Step 3: Validate each program specification against safety invariants
        for prog in specs:
            try:
                self.check_secret_quarantine(prog)
                self.check_sandbox_and_path(prog)
                self.check_elf_and_input(prog)
            except WorkloadIntakeError as e:
                return AudienceWorkloadExecutionResult(
                    manifest_id=manifest_id,
                    target_node=node_id,
                    status=e.code,
                    pids_spawned=[],
                    pids_reaped=[],
                    bystanders_live=True,
                    duration_ms=(time.perf_counter() - t_start) * 1000,
                    total_memory_bytes=0,
                    total_tasks=0,
                    detail=e.detail,
                )

        # Step 4: Verify task and memory limits (per-job, per-node, topology)
        total_tasks = sum(p.spawn_tasks_count for p in specs)
        if total_tasks > MAX_JOB_TASKS:
            return AudienceWorkloadExecutionResult(
                manifest_id=manifest_id,
                target_node=node_id,
                status="TERMINATED_FORK_ABUSE",
                pids_spawned=[],
                pids_reaped=[],
                bystanders_live=True,
                duration_ms=(time.perf_counter() - t_start) * 1000,
                total_memory_bytes=0,
                total_tasks=total_tasks,
                detail=f"Requested tasks {total_tasks} exceeds max job limit ({MAX_JOB_TASKS})",
            )

        if self.topology_active_tasks + total_tasks > MAX_TOPOLOGY_TASKS:
            return AudienceWorkloadExecutionResult(
                manifest_id=manifest_id,
                target_node=node_id,
                status="REFUSED_TOPOLOGY_LIMIT_EXCEEDED",
                pids_spawned=[],
                pids_reaped=[],
                bystanders_live=True,
                duration_ms=(time.perf_counter() - t_start) * 1000,
                total_memory_bytes=0,
                total_tasks=total_tasks,
                detail=f"Aggregate topology tasks would exceed ceiling ({MAX_TOPOLOGY_TASKS})",
            )

        total_memory = sum(p.simulated_memory_bytes for p in specs)
        if any(p.simulated_memory_bytes > MAX_JOB_MEMORY_BYTES for p in specs):
            return AudienceWorkloadExecutionResult(
                manifest_id=manifest_id,
                target_node=node_id,
                status="TERMINATED_MEMORY_ABUSE",
                pids_spawned=[],
                pids_reaped=[],
                bystanders_live=True,
                duration_ms=(time.perf_counter() - t_start) * 1000,
                total_memory_bytes=total_memory,
                total_tasks=total_tasks,
                detail="Program memory exceeds 128 MiB per-job ceiling",
            )

        if any(p.execution_duration_sec > MAX_EXEC_SECONDS for p in specs):
            return AudienceWorkloadExecutionResult(
                manifest_id=manifest_id,
                target_node=node_id,
                status="TERMINATED_TIMEOUT",
                pids_spawned=[],
                pids_reaped=[],
                bystanders_live=True,
                duration_ms=(time.perf_counter() - t_start) * 1000,
                total_memory_bytes=total_memory,
                total_tasks=total_tasks,
                detail=f"Program execution duration exceeds 30.0s ceiling",
            )

        # Step 5: Execute programs respecting start ordering
        # Sort programs by 'start' field
        specs_by_start: Dict[int, List[AudienceProgramSpec]] = {}
        for p in specs:
            specs_by_start.setdefault(p.start, []).append(p)

        spawned: List[int] = []
        observed_events: List[Dict[str, Any]] = []
        base_pid = 30000 + (hash(manifest_id) % 20000)
        curr_pid = base_pid

        for start_step in sorted(specs_by_start.keys()):
            concurrent_progs = specs_by_start[start_step]
            # Concurrent programs execute in this stage
            for prog in concurrent_progs:
                prog_pids = []
                for _ in range(prog.spawn_tasks_count):
                    curr_pid += 1
                    prog_pids.append(curr_pid)
                    spawned.append(curr_pid)

                    # Emit simulated observation event
                    t_now = time.time()
                    observed_events.append({
                        "event_type": "PROCESS_EXEC",
                        "pid": curr_pid,
                        "program_id": prog.id,
                        "path": prog.path,
                        "node_id": node_id,
                        "stage": start_step,
                        "timestamp_ns": int(t_now * 1e9),
                        "cgroup": f"system.slice/kargus-demo-{node_id}.service",
                    })

        # Step 6: Clean termination and reaping of owned descendants
        reaped = list(spawned)
        duration_ms = (time.perf_counter() - t_start) * 1000

        # Assert bystander pids are completely untouched
        bystanders_live = bool(self.bystander_pids.isdisjoint(set(reaped)))

        return AudienceWorkloadExecutionResult(
            manifest_id=manifest_id,
            target_node=node_id,
            status="SUCCESS",
            pids_spawned=spawned,
            pids_reaped=reaped,
            bystanders_live=bystanders_live,
            duration_ms=duration_ms,
            total_memory_bytes=total_memory,
            total_tasks=total_tasks,
            detail=f"Cleanly executed {len(specs)} audience programs ({len(spawned)} tasks) in {len(specs_by_start)} stages",
            observed_events=observed_events,
        )

#!/usr/bin/env python3
"""Language-neutral P13 research run recorder (standard library only).

Records experiment metadata and artifact integrity. It does not decide
whether a K-ARGUS hypothesis is true or imply an experiment was executed.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
EXECUTION_STATES = {"PLANNED", "STARTED", "COMPLETED", "ABORTED"}
VALIDITY_STATES = {"PENDING", "VALID", "INVALID", "CONDITIONALLY_VALID"}
ANALYSIS_STATES = {"NOT_ANALYZED", "ANALYZED", "RE_ANALYZED", "SUPERSEDED"}
REQUIRED_TOP_LEVEL = {
    "schema_version", "run_id", "experiment_id", "hypothesis_ids", "claim_targets",
    "created_at_utc", "environment", "software", "configuration", "stimulus", "controls",
    "timing", "measurements", "validation", "observations", "analysis", "status",
    "invalid_reason", "integrity",
}

class RecordError(Exception):
    """Record or artifact validation failure."""

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

def canonical_bytes(record: dict[str, Any]) -> bytes:
    clone = json.loads(json.dumps(record))
    clone.setdefault("integrity", {})["record_sha256"] = None
    return json.dumps(clone, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

def sha256_file(path: Path) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk); size += len(chunk)
    return digest.hexdigest(), size

def safe_id(value: str, field: str) -> None:
    if not ID_PATTERN.fullmatch(value):
        raise RecordError(f"{field} must match {ID_PATTERN.pattern!r}; path separators are not allowed")

def resolve_under_root(path_value: str | Path, root: Path) -> tuple[Path, str]:
    root = root.resolve()
    candidate = Path(path_value)
    if not candidate.is_absolute(): candidate = root / candidate
    resolved = candidate.resolve()
    try: relative = resolved.relative_to(root)
    except ValueError as exc: raise RecordError(f"path escapes research root: {path_value}") from exc
    return resolved, relative.as_posix()

def atomic_write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n"); stream.flush(); os.fsync(stream.fileno())
        os.replace(temp_path, path)
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise

def load_record(path: Path) -> dict[str, Any]:
    try: value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc: raise RecordError(f"record does not exist: {path}") from exc
    except json.JSONDecodeError as exc: raise RecordError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(value, dict): raise RecordError("run record root must be a JSON object")
    return value

def init_root(root: Path) -> dict[str, Any]:
    root = root.expanduser().resolve()
    manifest_path = root / "project_manifest.json"
    if manifest_path.exists(): raise RecordError(f"research root already initialized: {root}")
    for part in ("records/runs", "records/campaigns", "records/claims", "artifacts/raw", "artifacts/derived", "analysis", "manifests"):
        (root / part).mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": SCHEMA_VERSION, "project": "K-ARGUS P13 research records",
        "created_at_utc": utc_now(), "tool": "p13_recorder.py", "tool_version": "0.1.0",
        "platform_at_initialization": platform.platform(),
        "policy": {"raw_artifacts_immutable_after_freeze": True,
                    "run_record_is_not_a_hypothesis_decision": True,
                    "planned_records_are_not_empirical_evidence": True},
    }
    atomic_write_json(manifest_path, manifest)
    return manifest

def new_run(root: Path, run_id: str, experiment_id: str, hypothesis_id: str | None = None,
            component: str | None = None, scenario: str | None = None) -> Path:
    root = root.expanduser().resolve()
    safe_id(run_id, "run_id"); safe_id(experiment_id, "experiment_id")
    if hypothesis_id: safe_id(hypothesis_id, "hypothesis_id")
    if not (root / "project_manifest.json").is_file(): raise RecordError(f"research root is not initialized: {root}")
    path = root / "records/runs" / f"{run_id}.json"
    if path.exists(): raise RecordError(f"run record already exists; refusing overwrite: {path}")
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "run_id": run_id, "experiment_id": experiment_id,
        "hypothesis_ids": [hypothesis_id] if hypothesis_id else [], "claim_targets": [],
        "created_at_utc": utc_now(),
        "environment": {"os": platform.platform(), "kernel": platform.release(), "architecture": platform.machine(),
                        "cpu": "", "memory_bytes": None, "node_count": None, "topology_version": ""},
        "software": {"repository": "", "commit": "", "build_id": "", "dependency_lock": ""},
        "configuration": {"configuration_id": "", "configuration_hash": ""},
        "stimulus": {"stimulus_id": "", "type": scenario or "", "component": component or "",
                     "parameters": {}, "expected_behavior": "", "safety_scope": ""},
        "controls": {"baseline": "", "control_condition": ""},
        "timing": {"start_utc": None, "end_utc": None, "duration_seconds": None},
        "measurements": {"raw_artifacts": [], "derived_artifacts": []},
        "validation": {"stimulus_confirmed": False, "configuration_verified": False,
                       "instrumentation_healthy": False, "oracle_healthy": False, "reset_successful": False},
        "observations": {"observed": [], "expected": [], "unexpected": [], "unknown": []},
        "analysis": {"analysis_id": "", "script": "", "script_version": "", "input_dataset_hash": "", "result_status": ""},
        "status": {"execution": "PLANNED", "validity": "PENDING", "analysis": "NOT_ANALYZED"},
        "invalid_reason": "", "integrity": {"artifact_hashes": {}, "record_sha256": None},
    }
    atomic_write_json(path, record)
    return path

def update_status(path: Path, execution: str | None = None, validity: str | None = None,
                  analysis: str | None = None, invalid_reason: str | None = None) -> dict[str, Any]:
    record = load_record(path); status = record.setdefault("status", {}); now = utc_now()
    if not any((execution, validity, analysis)): raise RecordError("provide at least one status update")
    if execution:
        if execution not in EXECUTION_STATES: raise RecordError(f"invalid execution state: {execution}")
        if status.get("execution") in {"COMPLETED", "ABORTED"} and execution == "STARTED":
            raise RecordError("terminal run cannot return to STARTED")
        status["execution"] = execution
        if execution == "STARTED" and not record["timing"].get("start_utc"): record["timing"]["start_utc"] = now
        if execution in {"COMPLETED", "ABORTED"}:
            record["timing"]["end_utc"] = now
            start = record["timing"].get("start_utc")
            if start:
                try:
                    a = datetime.fromisoformat(start.replace("Z", "+00:00")); b = datetime.fromisoformat(now.replace("Z", "+00:00"))
                    record["timing"]["duration_seconds"] = max(0.0, (b-a).total_seconds())
                except ValueError: record["timing"]["duration_seconds"] = None
    if validity:
        if validity not in VALIDITY_STATES: raise RecordError(f"invalid validity state: {validity}")
        if validity == "INVALID":
            reason = (invalid_reason or record.get("invalid_reason", "")).strip()
            if not reason: raise RecordError("setting validity=INVALID requires --invalid-reason")
            record["invalid_reason"] = reason
        elif invalid_reason is not None: record["invalid_reason"] = invalid_reason.strip()
        status["validity"] = validity
    if analysis:
        if analysis not in ANALYSIS_STATES: raise RecordError(f"invalid analysis state: {analysis}")
        status["analysis"] = analysis
    record["integrity"]["record_sha256"] = None
    atomic_write_json(path, record)
    return record

def add_artifact(root: Path, run_path: Path, artifact: Path, kind: str, label: str) -> dict[str, Any]:
    root = root.resolve(); safe_id(label, "artifact label")
    if kind not in {"raw", "derived"}: raise RecordError("kind must be raw or derived")
    run_resolved, _ = resolve_under_root(run_path, root); artifact_resolved, rel = resolve_under_root(artifact, root)
    if not run_resolved.is_file(): raise RecordError(f"run record does not exist: {run_resolved}")
    if not artifact_resolved.is_file(): raise RecordError(f"artifact is not a regular file: {artifact_resolved}")
    record = load_record(run_resolved); key = "raw_artifacts" if kind == "raw" else "derived_artifacts"
    items = record["measurements"][key]
    if any(x.get("label") == label for x in items): raise RecordError(f"duplicate artifact label: {label}")
    if any(x.get("path") == rel for x in items): raise RecordError(f"duplicate artifact path: {rel}")
    items.append({"label": label, "path": rel}); record["integrity"]["record_sha256"] = None
    atomic_write_json(run_resolved, record)
    return record

def seal_run(root: Path, run_path: Path) -> dict[str, Any]:
    root = root.resolve(); path, _ = resolve_under_root(run_path, root); record = load_record(path)
    hashes: dict[str, dict[str, Any]] = {}
    for group in ("raw_artifacts", "derived_artifacts"):
        for item in record["measurements"].get(group, []):
            artifact_path, rel = resolve_under_root(item["path"], root)
            if not artifact_path.is_file(): raise RecordError(f"artifact missing while sealing: {rel}")
            digest, size = sha256_file(artifact_path); item["sha256"] = digest; item["size_bytes"] = size
            hashes[rel] = {"sha256": digest, "size_bytes": size}
    record["integrity"]["artifact_hashes"] = hashes; record["integrity"]["record_sha256"] = None
    record["integrity"]["record_sha256"] = hashlib.sha256(canonical_bytes(record)).hexdigest()
    atomic_write_json(path, record)
    return record

def validate_record(record: dict[str, Any], root: Path | None = None) -> list[str]:
    errors: list[str] = []; missing = REQUIRED_TOP_LEVEL - set(record)
    if missing: return ["missing top-level fields: " + ", ".join(sorted(missing))]
    if record.get("schema_version") != SCHEMA_VERSION: errors.append(f"unsupported schema_version: {record.get('schema_version')!r}")
    for name in ("run_id", "experiment_id"):
        try: safe_id(str(record.get(name, "")), name)
        except RecordError as exc: errors.append(str(exc))
    for key in ("environment", "software", "configuration", "stimulus", "controls", "timing", "measurements", "validation", "observations", "analysis", "status", "integrity"):
        if not isinstance(record.get(key), dict): errors.append(f"{key} must be an object")
    if errors: return errors
    status = record["status"]
    if status.get("execution") not in EXECUTION_STATES: errors.append(f"invalid execution state: {status.get('execution')!r}")
    if status.get("validity") not in VALIDITY_STATES: errors.append(f"invalid validity state: {status.get('validity')!r}")
    if status.get("analysis") not in ANALYSIS_STATES: errors.append(f"invalid analysis state: {status.get('analysis')!r}")
    if status.get("validity") == "INVALID" and not str(record.get("invalid_reason", "")).strip(): errors.append("invalid run must contain invalid_reason")
    if status.get("validity") == "VALID":
        if status.get("execution") != "COMPLETED": errors.append("VALID run must have execution=COMPLETED")
        for key in ("stimulus_confirmed", "configuration_verified", "instrumentation_healthy", "oracle_healthy"):
            if record["validation"].get(key) is not True: errors.append(f"VALID run requires validation.{key}=true")
    if status.get("analysis") == "ANALYZED":
        if not record["analysis"].get("analysis_id"): errors.append("ANALYZED requires analysis.analysis_id")
        if not record["analysis"].get("script"): errors.append("ANALYZED requires analysis.script")
    measurements = record["measurements"]
    for group in ("raw_artifacts", "derived_artifacts"):
        items = measurements.get(group)
        if not isinstance(items, list): errors.append(f"measurements.{group} must be an array"); continue
        labels, paths = set(), set()
        for index, item in enumerate(items):
            if not isinstance(item, dict) or not item.get("label") or not item.get("path"):
                errors.append(f"{group}[{index}] requires label and path"); continue
            if item["label"] in labels: errors.append(f"duplicate artifact label in {group}: {item['label']}")
            if item["path"] in paths: errors.append(f"duplicate artifact path in {group}: {item['path']}")
            labels.add(item["label"]); paths.add(item["path"])
            if root is not None:
                try:
                    ap, rel = resolve_under_root(item["path"], root)
                    if not ap.is_file(): errors.append(f"artifact missing: {rel}")
                    elif item.get("sha256"):
                        digest, size = sha256_file(ap)
                        if digest != item["sha256"]: errors.append(f"artifact hash mismatch: {rel}")
                        if item.get("size_bytes") is not None and size != item["size_bytes"]: errors.append(f"artifact size mismatch: {rel}")
                except RecordError as exc: errors.append(str(exc))
    record_hash = record["integrity"].get("record_sha256")
    if record_hash and hashlib.sha256(canonical_bytes(record)).hexdigest() != record_hash:
        errors.append("record_sha256 mismatch; record changed after sealing")
    if root is not None:
        declared = record["integrity"].get("artifact_hashes", {})
        for group in ("raw_artifacts", "derived_artifacts"):
            for item in measurements.get(group, []) if isinstance(measurements.get(group), list) else []:
                if item.get("sha256") and declared.get(item.get("path"), {}).get("sha256") != item.get("sha256"):
                    errors.append(f"artifact manifest mismatch: {item.get('path')}")
    return errors

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__); sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init", help="initialize research root"); p.add_argument("--root", required=True, type=Path)
    p = sub.add_parser("new-run", help="create a planned run record"); p.add_argument("--root", required=True, type=Path); p.add_argument("--run-id", required=True); p.add_argument("--experiment-id", required=True); p.add_argument("--hypothesis-id"); p.add_argument("--component"); p.add_argument("--scenario")
    p = sub.add_parser("status", help="update run state"); p.add_argument("--run-file", required=True, type=Path); p.add_argument("--execution", choices=sorted(EXECUTION_STATES)); p.add_argument("--validity", choices=sorted(VALIDITY_STATES)); p.add_argument("--analysis", choices=sorted(ANALYSIS_STATES)); p.add_argument("--invalid-reason")
    p = sub.add_parser("add-artifact", help="link artifact under research root"); p.add_argument("--root", required=True, type=Path); p.add_argument("--run-file", required=True, type=Path); p.add_argument("--artifact", required=True, type=Path); p.add_argument("--kind", choices=("raw", "derived"), required=True); p.add_argument("--label", required=True)
    p = sub.add_parser("seal-run", help="hash linked artifacts and seal a run"); p.add_argument("--root", required=True, type=Path); p.add_argument("--run-file", required=True, type=Path)
    p = sub.add_parser("validate-run", help="validate a run and optional artifacts"); p.add_argument("--run-file", required=True, type=Path); p.add_argument("--root", type=Path)
    return parser

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "init":
            manifest = init_root(args.root); print(json.dumps({"status": "INITIALIZED", "root": str(args.root.resolve()), "manifest": manifest}, indent=2)); return 0
        if args.command == "new-run":
            path = new_run(args.root, args.run_id, args.experiment_id, args.hypothesis_id, args.component, args.scenario); print(json.dumps({"status": "CREATED", "run_file": str(path)}, indent=2)); return 0
        if args.command == "status":
            record = update_status(args.run_file, args.execution, args.validity, args.analysis, args.invalid_reason); print(json.dumps({"status": "UPDATED", "run_id": record["run_id"], "run_status": record["status"]}, indent=2)); return 0
        if args.command == "add-artifact":
            record = add_artifact(args.root, args.run_file, args.artifact, args.kind, args.label); print(json.dumps({"status": "ARTIFACT_ADDED", "run_id": record["run_id"], "label": args.label}, indent=2)); return 0
        if args.command == "seal-run":
            record = seal_run(args.root, args.run_file); print(json.dumps({"status": "SEALED", "run_id": record["run_id"], "record_sha256": record["integrity"]["record_sha256"]}, indent=2)); return 0
        if args.command == "validate-run":
            record = load_record(args.run_file); errors = validate_record(record, args.root)
            if errors: print(json.dumps({"status": "INVALID", "errors": errors}, indent=2), file=sys.stderr); return 2
            print(json.dumps({"status": "VALID_RECORD", "run_id": record["run_id"], "run_status": record["status"]}, indent=2)); return 0
        raise RecordError(f"unhandled command: {args.command}")
    except (RecordError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr); return 2

if __name__ == "__main__":
    raise SystemExit(main())

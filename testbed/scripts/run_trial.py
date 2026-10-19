#!/usr/bin/env python3
"""
testbed/scripts/run_trial.py — Single Trial Orchestrator (Phase ENG-12-B04)
Orchestrates a single adversarial trial through the 6-stage sealed research lifecycle
using tools/p13_recorder/p13_recorder.py, kargus-chaos, and kargus-oracle.
"""

from __future__ import annotations
import os
import sys
import json
import time
import shutil
import argparse
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RECORDER_SCRIPT = REPO_ROOT / "tools/p13_recorder/p13_recorder.py"
ORACLE_SCRIPT = REPO_ROOT / "tools/oracle/kargus_oracle.py"
sys.path.insert(0, str(REPO_ROOT / "tools/p13_recorder"))
import p13_recorder as p13

def find_binary(bin_name: str) -> Path | None:
    for target_dir in ("release", "debug"):
        p = REPO_ROOT / f"target/{target_dir}/{bin_name}"
        if p.is_file() and os.access(p, os.X_OK):
            return p
    return None

def run_command(cmd: list[str | Path], check: bool = True) -> subprocess.CompletedProcess:
    str_cmd = [str(x) for x in cmd if str(x)]
    res = subprocess.run(str_cmd, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed (code {res.returncode}): {Path(str_cmd[0]).name}; child output withheld")
    return res

def _execute_trial(
    root: Path,
    surface: str,
    scenario: str,
    trial_idx: int = 1,
    run_id: str | None = None,
    experiment_id: str = "EXP-P10-ADVERSARIAL",
    hypothesis_id: str = "HYP-P10-ISOLATION",
    mock: bool = True,
    dry_run: bool = False,
    _created: list[Path] | None = None,
) -> dict:
    root = root.expanduser().resolve()
    
    # Stage 0: Ensure root initialized
    manifest_path = root / "project_manifest.json"
    if not manifest_path.is_file():
        run_command([sys.executable, RECORDER_SCRIPT, "init", "--root", root])

    # Stage 1: Generate run ID and initialize run record
    if not run_id:
        surface_short = surface.replace("_", "")[:4].upper()
        ts_slug = time.strftime("%Y%m%d%H%M%S")
        run_id = f"RUN-P10-{surface_short}-{scenario}-{ts_slug}-{trial_idx:03d}"

    run_command([
        sys.executable, RECORDER_SCRIPT, "new-run",
        "--root", root,
        "--run-id", run_id,
        "--experiment-id", experiment_id,
        "--hypothesis-id", hypothesis_id,
        "--component", surface,
        "--scenario", scenario,
    ])

    run_file = root / f"records/runs/{run_id}.json"
    if not run_file.is_file():
        raise RuntimeError(f"Expected run file does not exist: {run_file}")

    if _created is not None:
        _created.append(run_file)

    # Stage 2: Mark Execution STARTED
    run_command([
        sys.executable, RECORDER_SCRIPT, "status",
        "--run-file", run_file,
        "--execution", "STARTED",
    ])

    # Stage 3: Execute Stimulus via kargus-chaos & Collect via kargus-oracle
    chaos_bin = find_binary("kargus-chaos")
    if chaos_bin and not dry_run:
        chaos_args = [
            chaos_bin,
            "--surface", surface,
            "--scenario", scenario,
        ]
        if mock:
            chaos_args.append("--dry-run")
        stimulus_result = run_command(chaos_args, check=False)
        if stimulus_result.returncode != 0:
            raise RuntimeError("stimulus command failed; trial cannot be qualified")

    raw_path = root / f"artifacts/raw/{run_id}.raw.jsonl"
    verdict_path = root / f"artifacts/derived/{run_id}.verdict.json"

    oracle_bin = find_binary("kargus-oracle")
    if not mock and oracle_bin and not dry_run:
        oracle_args = [
            oracle_bin,
            "--record-raw", raw_path,
            "--verdict-out", verdict_path,
            "--surface", surface,
            "--scenario", scenario,
            "--run-id", run_id,
            "--experiment-id", experiment_id,
            "--duration-ms", "100",
        ]
        run_command(oracle_args, check=True)
    else:
        # Use Python oracle interface (default for mock mode / cross-platform dev)
        py_oracle_args = [
            sys.executable, ORACLE_SCRIPT,
            "--record-raw", raw_path,
            "--verdict-out", verdict_path,
            "--surface", surface,
            "--scenario", scenario,
            "--run-id", run_id,
            "--experiment-id", experiment_id,
            "--duration-ms", "100",
        ]
        if mock or dry_run:
            py_oracle_args.append("--mock")
        run_command(py_oracle_args, check=True)

    # Stage 4: Link Telemetry Artifacts
    run_command([
        sys.executable, RECORDER_SCRIPT, "add-artifact",
        "--root", root,
        "--run-file", run_file,
        "--artifact", raw_path,
        "--kind", "raw",
        "--label", "raw_oracle_telemetry",
    ])

    run_command([
        sys.executable, RECORDER_SCRIPT, "add-artifact",
        "--root", root,
        "--run-file", run_file,
        "--artifact", verdict_path,
        "--kind", "derived",
        "--label", "oracle_verdict",
    ])

    # Stage 5: Confirm Validation Pre-conditions
    with open(run_file, "r", encoding="utf-8") as f:
        record_data = json.load(f)
    
    # Completion is not evidence that stimulus/reset/sensor health was measured.
    # Keep the original Stage 5 validation preconditions explicit and unconfirmed.
    for key in record_data["validation"]:
        record_data["validation"][key] = False
    record_data["stimulus"]["parameters"].update(mock=mock, dry_run=dry_run)
    record_data["observations"]["unknown"].append(
        "Stimulus, configuration, instrumentation, oracle and reset qualification are not independently established by this controller."
    )

    with open(run_file, "w", encoding="utf-8") as f:
        json.dump(record_data, f, indent=2, sort_keys=True)

    # Mark Execution COMPLETED and Validity VALID
    # Correction: unqualified execution is CONDITIONALLY_VALID, never self-certified VALID.
    run_command([
        sys.executable, RECORDER_SCRIPT, "status",
        "--run-file", run_file,
        "--execution", "COMPLETED",
        "--validity", "CONDITIONALLY_VALID",
    ])

    # Stage 6: Cryptographically Seal Run Record
    run_command([
        sys.executable, RECORDER_SCRIPT, "seal-run",
        "--root", root,
        "--run-file", run_file,
    ])

    # Stage 7: Validate Sealed Record Integrity
    run_command([
        sys.executable, RECORDER_SCRIPT, "validate-run",
        "--run-file", run_file,
        "--root", root,
    ])

    with open(run_file, "r", encoding="utf-8") as f:
        final_record = json.load(f)

    with open(verdict_path, "r", encoding="utf-8") as f:
        verdict_data = json.load(f)

    return {
        "run_id": run_id,
        "run_file": str(run_file),
        "record_sha256": final_record["integrity"]["record_sha256"],
        "outcome": verdict_data.get("outcome"),
        "violated_invariants": verdict_data.get("violated_invariants", []),
        "status": final_record["status"],
    }

def run_single_trial(
    root: Path,
    surface: str,
    scenario: str,
    trial_idx: int = 1,
    run_id: str | None = None,
    experiment_id: str = "EXP-P10-ADVERSARIAL",
    hypothesis_id: str = "HYP-P10-ISOLATION",
    mock: bool = True,
    dry_run: bool = False,
) -> dict:
    """Execute a controlled rehearsal/trial; execution alone never qualifies research validity."""
    if type(mock) is not bool or type(dry_run) is not bool:
        raise ValueError("mock and dry_run must be booleans")
    if not mock and not dry_run:
        if find_binary("kargus-chaos") is None or find_binary("kargus-oracle") is None:
            raise RuntimeError("BLOCKED: real trials require native stimulus and oracle binaries; no mock fallback")
        # The native path has no qualified sandbox, reset or independent full-sensor
        # interface yet. Do not enable a fault injector just because binaries exist.
        raise RuntimeError("BLOCKED: native campaign execution awaits qualified sandbox/reset/oracle integration")
    created: list[Path] = []
    try:
        return _execute_trial(root, surface, scenario, trial_idx, run_id, experiment_id,
                              hypothesis_id, mock, dry_run, _created=created)
    except Exception:
        # Only a successfully created record belongs to this invocation. A failed
        # new-run must never overwrite an existing or concurrently created record.
        for path in created:
            record = p13.load_record(path)
            record['status'].update(execution='ABORTED', validity='INVALID')
            record['invalid_reason'] = 'Trial execution aborted; independent validation was not established.'
            for key in record['validation']: record['validation'][key] = False
            record['observations']['unexpected'].append('Controller aborted; no clean security result inferred.')
            p13.atomic_write_json(path, record)
            p13.seal_run(root.expanduser().resolve(), path)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="K-ARGUS P10 Single Trial Orchestrator")
    parser.add_argument("--root", default="/var/log/kargus/research", type=Path, help="Research root directory")
    parser.add_argument("--surface", default="gateway", help="Target attack surface (gateway, evidence, assessment, key_store, authorization, enforcement)")
    parser.add_argument("--scenario", default="G-01", help="Scenario code (e.g. G-01, A-01, Z-01)")
    parser.add_argument("--trial-idx", type=int, default=1, help="Trial index counter")
    parser.add_argument("--run-id", help="Explicit run ID")
    parser.add_argument("--experiment-id", default="EXP-P10-ADVERSARIAL", help="Experiment ID")
    parser.add_argument("--hypothesis-id", default="HYP-P10-ISOLATION", help="Hypothesis ID")
    parser.add_argument("--mock", action="store_true", default=True, help="Execute in mock oracle mode")
    parser.add_argument("--dry-run", action="store_true", help="Perform dry run without running chaos")

    args = parser.parse_args()

    # If /var/log/kargus/research is not writable by current user, fallback to local repo directory
    root_dir = args.root
    if str(root_dir).startswith("/var/log") and os.geteuid() != 0:
        root_dir = REPO_ROOT / "research"
        print(f"[INFO] Root /var/log/kargus/research requires root; using repository research root: {root_dir}")

    result = run_single_trial(
        root=root_dir,
        surface=args.surface,
        scenario=args.scenario,
        trial_idx=args.trial_idx,
        run_id=args.run_id,
        experiment_id=args.experiment_id,
        hypothesis_id=args.hypothesis_id,
        mock=args.mock,
        dry_run=args.dry_run,
    )

    print(f"✔ [PASS] Trial {result['run_id']} completed, sealed, and validated:")
    print(f"  Record SHA-256: {result['record_sha256']}")
    print(f"  Oracle Outcome: {result['outcome']}")
    print(f"  Violated Invariants: {result['violated_invariants']}")
    print(f"  Validity: {result['status']['validity']} (execution is not research qualification)")
    return 0

if __name__ == "__main__":
    sys.exit(main())

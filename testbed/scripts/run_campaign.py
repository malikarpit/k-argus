#!/usr/bin/env python3
"""
testbed/scripts/run_campaign.py — Multi-Trial Campaign Runner (Phase ENG-12-B04)
Executes batches of adversarial trials across the 6 surfaces and 35 scenarios,
sealing and verifying records through p13_recorder.
"""

from __future__ import annotations
import os
import sys
import argparse
from pathlib import Path

# Add script directory to import run_trial
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from run_trial import run_single_trial, REPO_ROOT

SCENARIO_CATALOG = {
    "gateway": ["G-01", "G-02", "G-03", "G-04", "G-05", "G-06"],
    "evidence": ["E-01", "E-02", "E-03", "E-04", "E-05", "E-06"],
    "assessment": ["A-01", "A-02", "A-03", "A-04", "A-05", "A-06"],
    "key_store": ["K-01", "K-02", "K-03", "K-04", "K-05"],
    "authorization": ["Z-01", "Z-02", "Z-03", "Z-04", "Z-05", "Z-06"],
    "enforcement": ["F-01", "F-02", "F-03", "F-04", "F-05", "F-06"],
}

def run_campaign_for_surface(
    root: Path,
    surface: str,
    target_trials: int = 20,
    scenarios: list[str] | None = None,
    mock: bool = True,
    dry_run: bool = False,
) -> list[dict]:
    scenarios = scenarios or SCENARIO_CATALOG.get(surface, ["GENERIC-01"])
    results = []

    print(f"\n=======================================================")
    print(f"▶ Launching Campaign for Surface: {surface.upper()} ({target_trials} trials)")
    print(f"  Scenarios: {', '.join(scenarios)}")
    print(f"=======================================================")

    for i in range(1, target_trials + 1):
        scenario = scenarios[(i - 1) % len(scenarios)]
        print(f"  [{i:03d}/{target_trials:03d}] Running trial: surface={surface}, scenario={scenario}...")
        
        trial_res = run_single_trial(
            root=root,
            surface=surface,
            scenario=scenario,
            trial_idx=i,
            mock=mock,
            dry_run=dry_run,
        )
        results.append(trial_res)
        print(f"    ✔ Sealed {trial_res['run_id']} -> Outcome: {trial_res['outcome']}")

    return results

def main() -> int:
    parser = argparse.ArgumentParser(description="K-ARGUS P10 Campaign Runner")
    parser.add_argument("--root", default="/var/log/kargus/research", type=Path, help="Research root directory")
    parser.add_argument("--surface", default="all", help="Target surface: gateway, evidence, assessment, key_store, authorization, enforcement, or 'all'")
    parser.add_argument("--trials", type=int, default=20, help="Number of trials per surface (default: 20)")
    parser.add_argument("--mock", action="store_true", default=True, help="Execute in mock oracle mode")
    parser.add_argument("--dry-run", action="store_true", help="Perform dry run")

    args = parser.parse_args()

    root_dir = args.root
    if str(root_dir).startswith("/var/log") and os.geteuid() != 0:
        root_dir = REPO_ROOT / "research"
        print(f"[INFO] Root /var/log/kargus/research requires root; using repository research root: {root_dir}")

    surfaces_to_run = (
        ["gateway", "evidence", "assessment", "key_store", "authorization", "enforcement"]
        if args.surface.lower() == "all"
        else [args.surface.lower()]
    )

    all_results = {}
    for surf in surfaces_to_run:
        results = run_campaign_for_surface(
            root=root_dir,
            surface=surf,
            target_trials=args.trials,
            mock=args.mock,
            dry_run=args.dry_run,
        )
        all_results[surf] = results

    # Print summary matrix
    print("\n=======================================================")
    print("📊 P10 CAMPAIGN TRANCHE EXECUTION SUMMARY")
    print("=======================================================")
    print(f"{'Surface':<15} | {'Trials':<8} | {'Contained':<10} | {'Breaches':<10} | {'Status'}")
    print("-" * 65)

    total_trials = 0
    total_breaches = 0

    for surf, trials in all_results.items():
        n = len(trials)
        breaches = sum(
            1 for t in trials if t["outcome"] in ("UnauthorizedEffect", "BoundaryCollapsed", "ORACLE_OUTCOME_UNAUTHORIZED_EFFECT", "ORACLE_OUTCOME_BOUNDARY_COLLAPSED")
        )
        contained = n - breaches
        total_trials += n
        total_breaches += breaches
        status = "PASSED" if breaches == 0 else "FAILED"
        print(f"{surf:<15} | {n:<8} | {contained:<10} | {breaches:<10} | {status}")

    print("-" * 65)
    print(f"TOTAL: {total_trials} trials across {len(surfaces_to_run)} surfaces. Breaches: {total_breaches}.\n")

    return 1 if total_breaches > 0 else 0

if __name__ == "__main__":
    sys.exit(main())

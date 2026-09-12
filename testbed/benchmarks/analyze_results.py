#!/usr/bin/env python3
"""
testbed/benchmarks/analyze_results.py — Benchmark Analysis & Summary Tool (ENG-14-B04)
Reads raw and processed benchmark telemetry, calculates statistical metrics,
and validates compliance against Problem 12 SLA gates.
"""

from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

def analyze_benchmarks(campaign_manifest_path: Path) -> dict:
    if not campaign_manifest_path.is_file():
        raise FileNotFoundError(f"Campaign manifest not found at {campaign_manifest_path}")

    with open(campaign_manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    trials = data.get("trials", [])
    print("================================================================================")
    print("  K-ARGUS PERFORMANCE CAMPAIGN ANALYSIS — Problem 12 (ENG-14)                  ")
    print("================================================================================")
    print(f"{'Code':<10} {'Scenario Name':<42} {'P50 (ms)':<10} {'P99 (ms)':<10} {'SLA':<8}")
    print("-" * 80)

    for t in trials:
        code = t.get("scenario_code", "")
        name = t.get("scenario_name", "")[:40]
        p50 = f"{t.get('latency_p50_ms', 0):.3f}"
        p99 = f"{t.get('latency_p99_ms', 0):.3f}"
        sla = "PASS" if t.get("passes_sla_gate", False) else "FAIL"
        print(f"{code:<10} {name:<42} {p50:<10} {p99:<10} {sla:<8}")

    print("=" * 80)
    print(f"Total Scenarios: {len(trials)} | Passing: {data.get('passed_scenarios', 0)} | Failed: {data.get('failed_scenarios', 0)}")
    return data

def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze benchmark results")
    parser.add_argument("--manifest", default="research/manifests/eng14_campaign_manifest.json", type=Path)
    args = parser.parse_args()

    try:
        data = analyze_benchmarks(args.manifest)
        return 0 if data.get("all_sla_gates_passed", False) else 1
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())

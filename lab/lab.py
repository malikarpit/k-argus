#!/usr/bin/env python3
"""K-ARGUS faculty challenge lab: allowlisted Rust component proof, offline report.

The result of a passing component test is never presented as a full-stack,
cross-host, Linux BPF, or production enforcement acceptance result.

Usage (from the k-mesh repository root):
  bash lab/lab.sh doctor           — check environment and test functions
  bash lab/lab.sh prepare          — run all six adversarial cases
  bash lab/lab.sh show             — open offline HTML dossier in browser
  bash lab/lab.sh run rogue_peer   — re-run one specific case
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import webbrowser


# ---------------------------------------------------------------------------
# Paths — lab/ lives directly inside the k-mesh repository root
# ---------------------------------------------------------------------------
KIT      = Path(__file__).resolve().parent   # …/k-mesh/lab
STATE    = KIT / ".state"
MANIFEST = KIT / "cases.json"

# Source files that must exist for the repo to be considered valid
SOURCE_MESH_2 = "crates/kargus-mesh/tests/test_two_node_mesh_c06_b04.rs"
SOURCE_RELAY  = "crates/kargus-mesh/tests/test_daemon_relay.rs"
SOURCE_PEP    = "crates/kargus-pep/tests/test_c09_b04_target_veto_dry_run.rs"

REQUIRED = ("Cargo.toml", SOURCE_MESH_2, SOURCE_RELAY, SOURCE_PEP)

# ---------------------------------------------------------------------------
# Allowlist — the only six tests this runner may ever invoke.
# Format: case_id → (cargo_package, test_file_stem, exact_test_fn, source_path)
# These were verified against commit 73fff89 of malikarpit/K-mesh.
# ---------------------------------------------------------------------------
CASES: dict[str, tuple[str, str, str, str]] = {
    "rogue_peer": (
        "kargus-mesh",
        "test_two_node_mesh_c06_b04",
        "test_c06_b04_spoofed_peer_rejected_without_admission",
        SOURCE_MESH_2,
    ),
    "key_revocation": (
        "kargus-mesh",
        "test_two_node_mesh_c06_b04",
        "test_c06_b04_peer_key_rotation_and_revocation",
        SOURCE_MESH_2,
    ),
    "immutable_relay": (
        "kargus-mesh",
        "test_daemon_relay",
        "immutable_relay_a_to_b_to_c_preserves_exact_bytes_and_zero_authority",
        SOURCE_RELAY,
    ),
    "expiry_gate": (
        "kargus-mesh",
        "test_daemon_relay",
        "relay_drops_expired_evidence_without_live_transmission",
        SOURCE_RELAY,
    ),
    "wrong_scope": (
        "kargus-pep",
        "test_c09_b04_target_veto_dry_run",
        "test_independent_negative_gate_wrong_scope",
        SOURCE_PEP,
    ),
    "ack_vs_effect": (
        "kargus-pep",
        "test_c09_b04_target_veto_dry_run",
        "test_delivery_ack_is_not_admission_guarantee",
        SOURCE_PEP,
    ),
}

TIMEOUT_SECONDS = 180
OUTPUT_LIMIT    = 18_000   # bytes retained per test result


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def resolve_repo(kit_dir: Path) -> Path | None:
    """Return the repo root if all required source paths are present."""
    root = kit_dir.resolve().parent
    if not (root / "Cargo.toml").is_file():
        return None
    missing = [rel for rel in REQUIRED if not (root / rel).exists()]
    return None if missing else root


def command_for(case: str) -> list[str]:
    """Produce the allowlisted argv list for a case. Never accepts external input."""
    if case not in CASES:
        raise ValueError(f"Unknown faculty challenge case: {case!r}")
    package, test_file, exact_test, _source = CASES[case]
    return [
        "cargo", "test",
        "--offline", "--locked",
        "-p", package,
        "--test", test_file,
        exact_test,
        "--", "--nocapture",
    ]


def evaluate(exit_code: int, output: str) -> str:
    if exit_code:
        return "FAILED"
    results = re.findall(
        r"test result:\s*ok\.\s*(\d+) passed;\s*(\d+) failed", output
    )
    return "PASSED" if any(int(p) >= 1 and int(f) == 0 for p, f in results) else "FAILED"


def redact(output: str) -> str:
    """Remove common secret-bearing strings before any disk write or HTML render."""
    clean = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        "[REDACTED PRIVATE KEY BLOCK]",
        output, flags=re.DOTALL,
    )
    clean = re.sub(
        r"(?im)\b(api[_-]?token|private[_-]?key|secret|password|authorization|credential)\s*[:=]\s*\S+",
        lambda m: f"{m.group(1)}=[REDACTED]",
        clean,
    )
    clean = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+", "Bearer [REDACTED]", clean)
    return clean[-OUTPUT_LIMIT:]


def source_hash(repo: Path, case: str) -> str | None:
    if case not in CASES:
        raise ValueError(f"Unknown case: {case!r}")
    path = repo / CASES[case][3]
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_fingerprint(repo: Path | None) -> tuple[str, str]:
    if not repo:
        return "NOT_AVAILABLE", "NO_CHECKOUT"
    try:
        head = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=repo, text=True, capture_output=True, timeout=4, check=False,
        )
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=repo, text=True, capture_output=True, timeout=4, check=False,
        )
        name  = head.stdout.strip() if head.returncode == 0 else "UNKNOWN"
        state = (
            "DIRTY" if dirty.returncode == 0 and dirty.stdout.strip()
            else "CLEAN" if dirty.returncode == 0
            else "UNKNOWN"
        )
        return name, state
    except (OSError, subprocess.TimeoutExpired):
        return "UNKNOWN", "UNKNOWN"


def load_cases(path: Path) -> list[dict]:
    """
    Parse cases.json, validate that it exactly matches the hardcoded allowlist,
    and that all required narrative fields are present and non-empty.
    The manifest provides presentation text only — not executable commands.
    """
    data   = json.loads(path.read_text(encoding="utf-8"))
    items  = data.get("cases")
    if not isinstance(items, list):
        raise ValueError("cases.json must contain a 'cases' list")
    ids_in_manifest = {item.get("id") for item in items if isinstance(item, dict)}
    if ids_in_manifest != set(CASES) or len(items) != len(CASES):
        raise ValueError(
            "Manifest IDs do not match the signed-off executable allowlist. "
            f"Expected: {sorted(CASES)}  Got: {sorted(ids_in_manifest)}"
        )
    required_fields = ("id", "number", "title", "question", "setup", "expected",
                       "faculty_line", "limit")
    for item in items:
        for key in required_fields:
            val = item.get(key)
            if not isinstance(val, str) or not val.strip() or len(val) > 900:
                raise ValueError(
                    f"Case {item.get('id')!r}: field {key!r} is missing, blank, or oversized"
                )
    return items


def execute(argv: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
    """
    Run a subprocess with a clean, offline-safe environment.
    Never passes shell=True; argv must be a plain list.
    """
    env = os.environ.copy()
    env.update({
        "CARGO_NET_OFFLINE":   "true",
        "RUSTUP_AUTO_INSTALL": "0",
        "CARGO_TERM_COLOR":    "never",
        "CI":                  "true",
    })
    try:
        completed = subprocess.run(
            argv, cwd=cwd, env=env,
            capture_output=True, text=True, errors="replace",
            check=False, timeout=timeout,
        )
        return completed.returncode, (completed.stdout or "") + (completed.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, f"TIMEOUT: component check exceeded {timeout}s"
    except OSError as exc:
        return 127, f"EXECUTION BLOCKED: {exc}"


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Lab runner
# ---------------------------------------------------------------------------

class LabRunner:
    def __init__(
        self,
        repo: Path | None,
        state_dir: Path,
        cases: list[dict],
        executor=None,
    ):
        self.repo      = repo
        self.state_dir = state_dir
        self.cases     = cases
        self.executor  = executor or execute
        self.commit, self.worktree = git_fingerprint(repo)
        self.results: dict[str, dict] = {}
        self._load_previous()

    def _load_previous(self) -> None:
        """Load the most recent result record for each case from the evidence journal."""
        evidence = self.state_dir / "evidence"
        if not evidence.exists():
            return
        for case in CASES:
            # Files are named <case>_<time_ns>.json — last sorted = most recent
            candidates = sorted(evidence.glob(f"{case}_*.json"))
            for record_path in reversed(candidates):
                try:
                    value = json.loads(record_path.read_text(encoding="utf-8"))
                    if value.get("id") == case and value.get("status") in {
                        "PASSED", "FAILED", "BLOCKED"
                    }:
                        self.results[case] = value
                        break
                except (ValueError, OSError):
                    continue

    def _persist(
        self,
        case: str,
        status: str,
        output: str,
        argv: list | None = None,
        exit_code: int | None = None,
    ) -> dict:
        protected_output = redact(output)
        value: dict = {
            "id":           case,
            "status":       status,
            "captured":     utc_now(),
            "commit":       self.commit,
            "worktree":     self.worktree,
            "source_sha256": source_hash(self.repo, case) if self.repo else None,
            "output_sha256": hashlib.sha256(
                protected_output.encode("utf-8")
            ).hexdigest(),
            "output":       protected_output,
            "command":      argv or [],
            "exit_code":    exit_code,
        }
        self.results[case] = value
        try:
            serial = time.time_ns()
            write_json(
                self.state_dir / "evidence" / f"{case}_{serial}.json", value
            )
        except OSError as exc:
            print(f"[WARN] Couldn't save evidence journal: {exc}", file=sys.stderr)
        return value

    def run_one(self, case: str) -> dict:
        argv = command_for(case)
        if not self.repo:
            return self._persist(
                case, "BLOCKED",
                "No K-mesh checkout found. Place lab/ inside the repository root.",
                argv,
            )
        if self.executor is execute and not shutil.which("cargo"):
            return self._persist(
                case, "BLOCKED",
                "Cargo unavailable. Ensure Rust toolchain is installed and on PATH.",
                argv,
            )
        code, output = self.executor(argv, self.repo, TIMEOUT_SECONDS)
        return self._persist(case, evaluate(code, output), output, argv, code)

    def snapshot(self) -> dict:
        verdicts: dict = {}
        for case in CASES:
            result = dict(self.results.get(case, {}))
            result.setdefault("status", "NOT_RUN" if self.repo else "BLOCKED")

            # Mark stale if source hash or commit changed since the last run
            if result["status"] in {"PASSED", "FAILED"}:
                current_hash = source_hash(self.repo, case) if self.repo else None
                if (
                    current_hash != result.get("source_sha256")
                    or result.get("commit") != self.commit
                ):
                    result["status"] = "STALE"

            # Integrity check on stored output
            if result.get("output") is not None:
                actual = hashlib.sha256(
                    result["output"].encode("utf-8")
                ).hexdigest()
                if actual != result.get("output_sha256"):
                    result["status"] = "CORRUPT"
                    result["output"] = (
                        "Result journal checksum mismatch. "
                        "Disregard previously recorded output."
                    )
            verdicts[case] = result

        counts = {
            name: sum(r["status"] == name for r in verdicts.values())
            for name in ("PASSED", "FAILED", "BLOCKED", "STALE", "CORRUPT", "NOT_RUN")
        }
        return {
            "project":     "K-ARGUS",
            "title":       "Faculty Challenge Lab",
            "source_kind": "COMPONENT TEST",
            "repo_found":  bool(self.repo),
            "commit":      self.commit,
            "worktree":    self.worktree,
            "generated":   utc_now(),
            "cases":       self.cases,
            "results":     verdicts,
            "counts":      counts,
            "full_stack":  "NO FULL-STACK PROOF",
            "limitations": (
                "No full ten-node independent-host campaign, live Linux BPF attachment, "
                "real production PEP effect, or end-to-end latency acceptance."
            ),
        }

    def write_report(self) -> Path:
        snapshot = self.snapshot()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        write_json(self.state_dir / "report.json", snapshot)
        output = self.state_dir / "report.html"
        output.write_text(render_report(snapshot), encoding="utf-8")
        return output


# ---------------------------------------------------------------------------
# HTML report renderer — entirely self-contained, no external assets
# ---------------------------------------------------------------------------

def render_report(snapshot: dict) -> str:
    """Render an offline self-contained HTML evidence dossier.

    All values are html.escape()d before insertion; test output is never
    interpreted as markup.
    """
    esc = lambda v: html.escape(str(v if v is not None else ""), quote=True)
    counts = snapshot["counts"]

    cards: list[str] = []
    for case in snapshot["cases"]:
        key     = case["id"]
        proof   = snapshot["results"][key]
        status  = proof["status"]
        css     = (
            "pass" if status == "PASSED"
            else "fail" if status in ("FAILED", "CORRUPT")
            else "hold"
        )
        command = " ".join(proof.get("command") or command_for(key))
        excerpt = proof.get(
            "output",
            "Not executed here. Run: bash lab/lab.sh prepare",
        )
        stamp    = proof.get("captured", "NO REHEARSAL RECORD")
        checksum = (proof.get("output_sha256") or "none")[:18]
        src_sha  = (proof.get("source_sha256") or "none")[:18]

        cards.append(f"""
        <article class="case">
          <header class="casehead"><div><span class="micro">CHALLENGE {esc(case['number'])} / COMPONENT TEST</span>
            <h2>{esc(case['title'])}</h2></div><span class="badge {css}">{esc(status)}</span></header>
          <p class="question">{esc(case['question'])}</p>
          <div class="attack"><span>ADVERSARIAL PREMISE</span><p>{esc(case['setup'])}</p></div>
          <div class="expected"><span>INVARIANT UNDER TEST</span><p>{esc(case['expected'])}</p></div>
          <blockquote>{esc(case['faculty_line'])}</blockquote>
          <div class="boundary"><b>DOES NOT PROVE</b> {esc(case['limit'])}</div>
          <details><summary>Inspect test command + redacted output <span>↘</span></summary>
            <div class="record"><div class="micro">CAPTURED {esc(stamp)} / SOURCE SHA256 {esc(src_sha)} / OUTPUT SHA256 {esc(checksum)}</div>
            <div class="cmd">{esc(command)}</div><pre>{esc(excerpt)}</pre></div></details>
        </article>""")

    cards_html = "\n".join(cards)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>K—ARGUS | Faculty Challenge Lab</title>
<style>
:root{{--paper:#f5f2ec;--white:#fffdf9;--ink:#182733;--mute:#626e75;--blue:#286b8d;--red:#ae5142;--line:#d3d7d7;--mono:"SFMono-Regular",Menlo,Consolas,monospace;--sans:"Avenir Next",Avenir,Arial,sans-serif}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font-family:var(--sans)}}.wrap{{max-width:1540px;margin:auto;padding:0 34px}}
.mast{{background:var(--white);border-bottom:1px solid var(--line)}}.mast>.wrap{{min-height:85px;display:flex;justify-content:space-between;align-items:center;gap:15px}}.brand{{display:flex;align-items:center;gap:15px}}.round{{width:45px;height:45px;display:grid;place-items:center;border:2px solid var(--ink);border-radius:50%;font:24px Georgia,serif}}.brand h1{{font-size:22px;letter-spacing:-.05em;margin:0}}.brand p{{margin:3px 0 0;font:10px var(--mono);letter-spacing:.12em;color:var(--mute)}}.mast .label{{font:11px/1.6 var(--mono);letter-spacing:.06em;text-align:right;color:var(--mute)}}
.warning{{background:#f7eae3;border-bottom:1px solid #e3cac2;color:#854b40}}.warning>.wrap{{padding-top:11px;padding-bottom:11px;font:11px/1.55 var(--mono);letter-spacing:.035em}}
.hero{{padding:33px 0 20px;display:grid;grid-template-columns:minmax(300px,1fr) 480px;gap:55px}}.over{{font:11px var(--mono);letter-spacing:.15em;color:var(--blue)}}.hero h2{{font:normal clamp(32px,3vw,47px)/1.06 Georgia,serif;letter-spacing:-.035em;margin:14px 0}}.hero p{{font-size:15px;line-height:1.65;color:#52626a;max-width:680px}}.stats{{display:grid;grid-template-columns:repeat(3,1fr);border:1px solid var(--line);background:var(--white);align-self:start}}.stat{{padding:20px 18px;border-right:1px solid var(--line)}}.stat:last-child{{border:0}}.stat strong{{display:block;font:38px Georgia,serif;letter-spacing:-.055em}}.stat span{{display:block;font:10px/1.6 var(--mono);color:var(--mute);letter-spacing:.06em;margin-top:4px}}.metadata{{grid-column:1/-1;font:11px/1.6 var(--mono);color:var(--mute);padding-bottom:4px}}
.line{{border-top:1px solid var(--line);margin:5px 0 20px}}.intro-line{{display:flex;justify-content:space-between;align-items:center;gap:10px;margin:15px 0 19px}}.intro-line h3{{margin:0;font:700 17px var(--sans)}}.intro-line small{{font:10px var(--mono);color:var(--mute)}}
.grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:15px;margin-bottom:28px}}.case{{background:var(--white);border:1px solid var(--line);display:flex;flex-direction:column;min-width:0}}.casehead{{padding:20px 19px 8px;display:flex;justify-content:space-between;align-items:flex-start;gap:13px}}.micro{{font:9px/1.65 var(--mono);letter-spacing:.09em;color:var(--mute)}}.case h2{{font-size:20px;line-height:1.15;letter-spacing:-.03em;margin:10px 0 4px}}.badge{{font:bold 10px var(--mono);border:1px solid var(--line);padding:6px 7px;white-space:nowrap}}.badge.pass{{color:#245f75;border-color:#b2c8d1;background:#eaf3f7}}.badge.fail{{color:#aa4236;border-color:#e2aea4;background:#fbe9e4}}.badge.hold{{color:#8c6a38;border-color:#e2cfaa;background:#faf1e0}}.question{{font:italic 17px/1.35 Georgia,serif;margin:9px 19px 18px;min-height:44px}}
.attack,.expected{{padding:12px 19px;border-top:1px solid #e5e8e7}}.attack span,.expected span{{font:9px var(--mono);letter-spacing:.12em;color:var(--mute)}}.expected span{{color:var(--blue)}}.attack p,.expected p{{font-size:12px;line-height:1.5;margin:8px 0 2px}}.case blockquote{{margin:10px 19px 16px;padding:12px 13px;background:#f2f4f3;border-left:3px solid var(--blue);font-size:12px;line-height:1.55}}.boundary{{margin:0 19px 17px;padding:10px 0;font-size:11px;line-height:1.55;color:#82554d}}.boundary b{{font:10px var(--mono);letter-spacing:.07em;display:block;color:var(--red);margin-bottom:4px}}
details{{margin-top:auto;border-top:1px solid var(--line)}}summary{{padding:15px 19px;font:11px var(--mono);cursor:pointer;color:var(--blue);list-style:none}}summary::-webkit-details-marker{{display:none}}summary span{{float:right}}.record{{border-top:1px solid var(--line);padding:14px 19px;background:#f6f8f7}}.cmd{{margin:12px 0;font:10px/1.55 var(--mono);overflow-wrap:anywhere;color:#435563}}pre{{font:10px/1.5 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;max-height:210px;overflow:auto;background:#eaf0f1;padding:12px}}
.foot{{border-top:1px solid var(--line);padding:19px 0 35px;color:var(--mute);font:11px/1.65 var(--mono)}}.foot strong{{color:var(--ink)}}
@media(max-width:1150px){{.grid{{grid-template-columns:repeat(2,minmax(0,1fr))}}.hero{{grid-template-columns:1fr;gap:15px}}.stats{{max-width:600px}}}}@media(max-width:670px){{.wrap{{padding:0 16px}}.mast>.wrap{{padding-top:14px;padding-bottom:14px;align-items:flex-start}}.mast .label{{display:none}}.grid{{grid-template-columns:1fr}}.stats{{grid-template-columns:repeat(3,1fr)}}.stat{{padding:12px}}.stat strong{{font-size:28px}}}}
</style></head><body>
<header class="mast"><div class="wrap"><div class="brand"><div class="round">K</div><div><h1>K—ARGUS</h1><p>FACULTY CHALLENGE LAB / PROOF DOSSIER</p></div></div><div class="label">OFFLINE · NO REMOTE SERVICES<br>COMPONENT EVIDENCE / NOT DEPLOYMENT CERTIFICATION</div></div></header>
<div class="warning"><div class="wrap"><strong>NO FULL-STACK PROOF.</strong> This dossier records individual local component tests only. No live Linux BPF attachment, real PEP effect, independent ten-host acceptance, or end-to-end 10 ms result is implied.</div></div>
<section class="wrap hero"><div><div class="over">ONE SYSTEM / SIX ADVERSARIAL QUESTIONS</div><h2>Trust is what survives<br>the failure case.</h2><p>A faculty-ready challenge sequence: rogue identity, revoked trust, immutable relay, expiry gate, scoped veto, and the difference between receipt and effect.</p></div>
<div class="stats"><div class="stat"><strong>{counts['PASSED']}</strong><span>TESTS PASSED</span></div><div class="stat"><strong>{counts['FAILED'] + counts['CORRUPT']}</strong><span>FAILED / CORRUPT</span></div><div class="stat"><strong>{counts['BLOCKED'] + counts['STALE'] + counts['NOT_RUN']}</strong><span>UNPROVEN / STALE</span></div></div>
<div class="metadata">SOURCE HEAD: {esc(snapshot['commit'])} · WORKTREE: {esc(snapshot['worktree'])} · REPORT: {esc(snapshot['generated'])}</div></section>
<div class="wrap"><div class="line"></div><div class="intro-line"><h3>Six boundaries to challenge</h3><small>EXPAND A CARD TO INSPECT ITS CAPTURED LOCAL RESULT</small></div>
<div class="grid">{cards_html}</div>
<footer class="foot"><strong>How to interpret the record:</strong> PASSED means the named test ran and passed on the recorded checkout. BLOCKED/NOT_RUN means no positive proof exists. STALE means the current source hash or commit no longer matches the capture — re-run prepare. CORRUPT means the stored output digest changed — disregard it. This report is not a software release assessment.</footer></div></body></html>"""


# ---------------------------------------------------------------------------
# Doctor
# ---------------------------------------------------------------------------

def diagnostics(repo: Path | None) -> dict:
    available = {name: bool(shutil.which(name)) for name in ("python3", "cargo", "rustc")}
    checkout_tests: dict = {}
    for case, (_, _, test_name, source) in CASES.items():
        candidate = repo / source if repo else None
        body = (
            candidate.read_text(encoding="utf-8", errors="replace")
            if candidate and candidate.is_file()
            else ""
        )
        checkout_tests[case] = {
            "source":     source,
            "exists":     bool(candidate and candidate.is_file()),
            "test_found": bool(re.search(r"\bfn\s+" + re.escape(test_name) + r"\s*\(", body)),
        }
    commit, state = git_fingerprint(repo)
    return {
        "checked":    utc_now(),
        "repo":       str(repo) if repo else None,
        "head":       commit,
        "worktree":   state,
        "toolchains": available,
        "tests":      checkout_tests,
        "note":       "Only local component cases. No BPF attach or ten-independent-host verdict.",
    }


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(arguments=None) -> int:
    parser = argparse.ArgumentParser(
        description="K-ARGUS offline faculty challenge lab"
    )
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("doctor",  help="Check test functions and local toolchain")
    sub.add_parser("prepare", help="Rehearse all six adversarial component cases")
    one = sub.add_parser("run", help="Re-run one specific allowlisted case")
    one.add_argument("case", choices=tuple(CASES))
    show_cmd = sub.add_parser("show", help="Open the read-only offline result dossier")
    show_cmd.add_argument("--no-browser", action="store_true")

    args   = parser.parse_args(arguments)
    repo   = resolve_repo(KIT)
    cases  = load_cases(MANIFEST)

    if args.action == "doctor":
        print(json.dumps(diagnostics(repo), indent=2))
        return 0 if repo else 2

    runner = LabRunner(repo, STATE, cases)

    if args.action in ("prepare", "run"):
        selected = list(CASES) if args.action == "prepare" else [args.case]
        print(
            f"K-ARGUS challenge rehearsal / "
            f"source {runner.commit} / worktree {runner.worktree}",
            flush=True,
        )
        for key in selected:
            print(f"   RUNNING {key}…", flush=True)
            result = runner.run_one(key)
            print(
                f"   {key:22s}  {result['status']:8s}  exit={result.get('exit_code')}",
                flush=True,
            )
        report_path = runner.write_report()
        print(f"\nOffline proof dossier: {report_path}", flush=True)
        verdict = runner.snapshot()["results"]
        return 0 if all(verdict[k]["status"] == "PASSED" for k in selected) else 1

    # show
    report = runner.write_report()
    print(f"Offline proof dossier: {report}", flush=True)
    if not args.no_browser:
        webbrowser.open(report.resolve().as_uri())
    return 0


if __name__ == "__main__":
    # Retain allowlisted test helpers; direct CLI use joins the same application.
    sys.path.insert(0, str(KIT.parent / "Display_unit/backend"))
    if len(sys.argv) > 1 and sys.argv[1] == "show":
        sys.argv[1:2] = ["start", "--view", "lab"]
    elif len(sys.argv) > 1 and sys.argv[1] == "prepare":
        sys.argv[1] = "rehearse"
    from app import main as unified_main
    raise SystemExit(unified_main())


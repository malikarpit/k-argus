"""Evaluate scoped D13 support from the accepted, original-signer D12 incident."""
import argparse
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import subprocess
import tempfile
from fractions import Fraction

ROOT = Path(__file__).resolve().parents[3]
D12 = ROOT / "docs/project-state/demo-phase-2-2026-11-02/execution/D12-M1"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def evaluate(run, binary):
    state = json.loads((ROOT / ".agents/plans/phase-2-demo-state.json").read_bytes())
    accepted = state["cards"]["D12"]["passes"]["M1"]
    accepted_d06 = state["cards"]["D06"]["passes"]["M1"]
    if accepted["status"] != "PASS" or accepted_d06["status"] != "PASS":
        raise ValueError("accepted D06 and D12 sources are required")
    evidence = {entry["kind"]: entry for entry in accepted["evidence"]}

    def pinned(entry):
        data = (ROOT / entry["path"]).read_bytes()
        if sha256(data) != entry["sha256"]:
            raise ValueError(f"accepted evidence pin differs: {entry['kind']}")
        return json.loads(data)

    receipt = pinned(evidence["coordinator_scoped_acceptance"])
    sources = {row["path"]: row["sha256"] for row in pinned(evidence["source_and_helper_pins"])["files"]}
    d06_review = pinned(next(row for row in accepted_d06["evidence"]
                             if row["kind"] == "independent_stage_review"))
    d06_path = "testbed/phase2/guest/d06_reconcile.py"
    replay_path = "testbed/phase2/guest/d12_native_replay.py"
    d06_pin = next(row["sha256"] for row in d06_review["reviewed_files"] if row["path"].endswith("/guest/d06_reconcile.py"))
    replay_pin = next(val for key, val in sources.items() if key.endswith("/guest/d12_native_replay.py"))
    for path, expected_pin in ((d06_path, d06_pin), (replay_path, replay_pin)):
        if sha256((ROOT / path).read_bytes()) != expected_pin:
            raise ValueError(f"accepted helper source pin differs: {path}")
    from testbed.phase2.guest import d06_reconcile as d06
    from testbed.phase2.guest.d12_native_replay import process_id

    reviewed = pinned(evidence["distinct_actual_capture_snapshot_verification"])
    fact_file = D12 / "independent-native-verification-1/actual-snapshot/canonical-crosscheck.json"
    fact_bytes = d06._bounded_read(fact_file)
    fact_pin = next(row for row in reviewed["files"] if row["path"] == str(fact_file.relative_to(ROOT)))
    if sha256(fact_bytes) != fact_pin["sha256"]:
        raise ValueError("distinct D12 fact result differs from the accepted pin")
    facts = json.loads(fact_bytes)
    checker_path = D12 / "native-run-1/verify-live-graph.py"
    if sha256(d06._bounded_read(checker_path)) != sources[str(checker_path.relative_to(ROOT))]:
        raise ValueError("D12 capture checker differs from accepted source pin")
    spec = importlib.util.spec_from_file_location("d12_capture_check", checker_path)
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    packet = run / "packet/incident"
    binding = checker.verify(packet, run / "capture.tar", receipt["archive_sha256"],
                             receipt["capture_run_id"], receipt["assessor_binary_sha256"])
    expected = d06._json_file(packet / "expected.json")
    trial = d06._json_file(packet / "trial.json")
    witnesses = d06._witnesses(trial, expected)
    public = d06._bounded_read(packet / "public.key")
    signer = d06.blake3(public)[:16].hex()
    messages = d06.load_messages()
    anchors = {"parent": facts["parent_anchor"], "child": facts["child_anchor"]}
    selected = {}
    wanted = {binding["event_ids"][kind]: kind for kind in ("child_marker", "child_connect")}
    for line_number, line in enumerate(d06._lines(packet / "producer.ndjson"), 1):
        event, body = d06._decode_event(d06._record_object(line, line_number), line_number,
                                       public, signer, messages)
        if event["event_id"] not in wanted:
            continue
        anchor = d06._anchor_for_event(event)
        d06._verify_anchor(anchor, "child", witnesses["child"], expected["guest"])
        if process_id(anchor) != anchors["child"]:
            raise ValueError("support evidence targets a different process incarnation")
        selected[wanted[event["event_id"]]] = (event, body)
    if set(selected) != {"child_marker", "child_connect"} or facts["event_ids"] != binding["event_ids"]:
        raise ValueError("accepted child basis is incomplete")

    snapshot = packet / "graph.snapshot"
    snapshot_bytes = d06._bounded_read(snapshot)
    if sha256(snapshot_bytes) != receipt["snapshot_sha256"]:
        raise ValueError("snapshot differs from the accepted graph")
    if facts["snapshot_sha256"] != receipt["snapshot_sha256"] or facts["capture_run_id"] != receipt["capture_run_id"]:
        raise ValueError("distinct fact result belongs to a different capture or graph")
    close = facts["cut_boottime_ns"]
    start = d06._validate_facts(trial, expected, witnesses)["release_boottime_ns"]
    args = [str(binary.resolve()), str(snapshot), str(close), anchors["parent"], anchors["child"],
            expected["guest"]["marker_path"], f"endpoint:net:127.0.0.1:{expected['guest']['loopback_port']}",
            str(packet / "public.key")]
    frames = [selected[key][1] for key in ("child_marker", "child_connect")]

    with tempfile.TemporaryDirectory(prefix="kargus-d13-basis-") as temporary:
        framed = Path(temporary) / "basis"

        def invoke(bodies, *, command=None, window_start=start, success=True):
            framed.write_bytes(b"".join(len(body).to_bytes(4, "little") + body for body in bodies))
            result = subprocess.run([*(command or args), str(framed), str(window_start)],
                                    capture_output=True, check=False, timeout=15)
            if success:
                result.check_returncode()
                return json.loads(result.stdout)
            if result.returncode != 2 or result.stdout:
                raise ValueError("invalid D13 basis did not refuse without an assessment")
            return result.stderr.decode("ascii").strip()

        result = invoke(frames)
        if invoke(list(reversed(frames))) != result:
            raise ValueError("basis permutation changed scoped assessment")
        changed = bytearray(frames[0])
        changed[-1] ^= 1
        other_target = list(args)
        other_target[4] = anchors["parent"]
        refusals = {
            "tampered_signature": invoke([bytes(changed), frames[1]], success=False),
            "duplicate": invoke([frames[0], frames[0]], success=False),
            "outside_window": invoke(frames, window_start=close, success=False),
            "other_target": invoke(frames, command=other_target, success=False),
        }
    if (result["status"] != "SHARED_ORIGIN" or result["semantic_assurance"] != "DEPENDENT" or
            result["n_eff_low"] != 1 or result["n_div_fail"] != 1 or result["authority"]):
        raise ValueError("shared source unexpectedly increased conservative support")
    # Equal unit weights with unknown lineage and a shared sensor, ring and
    # epoch use the declared uncalibrated T1 coefficients for this fixture.
    redundancy = 1 - Fraction(1, 10) * Fraction(3, 10) * Fraction(15, 100) * Fraction(85, 100)
    reference = Fraction(2) / (1 + redundancy)
    if (not math.isclose(result["n_eff_info"], float(reference), rel_tol=1e-14) or
            result["conflict_mass"] != 0 or result["uncertainty"] != 0.5 or
            result["graph_blake3"] != d06.blake3(snapshot_bytes).hex()):
        raise ValueError("retained D13 assessment differs from its independent reference")
    return {"scope": "actual accepted original signed evidence, evaluated offline",
            "capture_run_id": receipt["capture_run_id"], "archive_sha256": receipt["archive_sha256"],
            "target_anchor": anchors["child"], "snapshot_sha256": receipt["snapshot_sha256"],
            "binary_sha256": sha256(binary.read_bytes()),
            "selected_basis": {role: {"event_id": event["event_id"],
                                      "event_boottime_ns": event["times"][0],
                                      "signed_body_blake3": d06.blake3(body).hex()}
                               for role, (event, body) in selected.items()},
            "signer_key_id": signer, "exact_informational_reference": str(reference),
            "assessment": result, "refusals": refusals}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.run, args.binary), indent=2))

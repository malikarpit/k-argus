"""Bind a declared retrospective D15 model to the accepted D12/D13 incident."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
PACKET = ROOT / "docs/project-state/demo-phase-2-2026-11-02/execution/D15-M1/declared-model-1"
CANDIDATE_SHA256 = "83ec65d094ac9278561c1615d25f666d5190917dfabeeb48c3d0d87e1d0640a8"
SUPPORT_SOURCE_SHA256 = "73338837da2fb9483e57f87bc7d3a0e263d458243957a15a3ab853c93f7505a8"
PARAMETERS = {
    "horizon-ms", "arrival-rps", "service-rps", "initial-requests", "capacity-requests",
    "retry-probability", "max-retry-attempts", "arrival-uncertainty-rps", "service-uncertainty-rps",
    "maximum-lost-requests", "max-affected-processes", "max-work", "protected-role",
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def evaluate(run, support_binary, consequence_binary, parameter_path):
    if sha256((ROOT / "testbed/phase2/guest/d13_local_support.py").read_bytes()) != SUPPORT_SOURCE_SHA256:
        raise ValueError("reviewed D13 verifier source differs")
    from testbed.phase2.guest import d13_local_support as support
    candidate_bytes = (PACKET / "reviewed-native-candidate.json").read_bytes()
    if sha256(candidate_bytes) != CANDIDATE_SHA256:
        raise ValueError("reviewed native candidate manifest differs")
    candidate = json.loads(candidate_bytes)
    for source in candidate["sources"]:
        if sha256((ROOT / source["path"]).read_bytes()) != source["sha256"]:
            raise ValueError(f"reviewed native source differs: {source['path']}")
    if sha256(consequence_binary.read_bytes()) != candidate["binary_sha256"]:
        raise ValueError("native consequence executable differs from the reviewed candidate")
    scope_facts = json.loads((PACKET / "scope-facts.json").read_bytes())
    state = json.loads((ROOT / ".agents/plans/phase-2-demo-state.json").read_bytes())
    accepted = state["cards"]["D13"]["passes"]["M1"]
    if accepted["status"] != "PASS":
        raise ValueError("accepted D13/M1 is required")
    pin = next(row for row in accepted["evidence"] if row["kind"] == "coordinator_scoped_acceptance")
    receipt_bytes = (ROOT / pin["path"]).read_bytes()
    if sha256(receipt_bytes) != pin["sha256"]:
        raise ValueError("D13 acceptance receipt differs")
    receipt = json.loads(receipt_bytes)
    # The D13 verifier rechecks accepted D06/D12 helpers, original signatures,
    # independent process witnesses and selected graph facts before returning.
    basis = support.evaluate(run, support_binary)
    if (basis["assessment"] != receipt["assessment"] or
            basis["selected_basis"] != receipt["observations"] or
            basis["target_anchor"] != receipt["target_anchor"] or
            basis["capture_run_id"] != receipt["capture_run_id"] or
            basis["archive_sha256"] != receipt["capture_archive_sha256"] or
            basis["snapshot_sha256"] != receipt["graph_snapshot_sha256"]):
        raise ValueError("retained signed basis differs from D13 acceptance")

    from testbed.phase2.guest import d06_reconcile as d06
    packet = run / "packet/incident"
    expected = d06._json_file(packet / "expected.json")
    trial = d06._json_file(packet / "trial.json")
    witnesses = d06._witnesses(trial, expected)
    parent_witness = witnesses["parent"]
    # The exact parent birth stamp is in the accepted graph fact check, which
    # support.evaluate has just validated against D12's independent fact pin.
    facts_path = ROOT / "docs/project-state/demo-phase-2-2026-11-02/execution/D12-M1/independent-native-verification-1/actual-snapshot/canonical-crosscheck.json"
    facts = d06._json_file(facts_path)
    parent = facts["parent_anchor"]
    if parent.split(":")[-2:] != [str(parent_witness["pid"]), str(parent_witness["mount_namespace"])]:
        raise ValueError("parent graph anchor differs from the process witness")
    parameters_bytes = d06._bounded_read(parameter_path)
    if len(parameters_bytes) > 4096:
        raise ValueError("declared parameter file exceeds 4096 bytes")
    parameters = json.loads(parameters_bytes)
    if type(parameters) is not dict or parameters.keys() != PARAMETERS:
        raise ValueError("declared parameter keys differ")
    for value in parameters.values():
        if type(value) not in (int, float, str) or any(c.isspace() for c in str(value)):
            raise ValueError("invalid declared parameter value")
    assessment = basis["assessment"]
    cut = assessment["window_end_ns"]
    if (scope_facts["graph_snapshot_sha256"] != basis["snapshot_sha256"] or
            scope_facts["cut_boottime_ns"] != cut):
        raise ValueError("retained scope facts belong to a different graph cut")
    expected_scope = sorted(row["anchor"] for row in scope_facts["members"])
    acquired = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    fields = {
        "KARGUS_D15_CONSEQUENCE": "1", "model": "d15-standalone-constant-queue-v1",
        "equation": "reflected-constant-fluid-queue/v1", "provenance": "configured-analytical",
        "target": basis["target_anchor"], "basis-blake3": assessment["basis_digest"],
        "graph-blake3": assessment["graph_blake3"], "hypothesis": assessment["hypothesis"],
        "window-start-ns": assessment["window_start_ns"], "acquired-monotonic-ns": acquired,
        "evaluated-monotonic-ns": time.clock_gettime_ns(time.CLOCK_MONOTONIC), "freshness-window-ns": 5_000_000_000,
        "configuration-clock": "host-monotonic",
        "dependency": "child-worker:sink-service:SERIAL_CHAIN", "circuit-breaker": "disabled",
        "offered-arrivals": "exogenous-continue-during-interruption", "scope": "witnessed-parent-child-cgroup",
        **parameters,
    }
    args = [str(consequence_binary.resolve()), str(packet / "graph.snapshot"), str(cut), parent,
            basis["target_anchor"], expected["guest"]["marker_path"],
            f"endpoint:net:127.0.0.1:{expected['guest']['loopback_port']}"]

    def encode(values):
        return "".join(f"{key} {value}\n" for key, value in values.items()).encode("ascii")

    with tempfile.TemporaryDirectory(prefix="kargus-d15-model-") as temporary:
        model_file = Path(temporary) / "declared.model"

        def invoke(values, *, success=True):
            encoded = encode(values)
            model_file.write_bytes(encoded)
            result = subprocess.run([*args, str(model_file)], capture_output=True, check=False, timeout=15)
            output = json.loads(result.stdout)
            if success:
                if result.returncode:
                    raise ValueError(f"native consequence model refused: {output}")
                if (output["model_blake3"] != d06.blake3(encoded).hex() or
                        output["graph_blake3"] != assessment["graph_blake3"] or
                        output["basis_blake3"] != assessment["basis_digest"] or
                        output["target"] != basis["target_anchor"] or output["historical_authority"] or
                        any(row["authority"] or row["is_executable"] for row in output["actions"])):
                    raise ValueError("native consequence certificate binding differs")
                canonical, separator, _ = result.stdout.decode("ascii").strip().rpartition(',"certificate_blake3":')
                if not separator or d06.blake3((canonical + "}").encode()).hex() != output["certificate_blake3"]:
                    raise ValueError("native consequence certificate digest differs")
                if ([row["action"] for row in output["actions"]] != ["HOLD", "FREEZE", "BLOCK", "ISOLATE", "TERMINATE"] or
                        sorted(output["scope_process_ids"]) != expected_scope or
                        output["membership_complete"] is not scope_facts["membership_complete"]):
                    raise ValueError("native action or process scope differs")
                expected_veto = "VETO_PROTECTED" if parameters["protected-role"] != "sink-service" else "UNKNOWN_MEMBERSHIP"
                if (any(row["verdict"] != expected_veto for row in output["actions"][1:4]) or
                        output["actions"][4]["verdict"] != "VETO_DESTRUCTIVE"):
                    raise ValueError("native model dropped the retained membership or destructive-action veto")
                return output
            if result.returncode != 2 or output != {
                    "status": "UNKNOWN", "reason": output.get("reason"), "authority": False, "is_executable": False}:
                raise ValueError("invalid model failed to refuse without a certificate")
            return output["reason"]

        result = invoke(fields)
        if invoke(fields) != result:
            raise ValueError("same declared inputs changed the certificate")
        refusals = {}
        for label, key, value in (
            ("other_target", "target", parent), ("other_graph", "graph-blake3", "0" * 64),
            ("missing_service", "service-rps", None), ("nan", "service-rps", "nan"),
            ("negative_rate", "arrival-rps", -1), ("zero_capacity", "capacity-requests", 0),
            ("stale", "acquired-monotonic-ns", acquired - 5_000_000_001),
            ("budget", "max-work", 11), ("retry", "retry-probability", ".1"),
            ("cyclic", "dependency", "child-worker:child-worker:SERIAL_CHAIN"),
            ("unsupported", "equation", "unknown"),
        ):
            altered = dict(fields)
            if value is None:
                del altered[key]
            else:
                altered[key] = value
            refusals[label] = invoke(altered, success=False)
    return {
        "scope": "declared retrospective host analysis on the accepted signed incident",
        "capture_run_id": basis["capture_run_id"], "archive_sha256": basis["archive_sha256"],
        "snapshot_sha256": basis["snapshot_sha256"], "support": basis,
        "parameter_sha256": sha256(parameters_bytes), "model_text": encode(fields).decode("ascii"),
        "consequence_binary_sha256": sha256(consequence_binary.read_bytes()),
        "assessment": result, "refusals": refusals,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("support_binary", type=Path)
    parser.add_argument("consequence_binary", type=Path)
    parser.add_argument("parameters", type=Path)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.run, args.support_binary, args.consequence_binary, args.parameters), indent=2))

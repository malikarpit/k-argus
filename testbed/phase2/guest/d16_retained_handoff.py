"""Verify the accepted historical D15 certificate through the daemon O4 serializer."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify(probe, candidate_path):
    candidate = json.loads(candidate_path.read_bytes())
    for row in candidate["sources"]:
        if sha256((ROOT / row["path"]).read_bytes()) != row["sha256"]:
            raise ValueError("D16 candidate source differs")
    if sha256(probe.read_bytes()) != candidate["binary_sha256"]:
        raise ValueError("D16 serializer probe executable differs")
    assessor = ROOT / candidate["assessor_binary_path"]
    if sha256(assessor.read_bytes()) != candidate["assessor_binary_sha256"]:
        raise ValueError("D16 assessor executable differs")
    state = json.loads((ROOT / ".agents/plans/phase-2-demo-state.json").read_bytes())
    accepted = state["cards"]["D15"]["passes"]["M1"]
    if accepted["status"] != "PASS":
        raise ValueError("accepted D15/M1 is required")
    pin = next(row for row in accepted["evidence"] if row["kind"] == "coordinator_scoped_acceptance")
    receipt_bytes = (ROOT / pin["path"]).read_bytes()
    if sha256(receipt_bytes) != pin["sha256"]:
        raise ValueError("D15 acceptance receipt differs")
    receipt = json.loads(receipt_bytes)
    proof = next(row for row in receipt["proofs"] if row["path"].endswith("normal-packet-result.json"))
    packet_bytes = (ROOT / proof["path"]).read_bytes()
    if sha256(packet_bytes) != proof["sha256"]:
        raise ValueError("accepted D15 retained packet differs")
    packet = json.loads(packet_bytes)
    # Reuse the reviewed local cryptographic helper only after its accepted source pin.
    d06_state = state["cards"]["D06"]["passes"]["M1"]
    review_pin = next(row for row in d06_state["evidence"] if row["kind"] == "independent_stage_review")
    review_bytes = (ROOT / review_pin["path"]).read_bytes()
    if sha256(review_bytes) != review_pin["sha256"]:
        raise ValueError("accepted D06 review differs")
    helper = "testbed/phase2/guest/d06_reconcile.py"
    helper_pin = next(row["sha256"] for row in json.loads(review_bytes)["reviewed_files"] if row["path"].endswith("/guest/d06_reconcile.py"))
    if sha256((ROOT / helper).read_bytes()) != helper_pin:
        raise ValueError("accepted digest helper differs")
    from testbed.phase2.guest import d06_reconcile as d06

    assessment = packet["assessment"]
    native = dict(assessment)
    digest = native.pop("certificate_blake3")
    encoded = json.dumps(native, separators=(",", ":"), ensure_ascii=True).encode()
    if d06.blake3(encoded).hex() != digest or d06.blake3(packet["model_text"].encode()).hex() != native["model_blake3"]:
        raise ValueError("D15 certificate or declared input commitment differs")
    scope = assessment["scope_process_ids"]
    scope_digest = d06.blake3(json.dumps(scope, separators=(",", ":")).encode()).hex()
    selected = packet["support"]["selected_basis"]
    evidence = [selected[role]["event_id"] for role in ("child_marker", "child_connect")]
    if (native["target"] != receipt["target"] or native["basis_blake3"] != receipt["basis_digest"] or
            native["historical_authority"] or native["membership_complete"] or len(scope) != 3):
        raise ValueError("historical target, evidence or membership differs")
    now = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    arguments = [str(probe.resolve()), native["target"], digest, native["model_blake3"], native["graph_blake3"],
                 native["basis_blake3"], scope_digest, str(native["cut_boottime_ns"]), str(now),
                 str(now + 5_000_000_000), "1", ",".join(evidence)]

    def fields(data):
        offset = 0

        def varint():
            nonlocal offset
            value = 0
            for shift in range(0, 70, 7):
                if offset == len(data):
                    raise ValueError("truncated protobuf")
                byte = data[offset]
                offset += 1
                value |= (byte & 127) << shift
                if not byte & 128:
                    return value
            raise ValueError("invalid protobuf integer")

        result = {}
        while offset < len(data):
            tag = varint()
            number, wire = tag >> 3, tag & 7
            if not number:
                raise ValueError("zero protobuf field")
            if wire == 0:
                value = varint()
            elif wire == 2:
                size = varint()
                if size > len(data) - offset:
                    raise ValueError("truncated protobuf field")
                value = data[offset:offset + size]
                offset += size
            else:
                raise ValueError("unexpected quantitative protobuf field")
            result.setdefault(number, []).append(value)
        return result

    with tempfile.TemporaryDirectory(prefix="kargus-d16-binding-") as name:
        output = Path(name) / "proposal"

        def invoke(args, success=True):
            output.unlink(missing_ok=True)
            result = subprocess.run([*args, str(output)], capture_output=True, check=False, timeout=10)
            if not success:
                if result.returncode != 2 or output.exists():
                    raise ValueError("invalid binding produced a proposal")
                return
            result.check_returncode()
            data = output.read_bytes()
            decoded = fields(data)
            if (decoded[3] != [6] or decoded[13] != [1] or any(key in decoded for key in (4, 5, 7)) or
                    decoded[6] != [item.encode() for item in evidence] or
                    not decoded[9][0].endswith(b";consequence=UNKNOWN")):
                raise ValueError("retained O4 gained action authority or lost evidence")
            model = decoded[9][0].decode()
            for marker in args[2:10]:
                if marker not in model:
                    raise ValueError("native consequence commitment absent from O4")
            anchor = fields(decoded[2][0])
            target = native["target"].split(":")
            if anchor != {1: [target[2].encode()], 2: [target[3].encode()], 3: [int(target[4])],
                          4: [int(target[5])], 5: [int(target[6])]}:
                raise ValueError("native O4 target incarnation differs")
            return data

        proposal = invoke(arguments)
        negatives = {}
        for label, index, value in (("malformed_certificate", 2, "unknown"), ("missing_basis", 5, ""),
                                    ("expired", 9, str(now)), ("future", 8, str(now + 9_000_000_000))):
            args = list(arguments)
            args[index] = value
            invoke(args, success=False)
            negatives[label] = "REFUSED_NO_PROPOSAL"
        # Altering an assumption/model, scope, state or certificate changes the actual O4 bytes.
        for label, index in (("certificate", 2), ("model", 3), ("graph", 4), ("basis", 5), ("scope", 6)):
            args = list(arguments)
            args[index] = "0" * 64
            if invoke(args) == proposal:
                raise ValueError(f"{label} substitution was absent from the wire binding")
            negatives[label] = "CHANGED_WIRE_COMMITMENT"
    return {"status": "PASS_RETAINED_D15_TO_NATIVE_O4", "candidate_sha256": sha256(candidate_path.read_bytes()),
            "certificate_blake3": digest, "proposal_sha256": sha256(proposal), "proposal_bytes": proposal.hex(),
            "native_target": native["target"], "scope_blake3": scope_digest,
            "wire_model": fields(proposal)[9][0].decode(), "checks": negatives,
            "authority": False, "is_executable": False,
            "limit": "historical O4 explanation; UNKNOWN marker prevents authority challenge/mint"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("candidate", type=Path)
    arguments = parser.parse_args()
    print(json.dumps(verify(arguments.probe, arguments.candidate), indent=2))

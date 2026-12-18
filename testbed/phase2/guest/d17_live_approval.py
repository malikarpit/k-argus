"""Independent controller approval for one completed D17 controlled incident."""

import ctypes
import json
import re

if __package__:
    from . import d06_reconcile as evidence_codec
else:
    import d06_reconcile as evidence_codec

LEASE_MS = 100
LEASE_NS = LEASE_MS * 1_000_000
MODEL_CONTEXT = b"K-ARGUS D17 Controlled Live Model v1"
ZERO_WORK = {"arrivals": "0", "queue": "0", "retries": "0", "service_rps": "8",
             "queue_capacity": "2", "horizon_ms": "500", "freeze_ms": str(LEASE_MS)}
# Linux observation flags: O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND.
NON_READ_OPEN_FLAGS = 0x643


def _digest(data: bytes) -> str:
    lib = evidence_codec._blake3_library()
    init, update, finalize = (lib.blake3_hasher_init_derive_key, lib.blake3_hasher_update,
                              lib.blake3_hasher_finalize)
    init.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    update.argtypes = finalize.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    init.restype = update.restype = finalize.restype = None
    # blake3_hasher in the vendored blake3.h fits in 2048 bytes with uint64_t alignment.
    storage = (ctypes.c_uint64 * 256)()
    result = ctypes.create_string_buffer(32)
    init(storage, MODEL_CONTEXT)
    update(storage, data, len(data))
    finalize(storage, result, len(result))
    return "blake3:" + result.raw.hex()


def _anchor_id(anchor):
    return (f"proc:v1:{anchor.host_boot_uuid}:{anchor.cgroup_uuid}:"
            f"{anchor.pidfd_birth_nsec}:{anchor.host_pid}:{anchor.mnt_ns_id}")


def _model_deadline(data, parent, child, cgroup, marker, port, witness):
    if not 0 < len(data) <= 4096 or not re.fullmatch(rb"(?:[ -~]+\n)+", data):
        raise ValueError("invalid controlled model encoding")
    header, *lines = data.decode("ascii").splitlines()
    fields = dict(line.split("=", 1) for line in lines)
    deadline = fields.pop("valid_until_boottime_ns", "")
    model_id = fields.pop("model_id", "")
    expected = {"schema": "kargus.controlled-live-model.v1", "parent_anchor": parent,
                "child_anchor": child, "current_members": f"{parent}|{child}",
                "target_cgroup_uuid": cgroup, "witness_scope": f"cgroup:{cgroup}",
                "marker_path": marker, "ack_endpoint": f"endpoint:net:127.0.0.1:{port}",
                "independent_witness": witness, **ZERO_WORK}
    if (header != "KARGUS-CONTROLLED-LIVE-MODEL-V1" or len(lines) != len(expected) + 2 or
            fields != expected or not re.fullmatch(r"[!-~]{1,64}", model_id) or
            not re.fullmatch(r"[0-9]{1,20}", deadline)):
        raise ValueError("controlled model differs from witnessed scope and zero-work declaration")
    return int(deadline)


def prepare_approval(*, proposal_bytes, proposal_type, evidence, broker_public_key, messages,
                     model_bytes, parent_anchor, child_anchor, cgroup_path, marker_path,
                     ack_port, witness_id, ack, boottime_ns, unix_ns):
    """Build one encoder request from the supervisor's current scope and completed ACK."""
    proposal = proposal_type()
    if not 0 < len(proposal_bytes) <= 65536 or len(broker_public_key) != 32 or len(evidence) != 2:
        raise ValueError("invalid bounded proposal or evidence inputs")
    proposal.ParseFromString(proposal_bytes)
    retained = proposal.SerializeToString()
    proposal.DiscardUnknownFields()
    child = proposal.target_process
    boot, cgroup = child.host_boot_uuid, child.cgroup_uuid
    parent_prefix, parent_cgroup, parent_birth, parent_pid, parent_ns = parent_anchor.rsplit(":", 4)
    if (proposal.SerializeToString() != retained or _anchor_id(child) != child_anchor or
            parent_prefix != f"proc:v1:{boot}" or parent_cgroup != cgroup or
            min(int(parent_birth), int(parent_ns), child.pidfd_birth_nsec, child.mnt_ns_id) <= 0 or
            min(child.host_pid, int(parent_pid)) <= 1 or int(parent_pid) == child.host_pid or
            not re.fullmatch(r"[1-9][0-9]{0,19}", cgroup) or
            not re.fullmatch(r"sha256:[0-9a-f]{64}", witness_id) or
            not 1 <= ack_port <= 65535 or not 0 < boottime_ns < unix_ns or
            proposal.action_type != 1 or proposal.required_target_incarnation != 1 or
            proposal.target_resource or proposal.target_challenge_nonce or proposal.require_human_override or
            not re.fullmatch(r"blake3:[0-9a-f]{64}", proposal.consequence_certificate_hash) or
            proposal.estimated_availability_impact != 0 or proposal.estimated_security_benefit != 1 or
            not 0 < proposal.proposal_time_ns <= boottime_ns):
        raise ValueError("proposal differs from the witnessed reversible freeze")

    process = ack.get("process_witness")
    if (ack.get("completed") is not True or ack.get("recipe") != "incident" or
            ack.get("pid") != child.host_pid or ack.get("ppid") != int(parent_pid) or
            not isinstance(process, dict) or
            process.get("parent_pid") != int(parent_pid) or process.get("cgroup") != cgroup_path or
            process.get("pidfd_alive_at_readback") is not True):
        raise ValueError("ACK does not identify the completed controlled incident")
    evidence_codec._verify_anchor(child, "ACK", process, process)

    model_deadline = _model_deadline(model_bytes, parent_anchor, child_anchor, cgroup,
                                    marker_path, ack_port, witness_id)
    if not LEASE_NS < model_deadline - boottime_ns <= 45_000_000_000:
        raise ValueError("controlled model expiry cannot cover the approved lease")
    signer = evidence_codec.blake3(broker_public_key)[:16].hex()
    events = {}
    deadlines = [model_deadline]
    for index, (record, original) in enumerate(evidence, 1):
        if not 0 < len(original) <= 65536:
            raise ValueError("invalid bounded evidence frame")
        canonical = evidence_codec._record_object(json.dumps(record), index)
        event, decoded = evidence_codec._decode_event(canonical, index, broker_public_key, signer, messages)
        observed = evidence_codec._anchor_for_event(event)
        kind = event["kind"]
        if decoded != original or kind in events or _anchor_id(observed) != child_anchor:
            raise ValueError("signed evidence differs from the original frame or target")
        if event["times"][3] > proposal.proposal_time_ns or event["times"][4] - boottime_ns <= LEASE_NS:
            raise ValueError("signed evidence expiry or proposal ordering rejected")
        events[kind] = event
        deadlines.append(event["times"][4])
    if events.keys() != {"file", "connect"}:
        raise ValueError("expected the original marker open and ACK connect evidence")
    marker = events["file"]["message"].file
    connect = events["connect"]["message"].connect
    if (marker.file_path != marker_path or marker.file_flags or marker.open_flags & NON_READ_OPEN_FLAGS or
            connect.family != 2 or connect.remote_ip != "127.0.0.1" or connect.remote_port != ack_port or
            connect.protocol != 6 or connect.connect_flags or connect.unix_path or
            events["file"]["times"][0] > events["connect"]["times"][0]):
        raise ValueError("signed evidence differs from the controlled marker and loopback ACK")

    ids = sorted(event["event_id"] for event in events.values())
    basis = "|".join(ids)
    members = f"{parent_anchor}|{child_anchor}"
    scope = f"cgroup:{cgroup};members={members}"
    terms = ";".join(f"{key.replace('_', '-')}={value}" for key, value in ZERO_WORK.items())
    model = (f"d17-controlled-live-v1;model={_digest(model_bytes)};graph={_digest(members.encode())}"
             f";basis={_digest(basis.encode())};scope={_digest(scope.encode())};witness={witness_id};{terms}")
    proposal_id = "d17:" + _digest(f"{model};target={child_anchor};evidence={basis}".encode())[7:]
    if (len(set(ids)) != 2 or list(proposal.supporting_evidence_ids) != ids or
            proposal.analytical_model_version != model or proposal.proposal_id != proposal_id):
        raise ValueError("proposal commitments differ from the independent evidence and model")

    return {
        "schema": "kargus.auth.live-basis.v1", "broker_public_key_hex": broker_public_key.hex(),
        "evidence_hex": [frame.hex() for _, frame in evidence], "approved_proposal_hex": proposal_bytes.hex(),
        "target_workload_name": "d17-controlled-live", "target_is_critical": False,
        "target_max_action": 1, "target_incarnation": 1, "lease_duration_ms": LEASE_MS,
        "evidence_acquired_boottime_ns": boottime_ns, "evidence_acquired_unix_ns": unix_ns,
        "certificate": {
            "certificate_id": proposal_id, "certificate_hash": "", "supporting_evidence_digest": "",
            "assurance_class": "StructuralBound", "is_proved": True, "is_executable": True,
            "safe_set_empty": False, "require_human_override": False, "nominal_availability_loss": 0.0,
            "worst_case_outage_prob": 0.0, "valid_from_ns": unix_ns,
            "valid_until_ns": unix_ns + min(deadlines) - boottime_ns,
        },
    }

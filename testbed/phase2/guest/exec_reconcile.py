"""Count exact execution matches; this does not verify evidence or acceptance."""

MAX_RECORDS = 4096
MAX_TEXT_BYTES = 4096
OBLIGATIONS = ("provenance_and_signatures", "capture_completeness", "loss_accounting",
               "parent_lineage", "executable_digest", "argv_and_script_identity",
               "run_and_node_binding", "time_and_clock_consistency")


def _text(value):
    if type(value) is not str or not value or len(value) > MAX_TEXT_BYTES or "\0" in value:
        raise ValueError("invalid text")
    try:
        if len(value.encode("utf-8")) > MAX_TEXT_BYTES:
            raise ValueError("text too long")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid text") from exc
    return value


def _positive(value, maximum):
    if type(value) is not int or not 0 < value <= maximum:
        raise ValueError("invalid identity number")
    return value


def _key(anchor, binary_path):
    if type(anchor) is not dict:
        raise ValueError("missing process anchor")
    try:
        return (_text(anchor["host_boot_uuid"]), _text(anchor["cgroup_uuid"]),
                _positive(anchor["pidfd_birth_nsec"], (1 << 64) - 1),
                _positive(anchor["host_pid"], (1 << 32) - 1),
                _positive(anchor["mnt_ns_id"], (1 << 64) - 1), _text(binary_path))
    except KeyError as exc:
        raise ValueError("incomplete identity") from exc


def reconcile(expected, received):
    """Count one-to-one exact identities in independent expectation and O1 lists.

    Expected entries contain anchor and binary_path; received entries have
    event_id and payload.Exec with those fields. All received entries count.
    Repeated expectations for the same anchor require a richer oracle. Caller
    must supply complete original records, not the bounded display tail. Pairs
    are deterministic candidate associations, not verified unique provenance.
    """
    if type(expected) is not list or type(received) is not list:
        raise ValueError("expected and received must be lists")
    if len(expected) > MAX_RECORDS or len(received) > MAX_RECORDS:
        raise ValueError("record limit exceeded")
    remaining, anchors = {}, set()
    for index, item in enumerate(expected):
        if type(item) is not dict:
            raise ValueError("invalid expectation")
        try:
            key = _key(item["anchor"], item["binary_path"])
        except KeyError as exc:
            raise ValueError("incomplete expectation") from exc
        if key[:5] in anchors:
            raise ValueError("duplicate expected process incarnation")
        anchors.add(key[:5])
        remaining[key] = index
    matched = 0
    seen_event_ids = set()
    matched_pairs = []
    observations = []
    for record in received:
        if type(record) is not dict:
            raise ValueError("invalid observation")
        try:
            event_id = _text(record["event_id"])
            payload = record["payload"]
            if type(payload) is not dict or set(payload) != {"Exec"}:
                raise ValueError("not an execution observation")
            execution = payload["Exec"]
            if type(execution) is not dict:
                raise ValueError("invalid execution observation")
            key = _key(execution["anchor"], execution["binary_path"])
        except KeyError as exc:
            raise ValueError("incomplete observation") from exc
        if event_id in seen_event_ids:
            raise ValueError("duplicate event id")
        seen_event_ids.add(event_id)
        observations.append((event_id, key))
    for event_id, key in sorted(observations):
        if key in remaining:
            matched_pairs.append({"expected_index": remaining.pop(key), "event_id": event_id})
            matched += 1
    return {"expected": len(expected), "received": len(received), "matched": matched,
            "missed": len(expected) - matched, "extra": len(received) - matched,
            "matched_pairs": sorted(matched_pairs, key=lambda pair: pair["expected_index"]),
            "matched_pairs_scope": "CANDIDATE_ASSOCIATIONS_ONLY",
            "unresolved_proof_obligations": list(OBLIGATIONS)}

"""Bind a live D17 stimulus to the broker bytes and local-v1 custody receipts."""
import os
import stat
import time

if __package__:
    from . import d06_reconcile as reconcile
else:
    import d06_reconcile as reconcile


def _complete_lines(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > reconcile.MAX_FILE_BYTES:
            raise ValueError("capture is not a bounded regular file")
        data = source.read(info.st_size)
    if len(data) != info.st_size:
        raise ValueError("capture shrank while reading its append-only prefix")
    return data.split(b"\n")[:-1]


def select(producer, receiver, public_key, messages, target_pids, match):
    """Select only authenticated envelopes with an exact native custody receipt.

    match observes decoded payloads and returns a caller-defined role or None.
    It is called with unverified payloads for filtering, then on verified bytes.
    """
    signer = reconcile.blake3(public_key)[:16].hex()
    receipts = {}
    for line in _complete_lines(receiver):
        if not line.startswith(b"[D06_RECEIPT]"):
            continue
        item = reconcile.RECEIPT_RE.fullmatch(line.decode("ascii"))
        if not item:
            raise ValueError("malformed local-v1 custody receipt")
        event_id, key, digest, size, outcome = item.groups()
        if event_id in receipts:
            raise ValueError("duplicate local-v1 custody receipt")
        receipts[event_id] = (key, digest, int(size), outcome)
    selected = {}
    lines = _complete_lines(producer)
    if len(lines) > reconcile.MAX_RECORDS:
        raise ValueError("producer exceeded the capture record limit")
    for index, line in enumerate(lines, 1):
        record = reconcile._record_object(line.decode("utf-8"), index)
        observation = messages["kargus.v1.ObservationEvent"]()
        observation.ParseFromString(reconcile._b64(record["payload"], "capture payload"))
        field = observation.WhichOneof("payload")
        if field is None or getattr(observation, field).anchor.host_pid not in target_pids:
            continue
        role = match(field, observation)
        if role is None or observation.event_id not in receipts:
            continue
        verified, original = reconcile._decode_event(record, index, public_key, signer, messages)
        expected = (signer, reconcile.blake3(original).hex(), len(original), "admitted")
        if receipts[verified["event_id"]] != expected:
            raise ValueError("receiver custody does not match original signed bytes")
        if match(verified["payload_field"], verified["message"]) != role or role in selected:
            raise ValueError("ambiguous selected observation role")
        selected[role] = (verified, record, original)
    return selected


def wait_for(producer, receiver, public_key, messages, target_pids, match, roles, deadline):
    while time.monotonic() < deadline:
        found = select(producer, receiver, public_key, messages, target_pids, match)
        if set(found) == set(roles):
            return found
        time.sleep(min(0.025, max(0, deadline - time.monotonic())))
    raise TimeoutError("signed incident observations did not reach local-v1 custody")

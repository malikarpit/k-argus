"""Pure D05 workload manifest validation; the result grants no execution authority."""
import json

SCHEMA = "kargus.demo.workload.v1"
MAX_STRING_BYTES = 4096
MAX_MANIFEST_BYTES = 65536


def _string(value, *, nonempty=False):
    if type(value) is not str or "\0" in value or (nonempty and not value):
        raise ValueError("invalid string")
    if len(value) > MAX_STRING_BYTES:
        raise ValueError("string too large")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid UTF-8 string") from exc
    if len(encoded) > MAX_STRING_BYTES:
        raise ValueError("string too large")
    return value


def validate_manifest(document):
    """Return a separate validated JSON-compatible copy, or raise ValueError.

    Paths are lexical only. A caller must independently verify node ownership,
    filesystem resolution, executable type and resource limits before execution.
    """
    if type(document) is not dict or set(document) != {"schema", "node", "programs"}:
        raise ValueError("invalid manifest fields")
    if type(document["schema"]) is not str or document["schema"] != SCHEMA:
        raise ValueError("unsupported schema")
    node = _string(document["node"], nonempty=True)
    programs = document["programs"]
    if type(programs) is not list or not 1 <= len(programs) <= 16:
        raise ValueError("invalid program count")

    result = {"schema": SCHEMA, "node": node, "programs": []}
    ids = set()
    for program in programs:
        if type(program) is not dict or set(program) != {"id", "path", "args", "env", "start"}:
            raise ValueError("invalid program fields")
        identifier = _string(program["id"], nonempty=True)
        if identifier in ids:
            raise ValueError("duplicate program id")
        ids.add(identifier)
        path = _string(program["path"], nonempty=True)
        if any(part in {"", ".", ".."} for part in path.split("/")):
            raise ValueError("invalid relative path")
        args = program["args"]
        if type(args) is not list or len(args) > 32:
            raise ValueError("invalid argument list")
        args = [_string(arg) for arg in args]
        env = program["env"]
        if type(env) is not dict or len(env) > 16:
            raise ValueError("invalid environment")
        env = {_string(key): _string(value) for key, value in env.items()}
        start = program["start"]
        if type(start) is not int or start < 0:
            raise ValueError("invalid start order")
        result["programs"].append({"id": identifier, "path": path, "args": args,
                                   "env": env, "start": start})
    try:
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (ValueError, UnicodeEncodeError, OverflowError) as exc:
        raise ValueError("manifest cannot be serialized") from exc
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise ValueError("manifest too large")
    return result

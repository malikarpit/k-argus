"""Compare executed C++ translation results with both authoritative wire schemas."""
import re
import subprocess
import sys
from pathlib import Path


def main():
    binary, root = sys.argv[1:]
    result = subprocess.run([binary], check=True, text=True, capture_output=True)
    observed = dict(re.findall(r"^(ACTION_TYPE_\w+)=(\d+)$", result.stdout, re.MULTILINE))
    required = {"ACTION_TYPE_SAFE_HOLD", "ACTION_TYPE_CGROUP_FREEZE",
                "ACTION_TYPE_NETWORK_ISOLATE", "ACTION_TYPE_PROCESS_TERMINATE"}
    if set(observed) != required:
        raise ValueError(f"incomplete/extra translation meanings: {observed}")
    schemas = []
    for relative in ("proto/kargus/v1/proposal.proto", "contracts/protobuf/kargus/v1/proposal.proto"):
        source = (Path(root) / relative).read_text()
        enum = re.search(r"enum ContainmentActionType\s*\{([^}]+)\}", source)
        if enum is None:
            raise ValueError(f"missing wire action enum in {relative}")
        declared = dict(re.findall(r"\b(ACTION_TYPE_\w+)\s*=\s*(\d+)\s*;", enum[1]))
        schemas.append(declared)
        for name, value in observed.items():
            if declared.get(name) != value:
                raise ValueError(f"translation mismatch: {relative}: {name}: {value} != {declared.get(name)}")
    if schemas[0] != schemas[1]:
        raise ValueError("proposal schema trees disagree")
    print("Executed C++ translations agree with both wire schemas; unsupported actions rejected by binary tests")


if __name__ == "__main__":
    main()

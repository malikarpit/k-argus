"""L0 base-unit policy check, not an oracle for effective Linux process privileges."""
import argparse
import configparser
from pathlib import Path


def violations(source):
    unit = configparser.ConfigParser(interpolation=None)
    unit.optionxform = str
    try:
        unit.read_string(source)
    except configparser.Error as error:
        return [f"unparseable base unit: {error}"]
    if "Service" not in unit:
        return ["missing Service section"]
    service = unit["Service"]
    errors = []
    for key in ("CapabilityBoundingSet", "AmbientCapabilities"):
        if key not in service or service[key].strip():
            errors.append(f"{key} must explicitly reset to the empty set")
    if service.get("User", "").strip() != "_kargus-assess":
        errors.append("Zone 2 requires its dedicated unprivileged _kargus-assess account")
    for key in ("NoNewPrivileges", "PrivateNetwork"):
        if service.get(key, "").lower() != "true":
            errors.append(f"{key}=true is required")
    if service.get("RestrictAddressFamilies", "").split() != ["AF_UNIX"]:
        errors.append("only AF_UNIX is allowed")
    # systemd '+' bypasses sandbox restrictions and '!' bypasses user/group setup.
    # Prefixes can appear in any order. Only simple absolute command forms are
    # accepted by this base-unit guard; it is not a general systemd command parser.
    for key, value in service.items():
        if not key.startswith("Exec"):
            continue
        command = value.lstrip()
        executable = command.lstrip("-:@!+|")
        prefix = command[:len(command) - len(executable)]
        if "+" in prefix or "!" in prefix:
            errors.append(f"{key} uses a privilege-bypassing executable prefix")
        elif not executable.startswith("/"):
            errors.append(f"{key} requires a simple absolute executable path for this base-unit check")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit", type=Path)
    args = parser.parse_args()
    errors = violations(args.unit.read_text())
    for error in errors:
        print(f"FAIL: {error}")
    if not errors:
        print("PASS: base-unit privilege policy; effective Linux sandbox verification remains separate")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())

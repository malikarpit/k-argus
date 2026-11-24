#!/usr/bin/python3
"""Bounded, read-only Linux readings for fixed local invocation with python3 -I -c."""

import hashlib
import json
import os
import pwd
import re
import stat
import time

MAX_U64 = (1 << 64) - 1
MAX_INPUT_BYTES = 64 * 1024
MAX_INTERFACES = 64
MAX_OBSERVER_BYTES = 4096
RECEIPT_STAGES = {"peer_ack", "mesh_custody", "assessor_receipt"}
OBSERVER_FIELDS = (
    "kernel_received_records",
    "broker_validated_records",
    "broker_rejected_records",
    "broker_queue_drops",
    "local_egress_failures",
    "mesh_egress_drops",
    "kernel_drops_lower_bound",
)
FILE_LIMITS = {
    "cpu": 4096,
    "memory": 8192,
    "uptime": 128,
    "interfaces": 24576,
    "ifindex": 64,
    "boot": 128,
}
INTERFACE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}\Z")
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")


class InvalidSource(ValueError):
    pass


class ReadBudget:
    def __init__(self):
        self.used = 0

    def read(self, path, limit):
        try:
            with open(path, "rb") as source:
                data = source.read(limit + 1)
        except (OSError, ValueError):
            raise InvalidSource("source unavailable")
        if len(data) > limit:
            raise InvalidSource("source exceeds bound")
        self.used += len(data)
        if self.used > MAX_INPUT_BYTES:
            raise InvalidSource("aggregate input exceeds bound")
        return data

    def read_first_line(self, path, limit):
        try:
            with open(path, "rb", buffering=0) as source:
                data = source.readline(limit + 1)
        except (OSError, ValueError):
            raise InvalidSource("source unavailable")
        if len(data) > limit or not data.endswith(b"\n"):
            raise InvalidSource("first line exceeds bound")
        self.used += len(data)
        if self.used > MAX_INPUT_BYTES:
            raise InvalidSource("aggregate input exceeds bound")
        return data


def parse_u64(value):
    if not value or not value.isascii() or not value.isdecimal():
        raise InvalidSource("invalid counter")
    number = int(value, 10)
    if number > MAX_U64:
        raise InvalidSource("counter exceeds uint64")
    return number


def cpu_counters(data):
    try:
        first_line = data.decode("ascii").splitlines()[0].split()
        if first_line[0] != "cpu" or len(first_line) < 9:
            raise InvalidSource("invalid aggregate cpu row")
        values = [parse_u64(value) for value in first_line[1:9]]
        user, nice, system, idle, iowait, irq, softirq, steal = values
        busy = user + nice + system + irq + softirq
        total = sum(values)
        if busy > MAX_U64 or total > MAX_U64 or total == 0:
            raise InvalidSource("cpu total exceeds uint64")
        return {
            "busyTicks": str(busy),
            "totalTicks": str(total),
            "idleTicks": str(idle),
            "iowaitTicks": str(iowait),
        }
    except (UnicodeDecodeError, IndexError):
        raise InvalidSource("invalid aggregate cpu row")


def memory_counters(data):
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise InvalidSource("invalid memory encoding")
    found = {}
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] in ("MemTotal:", "MemAvailable:"):
            if fields[0] in found or len(fields) != 3 or fields[2] != "kB":
                raise InvalidSource("invalid memory counter")
            found[fields[0]] = parse_u64(fields[1])
    total = found.get("MemTotal:")
    available = found.get("MemAvailable:")
    if total is None or total == 0 or available is None or available > total:
        raise InvalidSource("incomplete memory counters")
    return {"totalKiB": str(total), "availableKiB": str(available)}


def interface_counters(netdev, sys_root, budget):
    try:
        lines = netdev.decode("ascii").splitlines()
        if len(lines) < 2:
            raise InvalidSource("missing interface headers")
        first_header = lines[0].split("|")
        second_header = lines[1].split("|")
        if (len(first_header) != 3 or not first_header[0].startswith("Inter-") or
                "Receive" not in first_header[1] or "Transmit" not in first_header[2] or
                len(second_header) != 3 or second_header[0].strip() != "face" or
                second_header[1].split() != ["bytes", "packets", "errs", "drop", "fifo", "frame", "compressed", "multicast"] or
                second_header[2].split() != ["bytes", "packets", "errs", "drop", "fifo", "colls", "carrier", "compressed"]):
            raise InvalidSource("invalid interface headers")
        result = []
        seen = set()
        seen_indices = set()
        for line in lines[2:]:
            if not line.strip():
                continue
            if ":" not in line:
                raise InvalidSource("invalid interface row")
            name, values = line.split(":", 1)
            name = name.strip()
            if name == "lo":
                continue
            if name in seen or name in (".", "..") or not INTERFACE_NAME.fullmatch(name):
                raise InvalidSource("invalid interface name")
            seen.add(name)
            fields = values.split()
            if len(fields) < 16:
                raise InvalidSource("incomplete interface counters")
            rx_bytes = parse_u64(fields[0])
            rx_drops = parse_u64(fields[3])
            tx_bytes = parse_u64(fields[8])
            tx_drops = parse_u64(fields[11])
            index_text = budget.read(os.path.join(sys_root, "class", "net", name, "ifindex"), FILE_LIMITS["ifindex"])
            index_value = index_text.decode("ascii").strip()
            index = parse_u64(index_value)
            if not 1 <= index <= 2147483647:
                raise InvalidSource("invalid interface index")
            if index in seen_indices:
                raise InvalidSource("duplicate interface index")
            seen_indices.add(index)
            result.append({
                "name": name,
                "index": index,
                "rxBytes": str(rx_bytes),
                "txBytes": str(tx_bytes),
                "rxDrops": str(rx_drops),
                "txDrops": str(tx_drops),
            })
            if len(result) > MAX_INTERFACES:
                raise InvalidSource("too many interfaces")
        return sorted(result, key=lambda row: (row["index"], row["name"]))
    except (UnicodeDecodeError, IndexError):
        raise InvalidSource("invalid interface counters")


def object_without_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidSource("duplicate observer field")
        result[key] = value
    return result


def display_snapshot(run_root, owner_uid, run_uid, budget, directory_name, file_name):
    if owner_uid is None:
        return None
    if not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK")):
        return None
    directory_fd = None
    metrics_fd = None
    snapshot_fd = None
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    # The observer grants search permission on its runtime directory so the
    # collector can open the named snapshot without listing the directory.
    directory_flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | nofollow | cloexec
    file_flags = os.O_RDONLY | nofollow | cloexec | nonblock
    try:
        directory_fd = os.open(run_root, directory_flags)
        run_stat = os.fstat(directory_fd)
        if (not stat.S_ISDIR(run_stat.st_mode) or run_stat.st_uid != run_uid or
                run_stat.st_mode & 0o022):
            return None
        metrics_fd = os.open(directory_name, directory_flags, dir_fd=directory_fd)
        metrics_stat = os.fstat(metrics_fd)
        if (not stat.S_ISDIR(metrics_stat.st_mode) or metrics_stat.st_uid != owner_uid or
                metrics_stat.st_mode & 0o022):
            return None
        snapshot_fd = os.open(file_name, file_flags, dir_fd=metrics_fd)
        before = os.fstat(snapshot_fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != owner_uid or
                before.st_mode & 0o022 or before.st_size > MAX_OBSERVER_BYTES):
            return None
        payload = bytearray()
        while len(payload) <= MAX_OBSERVER_BYTES:
            chunk = os.read(snapshot_fd, min(1024, MAX_OBSERVER_BYTES + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        after = os.fstat(snapshot_fd)
        if (len(payload) > MAX_OBSERVER_BYTES or
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            return None
        budget.used += len(payload)
        if budget.used > MAX_INPUT_BYTES:
            return None
        raw = json.loads(payload.decode("utf-8"), object_pairs_hook=object_without_duplicate_keys)
        if not isinstance(raw, dict) or type(raw.get("version")) is not int or raw["version"] != 1:
            return None
        pid = raw.get("pid")
        invocation_id = raw.get("invocation_id")
        if not isinstance(pid, str) or not re.fullmatch(r"[1-9][0-9]{0,9}", pid):
            return None
        if int(pid) > 2147483647 or not isinstance(invocation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", invocation_id):
            return None
        sample_ns = raw.get("sample_boottime_ns")
        if not isinstance(sample_ns, str) or not parse_u64(sample_ns):
            return None
        return raw
    except (OSError, ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError, InvalidSource):
        return None
    finally:
        for descriptor in (snapshot_fd, metrics_fd, directory_fd):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass


def observer_snapshot(run_root, owner_uid, run_uid, budget):
    raw = display_snapshot(run_root, owner_uid, run_uid, budget, "kargus-obs-metrics", "display-metrics.json")
    if raw is None or raw.get("kernel_drop_accounting") != "lower_bound_until_shutdown":
        return None
    projected = {key: raw[key] for key in ("version", "pid", "invocation_id", "sample_boottime_ns", "kernel_drop_accounting")}
    try:
        for key in OBSERVER_FIELDS:
            value = raw.get(key)
            if not isinstance(value, str):
                return None
            parse_u64(value)
            projected[key] = value
    except InvalidSource:
        return None
    return projected


def mesh_receipt_snapshot(run_root, owner_uid, run_uid, budget):
    raw = display_snapshot(run_root, owner_uid, run_uid, budget, "kargus-mesh-display", "display-receipts.json")
    if raw is None or set(raw) != {"version", "pid", "invocation_id", "sample_boottime_ns", "rows"}:
        return None
    rows = raw["rows"]
    if not isinstance(rows, list) or len(rows) > 16:
        return None
    identities = set()
    sample = int(raw["sample_boottime_ns"])
    try:
        for row in rows:
            if (not isinstance(row, dict) or set(row) != {"stage", "frame_blake3", "observed_boottime_ns"} or
                    not isinstance(row["stage"], str) or row["stage"] not in RECEIPT_STAGES or
                    not isinstance(row["frame_blake3"], str) or not re.fullmatch(r"[a-f0-9]{64}", row["frame_blake3"]) or
                    not isinstance(row["observed_boottime_ns"], str)):
                return None
            observed = parse_u64(row["observed_boottime_ns"])
            identity = (row["stage"], row["frame_blake3"])
            if not observed or not 0 <= sample - observed < 30_000_000_000 or identity in identities:
                return None
            identities.add(identity)
    except InvalidSource:
        return None
    return raw


# Export only these logical IDs and file-type states. Directory descriptors keep
# both the parent lookup and leaf metadata read within the fixed run tree.
SOCKET_PATHS = {
    "kargus-assess": {
        "observer-ingress": "obs.sock",
        "peer-assessor-ingress": "mesh.sock",
    },
    "kargus": {
        "observer-mesh-ingress": "mesh-ingress.sock",
        "authority-ingress": "kargus-auth.sock",
        "target-ingress": "kargus-pep.sock",
    },
}


def socket_path_readings(run_root):
    readings = {key: "unavailable" for entries in SOCKET_PATHS.values() for key in entries}
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    try:
        root_fd = os.open(run_root, flags)
    except OSError:
        return readings

    try:
        for directory, entries in SOCKET_PATHS.items():
            try:
                parent_fd = os.open(directory, flags, dir_fd=root_fd)
            except FileNotFoundError:
                readings.update(dict.fromkeys(entries, "missing"))
                continue
            except OSError:
                continue
            try:
                for key, name in entries.items():
                    try:
                        mode = os.stat(name, dir_fd=parent_fd, follow_symlinks=False).st_mode
                    except FileNotFoundError:
                        readings[key] = "missing"
                    except OSError:
                        pass
                    else:
                        readings[key] = "socket" if stat.S_ISSOCK(mode) else "unexpected-type"
            finally:
                os.close(parent_fd)
    finally:
        os.close(root_fd)
    return readings


def collect(proc_root="/proc", sys_root="/sys", boottime_ns=None,
            observer_root="/run", observer_uid=None, observer_run_uid=0):
    budget = ReadBudget()
    boot_bytes = budget.read(os.path.join(proc_root, "sys", "kernel", "random", "boot_id"), FILE_LIMITS["boot"])
    try:
        boot_id = boot_bytes.decode("ascii").strip().lower()
        if not UUID.fullmatch(boot_id):
            raise InvalidSource("invalid boot identifier")
        boot_hash = hashlib.sha256(boot_id.encode("ascii")).hexdigest()
    except UnicodeDecodeError:
        raise InvalidSource("invalid boot identifier")

    output = {"boot": boot_hash, "uptimeNs": None, "cpu": None, "memory": None,
              "interfaces": None, "observerSnapshot": None,
              "localSockets": socket_path_readings(observer_root)}

    for key, path, parser in (
        ("cpu", os.path.join(proc_root, "stat"), cpu_counters),
        ("memory", os.path.join(proc_root, "meminfo"), memory_counters),
    ):
        try:
            reader = budget.read_first_line if key == "cpu" else budget.read
            output[key] = parser(reader(path, FILE_LIMITS[key]))
        except InvalidSource:
            output[key] = None

    try:
        netdev = budget.read(os.path.join(proc_root, "net", "dev"), FILE_LIMITS["interfaces"])
        output["interfaces"] = interface_counters(netdev, sys_root, budget)
    except InvalidSource:
        output["interfaces"] = None

    try:
        if observer_uid is None:
            observer_uid = pwd.getpwnam("_kargus-obs").pw_uid
    except (KeyError, OSError):
        observer_uid = None
    output["observerSnapshot"] = observer_snapshot(observer_root, observer_uid, observer_run_uid, budget)
    try:
        mesh_uid = pwd.getpwnam("_kargus-mesh").pw_uid
    except (KeyError, OSError):
        mesh_uid = None
    receipts = mesh_receipt_snapshot(observer_root, mesh_uid, observer_run_uid, budget)
    if receipts is not None:
        output["meshReceiptSnapshot"] = receipts

    if boottime_ns is None:
        try:
            boottime_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        except (AttributeError, OSError):
            boottime_ns = None
    if isinstance(boottime_ns, bool) or not isinstance(boottime_ns, int) or not 0 <= boottime_ns <= MAX_U64:
        boottime_ns = None
    output["uptimeNs"] = str(boottime_ns) if boottime_ns is not None else None

    return output


if __name__ == "__main__":
    print(json.dumps(collect(), separators=(",", ":"), sort_keys=True))

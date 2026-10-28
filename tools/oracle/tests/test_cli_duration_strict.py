#!/usr/bin/env python3
"""O10 duration intake only; explicit task-built binary, ten serial mock cases.

No native collectors, cgroups, external services or PATH binary fallback.
Per-child limits are fixture controls, not production performance guarantees.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import resource
import selectors
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

CAPTURE_LIMIT = 16 * 1024
FILE_LIMIT = 64 * 1024
DEADLINE_SECONDS = 3.0
RUN_ID = "DURATION-RUN-001"
EXPERIMENT_ID = "DURATION-EXP-001"
CASES = [
    ("text", ["--duration-ms", "nonsense"], "bad", False),
    ("negative", ["--duration-ms", "-1"], "bad", False),
    ("overflow", ["--duration-ms", "18446744073709551616"], "bad", False),
    ("missing", ["--duration-ms"], "bad", False),
    ("zero", ["--duration-ms", "0"], "valid", False),
    ("one_alias", ["--duration-ms", "1"], "valid", True),
    ("leading_zero", ["--duration-ms", "0001"], "valid", False),
    ("plus_one", ["--duration-ms", "+1"], "valid", False),
    ("omitted_default", [], "valid", False),
    ("help", ["--duration-ms", "0", "--help"], "help", True),
]


class SafetyError(RuntimeError):
    pass


def child_limits():
    # Only this owned child, before exec; parent is single-threaded. No global limits.
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_LIMIT, FILE_LIMIT))
    os.umask(0o077)


def supervise(argv, cwd, record):
    if threading.active_count() != 1:
        raise SafetyError("preexec file limit requires this single-threaded driver")
    start = time.monotonic()
    child = None
    pipes = []
    captured = {"stdout": bytearray(), "stderr": bytearray()}
    record.update(killed_owned_child=False, child_reaped=False)
    try:
        child = subprocess.Popen(
            argv, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=0, close_fds=True, preexec_fn=child_limits,
        )
        record["owned_pid"] = child.pid
        with selectors.DefaultSelector() as selector:
            for name, pipe in [("stdout", child.stdout), ("stderr", child.stderr)]:
                pipes.append(pipe)
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, name)
            while selector.get_map() or child.poll() is None:
                remaining = DEADLINE_SECONDS - (time.monotonic() - start)
                if remaining <= 0:
                    raise SafetyError("owned child exceeded three-second watchdog")
                for key, _ in selector.select(min(remaining, 0.05)):
                    used = sum(len(x) for x in captured.values())
                    # Read at most one byte beyond capacity, never unbounded read/communicate.
                    chunk = os.read(key.fileobj.fileno(), min(4096, CAPTURE_LIMIT - used + 1))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                    else:
                        captured[key.data].extend(chunk[:CAPTURE_LIMIT - used])
                        if len(chunk) > CAPTURE_LIMIT - used:
                            raise SafetyError("owned child exceeded retained stdout/stderr limit")
            child.wait(timeout=max(0.001, DEADLINE_SECONDS - (time.monotonic() - start)))
        record["exit_code"] = child.returncode
    finally:
        reap_error = None
        if child is not None:
            if child.poll() is None:
                record["killed_owned_child"] = True
                child.kill()  # Own Popen handle only; no process-group/global cleanup.
            try:
                child.wait(timeout=1.0)
                record["child_reaped"] = True
            except subprocess.TimeoutExpired as error:
                reap_error = error
        else:
            record["child_reaped"] = True  # No child was created.
        for pipe in pipes:
            pipe.close()
        record["elapsed_seconds"] = time.monotonic() - start
        for name, data in captured.items():
            record[name + "_base64"] = base64.b64encode(data).decode("ascii")
        record["retained_capture_bytes"] = sum(len(x) for x in captured.values())
        if reap_error is not None:
            raise SafetyError("BLOCKED: own child could not be reaped; preserve fixture") from reap_error
    return bytes(captured["stdout"]), bytes(captured["stderr"])


def file_observation(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return {"exists": False}, None
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise SafetyError("unexpected nonprivate regular output")
    if metadata.st_size > FILE_LIMIT:
        raise SafetyError("output exceeded child file limit")
    data = path.read_bytes()
    return {"exists": True, "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "base64": base64.b64encode(data).decode("ascii")}, data


class DurationIntake(unittest.TestCase):
    binary = None
    scratch = None
    preserve_fixture = False

    def run_case(self, number, case):
        name, tail, expected, alias = case
        temporary = tempfile.TemporaryDirectory(prefix="case-", dir=self.scratch, delete=False)
        cwd = Path(temporary.name)
        record = {"case": name, "expected": expected, "cwd": str(cwd)}
        try:
            self.assertEqual(stat.S_IMODE(cwd.stat().st_mode), 0o700)
            record["directory_mode"] = "0700"
            raw, verdict = cwd / "raw.jsonl", cwd / "verdict.json"
            # Every bad invocation tests both absence and preservation, alternating roles.
            if expected == "bad":
                (raw if number % 2 == 0 else verdict).write_bytes(b"DURATION-SENTINEL-v1\n")
            record["before"] = {"raw": file_observation(raw)[0], "verdict": file_observation(verdict)[0]}
            argv = [str(self.binary), "--mock", "--output" if alias else "--record-raw",
                    str(raw), "--verdict-out", str(verdict)]
            default_ids = name == "omitted_default"
            if not default_ids:
                argv += ["--run-id", RUN_ID, "--experiment-id", EXPERIMENT_ID]
            argv += tail
            record["argv"] = argv
            stdout, stderr = supervise(argv, cwd, record)
            raw_info, raw_data = file_observation(raw)
            verdict_info, verdict_data = file_observation(verdict)
            record["after"] = {"raw": raw_info, "verdict": verdict_info}
            if expected != "bad" and record["exit_code"] != 0:
                raise SafetyError("unexpected valid/mock execution failure: " + stderr.decode("utf-8", errors="replace"))
            if b"oracle clock" in stderr.lower() or b"oracle monotonic" in stderr.lower():
                raise SafetyError("unexpected platform clock failure")
            if expected == "bad":
                # Check artifacts too even when the old binary wrongly returns success.
                failures = []
                if record["exit_code"] == 0:
                    failures.append("invalid duration returned success")
                if b"duration" not in stderr.lower():
                    failures.append("no duration rejection diagnostic")
                if record["after"] != record["before"]:
                    failures.append("invalid duration created/overwrote output bytes")
                self.assertFalse(failures, "; ".join(failures))
            elif expected == "help":
                self.assertEqual(record["exit_code"], 0, stderr)
                self.assertIn(b"Usage: kargus-oracle", stdout)
                self.assertEqual(record["after"], record["before"])
            else:
                self.assertEqual(record["exit_code"], 0, stderr)
                self.assertIsNotNone(raw_data)
                self.assertIsNotNone(verdict_data)
                events = [json.loads(line) for line in raw_data.splitlines()]
                result = json.loads(verdict_data)
                expected_run = "RUN-DEFAULT-001" if default_ids else RUN_ID
                expected_exp = "EXP-P10-ADVERSARIAL" if default_ids else EXPERIMENT_ID
                self.assertEqual([e["event_type"] for e in events],
                                 ["oracle_observation_start", "oracle_observation_complete"])
                self.assertEqual(events[0]["details"]["run_id"], expected_run)
                self.assertEqual(events[0]["details"]["experiment_id"], expected_exp)
                self.assertIs(events[0]["details"]["mock"], True)
                self.assertEqual(events[1]["details"]["run_id"], expected_run)
                self.assertEqual(result["run_id"], expected_run)
                self.assertEqual(result["experiment_id"], expected_exp)
                self.assertEqual(result["observation_mode"], "SYNTHETIC")
                self.assertEqual(result["raw_telemetry_sha256"], hashlib.sha256(raw_data).hexdigest())
                self.assertEqual(result["observations"]["observer_uuid"], events[0]["observer_uuid"])
                # Synthetic Safe is fixture data, never physical truth/research acceptance.
            record["oracle_pass"] = True
        finally:
            if record.get("child_reaped", True):
                temporary.cleanup()
                record["cleanup"] = not cwd.exists()
            else:
                type(self).preserve_fixture = True
                record["cleanup"] = False
            print("DURATION_CASE " + json.dumps(record, sort_keys=True), flush=True)
            if not record["cleanup"]:
                raise SafetyError("BLOCKED: owned fixture retained because child/cleanup is unsafe")


def make_test(number, case):
    def test(self):
        self.run_case(number, case)
    return test


for index, case in enumerate(CASES):
    setattr(DurationIntake, "test_%02d_%s" % (index, case[0]), make_test(index, case))


class StopOnInfrastructureError(unittest.TextTestResult):
    def addError(self, test, error):
        super().addError(test, error)
        self.stop()  # Expected semantic RED failures still run all ten fixed cases.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, help="absolute task-built target/debug/kargus-oracle")
    args = parser.parse_args()
    binary = Path(args.binary)
    try:
        if (not binary.is_absolute() or binary.is_symlink() or not binary.is_file()
                or not os.access(binary, os.X_OK) or binary.name != "kargus-oracle"
                or binary.parent.name != "debug" or binary.parent.parent.name != "target"):
            raise ValueError("--binary must identify an absolute existing task-built target/debug/kargus-oracle executable; no oracle child launched")
        hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
        if hard != resource.RLIM_INFINITY and hard < FILE_LIMIT:
            raise ValueError("BLOCKED: inherited file limit below fixture requirement; no oracle child launched")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    # Scratch derives from the explicit task build path; no required hidden env or PATH lookup.
    suite_dir = tempfile.TemporaryDirectory(prefix="duration-suite-", dir=binary.parents[2], delete=False)
    DurationIntake.binary = binary
    DurationIntake.scratch = suite_dir.name
    print("DURATION_DRIVER " + json.dumps({"binary": str(binary), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
          "suite_dir": suite_dir.name, "cases": len(CASES), "deadline_seconds": DEADLINE_SECONDS,
          "retained_capture_limit": CAPTURE_LIMIT, "child_file_limit": FILE_LIMIT}), flush=True)
    try:
        result = unittest.TextTestRunner(verbosity=2, resultclass=StopOnInfrastructureError).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(DurationIntake))
        return 0 if result.wasSuccessful() else 1
    finally:
        if not DurationIntake.preserve_fixture:
            suite_dir.cleanup()
        print("DURATION_CLEANUP " + json.dumps({"suite_dir": suite_dir.name,
              "removed": not Path(suite_dir.name).exists(),
              "preserved_for_unreaped_child": DurationIntake.preserve_fixture}), flush=True)


if __name__ == "__main__":
    sys.exit(main())

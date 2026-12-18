"""Pinned, host-side registry for the executed Phase II two-kernel procedures.

This module only prepares code templates and re-runs independent packet
verifiers. It never starts, stops, or otherwise actuates a VM.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXEC = ROOT / "docs/project-state/demo-phase-2-2026-11-02/execution"
DOCS = EXEC / "D25-M2/native-registry-1"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _entry(gate: str, owner: str, source_dir: str, controller: str,
           templates: tuple[str, ...], packet: str, oracle: str,
           expected: str, timeout: int, placement: str, cleanup: str) -> dict:
    d = EXEC / owner / source_dir
    files = [d / n for n in templates]
    return {
        "gate": gate, "owner": owner, "source_dir": d,
        "controller": d / controller, "templates": files,
        "packet": EXEC / owner / packet, "oracle": EXEC / owner / oracle,
        "expected_status": expected, "timeout_seconds": timeout,
        "placement": placement, "cleanup": cleanup,
    }


PROCEDURES = {
    "D10-M2": _entry("D10/M2 baseline receipts", "D10-M2", "native-receipt-1",
        "host_receipts.py", ("host_receipts.py", "guest_stack.py", "host_support.py"),
        "native-receipt-1/result.json", "receipt-verification-1/verify.py",
        "PASS", 900, "Two existing Linux VMs: kargus-demo and kargus-vm; bidirectional signed-event receipt.",
        "Controller records both VM stops and config restoration; preserve raw packet and receipts."),
    "D11-M2": _entry("D11/M2 lost-ACK recovery", "D11-M2", "native-fault-4",
        "host_fault.py", ("host_fault.py", "restart_sender.py", "fault_bridge.py", "bridge_process.py"),
        "native-fault-4/result.json", "native4-recovery-verification-1/verify.py",
        "PASS_SCOPED_DURABLE_LOST_ACK_DELIVERY", 1200,
        "Two existing Linux VMs; drop ACK after durable receiver commit, restart sender, and verify the original request remains correctly delivered/reconciled.",
        "Controller/bridge cleanup and guest restoration are in the packet; raw ACK remains NOT_CAPTURED."),
    "D12-M2": _entry("D12/M2 remote graph projection", "D12-M2", "native-projection-2",
        "host_projection.py", ("host_projection.py", "guest_stack.py", "host_support.py"),
        "native-projection-2/result.json", "native-projection-verification-3/verify.py",
        "PASS_SCOPED_REMOTE_EXEC_PROJECTION", 900,
        "Two existing Linux VMs; original signed process event projects remote executable into a separate graph with no authority.",
        "Controller records stops and restoration. D12/M2 has a separately recorded formal pass; this scoped oracle is not phase qualification."),
}

# Frozen source and packet bindings for the reviewed controller/oracle bundles.
PINNED = {
    "D10-M2": {
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/native-receipt-1/host_receipts.py": "fdb2ae2328e482e490cec9b58a814648eb4374a319670c3c9423b37f67e7bef1",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/native-receipt-1/guest_stack.py": "b29e446be25bf6f0a53a483e42a7c26e95d40c5ae5c0c0cbe5165e4ed3669140",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/native-receipt-1/host_support.py": "3dfa21e09eacc09ad5e9c38e123d39e7b51629643c63ad6d13cca43a5dce7e44",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/receipt-verification-1/verify.py": "108fef30be5615157dfe8b97533b1b865282962e41e73933ca884541f7eccd78",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/native-receipt-1/result.json": "74a3fd7cc93fa79117a92e27c813f49c55d038e65970254f9e4fe44916e446c5",
        "testbed/phase2/guest/d04_native_stack.py": "ac141c18786ebc4346b63ca2003879f106e2c06937831f966136769390db586a",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-preflight-2/clock_probe.c": "92d79c75899dc69515a10c0d62b8ce593c9e6239ce4dc4b3227047e46e338645",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/native-build-2/artifacts.json": "acb39526944dd1feaa4e08306203f9b4144c0c9a7f8f4e9ef3aa3b8b06e6ce79",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke4-verification-2/verify.py": "a4680382590d5cf7e6a9033e410e7e1277ad6aa779228be622e10d64577292d6",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke4-verification-2/oracle.py": "5de5c381e02f1d09b1ec7c54aaa314e03573a73568565ad313521543e5abf192",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke3-startup-verification-2/verify.py": "d5da692f7d6bada82686b089b87e6afa8abae7c189aedae2ed6042a400b3b154",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-oracle-implementation-1/oracle.py": "78745b97642cc2c91fffe4b9b0f41807fd9418b45f460723d05720f79e8d4e63",
    },
    "D11-M2": {
        "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/native-fault-4/host_fault.py": "65fac5ba875575109a6a5457f3f08482d3ca06c16ab73882ad834f57979235ae",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/native-fault-4/restart_sender.py": "c736c34a1e7b4cdebe34e776ac0ec333c0c0f2f0ad8a410b66d5a4e8700bfcdf",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/native-fault-4/fault_bridge.py": "35007f8ad440a60c55e521a2444e7d37f5f99a616f52a26a8e8cb7f572e31543",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/native-fault-4/bridge_process.py": "aedfa21648888ea651b77e6d2e2d914aa4e07036329f476f294eed2bb1e0a466",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/native4-recovery-verification-1/verify.py": "9715d9f948f33fa9b6ee3057e015e052f5b0dff2c08a6c672cf9ef22e1a3dce8",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/native-fault-4/result.json": "daef5a62f865889807314c7be29eeda5d78a4d452ea3e24f443906c1edf00752",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/receipt-fault-verification-2/verify.py": "0c1283738bf1085d5552d0baeec5314c303f5b3f5dd1bb894db7996739dd4af5",
        "testbed/phase2/guest/d04_native_stack.py": "ac141c18786ebc4346b63ca2003879f106e2c06937831f966136769390db586a",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-preflight-2/clock_probe.c": "92d79c75899dc69515a10c0d62b8ce593c9e6239ce4dc4b3227047e46e338645",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/native-build-2/artifacts.json": "acb39526944dd1feaa4e08306203f9b4144c0c9a7f8f4e9ef3aa3b8b06e6ce79",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke4-verification-2/verify.py": "a4680382590d5cf7e6a9033e410e7e1277ad6aa779228be622e10d64577292d6",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke4-verification-2/oracle.py": "5de5c381e02f1d09b1ec7c54aaa314e03573a73568565ad313521543e5abf192",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke3-startup-verification-2/verify.py": "d5da692f7d6bada82686b089b87e6afa8abae7c189aedae2ed6042a400b3b154",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-oracle-implementation-1/oracle.py": "78745b97642cc2c91fffe4b9b0f41807fd9418b45f460723d05720f79e8d4e63",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/receipt-verification-1/verify.py": "108fef30be5615157dfe8b97533b1b865282962e41e73933ca884541f7eccd78",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/receipt-fault-verification-2/verify.py": "0c1283738bf1085d5552d0baeec5314c303f5b3f5dd1bb894db7996739dd4af5",
    },
    "D12-M2": {
        "docs/project-state/demo-phase-2-2026-11-02/execution/D12-M2/native-projection-2/host_projection.py": "9adf1860a9947b57796a137ba217e24c489f57d4f0e1543aff0aaa0751c72e33",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D12-M2/native-projection-2/guest_stack.py": "59c37116a51390b24936c1a18d42c7f13ae5928258c56d4ca8d7ebad008fac09",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D12-M2/native-projection-2/host_support.py": "3dfa21e09eacc09ad5e9c38e123d39e7b51629643c63ad6d13cca43a5dce7e44",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D12-M2/native-projection-verification-3/verify.py": "f915b43221f3d7b292900645c7486a83cc40e3935e9103df311113bdddbcf4eb",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D12-M2/native-projection-2/result.json": "dc6c0b4298f09077fb75e7313cd44ddbd83f799d3d6791d58763cf2eff9bdc97",
        "testbed/phase2/guest/d04_native_stack.py": "ac141c18786ebc4346b63ca2003879f106e2c06937831f966136769390db586a",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-preflight-2/clock_probe.c": "92d79c75899dc69515a10c0d62b8ce593c9e6239ce4dc4b3227047e46e338645",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D12-M2/native-build-1/artifacts.json": "b49b15868a87b79fc9f6cd7b4a2e770c4ecec54233a88f60dc682ed36e7ae7bb",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke4-verification-2/verify.py": "a4680382590d5cf7e6a9033e410e7e1277ad6aa779228be622e10d64577292d6",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke4-verification-2/oracle.py": "5de5c381e02f1d09b1ec7c54aaa314e03573a73568565ad313521543e5abf192",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-smoke3-startup-verification-2/verify.py": "d5da692f7d6bada82686b089b87e6afa8abae7c189aedae2ed6042a400b3b154",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-oracle-implementation-1/oracle.py": "78745b97642cc2c91fffe4b9b0f41807fd9418b45f460723d05720f79e8d4e63",
        "docs/project-state/demo-phase-2-2026-11-02/execution/D10-M2/receipt-verification-1/verify.py": "108fef30be5615157dfe8b97533b1b865282962e41e73933ca884541f7eccd78",
    },
}


# The retained-byte oracle imports this local BLAKE3 adapter and compiles these
# sources at runtime. Bind the actual transitive implementation for every gate.
ORACLE_HASH_INPUTS = {
    "testbed/phase2/guest/d06_reconcile.py": "50621622e092a8ab19ba267c26d682b38deef1a0ef63ce308c834494e5c1f78e",
    "testbed/phase2/native/d06_hash.c": "7a85785ac86c31fea067d7029d47cc060ee4665c3c34fdc5e4f79d79f7edd8a3",
    "services/kargus-assess/include/blake3.h": "81bbb11ad1909341565dce4914cc0e5c29718eca27e6950b28f9226a91aaf8c5",
    "services/kargus-assess/include/blake3_impl.h": "d388dca3574602c8849805ea3c8c0a12d082ac0e428756f305e111942f099af4",
    "services/kargus-assess/src/crypto/blake3.c": "0034f6011969ae524faea1f67d6f51dcd0f856d401562892e7262a5717e3ad31",
    "services/kargus-assess/src/crypto/blake3_dispatch.c": "134f21550138c0af6312925c988aeee35df287e4119e8ad1d206fccdb2238fe3",
    "services/kargus-assess/src/crypto/blake3_portable.c": "2bc25b0dad67b4329d0b49cfa075ab2b0d04e424addbddc4e9c389c52a192524",
}
for _pins in PINNED.values():
    _pins.update(ORACLE_HASH_INPUTS)


def validate(root: Path = ROOT, reports: dict[str, Path] | None = None) -> dict:
    """Validate current pinned sources/oracles and optionally actual report bindings."""
    result = {"status": "PASS_REGISTRY", "procedures": {}}
    for gate, p in PROCEDURES.items():
        rows = {}
        for relative, expected_hash in PINNED[gate].items():
            q = root / relative
            if not q.is_file() or q.stat().st_size == 0:
                raise ValueError(f"missing/empty pinned input: {q}")
            if sha(q) != expected_hash:
                raise ValueError(f"changed pinned input: {q}")
            rows[str(q.relative_to(root))] = sha(q)
        if reports and gate in reports:
            report_path = reports[gate]
            report = json.loads(report_path.read_text())
            if report.get("status") != p["expected_status"]:
                raise ValueError(f"wrong verifier status for {gate}")
            if not report.get("input_sha256") and not report.get("input_result_sha256"):
                raise ValueError(f"report has no actual input binding for {gate}")
            packet_rel = str((root / p["packet"].relative_to(ROOT)).resolve())
            expected_packet = sha(root / p["packet"].relative_to(ROOT))
            pins = report.get("input_sha256", {})
            if report.get("input_result_sha256") != expected_packet and pins.get(packet_rel) != expected_packet:
                raise ValueError(f"report packet binding changed or absent for {gate}")
            bindings = report.get("checks") or report.get("exact_bindings")
            if not isinstance(bindings, dict) or not bindings:
                raise ValueError(f"report has no nonempty independent bindings for {gate}")
            if gate in ("D10-M2", "D12-M2"):
                if set(bindings) != {"a_to_b", "b_to_a"}:
                    raise ValueError(f"missing directional event/request bindings for {gate}")
                for row in bindings.values():
                    evidence = row.get("join", row) if isinstance(row, dict) else {}
                    if not isinstance(evidence, dict) or not evidence.get("event_id") or not evidence.get("archive_request_sha256"):
                        raise ValueError(f"missing directional event/request bindings for {gate}")
            elif not {"sender_parent_id", "sender_attempt_id", "receiver_work_id"}.issubset(bindings):
                raise ValueError(f"missing durable recovery bindings for {gate}")
            if report.get("qualified") is True or report.get("whole_d12_qualified") is True:
                raise ValueError(f"overbroad qualification claim in {gate}")
            rows["report"] = str(report_path)
        result["procedures"][gate] = rows
    return result


def prepare(gate: str, destination: Path | None = None) -> Path:
    """Copy only whitelisted code into a new sibling directory; never run it."""
    p = PROCEDURES[gate]
    dest = destination or (p["source_dir"].parent / (p["source_dir"].name + "-prepared"))
    if dest.parent.resolve() != p["source_dir"].parent.resolve():
        raise ValueError("prepared controller must be a sibling under its owning Dxx-M2 directory")
    if dest.exists():
        raise FileExistsError(f"fresh destination required: {dest}")
    # Pin all inputs before copying to avoid preparing against drift.
    validate()
    dest.mkdir(parents=False)
    try:
        for src in p["templates"]:
            shutil.copyfile(src, dest / src.name)
        (dest / "PREPARED.json").write_text(json.dumps({
            "gate": gate, "source_controller_sha256": sha(p["controller"]),
            "templates": {x.name: sha(x) for x in p["templates"]},
            "registry_pins": PINNED[gate],
            "operator_command": f"python3 {dest / p['controller'].name}",
            "executed": False,
        }, indent=2, sort_keys=True) + "\n")
    except BaseException:
        shutil.rmtree(dest)
        raise
    return dest


def verify_prepared(gate: str, prepared_dir: Path, output_dir: Path) -> dict:
    """Verify a newly executed prepared controller packet; never fall back to old raw packets."""
    p = PROCEDURES[gate]
    validate()
    if prepared_dir.parent.resolve() != p["source_dir"].parent.resolve():
        raise ValueError("prepared controller is outside its owning gate directory")
    manifest_path = prepared_dir / "PREPARED.json"
    packet = prepared_dir / "result.json"
    if not manifest_path.is_file() or not packet.is_file() or packet.stat().st_size == 0:
        raise ValueError("fresh prepared result.json and PREPARED.json are required")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("gate") != gate or manifest.get("registry_pins") != PINNED[gate]:
        raise ValueError("prepared registry binding changed")
    expected_templates = {x.name: sha(x) for x in p["templates"]}
    copied_templates = {x.name: sha(prepared_dir / x.name) for x in p["templates"]}
    if manifest.get("templates") != expected_templates or copied_templates != expected_templates:
        raise ValueError("prepared controller/helper binding changed")
    packet_data = json.loads(packet.read_text())
    packet_pins = packet_data.get("input_pins", {})
    for template in p["templates"]:
        prepared_template = str((prepared_dir / template.name).resolve())
        if packet_pins.get(prepared_template) != sha(prepared_dir / template.name):
            raise ValueError(f"fresh packet is not bound to prepared template: {template.name}")
    if output_dir.exists():
        raise FileExistsError(f"fresh report directory required: {output_dir}")
    output_dir.mkdir(parents=True)
    report_path = output_dir / "oracle-report.json"
    diagnostics = {}
    if gate in ("D10-M2", "D12-M2"):
        command = [sys.executable, str(p["oracle"]), "--packet", str(packet), "--report", str(report_path)]
        proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                              timeout=p["timeout_seconds"], check=False)
        (output_dir / "oracle-stdout.txt").write_text(proc.stdout)
        (output_dir / "oracle-stderr.txt").write_text(proc.stderr)
        diagnostics = {"oracle_stdout_path": str(output_dir / "oracle-stdout.txt"),
                       "oracle_stdout_sha256": sha(output_dir / "oracle-stdout.txt"),
                       "oracle_stderr_path": str(output_dir / "oracle-stderr.txt"),
                       "oracle_stderr_sha256": sha(output_dir / "oracle-stderr.txt")}
        report = json.loads(report_path.read_text()) if report_path.is_file() else {"status": "NO_REPORT"}
        exit_code = proc.returncode
    else:
        # D11's pinned verifier has a fixed default packet; call its public
        # read-only verify(result, packet) API with this prepared packet.
        spec = importlib.util.spec_from_file_location("d25_d11_verifier", p["oracle"])
        if spec is None or spec.loader is None:
            raise ValueError("cannot load pinned D11 oracle")
        oracle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(oracle)
        report = oracle.verify(packet_data, packet)
        report["input_sha256"] = {str(packet): sha(packet), str(p["oracle"]): sha(p["oracle"])}
        with report_path.open("x") as stream:
            json.dump(report, stream, indent=2, sort_keys=True); stream.write("\n")
        exit_code = 0 if report.get("status") == p["expected_status"] else 1
    if report.get("status") != p["expected_status"] or exit_code != 0:
        final = {"status": "NOT_PASS_FRESH_PREPARED_PROCEDURE", "gate": gate,
                 "packet_sha256": sha(packet), "oracle_report": str(report_path), "exit_code": exit_code,
                 **diagnostics}
    else:
        packet_bound = (report.get("input_result_sha256") == sha(packet)
                        or report.get("input_sha256", {}).get(str(packet)) == sha(packet))
        bindings = report.get("checks") or report.get("exact_bindings") or {}
        if gate in ("D10-M2", "D12-M2"):
            valid_bindings = set(bindings) == {"a_to_b", "b_to_a"} and all(
                isinstance(row, dict) and (row.get("join", row)).get("event_id")
                and (row.get("join", row)).get("archive_request_sha256") for row in bindings.values())
        else:
            valid_bindings = {"sender_parent_id", "sender_attempt_id", "receiver_work_id"}.issubset(bindings)
        if not packet_bound:
            final = {"status": "NOT_PASS_FRESH_PREPARED_PROCEDURE", "gate": gate,
                     "reason": "oracle report does not bind the prepared packet", "packet_sha256": sha(packet)}
        elif not valid_bindings:
            final = {"status": "NOT_PASS_FRESH_PREPARED_PROCEDURE", "gate": gate,
                     "reason": "missing actual bindings", "packet_sha256": sha(packet), **diagnostics}
        else:
            final = {"status": "PASS_FRESH_PREPARED_PROCEDURE", "gate": gate,
                     "packet_sha256": sha(packet), "oracle_sha256": sha(p["oracle"]),
                     "report_sha256": sha(report_path), "report_path": str(report_path),
                     "meaningful_bindings": bindings, "artifact_paths": [str(packet), str(report_path)],
                     "expected_oracle_status": p["expected_status"], **diagnostics}
    summary = output_dir / "verification.json"
    with summary.open("x") as stream:
        json.dump(final, stream, indent=2, sort_keys=True); stream.write("\n")
    return final


def verify_recorded(output_dir: Path, gates: tuple[str, ...] = tuple(PROCEDURES)) -> dict:
    """Run the pinned independent read-only oracles against frozen packets."""
    if output_dir.exists():
        raise FileExistsError(f"fresh output directory required: {output_dir}")
    validate()
    output_dir.mkdir(parents=True)
    records = {}
    for gate in gates:
        p = PROCEDURES[gate]
        report = output_dir / f"{gate.lower()}-oracle.json"
        command = [sys.executable, str(p["oracle"]), "--report", str(report)]
        if gate != "D11-M2":
            command += ["--packet", str(p["packet"])]
        try:
            proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                                  timeout=p["timeout_seconds"], check=False)
            status = json.loads(report.read_text()).get("status") if report.is_file() else "NO_REPORT"
            records[gate] = {"exit_code": proc.returncode, "status": status,
                             "command": command, "report": str(report),
                             "stdout": proc.stdout, "stderr": proc.stderr}
        except subprocess.TimeoutExpired:
            records[gate] = {"exit_code": None, "status": "TIMEOUT", "command": command,
                             "stdout": "", "stderr": "timeout",
                             "report": str(report)}
    result = {"status": "PASS_RECORDED_NATIVE_PROCEDURES" if all(
                  row.get("exit_code") == 0 and row.get("status") == PROCEDURES[g]["expected_status"]
                  for g, row in records.items()) else "NOT_PASS_RECORDED_NATIVE_PROCEDURES",
              "procedures": {}, "qualification": "NONE; scoped procedure evidence only"}
    try:
        validate(reports={gate: Path(row["report"]) for gate, row in records.items()
                          if Path(row["report"]).is_file()})
    except (ValueError, KeyError, json.JSONDecodeError):
        result["status"] = "NOT_PASS_RECORDED_NATIVE_PROCEDURES"
    for gate, row in records.items():
        report = Path(row["report"])
        data = json.loads(report.read_text()) if report.is_file() else {}
        result["procedures"][gate] = {
            "status": row["status"], "input_sha256": sha(PROCEDURES[gate]["packet"]),
            "oracle_sha256": sha(PROCEDURES[gate]["oracle"]),
            "report_sha256": sha(report) if report.is_file() else None,
            "report_path": str(report), "meaningful_bindings": data.get("exact_bindings") or data.get("checks") or {},
            "artifact_paths": [str(PROCEDURES[gate]["packet"]), str(report)],
            "command": row["command"], "exit_code": row["exit_code"],
            "stdout": row.get("stdout", ""), "stderr": row.get("stderr", ""),
        }
    (output_dir / "verification.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("validate")
    prep = sub.add_parser("prepare"); prep.add_argument("gate", choices=PROCEDURES)
    prep.add_argument("--destination", type=Path)
    fresh = sub.add_parser("verify"); fresh.add_argument("gate", choices=PROCEDURES)
    fresh.add_argument("prepared_dir", type=Path); fresh.add_argument("output_dir", type=Path)
    ver = sub.add_parser("verify-recorded"); ver.add_argument("output_dir", type=Path)
    args = parser.parse_args(argv)
    if args.action == "validate":
        print(json.dumps(validate(), indent=2, sort_keys=True)); return 0
    if args.action == "prepare":
        print(prepare(args.gate, args.destination)); return 0
    if args.action == "verify":
        result = verify_prepared(args.gate, args.prepared_dir, args.output_dir)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["status"] == "PASS_FRESH_PREPARED_PROCEDURE" else 1
    result = verify_recorded(args.output_dir)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS_RECORDED_NATIVE_PROCEDURES" else 1


if __name__ == "__main__":
    raise SystemExit(main())

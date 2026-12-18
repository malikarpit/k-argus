"""Zero-skip host unit tests for D18/M3 target admission, fresh challenge, DPoP, and V2 audit."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from testbed.phase2.guest import d17_m3_native_runner as d17
from testbed.phase2.guest import d18_m3_native_runner as d18
from testbed.phase2.tests.test_d17_m3_native_runner import (
    MockLimaController,
    _sign_dsse,
    build_audit_v2_hex,
    build_o5_payload,
    build_pep_reply_hex,
    build_valid_enrollment_and_boots,
    make_mock_build_dir,
)


class D18M3RunnerTests(unittest.TestCase):
    def _build_capture(self, root: Path) -> Path:
        boots, enrollment, secrets = build_valid_enrollment_and_boots()
        nodes_payload = {}
        for idx, node in enumerate(d17.NODES, 1):
            cid = enrollment[node]["cgroup_id"]
            boot_id = enrollment[node]["boot_id"]
            auth_priv = secrets[node]["authority_priv"]
            pres_priv = secrets[node]["presenter_priv"]
            scenarios = {}
            pos_boot_ns = 100_000_000 + idx * 1000
            for s_idx, (scen, allowed) in enumerate(d18.EXPECTED_SCENARIO_OUTCOMES.items(), 1):
                code = sorted(allowed)[0]
                is_positive = 1 in allowed
                cap_id = f"cap-00000000-0000-4000-8000-{idx:04d}{s_idx:08d}"
                latency_ns = 120_000 + s_idx
                chal_nonce = f"{idx:02d}-{s_idx:02d}-chal-nonce".encode("ascii").ljust(16, b"x")[:16]
                o5_payload = build_o5_payload(
                    cap_id=cap_id,
                    node=node,
                    boot_id=boot_id,
                    cgroup_id=cid,
                    action_type=d17.M3_ACTION_TYPES["CgroupFreeze"],
                    challenge_nonce=chal_nonce,
                )
                o5_sig = _sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", o5_payload)
                exec_ts = 5_000_000_000 + s_idx
                dpop_sig = pres_priv.sign(d18.dpop_message(o5_payload, exec_ts))
                req_sha = hashlib.sha256(o5_payload).hexdigest()
                tx_sha = req_sha if scen not in {"missing_proof", "bad_proof"} else ("f" * 64)
                conf = 3 if is_positive else 0
                audit_hex, audit_hash = build_audit_v2_hex(
                    audit_id=f"audit-d18-{node}-{s_idx}",
                    cap_id=cap_id,
                    proposal_id=f"prop-{cap_id}",
                    outcome=code,
                    actuation_latency_ns=latency_ns,
                    pep_id=node,
                    conf_level=conf,
                )
                scen_boot_ns = pos_boot_ns if scen == "normal_positive" else (1_000_000 + s_idx * 1000)

                entry = {
                    "boottime_ns": scen_boot_ns,
                    "challenge_sha256": d17.sha256_bytes(chal_nonce),
                    "request_sha256": req_sha,
                    "transmitted_sha256": tx_sha,
                    "auth_challenge_count": 1,
                    "authority_key_id": secrets[node]["authority_key_id"],
                    "o5_payload_hex": o5_payload.hex(),
                    "o5_sig_b64": base64.b64encode(o5_sig).decode("ascii"),
                    "execution_time_ns": exec_ts,
                    "dpop_sig_hex": dpop_sig.hex(),
                    "pep_reply_hex": build_pep_reply_hex(code, conf, latency_ns),
                    "audit_record_hex": audit_hex,
                    "wire_reply_bytes_hex": "" if scen == "proposal_only" else "ok",
                    "post_freeze_readback": "1" if scen == "normal_positive" else "0",
                    "stages": {
                        "attempted": {"scenario": scen, "request_sha256": req_sha},
                        "admitted": {"outcome_code": code, "audit_hash_hex": audit_hash.hex()},
                        "applied": {"cgroup_id": cid},
                        "observed": {
                            "target_cgroup_id": cid,
                            "freeze_readback": "1" if is_positive else "0",
                            "post_freeze_readback": "0",
                        },
                        "recovered": {"freeze_readback": "0"},
                    },
                }
                if scen in {"target_move", "target_restart", "target_exit", "wrong_cgroup", "wrong_boot"}:
                    entry["post_delivery_observation"] = {
                        "freeze_state": "0",
                        "observed_cgroup_id": cid + (99 if scen == "target_move" else 0),
                        "old_pidfd_exited": scen in {"target_exit", "target_restart"},
                    }
                scenarios[scen] = entry

            action_class_proofs = {}
            for a_idx, action_name in enumerate(("CgroupFreeze", "BpfLsmBlock", "NetworkIsolate"), 1):
                a_cap = f"cap-act-{idx:02d}-{a_idx:02d}"
                a_o5 = build_o5_payload(
                    cap_id=a_cap,
                    node=node,
                    boot_id=boot_id,
                    cgroup_id=cid,
                    action_type=d17.M3_ACTION_TYPES[action_name],
                )
                a_sig = _sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", a_o5)
                action_class_proofs[action_name] = {
                    "o5_payload_hex": a_o5.hex(),
                    "o5_sig_b64": base64.b64encode(a_sig).decode("ascii"),
                    "pep_reply_hex": build_pep_reply_hex(1, 3, 95_000),
                }

            nodes_payload[node] = {
                "node_id": node,
                "action_classes_admitted": ["CgroupFreeze", "BpfLsmBlock", "NetworkIsolate"],
                "action_class_proofs": action_class_proofs,
                "scenarios": scenarios,
            }

        capture_dir = root / "capture"
        capture_dir.mkdir(parents=True, exist_ok=True)
        binding = d17.bind_phase2_lima()
        (capture_dir / "d18-m3-result.json").write_text(
            json.dumps({
                "schema": "kargus.d18.m3.native-result.v1",
                "lima_home": str(binding.lima_home),
                "cases": list(d18.REQUIRED_D18_CASES),
                "boots": boots,
                "enrollment": enrollment,
                "nodes": nodes_payload,
            })
        )
        return capture_dir

    def test_valid_10_node_d18_capture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            report = d18.verify_d18_m3_capture(capture)
            self.assertEqual(report["status"], "PASS_D18_M3_HOST_VERIFIED")
            self.assertEqual(report["nodes_verified"], 10)

    def test_rejects_bad_authority_sig_bad_dpop_audit_mismatch_and_target_move(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            raw = json.loads((capture / "d18-m3-result.json").read_text())

            # 1. Forged authority signature on normal_positive must fail DSSE verification.
            bad_auth = copy.deepcopy(raw)
            sig = bytearray(base64.b64decode(bad_auth["nodes"]["node-01"]["scenarios"]["normal_positive"]["o5_sig_b64"]))
            sig[0] ^= 0xFF
            bad_auth["nodes"]["node-01"]["scenarios"]["normal_positive"]["o5_sig_b64"] = base64.b64encode(bytes(sig)).decode("ascii")
            (capture / "d18-m3-result.json").write_text(json.dumps(bad_auth))
            with self.assertRaisesRegex(d17.RunnerError, "DSSE Ed25519"):
                d18.verify_d18_m3_capture(capture)

            # 2. Forged DPoP signature must fail.
            bad_dpop = copy.deepcopy(raw)
            dsig = bytearray.fromhex(bad_dpop["nodes"]["node-02"]["scenarios"]["normal_positive"]["dpop_sig_hex"])
            dsig[0] ^= 0x01
            bad_dpop["nodes"]["node-02"]["scenarios"]["normal_positive"]["dpop_sig_hex"] = bytes(dsig).hex()
            (capture / "d18-m3-result.json").write_text(json.dumps(bad_dpop))
            with self.assertRaisesRegex(d17.RunnerError, "DPoP Ed25519"):
                d18.verify_d18_m3_capture(capture)

            # 3. PEP latency != audit latency must fail.
            bad_lat = copy.deepcopy(raw)
            bad_lat["nodes"]["node-04"]["scenarios"]["normal_positive"]["pep_reply_hex"] = build_pep_reply_hex(1, 3, 999_999)
            (capture / "d18-m3-result.json").write_text(json.dumps(bad_lat))
            with self.assertRaisesRegex(d17.RunnerError, "latency disagrees"):
                d18.verify_d18_m3_capture(capture)

            # 4. target_move that keeps original cgroup_id must fail.
            bad_move = copy.deepcopy(raw)
            cid = bad_move["enrollment"]["node-05"]["cgroup_id"]
            bad_move["nodes"]["node-05"]["scenarios"]["target_move"]["post_delivery_observation"]["observed_cgroup_id"] = cid
            (capture / "d18-m3-result.json").write_text(json.dumps(bad_move))
            with self.assertRaisesRegex(d17.RunnerError, "target_move cgroup_id"):
                d18.verify_d18_m3_capture(capture)

    def test_activate_mocked_2vm_and_plan_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_dir = make_mock_build_dir(tmp_path / "build")
            with self.assertRaisesRegex(d17.RunnerError, "--activate"):
                d18.run_live_d18_m3(activate=False, out_dir=tmp_path / "out", build_dir=build_dir)
            fixture_cap = self._build_capture(tmp_path / "fixture")
            cap_json = json.loads((fixture_cap / "d18-m3-result.json").read_text())
            ok_lima = MockLimaController(capture_json=cap_json)
            live_out = tmp_path / "live"
            with mock.patch.object(d17, "_default_lima_exec", side_effect=ok_lima):
                rc = d18.main(["--activate", "--out-dir", str(live_out), "--build-dir", str(build_dir)])
            self.assertEqual(rc, 0)
            self.assertTrue((live_out / "d18-m3-result.json").is_file())
            self.assertEqual(ok_lima.vm_status, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})
            self.assertEqual(d18.main(["--plan", str(tmp_path / "plan")]), 0)
            self.assertTrue((tmp_path / "plan/d18-m3-plan.json").is_file())


if __name__ == "__main__":
    unittest.main()

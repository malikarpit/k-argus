"""Host-side contract tests for the D04/M2 native guest controller."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from testbed.phase2.guest import d04_native_stack as stack


class D04NativeStackContractTests(unittest.TestCase):
    @staticmethod
    def global_link_fixture():
        programs = [{"id": 33 + i, "name": f"kargus_hook_{i}", "type": "lsm"} for i in range(6)]
        links = [{"id": 3 + i, "prog_id": 33 + i, "type": "tracing"} for i in range(6)]
        return programs, links, {row["id"] for row in programs}

    def test_pinned_link_exit_255_requires_exact_global_match(self):
        programs, links, owner_ids = self.global_link_fixture()
        pinned = links[0]
        result = subprocess.CompletedProcess(["bpftool"], 255,
                                             stdout=json.dumps(pinned).encode(), stderr=b"")
        diagnostic = stack.verify_pinned_link_result(stack.PINNED_LINKS[0], result, links, owner_ids)
        self.assertTrue(diagnostic["compatibility_exit_255"])
        self.assertEqual(diagnostic["raw_exit_code"], 255)
        self.assertEqual(diagnostic["pinned_link"], pinned)

    def test_pinned_identity_with_an_explicit_error_is_refused(self):
        _, links, owner_ids = self.global_link_fixture()
        row = {**links[0], "error": "partial inspection"}
        result = subprocess.CompletedProcess(["bpftool"], 255, stdout=json.dumps(row).encode(), stderr=b"")
        with self.assertRaises(ValueError):
            stack.verify_pinned_link_result(stack.PINNED_LINKS[0], result, links, owner_ids)

    def test_distinct_pin_names_cannot_all_reference_the_same_link(self):
        programs, links, _ = self.global_link_fixture()
        with tempfile.TemporaryDirectory() as td:
            pins = Path(td)
            for name in (stack.PINNED_DENY_MAP, *stack.PINNED_LINKS):
                (pins / name).touch()
            commands = [subprocess.CompletedProcess(["bpftool", "prog"], 0, stdout=json.dumps(programs).encode(), stderr=b""),
                        subprocess.CompletedProcess(["bpftool", "link"], 0, stdout=json.dumps(links).encode(), stderr=b"")]
            commands.extend(subprocess.CompletedProcess(["bpftool", "pinned-link"], 255,
                                                        stdout=json.dumps(links[0]).encode(), stderr=b"") for _ in links)
            commands.append(subprocess.CompletedProcess(["bpftool", "map"], 0, stdout=b'{"id":77}', stderr=b""))
            with patch.object(stack, "run", side_effect=commands), self.assertRaises(ValueError):
                stack._pinned_map_inventory(pins, [])

    def test_inventory_accepts_only_global_matched_exit_255_and_separates_cleanup_identity(self):
        programs, links, _ = self.global_link_fixture()
        with tempfile.TemporaryDirectory() as td:
            pins = Path(td)
            for name in (stack.PINNED_DENY_MAP, *stack.PINNED_LINKS):
                (pins / name).touch()
            commands = [
                subprocess.CompletedProcess(["bpftool", "prog"], 0,
                                            stdout=json.dumps(programs).encode(), stderr=b""),
                subprocess.CompletedProcess(["bpftool", "link"], 0,
                                            stdout=json.dumps(links).encode(), stderr=b""),
            ]
            commands.extend(subprocess.CompletedProcess(["bpftool", "pinned-link"], 255,
                                                        stdout=json.dumps(row).encode(), stderr=b"")
                            for row in links)
            commands.append(subprocess.CompletedProcess(["bpftool", "pinned-map"], 0,
                                                        stdout=json.dumps({"id": 77}).encode(), stderr=b""))
            diagnostics = []
            with patch.object(stack, "run", side_effect=commands):
                inventory = stack._pinned_map_inventory(pins, diagnostics)
            self.assertEqual(set(inventory[0]), {"path", "id", "inode"})
            self.assertEqual(inventory[0]["id"], 77)
            self.assertEqual(len(diagnostics), 7)
            self.assertTrue(all(item["compatibility_exit_255"] for item in diagnostics[1:]))
            self.assertEqual([item["raw_exit_code"] for item in diagnostics[1:]], [255] * 6)

    def test_pinned_link_nonzero_compatibility_rejects_ambiguous_results(self):
        _, links, owner_ids = self.global_link_fixture()
        cases = [
            (dict(links[0], id=99), 255, b""),
            (dict(links[0], prog_id=99), 255, b""),
            (dict(links[0], type="tracepoint"), 255, b""),
            (dict(links[0], type="unknown"), 255, b""),
            (links[0], 255, b"warning"),
            (links[0], 1, b""),
        ]
        for row, exit_code, stderr in cases:
            result = subprocess.CompletedProcess(["bpftool"], exit_code,
                                                 stdout=json.dumps(row).encode(), stderr=stderr)
            with self.subTest(row=row, exit_code=exit_code), self.assertRaises(ValueError):
                stack.verify_pinned_link_result(stack.PINNED_LINKS[0], result, links, owner_ids)
        for stdout in (b"{malformed", b'{"error":"not pinned"}'):
            result = subprocess.CompletedProcess(["bpftool"], 255, stdout=stdout, stderr=b"")
            with self.subTest(stdout=stdout), self.assertRaises(ValueError):
                stack.verify_pinned_link_result(stack.PINNED_LINKS[0], result, links, owner_ids)

    def test_global_link_enumeration_must_succeed_and_find_exact_six_owner_links(self):
        programs, links, _ = self.global_link_fixture()
        good_programs = subprocess.CompletedProcess(["bpftool", "prog"], 0,
                                                    stdout=json.dumps(programs).encode(), stderr=b"")
        good_links = subprocess.CompletedProcess(["bpftool", "link"], 0,
                                                 stdout=json.dumps(links).encode(), stderr=b"")
        ids, actual = stack.validate_global_link_inventory(good_programs, good_links)
        self.assertEqual(len(ids), 6)
        self.assertEqual(actual, links)
        failed = subprocess.CompletedProcess(["bpftool", "link"], 1,
                                             stdout=json.dumps(links).encode(), stderr=b"enumeration failed")
        with self.assertRaises(ValueError):
            stack.validate_global_link_inventory(good_programs, failed)
        missing = subprocess.CompletedProcess(["bpftool", "link"], 0,
                                              stdout=json.dumps(links[:-1]).encode(), stderr=b"")
        with self.assertRaises(ValueError):
            stack.validate_global_link_inventory(good_programs, missing)

    def test_run_and_node_names_are_bounded_and_fixed(self):
        for run in ("../escape", "x" * 65, "bad/id", ""):
            with self.subTest(run=run), self.assertRaises(ValueError):
                stack.validate_identity(run, "a")
        for node in ("node-01", "A", "../a", ""):
            with self.subTest(node=node), self.assertRaises(ValueError):
                stack.validate_identity("a" * 32, node)
        self.assertEqual(stack.validate_identity("a" * 32, "b"), ("a" * 32, "b"))

    def test_peer_enrollment_is_public_distinct_and_exact(self):
        record = {"schema": "kargus.d04.peer.v1", "node": "b",
                  "spiffe_id": "spiffe://kargus.mesh/node/b",
                  "observer_public_key_hex": "ab" * 32}
        self.assertEqual(stack.parse_peer_enrollment(json.dumps(record), "a"), record)
        for change in ({"node": "a"}, {"spiffe_id": "spiffe://other/node/b"},
                       {"observer_public_key_hex": "ab" * 31}, {"private_key": "secret"},
                       {"extra": True}):
            invalid = dict(record); invalid.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                stack.parse_peer_enrollment(json.dumps(invalid), "a")

    def test_prepare_before_peer_exchange_can_install_public_key_once(self):
        peer = {"schema": "kargus.d04.peer.v1", "node": "b",
                "spiffe_id": "spiffe://kargus.mesh/node/b", "observer_public_key_hex": "ab" * 32}
        with tempfile.TemporaryDirectory() as td:
            enrollment = Path(td) / "enrollment"
            enrollment.mkdir()
            path = stack.install_peer_public_key(enrollment, peer)
            self.assertEqual(path.read_bytes(), bytes.fromhex(peer["observer_public_key_hex"]))
            self.assertEqual(stack.install_peer_public_key(enrollment, peer), path)
            conflicting = dict(peer, observer_public_key_hex="cd" * 32)
            with self.assertRaises(RuntimeError):
                stack.install_peer_public_key(enrollment, conflicting)

    def test_readiness_poll_persists_false_observations_before_success(self):
        now = [0.0]
        observations = []
        samples = iter((
            {"readiness": {"ready": False, "failures": ["mesh_listener_owned"]}},
            {"readiness": {"ready": True, "failures": []}},
        ))
        result, saved = stack.poll_for_readiness(
            lambda: next(samples), lambda rows: observations.append(list(rows)),
            timeout=1, interval=0.1, clock=lambda: now[0],
            sleep=lambda delay: now.__setitem__(0, now[0] + delay))
        self.assertTrue(result["readiness"]["ready"])
        self.assertEqual([len(rows) for rows in observations], [1, 2])
        self.assertEqual(len(saved), 2)
        self.assertEqual(saved[0]["readiness"]["failures"], ["mesh_listener_owned"])

    def test_prepared_pin_directory_cleanup_requires_same_empty_inode(self):
        with tempfile.TemporaryDirectory() as td:
            pins = Path(td) / "pins"
            pins.mkdir()
            inode = pins.stat().st_ino
            self.assertTrue(stack.is_empty_recorded_pin_directory(pins, inode))
            (pins / "unknown-object").write_text("preserve")
            self.assertFalse(stack.is_empty_recorded_pin_directory(pins, inode))
            self.assertTrue((pins / "unknown-object").exists())
            self.assertFalse(stack.is_empty_recorded_pin_directory(pins, inode + 1))

    def test_pin_readiness_persists_exact_bpftool_failure_output(self):
        with tempfile.TemporaryDirectory() as td:
            pins = Path(td)
            for name in (stack.PINNED_DENY_MAP, *stack.PINNED_LINKS):
                (pins / name).touch()
            programs, links, _ = self.global_link_fixture()
            fake_programs = subprocess.CompletedProcess(["bpftool", "prog"], 0,
                                                        stdout=json.dumps(programs).encode(), stderr=b"")
            fake_links = subprocess.CompletedProcess(["bpftool", "link"], 0,
                                                     stdout=json.dumps(links).encode(), stderr=b"")
            fake_pinned = subprocess.CompletedProcess(
                ["bpftool", "pinned"], 2, stdout=b"raw stdout", stderr=b"unknown pinned link")
            observations = []
            with patch.object(stack, "run", side_effect=(fake_programs, fake_links, fake_pinned)):
                with self.assertRaises(TimeoutError):
                    stack._wait_for_pin_inventory(pins, lambda rows: observations.extend(rows), timeout=0)
            failure = observations[0]["error"]
            self.assertEqual(failure["pin_name"], stack.PINNED_LINKS[0])
            self.assertEqual(failure["raw_exit_code"], 2)
            self.assertEqual(failure["raw_stdout"], "raw stdout")
            self.assertEqual(failure["raw_stderr"], "unknown pinned link")

    def test_proc_stat_parser_handles_parenthesis_in_command_name(self):
        rest = "S " + " ".join(str(i) for i in range(1, 40))
        self.assertEqual(stack.parse_start_ticks("123 (a ) tricky name) " + rest), 19)
        with self.assertRaises(ValueError):
            stack.parse_start_ticks("bad")

    def test_fixed_artifact_inventory_refuses_symlink_and_missing_binary(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in stack.REQUIRED_ARTIFACTS:
                path = root / name
                path.write_bytes(name.encode())
                if name != "probe.o":
                    path.chmod(0o755)
            inventory = stack.artifact_inventory(root)
            self.assertEqual(set(inventory), set(stack.REQUIRED_ARTIFACTS))
            (root / stack.REQUIRED_ARTIFACTS[-1]).unlink()
            (root / stack.REQUIRED_ARTIFACTS[-1]).symlink_to(root / stack.REQUIRED_ARTIFACTS[0])
            with self.assertRaises(ValueError):
                stack.artifact_inventory(root)
            (root / stack.REQUIRED_ARTIFACTS[0]).unlink()
            with self.assertRaises(ValueError):
                stack.artifact_inventory(root)

    def test_marker_log_tail_omits_partial_boundary_lines(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "log"
            path.write_bytes(b"old-complete\npartial-leading" + b"x" * stack.MAX_CAPTURE_BYTES + b"\nmarker-complete\ntrailing-partial")
            content, truncated = stack.complete_log_tail(path)
            self.assertTrue(truncated)
            self.assertEqual(content, "marker-complete\n")

    def test_zone_process_specs_keep_zone_two_unprivileged_and_no_mock(self):
        peer = {"node": "b", "spiffe_id": "spiffe://kargus.mesh/node/b",
                "observer_public_key_hex": "12" * 32}
        accounts = {name: type("Account", (), {"pw_uid": n, "pw_gid": n})()
                    for n, name in enumerate(stack.ACCOUNTS, start=400)}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bin").mkdir()
            (root / "bin/probe.o").write_bytes(b"probe")
            specs = stack.service_specs(root, "a", peer, accounts,
                                        observer_public="34" * 32, auth_public="56" * 32,
                                        presenter_public="78" * 32)
        self.assertIn("SupplementaryGroups=401", specs["obs"][1])
        self.assertIn("SupplementaryGroups=402", specs["assess"][1])
        self.assertIn("SupplementaryGroups=403", specs["auth"][1])
        self.assertNotIn("--pep-socket", specs["assess"][0])
        self.assertEqual(set(specs), {"obs", "assess", "auth", "pep", "mesh"})
        for role, (argv, properties) in specs.items():
            with self.subTest(role=role):
                self.assertNotIn("--mock", argv)
                self.assertIn("NoNewPrivileges=yes", properties)
                self.assertIn("MemoryMax=", " ".join(properties))
        self.assertIn("/bin/kargus-assess", " ".join(specs["assess"][0]))
        self.assertNotIn("CAP_", " ".join(specs["assess"][1]))
        self.assertNotIn("CAP_", " ".join(specs["auth"][1]))
        self.assertNotIn("CAP_", " ".join(specs["pep"][1]))
        self.assertIn("--allow-direct-bpf-load", specs["obs"][0])
        self.assertIn("--canonical-json", specs["obs"][0])
        self.assertIn("127.0.0.1:51820", specs["mesh"][0])

    def test_main_refuses_non_root_before_any_command(self):
        with patch.object(stack.os, "geteuid", return_value=501), \
                patch.object(stack.subprocess, "run") as run:
            with self.assertRaises(PermissionError):
                stack.require_root()
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()

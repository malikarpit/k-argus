import copy
import unittest
from exec_reconcile import MAX_RECORDS, reconcile


def anchor(pid=101):
    return {"host_boot_uuid": "boot-a", "cgroup_uuid": "123", "pidfd_birth_nsec": 123456,
            "host_pid": pid, "mnt_ns_id": 45}


def expect(pid=101, path="/usr/bin/python3"):
    return {"anchor": anchor(pid), "binary_path": path}


def observed(item, event_id="ev-1-101"):
    return {"event_id": event_id, "payload": {"Exec": copy.deepcopy(item)}}


class ReconcileTests(unittest.TestCase):
    def test_exact_pair_has_counts_without_a_pass_verdict(self):
        a, b = expect(), expect(102)
        result = reconcile([a, b], [observed(b, "ev-2-102"), observed(a)])
        self.assertEqual([result[k] for k in ("expected", "received", "matched", "missed", "extra")], [2, 2, 2, 0, 0])
        self.assertEqual(result["matched_pairs"], [{"expected_index": 0, "event_id": "ev-1-101"},
                                                   {"expected_index": 1, "event_id": "ev-2-102"}])
        self.assertEqual(result, reconcile([a, b], [observed(a), observed(b, "ev-2-102")]))
        self.assertNotIn("pass", result)
        self.assertIn("loss_accounting", result["unresolved_proof_obligations"])
        self.assertIn("provenance_and_signatures", result["unresolved_proof_obligations"])

    def test_duplicate_observation_is_extra(self):
        a = expect()
        result = reconcile([a], [observed(a), observed(a, "ev-2-101")])
        self.assertEqual((result["matched"], result["missed"], result["extra"]), (1, 0, 1))
        self.assertEqual(result, reconcile([a], [observed(a, "ev-2-101"), observed(a)]))
        self.assertEqual(result["matched_pairs"], [{"expected_index": 0, "event_id": "ev-1-101"}])
        self.assertEqual(result["matched_pairs_scope"], "CANDIDATE_ASSOCIATIONS_ONLY")

    def test_duplicate_event_id_cannot_match_two_identities(self):
        a, b = expect(), expect(102)
        for records in ([observed(a, "same"), observed(b, "same")],
                        [observed(b, "same"), observed(a, "same")],
                        [observed(a, "same"), observed(a, "same")]):
            with self.subTest(records=records), self.assertRaises(ValueError):
                reconcile([a], records)

    def test_identity_and_path_mismatches_are_missing_and_extra(self):
        a = expect()
        for field, value in [("host_boot_uuid", "boot-b"), ("cgroup_uuid", "124"),
                             ("pidfd_birth_nsec", 123457), ("host_pid", 102), ("mnt_ns_id", 46)]:
            b = copy.deepcopy(a)
            b["anchor"][field] = value
            with self.subTest(field=field):
                r = reconcile([a], [observed(b)])
                self.assertEqual((r["matched"], r["missed"], r["extra"]), (0, 1, 1))
        r = reconcile([a], [observed(expect(path="/other"))])
        self.assertEqual((r["matched"], r["missed"], r["extra"]), (0, 1, 1))

    def test_duplicate_expectation_even_with_different_path_is_refused(self):
        with self.assertRaises(ValueError):
            reconcile([expect(), expect(path="/other")], [])

    def test_missing_invalid_or_nonexec_data_is_refused(self):
        a = expect()
        bad = copy.deepcopy(a)
        del bad["anchor"]["pidfd_birth_nsec"]
        for expected, received in [([bad], []), ([a], [{"event_id": "x", "payload": {"File": {}}}]),
                                   ([a], [{"payload": {"Exec": a}}]), ([a], [observed(bad)])]:
            with self.subTest(received=received), self.assertRaises(ValueError):
                reconcile(expected, received)
        for val in [0, True, -1, 1 << 32]:
            bad = expect()
            bad["anchor"]["host_pid"] = val
            with self.subTest(pid=val), self.assertRaises(ValueError):
                reconcile([bad], [])

    def test_bounded_inputs(self):
        with self.assertRaises(ValueError):
            reconcile([expect()] * (MAX_RECORDS + 1), [])
        with self.assertRaises(ValueError):
            reconcile([], [observed(expect())] * (MAX_RECORDS + 1))
        with self.assertRaises(ValueError):
            reconcile([expect(path="x" * 4097)], [])

    def test_empty_observations_never_imply_capture_completeness(self):
        result = reconcile([expect()], [])
        self.assertEqual((result["matched"], result["missed"], result["extra"]), (0, 1, 0))
        self.assertIn("capture_completeness", result["unresolved_proof_obligations"])


if __name__ == "__main__":
    unittest.main()

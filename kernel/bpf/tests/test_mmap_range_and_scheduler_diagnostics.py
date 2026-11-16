import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[3]


class MmapRangeAndSchedulerDiagnosticContractTests(unittest.TestCase):
    def test_range_unavailable_is_a_distinct_shared_flag(self):
        header = (ROOT / "kernel/bpf/include/kargus_bpf_common.h").read_text()
        rust = (ROOT / "crates/kargus-common/src/lib.rs").read_text()
        cpp = (ROOT / "services/kargus-assess/include/kargus/assess/mmap.hpp").read_text()
        source = (ROOT / "kernel/bpf/src/kargus_lsm_exec.bpf.c").read_text()
        expected = 1 << 3
        self.assertRegex(header, r"#define KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE\s+\(1U << 3\)")
        self.assertRegex(rust, r"KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE:\s*u32\s*=\s*1 << 3")
        self.assertRegex(cpp, r"KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE\s*=\s*1U << 3")
        self.assertEqual(expected, 8)

        producer = source.split("int BPF_PROG(kargus_mmap_file", 1)[1].split(
            "/*\n * In-Kernel eBPF LSM Probe: task_alloc", 1
        )[0]
        self.assertIn("record->mmap_payload.mmap_flags |= KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE;", producer)
        self.assertNotRegex(producer, r"mmap_payload\.(?:addr|len)\s*=")

    def test_incomplete_scheduler_anchor_retains_observed_fields_then_refuses(self):
        source = (ROOT / "kernel/bpf/src/kargus_lsm_exec.bpf.c").read_text()
        helper = source.split("static __always_inline int scheduler_anchor", 1)[1].split(
            "static __always_inline int emit_scheduler_lifecycle", 1
        )[0]
        required_check = helper.index("if (!birth || !pid || !mount_ns || !cgroup_id)")
        for field in (
            "anchor->host_pid = pid;",
            "anchor->pidfd_birth_nsec = birth;",
            "anchor->mnt_ns_id = mount_ns;",
            "*(__u64 *)&anchor->cgroup_uuid[0] = cgroup_id;",
        ):
            self.assertLess(helper.index(field), required_check, field)
        self.assertIn("return 0; /* Preserve known fields for diagnostics; never invent missing identity. */", helper)
        self.assertLess(helper.index("return 0; /* Preserve known fields"), helper.index("return 1;"))


if __name__ == "__main__":
    unittest.main()

"""Compile the actual receiving call-site conversion; compare all five fields.

The declarations below are inert inputs. The conversion under test is extracted
unchanged from main.cpp so omitting boot/cgroup identity cannot pass this oracle.
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class ReceivingEvidenceAnchor(unittest.TestCase):
    def test_assessment_uses_verified_signer_not_signature_order(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'src/main.cpp').read_text()
        start = source.index('ev_view.signing_key_id =')
        end = source.index(';', start) + 1
        assignment = source[start:end]
        program = r'''
#include <string>
#include <vector>
#include <iostream>
struct Signature { std::string key_id; };
struct Evidence { std::vector<Signature> signatures; std::string verified_signer_key_id; };
struct View { std::string signing_key_id; };
int main() {
    Evidence evidence{{{"untrusted-first"}, {"verified-second"}}, "verified-second"};
    View ev_view;
ASSIGNMENT
    if (ev_view.signing_key_id != "verified-second") {
        std::cerr << "analytical signer attribution followed unverified signature order\n";
        return 1;
    }
}
'''.replace('ASSIGNMENT', assignment)
        with tempfile.TemporaryDirectory(prefix='kargus-verified-signer-') as temp:
            cpp = Path(temp) / 'signer.cpp'
            binary = Path(temp) / 'signer'
            cpp.write_text(program)
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-Wall', '-Wextra', '-Werror', str(cpp), '-o', str(binary)], check=True, capture_output=True, timeout=30)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=3)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_all_five_parts_survive_receiving_conversion(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'src/main.cpp').read_text()
        start = source.index('kargus::assess::ProcessAnchor anchor{};')
        end = source.index('std::string target_entity', start)
        conversion = source[start:end]
        program = r'''
#include "evidence_graph.hpp"
#include <charconv>
#include <string>
#include <cstdint>
#include <iostream>
struct Input {
    std::string host_boot_uuid, cgroup_uuid;
    uint64_t birth_time_ns;
    uint32_t host_pid;
    uint64_t mnt_ns_id;
};
kargus::assess::ProcessAnchor convert(const Input& exec) {
CONVERSION
    return anchor;
}
int main() {
    Input exec{"12345678-9abc-def0-1234-56789abcdef0", "18446744073709551615", 99, 42, 7};
    auto a = convert(exec);
    const std::array<uint8_t, 16> expected{0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0,0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0};
    if (a.host_boot_uuid != expected) { std::cerr << "boot identity lost\n"; return 1; }
    for (size_t i=0; i<16; ++i) {
        if (a.cgroup_uuid[i] != (i<8 ? 0xff : 0)) { std::cerr << "cgroup identity lost\n"; return 2; }
    }
    if (a.pidfd_birth_nsec!=99 || a.host_pid!=42 || a.mnt_ns_id!=7) return 3;
    exec.host_boot_uuid="22345678-9abc-def0-1234-56789abcdef0";
    if (convert(exec)==a) return 4;
    exec.host_boot_uuid="12345678-9abc-def0-1234-56789abcdef0";
    exec.cgroup_uuid="1";
    auto b=convert(exec);
    if (b==a || b.cgroup_uuid[0]!=1) return 5;
    for (size_t i=1; i<16; ++i) if (b.cgroup_uuid[i]!=0) return 6;
}
'''.replace('CONVERSION', conversion)
        with tempfile.TemporaryDirectory(prefix='kargus-evidence-anchor-') as temp:
            cpp = Path(temp) / 'anchor.cpp'
            binary = Path(temp) / 'anchor'
            cpp.write_text(program)
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-Wall', '-Wextra', '-Werror', '-I'+str(root/'include'), str(cpp), '-o', str(binary)], check=True, capture_output=True, timeout=30)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=3)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()

"""Compile the real v2 node-capacity guard with controlled dependency counts.

The graph's node-requirement calculation has a separate native component oracle.
This oracle catches the receiving call site refusing already represented entities.
It does not prove byte, edge, proof or queue reservation.
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class ReceivingCapacity(unittest.TestCase):
    def test_existing_entities_are_not_refused_for_unused_headroom(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'src/main.cpp').read_text()
        begin = source.index('auto begin_receiving=')
        reason = source.index('receipt.reason=LocalReason::ResourceLimit', begin)
        start = source.rfind('\n                            if', begin, reason)
        self.assertGreater(start, begin)
        end = source.index('}', reason) + 1
        guard = source[start:end]
        program = r'''
#include <cstddef>
#include <optional>
namespace kargus::assess { struct CausalDagEngine { static constexpr size_t MAX_NODE_CAPACITY=10000; }; }
enum class LocalReason { Invalid, ResourceLimit };
struct Receipt { LocalReason reason{LocalReason::Invalid}; };
struct Dag { size_t count; size_t node_count() const { return count; } };
struct Graph { size_t count; size_t active_node_count() const { return count; } };
struct Evidence { bool exec_payload; };
bool allow(size_t nodes, bool exec, size_t evidence_nodes, bool graph_capacity_available) {
    Dag dag{nodes}; Graph evidence_graph_value{evidence_nodes}; Graph* evidence_graph = &evidence_graph_value; Evidence evidence{exec}; Receipt receipt;
    std::optional<int> prior;
    (void)dag; (void)graph_capacity_available;
GUARD
    return true;
}
int main() {
    // Existing process/resource references need zero additional node slots.
    for (size_t count=9997;count<=10000;++count) if (!allow(count,false,0,true)) return 1;
    // A new entity without capacity must still be refused.
    if (allow(10000,false,0,false)) return 2;
    // The independent evidence arena must retain its own hard refusal.
    if (allow(9999,true,10000,true)) return 3;
    if (!allow(9999,true,9999,true)) return 4;
}
'''.replace('GUARD', guard)
        with tempfile.TemporaryDirectory(prefix='kargus-node-capacity-') as temp:
            cpp = Path(temp) / 'capacity.cpp'
            binary = Path(temp) / 'capacity'
            cpp.write_text(program)
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-Wall', '-Wextra', '-Werror', str(cpp), '-o', str(binary)], check=True, capture_output=True, timeout=30)
            result = subprocess.run([str(binary)], capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 0, 'receiving capacity decision refused an observation requiring no new node')


if __name__ == '__main__':
    unittest.main()

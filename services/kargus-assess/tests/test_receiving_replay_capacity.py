"""Compile actual receiving preflight against the real replay journal.

A previously committed identity needs no graph reservation. Full receiving state
must not change an exact retry into RESOURCE_LIMIT or consume a refused new ID.
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class ReplayAtCapacity(unittest.TestCase):
    def test_exact_retry_precedes_new_capacity_reservation(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'src/main.cpp').read_text()
        start = source.index('auto begin_receiving=')
        end = source.index('if (evidence.connect_payload.has_value())', start)
        actual = source[start:end]
        program = r'''
#include "kargus/assess/local_v2_replay.hpp"
#include "kargus/assess/local_ipc_v2.hpp"
#include <optional>
#include <span>
#include <string>
#include <iostream>
#include <filesystem>
#include <cstdlib>
namespace kargus::assess { inline std::optional<uint64_t> observation_boottime_ns() { return 1000; } }
using namespace kargus::assess;
struct Observation { uint64_t birth_time_ns=10,event_time_ns=20; std::string host_boot_uuid="12345678-1234-1234-1234-123456789abc"; bool is_exit()const{return false;} };
struct Evidence { bool exec_payload=true; std::optional<Observation> lifecycle_payload; std::string verified_signer_key_id="fixture-signer"; };
struct Graph { size_t active_node_count()const{return 10000;} };
int main(int argc, char** argv) {
 if(argc!=2)return 2;
 const auto* dir=argv[1];
 bool v2=true;int channel=0;Evidence evidence;Graph evidence_graph_value;Graph* evidence_graph=&evidence_graph_value;
 bool runtime_failed=false;
 const uint8_t frame[]{1};const auto* data=frame;const size_t len=sizeof(frame);
 std::optional<int> v1_custody_reference;
 auto admit_local_once=[](const auto&,int,std::span<const uint8_t>,const std::string&,std::optional<int>&){ std::abort();return false; };
 LocalV2Replay local_v2_replay;LocalReceipt receipt;std::optional<LocalV2Replay::Ticket> transaction;
 receipt.epoch=1;receipt.sequence=1;receipt.signer[0]=3;receipt.payload[0]=9;
 std::string error;Observation observation;
 if(!local_v2_replay.open(std::string(dir)+"/journal",observation.host_boot_uuid,100,error))return 3;
 auto seed=local_v2_replay.prepare(receipt.signer,observation.host_boot_uuid,1,1,receipt.payload,101);
 if(!seed.ticket||!local_v2_replay.commit(*seed.ticket))return 4;
ACTUAL
 if(begin_receiving(observation,false)||receipt.outcome!=LocalOutcome::AlreadyCommitted||transaction) {
   std::cerr<<"committed retry was treated as capacity refusal\n";return 5;
 }
 // A new ID must still refuse, with no new pending replay record.
 receipt=LocalReceipt{};receipt.epoch=1;receipt.sequence=2;receipt.signer[0]=3;receipt.payload[0]=9;
 if(begin_receiving(observation,false)||receipt.reason!=LocalReason::ResourceLimit||transaction||local_v2_replay.pending_count()!=0)return 6;
 auto fresh=local_v2_replay.prepare(receipt.signer,observation.host_boot_uuid,1,2,receipt.payload,1000);
 if(!fresh.ticket||fresh.status!=LocalV2Replay::Status::Prepared)return 7;
 std::filesystem::remove_all(dir);
}
'''.replace('ACTUAL', actual)
        with tempfile.TemporaryDirectory(prefix='kargus-replay-capacity-build-') as temp:
            cpp = Path(temp) / 'control.cpp'
            binary = Path(temp) / 'control'
            cpp.write_text(program)
            crypto = root / 'src/crypto'
            objects = []
            for name in ('blake3.c', 'blake3_dispatch.c', 'blake3_portable.c'):
                obj = Path(temp) / (name + '.o')
                subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-DBLAKE3_USE_NEON=0', '-DBLAKE3_NO_AVX512=1', '-DBLAKE3_NO_AVX2=1', '-DBLAKE3_NO_SSE41=1', '-DBLAKE3_NO_SSE2=1', '-I'+str(root/'include'), '-c', str(crypto/name), '-o', str(obj)], check=True, capture_output=True, timeout=30)
                objects.append(str(obj))
            compiled = subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-O2', '-Wall', '-Wextra', '-Werror', '-I'+str(root/'include'), str(cpp), str(root/'src/local_v2_replay.cpp'), *objects, '-o', str(binary)], capture_output=True, timeout=30)
            self.assertEqual(compiled.returncode, 0, compiled.stderr.decode())
            result = subprocess.run([str(binary), temp], capture_output=True, text=True, timeout=3)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()

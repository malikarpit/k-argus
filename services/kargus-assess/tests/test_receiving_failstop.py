"""Exercise the daemon's actual entry guard with a real pipelined UDS batch.

Only signature decoding is controlled here; its independent native suite covers
authentication. This oracle checks that a failed assessment cannot admit later
buffered frames through the receiving call site.
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class ReceivingFailStop(unittest.TestCase):
    def test_remaining_pipelined_frames_do_not_reach_receiving_after_failure(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'src/main.cpp').read_text()
        begin = source.index('if (channel == kargus::assess::IngressChannel::LOCAL_OBSERVATION && local_ipc_version == 2) {')
        begin = source.index('{', begin) + 1
        end = source.index('using Store = kargus::assess::ReceivingStore;', begin)
        guard = source[begin:end]
        program = r'''
#include "kargus/assess/ipc_server.hpp"
#include "blake3.h"
#include <atomic>
#include <cstring>
#include <filesystem>
#include <optional>
#include <thread>
#include <vector>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
namespace kargus::assess {
struct VerifiedStub {
    std::string payload_type{"application/vnd.kargus.local-observation.v2+proto"};
    std::string verified_signer_key_id{"enrolled-test-key"};
    std::vector<uint8_t> raw_payload;
    uint64_t producer_epoch{7}, producer_sequence{};
    const VerifiedStub& get() const { return *this; }
    bool is_local_v2() const { return payload_type == "application/vnd.kargus.local-observation.v2+proto"; }
};
struct ProtoDecoder {
    static std::optional<VerifiedStub> parse_and_verify_evidence_object(const uint8_t* p, size_t n, int) {
        if (n != 1) return std::nullopt;
        VerifiedStub result; result.raw_payload={p[0]};result.producer_sequence=p[0];return result;
    }
};
}
using namespace kargus::assess;
int main(int argc, char** argv) {
    if(argc!=2)return 1;
    const std::string path=std::string(argv[1])+"/sock";
    UdsStreamListener listener(path);listener.set_allowed_peer_uid(getuid());
    if(!listener.set_local_protocol_version(2)||!listener.start())return 2;
    std::atomic<bool> stop{false};size_t admissions=0,calls=0;bool runtime_failed=false;
    const int trusted_keys=0;
    std::thread worker([&]{while(!stop)listener.poll_and_dispatch_receipts(5,
      [&](IngressChannel, const uint8_t* data, size_t len) {
        LocalReceipt receipt;
        ++calls;
GUARD
        (void)data;(void)len;(void)trusted_keys;
        ++admissions;
        receipt.outcome=LocalOutcome::Admitted;receipt.reason=LocalReason::None;
        // The first actual receiving/assessment attempt fails after admission.
        runtime_failed=true;
        return receipt;
      });});
    int status=0;
    const int fd=::socket(AF_UNIX,SOCK_STREAM,0);
    auto receive=[&](uint8_t* p,size_t n){size_t got=0;while(got<n){auto r=::read(fd,p+got,n-got);if(r<=0)return false;got+=size_t(r);}return true;};
    sockaddr_un address{};address.sun_family=AF_UNIX;std::memcpy(address.sun_path,path.c_str(),path.size()+1);
    timeval timeout{1,0};::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    if(fd<0||::connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address)))status=3;
    const std::array<uint8_t,8> hello{'K','A','R','G',0,2,0,32};
    std::array<uint8_t,8> reply{};
    if(!status && (::send(fd,hello.data(),hello.size(),MSG_NOSIGNAL)!=8||!receive(reply.data(),reply.size())||reply!=hello))status=4;
    std::vector<uint8_t> batch;
    for(uint8_t seq=1;seq<=32;++seq)batch.insert(batch.end(),{0,0,0,1,seq});
    if(!status && ::send(fd,batch.data(),batch.size(),MSG_NOSIGNAL)!=ssize_t(batch.size()))status=5;
    ::shutdown(fd,SHUT_WR);
    for(size_t i=0;!status&&i<32;++i){
        std::array<uint8_t,local_receipt_bytes> wire{};
        if(!receive(wire.data(),wire.size())){status=6;break;}
        if(wire[4]!=uint8_t(i==0?LocalOutcome::Admitted:LocalOutcome::Unknown))status=7;
        if(i>0 && (wire[5]!=uint8_t(LocalReason::Unavailable)||wire[15]!=7||wire[23]!=i+1))status=8;
    }
    ::close(fd);stop=true;worker.join();
    if(calls!=32||admissions!=1)status=9;
    return status;
}
'''.replace('GUARD', guard)
        # Keep the canonical path below sockaddr_un's Darwin 104-byte limit.
        with tempfile.TemporaryDirectory(prefix='kargus-failstop-', dir='/private/tmp' if os.uname().sysname == 'Darwin' else '/tmp') as temp:
            cpp = Path(temp) / 'control.cpp'
            binary = Path(temp) / 'control'
            cpp.write_text(program)
            objects = []
            for name in ('blake3.c', 'blake3_dispatch.c', 'blake3_portable.c'):
                obj = Path(temp) / (name + '.o')
                compiled = subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-DBLAKE3_USE_NEON=0', '-DBLAKE3_NO_AVX512=1', '-DBLAKE3_NO_AVX2=1', '-DBLAKE3_NO_SSE41=1', '-DBLAKE3_NO_SSE2=1', '-I'+str(root/'include'), '-c', str(root/'src/crypto'/name), '-o', str(obj)], capture_output=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stderr.decode())
                objects.append(str(obj))
            compiled = subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread', '-I'+str(root/'include'), str(cpp), str(root/'src/ipc_server.cpp'), str(root/'src/mesh_ingress.cpp'), *objects, '-o', str(binary)], capture_output=True, timeout=30)
            self.assertEqual(compiled.returncode, 0, compiled.stderr.decode())
            result = subprocess.run([str(binary), str(Path(temp).resolve())], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, f'buffered admission continued after failed assessment: exit {result.returncode}, {result.stderr}')


if __name__ == '__main__':
    unittest.main()

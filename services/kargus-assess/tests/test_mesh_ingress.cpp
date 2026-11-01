// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#include "kargus/assess/mesh_ingress.hpp"
#include <cassert>
#include <iostream>
#include <vector>
using namespace kargus::assess;

int main() {
    // Same schema-derived literal as the Rust contract test; the frame is opaque
    // here. Verification and durable retention belong to the receiving store.
    std::vector<uint8_t> expected{8,2,18,32};
    expected.insert(expected.end(),32,0x11); expected.insert(expected.end(),{26,16});
    expected.insert(expected.end(),16,0x22); expected.insert(expected.end(),{32,0xac,2,42,20});
    const std::string sender="spiffe://mesh/node/a",observer="spiffe://mesh/node/b";
    expected.insert(expected.end(),sender.begin(),sender.end()); expected.insert(expected.end(),{50,20});
    expected.insert(expected.end(),observer.begin(),observer.end());
    expected.insert(expected.end(),{58,3,1,2,3,64,1,72,0});
    auto parsed=MeshIngressView::decode(expected); assert(parsed);
    assert(parsed->receiver_arrival_monotonic_ns==300);
    assert(parsed->transport_sender_spiffe_id==sender && parsed->original_observer_id==observer);
    assert(parsed->original_mesh_frame.data()==expected.data()+expected.size()-7);
    std::vector<uint8_t> encoded(expected.size(),0);size_t written=0;
    assert(parsed->encode(encoded,written) && written==expected.size() && encoded==expected);
    for(size_t n=0;n<expected.size();++n) assert(!MeshIngressView::decode(std::span(expected.data(),n)));
    auto bad=expected;bad.back()=1;assert(!MeshIngressView::decode(bad));
    bad=expected;bad[bad.size()-3]=2;assert(!MeshIngressView::decode(bad));
    bad=expected;bad.insert(bad.end(),{80,0});assert(!MeshIngressView::decode(bad));
    bad=expected;bad.insert(bad.end(),{72,0});assert(!MeshIngressView::decode(bad));
    bad=expected;bad[1]=0x82;bad.insert(bad.begin()+2,0);assert(!MeshIngressView::decode(bad));
    bad=expected;bad[1]=3;assert(!MeshIngressView::decode(bad));

    std::vector<uint8_t> full(65427,0xab);auto maximum=*parsed;maximum.original_mesh_frame=full;
    std::vector<uint8_t> bounded(65536,0);assert(maximum.encode(bounded,written));assert(written==65536);
    assert(MeshIngressView::decode(bounded)); full.push_back(0xab);maximum.original_mesh_frame=full;
    const auto before=bounded;assert(!maximum.encode(bounded,written));assert(bounded==before);

    MeshReceipt receipt;receipt.outcome=MeshReceiptOutcome::Retained;receipt.reason=MeshReceiptReason::None;
    receipt.receiver_boot_id.fill(0x22);receipt.work_identity.fill(0x11);receipt.request_digest.fill(0x33);
    const auto wire=receipt.encode();assert(wire[0]=='K'&&wire[1]=='M'&&wire[2]=='R'&&wire[3]=='2');
    assert(wire[4]==1&&wire[5]==0&&wire[6]==0&&wire[7]==0);
    auto restored=MeshReceipt::decode(wire);assert(restored);
    assert(restored->confirms_custody(*parsed,receipt.request_digest));
    auto wrong=receipt.request_digest;wrong[0]^=1;assert(!restored->confirms_custody(*parsed,wrong));
    auto other=*parsed;other.receiver_boot_id[0]^=1;assert(!restored->confirms_custody(other,receipt.request_digest));
    other=*parsed;other.work_identity[0]^=1;assert(!restored->confirms_custody(other,receipt.request_digest));
    restored->outcome=MeshReceiptOutcome::Rejected;restored->reason=MeshReceiptReason::Invalid;
    assert(!restored->confirms_custody(*parsed,receipt.request_digest));
    const std::array<uint8_t,88> zero{};assert(!MeshReceipt::decode(zero));
    for(size_t n=0;n<wire.size();++n) assert(!MeshReceipt::decode(std::span(wire.data(),n)));
    for(const auto& [offset,value]:std::array<std::pair<size_t,uint8_t>,8>{{{1,'A'},{4,0},{4,5},{5,1},{5,5},{6,1},{7,1},{56,0}}}) {
        auto invalid=wire;invalid[offset]=value;
        if(offset==56) std::fill(invalid.begin()+56,invalid.end(),0);
        assert(!MeshReceipt::decode(invalid));
    }
    std::cout<<"PASS mesh ingress exact bytes, bounds, remote-only context and custody receipt identity\n";
}

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/proto_decoder.hpp"
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/historical_verification.hpp"
#include "kargus/assess/process_lineage.hpp"
#include "kargus/assess/mesh_receiving.hpp"
#include "kargus/assess/remote_projection.hpp"
#include "blake3.h"
#include <openssl/evp.h>
#include <cassert>
#include <algorithm>
#include <array>
#include <iostream>
#include <memory>
#include <unordered_map>
#include <vector>
#include <string>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

namespace {

void encode_varint(uint64_t val, std::vector<uint8_t>& buf) {
    while (val >= 0x80) {
        buf.push_back(static_cast<uint8_t>((val & 0x7F) | 0x80));
        val >>= 7;
    }
    buf.push_back(static_cast<uint8_t>(val & 0x7F));
}

void encode_tag(uint32_t tag, uint32_t wire_type, std::vector<uint8_t>& buf) {
    encode_varint((tag << 3) | wire_type, buf);
}

void encode_string_field(uint32_t tag, const std::string& str, std::vector<uint8_t>& buf) {
    encode_tag(tag, 2, buf);
    encode_varint(str.size(), buf);
    buf.insert(buf.end(), str.begin(), str.end());
}

void encode_varint_field(uint32_t tag, uint64_t val, std::vector<uint8_t>& buf) {
    encode_tag(tag, 0, buf);
    encode_varint(val, buf);
}

std::vector<uint8_t> sign_observation_envelope(
    const std::vector<uint8_t>& payload,
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys& trusted_keys,
    const std::string& payload_type = "application/vnd.kargus.observation.v1+proto") {
    const std::array<uint8_t, 32> seed{}; // deterministic test-only seed
    using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    PkeyPtr private_key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()), EVP_PKEY_free);
    assert(private_key);
    std::array<uint8_t, 32> public_key{};
    size_t public_key_len = public_key.size();
    assert(EVP_PKEY_get_raw_public_key(private_key.get(), public_key.data(), &public_key_len) == 1);
    assert(public_key_len == public_key.size());
    (void)public_key_len;

    uint8_t digest[BLAKE3_OUT_LEN]{};
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, public_key.data(), public_key.size());
    blake3_hasher_finalize(&hasher, digest, sizeof(digest));
    static constexpr char hex[] = "0123456789abcdef";
    std::string key_id;
    for (size_t i = 0; i < 16; ++i) {
        key_id.push_back(hex[digest[i] >> 4]);
        key_id.push_back(hex[digest[i] & 0x0f]);
    }
    trusted_keys.emplace(key_id, public_key);

    const std::string pae = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                            std::to_string(payload.size()) + " " +
                            std::string(reinterpret_cast<const char*>(payload.data()), payload.size());
    MdCtxPtr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    assert(context);
    assert(EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, private_key.get()) == 1);
    std::vector<uint8_t> signature(64);
    size_t signature_len = signature.size();
    assert(EVP_DigestSign(context.get(), signature.data(), &signature_len,
                          reinterpret_cast<const uint8_t*>(pae.data()), pae.size()) == 1);
    assert(signature_len == signature.size());
    (void)signature_len;

    std::vector<uint8_t> envelope;
    encode_string_field(1, payload_type, envelope);
    encode_tag(2, 2, envelope);
    encode_varint(payload.size(), envelope);
    envelope.insert(envelope.end(), payload.begin(), payload.end());
    std::vector<uint8_t> signature_entry;
    encode_string_field(1, key_id, signature_entry);
    encode_tag(2, 2, signature_entry);
    encode_varint(signature.size(), signature_entry);
    signature_entry.insert(signature_entry.end(), signature.begin(), signature.end());
    encode_tag(3, 2, envelope);
    encode_varint(signature_entry.size(), envelope);
    envelope.insert(envelope.end(), signature_entry.begin(), signature_entry.end());
    return envelope;
}

void test_reject_legacy_process_exec_payload() {
    std::cout << "[TEST] Running test_reject_legacy_process_exec_payload...\n";

    // Build ProcessExecPayload bytes
    std::vector<uint8_t> exec_bytes;
    encode_string_field(1, "boot-uuid-1111", exec_bytes);
    encode_string_field(2, "cgroup-uuid-2222", exec_bytes);
    encode_varint_field(3, 1000000ULL, exec_bytes); // birth_time_ns
    encode_varint_field(4, 4242, exec_bytes);        // host_pid
    encode_varint_field(5, 4026531840ULL, exec_bytes); // mnt_ns_id
    encode_varint_field(6, 1000, exec_bytes);        // uid
    encode_varint_field(7, 1000, exec_bytes);        // gid
    encode_string_field(8, "/usr/bin/curl", exec_bytes);
    encode_string_field(9, "curl", exec_bytes);

    // Build EvidenceObject bytes
    std::vector<uint8_t> evidence_bytes;
    encode_string_field(1, "application/vnd.kargus.process_exec.v1+proto", evidence_bytes);

    // Tag 2: payload (bytes)
    encode_tag(2, 2, evidence_bytes);
    encode_varint(exec_bytes.size(), evidence_bytes);
    evidence_bytes.insert(evidence_bytes.end(), exec_bytes.begin(), exec_bytes.end());

    // Tag 3: SignatureEntry
    std::vector<uint8_t> sig_bytes;
    encode_string_field(1, "0123456789abcdef0123456789abcdef", sig_bytes);
    encode_tag(2, 2, sig_bytes);
    std::vector<uint8_t> raw_sig(64, 0xAA);
    encode_varint(raw_sig.size(), sig_bytes);
    sig_bytes.insert(sig_bytes.end(), raw_sig.begin(), raw_sig.end());

    encode_tag(3, 2, evidence_bytes);
    encode_varint(sig_bytes.size(), evidence_bytes);
    evidence_bytes.insert(evidence_bytes.end(), sig_bytes.begin(), sig_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys no_trusted_keys;
    auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_bytes.data(), evidence_bytes.size(), no_trusted_keys);
    assert(!result.has_value());
    std::cout << "  ✔ PASS: legacy unanchored payload rejected.\n";
}

void test_origin_observation_envelope_v2() {
    using Bytes = std::vector<uint8_t>;
    constexpr const char* boot = "123e4567-e89b-12d3-a456-426614174000";
    constexpr const char* mime = "application/vnd.kargus.observation.v2+proto";
    auto field = [](uint32_t tag, const Bytes& value, Bytes& out) {
        encode_tag(tag, 2, out);
        encode_varint(value.size(), out);
        out.insert(out.end(), value.begin(), value.end());
    };
    auto observation = [&]() {
        Bytes anchor;
        encode_string_field(1, boot, anchor);
        encode_string_field(2, "42", anchor);
        encode_varint_field(3, 100, anchor);
        encode_varint_field(4, 42, anchor);
        encode_varint_field(5, 4026531840ULL, anchor);
        Bytes event;
        field(1, anchor, event);
        encode_string_field(2, "/usr/bin/fixture", event);
        Bytes temporal;
        encode_varint_field(1, 1'000'000, temporal);
        encode_varint_field(2, 1'100'000, temporal);
        encode_varint_field(3, 1'150'000, temporal);
        encode_varint_field(4, 1'200'000, temporal);
        encode_varint_field(5, 12'000'000, temporal);
        Bytes out;
        encode_string_field(1, "origin-v2-fixture", out);
        field(2, temporal, out);
        encode_varint_field(3, 1, out);
        encode_varint_field(4, 1, out);
        field(5, event, out);
        return out;
    };
    auto wrapper = [&](const Bytes& inner, uint32_t encoding = 1,
                       uint32_t domain = 2, const std::string& boot_id = "123e4567-e89b-12d3-a456-426614174000",
                       uint64_t sample_origin = 2'000'000,
                       uint64_t sample_utc = 100'000'000,
                       uint64_t valid_until = 110'000'000,
                       uint64_t uncertainty = 1'000'000,
                       uint64_t span = 500'000) {
        Bytes timing;
        encode_string_field(1, boot_id, timing);
        encode_varint_field(2, domain, timing);
        encode_varint_field(3, sample_origin, timing);
        encode_varint_field(4, sample_utc, timing);
        encode_varint_field(5, uncertainty, timing);
        encode_varint_field(6, span, timing);
        encode_varint_field(7, valid_until, timing);
        encode_varint_field(8, 1, timing);
        Bytes out;
        encode_varint_field(1, 2, out);
        encode_varint_field(2, encoding, out);
        field(3, inner, out);
        field(4, timing, out);
        return out;
    };
    auto decode = [&](const Bytes& wrapped, const std::string& type = "application/vnd.kargus.observation.v2+proto",
                      kargus::assess::EvidenceVerificationFailure* failure = nullptr) {
        kargus::assess::ProtoDecoder::TrustedEvidenceKeys keys;
        const auto frame = sign_observation_envelope(wrapped, keys, type);
        kargus::assess::EvidenceVerificationFailure local_failure;
        auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            frame.data(), frame.size(), keys, local_failure);
        if (failure) *failure = local_failure;
        return result;
    };

    const Bytes inner = observation();
    const Bytes valid = wrapper(inner);
    const auto parsed = decode(valid);
    assert(parsed);
    assert(parsed->get().raw_payload == valid);
    assert(parsed->get().payload_type == mime);
    assert(!parsed->get().is_local_v2());
    assert(parsed->get().has_local_boottime_binding());
    const auto inner_view = parsed->get().original_observation_bytes();
    assert(inner_view.size() == inner.size());
    assert(std::equal(inner_view.begin(), inner_view.end(), inner.begin(), inner.end()));
    assert(parsed->get().exec_payload && parsed->get().exec_payload->host_boot_uuid == boot);

    Bytes local_v2;
    field(1, inner, local_v2);
    encode_varint_field(2, 7, local_v2);
    encode_varint_field(3, 1, local_v2);
    encode_varint_field(4, 1, local_v2);
    encode_varint_field(5, 1, local_v2);
    const auto local_wrapped = wrapper(local_v2, 3);
    const auto local_parsed = decode(local_wrapped);
    assert(local_parsed && local_parsed->get().is_local_v2() &&
           local_parsed->get().has_local_boottime_binding());
    assert(local_parsed->get().producer_epoch == 7 && local_parsed->get().producer_sequence == 1);
    assert(local_parsed->get().clock_domain == 1 && local_parsed->get().entry_kind == 1);
    assert(local_parsed->get().original_observation_bytes().size() == local_v2.size());

    // Wrapper timing is signed metadata, not authority: reject mismatched
    // process identity, unsupported local domain, and inconsistent expiry.
    assert(!decode(wrapper(inner, 1, 2, "123e4567-e89b-12d3-a456-426614174001")));
    const auto monotonic_v1 = decode(wrapper(inner, 1, 1));
    assert(monotonic_v1 && monotonic_v1->get().observation_envelope_v2->timing.origin_clock_domain == 1);
    assert(!monotonic_v1->get().has_local_boottime_binding());
    assert(!decode(wrapper(inner, 1, 2, boot, 2'000'000, 100'000'000, 110'000'000, 50'000'001)));
    assert(!decode(wrapper(inner, 1, 2, boot, 1'000'000, 100'000'000, 110'000'000)));
    assert(!decode(wrapper(inner, 1, 2, boot, 2'000'000, 100'000'000, 109'900'000)));
    assert(!decode(wrapper(inner, 1, 2, boot, 10'000'000'000'000'000'000ULL)));
    assert(!decode(wrapper(inner, 1, 2, boot, 2'000'000, 100'000'000, 110'000'000,
                           1'000'000, 2'000'001)));
    assert(!decode(wrapper(inner, 3, 1)));
    assert(!decode(wrapper(inner, 2)));
    assert(!decode(wrapper(inner, 4)));

    // The same supported encoding and test observation under an unknown schema
    // version must fail as invalid even when the envelope is signed correctly.
    Bytes unknown_schema = valid;
    assert(unknown_schema.size() >= 2 && unknown_schema[0] == 0x08 && unknown_schema[1] == 2);
    unknown_schema[1] = 3;
    kargus::assess::EvidenceVerificationFailure version_failure;
    assert(!decode(unknown_schema, mime, &version_failure));
    assert(version_failure == kargus::assess::EvidenceVerificationFailure::Invalid);
    assert(decode(valid));

    // Invalid signed wrapper data is rejected; an unsigned/tampered wrapper
    // fails DSSE authentication before its wrapper semantics are observable.
    Bytes duplicate = valid;
    encode_varint_field(1, 2, duplicate);
    assert(!decode(duplicate));
    Bytes reordered;
    field(3, inner, reordered);
    encode_varint_field(1, 2, reordered);
    encode_varint_field(2, 1, reordered);
    Bytes reordered_timing;
    encode_string_field(1, boot, reordered_timing);
    encode_varint_field(2, 2, reordered_timing);
    encode_varint_field(3, 2'000'000, reordered_timing);
    encode_varint_field(4, 100'000'000, reordered_timing);
    encode_varint_field(5, 1'000'000, reordered_timing);
    encode_varint_field(6, 500'000, reordered_timing);
    encode_varint_field(7, 110'000'000, reordered_timing);
    encode_varint_field(8, 1, reordered_timing);
    field(4, reordered_timing, reordered);
    assert(!decode(reordered));
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys keys;
    const auto signed_valid = sign_observation_envelope(valid, keys, mime);
    Bytes tampered_frame = signed_valid;
    const auto payload_at = std::search(tampered_frame.begin(), tampered_frame.end(),
        valid.begin(), valid.end());
    assert(payload_at != tampered_frame.end());
    *(payload_at + 2) ^= 1;
    kargus::assess::EvidenceVerificationFailure failure;
    auto tampered = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        tampered_frame.data(), tampered_frame.size(), keys, failure);
    assert(!tampered && failure == kargus::assess::EvidenceVerificationFailure::Unauthenticated);

    const Bytes remote_monotonic_wrapper = wrapper(inner, 1, 1);
    const auto signed_outer = sign_observation_envelope(remote_monotonic_wrapper, keys, mime);
    kargus::assess::RemoteEvidenceEnrollment enrollment;
    enrollment.keys = keys;
    const std::string peer = "spiffe://mesh/node/a";
    const std::string observer = "spiffe://mesh/node/b";
    for (const auto& [id, key] : keys) {
        (void)key;
        enrollment.sources.emplace(id, observer);
    }
    Bytes mesh_header;
    encode_string_field(1, "00000000-0000-4000-8000-000000000001", mesh_header);
    encode_string_field(2, peer, mesh_header);
    encode_string_field(3, "spiffe://mesh/node/c", mesh_header);
    encode_varint_field(4, 1, mesh_header);
    encode_varint_field(5, 7, mesh_header);
    encode_varint_field(6, 12'345'678, mesh_header);
    Bytes digest(32);
    blake3_hasher payload_hasher;
    blake3_hasher_init(&payload_hasher);
    blake3_hasher_update(&payload_hasher, remote_monotonic_wrapper.data(), remote_monotonic_wrapper.size());
    blake3_hasher_finalize(&payload_hasher, digest.data(), digest.size());
    Bytes mesh_frame;
    field(1, mesh_header, mesh_frame);
    field(2, signed_outer, mesh_frame);
    field(3, digest, mesh_frame);
    kargus::assess::MeshIngressView request;
    request.receiver_boot_id.fill(0x22);
    request.receiver_arrival_monotonic_ns = 300;
    request.transport_sender_spiffe_id = peer;
    request.original_observer_id = observer;
    request.original_mesh_frame = mesh_frame;
    constexpr char work_domain[] = "mesh inbound work exact frame v1\0";
    blake3_hasher work_hasher;
    blake3_hasher_init(&work_hasher);
    blake3_hasher_update(&work_hasher, work_domain, sizeof(work_domain) - 1);
    std::array<uint8_t, 8> peer_size{};
    for (size_t i = 0; i < peer_size.size(); ++i)
        peer_size[i] = static_cast<uint8_t>(peer.size() >> (8 * i));
    blake3_hasher_update(&work_hasher, peer_size.data(), peer_size.size());
    blake3_hasher_update(&work_hasher, peer.data(), peer.size());
    blake3_hasher_update(&work_hasher, mesh_frame.data(), mesh_frame.size());
    blake3_hasher_finalize(&work_hasher, request.work_identity.data(), request.work_identity.size());
    Bytes remote_body(*request.encoded_size());
    size_t remote_body_written = 0;
    assert(request.encode(remote_body, remote_body_written));
    auto remote = kargus::assess::ProtoDecoder::parse_and_verify_mesh_ingress(
        remote_body, enrollment, failure);
    assert(remote && !remote->grants_local_action_authority());
    assert(remote->evidence().get().raw_payload == remote_monotonic_wrapper);
    assert(remote->evidence().get().observation_envelope_v2->timing.origin_clock_domain == 1);

    // The graph gets original signed origin coordinates even when receiver boot time
    // is entirely different; custody duplicates must revalidate current enrollment.
    char projection_dir[]="/tmp/kargus-remote-projection-XXXXXX";
    assert(::mkdtemp(projection_dir));
    kargus::assess::MeshReceipt receipt;
    receipt.outcome=kargus::assess::MeshReceiptOutcome::Retained;
    receipt.reason=kargus::assess::MeshReceiptReason::None;
    receipt.receiver_boot_id=request.receiver_boot_id;
    receipt.work_identity=request.work_identity;
    blake3_hasher request_hash;blake3_hasher_init(&request_hash);
    blake3_hasher_update(&request_hash,remote_body.data(),remote_body.size());
    blake3_hasher_finalize(&request_hash,receipt.request_digest.data(),receipt.request_digest.size());
    {
        kargus::assess::RemoteProjectionOwner owner(std::filesystem::canonical(projection_dir).string(),request.receiver_boot_id);
        kargus::assess::RemoteClockSample clock{1'000'000'000,900'000'000,101'000'000,10,10,true};
        assert(owner.project(remote_body,enrollment,receipt,clock)==kargus::assess::RemoteProjectionStatus::Projected);
        assert(owner.graph(boot) && owner.graph(boot)->node_count() > 0);
        assert(owner.references().size()==1 && owner.references()[0].work==request.work_identity);
        assert(owner.references()[0].event_id=="origin-v2-fixture");
        assert(owner.project(remote_body,{},receipt,clock)==kargus::assess::RemoteProjectionStatus::Invalid);
        assert(owner.project(remote_body,enrollment,receipt,clock)==kargus::assess::RemoteProjectionStatus::Duplicate);
        assert(owner.write_checkpoints(std::filesystem::canonical(projection_dir).string()));
        clock.boottime_ns++;clock.monotonic_ns++;clock.utc_ns--;
        assert(owner.project(remote_body,enrollment,receipt,clock)==kargus::assess::RemoteProjectionStatus::Ineligible);
    }
    {
        const auto directory=std::filesystem::canonical(projection_dir).string();
        kargus::assess::RemoteProjectionOwner restarted(directory,request.receiver_boot_id);
        kargus::assess::RemoteClockSample clock{1'000'000'002,900'000'002,101'000'002,10,10,true};
        assert(restarted.project(remote_body,enrollment,receipt,clock)==kargus::assess::RemoteProjectionStatus::Ineligible);
        const auto old_path=directory+"/remote-leases-"+std::string(32,'2')+".archive";
        auto read_archive=[&] { std::ifstream input(old_path,std::ios::binary);
            assert(input); return std::vector<char>(std::istreambuf_iterator<char>(input),{}); };
        const auto old_archive=read_archive();
        auto new_boot=request.receiver_boot_id;new_boot[0]++;
        kargus::assess::RemoteProjectionOwner rebooted(directory,new_boot);
        assert(rebooted.project(remote_body,enrollment,receipt,clock)==kargus::assess::RemoteProjectionStatus::Invalid);
        request.receiver_boot_id=new_boot;
        Bytes new_body(*request.encoded_size());size_t new_size=0;
        assert(request.encode(new_body,new_size));
        auto new_receipt=receipt;new_receipt.receiver_boot_id=new_boot;
        blake3_hasher new_hash;blake3_hasher_init(&new_hash);
        blake3_hasher_update(&new_hash,new_body.data(),new_body.size());
        blake3_hasher_finalize(&new_hash,new_receipt.request_digest.data(),new_receipt.request_digest.size());
        assert(rebooted.project(new_body,enrollment,receipt,clock)==kargus::assess::RemoteProjectionStatus::Invalid);
        assert(rebooted.project(new_body,enrollment,new_receipt,clock)==kargus::assess::RemoteProjectionStatus::Projected);
        assert(rebooted.graph(boot) && rebooted.graph(boot)->node_count()>0);
        assert(read_archive()==old_archive);
    }
    std::filesystem::remove_all(projection_dir);

    std::cout << "[TEST] PASS origin-signed ObservationEnvelopeV2 parsing and custody\n";
}

void test_parse_observation_event_payload() {
    std::cout << "[TEST] Running test_parse_observation_event_payload...\n";

    // Build ProcessAnchor bytes
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", anchor_bytes);
    encode_string_field(2, "12345", anchor_bytes);
    encode_varint_field(3, 5000000ULL, anchor_bytes); // pidfd_birth_nsec
    encode_varint_field(4, 1, anchor_bytes);           // host_pid (systemd/init)
    encode_varint_field(5, 4026531840ULL, anchor_bytes);

    // Build ProcessExecutionEvent bytes
    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
    encode_string_field(2, "/sbin/init", exec_event_bytes);

    // Build ObservationEvent bytes
    std::vector<uint8_t> obs_bytes;
    encode_string_field(1, "evt-001", obs_bytes);
    encode_tag(2, 2, obs_bytes); // complete five-point temporal coordinate
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000ULL, temporal_bytes);
    encode_varint_field(2, 1000000ULL, temporal_bytes);
    encode_varint_field(3, 1100000ULL, temporal_bytes);
    encode_varint_field(4, 1200000ULL, temporal_bytes);
    encode_varint_field(5, 12000000ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_bytes); // SYSCALL_TYPE_BPRM_EXEC
    encode_varint_field(4, 1, obs_bytes); // kernel_sequence
    encode_tag(5, 2, obs_bytes); // exec
    encode_varint(exec_event_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), exec_event_bytes.begin(), exec_event_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto evidence_bytes = sign_observation_envelope(obs_bytes, trusted_keys);
    // Local v2 signs mandatory producer/clock context in a distinct payload type.
    std::vector<uint8_t> local_v2;
    encode_tag(1,2,local_v2);encode_varint(obs_bytes.size(),local_v2);
    local_v2.insert(local_v2.end(),obs_bytes.begin(),obs_bytes.end());
    encode_varint_field(2,7,local_v2);encode_varint_field(3,1,local_v2);
    encode_varint_field(4,1,local_v2);encode_varint_field(5,1,local_v2);
    const std::string v2_type="application/vnd.kargus.local-observation.v2+proto";
    auto v2_frame=sign_observation_envelope(local_v2,trusted_keys,v2_type);
    auto v2_result=kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(v2_frame.data(),v2_frame.size(),trusted_keys);
    assert(v2_result.has_value());
    assert(v2_result->get().producer_epoch==7&&v2_result->get().producer_sequence==1);
    assert(v2_result->get().clock_domain==1&&v2_result->get().entry_kind==1);
    assert(!v2_result->get().verified_signer_key_id.empty());
    // Mesh ingress keeps the authenticated gateway context distinct from the
    // signed target observation. Forwarding does not relabel it as local.
    {
    using Enrollment=kargus::assess::RemoteEvidenceEnrollment;
    Enrollment remote_keys;
    remote_keys.keys=trusted_keys;
    const std::string peer="spiffe://mesh/node/a",observer="spiffe://mesh/node/b";
    for(const auto& [id,key]:trusted_keys) { (void)key;remote_keys.sources.emplace(id,observer); }
    auto field=[](uint32_t number,const std::vector<uint8_t>& bytes,std::vector<uint8_t>& output) {
        encode_tag(number,2,output);encode_varint(bytes.size(),output);output.insert(output.end(),bytes.begin(),bytes.end());
    };
    auto mesh=[&](const std::vector<uint8_t>& envelope) {
        std::vector<uint8_t> header;
        encode_string_field(1,"00000000-0000-4000-8000-000000000001",header);
        encode_string_field(2,peer,header);encode_string_field(3,"spiffe://mesh/node/c",header);
        encode_varint_field(4,1,header);encode_varint_field(5,7,header);encode_varint_field(6,12345678,header);
        std::vector<uint8_t> frame;field(1,header,frame);field(2,envelope,frame);
        std::vector<uint8_t> digest(32);blake3_hasher h;blake3_hasher_init(&h);
        blake3_hasher_update(&h,obs_bytes.data(),obs_bytes.size());blake3_hasher_finalize(&h,digest.data(),digest.size());
        field(3,digest,frame);return frame;
    };
    auto mesh_frame=mesh(evidence_bytes);
    auto context=[&](const std::vector<uint8_t>& frame) {
        kargus::assess::MeshIngressView request;
        request.receiver_boot_id.fill(0x22);request.receiver_arrival_monotonic_ns=300;
        request.transport_sender_spiffe_id=peer;request.original_observer_id=observer;request.original_mesh_frame=frame;
        constexpr char domain[]="mesh inbound work exact frame v1\0";
        blake3_hasher h;blake3_hasher_init(&h);blake3_hasher_update(&h,domain,sizeof(domain)-1);
        std::array<uint8_t,8> length{};for(size_t i=0;i<8;++i) length[i]=static_cast<uint8_t>(peer.size()>>(8*i));
        blake3_hasher_update(&h,length.data(),length.size());blake3_hasher_update(&h,peer.data(),peer.size());
        blake3_hasher_update(&h,frame.data(),frame.size());blake3_hasher_finalize(&h,request.work_identity.data(),32);
        std::vector<uint8_t> body(*request.encoded_size());size_t written=0;assert(request.encode(body,written));return body;
    };
    auto remote_body=context(mesh_frame);
    kargus::assess::EvidenceVerificationFailure remote_failure;
    auto remote=kargus::assess::ProtoDecoder::parse_and_verify_mesh_ingress(remote_body,remote_keys,remote_failure);
    assert(remote && !remote->grants_local_action_authority());
    assert(remote->context().original_observer_id==observer && remote->context().transport_sender_spiffe_id==peer);
    assert(remote->request_bytes().data()==remote_body.data());
    assert(remote->evidence().get().raw_payload==obs_bytes);
    auto wrong_source=remote_keys;wrong_source.sources.begin()->second=peer;
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_mesh_ingress(remote_body,wrong_source,remote_failure));
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_mesh_ingress(remote_body,Enrollment{},remote_failure));
    auto forged=evidence_bytes;forged.back()^=1;
    auto forged_mesh=mesh(forged);auto forged_body=context(forged_mesh);
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_mesh_ingress(forged_body,remote_keys,remote_failure));
    assert(remote_failure==kargus::assess::EvidenceVerificationFailure::Unauthenticated);
    char root_pattern[]="/tmp/kargus-mesh-custody-XXXXXX";
    const auto root=::mkdtemp(root_pattern);assert(root);
    using MeshStore=kargus::assess::MeshReceivingStore;
    MeshStore::Config store_config{{std::filesystem::canonical(root).string()+"/archive",1<<20,1,65536},{}};
    store_config.receiver_boot_id.fill(0x22);
    {
        MeshStore store(store_config);assert(store.status()==MeshStore::Status::Ready);
        auto receipt=store.receive(remote_body,remote_keys,{1000,1000});
        assert(receipt.outcome==kargus::assess::MeshReceiptOutcome::Retained);
        assert(receipt.reason==kargus::assess::MeshReceiptReason::None);
        std::vector<uint8_t> retained(65536);size_t retained_size=0;
        assert(store.read(remote->context().work_identity,retained,retained_size)==kargus::assess::EvidenceArchive::Status::kOk);
        retained.resize(retained_size);assert(retained==remote_body);
        assert(store.retained_count()==1);
        // Historical custody survives key revocation, without new admission,
        // assessment, authority or another archive allocation.
        auto duplicate=store.receive(remote_body,Enrollment{},{1001,1001});
        assert(duplicate.outcome==kargus::assess::MeshReceiptOutcome::AlreadyRetained);
        assert(store.retained_count()==1);
        auto forged_receipt=store.receive(forged_body,remote_keys,{1002,1002});
        assert(forged_receipt.outcome==kargus::assess::MeshReceiptOutcome::Rejected);
        assert(forged_receipt.reason==kargus::assess::MeshReceiptReason::Unauthenticated);
        auto second_frame=mesh_frame;encode_string_field(4,"another-transport-attempt",second_frame);
        auto second_body=context(second_frame);
        auto full=store.receive(second_body,remote_keys,{1003,1003});
        assert(full.outcome==kargus::assess::MeshReceiptOutcome::Rejected);
        assert(full.reason==kargus::assess::MeshReceiptReason::ResourceLimit);
    }
    {
        MeshStore recovered(store_config);assert(recovered.status()==MeshStore::Status::Ready);
        const auto duplicate=recovered.receive(remote_body,Enrollment{},{1004,1004});
        assert(duplicate.outcome==kargus::assess::MeshReceiptOutcome::AlreadyRetained);
        assert(recovered.retained_count()==1);
        auto changed=remote_body;changed.back()=1;
        assert(recovered.receive(changed,remote_keys,{1005,1005}).outcome==kargus::assess::MeshReceiptOutcome::Rejected);
    }
    // Persistent history spans boots while one aggregate disk budget remains
    // binding. Budget exhaustion preserves the historical file for migration.
    const auto directory=std::filesystem::canonical(root)/"state";
    assert(std::filesystem::create_directory(directory));assert(::chmod(directory.c_str(),0700)==0);
    const auto empty_config=MeshStore::directory_config(directory.string(),store_config.receiver_boot_id);
    assert(empty_config&&empty_config->archive.byte_capacity==16*1024*1024);
    const auto historical_file=directory/("mesh-"+std::string(32,'1')+".archive");
    {std::ofstream file(historical_file);file.put('\0');}assert(::chmod(historical_file.c_str(),0600)==0);
    std::filesystem::resize_file(historical_file,1024*1024);
    const auto bounded_config=MeshStore::directory_config(directory.string(),store_config.receiver_boot_id);
    assert(bounded_config&&bounded_config->archive.byte_capacity==15*1024*1024);
    std::filesystem::resize_file(historical_file,16*1024*1024);
    assert(!MeshStore::directory_config(directory.string(),store_config.receiver_boot_id));
    assert(std::filesystem::file_size(historical_file)==16*1024*1024);
    std::filesystem::remove_all(root);
    }
    // A retained public verification key is distinct from current enrollment.
    using Catalog = kargus::assess::HistoricalVerificationCatalog;
    Catalog::Config historical_config{};
    historical_config.boot[0] = 7;
    historical_config.domain_capacity = 32;
    historical_config.key_id_byte_capacity = 1024;
    Catalog historical(historical_config);
    Catalog::Digest policy{}; policy[0] = 1;
    const auto signer = v2_result->get().verified_signer_key_id;
    const auto public_key = trusted_keys.at(signer);
    assert(historical.remember(signer, public_key, policy, 100) == Catalog::Status::Ok);
    const kargus::assess::ProtoDecoder::TrustedEvidenceKeys revoked;
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        v2_frame.data(), v2_frame.size(), revoked));
    auto archived = historical.verify_archived(v2_frame, signer);
    assert(archived && archived->get().raw_payload == v2_result->get().raw_payload);
    assert(archived->get().verified_signer_key_id == signer && revoked.empty());
    auto changed_public_key = public_key; changed_public_key[0] ^= 1;
    assert(historical.remember(signer, changed_public_key, policy, 101) == Catalog::Status::Conflict);
    assert(!historical.verify_archived(v2_frame, "unknown-historical-signer"));
    auto damaged_archive = v2_frame; damaged_archive.back() ^= 1;
    assert(!historical.verify_archived(damaged_archive, signer));
    assert(kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        v2_frame.data(), v2_frame.size(), trusted_keys));
    // An unenrolled signature may precede the actual verified signature. Neither
    // replay nor analytical attribution may treat that first entry as origin.
    std::vector<uint8_t> unknown_signature;
    const std::string unknown_key(32, 'f');
    assert(trusted_keys.find(unknown_key) == trusted_keys.end());
    encode_string_field(1, unknown_key, unknown_signature);
    encode_tag(2, 2, unknown_signature);
    encode_varint(64, unknown_signature);
    unknown_signature.insert(unknown_signature.end(), 64, 0xaa);
    std::vector<uint8_t> multiple_signatures;
    encode_tag(3, 2, multiple_signatures);
    encode_varint(unknown_signature.size(), multiple_signatures);
    multiple_signatures.insert(multiple_signatures.end(), unknown_signature.begin(), unknown_signature.end());
    multiple_signatures.insert(multiple_signatures.end(), v2_frame.begin(), v2_frame.end());
    auto multiple = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        multiple_signatures.data(), multiple_signatures.size(), trusted_keys);
    assert(multiple.has_value());
    assert(multiple->get().signatures.front().key_id == unknown_key);
    assert(multiple->get().verified_signer_key_id == v2_result->get().verified_signer_key_id);
    assert(multiple->get().verified_signer_key_id != unknown_key);
    using Failure = kargus::assess::EvidenceVerificationFailure;
    Failure failure = Failure::Invalid;
    assert(kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        v2_frame.data(), v2_frame.size(), trusted_keys, failure));
    assert(failure == Failure::None);
    const kargus::assess::ProtoDecoder::TrustedEvidenceKeys removed_keys;
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        v2_frame.data(), v2_frame.size(), removed_keys, failure));
    assert(failure == Failure::Unauthenticated);
    auto forged = v2_frame;
    forged.back() ^= 1;
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        forged.data(), forged.size(), trusted_keys, failure));
    assert(failure == Failure::Unauthenticated);
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        nullptr, 0, trusted_keys, failure));
    assert(failure == Failure::Invalid);
    auto wrong_type=sign_observation_envelope(local_v2,trusted_keys);
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(wrong_type.data(),wrong_type.size(),trusted_keys));
    auto missing_context=sign_observation_envelope(obs_bytes,trusted_keys,v2_type);
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(missing_context.data(),missing_context.size(),trusted_keys));
    auto duplicate_context=local_v2;encode_varint_field(2,8,duplicate_context);
    auto invalid=sign_observation_envelope(duplicate_context,trusted_keys,v2_type);
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(invalid.data(),invalid.size(),trusted_keys));

    auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_bytes.data(), evidence_bytes.size(), trusted_keys);
    assert(result.has_value());
    assert(result->get().exec_payload.has_value());
    const auto& exec = result->get().exec_payload.value();
    assert(exec.host_boot_uuid == "123e4567-e89b-12d3-a456-426614174000");
    assert(exec.cgroup_uuid == "12345");
    assert(exec.host_pid == 1);
    assert(exec.binary_path == "/sbin/init");
    assert(exec.comm == "init");

    auto node = kargus::assess::ProtoDecoder::to_dag_node(exec);
    assert(node.is_critical_service); // host_pid 1 is critical!
    assert(node.id == "proc:v1:123e4567-e89b-12d3-a456-426614174000:12345:5000000:1:4026531840");
    assert(node.mnt_ns_id == 4026531840ULL);
    assert(node.risk_state == kargus::assess::StateRisk::Unassessed);

    std::cout << "  ✔ PASS: test_parse_observation_event_payload passed.\n";
}

void test_reject_corrupted_and_oversized() {
    std::cout << "[TEST] Running test_reject_corrupted_and_oversized...\n";

    // 1. Null / zero-length
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys no_trusted_keys;
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(nullptr, 10, no_trusted_keys).has_value());
    const uint8_t dummy = 0;
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(&dummy, 0, no_trusted_keys).has_value());
    (void)dummy;

    // 2. Oversized > 64 KB
    std::vector<uint8_t> huge_buf(65537, 0x01);
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(huge_buf.data(), huge_buf.size(), no_trusted_keys).has_value());

    // 3. Truncated length-delimited field
    std::vector<uint8_t> truncated;
    encode_tag(1, 2, truncated);
    encode_varint(100, truncated); // says 100 bytes, but buffer ends immediately
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(truncated.data(), truncated.size(), no_trusted_keys).has_value());

    // 4. Corrupted incomplete varint
    std::vector<uint8_t> bad_varint = {0x80, 0x80, 0x80}; // MSB set but EOF
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(bad_varint.data(), bad_varint.size(), no_trusted_keys).has_value());

    std::cout << "  ✔ PASS: test_reject_corrupted_and_oversized passed.\n";
}

void test_parse_observation_event_traversal_uncertainty() {
    std::cout << "[TEST] Running test_parse_observation_event_traversal_uncertainty...\n";

    // Build ProcessAnchor bytes
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", anchor_bytes);
    encode_string_field(2, "99999", anchor_bytes);
    encode_varint_field(3, 5000000ULL, anchor_bytes);
    encode_varint_field(4, 4567, anchor_bytes);
    encode_varint_field(5, 4026531840ULL, anchor_bytes);

    // Build ProcessExecutionEvent bytes with exec_flags = 8 and traversal_uncertainty = 1
    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
    encode_string_field(2, "/usr/bin/python3", exec_event_bytes);
    encode_varint_field(7, 8ULL, exec_event_bytes); // tag 7: exec_flags (bit 3)
    encode_varint_field(8, 1ULL, exec_event_bytes); // tag 8: traversal_uncertainty

    // Build ObservationEvent bytes
    std::vector<uint8_t> obs_bytes;
    encode_string_field(1, "evt-uncertain-001", obs_bytes);
    encode_tag(2, 2, obs_bytes);
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000ULL, temporal_bytes);
    encode_varint_field(2, 1000000ULL, temporal_bytes);
    encode_varint_field(3, 1100000ULL, temporal_bytes);
    encode_varint_field(4, 1200000ULL, temporal_bytes);
    encode_varint_field(5, 12000000ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_bytes); // SYSCALL_TYPE_BPRM_EXEC
    encode_varint_field(4, 2, obs_bytes); // kernel_sequence
    encode_tag(5, 2, obs_bytes); // exec
    encode_varint(exec_event_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), exec_event_bytes.begin(), exec_event_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto evidence_bytes = sign_observation_envelope(obs_bytes, trusted_keys);
    auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_bytes.data(), evidence_bytes.size(), trusted_keys);
    assert(result.has_value());
    assert(result->get().exec_payload.has_value());
    const auto& exec = result->get().exec_payload.value();
    assert(exec.exec_flags == 8);
    assert(exec.traversal_uncertainty == true);

    auto node = kargus::assess::ProtoDecoder::to_dag_node(exec);
    assert(node.traversal_uncertainty == true);

    std::cout << "  ✔ PASS: test_parse_observation_event_traversal_uncertainty passed.\n";
}

void test_parse_observation_event_parent_lineage() {
    std::cout << "[TEST] Running test_parse_observation_event_parent_lineage...\n";

    // Build ProcessAnchor bytes for child (PID 2000)
    std::vector<uint8_t> child_anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", child_anchor_bytes);
    encode_string_field(2, "12345", child_anchor_bytes);
    encode_varint_field(3, 8000000ULL, child_anchor_bytes);
    encode_varint_field(4, 2000, child_anchor_bytes);
    encode_varint_field(5, 4026531840ULL, child_anchor_bytes);

    // Build ProcessAnchor bytes for parent (PID 1000)
    std::vector<uint8_t> parent_anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", parent_anchor_bytes);
    encode_string_field(2, "12345", parent_anchor_bytes);
    encode_varint_field(3, 5000000ULL, parent_anchor_bytes);
    encode_varint_field(4, 1000, parent_anchor_bytes);
    encode_varint_field(5, 4026531840ULL, parent_anchor_bytes);

    // Build ProcessExecutionEvent bytes with parent_pid = 1000 (tag 9) and parent_anchor (tag 10)
    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(child_anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), child_anchor_bytes.begin(), child_anchor_bytes.end());
    encode_string_field(2, "/bin/sh", exec_event_bytes);
    encode_varint_field(9, 1000ULL, exec_event_bytes); // tag 9: parent_pid
    encode_tag(10, 2, exec_event_bytes); // tag 10: parent_anchor
    encode_varint(parent_anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), parent_anchor_bytes.begin(), parent_anchor_bytes.end());

    // Build ObservationEvent bytes
    std::vector<uint8_t> obs_bytes;
    encode_string_field(1, "evt-lineage-001", obs_bytes);
    encode_tag(2, 2, obs_bytes);
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000ULL, temporal_bytes);
    encode_varint_field(2, 1000000ULL, temporal_bytes);
    encode_varint_field(3, 1100000ULL, temporal_bytes);
    encode_varint_field(4, 1200000ULL, temporal_bytes);
    encode_varint_field(5, 12000000ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_bytes); // SYSCALL_TYPE_BPRM_EXEC
    encode_varint_field(4, 5, obs_bytes); // kernel_sequence
    encode_tag(5, 2, obs_bytes); // exec
    encode_varint(exec_event_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), exec_event_bytes.begin(), exec_event_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto evidence_bytes = sign_observation_envelope(obs_bytes, trusted_keys);
    auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_bytes.data(), evidence_bytes.size(), trusted_keys);
    assert(result.has_value());
    assert(result->get().exec_payload.has_value());
    const auto& exec = result->get().exec_payload.value();
    assert(exec.host_pid == 2000);
    assert(exec.parent_pid == 1000);
    assert(exec.has_parent_anchor == true);
    assert(exec.parent_host_pid == 1000);
    assert(exec.parent_cgroup_uuid == "12345");
    kargus::assess::DagNode parent;
    parent.host_pid = 1000;
    parent.host_boot_uuid = exec.host_boot_uuid;
    parent.cgroup_uuid = "12345";
    parent.mnt_ns_id = 4026531840ULL;
    parent.birth_boottime_ns = 5000000ULL;
    assert(kargus::assess::matches_observed_parent(exec, parent));
    parent.mnt_ns_id++;
    assert(!kargus::assess::matches_observed_parent(exec, parent));
    parent.mnt_ns_id--;
    parent.cgroup_uuid = "54321";
    assert(!kargus::assess::matches_observed_parent(exec, parent));
    parent.cgroup_uuid = "12345";
    parent.birth_boottime_ns += (1ULL << 32);
    auto later_child = exec;
    later_child.birth_time_ns = 10'000'000'000ULL;
    assert(!kargus::assess::matches_observed_parent(later_child, parent));
    parent.birth_boottime_ns = 5000000ULL;
    auto incomplete = exec;
    incomplete.parent_mnt_ns_id = parent.mnt_ns_id = 0;
    assert(!kargus::assess::matches_observed_parent(incomplete, parent));
    incomplete = exec;
    parent.mnt_ns_id = exec.parent_mnt_ns_id;
    incomplete.parent_cgroup_uuid = parent.cgroup_uuid = "";
    assert(!kargus::assess::matches_observed_parent(incomplete, parent));
    incomplete = exec;
    parent.cgroup_uuid = exec.parent_cgroup_uuid;
    incomplete.host_boot_uuid = incomplete.parent_host_boot_uuid = parent.host_boot_uuid = "";
    assert(!kargus::assess::matches_observed_parent(incomplete, parent));

    auto node = kargus::assess::ProtoDecoder::to_dag_node(exec);
    assert(node.host_pid == 2000);
    assert(node.parent_pid == 1000);

    std::cout << "  ✔ PASS: test_parse_observation_event_parent_lineage passed.\n";
}

void test_reject_temporal_and_anchor_ceiling_overflow() {
    std::cout << "[TEST] Running test_reject_temporal_and_anchor_ceiling_overflow...\n";

    // 1. Observation with underflowed temporal coordinate (2^64 - 1)
    std::vector<uint8_t> child_anchor_bytes;
    encode_string_field(1, "550e8400-e29b-41d4-a716-446655440000", child_anchor_bytes);
    encode_string_field(2, "12345", child_anchor_bytes);
    encode_varint_field(3, 1000000ULL, child_anchor_bytes);
    encode_varint_field(4, 2000ULL, child_anchor_bytes);
    encode_varint_field(5, 4026531840ULL, child_anchor_bytes);

    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(child_anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), child_anchor_bytes.begin(), child_anchor_bytes.end());
    encode_string_field(2, "/bin/sh", exec_event_bytes);

    std::vector<uint8_t> obs_overflow_temporal;
    encode_string_field(1, "evt-overflow-temp", obs_overflow_temporal);
    encode_tag(2, 2, obs_overflow_temporal);
    std::vector<uint8_t> temporal_bytes;
    // Underflowed event_time_ns (2^64 - 1)
    encode_varint_field(1, 18446744073709551615ULL, temporal_bytes);
    encode_varint_field(2, 18446744073709551615ULL, temporal_bytes);
    encode_varint_field(3, 18446744073709551615ULL, temporal_bytes);
    encode_varint_field(4, 18446744073709551615ULL, temporal_bytes);
    encode_varint_field(5, 18446744073709551615ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_overflow_temporal);
    obs_overflow_temporal.insert(obs_overflow_temporal.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_overflow_temporal);
    encode_varint_field(4, 1, obs_overflow_temporal);
    encode_tag(5, 2, obs_overflow_temporal);
    encode_varint(exec_event_bytes.size(), obs_overflow_temporal);
    obs_overflow_temporal.insert(obs_overflow_temporal.end(), exec_event_bytes.begin(), exec_event_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto evidence_overflow = sign_observation_envelope(obs_overflow_temporal, trusted_keys);
    auto res_overflow = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_overflow.data(), evidence_overflow.size(), trusted_keys);
    assert(!res_overflow.has_value());
    (void)res_overflow;

    // 2. Observation with underflowed anchor birth time (2^64 - 1)
    std::vector<uint8_t> child_anchor_overflow;
    encode_string_field(1, "550e8400-e29b-41d4-a716-446655440000", child_anchor_overflow);
    encode_string_field(2, "12345", child_anchor_overflow);
    encode_varint_field(3, 18446744073709551615ULL, child_anchor_overflow); // overflow birth
    encode_varint_field(4, 2000ULL, child_anchor_overflow);
    encode_varint_field(5, 4026531840ULL, child_anchor_overflow);

    std::vector<uint8_t> exec_overflow_anchor;
    encode_tag(1, 2, exec_overflow_anchor);
    encode_varint(child_anchor_overflow.size(), exec_overflow_anchor);
    exec_overflow_anchor.insert(exec_overflow_anchor.end(), child_anchor_overflow.begin(), child_anchor_overflow.end());
    encode_string_field(2, "/bin/sh", exec_overflow_anchor);

    std::vector<uint8_t> obs_overflow_anchor;
    encode_string_field(1, "evt-overflow-anchor", obs_overflow_anchor);
    encode_tag(2, 2, obs_overflow_anchor);
    std::vector<uint8_t> temporal_valid;
    encode_varint_field(1, 1000000ULL, temporal_valid);
    encode_varint_field(2, 1000000ULL, temporal_valid);
    encode_varint_field(3, 1100000ULL, temporal_valid);
    encode_varint_field(4, 1200000ULL, temporal_valid);
    encode_varint_field(5, 12000000ULL, temporal_valid);
    encode_varint(temporal_valid.size(), obs_overflow_anchor);
    obs_overflow_anchor.insert(obs_overflow_anchor.end(), temporal_valid.begin(), temporal_valid.end());
    encode_varint_field(3, 1, obs_overflow_anchor);
    encode_varint_field(4, 1, obs_overflow_anchor);
    encode_tag(5, 2, obs_overflow_anchor);
    encode_varint(exec_overflow_anchor.size(), obs_overflow_anchor);
    obs_overflow_anchor.insert(obs_overflow_anchor.end(), exec_overflow_anchor.begin(), exec_overflow_anchor.end());

    const auto evidence_anchor_overflow = sign_observation_envelope(obs_overflow_anchor, trusted_keys);
    auto res_anchor_overflow = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_anchor_overflow.data(), evidence_anchor_overflow.size(), trusted_keys);
    assert(!res_anchor_overflow.has_value());
    (void)res_anchor_overflow;

    std::cout << "  ✔ PASS: test_reject_temporal_and_anchor_ceiling_overflow passed.\n";
}

void test_old_reader_unsupported_modality_behavior() {
    // Phase C05 / C05-B01: Verify that old reader (exec-only) rejects new modalities
    // (connect tag 6, file tag 7, lifecycle tag 8, unknown tag 99) safely without crash or panic.
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;

    std::vector<uint8_t> temporal_valid;
    encode_varint_field(1, 1000000ULL, temporal_valid);
    encode_varint_field(2, 1000000ULL, temporal_valid);
    encode_varint_field(3, 1100000ULL, temporal_valid);
    encode_varint_field(4, 1200000ULL, temporal_valid);
    encode_varint_field(5, 12000000ULL, temporal_valid);

    // 1. Connect observation (tag 6)
    std::vector<uint8_t> obs_connect;
    encode_string_field(1, "evt-connect-01", obs_connect);
    encode_tag(2, 2, obs_connect);
    encode_varint(temporal_valid.size(), obs_connect);
    obs_connect.insert(obs_connect.end(), temporal_valid.begin(), temporal_valid.end());
    encode_varint_field(3, 2, obs_connect); // SYSCALL_TYPE_SOCKET_CONNECT
    encode_varint_field(4, 10, obs_connect); // seq
    std::vector<uint8_t> connect_payload;
    encode_varint_field(2, 2, connect_payload); // family AF_INET
    encode_string_field(3, "127.0.0.1", connect_payload);
    encode_varint_field(4, 8080, connect_payload);
    encode_tag(6, 2, obs_connect); // tag 6 = connect
    encode_varint(connect_payload.size(), obs_connect);
    obs_connect.insert(obs_connect.end(), connect_payload.begin(), connect_payload.end());

    const auto signed_connect = sign_observation_envelope(obs_connect, trusted_keys);
    auto res_connect = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        signed_connect.data(), signed_connect.size(), trusted_keys);
    assert(!res_connect.has_value()); // Old reader safely rejects connect without panic
    (void)res_connect;

    // 2. File observation (tag 7)
    std::vector<uint8_t> obs_file;
    encode_string_field(1, "evt-file-01", obs_file);
    encode_tag(2, 2, obs_file);
    encode_varint(temporal_valid.size(), obs_file);
    obs_file.insert(obs_file.end(), temporal_valid.begin(), temporal_valid.end());
    encode_varint_field(3, 3, obs_file); // SYSCALL_TYPE_FILE_OPEN
    encode_varint_field(4, 11, obs_file);
    std::vector<uint8_t> file_payload;
    encode_string_field(2, "/etc/passwd", file_payload);
    encode_varint_field(3, 0, file_payload); // O_RDONLY
    encode_tag(7, 2, obs_file); // tag 7 = file
    encode_varint(file_payload.size(), obs_file);
    obs_file.insert(obs_file.end(), file_payload.begin(), file_payload.end());

    const auto signed_file = sign_observation_envelope(obs_file, trusted_keys);
    auto res_file = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        signed_file.data(), signed_file.size(), trusted_keys);
    assert(!res_file.has_value()); // Old reader safely rejects file observation without panic
    (void)res_file;

    // 3. Unknown modality (tag 99)
    std::vector<uint8_t> obs_unknown;
    encode_string_field(1, "evt-unknown-99", obs_unknown);
    encode_tag(2, 2, obs_unknown);
    encode_varint(temporal_valid.size(), obs_unknown);
    obs_unknown.insert(obs_unknown.end(), temporal_valid.begin(), temporal_valid.end());
    encode_varint_field(3, 99, obs_unknown); // SYSCALL_TYPE_UNKNOWN
    encode_varint_field(4, 12, obs_unknown);
    std::vector<uint8_t> unknown_payload = {0xDE, 0xAD, 0xBE, 0xEF};
    encode_tag(99, 2, obs_unknown); // tag 99 = unknown
    encode_varint(unknown_payload.size(), obs_unknown);
    obs_unknown.insert(obs_unknown.end(), unknown_payload.begin(), unknown_payload.end());

    const auto signed_unknown = sign_observation_envelope(obs_unknown, trusted_keys);
    auto res_unknown = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        signed_unknown.data(), signed_unknown.size(), trusted_keys);
    assert(!res_unknown.has_value()); // Old reader safely rejects unknown modality without panic
    (void)res_unknown;

    std::cout << "  ✔ PASS: test_old_reader_unsupported_modality_behavior passed.\n";
}

void test_parse_socket_connect_payload() {
    std::cout << "[TEST] Running test_parse_socket_connect_payload...\n";

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;

    // Build common valid process anchor
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", anchor_bytes);
    encode_string_field(2, "12345", anchor_bytes);
    encode_varint_field(3, 5000000ULL, anchor_bytes); // pidfd_birth_nsec
    encode_varint_field(4, 100, anchor_bytes);         // host_pid
    encode_varint_field(5, 4026531840ULL, anchor_bytes);

    // Build common valid 5-point temporal coordinate
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000ULL, temporal_bytes);
    encode_varint_field(2, 1000000ULL, temporal_bytes);
    encode_varint_field(3, 1100000ULL, temporal_bytes);
    encode_varint_field(4, 1200000ULL, temporal_bytes);
    encode_varint_field(5, 12000000ULL, temporal_bytes);

    // 1. IPv4 Connect Event (family 2, 192.168.1.100:443, TCP)
    {
        std::vector<uint8_t> conn_bytes;
        encode_tag(1, 2, conn_bytes);
        encode_varint(anchor_bytes.size(), conn_bytes);
        conn_bytes.insert(conn_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_varint_field(2, 2ULL, conn_bytes); // AF_INET
        encode_string_field(3, "192.168.1.100", conn_bytes);
        encode_varint_field(4, 443ULL, conn_bytes);
        encode_varint_field(5, 6ULL, conn_bytes);   // IPPROTO_TCP
        encode_varint_field(6, 0ULL, conn_bytes);   // flags

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-conn-ipv4-001", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 2ULL, obs_bytes); // SYSCALL_TYPE_SOCKET_CONNECT
        encode_varint_field(4, 100ULL, obs_bytes);
        encode_tag(6, 2, obs_bytes); // connect
        encode_varint(conn_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), conn_bytes.begin(), conn_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        assert(!res->get().exec_payload.has_value());
        assert(res->get().connect_payload.has_value());
        const auto& conn = res->get().connect_payload.value();
        assert(conn.event_id == "evt-conn-ipv4-001");
        assert(conn.host_pid == 100);
        assert(conn.family == 2);
        assert(conn.remote_ip == "192.168.1.100");
        assert(conn.remote_port == 443);
        assert(conn.protocol == 6);
        assert(conn.connect_flags == 0);
        assert(!conn.is_truncated);
        assert(!conn.is_non_ip);
        assert(!conn.is_zero_endpoint);

        // DAG Node creation & DAG recording
        auto node = kargus::assess::ProtoDecoder::to_dag_node(conn);
        assert(node.id == "proc:v1:123e4567-e89b-12d3-a456-426614174000:12345:5000000:100:4026531840");
        assert(node.label == "connect:192.168.1.100:443");

        kargus::assess::CausalDagEngine dag;
        bool recorded = dag.record_socket_connect(conn);
        assert(recorded);
        assert(dag.has_node("endpoint:net:192.168.1.100:443"));
        auto q_res = dag.query_socket_connects("192.168.1.100", 443);
        assert(q_res.size() == 1);
        assert(q_res[0].remote_port == 443);
        auto q_none = dag.query_socket_connects("10.0.0.1", 80);
        assert(q_none.empty());

        auto caller_id = "proc:v1:123e4567-e89b-12d3-a456-426614174000:12345:5000000:100:4026531840";
        auto caller_conns = dag.get_socket_connects(caller_id);
        assert(caller_conns.size() == 1);
        assert(caller_conns[0].remote_ip == "192.168.1.100");
    }

    // 2. IPv6 Connect Event (family 10, [2001:db8::1]:80)
    {
        std::vector<uint8_t> conn_bytes;
        encode_tag(1, 2, conn_bytes);
        encode_varint(anchor_bytes.size(), conn_bytes);
        conn_bytes.insert(conn_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_varint_field(2, 10ULL, conn_bytes); // AF_INET6
        encode_string_field(3, "2001:db8::1", conn_bytes);
        encode_varint_field(4, 80ULL, conn_bytes);
        encode_varint_field(5, 6ULL, conn_bytes);

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-conn-ipv6-002", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 2ULL, obs_bytes);
        encode_varint_field(4, 101ULL, obs_bytes);
        encode_tag(6, 2, obs_bytes);
        encode_varint(conn_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), conn_bytes.begin(), conn_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& conn = res->get().connect_payload.value();
        assert(conn.family == 10);
        assert(conn.remote_ip == "2001:db8::1");
        assert(conn.remote_port == 80);
        assert(!conn.is_non_ip);
        assert(!conn.is_zero_endpoint);

        auto node = kargus::assess::ProtoDecoder::to_dag_node(conn);
        assert(node.id == "proc:v1:123e4567-e89b-12d3-a456-426614174000:12345:5000000:100:4026531840");
        assert(node.label == "connect:2001:db8::1:80");

        kargus::assess::CausalDagEngine dag;
        assert(dag.record_socket_connect(conn));
        assert(dag.has_node("endpoint:net:2001:db8::1:80"));
        assert(dag.query_socket_connects("2001:db8::1", 80).size() == 1);
    }

    // 3. UNIX Domain Connect Event (family 1, /var/run/kargus.sock, flag 2 = NON_IP)
    {
        std::vector<uint8_t> conn_bytes;
        encode_tag(1, 2, conn_bytes);
        encode_varint(anchor_bytes.size(), conn_bytes);
        conn_bytes.insert(conn_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_varint_field(2, 1ULL, conn_bytes); // AF_UNIX
        encode_varint_field(6, 2ULL, conn_bytes); // KARGUS_CONNECT_FLAG_NON_IP
        encode_string_field(7, "/var/run/kargus.sock", conn_bytes);

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-conn-unix-003", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 2ULL, obs_bytes);
        encode_varint_field(4, 102ULL, obs_bytes);
        encode_tag(6, 2, obs_bytes);
        encode_varint(conn_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), conn_bytes.begin(), conn_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& conn = res->get().connect_payload.value();
        assert(conn.family == 1);
        assert(conn.unix_path == "/var/run/kargus.sock");
        assert(conn.is_non_ip);

        auto node = kargus::assess::ProtoDecoder::to_dag_node(conn);
        assert(node.id == "proc:v1:123e4567-e89b-12d3-a456-426614174000:12345:5000000:100:4026531840");
        assert(node.label == "connect:unix:/var/run/kargus.sock");

        kargus::assess::CausalDagEngine dag;
        assert(dag.record_socket_connect(conn));
        assert(dag.has_node("endpoint:unix:/var/run/kargus.sock"));
    }

    // 4. Truncated sockaddr (connect_flags = 1)
    {
        std::vector<uint8_t> conn_bytes;
        encode_tag(1, 2, conn_bytes);
        encode_varint(anchor_bytes.size(), conn_bytes);
        conn_bytes.insert(conn_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_varint_field(2, 2ULL, conn_bytes);
        encode_varint_field(6, 1ULL, conn_bytes); // KARGUS_CONNECT_FLAG_TRUNCATED

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-conn-trunc-004", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 2ULL, obs_bytes);
        encode_varint_field(4, 103ULL, obs_bytes);
        encode_tag(6, 2, obs_bytes);
        encode_varint(conn_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), conn_bytes.begin(), conn_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& conn = res->get().connect_payload.value();
        assert(conn.is_truncated);
    }

    // 5. Zero Endpoint Non-Compensatory Behavior (IP 0.0.0.0, port 0, flag 8 = ZERO_ENDPOINT)
    {
        std::vector<uint8_t> conn_bytes;
        encode_tag(1, 2, conn_bytes);
        encode_varint(anchor_bytes.size(), conn_bytes);
        conn_bytes.insert(conn_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_varint_field(2, 2ULL, conn_bytes);
        encode_string_field(3, "0.0.0.0", conn_bytes);
        encode_varint_field(4, 0ULL, conn_bytes);
        encode_varint_field(6, 8ULL, conn_bytes); // KARGUS_CONNECT_FLAG_ZERO_ENDPOINT

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-conn-zero-005", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 2ULL, obs_bytes);
        encode_varint_field(4, 104ULL, obs_bytes);
        encode_tag(6, 2, obs_bytes);
        encode_varint(conn_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), conn_bytes.begin(), conn_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& conn = res->get().connect_payload.value();
        assert(conn.is_zero_endpoint);

        kargus::assess::CausalDagEngine dag;
        bool recorded = dag.record_socket_connect(conn);
        assert(recorded);
        // Endpoint node must NOT be created in DAG
        assert(!dag.has_node("endpoint:0.0.0.0:0"));
        // Standard query excludes zero endpoints
        auto q_default = dag.query_socket_connects(std::nullopt, std::nullopt, false);
        assert(q_default.empty());
        // Explicit query includes zero endpoints
        auto q_incl = dag.query_socket_connects(std::nullopt, std::nullopt, true);
        assert(q_incl.size() == 1);
        assert(q_incl[0].is_zero_endpoint);
    }

    // 6. Strict Oneof Exclusivity: Reject Mixed Payloads (Both exec tag 5 and connect tag 6)
    {
        // Build an exec payload
        std::vector<uint8_t> exec_event_bytes;
        encode_tag(1, 2, exec_event_bytes);
        encode_varint(anchor_bytes.size(), exec_event_bytes);
        exec_event_bytes.insert(exec_event_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_string_field(2, "/usr/bin/curl", exec_event_bytes);

        // Build a connect payload
        std::vector<uint8_t> conn_bytes;
        encode_tag(1, 2, conn_bytes);
        encode_varint(anchor_bytes.size(), conn_bytes);
        conn_bytes.insert(conn_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_varint_field(2, 2ULL, conn_bytes);
        encode_string_field(3, "1.2.3.4", conn_bytes);
        encode_varint_field(4, 80ULL, conn_bytes);

        // Observation with BOTH tag 5 and tag 6
        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-conn-mixed-006", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 1ULL, obs_bytes);
        encode_varint_field(4, 105ULL, obs_bytes);
        encode_tag(5, 2, obs_bytes); // tag 5: exec
        encode_varint(exec_event_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), exec_event_bytes.begin(), exec_event_bytes.end());
        encode_tag(6, 2, obs_bytes); // tag 6: connect (CONFLICT!)
        encode_varint(conn_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), conn_bytes.begin(), conn_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(!res.has_value()); // Fail-closed rejection of mixed payload
    }

    // 7. Connect without process anchor must fail
    {
        std::vector<uint8_t> conn_no_anchor;
        encode_varint_field(2, 2ULL, conn_no_anchor);
        encode_string_field(3, "10.0.0.1", conn_no_anchor);
        encode_varint_field(4, 8080ULL, conn_no_anchor);

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-conn-noanchor-007", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 2ULL, obs_bytes);
        encode_varint_field(4, 106ULL, obs_bytes);
        encode_tag(6, 2, obs_bytes);
        encode_varint(conn_no_anchor.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), conn_no_anchor.begin(), conn_no_anchor.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(!res.has_value());
    }

    std::cout << "  ✔ PASS: test_parse_socket_connect_payload passed.\n";
}

void test_parse_file_open_payload() {
    std::cout << "[TEST] Running test_parse_file_open_payload...\n";
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;

    // Common temporal coordinates
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000000ULL, temporal_bytes); // t_e
    encode_varint_field(2, 1000000010ULL, temporal_bytes); // t_o
    encode_varint_field(3, 1000000020ULL, temporal_bytes); // t_r
    encode_varint_field(4, 1000000030ULL, temporal_bytes); // t_p
    encode_varint_field(5, 1000000050ULL, temporal_bytes); // t_v
    encode_varint_field(6, 100ULL, temporal_bytes);        // clock_dispersion

    // Common process anchor
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, "11111111-2222-3333-4444-555555555555", anchor_bytes);
    encode_string_field(2, "1001", anchor_bytes);
    encode_varint_field(3, 1000000000ULL, anchor_bytes); // birth_time_ns
    encode_varint_field(4, 4200ULL, anchor_bytes);        // host_pid
    encode_varint_field(5, 4026531840ULL, anchor_bytes);  // mnt_ns_id

    // 1. Valid Read-Only FileOpenEvent (/etc/passwd)
    {
        std::vector<uint8_t> file_bytes;
        encode_tag(1, 2, file_bytes);
        encode_varint(anchor_bytes.size(), file_bytes);
        file_bytes.insert(file_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_string_field(2, "/etc/passwd", file_bytes);
        encode_varint_field(3, 0ULL, file_bytes);      // open_flags = O_RDONLY (0)
        encode_varint_field(4, 0644ULL, file_bytes);   // mode
        encode_varint_field(5, 12345ULL, file_bytes);  // inode
        encode_varint_field(6, 2049ULL, file_bytes);   // dev
        encode_varint_field(7, 0ULL, file_bytes);      // file_flags = 0

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-file-ro-001", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 3ULL, obs_bytes);       // SyscallType::FileOpen (3)
        encode_varint_field(4, 201ULL, obs_bytes);     // kernel_sequence
        encode_tag(7, 2, obs_bytes);                   // tag 7: file
        encode_varint(file_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), file_bytes.begin(), file_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& ev = res->get();
        assert(!ev.exec_payload.has_value());
        assert(!ev.connect_payload.has_value());
        assert(ev.file_payload.has_value());

        const auto& f = ev.file_payload.value();
        assert(f.event_id == "evt-file-ro-001");
        assert(f.host_pid == 4200);
        assert(f.file_path == "/etc/passwd");
        assert(f.inode == 12345);
        assert(f.device_id == 2049);
        assert(!f.is_write_intent);
        assert(!f.is_deleted);
        assert(!f.is_truncated);

        // Record in DAG
        kargus::assess::CausalDagEngine dag;
        assert(dag.record_file_open(f));
        std::string proc_id = "proc:v1:11111111-2222-3333-4444-555555555555:1001:1000000000:4200:4026531840";
        auto proc_opens = dag.get_file_opens(proc_id);
        assert(proc_opens.size() == 1);
        assert(proc_opens[0].file_path == "/etc/passwd");

        auto q_all = dag.query_file_opens("/etc/passwd");
        assert(q_all.size() == 1);
        auto q_write = dag.query_file_opens(std::nullopt, true);
        assert(q_write.empty()); // No write-intent events yet
    }

    // 2. Valid Write-Intent FileOpenEvent (O_WRONLY | O_CREAT, file_flags = WRITE_INTENT)
    {
        std::vector<uint8_t> file_bytes;
        encode_tag(1, 2, file_bytes);
        encode_varint(anchor_bytes.size(), file_bytes);
        file_bytes.insert(file_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_string_field(2, "/var/log/app.log", file_bytes);
        encode_varint_field(3, 0x41ULL, file_bytes);   // O_WRONLY | O_CREAT
        encode_varint_field(4, 0600ULL, file_bytes);
        encode_varint_field(5, 67890ULL, file_bytes);
        encode_varint_field(6, 2049ULL, file_bytes);
        encode_varint_field(7, (1U << 4), file_bytes); // KARGUS_FILE_FLAG_WRITE_INTENT

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-file-wr-002", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 3ULL, obs_bytes);
        encode_varint_field(4, 202ULL, obs_bytes);
        encode_tag(7, 2, obs_bytes);
        encode_varint(file_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), file_bytes.begin(), file_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& f = res->get().file_payload.value();
        assert(f.is_write_intent);
        assert(!f.is_deleted);

        // Record in DAG and query write-intent
        kargus::assess::CausalDagEngine dag;
        assert(dag.record_file_open(f));
        auto q_write = dag.query_file_opens(std::nullopt, true);
        assert(q_write.size() == 1);
        assert(q_write[0].file_path == "/var/log/app.log");
    }

    // 3. File with DELETED flag
    {
        std::vector<uint8_t> file_bytes;
        encode_tag(1, 2, file_bytes);
        encode_varint(anchor_bytes.size(), file_bytes);
        file_bytes.insert(file_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_string_field(2, "/tmp/dropped_payload (deleted)", file_bytes);
        encode_varint_field(3, 0ULL, file_bytes);
        encode_varint_field(4, 0755ULL, file_bytes);
        encode_varint_field(5, 99999ULL, file_bytes);
        encode_varint_field(6, 2049ULL, file_bytes);
        encode_varint_field(7, (1U << 1), file_bytes); // KARGUS_FILE_FLAG_DELETED

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-file-del-003", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 3ULL, obs_bytes);
        encode_varint_field(4, 203ULL, obs_bytes);
        encode_tag(7, 2, obs_bytes);
        encode_varint(file_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), file_bytes.begin(), file_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& f = res->get().file_payload.value();
        assert(f.is_deleted);
    }

    // 4. File with TRUNCATED path flag
    {
        std::vector<uint8_t> file_bytes;
        encode_tag(1, 2, file_bytes);
        encode_varint(anchor_bytes.size(), file_bytes);
        file_bytes.insert(file_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_string_field(2, "/very/long/truncated/path...", file_bytes);
        encode_varint_field(3, 0ULL, file_bytes);
        encode_varint_field(4, 0644ULL, file_bytes);
        encode_varint_field(5, 54321ULL, file_bytes);
        encode_varint_field(6, 2049ULL, file_bytes);
        encode_varint_field(7, (1U << 0), file_bytes); // KARGUS_FILE_FLAG_PATH_TRUNCATED

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-file-trunc-004", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 3ULL, obs_bytes);
        encode_varint_field(4, 204ULL, obs_bytes);
        encode_tag(7, 2, obs_bytes);
        encode_varint(file_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), file_bytes.begin(), file_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& f = res->get().file_payload.value();
        assert(f.is_truncated);
    }

    // 5. Rejection of mixed payload: exec (tag 5) AND file (tag 7)
    {
        std::vector<uint8_t> exec_bytes;
        encode_tag(1, 2, exec_bytes);
        encode_varint(anchor_bytes.size(), exec_bytes);
        exec_bytes.insert(exec_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_string_field(2, "/usr/bin/cat", exec_bytes);

        std::vector<uint8_t> file_bytes;
        encode_tag(1, 2, file_bytes);
        encode_varint(anchor_bytes.size(), file_bytes);
        file_bytes.insert(file_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
        encode_string_field(2, "/etc/shadow", file_bytes);

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-file-mixed-005", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 3ULL, obs_bytes);
        encode_varint_field(4, 205ULL, obs_bytes);
        encode_tag(5, 2, obs_bytes); // tag 5: exec
        encode_varint(exec_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), exec_bytes.begin(), exec_bytes.end());
        encode_tag(7, 2, obs_bytes); // tag 7: file (CONFLICT!)
        encode_varint(file_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), file_bytes.begin(), file_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(!res.has_value()); // Must fail closed!
    }

    // 6. Rejection of file open without process anchor
    {
        std::vector<uint8_t> file_no_anchor;
        encode_string_field(2, "/etc/shadow", file_no_anchor);
        encode_varint_field(3, 0ULL, file_no_anchor);

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-file-noanchor-006", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 3ULL, obs_bytes);
        encode_varint_field(4, 206ULL, obs_bytes);
        encode_tag(7, 2, obs_bytes);
        encode_varint(file_no_anchor.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), file_no_anchor.begin(), file_no_anchor.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(!res.has_value());
    }

    std::cout << "  ✔ PASS: test_parse_file_open_payload passed.\n";
}

void test_parse_lifecycle_payload() {
    std::cout << "[TEST] Running test_parse_lifecycle_payload...\n";
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;

    // Common temporal coordinates
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000100ULL, temporal_bytes); // t_e
    encode_varint_field(2, 1000000110ULL, temporal_bytes); // t_o
    encode_varint_field(3, 1000000120ULL, temporal_bytes); // t_r
    encode_varint_field(4, 1000000130ULL, temporal_bytes); // t_p
    encode_varint_field(5, 1000000150ULL, temporal_bytes); // t_v
    encode_varint_field(6, 100ULL, temporal_bytes);

    // Parent process anchor
    std::vector<uint8_t> parent_anchor_bytes;
    encode_string_field(1, "11111111-2222-3333-4444-555555555555", parent_anchor_bytes);
    encode_string_field(2, "5001", parent_anchor_bytes);
    encode_varint_field(3, 1000000000ULL, parent_anchor_bytes); // birth_time_ns
    encode_varint_field(4, 3000ULL, parent_anchor_bytes);        // host_pid
    encode_varint_field(5, 4026531840ULL, parent_anchor_bytes);  // mnt_ns_id

    // Child process anchor
    std::vector<uint8_t> child_anchor_bytes;
    encode_string_field(1, "11111111-2222-3333-4444-555555555555", child_anchor_bytes);
    encode_string_field(2, "5001", child_anchor_bytes);
    encode_varint_field(3, 1000000050ULL, child_anchor_bytes); // child birth
    encode_varint_field(4, 3001ULL, child_anchor_bytes);        // child host_pid
    encode_varint_field(5, 4026531840ULL, child_anchor_bytes);

    // 1. Valid FORK Lifecycle event with child anchor
    {
        std::vector<uint8_t> lc_bytes;
        encode_tag(1, 2, lc_bytes); // tag 1: anchor
        encode_varint(parent_anchor_bytes.size(), lc_bytes);
        lc_bytes.insert(lc_bytes.end(), parent_anchor_bytes.begin(), parent_anchor_bytes.end());
        encode_varint_field(2, 1ULL, lc_bytes);    // subtype = FORK (1)
        encode_varint_field(3, 3001ULL, lc_bytes); // child_pid
        encode_varint_field(4, 0ULL, lc_bytes);    // exit_code
        encode_varint_field(5, 1000ULL, lc_bytes); // new_uid
        encode_varint_field(6, 1000ULL, lc_bytes); // new_gid
        encode_tag(7, 2, lc_bytes); // tag 7: child_anchor
        encode_varint(child_anchor_bytes.size(), lc_bytes);
        lc_bytes.insert(lc_bytes.end(), child_anchor_bytes.begin(), child_anchor_bytes.end());

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-lc-fork-001", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 4ULL, obs_bytes);   // SyscallType::ProcessLifecycle (4)
        encode_varint_field(4, 301ULL, obs_bytes); // kernel_sequence
        encode_tag(8, 2, obs_bytes);               // tag 8: lifecycle
        encode_varint(lc_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), lc_bytes.begin(), lc_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& ev = res->get();
        assert(!ev.exec_payload.has_value());
        assert(!ev.connect_payload.has_value());
        assert(!ev.file_payload.has_value());
        assert(ev.lifecycle_payload.has_value());

        const auto& lc = ev.lifecycle_payload.value();
        assert(lc.is_fork());
        assert(!lc.is_exit());
        assert(lc.host_pid == 3000);
        assert(lc.child_pid == 3001);
        assert(lc.has_child_anchor);
        assert(lc.child_host_pid == 3001);
        assert(lc.child_birth_time_ns == 1000000050ULL);

        // DAG insertion and lineage edge verification
        kargus::assess::CausalDagEngine dag;
        assert(dag.record_lifecycle(lc));
        std::string parent_id = "proc:v1:11111111-2222-3333-4444-555555555555:5001:1000000000:3000:4026531840";
        std::string child_id = "proc:v1:11111111-2222-3333-4444-555555555555:5001:1000000050:3001:4026531840";

        assert(dag.has_node(parent_id));
        assert(dag.has_node(child_id));
        auto lineage_edges = dag.get_edges_by_type(kargus::assess::EdgeType::Lineage);
        assert(lineage_edges.size() == 1);
        assert(lineage_edges[0].source == parent_id);
        assert(lineage_edges[0].target == child_id);

        auto fork_events = dag.query_lifecycles(kargus::assess::KARGUS_LIFECYCLE_FORK);
        assert(fork_events.size() == 1);
        assert(fork_events[0].child_pid == 3001);
    }

    // 2. Valid EXIT Lifecycle event
    {
        std::vector<uint8_t> lc_bytes;
        encode_tag(1, 2, lc_bytes);
        encode_varint(child_anchor_bytes.size(), lc_bytes);
        lc_bytes.insert(lc_bytes.end(), child_anchor_bytes.begin(), child_anchor_bytes.end());
        encode_varint_field(2, 2ULL, lc_bytes);    // subtype = EXIT (2)
        encode_varint_field(3, 3001ULL, lc_bytes); // child_pid = 3001
        encode_varint_field(4, 0ULL, lc_bytes);    // exit_code = 0
        encode_varint_field(5, 1000ULL, lc_bytes);
        encode_varint_field(6, 1000ULL, lc_bytes);

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-lc-exit-002", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 4ULL, obs_bytes);
        encode_varint_field(4, 302ULL, obs_bytes);
        encode_tag(8, 2, obs_bytes);
        encode_varint(lc_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), lc_bytes.begin(), lc_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(res.has_value());
        const auto& lc = res->get().lifecycle_payload.value();
        assert(lc.is_exit());
        assert(!lc.is_fork());
        assert(lc.host_pid == 3001);

        // Record in DAG: verify exit_time_ns updated
        kargus::assess::CausalDagEngine dag;
        std::string child_id = "proc:v1:11111111-2222-3333-4444-555555555555:5001:1000000050:3001:4026531840";
        kargus::assess::DagNode child_node;
        child_node.id = child_id;
        child_node.host_pid = 3001;
        // Match the complete lifetime, not merely a PID-shaped placeholder.
        child_node.birth_boottime_ns = lc.birth_time_ns;
        child_node.host_boot_uuid = lc.host_boot_uuid;
        child_node.cgroup_uuid = lc.cgroup_uuid;
        child_node.mnt_ns_id = lc.mnt_ns_id;
        dag.add_node(child_node);

        assert(dag.record_lifecycle(lc));
        auto node_opt = dag.get_node(child_id);
        assert(node_opt.has_value());
        assert(node_opt->exit_time_ns == lc.event_time_ns);
    }

    // 3. Conflict Rejection: ObservationEvent with BOTH file (tag 7) AND lifecycle (tag 8)
    {
        std::vector<uint8_t> file_bytes;
        encode_tag(1, 2, file_bytes);
        encode_varint(parent_anchor_bytes.size(), file_bytes);
        file_bytes.insert(file_bytes.end(), parent_anchor_bytes.begin(), parent_anchor_bytes.end());
        encode_string_field(2, "/tmp/test", file_bytes);

        std::vector<uint8_t> lc_bytes;
        encode_tag(1, 2, lc_bytes);
        encode_varint(parent_anchor_bytes.size(), lc_bytes);
        lc_bytes.insert(lc_bytes.end(), parent_anchor_bytes.begin(), parent_anchor_bytes.end());
        encode_varint_field(2, 1ULL, lc_bytes);

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-lc-conflict-003", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 4ULL, obs_bytes);
        encode_varint_field(4, 303ULL, obs_bytes);
        encode_tag(7, 2, obs_bytes); // file
        encode_varint(file_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), file_bytes.begin(), file_bytes.end());
        encode_tag(8, 2, obs_bytes); // lifecycle (CONFLICT!)
        encode_varint(lc_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), lc_bytes.begin(), lc_bytes.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(!res.has_value()); // Must fail closed!
    }

    // 4. Rejection of lifecycle event without process anchor
    {
        std::vector<uint8_t> lc_no_anchor;
        encode_varint_field(2, 1ULL, lc_no_anchor); // subtype = 1
        encode_varint_field(3, 9999ULL, lc_no_anchor);

        std::vector<uint8_t> obs_bytes;
        encode_string_field(1, "evt-lc-noanchor-004", obs_bytes);
        encode_tag(2, 2, obs_bytes);
        encode_varint(temporal_bytes.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
        encode_varint_field(3, 4ULL, obs_bytes);
        encode_varint_field(4, 304ULL, obs_bytes);
        encode_tag(8, 2, obs_bytes);
        encode_varint(lc_no_anchor.size(), obs_bytes);
        obs_bytes.insert(obs_bytes.end(), lc_no_anchor.begin(), lc_no_anchor.end());

        const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
        auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            env.data(), env.size(), trusted_keys);
        assert(!res.has_value()); // Must fail closed!
    }

    std::cout << "  ✔ PASS: test_parse_lifecycle_payload passed.\n";
}

} // namespace

// V2 identities are used by both the compact store and current graph. Distinct
// text forms must not name the same numeric cgroup in one representation only.
void test_v2_canonical_process_identity_contract() {
    using Bytes = std::vector<uint8_t>;
    const std::string boot = "123e4567-e89b-12d3-a456-426614174000";
    auto field = [](uint32_t tag, const Bytes& value, Bytes& out) {
        encode_tag(tag, 2, out);
        encode_varint(value.size(), out);
        out.insert(out.end(), value.begin(), value.end());
    };
    auto anchor = [&](const std::string& group, bool complete = true) {
        Bytes out;
        encode_string_field(1, boot, out);
        encode_string_field(2, group, out);
        if (complete) {
            encode_varint_field(3, 100, out);
            encode_varint_field(4, 42, out);
            encode_varint_field(5, 4026531840ULL, out);
        }
        return out;
    };
    auto observation = [&](const std::string& group, uint32_t syscall,
                           bool lifecycle, const Bytes& relative, uint32_t subtype = 1) {
        Bytes event;
        field(1, anchor(group), event);
        if (lifecycle) {
            encode_varint_field(2, subtype, event);
            encode_varint_field(3, 42, event);
            if (!relative.empty()) field(7, relative, event);
        } else {
            encode_string_field(2, "/usr/bin/fixture", event);
            if (!relative.empty()) {
                encode_varint_field(9, 42, event);
                field(10, relative, event);
            }
        }
        Bytes temporal;
        for (uint32_t i = 1; i <= 4; ++i) encode_varint_field(i, 200 + i, temporal);
        encode_varint_field(5, 1'000'000, temporal);
        Bytes obs;
        encode_string_field(1, "identity-control", obs);
        field(2, temporal, obs);
        encode_varint_field(3, syscall, obs);
        encode_varint_field(4, 1, obs);
        field(lifecycle ? 8 : 5, event, obs);
        return obs;
    };
    auto accepted = [&](const Bytes& obs, bool lifecycle, bool v2 = true) {
        kargus::assess::ProtoDecoder::TrustedEvidenceKeys keys;
        Bytes payload;
        if (v2) {
            field(1, obs, payload);
            encode_varint_field(2, 7, payload);
            encode_varint_field(3, 1, payload);
            encode_varint_field(4, 1, payload);
            encode_varint_field(5, lifecycle ? 2 : 1, payload);
        } else payload = obs;
        auto signed_bytes = sign_observation_envelope(payload, keys, v2 ?
            "application/vnd.kargus.local-observation.v2+proto" :
            "application/vnd.kargus.observation.v1+proto");
        return kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
            signed_bytes.data(), signed_bytes.size(), keys).has_value();
    };
    assert(accepted(observation("42", 1, false, {}), false));
    assert(!accepted(observation("042", 1, false, {}), false));
    assert(!accepted(observation("42", 2, false, {}), false));
    // Signed legacy records must bind the syscall enum to the oneof as well.
    assert(accepted(observation("42", 1, false, {}), false, false));
    assert(!accepted(observation("42", 2, false, {}), false, false));
    assert(!accepted(observation("42", 0, false, {}), false, false));
    assert(!accepted(observation("42", 1, false, anchor("42", false)), false));
    assert(!accepted(observation("42", 1, false, anchor("042")), false));
    // The deployed broker's PID/birth-only parent hint is preserved as
    // incomplete context, never promoted into a full parent identity.
    Bytes parent_hint;
    encode_string_field(1, boot, parent_hint);
    encode_varint_field(3, 50, parent_hint);
    encode_varint_field(4, 42, parent_hint);
    const auto hinted_observation = observation("42", 1, false, parent_hint);
    assert(accepted(hinted_observation, false));
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys legacy_hint_keys;
    const auto legacy_hint_signed = sign_observation_envelope(hinted_observation, legacy_hint_keys);
    const auto legacy_hint = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        legacy_hint_signed.data(), legacy_hint_signed.size(), legacy_hint_keys);
    assert(legacy_hint && legacy_hint->get().exec_payload);
    assert(!legacy_hint->get().exec_payload->has_parent_anchor &&
           legacy_hint->get().exec_payload->parent_identity_incomplete &&
           legacy_hint->get().exec_payload->traversal_uncertainty);
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys hint_keys;
    Bytes hinted_v2;
    field(1, hinted_observation, hinted_v2);
    encode_varint_field(2, 7, hinted_v2);
    encode_varint_field(3, 1, hinted_v2);
    encode_varint_field(4, 1, hinted_v2);
    encode_varint_field(5, 1, hinted_v2);
    const auto hinted_signed = sign_observation_envelope(hinted_v2, hint_keys,
        "application/vnd.kargus.local-observation.v2+proto");
    const auto hinted = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        hinted_signed.data(), hinted_signed.size(), hint_keys);
    assert(hinted && hinted->get().exec_payload);
    const auto& hinted_exec = *hinted->get().exec_payload;
    assert(!hinted_exec.has_parent_anchor && hinted_exec.parent_identity_incomplete &&
           hinted_exec.traversal_uncertainty && hinted_exec.parent_birth_time_ns == 50 &&
           hinted_exec.parent_host_pid == 42 && hinted_exec.parent_cgroup_uuid.empty() &&
           hinted_exec.parent_mnt_ns_id == 0);
    assert(accepted(observation("42", 4, true, anchor("42")), true));
    assert(!accepted(observation("42", 4, true, anchor("42", false)), true));
    assert(!accepted(observation("42", 4, true, anchor("042")), true));
    assert(!accepted(observation("42", 4, true, {}, 0), true));
    assert(!accepted(observation("42", 4, true, {}, 99), true));
    // The explicitly negotiated legacy contract retains its prior behavior.
    assert(accepted(observation("042", 1, false, {}), false, false));
    assert(!accepted(observation("42", 1, false, anchor("42", false)), false, false));
}

void test_parse_mmap_payload() {
    std::cout << "[TEST] Running test_parse_mmap_payload...\n";
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;

    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, "11111111-2222-3333-4444-555555555555", anchor_bytes);
    encode_string_field(2, "5001", anchor_bytes);
    encode_varint_field(3, 1000000000ULL, anchor_bytes); // birth_time_ns
    encode_varint_field(4, 3000ULL, anchor_bytes);       // host_pid
    encode_varint_field(5, 4026531840ULL, anchor_bytes); // mnt_ns_id
    encode_varint_field(6, 1000ULL, anchor_bytes);       // uid

    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000005ULL, temporal_bytes); // event_time_ns
    encode_varint_field(2, 1000000010ULL, temporal_bytes); // observed_time_ns
    encode_varint_field(3, 1000000015ULL, temporal_bytes); // receive_time_ns
    encode_varint_field(4, 1000000020ULL, temporal_bytes); // process_time_ns
    encode_varint_field(5, 2000000000ULL, temporal_bytes); // validity_time_ns

    std::vector<uint8_t> mmap_bytes;
    encode_tag(1, 2, mmap_bytes); // tag 1: anchor
    encode_varint(anchor_bytes.size(), mmap_bytes);
    mmap_bytes.insert(mmap_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
    encode_string_field(2, "/lib/x86_64-linux-gnu/libc.so.6", mmap_bytes); // backing_path
    encode_varint_field(3, 7ULL, mmap_bytes);                              // prot = PROT_READ|PROT_WRITE|PROT_EXEC
    encode_varint_field(4, 2ULL, mmap_bytes);                              // flags
    encode_varint_field(5, 0x22ULL, mmap_bytes);                           // mmap_flags
    encode_varint_field(6, 0x7fff0000ULL, mmap_bytes);                     // addr
    encode_varint_field(7, 4096ULL, mmap_bytes);                           // len

    std::vector<uint8_t> obs_bytes;
    encode_string_field(1, "evt-mmap-001", obs_bytes);
    encode_tag(2, 2, obs_bytes);
    encode_varint(temporal_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 5ULL, obs_bytes);   // SyscallType::Mmap (5)
    encode_varint_field(4, 501ULL, obs_bytes); // kernel_sequence
    encode_tag(9, 2, obs_bytes);               // tag 9: mmap
    encode_varint(mmap_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), mmap_bytes.begin(), mmap_bytes.end());

    const auto env = sign_observation_envelope(obs_bytes, trusted_keys);
    auto res = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        env.data(), env.size(), trusted_keys);
    assert(res.has_value());
    const auto& ev = res->get();
    assert(!ev.exec_payload.has_value());
    assert(!ev.connect_payload.has_value());
    assert(!ev.file_payload.has_value());
    assert(!ev.lifecycle_payload.has_value());
    assert(ev.mmap_payload.has_value());

    const auto& mmap = ev.mmap_payload.value();
    assert(mmap.event_id == "evt-mmap-001");
    assert(mmap.syscall_type == 5);
    assert(mmap.kernel_sequence == 501);
    assert(mmap.host_boot_uuid == "11111111-2222-3333-4444-555555555555");
    assert(mmap.cgroup_uuid == "5001");
    assert(mmap.birth_time_ns == 1000000000ULL);
    assert(mmap.host_pid == 3000);
    assert(mmap.mnt_ns_id == 4026531840ULL);
    assert(mmap.backing_path == "/lib/x86_64-linux-gnu/libc.so.6");
    assert(mmap.prot == 7);
    assert(mmap.addr == 0x7fff0000ULL);
    assert(mmap.len == 4096ULL);

    auto dag_node = kargus::assess::ProtoDecoder::to_dag_node(mmap);
    assert(dag_node.id == "proc:v1:11111111-2222-3333-4444-555555555555:5001:1000000000:3000:4026531840");
    assert(dag_node.label == "mmap:/lib/x86_64-linux-gnu/libc.so.6");

    kargus::assess::ParsedMmap anon_mmap = mmap;
    anon_mmap.backing_path.clear();
    auto anon_node = kargus::assess::ProtoDecoder::to_dag_node(anon_mmap);
    assert(anon_node.label == "mmap:anon");
}

int main() {
    std::cout << "=== K-ARGUS ProtoDecoder Unit Test Suite ===\n";
    test_reject_legacy_process_exec_payload();
    test_origin_observation_envelope_v2();
    test_parse_observation_event_payload();
    test_reject_corrupted_and_oversized();
    test_parse_observation_event_traversal_uncertainty();
    test_parse_observation_event_parent_lineage();
    test_reject_temporal_and_anchor_ceiling_overflow();
    test_old_reader_unsupported_modality_behavior();
    test_parse_socket_connect_payload();
    test_parse_file_open_payload();
    test_parse_lifecycle_payload();
    test_parse_mmap_payload();
    test_v2_canonical_process_identity_contract();
    std::cout << "✔ All ProtoDecoder tests passed successfully.\n";
    return 0;
}

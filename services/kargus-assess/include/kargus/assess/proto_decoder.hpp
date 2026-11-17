// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#pragma once

#include <cstdint>
#include <cstddef>
#include <array>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <optional>
#include <span>
#include <utility>
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/mesh_ingress.hpp"
#include "kargus/assess/socket_connect.hpp"
#include "kargus/assess/file_open.hpp"
#include "kargus/assess/lifecycle.hpp"
#include "kargus/assess/mmap.hpp"

namespace kargus::assess {

/**
 * Parsed process execution observation extracted from the canonical
 * ObservationEvent (ProcessExecutionEvent) wire contract.
 */
struct ParsedProcessExec {
    std::string event_id;
    uint64_t kernel_sequence{0};
    uint32_t syscall_type{0};
    std::string host_boot_uuid;
    std::string cgroup_uuid;
    uint64_t birth_time_ns{0};
    uint32_t host_pid{0};
    uint64_t mnt_ns_id{0};
    uint32_t uid{0};
    uint32_t gid{0};
    std::string binary_path;
    std::string comm;
    std::vector<std::string> argv;
    std::vector<uint8_t> sha256_digest;
    uint64_t event_time_ns{0};
    uint64_t observed_time_ns{0};
    uint64_t receive_time_ns{0};
    uint64_t process_time_ns{0};
    uint64_t validity_time_ns{0};
    uint32_t clock_dispersion_ns{0};
    uint32_t exec_flags{0};
    bool traversal_uncertainty{false};
    uint32_t parent_pid{0};
    bool has_parent_anchor{false};
    // A signed PID/birth hint has no complete cgroup/namespace identity. Keep
    // its observed facts, but never expose it as an authenticated parent anchor.
    bool parent_identity_incomplete{false};
    std::string parent_host_boot_uuid;
    std::string parent_cgroup_uuid;
    uint64_t parent_birth_time_ns{0};
    uint32_t parent_host_pid{0};
    uint64_t parent_mnt_ns_id{0};
};

/**
 * In-toto DSSE signature entry.
 */
struct ParsedSignature {
    std::string key_id;
    std::vector<uint8_t> sig;
};

struct ParsedOriginTimingV2 {
    std::string origin_boot_uuid;
    uint32_t origin_clock_domain{0};
    uint64_t sample_origin_ns{0};
    uint64_t sample_utc_ns{0};
    uint64_t clock_uncertainty_ns{0};
    uint64_t sample_span_ns{0};
    uint64_t valid_until_utc_ns{0};
    uint32_t clock_quality{0};
};

/** Signed clock metadata parsed from ObservationEnvelopeV2; not a freshness or authority decision. */
struct ParsedObservationEnvelopeV2 {
    uint32_t schema_version{0};
    uint32_t observation_encoding{0};
    size_t observation_offset{0};
    size_t observation_length{0};
    ParsedOriginTimingV2 timing;
};

/**
 * Fully parsed EvidenceObject (O2).
 * Holds exactly one typed payload (exec_payload, connect_payload, file_payload, lifecycle_payload, or mmap_payload).
 */
struct ParsedEvidence {
    // Selected by successful enrolled-key verification, never by signature order.
    std::string verified_signer_key_id;
    uint64_t producer_epoch{0};
    uint64_t producer_sequence{0};
    uint32_t clock_domain{0};
    uint32_t entry_kind{0};
    std::string payload_type;
    std::vector<uint8_t> raw_payload;
    std::vector<ParsedSignature> signatures;
    std::optional<ParsedObservationEnvelopeV2> observation_envelope_v2;
    std::optional<ParsedProcessExec> exec_payload;
    std::optional<ParsedSocketConnect> connect_payload;
    std::optional<ParsedFileOpen> file_payload;
    std::optional<ParsedLifecycle> lifecycle_payload;
    std::optional<ParsedMmap> mmap_payload;

    [[nodiscard]] bool is_local_v2() const noexcept;
    [[nodiscard]] bool has_local_boottime_binding() const noexcept;
    [[nodiscard]] std::span<const uint8_t> original_observation_bytes() const noexcept;
};

/** A parsed evidence object that passed enrolled-key DSSE verification. */
class VerifiedEvidence {
public:
    [[nodiscard]] const ParsedEvidence& get() const noexcept { return evidence_; }
    [[nodiscard]] const ParsedEvidence* operator->() const noexcept { return &evidence_; }
    [[nodiscard]] const ParsedEvidence& operator*() const noexcept { return evidence_; }

private:
    explicit VerifiedEvidence(ParsedEvidence evidence) : evidence_(std::move(evidence)) {}
    ParsedEvidence evidence_;
    friend class ProtoDecoder;
};

// Enrollment binds a verification key ID (or enrolled alias) to its observer.
// Transport sender and observed target identities remain separate from it.
struct RemoteEvidenceEnrollment {
    std::unordered_map<std::string,std::array<uint8_t,32>> keys;
    std::unordered_map<std::string,std::string> sources;
};
class VerifiedMeshEvidence {
public:
    const MeshIngressView& context() const noexcept { return context_; }
    const VerifiedEvidence& evidence() const noexcept { return evidence_; }
    std::span<const uint8_t> request_bytes() const noexcept { return request_; }
    constexpr bool grants_local_action_authority() const noexcept { return false; }
private:
    // Request/context views borrow the caller's original immutable buffer.
    VerifiedMeshEvidence(std::span<const uint8_t> request,MeshIngressView context,VerifiedEvidence evidence)
        :request_(request),context_(context),evidence_(std::move(evidence)) {}
    std::span<const uint8_t> request_;
    MeshIngressView context_;
    VerifiedEvidence evidence_;
    friend class ProtoDecoder;
};

/**
 * Bounded Protobuf wire decoder and DSSE verifier.
 * Conforms to ADR-0004, ADR-0005, ADR-0006, INV-E01, and INV-E07.
 * Uses OpenSSL EVP for Ed25519 verification; no cryptographic primitive is
 * implemented here. Parsing is bounded to the 64 KB envelope ceiling.
 */
enum class EvidenceVerificationFailure { None, Invalid, Unauthenticated };

class ProtoDecoder {
public:
    static constexpr size_t MAX_FRAME_SIZE = 65536; // 64 KB (INV-E07)
    using TrustedEvidenceKeys = std::unordered_map<std::string, std::array<uint8_t, 32>>;

    // Structural identity validation only; it does not authenticate the source.
    static bool is_complete_process_identity(const std::string& boot, const std::string& group,
        uint64_t birth, uint32_t pid, uint64_t mount);

    /**
     * Parses and verifies an EvidenceObject before exposing its typed observation.
     * Returns no value for malformed, unsupported, stale-key, or invalidly signed
     * frames. Uses OpenSSL EVP; no cryptographic primitive is implemented here.
     */
    static std::optional<VerifiedEvidence> parse_and_verify_evidence_object(
        const uint8_t* data, size_t len, const TrustedEvidenceKeys& trusted_keys);
    // Retain the original overload; typed diagnostics do not expose unverified
    // observations or turn an authentication failure into an admission binding.
    static std::optional<VerifiedEvidence> parse_and_verify_evidence_object(
        const uint8_t* data, size_t len, const TrustedEvidenceKeys& trusted_keys,
        EvidenceVerificationFailure& failure);
    static std::optional<VerifiedMeshEvidence> parse_and_verify_mesh_ingress(
        std::span<const uint8_t> body,const RemoteEvidenceEnrollment& enrollment,
        EvidenceVerificationFailure& failure);

    /**
     * Converts a ParsedProcessExec into a CausalDagEngine DagNode.
     */
    static DagNode to_dag_node(const ParsedProcessExec& exec);

    /**
     * Converts a ParsedSocketConnect into a CausalDagEngine DagNode.
     */
    static DagNode to_dag_node(const ParsedSocketConnect& conn);

    /**
     * Converts a ParsedFileOpen into a CausalDagEngine DagNode.
     */
    static DagNode to_dag_node(const ParsedFileOpen& file);

    /**
     * Converts a ParsedLifecycle into a CausalDagEngine DagNode.
     */
    static DagNode to_dag_node(const ParsedLifecycle& lifecycle);

    /**
     * Converts a ParsedMmap into a CausalDagEngine DagNode.
     */
    static DagNode to_dag_node(const ParsedMmap& mmap);

    /**
     * Verifies DSSE signature over parsed evidence envelope.
     */
    static bool verify_dsse(ParsedEvidence& evidence, const TrustedEvidenceKeys& trusted_keys,
        const RemoteEvidenceEnrollment* remote=nullptr,std::string_view observer={});

private:
    static std::optional<ParsedEvidence> parse_envelope(const uint8_t* data, size_t len,bool remote_ids=false);
    static std::optional<VerifiedEvidence> parse_and_verify_evidence_impl(
        const uint8_t* data,size_t len,const TrustedEvidenceKeys& keys,EvidenceVerificationFailure& failure,
        const RemoteEvidenceEnrollment* remote=nullptr,std::string_view observer={});
    template <typename T>
    static bool parse_temporal(const uint8_t* data, size_t len, T& out);
    template <typename T>
    static bool parse_process_anchor(const uint8_t* data, size_t len, T& out);
    static bool parse_parent_anchor(const uint8_t* data, size_t len, ParsedProcessExec& out);
    static bool parse_child_anchor(const uint8_t* data, size_t len, ParsedLifecycle& out);
    static bool parse_exec_event(const uint8_t* data, size_t len, ParsedProcessExec& out);
    static bool parse_connect_event(const uint8_t* data, size_t len, ParsedSocketConnect& out);
    static bool parse_file_event(const uint8_t* data, size_t len, ParsedFileOpen& out);
    static bool parse_lifecycle_event(const uint8_t* data, size_t len, ParsedLifecycle& out);
    static bool parse_mmap_event(const uint8_t* data, size_t len, ParsedMmap& out);
    static bool parse_observation_event(const uint8_t* data, size_t len, ParsedEvidence& out);
};

} // namespace kargus::assess

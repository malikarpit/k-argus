#pragma once
#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/receiver_recovery.hpp"
#include "kargus/assess/evidence_archive.hpp"
#include "kargus/assess/retained_state.hpp"
#include <span>

namespace kargus::assess {
// Receiver-private immutable values. Context references must be independently
// resolved/pinned by the coordinator; a codec round trip proves no admission,
// completed computation, current trust or execution authority.
class AssessmentRecord {
public:
    using Digest=LocalV2Replay::Digest;
    using Write=bool(*)(void*,std::span<const uint8_t>);
    using Read=bool(*)(void*,std::span<uint8_t>);
    struct Identity {
        RecoveryContext context;
        Digest signer{},payload{};
        uint64_t epoch{},sequence{},evaluation_boottime_ns{};
        EvidenceArchive::ArchiveRef archive;
        RetainedState::RevisionRef revision;
    };
    struct InputContext {
        RecoveryCheckpointSelection base_checkpoint;
        uint64_t graph_admission_cut{},analytical_completion_cut{};
    };
    enum class Kind:uint8_t { NoRule=0, RuleResults=1, LifecycleState=2 };
    struct Value {
        Identity identity;
        InputContext input;
        std::string process_entity;
        Kind kind{Kind::NoRule};
        bool context_incomplete{};
        std::vector<ActionProposalObject> results;
    };
    struct Limits {
        uint64_t encoded_bytes{};
        uint32_t rules{},evidence_ids{},string_bytes{};
    };
    enum class Status { Ok,Invalid,ResourceLimit,Corrupt,IdentityMismatch,IoError,AllocationFailure };
    static Digest assessment_id(const Identity&) noexcept;
    static Digest result_id(const Identity&,std::string_view rule_id) noexcept;
    static Status encoded_size(const Value&,const Limits&,uint64_t& out) noexcept;
    static Status write(const Value&,const Limits&,Write,void*,Digest& out_digest);
    // Targets are changed only after the complete frame validates. The caller
    // provides the independently recovered admission identity, not file data.
    static Status read(const Identity& expected,const Limits&,uint64_t exact_bytes,
        Read,void*,Value& out,Digest& out_digest);
};
} // namespace kargus::assess

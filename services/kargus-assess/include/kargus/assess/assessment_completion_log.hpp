#pragma once
#include "kargus/assess/assessment_record.hpp"
#include "kargus/assess/receiver_checkpoint.hpp"
#include <memory>

namespace kargus::assess {
// Immutable result/transition storage only. The coordinator must resolve the
// original input context, publish analytical state, and release exact ownership
// in their separate ordered transactions. This class never does those things.
class AssessmentCompletionLog {
public:
    using Digest=AssessmentRecord::Digest;
    inline static constexpr std::string_view model_version="local-assessment-delta:v1";
    enum class Status { Ok,AlreadyStored,Invalid,Conflict,ResourceLimit,NotRetained,Unknown,Corrupt };
    struct Receipt {
        Digest assessment_id{},record_digest{},next_context_digest{};
        uint64_t epoch{},sequence{},first_journal_sequence{},commit_journal_sequence{},completed_boottime_ns{};
        friend bool operator==(const Receipt&,const Receipt&)=default;
    };
    using Visitor=bool(*)(void*,const AssessmentRecord::Value&,const Receipt&);
    AssessmentCompletionLog(ReceivingJournal&,const ReceiverCheckpoint::CommittedCut&,
        const AssessmentRecord::Limits&,std::span<uint8_t> caller_scratch);
    AssessmentCompletionLog(ReceivingJournal&,const ReceiverCheckpoint::CommittedCut&,
        const AssessmentRecord::Limits&,std::span<uint8_t> caller_scratch,
        const ReceivingCheckpoint& prefix_storage,const ReceivingCheckpoint::Descriptor& prefix,
        uint64_t expected_checkpoint_snapshot = 0);
    // Cold, quiescent export only. The shared coordinator must verify and bind
    // this exact descriptor before selecting/compacting the receiving cut.
    Status save_checkpoint(ReceivingCheckpoint&,uint64_t checkpoint_generation,
        uint64_t snapshot_boottime_ns,const std::optional<ReceivingCheckpoint::Descriptor>& protected_prefix,
        ReceivingCheckpoint::Descriptor& out);

    ~AssessmentCompletionLog();
    AssessmentCompletionLog(const AssessmentCompletionLog&)=delete;
    AssessmentCompletionLog& operator=(const AssessmentCompletionLog&)=delete;
    Status status() const noexcept;
    Digest context_digest() const noexcept;
    uint64_t last_completion_sequence() const noexcept;
    uint64_t stored_count() const noexcept;
    size_t allocated_metadata_bytes() const noexcept;
    // Read-only original input for an exact still-pending admission. This does
    // not finish work or authorize publication; output is unchanged on refusal.
    Status inspect_input(const AssessmentRecord::Identity&,AssessmentRecord::InputContext&);
    Status inspect_input(const ObservationAssessmentWork&,AssessmentRecord::Identity&,AssessmentRecord::InputContext&);
    Status store(const AssessmentRecord::Value&,uint64_t completed_boottime_ns,Receipt&);
    static Digest genesis_context_digest(const ReceiverCheckpoint::CommittedCut&) noexcept;
    // Read-only proof of an exact committed row in this fully validated log.
    // It does not prove canonical publication or permit work ownership release.
    bool confirms(const Receipt&,const Digest& expected_prior_context) const noexcept;

    // Validate the complete log before invoking a read-only visitor. The caller
    // must keep any restored participant state private until its shared cut is
    // validated; inspection is not permission to publish or execute proposals.
    Status visit_stored(Visitor,void*);
private:
    friend class ReceiverCheckpoint;
    bool binds(const ReceivingJournal&) const noexcept;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace kargus::assess

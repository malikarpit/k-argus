#pragma once

#include "kargus/assess/receiver_recovery.hpp"
#include "kargus/assess/historical_verification.hpp"
#include "kargus/assess/local_analytical_checkpoint.hpp"
#include "kargus/assess/receiving_checkpoint.hpp"
#include "kargus/assess/receiving_owners.hpp"
#include "kargus/assess/runtime_receiving.hpp"
#include "kargus/assess/assessment_record.hpp"
#include <vector>

namespace kargus::assess {
class AssessmentCompletionLog;
class AssessmentPublication;
class BaselineB0Evaluator;
class CounterfactualEvaluator;
class CandidateIndependenceModel;
// Cold, single-writer checkpoint coordination. All import targets are private
// and unpublished until Ready; discard them after any failed import. This is
// not the live listener/admission gate and never changes replay. Proved tail
// pin effects are applied only after the whole recovery cut validates.
class ReceiverCheckpoint {
public:
    using Digest = LocalV2Replay::Digest;
    struct Config {
        RecoveryContext context;
        LocalAnalyticalCheckpoint::Config analytical;
        uint64_t byte_limit{}, graph_byte_limit{}, work_byte_limit{};
        size_t reconciliation_byte_limit{};
    };
    struct Parts {
        HistoricalVerificationCatalog& historical;
        RetainedState& retained;
        ReceivingOwners& owners;
        CausalDagEngine& graph;
        LocalAnalyticalCheckpoint::WindowMap& windows;
        LocalAnalyticalCheckpoint::RegisterMap& registers;
        RuntimeReceivingParticipant& work;
    };
    enum class Status {
        Ok, Invalid, Busy, Corrupt, ResourceLimit, Inconsistent,
        BindingMismatch, JournalTailRequired, Unknown, AlreadyCompleted,
    };
    class CommittedCut {
    public:
        CommittedCut(const CommittedCut&)=default;
        CommittedCut& operator=(const CommittedCut&)=default;
        const RecoveryBinding& binding() const noexcept { return binding_; }
        const ReceivingCheckpoint::Descriptor& checkpoint() const noexcept { return checkpoint_; }
        bool history_incomplete() const noexcept { return history_incomplete_; }
    private:
        friend class ReceiverCheckpoint;
        CommittedCut(const RecoveryBinding& binding,const ReceivingCheckpoint::Descriptor& checkpoint,bool incomplete)
            :binding_(binding),checkpoint_(checkpoint),history_incomplete_(incomplete){}
        RecoveryBinding binding_;
        ReceivingCheckpoint::Descriptor checkpoint_;
        bool history_incomplete_;
    };
    // A verified publication checkpoint, not an admission/authority token.
    class AssessmentCut {
    public:
        const ReceivingCheckpoint::Descriptor& checkpoint() const noexcept { return checkpoint_; }
        const ReceivingCheckpoint::Descriptor& prefix() const noexcept { return prefix_; }
        uint64_t published_sequence() const noexcept { return published_; }
        uint64_t evaluation_boottime_ns() const noexcept { return evaluation_; }
        uint64_t result_count() const noexcept { return count_; }
        const Digest& context_digest() const noexcept { return context_; }
        uint64_t snapshot_boottime_ns() const noexcept { return snapshot_; }
        const Digest& analytical_digest() const noexcept { return analytical_; }
    private:
        friend class ReceiverCheckpoint;
        AssessmentCut(const ReceivingCheckpoint::Descriptor& checkpoint,const ReceivingCheckpoint::Descriptor& prefix,
            uint64_t published,uint64_t evaluation,uint64_t count,const Digest& context,uint64_t snapshot,const Digest& analytical)
            :checkpoint_(checkpoint),prefix_(prefix),published_(published),evaluation_(evaluation),count_(count),context_(context),snapshot_(snapshot),analytical_(analytical){}
        ReceivingCheckpoint::Descriptor checkpoint_,prefix_;
        uint64_t published_,evaluation_,count_;
        Digest context_;
        uint64_t snapshot_;
        Digest analytical_;
    };
    // Receiver-owned immutable pure-computation input, not freshness, ownership
    // release or execution authority. Constructed only from verified sources.
    class AssessmentInput {
    public:
        const AssessmentRecord::Identity& identity() const noexcept { return identity_; }
        const AssessmentRecord::InputContext& input() const noexcept { return input_; }
        const CausalDagEngine& graph() const noexcept { return graph_; }
        const LocalAnalyticalCheckpoint::WindowMap& windows() const noexcept { return windows_; }
        const LocalAnalyticalCheckpoint::RegisterMap& registers() const noexcept { return registers_; }
        ~AssessmentInput()=default;
        AssessmentInput(const AssessmentInput&)=delete;
        AssessmentInput& operator=(const AssessmentInput&)=delete;
    private:
        friend class ReceiverCheckpoint;
        AssessmentInput(const AssessmentRecord::Identity& identity,const AssessmentRecord::InputContext& input)
            :identity_(identity),input_(input){}
        AssessmentRecord::Identity identity_;
        AssessmentRecord::InputContext input_;
        CausalDagEngine graph_;
        LocalAnalyticalCheckpoint::WindowMap windows_;
        LocalAnalyticalCheckpoint::RegisterMap registers_;
    };
    Status restore_assessment_input(const ReceivingCheckpoint&,ReceivingJournal&,
        const ObservationAssessmentWork&,std::span<uint8_t> frame_scratch,
        const AssessmentRecord::Limits&,std::span<uint8_t> result_scratch,
        std::unique_ptr<AssessmentInput>& out,const ReceivingCheckpoint* prefix_storage=nullptr) const;
    ReceiverCheckpoint(const Config&, Parts, EvidenceArchive&, LocalV2Replay&);
    RecoveryState state() const noexcept { return state_; }
    // Call only at a complete transaction boundary. The binding's cut is
    // selected in the journal only after this complete checkpoint is verified.
    Status save(ReceivingCheckpoint&, const RecoveryBinding&, uint64_t snapshot_boottime_ns,
        const std::optional<ReceivingCheckpoint::Descriptor>& protected_checkpoint,
        ReceivingCheckpoint::Descriptor& out);
    Status save_with_assessments(ReceivingCheckpoint&,const RecoveryBinding&,uint64_t snapshot_boottime_ns,
        const std::optional<ReceivingCheckpoint::Descriptor>& protected_checkpoint,
        AssessmentCompletionLog&,const AssessmentPublication&,ReceivingCheckpoint& prefix_storage,
        const std::optional<ReceivingCheckpoint::Descriptor>& protected_prefix,ReceivingCheckpoint::Descriptor& out);
    bool validates_assessment_checkpoint(const ReceivingCheckpoint&,const ReceivingCheckpoint& prefix_storage,
        const ReceivingCheckpoint::Descriptor&) const;
    Status restore(ReceivingCheckpoint&, const ReceivingCheckpoint::Descriptor&,
        const RecoveryJournalAnchor&, uint64_t validated_now_boottime_ns,
        std::span<uint8_t> frame_scratch);
    Status restore_with_admission_tail(ReceivingCheckpoint&, const ReceivingCheckpoint::Descriptor&,
        const ReceivingJournal&, uint64_t validated_now_boottime_ns, std::span<uint8_t> frame_scratch);
    // Explicit result-aware recovery of an uncompacted original cut. Results
    // restore before work publication; completed work still owns its pins.
    Status restore_with_assessment_tail(ReceivingCheckpoint&, const ReceivingCheckpoint::Descriptor&,
        ReceivingJournal&, uint64_t validated_now_boottime_ns, std::span<uint8_t> frame_scratch,
        const AssessmentRecord::Limits&, std::span<uint8_t> result_scratch);
    Status restore_with_assessment_tail(ReceivingCheckpoint&,const ReceivingCheckpoint::Descriptor&,
        ReceivingJournal&,uint64_t validated_now_boottime_ns,std::span<uint8_t> frame_scratch,
        const AssessmentRecord::Limits&,std::span<uint8_t> result_scratch,const ReceivingCheckpoint& prefix_storage);
    // One Zone2 completion transaction. Original input is required if the live
    // graph/analytical projection has advanced beyond this admission. Result
    // output changes only on successful commit; pins/owners are not released.
    Status assess_and_complete(ReceivingJournal&,AssessmentCompletionLog&,AssessmentPublication&,
        const ObservationAssessmentWork&,const AssessmentInput* original_input,
        BaselineB0Evaluator&,CounterfactualEvaluator&,CandidateIndependenceModel&,
        uint64_t completed_boottime_ns,AssessmentRecord::Value& out);
    Status release_completed_assessment_owner(
        ReceivingJournal& journal,
        const ObservationAssessmentWork& work,
        uint64_t transition_boottime_ns);
    const ObservationAssessmentWork* next_unfinished_assessment() const noexcept;
    uint64_t restored_assessment_count() const noexcept { return restored_assessment_count_; }
    // Cold pure assessment view for an actual outstanding work reference.
    // Requires the exact admission row after the selected base checkpoint.
    // Output changes only on success. Missing original checkpoint/journal range
    // refuses; a newer current projection is never substituted for history.
    Status restore_graph_at_admission(const ReceivingCheckpoint&,const ReceivingJournal&,
        uint64_t admission_sequence,const ObservationAssessmentWork& owned_work,
        std::span<uint8_t> frame_scratch,CausalDagEngine& out) const;
    // No automatic newest-file/legacy fallback. This is a historical receiving
    // witness only; current admission trust/freshness still apply independently.
    std::optional<CommittedCut> selected_cut(const ReceivingCheckpoint&,const ReceivingJournal&) const;
    std::optional<AssessmentCut> assessment_cut(const ReceivingCheckpoint&,const ReceivingCheckpoint& prefix_storage,
        const ReceivingJournal&) const;
private:
    Config config_;
    Parts parts_;
    EvidenceArchive& archive_;
    LocalV2Replay& replay_;
    RecoveryState state_{RecoveryState::Closed};
    std::optional<RecoveryBinding> verified_binding_;
    ReceivingCheckpoint::Descriptor verified_checkpoint_{};
    struct AssessmentBinding {
        ReceivingCheckpoint::Descriptor prefix;
        uint64_t published_sequence{},evaluation_time{},result_count{};
        Digest context{};
        friend bool operator==(const AssessmentBinding&,const AssessmentBinding&)=default;
    };
    std::optional<AssessmentBinding> verified_assessments_;
    std::optional<AssessmentBinding> live_assessments_;
    Digest verified_analytical_digest_{};
    uint64_t verified_analytical_snapshot_{};
    bool assessments_restored_{};
    uint64_t restored_assessment_count_{};
    struct CompletedWorkItem {
        AssessmentRecord::Identity identity{};
        uint64_t commit_journal_sequence{};
        Digest record_digest{};
    };
    std::array<CompletedWorkItem,RuntimeReceivingParticipant::kWorkSlots> completed_work_{};
    size_t completed_work_count_{};
    struct AssessmentImport;
    Status save_impl(ReceivingCheckpoint&,const RecoveryBinding&,uint64_t,
        const std::optional<ReceivingCheckpoint::Descriptor>&,ReceivingCheckpoint::Descriptor&,const AssessmentBinding*);
    Status restore_impl(ReceivingCheckpoint&,const ReceivingCheckpoint::Descriptor&,
        const RecoveryJournalAnchor&,const ReceivingJournal*,uint64_t,std::span<uint8_t>,AssessmentImport* = nullptr);
    static bool reconstruct_historical_work(const ReceiverCheckpoint&,const AssessmentRecord::Value&,
        std::span<uint8_t> scratch,ObservationAssessmentWork& out);
    struct ArchivePinChange {
        uint64_t cause{},sequence{};
        EvidenceArchive::ArchiveRef reference{};
        uint32_t expected{},resulting{};
    };
    using ArchivePinPlan=std::vector<ArchivePinChange>;
    Status restore_admission_records(const ReceivingJournal&,const RecoveryBinding&,
        const LocalV2Replay::Snapshot&,RuntimeReceivingParticipant::RestoreReservation,
        uint64_t,std::span<uint8_t>,ArchivePinPlan&,AssessmentCompletionLog* validated_assessments = nullptr);
    Status reconcile(std::span<uint8_t>, const RuntimeReceivingParticipant::RestoreReservation*,
        uint64_t snapshot,const ArchivePinPlan* pin_plan = nullptr);
};
}  // namespace kargus::assess

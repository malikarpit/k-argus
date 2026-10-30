#pragma once

#include "kargus/assess/receiver_checkpoint.hpp"

namespace kargus::assess {
// Single-writer local-v2 admission transaction. This is not the listener gate:
// startup must restore/select a complete cut before constructing this adapter.
// Completion and authority are separate from the admission record.
class DurableReceivingParticipant final : public AdmissionParticipant {
public:
    struct Config {
        RecoveryContext context;
        LocalV2Replay::Digest admission_policy{};
        uint32_t verified_ingress_uid{};
    };
    DurableReceivingParticipant(const Config&, RuntimeReceivingParticipant&,
        ReceivingOwners&, HistoricalVerificationCatalog&, ReceivingJournal&,
        LocalV2Replay&, const ProtoDecoder::TrustedEvidenceKeys&,
        const std::optional<ReceiverCheckpoint::CommittedCut>& selected);
    ~DurableReceivingParticipant() override;
    Status status() const noexcept;
    Status confirm_prior_admission(const VerifiedEvidence&, const RetainedState::SignerId&,
        const LocalV2Replay::Digest&) const noexcept override;
    Status prepare_observation(const VerifiedEvidence&, const RetainedState::EvidenceRef&,
        uint64_t trusted_now, Reservation&) override;
    Status commit_observation(const VerifiedEvidence&, Reservation, RetainedState::RevisionRef) override;
    bool finalize_observation(Reservation) noexcept override;
    void cancel_exec(Reservation) noexcept override;
    void mark_unknown() noexcept override;
    static ReceivingOwners::OwnerId assessment_id(const RecoveryContext&,
        const RetainedState::SignerId&, uint64_t epoch, uint64_t sequence,
        const LocalV2Replay::Digest& payload) noexcept;
private:
    struct Pending {
        ReceivingJournal::Entry entry{};
        ReceivingJournal::Reservation journal{};
        ReceivingOwners::Reservation owner{};
        Reservation runtime{};
        bool owner_committed{}, runtime_committed{};
    };
    Config config_;
    RuntimeReceivingParticipant& runtime_;
    ReceivingOwners& owners_;
    HistoricalVerificationCatalog& historical_;
    ReceivingJournal& journal_;
    LocalV2Replay& replay_;
    const ProtoDecoder::TrustedEvidenceKeys& keys_;
    const std::optional<ReceiverCheckpoint::CommittedCut>& selected_;
    std::optional<Pending> pending_;
    bool failed_{true};
    bool selected_matches() const noexcept;
    bool replay_consumed(const Pending&) const noexcept;
    bool append(Pending&, ReceivingJournal::Kind) noexcept;
    void fail() noexcept;
};
} // namespace kargus::assess

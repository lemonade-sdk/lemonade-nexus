#pragma once

// The challenge and evidence exchange (class structure 11, architecture 9).
//
// The service issues one-shot challenges, runs the verifier on the evidence
// that answers them, and keeps the latest verdict per node. It applies the
// per-node, per-epoch attestation budget. It does not decide eligibility and
// it does not select Tier 1 members; the verdict flows to the policy and the
// epoch layers.

#include <LemonadeNexus/Security/Attestation/AttestationTypes.hpp>
#include <LemonadeNexus/Security/Attestation/AttestationState.hpp>
#include <LemonadeNexus/Security/Attestation/AttestationVerifier.hpp>
#include <LemonadeNexus/Security/Attestation/LinuxAttestationProfile.hpp>
#include <LemonadeNexus/Security/Attestation/SvsmAkEnrollment.hpp>
#include <LemonadeNexus/Security/Policy/RefillingBudget.hpp>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <utility>

namespace nexus::security {

/// Why receive_enrollment_evidence produced no offer. The router carries the
/// value as its ServiceRejected code, so a refused enrollment is diagnosable
/// from the drop line alone.
enum class EnrollmentRefusal : uint16_t {
    None = 0,
    /// No live enrollment challenge this evidence answers, or the identity
    /// signature does not verify.
    ChallengeMismatch,
    /// The platform payload is not an SVSM enrollment bundle.
    EvidenceMalformed,
    /// verify_svsm_ak_enrollment_identity refused the attested identity.
    IdentityRejected,
    /// MakeCredential material could not be built for the attested EK/AK.
    ActivationUnavailable,
    /// No deferred challenge exists to resume after activation.
    DeferredMissing,
};

class AttestationService {
public:
    /// `network_id` is stated, never defaulted: an all-zero network is a real
    /// value, and a service that silently used one would accept a challenge
    /// from any mesh that did the same.
    AttestationService(NetworkId network_id, LinuxAttestationProfile profile,
                       AmdRevocationSource revocation = {},
                       std::filesystem::path state_directory = {});

    [[nodiscard]] const NetworkId& network_id() const { return network_id_; }

    /// Issues a fresh challenge for one attempt. Returns nullopt when the
    /// node spent its attestation budget for this epoch.
    ///
    /// The purpose decides the context: Eligibility computes its canonical
    /// context here and `context` must stay empty; FinalEpochReadiness and
    /// StorageUnlock must supply their bound context and an empty one is
    /// refused. There is no unbound final or storage-unlock challenge.
    ///
    /// StorageUnlock challenges live in their own lane: one never replaces a
    /// pending eligibility or final-readiness challenge for the same node, and
    /// the reverse. Their budget is kStorageUnlockAttemptsPerRequesterPerEpoch
    /// challenges per node and epoch, and a spent one returns after
    /// kStorageUnlockAttemptRefillMs; the holder bounds served partials
    /// separately. `now_ms` is the caller's steady clock in milliseconds and
    /// is read for StorageUnlock only.
    [[nodiscard]] std::optional<AttestationChallenge> create_challenge(
        const NodeId& node, const crypto::Ed25519PublicKey& node_key,
        IncarnationId incarnation, EpochId epoch, AttestationPurpose purpose,
        const Digest& context = {}, uint64_t now_ms = 0);

    /// Examines evidence against the pending challenge for its node. The
    /// challenge is consumed: a second answer to the same challenge fails.
    [[nodiscard]] AttestationVerdict receive_evidence(const AttestationEvidence& evidence);

    /// Enrollment evidence creates exactly one short-lived activation offer.
    /// Ordinary evidence returns nullopt here and is handled by receive_evidence.
    /// On nullopt, `refusal` (when given) names the refusing condition.
    [[nodiscard]] std::optional<SvsmAkActivationOfferMessage> receive_enrollment_evidence(
        const AttestationEvidence& evidence, const NodeId& observer,
        EnrollmentRefusal* refusal = nullptr);

    /// Complete one live activation, persist it, and issue the deferred normal
    /// challenge.  No challenge is returned unless the durable record exists.
    [[nodiscard]] std::optional<AttestationChallenge> receive_activation_response(
        const SvsmAkActivationResponseMessage& response);

    /// The live challenge for `node` in the lane of `purpose` (the mesh lane
    /// for every purpose except StorageUnlock).
    [[nodiscard]] std::optional<AttestationChallenge> pending_challenge(
        const NodeId& node, AttestationPurpose purpose = AttestationPurpose::Eligibility) const;

    /// Frees the attempt budget for one subject. Only the lifecycle driver's
    /// paced bootstrap retries call this; the budget still caps each burst.
    void reset_attempts(EpochId epoch, const NodeId& node) { attempts_.erase({epoch, node}); }

    [[nodiscard]] std::optional<AttestationVerdict> verdict(const NodeId& node) const;

    [[nodiscard]] const LinuxAttestationProfile& profile() const { return profile_; }
    [[nodiscard]] const Digest& policy_digest() const { return policy_digest_; }

    /// Replaces the profile after a newer release approval was accepted
    /// (Design-Auto-Update Phase 2). Rebuilds the verifier and the policy
    /// digest. Pending challenges keep the old policy digest, so their answers
    /// fail and are asked again; verdicts already given stay as they are.
    void replace_profile(LinuxAttestationProfile profile);

    /// Eligibility challenges issued for one node and epoch.
    [[nodiscard]] uint32_t attempts(const NodeId& node, EpochId epoch) const;

    /// Final-readiness challenges issued for one node under one plan-bound
    /// context. The bucket dies with its attempt: a replacement plan carries
    /// a fresh one, so exhaustion fails an attempt, never an identity.
    [[nodiscard]] uint32_t final_attempts(const NodeId& node, const Digest& context) const;

private:
    NetworkId network_id_;
    LinuxAttestationProfile profile_;
    Digest policy_digest_;
    // Declared before verifier_: verifier_ is initialized from both.
    AmdRevocationSource revocation_;
    AttestationVerifier verifier_;
    AttestationCheckpointStore checkpoints_;
    SvsmActivationStore activations_;

    struct DeferredChallenge {
        AttestationPurpose purpose{AttestationPurpose::Eligibility};
        Digest context{};
        EpochId epoch{};
    };
    struct PendingActivation {
        std::optional<SvsmAkActivationExchange> exchange;
        Digest enrollment_evidence_digest{};
        std::string ak_spki_b64;
        DeferredChallenge deferred;
    };

    /// Pending challenges keyed by node and lane. The storage-unlock lane is
    /// separate, so a holder's unlock challenge cannot cancel a member's
    /// eligibility or final-readiness challenge. A PlatformEnrollment
    /// challenge uses the mesh lane whatever purpose it defers, so an
    /// enrollment for an unlock can still replace a pending mesh challenge for
    /// a node not yet enrolled here; the replaced exchange fails and is
    /// retried.
    /// UpgradeHealth has its own lane too, so a witness's upgrade challenge
    /// never cancels an eligibility or final-readiness challenge.
    enum class ChallengeLane : uint8_t { Mesh, StorageUnlock, UpgradeHealth };
    [[nodiscard]] static ChallengeLane lane_of(AttestationPurpose purpose) {
        switch (purpose) {
            case AttestationPurpose::StorageUnlock: return ChallengeLane::StorageUnlock;
            case AttestationPurpose::UpgradeHealth: return ChallengeLane::UpgradeHealth;
            default: return ChallengeLane::Mesh;
        }
    }
    std::map<std::pair<NodeId, ChallengeLane>, AttestationChallenge> pending_;
    std::map<std::pair<EpochId, NodeId>, RefillingBudget> storage_attempts_;
    /// Keyed by the upgrade-health context: one chain position per bucket.
    std::map<std::pair<NodeId, Digest>, uint32_t> upgrade_attempts_;
    std::map<NodeId, DeferredChallenge> deferred_;
    std::map<NodeId, PendingActivation> pending_activations_;
    std::map<NodeId, AttestationVerdict> verdicts_;
    std::map<std::pair<EpochId, NodeId>, uint32_t> attempts_;
    /// Keyed by the plan-bound context, so each attempt is its own bucket.
    /// Size-capped: a pruned stale bucket could only re-open a superseded
    /// attempt's budget, whose challenges no current context accepts.
    std::map<std::pair<NodeId, Digest>, uint32_t> final_attempts_;
    /// Last enrollment-refusal warn per node: one line per node per window,
    /// so a looping candidate cannot flood warn. Size-capped like the above.
    std::map<NodeId, std::chrono::steady_clock::time_point> refusal_logged_;

    void log_enrollment_refusal(const NodeId& node, const std::string& failure);

    [[nodiscard]] AttestationChallenge make_challenge(
        const NodeId& node, const crypto::Ed25519PublicKey& node_key,
        IncarnationId incarnation, EpochId epoch, AttestationPurpose purpose,
        const Digest& context);
};

}  // namespace nexus::security

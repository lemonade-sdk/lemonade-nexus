// What a verifier does with a server that rebooted.
//
// A reboot starts a new IMA log and gives the vTPM new keys, so the subject can
// prove everything except that its log continues the one the verifier last saw.
// The subject here answers the way nexus-attestd does: it refuses to resume a
// log this boot does not contain, and the bundle it then sends is empty.
//
// Everything is the product's code except two AMD checks, which need a key only
// AMD holds: this executable compiles EvidenceSnpSvsmVtpm.cpp with the report
// signature and revocation checks replaced by the two functions below.

#include "support/snp_report_fixtures.hpp"

#include <LemonadeNexus/Crypto/CryptoTypes.hpp>
#include <LemonadeNexus/Security/Attestation/AttestationService.hpp>
#include <LemonadeNexus/Security/EvidenceBinding.hpp>
#include <LemonadeNexus/Security/MeasurementIma.hpp>
#include <LemonadeNexus/Security/Policy/SecurityConstants.hpp>

#include <openssl/hmac.h>
#include <openssl/rsa.h>
#include <sodium.h>

#include <cstring>
#include <filesystem>
#include <map>
#include <string>

namespace nexus::security {

EVP_PKEY* g_reboot_test_amd_key = nullptr;

SnpVerifyResult reboot_test_verify_snp_signature(const SnpReport& report,
                                                 std::span<const uint8_t>, std::string_view) {
    return nexus_test::verify_test_signature(g_reboot_test_amd_key, report);
}

SnpVerifyResult reboot_test_verify_snp_revocation(std::span<const uint8_t>, std::string_view,
                                                  const AmdRevocationState&) {
    return {true, {}};
}

}  // namespace nexus::security

namespace {

using namespace nexus::security;
using nexus_test::binary_entry;

constexpr const char* kServer = "/usr/bin/lemonade-nexus";
constexpr const char* kCollector = "/usr/bin/nexus-attestd";
constexpr uint8_t kServerFill = 0x66;
constexpr uint8_t kCollectorFill = 0x77;

std::string hex32(uint8_t fill) {
    return nexus::crypto::to_hex(std::vector<uint8_t>(32, fill));
}

uint8_t boot_pcr(uint32_t index) { return static_cast<uint8_t>(index + 1); }

/// The raw TPMT_PUBLIC of a restricted decrypt EK with a real modulus.
std::vector<uint8_t> ek_public_with_modulus(std::span<const uint8_t> modulus) {
    auto out = nexus_test::rsa_public(0xa5, true);
    std::copy(modulus.begin(), modulus.end(), out.end() - 256);
    return out;
}

std::vector<uint8_t> hmac(std::span<const uint8_t> key, std::span<const uint8_t> data) {
    std::vector<uint8_t> out(32);
    unsigned size = 0;
    EXPECT_NE(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(),
                   data.size(), out.data(), &size), nullptr);
    return out;
}

/// TPM2_ActivateCredential for the 32-byte secret the verifier sends.
std::vector<uint8_t> activate_credential(EVP_PKEY* ek, std::span<const uint8_t> ak_name,
                                         const SvsmAkActivationOffer& offer) {
    std::vector<uint8_t> seed(512);
    std::size_t seed_size = seed.size();
    EVP_PKEY_CTX* rsa = EVP_PKEY_CTX_new(ek, nullptr);
    static constexpr char kIdentity[] = "IDENTITY";
    void* label = OPENSSL_memdup(kIdentity, sizeof(kIdentity));
    const bool opened =
        EVP_PKEY_decrypt_init(rsa) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(rsa, RSA_PKCS1_OAEP_PADDING) == 1 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(rsa, EVP_sha256()) == 1 &&
        EVP_PKEY_CTX_set_rsa_mgf1_md(rsa, EVP_sha256()) == 1 &&
        EVP_PKEY_CTX_set0_rsa_oaep_label(rsa, label, sizeof(kIdentity)) == 1 &&
        EVP_PKEY_decrypt(rsa, seed.data(), &seed_size, offer.encrypted_secret.data() + 2,
                         offer.encrypted_secret.size() - 2) == 1;
    EVP_PKEY_CTX_free(rsa);
    if (!opened) return {};
    seed.resize(seed_size);

    // KDFa(seed, "STORAGE", ak_name) for AES-128.
    std::vector<uint8_t> input;
    nexus_test::put_u32(input, 1);
    for (const char c : std::string_view{"STORAGE"}) input.push_back(static_cast<uint8_t>(c));
    input.push_back(0);
    input.insert(input.end(), ak_name.begin(), ak_name.end());
    nexus_test::put_u32(input, 128);
    const auto key = hmac(seed, input);

    // TPM2B_ID_OBJECT: size, integrity TPM2B (2 + 32), then the ciphertext.
    const std::vector<uint8_t> sealed(offer.credential_blob.begin() + 2 + 34,
                                      offer.credential_blob.end());
    std::vector<uint8_t> plain(sealed.size() + 16);
    const std::array<uint8_t, 16> iv{};
    int size = 0;
    EVP_CIPHER_CTX* aes = EVP_CIPHER_CTX_new();
    EXPECT_EQ(EVP_DecryptInit_ex(aes, EVP_aes_128_cfb(), nullptr, key.data(), iv.data()), 1);
    EXPECT_EQ(EVP_DecryptUpdate(aes, plain.data(), &size, sealed.data(),
                                static_cast<int>(sealed.size())), 1);
    EVP_CIPHER_CTX_free(aes);
    return {plain.begin() + 2, plain.begin() + size};
}

/// One server: its identity survives a reboot, its vTPM keys and log do not.
struct Subject {
    nexus::crypto::Ed25519PublicKey pub{};
    nexus::crypto::Ed25519PrivateKey priv{};
    NodeId id;
    EVP_PKEY* amd;

    std::unique_ptr<nexus_test::RsaKey> ek;
    std::unique_ptr<nexus_test::RsaKey> ak;
    std::vector<uint8_t> log;
    uint8_t measurement{0x44};
    std::map<uint32_t, uint8_t> boot_pcrs;

    explicit Subject(EVP_PKEY* amd_key) : amd(amd_key) {
        crypto_sign_keypair(pub.data(), priv.data());
        id.bytes = pub;
        boot(40);
    }

    /// `events` unrelated files are measured before the two Nexus programs, so
    /// two boots never share a log prefix.
    void boot(int events, uint8_t server_fill = kServerFill) {
        ek = nexus_test::gen_rsa_key();
        ak = nexus_test::gen_rsa_key();
        boot_pcrs.clear();
        for (const uint32_t index : kSvsmEvidencePcrs)
            if (index != kImaPcr) boot_pcrs[index] = boot_pcr(index);
        log.clear();
        for (int i = 0; i < events; ++i)
            measure("/usr/lib/" + std::to_string(events) + "-" + std::to_string(i), 0x10);
        measure(kServer, server_fill);
        measure(kCollector, kCollectorFill);
    }

    void measure(const std::string& path, uint8_t fill) {
        const auto entry = binary_entry(path, fill);
        log.insert(log.end(), entry.begin(), entry.end());
    }

    std::vector<uint8_t> ek_public() const { return ek_public_with_modulus(ek->modulus); }
    std::vector<uint8_t> ak_public() const {
        return nexus_test::rsa_public_with_modulus(ak->modulus);
    }

    AttestationEvidence answer(const AttestationChallenge& challenge) const {
        AttestationEvidence out;
        out.network_id = challenge.network_id;
        out.challenge_digest = challenge_digest(challenge);
        out.node_id = challenge.node_id;
        out.incarnation = challenge.incarnation;
        out.epoch = challenge.epoch;
        out.security_ruleset = challenge.security_ruleset;
        out.consensus_ruleset = challenge.consensus_ruleset;
        out.profile_id = challenge.profile_id;
        out.profile_ruleset = challenge.profile_ruleset;
        out.purpose = challenge.purpose;
        out.context_digest = challenge.context_digest;
        out.ima_mode = challenge.ima_mode;
        const auto bundle = collect(challenge, out.challenge_digest);
        out.ima_bytes = bundle.ima_binary_log.size();
        out.ima_digest = raw_ima_digest(bundle.ima_binary_log);
        out.platform = bundle;
        const auto digest = evidence_signing_digest(out);
        crypto_sign_detached(out.identity_signature.data(), nullptr, digest.data(),
                             digest.size(), priv.data());
        return out;
    }

    SvsmAkActivationResponseMessage activate(const SvsmAkActivationOfferMessage& offer) const {
        SvsmAkActivationResponseMessage out;
        out.network_id = offer.network_id;
        out.subject_node = offer.subject_node;
        out.incarnation = offer.incarnation;
        out.epoch = offer.epoch;
        out.profile_id = offer.profile_id;
        out.profile_ruleset = offer.profile_ruleset;
        out.observer = offer.observer;
        out.activation_context = offer.activation.enrollment_context;
        out.activated_secret = activate_credential(
            ek->pkey, parse_tpmt_public_rsa(ak_public())->name, offer.activation);
        const auto digest = svsm_ak_activation_response_digest(out);
        crypto_sign_detached(out.identity_signature.data(), nullptr, digest.data(),
                             digest.size(), priv.data());
        return out;
    }

private:
    SnpSvsmVtpmEvidence collect(const AttestationChallenge& challenge,
                                const Digest& digest) const {
        SnpSvsmVtpmEvidence out;
        std::vector<uint8_t> transferred = log;
        if (challenge.purpose == AttestationPurpose::PlatformEnrollment) {
            transferred.clear();
        } else if (challenge.ima_mode == ImaEvidenceMode::Resume) {
            auto suffix = ima_binary_suffix_after_checkpoint(
                log, challenge.ima_prior_event_count, challenge.ima_prior_pcr10);
            if (!suffix) return {};
            transferred = std::move(*suffix);
        }
        out.ek_manifest = ek_public();
        out.ak_public = ak_public();
        out.svsm_report = nexus_test::report(
            0, measurement, 0x55, nexus_test::service_report_data(digest, out.ek_manifest), amd);
        out.guest_report =
            nexus_test::report(2, measurement, 0x55, svsm_report_nonce(digest), amd);
        out.binary_path = kCollector;
        out.binary_sha256 = hex32(kCollectorFill);
        out.ima_binary_log = transferred;
        out.runtime_no_new_privs = "1";
        out.runtime_seccomp_mode = "2";
        std::array<uint8_t, 32> zero{};
        const auto replay = replay_ima_binary_from(*parse_ima_binary(log), 0, zero);
        for (const uint32_t index : kSvsmEvidencePcrs) {
            const std::vector<uint8_t> value =
                index == kImaPcr
                    ? std::vector<uint8_t>(replay->pcr10.begin(), replay->pcr10.end())
                    : std::vector<uint8_t>(32, boot_pcrs.at(index));
            out.pcr_values.insert(out.pcr_values.end(), value.begin(), value.end());
        }
        const auto bound = evidence_binding(digest, pub, std::vector<uint8_t>(32, kCollectorFill));
        out.tpms_attest = nexus_test::build_quote({bound.begin(), bound.end()},
                                                  nexus_test::sha256_of(out.pcr_values),
                                                  {0x93, 0x07, 0x00});
        out.tpm_signature = nexus_test::sign_tpmt_rsa(ak->pkey, out.tpms_attest);
        return out;
    }
};

LinuxAttestationProfile release_profile() {
    auto profile = linux_attestation_profile_v2_svsm();
    profile.snp.min_tcb = {9, 0, 23, 72};
    profile.snp.expected_measurements_hex = {std::string(96, '4')};
    profile.ima_policy_digest.fill(0x31);
    profile.approved_paths = {{kServer, {hex32(kServerFill)}},
                              {kCollector, {hex32(kCollectorFill)}}};
    for (const uint32_t index : kSvsmBootPcrs)
        profile.expected_pcrs.emplace_back(index, hex32(boot_pcr(index)));
    return profile;
}

class RebootRecovery : public ::testing::Test {
protected:
    static constexpr uint64_t kEpoch = 125;

    nexus_test::P384Key amd;
    std::filesystem::path state;
    NetworkId network{};
    Digest unlock_context{};
    NodeId holder;
    std::unique_ptr<AttestationService> service;
    std::unique_ptr<Subject> subject;

    void SetUp() override {
        ASSERT_GE(sodium_init(), 0);
        g_reboot_test_amd_key = amd.key;
        network.fill(0xA0);
        unlock_context.fill(0x5a);
        holder.bytes.fill(0x0b);
        state = std::filesystem::temp_directory_path() /
                ("nexus-reboot-" + std::to_string(randombytes_random()));
        subject = std::make_unique<Subject>(amd.key);
        restart_verifier();
    }
    void TearDown() override { std::filesystem::remove_all(state); }

    /// The verifier's memory (budgets, pending challenges) goes, its files stay.
    void restart_verifier() {
        service.reset();
        service = std::make_unique<AttestationService>(network, release_profile(),
                                                       AmdRevocationSource{}, state);
    }

    std::filesystem::path checkpoints() const {
        return state / "attestation-checkpoints" / "ima-checkpoints.json";
    }

    /// One challenge and whatever it leads to. Enrollment, when the verifier
    /// asks for it, runs to the deferred challenge and its verdict.
    AttestationVerdict exchange(AttestationPurpose purpose = AttestationPurpose::StorageUnlock) {
        const Digest context =
            purpose == AttestationPurpose::Eligibility ? Digest{} : unlock_context;
        AttestationVerdict refused;
        auto challenge = service->create_challenge(subject->id, subject->pub, IncarnationId{1},
                                                   EpochId{kEpoch}, purpose, context);
        if (!challenge) {
            ADD_FAILURE() << "no attempt left";
            return refused;
        }
        if (challenge->purpose == AttestationPurpose::PlatformEnrollment) {
            ++enrollments;
            const auto offer =
                service->receive_enrollment_evidence(subject->answer(*challenge), holder);
            if (!offer) return refused;
            challenge = service->receive_activation_response(subject->activate(*offer));
            if (!challenge) return refused;
        }
        last_mode = challenge->ima_mode;
        return service->receive_evidence(subject->answer(*challenge));
    }

    /// Exchanges until one passes; the number used, or 0 when `limit` ran out.
    int exchanges_until_passed(int limit,
                               AttestationPurpose purpose = AttestationPurpose::StorageUnlock) {
        for (int i = 1; i <= limit; ++i) {
            if (exchange(purpose).passed) return i;
        }
        return 0;
    }

    int enrollments{0};
    ImaEvidenceMode last_mode{ImaEvidenceMode::Full};
};

TEST_F(RebootRecovery, WithoutARebootTheNextProofContinuesTheLog) {
    ASSERT_TRUE(exchange().passed);
    EXPECT_EQ(last_mode, ImaEvidenceMode::Full);
    subject->measure("/usr/bin/later", 0x12);
    ASSERT_TRUE(exchange().passed);
    EXPECT_EQ(last_mode, ImaEvidenceMode::Resume);
    EXPECT_EQ(enrollments, 1);
}

// The operator's way out on a release without the fix: the verifier stops, its
// checkpoint file is moved aside, the verifier starts. Nothing else is touched;
// the enrollment record of the old vTPM keys goes by itself.
TEST_F(RebootRecovery, MovingTheCheckpointFileAsideLeadsToAFullProof) {
    ASSERT_TRUE(exchange().passed);
    subject->boot(25);
    service.reset();
    std::filesystem::rename(checkpoints(), state / "ima-checkpoints.aside");
    restart_verifier();

    const auto stale_keys = exchange();
    EXPECT_FALSE(stale_keys.passed);
    EXPECT_EQ(stale_keys.failure, AttestationFailure::VtpmBindingInvalid);
    EXPECT_EQ(last_mode, ImaEvidenceMode::Full);

    const auto enrolled = exchange();
    EXPECT_TRUE(enrolled.passed);
    EXPECT_EQ(enrollments, 2);
    EXPECT_TRUE(std::filesystem::exists(checkpoints()));
    EXPECT_TRUE(exchange().passed);
    EXPECT_EQ(last_mode, ImaEvidenceMode::Resume);
}

TEST_F(RebootRecovery, AfterMovingTheFileAsideAChangedServerStaysOut) {
    const auto reboot_and_move_aside = [&] {
        service.reset();
        std::filesystem::remove(checkpoints());
        restart_verifier();
    };
    ASSERT_TRUE(exchange().passed);

    // Another program at the server's path: an old or a changed release.
    subject->boot(25, 0x99);
    reboot_and_move_aside();
    EXPECT_EQ(exchanges_until_passed(8), 0);
    EXPECT_EQ(exchange().failure, AttestationFailure::BinaryMeasurementInvalid);

    // Another kernel or initrd.
    subject->boot(26);
    subject->boot_pcrs.at(9) ^= 1;
    reboot_and_move_aside();
    EXPECT_EQ(exchanges_until_passed(8), 0);
    EXPECT_EQ(exchange().failure, AttestationFailure::BootMeasurementInvalid);

    // Another firmware or VM shape: refused before enrollment.
    subject->boot(27);
    subject->measurement = 0x45;
    reboot_and_move_aside();
    EXPECT_EQ(exchanges_until_passed(8), 0);
    subject->measurement = 0x44;

    // A machine AMD does not vouch for.
    nexus_test::P384Key other;
    subject->boot(28);
    subject->amd = other.key;
    EXPECT_EQ(exchanges_until_passed(8), 0);
    subject->amd = amd.key;

    EXPECT_GT(exchanges_until_passed(8), 0);
}

// The same without an operator: every server of the network may have rebooted,
// so nobody is left who could move a file.
TEST_F(RebootRecovery, ARebootedSubjectIsAskedForAFullProofByItself) {
    ASSERT_TRUE(exchange().passed);
    subject->boot(25);
    restart_verifier();

    // Cannot resume; keys of the last boot; enrollment and full proof.
    EXPECT_EQ(exchange().failure, AttestationFailure::SnpInvalid);
    EXPECT_EQ(last_mode, ImaEvidenceMode::Resume);
    EXPECT_EQ(exchange().failure, AttestationFailure::VtpmBindingInvalid);
    EXPECT_EQ(last_mode, ImaEvidenceMode::Full);
    EXPECT_TRUE(exchange().passed);
    EXPECT_EQ(enrollments, 2);
}

TEST_F(RebootRecovery, OnlyTheSubjectsOwnAnswerEndsTheCheckpoint) {
    ASSERT_TRUE(exchange().passed);
    const auto challenge =
        service->create_challenge(subject->id, subject->pub, IncarnationId{1}, EpochId{kEpoch},
                                  AttestationPurpose::StorageUnlock, unlock_context);
    ASSERT_TRUE(challenge.has_value());
    auto forged = subject->answer(*challenge);
    forged.platform = SnpSvsmVtpmEvidence{};
    EXPECT_EQ(service->receive_evidence(forged).failure,
              AttestationFailure::IdentitySignatureInvalid);
    ASSERT_TRUE(exchange().passed);
    EXPECT_EQ(last_mode, ImaEvidenceMode::Resume);
}

TEST_F(RebootRecovery, AChangedServerStaysOutWhenItReboots) {
    ASSERT_TRUE(exchange().passed);

    subject->boot(25, 0x99);
    EXPECT_EQ(exchanges_until_passed(8), 0);
    EXPECT_EQ(exchange().failure, AttestationFailure::BinaryMeasurementInvalid);

    subject->boot(26);
    subject->boot_pcrs.at(9) ^= 1;
    EXPECT_EQ(exchanges_until_passed(8), 0);
    EXPECT_EQ(exchange().failure, AttestationFailure::BootMeasurementInvalid);

    subject->boot(27);
    subject->measurement = 0x45;
    EXPECT_EQ(exchanges_until_passed(8), 0);
    subject->measurement = 0x44;

    nexus_test::P384Key other;
    subject->boot(28);
    subject->amd = other.key;
    EXPECT_EQ(exchanges_until_passed(8), 0);
    subject->amd = amd.key;

    // Put right again, it comes back by itself.
    EXPECT_GT(exchanges_until_passed(8), 0);
}

// The eligibility and final-readiness budgets are four challenges: enough for
// the refused resume, the old keys, and the enrollment.
TEST_F(RebootRecovery, TheWayBackFitsTheEligibilityBudget) {
    ASSERT_TRUE(exchange(AttestationPurpose::Eligibility).passed);
    subject->boot(25);
    restart_verifier();
    const int used = exchanges_until_passed(constants::kMaxTier1AttestAttemptsPerEpoch,
                                            AttestationPurpose::Eligibility);
    EXPECT_EQ(used, 3);
}

}  // namespace

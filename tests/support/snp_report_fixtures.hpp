#pragma once

// Synthetic SEV-SNP reports for tests, signed by a P-384 key the test owns.
// They parse like real reports; only the AMD signature check can tell them
// apart, so a test that uses them must supply that one check itself.

#include "support/tpm_quote_fixtures.hpp"

#include <LemonadeNexus/Security/EvidenceSnpSvsmVtpm.hpp>

#include <gtest/gtest.h>

#include <openssl/ec.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace nexus_test {

using namespace nexus::security;

inline void put_le32(std::vector<uint8_t>& bytes, std::size_t offset, uint32_t value) {
    for (std::size_t i = 0; i != 4; ++i)
        bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}

inline void put_le64(std::vector<uint8_t>& bytes, std::size_t offset, uint64_t value) {
    for (std::size_t i = 0; i != 8; ++i)
        bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}

inline std::vector<uint8_t> rsa_public_with_modulus(std::span<const uint8_t> modulus) {
    std::vector<uint8_t> out;
    put_u16(out, 0x0001);
    put_u16(out, kTpmAlgSha256);
    put_u32(out, 0x00050072u);
    put_u16(out, 0);
    put_u16(out, 0x0010);
    put_u16(out, kTpmAlgRsassa);
    put_u16(out, kTpmAlgSha256);
    put_u16(out, static_cast<uint16_t>(modulus.size() * 8));
    put_u32(out, 0);
    put_u16(out, static_cast<uint16_t>(modulus.size()));
    out.insert(out.end(), modulus.begin(), modulus.end());
    return out;
}

struct P384Key {
    EVP_PKEY* key{EVP_EC_gen("P-384")};
    ~P384Key() { EVP_PKEY_free(key); }
};

inline void sign_report(std::vector<uint8_t>& raw, EVP_PKEY* key) {
    std::fill(raw.begin() + static_cast<long>(kSnpSigOffset), raw.end(), 0);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    ASSERT_NE(ctx, nullptr);
    ASSERT_EQ(EVP_DigestSignInit(ctx, nullptr, EVP_sha384(), nullptr, key), 1);
    std::size_t size = 0;
    ASSERT_EQ(EVP_DigestSign(ctx, nullptr, &size, raw.data(), kSnpSignedLen), 1);
    std::vector<uint8_t> der(size);
    ASSERT_EQ(EVP_DigestSign(ctx, der.data(), &size, raw.data(), kSnpSignedLen), 1);
    EVP_MD_CTX_free(ctx);
    der.resize(size);
    ASSERT_LT(der.size() + 2, raw.size() - kSnpSigOffset);
    raw[kSnpSigOffset] = static_cast<uint8_t>(der.size());
    raw[kSnpSigOffset + 1] = static_cast<uint8_t>(der.size() >> 8);
    std::copy(der.begin(), der.end(), raw.begin() + static_cast<long>(kSnpSigOffset + 2));
}

inline SnpVerifyResult verify_test_signature(EVP_PKEY* key, const SnpReport& report) {
    if (report.raw.size() != kSnpReportSize) return {false, "wrong report size"};
    const std::size_t size = report.raw[kSnpSigOffset] |
                             (static_cast<std::size_t>(report.raw[kSnpSigOffset + 1]) << 8);
    if (size == 0 || kSnpSigOffset + 2 + size > report.raw.size())
        return {false, "missing test signature"};
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return {false, "no digest context"};
    const bool ok = EVP_DigestVerifyInit(ctx, nullptr, EVP_sha384(), nullptr, key) == 1 &&
                    EVP_DigestVerify(ctx, report.raw.data() + kSnpSigOffset + 2, size,
                                     report.raw.data(), kSnpSignedLen) == 1;
    EVP_MD_CTX_free(ctx);
    return {ok, ok ? std::string{} : std::string{"P-384 signature mismatch"}};
}

inline std::array<uint8_t, 64> service_report_data(const Digest& challenge,
                                             std::span<const uint8_t> manifest) {
    const auto nonce = svsm_report_nonce(challenge);
    std::array<uint8_t, 64> out{};
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EXPECT_NE(ctx, nullptr);
    unsigned size = 0;
    EXPECT_EQ(EVP_DigestInit_ex(ctx, EVP_sha512(), nullptr), 1);
    EXPECT_EQ(EVP_DigestUpdate(ctx, nonce.data(), nonce.size()), 1);
    EXPECT_EQ(EVP_DigestUpdate(ctx, manifest.data(), manifest.size()), 1);
    EXPECT_EQ(EVP_DigestFinal_ex(ctx, out.data(), &size), 1);
    EXPECT_EQ(size, out.size());
    EVP_MD_CTX_free(ctx);
    return out;
}

inline std::vector<uint8_t> report(uint32_t vmpl, uint8_t measurement, uint8_t chip,
                            std::span<const uint8_t> report_data, EVP_PKEY* key) {
    std::vector<uint8_t> raw(kSnpReportSize);
    put_le32(raw, snp_off::kVersion, 2);
    put_le64(raw, snp_off::kPolicy, 0x0000000000030000ULL);
    put_le32(raw, snp_off::kVmpl, vmpl);
    put_le32(raw, snp_off::kSigAlgo, 1);
    std::copy(report_data.begin(), report_data.end(), raw.begin() + snp_off::kReportData);
    std::fill_n(raw.begin() + snp_off::kMeasurement, 48, measurement);
    raw[snp_off::kReportedTcb] = 9;
    raw[snp_off::kReportedTcb + 1] = 0;
    raw[snp_off::kReportedTcb + 6] = 23;
    raw[snp_off::kReportedTcb + 7] = 72;
    std::fill_n(raw.begin() + snp_off::kChipId, 64, chip);
    sign_report(raw, key);
    return raw;
}

}  // namespace nexus_test

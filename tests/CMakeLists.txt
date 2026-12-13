cmake_minimum_required(VERSION 3.25.1)

include(GoogleTest)

# Helper: create a test executable linked to the main library + GTest
function(add_nexus_test TEST_NAME)
    add_executable(${TEST_NAME} ${ARGN})
    target_link_libraries(${TEST_NAME} PRIVATE
        LemonadeNexus
        GTest::gtest_main
        GTest::gmock
    )
    target_compile_definitions(${TEST_NAME} PRIVATE
        ASIO_STANDALONE
        ASIO_NO_DEPRECATED
    )
    # Shared test-only headers live under tests/support.
    target_include_directories(${TEST_NAME} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    if(WIN32)
        target_link_libraries(${TEST_NAME} PRIVATE ws2_32 mswsock iphlpapi)
    endif()
    # Listing a large binary on a loaded machine can exceed the 5 s default;
    # a timeout deletes the executable and registers a NOT_BUILT placeholder.
    gtest_discover_tests(${TEST_NAME} DISCOVERY_TIMEOUT 120)
endfunction()

# --- Unit tests ---
add_nexus_test(test_version            test_version.cpp)
add_nexus_test(test_acl_store          test_acl_store.cpp)
add_nexus_test(test_crypto_types       test_crypto_types.cpp)
add_nexus_test(test_sodium_crypto      test_sodium_crypto.cpp)
add_nexus_test(test_key_wrapping       test_key_wrapping.cpp)
add_nexus_test(test_file_storage       test_file_storage.cpp)
add_nexus_test(test_permission_tree    test_permission_tree.cpp)
add_nexus_test(test_tree_ops           test_tree_ops.cpp)
add_nexus_test(test_tree_consensus     test_tree_consensus.cpp)
add_nexus_test(test_tree_merge         test_tree_merge.cpp)
add_nexus_test(test_account_data       test_account_data.cpp)
add_nexus_test(test_mesh_rekey         test_mesh_rekey.cpp)
add_nexus_test(test_routing_identifier test_routing_identifier.cpp)
add_nexus_test(test_routing_coordination test_routing_coordination.cpp)
add_nexus_test(test_routing_security  test_routing_security.cpp)
add_nexus_test(test_relay_service     test_relay_service.cpp)
add_nexus_test(test_rate_limiter       test_rate_limiter.cpp)
add_nexus_test(test_request_budget     test_request_budget.cpp)
add_nexus_test(test_ipam              test_ipam.cpp)
add_nexus_test(test_auth              test_auth.cpp)
add_nexus_test(test_link_token_ledger test_link_token_ledger.cpp)
add_nexus_test(test_credential_unrevoke test_credential_unrevoke.cpp)
add_nexus_test(test_passkey_challenge test_passkey_challenge.cpp)
add_nexus_test(test_passkey_challenge_http test_passkey_challenge_http.cpp)
add_nexus_test(test_root_bootstrap test_root_bootstrap.cpp)
add_nexus_test(test_api_authz_f34e test_api_authz_f34e.cpp)
add_nexus_test(test_device_certs test_device_certs.cpp)
add_nexus_test(test_sdk_passkey_challenge test_sdk_passkey_challenge.cpp)
target_link_libraries(test_sdk_passkey_challenge PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_transport     test_sdk_transport.cpp)
target_link_libraries(test_sdk_transport PRIVATE LemonadeNexusSDK nexus_test_support)
add_nexus_test(test_sdk_ca_bundle     test_sdk_ca_bundle.cpp)
target_link_libraries(test_sdk_ca_bundle PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_delta_canonical test_sdk_delta_canonical.cpp)
target_link_libraries(test_sdk_delta_canonical PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_tier1         test_sdk_tier1.cpp)
target_link_libraries(test_sdk_tier1 PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_device_name   test_sdk_device_name.cpp)
target_link_libraries(test_sdk_device_name PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_relay_fallback test_sdk_relay_fallback.cpp)
target_link_libraries(test_sdk_relay_fallback PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_hole_punch test_sdk_hole_punch.cpp)
target_link_libraries(test_sdk_hole_punch PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_tunnel_mtu test_sdk_tunnel_mtu.cpp)
target_link_libraries(test_sdk_tunnel_mtu PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_lan_paths test_sdk_lan_paths.cpp)
target_link_libraries(test_sdk_lan_paths PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_identity_store test_sdk_identity_store.cpp)
target_link_libraries(test_sdk_identity_store PRIVATE LemonadeNexusSDK)
add_nexus_test(test_sdk_identity_handoff test_sdk_identity_handoff.cpp)
target_link_libraries(test_sdk_identity_handoff PRIVATE LemonadeNexusSDK)
add_nexus_test(test_tier2_no_tree     test_tier2_no_tree.cpp)
add_nexus_test(test_acme              test_acme.cpp)
add_nexus_test(test_dns               test_dns.cpp)
add_nexus_test(test_dns_tcp           test_dns_tcp.cpp)
add_nexus_test(test_jwt_secret_bootstrap test_jwt_secret_bootstrap.cpp)
add_nexus_test(test_server_config_discovery test_server_config_discovery.cpp)
add_nexus_test(test_ddns_credentials_format test_ddns_credentials_format.cpp)
add_nexus_test(test_geo_region        test_geo_region.cpp)
add_nexus_test(test_seed_discovery    test_seed_discovery.cpp)
add_nexus_test(test_seip_naming       test_seip_naming.cpp)

add_nexus_test(test_boringtun_wire_protocol  test_boringtun_wire_protocol.cpp)
add_nexus_test(test_ip_router         test_ip_router.cpp)
add_nexus_test(test_userspace_dataplane test_userspace_dataplane.cpp)
add_nexus_test(test_forward_authz     test_forward_authz.cpp)
target_link_libraries(test_forward_authz PRIVATE LemonadeNexusSDK)
add_nexus_test(test_mesh_peer_restore test_mesh_peer_restore.cpp)

add_nexus_test(test_tls_resolution    test_tls_resolution.cpp)
add_nexus_test(test_onboarding        test_onboarding.cpp)
add_nexus_test(test_onboarding_discovery test_onboarding_discovery.cpp)
# Internal onboarding validation lives in the library's src tree, not the
# public include tree; only the onboarding unit tests get a path to it.
target_include_directories(test_onboarding PRIVATE
    ${CMAKE_SOURCE_DIR}/projects/LemonadeNexus/src/Core)
add_nexus_test(test_onboarding_genesis test_onboarding_genesis.cpp)
add_nexus_test(test_genesis_anchor    test_genesis_anchor.cpp)

# Uses httplib SSLClient/SSLServer + OpenSSL X509 directly for the TLS transport test.
add_nexus_test(test_tls_transport     test_tls_transport.cpp)
target_compile_definitions(test_tls_transport PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(test_tls_transport PRIVATE LemonadeNexusSDK OpenSSL::SSL OpenSSL::Crypto)

# Drives the SNP evidence chain against a real attestation blob + VCEK captured from
# the live Azure genesis, so it runs with no confidential-compute hardware present.
add_nexus_test(test_snp_evidence      test_snp_evidence.cpp)
target_compile_definitions(test_snp_evidence PRIVATE
    NEXUS_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

# Real SEV-SNP bytes from our own Genoa host: the only tests that assert the
# AMD chain ACCEPTS evidence rather than rejecting it.
add_nexus_test(test_snp_genoa         test_snp_genoa.cpp)
target_compile_definitions(test_snp_genoa PRIVATE
    NEXUS_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(test_snp_genoa PRIVATE OpenSSL::Crypto)

# Which AMD generation endorsed a report is derived from the report, not
# configured. Uses real Milan and Genoa material so the cross-product
# substitutions are refused by AMD's own signature.
add_nexus_test(test_amd_product_discovery test_amd_product_discovery.cpp)
target_compile_definitions(test_amd_product_discovery PRIVATE
    NEXUS_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

# The links above the AMD signature: the quote under HCLAkPub, the evidence
# binding, and the IMA replay.
add_nexus_test(test_evidence_chain    test_evidence_chain.cpp)
target_compile_definitions(test_evidence_chain PRIVATE
    NEXUS_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
# The evidence daemon's refusal gate, derived quote binding and closed request
# grammar — all of it exercisable without a TPM.
add_nexus_test(test_nexus_attestd    test_nexus_attestd.cpp)
target_link_libraries(test_nexus_attestd PRIVATE LemonadeNexusAttestdCore)

# nexus-updater: release verification, Sigstore provenance (a real public
# bundle as the fixture), the file swap, the health gate, and whole update
# cycles against fake GitHub responses and a fake server socket.
if(TARGET LemonadeNexusUpdaterCore)
    add_nexus_test(test_nexus_updater test_nexus_updater.cpp)
    target_link_libraries(test_nexus_updater PRIVATE LemonadeNexusUpdaterCore)
    target_compile_definitions(test_nexus_updater PRIVATE
        NEXUS_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
        NEXUS_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
endif()

# Boot-chain staging for an accepted release approval (FakeSealer; no TPM).
add_nexus_test(test_boot_chain_staging test_boot_chain_staging.cpp)

# Sealed blobs and the boot-set migration, against a test double (no TPM).
add_nexus_test(test_sealed_boot_set  test_sealed_boot_set.cpp)
# The TPM seal path against swtpm. Skips unless NEXUS_TEST_TPM_TCTI names a
# simulator; a simulator run is not hardware evidence. The cases share one
# simulator and extend its PCR 8, so CTest runs them one at a time.
add_executable(test_tpm_seal_simulator test_tpm_seal_simulator.cpp)
target_link_libraries(test_tpm_seal_simulator PRIVATE
    LemonadeNexus LemonadeNexusAttestdCore GTest::gtest_main GTest::gmock)
target_compile_definitions(test_tpm_seal_simulator PRIVATE ASIO_STANDALONE ASIO_NO_DEPRECATED)
target_include_directories(test_tpm_seal_simulator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_tpm_seal_simulator DISCOVERY_TIMEOUT 120
    PROPERTIES RESOURCE_LOCK nexus_tpm_simulator)

add_nexus_test(test_legacy_removal    test_legacy_removal.cpp)
# Hostile packets at the real wire boundary: cert-gated sync, ServerHello
# proof-of-possession, retired misbehavior proofs, and NS slot claim laundering.
add_nexus_test(test_gossip_ingress_security test_gossip_ingress_security.cpp)
add_nexus_test(test_dns_origin_replay test_dns_origin_replay.cpp)
add_nexus_test(test_ns_claim_ip_change test_ns_claim_ip_change.cpp)
# Delta record transfer: generation-bound pagination, request binding, pool
# retention and refusal, backoff survival, and the mesh-state race.
add_nexus_test(test_gossip_delta_transfer test_gossip_delta_transfer.cpp)
add_nexus_test(test_gossip_security_transport test_gossip_security_transport.cpp)
# Origin-sequenced replica used by DNS catch-up: ordering, tombstones, digest
# comparison, catch-up planning and the bounded wire codec.
add_nexus_test(test_origin_replica test_origin_replica.cpp)
# How long a new Tier 1 member copies a tree log of the live size.
add_nexus_test(test_tree_copy test_tree_copy.cpp)
# Device presence: online window, merge by maximum, clock skew, and the
# bounded PresenceSync codec.
add_nexus_test(test_device_presence test_device_presence.cpp)
add_nexus_test(test_security_mesh_service test_security_mesh_service.cpp)

# --- Security overhaul tests (mirror include/LemonadeNexus/Security/) ---
add_nexus_test(test_security_policy
    security/policy/quorum.cpp
    security/policy/tier1_target.cpp
    security/policy/tier1_eligibility.cpp
    security/policy/tier1_evidence.cpp
    security/policy/canonical_encoding.cpp)

# Pins the StrongId wrapper semantics and the typed-ID separation.
add_nexus_test(test_security_strong_id security/test_strong_id.cpp)
add_nexus_test(test_secure_buffer      test_secure_buffer.cpp)
add_nexus_test(test_frost_provider     test_frost_provider.cpp)
add_nexus_test(test_storage_threshold  test_storage_threshold.cpp)
add_nexus_test(test_security_consensus
    security/consensus/consensus_types.cpp
    security/consensus/quorum_certificate.cpp
    security/consensus/leader_selection.cpp
    security/consensus/pacemaker.cpp)
add_nexus_test(test_security_epoch
    security/epoch/tier1_selector.cpp
    security/epoch/epoch_state.cpp
    security/epoch/transition.cpp
    security/epoch/epoch_manager.cpp
    security/epoch/epoch_store.cpp
    security/epoch/vote_key_sealing.cpp
    security/epoch/authority_chain.cpp
    security/epoch/tier1_membership.cpp)
add_nexus_test(test_security_hotstuff
    security/consensus/consensus_store.cpp
    security/consensus/hotstuff_safety.cpp
    security/consensus/hotstuff_votes.cpp
    security/consensus/hotstuff_restart.cpp)
add_nexus_test(test_security_integration
    security/integration/first_path.cpp)
add_nexus_test(test_security_transport
    security/transport/codec.cpp
    security/transport/router.cpp)
add_nexus_test(test_security_lifecycle
    security/lifecycle/driver.cpp
    security/lifecycle/eligibility_path.cpp
    security/lifecycle/tier2_path.cpp
    security/lifecycle/adoption_path.cpp
    security/lifecycle/multi_epoch.cpp
    security/lifecycle/population.cpp
    security/lifecycle/hostile_adoption.cpp
    security/lifecycle/adversarial.cpp
    security/lifecycle/tree_consensus_path.cpp
    security/lifecycle/storage_key_path.cpp
    security/lifecycle/upgrade_path.cpp)
# Release adoption (Design-Auto-Update Phase 2) and the ruleset pin that keeps
# network_id stable across releases.
add_nexus_test(test_security_release
    security/release/release_chain.cpp
    security/release/ruleset_pin.cpp)
# Upgrade turns (Design-Auto-Update Phase 5): the record rules and the local
# control interface for nexus-updater.
add_nexus_test(test_security_upgrade
    security/upgrade/upgrade_progress.cpp
    security/upgrade/upgrade_control.cpp)
# The updater's decoders run against the server's real replies, so the two
# sides of the control protocol cannot drift apart.
if(TARGET LemonadeNexusUpdaterCore)
    target_link_libraries(test_security_upgrade PRIVATE LemonadeNexusUpdaterCore)
    target_compile_definitions(test_security_upgrade PRIVATE NEXUS_HAVE_UPDATER_CLIENT=1)
endif()
add_nexus_test(test_security_genesis
    security/genesis/genesis.cpp)
add_nexus_test(test_security_authority
    security/authority/authority_object.cpp
    security/authority/nonce_commitment.cpp
    security/authority/dkg_session.cpp
    security/authority/signing.cpp
    security/authority/mesh_credential.cpp
    security/authority/round_relay.cpp)
add_nexus_test(test_security_storage
    security/storage/records.cpp
    security/storage/share_store.cpp
    security/storage/vault.cpp)
add_nexus_test(test_security_eligibility
    security/eligibility/ledger.cpp
    security/eligibility/store.cpp
    security/eligibility/service.cpp)
# Deterministic measurement across the Tier 1 population table. Records what
# the protocol costs at 5 and at 31; asserts invariants only, never a tuned
# threshold.
add_nexus_test(test_security_scale
    security/simulation/scale.cpp
    security/simulation/eligibility_scale.cpp
    security/simulation/adoption_scale.cpp
    security/simulation/chain_scale.cpp)
add_nexus_test(test_security_attestation
    security/attestation/challenge.cpp
    security/attestation/context_binding.cpp
    security/attestation/verifier.cpp
    security/attestation/linux_profile.cpp
    security/attestation/service.cpp
    security/attestation/producer.cpp
    security/attestation/providers.cpp
    security/attestation/revocation_refresh.cpp
    security/attestation/attestd_integration.cpp
    security/attestation/attestd_live.cpp
    security/attestation/svsm_service_live.cpp
    security/attestation/svsm_provider.cpp
    security/attestation/svsm_signed_mutations.cpp
    security/attestation/protocol_closeout.cpp
    security/attestation/release_approval.cpp
    security/attestation/release_bundle.cpp
    security/attestation/activation_delegation.cpp
    security/attestation/tier1_path.cpp)
# A reboot of the attested server, end to end in the verifier. The evidence
# chain is compiled into this executable a second time, with the two checks that
# need AMD's own keys replaced by the test's; the library keeps the real ones.
set(_reboot_evidence_src
    ${CMAKE_SOURCE_DIR}/projects/LemonadeNexus/src/Security/EvidenceSnpSvsmVtpm.cpp)
add_nexus_test(test_security_reboot
    security/attestation/reboot_recovery.cpp
    ${_reboot_evidence_src})
set_source_files_properties(${_reboot_evidence_src} PROPERTIES COMPILE_DEFINITIONS
    "verify_snp_signature=reboot_test_verify_snp_signature;verify_snp_revocation=reboot_test_verify_snp_revocation")
# providers.cpp runs the substitution negatives against the captured SNP blob.
target_link_libraries(test_security_attestation PRIVATE LemonadeNexusAttestdCore)
target_compile_definitions(test_security_attestation PRIVATE
    NEXUS_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

# --- Parser fuzzing ---
#
# The targets run two ways. corpus_replay drives them from a fixed corpus in
# the normal suite, so they stay compiled and exercised on every build. With
# NEXUS_BUILD_FUZZERS=ON and a clang that has libFuzzer, each target also
# builds as its own fuzzer binary.
add_nexus_test(test_fuzz_corpus fuzz/corpus_replay.cpp)

option(NEXUS_BUILD_FUZZERS "Build libFuzzer targets for the security parsers" OFF)
if(NEXUS_BUILD_FUZZERS)
    # AppleClang ships no libFuzzer runtime. Detect it here so the failure is a
    # clear message at configure time rather than a missing archive at link.
    include(CheckCXXSourceCompiles)
    set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer")
    check_cxx_source_compiles(
        "#include <cstdint>\n#include <cstddef>\n
         extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t*, size_t) { return 0; }"
        NEXUS_HAVE_LIBFUZZER)
    unset(CMAKE_REQUIRED_FLAGS)
    if(NOT NEXUS_HAVE_LIBFUZZER)
        message(FATAL_ERROR
            "NEXUS_BUILD_FUZZERS=ON but this toolchain has no libFuzzer runtime. "
            "Use a clang built with compiler-rt fuzzer support "
            "(AppleClang does not ship one). The targets still run from a fixed "
            "corpus in test_fuzz_corpus without it.")
    endif()
    set(NEXUS_FUZZ_TARGETS
        security_envelope snp_report hcl_blob tpm_quote tpmt_signature
        ima_log amd_crl amd_certificate platform_evidence_json
        eligibility_observation participation_response adoption_proof
        authority_chain)
    foreach(target ${NEXUS_FUZZ_TARGETS})
        add_executable(fuzz_${target} fuzz/libfuzzer_main.cpp)
        target_link_libraries(fuzz_${target} PRIVATE LemonadeNexus)
        target_include_directories(fuzz_${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
        target_compile_definitions(fuzz_${target} PRIVATE
            ASIO_STANDALONE ASIO_NO_DEPRECATED
            NEXUS_FUZZ_TARGET=fuzz_${target})
        target_compile_options(fuzz_${target} PRIVATE
            -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
        target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer,address,undefined)
    endforeach()
endif()

# Compiled test-only helpers (the fake gateway) that several tests share.
add_library(nexus_test_support STATIC support/FakeGateway.cpp)
target_compile_features(nexus_test_support PUBLIC cxx_std_20)
target_include_directories(nexus_test_support PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
if(WIN32)
    target_link_libraries(nexus_test_support PUBLIC ws2_32)
endif()

# --- SDK tests (link against LemonadeNexusSDK) ---
function(add_sdk_test TEST_NAME)
    add_executable(${TEST_NAME} ${ARGN})
    target_link_libraries(${TEST_NAME} PRIVATE
        LemonadeNexusSDK
        GTest::gtest_main
        GTest::gmock
    )
    if(WIN32)
        target_link_libraries(${TEST_NAME} PRIVATE ws2_32 mswsock iphlpapi)
    endif()
    # Listing a large binary on a loaded machine can exceed the 5 s default;
    # a timeout deletes the executable and registers a NOT_BUILT placeholder.
    gtest_discover_tests(${TEST_NAME} DISCOVERY_TIMEOUT 120)
endfunction()

add_sdk_test(test_routing_pool         test_routing_pool.cpp)
add_sdk_test(test_mesh_ingress         test_mesh_ingress.cpp)
add_sdk_test(test_boringtun_keys       test_boringtun_keys.cpp)
add_sdk_test(test_group_key_envelope   test_group_key_envelope.cpp)
add_sdk_test(test_sdk_tree_errors      test_sdk_tree_errors.cpp)
add_sdk_test(test_sdk_capi_mesh       test_sdk_capi_mesh.cpp)
add_sdk_test(test_sdk_cert_renewal    test_sdk_cert_renewal.cpp)
add_sdk_test(test_sdk_identity       test_sdk_identity.cpp)
add_sdk_test(test_sdk_mesh_port      test_sdk_mesh_port.cpp)
add_sdk_test(test_sdk_service_ingress test_sdk_service_ingress.cpp)
add_sdk_test(test_sdk_natpmp          test_sdk_natpmp.cpp)
target_link_libraries(test_sdk_natpmp PRIVATE nexus_test_support)
add_sdk_test(test_sdk_dataplane_port test_sdk_dataplane_port.cpp)
add_sdk_test(test_sdk_pcp             test_sdk_pcp.cpp)
target_link_libraries(test_sdk_pcp PRIVATE nexus_test_support)
add_sdk_test(test_sdk_port_mapper     test_sdk_port_mapper.cpp)
target_link_libraries(test_sdk_port_mapper PRIVATE nexus_test_support)

# --- Integration tests ---
add_nexus_test(test_http_endpoints     test_http_endpoints.cpp)
add_nexus_test(test_virtual_e2e        test_virtual_e2e.cpp)

if(UNIX)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(NAME BootstrapPackaging
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_bootstrap.py
                $<TARGET_FILE:LemonadeNexusApp>)
    add_test(NAME TreeMigrateScript
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_tree_migrate.py)
endif()

# Live end-to-end client for the production fleet (docs/Live-E2E.md). POSIX
# only: it uses BSD sockets for discovery. CTest runs its offline self-test.
if(NOT WIN32)
    add_subdirectory(live-e2e)
endif()

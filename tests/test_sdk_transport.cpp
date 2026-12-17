// SDK public transport: one kept-alive connection per server, safe to use from
// several threads at once.
//
// The Flutter client calls the SDK from worker isolates, so requests and
// session-token updates arrive concurrently. The client must not tear its
// shared state, and it must reuse its HTTPS connection instead of paying a TCP
// and TLS handshake on every call.

#include <LemonadeNexusSDK/BoringtunMesh.hpp>
#include <LemonadeNexusSDK/LemonadeNexusClient.hpp>
#include <LemonadeNexus/Auth/AccountDeletionProof.hpp>
#include <LemonadeNexusSDK/LanPaths.hpp>
#include <LemonadeNexusSDK/MeshOrchestrator.hpp>
#include <LemonadeNexusSDK/RelayFallback.hpp>
#include <LemonadeNexusSDK/lemonade_nexus.h>

#include <LemonadeNexus/Crypto/CryptoTypes.hpp>
#include <LemonadeNexus/Crypto/SodiumCryptoService.hpp>
#include <LemonadeNexus/Network/HttpServer.hpp>
#include <LemonadeNexus/Network/StunService.hpp>
#include <LemonadeNexus/Security/Epoch/Tier1Membership.hpp>
#include <LemonadeNexus/Security/Transport/AuthorityChainCodec.hpp>

#include "support/FakeGateway.hpp"
#include "support/localhost_cert.hpp"
#include "support/tier1_chain.hpp"

#include <asio.hpp>
#include <gtest/gtest.h>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <sodium.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

using test_support::make_localhost_cert;

class SdkTransportTest : public ::testing::Test {
protected:
    fs::path dir;
    std::unique_ptr<httplib::SSLServer> server;
    std::thread server_thread;
    int port = 0;

    std::mutex seen_mutex;
    std::set<int> client_ports;        // one per TCP connection
    std::set<std::string> auth_values;  // every Authorization header received

    void SetUp() override {
        dir = fs::temp_directory_path() /
              ("nexus_sdk_transport_" + std::to_string(::testing::UnitTest::GetInstance()->random_seed()) +
               "_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
        fs::create_directories(dir);
        const auto cert = dir / "cert.pem";
        const auto key = dir / "key.pem";
        ASSERT_TRUE(make_localhost_cert(cert, key));
#ifdef _WIN32
        (void)_putenv_s("SSL_CERT_FILE", cert.string().c_str());
#else
        ::setenv("SSL_CERT_FILE", cert.string().c_str(), 1);
#endif
        server = std::make_unique<httplib::SSLServer>(cert.string().c_str(), key.string().c_str());
        ASSERT_TRUE(server->is_valid());
        server->Get("/api/health", [this](const httplib::Request& req, httplib::Response& res) {
            {
                std::lock_guard lock(seen_mutex);
                client_ports.insert(req.remote_port);
                auth_values.insert(req.get_header_value("Authorization"));
            }
            res.set_content(R"({"status":"ok","service":"lemonade-nexus","rp_id":"lemonade-nexus.local"})", "application/json");
        });
        port = server->bind_to_any_port("127.0.0.1");
        ASSERT_GT(port, 0);
        server_thread = std::thread([this] { server->listen_after_bind(); });
        server->wait_until_ready();
    }

    void TearDown() override {
        server->stop();
        if (server_thread.joinable()) server_thread.join();
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    /// True when the platform's default TLS trust follows SSL_CERT_FILE. It
    /// does on Linux; the macOS keychain ignores it, so there the tests skip.
    bool default_trust_reaches_server() {
        httplib::Client probe("https://localhost:" + std::to_string(port));
        probe.set_connection_timeout(3);
        auto res = probe.Get("/api/health");
        std::lock_guard lock(seen_mutex);
        client_ports.clear();
        auth_values.clear();
        return res && res->status == 200;
    }

    lnsdk::ServerConfig config() const {
        lnsdk::ServerConfig cfg;
        cfg.servers = {{"localhost", static_cast<uint16_t>(port), true}};
        cfg.auto_discover = false;
        return cfg;
    }
};

}  // namespace

TEST_F(SdkTransportTest, SequentialCallsReuseOneConnection) {
    if (!default_trust_reaches_server()) {
#ifdef __linux__
        FAIL() << "default TLS trust cannot reach the test server; SSL_CERT_FILE is "
                  "deterministic on Linux";
#else
        GTEST_SKIP() << "default TLS trust here ignores SSL_CERT_FILE (macOS keychain)";
#endif
    }
    lnsdk::LemonadeNexusClient client(config());
    for (int i = 0; i < 10; ++i) {
        auto r = client.check_health();
        ASSERT_TRUE(r.ok) << r.error;
        EXPECT_EQ(r.value.status, "ok");
        EXPECT_EQ(r.value.rp_id, "lemonade-nexus.local") << "the passkey RP ID reaches the caller";
    }
    std::lock_guard lock(seen_mutex);
    EXPECT_EQ(client_ports.size(), 1u) << "each call opened a new connection";
}

TEST_F(SdkTransportTest, ConcurrentCallsAndTokenChangesStayConsistent) {
    if (!default_trust_reaches_server()) {
#ifdef __linux__
        FAIL() << "default TLS trust cannot reach the test server; SSL_CERT_FILE is "
                  "deterministic on Linux";
#else
        GTEST_SKIP() << "default TLS trust here ignores SSL_CERT_FILE (macOS keychain)";
#endif
    }
    lnsdk::LemonadeNexusClient client(config());
    const std::vector<std::string> tokens = {"token-a", "token-b-longer-than-a",
                                             "token-c-even-longer-than-token-b"};
    std::atomic<int> failures{0};
    std::atomic<bool> stop{false};

    // Token writer racing the requests, as the app does on re-auth.
    std::thread writer([&] {
        for (int i = 0; !stop.load(); ++i) {
            client.set_session_token(tokens[static_cast<std::size_t>(i) % tokens.size()]);
        }
    });
    std::vector<std::thread> callers;
    for (int t = 0; t < 8; ++t) {
        callers.emplace_back([&] {
            for (int i = 0; i < 20; ++i) {
                if (!client.check_health().ok) ++failures;
            }
        });
    }
    for (auto& c : callers) c.join();
    stop = true;
    writer.join();

    EXPECT_EQ(failures.load(), 0);
    std::lock_guard lock(seen_mutex);
    // Requests to one server share its pooled connection.
    EXPECT_LE(client_ports.size(), 2u);
    // A session is a bearer token for the Tier 1 server that issued it. This
    // server issued none, so no request carried a session, whole or torn.
    for (const auto& v : auth_values) {
        EXPECT_TRUE(v.empty()) << "a session went to a server that did not issue it: " << v;
    }
}

// ---------------------------------------------------------------------------
// The fallback port.
//
// Every server also serves its public API on TCP 443 for clients on networks
// that allow only that port out. The SDK dials the advertised port first; a
// request that gets no response there is sent once more to the fallback
// port, which the host then keeps until a request there gets no response.
// A POST is sent again only when no request byte went out (the connect or
// the TLS handshake failed): the server may have applied one whose answer
// was lost. Tests cannot bind 443, so the client is given a free port as the
// fallback (set_fallback_port). The stand-in servers trust the SDK through
// the CA bundle (set_ca_bundle_path), so the cases run on every platform.
// ---------------------------------------------------------------------------

namespace {

/// Send the status line and headers, then close the connection before the
/// body. The client gets no response, although the server ran the request.
void cut_after_headers(httplib::Response& res) {
    res.set_chunked_content_provider("application/json",
                                     [](size_t, httplib::DataSink&) { return false; });
}

/// A stand-in public API on one port that counts its TCP connections, its
/// GET /api/health requests, and its POST /api/auth/challenge requests.
/// Each route answers as its `Answer` says: a status, headers and no body,
/// or headers and a body that never comes until the port stops.
class StandInPort {
public:
    enum class Answer { Ok, Cut, Hold };

    bool start(const fs::path& cert, const fs::path& key, int bind_port = 0) {
        stopping = false;
        server = std::make_unique<httplib::SSLServer>(cert.string().c_str(), key.string().c_str());
        if (!server->is_valid()) return false;
        server->Get("/api/health", [this](const httplib::Request& req, httplib::Response& res) {
            {
                std::lock_guard lock(mtx);
                connections.insert(req.remote_port);
                ++requests;
            }
            if (answer_without_body(health_answer.load(), res)) return;
            res.status = status.load();
            res.set_content(R"({"status":"ok","service":"lemonade-nexus"})", "application/json");
        });
        server->Post("/api/auth/challenge",
                     [this](const httplib::Request& req, httplib::Response& res) {
            {
                std::lock_guard lock(mtx);
                connections.insert(req.remote_port);
                ++posts;
            }
            if (answer_without_body(post_answer.load(), res)) return;
            res.set_content(R"({"challenge":"c-1"})", "application/json");
        });
        server->Get("/api/tier1/authority",
                    [this](const httplib::Request& req, httplib::Response& res) {
            const auto page = chain ? chain->page_after(std::stoull(req.get_param_value("have_epoch")))
                                    : std::nullopt;
            if (!page) {
                res.status = 404;
                return;
            }
            const auto bytes = nexus::security::encode_authority_chain_page(*page);
            res.set_content(nlohmann::json{{"page", nexus::crypto::to_base64(bytes)}}.dump(),
                            "application/json");
        });
        server->Get("/api/servers", [this](const httplib::Request&, httplib::Response& res) {
            nlohmann::json list = nlohmann::json::array();
            if (peer_port > 0) {
                list.push_back({{"fqdn", "localhost"}, {"http_port", peer_port}});
            }
            res.set_content(list.dump(), "application/json");
        });
        server->Get("/api/tier1/proof", [this](const httplib::Request& req, httplib::Response& res) {
            if (!chain) {
                res.status = 404;
                return;
            }
            const auto nonce = nexus::crypto::from_hex(req.get_param_value("nonce"));
            const auto proof = nexus::security::sign_tier1_endpoint_proof(
                chain->network, nexus::security::EpochId{1}, "localhost",
                static_cast<uint16_t>(proof_port), nonce, *member);
            res.set_content(nlohmann::json{{"node_id", nexus::crypto::to_base64(proof.node.bytes)},
                                           {"epoch", 1},
                                           {"host", proof.host},
                                           {"port", proof.port},
                                           {"signature", nexus::crypto::to_base64(proof.signature)}}
                                .dump(),
                            "application/json");
        });
        if (bind_port == 0) {
            port = server->bind_to_any_port("127.0.0.1");
        } else {
            if (!server->bind_to_port("127.0.0.1", bind_port)) return false;
            port = bind_port;
        }
        if (port <= 0) return false;
        thread = std::thread([this] { server->listen_after_bind(); });
        server->wait_until_ready();
        return true;
    }

    void stop() {
        stopping = true;
        if (server) server->stop();
        if (thread.joinable()) thread.join();
        server.reset();
    }

    ~StandInPort() { stop(); }

    std::size_t connection_count() {
        std::lock_guard lock(mtx);
        return connections.size();
    }

    int request_count() {
        std::lock_guard lock(mtx);
        return requests;
    }

    int post_count() {
        std::lock_guard lock(mtx);
        return posts;
    }

    int                 port{0};
    std::atomic<int>    status{200};
    std::atomic<Answer> health_answer{Answer::Ok};
    std::atomic<Answer> post_answer{Answer::Ok};

    /// The verified Tier 1 membership this port serves when `chain` is set:
    /// the authority chain, the member that signs the endpoint proof, and
    /// the advertised port the proof names (a fallback port signs for the
    /// advertised one, as the real server does). Set before any request.
    const tier1_chain_test::Chain*       chain{nullptr};
    const nexus::crypto::Ed25519Keypair* member{nullptr};
    int                                  proof_port{0};
    int                                  peer_port{0};

private:
    /// True when `answer` was written as a response the client never
    /// completes: the headers went out and the body was cut or is held.
    bool answer_without_body(Answer answer, httplib::Response& res) {
        switch (answer) {
        case Answer::Ok:
            return false;
        case Answer::Cut:
            cut_after_headers(res);
            return true;
        case Answer::Hold:
            res.set_chunked_content_provider(
                "application/json", [this](size_t, httplib::DataSink&) {
                    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
                    while (std::chrono::steady_clock::now() < deadline && !stopping.load()) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    return false;
                });
            return true;
        }
        return false;
    }

    std::unique_ptr<httplib::SSLServer> server;
    std::thread                         thread;
    std::atomic<bool>                   stopping{false};
    std::mutex                          mtx;
    std::set<int>                       connections;
    int                                 requests{0};
    int                                 posts{0};
};

/// A loopback TCP port nothing listens on: a connection to it is refused.
int closed_port() {
    asio::io_context io;
    asio::ip::tcp::acceptor acceptor(io, asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    const int port = acceptor.local_endpoint().port();
    acceptor.close();
    return port;
}

class SdkPortFallbackTest : public ::testing::Test {
protected:
    fs::path    dir;
    fs::path    cert;
    fs::path    key;
    StandInPort advertised;
    StandInPort fallback;
    StandInPort second;
    nexus::crypto::Ed25519Keypair member;
    nexus::crypto::Ed25519Keypair second_member;
    tier1_chain_test::Chain       chain;

    void SetUp() override {
        ASSERT_GE(sodium_init(), 0);
        dir = fs::temp_directory_path() /
              ("nexus_sdk_port_fallback_" +
               std::to_string(::testing::UnitTest::GetInstance()->random_seed()) + "_" +
               std::to_string(reinterpret_cast<uintptr_t>(this)));
        fs::create_directories(dir);
        cert = dir / "cert.pem";
        key  = dir / "key.pem";
        ASSERT_TRUE(make_localhost_cert(cert, key));
        lnsdk::set_ca_bundle_path(cert.string());
        member        = tier1_chain_test::new_identity();
        second_member = tier1_chain_test::new_identity();
        std::vector<nexus::crypto::Ed25519Keypair> epoch1 = {member, second_member};
        for (int i = 0; i < 3; ++i) epoch1.push_back(tier1_chain_test::new_identity());
        chain = tier1_chain_test::Chain::make({epoch1});
        ASSERT_TRUE(fallback.start(cert, key));
    }

    void TearDown() override {
        lnsdk::set_ca_bundle_path("");
        advertised.stop();
        fallback.stop();
        second.stop();
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    /// A client whose only server is localhost:`advertised_port`, with the
    /// stand-in fallback port in place of 443.
    lnsdk::LemonadeNexusClient client_for(int advertised_port, int read_timeout_sec = 10) {
        lnsdk::ServerConfig cfg;
        cfg.servers = {{"localhost", static_cast<uint16_t>(advertised_port), true}};
        cfg.auto_discover = false;
        cfg.read_timeout_sec = read_timeout_sec;
        lnsdk::LemonadeNexusClient client(cfg);
        client.set_fallback_port(static_cast<uint16_t>(fallback.port));
        return client;
    }

    /// client_for(), with the Genesis key pinned and both stand-in ports
    /// serving the one-member membership whose server is
    /// localhost:`advertised_port`, so a tree route (every public POST the
    /// SDK sends) reaches the stand-in.
    lnsdk::LemonadeNexusClient tier1_client_for(int advertised_port, int read_timeout_sec = 10) {
        for (auto* stand_in : {&advertised, &fallback}) {
            stand_in->chain      = &chain;
            stand_in->member     = &member;
            stand_in->proof_port = advertised_port;
        }
        auto client = client_for(advertised_port, read_timeout_sec);
        EXPECT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
        return client;
    }
};

}  // namespace

TEST_F(SdkPortFallbackTest, AClosedAdvertisedPortFallsBackAndStaysOnTheFallbackPort) {
    const int advertised_port = closed_port();
    auto client = client_for(advertised_port);

    auto first = client.check_health();
    ASSERT_TRUE(first.ok) << first.error;
    EXPECT_EQ(fallback.request_count(), 1);

    auto second = client.check_health();
    ASSERT_TRUE(second.ok) << second.error;
    EXPECT_EQ(fallback.request_count(), 2);
    // The second request dialed the fallback port directly, on the pooled
    // connection: no new connection, and no dial of the advertised port
    // first (a refused connect would have cost a visible delay but leaves no
    // trace, so the connection count is the evidence).
    EXPECT_EQ(fallback.connection_count(), 1u);

    // Only the dial changed: the application still sees the advertised port.
    const auto known = client.known_servers();
    ASSERT_EQ(known.size(), 1u);
    EXPECT_EQ(known[0].host, "localhost");
    EXPECT_EQ(known[0].port, static_cast<uint16_t>(advertised_port));
}

TEST_F(SdkPortFallbackTest, AnAnsweringAdvertisedPortIsNeverReplacedByTheFallbackPort) {
    ASSERT_TRUE(advertised.start(cert, key));
    auto client = client_for(advertised.port);

    for (int i = 0; i < 3; ++i) {
        auto r = client.check_health();
        ASSERT_TRUE(r.ok) << r.error;
    }
    EXPECT_EQ(advertised.request_count(), 3);
    EXPECT_EQ(advertised.connection_count(), 1u);
    EXPECT_EQ(fallback.request_count(), 0);
    EXPECT_EQ(fallback.connection_count(), 0u);
}

TEST_F(SdkPortFallbackTest, AnHttpErrorStatusIsAResponseAndDialsNoFallbackPort) {
    ASSERT_TRUE(advertised.start(cert, key));
    advertised.status = 500;
    auto client = client_for(advertised.port);

    // The status reaches the caller; the request is not sent again anywhere.
    auto r = client.check_health();
    EXPECT_EQ(r.http_status, 500);
    EXPECT_EQ(advertised.request_count(), 1);
    EXPECT_EQ(fallback.request_count(), 0);
    EXPECT_EQ(fallback.connection_count(), 0u);
}

TEST_F(SdkPortFallbackTest, AFallbackPortThatStopsAnsweringHandsTheHostBackToItsAdvertisedPort) {
    const int advertised_port = closed_port();
    auto client = client_for(advertised_port);

    auto first = client.check_health();
    ASSERT_TRUE(first.ok) << first.error;
    EXPECT_EQ(fallback.request_count(), 1);

    // The fallback port goes away and the advertised port comes back.
    fallback.stop();
    ASSERT_TRUE(advertised.start(cert, key, advertised_port));

    // The request on the fallback port gets no response: it fails, and the
    // host is back on its advertised port.
    auto second = client.check_health();
    EXPECT_FALSE(second.ok);
    EXPECT_EQ(second.http_status, 0);
    EXPECT_EQ(advertised.request_count(), 0);

    auto third = client.check_health();
    ASSERT_TRUE(third.ok) << third.error;
    EXPECT_EQ(advertised.request_count(), 1);
    EXPECT_EQ(advertised.connection_count(), 1u);
}

// The advertised port answered the membership walk and one POST, then went
// away. The next POST's connect is refused before any request byte goes
// out, so it is safe to send to the fallback port.
TEST_F(SdkPortFallbackTest, APostRefusedAtConnectTimeReachesTheFallbackPort) {
    ASSERT_TRUE(advertised.start(cert, key));
    auto client = tier1_client_for(advertised.port);
    auto first = client.issue_passkey_challenge("user");
    ASSERT_TRUE(first.ok) << first.error;
    EXPECT_EQ(advertised.post_count(), 1);
    EXPECT_EQ(fallback.post_count(), 0);

    advertised.stop();
    auto second = client.issue_passkey_challenge("user");
    ASSERT_TRUE(second.ok) << second.error;
    EXPECT_EQ(second.value, "c-1");
    EXPECT_EQ(fallback.post_count(), 1);
}

// The advertised port took the POST and ran it, then closed the connection
// before the body: the server may have applied it, so it goes nowhere else.
TEST_F(SdkPortFallbackTest, APostWhoseAnswerIsLostIsNotSentToTheFallbackPort) {
    ASSERT_TRUE(advertised.start(cert, key));
    advertised.post_answer = StandInPort::Answer::Cut;
    auto client = tier1_client_for(advertised.port);

    auto r = client.issue_passkey_challenge("user");
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.http_status, 0);
    EXPECT_EQ(advertised.post_count(), 1);
    EXPECT_EQ(fallback.post_count(), 0);
    EXPECT_EQ(fallback.connection_count(), 0u);

    // The host stays on its advertised port.
    advertised.post_answer = StandInPort::Answer::Ok;
    auto again = client.issue_passkey_challenge("user");
    ASSERT_TRUE(again.ok) << again.error;
    EXPECT_EQ(advertised.post_count(), 2);
    EXPECT_EQ(fallback.post_count(), 0);
}

// The advertised port took the POST and never finished the answer: the read
// times out after the request went out, which is no license to repeat it.
TEST_F(SdkPortFallbackTest, APostThatTimesOutAfterItWentOutIsNotSentToTheFallbackPort) {
    ASSERT_TRUE(advertised.start(cert, key));
    advertised.post_answer = StandInPort::Answer::Hold;
    auto client = tier1_client_for(advertised.port, /*read_timeout_sec=*/1);

    auto r = client.issue_passkey_challenge("user");
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.http_status, 0);
    EXPECT_EQ(advertised.post_count(), 1);
    EXPECT_EQ(fallback.post_count(), 0);
    EXPECT_EQ(fallback.connection_count(), 0u);
}

// A GET has no side effect: one whose answer is lost on the advertised port
// is still sent to the fallback port, as before.
TEST_F(SdkPortFallbackTest, AGetWhoseAnswerIsLostIsStillSentToTheFallbackPort) {
    ASSERT_TRUE(advertised.start(cert, key));
    advertised.health_answer = StandInPort::Answer::Cut;
    auto client = client_for(advertised.port);

    auto r = client.check_health();
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_EQ(advertised.request_count(), 1);
    EXPECT_EQ(fallback.request_count(), 1);
}

// The advertised port refuses the connection, so the POST reaches the fallback
// port. The fallback port receives the POST and drops the response before the
// body: send_public() must return the fallback error rather than the original
// connect error, so neither Tier 1 failover nor pool failover replays the POST
// to another server.
TEST_F(SdkPortFallbackTest, APostLostOnTheFallbackPortIsNotReplayedToAnotherServer) {
    ASSERT_TRUE(advertised.start(cert, key));
    ASSERT_TRUE(second.start(cert, key));
    advertised.peer_port = second.port;
    fallback.peer_port   = second.port;
    second.chain         = &chain;
    second.member        = &second_member;
    second.proof_port    = second.port;

    auto client = tier1_client_for(advertised.port);
    // Prime membership and make `advertised` the preferred Tier 1 server.
    auto first = client.issue_passkey_challenge("user");
    ASSERT_TRUE(first.ok) << first.error;
    ASSERT_EQ(client.tier1_membership().servers.size(), 2u);
    EXPECT_EQ(advertised.post_count(), 1);
    EXPECT_EQ(second.post_count(), 0);

    // Advertised port refuses; fallback port accepts the POST and loses the answer.
    advertised.stop();
    fallback.post_answer = StandInPort::Answer::Cut;

    auto r = client.issue_passkey_challenge("user");
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.http_status, 0);
    EXPECT_EQ(fallback.post_count(), 1);
    EXPECT_EQ(second.post_count(), 0);
}

// Contrast: when both the advertised port and the fallback port refuse the
// connection, no request byte went out, so failing over to a second verified
// Tier 1 server is safe and succeeds.
TEST_F(SdkPortFallbackTest, APostRefusedOnBothAdvertisedAndFallbackFailsOverToNextServer) {
    ASSERT_TRUE(advertised.start(cert, key));
    ASSERT_TRUE(second.start(cert, key));
    advertised.peer_port = second.port;
    fallback.peer_port   = second.port;
    second.chain         = &chain;
    second.member        = &second_member;
    second.proof_port    = second.port;

    auto client = tier1_client_for(advertised.port);
    auto first = client.issue_passkey_challenge("user");
    ASSERT_TRUE(first.ok) << first.error;
    ASSERT_EQ(client.tier1_membership().servers.size(), 2u);
    EXPECT_EQ(advertised.post_count(), 1);
    EXPECT_EQ(second.post_count(), 0);

    advertised.stop();
    fallback.stop();

    auto r = client.issue_passkey_challenge("user");
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_EQ(r.value, "c-1");
    EXPECT_EQ(fallback.post_count(), 0);
    EXPECT_EQ(second.post_count(), 1);
}

// ---------------------------------------------------------------------------
// Private API over the mesh.
//
// A stand-in server: the public API answers the join, and the private API is
// reachable only through a BoringtunMesh that acts as the server's dataplane.
// A second BoringtunMesh is another endpoint in the client's peer list. The
// client runs its real join, private transport, orchestrator, and leave paths.
// ---------------------------------------------------------------------------

namespace {

constexpr const char* kNodeId   = "node-self";
constexpr const char* kPeerId   = "node-peer";
constexpr uint16_t    kPrivPort = 9101;

/// The stand-in server's answer to one private request.
enum class Reply { Ok, Reject, CutAfterHeaders, HoldBody };

/// A UDP socket that counts the datagrams it receives: a listed endpoint
/// where nobody answers.
class UdpSink {
public:
    UdpSink() : socket_(io_, asio::ip::udp::endpoint(asio::ip::address_v4::loopback(), 0)) {
        receive();
        thread_ = std::thread([this] { io_.run(); });
    }
    ~UdpSink() {
        asio::post(io_, [this] {
            asio::error_code ec;
            socket_.close(ec);
        });
        thread_.join();
    }
    std::string endpoint() const {
        return "127.0.0.1:" + std::to_string(socket_.local_endpoint().port());
    }
    int received() const { return received_.load(); }

private:
    void receive() {
        socket_.async_receive_from(asio::buffer(buf_), from_,
                                   [this](const asio::error_code& ec, std::size_t) {
                                       if (ec) return;
                                       ++received_;
                                       receive();
                                   });
    }
    asio::io_context        io_;
    asio::ip::udp::socket   socket_;
    asio::ip::udp::endpoint from_;
    std::array<uint8_t, 2048> buf_{};
    std::atomic<int>        received_{0};
    std::thread             thread_;
};

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return pred();
}

class SdkMeshPrivateApiTest : public ::testing::Test {
protected:
    fs::path dir;
    std::unique_ptr<httplib::SSLServer> pub;
    std::unique_ptr<httplib::SSLServer> priv;
    std::thread pub_thread;
    std::thread priv_thread;
    int pub_port  = 0;
    int priv_port = 0;  // the private listener's port, kept across a restart
    // The private listener's keep-alive timeout, applied when it starts.
    time_t priv_keep_alive_sec = nexus::network::HttpServer::kKeepAliveTimeoutSec;
    fs::path cert_file;
    fs::path key_file;

    lnsdk::BoringtunMesh server_mesh;  // the server's dataplane
    lnsdk::BoringtunMesh peer_mesh;    // another endpoint in the client's peer list
    std::pair<std::string, std::string> server_keys;
    std::pair<std::string, std::string> peer_keys;

    std::atomic<int>   peer_list_gets{0};
    std::atomic<int>   delete_posts{0};
    std::atomic<Reply> peer_list_reply{Reply::Ok};
    std::atomic<Reply> delete_reply{Reply::Ok};
    // POST /api/account/delete: Ok answers "deleted"; CutAfterHeaders is a
    // deletion whose answer is lost on the way.
    std::atomic<Reply> account_delete_reply{Reply::Ok};
    // The server revoked the client's key: POST /api/auth refuses it.
    std::atomic<bool>  identity_revoked{false};

    // Joins answered 202 pending before one answers 200, and whether each
    // join request carried a link token.
    std::atomic<int>  pending_join_replies{0};
    std::mutex        join_mtx;
    std::vector<bool> join_had_link_token;

    std::vector<bool> joins_with_link_token() {
        std::lock_guard lock(join_mtx);
        return join_had_link_token;
    }
    // The hostname of each join request ("<none>" without one), and whether
    // a join that names its device is refused as a taken name.
    std::vector<std::string> join_hostname_seen;
    std::atomic<bool>        device_name_taken{false};
    std::vector<nlohmann::json> name_checks_seen;  // device-name check bodies

    // The join answers that the device already had a node and the invite made
    // it a member (TreeApiHandler's /api/join for an existing device).
    std::atomic<bool> join_answers_membership{false};
    // The stand-in acts as a server from before GET /api/tree/devices.
    std::atomic<bool> devices_route_missing{false};
    // The join answer names the server's SEIP FQDN ("localhost" here), as
    // servers do; the SDK then leads its pool with that name.
    std::atomic<bool> join_names_seip_fqdn{false};

    std::vector<std::string> join_hostnames() {
        std::lock_guard lock(join_mtx);
        return join_hostname_seen;
    }
    std::vector<nlohmann::json> name_checks() {
        std::lock_guard lock(join_mtx);
        return name_checks_seen;
    }
    std::mutex               heartbeat_mtx;
    std::vector<std::string> heartbeat_endpoints;  // the "endpoint" of each heartbeat
    // The "local_endpoints" of each heartbeat (null when absent).
    std::vector<nlohmann::json> heartbeat_lan;

    std::vector<std::string> heartbeats() {
        std::lock_guard lock(heartbeat_mtx);
        return heartbeat_endpoints;
    }
    std::vector<nlohmann::json> heartbeat_local_endpoints() {
        std::lock_guard lock(heartbeat_mtx);
        return heartbeat_lan;
    }

    // POST /api/auth answers, and the Authorization header of each join
    // request ("" when it carried none).
    std::atomic<int>         auth_posts{0};
    std::mutex               bearer_mtx;
    std::vector<std::string> join_bearers_seen;

    std::vector<std::string> join_bearers() {
        std::lock_guard lock(bearer_mtx);
        return join_bearers_seen;
    }

    // The mesh public key the last join registered: the client's peer as the
    // server's dataplane knows it.
    std::mutex  client_key_mtx;
    std::string client_mesh_pubkey;

    std::string joined_mesh_pubkey() {
        std::lock_guard lock(client_key_mtx);
        return client_mesh_pubkey;
    }

    // The server's online bit for the other endpoint in the peer list.
    std::atomic<bool> listed_peer_online{false};

    // The tunnel address the peer list gives the other endpoint.
    std::mutex  listed_peer_mtx;
    std::string listed_peer_ip{"10.64.0.4/32"};

    void set_listed_peer_ip(std::string ip) {
        std::lock_guard lock(listed_peer_mtx);
        listed_peer_ip = std::move(ip);
    }
    std::string listed_peer_tunnel_ip() {
        std::lock_guard lock(listed_peer_mtx);
        return listed_peer_ip;
    }

    // The endpoint the peer list gives the other endpoint ("": the peer
    // dataplane's own address).
    std::string listed_endpoint_override;

    void set_listed_peer_endpoint(std::string endpoint) {
        std::lock_guard lock(listed_peer_mtx);
        listed_endpoint_override = std::move(endpoint);
    }
    std::string listed_peer_endpoint() {
        std::lock_guard lock(listed_peer_mtx);
        return listed_endpoint_override.empty()
                   ? "127.0.0.1:" + std::to_string(peer_mesh.bound_port())
                   : listed_endpoint_override;
    }

    // The local_endpoints the peer list gives the other endpoint (null: the
    // field is absent, as an older server sends it), and when the peer list
    // and the first relay ticket request were served.
    nlohmann::json listed_lan;
    std::optional<std::chrono::steady_clock::time_point> first_peer_list_at;
    std::optional<std::chrono::steady_clock::time_point> first_ticket_at;

    void set_listed_peer_lan(nlohmann::json lan) {
        std::lock_guard lock(listed_peer_mtx);
        listed_lan = std::move(lan);
    }

    // The peers_revision of each heartbeat answer ("": the field is absent,
    // as an older server sends it), and the relay ticket requests, which the
    // stand-in server refuses.
    std::mutex       revision_mtx;
    std::string      heartbeat_revision;
    std::atomic<int> relay_ticket_posts{0};
    // Peer list long-polls the stand-in held, and a switch that ends them
    // (TearDown) so the server can stop.
    std::atomic<int>  peer_waits{0};
    std::atomic<bool> stopping_waits{false};
    // The event socket (GET /api/events): off, the stand-in answers 404 as
    // a server without it does. On, it sends the heartbeat revision and
    // devices_revision when the socket opens and on each change.
    std::atomic<bool> serve_events{false};
    std::atomic<int>  event_sockets{0};
    std::string       devices_revision{"dev-1"};  // guarded by revision_mtx
#if LEMONADE_NEXUS_HTTPLIB_VERSION >= 33000
    // The open event sockets; a revision change is pushed to each. Guarded
    // by revision_mtx (cpp-httplib serializes send() against the reading
    // thread itself).
    std::set<httplib::ws::WebSocket*> event_socket_peers;
#endif

    nlohmann::json revisions_event_locked() const {
        return {{"event", "revisions"},
                {"peers_revision", heartbeat_revision},
                {"devices_revision", devices_revision}};
    }

    void push_revisions_locked() {
#if LEMONADE_NEXUS_HTTPLIB_VERSION >= 33000
        const auto event = revisions_event_locked().dump();
        for (auto* ws : event_socket_peers) (void)ws->send(event);
#endif
    }

    void set_devices_revision(std::string revision) {
        std::lock_guard lock(revision_mtx);
        devices_revision = std::move(revision);
        push_revisions_locked();
    }

    void set_heartbeat_revision(std::string revision) {
        std::lock_guard lock(revision_mtx);
        heartbeat_revision = std::move(revision);
        push_revisions_locked();
    }

    // The stand-in server is the one reachable Tier 1 member of a five-member
    // epoch: the client verifies it before it sends a tree request. In Epoch 2
    // its node leaves Tier 1 and `next_identity` takes the seat. Once
    // `server_left_tier1` is set, the server serves Epoch 2 and signs its
    // endpoint proofs as the new member, and its private API refuses the
    // session the departed member issued ("session-token") with 421, as the
    // tree route gate does on a server that no longer holds the tree.
    nexus::crypto::Ed25519Keypair server_identity{};
    nexus::crypto::Ed25519Keypair next_identity{};
    std::atomic<bool>             server_left_tier1{false};
    tier1_chain_test::Chain chain;

    std::size_t served_epochs() const { return server_left_tier1.load() ? 2 : 1; }

    // The heartbeat answer carries a departure notice for this next epoch
    // when set (0: none), as a member that the finalized plan leaves out
    // sends it.
    std::atomic<uint64_t> departure_next_epoch{0};
    // Authority chain pages served: how often a client walked the chain.
    std::atomic<int> authority_gets{0};

    // A second public server on another port: another verified member of
    // both epochs (`second_identity`), listed by /api/servers once
    // `list_second_server` is set. Its joins issue "session-token-3".
    std::unique_ptr<httplib::SSLServer> pub2;
    std::thread                         pub2_thread;
    int                                 pub2_port = 0;
    nexus::crypto::Ed25519Keypair       second_identity{};
    std::atomic<bool>                   list_second_server{false};
    std::atomic<int>                    second_auth_posts{0};
    // A server that has not received an invite's mint refuses the invite as
    // unknown: /api/join with a link token answers 403 there. The refusals
    // each server sent are counted.
    std::atomic<bool>                   first_server_lacks_invites{false};
    std::atomic<bool>                   second_server_lacks_invites{false};
    std::atomic<int>                    first_invite_refusals{0};
    std::atomic<int>                    second_invite_refusals{0};

    // A third public server: another verified member of both epochs
    // (`third_identity`), listed by /api/servers once `list_third_server` is
    // set. It answers every challenge 421, so no join is ever pinned to it:
    // the failover in Tier1Directory::send passes over it to another member.
    std::unique_ptr<httplib::SSLServer> pub3;
    std::thread                         pub3_thread;
    int                                 pub3_port = 0;
    nexus::crypto::Ed25519Keypair       third_identity{};
    std::atomic<bool>                   list_third_server{false};
    std::atomic<int>                    third_auth_posts{0};

    // The session moves the SDK reported.
    std::mutex                          moves_mtx;
    std::vector<lnsdk::SessionMoveEvent> moves_seen;

    std::vector<lnsdk::SessionMoveEvent> moves() {
        std::lock_guard lock(moves_mtx);
        return moves_seen;
    }

    static std::string node_b64(const nexus::crypto::Ed25519Keypair& kp) {
        return nexus::crypto::to_base64(kp.public_key);
    }

    void SetUp() override {
        ASSERT_GE(sodium_init(), 0);
        dir = fs::temp_directory_path() /
              ("nexus_sdk_mesh_" + std::to_string(::testing::UnitTest::GetInstance()->random_seed()) +
               "_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
        fs::create_directories(dir);
        cert_file = dir / "cert.pem";
        key_file  = dir / "key.pem";
        const auto& cert = cert_file;
        const auto& key  = key_file;
        ASSERT_TRUE(make_localhost_cert(cert, key));
#ifdef _WIN32
        (void)_putenv_s("SSL_CERT_FILE", cert.string().c_str());
#else
        ::setenv("SSL_CERT_FILE", cert.string().c_str(), 1);
#endif

        server_keys = lnsdk::BoringtunMesh::generate_keypair();
        peer_keys   = lnsdk::BoringtunMesh::generate_keypair();
        ASSERT_TRUE(server_mesh.start(mesh_config(server_keys, "10.64.0.1/32")));
        ASSERT_TRUE(peer_mesh.start(mesh_config(peer_keys, "10.64.0.4/32")));

        ASSERT_NO_FATAL_FAILURE(start_private_listener());
        ASSERT_TRUE(server_mesh.tcp_ingress(kPrivPort,
                                            "tcp:127.0.0.1:" + std::to_string(priv_port)));

        server_identity = tier1_chain_test::new_identity();
        next_identity   = tier1_chain_test::new_identity();
        second_identity = tier1_chain_test::new_identity();
        std::vector<nexus::crypto::Ed25519Keypair> epoch1 = {server_identity, second_identity};
        std::vector<nexus::crypto::Ed25519Keypair> epoch2 = {next_identity, second_identity};
        third_identity = tier1_chain_test::new_identity();
        epoch1.push_back(third_identity);
        epoch2.push_back(third_identity);
        for (int i = 0; i < 2; ++i) {
            const auto member = tier1_chain_test::new_identity();
            epoch1.push_back(member);
            epoch2.push_back(member);
        }
        chain = tier1_chain_test::Chain::make({epoch1, epoch2});

        ASSERT_NO_FATAL_FAILURE(start_public_listener());

        pub2 = std::make_unique<httplib::SSLServer>(cert.string().c_str(), key.string().c_str());
        ASSERT_TRUE(pub2->is_valid());
        add_public_routes(*pub2, pub2_port, &second_identity, second_auth_posts,
                          "session-token-3");
        pub2_port = pub2->bind_to_any_port("127.0.0.1");
        ASSERT_GT(pub2_port, 0);
        pub2_thread = std::thread([this] { pub2->listen_after_bind(); });
        pub2->wait_until_ready();

        pub3 = std::make_unique<httplib::SSLServer>(cert.string().c_str(), key.string().c_str());
        ASSERT_TRUE(pub3->is_valid());
        add_public_routes(*pub3, pub3_port, &third_identity, third_auth_posts,
                          "session-token-4");
        pub3_port = pub3->bind_to_any_port("127.0.0.1");
        ASSERT_GT(pub3_port, 0);
        pub3_thread = std::thread([this] { pub3->listen_after_bind(); });
        pub3->wait_until_ready();
    }

    /// Serve the first server's public API on `pub_port` (any free port the
    /// first time).
    void start_public_listener() {
        pub = std::make_unique<httplib::SSLServer>(cert_file.string().c_str(),
                                                   key_file.string().c_str());
        ASSERT_TRUE(pub->is_valid());
        add_public_routes(*pub, pub_port, nullptr, auth_posts, "session-token");
        if (pub_port == 0) {
            pub_port = pub->bind_to_any_port("127.0.0.1");
        } else {
            ASSERT_TRUE(pub->bind_to_port("127.0.0.1", pub_port));
        }
        ASSERT_GT(pub_port, 0);
        pub_thread = std::thread([this] { pub->listen_after_bind(); });
        pub->wait_until_ready();
    }

    /// Take the first server's public API off the network.
    void stop_public_listener() {
        pub->stop();
        if (pub_thread.joinable()) pub_thread.join();
    }

    /// Serve the private API on `priv_port` (any free port the first time)
    /// behind the server's dataplane ingress.
    void start_private_listener() {
        priv = std::make_unique<httplib::SSLServer>(cert_file.string().c_str(),
                                                    key_file.string().c_str());
        ASSERT_TRUE(priv->is_valid());
        priv->set_keep_alive_timeout(priv_keep_alive_sec);
        add_private_routes(*priv);
        if (priv_port == 0) {
            priv_port = priv->bind_to_any_port("127.0.0.1");
        } else {
            ASSERT_TRUE(priv->bind_to_port("127.0.0.1", priv_port));
        }
        ASSERT_GT(priv_port, 0);
        priv_thread = std::thread([this] { priv->listen_after_bind(); });
        priv->wait_until_ready();
    }

    /// Take the private API down: the dataplane ingress still accepts the
    /// client's connections, and closes each one before any TLS byte.
    void stop_private_listener() {
        priv->stop();
        if (priv_thread.joinable()) priv_thread.join();
    }

    void add_private_routes(httplib::SSLServer& srv) {
        srv.set_pre_request_handler([this](const httplib::Request& req, httplib::Response& res) {
            if (req.matched_route != "/api/events") return httplib::Server::HandlerResponse::Unhandled;
            if (!serve_events.load()) {
                res.status = 404;
                return httplib::Server::HandlerResponse::Handled;
            }
            if (req.get_param_value("node_id") != kNodeId ||
                req.get_header_value("Authorization").rfind("Bearer ", 0) != 0) {
                res.status = 403;
                res.set_content(R"({"error":"insufficient permissions"})", "application/json");
                return httplib::Server::HandlerResponse::Handled;
            }
            return httplib::Server::HandlerResponse::Unhandled;
        });
        // cpp-httplib serves WebSockets from v0.33.0; an SDK built against an
        // older library has no event socket and never asks for one.
#if LEMONADE_NEXUS_HTTPLIB_VERSION >= 33000
        srv.WebSocket("/api/events", [this](const httplib::Request&, httplib::ws::WebSocket& ws) {
            ++event_sockets;
            // The revisions go out when the socket opens and whenever a test
            // changes them (set_*_revision pushes to every open socket); the
            // handler only keeps the socket open until the client closes it.
            {
                std::lock_guard lock(revision_mtx);
                event_socket_peers.insert(&ws);
                (void)ws.send(revisions_event_locked().dump());
            }
            std::string message;
            while (!stopping_waits.load() && ws.read(message) != httplib::ws::Fail) {
            }
            {
                std::lock_guard lock(revision_mtx);
                event_socket_peers.erase(&ws);
            }
            ws.close();
        });
#endif
        srv.Get(std::string("/api/mesh/peers/") + kNodeId,
                [this](const httplib::Request& req, httplib::Response& res) {
            // A long-poll (wait_revision) holds until the stand-in's
            // revision differs or the timeout passes. With no revision set
            // the stand-in acts as an older server: it ignores the query and
            // answers at once without peers_revision.
            std::string revision;
            {
                std::lock_guard lock(revision_mtx);
                revision = heartbeat_revision;
            }
            if (req.has_param("wait_revision") && !revision.empty()) {
                ++peer_waits;
                const auto wanted = req.get_param_value("wait_revision");
                const int timeout = std::stoi(req.has_param("timeout")
                                                  ? req.get_param_value("timeout") : "25");
                const auto deadline = std::chrono::steady_clock::now() +
                                      std::chrono::seconds(timeout);
                while (std::chrono::steady_clock::now() < deadline && !stopping_waits.load()) {
                    {
                        std::lock_guard lock(revision_mtx);
                        revision = heartbeat_revision;
                    }
                    if (revision != wanted) break;
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                }
                nlohmann::json body;
                body["peers"] = nlohmann::json::array();
                body["peers_revision"] = revision;
                res.set_content(body.dump(), "application/json");
                return;
            }
            ++peer_list_gets;
            if (peer_list_reply.load() == Reply::CutAfterHeaders) return cut_after_headers(res);
            if (peer_list_reply.load() == Reply::HoldBody) {
                // The headers go out and the body never does, until the
                // test ends: the client waits on its read timeout.
                res.set_chunked_content_provider(
                    "application/json", [this](size_t, httplib::DataSink&) {
                        const auto deadline =
                            std::chrono::steady_clock::now() + std::chrono::seconds(30);
                        while (std::chrono::steady_clock::now() < deadline &&
                               !stopping_waits.load()) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(50));
                        }
                        return false;
                    });
                return;
            }
            nlohmann::json peer = {
                {"node_id", kPeerId},
                {"mesh_pubkey", peer_keys.second},
                {"tunnel_ip", listed_peer_tunnel_ip()},
                {"endpoint", listed_peer_endpoint()},
                {"last_seen", 0},
                {"is_online", listed_peer_online.load()},
                {"mgmt_pubkey", "ed25519:cGVlci1tZ210LWtleQ=="},
                // What the peer's key holds on this device: one malformed
                // entry, which the client must drop.
                {"peer_permissions", nlohmann::json::array({"read", "svc:inference", "bad perm", 7})},
            };
            {
                std::lock_guard lock(listed_peer_mtx);
                if (!listed_lan.is_null()) peer["local_endpoints"] = listed_lan;
                if (!first_peer_list_at) first_peer_list_at = std::chrono::steady_clock::now();
            }
            nlohmann::json body;
            body["peers"] = nlohmann::json::array({peer});
            res.set_content(body.dump(), "application/json");
        });
        srv.Get("/api/tree/memberships", [](const httplib::Request&, httplib::Response& res) {
            // The member group first: the SDK lists home groups first anyway.
            res.set_content(nlohmann::json{{"memberships", nlohmann::json::array({
                                {{"node_id", "customer-joined"}, {"role", "member"}},
                                {{"node_id", "customer-home"}, {"role", "home"}},
                            })}}.dump(),
                            "application/json");
        });
        const auto device = [](const std::string& id, const std::string& group, bool member,
                               bool self) {
            return nlohmann::json{{"node_id", id}, {"device_name", id + "-name"},
                                  {"tunnel_ip", "10.64.0.9/32"}, {"mgmt_pubkey", "ed25519:" + id},
                                  {"parent_id", member ? "customer-elsewhere" : group},
                                  {"group_id", group}, {"is_inference", id == "server-1"},
                                  {"member", member}, {"is_self", self},
                                  {"can_connect", !self}, {"admin", self}};
        };
        srv.Get(R"(/api/tree/devices/(.+))", [this, device](const httplib::Request& req,
                                                            httplib::Response& res) {
            if (devices_route_missing.load()) {
                res.status = 404;  // cpp-httplib's answer for an unknown route
                return;
            }
            const auto group = req.matches[1].str();
            nlohmann::json list = nlohmann::json::array();
            if (group == "customer-home") {
                list.push_back(device(kNodeId, group, false, true));
                list.push_back(device("member-1", group, true, false));
            } else if (group == "customer-joined") {
                list.push_back(device("server-1", group, false, false));
                list.push_back(device("member-1", group, true, false));  // listed twice
            }
            res.set_content(nlohmann::json{{"group_id", group}, {"devices", list}}.dump(),
                            "application/json");
        });
        srv.Get(R"(/api/tree/children/(.+))", [](const httplib::Request& req,
                                                 httplib::Response& res) {
            const auto group = req.matches[1].str();
            nlohmann::json list = nlohmann::json::array();
            if (group == "customer-home") {
                list.push_back({{"id", kNodeId}, {"parent_id", group}, {"type", "endpoint"},
                                {"hostname", "self"}});
                list.push_back({{"id", "linked-1"}, {"parent_id", group}, {"type", "endpoint"},
                                {"hostname", "linked"},
                                {"assignments", nlohmann::json::array(
                                    {{{"management_pubkey", "ed25519:other"},
                                      {"permissions", {"read", "connect_private"}}}})}});
                list.push_back({{"id", "sub-1"}, {"parent_id", group}, {"type", "customer"}});
            }
            res.set_content(list.dump(), "application/json");
        });
        srv.Post(std::string("/api/tree/node/delete/") + kNodeId,
                 [this](const httplib::Request&, httplib::Response& res) {
            ++delete_posts;
            switch (delete_reply.load()) {
            case Reply::Ok:
                res.set_content(R"({"success":true})", "application/json");
                break;
            case Reply::Reject:
                res.status = 403;
                res.set_content(R"({"success":false,"error":"denied"})", "application/json");
                break;
            case Reply::CutAfterHeaders:
                cut_after_headers(res);
                break;
            }
        });
        srv.Post("/api/account/delete/challenge",
                 [](const httplib::Request&, httplib::Response& res) {
            const std::vector<uint8_t> challenge(32, 0x5a);
            res.set_content(nlohmann::json{{"challenge", lnsdk::Identity::to_base64(challenge)}}
                                .dump(),
                            "application/json");
        });
        srv.Post("/api/account/delete", [this](const httplib::Request&, httplib::Response& res) {
            if (account_delete_reply.load() == Reply::CutAfterHeaders) {
                cut_after_headers(res);
                return;
            }
            res.set_content(R"({"success":true,"status":"deleted","account_id":"node-self"})",
                            "application/json");
        });
        srv.Post("/api/mesh/heartbeat", [this](const httplib::Request& req,
                                               httplib::Response& res) {
            if (server_left_tier1.load() &&
                req.get_header_value("Authorization") == "Bearer session-token") {
                res.status = 421;
                res.set_content(R"({"error":"this server does not hold the tree"})",
                                "application/json");
                return;
            }
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            {
                std::lock_guard lock(heartbeat_mtx);
                heartbeat_endpoints.push_back(
                    body.is_object() ? body.value("endpoint", std::string{"<none>"}) : "<bad>");
                heartbeat_lan.push_back(body.is_object() && body.contains("local_endpoints")
                                            ? body["local_endpoints"]
                                            : nlohmann::json(nullptr));
            }
            nlohmann::json answer{{"success", true}};
            if (const auto next_epoch = departure_next_epoch.load(); next_epoch != 0) {
                answer["tier1_departure"] = {{"next_epoch", next_epoch}};
            }
            {
                std::lock_guard lock(revision_mtx);
                if (!heartbeat_revision.empty()) {
                    answer["peers_revision"] = heartbeat_revision;
                    answer["devices_revision"] = devices_revision;
                }
            }
            res.set_content(answer.dump(), "application/json");
        });
        srv.Post("/api/relay/ticket", [this](const httplib::Request&, httplib::Response& res) {
            ++relay_ticket_posts;
            {
                std::lock_guard lock(listed_peer_mtx);
                if (!first_ticket_at) first_ticket_at = std::chrono::steady_clock::now();
            }
            res.status = 503;
            res.set_content(R"({"error":"no relay tickets here"})", "application/json");
        });
    }

    /// The public routes of one stand-in Tier 1 server on `port`. It signs
    /// endpoint proofs as `fixed_identity`, or, when that is null, as the
    /// member that holds the first server's seat in the served epoch. Its
    /// joins issue `join_token`; "session-token" is the token the departed
    /// member issued, and the first server issues "session-token-2" after it
    /// left.
    void add_public_routes(httplib::SSLServer& srv, int& port,
                           const nexus::crypto::Ed25519Keypair* fixed_identity,
                           std::atomic<int>& auths, std::string join_token) {
        srv.Get("/api/health", [](const httplib::Request&, httplib::Response& res) {
            res.set_content(R"({"status":"ok"})", "application/json");
        });
        srv.Get("/api/tier1/authority", [this](const httplib::Request& req,
                                               httplib::Response& res) {
            ++authority_gets;
            const auto page = chain.page_after(std::stoull(req.get_param_value("have_epoch")),
                                               served_epochs());
            if (!page) {
                res.status = 404;
                return;
            }
            const auto bytes = nexus::security::encode_authority_chain_page(*page);
            res.set_content(nlohmann::json{{"page", nexus::crypto::to_base64(bytes)}}.dump(),
                            "application/json");
        });
        srv.Get("/api/servers", [this](const httplib::Request&, httplib::Response& res) {
            nlohmann::json list = nlohmann::json::array();
            if (list_second_server.load()) {
                list.push_back({{"fqdn", "localhost"}, {"http_port", pub2_port}});
            }
            if (list_third_server.load()) {
                list.push_back({{"fqdn", "localhost"}, {"http_port", pub3_port}});
            }
            res.set_content(list.dump(), "application/json");
        });
        srv.Get("/api/tier1/proof", [this, &port, fixed_identity](const httplib::Request& req,
                                                                  httplib::Response& res) {
            const auto nonce = nexus::crypto::from_hex(req.get_param_value("nonce"));
            const bool left  = server_left_tier1.load();
            const auto epoch = static_cast<uint64_t>(served_epochs());
            const auto& signer =
                fixed_identity ? *fixed_identity : (left ? next_identity : server_identity);
            const auto proof = nexus::security::sign_tier1_endpoint_proof(
                chain.network, nexus::security::EpochId{epoch}, "localhost",
                static_cast<uint16_t>(port), nonce, signer);
            res.set_content(
                nlohmann::json{{"node_id", nexus::crypto::to_base64(proof.node.bytes)},
                               {"epoch", epoch},
                               {"host", proof.host},
                               {"port", proof.port},
                               {"signature", nexus::crypto::to_base64(proof.signature)}}
                    .dump(),
                "application/json");
        });
        srv.Post("/api/auth/challenge", [this, fixed_identity](const httplib::Request&,
                                                               httplib::Response& res) {
            if (fixed_identity == &third_identity) {
                res.status = 421;
                res.set_content(R"({"error":"this server does not hold the tree"})",
                                "application/json");
                return;
            }
            std::array<uint8_t, 32> challenge{};
            randombytes_buf(challenge.data(), challenge.size());
            res.set_content(
                nlohmann::json{{"challenge", nexus::crypto::to_base64(challenge)}}.dump(),
                "application/json");
        });
        srv.Post("/api/tree/device-name/check", [this](const httplib::Request& req,
                                                       httplib::Response& res) {
            {
                std::lock_guard lock(join_mtx);
                name_checks_seen.push_back(nlohmann::json::parse(req.body, nullptr, false));
            }
            res.set_content(R"({"label":"work-pc","available":false,)"
                            R"("conflicts":[{"node_id":"dev-1","device_name":"work-pc"}],)"
                            R"("suggestion":"work-pc-2"})",
                            "application/json");
        });
        srv.Post("/api/auth", [this, &auths](const httplib::Request&, httplib::Response& res) {
            ++auths;
            if (identity_revoked.load()) {
                res.status = 403;
                res.set_content(
                    nlohmann::json{{"authenticated", false},
                                   {"error", std::string(nexus::auth::kIdentityRevokedError)}}
                        .dump(),
                    "application/json");
                return;
            }
            res.set_content(
                R"({"authenticated":true,"user_id":"user","session_token":"auth-token"})",
                "application/json");
        });
        srv.Post("/api/join", [this, fixed_identity, join_token](const httplib::Request& req,
                                                                 httplib::Response& res) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            {
                std::lock_guard lock(join_mtx);
                join_had_link_token.push_back(body.is_object() && body.contains("link_token"));
                join_hostname_seen.push_back(body.is_object() && body.contains("hostname")
                                                 ? body.value("hostname", std::string{})
                                                 : std::string{"<none>"});
            }
            if (device_name_taken.load() && body.is_object() && body.contains("hostname")) {
                // The tree's refusal text (tree::rules::device_name_refusal).
                res.status = 409;
                res.set_content(nlohmann::json{{"error", "device name '" + body.value("hostname", std::string{}) +
                                                             "' is the same as device 'work-pc' (dev-1) on "
                                                             "the mesh port; pick another name"}}
                                    .dump(),
                                "application/json");
                return;
            }
            {
                std::lock_guard lock(bearer_mtx);
                join_bearers_seen.push_back(req.get_header_value("Authorization"));
            }
            const bool second = fixed_identity == &second_identity;
            const bool lacks_invites = fixed_identity == &third_identity ? false
                                       : second ? second_server_lacks_invites.load()
                                                : first_server_lacks_invites.load();
            if (lacks_invites && body.is_object() && body.contains("link_token")) {
                ++(second ? second_invite_refusals : first_invite_refusals);
                res.status = 403;
                res.set_content(R"({"error":"invalid or expired link token"})", "application/json");
                return;
            }
            if (pending_join_replies.load() > 0) {
                --pending_join_replies;
                res.status = 202;
                res.set_content(nlohmann::json{{"success", true},
                                               {"status", "pending"},
                                               {"op_id", std::string(64, 'b')},
                                               {"node_id", kNodeId}}
                                    .dump(),
                                "application/json");
                return;
            }
            lnsdk::MeshPeer self;
            self.mesh_pubkey = body.is_object() ? body.value("mesh_pubkey", "") : "";
            self.tunnel_ip   = "10.64.0.3/32";
            {
                std::lock_guard lock(client_key_mtx);
                client_mesh_pubkey = self.mesh_pubkey;
            }
            (void)server_mesh.sync_peers({self});
            (void)peer_mesh.sync_peers({self});
            nlohmann::json j;
            j["token"] = (!fixed_identity && server_left_tier1.load()) ? "session-token-2"
                                                                        : join_token;
            j["node_id"]             = kNodeId;
            j["tunnel_ip"]           = "10.64.0.3/32";
            j["server_tunnel_ip"]    = "10.64.0.1";
            j["server_private_fqdn"] = "localhost";
            if (join_names_seip_fqdn.load()) j["server_seip_fqdn"] = "localhost";
            j["private_api_port"]    = kPrivPort;
            j["mesh_server_pubkey"]  = server_keys.second;
            j["mesh_endpoint"]       = "127.0.0.1:" + std::to_string(server_mesh.bound_port());
            j["tunnel_subnet"]       = "10.64.0.0/10";
            if (join_answers_membership.load() && body.is_object() && body.contains("link_token")) {
                j["membership"] = {{"node_id", "customer-joined"}, {"status", "member"},
                                   {"permissions", {"read", "connect_private"}}};
            }
            res.set_content(j.dump(), "application/json");
        });
    }

    void TearDown() override {
        stopping_waits = true;
        if (pub) pub->stop();
        if (pub2) pub2->stop();
        if (pub3) pub3->stop();
        if (priv) priv->stop();
        if (pub_thread.joinable()) pub_thread.join();
        if (pub2_thread.joinable()) pub2_thread.join();
        if (pub3_thread.joinable()) pub3_thread.join();
        if (priv_thread.joinable()) priv_thread.join();
        peer_mesh.stop();
        server_mesh.stop();
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    static lnsdk::BoringtunConfig mesh_config(const std::pair<std::string, std::string>& keys,
                                              const std::string& tunnel_ip) {
        lnsdk::BoringtunConfig cfg;
        cfg.private_key = keys.first;
        cfg.public_key  = keys.second;
        cfg.tunnel_ip   = tunnel_ip;
        cfg.allowed_ips = {"10.64.0.0/10"};
        return cfg;
    }

    bool default_trust_reaches_server() const {
        httplib::Client probe("https://localhost:" + std::to_string(pub_port));
        probe.set_connection_timeout(3);
        auto res = probe.Get("/api/health");
        return res && res->status == 200;
    }

    /// A client that has joined through the stand-in server, with
    /// `link_token` when one is given.
    std::unique_ptr<lnsdk::LemonadeNexusClient> joined_client(const std::string& link_token = {}) {
        lnsdk::ServerConfig cfg;
        cfg.servers = {{"localhost", static_cast<uint16_t>(pub_port), true}};
        cfg.auto_discover = false;
        auto client = std::make_unique<lnsdk::LemonadeNexusClient>(cfg);
        EXPECT_TRUE(client->set_genesis_key(
            nexus::crypto::to_base64(chain.genesis.public_key)).ok);
        client->set_session_moved_callback([this](const lnsdk::SessionMoveEvent& event) {
            std::lock_guard lock(moves_mtx);
            moves_seen.push_back(event);
        });
        client->set_session_token("session-token");
        if (!link_token.empty()) client->set_link_token(link_token);
        auto joined = client->join_network("user", "password");
        EXPECT_TRUE(joined.ok) << joined.error;
        EXPECT_TRUE(client->is_mesh_active());
        return client;
    }

    /// Epoch 2 takes effect: the server's node is no longer a member, and the
    /// client verifies the membership again, as it does every five minutes.
    void server_leaves_tier1(lnsdk::LemonadeNexusClient& client) {
        server_left_tier1 = true;
        auto refreshed = client.refresh_tier1();
        ASSERT_TRUE(refreshed.ok) << refreshed.error;
        ASSERT_EQ(refreshed.value.epoch, 2u);
    }

    /// The server restarted in place: its dataplane forgot the client's
    /// peer, while its public API and its Tier 1 seat stay. The client's
    /// handshakes go unanswered until a join adds the peer back.
    void server_forgets_client() {
        const auto key = joined_mesh_pubkey();
        ASSERT_FALSE(key.empty());
        ASSERT_TRUE(server_mesh.remove_peer(key).ok);
    }

    /// A client with the mesh orchestrator running at a one-second heartbeat
    /// cadence and an identity to re-authenticate with.
    std::unique_ptr<lnsdk::LemonadeNexusClient> heartbeating_client() {
        auto client = joined_client();
        lnsdk::Identity identity;
        identity.generate();
        client->set_identity(identity);
        lnsdk::MeshConfig cfg;
        cfg.peer_refresh_interval_sec = 3600;
        cfg.heartbeat_interval_sec    = 1;
        client->enable_mesh(cfg);
        EXPECT_TRUE(wait_for([&] { return !heartbeats().empty(); }, std::chrono::seconds(10)));
        return client;
    }
};

}  // namespace

#ifdef __linux__
#define LN_REQUIRE_TEST_TRUST()                                                     \
    if (!default_trust_reaches_server())                                            \
    FAIL() << "default TLS trust cannot reach the test server; SSL_CERT_FILE is "   \
              "deterministic on Linux"
#else
#define LN_REQUIRE_TEST_TRUST()                                                     \
    if (!default_trust_reaches_server())                                            \
    GTEST_SKIP() << "default TLS trust here ignores SSL_CERT_FILE (macOS keychain)"
#endif

// A link join that the server answers 202 pending has spent its token with
// the pending op. The client joins again without the token until the committed
// node answers 200, and the join succeeds in one call.
TEST_F(SdkMeshPrivateApiTest, APendingJoinIsRepeatedWithoutTheLinkTokenUntilItCommits) {
    LN_REQUIRE_TEST_TRUST();
    pending_join_replies = 1;
    auto client = joined_client("12345678");  // an invite code takes the link-token path
    ASSERT_TRUE(client->is_mesh_active());
    EXPECT_EQ(joins_with_link_token(), (std::vector<bool>{true, false}));
    EXPECT_EQ(pending_join_replies.load(), 0);
}

// A device name set before the join goes with the join, so the server names
// the new node with it instead of "endpoint-<8>".
TEST_F(SdkMeshPrivateApiTest, TheJoinCarriesTheDeviceName) {
    LN_REQUIRE_TEST_TRUST();
    lnsdk::ServerConfig cfg;
    cfg.servers = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    client.set_session_token("session-token");
    ASSERT_TRUE(client.set_device_name("Work PC"));
    const auto joined = client.join_network("user", "password");
    ASSERT_TRUE(joined.ok) << joined.error;
    EXPECT_FALSE(joined.value.device_name_refused);
    EXPECT_EQ(join_hostnames(), (std::vector<std::string>{"Work PC"}));
    client.disable_mesh();
}

// A name that another device of the invite's group holds never fails the
// join: the device joins again under the server's default name, keeps the
// invite, and learns a free name for a rename.
TEST_F(SdkMeshPrivateApiTest, ATakenDeviceNameFallsBackToTheServerDefault) {
    LN_REQUIRE_TEST_TRUST();
    device_name_taken = true;
    lnsdk::ServerConfig cfg;
    cfg.servers = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    client.set_session_token("session-token");
    ASSERT_TRUE(client.set_link_token("12345678"));
    ASSERT_TRUE(client.set_device_name("Work PC"));
    const auto joined = client.join_network("user", "password");
    ASSERT_TRUE(joined.ok) << joined.error;
    EXPECT_TRUE(joined.value.device_name_refused);
    EXPECT_EQ(joined.value.device_name_suggestion, "work-pc-2");
    EXPECT_EQ(join_hostnames(), (std::vector<std::string>{"Work PC", "<none>"}));
    EXPECT_EQ(joins_with_link_token(), (std::vector<bool>{true, true})) << "the invite is kept";
    const auto checks = name_checks();
    ASSERT_EQ(checks.size(), 1u);
    EXPECT_EQ(checks[0].value("name", ""), "Work PC");
    EXPECT_EQ(checks[0].value("link_token", ""), "12345678");
    client.disable_mesh();
}

// Tier 1 rotates a member out at an epoch boundary. A session bound to that
// server can no longer carry private calls. With an identity the SDK moves
// the session by itself: the private call that finds the server gone is
// refused and never sent, then the SDK authenticates with the identity
// through a current member (never carrying the stale token to the old
// server), joins again, restarts the mesh orchestrator as it was, and
// reports the move. The application never sees needs_rejoin.
TEST_F(SdkMeshPrivateApiTest, ASessionWhoseServerLeftTier1MovesToACurrentMemberByItself) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 3600;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return peer_list_gets.load() >= 1; }, std::chrono::seconds(10)));
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_EQ(client->session_token(), "session-token");
    EXPECT_FALSE(client->mesh_status().needs_rejoin);

    ASSERT_NO_FATAL_FAILURE(server_leaves_tier1(*client));
    const auto sent_before = heartbeats().size();
    const int  peer_gets_before = peer_list_gets.load();
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_EQ(heartbeats().size(), sent_before);

    ASSERT_TRUE(wait_for([&] { return moves().size() == 1; }, std::chrono::seconds(20)));
    const auto move = moves().front();
    EXPECT_TRUE(move.silent) << move.error;
    EXPECT_EQ(move.from_node_id, node_b64(server_identity));
    EXPECT_EQ(move.to_node_id, node_b64(next_identity));
    EXPECT_EQ(move.to_host, "localhost");
    EXPECT_EQ(move.epoch, 2u);
    EXPECT_TRUE(move.error.empty());
    EXPECT_EQ(auth_posts.load(), 1);
    EXPECT_EQ(join_bearers(), (std::vector<std::string>{"", "Bearer auth-token"}));
    EXPECT_FALSE(client->mesh_status().needs_rejoin);
    EXPECT_EQ(client->session_token(), "session-token-2");
    EXPECT_EQ(client->node_id(), kNodeId);
    // The orchestrator came back for the new session.
    EXPECT_TRUE(wait_for([&] { return peer_list_gets.load() > peer_gets_before; },
                         std::chrono::seconds(10)));
    EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_GE(heartbeats().size(), sent_before + 1);
    client->disable_mesh();
}

// After the handoff the departed server refuses tree routes (421) on its
// private API. That refusal alone starts the move: the SDK verifies the
// membership again, finds the server gone, and moves the session without
// waiting for its periodic refresh.
TEST_F(SdkMeshPrivateApiTest, ATreeRefusalFromTheSessionServerStartsTheMove) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_EQ(client->tier1_membership().epoch, 1u);

    server_left_tier1 = true;
    auto refused = client->mesh_heartbeat(kNodeId, "");
    EXPECT_FALSE(refused.ok);
    EXPECT_EQ(refused.http_status, 421);

    ASSERT_TRUE(wait_for([&] { return moves().size() == 1; }, std::chrono::seconds(20)));
    const auto move = moves().front();
    EXPECT_TRUE(move.silent) << move.error;
    EXPECT_EQ(move.from_node_id, node_b64(server_identity));
    EXPECT_EQ(move.to_node_id, node_b64(next_identity));
    EXPECT_EQ(move.epoch, 2u);
    EXPECT_EQ(client->tier1_membership().epoch, 2u);
    EXPECT_EQ(auth_posts.load(), 1);
    EXPECT_EQ(client->session_token(), "session-token-2");
    EXPECT_FALSE(client->mesh_status().needs_rejoin);
    EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
}

// lemond reaches the private API through call_private_api(). Once the session's
// server left Tier 1, that path verifies the membership again and reads the
// identity under the client mutex; the call must not hold that mutex itself, or
// it waits on itself for ever and every other client call queues behind it.
TEST_F(SdkMeshPrivateApiTest, ACApiPrivateCallReturnsWhenTheSessionServerLeftTier1) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    ASSERT_NO_FATAL_FAILURE(server_leaves_tier1(*client));

    auto call = std::async(std::launch::async, [&] {
        return client->call_private_api("GET", std::string("/api/mesh/peers/") + kNodeId, "");
    });
    if (call.wait_for(std::chrono::seconds(20)) != std::future_status::ready) {
        // The call holds the client mutex against itself. Its thread never ends,
        // so the fixture cannot be torn down either: end the process.
        ADD_FAILURE() << "call_private_api did not return after the session's server left Tier 1";
        std::_Exit(EXIT_FAILURE);
    }
    const auto refused = call.get();
    EXPECT_FALSE(refused.ok);

    // The refusal started the move, and the moved session serves the next call.
    ASSERT_TRUE(wait_for([&] { return moves().size() == 1; }, std::chrono::seconds(20)));
    EXPECT_TRUE(moves().front().silent) << moves().front().error;
    EXPECT_EQ(client->session_token(), "session-token-2");
    const auto served = client->call_private_api("GET", std::string("/api/mesh/peers/") + kNodeId, "");
    EXPECT_TRUE(served.ok) << served.error;
}

// Without an identity the SDK cannot authenticate by itself, so it keeps the
// earlier behavior: the session is dropped, needs_rejoin is set, the move is
// reported as not silent, and join_network() authenticates afresh instead of
// carrying the stale token to the old server.
TEST_F(SdkMeshPrivateApiTest, ASessionWhoseServerLeftTier1IsDroppedWhenNoIdentityCanMoveIt) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_EQ(client->session_token(), "session-token");
    EXPECT_FALSE(client->mesh_status().needs_rejoin);

    ASSERT_NO_FATAL_FAILURE(server_leaves_tier1(*client));
    const auto sent_before = heartbeats().size();
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_EQ(heartbeats().size(), sent_before);
    EXPECT_TRUE(client->session_token().empty());
    EXPECT_TRUE(client->mesh_status().needs_rejoin);
    EXPECT_EQ(auth_posts.load(), 0);
    ASSERT_EQ(moves().size(), 1u);
    EXPECT_FALSE(moves().front().silent);
    EXPECT_EQ(moves().front().from_node_id, node_b64(server_identity));
    EXPECT_TRUE(moves().front().to_node_id.empty());
    EXPECT_EQ(moves().front().error, "no identity for a silent re-authentication");

    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    auto joined = client->join_network("user", "password");
    ASSERT_TRUE(joined.ok) << joined.error;
    EXPECT_EQ(auth_posts.load(), 1);
    EXPECT_EQ(join_bearers(), (std::vector<std::string>{"", "Bearer auth-token"}));
    EXPECT_FALSE(client->mesh_status().needs_rejoin);
    EXPECT_EQ(client->session_token(), "session-token-2");
    EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_EQ(heartbeats().size(), sent_before + 1);
}

// Before the handoff, a member that the finalized plan leaves out says so in
// its heartbeat answers. The SDK verifies the membership and, while the
// server still serves, moves the session early onto another verified member
// of the current epoch, chosen from the verified list and not by the server.
// The same notice again starts no second move.
TEST_F(SdkMeshPrivateApiTest, ADepartureNoticeMovesTheSessionBeforeTheHandoff) {
    LN_REQUIRE_TEST_TRUST();
    list_second_server = true;
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    ASSERT_EQ(client->tier1_membership().servers.size(), 2u);
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);

    departure_next_epoch = 2;
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    ASSERT_TRUE(wait_for([&] { return moves().size() == 1; }, std::chrono::seconds(20)));
    const auto move = moves().front();
    EXPECT_TRUE(move.silent) << move.error;
    EXPECT_EQ(move.from_node_id, node_b64(server_identity));
    EXPECT_EQ(move.to_node_id, node_b64(second_identity));
    EXPECT_EQ(move.epoch, 1u);
    EXPECT_EQ(second_auth_posts.load(), 1);
    EXPECT_EQ(auth_posts.load(), 0);
    EXPECT_EQ(client->session_token(), "session-token-3");
    EXPECT_FALSE(client->mesh_status().needs_rejoin);

    const int walks_before = authority_gets.load();
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    EXPECT_EQ(moves().size(), 1u);
    EXPECT_EQ(authority_gets.load(), walks_before);
    EXPECT_EQ(client->session_token(), "session-token-3");
}

// A departure notice is a hint. One that names an epoch the SDK cannot verify
// from the chain, with no other verified server to move to, changes nothing:
// the SDK verifies, finds its server a current member, and keeps the session.
// A notice for an epoch at or below the verified one is not even looked up.
TEST_F(SdkMeshPrivateApiTest, ADepartureNoticeTheClientCannotVerifyChangesNothing) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);

    int walks_before = authority_gets.load();
    departure_next_epoch = 2;
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_TRUE(wait_for([&] { return authority_gets.load() > walks_before; },
                         std::chrono::seconds(10)))
        << "the notice did not make the SDK verify the membership";
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    EXPECT_TRUE(moves().empty());
    EXPECT_EQ(auth_posts.load(), 0);
    EXPECT_EQ(client->session_token(), "session-token");
    EXPECT_EQ(client->tier1_membership().epoch, 1u);
    EXPECT_FALSE(client->mesh_status().needs_rejoin);
    EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);

    departure_next_epoch = 1;
    walks_before = authority_gets.load();
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    EXPECT_EQ(authority_gets.load(), walks_before);
    EXPECT_TRUE(moves().empty());
    EXPECT_EQ(client->session_token(), "session-token");
}

// A Tier 1 server that restarts in place keeps its seat and its public API
// but forgets the client's dataplane peer: every private request fails before
// the handshake completes, while the verified membership still lists the
// server, so no departure notice, 421, or membership change starts a move.
// Once private requests have gone unanswered for the window, the SDK verifies
// the membership, finds the server a member whose public API answers, and
// joins again anyway, through the same server: the fresh join adds the peer
// back, the orchestrator comes back, and private requests answer again. One
// lost handshake starts no move, and the one move is reported as silent.
TEST_F(SdkMeshPrivateApiTest, ASessionServerThatStopsAnsweringOverTheMeshIsJoinedAgain) {
    LN_REQUIRE_TEST_TRUST();
    auto client = heartbeating_client();
    const int walks_before = authority_gets.load();

    ASSERT_NO_FATAL_FAILURE(server_forgets_client());
    // The window starts at the first unanswered request, so nothing moves
    // this early.
    std::this_thread::sleep_for(std::chrono::seconds(20));
    EXPECT_TRUE(moves().empty());
    EXPECT_EQ(auth_posts.load(), 0);

    ASSERT_TRUE(wait_for([&] { return moves().size() == 1; }, std::chrono::seconds(120)));
    const auto move = moves().front();
    EXPECT_TRUE(move.silent) << move.error;
    EXPECT_EQ(move.from_node_id, node_b64(server_identity));
    EXPECT_EQ(move.to_node_id, node_b64(server_identity));
    EXPECT_EQ(move.from_host, "localhost");
    EXPECT_EQ(move.to_host, "localhost");
    EXPECT_EQ(move.epoch, 1u);
    EXPECT_TRUE(move.error.empty());
    EXPECT_GT(authority_gets.load(), walks_before) << "the move did not verify the membership";
    EXPECT_EQ(auth_posts.load(), 1);
    EXPECT_EQ(client->session_token(), "session-token");
    EXPECT_FALSE(client->mesh_status().needs_rejoin);
    EXPECT_TRUE(client->is_mesh_active());

    // The orchestrator came back and its heartbeats reach the server again.
    const auto sent_after_move = heartbeats().size();
    EXPECT_TRUE(wait_for([&] { return heartbeats().size() > sent_after_move; },
                         std::chrono::seconds(30)));
    EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    EXPECT_EQ(moves().size(), 1u);
    client->disable_mesh();
}

// The same dead private path while the public API is out of reach too: this
// device, not the server, lost the network. The window ends, but nothing
// verifies, so nothing moves: the session, the token, and the dataplane stay.
// Once the network returns, the still-dead private path moves the session in
// a later window.
TEST_F(SdkMeshPrivateApiTest, NoMoveWhileThePublicApiIsOutOfReachToo) {
    LN_REQUIRE_TEST_TRUST();
    auto client = heartbeating_client();

    ASSERT_NO_FATAL_FAILURE(stop_public_listener());
    ASSERT_NO_FATAL_FAILURE(server_forgets_client());
    // Well past the first window's end: the first unanswered request is
    // counted within about 35 s (one read timeout on the pooled connection,
    // the breaker, one failed handshake), the window ends 30 s later, and
    // the move thread then finds nothing to verify.
    std::this_thread::sleep_for(std::chrono::seconds(100));
    EXPECT_TRUE(moves().empty());
    EXPECT_EQ(auth_posts.load(), 0);
    EXPECT_EQ(client->session_token(), "session-token");
    EXPECT_EQ(client->node_id(), kNodeId);
    EXPECT_FALSE(client->mesh_status().needs_rejoin);
    EXPECT_TRUE(client->is_mesh_active());

    ASSERT_NO_FATAL_FAILURE(start_public_listener());
    ASSERT_TRUE(wait_for([&] { return moves().size() == 1; }, std::chrono::seconds(120)));
    EXPECT_TRUE(moves().front().silent) << moves().front().error;
    EXPECT_EQ(moves().front().to_node_id, node_b64(server_identity));
    EXPECT_EQ(auth_posts.load(), 1);
    EXPECT_TRUE(wait_for([&] { return client->mesh_heartbeat(kNodeId, "").ok; },
                         std::chrono::seconds(30)));
    client->disable_mesh();
}

// An answered private request ends the run of unanswered ones: the window
// starts again at the next failure. Private requests fail for part of a
// window, answer once, then fail again; a window counted from the first
// failure would have moved the session, a window restarted by the answer has
// not. The restarted window still ends in a move, and once the private API
// answers again no further move follows.
TEST_F(SdkMeshPrivateApiTest, AnAnsweredPrivateRequestRestartsTheUnansweredWindow) {
    LN_REQUIRE_TEST_TRUST();
    auto client = heartbeating_client();

    // The private listener goes away: the dataplane ingress closes each
    // connection before the TLS handshake, so every request fails fast.
    ASSERT_NO_FATAL_FAILURE(stop_private_listener());
    std::this_thread::sleep_for(std::chrono::seconds(15));
    EXPECT_TRUE(moves().empty());

    ASSERT_NO_FATAL_FAILURE(start_private_listener());
    const auto sent_before_answer = heartbeats().size();
    ASSERT_TRUE(wait_for([&] { return heartbeats().size() > sent_before_answer; },
                         std::chrono::seconds(20)))
        << "no heartbeat reached the restored private API";

    ASSERT_NO_FATAL_FAILURE(stop_private_listener());
    std::this_thread::sleep_for(std::chrono::seconds(24));
    EXPECT_TRUE(moves().empty()) << "the answered request did not restart the window";
    EXPECT_EQ(auth_posts.load(), 0);

    ASSERT_TRUE(wait_for([&] { return moves().size() == 1; }, std::chrono::seconds(90)));
    EXPECT_TRUE(moves().front().silent) << moves().front().error;
    EXPECT_EQ(moves().front().to_node_id, node_b64(server_identity));
    EXPECT_EQ(auth_posts.load(), 1);

    ASSERT_NO_FATAL_FAILURE(start_private_listener());
    const auto sent_after_move = heartbeats().size();
    ASSERT_TRUE(wait_for([&] { return heartbeats().size() > sent_after_move; },
                         std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::seconds(3));
    EXPECT_EQ(moves().size(), 1u);
    client->disable_mesh();
}

// check_health() names the reason once, when it finds the session's server
// gone. Without an identity the session is dropped with it, so health itself
// answers afterwards.
TEST_F(SdkMeshPrivateApiTest, HealthReportsTheDepartedSessionServerOnce) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    ASSERT_TRUE(client->check_health().ok);

    ASSERT_NO_FATAL_FAILURE(server_leaves_tier1(*client));
    auto health = client->check_health();
    EXPECT_FALSE(health.ok);
    EXPECT_EQ(health.error,
              "the session's server is no longer a verified Tier 1 server: join again");
    EXPECT_TRUE(client->session_token().empty());
    EXPECT_TRUE(client->mesh_status().needs_rejoin);
    EXPECT_TRUE(client->check_health().ok);
}

// The node delete travels over the mesh, so leave_network must delete the node
// before it stops the mesh.
TEST_F(SdkMeshPrivateApiTest, LeaveDeletesTheNodeBeforeItStopsTheMesh) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    auto left = client->leave_network();
    EXPECT_TRUE(left.ok) << left.error;
    EXPECT_EQ(delete_posts.load(), 1);
    EXPECT_FALSE(client->is_mesh_active());
    EXPECT_TRUE(client->node_id().empty());
    // The session belonged to the removed device; a later join starts afresh.
    EXPECT_TRUE(client->session_token().empty());
}

// A device that left keeps no session bound to its former server. When that
// server later leaves Tier 1, a private-path check starts no session move,
// so nothing joins the device again.
TEST_F(SdkMeshPrivateApiTest, LeavingEndsTheSessionSoNoMoveJoinsTheDeviceAgain) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    auto left = client->leave_network();
    ASSERT_TRUE(left.ok) << left.error;

    ASSERT_NO_FATAL_FAILURE(server_leaves_tier1(*client));
    EXPECT_TRUE(client->check_health().ok);
    EXPECT_FALSE(wait_for([&] { return !moves().empty(); }, std::chrono::seconds(2)));
    EXPECT_EQ(auth_posts.load(), 0);
    EXPECT_EQ(join_bearers().size(), 1u);
    EXPECT_TRUE(client->node_id().empty());
}

// The same holds after an account deletion: the session ends with its
// server binding, so no session move joins the deleted account again.
TEST_F(SdkMeshPrivateApiTest, DeletingTheAccountEndsTheSessionSoNoMoveJoinsAgain) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    auto deleted = client->delete_account();
    ASSERT_TRUE(deleted.ok) << deleted.error;
    EXPECT_TRUE(client->session_token().empty());
    EXPECT_TRUE(client->node_id().empty());

    ASSERT_NO_FATAL_FAILURE(server_leaves_tier1(*client));
    EXPECT_TRUE(client->check_health().ok);
    EXPECT_FALSE(wait_for([&] { return !moves().empty(); }, std::chrono::seconds(2)));
    EXPECT_EQ(auth_posts.load(), 0);
    EXPECT_EQ(join_bearers().size(), 1u);
}

// A deletion commits and revokes the key before its answer travels back, and
// the tunnel the answer takes ends with the account. When no answer arrives,
// the client authenticates once more: the revoked key confirms the deletion.
TEST_F(SdkMeshPrivateApiTest, ADeletionWhoseAnswerIsLostIsConfirmedByTheRevokedKey) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    account_delete_reply = Reply::CutAfterHeaders;
    identity_revoked     = true;
    const int auths_before = auth_posts.load();
    auto deleted = client->delete_account();
    ASSERT_TRUE(deleted.ok) << deleted.error;
    EXPECT_EQ(deleted.value.value("status", std::string{}), "deleted");
    EXPECT_EQ(deleted.value.value("confirmed", std::string{}), "revoked");
    EXPECT_EQ(auth_posts.load(), auths_before + 1);
    EXPECT_FALSE(client->is_mesh_active());
    EXPECT_TRUE(client->session_token().empty());
    EXPECT_TRUE(client->node_id().empty());
}

// The same lost answer with a key the server still accepts is a failure: the
// deletion did not commit, the node stays joined, and the caller may retry.
TEST_F(SdkMeshPrivateApiTest, ALostDeletionAnswerWithAValidKeyStaysAFailure) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    account_delete_reply = Reply::CutAfterHeaders;
    auto deleted = client->delete_account();
    EXPECT_FALSE(deleted.ok);
    EXPECT_EQ(deleted.error, "account deletion failed (server unreachable)");
    EXPECT_TRUE(client->is_mesh_active());
    EXPECT_FALSE(client->node_id().empty());
}

// A device whose session ended with its deleted account gets no deletion
// challenge any more. The revoked key still settles the request.
TEST_F(SdkMeshPrivateApiTest, ADeletionWithoutASessionIsConfirmedByTheRevokedKey) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    client->set_session_token({});
    identity_revoked = true;
    auto deleted = client->delete_account();
    ASSERT_TRUE(deleted.ok) << deleted.error;
    EXPECT_EQ(deleted.value.value("confirmed", std::string{}), "revoked");
    EXPECT_FALSE(client->is_mesh_active());
    EXPECT_TRUE(client->session_token().empty());
}

// A join without credentials reports the server's refusal of the device key
// as it is: there is no password to fall back to, so the answer names the
// revoked key, not a missing username.
TEST_F(SdkMeshPrivateApiTest, AJoinWithARevokedKeyAndNoCredentialsReportsTheRevocation) {
    LN_REQUIRE_TEST_TRUST();
    lnsdk::ServerConfig cfg;
    cfg.servers       = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    lnsdk::Identity identity;
    identity.generate();
    client.set_identity(identity);
    identity_revoked = true;
    const auto joined = client.join_network("", "");
    EXPECT_FALSE(joined.ok);
    EXPECT_EQ(joined.error, "authentication failed: This identity has been revoked");
    EXPECT_EQ(auth_posts.load(), 1);
    EXPECT_FALSE(client.is_mesh_active());
}

// A rejected delete leaves the node joined: the mesh stays up so the caller can
// retry, and the error reaches the caller.
TEST_F(SdkMeshPrivateApiTest, LeaveKeepsTheMeshUpWhenTheDeleteFails) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    delete_reply = Reply::Reject;
    auto left = client->leave_network();
    EXPECT_FALSE(left.ok);
    EXPECT_EQ(left.http_status, 403);
    // The error says what failed: the node, the status, and the server's reason.
    EXPECT_NE(left.error.find(kNodeId), std::string::npos) << left.error;
    EXPECT_NE(left.error.find("HTTP 403"), std::string::npos) << left.error;
    EXPECT_NE(left.error.find("denied"), std::string::npos) << left.error;
    EXPECT_EQ(delete_posts.load(), 1);
    EXPECT_TRUE(client->is_mesh_active());
    EXPECT_EQ(client->node_id(), kNodeId);
    EXPECT_EQ(client->session_token(), "session-token");
}

// The server can apply a POST and then lose the response. The client must not
// send that POST a second time.
TEST_F(SdkMeshPrivateApiTest, PostWithoutAResponseIsNotSentAgain) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    delete_reply = Reply::CutAfterHeaders;
    auto deleted = client->delete_node(kNodeId);
    EXPECT_FALSE(deleted.ok);
    EXPECT_EQ(delete_posts.load(), 1);
}

// A GET has no side effect, so the client still retries it once.
TEST_F(SdkMeshPrivateApiTest, GetWithoutAResponseIsRetriedOnce) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    peer_list_reply = Reply::CutAfterHeaders;
    auto peers = client->fetch_mesh_peers(kNodeId);
    EXPECT_FALSE(peers.ok);
    EXPECT_EQ(peer_list_gets.load(), 2);
}

// refresh_mesh_peers must run a refresh now, not at the next interval.
TEST_F(SdkMeshPrivateApiTest, RefreshNowFetchesPeersImmediately) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 3600;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return peer_list_gets.load() >= 1; }, std::chrono::seconds(10)));
    const int before = peer_list_gets.load();
    client->refresh_mesh_peers();
    EXPECT_TRUE(wait_for([&] { return peer_list_gets.load() > before; }, std::chrono::seconds(3)))
        << "refresh_mesh_peers did not wake the orchestrator";
    client->disable_mesh();
}

// A refresh request punches in the same pass: a new burst toward a peer that
// has no direct path yet, instead of the next pair slot.
TEST_F(SdkMeshPrivateApiTest, ARefreshRequestPunchesAtOnce) {
    LN_REQUIRE_TEST_TRUST();
    UdpSink sink;
    set_listed_peer_endpoint(sink.endpoint());
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 3600;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    // The first burst: five probes one second apart.
    ASSERT_TRUE(wait_for([&] { return sink.received() >= 5; }, std::chrono::seconds(10)));
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    const int before = sink.received();
    client->refresh_mesh_peers();
    // A pair slot sends two probes; a new burst sends five, the first now.
    EXPECT_TRUE(wait_for([&] { return sink.received() >= before + 3; },
                         std::chrono::milliseconds(2600)))
        << "the refresh request did not start a new punch burst";
    client->disable_mesh();
}

// The heartbeat answer's peers_revision: an answer without it (an older
// server) and an unchanged one leave the peer refresh on its interval. A
// changed one fetches the peer list within one heartbeat, and a known peer
// that now lists a new endpoint is probed at once and may get a relay
// without the direct grace period.
TEST_F(SdkMeshPrivateApiTest, AChangedPeersRevisionRefreshesWithinOneHeartbeat) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 1;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return client->get_mesh_peers().size() == 1; },
                         std::chrono::seconds(10)));
    // The peer's dataplane answers: it has a direct path.
    ASSERT_TRUE(wait_for([&] {
        auto peers = client->get_mesh_peers();
        return peers.size() == 1 && peers[0].last_handshake > 0;
    }, std::chrono::seconds(10)));

    const auto heartbeats_after = [&](std::size_t count) {
        const auto start = heartbeats().size();
        return wait_for([&] { return heartbeats().size() >= start + count; },
                        std::chrono::seconds(10));
    };
    const int gets = peer_list_gets.load();
    ASSERT_TRUE(heartbeats_after(3));
    EXPECT_EQ(peer_list_gets.load(), gets) << "an answer without peers_revision refreshed";

    set_heartbeat_revision("rev-1");  // the first value is the baseline
    ASSERT_TRUE(heartbeats_after(3));
    EXPECT_EQ(peer_list_gets.load(), gets) << "an unchanged peers_revision refreshed";

    UdpSink sink;
    set_listed_peer_endpoint(sink.endpoint());
    const int tickets = relay_ticket_posts.load();
    set_heartbeat_revision("rev-2");
    const auto changed = std::chrono::steady_clock::now();
    EXPECT_TRUE(wait_for([&] { return peer_list_gets.load() > gets; },
                         std::chrono::milliseconds(2500)))
        << "a changed peers_revision did not refresh the peer list";
    EXPECT_TRUE(wait_for([&] { return sink.received() > 0; }, std::chrono::milliseconds(2500)))
        << "the peer's new endpoint was not probed at once";
    EXPECT_TRUE(wait_for([&] { return relay_ticket_posts.load() > tickets; },
                         std::chrono::milliseconds(2500)))
        << "the moved peer waited for the direct grace period before a relay";
    EXPECT_LT(std::chrono::steady_clock::now() - changed,
              std::chrono::milliseconds(1000) + lnsdk::kDirectAnswerWindow);
    client->disable_mesh();
}

// The peer list long-poll: with a baseline revision from the first
// heartbeat, the orchestrator holds GET /api/mesh/peers?wait_revision= open,
// and a changed revision refreshes the peer list at once, although the next
// heartbeat is an hour away.
TEST_F(SdkMeshPrivateApiTest, APeerListLongPollRefreshesWithoutWaitingForAHeartbeat) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    set_heartbeat_revision("rev-1");
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 3600;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return !heartbeats().empty() && peer_list_gets.load() >= 1; },
                         std::chrono::seconds(10)));
    ASSERT_TRUE(wait_for([&] { return peer_waits.load() >= 1; }, std::chrono::seconds(10)))
        << "the orchestrator did not hold a peer list long-poll";
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const int gets = peer_list_gets.load();
    const auto beats = heartbeats().size();
    const int waits = peer_waits.load();

    set_heartbeat_revision("rev-2");
    const auto changed = std::chrono::steady_clock::now();
    EXPECT_TRUE(wait_for([&] { return peer_list_gets.load() > gets; },
                         std::chrono::milliseconds(2000)))
        << "a changed revision did not refresh the peer list through the long-poll";
    EXPECT_LT(std::chrono::steady_clock::now() - changed, std::chrono::milliseconds(2000));
    EXPECT_EQ(heartbeats().size(), beats) << "the refresh waited for a heartbeat";
    // The long-poll re-arms with the new revision.
    EXPECT_TRUE(wait_for([&] { return peer_waits.load() > waits; }, std::chrono::seconds(5)));

    // Stopping the mesh ends a held long-poll promptly.
    const auto stop_started = std::chrono::steady_clock::now();
    client->disable_mesh();
    EXPECT_LT(std::chrono::steady_clock::now() - stop_started, std::chrono::seconds(5));
}

// The event socket: the orchestrator holds GET /api/events open instead of
// the long-poll. A new peers_revision refreshes the peer list at once, and
// the devices callback runs when the socket opens and when devices_revision
// changes.
TEST_F(SdkMeshPrivateApiTest, AnEventSocketReplacesTheLongPoll) {
    LN_REQUIRE_TEST_TRUST();
    if (!lnsdk::LemonadeNexusClient::event_socket_supported()) {
        GTEST_SKIP() << "this build has no event socket (cpp-httplib " CPPHTTPLIB_VERSION ")";
    }
    auto client = joined_client();
    serve_events = true;
    set_heartbeat_revision("rev-1");
    std::atomic<int> device_changes{0};
    client->set_mesh_devices_callback([&] { ++device_changes; });
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 3600;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return event_sockets.load() >= 1 && device_changes.load() >= 1; },
                         std::chrono::seconds(10)))
        << "the orchestrator did not open the event socket";
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    EXPECT_EQ(peer_waits.load(), 0) << "a long-poll ran beside the event socket";
    const int gets = peer_list_gets.load();
    const int changes = device_changes.load();

    set_heartbeat_revision("rev-2");
    EXPECT_TRUE(wait_for([&] { return peer_list_gets.load() > gets; },
                         std::chrono::milliseconds(2000)))
        << "a new peers_revision did not refresh the peer list";
    set_devices_revision("dev-2");
    EXPECT_TRUE(wait_for([&] { return device_changes.load() > changes; },
                         std::chrono::milliseconds(2000)))
        << "a new devices_revision did not call the devices callback";
    EXPECT_EQ(event_sockets.load(), 1);

    // Stopping the mesh closes the socket promptly.
    const auto stop_started = std::chrono::steady_clock::now();
    client->disable_mesh();
    EXPECT_LT(std::chrono::steady_clock::now() - stop_started, std::chrono::seconds(5));
    client->set_mesh_devices_callback({});
}

// A wall-clock gap between two loop passes (the process was suspended) runs
// the resume path in the next pass: a peer refresh and a heartbeat at once,
// although both intervals are an hour.
TEST_F(SdkMeshPrivateApiTest, ASuspensionGapRunsTheResumePath) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::BoringtunMesh own;
    const auto own_keys = lnsdk::BoringtunMesh::generate_keypair();
    ASSERT_TRUE(own.start(mesh_config(own_keys, "10.64.0.9/32")));
    std::atomic<int64_t> skew_ms{0};
    {
        lnsdk::MeshOrchestrator orchestrator(*client, own, kNodeId);
        orchestrator.set_wall_clock([&skew_ms] {
            return std::chrono::system_clock::now() + std::chrono::milliseconds(skew_ms.load());
        });
        lnsdk::MeshConfig cfg;
        cfg.peer_refresh_interval_sec = 3600;
        cfg.heartbeat_interval_sec    = 3600;
        cfg.stun_refresh_interval_sec = 0;
        orchestrator.start(cfg);
        ASSERT_TRUE(wait_for([&] { return peer_list_gets.load() >= 1 && !heartbeats().empty(); },
                             std::chrono::seconds(10)));
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        const int gets = peer_list_gets.load();
        const auto sent = heartbeats().size();

        skew_ms = 60'000;  // a minute passed while the loop slept
        EXPECT_TRUE(wait_for([&] {
            return peer_list_gets.load() > gets && heartbeats().size() > sent;
        }, std::chrono::milliseconds(7000))) << "the resume path did not run";

        // One suspension, one resume pass: no further refresh follows.
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        const int after = peer_list_gets.load();
        std::this_thread::sleep_for(std::chrono::milliseconds(6000));
        EXPECT_EQ(peer_list_gets.load(), after);
        orchestrator.stop();
    }
    own.stop();
}

// The host says it resumed (resume()): the orchestrator runs the resume pass
// at once, as it does for a wall-clock gap, although both intervals are an
// hour and the wall clock shows no gap.
TEST_F(SdkMeshPrivateApiTest, AResumeCallRunsTheResumePathWithoutAGap) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::BoringtunMesh own;
    const auto own_keys = lnsdk::BoringtunMesh::generate_keypair();
    ASSERT_TRUE(own.start(mesh_config(own_keys, "10.64.0.9/32")));
    {
        lnsdk::MeshOrchestrator orchestrator(*client, own, kNodeId);
        lnsdk::MeshConfig cfg;
        cfg.peer_refresh_interval_sec = 3600;
        cfg.heartbeat_interval_sec    = 3600;
        cfg.stun_refresh_interval_sec = 0;
        orchestrator.start(cfg);
        ASSERT_TRUE(wait_for([&] { return peer_list_gets.load() >= 1 && !heartbeats().empty(); },
                             std::chrono::seconds(10)));
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        const int gets = peer_list_gets.load();
        const auto sent = heartbeats().size();

        orchestrator.resume();
        EXPECT_TRUE(wait_for([&] {
            return peer_list_gets.load() > gets && heartbeats().size() > sent;
        }, std::chrono::milliseconds(3000))) << "the resume path did not run";

        // One call, one resume pass: no further refresh follows.
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        const int after = peer_list_gets.load();
        std::this_thread::sleep_for(std::chrono::milliseconds(3000));
        EXPECT_EQ(peer_list_gets.load(), after);
        orchestrator.stop();
    }
    own.stop();
}

// resume() clears the private transport's failure state: the breaker that
// would make the next request fail fast for 8 s, and the unanswered window
// that would force a session move 30 s after the first failure. A request
// after a resume goes out at once, and requests a suspension cut off never
// add up to a move.
TEST_F(SdkMeshPrivateApiTest, AResumeClearsTheBreakerAndTheUnansweredWindow) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);

    // The private API goes away: the first request fails for real and
    // starts the window; the breaker then fails the next ones fast.
    ASSERT_NO_FATAL_FAILURE(stop_private_listener());
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok);
    ASSERT_NO_FATAL_FAILURE(start_private_listener());
    auto started = std::chrono::steady_clock::now();
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok) << "the breaker did not arm";
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(2));

    // The resume clears the breaker: the next request goes out at once.
    started = std::chrono::steady_clock::now();
    client->resume();
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(1))
        << "resume() blocked";
    EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok) << "the breaker survived the resume";
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(3));

    // The window: failures 9 s apart (past the 8 s breaker) with a resume
    // between them. Without the resume the move would come 30 s after the
    // first failure; with it the window restarts at the first failure after
    // the resume.
    ASSERT_NO_FATAL_FAILURE(stop_private_listener());
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok);  // window starts
    std::this_thread::sleep_for(std::chrono::seconds(9));
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok);
    client->resume();                                        // window cleared
    std::this_thread::sleep_for(std::chrono::seconds(9));
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok);  // a new window starts
    std::this_thread::sleep_for(std::chrono::seconds(9));
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok);
    std::this_thread::sleep_for(std::chrono::seconds(6));
    EXPECT_FALSE(client->mesh_heartbeat(kNodeId, "").ok);  // 33 s after the first failure
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_TRUE(moves().empty()) << "the unanswered window survived the resume";
    EXPECT_FALSE(client->mesh_status().needs_rejoin);
    EXPECT_EQ(client->session_token(), "session-token");

    ASSERT_NO_FATAL_FAILURE(start_private_listener());
    client->resume();
    EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
}

// resume() makes a private request waiting on a connection from before the
// suspension fail at once, and the long-poll connection too, instead of
// holding the private transport until the read timeout.
TEST_F(SdkMeshPrivateApiTest, AResumeEndsARequestWaitingOnTheOldConnection) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    ASSERT_TRUE(client->fetch_mesh_peers(kNodeId).ok);

    // The stand-in sends the headers and never the body: the client waits
    // for the 15 s read timeout.
    peer_list_reply = Reply::HoldBody;
    auto waiting = std::async(std::launch::async, [&] {
        const auto started = std::chrono::steady_clock::now();
        const auto result = client->fetch_mesh_peers(kNodeId);
        return std::make_pair(result.ok, std::chrono::steady_clock::now() - started);
    });
    ASSERT_TRUE(wait_for([&] { return peer_list_gets.load() >= 2; }, std::chrono::seconds(5)));
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    // The retry that follows the cut (a GET is sent once more) gets a cut
    // answer at once, so the request ends with a failure either way.
    peer_list_reply = Reply::CutAfterHeaders;
    client->resume();
    ASSERT_EQ(waiting.wait_for(std::chrono::seconds(8)), std::future_status::ready)
        << "the waiting request did not end at the resume";
    const auto [ok, took] = waiting.get();
    EXPECT_FALSE(ok);
    EXPECT_LT(took, std::chrono::seconds(8));
    // cpp-httplib 0.61 sends the GET once more on the cut connection; older
    // releases (0.41) report the failure without a retry.
    EXPECT_GE(peer_list_gets.load(), 2);
    EXPECT_LE(peer_list_gets.load(), 3);

    // The cut-off request armed no breaker: the next one goes out at once.
    peer_list_reply = Reply::Ok;
    const auto started = std::chrono::steady_clock::now();
    EXPECT_TRUE(client->fetch_mesh_peers(kNodeId).ok);
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(3));

    // A held long-poll ends at the resume too.
    set_heartbeat_revision("rev-1");
    auto poll = std::async(std::launch::async, [&] {
        return client->wait_mesh_peers(kNodeId, "rev-1", 25);
    });
    ASSERT_TRUE(wait_for([&] { return peer_waits.load() >= 1; }, std::chrono::seconds(5)));
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    client->resume();
    ASSERT_EQ(poll.wait_for(std::chrono::seconds(5)), std::future_status::ready)
        << "the long-poll did not end at the resume";
    EXPECT_FALSE(poll.get().ok);
}

// Without the event socket, the heartbeat answer's devices_revision reports
// a device list change: the devices callback runs within one heartbeat of
// the change, and not for an unchanged value.
TEST_F(SdkMeshPrivateApiTest, AHeartbeatDevicesRevisionChangeCallsTheDevicesCallback) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    set_heartbeat_revision("rev-1");
    std::atomic<int> device_changes{0};
    client->set_mesh_devices_callback([&] { ++device_changes; });
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 1;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    const auto heartbeats = [&] {
        std::lock_guard lock(heartbeat_mtx);
        return heartbeat_endpoints.size();
    };
    ASSERT_TRUE(wait_for([&] { return heartbeats() >= 2; }, std::chrono::seconds(10)))
        << "no heartbeats reached the stand-in";
    const int changes = device_changes.load();
    std::this_thread::sleep_for(std::chrono::milliseconds(2500));
    EXPECT_EQ(device_changes.load(), changes) << "an unchanged devices_revision ran the callback";

    set_devices_revision("dev-2");
    EXPECT_TRUE(wait_for([&] { return device_changes.load() > changes; }, std::chrono::seconds(5)))
        << "the heartbeat's new devices_revision did not run the devices callback";
    client->disable_mesh();
}

// resume() closes the event socket so the orchestrator opens it again, and
// its resume pass runs at once: a peer refresh and a heartbeat although both
// intervals are an hour. The tunnel reads alive throughout.
TEST_F(SdkMeshPrivateApiTest, AResumeReopensTheEventSocketAndRefreshesAtOnce) {
    LN_REQUIRE_TEST_TRUST();
    if (!lnsdk::LemonadeNexusClient::event_socket_supported()) {
        GTEST_SKIP() << "this build has no event socket (cpp-httplib " CPPHTTPLIB_VERSION ")";
    }
    auto client = joined_client();
    serve_events = true;
    set_heartbeat_revision("rev-1");
    std::atomic<int> device_changes{0};
    client->set_mesh_devices_callback([&] { ++device_changes; });
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 3600;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] {
        return event_sockets.load() >= 1 && peer_list_gets.load() >= 1 && !heartbeats().empty();
    }, std::chrono::seconds(10)));
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    const int sockets = event_sockets.load();
    const int gets    = peer_list_gets.load();
    const auto sent   = heartbeats().size();
    const int changes = device_changes.load();
    EXPECT_TRUE(client->mesh_status().tunnel_up);

    client->resume();
    EXPECT_TRUE(wait_for([&] {
        return peer_list_gets.load() > gets && heartbeats().size() > sent;
    }, std::chrono::seconds(5))) << "the resume pass did not run";
    EXPECT_TRUE(wait_for([&] { return event_sockets.load() > sockets; }, std::chrono::seconds(10)))
        << "the event socket did not open again";
    EXPECT_TRUE(wait_for([&] { return device_changes.load() > changes; }, std::chrono::seconds(5)))
        << "no devices notice followed the resume";
    EXPECT_TRUE(client->mesh_status().tunnel_up);
    EXPECT_TRUE(moves().empty());

    const auto stop_started = std::chrono::steady_clock::now();
    client->disable_mesh();
    EXPECT_LT(std::chrono::steady_clock::now() - stop_started, std::chrono::seconds(5));
    client->set_mesh_devices_callback({});
}

// tunnel_up follows the session server's own dataplane peer: false before
// the mesh is enabled, true while the server's packets arrive (the heartbeat
// answers cross the tunnel), false once the server stopped answering for the
// window, which is well before the forced session move.
TEST_F(SdkMeshPrivateApiTest, TunnelUpFollowsTheServerPeersTraffic) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    EXPECT_FALSE(client->mesh_status().tunnel_up) << "tunnel_up before enable_mesh";

    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 1;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    EXPECT_TRUE(client->mesh_status().tunnel_up) << "a fresh mesh read as dead";
    ASSERT_TRUE(wait_for([&] { return heartbeats().size() >= 3; }, std::chrono::seconds(10)));
    EXPECT_TRUE(client->mesh_status().tunnel_up);

    // The server forgets the client's peer: its answers stop reaching the
    // dataplane, and after the window the tunnel reads dead.
    ASSERT_NO_FATAL_FAILURE(server_forgets_client());
    const auto forgot = std::chrono::steady_clock::now();
    EXPECT_TRUE(wait_for([&] { return !client->mesh_status().tunnel_up; },
                         lnsdk::kTunnelAliveWindow + std::chrono::seconds(10)))
        << "tunnel_up stayed true without server traffic";
    EXPECT_GT(std::chrono::steady_clock::now() - forgot, std::chrono::seconds(5))
        << "tunnel_up fell on one missed heartbeat";
    EXPECT_FALSE(client->mesh_status().needs_rejoin);
    client->disable_mesh();
    EXPECT_FALSE(client->mesh_status().tunnel_up) << "tunnel_up while the mesh is disabled";
}

// A device that already has a node and joins with an invite stays in its own
// network; the join reports the membership the invite became, through the C++
// result and the C ABI JSON.
TEST_F(SdkMeshPrivateApiTest, AJoinReportsTheMembershipAnInviteBecame) {
    LN_REQUIRE_TEST_TRUST();
    join_answers_membership = true;
    lnsdk::ServerConfig cfg;
    cfg.servers = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    client.set_session_token("session-token");
    ASSERT_TRUE(client.set_link_token("12345678"));
    const auto joined = client.join_network("user", "password");
    ASSERT_TRUE(joined.ok) << joined.error;
    EXPECT_EQ(joined.value.membership.status, "member");
    EXPECT_EQ(joined.value.membership.group_id, "customer-joined");

    ln_client_t* c = ln_create_tls("localhost", static_cast<uint16_t>(pub_port));
    ASSERT_NE(c, nullptr);
    struct Destroy {
        ln_client_t* c;
        ~Destroy() { ln_destroy(c); }
    } destroy{c};
    ASSERT_EQ(ln_set_genesis_key(c, nexus::crypto::to_base64(chain.genesis.public_key).c_str(), 0),
              LN_OK);
    ASSERT_EQ(ln_set_session_token(c, "session-token"), LN_OK);
    ASSERT_EQ(ln_set_link_token(c, "12345678"), LN_OK);
    char* out = nullptr;
    ASSERT_EQ(ln_join_network(c, "user", "password", &out), LN_OK) << (out ? out : "");
    const auto j = nlohmann::json::parse(out);
    ln_free(out);
    ASSERT_TRUE(j.contains("membership")) << j.dump();
    EXPECT_EQ(j["membership"]["status"], "member");
    EXPECT_EQ(j["membership"]["group_id"], "customer-joined");
}

// The network device list walks the home groups first, then the joined
// groups, lists each device once, and tags the group role; the C ABI carries
// the same list.
TEST_F(SdkMeshPrivateApiTest, TheNetworkDeviceListWalksHomeThenJoinedGroupsOnce) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    const auto devices = client->list_network_devices();
    ASSERT_TRUE(devices.ok) << devices.error;
    ASSERT_EQ(devices.value.size(), 3u);
    EXPECT_EQ(devices.value[0].node_id, kNodeId);
    EXPECT_TRUE(devices.value[0].is_self);
    EXPECT_EQ(devices.value[0].group_role, "home");
    EXPECT_EQ(devices.value[1].node_id, "member-1");
    EXPECT_TRUE(devices.value[1].member);
    EXPECT_EQ(devices.value[1].group_id, "customer-home");
    EXPECT_EQ(devices.value[2].node_id, "server-1");
    EXPECT_EQ(devices.value[2].group_role, "member");
    EXPECT_TRUE(devices.value[2].is_inference);
    EXPECT_TRUE(devices.value[2].can_connect);

    ln_client_t* c = ln_create_tls("localhost", static_cast<uint16_t>(pub_port));
    ASSERT_NE(c, nullptr);
    struct Destroy {
        ln_client_t* c;
        ~Destroy() { ln_destroy(c); }
    } destroy{c};
    ASSERT_EQ(ln_set_genesis_key(c, nexus::crypto::to_base64(chain.genesis.public_key).c_str(), 0),
              LN_OK);
    ASSERT_EQ(ln_set_session_token(c, "session-token"), LN_OK);
    char* out = nullptr;
    ASSERT_EQ(ln_join_network(c, "user", "password", &out), LN_OK) << (out ? out : "");
    ln_free(out);
    out = nullptr;
    ASSERT_EQ(ln_list_network_devices(c, &out), LN_OK) << (out ? out : "");
    const auto list = nlohmann::json::parse(out);
    ln_free(out);
    ASSERT_EQ(list.size(), 3u) << list.dump();
    EXPECT_EQ(list[1]["member"], true);
    EXPECT_EQ(list[2]["group_role"], "member");
    EXPECT_EQ(list[2]["is_inference"], true);
}

// A server from before GET /api/tree/devices answers 404; the SDK lists the
// group's placed devices from its children, with the connect check the mesh
// port made before (an entry for this device's key).
TEST_F(SdkMeshPrivateApiTest, AServerWithoutTheDeviceRouteListsTheGroupChildren) {
    LN_REQUIRE_TEST_TRUST();
    devices_route_missing = true;
    auto client = joined_client();
    lnsdk::Identity identity;
    identity.generate();
    client->set_identity(identity);
    const auto devices = client->get_group_devices("customer-home");
    ASSERT_TRUE(devices.ok) << devices.error;
    ASSERT_EQ(devices.value.size(), 2u);  // the subgroup is not a device
    EXPECT_EQ(devices.value[0].node_id, kNodeId);
    EXPECT_TRUE(devices.value[0].is_self);
    EXPECT_EQ(devices.value[1].node_id, "linked-1");
    EXPECT_FALSE(devices.value[1].member);
    EXPECT_FALSE(devices.value[1].can_connect) << "the entry names another key";
}

// The peer list carries each peer's management key and the permissions its
// key holds on this device (peer_permissions). The client keeps the valid
// tokens, which the service ingress enforces, and drops anything else.
TEST_F(SdkMeshPrivateApiTest, PeerPermissionsAndManagementKeyComeFromThePeerList) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 3600;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return !client->get_mesh_peers().empty(); }, std::chrono::seconds(10)));
    const auto peers = client->get_mesh_peers();
    ASSERT_EQ(peers.size(), 1u);
    EXPECT_EQ(peers[0].node_id, kPeerId);
    EXPECT_EQ(peers[0].mgmt_pubkey, "ed25519:cGVlci1tZ210LWtleQ==");
    EXPECT_EQ(peers[0].permissions, (std::vector<std::string>{"read", "svc:inference"}));
    client->disable_mesh();
}

// The C ABI peer list carries every field the header documents, through the
// same serialization as the C++ types: lemond and the Flutter plugin read the
// peer's permissions and management key from it.
TEST_F(SdkMeshPrivateApiTest, CApiPeerListCarriesPermissionsKeyAndTimestamps) {
    LN_REQUIRE_TEST_TRUST();
    ln_client_t* c = ln_create_tls("localhost", static_cast<uint16_t>(pub_port));
    ASSERT_NE(c, nullptr);
    struct Destroy {
        ln_client_t* c;
        ~Destroy() { ln_destroy(c); }
    } destroy{c};
    ASSERT_EQ(ln_set_genesis_key(c, nexus::crypto::to_base64(chain.genesis.public_key).c_str(), 0),
              LN_OK);
    ASSERT_EQ(ln_set_session_token(c, "session-token"), LN_OK);
    char* out = nullptr;
    ASSERT_EQ(ln_join_network(c, "user", "password", &out), LN_OK) << (out ? out : "");
    ln_free(out);
    ASSERT_EQ(ln_mesh_enable_config(
                  c, R"({"peer_refresh_interval_sec":3600,"heartbeat_interval_sec":3600})"),
              LN_OK);

    nlohmann::json peers;
    ASSERT_TRUE(wait_for([&] {
        char* listed = nullptr;
        if (ln_mesh_peers(c, &listed) != LN_OK || !listed) return false;
        peers = nlohmann::json::parse(listed, nullptr, false);
        ln_free(listed);
        return peers.is_array() && !peers.empty();
    }, std::chrono::seconds(10)));
    ASSERT_EQ(peers.size(), 1u) << peers.dump();
    const auto& peer = peers[0];
    EXPECT_EQ(peer["node_id"], kPeerId);
    EXPECT_EQ(peer["mgmt_pubkey"], "ed25519:cGVlci1tZ210LWtleQ==");
    EXPECT_EQ(peer["peer_permissions"], nlohmann::json::array({"read", "svc:inference"}));
    for (const char* field :
         {"last_seen", "last_rx", "last_handshake", "is_online", "server_online"}) {
        EXPECT_TRUE(peer.contains(field)) << field << " missing: " << peer.dump();
    }

    char* status = nullptr;
    ASSERT_EQ(ln_mesh_status(c, &status), LN_OK);
    const auto st = nlohmann::json::parse(status ? status : "null", nullptr, false);
    ln_free(status);
    ASSERT_TRUE(st.is_object());
    EXPECT_EQ(st.value("needs_rejoin", true), false);
    ASSERT_TRUE(st.contains("peers") && st["peers"].is_array());
    for (const auto& p : st["peers"]) {
        EXPECT_TRUE(p.contains("peer_permissions") && p.contains("last_rx")) << p.dump();
    }
    ln_mesh_disable(c);
}

// The listen_port of ln_mesh_enable_config reaches the dataplane: the join's
// plane, up on a port the OS chose, moves to the fixed port, ln_mesh_status
// reports it as dataplane_port, and a port outside the range is refused.
TEST_F(SdkMeshPrivateApiTest, CApiListenPortMovesTheDataplaneToThatPort) {
    LN_REQUIRE_TEST_TRUST();
    ln_client_t* c = ln_create_tls("localhost", static_cast<uint16_t>(pub_port));
    ASSERT_NE(c, nullptr);
    struct Destroy {
        ln_client_t* c;
        ~Destroy() { ln_destroy(c); }
    } destroy{c};
    ASSERT_EQ(ln_set_genesis_key(c, nexus::crypto::to_base64(chain.genesis.public_key).c_str(), 0),
              LN_OK);
    ASSERT_EQ(ln_set_session_token(c, "session-token"), LN_OK);
    char* out = nullptr;
    ASSERT_EQ(ln_join_network(c, "user", "password", &out), LN_OK) << (out ? out : "");
    ln_free(out);

    const auto dataplane_port = [&] {
        char* status = nullptr;
        if (ln_mesh_status(c, &status) != LN_OK || !status) return -1;
        const auto st = nlohmann::json::parse(status, nullptr, false);
        ln_free(status);
        return st.is_object() ? st.value("dataplane_port", -1) : -1;
    };
    const int joined_port = dataplane_port();
    ASSERT_GT(joined_port, 0) << "the join brought the dataplane up";

    // A port that was free a moment ago, from a scratch plane on any port.
    uint16_t fixed = 0;
    {
        lnsdk::BoringtunMesh scratch;
        lnsdk::BoringtunConfig scratch_cfg;
        const auto keys = lnsdk::BoringtunMesh::generate_keypair();
        scratch_cfg.private_key = keys.first;
        scratch_cfg.public_key  = keys.second;
        scratch_cfg.tunnel_ip   = "10.64.0.9/32";
        ASSERT_TRUE(scratch.start(scratch_cfg));
        fixed = scratch.bound_port();
    }
    ASSERT_NE(fixed, 0);
    ASSERT_NE(fixed, joined_port);

    const auto config = R"({"peer_refresh_interval_sec":3600,"heartbeat_interval_sec":3600,)"
                        R"("listen_port":)" + std::to_string(fixed) + "}";
    ASSERT_EQ(ln_mesh_enable_config(c, config.c_str()), LN_OK);
    EXPECT_EQ(dataplane_port(), fixed);

    EXPECT_EQ(ln_mesh_enable_config(c, R"({"listen_port":65536})"), LN_ERR_INTERNAL);
    EXPECT_EQ(dataplane_port(), fixed) << "a refused config moves nothing";
    ASSERT_EQ(ln_mesh_disable(c), LN_OK);
    EXPECT_EQ(dataplane_port(), fixed) << "the dataplane outlives the orchestrator";
}

// The server's online bit says the peer is connected to the network; the
// orchestrator's is_online says this device has a working path to it. A peer
// the server lists online with no path yet is connecting, so the SDK keeps
// the two apart, and a flip of the server's bit fires the state callback.
TEST_F(SdkMeshPrivateApiTest, APeerKeepsTheServersOnlineBitApartFromItsPath) {
    LN_REQUIRE_TEST_TRUST();
    listed_peer_online = true;
    auto client = joined_client();
    std::atomic<int> callbacks{0};
    client->set_mesh_callback([&](const lnsdk::MeshTunnelStatus&) { ++callbacks; });
    lnsdk::MeshConfig cfg;
    cfg.heartbeat_interval_sec = 3600;
    cfg.peer_refresh_interval_sec = 3600;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] {
        const auto peers = client->get_mesh_peers();
        return peers.size() == 1 && peers[0].server_online;
    }, std::chrono::seconds(10)));
    EXPECT_TRUE(client->get_mesh_peers()[0].path.empty()) << "no packet has crossed a path yet";

    const int before = callbacks.load();
    listed_peer_online = false;
    client->refresh_mesh_peers();
    EXPECT_TRUE(wait_for([&] {
        const auto peers = client->get_mesh_peers();
        return peers.size() == 1 && !peers[0].server_online;
    }, std::chrono::seconds(10))) << "the server's bit did not reach the peer";
    EXPECT_TRUE(wait_for([&] { return callbacks.load() > before; }, std::chrono::seconds(10)))
        << "the flip did not fire the state callback";
    client->disable_mesh();
}

// A mesh state callback runs on the orchestrator thread and may call back into
// the client. leave_network stops the orchestrator; it must not hold the
// client mutex while it waits for that thread, or the callback and the leave
// wait on each other forever.
TEST_F(SdkMeshPrivateApiTest, LeaveDoesNotDeadlockWithACallbackThatCallsTheClient) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    auto* raw = client.get();
    std::atomic<bool> in_callback{false};
    std::atomic<bool> callback_done{false};
    client->set_mesh_callback([&, raw](const lnsdk::MeshTunnelStatus&) {
        if (in_callback.exchange(true)) return;
        // Hold the orchestrator thread here until the leave has deleted the
        // node and is stopping the orchestrator, then call into the client.
        (void)wait_for([&] { return delete_posts.load() > 0; }, std::chrono::seconds(20));
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        (void)raw->get_mesh_peers();
        (void)raw->mesh_status();
        callback_done = true;
    });
    lnsdk::MeshConfig cfg;
    cfg.heartbeat_interval_sec = 3600;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return in_callback.load(); }, std::chrono::seconds(15)));

    auto left = std::make_shared<std::promise<bool>>();
    auto done = left->get_future();
    std::thread leaver([left, raw] { left->set_value(raw->leave_network().ok); });
    if (done.wait_for(std::chrono::seconds(20)) != std::future_status::ready) {
        // The threads are deadlocked and cannot be joined; end the process so
        // the run reports the failure instead of hanging.
        ADD_FAILURE() << "leave_network deadlocked with the mesh state callback";
        std::fprintf(stderr, "deadlock detected; exiting\n");
        std::_Exit(1);
    }
    leaver.join();
    EXPECT_TRUE(done.get());
    EXPECT_TRUE(callback_done.load());
    EXPECT_FALSE(client->is_mesh_active());
}

// The orchestrator takes a peer's handshake time from the dataplane entry with
// the same mesh public key. The server lists tunnel_ip with a prefix and the
// dataplane has no node_id, so neither of those fields can match.
TEST_F(SdkMeshPrivateApiTest, HandshakeIsMatchedToItsPeerByMeshKey) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.heartbeat_interval_sec = 3600;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return client->get_mesh_peers().size() == 1; },
                         std::chrono::seconds(10)));

    // Traffic toward the peer starts the Noise handshake with it.
    const uint16_t egress = client->open_egress("10.64.0.4", 80);
    ASSERT_GT(egress, 0);
    httplib::Client poke("127.0.0.1", egress);
    poke.set_connection_timeout(1);
    poke.set_read_timeout(1);
    (void)poke.Get("/");

    EXPECT_TRUE(wait_for([&] {
        auto peers = client->get_mesh_peers();
        return peers.size() == 1 && peers[0].last_handshake > 0 && peers[0].is_online;
    }, std::chrono::seconds(15))) << "the peer's handshake was not attributed to it";
    client->disable_mesh();
}

// The private API answers on the tunnel address of the server that the client
// joined. A listed peer that claims the same address (all servers and the
// first endpoint each server allocated once held 10.64.0.10) must not take
// that traffic: the private API must still reach the server.
TEST_F(SdkMeshPrivateApiTest, APeerOnTheServerAddressDoesNotTakeThePrivateApi) {
    LN_REQUIRE_TEST_TRUST();
    set_listed_peer_ip("10.64.0.1/32");  // the stand-in server's tunnel address
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.heartbeat_interval_sec = 3600;
    client->enable_mesh(cfg);
    // The orchestrator stores the list only after it synced the routes.
    ASSERT_TRUE(wait_for([&] { return client->get_mesh_peers().size() == 1; },
                         std::chrono::seconds(10)));

    const int before = peer_list_gets.load();
    auto peers = client->fetch_mesh_peers(kNodeId);
    EXPECT_TRUE(peers.ok) << "the private API did not reach the server: " << peers.error;
    EXPECT_GT(peer_list_gets.load(), before);
    client->disable_mesh();
}

// The orchestrator learns its reflexive address from the session server's
// STUN service (the canonical port 3478 on the server's host) and publishes
// it with the heartbeat. The address is the mapping the server's own
// dataplane sees, because the query leaves from the dataplane socket.
TEST_F(SdkMeshPrivateApiTest, HeartbeatPublishesTheReflexiveEndpoint) {
    LN_REQUIRE_TEST_TRUST();
    asio::io_context io;
    nexus::crypto::SodiumCryptoService crypto;
    crypto.start();
    std::unique_ptr<nexus::network::StunService> stun;
    try {
        stun = std::make_unique<nexus::network::StunService>(io, 3478, crypto, "test-stun");
    } catch (const std::exception&) {
        crypto.stop();
        GTEST_SKIP() << "UDP port 3478 is in use on this host";
    }
    stun->start();
    auto guard = asio::make_work_guard(io);
    std::thread io_thread([&io] { io.run(); });

    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.heartbeat_interval_sec    = 1;
    cfg.stun_refresh_interval_sec = 60;
    client->enable_mesh(cfg);

    std::string seen_by_server;
    EXPECT_TRUE(wait_for([&] {
        for (const auto& p : server_mesh.mesh_status().peers) {
            if (!p.endpoint.empty()) seen_by_server = p.endpoint;
        }
        if (seen_by_server.empty()) return false;
        for (const auto& endpoint : heartbeats()) {
            if (endpoint == seen_by_server) return true;
        }
        return false;
    }, std::chrono::seconds(15))) << "no heartbeat carried the reflexive endpoint "
                                  << seen_by_server;

    client->disable_mesh();
    stun->stop();
    guard.reset();
    io.stop();
    io_thread.join();
    crypto.stop();
}

// Without a reflexive address (STUN refresh off) the heartbeat carries an
// empty endpoint, which the server treats as liveness only.
TEST_F(SdkMeshPrivateApiTest, HeartbeatWithoutStunSendsAnEmptyEndpoint) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.heartbeat_interval_sec    = 1;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return heartbeats().size() >= 2; }, std::chrono::seconds(10)));
    client->disable_mesh();
    for (const auto& endpoint : heartbeats()) EXPECT_EQ(endpoint, "");
}

// The heartbeat publishes the router mapping while its lease is live and
// returns to the reflexive endpoint (none here: STUN is off) when the lease
// ends; a new lease goes out at once, and stop() releases it on the gateway.
// The fake gateway on loopback answers PCP.
TEST_F(SdkMeshPrivateApiTest, HeartbeatPublishesTheRouterMappingWhileItsLeaseIsLive) {
    LN_REQUIRE_TEST_TRUST();
    test_support::FakeGateway gateway;
    ASSERT_NE(gateway.port(), 0);
    gateway.pcp_enabled = true;
    std::atomic<int64_t> clock{1'700'000'000};
    lnsdk::PortMapperOptions options;
    options.gateway_port   = gateway.port();
    options.server_scope   = lnsdk::AddressScope::Public;
    options.gateway_source = []() -> std::optional<lnsdk::GatewayRoute> {
        return lnsdk::GatewayRoute{"127.0.0.1", "127.0.0.1", "lo0"};
    };
    options.clock_unix = [&clock] { return clock.load(); };

    auto client = joined_client();
    lnsdk::BoringtunMesh own;
    const auto own_keys = lnsdk::BoringtunMesh::generate_keypair();
    ASSERT_TRUE(own.start(mesh_config(own_keys, "10.64.0.9/32")));
    const uint16_t port = own.bound_port();
    const std::string mapped = "203.0.113.5:" + std::to_string(port);
    {
        lnsdk::MeshOrchestrator orchestrator(*client, own, kNodeId);
        orchestrator.set_port_mapper_options(options);
        lnsdk::MeshConfig cfg;
        cfg.peer_refresh_interval_sec = 3600;
        cfg.heartbeat_interval_sec    = 3600;
        cfg.stun_refresh_interval_sec = 0;
        orchestrator.start(cfg);

        // The first heartbeat leaves before the mapping is asked for; the
        // mapping goes out in the next one at once.
        ASSERT_TRUE(wait_for([&] { return heartbeats().size() >= 2; }, std::chrono::seconds(10)));
        auto sent = heartbeats();
        EXPECT_EQ(sent[0], "");
        EXPECT_EQ(sent[1], mapped);
        EXPECT_EQ(orchestrator.status().mapped_endpoint, mapped);
        EXPECT_EQ(orchestrator.status().mapping_protocol, "pcp");

        // The gateway rebooted and refuses a new mapping once the lease ran
        // out: the heartbeat returns to the reflexive endpoint.
        gateway.restart();
        gateway.pcp_result = test_support::FakeGateway::kPcpNotAuthorized;
        clock += 7200;
        orchestrator.refresh_now();
        ASSERT_TRUE(wait_for([&] { return heartbeats().size() >= 3; }, std::chrono::seconds(10)))
            << "the ended lease did not go out in a heartbeat";
        EXPECT_EQ(heartbeats()[2], "");
        EXPECT_TRUE(orchestrator.status().mapped_endpoint.empty());

        // The gateway grants again after the retry backoff.
        gateway.pcp_result = test_support::FakeGateway::kPcpSuccess;
        clock += 30;
        orchestrator.refresh_now();
        ASSERT_TRUE(wait_for([&] { return heartbeats().size() >= 4; }, std::chrono::seconds(10)))
            << "the new lease did not go out in a heartbeat";
        EXPECT_EQ(heartbeats()[3], mapped);
        EXPECT_EQ(gateway.mapped_external_port(port), port);

        orchestrator.stop();
        EXPECT_FALSE(gateway.mapped_external_port(port)) << "stop() left the lease behind";
        EXPECT_TRUE(orchestrator.status().mapped_endpoint.empty());
    }
    own.stop();
}

// A gateway that answers nothing holds the mapper's first attempt for the
// whole PCP and NAT-PMP budget (about 11 s). The exchange runs beside the
// loop, so the heartbeats keep their one-second cadence meanwhile, with the
// reflexive endpoint (none here: STUN is off).
TEST_F(SdkMeshPrivateApiTest, ASilentGatewayDoesNotHoldTheHeartbeats) {
    LN_REQUIRE_TEST_TRUST();
    test_support::FakeGateway gateway;
    ASSERT_NE(gateway.port(), 0);
    gateway.drop_requests = true;
    lnsdk::PortMapperOptions options;
    options.gateway_port   = gateway.port();
    options.gateway_source = []() -> std::optional<lnsdk::GatewayRoute> {
        return lnsdk::GatewayRoute{"127.0.0.1", "127.0.0.1", "lo0"};
    };

    auto client = joined_client();
    lnsdk::BoringtunMesh own;
    const auto own_keys = lnsdk::BoringtunMesh::generate_keypair();
    ASSERT_TRUE(own.start(mesh_config(own_keys, "10.64.0.9/32")));
    {
        lnsdk::MeshOrchestrator orchestrator(*client, own, kNodeId);
        orchestrator.set_port_mapper_options(options);
        lnsdk::MeshConfig cfg;
        cfg.peer_refresh_interval_sec = 3600;
        cfg.heartbeat_interval_sec    = 1;
        cfg.stun_refresh_interval_sec = 0;
        orchestrator.start(cfg);

        // Four heartbeats take three seconds; a loop held by the exchange
        // sends the second one only after the budget ran out.
        EXPECT_TRUE(wait_for([&] { return heartbeats().size() >= 4; }, std::chrono::seconds(5)))
            << "the heartbeats waited for the gateway: " << heartbeats().size() << " sent";
        EXPECT_FALSE(gateway.requests().empty()) << "no mapping request reached the gateway";
        EXPECT_TRUE(orchestrator.status().mapped_endpoint.empty());
        for (const auto& endpoint : heartbeats()) EXPECT_EQ(endpoint, "");

        // stop() ends the exchange instead of waiting out its budget.
        const auto stop_started = std::chrono::steady_clock::now();
        orchestrator.stop();
        EXPECT_LT(std::chrono::steady_clock::now() - stop_started, std::chrono::seconds(3));
    }
    own.stop();
}

// The heartbeat reports the device's LAN endpoints with the dataplane port.
// The stand-in server is on loopback (a single-host deployment), so the
// loopback address counts as a LAN address here; every entry is one the
// server accepts.
TEST_F(SdkMeshPrivateApiTest, HeartbeatReportsTheLanEndpoints) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.heartbeat_interval_sec    = 1;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return heartbeats().size() >= 2; }, std::chrono::seconds(10)));
    client->disable_mesh();
    for (const auto& lan : heartbeat_local_endpoints()) {
        ASSERT_TRUE(lan.is_array()) << lan.dump();
        EXPECT_LE(lan.size(), lnsdk::kMaxLocalEndpoints);
        bool loopback = false;
        for (const auto& entry : lan) {
            ASSERT_TRUE(entry.is_string());
            const auto text = entry.get<std::string>();
            EXPECT_TRUE(lnsdk::lan_endpoint_usable(text, true)) << text;
            loopback = loopback || text.rfind("127.0.0.1:", 0) == 0;
        }
        EXPECT_TRUE(loopback) << lan.dump();
    }
}

// A private POST on the pooled keep-alive connection is answered also when
// the server closed that connection for idleness just before, or closes it
// as the request arrives. A POST is not sent twice, so a heartbeat that met
// a closing connection was lost; the phone lost them this way.
TEST_F(SdkMeshPrivateApiTest, APrivatePostAroundTheServersIdleCloseIsAnswered) {
    LN_REQUIRE_TEST_TRUST();
    stop_private_listener();
    priv_keep_alive_sec = 1;
    ASSERT_NO_FATAL_FAILURE(start_private_listener());
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 3600;
    client->enable_mesh(cfg);
    ASSERT_TRUE(wait_for([&] { return peer_list_gets.load() >= 1; }, std::chrono::seconds(10)));
    ASSERT_TRUE(client->mesh_heartbeat(kNodeId, "").ok);
    for (const int idle_ms : {900, 950, 1000, 1050, 1100, 1500, 2500}) {
        std::this_thread::sleep_for(std::chrono::milliseconds(idle_ms));
        EXPECT_TRUE(client->mesh_heartbeat(kNodeId, "").ok) << "after " << idle_ms << " ms idle";
    }
    client->disable_mesh();
}

// A refresh request (the app saw a network change) reads the LAN addresses
// again, and a changed list goes out in a heartbeat at once, although the
// heartbeat interval is an hour.
TEST_F(SdkMeshPrivateApiTest, ANetworkChangeReportsTheNewLanEndpointsAtOnce) {
    LN_REQUIRE_TEST_TRUST();
    auto client = joined_client();
    lnsdk::BoringtunMesh own;
    const auto own_keys = lnsdk::BoringtunMesh::generate_keypair();
    ASSERT_TRUE(own.start(mesh_config(own_keys, "10.64.0.9/32")));
    std::mutex lan_mtx;
    std::vector<lnsdk::InterfaceAddress> lan = {{"en0", "192.168.1.20", 24}};
    {
        lnsdk::MeshOrchestrator orchestrator(*client, own, kNodeId);
        orchestrator.set_local_address_source([&] {
            std::lock_guard lock(lan_mtx);
            return lan;
        });
        lnsdk::MeshConfig cfg;
        cfg.peer_refresh_interval_sec = 3600;
        cfg.heartbeat_interval_sec    = 3600;
        cfg.stun_refresh_interval_sec = 0;
        orchestrator.start(cfg);
        const auto port = std::to_string(own.bound_port());
        const auto reported = [&](const std::string& endpoint) {
            for (const auto& entry : heartbeat_local_endpoints()) {
                if (entry == nlohmann::json::array({endpoint})) return true;
            }
            return false;
        };
        ASSERT_TRUE(wait_for([&] { return reported("192.168.1.20:" + port); },
                             std::chrono::seconds(10)));
        EXPECT_EQ(orchestrator.local_endpoints(),
                  std::vector<std::string>{"192.168.1.20:" + port});

        {
            std::lock_guard lock(lan_mtx);
            lan = {{"wlan0", "10.0.5.7", 16}, {"utun4", "10.8.0.2", 24}};
        }
        orchestrator.refresh_now();
        EXPECT_TRUE(wait_for([&] { return reported("10.0.5.7:" + port); },
                             std::chrono::seconds(3)))
            << "the new LAN address did not go out at once";
        orchestrator.stop();
        EXPECT_TRUE(orchestrator.local_endpoints().empty());
    }
    own.stop();
}

// Two devices behind one router that does not hairpin UDP: the peer's
// public endpoint never answers, and the stand-in server issues no relay
// ticket. The peer list names the peer's LAN endpoint (the stand-in server is
// on loopback, so a loopback address is a LAN address here). The client
// probes it, the BoringTun session runs over it, and get_mesh_peers and the
// C API JSON report path "lan" without any relay request. When the LAN goes
// silent, the liveness window ends the LAN path and the client asks for a
// relay.
TEST_F(SdkMeshPrivateApiTest, APeerOnTheLanIsReachedThereAndFallsBackWhenItGoesSilent) {
    LN_REQUIRE_TEST_TRUST();
    UdpSink public_endpoint;
    set_listed_peer_endpoint(public_endpoint.endpoint());
    set_listed_peer_lan(nlohmann::json::array(
        {"127.0.0.1:" + std::to_string(peer_mesh.bound_port())}));
    auto client = joined_client();
    lnsdk::MeshConfig cfg;
    cfg.peer_refresh_interval_sec = 3600;
    cfg.heartbeat_interval_sec    = 1;
    cfg.stun_refresh_interval_sec = 0;
    client->enable_mesh(cfg);

    ASSERT_TRUE(wait_for([&] {
        const auto peers = client->get_mesh_peers();
        return peers.size() == 1 && peers[0].path == "lan";
    }, std::chrono::seconds(15))) << "the peer was not reached on its LAN endpoint";
    const auto peers = client->get_mesh_peers();
    EXPECT_EQ(peers[0].local_endpoints,
              std::vector<std::string>{"127.0.0.1:" + std::to_string(peer_mesh.bound_port())});
    const nlohmann::json as_c_api = peers;  // ln_mesh_peers serializes the same way
    EXPECT_EQ(as_c_api[0]["path"], "lan");
    EXPECT_EQ(as_c_api[0]["local_endpoints"].size(), 1u);
    EXPECT_GT(public_endpoint.received(), 0) << "the public endpoint was not probed alongside";
    // The peer's keepalives arrive over the LAN: the liveness signal is the
    // last authenticated packet from now on.
    ASSERT_TRUE(wait_for([&] { return client->get_mesh_peers()[0].last_rx > 0; },
                         std::chrono::seconds(15)));
    EXPECT_EQ(relay_ticket_posts.load(), 0) << "a peer on the LAN asked for a relay";
    EXPECT_EQ(client->get_mesh_peers()[0].path, "lan");

    // The LAN goes silent: no authenticated packet within the liveness
    // window (three 5 s keepalives plus a monitor tick) ends the LAN path,
    // and the peer gets a relay request.
    peer_mesh.stop();
    EXPECT_TRUE(wait_for([&] { return relay_ticket_posts.load() > 0; },
                         std::chrono::seconds(45)))
        << "a silent LAN path did not fall back to a relay";
    EXPECT_NE(client->get_mesh_peers()[0].path, "lan");
    client->disable_mesh();
}

// A peer whose LAN endpoint is on another network is not probed there and
// does not wait for the LAN window: without a direct endpoint it asks for a
// relay in the pass that lists it. A peer on this device's network whose LAN
// endpoint stays silent asks only after the LAN window.
TEST_F(SdkMeshPrivateApiTest, OnlyADeviceWithALanAddressWaitsForTheLanWindow) {
    LN_REQUIRE_TEST_TRUST();
    const auto first_ticket_delay = [&] {
        std::lock_guard lock(listed_peer_mtx);
        return *first_ticket_at - *first_peer_list_at;
    };
    const auto run = [&](nlohmann::json lan, std::vector<lnsdk::InterfaceAddress> own_lan) {
        {
            std::lock_guard lock(listed_peer_mtx);
            first_peer_list_at.reset();
            first_ticket_at.reset();
        }
        relay_ticket_posts = 0;
        // Not a usable unicast address: the client drops it and the peer
        // has no direct endpoint.
        set_listed_peer_endpoint("0.0.0.0:1");
        set_listed_peer_lan(std::move(lan));
        auto client = joined_client();
        lnsdk::BoringtunMesh own;
        const auto own_keys = lnsdk::BoringtunMesh::generate_keypair();
        // The session server is on loopback, as after a join through the
        // stand-in, so a loopback LAN endpoint counts as reachable.
        auto own_cfg              = mesh_config(own_keys, "10.64.0.9/32");
        own_cfg.server_public_key = server_keys.second;
        own_cfg.server_endpoint   = "127.0.0.1:" + std::to_string(server_mesh.bound_port());
        EXPECT_TRUE(own.start(own_cfg));
        bool                       asked = false;
        std::vector<lnsdk::MeshPeer> peers;
        {
            lnsdk::MeshOrchestrator orchestrator(*client, own, kNodeId);
            orchestrator.set_local_address_source([own_lan] { return own_lan; });
            lnsdk::MeshConfig cfg;
            cfg.peer_refresh_interval_sec = 3600;
            cfg.heartbeat_interval_sec    = 3600;
            cfg.stun_refresh_interval_sec = 0;
            orchestrator.start(cfg);
            asked = wait_for([&] { return relay_ticket_posts.load() > 0; },
                             std::chrono::seconds(10));
            peers = orchestrator.peers();
            orchestrator.stop();
        }
        own.stop();
        EXPECT_TRUE(asked);
        return std::make_pair(asked, peers);
    };

    // Without a usable LAN address of its own the device probes no LAN
    // endpoint, so the relay is asked at once.
    const auto [other_asked, other_peers] = run(nlohmann::json::array({"172.31.254.254:9"}), {});
    ASSERT_TRUE(other_asked);
    EXPECT_LT(first_ticket_delay(), lnsdk::kLanAnswerWindow);
    ASSERT_EQ(other_peers.size(), 1u);
    EXPECT_TRUE(other_peers[0].local_endpoints.empty())
        << "a LAN endpoint was kept for probing by a device without a LAN address";

    // With a LAN address the device probes the peer's LAN endpoint first,
    // whatever its subnet, and waits the LAN window before the relay.
    UdpSink silent_lan;
    const auto [lan_asked, lan_peers] =
        run(nlohmann::json::array({silent_lan.endpoint()}), {{"en0", "192.168.1.20", 24}});
    ASSERT_TRUE(lan_asked);
    EXPECT_GE(first_ticket_delay(), lnsdk::kLanAnswerWindow);
    EXPECT_GT(silent_lan.received(), 0);
}

// An invite is minted on the inviter's session server and replicates to the
// other Tier 1 members over the backbone. A member that has not received the
// mint (one that restarted minutes ago and has no backbone peers yet, or any
// member within the replication delay) refuses the invite as unknown, with
// the same answer as an expired one. The join is pinned to the member that
// issued its challenge, so the SDK asks another verified member, challenge
// and join, before it reports the invite invalid.
TEST_F(SdkMeshPrivateApiTest, AnInviteUnknownToOneMemberIsRedeemedThroughAnother) {
    LN_REQUIRE_TEST_TRUST();
    list_second_server = true;
    first_server_lacks_invites = true;

    lnsdk::ServerConfig cfg;
    cfg.servers = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    lnsdk::Identity identity;
    identity.generate();
    client.set_identity(identity);
    client.set_session_token("session-token");
    ASSERT_TRUE(client.set_link_token("12345678"));
    const auto refreshed = client.refresh_tier1();
    ASSERT_TRUE(refreshed.ok) << refreshed.error;
    ASSERT_EQ(client.tier1_membership().servers.size(), 2u);

    const auto joined = client.join_network("user", "password");
    ASSERT_TRUE(joined.ok) << joined.error;
    // The first member refused the invite; the second redeemed it and issued
    // the session, so the session is bound to the second member.
    EXPECT_EQ(joins_with_link_token(), (std::vector<bool>{true, true}));
    EXPECT_EQ(client.session_token(), "session-token-3");
    EXPECT_EQ(client.node_id(), kNodeId);
    EXPECT_TRUE(client.is_mesh_active());
}

// When every verified member refuses the invite, the refusal is final: each
// member was asked once, and the error names the invite.
TEST_F(SdkMeshPrivateApiTest, AnInviteEveryMemberRefusesIsReportedInvalidOnce) {
    LN_REQUIRE_TEST_TRUST();
    list_second_server = true;
    first_server_lacks_invites = true;
    second_server_lacks_invites = true;

    lnsdk::ServerConfig cfg;
    cfg.servers = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    lnsdk::Identity identity;
    identity.generate();
    client.set_identity(identity);
    client.set_session_token("session-token");
    ASSERT_TRUE(client.set_link_token("12345678"));
    const auto refreshed = client.refresh_tier1();
    ASSERT_TRUE(refreshed.ok) << refreshed.error;
    ASSERT_EQ(client.tier1_membership().servers.size(), 2u);

    const auto joined = client.join_network("user", "password");
    EXPECT_FALSE(joined.ok);
    EXPECT_EQ(joined.http_status, 403);
    EXPECT_EQ(joined.error, "invalid or expired link token");
    EXPECT_EQ(joins_with_link_token(), (std::vector<bool>{true, true}));
    EXPECT_FALSE(client.is_mesh_active());
}

// A join waits before it asks another member, so a mint seconds old can
// replicate there: the hop does not follow the refusal at once.
TEST_F(SdkMeshPrivateApiTest, AnInviteHopWaitsForReplicationFirst) {
    LN_REQUIRE_TEST_TRUST();
    list_second_server = true;
    first_server_lacks_invites = true;

    lnsdk::ServerConfig cfg;
    cfg.servers = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    lnsdk::Identity identity;
    identity.generate();
    client.set_identity(identity);
    client.set_session_token("session-token");
    ASSERT_TRUE(client.set_link_token("12345678"));
    constexpr std::chrono::milliseconds kDelay{800};
    client.set_invite_hop_delay(kDelay);
    const auto refreshed = client.refresh_tier1();
    ASSERT_TRUE(refreshed.ok) << refreshed.error;
    ASSERT_EQ(client.tier1_membership().servers.size(), 2u);

    const auto started = std::chrono::steady_clock::now();
    const auto joined = client.join_network("user", "password");
    const auto elapsed = std::chrono::steady_clock::now() - started;
    ASSERT_TRUE(joined.ok) << joined.error;
    EXPECT_GE(elapsed, kDelay);
    EXPECT_EQ(first_invite_refusals.load(), 1);
    EXPECT_EQ(joins_with_link_token(), (std::vector<bool>{true, true}));
    EXPECT_EQ(client.session_token(), "session-token-3");
}

// Two members refuse the invite while a third verified member takes no
// challenge, so the challenge failover keeps landing on the two that refused.
// The join asks each of them once, makes at most three attempts, and reports
// the refusal; it does not alternate between them.
TEST_F(SdkMeshPrivateApiTest, MembersThatRefusedAnInviteAreNotAskedAgain) {
    LN_REQUIRE_TEST_TRUST();
    list_second_server = true;
    list_third_server = true;
    first_server_lacks_invites = true;
    second_server_lacks_invites = true;

    lnsdk::ServerConfig cfg;
    cfg.servers = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    lnsdk::Identity identity;
    identity.generate();
    client.set_identity(identity);
    client.set_session_token("session-token");
    ASSERT_TRUE(client.set_link_token("12345678"));
    constexpr std::chrono::milliseconds kDelay{200};
    client.set_invite_hop_delay(kDelay);
    const auto refreshed = client.refresh_tier1();
    ASSERT_TRUE(refreshed.ok) << refreshed.error;
    ASSERT_EQ(client.tier1_membership().servers.size(), 3u);

    auto pending = std::async(std::launch::async,
                              [&client] { return client.join_network("user", "password"); });
    ASSERT_EQ(pending.wait_for(std::chrono::seconds(30)), std::future_status::ready)
        << "the join kept asking the members that refused";
    const auto joined = pending.get();
    EXPECT_FALSE(joined.ok);
    EXPECT_EQ(joined.http_status, 403);
    EXPECT_EQ(joined.error, "invalid or expired link token");
    EXPECT_EQ(first_invite_refusals.load(), 1);
    EXPECT_EQ(second_invite_refusals.load(), 1);
    EXPECT_LE(joins_with_link_token().size(), 3u);
    EXPECT_EQ(joins_with_link_token(), (std::vector<bool>{true, true}));
    EXPECT_EQ(third_auth_posts.load(), 0);
    EXPECT_FALSE(client.is_mesh_active());
}

// Fallback discovery: when no known server answers a Tier 1 refresh, the
// SDK asks the region's SEIP records for servers and verifies them. The DNS
// step is a stand-in here; the endpoint proofs are real.
namespace {

/// A region discovery stand-in that records its calls and answers `servers`.
struct RegionLookup {
    std::mutex                           mtx;
    int                                  calls{0};
    std::string                          domain;
    std::string                          region;
    uint16_t                             port{0};
    std::vector<lnsdk::DiscoveredServer> servers;  // empty: the lookup fails

    lnsdk::LemonadeNexusClient::RegionDiscovery hook() {
        return [this](const std::string& d, const std::string& r, uint16_t p) {
            std::lock_guard lock(mtx);
            ++calls;
            domain = d;
            region = r;
            port   = p;
            lnsdk::Result<std::vector<lnsdk::DiscoveredServer>> result;
            if (servers.empty()) {
                result.error = r + ".seip." + d + " resolved to no IPv4 address";
                return result;
            }
            result.ok          = true;
            result.http_status = 200;
            result.value       = servers;
            return result;
        };
    }
    int count() {
        std::lock_guard lock(mtx);
        return calls;
    }
};

std::vector<uint16_t> ports_of(const std::vector<lnsdk::Tier1Server>& servers) {
    std::vector<uint16_t> out;
    for (const auto& s : servers) out.push_back(s.port);
    return out;
}

std::vector<uint16_t> ports_of(const std::vector<lnsdk::ServerEndpoint>& servers) {
    std::vector<uint16_t> out;
    for (const auto& s : servers) out.push_back(s.port);
    return out;
}

}  // namespace

TEST_F(SdkMeshPrivateApiTest, AClientWhoseOnlyKnownServerIsDownRediscoversTheRegion) {
    LN_REQUIRE_TEST_TRUST();
    // The only known server goes down. The refresh finds nothing to ask,
    // resolves the configured region, and verifies the server it names;
    // that server then stays in the pool, so the next refresh needs no DNS.
    lnsdk::ServerConfig cfg;
    cfg.servers          = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover    = false;
    cfg.discovery_domain = "example.test";
    cfg.discovery_region = "us";
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    RegionLookup lookup;
    lookup.servers = {{"localhost", static_cast<uint16_t>(pub2_port), "127.0.0.1"}};
    client.set_region_discovery(lookup.hook());

    const auto first = client.refresh_tier1();
    ASSERT_TRUE(first.ok) << first.error;
    EXPECT_EQ(ports_of(first.value.servers), std::vector<uint16_t>{static_cast<uint16_t>(pub_port)});
    EXPECT_EQ(lookup.count(), 0);

    stop_public_listener();
    const auto again = client.refresh_tier1();
    ASSERT_TRUE(again.ok) << again.error;
    EXPECT_EQ(ports_of(again.value.servers), std::vector<uint16_t>{static_cast<uint16_t>(pub2_port)});
    EXPECT_EQ(lookup.count(), 1);
    EXPECT_EQ(lookup.domain, "example.test");
    EXPECT_EQ(lookup.region, "us");
    EXPECT_EQ(lookup.port, pub_port);
    EXPECT_EQ(ports_of(client.known_servers()),
              (std::vector<uint16_t>{static_cast<uint16_t>(pub_port),
                                     static_cast<uint16_t>(pub2_port)}));

    const auto third = client.refresh_tier1();
    ASSERT_TRUE(third.ok) << third.error;
    EXPECT_EQ(lookup.count(), 1);
}

TEST_F(SdkMeshPrivateApiTest, AClientWithNoDiscoverySourceFailsAndNamesTheServerItTried) {
    LN_REQUIRE_TEST_TRUST();
    // No discovery domain is configured and no known server has a SEIP name:
    // there is nothing to resolve, and the failure names the server asked.
    lnsdk::ServerConfig cfg;
    cfg.servers       = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    RegionLookup lookup;
    lookup.servers = {{"localhost", static_cast<uint16_t>(pub2_port), "127.0.0.1"}};
    client.set_region_discovery(lookup.hook());
    ASSERT_TRUE(client.refresh_tier1().ok);

    stop_public_listener();
    const auto failed = client.refresh_tier1();
    EXPECT_FALSE(failed.ok);
    EXPECT_EQ(failed.http_status, 0);
    EXPECT_NE(failed.error.find("no verified Tier 1 server is reachable"), std::string::npos)
        << failed.error;
    // The transport's reason follows "unreachable" for the walk and the probe.
    EXPECT_NE(failed.error.find("tried: localhost:" + std::to_string(pub_port) + " unreachable ("),
              std::string::npos)
        << failed.error;
    EXPECT_NE(failed.error.find("probed: localhost:" + std::to_string(pub_port) + " unreachable ("),
              std::string::npos)
        << failed.error;
    EXPECT_EQ(lookup.count(), 0);
    EXPECT_TRUE(client.tier1_membership().servers.empty());
}

TEST_F(SdkMeshPrivateApiTest, AFallbackDiscoveryThatFindsNothingIsNotRepeatedAtOnce) {
    LN_REQUIRE_TEST_TRUST();
    // DNS finds nothing during the outage: the refresh fails with the servers
    // it tried, and the next refresh does not resolve again within a minute.
    lnsdk::ServerConfig cfg;
    cfg.servers          = {{"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover    = false;
    cfg.discovery_domain = "example.test";
    cfg.discovery_region = "us";
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    RegionLookup lookup;  // no servers: the lookup fails
    client.set_region_discovery(lookup.hook());
    ASSERT_TRUE(client.refresh_tier1().ok);

    stop_public_listener();
    const auto failed = client.refresh_tier1();
    EXPECT_FALSE(failed.ok);
    EXPECT_EQ(failed.http_status, 0);
    EXPECT_NE(failed.error.find("localhost:" + std::to_string(pub_port)), std::string::npos)
        << failed.error;
    EXPECT_EQ(lookup.count(), 1);
    EXPECT_FALSE(client.refresh_tier1().ok);
    EXPECT_EQ(lookup.count(), 1);
}

TEST_F(SdkMeshPrivateApiTest, AJoinKeepsTheKnownServersBehindTheSessionServer) {
    LN_REQUIRE_TEST_TRUST();
    // The pool starts with a server that answers every challenge 421, so the
    // identity sign-in and the session land on the second one. After the
    // join the session server leads the pool and the other server stays:
    // when the session server goes down, the refresh still has a server to
    // ask.
    join_names_seip_fqdn = true;
    lnsdk::ServerConfig cfg;
    cfg.servers       = {{"localhost", static_cast<uint16_t>(pub3_port), true},
                         {"localhost", static_cast<uint16_t>(pub_port), true}};
    cfg.auto_discover = false;
    lnsdk::LemonadeNexusClient client(cfg);
    ASSERT_TRUE(client.set_genesis_key(nexus::crypto::to_base64(chain.genesis.public_key)).ok);
    lnsdk::Identity identity;
    identity.generate();
    client.set_identity(identity);
    const auto joined = client.join_network("user", "password");
    ASSERT_TRUE(joined.ok) << joined.error;
    EXPECT_EQ(third_auth_posts.load(), 0);
    EXPECT_EQ(ports_of(client.known_servers()),
              (std::vector<uint16_t>{static_cast<uint16_t>(pub_port),
                                     static_cast<uint16_t>(pub3_port)}));

    stop_public_listener();
    const auto refreshed = client.refresh_tier1();
    ASSERT_TRUE(refreshed.ok) << refreshed.error;
    EXPECT_EQ(ports_of(refreshed.value.servers),
              std::vector<uint16_t>{static_cast<uint16_t>(pub3_port)});
}

// A JSON mesh config (ln_mesh_enable_config) keeps the MeshConfig default of
// every key it leaves out. The C API once used other defaults (a 15 s
// heartbeat) than ln_mesh_enable.
TEST(SdkMeshConfig, AJsonConfigKeepsTheDefaultOfEachKeyItLeavesOut) {
    const lnsdk::MeshConfig d;
    const auto empty = nlohmann::json::object().get<lnsdk::MeshConfig>();
    EXPECT_EQ(empty.peer_refresh_interval_sec, d.peer_refresh_interval_sec);
    EXPECT_EQ(empty.heartbeat_interval_sec, d.heartbeat_interval_sec);
    EXPECT_EQ(empty.stun_refresh_interval_sec, d.stun_refresh_interval_sec);
    EXPECT_EQ(empty.prefer_direct, d.prefer_direct);
    EXPECT_EQ(empty.auto_connect, d.auto_connect);

    const auto partial = nlohmann::json{{"peer_refresh_interval_sec", 7}}.get<lnsdk::MeshConfig>();
    EXPECT_EQ(partial.peer_refresh_interval_sec, 7u);
    EXPECT_EQ(partial.heartbeat_interval_sec, d.heartbeat_interval_sec);
}

// The heartbeat keeps the private API connection in use: it must come before
// the server closes an idle keep-alive connection, or each heartbeat meets a
// connection the server is closing.
TEST(SdkMeshConfig, TheHeartbeatComesBeforeTheServerClosesAnIdleConnection) {
    EXPECT_LT(static_cast<time_t>(lnsdk::MeshConfig{}.heartbeat_interval_sec),
              nexus::network::HttpServer::kKeepAliveTimeoutSec);
}

// The tunnel liveness rule: a packet from the server peer within the window
// is alive; before any packet a fresh mesh reads alive for one window, so a
// mesh that has carried nothing yet is not torn down; an old packet with a
// mesh enabled longer ago reads dead.
TEST(SdkTunnelAlive, TheServerPeersPacketsWithinTheWindowKeepTheTunnelUp) {
    using std::chrono::seconds;
    const int64_t now = 1'000'000;
    const auto window = lnsdk::kTunnelAliveWindow.count();
    EXPECT_TRUE(lnsdk::tunnel_alive(now - 1, now, std::chrono::hours(1)));
    EXPECT_TRUE(lnsdk::tunnel_alive(now - window + 1, now, std::chrono::hours(1)));
    EXPECT_FALSE(lnsdk::tunnel_alive(now - window, now, std::chrono::hours(1)));
    EXPECT_FALSE(lnsdk::tunnel_alive(0, now, std::chrono::hours(1)));
    // Enabled less than a window ago: unknown reads as alive.
    EXPECT_TRUE(lnsdk::tunnel_alive(0, now, seconds(5)));
    EXPECT_TRUE(lnsdk::tunnel_alive(now - window - 100, now, seconds(5)));
    EXPECT_FALSE(lnsdk::tunnel_alive(0, now, lnsdk::kTunnelAliveWindow));
    // Several default heartbeats (3 s), not one.
    EXPECT_GE(window, 3 * static_cast<int64_t>(lnsdk::MeshConfig{}.heartbeat_interval_sec));
}

// Relay choice ranks the Tier 1 servers this device verified as reachable;
// its peer ranks its own. A member missed once (a server restarting) put the
// two sides on different relays for as long as the device kept that answer,
// which was indefinitely for an app that makes no tree calls.
TEST(SdkMeshTier1Recheck, AMissedMemberIsVerifiedAgainWithinAMinute) {
    using O = lnsdk::MeshOrchestrator;
    using std::chrono::seconds;
    EXPECT_TRUE(O::tier1_recheck_due(0, 5, seconds(0)));
    EXPECT_FALSE(O::tier1_recheck_due(4, 5, O::kTier1RecheckMissing - seconds(1)));
    EXPECT_TRUE(O::tier1_recheck_due(4, 5, O::kTier1RecheckMissing));
    EXPECT_FALSE(O::tier1_recheck_due(5, 5, O::kTier1RecheckMissing));
    EXPECT_FALSE(O::tier1_recheck_due(5, 5, O::kTier1Recheck - seconds(1)));
    EXPECT_TRUE(O::tier1_recheck_due(5, 5, O::kTier1Recheck));
    EXPECT_LE(O::kTier1RecheckMissing, seconds(60));
}

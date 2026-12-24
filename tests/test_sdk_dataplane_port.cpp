// A fixed dataplane UDP port (MeshConfig::listen_port): the port a router
// mapping or a manual port forward points at is bound at every start and
// rebind, exclusively, and never replaced by another port.

#include <gtest/gtest.h>

#include <LemonadeNexusSDK/BoringtunMesh.hpp>
#include <LemonadeNexusSDK/Types.hpp>

#include <nlohmann/json.hpp>
#include <sodium.h>

#include <stdexcept>
#include <string>
#include <thread>

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <arpa/inet.h>
#  include <netinet/in.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

namespace {

#ifdef _WIN32
using socket_t = SOCKET;
constexpr socket_t kInvalidSocket = INVALID_SOCKET;
void close_socket(socket_t s) { closesocket(s); }
#else
using socket_t = int;
constexpr socket_t kInvalidSocket = -1;
void close_socket(socket_t s) { close(s); }
#endif

/// A UDP socket bound on every address to `want` (0 = any free port),
/// without address reuse, so it holds the port alone. Closed by release()
/// or on destruction.
struct UdpHolder {
    socket_t sock{kInvalidSocket};
    uint16_t port{0};

    explicit UdpHolder(uint16_t want) {
        sock = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (sock == kInvalidSocket) return;
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port        = htons(want);
        socklen_t len        = sizeof(addr);
        if (::bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            release();
            return;
        }
        port = ntohs(addr.sin_port);
    }
    ~UdpHolder() { release(); }

    [[nodiscard]] bool bound() const { return sock != kInvalidSocket; }
    void release() {
        if (!bound()) return;
        close_socket(sock);
        sock = kInvalidSocket;
    }
};

/// A UDP port that was free a moment ago.
uint16_t free_udp_port() {
    return UdpHolder(0).port;
}

lnsdk::BoringtunConfig config_on(uint16_t listen_port, const std::string& tunnel_ip) {
    const auto keys = lnsdk::BoringtunMesh::generate_keypair();
    lnsdk::BoringtunConfig cfg;
    cfg.private_key = keys.first;
    cfg.public_key  = keys.second;
    cfg.tunnel_ip   = tunnel_ip;
    cfg.allowed_ips = {"10.64.0.0/10"};
    cfg.listen_port = listen_port;
    return cfg;
}

}  // namespace

class DataplanePort : public ::testing::Test {
protected:
    static void SetUpTestSuite() { ASSERT_GE(sodium_init(), 0); }
};

TEST_F(DataplanePort, AFixedPortIsBoundAndReported) {
    const uint16_t port = free_udp_port();
    ASSERT_NE(port, 0);

    lnsdk::BoringtunMesh mesh;
    ASSERT_TRUE(mesh.start(config_on(port, "10.64.0.2/32")));
    EXPECT_EQ(mesh.bound_port(), port);
    EXPECT_EQ(mesh.mesh_status().dataplane_port, port);

    mesh.stop();
    EXPECT_EQ(mesh.bound_port(), 0);
    EXPECT_EQ(mesh.mesh_status().dataplane_port, 0);
}

TEST_F(DataplanePort, AZeroPortTakesAnyPort) {
    lnsdk::BoringtunMesh mesh;
    ASSERT_TRUE(mesh.start(config_on(0, "10.64.0.2/32")));
    EXPECT_NE(mesh.bound_port(), 0);
    EXPECT_EQ(mesh.mesh_status().dataplane_port, mesh.bound_port());
}

TEST_F(DataplanePort, AFixedPortSurvivesSuspendAndRebind) {
    const uint16_t port = free_udp_port();
    ASSERT_NE(port, 0);

    lnsdk::BoringtunMesh mesh;
    ASSERT_TRUE(mesh.start(config_on(port, "10.64.0.2/32")));
    mesh.suspend();
    ASSERT_TRUE(mesh.rebind().has_value());
    EXPECT_EQ(mesh.bound_port(), port);
    EXPECT_EQ(mesh.mesh_status().dataplane_port, port);

    // A rebind without a suspension (the socket died under a running plane).
    ASSERT_TRUE(mesh.rebind().has_value());
    EXPECT_EQ(mesh.bound_port(), port);
}

// The forward points at the fixed port: while another socket holds it, the
// rebind fails and the plane stays suspended, instead of moving to a port the
// forward does not reach. The next rebind gets the port once it is free.
TEST_F(DataplanePort, ARebindNeverTakesAnotherPortWhileTheFixedOneIsHeld) {
    const uint16_t port = free_udp_port();
    ASSERT_NE(port, 0);

    lnsdk::BoringtunMesh mesh;
    ASSERT_TRUE(mesh.start(config_on(port, "10.64.0.2/32")));
    mesh.suspend();

    UdpHolder holder(port);
    ASSERT_TRUE(holder.bound()) << "the suspended plane released its port";
    EXPECT_FALSE(mesh.rebind().has_value());
    EXPECT_TRUE(mesh.is_active()) << "a failed rebind keeps the plane for the next one";

    holder.release();
    ASSERT_TRUE(mesh.rebind().has_value());
    EXPECT_EQ(mesh.bound_port(), port);
}

TEST_F(DataplanePort, ASecondInstanceOnTheSameFixedPortFailsToStart) {
    const uint16_t port = free_udp_port();
    ASSERT_NE(port, 0);

    lnsdk::BoringtunMesh first;
    ASSERT_TRUE(first.start(config_on(port, "10.64.0.2/32")));

    lnsdk::BoringtunMesh second;
    EXPECT_FALSE(second.start(config_on(port, "10.64.0.3/32")));
    EXPECT_FALSE(second.is_active());
    EXPECT_EQ(second.bound_port(), 0);
    EXPECT_EQ(first.bound_port(), port) << "the first instance keeps the port";

    // A fixed port that a plain socket holds is refused too: the exclusive
    // bind does not share the port with a socket that asked for reuse.
    first.stop();
    UdpHolder holder(port);
    ASSERT_TRUE(holder.bound());
    EXPECT_FALSE(second.start(config_on(port, "10.64.0.3/32")));
}

// start() with the config in use and another listen port moves the plane to
// that port (enable_mesh with a new listen_port uses this).
TEST_F(DataplanePort, AStartWithAnotherListenPortMovesThePlane) {
    const uint16_t first_port = free_udp_port();
    ASSERT_NE(first_port, 0);

    lnsdk::BoringtunMesh mesh;
    auto cfg = config_on(first_port, "10.64.0.2/32");
    ASSERT_TRUE(mesh.start(cfg));
    ASSERT_TRUE(mesh.start(cfg)) << "the same config is idempotent";
    EXPECT_EQ(mesh.bound_port(), first_port);

    const uint16_t second_port = free_udp_port();
    ASSERT_NE(second_port, 0);
    ASSERT_NE(second_port, first_port);
    cfg.listen_port = second_port;
    ASSERT_TRUE(mesh.start(cfg));
    EXPECT_EQ(mesh.bound_port(), second_port);

    // Back to any port: the plane restarts on a port the OS chooses.
    cfg.listen_port = 0;
    ASSERT_TRUE(mesh.start(cfg));
    EXPECT_NE(mesh.bound_port(), 0);
    EXPECT_NE(mesh.bound_port(), second_port);
}

namespace {

/// A TCP service that sends every byte back, for one connection.
struct EchoOnce {
    socket_t listener{kInvalidSocket};
    uint16_t port{0};
    std::thread thread;

    EchoOnce() {
        listener = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len        = sizeof(addr);
        if (::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(listener, 1) != 0 ||
            ::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            return;
        }
        port   = ntohs(addr.sin_port);
        thread = std::thread([this] {
            const socket_t c = ::accept(listener, nullptr, nullptr);
            if (c == kInvalidSocket) return;
            char buf[64];
            for (;;) {
                const auto n = ::recv(c, buf, sizeof(buf), 0);
                if (n <= 0) break;
                ::send(c, buf, n, 0);
            }
            close_socket(c);
        });
    }
    ~EchoOnce() {
        if (thread.joinable()) thread.join();
        if (listener != kInvalidSocket) close_socket(listener);
    }
};

socket_t dial_loopback(uint16_t port) {
    const socket_t s = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port        = htons(port);
    if (::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_socket(s);
        return kInvalidSocket;
    }
#ifdef _WIN32
    DWORD limit = 15000;
#else
    timeval limit{15, 0};
#endif
    ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&limit), sizeof(limit));
    return s;
}

/// Send four bytes and read them back.
bool echoes(socket_t s, const char* text) {
    if (::send(s, text, 4, 0) != 4) return false;
    std::string got;
    char buf[4];
    while (got.size() < 4) {
        const auto n = ::recv(s, buf, sizeof(buf), 0);
        if (n <= 0) return false;
        got.append(buf, static_cast<std::size_t>(n));
    }
    return got == text;
}

lnsdk::MeshPeer mesh_peer(const std::string& pubkey, const std::string& ip, uint16_t port) {
    lnsdk::MeshPeer p;
    p.mesh_pubkey = pubkey;
    p.tunnel_ip   = ip;
    p.keepalive   = 1;
    if (port != 0) p.endpoint = "127.0.0.1:" + std::to_string(port);
    return p;
}

}  // namespace

// A session move joins another server with the same mesh key and address. The
// connections between this device and its peers do not go through the server,
// so they stay open.
TEST_F(DataplanePort, AStartOnAnotherServerKeepsOpenConnections) {
    auto first_cfg  = config_on(0, "10.64.0.1/32");
    auto second_cfg = config_on(0, "10.64.0.9/32");
    auto phone_cfg  = config_on(0, "10.64.0.2/32");
    auto peer_cfg   = config_on(0, "10.64.0.3/32");

    lnsdk::BoringtunMesh first, second, phone, other;
    ASSERT_TRUE(first.start(first_cfg));
    ASSERT_TRUE(second.start(second_cfg));
    ASSERT_TRUE(first.sync_peers({mesh_peer(phone_cfg.public_key, "10.64.0.2/32", 0)}).ok);
    ASSERT_TRUE(second.sync_peers({mesh_peer(phone_cfg.public_key, "10.64.0.2/32", 0)}).ok);

    const auto join = [&](const lnsdk::BoringtunConfig& server, uint16_t port) {
        phone_cfg.server_public_key = server.public_key;
        phone_cfg.server_tunnel_ip  = server.tunnel_ip.substr(0, server.tunnel_ip.find('/'));
        phone_cfg.server_endpoint   = "127.0.0.1:" + std::to_string(port);
        phone_cfg.keepalive         = 1;
        return phone.start(phone_cfg);
    };
    ASSERT_TRUE(join(first_cfg, first.bound_port()));
    ASSERT_TRUE(other.start(peer_cfg));
    const auto other_as_peer = mesh_peer(peer_cfg.public_key, "10.64.0.3/32", other.bound_port());
    ASSERT_TRUE(phone.sync_peers({other_as_peer}).ok);
    ASSERT_TRUE(other.sync_peers(
        {mesh_peer(phone_cfg.public_key, "10.64.0.2/32", phone.bound_port())}).ok);

    EchoOnce echo;
    ASSERT_NE(echo.port, 0);
    const auto target = "tcp:127.0.0.1:" + std::to_string(echo.port);
    ASSERT_TRUE(phone.tcp_ingress(7000, target));
    const socket_t s = dial_loopback(other.tcp_egress("10.64.0.2", 7000));
    ASSERT_NE(s, kInvalidSocket);
    EXPECT_TRUE(echoes(s, "one1"));

    // As a session move does: the peers go, the new server's config starts,
    // the exposure is applied again, and the new peer list comes.
    phone.remove_peer(peer_cfg.public_key);
    ASSERT_TRUE(join(second_cfg, second.bound_port()));
    ASSERT_TRUE(phone.tcp_ingress(7000, target));
    ASSERT_TRUE(phone.sync_peers({other_as_peer}).ok);
    (void)phone.probe_peer(peer_cfg.public_key, other_as_peer.endpoint);

    EXPECT_TRUE(echoes(s, "two2")) << "the open connection was cut";
    EXPECT_TRUE(phone.probe_tunnel_mtu().has_value());
    EXPECT_FALSE(phone.tunnel_mtu_unanswered()) << "the new server does not answer";
    EXPECT_EQ(phone.server_endpoint(), "127.0.0.1:" + std::to_string(second.bound_port()));
    close_socket(s);
}

TEST(MeshConfigJson, ListenPortRoundTripsAndAMissingKeyKeepsZero) {
    using nlohmann::json;
    const auto parsed = [](const json& j) { return j.get<lnsdk::MeshConfig>(); };
    EXPECT_EQ(lnsdk::MeshConfig{}.listen_port, 0);
    EXPECT_EQ(parsed(json::object()).listen_port, 0);
    EXPECT_EQ(parsed({{"prefer_direct", false}}).listen_port, 0);

    lnsdk::MeshConfig cfg;
    cfg.listen_port = 51941;
    const json encoded = cfg;
    EXPECT_EQ(encoded.at("listen_port"), 51941);
    EXPECT_EQ(parsed(encoded).listen_port, 51941);
    EXPECT_EQ(parsed({{"listen_port", 65535}}).listen_port, 65535);

    // A port outside 0..65535 is refused, not wrapped to another port.
    EXPECT_THROW((void)parsed({{"listen_port", 65536}}), std::invalid_argument);
    EXPECT_THROW((void)parsed({{"listen_port", -1}}), std::invalid_argument);
    EXPECT_ANY_THROW((void)parsed({{"listen_port", "51941"}}));
}

TEST(MeshTunnelStatusJson, DataplanePortRoundTripsAndDefaultsToZero) {
    using nlohmann::json;
    lnsdk::MeshTunnelStatus status;
    status.is_up          = true;
    status.dataplane_port = 51941;
    const json encoded = status;
    EXPECT_EQ(encoded.at("dataplane_port"), 51941);
    EXPECT_EQ(encoded.get<lnsdk::MeshTunnelStatus>().dataplane_port, 51941);
    const json without_port = {{"is_up", false}};
    EXPECT_EQ(without_port.get<lnsdk::MeshTunnelStatus>().dataplane_port, 0);
}

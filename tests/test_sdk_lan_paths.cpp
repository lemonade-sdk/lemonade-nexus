// LAN-direct paths: which local addresses a device advertises, and which LAN
// endpoints of a peer it probes.

#include <LemonadeNexusSDK/HolePunch.hpp>
#include <LemonadeNexusSDK/LanPaths.hpp>
#include <LemonadeNexusSDK/MeshOrchestrator.hpp>
#include <LemonadeNexusSDK/RelayFallback.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

using namespace std::chrono_literals;

namespace {

lnsdk::InterfaceAddress itf(const std::string& name, const std::string& address,
                            uint8_t prefix = 24) {
    lnsdk::InterfaceAddress a;
    a.name = name;
    a.address = address;
    a.prefix_len = prefix;
    return a;
}

lnsdk::InterfaceAddress itf_speed(const std::string& name, const std::string& address,
                                  uint32_t mbps, uint8_t prefix = 24) {
    auto a = itf(name, address, prefix);
    a.link_speed_mbps = mbps;
    return a;
}

lnsdk::LocalEndpointRules mesh_rules() {
    lnsdk::LocalEndpointRules rules;
    rules.mesh_ranges = {"10.64.0.0/10"};
    rules.reflexive = "203.0.113.7:41000";
    return rules;
}

}  // namespace

TEST(SdkLanPaths, AdvertisesPrivateLanAddressesWithTheDataplanePort) {
    const std::vector<lnsdk::InterfaceAddress> host = {
        itf("en0", "192.168.1.20"),
        itf("en1", "10.1.2.3", 16),
        itf("en2", "172.20.0.4", 20),
    };
    EXPECT_EQ(lnsdk::select_local_endpoints(host, 41234, mesh_rules()),
              (std::vector<std::string>{"192.168.1.20:41234", "10.1.2.3:41234",
                                        "172.20.0.4:41234"}));
    // No dataplane port, nothing to advertise.
    EXPECT_TRUE(lnsdk::select_local_endpoints(host, 0, mesh_rules()).empty());
}

TEST(SdkLanPaths, SkipsAddressesPeersCannotReachOnTheLan) {
    auto down = itf("en3", "192.168.7.7");
    down.up = false;
    auto ptp = itf("en4", "10.9.9.9");
    ptp.tunnel = true;
    auto lo = itf("lo0", "127.0.0.1", 8);
    lo.loopback = true;
    const std::vector<lnsdk::InterfaceAddress> host = {
        lo,
        itf("en0", "169.254.10.2", 16),   // link-local
        itf("en0", "198.51.100.4"),       // public
        itf("en0", "100.72.1.2", 10),     // carrier NAT, not the reflexive address
        itf("en0", "10.64.0.9", 10),      // the mesh's own plane
        itf("utun3", "10.8.0.2"),         // VPN
        itf("wg0", "10.7.0.2"),
        itf("tun0", "10.6.0.2"),
        itf("ppp0", "10.5.0.2"),
        itf("docker0", "172.17.0.1", 16),
        itf("veth12ab", "172.18.0.1", 16),
        itf("rmnet_data0", "10.33.4.5"),  // cellular
        itf("pdp_ip0", "10.44.4.5"),
        itf("bogus", "not-an-address"),
        down,
        ptp,
    };
    EXPECT_TRUE(lnsdk::select_local_endpoints(host, 41234, mesh_rules()).empty());
}

TEST(SdkLanPaths, CarrierNatAddressOnlyWhenStunSawIt) {
    const std::vector<lnsdk::InterfaceAddress> host = {itf("en0", "100.72.1.2", 10)};
    auto rules = mesh_rules();
    EXPECT_TRUE(lnsdk::select_local_endpoints(host, 5000, rules).empty());
    rules.reflexive = "100.72.1.2:5000";
    EXPECT_EQ(lnsdk::select_local_endpoints(host, 5000, rules),
              std::vector<std::string>{"100.72.1.2:5000"});
}

TEST(SdkLanPaths, CapsAndDeduplicates) {
    const std::vector<lnsdk::InterfaceAddress> host = {
        itf("en0", "192.168.1.20"), itf("en0", "192.168.1.20"), itf("en1", "192.168.2.20"),
        itf("en2", "192.168.3.20"), itf("en3", "192.168.4.20"), itf("en4", "192.168.5.20"),
    };
    const auto out = lnsdk::select_local_endpoints(host, 7, mesh_rules());
    ASSERT_EQ(out.size(), lnsdk::kMaxLocalEndpoints);
    EXPECT_EQ(out.front(), "192.168.1.20:7");
    EXPECT_EQ(out.back(), "192.168.4.20:7");
}

// Several interfaces on different subnets are advertised fastest link first,
// so a peer tries this device's fastest address before a slower one. An
// interface that reports no speed (0, e.g. Wi-Fi) sorts after the ones that
// do, and equal speeds keep the platform's list order.
TEST(SdkLanPaths, OrdersAddressesByLinkSpeedDescending) {
    const std::vector<lnsdk::InterfaceAddress> host = {
        itf_speed("wlan0", "192.168.1.9", 0),       // Wi-Fi: unknown speed
        itf_speed("eth0", "172.20.0.4", 1000, 20),  // 1 Gbit
        itf_speed("eth1", "10.1.2.3", 25000, 16),   // 25 Gbit
        itf_speed("eth2", "192.168.9.4", 1000),     // 1 Gbit, after eth0
    };
    EXPECT_EQ(lnsdk::select_local_endpoints(host, 5000, mesh_rules()),
              (std::vector<std::string>{"10.1.2.3:5000", "172.20.0.4:5000", "192.168.9.4:5000",
                                        "192.168.1.9:5000"}));
}

// Two interfaces on one subnet are redundant: a host bound to 0.0.0.0 answers
// a probe from its default-route interface whatever address the probe went
// to. Only the faster same-subnet address is advertised. Interfaces on
// different subnets are all kept.
TEST(SdkLanPaths, CollapsesSameSubnetInterfacesToTheFastest) {
    const std::vector<lnsdk::InterfaceAddress> multihomed = {
        itf_speed("wlp99s0", "10.0.0.202", 0),      // Wi-Fi on 10.0.0.0/24
        itf_speed("enp98s0", "10.0.0.82", 1000),    // 1 Gbit on 10.0.0.0/24
    };
    EXPECT_EQ(lnsdk::select_local_endpoints(multihomed, 34817, mesh_rules()),
              std::vector<std::string>{"10.0.0.82:34817"});

    // Same subnet, different prefix spellings are distinct subnets and both
    // kept; a true shared subnet keeps one.
    const std::vector<lnsdk::InterfaceAddress> mixed = {
        itf_speed("eth0", "192.168.5.10", 1000),
        itf_speed("eth1", "192.168.5.11", 2500),   // same /24 as eth0, faster
        itf_speed("eth2", "192.168.6.10", 1000),   // another subnet
    };
    EXPECT_EQ(lnsdk::select_local_endpoints(mixed, 7, mesh_rules()),
              (std::vector<std::string>{"192.168.5.11:7", "192.168.6.10:7"}));
}

TEST(SdkLanPaths, LoopbackOnlyForASingleHostDeployment) {
    auto lo = itf("lo0", "127.0.0.1", 8);
    lo.loopback = true;
    auto rules = mesh_rules();
    EXPECT_TRUE(lnsdk::select_local_endpoints({lo}, 9, rules).empty());
    rules.allow_loopback = true;
    EXPECT_EQ(lnsdk::select_local_endpoints({lo}, 9, rules),
              std::vector<std::string>{"127.0.0.1:9"});
}

TEST(SdkLanPaths, VirtualInterfaceNames) {
    for (const char* name : {"utun0", "UTUN4", "tun0", "tap1", "wg0", "ppp0", "ipsec0", "gif0",
                             "stf0", "awdl0", "llw0", "docker0", "veth9", "br-12ab", "virbr0",
                             "vmnet8", "vboxnet0", "zt0", "tailscale0", "rmnet_data1", "ccmni0",
                             "pdp_ip0", "clat4", "v4-rmnet"}) {
        EXPECT_TRUE(lnsdk::virtual_interface_name(name)) << name;
    }
    for (const char* name : {"en0", "eth0", "wlan0", "Wi-Fi", "Ethernet 2", "bridge100", "enp3s0",
                             "wlp2s0"}) {
        EXPECT_FALSE(lnsdk::virtual_interface_name(name)) << name;
    }
}

TEST(SdkLanPaths, ListedLanEndpointsMustBePrivate) {
    EXPECT_TRUE(lnsdk::lan_endpoint_usable("192.168.1.20:41234", false));
    EXPECT_TRUE(lnsdk::lan_endpoint_usable("100.64.0.1:41234", false));
    EXPECT_FALSE(lnsdk::lan_endpoint_usable("203.0.113.1:41234", false));
    EXPECT_FALSE(lnsdk::lan_endpoint_usable("169.254.1.1:41234", false));
    EXPECT_FALSE(lnsdk::lan_endpoint_usable("192.168.1.20", false));
    EXPECT_FALSE(lnsdk::lan_endpoint_usable("192.168.1.20:0", false));
    EXPECT_FALSE(lnsdk::lan_endpoint_usable("127.0.0.1:41234", false));
    EXPECT_TRUE(lnsdk::lan_endpoint_usable("127.0.0.1:41234", true));
}

// A device with a usable LAN address of its own probes every LAN endpoint of
// a peer: the site may route between their subnets. A device that shares the
// peer's public address (one NAT) probes them too. A device without a usable
// LAN address and behind another NAT probes none.
TEST(SdkLanPaths, SameNetworkDetection) {
    lnsdk::MeshPeer peer;
    peer.endpoint = "203.0.113.7:50001";
    peer.local_endpoints = {"192.168.1.30:50001", "10.20.0.5:50001"};
    const std::vector<lnsdk::InterfaceAddress> own = {itf("en0", "192.168.1.20", 24)};

    // Same NAT, no LAN address of its own.
    EXPECT_EQ(lnsdk::lan_probe_targets(peer, "203.0.113.7:41000", {}), peer.local_endpoints);
    // Another NAT, but a shared subnet.
    EXPECT_EQ(lnsdk::lan_probe_targets(peer, "198.51.100.1:41000", own), peer.local_endpoints);
    // Another NAT and no shared subnet: two subnets of one routed site.
    EXPECT_EQ(lnsdk::lan_probe_targets(peer, "198.51.100.1:41000",
                                       {itf("en0", "192.168.2.20", 24)}),
              peer.local_endpoints);
    // No reflexive address yet, but a LAN address of its own.
    EXPECT_EQ(lnsdk::lan_probe_targets(peer, "", {itf("en0", "172.16.0.2", 16)}),
              peer.local_endpoints);
    // No usable physical address and another NAT: nothing probed.
    EXPECT_TRUE(lnsdk::lan_probe_targets(peer, "198.51.100.1:41000", {}).empty());
    EXPECT_TRUE(lnsdk::lan_probe_targets(peer, "", {}).empty());
    // A peer without LAN endpoints has nothing to probe.
    peer.local_endpoints.clear();
    EXPECT_TRUE(lnsdk::lan_probe_targets(peer, "203.0.113.7:41000", own).empty());
}

// A phone on LTE has only cellular and VPN interfaces. usable_lan_interfaces
// keeps none of them, so no probe leaves the cellular link toward a peer's
// private addresses; the same NAT is the only exception.
TEST(SdkLanPaths, CellularOnlyDeviceProbesNoLanEndpoint) {
    lnsdk::MeshPeer peer;
    peer.endpoint = "203.0.113.7:50001";
    peer.local_endpoints = {"192.168.1.30:50001", "10.20.0.5:50001"};

    const std::vector<lnsdk::InterfaceAddress> cellular = {
        itf("rmnet0", "10.144.21.9", 29),
        itf("pdp_ip0", "10.33.7.2", 32),
        itf("utun2", "10.64.0.9", 32),
    };
    lnsdk::LocalEndpointRules rules = mesh_rules();
    rules.reflexive = "198.51.100.1:41000";
    const auto own_lan = lnsdk::usable_lan_interfaces(cellular, rules);
    ASSERT_TRUE(own_lan.empty());
    EXPECT_TRUE(lnsdk::lan_probe_targets(peer, rules.reflexive, own_lan).empty());

    // The peer sits behind the same carrier NAT: its LAN endpoints are probed.
    EXPECT_EQ(lnsdk::lan_probe_targets(peer, "203.0.113.7:41000", own_lan),
              peer.local_endpoints);
    // Wi-Fi comes up: the device has a LAN address and probes them.
    auto with_wifi = cellular;
    with_wifi.push_back(itf("wlan0", "172.16.4.8", 20));
    EXPECT_EQ(lnsdk::lan_probe_targets(peer, rules.reflexive,
                                       lnsdk::usable_lan_interfaces(with_wifi, rules)),
              peer.local_endpoints);
}

// The host's own interface list: the call works and its entries parse. The
// contents depend on the machine, so only the shape is checked.
TEST(SdkLanPaths, HostInterfacesAreListed) {
    const auto host = lnsdk::list_interface_addresses();
    for (const auto& a : host) {
        EXPECT_FALSE(a.address.empty());
        EXPECT_LE(a.prefix_len, 32);
    }
    lnsdk::LocalEndpointRules rules;
    rules.allow_loopback = true;
    const auto with_loopback = lnsdk::select_local_endpoints(host, 9, rules);
    EXPECT_LE(with_loopback.size(), lnsdk::kMaxLocalEndpoints);
}

// A peer with LAN endpoints gets no relay before the LAN window, also when
// it has no direct endpoint or a renewal skipped the direct grace period. A
// peer without LAN endpoints does not wait for the window.
TEST(SdkLanPaths, TheRelayWaitsForTheLanWindowOnlyForLanPeers) {
    using F = lnsdk::RelayFallback;
    const F::Timing t;
    const int64_t now = 1'000'000;
    const auto lan = t.lan_grace;
    EXPECT_EQ(lan, lnsdk::kLanAnswerWindow);
    // LAN only: wait for the window, then relay.
    EXPECT_FALSE(F::relay_needed(false, 0, now, 0ms, true, t, true, 0ms));
    EXPECT_FALSE(F::relay_needed(false, 0, now, t.direct_grace, true, t, true, lan - 1ms));
    EXPECT_TRUE(F::relay_needed(false, 0, now, t.direct_grace, true, t, true, lan));
    // LAN and a listed endpoint: the longer of the two waits.
    EXPECT_FALSE(F::relay_needed(true, 0, now, 1s, true, t, true, lan));
    EXPECT_TRUE(F::relay_needed(true, 0, now, t.direct_grace, true, t, true, lan));
    EXPECT_FALSE(F::relay_needed(true, 0, now, t.direct_grace, true, t, true, 0ms));
    // Another network: no LAN endpoints, no wait.
    EXPECT_TRUE(F::relay_needed(false, 0, now, 0ms, true, t, false, 0ms));
    // A fresh handshake or no prefer_direct decides as before.
    EXPECT_FALSE(F::relay_needed(false, now - 5, now, 0ms, true, t, true, lan));
    EXPECT_TRUE(F::relay_needed(false, 0, now, 0ms, false, t, true, 0ms));
}

// The probe targets: LAN endpoints first, then the listed endpoint, each once.
TEST(SdkLanPaths, ProbeTargetsPutTheLanFirst) {
    lnsdk::MeshPeer peer;
    EXPECT_TRUE(lnsdk::HolePuncher::probe_targets(peer).empty());
    peer.endpoint = "203.0.113.7:5000";
    EXPECT_EQ(lnsdk::HolePuncher::probe_targets(peer),
              std::vector<std::string>{"203.0.113.7:5000"});
    peer.local_endpoints = {"192.168.1.30:5000", "10.0.0.4:5000", "192.168.1.30:5000"};
    EXPECT_EQ(lnsdk::HolePuncher::probe_targets(peer),
              (std::vector<std::string>{"192.168.1.30:5000", "10.0.0.4:5000",
                                        "203.0.113.7:5000"}));
    peer.endpoint.clear();
    EXPECT_EQ(lnsdk::HolePuncher::probe_targets(peer),
              (std::vector<std::string>{"192.168.1.30:5000", "10.0.0.4:5000"}));
}

TEST(SdkLanPaths, APeerThatLeavesTheLanIsProbedAgain) {
    using lnsdk::MeshPeer;
    using lnsdk::peer_path_change;
    MeshPeer old;
    old.endpoint = "203.0.113.7:4000";
    old.local_endpoints = {"192.168.1.20:4000"};
    old.is_online = true;
    old.server_online = true;

    MeshPeer now = old;
    EXPECT_EQ(peer_path_change(old, now), nullptr);

    // Wi-Fi to mobile data: the server keeps the endpoint, the LAN list is empty.
    now.local_endpoints.clear();
    EXPECT_STREQ(peer_path_change(old, now), "left the LAN");

    // It stays away: the next refresh compares two empty lists.
    EXPECT_EQ(peer_path_change(now, now), nullptr);

    // Back on the Wi-Fi, or on another one.
    EXPECT_STREQ(peer_path_change(now, old), "lists new LAN endpoints");

    MeshPeer moved = old;
    moved.endpoint = "203.0.113.9:4000";
    EXPECT_STREQ(peer_path_change(old, moved), "lists a new endpoint");

    MeshPeer away = old;
    away.is_online = false;
    away.server_online = false;
    MeshPeer back = away;
    back.server_online = true;
    EXPECT_STREQ(peer_path_change(away, back), "is back online at the server");
}

TEST(SdkLanPaths, PeerPathNamesTheRoute) {
    lnsdk::MeshPeer peer;
    peer.local_endpoints = {"192.168.1.30:5000"};
    // No session yet.
    EXPECT_EQ(lnsdk::peer_path(peer, "192.168.1.30:5000", "", true), "");
    peer.last_handshake = 100;
    EXPECT_EQ(lnsdk::peer_path(peer, "192.168.1.30:5000", "", true), "lan");
    EXPECT_EQ(lnsdk::peer_path(peer, "203.0.113.7:5000", "", true), "direct");
    EXPECT_EQ(lnsdk::peer_path(peer, "", "", true), "");
    // A silent path is no path; a relay is a relay.
    EXPECT_EQ(lnsdk::peer_path(peer, "192.168.1.30:5000", "", false), "");
    EXPECT_EQ(lnsdk::peer_path(peer, "", "198.51.100.2:9103", false), "relay");

    EXPECT_TRUE(lnsdk::lan_path_lost("lan", ""));
    EXPECT_FALSE(lnsdk::lan_path_lost("lan", "lan"));
    EXPECT_FALSE(lnsdk::lan_path_lost("lan", "direct"));
    EXPECT_FALSE(lnsdk::lan_path_lost("direct", ""));
    EXPECT_FALSE(lnsdk::lan_path_lost("", ""));
}

// A captured /proc/net/route table: two default routes (the lower metric
// wins whatever its position), a 10.0.0.0/8 route, and the subnet route.
// Addresses are little-endian hex: 0101A8C0 is 192.168.1.1.
TEST(SdkLanPaths, ProcNetRouteDefaultWithTheLowestMetric) {
    const std::string table =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eth0\t0000000A\t00000000\t0001\t0\t0\t600\t000000FF\t0\t0\t0\n"
        "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
    const std::vector<lnsdk::InterfaceAddress> host = {itf("eth0", "10.0.0.5", 8),
                                                       itf("wlan0", "192.168.1.20")};
    const auto route = lnsdk::parse_proc_net_route(table, host);
    ASSERT_TRUE(route);
    EXPECT_EQ(route->gateway, "192.168.1.1");
    EXPECT_EQ(route->local_address, "192.168.1.20");
    EXPECT_EQ(route->interface_name, "wlan0");

    // The route's interface is not in the list: the gateway is known but
    // the local address is not.
    const auto unlisted = lnsdk::parse_proc_net_route(table, {itf("eth0", "10.0.0.5", 8)});
    ASSERT_TRUE(unlisted);
    EXPECT_EQ(unlisted->gateway, "192.168.1.1");
    EXPECT_TRUE(unlisted->local_address.empty());
}

TEST(SdkLanPaths, ProcNetRouteWithoutADefaultRoute) {
    const std::string table =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        // A default route that is down, and one without RTF_GATEWAY.
        "wlan0\t00000000\t0101A8C0\t0002\t0\t0\t100\t00000000\t0\t0\t0\n"
        "wlan0\t00000000\t0101A8C0\t0001\t0\t0\t100\t00000000\t0\t0\t0\n";
    EXPECT_FALSE(lnsdk::parse_proc_net_route(table, {itf("wlan0", "192.168.1.20")}));
    EXPECT_FALSE(lnsdk::parse_proc_net_route("", {}));
    EXPECT_FALSE(lnsdk::parse_proc_net_route("Iface\tDestination\n", {}));
}

TEST(SdkLanPaths, ProcNetRouteMalformedTableParsesToNothing) {
    const std::string table =
        "Iface\tDestination\n"
        "wlan0\n"
        "wlan0\t00000000\n"
        "wlan0\t00000000\t0101A8C0\n"
        "wlan0\t00000000\tZZZZZZZZ\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "wlan0\t00000000\t0101A8C\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "wlan0\t00000000\t0101A8C0\tnothex\t0\t0\t100\t00000000\t0\t0\t0\n"
        "wlan0\t00000000\t0101A8C0\t0003\t0\t0\tnotanumber\t00000000\t0\t0\t0\n"
        "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t-1\t00000000\t0\t0\t0\n"
        "\t\t\t\n"
        "\x01\x02\xff garbage \r\n";
    std::optional<lnsdk::GatewayRoute> route;
    EXPECT_NO_THROW(route = lnsdk::parse_proc_net_route(table, {itf("wlan0", "192.168.1.20")}));
    EXPECT_FALSE(route);
}

TEST(SdkLanPaths, GatewayMustBePrivateOrLinkLocal) {
    for (const char* gateway : {"192.168.1.1", "10.0.0.1", "172.16.0.1", "169.254.1.1"}) {
        EXPECT_TRUE(lnsdk::gateway_address_usable(gateway)) << gateway;
    }
    for (const char* gateway : {"8.8.8.8", "127.0.0.1", "0.0.0.0", "", "garbage", "192.168.1",
                                "192.168.1.1:1", "192.168.1.0/24", "::1"}) {
        EXPECT_FALSE(lnsdk::gateway_address_usable(gateway)) << gateway;
    }
}

// The host's own default gateway: none, or a usable router reached from a
// known local address. The value depends on the machine, so it is printed.
TEST(SdkLanPaths, HostDefaultGatewayIsUsableOrAbsent) {
    std::optional<lnsdk::GatewayRoute> route;
    ASSERT_NO_THROW(route = lnsdk::default_gateway_ipv4());
    if (!route) {
        std::cout << "default_gateway_ipv4: none\n";
        return;
    }
    std::cout << "default_gateway_ipv4: " << route->gateway << " from " << route->local_address
              << " on \"" << route->interface_name << "\"\n";
    EXPECT_TRUE(lnsdk::gateway_address_usable(route->gateway));
    EXPECT_FALSE(route->local_address.empty());
    EXPECT_NE(route->local_address, route->gateway);
    bool listed = false;
    for (const auto& a : lnsdk::list_interface_addresses()) {
        listed = listed || a.address == route->local_address;
    }
    EXPECT_TRUE(listed) << route->local_address;
}

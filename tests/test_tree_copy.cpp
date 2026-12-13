// The time a new Tier 1 member needs to copy the tree log, with a log of the
// size the live network had on 13 December 2026: 28,043 blocks, four full
// servers, 7 ms to verify and store one block.

#include <LemonadeNexus/Sync/CatchUpPump.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

using nexus::sync::CatchUpPump;

namespace {

constexpr uint64_t kBlocks = 28'043;
constexpr uint64_t kApplyMs = 7;
constexpr uint64_t kLatencyMs = 20;
constexpr uint64_t kPerAnswer = 16;
constexpr uint64_t kHeldAhead = 64;  // kMaxReplicaHeldEntries

struct Server {
    uint64_t blocks = kBlocks;
    uint64_t min_interval_ms = 100;
    bool silent = false;
    uint64_t last_served_ms = 0;
    bool served = false;
};

struct Arrival {
    uint64_t at_ms;
    std::string from;
    uint64_t height;
};

/// Copies the log with the pump and returns the seconds it took; 0 when it is
/// not done after six hours.
double copy(std::map<std::string, Server> servers, uint64_t start_height = 0,
            uint64_t lose_every = 0) {
    CatchUpPump pump;
    for (const auto& [name, s] : servers) pump.note_peer(name, s.blocks);
    uint64_t head = start_height;
    uint64_t busy_until = 0;
    uint64_t sent = 0;
    std::set<uint64_t> held;
    std::vector<Arrival> wire;
    const uint64_t target = kBlocks;
    for (uint64_t now = 0; now < 6ull * 3600 * 1000; now += 10) {
        for (const auto& ask : pump.plan(head, now)) {
            Server& s = servers.at(ask.peer);
            if (s.silent || (s.served && now - s.last_served_ms < s.min_interval_ms)) continue;
            s.served = true;
            s.last_served_ms = now;
            for (uint64_t h = ask.since + 1; h <= std::min(ask.since + kPerAnswer, s.blocks); ++h) {
                if (lose_every != 0 && ++sent % lose_every == 0) continue;
                wire.push_back({now + kLatencyMs, ask.peer, h});
            }
        }
        for (const auto& a : wire) {
            if (a.at_ms > now) continue;
            pump.note_entry(a.from, a.height, now);
            if (a.height > head && a.height - head <= kHeldAhead) held.insert(a.height);
        }
        std::erase_if(wire, [&](const Arrival& a) { return a.at_ms <= now; });
        busy_until = std::max(busy_until, now);
        while (busy_until < now + 10 && held.erase(head + 1) > 0) {
            ++head;
            busy_until += kApplyMs;
        }
        std::erase_if(held, [&](uint64_t h) { return h <= head; });
        if (head >= target) return static_cast<double>(now) / 1000;
    }
    return 0;
}

std::map<std::string, Server> four(Server s) { return {{"a", s}, {"b", s}, {"c", s}, {"d", s}}; }

}  // namespace

TEST(TreeCopy, AFullLogArrivesInMinutes) {
    const double s = copy(four({}));
    std::cout << "[measured] new servers: " << s << " s" << std::endl;
    EXPECT_GT(s, 0);
    EXPECT_LT(s, 300);
}

TEST(TreeCopy, ServersOfTheOlderReleaseAnswerOncePerFiveSeconds) {
    const double s = copy(four({.min_interval_ms = 5000}));
    std::cout << "[measured] older servers: " << s << " s" << std::endl;
    EXPECT_GT(s, 0);
    EXPECT_LT(s, 3600);
}

TEST(TreeCopy, OneServerThatAnswersIsEnough) {
    auto servers = four({.silent = true});
    servers.at("c").silent = false;
    const double s = copy(servers);
    std::cout << "[measured] one answering server: " << s << " s" << std::endl;
    EXPECT_GT(s, 0);
    EXPECT_LT(s, 600);
}

TEST(TreeCopy, LostEntriesAreAskedForAgain) {
    const double s = copy(four({}), 0, 50);
    std::cout << "[measured] one entry of 50 lost: " << s << " s" << std::endl;
    EXPECT_GT(s, 0);
    EXPECT_LT(s, 1200);
}

TEST(TreeCopy, AServerThatKeptItsCopyNeedsOnlyTheRest) {
    const double s = copy(four({}), kBlocks - 60);
    std::cout << "[measured] an hour behind: " << s << " s" << std::endl;
    EXPECT_GT(s, 0);
    EXPECT_LT(s, 5);
}

TEST(TreeCopy, PartsDoNotOverlapAndStayWithinTheHeldWindow) {
    CatchUpPump pump;
    for (const char* name : {"a", "b", "c", "d"}) pump.note_peer(name, 1000);
    const auto asks = pump.plan(100, 0);
    ASSERT_EQ(asks.size(), 3u);
    EXPECT_EQ(asks[0].since, 100u);
    EXPECT_EQ(asks[1].since, 116u);
    EXPECT_EQ(asks[2].since, 132u);
    EXPECT_TRUE(pump.plan(100, 10).empty());
}

TEST(TreeCopy, OneLyingServerCannotRaiseTheCommonHeight) {
    CatchUpPump pump;
    pump.note_peer("liar", 1'000'000);
    EXPECT_EQ(pump.common_height(1), 0u);
    pump.note_peer("a", 500);
    pump.note_peer("b", 499);
    EXPECT_EQ(pump.common_height(1), 500u);
    EXPECT_EQ(pump.peers_at(500), 2u);
    pump.keep_peers({"a", "b"});
    EXPECT_EQ(pump.common_height(1), 499u);
}

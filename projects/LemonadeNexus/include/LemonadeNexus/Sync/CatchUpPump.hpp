#pragma once

/// Pulls one ordered stream from several peers at once.
///
/// A peer answers a request with at most `window` entries after a height. The
/// pump keeps one request open per peer, gives each peer another part of the
/// range above the local head, and asks again as soon as a part arrived, so a
/// long copy waits for the network and not for the next digest. A peer that
/// does not answer gets its part taken away and is left alone for a while: an
/// older release answers one request per five seconds and drops the others.
///
/// The pump decides only whom to ask. What arrives is verified elsewhere.
/// Not thread-safe.

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace nexus::sync {

struct CatchUpPumpConfig {
    /// Entries one answer carries.
    uint64_t window = 16;
    /// Entries asked for above the head. The receiver holds no more than that.
    uint64_t max_ahead = 48;
    uint64_t answer_timeout_ms = 1500;
    /// An answer that began and then stopped for this long lost an entry.
    uint64_t gap_timeout_ms = 200;
    /// A peer drops a request that follows the last one sooner than this.
    uint64_t min_spacing_ms = 120;
    /// Doubles with every silent answer in a row, up to the maximum.
    uint64_t silent_peer_pause_ms = 5200;
    uint64_t max_peer_pause_ms = 60'000;
};

class CatchUpPump {
public:
    struct Ask {
        std::string peer;
        uint64_t since = 0;
        friend bool operator==(const Ask&, const Ask&) = default;
    };

    explicit CatchUpPump(CatchUpPumpConfig config = {}) : config_(config) {}

    /// `peer` says its stream ends at `height`.
    void note_peer(const std::string& peer, uint64_t height);
    /// Forgets every peer that is not in `current`.
    void keep_peers(const std::set<std::string>& current);
    /// Entry `height` arrived from `peer`.
    void note_entry(const std::string& peer, uint64_t height, uint64_t now_ms);
    /// The requests to send now. `head` is the last applied height.
    [[nodiscard]] std::vector<Ask> plan(uint64_t head, uint64_t now_ms);

    /// The height that at least `faults` + 1 peers reach, so `faults` lying
    /// peers cannot raise it. 0 while fewer peers are known.
    [[nodiscard]] uint64_t common_height(std::size_t faults) const;
    /// How many peers reach `height`.
    [[nodiscard]] std::size_t peers_at(uint64_t height) const;

    void clear() { peers_.clear(); }

private:
    struct Peer {
        uint64_t height = 0;
        bool open = false;
        uint64_t since = 0;
        uint64_t last = 0;
        uint64_t sent_ms = 0;
        uint64_t heard_ms = 0;
        uint64_t not_before_ms = 0;
        uint64_t pause_ms = 0;
    };
    CatchUpPumpConfig config_;
    std::map<std::string, Peer> peers_;
};

}  // namespace nexus::sync

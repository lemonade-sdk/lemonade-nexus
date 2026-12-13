#include <LemonadeNexus/Sync/CatchUpPump.hpp>

#include <algorithm>
#include <functional>

namespace nexus::sync {

void CatchUpPump::note_peer(const std::string& peer, uint64_t height) {
    peers_[peer].height = height;
}

void CatchUpPump::keep_peers(const std::set<std::string>& current) {
    std::erase_if(peers_, [&](const auto& kv) { return !current.contains(kv.first); });
}

void CatchUpPump::note_entry(const std::string& peer, uint64_t height, uint64_t now_ms) {
    const auto it = peers_.find(peer);
    if (it == peers_.end()) return;
    Peer& p = it->second;
    p.height = std::max(p.height, height);
    if (!p.open) return;
    if (height <= p.since || height > p.since + config_.window) return;
    p.last = std::max(p.last, height);
    p.heard_ms = now_ms;
    p.pause_ms = 0;
    if (p.last >= std::min(p.since + config_.window, p.height)) p.open = false;
}

std::vector<CatchUpPump::Ask> CatchUpPump::plan(uint64_t head, uint64_t now_ms) {
    std::set<uint64_t> taken;
    for (auto& [name, p] : peers_) {
        if (!p.open) continue;
        if (p.last == 0 && now_ms - p.sent_ms >= config_.answer_timeout_ms) {
            p.open = false;
            p.pause_ms = std::clamp(p.pause_ms * 2, config_.silent_peer_pause_ms,
                                    config_.max_peer_pause_ms);
            p.not_before_ms = p.sent_ms + p.pause_ms;
        } else if (p.last != 0 && now_ms - p.heard_ms >= config_.gap_timeout_ms) {
            p.open = false;
        } else if (p.since + config_.window > head) {
            taken.insert(p.since);
        } else {
            p.open = false;
        }
    }
    std::vector<Ask> out;
    for (auto& [name, p] : peers_) {
        if (p.open || p.height <= head || now_ms < p.not_before_ms) continue;
        // Parts start at the head. One that an open request overlaps is left
        // to that request.
        uint64_t since = head;
        while (since < p.height && since + config_.window <= head + config_.max_ahead) {
            const bool overlaps = std::any_of(taken.begin(), taken.end(), [&](uint64_t t) {
                return since < t + config_.window && t < since + config_.window;
            });
            if (!overlaps) break;
            ++since;
        }
        if (since >= p.height || since + config_.window > head + config_.max_ahead) continue;
        p.open = true;
        p.since = since;
        p.last = 0;
        p.sent_ms = now_ms;
        p.not_before_ms = now_ms + config_.min_spacing_ms;
        taken.insert(since);
        out.push_back({name, since});
    }
    return out;
}

uint64_t CatchUpPump::common_height(std::size_t faults) const {
    if (peers_.size() <= faults) return 0;
    std::vector<uint64_t> heights;
    heights.reserve(peers_.size());
    for (const auto& [name, p] : peers_) heights.push_back(p.height);
    std::sort(heights.begin(), heights.end(), std::greater<>());
    return heights[faults];
}

std::size_t CatchUpPump::peers_at(uint64_t height) const {
    return static_cast<std::size_t>(std::count_if(
        peers_.begin(), peers_.end(), [&](const auto& kv) { return kv.second.height >= height; }));
}

}  // namespace nexus::sync

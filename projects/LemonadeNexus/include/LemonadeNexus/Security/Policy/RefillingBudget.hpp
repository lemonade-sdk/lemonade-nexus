#pragma once

#include <algorithm>
#include <cstdint>

namespace nexus::security {

/// Counts spent units of a limit. A spent unit returns after each refill
/// interval, so the limit is a rate and not a total. Not thread-safe.
class RefillingBudget {
public:
    /// The units still spent at `now_ms`. `now_ms` is a steady clock in
    /// milliseconds, the same clock for every call. `refill_ms` is the time
    /// after which one unit returns and must not be zero.
    [[nodiscard]] uint32_t spent(uint64_t now_ms, uint64_t refill_ms) {
        if (spent_ != 0 && now_ms > since_ms_) {
            const uint64_t returned = (now_ms - since_ms_) / refill_ms;
            since_ms_ += returned * refill_ms;
            spent_ -= static_cast<uint32_t>(std::min<uint64_t>(returned, spent_));
        }
        if (spent_ == 0) {
            since_ms_ = now_ms;
        }
        return spent_;
    }

    /// Spends one unit. Call spent() first and compare it with the limit.
    void spend() { ++spent_; }

private:
    uint32_t spent_ = 0;
    uint64_t since_ms_ = 0;
};

}  // namespace nexus::security

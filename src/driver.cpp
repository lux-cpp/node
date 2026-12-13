// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/driver.hpp"

#include "lux/node/mesh_vote_transport.hpp"

#include <algorithm>
#include <thread>

namespace lux::node {

Driver::Driver(Engine& engine, Node2Host& host, std::uint32_t index, std::uint32_t n,
               int deadline_ms, Hooks hooks)
    : engine_(engine), host_(host), index_(index), n_(n), deadline_ms_(deadline_ms),
      // A quarter of a round at each end: far wider than the clock difference
      // between seats on one network, and it leaves half of every round to build.
      edge_ns_(std::int64_t(deadline_ms) * 1'000'000 / 4), hooks_(std::move(hooks)) {
    if (!hooks_.now)
        hooks_.now = [] {
            return std::chrono::duration_cast<std::chrono::nanoseconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        };
}

void Driver::offer(std::vector<std::uint8_t> bytes) { offered_.push_back(std::move(bytes)); }

std::uint64_t Driver::round(std::int64_t parent_time, std::int64_t now, int deadline_ms) noexcept {
    const std::int64_t d = std::int64_t(deadline_ms) * 1'000'000;
    if (d <= 0 || now <= parent_time) return 0;
    return std::uint64_t((now - parent_time) / d);
}

void Driver::absorb(std::uint64_t h) {
    std::vector<std::vector<std::uint8_t>> in;
    in.swap(offered_);
    for (auto& b : in) {
        if (!held_.empty()) break;  // the first block for h is the one held
        if (engine_.peek(b) == h) {
            held_  = std::move(b);
            built_ = false;
        }
    }
}

Driver::Outcome Driver::height(std::chrono::milliseconds wait) {
    Outcome             out;
    const std::uint64_t h = engine_.height() + 1;
    if (held_h_ != h) {
        held_.clear();
        built_  = false;
        tried_  = ~0ull;
        held_h_ = h;
    }
    std::int64_t parent_time = 0;
    if (const auto tip = engine_.vm().get(engine_.vm().last_accepted())) parent_time = tip->time();

    const auto until = std::chrono::steady_clock::now() + wait;
    const std::int64_t d = std::int64_t(deadline_ms_) * 1'000'000;
    while (std::chrono::steady_clock::now() < until) {
        if (hooks_.stop && hooks_.stop()) return out;
        if (hooks_.between) hooks_.between();
        if (engine_.height() >= h) { out.advanced = true; return out; }
        absorb(h);

        const std::int64_t  now = hooks_.now();
        const std::uint64_t r   = round(parent_time, now, deadline_ms_);
        out.round               = r;

        std::optional<Decided> decided;
        if (!held_.empty()) {
            // Put the held block to a vote once a round, offering it again after
            // the first: a seat that missed it gets it now.
            if (tried_ != r) {
                if (tried_ != ~0ull || !built_) host_.gossip(kBlockMsgType, held_);
                tried_  = r;
                decided = engine_.follow(held_, deadline_ms_);
                if (!decided && hooks_.ask) hooks_.ask();
            }
        } else if (proposer(h, r, n_) == index_) {
            const std::int64_t into = now - parent_time - std::int64_t(r) * d;
            // Round 0 follows no other proposer, so only its end is kept clear.
            // An empty pool builds nothing, and asking costs a call into the
            // chain, so a proposer asks at most every 250 ms.
            const auto t = std::chrono::steady_clock::now();
            if (now > parent_time && (r == 0 || into >= edge_ns_) && into <= d - edge_ns_ &&
                t - last_build_ >= std::chrono::milliseconds(250)) {
                last_build_ = t;
                decided = engine_.propose(
                    [&](std::span<const std::uint8_t> b) {
                        held_.assign(b.begin(), b.end());
                        built_ = true;
                        tried_ = r;
                        host_.gossip(kBlockMsgType, held_);
                    },
                    deadline_ms_);
                if (!decided && !held_.empty() && hooks_.ask) hooks_.ask();
            }
        }
        if (decided) {
            out.decided  = std::move(decided);
            out.advanced = true;
            out.led      = built_;
            held_.clear();
            return out;
        }
        if (engine_.height() >= h) { out.advanced = true; return out; }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return out;
}

}  // namespace lux::node

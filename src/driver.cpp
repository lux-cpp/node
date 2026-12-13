// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/driver.hpp"

#include "lux/node/keccak.hpp"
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
    engine_.drive(hooks_.between);
    if (!hooks_.now)
        hooks_.now = [] {
            return std::chrono::duration_cast<std::chrono::nanoseconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        };
}

std::uint64_t Driver::round(std::int64_t parent_time, std::int64_t now, int deadline_ms) noexcept {
    const std::int64_t d = std::int64_t(deadline_ms) * 1'000'000;
    if (d <= 0 || now <= parent_time) return 0;
    return std::uint64_t((now - parent_time) / d);
}

namespace {
// How far ahead a block may be and still be kept, and how many are kept.
constexpr std::uint64_t kAhead    = 8;
constexpr std::size_t   kMaxLater = 16;
// Blocks kept per sender: an honest seat sends one per height per round.
constexpr std::size_t kPerSeat = 2;
// The sender this node files its own kept blocks under.
constexpr std::uint32_t kSelf = 0xfffffffeu;
// Blocks read per pass (each read executes the block), and blocks judged of no
// use remembered per round by digest, so a flood costs a bounded read rate and
// 32 bytes a block.
constexpr std::size_t kReadsPerPass = 8;
constexpr std::size_t kMaxJudged    = 4096;
}  // namespace

void Driver::offer(std::uint32_t from, std::vector<std::uint8_t> bytes) {
    auto& q = offered_[from];
    if (q.size() >= kPerSeat) q.pop_front();  // the newest is the one that matters
    q.push_back(std::move(bytes));
}

Driver::Digest Driver::digest(std::span<const std::uint8_t> b) {
    Digest d{};
    keccak::shake256(b, d);
    return d;
}

void Driver::absorb(std::uint64_t h) {
    bool        ahead = false;
    std::size_t read  = 0;
    // One block from each sender in turn, until the pass's reads are spent or
    // nothing is left: no sender gets more than its share of the reads.
    for (bool any = true; any && read < kReadsPerPass;) {
        any = false;
        for (auto it = offered_.begin(); it != offered_.end() && read < kReadsPerPass;) {
            if (it->second.empty()) { it = offered_.erase(it); continue; }
            auto b = std::move(it->second.front());
            it->second.pop_front();
            ++it;
            any = true;
            // Seats re-offer what they hold every round, and reading a block is
            // executing it, so a block already judged this round is not read again:
            // the one held, one refused, or one that was of no use.
            if (b == held_) continue;
            const auto key = digest(b);
            if (judged_.count(key)) continue;
            ++read;
            const auto p = engine_.peek(b);
            if (p && p->height > h && p->height <= h + kAhead) {
                ahead = true;
                if (later_.size() < kMaxLater && std::find(later_.begin(), later_.end(), b) == later_.end())
                    later_.push_back(std::move(b));
            } else if (p && p->height == h && p->child && held_.empty()) {
                held_  = std::move(b);
                built_ = false;
                continue;  // held, not judged: it may be refused, then read again next round
            }
            if (judged_.size() < kMaxJudged) judged_.insert(key);
        }
    }
    if (ahead && hooks_.ask) hooks_.ask();
}

void Driver::let_go() {
    judged_.insert(digest(held_));  // refused: not read again this round
    held_.clear();
    built_ = false;
    tried_ = ~0ull;
}

Driver::Outcome Driver::height(std::chrono::milliseconds wait) {
    Outcome             out;
    const std::uint64_t h = engine_.height() + 1;
    if (held_h_ != h) {
        held_.clear();
        judged_.clear();
        built_  = false;
        tried_  = ~0ull;
        held_h_ = h;
        // Blocks kept from when this height was in the future are offers now.
        for (auto& b : later_) offered_[kSelf].push_back(std::move(b));  // ≤ kMaxLater
        later_.clear();
    }

    const auto until = std::chrono::steady_clock::now() + wait;
    const std::int64_t d = std::int64_t(deadline_ms_) * 1'000'000;
    std::optional<std::int64_t> parent_time;
    while (std::chrono::steady_clock::now() < until) {
        if (hooks_.stop && hooks_.stop()) return out;
        if (hooks_.between) hooks_.between();
        if (engine_.height() >= h) { out.advanced = true; return out; }
        // No tip to read is no round to read: wait for the chain, never guess.
        if (!parent_time) parent_time = engine_.tip_time();
        if (!parent_time) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        const std::int64_t  now = hooks_.now();
        const std::uint64_t r   = round(*parent_time, now, deadline_ms_);
        out.round               = r;
        // A refusal can be the chain's link failing rather than its verdict, so
        // what was judged lasts a round: it is read once more in the next.
        if (r != judged_r_) {
            judged_.clear();
            judged_r_ = r;
        }
        absorb(h);

        std::optional<Decided> decided;
        if (!held_.empty()) {
            // Put the held block to a vote once a round, offering it again after
            // the first: a seat that missed it gets it now.
            if (tried_ != r) {
                if (tried_ != ~0ull || !built_) host_.gossip(kBlockMsgType, held_);
                tried_  = r;
                bool refused = false;
                decided = engine_.follow(held_, deadline_ms_, &refused);
                if (refused) let_go();
                else if (!decided && hooks_.ask) hooks_.ask();
            }
        } else if (proposer(h, r, n_) == index_) {
            // A block for a later height proves nothing — any seat can make one —
            // so it only makes this seat ask; it never stops it building. A
            // stale block built here loses, and is rejected when the seat
            // catches up (Engine::drive).
            const std::int64_t into = now - *parent_time - std::int64_t(r) * d;
            // Round 0 follows no other proposer, so only its end is kept clear.
            // An empty pool builds nothing, and asking costs a call into the
            // chain, so a proposer asks at most every 250 ms.
            const auto t = std::chrono::steady_clock::now();
            if (now > *parent_time && (r == 0 || into >= edge_ns_) && into <= d - edge_ns_ &&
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
        } else if (const auto t = std::chrono::steady_clock::now();
                   t - asked_at_ >= std::chrono::milliseconds(500)) {
            // Holding nothing and not building: perhaps the committee is ahead
            // and idle, and nothing will arrive unasked. Twice a second — a seat
            // that just returned may ask before its peers have re-linked, and a
            // round is too long to wait for the second try.
            asked_at_ = t;
            if (hooks_.ask) hooks_.ask();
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

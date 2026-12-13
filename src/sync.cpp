// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/sync.hpp"

#include "lux/node/mesh_vote_transport.hpp"

namespace lux::node {

namespace {

// Bounds on what peers can make this node hold between two serve() calls.
constexpr std::size_t kMaxQueued = 64;
// Distinct blocks for one height: an honest committee gives one, so this only
// caps what faulty seats can make this node remember.
constexpr std::size_t kMaxOffers = 16;

std::vector<std::uint8_t> u64(std::uint64_t v) {
    std::vector<std::uint8_t> b(8);
    for (int i = 0; i < 8; ++i) b[std::size_t(i)] = std::uint8_t(v >> (8 * i));
    return b;
}

std::uint64_t read_u64(const std::vector<std::uint8_t>& b) {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | b[std::size_t(i)];
    return v;
}

}  // namespace

Sync::Sync(Engine& engine, Node2Host& host, std::uint32_t n,
           std::function<void(std::uint64_t, std::size_t)> took)
    : engine_(engine), host_(host), faulty_((std::size_t(n) - 1) / 3), took_(std::move(took)) {
    host_.on(kSyncAskMsgType, [this](std::uint32_t seat, const std::vector<std::uint8_t>& p) {
        if (p.size() == 8 && asked_.size() < kMaxQueued) asked_.emplace_back(seat, read_u64(p));
    });
    host_.on(kSyncGiveMsgType, [this](std::uint32_t seat, const std::vector<std::uint8_t>& p) {
        if (p.size() > 8 && read_u64(p) == engine_.height() + 1 && given_.size() < kMaxQueued)
            given_.emplace_back(seat, std::vector<std::uint8_t>(p.begin() + 8, p.end()));
    });
}

void Sync::ask() {
    const std::uint64_t h = engine_.height() + 1;
    const auto          t = std::chrono::steady_clock::now();
    if (h == asked_h_ && t - asked_at_ < std::chrono::milliseconds(250)) return;
    asked_h_  = h;
    asked_at_ = t;
    host_.gossip(kSyncAskMsgType, u64(h));
}

void Sync::serve() {
    std::vector<std::pair<std::uint32_t, std::uint64_t>>             a;
    std::vector<std::pair<std::uint32_t, std::vector<std::uint8_t>>> g;
    a.swap(asked_);
    g.swap(given_);
    for (const auto& [seat, h] : a) {
        if (h == 0 || h > engine_.height()) continue;
        const auto blk = engine_.at(h);
        if (!blk) continue;
        auto       out = u64(h);
        const auto b   = blk->bytes();
        out.insert(out.end(), b.begin(), b.end());
        if (out.size() <= kMaxMeshFrame) (void)host_.send(seat, kSyncGiveMsgType, out);
    }
    for (auto& [seat, bytes] : g) {
        const std::uint64_t h = engine_.height() + 1;
        if (offers_h_ != h) {
            offers_.clear();
            offers_h_ = h;
        }
        auto it = offers_.find(bytes);
        if (it == offers_.end()) {
            if (offers_.size() >= kMaxOffers) continue;
            it = offers_.emplace(std::move(bytes), std::set<std::uint32_t>{}).first;
        }
        it->second.insert(seat);
        if (it->second.size() <= faulty_) continue;
        const std::size_t seats = it->second.size();
        if (!engine_.adopt(it->first)) {
            offers_.erase(it);
            continue;
        }
        if (took_) took_(engine_.height(), seats);
        ask();  // the next one, if the committee is further still
        break;  // what else was given named the height just taken
    }
}

}  // namespace lux::node

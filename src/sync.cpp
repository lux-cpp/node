// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/sync.hpp"

#include "lux/node/cert_codec.hpp"
#include "lux/node/mesh_vote_transport.hpp"

#include <span>

namespace lux::node {

namespace {

std::vector<std::uint8_t> u64_le(std::uint64_t v) {
    std::vector<std::uint8_t> b(8);
    for (int i = 0; i < 8; ++i) b[std::size_t(i)] = std::uint8_t(v >> (8 * i));
    return b;
}

void put_u32_le(std::vector<std::uint8_t>& out, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(std::uint8_t(v >> (8 * i)));
}

std::uint32_t read_u32_le(const std::uint8_t* b) {
    std::uint32_t v = 0;
    for (int i = 3; i >= 0; --i) v = (v << 8) | b[std::size_t(i)];
    return v;
}

std::uint64_t read_u64_le(const std::vector<std::uint8_t>& b) {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | b[std::size_t(i)];
    return v;
}

}  // namespace

Sync::Sync(Engine& engine, Node2Host& host, std::uint32_t /*n*/,
           std::function<void(std::uint64_t, std::size_t)> took)
    : engine_(engine), host_(host), took_(std::move(took)) {
    // One ask per seat between passes — its latest. Answering costs a read of
    // the chain and a block+cert on the wire, so a seat cannot buy more of
    // either by asking faster.
    host_.on(kSyncAskMsgType, [this](std::uint32_t seat, const std::vector<std::uint8_t>& p) {
        if (p.size() == 8) asked_[seat] = read_u64_le(p);
    });
    host_.on(kSyncGiveMsgType, [this](std::uint32_t seat, const std::vector<std::uint8_t>& p) {
        // Likewise one give per seat between passes, its latest, for the next
        // height this node needs.
        if (p.size() > 8 && read_u64_le(p) == engine_.height() + 1)
            given_[seat] = std::vector<std::uint8_t>(p.begin() + 8, p.end());
    });
}

void Sync::ask() {
    const std::uint64_t h = engine_.height() + 1;
    const auto          t = std::chrono::steady_clock::now();
    if (h == asked_h_ && t - asked_at_ < std::chrono::milliseconds(250)) return;
    asked_h_  = h;
    asked_at_ = t;
    host_.gossip(kSyncAskMsgType, u64_le(h));
}

void Sync::serve() {
    std::map<std::uint32_t, std::uint64_t>             a;
    std::map<std::uint32_t, std::vector<std::uint8_t>> g;
    a.swap(asked_);
    g.swap(given_);

    for (const auto& [seat, h] : a) {
        if (h == 0 || h > engine_.height()) continue;
        const auto blk  = engine_.at(h);
        const auto cert = engine_.cert_at(h);
        // Never serve a height without its verifying Quasar QuorumCert.
        if (!blk || !cert) continue;
        const auto cert_bytes = encode_quorum_cert(*cert);
        const auto blk_bytes  = blk->bytes();
        auto       out        = u64_le(h);
        out.reserve(8 + 4 + cert_bytes.size() + blk_bytes.size());
        put_u32_le(out, static_cast<std::uint32_t>(cert_bytes.size()));
        out.insert(out.end(), cert_bytes.begin(), cert_bytes.end());
        out.insert(out.end(), blk_bytes.begin(), blk_bytes.end());
        if (out.size() <= kMaxMeshFrame) (void)host_.send(seat, kSyncGiveMsgType, out);
    }

    for (const auto& [seat, payload] : g) {
        (void)seat;
        const std::uint64_t h = engine_.height() + 1;
        // Payload layout: cert_len(u32 LE) || cert_bytes(cert_len) || block_bytes(non-empty).
        if (payload.size() <= 4) {
            ++rejected_;
            continue;
        }
        const std::uint32_t cert_len = read_u32_le(payload.data());
        if (cert_len == 0 || cert_len >= payload.size() - 4) {
            ++rejected_;
            continue;
        }

        const std::span<const std::uint8_t> cert_span(payload.data() + 4, cert_len);
        const std::span<const std::uint8_t> block_span(payload.data() + 4 + cert_len,
                                                       payload.size() - 4 - cert_len);

        const auto cert = decode_quorum_cert(cert_span);
        if (!cert || cert->tier != lux::consensus::Tier::Quasar || cert->position.height != h ||
            !host_.verifyCert(*cert)) {
            ++rejected_;
            continue;
        }

        if (!engine_.adopt(block_span, *cert)) {
            ++rejected_;
            continue;
        }

        if (took_) took_(engine_.height(), cert->voters.size());
        ask();  // ask for the next height, if the committee is further still
        break;  // remaining gives named the height just adopted
    }
}

}  // namespace lux::node

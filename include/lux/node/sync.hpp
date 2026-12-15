// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// sync.hpp — certified catch-up: a seat that fell behind takes only heights
// backed by a committee-verified Quasar QuorumCert.
//
// A seat that was down, or slow, asks peers for the next height it lacks
// (kSyncAskMsgType: height as u64 LE). Any peer holding that height answers
// with (kSyncGiveMsgType: height(u64 LE) || cert_len(u32 LE) || cert_bytes ||
// block_bytes). Before adopting any block, the catching-up seat decodes the
// QuorumCert fail-closed, verifies it against its own committee (Quasar tier,
// > 2/3 stake, >= two_thirds_count distinct validators, BLS12-381 aggregate
// signature over the canonical vote preimage), verifies that the certificate
// binds the exact block/chain/parent/set-root, and verifies the block with its
// own VM (Engine::adopt). Uncertified blocks and forged/under-threshold certs
// are always rejected.
//
// Both messages only queue on the pump; serve() acts on them in the caller's
// thread, which is the thread that owns the chain.

#pragma once

#include "lux/node/engine.hpp"
#include "lux/node/node_host.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <utility>
#include <vector>

namespace lux::node {

class Sync {
public:
    // `took` is told each height taken and how many certified voters signed its
    // Quasar QuorumCert.
    Sync(Engine& engine, Node2Host& host, std::uint32_t n,
         std::function<void(std::uint64_t height, std::size_t voters)> took = nullptr);

    // Ask every peer for the next height this node lacks. At most once per
    // 250 ms for one height: asking is cheap, answering is a block + cert per peer.
    void ask();

    // Answer what peers asked (with block + Quasar QuorumCert), and adopt a
    // height only when backed by a committee-verified Quasar QuorumCert.
    void serve();

    // Number of sync offers rejected (missing/malformed cert, invalid BLS
    // signature, under-threshold stake, wrong tier, or block/cert mismatch).
    [[nodiscard]] std::uint64_t rejected() const noexcept { return rejected_; }

private:
    Engine&                                                       engine_;
    Node2Host&                                                    host_;
    std::function<void(std::uint64_t, std::size_t)>               took_;

    std::map<std::uint32_t, std::uint64_t>                        asked_;  // seat -> height
    std::map<std::uint32_t, std::vector<std::uint8_t>>            given_;  // seat -> cert_len|cert|block
    std::uint64_t                                                 asked_h_  = 0;
    std::chrono::steady_clock::time_point                         asked_at_{};
    std::uint64_t                                                 rejected_ = 0;
};

}  // namespace lux::node

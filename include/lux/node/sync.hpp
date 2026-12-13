// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// sync.hpp — a seat that fell behind takes the heights its committee decided.
//
// A seat that was down, or slow, finds its committee heights ahead: the blocks
// it waits for never come, because they were proposed while it was away. It
// asks for the next height it lacks (kSyncAskMsgType, the height as u64 LE),
// every seat that decided that height gives the block back (kSyncGiveMsgType,
// height then block bytes), and it takes the block once more seats than can be
// faulty gave the same bytes — at least one of them honest, so the block is the
// one the committee decided. Its own chain still verifies it (Engine::adopt).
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
#include <set>
#include <utility>
#include <vector>

namespace lux::node {

class Sync {
public:
    // `took` is told each height taken and how many seats gave it.
    Sync(Engine& engine, Node2Host& host, std::uint32_t n,
         std::function<void(std::uint64_t height, std::size_t seats)> took = nullptr);

    // Ask every peer for the next height this node lacks. At most once per
    // 250 ms for one height: asking is cheap, answering is a block per peer.
    void ask();

    // Answer what peers asked, and take a height enough peers gave.
    void serve();

private:
    Engine&       engine_;
    Node2Host&    host_;
    std::size_t   faulty_;
    std::function<void(std::uint64_t, std::size_t)> took_;

    std::vector<std::pair<std::uint32_t, std::uint64_t>>             asked_;
    std::vector<std::pair<std::uint32_t, std::vector<std::uint8_t>>> given_;
    // Distinct blocks given for offers_h_, and the seats that gave each.
    std::map<std::vector<std::uint8_t>, std::set<std::uint32_t>>     offers_;
    std::uint64_t                                                    offers_h_ = 0;
    std::uint64_t                                                    asked_h_  = 0;
    std::chrono::steady_clock::time_point                            asked_at_{};
};

}  // namespace lux::node

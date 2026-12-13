// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// driver.hpp — one height, decided even when its proposer is gone.
//
// THE PROPOSER OF A ROUND. Height h is proposed by seat (h + r) mod n in round
// r, and round r is the r-th deadline since the PARENT block's timestamp. The
// parent's time is the one clock every seat reads identically, so the seats
// agree on the round without exchanging a message: a seat that just restarted
// reads the same r as one that never stopped, and an idle chain — no
// transactions, so no blocks — drifts nobody's count. A seat that is down costs
// the heights that name it the rest of their round, not the chain.
//
// A proposer builds only well inside its round — a quarter of a deadline clear
// of each end, and of the end alone in round 0, which follows nobody — so two
// seats whose clocks differ by less than that never both believe it is their
// turn.
//
// ONE BLOCK PER HEIGHT, HELD. Rounds change who BUILDS, never what a seat votes
// for. A seat holds the first block for h it sees — one it built, or one a peer
// sent that is a child of its tip — and offers that same block again once in
// every later round, so a block that reached only some seats reaches the rest.
// Any seat may re-offer, so the sender of a block says nothing about it; the
// block's place on the chain and the chain's own verify do. A block the chain
// refuses is let go for the rest of the round (a refusal may be the link to the
// chain failing, not its verdict). A held block that times out stays pending in
// the Engine and is voted on again, never rejected while it can still win
// (Engine::drive). A seat that holds a
// block never builds another. The consensus Party refuses to sign two blocks at
// one height (proofs/no_double_finalize.tex); holding is what keeps honest
// seats converging on one block rather than spreading their votes over several.
//
// BEHIND. A block for a later height means this seat is behind: it is kept (a
// few heights, a few blocks) and the seat asks its peers for what it lacks. A
// seat holding nothing asks twice a second anyway, since a committee that is
// ahead and idle sends it nothing. While a vote is open the driver's `between`
// still runs (Engine::idle), so a seat in a vote still answers peers that are
// catching up, and still takes a height its committee has already decided.
//
// WHAT ROUNDS DO NOT BUY. A Quasar certificate needs more than two thirds of the
// stake: four of five seats. Two seats down is a chain that stops, safely, until
// one returns; no round count changes that, and none should. And two blocks for
// one height, each held by enough seats that neither reaches four votes, stay
// split: a one-phase vote has no unlock.
//
// THE CLOCK. Rounds are read against the parent's timestamp, so a chain that
// stamps blocks in whole seconds starts every round up to a second late, on
// every seat alike; a chain that does not stamp (time 0) gives rounds counted
// from 1970, still alike on every seat. A seat whose clock runs ahead of the parent's builder reads
// a later round; the edge absorbs differences under a quarter deadline. That
// the chain refuses a child stamped before its parent, or far in the future, is
// the chain's rule and is assumed here.
//
// A RESTART. The Party's record of what it signed at a height lives in memory.
// A seat that restarts mid-height may sign again at that height; one such seat
// is within the faults a certificate tolerates, two restarting at once in one
// height are not. That takes two seats building at one
// height, which the held-block rule and the round edge keep to a proposer that
// was alive in round r and unheard by the proposer of round r+1. A dead
// proposer never causes it.

#pragma once

#include "lux/node/engine.hpp"
#include "lux/node/node_host.hpp"

#include <array>
#include <chrono>
#include <deque>
#include <map>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <vector>

namespace lux::node {

class Driver {
public:
    struct Hooks {
        // While waiting, and while a vote is open: pump, move the pools, catch up.
        std::function<void()> between;
        std::function<void()> ask;      // ask peers for the next height
        std::function<bool()> stop;     // end the height early
        // Unix nanoseconds now. Injected so a test can run rounds faster than a
        // wall clock without changing what a round is.
        std::function<std::int64_t()> now;
    };

    Driver(Engine& engine, Node2Host& host, std::uint32_t index, std::uint32_t n,
           int deadline_ms, Hooks hooks);

    // A block arrived from seat `from`. Queued; acted on in the driver's own
    // thread. Each seat keeps only its two newest, and seats are read in turn,
    // so one seat sending many blocks crowds out only itself.
    void offer(std::uint32_t from, std::vector<std::uint8_t> bytes);

    // Which seat proposes height h in round r.
    static std::uint32_t proposer(std::uint64_t h, std::uint64_t r, std::uint32_t n) noexcept {
        return std::uint32_t((h + r) % n);
    }

    // The round at `now` for a parent made at `parent_time`, both Unix ns.
    static std::uint64_t round(std::int64_t parent_time, std::int64_t now, int deadline_ms) noexcept;

    struct Outcome {
        std::optional<Decided> decided;  // this node decided the height itself
        bool          advanced = false;  // the tip moved: decided here, or taken from peers
        bool          led      = false;  // this node built the block that was decided
        std::uint64_t round    = 0;      // the round the height ended in
    };

    // Work the next height until it is decided here or taken from peers, `wait`
    // passes, or `stop` says so.
    Outcome height(std::chrono::milliseconds wait);

private:
    using Digest = std::array<std::uint8_t, 32>;
    static Digest digest(std::span<const std::uint8_t>);
    void absorb(std::uint64_t h);
    void let_go();

    Engine&       engine_;
    Node2Host&    host_;
    std::uint32_t index_;
    std::uint32_t n_;
    int           deadline_ms_;
    std::int64_t  edge_ns_;
    Hooks         hooks_;

    std::map<std::uint32_t, std::deque<std::vector<std::uint8_t>>> offered_;  // by sender
    std::vector<std::vector<std::uint8_t>> later_;     // blocks for heights after this one
    std::set<Digest>                       judged_;    // blocks refused or of no use, this round
    std::uint64_t                          judged_r_ = ~0ull;
    std::chrono::steady_clock::time_point  asked_at_{};       // the last time this node asked, holding nothing
    std::vector<std::uint8_t>              held_;      // the block this node holds for held_h_
    std::uint64_t                          held_h_ = 0;
    bool                                   built_  = false;   // held_ is this node's own
    std::uint64_t                          tried_  = ~0ull;   // the round held_ was last put to a vote
    std::chrono::steady_clock::time_point  last_build_{};     // the last time this node asked to build
};

}  // namespace lux::node

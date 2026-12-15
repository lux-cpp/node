// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/node_host.hpp"

#include <algorithm>
#include <stdexcept>

namespace lux::node {

Node2Host::Node2Host(HostConfig cfg)
    : cfg_(std::move(cfg)),
      journal_(cfg_.vote_journal.empty()
                   ? nullptr
                   : std::make_unique<VoteJournal>(VoteJournal::open(cfg_.vote_journal))),
      // The transport hands inbound and self-echoed votes to the Party. The sink is
      // only invoked during poll/pump — after node_ exists — so capturing a member
      // set just below is safe.
      tx_(std::make_unique<MeshVoteTransport>(
          [this](const lux::consensus::SignedVote& v) { deliver(v); })),
      mesh_(cfg_.index, *tx_, cfg_.link),
      node_(std::make_unique<lux::consensus::Party>(
          cfg_.index, cfg_.sk, cfg_.pk, cfg_.validators,
          cfg_.wave, *tx_)) {
    // Seed the decided-height frontier from max(boot accepted, durable journal floor)
    // before this validator can sign anything.
    if (journal_) {
        const std::uint64_t floor = std::max(cfg_.accepted, journal_->finalized_through());
        cfg_.accepted = floor;
        if (floor > journal_->finalized_through()) {
            if (!journal_->advance_high_water_mark(floor))
                throw std::runtime_error("vote journal: failed to persist boot high-water mark");
        }
        tx_->set_broadcast_guard(
            [this](const lux::consensus::SignedVote& v) { return guard_broadcast(v); });
    }
    node_->mark_finalized_through(cfg_.accepted);
}

Node2Host::~Node2Host() = default;

void Node2Host::submit(const lux::consensus::VotePosition& pos) {
    submitted_[pos.block_id] = pos;
    node_->submit(pos);
    replay();
}

lux::consensus::Decision Node2Host::round(const lux::consensus::BlockId& block) {
    if (journal_) {
        const auto it = submitted_.find(block);
        if (it == submitted_.end()) return lux::consensus::Decision::Undecided;
        // Pre-signing fail-closed gate: if the durable journal already forbids
        // this position (conflicting block at height/round or below high-water
        // mark), refuse before Party::poll can even produce a BLS signature.
        if (journal_->check(it->second, /*accept=*/true) != VoteRefusal::None) {
            ++votes_refused_;
            return lux::consensus::Decision::Undecided;
        }
    }
    const auto reachable = static_cast<std::uint32_t>(tx_->peer_count() + 1);
    return node_->poll(block, reachable, reachable);
}

bool Node2Host::guard_broadcast(const lux::consensus::SignedVote& v) {
    if (!journal_) return true;
    const auto it = submitted_.find(v.block_id);
    if (it == submitted_.end()) {
        ++votes_refused_;
        return false;
    }
    // Persist (write + fsync + rename + dir fsync) BEFORE emitting any byte on
    // the wire or self-echoing into the local gate. Fail closed on any refusal.
    if (journal_->admit(it->second, /*accept=*/true) != VoteRefusal::None) {
        ++votes_refused_;
        return false;
    }
    return true;
}

void Node2Host::prune_submitted(std::uint64_t height) {
    for (auto it = submitted_.begin(); it != submitted_.end();) {
        if (it->second.height < height) it = submitted_.erase(it);
        else ++it;
    }
}

void Node2Host::deliver(const lux::consensus::SignedVote& v) {
    if (node_->onVote(v) != lux::consensus::VoteResult::RejectedNoSuchBlock) return;
    // The block is not registered here YET. The sender will not say this again,
    // so keep the vote rather than lose it — until the buffer is full, past which
    // dropping is the only bounded answer.
    if (early_.size() < kMaxEarlyVotes) early_.push_back(v);
}

void Node2Host::replay() {
    if (early_.empty()) return;
    // Anything still unknown after this belongs to a block this node is not
    // deciding, so the buffer is emptied rather than carried into the next
    // height.
    std::vector<lux::consensus::SignedVote> held;
    held.swap(early_);
    for (const auto& v : held) node_->onVote(v);
}

bool Node2Host::finalized(std::uint64_t height) {
    bool durable = true;
    if (journal_) durable = journal_->advance_high_water_mark(height);
    node_->mark_finalized_through(height);
    prune_submitted(height);
    return durable;
}

std::optional<lux::consensus::QuorumCert> Node2Host::accept(const lux::consensus::VotePosition& pos) {
    auto c = node_->cert(pos.block_id);
    if (!c || !node_->verifyCert(*c)) return std::nullopt;
    if (journal_ && !journal_->advance_high_water_mark(pos.height)) return std::nullopt;
    node_->mark_finalized_through(pos.height);
    prune_submitted(pos.height);
    return c;
}

}  // namespace lux::node

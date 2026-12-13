// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/engine.hpp"

#include <chrono>
#include <mutex>
#include <thread>

namespace lux::node {

Engine::Engine(std::unique_ptr<VM> vm, Node2Host& host, std::mutex& guard,
               Binding binding, Id set_root)
    : vm_(std::move(vm)), host_(host), guard_(guard),
      binding_(binding), set_root_(set_root) {}

lux::consensus::VotePosition Engine::position(const Block& b) const {
    lux::consensus::VotePosition pos{};
    pos.chain_id  = vm_->chain_id();
    pos.height    = b.height();
    pos.round     = 1;

    // Transport identity — what a peer used to name the block.
    pos.block_id  = b.id();
    pos.parent_id = b.parent();

    // Canonical (signed) identity. There is no proposervm envelope here, so the
    // canonical axes ARE the transport ones — the degrade Go applies when a VM
    // does not implement canonicalCommitter, applied explicitly rather than left
    // to a type assertion.
    pos.canonical_id        = b.id();
    pos.parent_canonical_id = b.parent();

    // The axis this whole exercise is about. Under Executed it carries the root
    // THIS node's execution produced, so a divergent EVM cannot hide. Under
    // Transport it stays empty, because that is the message luxd signs — a Go
    // voter does not execute the block it votes on, and a C++ node that binds
    // the root there produces a message Go drops rather than disputes.
    if (binding_ == Binding::Executed)
        pos.execution_state_root = b.root();

    // payload_root stays empty either way, and deliberately so. It would have to
    // be a transactions root every implementation computes identically, and
    // inventing one here that only this node computes would be a second identity
    // for a block rather than a shared one. Empty is signed consistently as
    // empty — which is also what Go signs.

    // The set this vote is cast under. Binding it is what stops a certificate
    // being re-presented under a different set after a stake change.
    pos.validator_set_root = set_root_;
    return pos;
}

std::optional<Decided> Engine::settle(const std::shared_ptr<Block>& blk, int deadline_ms,
                                      const std::function<void()>& after_submit, bool* refused) {
    if (!blk) {
        if (refused) *refused = true;
        return std::nullopt;
    }

    // THE GATE. Every signed message this node produces passes through here —
    // proposed, followed or decided — so the refusal to act as a caught-up
    // validator is stated once, at the one door it has to hold. Before submit,
    // so nothing is registered and nothing is later abandoned.
    if (!may_sign()) return std::nullopt;

    // An honest node does not vote for a block its own execution rejected. This
    // is where a peer's claimed root, having disagreed with ours, stops. It is
    // a DROP, not a rejection: the block never reached consensus, so it is
    // holding nothing that reject() would give back, and Go drops it here too.
    if (!blk->verify()) {
        if (refused) *refused = true;
        return std::nullopt;
    }

    const auto pos = position(*blk);
    host_.submit(pos);
    if (after_submit) after_submit();

    // FROM HERE THE BLOCK IS REGISTERED, and every way out that is not an
    // accept is this node giving up on it. Giving up silently is what left the
    // chain disagreeing with its peers about what was still pending: the
    // daemon's height loop simply retries a height it could not certify
    // (run.cpp: "timeout — retrying"), and the abandoned block took the
    // transactions with it — the C-Chain's build() swaps the whole mempool into
    // the block, so a height that timed out emptied the pool and the next one
    // was built from nothing. So say it: the block was decided against.
    //
    // The shape differs from Go's and the difference is worth naming. Go's
    // engine keeps an undecided block pending across ticks and rejects it only
    // when a sibling wins, because it has a fork choice to lose to. settle() is
    // the WHOLE life of a block here — there is no later tick that could still
    // accept it — so abandonment is where "will never be accepted" becomes true,
    // and that is Go's precondition for Reject, reached by a shorter road.
    auto abandon = [&]() -> std::optional<Decided> {
        const std::lock_guard<std::mutex> lock(guard_);
        blk->reject();
        return std::nullopt;
    };

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline_ms);
    while (!host_.isFinal(pos.block_id)) {
        host_.round(pos.block_id);  // β-confirmation rounds → sign + broadcast once decided
        host_.pump();               // drain peers' votes into the gate
        if (idle_) {
            idle_();
            // The tip moved past this block's height: the committee decided the
            // height and this node took it. If it took THIS block, the block is
            // accepted and rejecting it would undo that; otherwise it lost.
            if (vm_->last_accepted_height() >= blk->height()) {
                if (const auto took = at(blk->height()); took && took->id() == blk->id())
                    return std::nullopt;
                return abandon();
            }
        }
        if (std::chrono::steady_clock::now() >= deadline) return abandon();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    // Certified ⇒ decided. accept() takes the witness AND advances the
    // decided-height frontier, so this validator can never sign a sibling here.
    auto cert = host_.accept(pos);
    if (!cert) return abandon();

    // Only now does the chain's tip move: the VM is told the block was decided,
    // by a certificate, after that certificate verified. This is a write to the
    // chain, so it — and not the wait above it — is what takes the lock.
    {
        const std::lock_guard<std::mutex> lock(guard_);
        blk->accept();
    }
    return Decided{blk, *cert};
}

std::optional<Decided> Engine::decide(const std::shared_ptr<Block>& blk, int deadline_ms) {
    return settle(blk, deadline_ms, nullptr);
}

std::optional<Decided> Engine::propose(
    const std::function<void(std::span<const std::uint8_t>)>& publish, int deadline_ms) {
    // Asked before build() rather than only in settle(), because building is
    // EXECUTING: a chain whose tip arrived without a certificate would run a
    // block against state it never derived and leave that behind, and the gate
    // below would then refuse a block the chain has already paid for.
    if (!may_sign()) return std::nullopt;

    // A chain that will not build — nothing pending, or a refusal from a VM in
    // another process — proposes nothing this height. Go's engine logs a
    // BuildBlock error and waits for the next height; it never stops the node.
    std::shared_ptr<Block> blk;
    {
        const std::lock_guard<std::mutex> lock(guard_);
        try {
            blk = vm_->build();
        } catch (const std::exception&) {
            blk = nullptr;
        }
    }
    if (!blk) return std::nullopt;
    // Registered by settle(), published immediately after — in that order.
    return settle(blk, deadline_ms, [&] { publish(blk->bytes()); });
}

std::optional<Decided> Engine::advance(int deadline_ms) {
    return propose([](std::span<const std::uint8_t>) {}, deadline_ms);
}

std::optional<Decided> Engine::follow(std::span<const std::uint8_t> bytes, int deadline_ms,
                                      bool* refused) {
    // Parsing IS executing, so it is a call into the VM and takes the lock.
    // Deciding, below it, does not. And for the same reason as propose(), the
    // gate is asked before the execution rather than after it.
    if (!may_sign()) return std::nullopt;

    // Bytes the chain refuses are a block this node does not vote for. They
    // arrive from a peer, so a refusal that ended the node would be a halt any
    // peer could send.
    std::shared_ptr<Block> blk;
    {
        const std::lock_guard<std::mutex> lock(guard_);
        try {
            blk = vm_->parse(bytes);
        } catch (const std::exception&) {
            blk = nullptr;
        }
    }
    return settle(blk, deadline_ms, nullptr, refused);
}

bool Engine::adopt(std::span<const std::uint8_t> bytes) {
    const std::lock_guard<std::mutex> lock(guard_);
    std::shared_ptr<Block> blk;
    try {
        blk = vm_->parse(bytes);
    } catch (const std::exception&) {
        return false;
    }
    if (!blk || blk->height() != vm_->last_accepted_height() + 1 ||
        blk->parent() != vm_->last_accepted())
        return false;
    try {
        if (!blk->verify()) return false;
        blk->accept();
    } catch (const std::exception&) {
        return false;
    }
    host_.finalized(blk->height());
    return true;
}

std::optional<Engine::Peek> Engine::peek(std::span<const std::uint8_t> bytes) {
    const std::lock_guard<std::mutex> lock(guard_);
    try {
        const auto blk = vm_->parse(bytes);
        if (blk) return Peek{blk->height(), blk->parent() == vm_->last_accepted()};
    } catch (const std::exception&) {
    }
    return std::nullopt;
}

std::shared_ptr<Block> Engine::at(std::uint64_t height) {
    const std::lock_guard<std::mutex> lock(guard_);
    try {
        return vm_->at(height);
    } catch (const std::exception&) {
        return nullptr;
    }
}

}  // namespace lux::node

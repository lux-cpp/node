// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/engine.hpp"

#include "lux/node/cert_codec.hpp"
#include "lux/node/vote_journal.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>

namespace lux::node {

const char* binding_name(Binding b) noexcept {
    return b == Binding::Executed ? "executed" : "transport";
}

std::optional<Binding> parse_binding(std::string_view text) noexcept {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())))
        text.remove_prefix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())))
        text.remove_suffix(1);
    std::string lower;
    lower.reserve(text.size());
    for (char c : text) lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    if (lower.empty() || lower == "transport") return Binding::Transport;
    if (lower == "executed") return Binding::Executed;
    return std::nullopt;
}

Engine::Engine(std::unique_ptr<VM> vm, Node2Host& host, std::mutex& guard,
               Binding binding, Id set_root, std::filesystem::path cert_dir)
    : Engine(std::move(vm), host, guard, BindingPolicy{binding, std::nullopt}, set_root, std::move(cert_dir)) {}

Engine::Engine(std::unique_ptr<VM> vm, Node2Host& host, std::mutex& guard,
               BindingPolicy binding, Id set_root, std::filesystem::path cert_dir)
    : vm_(std::move(vm)), host_(host), guard_(guard),
      binding_(binding), set_root_(set_root), cert_dir_(std::move(cert_dir)) {
    if (!cert_dir_.empty()) std::filesystem::create_directories(cert_dir_);
}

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

    // Under Executed (or at/after executed_at_height), bind execution_state_root
    // to the block's post-execution state root; under Transport leave it empty.
    pos.execution_state_root = binding_.effective_state_root(b.height(), b.root());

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
    // A pending block was verified when it was first voted on, and has been
    // neither accepted nor rejected since, so it is not read again.
    bool ok = blk == pending_;
    if (!ok) {
        const std::lock_guard<std::mutex> lock(guard_);
        ok = blk->verify();  // Remote::verify reads a refusal as false, never throws
    }
    if (!ok) {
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
        if (pending_ == blk) pending_.reset();
        try {
            blk->reject();
        } catch (const std::exception&) {
            // The chain's link failed; the block is given up here regardless.
        }
        return std::nullopt;
    };
    if (drive_ && pending_ != blk) {
        // One pending block at a time; a driver never votes on two at one
        // height, so one left over lost its height.
        const std::lock_guard<std::mutex> lock(guard_);
        if (pending_) {
            try { pending_->reject(); } catch (const std::exception&) {}
        }
        pending_ = blk;
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(deadline_ms);
    while (!host_.isFinal(pos.block_id)) {
        host_.round(pos.block_id);  // β-confirmation rounds → sign + broadcast once decided
        host_.pump();               // drain peers' votes into the gate
        if (idle_) {
            idle_();
            // The tip reached this block's height without this vote: the
            // committee decided the height and this node took it, and whatever
            // took it settled the pending block (settle_pending).
            if (vm_->last_accepted_height() >= blk->height()) return std::nullopt;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            if (drive_) return std::nullopt;  // still pending; voted on again next round
            return abandon();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    // Certified ⇒ decided. accept() takes the witness AND advances the
    // decided-height frontier, so this validator can never sign a sibling here.
    auto cert = host_.accept(pos);
    if (!cert) {
        if (drive_) return std::nullopt;  // still pending, as for a timeout
        return abandon();
    }

    // Only now does the chain's tip move: the VM is told the block was decided,
    // by a certificate, after that certificate verified. This is a write to the
    // chain, so it — and not the wait above it — is what takes the lock. The
    // height is decided whatever the chain's link does, so a failed accept is
    // tried again, and the block is never rejected from here on.
    for (int attempt = 0;; ++attempt) {
        try {
            const std::lock_guard<std::mutex> lock(guard_);
            // An earlier try the chain applied, whose answer was lost, is done.
            if (attempt > 0 && vm_->last_accepted() == blk->id()) break;
            blk->accept();
            break;
        } catch (const std::exception&) {
            if (attempt >= 20) throw;  // the chain is gone; the daemon says so and stops
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
    }
    if (pending_ == blk) pending_.reset();
    (void)store_cert(blk->height(), *cert);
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
        const auto b = pending_ ? pending_->bytes() : std::span<const std::uint8_t>{};
        if (pending_ && std::equal(b.begin(), b.end(), bytes.begin(), bytes.end())) {
            blk = pending_;
        } else {
            try {
                blk = vm_->parse(bytes);
            } catch (const std::exception&) {
                blk = nullptr;
            }
        }
    }
    return settle(blk, deadline_ms, nullptr, refused);
}

bool Engine::cert_matches_position(const lux::consensus::QuorumCert& cert,
                                   const lux::consensus::VotePosition& expected) noexcept {
    const auto& p = cert.position;
    return p.chain_id == expected.chain_id &&
           p.height == expected.height &&
           lux::consensus::canonical_id_of(p) == lux::consensus::canonical_id_of(expected) &&
           lux::consensus::parent_canonical_id_of(p) == lux::consensus::parent_canonical_id_of(expected) &&
           p.execution_state_root == expected.execution_state_root &&
           p.payload_root == expected.payload_root &&
           p.validator_set_root == expected.validator_set_root;
}

bool Engine::store_cert(std::uint64_t height, const lux::consensus::QuorumCert& cert) {
    if (!cert_dir_.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(cert_dir_, ec);
        if (ec) return false;
        const auto path = cert_dir_ / (std::to_string(height) + ".qc");
        const auto encoded = encode_quorum_cert(cert);
        if (!write_file_atomic(path, encoded)) return false;
    }
    certs_[height] = cert;
    return true;
}

bool Engine::adopt(std::span<const std::uint8_t> bytes, const lux::consensus::QuorumCert& cert) {
    // Cryptographic finality check BEFORE touching the chain: every adopted
    // catch-up block must carry a committee-verified Quasar QuorumCert (> 2/3
    // stake and >= two_thirds_count distinct validators, BLS12-381 aggregate
    // signature over the canonical vote preimage).
    if (cert.tier != lux::consensus::Tier::Quasar) return false;
    if (!host_.verifyCert(cert)) return false;

    const std::lock_guard<std::mutex> lock(guard_);
    std::shared_ptr<Block> blk;
    // The pending block, if these are its bytes, is the one object for them:
    // read and verified already, and it is the one the plugin knows.
    if (pending_) {
        const auto b = pending_->bytes();
        if (std::equal(b.begin(), b.end(), bytes.begin(), bytes.end())) blk = pending_;
    }
    if (!blk) {
        try {
            blk = vm_->parse(bytes);
        } catch (const std::exception&) {
            return false;
        }
    }
    if (!blk || blk->height() != vm_->last_accepted_height() + 1 ||
        blk->parent() != vm_->last_accepted())
        return false;

    // Bind the verified certificate to this exact block, chain, parent,
    // execution root (under Executed binding), and validator set root.
    if (!cert_matches_position(cert, position(*blk))) return false;

    try {
        if (blk != pending_ && !blk->verify()) return false;
        if (!store_cert(blk->height(), cert)) return false;
        blk->accept();
    } catch (const std::exception&) {
        return false;
    }
    (void)host_.finalized(blk->height());
    settle_pending();
    return true;
}

void Engine::settle_pending() {
    // Called with guard_ held, after the tip moved by adopt(). pending_ is
    // otherwise touched only by settle(), and adopt() runs on the same thread —
    // the driver's, through `idle` or between heights — so it needs no lock of
    // its own.
    if (!pending_ || vm_->last_accepted_height() < pending_->height()) return;
    const auto p = std::move(pending_);
    pending_.reset();
    // The tip IS the pending block (taken from peers): accepted already, and a
    // reject would undo it. Otherwise another block took its height, and
    // rejecting it is what hands its transactions back to the pool. A tip past
    // its height is decided against it too: its own child was never built.
    if (vm_->last_accepted_height() == p->height() && vm_->last_accepted() == p->id()) return;
    try {
        p->reject();
    } catch (const std::exception&) {
    }
}

std::optional<std::int64_t> Engine::tip_time() {
    const std::lock_guard<std::mutex> lock(guard_);
    try {
        if (const auto tip = vm_->get(vm_->last_accepted())) return tip->time();
    } catch (const std::exception&) {
    }
    return std::nullopt;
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

std::optional<lux::consensus::QuorumCert> Engine::cert_at(std::uint64_t height) const {
    const auto it = certs_.find(height);
    if (it != certs_.end()) return it->second;
    if (cert_dir_.empty()) return std::nullopt;

    const auto path = cert_dir_ / (std::to_string(height) + ".qc");
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::vector<std::uint8_t> raw((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
    auto cert = decode_quorum_cert(raw);
    if (!cert || cert->tier != lux::consensus::Tier::Quasar ||
        cert->position.height != height || !host_.verifyCert(*cert))
        return std::nullopt;
    certs_.emplace(height, *cert);
    return cert;
}

}  // namespace lux::node

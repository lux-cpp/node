// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// mesh_vote_transport.hpp — consensus's VoteTransport realized over a FULL MESH
// of real TCP sockets, framed by the canonical ZAP wire codec (zap-cpp-core).
//
// The existing zap::ZapVoteTransport is single-peer (one fd) and holds Node*
// directly. node needs an N-peer mesh, and takes the chance to decomplect: this
// transport carries a vote SINK (std::function), not a Node — so it knows only
// sockets + ZAP framing + the vote codec. It has no Node type, no gate, no
// finality rule. The host supplies a sink wired to Node::onVote.
//
//   broadcast(v): this node's OWN vote. node.cpp relies on the transport echoing
//     a node's own vote back so its gate counts it (the gate dedups by voter key),
//     so we self-deliver through the sink, then write the ZAP frame to EVERY peer.
//   pump(): drain every peer's socket (non-blocking) through its FrameReader,
//     decode each complete vote frame, deliver via the sink. Returns the number
//     of votes delivered (progress signal for the driver / observability).
//
// A PEER IS A MEMBER, NOT A WALL — one eviction rule, stated once in `dead`:
// a peer whose stream closed, whose framing was violated, or whose socket will
// not take a write is DROPPED. The quorum rule already decides finality from
// whoever is left, so dropping a peer costs liveness nothing and removes every
// way one socket can hold the node: an unbounded buffer (the reader is capped
// and stops feeding once it rejects a stream), a corpse that is polled forever,
// or a stalled reader that blocks broadcast (the host sets a send timeout, so a
// write fails instead of hanging). Frames already reassembled are delivered
// BEFORE the peer is dropped, so a validator that votes and then disconnects
// still counts.
//
// Threading: in node each MeshVoteTransport is owned and driven by exactly one
// thread (its host), so there is no shared-mutable consensus state. The per-peer
// write mutex exists only to satisfy lux::zap::write_frame_locked's signature; it
// is uncontended here.

#pragma once

#include "lux/consensus/node.hpp"            // VoteTransport, SignedVote
#include "lux/consensus/zap/vote_codec.hpp"  // encode_vote/decode_vote, kVoteMsgType
#include "lux/node/frame_reader.hpp"
#include "lux/node/wire_v2.hpp"
#include "lux/zap/wire.hpp"                    // write_frame_locked, strip_flags

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include <unistd.h>  // close

namespace lux::node {

// The vote codec writes three length-framed fixed-width fields — 32 + 48 + 96
// bytes, each behind a 4-byte length — so a vote frame is exactly 188 bytes. One
// page of headroom leaves room for the codec to grow without a negotiation.
inline constexpr std::uint32_t kMaxVoteFrame = 4096;

// ZAP msg type for a gossiped chain transaction. The link now carries two kinds
// of thing, because a chain needs both: a vote is what a validator concluded, a
// transaction is what a user asked for. Without the second, a transaction handed
// to ONE node is in ONE node's block, every other validator builds a different
// block, and the height never certifies — the correct failure, but a useless
// one.
inline constexpr std::uint8_t kTxMsgType = 0x12;

// ZAP msg type for a proposed block — Go's block-ingestion `Put`. ONE validator
// proposes each height and the rest execute what they receive, which is what
// makes a height deterministic without every node first having to hold an
// identical mempool. It is also the honest division of labour: a follower that
// re-derives the block from its own pending set is guessing at the proposer's,
// whereas a follower handed the bytes runs exactly what was proposed and
// disagrees loudly (a different root, hence a different signed message) if its
// execution differs.
inline constexpr std::uint8_t kBlockMsgType = 0x13;
// ZAP msg types for catching up — Go's GetAncestors / Ancestors, one height at a
// time. A seat behind its committee ASKS for the next height it lacks (the
// height, 8 bytes little-endian) and every seat that decided it GIVES the block
// back to that seat alone (the height, then the block's bytes). The asker takes
// a block only when more seats than can be faulty gave the same bytes.
inline constexpr std::uint8_t kSyncAskMsgType  = 0x14;
inline constexpr std::uint8_t kSyncGiveMsgType = 0x15;
// Unified canonical wire_v2 ZAP consensus message IDs (shared byte-for-byte
// across Go, Rust, and C++; zero collision with luxfi/api/zap service bands).
inline constexpr std::uint8_t kWireV2AskMsgType      = wire_v2::kMsgAsk;       // 57
inline constexpr std::uint8_t kWireV2AnswerMsgType   = wire_v2::kMsgAnswer;    // 57 | 0x80
inline constexpr std::uint8_t kWireV2TxMsgType       = wire_v2::kMsgTx;        // 58
inline constexpr std::uint8_t kWireV2ProposalMsgType = wire_v2::kMsgProposal;  // 59
inline constexpr std::uint8_t kWireV2VoteMsgType     = wire_v2::kMsgVote;      // 62
inline constexpr std::uint8_t kWireV2GreetingMsgType = wire_v2::kMsgGreeting;  // 63

// A link whose seat was not proven — the tests' bare sockets.
inline constexpr std::uint32_t kNoSeat = 0xffffffffu;

// Canonical wire_v2 link frame cap: 2 MiB block payload + 3326-byte ML-DSA-65
// signed proposal header (2,100,478 bytes), matching Go and Rust byte-for-byte
// and sitting well under ZAP's 16 MiB ceiling.
inline constexpr std::uint32_t kMaxMeshFrame = wire_v2::kLinkMax;

// A peer that hangs up must not kill this validator. Writing to a closed TCP peer
// raises SIGPIPE, whose default disposition is process death — so any peer could
// end a node by disconnecting at the moment it was broadcast to. The write already
// reports EPIPE, and that return value is the whole signal the eviction rule needs.
// Disarmed once per process, from the one place in node that writes to a socket.
inline void ignore_sigpipe() {
    static const bool once = [] { return ::signal(SIGPIPE, SIG_IGN) != SIG_ERR; }();
    (void)once;
}

// Where decoded inbound (and self-echoed) votes go. Wiring this to Node::onVote
// instead of holding a Node* is what keeps the transport free of consensus.
using VoteSink = std::function<void(const lux::consensus::SignedVote&)>;

// Pre-emission gate run BEFORE a locally-signed vote is self-echoed or written
// to any peer socket. Returning false suppresses the vote completely (used by
// the durable anti-equivocation vote journal to enforce write+fsync-before-emit).
using BroadcastGuard = std::function<bool(const lux::consensus::SignedVote&)>;

// Where a non-vote frame goes. One handler per msg type, registered by the host;
// an unregistered type is dropped, so a peer cannot make this node do work by
// naming a message it does not serve.
using Sink = std::function<void(const std::vector<std::uint8_t>& payload)>;
// The same, told which seat sent it — for a message answered to its sender, or
// one whose senders are counted.
using SeatSink = std::function<void(std::uint32_t seat, const std::vector<std::uint8_t>& payload)>;

class MeshVoteTransport : public lux::consensus::VoteTransport {
public:
    explicit MeshVoteTransport(VoteSink sink) : sink_(std::move(sink)) { ignore_sigpipe(); }

    // The transport owns its peer fds: close them when it dies.
    ~MeshVoteTransport() override {
        for (auto& p : peers_)
            if (p->fd >= 0) ::close(p->fd);
    }

    MeshVoteTransport(const MeshVoteTransport&) = delete;
    MeshVoteTransport& operator=(const MeshVoteTransport&) = delete;

    // Register one connected peer stream socket. Called once per peer during mesh
    // setup, by the single setup thread — no locking needed.
    void add_peer(int fd, std::uint32_t seat = kNoSeat) {
        peers_.push_back(std::make_unique<Peer>(fd, seat, nullptr));
    }

    // Register one connected peer with a negotiated wire_v2 ChaCha20-Poly1305
    // AEAD sealer. Outbound frames are sealed and inbound frames are opened
    // transparently; any AEAD authentication failure evicts the peer.
    void add_peer_sealed(int fd, std::uint32_t seat, std::unique_ptr<wire_v2::Sealer> sealer) {
        peers_.push_back(std::make_unique<Peer>(fd, seat, std::move(sealer)));
    }
    // Whether a link to `seat` is open now. An evicted seat is free again, which
    // is how the mesh knows whom to re-link.
    bool has(std::uint32_t seat) const noexcept {
        for (const auto& p : peers_)
            if (p->seat == seat) return true;
        return false;
    }

    // Register a handler for a non-vote msg type. Votes keep their own sink
    // because consensus owns them; everything else the chain carries arrives
    // here.
    void on(std::uint8_t type, Sink h) { sinks_[lux::zap::strip_flags(type)] = std::move(h); }
    void on(std::uint8_t type, SeatSink h) { seat_sinks_[lux::zap::strip_flags(type)] = std::move(h); }
    // Register a handler keyed by the exact raw ZAP type byte (preserving the
    // response/error flag bits, e.g. kWireV2AskMsgType=57 vs kWireV2AnswerMsgType=57|0x80).
    void on_raw(std::uint8_t raw_type, SeatSink h) { raw_seat_sinks_[raw_type] = std::move(h); }
    // Send one framed payload to one seat. False when no link to it is open.
    bool send(std::uint32_t seat, std::uint8_t type, const std::vector<std::uint8_t>& payload) {
        for (std::size_t i = 0; i < peers_.size(); ++i) {
            Peer& p = *peers_[i];
            if (p.seat != seat) continue;
            if (write_peer(p, type, payload)) return true;
            drop(i);
            return false;
        }
        return false;
    }

    // Send one framed payload to every peer. No self-echo — a vote is echoed
    // because the gate must count the originator's own, whereas a transaction
    // this node already holds does not need to be handed back to itself.
    void gossip(std::uint8_t type, const std::vector<std::uint8_t>& payload) {
        for (std::size_t i = 0; i < peers_.size();) {
            Peer& p = *peers_[i];
            if (write_peer(p, type, payload)) {
                ++i;
                continue;
            }
            drop(i);
        }
    }

    std::size_t peer_count() const noexcept { return peers_.size(); }
    // Peers dropped so far by the eviction rule (observability / tests).
    std::size_t evicted() const noexcept { return evicted_; }

    // Install a pre-emission guard checked before every locally-originated vote
    // touches the local gate or any peer socket.
    void set_broadcast_guard(BroadcastGuard guard) { broadcast_guard_ = std::move(guard); }

    // VoteTransport: disseminate this node's own ACCEPT vote.
    void broadcast(const lux::consensus::SignedVote& v) override {
        if (broadcast_guard_ && !broadcast_guard_(v)) return;
        sink_(v);  // self-echo: the originator's own vote must reach its own gate
        const std::vector<std::uint8_t> payload = lux::consensus::zap::encode_vote(v);
        for (std::size_t i = 0; i < peers_.size();) {
            Peer& p = *peers_[i];
            if (write_peer(p, lux::consensus::zap::kVoteMsgType, payload)) {
                ++i;
                continue;
            }
            drop(i);  // the socket will not take our vote — that peer is gone
        }
    }

    // Drain every peer; deliver each complete, structurally-valid vote frame.
    // Returns the number of votes delivered this call. Never blocks.
    std::size_t pump() {
        std::size_t delivered = 0;
        for (std::size_t i = 0; i < peers_.size();) {
            Peer& p = *peers_[i];
            const Drain d = p.rx.drain_fd(p.fd);
            bool aead_bad = false;
            // Deliver what completed BEFORE judging the peer: a validator that
            // voted and then hung up still counts toward the quorum.
            while (auto f = p.rx.next()) {
                if (p.sealer) {
                    auto opened = p.sealer->open(f->msg_type, f->payload);
                    if (!opened) {
                        aead_bad = true;
                        break;
                    }
                    f->payload = std::move(*opened.value);
                }
                const auto rh = raw_seat_sinks_.find(f->msg_type);
                if (rh != raw_seat_sinks_.end() && p.seat != kNoSeat) {
                    rh->second(p.seat, f->payload);
                    continue;
                }
                const std::uint8_t type = lux::zap::strip_flags(f->msg_type);
                if (type != lux::consensus::zap::kVoteMsgType) {
                    // Some other kind of message the chain carries. Dispatch it
                    // if this node serves that type; drop it if not.
                    const auto h = sinks_.find(type);
                    if (h != sinks_.end()) h->second(f->payload);
                    const auto k = seat_sinks_.find(type);
                    if (k != seat_sinks_.end() && p.seat != kNoSeat) k->second(p.seat, f->payload);
                    continue;
                }
                if (auto vote = lux::consensus::zap::decode_vote(f->payload)) {
                    sink_(*vote);  // structurally valid → hand to the gate (which verifies + dedups)
                    ++delivered;
                }
                // a structurally-invalid payload is silently dropped: a peer cannot
                // inject a malformed vote (decode_vote enforces exact field widths).
            }
            if (aead_bad || dead(d, p)) { drop(i); continue; }
            ++i;
        }
        return delivered;
    }

private:
    struct Peer {
        Peer(int f, std::uint32_t s, std::unique_ptr<wire_v2::Sealer> seal)
            : fd(f),
              seat(s),
              rx(seal ? wire_v2::kSealedLinkMax : kMaxMeshFrame),
              sealer(std::move(seal)) {}
        int fd;
        std::uint32_t seat;
        std::mutex wmu;  // serializes write_frame_locked on this fd (uncontended here)
        FrameReader rx;  // this peer's reassembly buffer, capped at kMaxMeshFrame (+tag if sealed)
        std::unique_ptr<wire_v2::Sealer> sealer;
    };

    static bool write_peer(Peer& p, std::uint8_t type, const std::vector<std::uint8_t>& payload) {
        if (p.sealer) {
            std::lock_guard<std::mutex> lock(p.wmu);
            return p.sealer->write_sealed_fd(p.fd, type, payload) == wire_v2::Error::Ok;
        }
        return lux::zap::write_frame_locked(p.fd, p.wmu, type, payload.data(), payload.size());
    }

    // THE eviction rule: the stream ended, or it broke the framing contract.
    static bool dead(Drain d, const Peer& p) noexcept {
        return d == Drain::Closed || p.rx.error();
    }

    void drop(std::size_t i) {
        if (peers_[i]->fd >= 0) ::close(peers_[i]->fd);
        peers_.erase(peers_.begin() + static_cast<std::ptrdiff_t>(i));
        ++evicted_;
    }

    VoteSink sink_;
    BroadcastGuard broadcast_guard_;
    std::map<std::uint8_t, Sink> sinks_;            // msg type → handler, for everything else
    std::map<std::uint8_t, SeatSink> seat_sinks_;   // msg type → handler told the sender
    std::map<std::uint8_t, SeatSink> raw_seat_sinks_;  // exact raw msg_type (flags preserved) → handler
    std::vector<std::unique_ptr<Peer>> peers_;  // unique_ptr: Peer holds a non-movable mutex
    std::size_t evicted_ = 0;
};

}  // namespace lux::node

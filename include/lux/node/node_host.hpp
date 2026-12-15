// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// node_host.hpp — a running consensus node. Node2Host binds a TCP listener,
// forms a mesh with its configured peers (one connection per pair), and drives
// one local consensus::Party over that mesh.
//
// It is a COMPOSITION, and the three parts it composes are each usable without
// it: Mesh forms the links (lux/node/mesh.hpp), MeshVoteTransport frames votes
// over them, and consensus::Party decides. A chain that wants its own driver —
// lux-cpp/sdk builds one that also owns blocks and execution — takes the first
// two and supplies the third, rather than reimplementing the socket dance.
//
// Identity (index + BLS key + validator set) is fixed at construction; the peer
// ADDRESSES are supplied later to connect_mesh(), because in a real cluster the
// listen port may be ephemeral and is only known after bind. That split keeps
// "who am I" orthogonal from "who do I dial".
//
// THE MESH IS NOT THE QUORUM. connect_mesh returns how many peers it reached
// within one deadline; it never demands all of them. The finality rule already
// says how many votes are enough, and stating it a second time as "every peer
// must connect" would only be a way to disagree with it — one absent validator
// would take down a cluster that the ⅔ rule says is healthy. The caller reads
// the returned count against the rule it already has.
//
// Concurrency: a Node2Host is driven by ONE thread. Mesh setup (accept + dial)
// and consensus driving (submit/poll/pump/isFinal) all run on the caller's
// thread; the cluster proof runs each host on its own thread for setup, then
// drives consensus round-robin on a single thread. No shared mutable consensus
// state, hence no locks.

#pragma once

#include "lux/consensus/node.hpp"
#include "lux/node/mesh.hpp"
#include "lux/node/mesh_vote_transport.hpp"
#include "lux/node/vote_journal.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace lux::node {

// Fixed identity + consensus parameters for one node instance. Peer discovery is
// out of scope: the peer set is supplied to connect_mesh, fixed for the run.
struct HostConfig {
    std::uint32_t                              index;       // this node's own seat
    std::string                                host = "127.0.0.1";  // the address the mesh listens on
    std::uint16_t                              port;        // requested listen port (0 = OS-assigned)
    std::array<std::uint8_t, 32>               sk;          // this node's BLS secret key
    lux::consensus::PubKey                    pk;          // this node's BLS public key
    std::vector<lux::consensus::Validator>    validators;  // the full, agreed validator set
    lux::consensus::WaveConfig                wave;        // liveness/voting committee config
    // HOW THE MESH GREETS. The identity this node proves on every link, the
    // chain it proves it on, and how a proven name becomes a seat. Without it a
    // link cannot say who is on the other end, so there is no default: a node
    // that could not name its peers would be back to trusting an integer.
    Link                                       link;

    // The height this node has already DECIDED, read from its own durable store
    // before it starts. consensus::Party::mark_finalized_through names the embedder
    // as the only one that can supply this, because the Party keeps the frontier
    // in memory and has no persistence layer: leave it at 0 after a restart and a
    // height whose slot was pruned becomes re-signable, which is the cross-restart
    // prune-then-resign fork (proofs/no_double_finalize.tex §Durability across a
    // restart). 0 is correct for a node that has decided nothing — the frontier is
    // engaged at 0 and only height 0, which is never voted on, is closed.
    //
    // Go seeds the same floor from vm.LastAccepted at Start, so a chain reads it
    // from its last accepted block's height.
    std::uint64_t                              accepted = 0;

    // Optional path to this validator's durable, fsync-backed anti-equivocation
    // vote journal (e.g. <chain-data-dir>/votes.journal). When set, Node2Host
    // opens and exclusively locks it on construction, seeds the decided frontier
    // from max(accepted, journal.finalized_through()), persists every vote
    // (write + fsync + directory fsync) BEFORE emitting it on the wire, and
    // durably advances the high-water mark on accept()/finalized().
    std::filesystem::path                      vote_journal;
};

class Node2Host {
public:
    explicit Node2Host(HostConfig cfg);
    ~Node2Host();

    Node2Host(const Node2Host&) = delete;
    Node2Host& operator=(const Node2Host&) = delete;

    // Bind cfg.host:cfg.port and listen. Returns the port actually bound (which
    // resolves a requested 0). Throws std::runtime_error at the boundary on
    // failure. The config keeps the request; port() reports the result.
    std::uint16_t listen_bind() { return mesh_.listen_bind(cfg_.host, cfg_.port); }
    const std::string& host() const noexcept { return cfg_.host; }

    // Reach as many of `peers` as possible within ONE deadline. Returns the number
    // of peers connected (== peer_count()). Must be preceded by listen_bind.
    std::size_t connect_mesh(const std::map<std::uint32_t, PeerAddr>& peers, int deadline_ms = 10000) {
        return mesh_.connect(peers, deadline_ms);
    }

    // ── consensus driving (single-threaded) ─────────────────────────────────
    //
    // Registering a block also REPLAYS the votes that arrived for it before it
    // was registered. A validator broadcasts its ACCEPT vote exactly once, so a
    // vote the gate turned away as RejectedNoSuchBlock is a vote lost for good —
    // and there is always a window in which that happens: a proposer publishes a
    // block and its peers vote on it while the proposer is still finishing its
    // own round, and a follower that parses quickly votes while its neighbours
    // are still reading. Both were losing real votes, which showed up as a
    // proposer that could not certify the block it had just made.
    void submit(const lux::consensus::VotePosition& pos);

    // One liveness round for `block`, driven by the committee this node can reach
    // RIGHT NOW — itself plus its live peers. Say plainly what this is: node has
    // no sampling layer, so this is a connectivity measure, not a poll of anyone's
    // opinion. A node keeps confirming only while it can still see a supermajority
    // of the set, and stops the moment it cannot; it never votes on a set it
    // cannot reach. When photon sampling lands it replaces exactly this one
    // expression, and nothing above it changes.
    lux::consensus::Decision round(const lux::consensus::BlockId& block);

    // Drain inbound frames from every peer: votes into the gate, everything else
    // to whatever handler was registered for its type. Returns votes delivered.
    // Re-links any seat whose link closed first (Mesh::mend), so a validator
    // that restarted rejoins wherever this node happens to be waiting.
    std::size_t pump() {
        mesh_.mend();
        return tx_->pump();
    }

    // Register a handler for a non-vote message the chain carries (transactions
    // today). One place decides what this node listens for.
    void on(std::uint8_t type, Sink h) { tx_->on(type, std::move(h)); }
    void on(std::uint8_t type, SeatSink h) { tx_->on(type, std::move(h)); }

    // Send one framed payload to one seat; false when no link to it is open.
    bool send(std::uint32_t seat, std::uint8_t type, const std::vector<std::uint8_t>& payload) {
        return tx_->send(seat, type, payload);
    }

    // A height this node took from its peers rather than deciding: mark it
    // decided and durably advance the vote journal's high-water mark, so this
    // node can never sign a sibling of it even across a crash or restart.
    // Returns false if a configured durable journal failed to persist.
    bool finalized(std::uint64_t height);

    // Send one framed payload to every peer.
    void gossip(std::uint8_t type, const std::vector<std::uint8_t>& payload) {
        tx_->gossip(type, payload);
    }

    bool isFinal(const lux::consensus::BlockId& b) const { return node_->isFinal(b); }
    std::optional<lux::consensus::QuorumCert> cert(const lux::consensus::BlockId& b) const {
        return node_->cert(b);
    }
    bool verifyCert(const lux::consensus::QuorumCert& c) const { return node_->verifyCert(c); }

    // The finalization observer's step, and the reason node embeds the Party: a
    // height that carries a VERIFYING quorum cert is decided, so advance the
    // decided-height frontier. From then on the Party refuses to sign at that
    // height at all, which is what stops a late sibling from ever collecting this
    // validator's second signature (consensus node.hpp mark_finalized_through
    // names the embedder as the caller — this is that call). Returns the cert, or
    // nullopt if the block is not final or its cert does not verify.
    //
    // The caller must make the height durable, so that the next boot can supply it
    // as HostConfig::accepted. This call moves the IN-MEMORY frontier only.
    std::optional<lux::consensus::QuorumCert> accept(const lux::consensus::VotePosition& pos);

    std::uint32_t index()         const noexcept { return cfg_.index; }
    std::uint16_t port()          const noexcept { return mesh_.port(); }
    std::size_t   peer_count()    const noexcept { return tx_->peer_count(); }
    const VoteJournal* vote_journal() const noexcept { return journal_.get(); }
    std::uint64_t votes_refused() const noexcept { return votes_refused_; }

private:
    // Deliver one inbound vote, holding on to it if it names a block this node
    // has not registered yet. Bounded — an unbounded early-vote buffer is a
    // peer-controlled allocation.
    void deliver(const lux::consensus::SignedVote& v);
    void replay();
    bool guard_broadcast(const lux::consensus::SignedVote& v);
    void prune_submitted(std::uint64_t height);

    HostConfig                             cfg_;
    // Declaration order is the construction order, and it is load-bearing: the
    // journal must outlive the transport guard that borrows it, the transport
    // must outlive the Mesh that hands it sockets, and both must outlive the
    // Party that votes over them.
    std::unique_ptr<VoteJournal>            journal_;
    std::unique_ptr<MeshVoteTransport>      tx_;
    Mesh                                    mesh_;
    std::unique_ptr<lux::consensus::Party>  node_;

    std::map<lux::consensus::BlockId, lux::consensus::VotePosition> submitted_;
    std::uint64_t                                                   votes_refused_ = 0;

    // Votes that arrived before their block was registered here. Held only until
    // the next submit(); a vote that is still unknown after a replay is dropped,
    // so this never grows across heights.
    std::vector<lux::consensus::SignedVote> early_;
};

// How many early votes are held. A vote is 176 bytes and the set is a few tens
// of validators, so a few hundred covers every honest case with room to spare
// while bounding what a peer can make this node hold.
inline constexpr std::size_t kMaxEarlyVotes = 512;

}  // namespace lux::node

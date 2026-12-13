// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// mesh.hpp — forming the mesh: bind a listener, reach the configured peers, and
// hand each connected socket to a transport.
//
// This is the SOCKET half of a node, and it is only that. It knows who it is
// (an index), where to listen, whom to dial, and where to put an fd once the
// link exists. It has no Node, no gate, no vote, no finality rule — the same
// line MeshVoteTransport already draws between framing and consensus, drawn
// once more between connecting and framing.
//
// Drawing it here is what lets one mesh serve two drivers: Node2Host, which
// runs a bare consensus::Party, and a chain built on lux-cpp/sdk, which runs its
// own validator over the same wire. Neither has to reimplement the dance, and
// neither can drift from the other about who dials whom.
//
// THE MESH IS NOT THE QUORUM. connect() returns how many peers it reached
// within one deadline; it never demands all of them. The finality rule already
// says how many votes are enough, and stating it a second time as "every peer
// must connect" would only be a way to disagree with it — one absent validator
// would take down a cluster the ⅔ rule calls healthy. The caller reads the
// returned count against the rule it already has.
//
// Concurrency: one Mesh is driven by ONE thread. It holds no consensus state,
// so there is nothing here to lock.

#pragma once

#include "lux/node/mesh_vote_transport.hpp"
#include "lux/node/pq_handshake.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>

namespace lux::node {

struct PeerAddr {
    std::string   host;
    std::uint16_t port;
};

// HOW A MESH GREETS, and what a greeting is worth.
//
// It used to be four plaintext bytes: an index the dialer CLAIMED, checked only
// against the slots the acceptor happened to be waiting on. Anyone who could
// reach the port could claim a seat, and the comment here said so — safety was
// argued from the vote gate downstream, never from the link.
//
// Now the link is the validator handshake (LP-10602): both ends sign a running
// transcript with their ML-DSA-65 identity, and the seat is where the committee
// says that identity's name sits (LP-10603). A stranger cannot take a seat,
// because it cannot sign for the name the seat belongs to — and there is one
// greeting on this wire rather than two.
struct Link {
    // The identity this node proves. Held by value: a mesh outlives whatever
    // read the keys off disk.
    pq::Identity                 me;
    // The chain both the handshake and the committee derive names under. The
    // same 32 bytes, or the name proved is not the name seated.
    std::array<std::uint8_t, 32> chain{};
    // Who a proven name is, in seats. Empty answer: not a validator here, and
    // the link is dropped.
    std::function<std::optional<std::uint32_t>(const std::array<std::uint8_t, 20>&)> seat;
};

// Every blocking operation on a peer socket is bounded by this window, so no
// single peer can hold the node: a handshake that never arrives times out, and a
// peer that stops reading makes broadcast fail (and be evicted) rather than hang.
inline constexpr int kPeerIoTimeoutMs = 2000;

// How long ONE dial attempt may take. A dial that is refused fails at once, but
// a dial that is dropped — a firewall, a host that is gone, a port bound and
// never listened on — reports nothing and runs to its timeout. Giving such a
// dial the whole remaining phase means the peers after it in index order are
// never dialled at all, so each attempt gets a slice and an unreachable peer is
// retried on the next round instead of consuming the round.
inline constexpr int kDialAttemptMs = 250;

class Mesh {
public:
    // `index` is this node's own seat — it decides dial direction. `how` is the
    // greeting, and it is what turns a claimed seat into a proven one; it
    // outlives this Mesh. `tx` receives every connected socket and outlives it
    // too.
    Mesh(std::uint32_t index, MeshVoteTransport& tx, const Link& how) noexcept
        : index_(index), tx_(tx), link_(how) {}
    ~Mesh();

    Mesh(const Mesh&) = delete;
    Mesh& operator=(const Mesh&) = delete;

    // Bind host:port and listen. `host` is an IPv4 address: 127.0.0.1 serves
    // this machine only, 0.0.0.0 every interface — what a validator in a pod
    // binds, since its peers dial it from other pods. Returns the port actually
    // bound (which resolves a requested 0). Throws std::runtime_error at the
    // boundary on failure, a host that is not an IPv4 address among them. Must
    // precede connect().
    std::uint16_t listen_bind(const std::string& host, std::uint16_t port);

    // Reach as many of `peers` as possible within ONE deadline that covers the
    // whole phase — accepting, dialing, and the index handshake alike. The lower-
    // indexed end of each pair dials and the higher-indexed end accepts, so a pair
    // has exactly one connection; accepts and dials are swept together, so an
    // absent low-indexed peer cannot starve the dials. Returns the number of peers
    // connected (== the transport's peer_count()).
    std::size_t connect(const std::map<std::uint32_t, PeerAddr>& peers, int deadline_ms = 10000);

    // Re-link the seats whose links have closed, without waiting. A validator
    // that restarted comes back on the same address and dials, or waits to be
    // dialled, under the same per-pair rule as `connect`; a mesh that only ever
    // formed once would leave it outside a committee that is still running —
    // the restarted seat finds no quorum and exits, every time. Accepts whatever
    // inbound greeting is waiting, and dials a missing higher seat at most once
    // a second. Returns the links added.
    std::size_t mend();

    std::uint32_t index() const noexcept { return index_; }
    std::uint16_t port()  const noexcept { return bound_port_; }

private:
    // Take one inbound peer off the listen backlog: accept(), then answer its
    // greeting as the responder. Sets `peer_index` to the seat the peer PROVED,
    // not one it asserted. Returns the connected fd, or -1.
    int accept_one(std::uint32_t& peer_index);
    // One dial attempt (no retry — the sweep in connect() owns the retry policy):
    // non-blocking connect bounded by `wait_ms`, then the greeting as the
    // initiator. `expect` is the seat this address was supposed to belong to; an
    // address that turns out to belong to someone else is refused rather than
    // believed. Returns the connected fd, or -1.
    int dial_once(const PeerAddr& a, std::uint32_t expect, int wait_ms);

    std::uint32_t      index_;
    MeshVoteTransport& tx_;
    const Link&        link_;
    int                listen_fd_  = -1;
    std::map<std::uint32_t, PeerAddr> peers_;       // every other seat, from `connect`
    std::map<std::uint32_t, std::chrono::steady_clock::time_point> dialed_;  // last re-dial
    std::uint16_t      bound_port_ = 0;
};

}  // namespace lux::node

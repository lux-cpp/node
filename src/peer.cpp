// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/peer.hpp"

#include "lux/consensus/bls.hpp"
#include "lux/node/peer_wire.hpp"
#include "rlp.hpp"  // lux::node::rlp — sibling in src/, decode + the tiny encode half

#include <evmc/evmc.hpp>
#include <test/state/hash_utils.hpp>  // cevm::keccak256

#include <openssl/sha.h>

#ifdef LUX_NODE_HAS_ZSTD
#include <zstd.h>
#endif

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace lux::node::peer {

namespace {

using peer_wire::Tag;

Id sha256_id(std::span<const std::uint8_t> in) noexcept {
    Id out{};
    SHA256(in.data(), in.size(), out.data());
    return out;
}
Id keccak_id(std::span<const std::uint8_t> in) noexcept {
    const evmc::bytes32 h = cevm::keccak256({in.data(), in.size()});
    Id out{};
    std::memcpy(out.data(), h.bytes, 32);
    return out;
}

void put_u32_be(std::vector<std::uint8_t>& b, std::uint32_t v) {
    b.push_back(std::uint8_t(v >> 24));
    b.push_back(std::uint8_t(v >> 16));
    b.push_back(std::uint8_t(v >> 8));
    b.push_back(std::uint8_t(v));
}

// One frame's BODY (tag byte included at [0]) off the wire: the 4-byte BE
// length prefix, then exactly that many bytes. Once the length has been
// read, this side is COMMITTED to the body arriving — a timeout on the body
// itself is never "quiet" (that distinction only applies to the wait BETWEEN
// frames), so a `Quiet` on the body read is reinterpreted as `Desync` here,
// in the one place that knows which read is which.
std::vector<std::uint8_t> read_frame_body(peer_tls::Connection& conn, std::chrono::milliseconds deadline) {
    std::array<std::uint8_t, 4> len_bytes{};
    conn.read_exact(len_bytes, deadline);  // may legitimately throw Quiet — no frame started yet
    const std::uint32_t length = (std::uint32_t(len_bytes[0]) << 24) | (std::uint32_t(len_bytes[1]) << 16) |
                                 (std::uint32_t(len_bytes[2]) << 8) | std::uint32_t(len_bytes[3]);
    if (length == 0 || length > peer_wire::kMessageMax + 1) throw peer_tls::Desync{};
    std::vector<std::uint8_t> body(length);
    try {
        conn.read_exact(body, deadline);
    } catch (const peer_tls::Quiet&) {
        throw peer_tls::Desync{};  // mid-frame: silence here means desync, not quiet
    }
    return body;
}

}  // namespace

Peer Peer::connect(const std::string& host, std::uint16_t port, const staking::Identity& id,
                   Profile profile, std::uint32_t network_id, std::uint16_t advertise_port,
                   std::chrono::milliseconds timeout,
                   std::array<std::uint8_t, 4> advertise_ip) {
    auto conn = peer_tls::Connection::connect(host, port, id.cert_der(), id.ec_key(), timeout);
    Peer p(std::move(conn), id, network_id, advertise_port, advertise_ip);
    if (requires_pq(profile)) p.secure(timeout);
    return p;
}

// The strict-PQ handshake, over the session TLS has just established and
// before a single p2p byte. `pq::run_initiator` owns the protocol and knows
// nothing about this transport; the two lambdas below are the whole binding,
// and they are the only place in this repository that writes a PQ frame.
//
// The dialer initiates, and that is not a preference: luxd assigns the role
// by direction (`isIngress == false` initiates), so a peer this node dialled
// is always the responder and there is nothing to negotiate.
void Peer::secure(std::chrono::milliseconds deadline) {
    const auto until = std::chrono::steady_clock::now() + deadline;
    auto left = [&] {
        const auto now = std::chrono::steady_clock::now();
        return now >= until ? std::chrono::milliseconds(0)
                            : std::chrono::duration_cast<std::chrono::milliseconds>(until - now);
    };

    const auto channel =
        conn_.export_keying_material(pq::kTLSExporterLabel, pq::kTLSExporterSize);

    const auto outcome = pq::run_initiator(
        id_->mldsa(),
        [&](std::span<const std::uint8_t> body) { conn_.write_all(pq::frame(body)); },
        [&] {
            std::array<std::uint8_t, 4> header{};
            // Silence here is not the quiet of a healthy idle link: this side
            // has already sent INIT, and luxd answers it before anything else
            // it will ever send, so a deadline with nothing on it means the
            // peer refused us rather than that it had nothing to say.
            try {
                conn_.read_exact(header, left());
            } catch (const peer_tls::Quiet&) {
                throw std::runtime_error("peer: luxd sent no PQ RESP");
            }
            std::vector<std::uint8_t> body(pq::body_size(header));
            conn_.read_exact(body, left());
            return body;
        },
        /*chain_id=*/{},
        channel);

    if (!outcome.ok) throw std::runtime_error("peer: PQ handshake refused: " + outcome.error);

    // luxd has just replaced its notion of who is on this link with the
    // key-derived NodeID, and so must this side: every later message that
    // names this validator — the quorum vote above all — has to name it the
    // way the peer now files it.
    peer_node_id_ = outcome.peer_node_id;
    node_id_      = id_->mldsa().node_id();
}

void Peer::send_handshake() {
    peer_wire::Writer w;
    const std::uint64_t now = std::uint64_t(std::time(nullptr));
    const auto& v4 = advertise_ip_;

    w.u32(network_id_);
    w.u64(now);                                                              // myTime
    w.bytes(std::span<const std::uint8_t>(v4.data(), v4.size()));            // ip FIELD: raw v4 bytes
    w.u32(std::uint32_t(advertise_port_));
    w.u64(now);                                                              // signTime

    const auto preimage = staking::signed_ip(v4, advertise_port_, now);
    const auto ecdsa_sig =
        id_->sign_ecdsa_sha256(std::span<const std::uint8_t>(preimage.data(), preimage.size()));
    w.bytes(ecdsa_sig);                                                       // ipNodeIdSig (DER)
    w.list_bytes({});                                                        // tracked chains, empty

    w.present();                                                             // Client
    w.text("lux");
    w.u32(1);
    w.u32(37);
    w.u32(19);

    w.list_u32({});                                                          // supportedLps
    w.list_u32({});                                                          // objectedLps
    w.absent();                                                              // known-peers bloom filter

    const auto bls_pop = id_->pop_sign(std::span<const std::uint8_t>(preimage.data(), preimage.size()));
    w.bytes(std::span<const std::uint8_t>(bls_pop.data(), bls_pop.size()));  // ipBlsSig

    w.boolean(true);                                                        // track all chains

    conn_.write_all(w.frame(Tag::Handshake));
}

void Peer::send_peer_list() {
    peer_wire::Writer w;
    w.u32(0);  // zero ClaimedIpPort entries — an empty PeerList is enough to count
    conn_.write_all(w.frame(Tag::PeerList));
    sent_peer_list_ = true;
}

void Peer::send_pong() {
    peer_wire::Writer w;
    w.u32(100);  // uptime pct — must not exceed 100 or luxd drops this peer
    w.u32(0);
    conn_.write_all(w.frame(Tag::Pong));
}

namespace {
void send_chits(peer_tls::Connection& conn, std::span<const std::uint8_t> chain_id_bytes,
                std::uint32_t request_id, const Id& preferred, const Id& accepted,
                std::uint64_t height) {
    peer_wire::Writer w;
    w.bytes(chain_id_bytes);
    w.u32(request_id);
    w.bytes(std::span<const std::uint8_t>(preferred.data(), preferred.size()));  // preferred
    w.bytes(std::span<const std::uint8_t>(preferred.data(), preferred.size()));  // preferredAtHeight
    w.bytes(std::span<const std::uint8_t>(accepted.data(), accepted.size()));    // accepted
    w.u64(height);
    conn.write_all(w.frame(Tag::Chits));
}

std::optional<Peer::InnerHeader> decode_header_fields(const lux::node::rlp::Item& hdr) {
    if (!hdr.list) return std::nullopt;
    auto fields = lux::node::rlp::items(hdr.payload);
    if (!fields || fields->size() < 15) return std::nullopt;
    const auto& parent_item = (*fields)[0];
    const auto& state_item  = (*fields)[3];
    if (parent_item.list || parent_item.payload.size() != 32) return std::nullopt;
    if (state_item.list || state_item.payload.size() != 32) return std::nullopt;
    const auto number = lux::node::rlp::u64((*fields)[8]);
    if (!number) return std::nullopt;

    Peer::InnerHeader out;
    out.canonical_id = keccak_id(hdr.raw);
    std::copy(parent_item.payload.begin(), parent_item.payload.end(), out.parent_canonical_id.begin());
    std::copy(state_item.payload.begin(), state_item.payload.end(), out.state_root.begin());
    out.height = *number;
    return out;
}

std::string hex32(const Id& id) {
    static constexpr char d[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (auto c : id) { out.push_back(d[c >> 4]); out.push_back(d[c & 0xf]); }
    return out;
}
}  // namespace

std::span<const std::uint8_t> Peer::unsigned_prefix(std::span<const std::uint8_t> container) noexcept {
    if (container.size() >= 16 && container[0] == 'Z' && container[1] == 'A' &&
        container[2] == 'P' && container[3] == 0x00) {
        const std::uint32_t n = std::uint32_t(container[12]) |
                                (std::uint32_t(container[13]) << 8) |
                                (std::uint32_t(container[14]) << 16) |
                                (std::uint32_t(container[15]) << 24);
        if (n >= 16 && n <= container.size()) {
            return container.subspan(0, n);
        }
    }
    return container;
}

std::optional<Peer::InnerHeader> Peer::parse_inner_header(std::span<const std::uint8_t> container) {
    const auto slice = unsigned_prefix(container);
    for (std::size_t off = 0; off < slice.size(); ++off) {
        const auto candidate = slice.subspan(off);
        auto outer = lux::node::rlp::item(candidate);
        if (!outer || !outer->list || off + outer->raw.size() != slice.size()) continue;
        // Standard Go/EVM block is RLP([header, txs, uncles, ...]) where item 0 is the header list.
        if (auto outer_items = lux::node::rlp::items(outer->payload); outer_items && !outer_items->empty()) {
            if (auto h = decode_header_fields((*outer_items)[0])) return h;
        }
        // Fallback: container ended directly with a bare header RLP list.
        if (auto h = decode_header_fields(*outer)) return h;
    }
    return std::nullopt;
}

void Peer::remember_pending(const Id& outer_id, std::uint64_t height) {
    for (const auto& p : pending_)
        if (p.outer_id == outer_id) return;
    if (pending_.size() >= 64) pending_.erase(pending_.begin());
    pending_.push_back(PendingBlock{outer_id, height});
}

void Peer::follow_certified(const Id& outer_id) {
    std::uint64_t cert_height = 0;
    bool found = false;
    for (const auto& p : pending_) {
        if (p.outer_id == outer_id) {
            cert_height = p.height;
            found = true;
            break;
        }
    }
    if (!found) return;
    if (!frontier_ || cert_height > frontier_->height) {
        frontier_ = Frontier{outer_id, cert_height};
        std::printf("lux-join: certified height=%llu outer=0x%s\n",
                    static_cast<unsigned long long>(cert_height), hex32(outer_id).c_str());
        std::fflush(stdout);
    }
    pending_.erase(std::remove_if(pending_.begin(), pending_.end(),
                                  [cert_height](const PendingBlock& p) { return p.height <= cert_height; }),
                   pending_.end());
}

void Peer::handle_push_query(std::span<const std::uint8_t> body) {
    peer_wire::Reader r(body);
    r.tag();  // PushQuery — already dispatched on
    const auto chain_id_bytes = r.bytes();
    const std::uint32_t request_id = r.u32();
    (void)r.u64();  // deadline — not enforced by this minimal responder
    const auto container = r.bytes();

    const Id outer_id = sha256_id(unsigned_prefix(container));
    const auto inner = parse_inner_header(container);
    if (inner) remember_pending(outer_id, inner->height);

    // Chits report preferred=outer_id and accepted=our current certified frontier.
    if (frontier_ && ballot_ && chain_id_bytes.size() == 32 &&
        std::memcmp(chain_id_bytes.data(), ballot_->chain_id.data(), 32) == 0) {
        send_chits(conn_, chain_id_bytes, request_id, outer_id, frontier_->outer_id, frontier_->height);
    }

    if (!inner) return;
    if (ballot_ && (chain_id_bytes.size() != 32 ||
                    std::memcmp(chain_id_bytes.data(), ballot_->chain_id.data(), 32) != 0)) {
        return;
    }

    cast_vote(outer_id, inner->canonical_id, inner->parent_canonical_id, inner->state_root, inner->height);
}

void Peer::handle_get_accepted_frontier(std::span<const std::uint8_t> body) {
    if (!frontier_ || !ballot_) return;
    peer_wire::Reader r(body);
    r.tag();
    const auto chain_id_bytes = r.bytes();
    const std::uint32_t request_id = r.u32();
    if (chain_id_bytes.size() != 32 ||
        std::memcmp(chain_id_bytes.data(), ballot_->chain_id.data(), 32) != 0) {
        return;
    }
    peer_wire::Writer w;
    w.bytes(chain_id_bytes);
    w.u32(request_id);
    w.bytes(std::span<const std::uint8_t>(frontier_->outer_id.data(), frontier_->outer_id.size()));
    conn_.write_all(w.frame(Tag::AcceptedFrontier));
}

void Peer::handle_get_accepted(std::span<const std::uint8_t> body) {
    if (!frontier_ || !ballot_) return;
    peer_wire::Reader r(body);
    r.tag();
    const auto chain_id_bytes = r.bytes();
    const std::uint32_t request_id = r.u32();
    (void)r.u64();  // deadline
    std::vector<std::vector<std::uint8_t>> known;
    if (chain_id_bytes.size() == 32 &&
        std::memcmp(chain_id_bytes.data(), ballot_->chain_id.data(), 32) == 0) {
        const auto ids = r.list_bytes();
        for (const auto& cid : ids) {
            if (cid.size() == 32 && std::memcmp(cid.data(), frontier_->outer_id.data(), 32) == 0) {
                known.push_back(cid);
            }
        }
    }
    peer_wire::Writer w;
    w.bytes(chain_id_bytes);
    w.u32(request_id);
    w.list_bytes(known);
    conn_.write_all(w.frame(Tag::Accepted));
}

void Peer::handle_gossip(std::span<const std::uint8_t> body) {
    peer_wire::Reader r(body);
    r.tag();
    const auto chain_id_bytes = r.bytes();
    const auto app = r.bytes();
    if (ballot_ && (chain_id_bytes.size() != 32 ||
                    std::memcmp(chain_id_bytes.data(), ballot_->chain_id.data(), 32) != 0)) {
        return;
    }
    // "LXQ\x01" || kind(1) || outerBlockID(32) || payload
    if (app.size() >= 37 && app[0] == 'L' && app[1] == 'X' && app[2] == 'Q' && app[3] == 0x01) {
        const std::uint8_t kind = app[4];
        if (kind == 0x02) {  // CERT
            Id outer_id{};
            std::memcpy(outer_id.data(), app.data() + 5, 32);
            follow_certified(outer_id);
        }
    }
}

void Peer::cast_vote(const Id& outer_id, const Id& canonical_id, const Id& parent_canonical_id,
                     const Id& state_root, std::uint64_t height) {
    if (!ballot_) return;  // not told which chain/set-root to vote under yet

    lux::consensus::VotePosition pos{};
    pos.chain_id             = ballot_->chain_id;
    pos.height                = height;
    pos.round                 = 0;
    // Go's degrade applies when a VM has no separate transport envelope; here
    // there genuinely is one (the proposervm container luxd sent), but this
    // responder does not track it beyond the outer id used for the envelope
    // address, so the transport axes mirror node.rs's own field assignment:
    // canonical stands in for both.
    pos.block_id              = canonical_id;
    pos.parent_id              = parent_canonical_id;
    pos.canonical_id           = canonical_id;
    pos.parent_canonical_id    = parent_canonical_id;
    pos.execution_state_root  = ballot_->binding.effective_state_root(height, state_root);
    pos.payload_root          = Id{};
    pos.validator_set_root    = ballot_->validator_set_root;

    // Persist to durable vote journal BEFORE signing or emitting on the wire.
    if (journal_ && journal_->admit(pos, /*accept=*/true) != VoteRefusal::None) {
        ++votes_refused_;
        return;
    }

    const auto message = lux::consensus::canonical_vote_message(pos, /*accept=*/true);

    std::array<std::uint8_t, 96> sig{};
    if (lux::consensus::bls::sign(id_->bls_sk().data(), message.data(), message.size(), sig.data()) != 0)
        return;

    // quorum::vote payload: nodeID(20) || sigLen(u32 BE) || sig — Go's
    // chains/quorum.go `encodeSignedVote`. The NodeID is the one this LINK
    // is known by, which on a strict-PQ chain is the ML-DSA-derived one: a
    // vote naming the TLS-cert NodeID after the PQ handshake has run names a
    // validator luxd no longer has under that name.
    std::vector<std::uint8_t> payload;
    payload.insert(payload.end(), node_id_.begin(), node_id_.end());
    put_u32_be(payload, std::uint32_t(sig.size()));
    payload.insert(payload.end(), sig.begin(), sig.end());

    // Envelope: "LXQ\x01" || kind(1=VOTE) || OUTER container id || payload.
    // The OUTER id, not the canonical one — this is the key luxd's
    // `pendingBlocks` looks the vote up by; addressed to the inner id it is
    // "buffered, never counted".
    std::vector<std::uint8_t> envelope{'L', 'X', 'Q', 0x01, 0x01};
    envelope.insert(envelope.end(), outer_id.begin(), outer_id.end());
    envelope.insert(envelope.end(), payload.begin(), payload.end());

    peer_wire::Writer w;
    w.bytes(std::span<const std::uint8_t>(ballot_->chain_id.data(), ballot_->chain_id.size()));
    w.bytes(envelope);
    conn_.write_all(w.frame(Tag::Gossip));
    ++votes_cast_;
    std::printf("lux-join: voted height=%llu block=0x%s stateRoot=0x%s outer=0x%s\n",
                static_cast<unsigned long long>(height), hex32(canonical_id).c_str(),
                hex32(state_root).c_str(), hex32(outer_id).c_str());
    std::fflush(stdout);
}

void Peer::track(const Ballot& ballot, const Frontier& initial) {
    ballot_   = ballot;
    frontier_ = initial;
}

std::vector<std::uint8_t> unwrap_zstd_frame(std::span<const std::uint8_t> body) {
#ifdef LUX_NODE_HAS_ZSTD
    peer_wire::Reader r(body);
    if (r.tag() != Tag::CompressedZstd)
        throw std::runtime_error("peer: expected Tag::CompressedZstd");
    const auto packed = r.bytes();

    constexpr std::size_t kMaxInner = std::size_t(peer_wire::kMessageMax) + 1;
    ZSTD_DStream* dstream = ZSTD_createDStream();
    if (!dstream) throw std::runtime_error("peer: ZSTD_createDStream failed");
    struct Guard {
        ZSTD_DStream* p;
        ~Guard() { ZSTD_freeDStream(p); }
    } guard{dstream};

    const std::size_t init_rc = ZSTD_initDStream(dstream);
    if (ZSTD_isError(init_rc))
        throw std::runtime_error(std::string("peer: ZSTD_initDStream: ") + ZSTD_getErrorName(init_rc));

    ZSTD_inBuffer in{packed.data(), packed.size(), 0};
    std::vector<std::uint8_t> out;
    std::array<std::uint8_t, 16384> chunk{};
    std::size_t ret = 0;
    while (in.pos < in.size) {
        ZSTD_outBuffer ob{chunk.data(), chunk.size(), 0};
        ret = ZSTD_decompressStream(dstream, &ob, &in);
        if (ZSTD_isError(ret))
            throw std::runtime_error(std::string("peer: ZSTD_decompressStream: ") + ZSTD_getErrorName(ret));
        if (out.size() + ob.pos > kMaxInner)
            throw peer_wire::Oversize{};
        out.insert(out.end(), chunk.data(), chunk.data() + ob.pos);
        if (ret == 0) break;
    }
    if (ret != 0) throw std::runtime_error("peer: truncated zstd frame");
    if (out.empty()) throw std::runtime_error("peer: empty zstd frame");
    if (out[0] == std::uint8_t(Tag::CompressedZstd))
        throw std::runtime_error("peer: nested CompressedZstd frame refused");
    return out;
#else
    (void)body;
    throw std::runtime_error("peer: zstd support not compiled in");
#endif
}

void Peer::dispatch_frame(std::span<const std::uint8_t> body) {
    peer_wire::Reader r(body);
    const auto tag = r.tag();
    switch (tag) {
        case Tag::Ping:
            send_pong();
            break;
        case Tag::Pong:
            break;
        case Tag::Handshake:
            // Reaching here already proves the TLS layer and this side's OWN
            // outbound Handshake were accepted (luxd would simply have closed
            // the socket otherwise). Answering with our PeerList is what
            // flips luxd's OWN `finishedHandshake` for this link.
            if (!sent_peer_list_) send_peer_list();
            break;
        case Tag::GetPeerList:
            send_peer_list();
            break;
        case Tag::PeerList:
            accepted_ = true;  // this flips OUR finishedHandshake — not the Handshake exchange itself
            break;
        case Tag::GetAcceptedFrontier:
            handle_get_accepted_frontier(body);
            break;
        case Tag::GetAccepted:
            handle_get_accepted(body);
            break;
        case Tag::PushQuery:
            handle_push_query(body);
            break;
        case Tag::Gossip:
            handle_gossip(body);
            break;
        default:
            break;  // read and drop — outside this responder's surface for now
    }
}

void Peer::read_frame_dispatch(std::chrono::milliseconds deadline) {
    auto body = read_frame_body(conn_, deadline);
    if (!body.empty() && body[0] == std::uint8_t(Tag::CompressedZstd)) {
        body = unwrap_zstd_frame(body);
    }
    dispatch_frame(body);
}

void Peer::join(std::chrono::milliseconds deadline) {
    send_handshake();
    const auto until = std::chrono::steady_clock::now() + deadline;
    while (!accepted_) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= until) throw std::runtime_error("peer: join timed out waiting for PeerList");
        read_frame_dispatch(std::chrono::duration_cast<std::chrono::milliseconds>(until - now));
    }
}

void Peer::step(std::chrono::milliseconds deadline) { read_frame_dispatch(deadline); }

}  // namespace lux::node::peer

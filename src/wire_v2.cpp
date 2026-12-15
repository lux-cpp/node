// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/wire_v2.hpp"

#include "lux/node/keccak.hpp"

#include <openssl/aead.h>

#include <algorithm>
#include <cstring>

namespace lux::node::wire_v2 {

namespace {

constexpr std::string_view kKeyDeriveFunc = "WireV2Key";
constexpr std::string_view kKeyCustomI2R  = "LUX_WIRE_V2_I2R";
constexpr std::string_view kKeyCustomR2I  = "LUX_WIRE_V2_R2I";

bool is_zero_node(const std::array<std::uint8_t, kNodeIdLen>& id) noexcept {
    return std::all_of(id.begin(), id.end(), [](std::uint8_t b) { return b == 0; });
}

void put_u16_be(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v));
}

void put_u32_be(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v >> 24));
    out.push_back(static_cast<std::uint8_t>(v >> 16));
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v));
}

void put_u64_be(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        out.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
    }
}

std::uint16_t get_u16_be(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((std::uint16_t(p[0]) << 8) | std::uint16_t(p[1]));
}

std::uint32_t get_u32_be(const std::uint8_t* p) noexcept {
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
           (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
}

std::uint64_t get_u64_be(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | std::uint64_t(p[i]);
    return v;
}

std::array<std::uint8_t, 12> make_nonce(std::uint64_t seq) noexcept {
    std::array<std::uint8_t, 12> n{};
    for (int i = 0; i < 8; ++i) {
        n[4 + std::size_t(i)] = static_cast<std::uint8_t>(seq >> ((7 - i) * 8));
    }
    return n;
}

std::array<std::uint8_t, 1 + kChainIdLen> make_aad(std::uint8_t msg_type,
                                                   const std::array<std::uint8_t, 32>& chain_id) noexcept {
    std::array<std::uint8_t, 1 + kChainIdLen> aad{};
    aad[0] = msg_type;
    std::memcpy(aad.data() + 1, chain_id.data(), chain_id.size());
    return aad;
}

Error validate_vote_fields(const std::array<std::uint8_t, kVoteMessageLen>& msg,
                           const std::array<std::uint8_t, kNodeIdLen>& node_id) noexcept {
    if (std::memcmp(msg.data(), kVoteDomainPrefix.data(), kVoteDomainPrefix.size()) != 0) {
        return Error::BadVote;
    }
    if (msg[kVoteMessageLen - 1] > 1) {
        return Error::BadVote;
    }
    if (is_zero_node(node_id)) {
        return Error::ZeroNodeId;
    }
    return Error::Ok;
}

bool greet_write_fd(int fd, std::span<const std::uint8_t> body) {
    try {
        const auto framed = pq::frame(body);
        return lux::zap::write_exact(fd, framed.data(), framed.size());
    } catch (...) {
        return false;
    }
}

std::vector<std::uint8_t> greet_read_fd(int fd) {
    std::array<std::uint8_t, 4> head{};
    if (!lux::zap::read_exact(fd, head.data(), head.size())) return {};
    std::uint32_t n = 0;
    try {
        n = pq::body_size(head);
    } catch (...) {
        return {};
    }
    std::vector<std::uint8_t> body(n);
    if (n > 0 && !lux::zap::read_exact(fd, body.data(), body.size())) return {};
    return body;
}

}  // namespace

Result<std::vector<std::uint8_t>> encode_frame(std::uint8_t msg_type,
                                               std::span<const std::uint8_t> payload) {
    if (payload.size() > lux::zap::MaxMessageSize) {
        return Result<std::vector<std::uint8_t>>::fail(Error::FrameTooLarge);
    }
    std::vector<std::uint8_t> out;
    out.reserve(lux::zap::HeaderSize + payload.size());
    put_u32_be(out, static_cast<std::uint32_t>(payload.size()));
    out.push_back(msg_type);
    out.insert(out.end(), payload.begin(), payload.end());
    return Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

Result<DecodedFrame> decode_frame(std::span<const std::uint8_t> raw, std::uint32_t max_payload) {
    if (raw.size() < lux::zap::HeaderSize) {
        return Result<DecodedFrame>::fail(Error::Truncated);
    }
    const std::uint32_t cap = std::min(max_payload, lux::zap::MaxMessageSize);
    const std::uint32_t n   = get_u32_be(raw.data());
    if (n > cap) {
        return Result<DecodedFrame>::fail(Error::FrameTooLarge);
    }
    const std::size_t expected = lux::zap::HeaderSize + std::size_t(n);
    if (raw.size() < expected) {
        return Result<DecodedFrame>::fail(Error::Truncated);
    }
    if (raw.size() > expected) {
        return Result<DecodedFrame>::fail(Error::TrailingBytes);
    }
    DecodedFrame f;
    f.msg_type = raw[4];
    f.payload.assign(raw.begin() + lux::zap::HeaderSize, raw.end());
    return Result<DecodedFrame>::ok(std::move(f));
}

Error write_frame_fd(int fd, std::uint8_t msg_type, std::span<const std::uint8_t> payload) {
    auto encoded = encode_frame(msg_type, payload);
    if (!encoded) return encoded.err;
    if (!lux::zap::write_exact(fd, encoded.value->data(), encoded.value->size())) {
        return Error::Io;
    }
    return Error::Ok;
}

Result<DecodedFrame> read_frame_fd(int fd, std::uint32_t max_payload) {
    const std::uint32_t cap = std::min(max_payload, lux::zap::MaxMessageSize);
    std::array<std::uint8_t, lux::zap::HeaderSize> hdr{};
    if (!lux::zap::read_exact(fd, hdr.data(), hdr.size())) {
        return Result<DecodedFrame>::fail(Error::Io);
    }
    const std::uint32_t n = get_u32_be(hdr.data());
    if (n > cap) {
        return Result<DecodedFrame>::fail(Error::FrameTooLarge);
    }
    DecodedFrame f;
    f.msg_type = hdr[4];
    f.payload.resize(n);
    if (n > 0 && !lux::zap::read_exact(fd, f.payload.data(), n)) {
        return Result<DecodedFrame>::fail(Error::Io);
    }
    return Result<DecodedFrame>::ok(std::move(f));
}

Result<std::vector<std::uint8_t>> Greeting::encode() const {
    if (wire_version < kWireVersionV2) {
        return Result<std::vector<std::uint8_t>>::fail(Error::UnsupportedVersion);
    }
    if ((flags & ~kKnownFlagsMask) != 0) {
        return Result<std::vector<std::uint8_t>>::fail(Error::UnknownFlags);
    }
    if (max_frame < kVotePayloadLen || max_frame > kLinkMax) {
        return Result<std::vector<std::uint8_t>>::fail(Error::InvalidMaxFrame);
    }
    if (is_zero_node(node_id)) {
        return Result<std::vector<std::uint8_t>>::fail(Error::ZeroNodeId);
    }
    std::vector<std::uint8_t> out;
    out.reserve(kGreetingLen);
    out.insert(out.end(), kGreetingMagic.begin(), kGreetingMagic.end());
    put_u16_be(out, wire_version);
    put_u32_be(out, flags);
    out.insert(out.end(), chain_id.begin(), chain_id.end());
    put_u32_be(out, max_frame);
    out.insert(out.end(), node_id.begin(), node_id.end());
    return Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

Result<Greeting> Greeting::decode(std::span<const std::uint8_t> b) {
    if (b.size() < kGreetingLen) return Result<Greeting>::fail(Error::Truncated);
    if (b.size() > kGreetingLen) return Result<Greeting>::fail(Error::TrailingBytes);
    if (std::memcmp(b.data(), kGreetingMagic.data(), kGreetingMagic.size()) != 0) {
        return Result<Greeting>::fail(Error::BadMagic);
    }
    Greeting g;
    g.wire_version = get_u16_be(b.data() + 4);
    if (g.wire_version < kWireVersionV2) {
        return Result<Greeting>::fail(Error::UnsupportedVersion);
    }
    g.flags = get_u32_be(b.data() + 6);
    if ((g.flags & ~kKnownFlagsMask) != 0) {
        return Result<Greeting>::fail(Error::UnknownFlags);
    }
    std::memcpy(g.chain_id.data(), b.data() + 10, kChainIdLen);
    g.max_frame = get_u32_be(b.data() + 42);
    if (g.max_frame < kVotePayloadLen || g.max_frame > kLinkMax) {
        return Result<Greeting>::fail(Error::InvalidMaxFrame);
    }
    std::memcpy(g.node_id.data(), b.data() + 46, kNodeIdLen);
    if (is_zero_node(g.node_id)) {
        return Result<Greeting>::fail(Error::ZeroNodeId);
    }
    return Result<Greeting>::ok(g);
}

Result<Negotiated> negotiate(const Greeting& local, const Greeting& remote, bool require_aead) {
    if (local.chain_id != remote.chain_id) {
        return Result<Negotiated>::fail(Error::ChainMismatch);
    }
    if (is_zero_node(remote.node_id)) {
        return Result<Negotiated>::fail(Error::ZeroNodeId);
    }
    if (local.node_id == remote.node_id) {
        return Result<Negotiated>::fail(Error::ReflectedPeer);
    }
    const std::uint16_t ver = std::min(local.wire_version, remote.wire_version);
    if (ver < kWireVersionV2) {
        return Result<Negotiated>::fail(Error::UnsupportedVersion);
    }
    const std::uint32_t flags = local.flags & remote.flags;
    if (require_aead && ((flags & kFlagAeadSealed) == 0)) {
        return Result<Negotiated>::fail(Error::AeadRequired);
    }
    const std::uint32_t max_frame = std::min(local.max_frame, remote.max_frame);
    if (max_frame < kVotePayloadLen || max_frame > kLinkMax) {
        return Result<Negotiated>::fail(Error::InvalidMaxFrame);
    }
    Negotiated n;
    n.wire_version = ver;
    n.flags        = flags;
    n.chain_id     = local.chain_id;
    n.max_frame    = max_frame;
    n.peer_node_id = remote.node_id;
    return Result<Negotiated>::ok(n);
}

Result<std::vector<std::uint8_t>> Ask::encode() const {
    if (from == std::numeric_limits<std::uint64_t>::max() || count == 0 || count > kBatchMax) {
        return Result<std::vector<std::uint8_t>>::fail(Error::BadAsk);
    }
    std::vector<std::uint8_t> out;
    out.reserve(kAskLen);
    put_u64_be(out, from);
    put_u32_be(out, count);
    return Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

Result<Ask> Ask::decode(std::span<const std::uint8_t> b) {
    if (b.size() != kAskLen) return Result<Ask>::fail(Error::BadAsk);
    Ask a;
    a.from  = get_u64_be(b.data());
    a.count = get_u32_be(b.data() + 8);
    if (a.from == std::numeric_limits<std::uint64_t>::max() || a.count == 0 ||
        a.count > kBatchMax) {
        return Result<Ask>::fail(Error::BadAsk);
    }
    return Result<Ask>::ok(a);
}

Result<std::vector<std::uint8_t>> Answer::encode() const {
    if (records.size() > kBatchMax) {
        return Result<std::vector<std::uint8_t>>::fail(Error::BadAnswer);
    }
    std::size_t total = kAnswerHeadLen;
    for (const auto& r : records) {
        if (r.block.size() > kLinkMax || r.cert.size() > kLinkMax) {
            return Result<std::vector<std::uint8_t>>::fail(Error::FrameTooLarge);
        }
        total += 8 + r.block.size() + r.cert.size();
        if (total > kLinkMax) {
            return Result<std::vector<std::uint8_t>>::fail(Error::FrameTooLarge);
        }
    }
    lux::zap::Writer w;
    w.write_u64(from);
    w.write_u64(tip);
    w.write_u32(static_cast<std::uint32_t>(records.size()));
    for (const auto& r : records) {
        w.write_bytes(r.block);
        w.write_bytes(r.cert);
    }
    return Result<std::vector<std::uint8_t>>::ok(w.take());
}

Result<Answer> Answer::decode(std::span<const std::uint8_t> b, std::uint32_t max_count) {
    if (b.size() < kAnswerHeadLen) return Result<Answer>::fail(Error::Truncated);
    if (b.size() > kLinkMax) return Result<Answer>::fail(Error::FrameTooLarge);
    lux::zap::Reader r(b.data(), b.size());
    Answer           a;
    std::uint32_t    n = 0;
    if (!r.read_u64(a.from) || !r.read_u64(a.tip) || !r.read_u32(n)) {
        return Result<Answer>::fail(Error::Truncated);
    }
    const std::uint32_t cap = (max_count > 0 && max_count < kBatchMax) ? max_count : kBatchMax;
    if (n > cap) {
        return Result<Answer>::fail(Error::BadAnswer);
    }
    a.records.reserve(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        Record rec;
        if (!r.read_bytes(rec.block) || !r.read_bytes(rec.cert)) {
            return Result<Answer>::fail(Error::Truncated);
        }
        a.records.push_back(std::move(rec));
    }
    if (r.remaining() != 0) {
        return Result<Answer>::fail(Error::TrailingBytes);
    }
    return Result<Answer>::ok(std::move(a));
}

Error validate_tx(std::span<const std::uint8_t> tx) noexcept {
    if (tx.empty() || tx.size() > kTxMax) return Error::BadTx;
    return Error::Ok;
}

Result<std::vector<std::uint8_t>> Proposal::encode() const {
    if (signature.size() != kProposalSigSize || block.empty() || block.size() > kBlockMax) {
        return Result<std::vector<std::uint8_t>>::fail(Error::BadProposal);
    }
    std::vector<std::uint8_t> out;
    out.reserve(kProposalHead + block.size());
    out.push_back(kProposalVersion);
    put_u64_be(out, height);
    put_u64_be(out, slot);
    out.insert(out.end(), signature.begin(), signature.end());
    out.insert(out.end(), block.begin(), block.end());
    return Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

Result<Proposal> Proposal::decode(std::span<const std::uint8_t> b) {
    if (b.size() <= kProposalHead) return Result<Proposal>::fail(Error::BadProposal);
    if (b.size() > kLinkMax) return Result<Proposal>::fail(Error::FrameTooLarge);
    if (b[0] != kProposalVersion) return Result<Proposal>::fail(Error::BadProposal);
    Proposal p;
    p.height = get_u64_be(b.data() + 1);
    p.slot   = get_u64_be(b.data() + 9);
    p.signature.assign(b.begin() + 17, b.begin() + static_cast<std::ptrdiff_t>(kProposalHead));
    p.block.assign(b.begin() + static_cast<std::ptrdiff_t>(kProposalHead), b.end());
    return Result<Proposal>::ok(std::move(p));
}

Result<std::vector<std::uint8_t>> Vote::encode() const {
    if (const auto err = validate_vote_fields(signed_message, node_id); err != Error::Ok) {
        return Result<std::vector<std::uint8_t>>::fail(err);
    }
    lux::zap::Writer w;
    w.write_bytes(signed_message.data(), signed_message.size());
    w.write_bytes(node_id.data(), node_id.size());
    w.write_bytes(signature.data(), signature.size());
    return Result<std::vector<std::uint8_t>>::ok(w.take());
}

Result<Vote> Vote::decode(std::span<const std::uint8_t> b) {
    if (b.size() < kVotePayloadLen) return Result<Vote>::fail(Error::Truncated);
    if (b.size() > kVotePayloadLen) return Result<Vote>::fail(Error::TrailingBytes);
    lux::zap::Reader          r(b.data(), b.size());
    std::vector<std::uint8_t> msg, node, sig;
    if (!r.read_bytes(msg) || !r.read_bytes(node) || !r.read_bytes(sig)) {
        return Result<Vote>::fail(Error::BadVote);
    }
    if (r.remaining() != 0) return Result<Vote>::fail(Error::TrailingBytes);
    if (msg.size() != kVoteMessageLen || node.size() != kNodeIdLen || sig.size() != kBlsSigLen) {
        return Result<Vote>::fail(Error::BadVote);
    }
    Vote v;
    std::memcpy(v.signed_message.data(), msg.data(), kVoteMessageLen);
    std::memcpy(v.node_id.data(), node.data(), kNodeIdLen);
    std::memcpy(v.signature.data(), sig.data(), kBlsSigLen);
    if (const auto err = validate_vote_fields(v.signed_message, v.node_id); err != Error::Ok) {
        return Result<Vote>::fail(err);
    }
    return Result<Vote>::ok(v);
}

DirectionKeys derive_direction_keys(const std::array<std::uint8_t, 32>& aead_key,
                                    const std::array<std::uint8_t, 32>& chain_id) {
    std::array<std::uint8_t, 64> input{};
    std::memcpy(input.data(), aead_key.data(), 32);
    std::memcpy(input.data() + 32, chain_id.data(), 32);
    DirectionKeys keys;
    keccak::cshake256(input, keys.i2r, kKeyDeriveFunc, kKeyCustomI2R);
    keccak::cshake256(input, keys.r2i, kKeyDeriveFunc, kKeyCustomR2I);
    return keys;
}

struct Sealer::Impl {
    EVP_AEAD_CTX send_ctx{};
    EVP_AEAD_CTX recv_ctx{};
    bool         init = false;

    Impl(const std::array<std::uint8_t, 32>& send_key,
         const std::array<std::uint8_t, 32>& recv_key) {
        EVP_AEAD_CTX_zero(&send_ctx);
        EVP_AEAD_CTX_zero(&recv_ctx);
        const EVP_AEAD* aead = EVP_aead_chacha20_poly1305();
        if (EVP_AEAD_CTX_init(&send_ctx, aead, send_key.data(), send_key.size(), kAeadTagSize,
                              nullptr) != 1 ||
            EVP_AEAD_CTX_init(&recv_ctx, aead, recv_key.data(), recv_key.size(), kAeadTagSize,
                              nullptr) != 1) {
            EVP_AEAD_CTX_cleanup(&send_ctx);
            EVP_AEAD_CTX_cleanup(&recv_ctx);
            return;
        }
        init = true;
    }

    ~Impl() {
        if (init) {
            EVP_AEAD_CTX_cleanup(&send_ctx);
            EVP_AEAD_CTX_cleanup(&recv_ctx);
        }
    }
};

Sealer::Sealer(const std::array<std::uint8_t, 32>& aead_key,
               const std::array<std::uint8_t, 32>& chain_id, bool is_initiator)
    : chain_id_(chain_id) {
    const auto keys = derive_direction_keys(aead_key, chain_id);
    impl_ = std::make_unique<Impl>(is_initiator ? keys.i2r : keys.r2i,
                                   is_initiator ? keys.r2i : keys.i2r);
}

Sealer::~Sealer() = default;
Sealer::Sealer(Sealer&&) noexcept = default;
Sealer& Sealer::operator=(Sealer&&) noexcept = default;

Result<std::vector<std::uint8_t>> Sealer::seal(std::uint8_t msg_type,
                                               std::span<const std::uint8_t> plaintext) {
    if (!impl_ || !impl_->init) {
        return Result<std::vector<std::uint8_t>>::fail(Error::CiphertextInvalid);
    }
    if (plaintext.size() > kLinkMax) {
        return Result<std::vector<std::uint8_t>>::fail(Error::FrameTooLarge);
    }
    if (send_seq_ == std::numeric_limits<std::uint64_t>::max()) {
        return Result<std::vector<std::uint8_t>>::fail(Error::NonceExhausted);
    }
    const auto nonce = make_nonce(send_seq_);
    const auto aad   = make_aad(msg_type, chain_id_);
    std::vector<std::uint8_t> out(plaintext.size() + kAeadTagSize);
    std::size_t               out_len = 0;
    if (EVP_AEAD_CTX_seal(&impl_->send_ctx, out.data(), &out_len, out.size(), nonce.data(),
                          nonce.size(), plaintext.data(), plaintext.size(), aad.data(),
                          aad.size()) != 1) {
        return Result<std::vector<std::uint8_t>>::fail(Error::CiphertextInvalid);
    }
    out.resize(out_len);
    ++send_seq_;
    return Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

Result<std::vector<std::uint8_t>> Sealer::open(std::uint8_t msg_type,
                                               std::span<const std::uint8_t> ciphertext) {
    if (!impl_ || !impl_->init) {
        return Result<std::vector<std::uint8_t>>::fail(Error::DecryptFailed);
    }
    if (ciphertext.size() < kAeadTagSize) {
        return Result<std::vector<std::uint8_t>>::fail(Error::CiphertextInvalid);
    }
    if (ciphertext.size() > kSealedLinkMax) {
        return Result<std::vector<std::uint8_t>>::fail(Error::FrameTooLarge);
    }
    if (recv_seq_ == std::numeric_limits<std::uint64_t>::max()) {
        return Result<std::vector<std::uint8_t>>::fail(Error::NonceExhausted);
    }
    const auto nonce = make_nonce(recv_seq_);
    const auto aad   = make_aad(msg_type, chain_id_);
    std::vector<std::uint8_t> out(ciphertext.size() - kAeadTagSize);
    std::size_t               out_len = 0;
    if (EVP_AEAD_CTX_open(&impl_->recv_ctx, out.data(), &out_len, out.size(), nonce.data(),
                          nonce.size(), ciphertext.data(), ciphertext.size(), aad.data(),
                          aad.size()) != 1) {
        return Result<std::vector<std::uint8_t>>::fail(Error::DecryptFailed);
    }
    out.resize(out_len);
    ++recv_seq_;
    return Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

Error Sealer::write_sealed_fd(int fd, std::uint8_t msg_type,
                              std::span<const std::uint8_t> plaintext) {
    auto ct = seal(msg_type, plaintext);
    if (!ct) return ct.err;
    return write_frame_fd(fd, msg_type, *ct.value);
}

Result<DecodedFrame> Sealer::read_sealed_fd(int fd, std::uint32_t max_plain) {
    const std::uint32_t cap   = std::min(max_plain, kLinkMax) + kAeadTagSize;
    auto                frame = read_frame_fd(fd, cap);
    if (!frame) return frame;
    auto pt = open(frame.value->msg_type, frame.value->payload);
    if (!pt) return Result<DecodedFrame>::fail(pt.err);
    DecodedFrame out;
    out.msg_type = frame.value->msg_type;
    out.payload  = std::move(*pt.value);
    return Result<DecodedFrame>::ok(std::move(out));
}

Error Session::write_message(std::uint8_t msg_type, std::span<const std::uint8_t> payload) {
    if (payload.size() > negotiated.max_frame) return Error::FrameTooLarge;
    if (sealer) return sealer->write_sealed_fd(fd, msg_type, payload);
    return write_frame_fd(fd, msg_type, payload);
}

Result<DecodedFrame> Session::read_message() {
    if (sealer) return sealer->read_sealed_fd(fd, negotiated.max_frame);
    return read_frame_fd(fd, negotiated.max_frame);
}

Result<Session> Session::open_fd(int fd, const pq::Identity& me, const pq::HandshakeOptions& opts,
                                 bool is_initiator, std::uint32_t flags, std::uint32_t max_frame,
                                 bool require_aead) {
    const auto wf = [fd](std::span<const std::uint8_t> b) { (void)greet_write_fd(fd, b); };
    const auto rf = [fd] { return greet_read_fd(fd); };
    const auto pq_out = is_initiator ? pq::run_initiator_with(me, wf, rf, opts)
                                     : pq::run_responder_with(me, wf, rf, opts);
    if (!pq_out.ok) {
        return Result<Session>::fail(Error::HandshakeFailed);
    }

    Greeting local;
    local.wire_version = kWireVersionV2;
    local.flags        = flags;
    local.chain_id     = opts.chain_id;
    local.max_frame    = max_frame;
    local.node_id      = me.node_id();
    auto local_payload = local.encode();
    if (!local_payload) return Result<Session>::fail(local_payload.err);

    Result<DecodedFrame> remote_frame;
    if (is_initiator) {
        if (const auto err = write_frame_fd(fd, kMsgGreeting, *local_payload.value);
            err != Error::Ok) {
            return Result<Session>::fail(err);
        }
        remote_frame = read_frame_fd(fd, static_cast<std::uint32_t>(kGreetingLen));
        if (!remote_frame) return Result<Session>::fail(remote_frame.err);
    } else {
        remote_frame = read_frame_fd(fd, static_cast<std::uint32_t>(kGreetingLen));
        if (!remote_frame) return Result<Session>::fail(remote_frame.err);
        if (const auto err = write_frame_fd(fd, kMsgGreeting, *local_payload.value);
            err != Error::Ok) {
            return Result<Session>::fail(err);
        }
    }
    if (remote_frame.value->msg_type != kMsgGreeting) {
        return Result<Session>::fail(Error::UnexpectedMsgType);
    }
    auto remote = Greeting::decode(remote_frame.value->payload);
    if (!remote) return Result<Session>::fail(remote.err);
    if (remote.value->node_id != pq_out.peer_node_id) {
        return Result<Session>::fail(Error::PeerMismatch);
    }
    auto neg = negotiate(local, *remote.value, require_aead);
    if (!neg) return Result<Session>::fail(neg.err);

    Session sess;
    sess.fd           = fd;
    sess.peer_node_id = pq_out.peer_node_id;
    sess.aead_key     = pq_out.aead_key;
    sess.pq_version   = pq_out.negotiated_version;
    sess.negotiated   = *neg.value;
    if (sess.negotiated.aead_enabled()) {
        sess.sealer = std::make_unique<Sealer>(pq_out.aead_key, opts.chain_id, is_initiator);
    }
    return Result<Session>::ok(std::move(sess));
}

}  // namespace lux::node::wire_v2

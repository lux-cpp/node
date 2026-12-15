// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// wire_v2.hpp — Canonical versioned ZAP/PQ Validator Wire Codec (LP-10602 &
// HIP-1484 aligned), shared byte-for-byte across Go, Rust, and C++ validator
// nodes.
//
// All fixed-width integers are big-endian. Post-handshake ZAP frames carry a
// 5-byte header ([4-byte BE payload_len][1-byte raw_msg_type][payload]). When
// kFlagAeadSealed is negotiated in kMsgGreeting (63), every subsequent frame
// payload is sealed with RFC 8439 ChaCha20-Poly1305 under directional keys
// derived via cSHAKE256("WireV2Key", "LUX_WIRE_V2_I2R" | "LUX_WIRE_V2_R2I")
// from the PQ handshake's 32-byte aead_key and 32-byte chain_id, with nonce
// [0,0,0,0] || u64be(seq) and 33-byte AAD [raw_msg_type] || chain_id[32].

#pragma once

#include "lux/node/pq_handshake.hpp"
#include "lux/zap/wire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace lux::node::wire_v2 {

inline constexpr std::uint16_t kWireVersionV1 = 1;
inline constexpr std::uint16_t kWireVersionV2 = 2;

inline constexpr std::array<std::uint8_t, 4> kGreetingMagic{'L', 'W', 'V', '2'};
inline constexpr std::string_view            kVoteDomainPrefix{"LUX/chain/vote/v2\0", 18};

// Unified ZAP consensus message type IDs (lower 6 bits, zero collision with
// luxfi/api/zap service bands).
inline constexpr std::uint8_t kMsgAsk      = 57;
inline constexpr std::uint8_t kMsgAnswer   = static_cast<std::uint8_t>(kMsgAsk | lux::zap::MsgResponseFlag);
inline constexpr std::uint8_t kMsgTx       = 58;
inline constexpr std::uint8_t kMsgProposal = 59;
inline constexpr std::uint8_t kMsgVote     = 62;
inline constexpr std::uint8_t kMsgGreeting = 63;

// Canonical frame and payload bounds.
inline constexpr std::uint32_t kBlockMax        = 2u * 1024u * 1024u;
inline constexpr std::uint8_t  kProposalVersion = 1;
inline constexpr std::size_t   kProposalSigSize = pq::kMLDSA65SignatureSize;  // 3309
inline constexpr std::size_t   kProposalHead    = 1 + 8 + 8 + kProposalSigSize;
inline constexpr std::uint32_t kLinkMax         = kBlockMax + static_cast<std::uint32_t>(kProposalHead);
inline constexpr std::uint32_t kAeadTagSize     = 16;
inline constexpr std::uint32_t kSealedLinkMax   = kLinkMax + kAeadTagSize;
inline constexpr std::uint32_t kTxMax           = 128u * 1024u;
inline constexpr std::uint32_t kBatchMax        = 64;
inline constexpr std::size_t   kAskLen          = 12;
inline constexpr std::size_t   kAnswerHeadLen   = 20;
inline constexpr std::size_t   kVoteMessageLen  = 226;
inline constexpr std::size_t   kNodeIdLen       = 20;
inline constexpr std::size_t   kChainIdLen      = 32;
inline constexpr std::size_t   kBlsSigLen       = 96;
inline constexpr std::size_t   kVotePayloadLen  = (4 + kVoteMessageLen) + (4 + kNodeIdLen) + (4 + kBlsSigLen);
inline constexpr std::size_t   kGreetingLen     = 4 + 2 + 4 + kChainIdLen + 4 + kNodeIdLen;

// Capability flags carried in kMsgGreeting (u32be).
inline constexpr std::uint32_t kFlagAeadSealed     = 1u << 0;
inline constexpr std::uint32_t kFlagSignedProposal = 1u << 1;
inline constexpr std::uint32_t kFlagLp0117Vote     = 1u << 2;
inline constexpr std::uint32_t kKnownFlagsMask =
    kFlagAeadSealed | kFlagSignedProposal | kFlagLp0117Vote;

enum class Error {
    Ok = 0,
    Io,
    FrameTooLarge,
    Truncated,
    TrailingBytes,
    BadMagic,
    UnsupportedVersion,
    UnknownFlags,
    InvalidMaxFrame,
    ZeroNodeId,
    ChainMismatch,
    ReflectedPeer,
    AeadRequired,
    PeerMismatch,
    UnexpectedMsgType,
    BadAsk,
    BadAnswer,
    BadTx,
    BadProposal,
    BadVote,
    NonceExhausted,
    CiphertextInvalid,
    DecryptFailed,
    HandshakeFailed,
};

template <typename T>
struct Result {
    Error            err = Error::Ok;
    std::optional<T> value;

    explicit operator bool() const noexcept { return err == Error::Ok && value.has_value(); }
    static Result ok(T v) { return Result{Error::Ok, std::move(v)}; }
    static Result fail(Error e) { return Result{e, std::nullopt}; }
};

struct DecodedFrame {
    std::uint8_t              msg_type = 0;
    std::vector<std::uint8_t> payload;
};

[[nodiscard]] Result<std::vector<std::uint8_t>> encode_frame(std::uint8_t msg_type,
                                                             std::span<const std::uint8_t> payload);
[[nodiscard]] Result<DecodedFrame>              decode_frame(std::span<const std::uint8_t> raw,
                                                             std::uint32_t max_payload);
[[nodiscard]] Error                             write_frame_fd(int fd, std::uint8_t msg_type,
                                                               std::span<const std::uint8_t> payload);
[[nodiscard]] Result<DecodedFrame>              read_frame_fd(int fd, std::uint32_t max_payload);

struct Greeting {
    std::uint16_t                 wire_version = kWireVersionV2;
    std::uint32_t                 flags        = kKnownFlagsMask;
    std::array<std::uint8_t, 32>  chain_id{};
    std::uint32_t                 max_frame    = kLinkMax;
    std::array<std::uint8_t, 20>  node_id{};

    [[nodiscard]] Result<std::vector<std::uint8_t>> encode() const;
    [[nodiscard]] static Result<Greeting>           decode(std::span<const std::uint8_t> b);
};

struct Negotiated {
    std::uint16_t                 wire_version = kWireVersionV2;
    std::uint32_t                 flags        = 0;
    std::array<std::uint8_t, 32>  chain_id{};
    std::uint32_t                 max_frame    = kLinkMax;
    std::array<std::uint8_t, 20>  peer_node_id{};

    [[nodiscard]] bool aead_enabled() const noexcept { return (flags & kFlagAeadSealed) != 0; }
};

[[nodiscard]] Result<Negotiated> negotiate(const Greeting& local, const Greeting& remote,
                                           bool require_aead);

struct Ask {
    std::uint64_t from  = 0;
    std::uint32_t count = 0;

    [[nodiscard]] Result<std::vector<std::uint8_t>> encode() const;
    [[nodiscard]] static Result<Ask>                decode(std::span<const std::uint8_t> b);
};

struct Record {
    std::vector<std::uint8_t> block;
    std::vector<std::uint8_t> cert;
};

struct Answer {
    std::uint64_t       from = 0;
    std::uint64_t       tip  = 0;
    std::vector<Record> records;

    [[nodiscard]] Result<std::vector<std::uint8_t>> encode() const;
    [[nodiscard]] static Result<Answer>             decode(std::span<const std::uint8_t> b,
                                                           std::uint32_t max_count = kBatchMax);
};

[[nodiscard]] Error validate_tx(std::span<const std::uint8_t> tx) noexcept;

struct Proposal {
    std::uint64_t             height = 0;
    std::uint64_t             slot   = 0;
    std::vector<std::uint8_t> signature;  // kProposalSigSize (3309)
    std::vector<std::uint8_t> block;

    [[nodiscard]] Result<std::vector<std::uint8_t>> encode() const;
    [[nodiscard]] static Result<Proposal>           decode(std::span<const std::uint8_t> b);
};

struct Vote {
    std::array<std::uint8_t, kVoteMessageLen> signed_message{};
    std::array<std::uint8_t, kNodeIdLen>      node_id{};
    std::array<std::uint8_t, kBlsSigLen>      signature{};

    [[nodiscard]] Result<std::vector<std::uint8_t>> encode() const;
    [[nodiscard]] static Result<Vote>               decode(std::span<const std::uint8_t> b);
};

struct DirectionKeys {
    std::array<std::uint8_t, 32> i2r{};
    std::array<std::uint8_t, 32> r2i{};
};

[[nodiscard]] DirectionKeys derive_direction_keys(const std::array<std::uint8_t, 32>& aead_key,
                                                  const std::array<std::uint8_t, 32>& chain_id);

// Stateful directional ChaCha20-Poly1305 AEAD sealer backed by AWS-LC.
class Sealer {
public:
    Sealer(const std::array<std::uint8_t, 32>& aead_key,
           const std::array<std::uint8_t, 32>& chain_id, bool is_initiator);
    ~Sealer();

    Sealer(const Sealer&) = delete;
    Sealer& operator=(const Sealer&) = delete;
    Sealer(Sealer&&) noexcept;
    Sealer& operator=(Sealer&&) noexcept;

    [[nodiscard]] std::uint64_t send_seq() const noexcept { return send_seq_; }
    [[nodiscard]] std::uint64_t recv_seq() const noexcept { return recv_seq_; }

    [[nodiscard]] Result<std::vector<std::uint8_t>> seal(std::uint8_t msg_type,
                                                         std::span<const std::uint8_t> plaintext);
    [[nodiscard]] Result<std::vector<std::uint8_t>> open(std::uint8_t msg_type,
                                                         std::span<const std::uint8_t> ciphertext);

    [[nodiscard]] Error                write_sealed_fd(int fd, std::uint8_t msg_type,
                                                       std::span<const std::uint8_t> plaintext);
    [[nodiscard]] Result<DecodedFrame> read_sealed_fd(int fd, std::uint32_t max_plain);

private:
    struct Impl;
    std::unique_ptr<Impl>        impl_;
    std::array<std::uint8_t, 32> chain_id_{};
    std::uint64_t                send_seq_ = 0;
    std::uint64_t                recv_seq_ = 0;
};

// Authenticated wire_v2 validator session over a connected socket fd.
struct Session {
    int                          fd = -1;
    std::array<std::uint8_t, 20> peer_node_id{};
    std::array<std::uint8_t, 32> aead_key{};
    std::uint8_t                 pq_version = pq::kProtocolVersionV2;
    Negotiated                   negotiated;
    std::unique_ptr<Sealer>      sealer;

    [[nodiscard]] Error                write_message(std::uint8_t msg_type,
                                                     std::span<const std::uint8_t> payload);
    [[nodiscard]] Result<DecodedFrame> read_message();

    [[nodiscard]] static Result<Session> open_fd(int fd, const pq::Identity& me,
                                                 const pq::HandshakeOptions& opts,
                                                 bool is_initiator, std::uint32_t flags,
                                                 std::uint32_t max_frame, bool require_aead);
};

}  // namespace lux::node::wire_v2

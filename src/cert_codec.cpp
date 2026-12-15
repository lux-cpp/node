// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/cert_codec.hpp"

#include <cstring>

namespace lux::node {

namespace {

constexpr char kCertMagic[4] = {'L', 'X', 'Q', 'C'};

void put_be16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(std::uint8_t(v >> 8));
    out.push_back(std::uint8_t(v));
}

void put_be32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(std::uint8_t(v >> 24));
    out.push_back(std::uint8_t(v >> 16));
    out.push_back(std::uint8_t(v >> 8));
    out.push_back(std::uint8_t(v));
}

void put_be64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int s = 56; s >= 0; s -= 8) out.push_back(std::uint8_t(v >> s));
}

template <std::size_t N>
void put_arr(std::vector<std::uint8_t>& out, const std::array<std::uint8_t, N>& a) {
    out.insert(out.end(), a.begin(), a.end());
}

std::uint16_t get_be16(const std::uint8_t* p) noexcept {
    return std::uint16_t((std::uint16_t(p[0]) << 8) | std::uint16_t(p[1]));
}

std::uint32_t get_be32(const std::uint8_t* p) noexcept {
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
           (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
}

std::uint64_t get_be64(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | std::uint64_t(p[i]);
    return v;
}

template <std::size_t N>
void get_arr(const std::uint8_t* p, std::array<std::uint8_t, N>& a) noexcept {
    std::memcpy(a.data(), p, N);
}

}  // namespace

std::vector<std::uint8_t> encode_quorum_cert(const lux::consensus::QuorumCert& cert) {
    std::vector<std::uint8_t> out;
    out.reserve(kQuorumCertWireHeaderLen + cert.voters.size() * 48);
    out.insert(out.end(), kCertMagic, kCertMagic + sizeof(kCertMagic));
    put_be16(out, cert.version);
    out.push_back(cert.type);
    out.push_back(static_cast<std::uint8_t>(cert.tier));
    put_arr(out, cert.position.chain_id);
    put_be64(out, cert.position.height);
    put_be32(out, cert.position.round);
    put_arr(out, cert.position.block_id);
    put_arr(out, cert.position.parent_id);
    put_arr(out, cert.position.canonical_id);
    put_arr(out, cert.position.parent_canonical_id);
    put_arr(out, cert.position.execution_state_root);
    put_arr(out, cert.position.payload_root);
    put_arr(out, cert.position.validator_set_root);
    put_be32(out, cert.threshold);
    put_be64(out, cert.voted_stake);
    put_be64(out, cert.total_stake);
    put_arr(out, cert.aggregate_sig);
    put_be32(out, static_cast<std::uint32_t>(cert.voters.size()));
    for (const auto& pk : cert.voters) put_arr(out, pk);
    return out;
}

std::optional<lux::consensus::QuorumCert> decode_quorum_cert(std::span<const std::uint8_t> data) {
    if (data.size() < kQuorumCertWireHeaderLen) return std::nullopt;
    if (std::memcmp(data.data(), kCertMagic, sizeof(kCertMagic)) != 0) return std::nullopt;

    std::size_t off = 4;
    lux::consensus::QuorumCert cert{};
    cert.version = get_be16(data.data() + off);
    off += 2;
    cert.type = data[off++];
    const std::uint8_t tier_byte = data[off++];
    if (tier_byte == static_cast<std::uint8_t>(lux::consensus::Tier::Nova))
        cert.tier = lux::consensus::Tier::Nova;
    else if (tier_byte == static_cast<std::uint8_t>(lux::consensus::Tier::Quasar))
        cert.tier = lux::consensus::Tier::Quasar;
    else
        return std::nullopt;

    get_arr(data.data() + off, cert.position.chain_id);
    off += 32;
    cert.position.height = get_be64(data.data() + off);
    off += 8;
    cert.position.round = get_be32(data.data() + off);
    off += 4;
    get_arr(data.data() + off, cert.position.block_id);
    off += 32;
    get_arr(data.data() + off, cert.position.parent_id);
    off += 32;
    get_arr(data.data() + off, cert.position.canonical_id);
    off += 32;
    get_arr(data.data() + off, cert.position.parent_canonical_id);
    off += 32;
    get_arr(data.data() + off, cert.position.execution_state_root);
    off += 32;
    get_arr(data.data() + off, cert.position.payload_root);
    off += 32;
    get_arr(data.data() + off, cert.position.validator_set_root);
    off += 32;

    cert.threshold = get_be32(data.data() + off);
    off += 4;
    cert.voted_stake = get_be64(data.data() + off);
    off += 8;
    cert.total_stake = get_be64(data.data() + off);
    off += 8;
    get_arr(data.data() + off, cert.aggregate_sig);
    off += 96;

    const std::uint32_t voter_count = get_be32(data.data() + off);
    off += 4;

    // Exact remaining length check BEFORE allocating, preventing DoS on hostile counts
    // and rejecting any trailing bytes.
    const std::size_t rem = data.size() - off;
    if (voter_count == 0 || rem % 48 != 0 || rem / 48 != voter_count) return std::nullopt;

    cert.voters.resize(voter_count);
    for (std::uint32_t i = 0; i < voter_count; ++i) {
        get_arr(data.data() + off, cert.voters[i]);
        off += 48;
    }
    return cert;
}

}  // namespace lux::node

// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// cert_codec.hpp — canonical, fail-closed binary wire codec for
// lux::consensus::QuorumCert (BLS12-381 aggregate finality certificate).
//
// Layout (big-endian, fixed-width header + N * 48-byte compressed G1 pubkeys):
//   magic:4 ("LXQC")  version:2  type:1  tier:1
//   chain_id:32  height:8  round:4
//   block_id:32  parent_id:32
//   canonical_id:32  parent_canonical_id:32
//   execution_state_root:32  payload_root:32  validator_set_root:32
//   threshold:4  voted_stake:8  total_stake:8
//   aggregate_sig:96
//   voter_count:4
//   voters[voter_count]: 48 bytes each
//
// Total fixed header = 396 bytes. Decoding is fail-closed: rejects bad magic,
// unknown tier, zero voters, length/count mismatch (checked before allocating),
// and any trailing byte.

#pragma once

#include "lux/consensus/quorum_cert_engine.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace lux::node {

inline constexpr std::size_t kQuorumCertWireHeaderLen =
    4 + 2 + 1 + 1 + (32 * 8) + 8 + 4 + 4 + 8 + 8 + 96 + 4;  // 396

[[nodiscard]] std::vector<std::uint8_t> encode_quorum_cert(const lux::consensus::QuorumCert& cert);

[[nodiscard]] std::optional<lux::consensus::QuorumCert> decode_quorum_cert(
    std::span<const std::uint8_t> data);

}  // namespace lux::node

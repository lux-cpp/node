// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// kms.hpp — a validator's keys, read from the key service instead of a disk.
//
// A pod that must not hold its keys at rest names a machine identity instead:
// the node signs in with it (client_credentials grant), reads ONE secret whose
// value is a JSON document of the keys, and holds them in memory only. The wire
// is the same one luxd speaks (--staking-kms-*), so one identity and one secret
// path serve either node:
//
//   POST <iam>/v1/iam/oauth/token         grant_type=client_credentials
//   GET  <kms>/v1/kms/secrets/<path>/<name>?env=<env>     Authorization: Bearer
//
// The organisation is not on the wire; the service reads it from the token.
//
// THE VALUE (hex has no prefix; upper or lower case):
//
//   signer_key         the BLS12-381 consensus secret, 32 bytes   — what a vote is signed with
//   mldsa_public_key   the ML-DSA-65 public key, 1952 bytes       — what a committee line names
//   mldsa_secret_key   the ML-DSA-65 secret key, 4032 bytes
//
// `tls_key` and `tls_cert`, which luxd's value carries, are accepted and not
// read: this node's links are authenticated by the ML-DSA key, not a certificate.
//
// It fails closed. Every error — an unreadable credentials file, an IAM or KMS
// refusal, a missing field, a key that is not the one its partner names —
// throws, and the caller exits. Nothing here falls back to making a key.

#pragma once

#include "lux/node/pq_handshake.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lux::node::kms {

struct Config {
    std::string endpoint;          // key service base URL, http(s)
    std::string iam_endpoint;      // identity service base URL, http(s)
    std::string credentials_file;  // JSON {"client_id","client_secret","org"}
    std::string secret_path;       // /<path>/<name> of the secret
    std::string env;               // environment slug; empty is "default"
};

struct Keys {
    std::array<std::uint8_t, 32> bls_secret{};
    std::vector<std::uint8_t>    mldsa_public;
    std::vector<std::uint8_t>    mldsa_secret;
};

// The keys a secret's value holds. Throws std::runtime_error, naming the field.
[[nodiscard]] Keys parse(std::string_view value);

// Sign in, read the secret, parse it. Throws std::runtime_error.
[[nodiscard]] Keys fetch(const Config& cfg);

// The --staking-kms-* flags (`--flag value` or `--flag=value`). Absent when none
// is given. Given without an endpoint, or unknown, or valueless, it throws:
// a mistyped flag must never become a validator with a fresh key.
[[nodiscard]] std::optional<Config> from_args(int argc, char** argv);

}  // namespace lux::node::kms

// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// network.hpp — which chains a node is allowed to answer for.
//
// A node knows its own network, and a network OWNS a set of chain aliases. The
// node serves exactly those and refuses every other, so `/v1/chain/c` is
// answered by a Lux node and is a 404 on a Zoo one: C-Chain is the Lux primary
// network's EVM and no other network runs it. Without an owner an alias is just
// a word the caller chose, every node answers to every name, and a Zoo node
// serves `c` with Zoo's chain id inside it — which is exactly what it did.
//
// THE NETWORK COMES FROM THE CHAIN ID, never from the name of the binary. A
// sovereign L1's primary networkID IS its EVM chain id, so the id a node was
// started with is the whole of its identity; argv[0] is a guess that can
// disagree with it, and a guess is not an identity.

#pragma once

#include "lux/node/vm.hpp"  // Id

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lux::node {

// Canonical 9-environment registry entry: {lux, hanzo, zoo} x {mainnet, testnet, devnet}.
//
// Network ID (1=mainnet, 2=testnet, 3=devnet) is strictly distinct from the
// EIP-155 EVM chain ID so validator peering and transaction signing never
// alias. Each environment also carries an isolated signing domain string and
// 32-byte domain hash (`signing_domain_id`), plus its LP-10603 consensus chain
// id (`chain_id(evm_chain_id)`).
struct EnvironmentSpec {
    std::string   network;             // "lux" | "hanzo" | "zoo"
    std::string   environment;         // "mainnet" | "testnet" | "devnet"
    std::uint32_t network_id;          // 1 | 2 | 3 (distinct from evm_chain_id)
    std::uint64_t evm_chain_id;        // EIP-155 chain ID
    std::string   chain_alias;         // "c" | "hanzo" | "zoo"
    std::string   endpoint;            // canonical public API endpoint
    std::string   signing_domain;      // canonical isolated signing domain
    Id            consensus_chain_id;  // chain_id(evm_chain_id)
    Id            signing_domain_id;   // keccak256(signing_domain)
};

// All 9 canonical environments in deterministic order.
[[nodiscard]] const std::vector<EnvironmentSpec>& environments();

// Resolve a canonical (network, environment) pair, case-insensitively.
[[nodiscard]] std::optional<EnvironmentSpec> find_environment(
    std::string_view network, std::string_view environment);

// Resolve a canonical environment by its EIP-155 EVM chain ID.
[[nodiscard]] std::optional<EnvironmentSpec> find_environment_by_chain_id(
    std::uint64_t evm_chain_id);

// Whether `name` is one of the canonical network brands ("lux", "hanzo", "zoo").
[[nodiscard]] bool is_canonical_network(std::string_view name);

// Canonical isolated signing domain string for a network environment.
[[nodiscard]] std::string make_signing_domain(std::string_view network,
                                              std::string_view environment,
                                              std::uint32_t    network_id,
                                              std::uint64_t    evm_chain_id);

// 32-byte keccak256 commitment to a signing domain string.
[[nodiscard]] Id signing_domain_hash(std::string_view domain);

// A network and the chain aliases it owns.
struct Network {
    // The network itself — "lux", "hanzo", "zoo". Empty when no row claims this
    // chain id, which is a chain WITHOUT a network rather than a default one.
    std::string name;

    // The aliases this node's own chain answers to: its canonical name first,
    // then its chain id in decimal. They name one chain, so one method table is
    // registered under each of them.
    std::vector<std::string> served;

    // Every alias the network owns: `served`, plus the network's other chains
    // (Lux's P and X). A path naming anything outside this set is not this
    // node's to answer — archive configured or not.
    std::vector<std::string> owned;

    bool owns(const std::string& alias) const;
};

// The network a chain id belongs to.
Network network_of(std::uint64_t chain_id);

// The 32-byte consensus id of the chain whose EVM chain id is `eth`: keccak of
// "lux-evm:" and the id as 8 big-endian bytes. A committee line is signed over
// it and every vote carries it, so a chain cannot be configured with an EVM id
// of 31337 and a consensus id belonging to some other chain.
[[nodiscard]] Id chain_id(std::uint64_t eth);

}  // namespace lux::node

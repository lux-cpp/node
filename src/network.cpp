// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/network.hpp"

#include <test/state/hash_utils.hpp>  // cevm::keccak256

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string_view>

namespace lux::node {
namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

EnvironmentSpec make_env(std::string_view network, std::string_view environment,
                         std::uint32_t network_id, std::uint64_t evm_chain_id,
                         std::string_view chain_alias, std::string_view endpoint) {
    const std::string dom = make_signing_domain(network, environment, network_id, evm_chain_id);
    return EnvironmentSpec{
        .network            = std::string(network),
        .environment        = std::string(environment),
        .network_id         = network_id,
        .evm_chain_id       = evm_chain_id,
        .chain_alias        = std::string(chain_alias),
        .endpoint           = std::string(endpoint),
        .signing_domain     = dom,
        .consensus_chain_id = chain_id(evm_chain_id),
        .signing_domain_id  = signing_domain_hash(dom),
    };
}

// THE ownership table, and the one place a chain id becomes a name.
//
// A row is a NETWORK, not an environment: `ids` are the EVM chain ids that
// network runs under across mainnet, testnet, local and localnet, and for a
// sovereign L1 those are its primary network ids too. `chain` is what its EVM
// answers to; `rest` are the network's OTHER chains, which only Lux has —
// P and X are chains of the Lux primary network, and a sovereign L1 runs an EVM
// and nothing else.
struct Row {
    std::string_view              name;
    std::string_view              chain;
    std::vector<std::uint64_t>    ids;
    std::vector<std::string_view> rest;
};

const std::vector<Row>& table() {
    static const std::vector<Row> rows{
        // Lux devnet is 96367. The number 96370 is written down too, in
        // luxfi/constants, and no shipped config answers to it; the genesis
        // configs are the ones a chain is actually built from, so they win.
        {"lux",   "c",     {96369, 96368, 96367, 31337}, {"p", "x"}},
        {"hanzo", "hanzo", {36963, 36962, 36964},        {}},
        {"zoo",   "zoo",   {200200, 200201, 200202},     {}},
    };
    return rows;
}

}  // namespace

bool Network::owns(const std::string& alias) const {
    return std::find(owned.begin(), owned.end(), alias) != owned.end();
}

Network network_of(std::uint64_t chain_id) {
    const std::string self = std::to_string(chain_id);
    for (const Row& row : table()) {
        if (std::find(row.ids.begin(), row.ids.end(), chain_id) == row.ids.end()) continue;
        Network net;
        net.name   = std::string(row.name);
        net.served = {std::string(row.chain), self};
        net.owned  = net.served;
        for (const auto& other : row.rest) net.owned.emplace_back(other);
        return net;
    }
    // A chain id no row claims is still exactly one chain: it answers under its
    // own number and under nothing else. Falling through to Lux here would hand
    // an unknown chain the C-Chain's name — the bug this table exists to remove.
    return Network{{}, {self}, {self}};
}

Id chain_id(std::uint64_t eth) {
    std::vector<std::uint8_t> tag{'l', 'u', 'x', '-', 'e', 'v', 'm', ':'};
    for (int i = 7; i >= 0; --i)
        tag.push_back(static_cast<std::uint8_t>((eth >> (i * 8)) & 0xff));
    const auto h = cevm::keccak256({tag.data(), tag.size()});
    Id out{};
    std::memcpy(out.data(), h.bytes, 32);
    return out;
}

std::string make_signing_domain(std::string_view network, std::string_view environment,
                                std::uint32_t network_id, std::uint64_t evm_chain_id) {
    return "lux-domain:v1:" + lower(network) + ":" + lower(environment) + ":" +
           std::to_string(network_id) + ":" + std::to_string(evm_chain_id);
}

Id signing_domain_hash(std::string_view domain) {
    const auto h = cevm::keccak256(
        {reinterpret_cast<const std::uint8_t*>(domain.data()), domain.size()});
    Id out{};
    std::memcpy(out.data(), h.bytes, 32);
    return out;
}

const std::vector<EnvironmentSpec>& environments() {
    static const std::vector<EnvironmentSpec> all{
        // Lux: 1/96369, 2/96368, 3/96367
        make_env("lux",   "mainnet", 1,  96369, "c",     "https://api.lux.network"),
        make_env("lux",   "testnet", 2,  96368, "c",     "https://api-testnet.lux.network"),
        make_env("lux",   "devnet",  3,  96367, "c",     "https://api-devnet.lux.network"),
        // Hanzo: 1/36963, 2/36962, 3/36964
        make_env("hanzo", "mainnet", 1,  36963, "hanzo", "https://api.hanzo.network"),
        make_env("hanzo", "testnet", 2,  36962, "hanzo", "https://api-testnet.hanzo.network"),
        make_env("hanzo", "devnet",  3,  36964, "hanzo", "https://api-devnet.hanzo.network"),
        // Zoo: 1/200200, 2/200201, 3/200202
        make_env("zoo",   "mainnet", 1, 200200, "zoo",   "https://api.zoo.ngo"),
        make_env("zoo",   "testnet", 2, 200201, "zoo",   "https://api-testnet.zoo.ngo"),
        make_env("zoo",   "devnet",  3, 200202, "zoo",   "https://api-devnet.zoo.ngo"),
    };
    return all;
}

std::optional<EnvironmentSpec> find_environment(std::string_view network,
                                                std::string_view environment) {
    const std::string net = lower(network);
    const std::string env = lower(environment);
    for (const auto& entry : environments()) {
        if (entry.network == net && entry.environment == env) return entry;
    }
    return std::nullopt;
}

std::optional<EnvironmentSpec> find_environment_by_chain_id(std::uint64_t evm_chain_id) {
    for (const auto& entry : environments()) {
        if (entry.evm_chain_id == evm_chain_id) return entry;
    }
    return std::nullopt;
}

bool is_canonical_network(std::string_view name) {
    const std::string net = lower(name);
    return net == "lux" || net == "hanzo" || net == "zoo";
}

}  // namespace lux::node

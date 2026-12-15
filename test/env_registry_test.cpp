// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// env_registry_test.cpp — canonical 9-environment registry verification:
//   {lux, hanzo, zoo} x {mainnet, testnet, devnet}
//
// Proves every environment carries:
//   1. Exact canonical (network_id, evm_chain_id, chain_alias) mapping
//   2. Network ID strictly distinct from EVM chain ID
//   3. Pairwise distinct EVM chain IDs, consensus chain IDs, signing domains,
//      and 32-byte signing domain hashes across all 9 environments
//   4. Isolated committee signing domains: a validator line published for one
//      environment is accepted on that environment and refused on the other 8.

#include "lux/node/committee.hpp"
#include "lux/node/network.hpp"
#include "lux/node/signer.hpp"

#include <array>
#include <cstdio>
#include <filesystem>
#include <set>
#include <string>
#include <tuple>
#include <vector>

using namespace lux::node;

namespace {

int  g_fail = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

struct Expected {
    const char*   network;
    const char*   environment;
    std::uint32_t network_id;
    std::uint64_t evm_chain_id;
    const char*   alias;
};

constexpr std::array<Expected, 9> kExpected{{
    {"lux",   "mainnet", 1,  96369, "c"},
    {"lux",   "testnet", 2,  96368, "c"},
    {"lux",   "devnet",  3,  96367, "c"},
    {"hanzo", "mainnet", 1,  36963, "hanzo"},
    {"hanzo", "testnet", 2,  36962, "hanzo"},
    {"hanzo", "devnet",  3,  36964, "hanzo"},
    {"zoo",   "mainnet", 1, 200200, "zoo"},
    {"zoo",   "testnet", 2, 200201, "zoo"},
    {"zoo",   "devnet",  3, 200202, "zoo"},
}};

}  // namespace

int main() {
    std::printf("node — canonical 9-environment registry & signing domain isolation\n\n");

    const auto& all = environments();
    check(all.size() == 9, "registry defines exactly 9 canonical environments");

    std::set<std::uint64_t> evm_ids;
    std::set<Id>            consensus_ids;
    std::set<std::string>   domains;
    std::set<Id>            domain_hashes;

    for (const auto& exp : kExpected) {
        const auto found = find_environment(exp.network, exp.environment);
        const std::string label = std::string(exp.network) + "/" + exp.environment;
        check(found.has_value(), label + " present in registry");
        if (!found) continue;

        check(found->network_id == exp.network_id,
              label + " network_id == " + std::to_string(exp.network_id));
        check(found->evm_chain_id == exp.evm_chain_id,
              label + " evm_chain_id == " + std::to_string(exp.evm_chain_id));
        check(found->network_id != found->evm_chain_id,
              label + " network_id distinct from evm_chain_id");
        check(found->chain_alias == exp.alias,
              label + " chain_alias == " + std::string(exp.alias));
        check(found->consensus_chain_id == chain_id(exp.evm_chain_id),
              label + " consensus_chain_id matches chain_id(evm_chain_id)");
        check(found->signing_domain ==
                  make_signing_domain(exp.network, exp.environment, exp.network_id,
                                      exp.evm_chain_id),
              label + " signing_domain matches canonical format");
        check(found->signing_domain_id == signing_domain_hash(found->signing_domain),
              label + " signing_domain_id matches keccak256(signing_domain)");

        const auto by_chain = find_environment_by_chain_id(exp.evm_chain_id);
        check(by_chain.has_value() && by_chain->network == exp.network &&
                  by_chain->environment == exp.environment,
              label + " reverse lookup by evm_chain_id");

        const Network owned = network_of(exp.evm_chain_id);
        check(owned.name == exp.network && owned.owns(exp.alias) &&
                  owned.owns(std::to_string(exp.evm_chain_id)),
              label + " network_of owns its alias and chain id");

        evm_ids.insert(found->evm_chain_id);
        consensus_ids.insert(found->consensus_chain_id);
        domains.insert(found->signing_domain);
        domain_hashes.insert(found->signing_domain_id);
    }

    check(evm_ids.size() == 9, "all 9 environments have distinct EVM chain IDs");
    check(consensus_ids.size() == 9, "all 9 environments have distinct consensus chain IDs");
    check(domains.size() == 9, "all 9 environments have distinct signing domains");
    check(domain_hashes.size() == 9, "all 9 environments have distinct 32-byte signing domain hashes");

    // Case-insensitive lookup and refusal of unknown entries.
    check(find_environment("LUX", "MainNet").has_value() &&
              find_environment("LUX", "MainNet")->evm_chain_id == 96369,
          "case-insensitive lookup works for (LUX, MainNet)");
    check(!find_environment("unknown", "mainnet").has_value(),
          "unknown network returns nullopt");
    check(!find_environment("lux", "staging").has_value(),
          "unknown environment returns nullopt");
    check(!find_environment_by_chain_id(999999).has_value(),
          "unknown chain ID returns nullopt");
    check(is_canonical_network("lux") && is_canonical_network("Hanzo") &&
              is_canonical_network("ZOO") && !is_canonical_network("other"),
          "is_canonical_network recognizes lux/hanzo/zoo only");

    // Cross-environment committee signing isolation: a validator line published
    // on environment i validates ONLY on environment i and is refused on all j != i.
    const auto dir = std::filesystem::temp_directory_path() / "node-env-registry-test";
    std::filesystem::remove_all(dir);
    const Signer signer = Signer::open(dir);

    std::vector<std::string> lines;
    lines.reserve(all.size());
    for (const auto& env : all) lines.push_back(signer.publish(env.consensus_chain_id));

    std::set<std::string> unique_lines(lines.begin(), lines.end());
    check(unique_lines.size() == 9,
          "same validator publishes 9 distinct committee proofs across all 9 environments");

    bool isolation_ok = true;
    for (std::size_t i = 0; i < all.size(); ++i) {
        for (std::size_t j = 0; j < all.size(); ++j) {
            bool accepted = false;
            try {
                const auto c = Committee::read(lines[i], all[j].consensus_chain_id);
                (void)c.validators();
                accepted = true;
            } catch (const std::exception&) {
                accepted = false;
            }
            if ((i == j) != accepted) isolation_ok = false;
        }
    }
    check(isolation_ok,
          "every published committee proof is accepted on its own environment and refused on the other 8");

    std::filesystem::remove_all(dir);

    std::printf("\n%s\n", g_fail == 0 ? "PASS" : "FAIL");
    return g_fail == 0 ? 0 : 1;
}

// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// crypto_vectors_test.cpp — shared normative cross-client crypto vectors
// (Go luxfi/consensus + Rust hanzo-chain/lux-node + C++ lux-cpp/node):
//   1. NodeID NODE_ID_V1 derivation (LP-10602 / LP-10603)
//   2. LP-10603 BLS12-381 chain-scoped PoP + legacy V1 registration PoP
//   3. FIPS 204 ML-DSA-65 deterministic context-string sign & verify
//   4. FIPS 203 ML-KEM-768 decapsulation + encapsulation round-trip

#include "lux/consensus/bls.hpp"
#include "lux/node/committee.hpp"
#include "lux/node/network.hpp"
#include "lux/node/pq_handshake.hpp"

#include <blst.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <span>
#include <string>
#include <vector>

namespace pq = lux::node::pq;

namespace {

int g_fail = 0;

void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

std::vector<std::uint8_t> unhex(const std::string& s) {
    const auto nib = [](char c) {
        return c <= '9' ? c - '0' : (c >= 'a' ? c - 'a' + 10 : c - 'A' + 10);
    };
    std::vector<std::uint8_t> out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nib(s[i]) << 4) | nib(s[i + 1])));
    }
    return out;
}

std::string hex(std::span<const std::uint8_t> b) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (const auto c : b) {
        out.push_back(kDigits[c >> 4]);
        out.push_back(kDigits[c & 0x0f]);
    }
    return out;
}

bool verify_pop_msg(std::span<const std::uint8_t> msg,
                    std::span<const std::uint8_t> key,
                    std::span<const std::uint8_t> proof) {
    if (key.size() != 48 || !lux::consensus::bls::key_validate(key.data())) return false;
    blst_p1_affine pk;
    blst_p2_affine sig;
    if (blst_p1_uncompress(&pk, key.data()) != BLST_SUCCESS) return false;
    if (proof.size() != 96 || blst_p2_uncompress(&sig, proof.data()) != BLST_SUCCESS) return false;
    if (blst_p1_affine_is_inf(&pk) || !blst_p1_affine_in_g1(&pk)) return false;
    if (blst_p2_affine_is_inf(&sig) || !blst_p2_affine_in_g2(&sig)) return false;
    return blst_core_verify_pk_in_g1(
               &pk, &sig, true, msg.data(), msg.size(),
               reinterpret_cast<const byte*>(lux::consensus::bls::kPopDST),
               lux::consensus::bls::kPopDSTLen, nullptr, 0) == BLST_SUCCESS;
}

}  // namespace

int main() {
    std::printf("node — shared normative crypto vectors (Go/Rust/C++)\n\n");

    const std::string path = std::string(PQ_VECTORS) + "/normative_crypto_vectors.json";
    std::ifstream f(path);
    if (!f) {
        std::printf("  FAIL  cannot open %s\n", path.c_str());
        return 1;
    }
    nlohmann::json j;
    f >> j;

    // 1. NodeID V1
    {
        const auto& sec = j.at("node_id_v1");
        check(sec.at("domain").get<std::string>() == "NODE_ID_V1", "node_id_v1 domain == NODE_ID_V1");
        for (const auto& tc : sec.at("cases")) {
            const auto name = tc.at("name").get<std::string>();
            const auto chain_raw = unhex(tc.at("chain_id").get<std::string>());
            std::array<std::uint8_t, 32> chain{};
            std::copy(chain_raw.begin(), chain_raw.end(), chain.begin());
            const auto pk = unhex(tc.at("public_key").get<std::string>());
            const auto got = pq::derive_node_id(pk, chain);
            check(hex(got) == tc.at("node_id").get<std::string>(),
                  "node_id_v1/" + name + " matches Go reference");
        }
    }

    // 2. LP-10603 BLS12-381 chain-scoped PoP + V1 node-bound PoP
    {
        const auto& sec = j.at("lp10603_pop");
        check(sec.at("dst").get<std::string>() ==
                  std::string(lux::consensus::bls::kPopDST, lux::consensus::bls::kPopDSTLen),
              "lp10603_pop DST matches consensus kPopDST");
        check(hex(lux::node::chain_id(36963)) == sec.at("chain_id_hanzo_mainnet").get<std::string>(),
              "chain_id(36963) matches vector Hanzo mainnet chain_id");
        check(hex(lux::node::chain_id(36962)) == sec.at("chain_id_hanzo_testnet").get<std::string>(),
              "chain_id(36962) matches vector Hanzo testnet chain_id");

        for (const auto& tc : sec.at("cases")) {
            const auto name = tc.at("name").get<std::string>();
            const auto ver = tc.at("version").get<std::string>();
            const auto chain_raw = unhex(tc.at("chain_id").get<std::string>());
            const auto node_raw = unhex(tc.at("node_id").get<std::string>());
            const auto pk = unhex(tc.at("pubkey").get<std::string>());
            const auto proof = unhex(tc.at("proof").get<std::string>());
            const bool accepted = tc.at("accepted").get<bool>();

            std::array<std::uint8_t, 32> chain{};
            std::array<std::uint8_t, 20> node{};
            std::copy(chain_raw.begin(), chain_raw.end(), chain.begin());
            std::copy(node_raw.begin(), node_raw.end(), node.begin());

            std::vector<std::uint8_t> msg;
            if (ver == "v2_lp10603") {
                msg = lux::node::Committee::claim(chain, node, pk);
            } else {
                msg.insert(msg.end(), node.begin(), node.end());
                msg.insert(msg.end(), pk.begin(), pk.end());
            }
            const auto expected_msg = tc.at("message").get<std::string>();
            if (!expected_msg.empty()) {
                check(hex(msg) == expected_msg, "lp10603_pop/" + name + " claim bytes match");
            }
            const bool ok = verify_pop_msg(msg, pk, proof);
            check(ok == accepted, "lp10603_pop/" + name + (accepted ? " accepted" : " refused"));
        }
    }

    // 3. ML-DSA-65 deterministic context-string sign & verify
    {
        const auto& sec = j.at("mldsa65_ctx_det");
        const auto pk = unhex(sec.at("public_key").get<std::string>());
        const auto sk = unhex(sec.at("secret_key").get<std::string>());
        for (const auto& tc : sec.at("cases")) {
            const auto name = tc.at("name").get<std::string>();
            const auto ctx = tc.at("ctx").get<std::string>();
            const auto msg = unhex(tc.at("msg_hex").get<std::string>());
            const auto want_sig = unhex(tc.at("sig_hex").get<std::string>());

            const auto got_sig = pq::sign(sk, ctx, msg);
            check(got_sig == want_sig, "mldsa65_ctx_det/" + name + " sign byte-identical to Go");
            check(pq::verify(pk, ctx, msg, got_sig), "mldsa65_ctx_det/" + name + " verify accepts");
            check(!pq::verify(pk, ctx + "/wrong", msg, got_sig),
                  "mldsa65_ctx_det/" + name + " wrong context refused");
        }
    }

    // 4. ML-KEM-768 decapsulation against Go vector + fresh encapsulation
    {
        const auto& sec = j.at("mlkem768");
        const auto pk = unhex(sec.at("public_key").get<std::string>());
        const auto sk = unhex(sec.at("secret_key").get<std::string>());
        const auto ct = unhex(sec.at("ciphertext").get<std::string>());
        const auto want_ss = unhex(sec.at("shared_secret").get<std::string>());

        const auto got_ss = pq::kem_decapsulate(sk, ct);
        check(got_ss.has_value() && hex(*got_ss) == hex(want_ss),
              "mlkem768/decapsulate matches Go shared secret byte-for-byte");

        const auto enc = pq::kem_encapsulate(pk);
        check(enc.has_value(), "mlkem768/encapsulate against vector pk succeeds");
        if (enc.has_value()) {
            const auto dec = pq::kem_decapsulate(sk, enc->ciphertext);
            check(dec.has_value() && *dec == enc->shared_secret,
                  "mlkem768/encapsulate+decapsulate round-trip matches");
        }
    }

    std::printf("\n%s\n", g_fail == 0 ? "all good" : "FAILURES");
    return g_fail == 0 ? 0 : 1;
}

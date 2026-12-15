// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// vote_binding_test.cpp — verifies canonical VoteBindingPolicy (Transport vs
// Executed vs height-gated upgrade), plugin::state_root_of RLP EVM header
// extraction, and BLS12-381 QuorumCert verification parity (valid Transport &
// Executed certs, tampered execution_state_root, under-quorum <= 2/3, wrong
// chainID).

#include "lux/consensus/bls.hpp"
#include "lux/consensus/cert.hpp"
#include "lux/consensus/quorum_cert_engine.hpp"
#include "lux/consensus/registration.hpp"
#include "lux/node/engine.hpp"
#include "lux/node/node_host.hpp"
#include "lux/node/peer.hpp"
#include "lux/node/plugin.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

using namespace lux::node;
using namespace lux::consensus;

namespace {

int g_fail = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

std::vector<std::uint8_t> rlp_bytes(std::span<const std::uint8_t> b) {
    if (b.size() == 1 && b[0] <= 0x7f) return {b[0]};
    std::vector<std::uint8_t> out;
    out.push_back(static_cast<std::uint8_t>(0x80 + b.size()));
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

std::vector<std::uint8_t> rlp_list(const std::vector<std::vector<std::uint8_t>>& items) {
    std::vector<std::uint8_t> body;
    for (const auto& it : items) body.insert(body.end(), it.begin(), it.end());
    std::vector<std::uint8_t> out;
    if (body.size() < 56) {
        out.push_back(static_cast<std::uint8_t>(0xc0 + body.size()));
    } else {
        std::vector<std::uint8_t> len_bytes;
        for (std::size_t n = body.size(); n > 0; n >>= 8)
            len_bytes.insert(len_bytes.begin(), static_cast<std::uint8_t>(n & 0xff));
        out.push_back(static_cast<std::uint8_t>(0xf7 + len_bytes.size()));
        out.insert(out.end(), len_bytes.begin(), len_bytes.end());
    }
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::vector<std::uint8_t> make_rlp_evm_block(const Id& state_root) {
    std::array<std::uint8_t, 32> parent{};
    parent[0] = 0x11;
    std::array<std::uint8_t, 32> ommers{};
    ommers[0] = 0x22;
    std::array<std::uint8_t, 20> coinbase{};
    coinbase[0] = 0x33;
    auto header = rlp_list({
        rlp_bytes(parent),
        rlp_bytes(ommers),
        rlp_bytes(coinbase),
        rlp_bytes(state_root),
    });
    auto empty = rlp_list({});
    return rlp_list({header, empty, empty});
}

class FixedBlock final : public Block {
public:
    FixedBlock(std::uint64_t h, Id id, Id parent, Id root)
        : height_(h), id_(id), parent_(parent), root_(root) {}
    Id                            id() const override { return id_; }
    Id                            parent() const override { return parent_; }
    std::uint64_t                 height() const override { return height_; }
    std::span<const std::uint8_t> bytes() const override { return bytes_; }
    Id                            root() const override { return root_; }
    bool                          verify() override { return true; }
    void                          accept() override {}
    void                          reject() override {}

private:
    std::uint64_t             height_;
    Id                        id_{}, parent_{}, root_{};
    std::vector<std::uint8_t> bytes_{0x01};
};

class DummyVM final : public VM {
public:
    explicit DummyVM(Id chain) : chain_(chain) {}
    Id                     chain_id() const override { return chain_; }
    std::string            alias() const override { return "C"; }
    std::shared_ptr<Block> build() override { return nullptr; }
    std::shared_ptr<Block> parse(std::span<const std::uint8_t>) override { return nullptr; }
    std::shared_ptr<Block> get(const Id&) const override { return nullptr; }
    void                   prefer(const Id&) override {}
    Id                     last_accepted() const override { return kEmptyId; }
    std::uint64_t          last_accepted_height() const override { return 0; }
    std::uint64_t          frontier() const override { return 0; }

private:
    Id chain_{};
};

std::unique_ptr<Node2Host> dummy_host() {
    HostConfig cfg;
    std::vector<Validator> set;
    for (std::uint8_t i = 0; i < 4; ++i) {
        std::array<std::uint8_t, 32> seed{};
        seed.fill(static_cast<std::uint8_t>((i + 1) * 0x11));
        std::array<std::uint8_t, 32> sk{};
        PubKey pk{};
        if (bls::keygen(seed.data(), sk.data()) != 0 || bls::sk_to_pk(sk.data(), pk.data()) != 0)
            std::exit(2);
        set.push_back({pk, 25});
        if (i == 0) { cfg.sk = sk; cfg.pk = pk; }
    }
    cfg.index = 0;
    cfg.port = 0;
    cfg.validators = set;
    cfg.wave = WaveConfig{4, two_thirds_count(4), 2};
    return std::make_unique<Node2Host>(std::move(cfg));
}

struct TestStake final : public Stake {
    std::map<Node, std::uint64_t> weights;
    std::uint64_t                 total = 0;
    std::uint64_t weight(const Node& n) const override {
        auto it = weights.find(n);
        return it == weights.end() ? 0 : it->second;
    }
    std::uint64_t signer_stake() const override { return total; }
    std::uint32_t signer_count() const override { return static_cast<std::uint32_t>(weights.size()); }
};

void test_binding_policy_and_plugin_rlp() {
    std::puts("[1] BindingPolicy parsing, height gating, and plugin::state_root_of");
    check(parse_binding("") == Binding::Transport, "empty parses to Transport");
    check(parse_binding("TRANSPORT") == Binding::Transport, "TRANSPORT parses to Transport");
    check(parse_binding("executed") == Binding::Executed, "executed parses to Executed");
    check(!parse_binding("unknown").has_value(), "unknown binding is rejected");

    Id want_root{};
    want_root[0] = 0xde; want_root[1] = 0xad; want_root[2] = 0xbe; want_root[3] = 0xef;
    for (std::size_t i = 4; i < want_root.size(); ++i) want_root[i] = static_cast<std::uint8_t>(i);

    const auto rlp = make_rlp_evm_block(want_root);
    check(plugin::state_root_of(rlp) == want_root, "plugin::state_root_of extracts EVM header stateRoot");
    check(plugin::state_root_of({}) == kEmptyId, "empty bytes yield kEmptyId");
    const std::vector<std::uint8_t> short_rlp(rlp.begin(), rlp.begin() + 20);
    check(plugin::state_root_of(short_rlp) == kEmptyId, "truncated RLP yields kEmptyId");

    auto host = dummy_host();
    std::mutex mu;
    Id chain{}; chain.fill(0x11);
    Id set_root{}; set_root.fill(0x88);

    Engine eng_gated(std::make_unique<DummyVM>(chain), *host, mu,
                     BindingPolicy::upgrade_gated(10), set_root);
    FixedBlock pre(9, Id{1}, Id{0}, want_root);
    FixedBlock post(10, Id{2}, Id{1}, want_root);

    check(eng_gated.position_for(pre).execution_state_root == kEmptyId,
          "upgrade-gated Engine signs Transport (kEmptyId) below activation height");
    check(eng_gated.position_for(post).execution_state_root == want_root,
          "upgrade-gated Engine signs Executed (real stateRoot) at activation height");

    Engine eng_transport(std::make_unique<DummyVM>(chain), *host, mu,
                         BindingPolicy::transport(), set_root);
    check(eng_transport.position_for(post).execution_state_root == kEmptyId,
          "Transport Engine always zeroes execution_state_root");
}

void test_bls_quorum_cert_parity() {
    std::puts("[2] BLS12-381 QuorumCert verification (Transport & Executed + rejections)");
    constexpr std::uint8_t kSeeds[4] = {0x11, 0x22, 0x33, 0x44};
    std::array<std::array<std::uint8_t, 32>, 4> sks{};
    std::array<PubKey, 4> pks{};
    std::array<Node, 4> nodes{};

    std::vector<Registration> regs;
    TestStake stake;
    std::vector<Validator> agg_validators;
    for (int i = 0; i < 4; ++i) {
        std::array<std::uint8_t, 32> seed{};
        seed.fill(kSeeds[i]);
        if (bls::keygen(seed.data(), sks[i].data()) != 0 ||
            bls::sk_to_pk(sks[i].data(), pks[i].data()) != 0)
            std::exit(2);
        nodes[i].fill(static_cast<std::uint8_t>(i + 1));

        std::vector<std::uint8_t> pop_msg;
        pop_msg.insert(pop_msg.end(), nodes[i].begin(), nodes[i].end());
        pop_msg.insert(pop_msg.end(), pks[i].begin(), pks[i].end());
        Signature pop_sig{};
        if (bls::pop_sign(sks[i].data(), pop_msg.data(), pop_msg.size(), pop_sig.data()) != 0)
            std::exit(2);
        regs.push_back(Registration{
            nodes[i],
            {pks[i].begin(), pks[i].end()},
            {pop_sig.begin(), pop_sig.end()},
            25,
        });
        stake.weights[nodes[i]] = 25;
        stake.total += 25;
        agg_validators.push_back({pks[i], 25});
    }
    CanonicalSet cset;
    const auto adm = admit(std::move(regs), cset);
    check(adm.why == Admission::Why::Ok, "4-validator set admitted with valid PoPs");
    Registry reg;
    check(cset.install(reg), "admitted CanonicalSet installed into Registry");
    QuorumCertEngine agg_engine(agg_validators);

    Id chain{}; chain.fill(0x11);
    Id wrong_chain{}; wrong_chain.fill(0x99);
    Id exec_root{};
    exec_root[0] = 0xde; exec_root[1] = 0xad; exec_root[2] = 0xbe; exec_root[3] = 0xef;
    for (std::size_t i = 4; i < exec_root.size(); ++i) exec_root[i] = static_cast<std::uint8_t>(i);
    Id set_root{}; set_root.fill(0x88);

    for (auto mode : {Binding::Transport, Binding::Executed}) {
        const BindingPolicy policy{mode, std::nullopt};
        VotePosition pos{};
        pos.chain_id             = chain;
        pos.height               = 42;
        pos.round                = 0;
        pos.block_id.fill(0x22);
        pos.parent_id.fill(0x33);
        pos.canonical_id.fill(0x44);
        pos.parent_canonical_id.fill(0x55);
        pos.execution_state_root = policy.effective_state_root(42, exec_root);
        pos.payload_root         = kEmptyId;
        pos.validator_set_root   = set_root;

        const auto msg = canonical_vote_message(pos, true);
        Cert portable{};
        portable.version   = kQuorumCertVersion;
        portable.role      = kQCFinality;
        portable.tier      = Tier::Quasar;
        portable.position  = pos;
        portable.threshold = signer_floor(Tier::Quasar, 4);

        std::vector<std::uint8_t> raw_sigs;
        for (int i = 0; i < 4; ++i) {
            Signature sig{};
            if (bls::sign(sks[i].data(), msg.data(), msg.size(), sig.data()) != 0) std::exit(2);
            portable.votes.push_back(Vote{nodes[i], true, {sig.begin(), sig.end()}});
            raw_sigs.insert(raw_sigs.end(), sig.begin(), sig.end());
        }

        // Portable Cert weighted verification.
        check(portable.verify_weighted(reg, stake) == Refusal::None,
              std::string(binding_name(mode)) + ": portable Cert verify_weighted succeeds");

        // Wire round-trip.
        const auto wire = portable.encode();
        Refusal decode_why = Refusal::Wire;
        const auto decoded = Cert::decode(wire.data(), wire.size(), decode_why);
        check(decoded.has_value() && decode_why == Refusal::None &&
                  decoded->verify_weighted(reg, stake) == Refusal::None,
              std::string(binding_name(mode)) + ": wire decode + verify_weighted succeeds");

        // Aggregate BLS12-381 QuorumCert verification.
        Signature agg_sig{};
        check(bls::aggregate_sigs(raw_sigs.data(), 4, agg_sig.data()) == 0,
              std::string(binding_name(mode)) + ": aggregate 4 BLS12-381 signatures");

        // Cross-client byte-exact parity against Go (luxfi/consensus) and Rust
        // (lux-rs/node) for the same 4-validator committee (seeds 0x11..0x44,
        // height=42, executed root=0xdeadbeef0405..1f).
        auto hex_str = [](std::span<const std::uint8_t> b) {
            static constexpr char kHex[] = "0123456789abcdef";
            std::string out;
            out.reserve(b.size() * 2);
            for (auto c : b) {
                out.push_back(kHex[c >> 4]);
                out.push_back(kHex[c & 0x0f]);
            }
            return out;
        };
        if (mode == Binding::Transport) {
            check(hex_str(pks[0]) ==
                      "8e5a712e4cb2c51893c27ae19afb3455f3efcc66030dc25e13eb1afc2edf397317a0bb2d28a55513a32d7dcc404be3ba",
                  "v0 (Go) BLS pubkey matches Go/Rust byte-for-byte");
            check(hex_str(pks[2]) ==
                      "b4ba9ccea9faac4f0b81846450099e3dc73fb24cb108fa22dd0ed525597d1adeaeda5bae25dd14918ceb70a8ddc9ae7d",
                  "v2 (C++) BLS pubkey matches Go/Rust byte-for-byte");
            check(hex_str(agg_sig) ==
                      "b1b5c9672187199a7ccccf768fd1f7996b17745ac7a82582e17b62633ec2a311d1dc8412b3f5c3f01ddd6c5026f7b2950bd1c802f98bd656d64c4767cde264fcff3a6258892a489f3808f4e3f9bab42621a654cbee59c2c099b706d4d6a4f29d",
                  "transport: 4-validator BLS12-381 aggregate sig matches Go/Rust byte-for-byte");
        } else {
            check(hex_str(agg_sig) ==
                      "b643301f387ef9f4db2930c19a95d92877447e174b91077917ccecd7f122c2ef54e168c9519d339678481800f2ad2f1609ae12ffc1398c1e35ff290d338c2a0ce1a190dc13f9dc35f99a96e9f35d847689652d7a705e54bcc691caa4a4d53c13",
                  "executed: 4-validator BLS12-381 aggregate sig matches Go/Rust byte-for-byte");
        }
        QuorumCert agg_cert{};
        agg_cert.version       = kQuorumCertVersion;
        agg_cert.type          = kQCFinality;
        agg_cert.tier          = Tier::Quasar;
        agg_cert.position      = pos;
        agg_cert.threshold     = signer_floor(Tier::Quasar, 4);
        agg_cert.voters        = {pks[0], pks[1], pks[2], pks[3]};
        std::sort(agg_cert.voters.begin(), agg_cert.voters.end());
        agg_cert.aggregate_sig = agg_sig;
        agg_cert.voted_stake   = 100;
        agg_cert.total_stake   = 100;
        check(agg_engine.verify_cert(agg_cert),
              std::string(binding_name(mode)) + ": aggregate BLS12-381 QuorumCert verifies");

        // 1. Tampered execution_state_root MUST be rejected.
        Cert tampered = portable;
        tampered.position.execution_state_root[0] ^= 0xff;
        check(tampered.verify_weighted(reg, stake) == Refusal::Signature,
              std::string(binding_name(mode)) + ": tampered execution_state_root rejected (portable)");
        QuorumCert agg_tampered = agg_cert;
        agg_tampered.position.execution_state_root[0] ^= 0xff;
        check(!agg_engine.verify_cert(agg_tampered),
              std::string(binding_name(mode)) + ": tampered execution_state_root rejected (aggregate)");

        // 2. Wrong chainID MUST be rejected (chain-scoped domain binding).
        Cert wrong = portable;
        wrong.position.chain_id = wrong_chain;
        check(wrong.verify_weighted(reg, stake) == Refusal::Signature,
              std::string(binding_name(mode)) + ": wrong chainID rejected (portable)");
        QuorumCert agg_wrong = agg_cert;
        agg_wrong.position.chain_id = wrong_chain;
        check(!agg_engine.verify_cert(agg_wrong),
              std::string(binding_name(mode)) + ": wrong chainID rejected (aggregate)");

        // 3. Under-quorum (2 of 4 = 50% <= 2/3) MUST be rejected.
        Cert under = portable;
        under.votes.resize(2);
        check(under.verify_weighted(reg, stake) == Refusal::BelowThreshold,
              std::string(binding_name(mode)) + ": under-quorum (2/4) rejected (portable)");
        QuorumCert agg_under = agg_cert;
        agg_under.voters.resize(2);
        check(!agg_engine.verify_cert(agg_under),
              std::string(binding_name(mode)) + ": under-quorum (2/4) rejected (aggregate)");
    }

    // 4. Exact 2/3 stake (200/300 with 3-of-4 voters) MUST be rejected (strict > 2/3).
    TestStake exact_stake;
    exact_stake.weights[nodes[0]] = 100;
    exact_stake.weights[nodes[1]] = 50;
    exact_stake.weights[nodes[2]] = 50;
    exact_stake.weights[nodes[3]] = 100;
    exact_stake.total = 300;
    VotePosition pos_exact{};
    pos_exact.chain_id = chain;
    pos_exact.height = 43;
    pos_exact.canonical_id.fill(0x45);
    pos_exact.execution_state_root = exec_root;
    const auto msg_exact = canonical_vote_message(pos_exact, true);
    Cert cert_exact{};
    cert_exact.version = kQuorumCertVersion;
    cert_exact.role = kQCFinality;
    cert_exact.tier = Tier::Quasar;
    cert_exact.position = pos_exact;
    cert_exact.threshold = signer_floor(Tier::Quasar, 4);
    for (int i = 0; i < 3; ++i) {
        Signature sig{};
        if (bls::sign(sks[i].data(), msg_exact.data(), msg_exact.size(), sig.data()) != 0) std::exit(2);
        cert_exact.votes.push_back(Vote{nodes[i], true, {sig.begin(), sig.end()}});
    }
    check(cert_exact.verify_weighted(reg, exact_stake) == Refusal::StakeBelowSupermajority,
          "exact 2/3 stake (200/300) rejected as StakeBelowSupermajority");
}

void test_peer_unsigned_prefix_and_inner_header() {
    Id parent{};
    parent.fill(0x11);
    Id ommers{};
    ommers.fill(0x22);
    std::array<std::uint8_t, 20> coinbase{};
    coinbase.fill(0x33);
    Id state_root{};
    state_root.fill(0x44);
    Id tx_root{};
    tx_root.fill(0x55);
    Id rcpt_root{};
    rcpt_root.fill(0x66);
    std::vector<std::uint8_t> empty_bytes{};
    std::array<std::uint8_t, 1> height_byte{0x2a};  // height 42

    auto header = rlp_list({
        rlp_bytes(parent),
        rlp_bytes(ommers),
        rlp_bytes(coinbase),
        rlp_bytes(state_root),
        rlp_bytes(tx_root),
        rlp_bytes(rcpt_root),
        rlp_bytes(empty_bytes),  // logsBloom
        rlp_bytes(empty_bytes),  // difficulty
        rlp_bytes(height_byte),  // number = 42
        rlp_bytes(empty_bytes),  // gasLimit
        rlp_bytes(empty_bytes),  // gasUsed
        rlp_bytes(empty_bytes),  // time
        rlp_bytes(empty_bytes),  // extra
        rlp_bytes(parent),       // mixDigest
        rlp_bytes(empty_bytes),  // nonce
    });
    auto empty_list = rlp_list({});
    auto outer_block = rlp_list({header, empty_list, empty_list});

    // Build a synthetic Go proposervm ZAP container:
    //   "ZAP\x00" + 8 bytes metadata + LE u32 unsigned_len + 12 bytes envelope + outer_block + 64B trailing sigBytes
    std::vector<std::uint8_t> container{'Z', 'A', 'P', 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 12; ++i) container.push_back(static_cast<std::uint8_t>(0xaa + i));
    container.insert(container.end(), outer_block.begin(), outer_block.end());
    const std::uint32_t unsigned_len = static_cast<std::uint32_t>(container.size());
    container[12] = static_cast<std::uint8_t>(unsigned_len & 0xff);
    container[13] = static_cast<std::uint8_t>((unsigned_len >> 8) & 0xff);
    container[14] = static_cast<std::uint8_t>((unsigned_len >> 16) & 0xff);
    container[15] = static_cast<std::uint8_t>((unsigned_len >> 24) & 0xff);
    // Append trailing sigBytes (must be stripped by unsigned_prefix).
    for (int i = 0; i < 64; ++i) container.push_back(static_cast<std::uint8_t>(0xfe));

    const auto prefix = peer::Peer::unsigned_prefix(container);
    check(prefix.size() == unsigned_len,
          "Peer::unsigned_prefix strips trailing proposervm sigBytes via ZAP[12..16]");

    const auto parsed_zap = peer::Peer::parse_inner_header(container);
    check(parsed_zap.has_value(), "Peer::parse_inner_header decodes outer RLP inside signed ZAP container");
    if (parsed_zap) {
        check(parsed_zap->parent_canonical_id == parent, "parse_inner_header parentHash matches");
        check(parsed_zap->state_root == state_root, "parse_inner_header stateRoot matches");
        check(parsed_zap->height == 42, "parse_inner_header height == 42");
    }

    const auto parsed_bare = peer::Peer::parse_inner_header(header);
    check(parsed_bare.has_value(), "Peer::parse_inner_header supports bare header RLP fallback");
    if (parsed_zap && parsed_bare) {
        check(parsed_zap->canonical_id == parsed_bare->canonical_id,
              "outer RLP block and bare header yield identical canonical_id");
    }
}

}  // namespace

int main() {
    test_binding_policy_and_plugin_rlp();
    test_bls_quorum_cert_parity();
    test_peer_unsigned_prefix_and_inner_header();
    if (g_fail != 0) {
        std::printf("FAIL (%d failures)\n", g_fail);
        return 1;
    }
    std::puts("PASS");
    return 0;
}

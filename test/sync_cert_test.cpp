// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// sync_cert_test.cpp — proves that catch-up adoption in Sync + Engine requires
// a valid, committee-verified Quasar QuorumCert (BLS12-381 aggregate signature
// over canonical vote preimage with > 2/3 committee stake), rejecting
// uncertified blocks, forged signatures, under-threshold certs, Nova certs,
// and mismatched block/cert pairs, while accepting and persisting valid certs.

#include "lux/consensus/bls.hpp"
#include "lux/consensus/threshold.hpp"
#include "lux/node/cert_codec.hpp"
#include "lux/node/engine.hpp"
#include "lux/node/mesh_vote_transport.hpp"
#include "lux/node/node_host.hpp"
#include "lux/node/sync.hpp"
#include "names.hpp"
#include "bls_signature.hpp"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace lux::node;
using namespace lux::consensus;

namespace {

constexpr std::uint32_t kN     = 4;   // Quasar committee floor; 3-of-4 = 75 > 66 stake
constexpr std::uint64_t kStake = 25;  // total = 100

int g_fail = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

struct ScratchDir {
    std::filesystem::path dir;
    ScratchDir() {
        char tmpl[] = "/tmp/lux-synccert-XXXXXX";
        const char* p = ::mkdtemp(tmpl);
        if (!p) { std::puts("mkdtemp failed"); std::exit(2); }
        dir = p;
    }
    ~ScratchDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

struct Key {
    std::array<std::uint8_t, 32> sk{};
    PubKey                       pk{};
};

Key make_key(std::uint8_t tag) {
    std::array<std::uint8_t, 32> seed{};
    seed[0] = tag;
    for (int i = 1; i < 32; ++i) seed[std::size_t(i)] = std::uint8_t(0x6D ^ (tag + i));
    Key k;
    if (cevm::crypto::bls::keygen(seed.data(), k.sk.data()) != 0) std::exit(2);
    if (cevm::crypto::bls::sk_to_pk(k.sk.data(), k.pk.data()) != 0) std::exit(2);
    return k;
}

Id digest(const std::vector<std::uint8_t>& b) {
    Id id{};
    std::uint64_t h = 1469598103934665603ull;
    for (int lane = 0; lane < 4; ++lane) {
        for (auto c : b) h = (h ^ c) * 1099598103934665603ull;
        h ^= std::uint64_t(lane + 1) * 0x9e3779b97f4a7c15ull;
        for (int i = 0; i < 8; ++i) id[std::size_t(lane * 8 + i)] = std::uint8_t(h >> (8 * i));
    }
    return id;
}

class SimpleVM;

class SimpleBlock final : public Block {
public:
    SimpleBlock(SimpleVM& vm, std::vector<std::uint8_t> bytes) : vm_(vm), bytes_(std::move(bytes)) {
        std::memcpy(&height_, bytes_.data(), 8);
        std::memcpy(parent_.data(), bytes_.data() + 8, 32);
        std::memcpy(&tag_, bytes_.data() + 40, 4);
        id_ = digest(bytes_);
    }
    Id                            id() const override { return id_; }
    Id                            parent() const override { return parent_; }
    std::uint64_t                 height() const override { return height_; }
    std::span<const std::uint8_t> bytes() const override { return bytes_; }
    Id                            root() const override { return id_; }
    bool                          verify() override;
    void                          accept() override;
    void                          reject() override {}

private:
    SimpleVM&                 vm_;
    std::vector<std::uint8_t> bytes_;
    Id                        id_{}, parent_{};
    std::uint64_t             height_ = 0;
    std::uint32_t             tag_    = 0;
};

class SimpleVM final : public VM {
public:
    SimpleVM() {
        auto g = std::make_shared<SimpleBlock>(*this, encode(0, Id{}, 0));
        chain_.push_back(g);
    }
    static std::vector<std::uint8_t> encode(std::uint64_t h, const Id& parent, std::uint32_t tag) {
        std::vector<std::uint8_t> b(44);
        std::memcpy(b.data(), &h, 8);
        std::memcpy(b.data() + 8, parent.data(), 32);
        std::memcpy(b.data() + 40, &tag, 4);
        return b;
    }
    Id          chain_id() const override { Id c{}; c.fill(0x55); return c; }
    std::string alias() const override { return "sync"; }
    std::shared_ptr<Block> build() override {
        auto b = std::make_shared<SimpleBlock>(
            *this, encode(last_accepted_height() + 1, last_accepted(), ++seq_));
        known_[b->id()] = b;
        return b;
    }
    std::shared_ptr<Block> parse(std::span<const std::uint8_t> bytes) override {
        if (bytes.size() != 44) return nullptr;
        auto b = std::make_shared<SimpleBlock>(
            *this, std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
        known_[b->id()] = b;
        return b;
    }
    std::shared_ptr<Block> get(const Id& id) const override {
        for (const auto& b : chain_)
            if (b->id() == id) return b;
        const auto it = known_.find(id);
        return it == known_.end() ? nullptr : it->second;
    }
    std::shared_ptr<Block> at(std::uint64_t h) const override {
        return h < chain_.size() ? chain_[h] : nullptr;
    }
    void          prefer(const Id&) override {}
    Id            last_accepted() const override { return chain_.back()->id(); }
    std::uint64_t last_accepted_height() const override { return chain_.size() - 1; }

    bool fits(const SimpleBlock& b) const {
        return b.height() == last_accepted_height() + 1 && b.parent() == last_accepted();
    }
    void take(std::shared_ptr<SimpleBlock> b) { chain_.push_back(std::move(b)); }

private:
    std::uint32_t                             seq_ = 0;
    std::vector<std::shared_ptr<SimpleBlock>> chain_;
    std::map<Id, std::shared_ptr<SimpleBlock>> known_;
};

bool SimpleBlock::verify() { return vm_.fits(*this); }
void SimpleBlock::accept() {
    vm_.take(std::static_pointer_cast<SimpleBlock>(vm_.get(id_)));
}

// Build a real BLS12-381 aggregate QuorumCert signed by `signer_keys` over `pos`.
QuorumCert sign_cert(const VotePosition& pos, const std::vector<Key>& signer_keys,
                     Tier tier, std::uint32_t threshold, std::uint64_t total_stake) {
    const auto msg = canonical_vote_message(pos, /*accept=*/true);

    // Sort signers by strictly-ascending compressed pubkey (QuorumCert invariant).
    std::vector<Key> sorted = signer_keys;
    std::sort(sorted.begin(), sorted.end(), [](const Key& a, const Key& b) { return a.pk < b.pk; });

    std::vector<std::uint8_t> sigs_flat;
    sigs_flat.reserve(sorted.size() * 96);
    QuorumCert cert{};
    cert.version     = kQuorumCertVersion;
    cert.type        = kQCFinality;
    cert.tier        = tier;
    cert.position    = pos;
    cert.threshold   = threshold;
    cert.voted_stake = sorted.size() * kStake;
    cert.total_stake = total_stake;
    for (const auto& k : sorted) {
        Signature sig{};
        if (lux::consensus::bls::sign(k.sk.data(), msg.data(), msg.size(), sig.data()) != 0)
            std::exit(2);
        cert.voters.push_back(k.pk);
        sigs_flat.insert(sigs_flat.end(), sig.begin(), sig.end());
    }
    if (lux::consensus::bls::aggregate_sigs(sigs_flat.data(), sorted.size(),
                                            cert.aggregate_sig.data()) != 0)
        std::exit(2);
    return cert;
}

VotePosition position_for_block(const Block& b, const Id& chain_id, const Id& set_root,
                                Binding binding = Binding::Transport) {
    VotePosition pos{};
    pos.chain_id            = chain_id;
    pos.height              = b.height();
    pos.round               = 1;
    pos.block_id            = b.id();
    pos.parent_id           = b.parent();
    pos.canonical_id        = b.id();
    pos.parent_canonical_id = b.parent();
    if (binding == Binding::Executed) pos.execution_state_root = b.root();
    pos.validator_set_root  = set_root;
    return pos;
}

std::vector<std::uint8_t> make_sync_give_payload(std::uint64_t height,
                                                 const std::vector<std::uint8_t>& cert_bytes,
                                                 std::span<const std::uint8_t> blk_bytes) {
    std::vector<std::uint8_t> out(12);
    for (int i = 0; i < 8; ++i) out[std::size_t(i)] = std::uint8_t(height >> (8 * i));
    const auto clen = static_cast<std::uint32_t>(cert_bytes.size());
    for (int i = 0; i < 4; ++i) out[std::size_t(8 + i)] = std::uint8_t(clen >> (8 * i));
    out.insert(out.end(), cert_bytes.begin(), cert_bytes.end());
    out.insert(out.end(), blk_bytes.begin(), blk_bytes.end());
    return out;
}

std::vector<std::uint8_t> make_raw_uncertified_give(std::uint64_t height,
                                                    std::span<const std::uint8_t> blk_bytes) {
    std::vector<std::uint8_t> out(8);
    for (int i = 0; i < 8; ++i) out[std::size_t(i)] = std::uint8_t(height >> (8 * i));
    out.insert(out.end(), blk_bytes.begin(), blk_bytes.end());
    return out;
}

}  // namespace

int main() {
    std::printf("=============== node — certified catch-up (Quasar QuorumCert) ===============\n\n");

    std::vector<Key>       keys;
    std::vector<Validator> set;
    for (std::uint8_t i = 0; i < kN; ++i) {
        keys.push_back(make_key(std::uint8_t(0x40 + i)));
        set.push_back({keys.back().pk, kStake});
    }
    const Key outsider = make_key(0xEE);
    test::Names names(kN);
    Id set_root{};
    set_root.fill(0x33);

    // [1] QuorumCert wire codec round-trip and hostile decode tests
    std::printf("[1] QuorumCert wire codec round-trip and hostile decode checks\n");
    {
        SimpleVM vm;
        const auto blk = vm.build();
        const auto pos = position_for_block(*blk, vm.chain_id(), set_root);
        const auto cert = sign_cert(pos, {keys[0], keys[1], keys[2]}, Tier::Quasar,
                                    two_thirds_count(kN), kN * kStake);
        const auto encoded = encode_quorum_cert(cert);
        const auto decoded = decode_quorum_cert(encoded);
        check(decoded.has_value(), "valid Quasar QuorumCert decodes cleanly");
        check(decoded && decoded->version == cert.version && decoded->tier == cert.tier &&
                  decoded->position.height == cert.position.height &&
                  decoded->position.canonical_id == cert.position.canonical_id &&
                  decoded->voters == cert.voters && decoded->aggregate_sig == cert.aggregate_sig,
              "round-trip fields match byte-for-byte");

        check(!decode_quorum_cert({}).has_value(), "empty buffer rejected");
        check(!decode_quorum_cert(std::span<const std::uint8_t>(encoded.data(), 100)).has_value(),
              "truncated header rejected");

        auto bad_magic = encoded;
        bad_magic[0] ^= 0xff;
        check(!decode_quorum_cert(bad_magic).has_value(), "bad magic rejected");

        auto bad_tier = encoded;
        bad_tier[7] = 0x99;
        check(!decode_quorum_cert(bad_tier).has_value(), "unknown tier byte rejected");

        auto trailing = encoded;
        trailing.push_back(0x00);
        check(!decode_quorum_cert(trailing).has_value(), "trailing byte rejected");

        auto zero_voters = std::vector<std::uint8_t>(encoded.begin(), encoded.begin() + kQuorumCertWireHeaderLen);
        zero_voters[kQuorumCertWireHeaderLen - 1] = 0;
        zero_voters[kQuorumCertWireHeaderLen - 2] = 0;
        zero_voters[kQuorumCertWireHeaderLen - 3] = 0;
        zero_voters[kQuorumCertWireHeaderLen - 4] = 0;
        check(!decode_quorum_cert(zero_voters).has_value(), "zero voters rejected");

        auto huge_count = encoded;
        huge_count[kQuorumCertWireHeaderLen - 4] = 0xff;
        huge_count[kQuorumCertWireHeaderLen - 3] = 0xff;
        huge_count[kQuorumCertWireHeaderLen - 2] = 0xff;
        huge_count[kQuorumCertWireHeaderLen - 1] = 0xff;
        check(!decode_quorum_cert(huge_count).has_value(), "overflow/hostile voter_count rejected");
    }

    // [2] Positive certified catch-up over real TCP + on-disk QuorumCert persistence
    std::printf("\n[2] positive certified catch-up from a single peer + durable cert persistence\n");
    {
        ScratchDir tmp;
        const auto cert_dir0 = tmp.dir / "certs-0";
        const auto cert_dir3 = tmp.dir / "certs-3";

        // Build 4 hosts; seats 0, 1, 2 form a 3-node sub-mesh and certify heights 1 & 2.
        std::vector<std::unique_ptr<Node2Host>> hosts;
        std::vector<std::uint16_t>              ports(kN);
        std::vector<std::mutex>                 guards(kN);
        std::vector<SimpleVM*>                  vms(kN, nullptr);
        std::vector<std::unique_ptr<Engine>>    engines;

        for (std::uint32_t i = 0; i < kN; ++i) {
            HostConfig cfg;
            cfg.index      = i;
            cfg.port       = 0;
            cfg.sk         = keys[i].sk;
            cfg.pk         = keys[i].pk;
            cfg.validators = set;
            cfg.wave       = WaveConfig{kN, two_thirds_count(kN), 2};
            cfg.link       = names.link(i);
            hosts.push_back(std::make_unique<Node2Host>(std::move(cfg)));
            ports[i] = hosts[i]->listen_bind();

            auto vm = std::make_unique<SimpleVM>();
            vms[i]  = vm.get();
            std::filesystem::path cdir;
            if (i == 0) cdir = cert_dir0;
            if (i == 3) cdir = cert_dir3;
            engines.push_back(std::make_unique<Engine>(
                std::move(vm), *hosts[i], guards[i], Binding::Transport, set_root, cdir));
        }

        // Mesh all 4 hosts so seat 3 is connected to seat 0 (and peers).
        {
            std::vector<std::thread> setup;
            for (std::uint32_t i = 0; i < kN; ++i)
                setup.emplace_back([&, i] {
                    std::map<std::uint32_t, PeerAddr> peers;
                    if (i < 3) {
                        for (std::uint32_t j = 0; j < 3; ++j)
                            if (j != i) peers[j] = PeerAddr{"127.0.0.1", ports[j]};
                        if (i == 0) peers[3] = PeerAddr{"127.0.0.1", ports[3]};
                    } else {
                        // Seat 3 connects ONLY to seat 0: one honest peer with valid QuorumCerts
                        // is sufficient, proving catch-up is cryptographically certified rather
                        // than relying on peer count!
                        peers[0] = PeerAddr{"127.0.0.1", ports[0]};
                    }
                    (void)hosts[i]->connect_mesh(peers, 10000);
                });
            for (auto& t : setup) t.join();
        }

        // Seats 0, 1, 2 decide heights 1 and 2 via consensus.
        for (int h = 1; h <= 2; ++h) {
            std::vector<std::uint8_t> proposed;
            std::mutex                prop_mu;
            std::condition_variable   prop_cv;
            bool                      prop_ready = false;
            std::thread t0([&] {
                auto d = engines[0]->propose(
                    [&](std::span<const std::uint8_t> b) {
                        {
                            const std::lock_guard<std::mutex> lk(prop_mu);
                            proposed.assign(b.begin(), b.end());
                            prop_ready = true;
                        }
                        prop_cv.notify_all();
                    },
                    5000);
                check(d.has_value(), "seat 0 certified height " + std::to_string(h));
            });
            {
                std::unique_lock<std::mutex> lk(prop_mu);
                prop_cv.wait(lk, [&] { return prop_ready; });
            }
            std::thread t1([&] { (void)engines[1]->follow(proposed, 5000); });
            std::thread t2([&] { (void)engines[2]->follow(proposed, 5000); });
            t0.join();
            t1.join();
            t2.join();
        }
        check(vms[0]->last_accepted_height() == 2 && engines[0]->cert_at(1).has_value() &&
                  engines[0]->cert_at(2).has_value(),
              "seat 0 decided and stored Quasar QuorumCerts for heights 1..2");

        // Seat 3 catches up heights 1 and 2 from seat 0 ONLY via certified Sync.
        std::size_t took_count = 0;
        Sync sync0(*engines[0], *hosts[0], kN);
        Sync sync3(*engines[3], *hosts[3], kN, [&](std::uint64_t, std::size_t voters) {
            if (voters >= two_thirds_count(kN)) ++took_count;
        });

        sync3.ask();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (vms[3]->last_accepted_height() < 2 &&
               std::chrono::steady_clock::now() < deadline) {
            hosts[0]->pump();
            hosts[3]->pump();
            sync0.serve();
            sync3.serve();
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }

        check(vms[3]->last_accepted_height() == 2 && took_count == 2,
              "seat 3 caught up heights 1..2 from a single peer carrying Quasar QuorumCerts");
        check(vms[3]->at(1)->id() == vms[0]->at(1)->id() &&
                  vms[3]->at(2)->id() == vms[0]->at(2)->id(),
              "seat 3 adopted the exact certified blocks");
        check(sync3.rejected() == 0, "zero sync rejections on valid certified offers");
        check(std::filesystem::exists(cert_dir3 / "1.qc") &&
                  std::filesystem::exists(cert_dir3 / "2.qc"),
              "seat 3 persisted both verified QuorumCerts to disk");

        // Verify persisted certs reload cleanly into a fresh Engine instance.
        std::mutex fresh_guard;
        Engine reloaded(std::make_unique<SimpleVM>(), *hosts[3], fresh_guard, Binding::Transport,
                        set_root, cert_dir3);
        const auto c1 = reloaded.cert_at(1);
        const auto c2 = reloaded.cert_at(2);
        check(c1.has_value() && c2.has_value() && hosts[3]->verifyCert(*c1) &&
                  hosts[3]->verifyCert(*c2),
              "fresh Engine reloaded and verified persisted QuorumCerts from disk");
    }

    // [3..8] Negative tests: every uncertified, forged, under-threshold, wrong-tier,
    // or mismatched offer MUST be rejected during catch-up!
    std::printf("\n[3] negative catch-up tests: uncertified, forged, under-threshold, wrong-tier, mismatched\n");
    {
        // Build 4 meshed hosts: seat 0 is the target catching-up validator; seats 1, 2, 3
        // act as Byzantine peers sending hostile kSyncGiveMsgType frames.
        std::vector<std::unique_ptr<Node2Host>> hosts;
        std::vector<std::uint16_t>              ports(kN);
        for (std::uint32_t i = 0; i < kN; ++i) {
            HostConfig cfg;
            cfg.index      = i;
            cfg.port       = 0;
            cfg.sk         = keys[i].sk;
            cfg.pk         = keys[i].pk;
            cfg.validators = set;
            cfg.wave       = WaveConfig{kN, two_thirds_count(kN), 2};
            cfg.link       = names.link(i);
            hosts.push_back(std::make_unique<Node2Host>(std::move(cfg)));
            ports[i] = hosts[i]->listen_bind();
        }
        {
            std::vector<std::thread> setup;
            for (std::uint32_t i = 0; i < kN; ++i)
                setup.emplace_back([&, i] {
                    std::map<std::uint32_t, PeerAddr> peers;
                    for (std::uint32_t j = 0; j < kN; ++j)
                        if (j != i) peers[j] = PeerAddr{"127.0.0.1", ports[j]};
                    (void)hosts[i]->connect_mesh(peers, 10000);
                });
            for (auto& t : setup) t.join();
        }

        std::mutex guard0;
        auto       vm0_owned = std::make_unique<SimpleVM>();
        SimpleVM*  vm0       = vm0_owned.get();
        Engine     engine0(std::move(vm0_owned), *hosts[0], guard0, Binding::Transport, set_root);
        Sync       sync0(engine0, *hosts[0], kN);

        const Id   genesis = vm0->last_accepted();
        const auto blkA_bytes = SimpleVM::encode(1, genesis, 0xAAAA);
        const auto blkB_bytes = SimpleVM::encode(1, genesis, 0xBBBB);
        const auto blkA = vm0->parse(blkA_bytes);
        const auto blkB = vm0->parse(blkB_bytes);
        const auto posA = position_for_block(*blkA, vm0->chain_id(), set_root);

        auto deliver_to_seat0 = [&] {
            for (int r = 0; r < 20; ++r) {
                hosts[0]->pump();
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            sync0.serve();
        };

        // Case 3a: Uncertified raw block echoed by ALL 3 peers (3 > f = 1!).
        const auto raw_uncert = make_raw_uncertified_give(1, blkA_bytes);
        for (std::uint32_t s = 1; s < kN; ++s) (void)hosts[s]->send(0, kSyncGiveMsgType, raw_uncert);
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 0 && sync0.rejected() == 3,
              "uncertified raw block echoed by 3 > f peers is REJECTED");

        // Case 3b: Empty cert (cert_len == 0) echoed by all 3 peers.
        const auto empty_cert = make_sync_give_payload(1, {}, blkA_bytes);
        for (std::uint32_t s = 1; s < kN; ++s) (void)hosts[s]->send(0, kSyncGiveMsgType, empty_cert);
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 0 && sync0.rejected() == 6,
              "empty-cert block offer is REJECTED");

        // Case 4: Under-threshold QuorumCert (2 of 4 signers = 50% stake, below > 2/3).
        const auto under_cert_t3 = sign_cert(posA, {keys[0], keys[1]}, Tier::Quasar,
                                             two_thirds_count(kN), kN * kStake);
        const auto under_cert_t2 = sign_cert(posA, {keys[0], keys[1]}, Tier::Quasar,
                                             2, kN * kStake);
        (void)hosts[1]->send(0, kSyncGiveMsgType,
                             make_sync_give_payload(1, encode_quorum_cert(under_cert_t3), blkA_bytes));
        (void)hosts[2]->send(0, kSyncGiveMsgType,
                             make_sync_give_payload(1, encode_quorum_cert(under_cert_t2), blkA_bytes));
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 0 && sync0.rejected() == 8,
              "under-threshold QuorumCert (2/4 = 50% stake) is REJECTED by Sync");
        check(!engine0.adopt(blkA_bytes, under_cert_t3) && !engine0.adopt(blkA_bytes, under_cert_t2),
              "under-threshold QuorumCert is also REJECTED directly by Engine::adopt");

        // Case 5: Nova-tier QuorumCert (3 of 4 valid sigs, labeled Tier::Nova).
        const auto nova_cert = sign_cert(posA, {keys[0], keys[1], keys[2]}, Tier::Nova,
                                         signer_floor(Tier::Nova, kN), kN * kStake);
        (void)hosts[1]->send(0, kSyncGiveMsgType,
                             make_sync_give_payload(1, encode_quorum_cert(nova_cert), blkA_bytes));
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 0 && sync0.rejected() == 9,
              "Tier::Nova certificate is REJECTED for catch-up");
        check(!engine0.adopt(blkA_bytes, nova_cert),
              "Tier::Nova certificate is REJECTED directly by Engine::adopt");

        // Case 6a: Forged BLS12-381 aggregate signature (1-bit flip in genuine 3-of-4 Quasar cert).
        const auto valid_certA = sign_cert(posA, {keys[0], keys[1], keys[2]}, Tier::Quasar,
                                           two_thirds_count(kN), kN * kStake);
        auto forged_sig = valid_certA;
        forged_sig.aggregate_sig[0] ^= 0x01;
        (void)hosts[1]->send(0, kSyncGiveMsgType,
                             make_sync_give_payload(1, encode_quorum_cert(forged_sig), blkA_bytes));
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 0 && sync0.rejected() == 10,
              "forged BLS12-381 aggregate signature is REJECTED");

        // Case 6b: Out-of-set signer (2 in-set + 1 outsider = 3 sigs, only 50% in-set stake).
        const auto outsider_cert = sign_cert(posA, {keys[0], keys[1], outsider}, Tier::Quasar,
                                             two_thirds_count(kN), kN * kStake);
        (void)hosts[1]->send(0, kSyncGiveMsgType,
                             make_sync_give_payload(1, encode_quorum_cert(outsider_cert), blkA_bytes));
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 0 && sync0.rejected() == 11,
              "QuorumCert containing an out-of-set voter is REJECTED");

        // Case 7: Cert-to-block substitution (valid 3-of-4 Quasar cert for Block A paired with Block B bytes).
        (void)hosts[1]->send(0, kSyncGiveMsgType,
                             make_sync_give_payload(1, encode_quorum_cert(valid_certA), blkB_bytes));
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 0 && sync0.rejected() == 12,
              "valid Quasar cert for Block A paired with Block B bytes is REJECTED");
        check(!engine0.adopt(blkB_bytes, valid_certA),
              "Engine::adopt rejects mismatched block/cert substitution");

        // Case 8: Wrong validator_set_root (genuine 3-of-4 Quasar cert for another epoch/committee).
        auto wrong_epoch_pos = posA;
        wrong_epoch_pos.validator_set_root.fill(0x99);
        const auto wrong_epoch_cert = sign_cert(wrong_epoch_pos, {keys[0], keys[1], keys[2]},
                                                Tier::Quasar, two_thirds_count(kN), kN * kStake);
        (void)hosts[1]->send(
            0, kSyncGiveMsgType,
            make_sync_give_payload(1, encode_quorum_cert(wrong_epoch_cert), blkA_bytes));
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 0 && sync0.rejected() == 13,
              "Quasar cert bound to a different validator_set_root is REJECTED");

        // Control: now send the genuine matching 3-of-4 Quasar cert + Block A -> ACCEPTED!
        (void)hosts[1]->send(0, kSyncGiveMsgType,
                             make_sync_give_payload(1, encode_quorum_cert(valid_certA), blkA_bytes));
        deliver_to_seat0();
        check(vm0->last_accepted_height() == 1 && vm0->last_accepted() == blkA->id(),
              "control: genuine matching 3-of-4 Quasar cert + Block A is ACCEPTED");
        check(engine0.cert_at(1).has_value() && engine0.cert_at(1)->voters == valid_certA.voters,
              "control: accepted Quasar cert is stored on Engine");
    }

    std::printf("\n---------------------------------------------------------------------------\n");
    if (g_fail) {
        std::printf("==== node CERTIFIED SYNC: FAIL (%d) ====\n", g_fail);
        return 1;
    }
    std::printf("==== node CERTIFIED SYNC: PASS ====\n");
    return 0;
}

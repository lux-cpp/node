// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// view_change_test.cpp — a height whose proposer is gone is decided anyway.
//
// Five validators over real loopback TCP, each with its own Engine and Driver
// and its own copy of a chain that builds whenever asked. Height h is proposed
// by seat (h + r) mod 5 in round r (driver.hpp).
//
//   [A] all five up: every height is decided in round 0 by its own proposer,
//       and every seat holds the same chain.
//   [B] seat 4 never runs: the heights that name it are decided in a later
//       round by another seat; the other heights are not slowed; the four live
//       seats hold the same chain.
//   [C] seats 3 and 4 down: three of five is not more than two thirds, so no
//       height is decided — and none is accepted anywhere. Then seat 3 starts,
//       re-links (Mesh::mend), and the four decide again on one chain.
//   [D] seat 4 starts after the others decided six heights: it takes them from
//       its peers (Sync) inside a round, then all five decide on one chain.
//   [E] a seat is handed garbage and a block its chain refuses for height 1
//       before anything else, and the pools are empty for two rounds: nothing is
//       decided while empty, nothing bad is held, and height 1 is then decided.
//   [F] height 1 split: seat 0 holds block B, seats 1..4 hold C. C certifies
//       with four votes; seat 0's vote on B times out and stays pending, seat 0
//       takes C from its peers, and B is rejected there exactly once.
//   [G] seat 4 floods every peer with unique blocks for later heights and never
//       votes: the four honest seats still decide heights 1..4.

#include "lux/node/driver.hpp"
#include "lux/node/engine.hpp"
#include "lux/node/node_host.hpp"
#include "lux/node/sync.hpp"
#include "names.hpp"
#include "bls_signature.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace lux::node;
using namespace lux::consensus;

namespace {

constexpr std::uint32_t kN        = 5;
constexpr std::uint64_t kStake    = 20;
constexpr int           kDeadline = 1000;  // ms: one round, well past a decision

int g_fail = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

std::int64_t now_ns() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// ── a chain that builds whenever asked ──────────────────────────────────────
// bytes = height (8) | parent (32) | time (8) | builder (4); id = a digest of them.

Id digest(const std::vector<std::uint8_t>& b) {
    Id id{};
    std::uint64_t h = 1469598103934665603ull;
    for (int lane = 0; lane < 4; ++lane) {
        for (auto c : b) h = (h ^ c) * 1099511628211ull;
        h ^= std::uint64_t(lane + 1) * 0x9e3779b97f4a7c15ull;
        for (int i = 0; i < 8; ++i) id[std::size_t(lane * 8 + i)] = std::uint8_t(h >> (8 * i));
    }
    return id;
}

class FakeVM;
std::atomic<bool> g_dry{false};
// A block accepted after it was rejected: Go's reject is terminal, so a node
// that does this has told its chain two things.
std::atomic<int>  g_revived{0};
std::atomic<int>  g_rejects{0};
std::atomic<int>  g_unaccepted{0};  // a reject of a block already on the chain

class FakeBlock final : public Block {
public:
    FakeBlock(FakeVM& vm, std::vector<std::uint8_t> bytes) : vm_(vm), bytes_(std::move(bytes)) {
        std::memcpy(&height_, bytes_.data(), 8);
        std::memcpy(parent_.data(), bytes_.data() + 8, 32);
        std::memcpy(&time_, bytes_.data() + 40, 8);
        std::memcpy(&builder_, bytes_.data() + 48, 4);
        id_ = digest(bytes_);
    }
    Id                            id() const override { return id_; }
    Id                            parent() const override { return parent_; }
    std::uint64_t                 height() const override { return height_; }
    std::span<const std::uint8_t> bytes() const override { return bytes_; }
    Id                            root() const override { return id_; }
    std::int64_t                  time() const override { return time_; }
    std::uint32_t                 builder() const { return builder_; }
    bool                          verify() override;
    static constexpr std::uint32_t kBad = 0xBADu;  // a builder the chain refuses
    void                          accept() override;
    void                          reject() override;

private:
    FakeVM&                   vm_;
    std::vector<std::uint8_t> bytes_;
    Id                        id_{}, parent_{};
    std::uint64_t             height_  = 0;
    std::int64_t              time_    = 0;
    std::uint32_t             builder_ = 0;
};

class FakeVM final : public VM {
public:
    explicit FakeVM(std::uint32_t me) : me_(me) {
        auto g = std::make_shared<FakeBlock>(*this, encode(0, Id{}, 0, 0xffffffffu));
        chain_.push_back(g);
    }
    static std::vector<std::uint8_t> encode(std::uint64_t h, const Id& parent, std::int64_t t,
                                            std::uint32_t who) {
        std::vector<std::uint8_t> b(52);
        std::memcpy(b.data(), &h, 8);
        std::memcpy(b.data() + 8, parent.data(), 32);
        std::memcpy(b.data() + 40, &t, 8);
        std::memcpy(b.data() + 48, &who, 4);
        return b;
    }
    Id          chain_id() const override { Id c{}; c.fill(0x2a); return c; }
    std::string alias() const override { return "fake"; }
    std::shared_ptr<Block> build() override {
        if (g_dry.load()) return nullptr;  // an empty pool builds nothing
        auto b = std::make_shared<FakeBlock>(*this, encode(last_accepted_height() + 1,
                                                          last_accepted(), now_ns(), me_));
        known_[b->id()] = b;
        return b;
    }
    std::shared_ptr<Block> parse(std::span<const std::uint8_t> bytes) override {
        if (bytes.size() != 52) return nullptr;
        auto b = std::make_shared<FakeBlock>(*this, std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
        known_[b->id()] = b;
        return b;
    }
    std::shared_ptr<Block> get(const Id& id) const override {
        for (auto& b : chain_) if (b->id() == id) return b;
        const auto k = known_.find(id);
        return k == known_.end() ? nullptr : k->second;
    }
    std::shared_ptr<Block> at(std::uint64_t h) const override {
        return h < chain_.size() ? chain_[h] : nullptr;
    }
    void          prefer(const Id&) override {}
    Id            last_accepted() const override { return chain_.back()->id(); }
    std::uint64_t last_accepted_height() const override { return chain_.size() - 1; }

    bool fits(const FakeBlock& b) const {
        return b.height() == last_accepted_height() + 1 && b.parent() == last_accepted();
    }
    void take(std::shared_ptr<FakeBlock> b) {
        if (rejected_.count(b->id())) ++g_revived;
        chain_.push_back(std::move(b));
        height_.store(chain_.size() - 1);
    }
    void drop(const Id& id) {
        for (auto& b : chain_) if (b->id() == id) ++g_unaccepted;
        rejected_.insert(id);
        ++g_rejects;
        ++drops_[id];
    }
    int drops(const Id& id) const {
        const auto d = drops_.find(id);
        return d == drops_.end() ? 0 : d->second;
    }
    // Read from other seats' threads: the height alone, atomically.
    std::uint64_t height() const { return height_.load(); }
    const std::vector<std::shared_ptr<FakeBlock>>& chain() const { return chain_; }

private:
    std::uint32_t                                   me_;
    std::vector<std::shared_ptr<FakeBlock>>         chain_;
    std::map<Id, std::shared_ptr<FakeBlock>>        known_;
    std::set<Id>                                    rejected_;
    std::map<Id, int>                               drops_;
    std::atomic<std::uint64_t>                      height_{0};
};

bool FakeBlock::verify() { return builder_ != kBad && vm_.fits(*this); }
void FakeBlock::reject() { vm_.drop(id_); }
void FakeBlock::accept() {
    vm_.take(std::static_pointer_cast<FakeBlock>(vm_.get(id_)));
}

// ── seats ───────────────────────────────────────────────────────────────────

struct Key { std::array<std::uint8_t, 32> sk{}; PubKey pk{}; };
Key make_key(std::uint8_t tag) {
    std::array<std::uint8_t, 32> seed{};
    seed[0] = tag;
    for (int i = 1; i < 32; ++i) seed[std::size_t(i)] = std::uint8_t(0x5A ^ (tag + i));
    Key k;
    if (cevm::crypto::bls::keygen(seed.data(), k.sk.data()) != 0) std::exit(2);
    if (cevm::crypto::bls::sk_to_pk(k.sk.data(), k.pk.data()) != 0) std::exit(2);
    return k;
}

std::vector<Key>               g_keys;
std::vector<Validator>         g_set;
std::unique_ptr<test::Names>   g_names;

// A loopback port bound and never listening: a validator that is configured and
// not running. Released when the validator starts, so it can take the port.
struct DownPeer {
    int fd = -1;
    std::uint16_t port = 0;
    DownPeer() {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) std::exit(2);
        socklen_t len = sizeof a;
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
        port = ntohs(a.sin_port);
    }
    void release() { if (fd >= 0) { ::close(fd); fd = -1; } }
    ~DownPeer() { release(); }
};

struct Seat {
    std::uint32_t               index;
    std::unique_ptr<Node2Host>  host;
    std::mutex                  guard;
    FakeVM*                     vm = nullptr;
    std::unique_ptr<Engine>     engine;
    std::unique_ptr<Sync>       sync;
    std::unique_ptr<Driver>     driver;
    std::atomic<std::uint64_t>  taken{0};  // heights taken from peers
    std::thread                 thread;
    std::map<std::uint64_t, std::uint64_t> rounds;  // height → round it was decided in, here
};

std::unique_ptr<Seat> make_seat(std::uint32_t i, std::uint16_t port = 0) {
    auto s   = std::make_unique<Seat>();
    s->index = i;
    HostConfig cfg;
    cfg.index      = i;
    cfg.port       = port;
    cfg.sk         = g_keys[i].sk;
    cfg.pk         = g_keys[i].pk;
    cfg.validators = g_set;
    cfg.wave       = WaveConfig{kN, 4, 4};
    cfg.link       = g_names->link(i);
    s->host        = std::make_unique<Node2Host>(std::move(cfg));
    auto vm        = std::make_unique<FakeVM>(i);
    s->vm          = vm.get();
    s->engine      = std::make_unique<Engine>(std::move(vm), *s->host, s->guard, Binding::Transport);
    Seat* raw      = s.get();
    s->sync        = std::make_unique<Sync>(*s->engine, *s->host, kN,
                                     [raw](std::uint64_t, std::size_t) { ++raw->taken; });
    s->driver      = std::make_unique<Driver>(*s->engine, *s->host, i, kN, kDeadline,
                                         Driver::Hooks{
                                             .between = [raw] { raw->host->pump(); raw->sync->serve(); raw->sync->ask(); },
                                             .ask     = [raw] { raw->sync->ask(); },
                                             .stop    = nullptr,
                                             .now     = nullptr,
                                         });
    s->host->on(kBlockMsgType,
                [raw](std::uint32_t seat, const std::vector<std::uint8_t>& b) { raw->driver->offer(seat, b); });
    return s;
}

// Each seat works heights until every running seat holds `target` or `stop`.
void run(std::vector<Seat*> seats, std::uint64_t target, std::atomic<bool>& stop) {
    for (auto* s : seats)
        s->thread = std::thread([s, target, &stop, seats] {
            while (!stop.load()) {
                bool all = true;
                for (auto* o : seats) all &= o->vm->height() >= target;
                if (all) break;
                const auto o = s->driver->height(std::chrono::milliseconds(200));
                if (o.decided) s->rounds[o.decided->block->height()] = o.round;
            }
            // Keep answering votes until the others are done too.
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (!stop.load() && std::chrono::steady_clock::now() < until) {
                s->host->pump();
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        });
}

void join(std::vector<Seat*> seats) {
    for (auto* s : seats) if (s->thread.joinable()) s->thread.join();
}

bool same_chain(const std::vector<Seat*>& seats, std::uint64_t through) {
    for (std::uint64_t h = 0; h <= through; ++h) {
        const auto& a = seats[0]->vm->chain();
        if (a.size() <= h) return false;
        for (auto* s : seats) {
            const auto& c = s->vm->chain();
            if (c.size() <= h || c[h]->id() != a[h]->id()) return false;
        }
    }
    return true;
}

void form(std::vector<Seat*> seats, const std::map<std::uint32_t, PeerAddr>& configured) {
    std::vector<std::thread> t;
    for (auto* s : seats) t.emplace_back([s, &configured] { s->host->connect_mesh(configured, 3000); });
    for (auto& x : t) x.join();
}

}  // namespace

int main() {
    std::printf("=============== node — view change: a dead proposer costs a round ===============\n");
    for (std::uint32_t i = 0; i < kN; ++i) g_keys.push_back(make_key(std::uint8_t(0x30 + i)));
    for (const auto& k : g_keys) g_set.push_back({k.pk, kStake});
    g_names = std::make_unique<test::Names>(kN);

    // [A] all five up
    {
        std::vector<std::unique_ptr<Seat>> own;
        std::map<std::uint32_t, PeerAddr>  configured;
        for (std::uint32_t i = 0; i < kN; ++i) {
            own.push_back(make_seat(i));
            configured[i] = PeerAddr{"127.0.0.1", own.back()->host->listen_bind()};
        }
        std::vector<Seat*> seats;
        for (auto& s : own) seats.push_back(s.get());
        form(seats, configured);
        std::atomic<bool> stop{false};
        constexpr std::uint64_t kH = 6;
        run(seats, kH, stop);
        join(seats);
        check(same_chain(seats, kH), "[A] five seats hold one chain through height 6");
        bool own_turn = true;
        for (std::uint64_t h = 2; h <= kH; ++h)
            own_turn &= seats[0]->vm->chain().size() > h &&
                        seats[0]->vm->chain()[h]->builder() == Driver::proposer(h, 0, kN);
        check(own_turn, "[A] every height after 1 was built by its round-0 proposer");
    }

    // [B] seat 4 never runs
    {
        std::vector<std::unique_ptr<Seat>> own;
        std::map<std::uint32_t, PeerAddr>  configured;
        for (std::uint32_t i = 0; i < 4; ++i) {
            own.push_back(make_seat(i));
            configured[i] = PeerAddr{"127.0.0.1", own.back()->host->listen_bind()};
        }
        DownPeer down;
        configured[4] = PeerAddr{"127.0.0.1", down.port};
        std::vector<Seat*> seats;
        for (auto& s : own) seats.push_back(s.get());
        form(seats, configured);
        std::atomic<bool> stop{false};
        constexpr std::uint64_t kH = 7;  // heights 4 names seat 4
        const auto t0 = std::chrono::steady_clock::now();
        run(seats, kH, stop);
        join(seats);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0).count();
        check(same_chain(seats, kH), "[B] four live seats hold one chain through height 7");
        const auto& c = seats[0]->vm->chain();
        bool moved = c.size() > 4 && c[4]->builder() != 4 && c[4]->builder() == Driver::proposer(4, 1, kN);
        check(moved, "[B] height 4 (seat 4's) was built by seat 0, the round-1 proposer");
        // Height 1's parent is genesis, made at time 0, so its round is however
        // many deadlines have passed since — the same count on every seat, and
        // not 0. Every later height starts its rounds at its parent's time.
        bool others = true;
        std::string built;
        for (std::uint64_t h = 1; h <= kH && h < c.size(); ++h) {
            built += std::to_string(c[h]->builder());
            if (h >= 2 && h % kN != 4) others &= c[h]->builder() == Driver::proposer(h, 0, kN);
        }
        std::printf("  [B] builders of heights 1..7: %s\n", built.c_str());
        check(others, "[B] every other height after 1 was built by its round-0 proposer");
        std::printf("  [B] 7 heights with one dead proposer in %lld ms (round %d ms)\n", (long long)ms, kDeadline);
    }

    // [C] seats 3 and 4 down, then seat 3 returns
    {
        std::vector<std::unique_ptr<Seat>> own;
        std::map<std::uint32_t, PeerAddr>  configured;
        for (std::uint32_t i = 0; i < 3; ++i) {
            own.push_back(make_seat(i));
            configured[i] = PeerAddr{"127.0.0.1", own.back()->host->listen_bind()};
        }
        DownPeer d3, d4;
        configured[3] = PeerAddr{"127.0.0.1", d3.port};
        configured[4] = PeerAddr{"127.0.0.1", d4.port};
        std::vector<Seat*> seats;
        for (auto& s : own) seats.push_back(s.get());
        form(seats, configured);

        std::atomic<bool> stop{false};
        run(seats, 3, stop);
        std::this_thread::sleep_for(std::chrono::milliseconds(kDeadline * 6));
        bool none = true;
        for (auto* s : seats) none &= s->vm->height() == 0;
        check(none, "[C] three of five decide nothing over six rounds, and accept nothing");

        // Seat 3 starts on its configured address and re-links.
        d3.release();
        own.push_back(make_seat(3, d3.port));
        Seat* s3 = own.back().get();
        s3->host->listen_bind();
        s3->host->connect_mesh(configured, 3000);
        std::vector<Seat*> four = seats;
        four.push_back(s3);
        run({s3}, 3, stop);
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        bool done = false;
        while (!done && std::chrono::steady_clock::now() < until) {
            done = true;
            for (auto* s : four) done &= s->vm->height() >= 3;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        stop.store(true);
        join(four);
        check(done && same_chain(four, 3), "[C] with seat 3 back, four seats decide heights 1..3 on one chain");
    }

    // [D] seat 4 joins late and catches up
    {
        std::vector<std::unique_ptr<Seat>> own;
        std::map<std::uint32_t, PeerAddr>  configured;
        for (std::uint32_t i = 0; i < 4; ++i) {
            own.push_back(make_seat(i));
            configured[i] = PeerAddr{"127.0.0.1", own.back()->host->listen_bind()};
        }
        DownPeer d4;
        configured[4] = PeerAddr{"127.0.0.1", d4.port};
        std::vector<Seat*> seats;
        for (auto& s : own) seats.push_back(s.get());
        form(seats, configured);
        std::atomic<bool> stop{false};
        run(seats, 6, stop);
        join(seats);
        check(same_chain(seats, 6), "[D] four seats decide heights 1..6 without seat 4");

        d4.release();
        own.push_back(make_seat(4, d4.port));
        Seat* s4 = own.back().get();
        s4->host->listen_bind();
        s4->host->connect_mesh(configured, 3000);
        std::vector<Seat*> five = seats;
        five.push_back(s4);
        const auto t0 = std::chrono::steady_clock::now();
        run(five, 8, stop);
        // Seat 4 holds height 6 well inside one round: taken, not waited for.
        std::uint64_t at_round = 0;
        while (std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(2 * kDeadline)) {
            at_round = s4->vm->height();
            if (at_round >= 6) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        join(five);
        std::printf("  [D] seat 4 at height %llu within two rounds; took %llu heights from peers\n",
                    (unsigned long long)at_round, (unsigned long long)s4->taken.load());
        check(at_round >= 6 && s4->taken.load() >= 6, "[D] seat 4 took heights 1..6 from its peers inside two rounds");
        check(same_chain(five, 8), "[D] five seats then hold one chain through height 8");
    }

    // [E] garbage, a refused block, and empty pools
    {
        std::vector<std::unique_ptr<Seat>> own;
        std::map<std::uint32_t, PeerAddr>  configured;
        for (std::uint32_t i = 0; i < kN; ++i) {
            own.push_back(make_seat(i));
            configured[i] = PeerAddr{"127.0.0.1", own.back()->host->listen_bind()};
        }
        std::vector<Seat*> seats;
        for (auto& s : own) seats.push_back(s.get());
        form(seats, configured);
        const Id g = seats[0]->vm->last_accepted();
        for (auto* s : seats) {
            s->driver->offer(100, {1, 2, 3});
            s->driver->offer(101, FakeVM::encode(1, g, now_ns(), FakeBlock::kBad));
            s->driver->offer(102, FakeVM::encode(1, Id{}, now_ns(), 0));  // not a child of the tip
        }
        g_dry.store(true);
        std::atomic<bool> stop{false};
        run(seats, 2, stop);
        std::this_thread::sleep_for(std::chrono::milliseconds(kDeadline * 2));
        bool none = true;
        for (auto* s : seats) none &= s->vm->height() == 0;
        check(none, "[E] empty pools decide nothing, and nothing bad is accepted");
        g_dry.store(false);
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        bool done = false;
        while (!done && std::chrono::steady_clock::now() < until) {
            done = true;
            for (auto* s : seats) done &= s->vm->height() >= 2;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        stop.store(true);
        join(seats);
        bool clean = done && same_chain(seats, 2);
        for (std::uint64_t h = 1; clean && h <= 2; ++h) clean &= seats[0]->vm->chain()[h]->builder() != FakeBlock::kBad;
        check(clean, "[E] then heights 1..2 are decided on one chain, from good blocks only");
    }

    // [F] a split height: the pending loser is rejected once, the winner never
    {
        std::vector<std::unique_ptr<Seat>> own;
        std::map<std::uint32_t, PeerAddr>  configured;
        for (std::uint32_t i = 0; i < kN; ++i) {
            own.push_back(make_seat(i));
            configured[i] = PeerAddr{"127.0.0.1", own.back()->host->listen_bind()};
        }
        std::vector<Seat*> seats;
        for (auto& s : own) seats.push_back(s.get());
        form(seats, configured);
        const Id   g = seats[0]->vm->last_accepted();
        const auto B = FakeVM::encode(1, g, now_ns(), 7);
        const auto C = FakeVM::encode(1, g, now_ns(), 8);
        seats[0]->driver->offer(100, B);
        for (std::uint32_t i = 1; i < kN; ++i) seats[i]->driver->offer(100, C);
        g_dry.store(true);  // nobody builds a third block; B and C are the height
        std::atomic<bool> stop{false};
        run(seats, 1, stop);
        join(seats);
        g_dry.store(false);
        const Id bid = digest(B), cid = digest(C);
        bool won = same_chain(seats, 1) && seats[0]->vm->chain()[1]->id() == cid;
        check(won, "[F] every seat holds C at height 1");
        int b_drops = 0, c_drops = 0;
        for (auto* s : seats) { b_drops += s->vm->drops(bid); c_drops += s->vm->drops(cid); }
        std::printf("  [F] rejects: B %d, C %d\n", b_drops, c_drops);
        check(seats[0]->vm->drops(bid) == 1 && b_drops == 1, "[F] B rejected exactly once, on seat 0, its only voter");
        check(c_drops == 0, "[F] C, the block decided, rejected nowhere");
    }

    // [G] one seat floods
    {
        std::vector<std::unique_ptr<Seat>> own;
        std::map<std::uint32_t, PeerAddr>  configured;
        for (std::uint32_t i = 0; i < kN; ++i) {
            own.push_back(make_seat(i));
            configured[i] = PeerAddr{"127.0.0.1", own.back()->host->listen_bind()};
        }
        std::vector<Seat*> all;
        for (auto& s : own) all.push_back(s.get());
        form(all, configured);
        std::vector<Seat*> honest(all.begin(), all.begin() + 4);
        Seat*              bad = all[4];
        std::atomic<bool>  stop{false};
        std::atomic<long>  sent{0};
        std::thread flood([bad, &stop, &sent] {
            std::uint64_t k = 0;
            while (!stop.load()) {
                for (int j = 0; j < 64; ++j, ++k) {
                    Id junk{};
                    std::memcpy(junk.data(), &k, 8);
                    bad->host->gossip(kBlockMsgType, FakeVM::encode(2 + k % 6, junk, std::int64_t(k), 4));
                    ++sent;
                }
                bad->host->pump();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        });
        run(honest, 4, stop);
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        bool done = false;
        while (!done && std::chrono::steady_clock::now() < until) {
            done = true;
            for (auto* s : honest) done &= s->vm->height() >= 4;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        stop.store(true);
        join(honest);
        flood.join();
        std::printf("  [G] %ld forged blocks sent\n", sent.load());
        check(done && same_chain(honest, 4), "[G] under a flood from seat 4, four seats decide heights 1..4");
    }

    std::printf("  %d blocks rejected across all cases\n", g_rejects.load());
    check(g_unaccepted.load() == 0, "no seat rejected a block on its chain");
    check(g_revived.load() == 0, "no seat accepted a block it had rejected");

    std::printf("---------------------------------------------------------------------------\n");
    if (g_fail) { std::printf("==== node VIEW CHANGE: FAIL (%d) ====\n", g_fail); return 1; }
    std::printf("==== node VIEW CHANGE: PASS ====\n");
    return 0;
}

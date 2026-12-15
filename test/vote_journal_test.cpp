// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// vote_journal_test.cpp — proves fsync-durable anti-equivocation persistence
// across restarts, ungraceful SIGKILL crashes, high-water-mark compaction,
// corruption fail-closed, exclusive locking, and wire-level double-sign
// rejection on Node2Host.

#include "lux/consensus/threshold.hpp"
#include "lux/node/node_host.hpp"
#include "lux/node/vote_journal.hpp"
#include "names.hpp"
#include "bls_signature.hpp"

#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace lux::node;
using namespace lux::consensus;

namespace {

int g_fail = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

struct ScratchDir {
    std::filesystem::path dir;
    ScratchDir() {
        char tmpl[] = "/tmp/lux-vjournal-XXXXXX";
        const char* p = ::mkdtemp(tmpl);
        if (!p) { std::puts("mkdtemp failed"); std::exit(2); }
        dir = p;
    }
    ~ScratchDir() {
        std::error_code ec;
        ::chmod(dir.c_str(), 0700);
        std::filesystem::remove_all(dir, ec);
    }
    std::filesystem::path file(const std::string& name = "votes.journal") const {
        return dir / name;
    }
};

VotePosition make_pos(std::uint64_t height, std::uint32_t round, std::uint8_t block_tag,
                      std::uint8_t root_tag = 0x10) {
    VotePosition p{};
    p.chain_id.fill(0xc1);
    p.height = height;
    p.round  = round;
    p.block_id.fill(block_tag);
    p.canonical_id.fill(block_tag);
    p.parent_id.fill(0x01);
    p.parent_canonical_id.fill(0x01);
    p.execution_state_root.fill(root_tag);
    p.validator_set_root.fill(0x77);
    return p;
}

struct Key {
    std::array<std::uint8_t, 32> sk{};
    PubKey                       pk{};
};

Key make_key(std::uint8_t tag) {
    std::array<std::uint8_t, 32> seed{};
    seed[0] = tag;
    for (int i = 1; i < 32; ++i) seed[std::size_t(i)] = std::uint8_t(0x93 ^ (tag + i));
    Key k;
    if (cevm::crypto::bls::keygen(seed.data(), k.sk.data()) != 0) std::exit(2);
    if (cevm::crypto::bls::sk_to_pk(k.sk.data(), k.pk.data()) != 0) std::exit(2);
    return k;
}

bool signed_by(const std::vector<PubKey>& voters, const PubKey& who) {
    for (const auto& v : voters)
        if (v == who) return true;
    return false;
}

}  // namespace

int main() {
    std::printf("=============== node — durable anti-equivocation vote journal ===============\n\n");

    // [1] Basic admission, 0600 permissions, idempotence, and double-sign refusal
    std::printf("[1] admission, permissions, idempotence, and conflict rejection\n");
    {
        ScratchDir tmp;
        const auto path = tmp.file();
        auto j = VoteJournal::open(path);
        check(!j.exists(), "fresh journal has not created snapshot file before first vote");
        check(j.finalized_through() == 0 && j.binding_count() == 0, "fresh journal starts empty");

        const auto a1 = make_pos(5, 1, 0xaa);
        const auto b1 = make_pos(5, 1, 0xbb);  // conflicting block, same (h, r)
        const auto b2 = make_pos(5, 2, 0xbb);  // conflicting block, higher round
        const auto a1_diff_root = make_pos(5, 1, 0xaa, 0x99);
        const auto a2 = make_pos(5, 2, 0xaa);  // same canonical block, higher round

        check(j.admit(make_pos(0, 1, 0xaa)) == VoteRefusal::BelowHighWaterMark,
              "height 0 is permanently closed");
        check(j.admit(a1) == VoteRefusal::None, "first vote at (5, 1) is admitted and persisted");
        check(j.exists(), "snapshot file exists on disk immediately after admit");

        struct stat st {};
        check(::stat(path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600,
              "snapshot file mode is 0600");

        check(j.admit(a1) == VoteRefusal::None, "identical vote at (5, 1) is idempotent");
        check(j.admit(b1) == VoteRefusal::Equivocation,
              "conflicting block at same (height=5, round=1) is strictly refused");
        check(j.admit(b2) == VoteRefusal::Equivocation,
              "conflicting block at same height=5 in round=2 is strictly refused");
        check(j.admit(a1, /*accept=*/false) == VoteRefusal::Equivocation,
              "conflicting accept flag at same (height=5, round=1) is refused");
        check(j.admit(a1_diff_root) == VoteRefusal::Equivocation,
              "conflicting execution_state_root at same (height=5, round=1) is refused");

        check(j.admit(a2) == VoteRefusal::None,
              "identical canonical block at strictly higher round (5, 2) is admitted");
        check(j.admit(a1) == VoteRefusal::Equivocation,
              "round regression (5, 1) after (5, 2) is refused");
        check(j.admit(b2) == VoteRefusal::Equivocation,
              "conflicting block at (5, 2) is still refused");
    }

    // [2] Restart persistence (close and reopen)
    std::printf("\n[2] restart persistence across close and reopen\n");
    {
        ScratchDir tmp;
        const auto path = tmp.file();
        const auto a = make_pos(9, 1, 0x11);
        const auto b = make_pos(9, 1, 0x22);
        {
            auto j = VoteJournal::open(path);
            check(j.admit(a) == VoteRefusal::None, "pre-restart vote at (9, 1) admitted");
        }
        {
            auto j = VoteJournal::open(path);
            check(j.binding_count() == 1, "reopened journal recovered standing binding");
            check(j.admit(b) == VoteRefusal::Equivocation,
                  "restarted validator refuses conflicting sibling at unfinalized height 9");
            check(j.admit(a) == VoteRefusal::None,
                  "restarted validator may still idempotently re-send original vote");
        }
    }

    // [3] Real SIGKILL subprocess crash test
    std::printf("\n[3] ungraceful SIGKILL crash persistence\n");
    {
        ScratchDir tmp;
        const auto path = tmp.file();
        const auto a = make_pos(12, 1, 0xa1);
        const auto b1 = make_pos(12, 1, 0xb2);
        const auto b2 = make_pos(12, 2, 0xb2);

        int pipefd[2]{-1, -1};
        if (::pipe(pipefd) != 0) { std::puts("pipe failed"); std::exit(2); }

        const pid_t pid = ::fork();
        if (pid == 0) {
            ::close(pipefd[0]);
            auto j = VoteJournal::open(path);
            const auto r = j.admit(a);
            const char byte = (r == VoteRefusal::None) ? 'K' : 'F';
            (void)::write(pipefd[1], &byte, 1);
            ::close(pipefd[1]);
            // Wait forever until parent sends SIGKILL (no destructor runs).
            for (;;) ::pause();
        }

        ::close(pipefd[1]);
        char sig = 0;
        const ssize_t n = ::read(pipefd[0], &sig, 1);
        ::close(pipefd[0]);
        ::kill(pid, SIGKILL);
        int status = 0;
        ::waitpid(pid, &status, 0);

        check(n == 1 && sig == 'K' && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
              "child persisted vote and died by SIGKILL");

        auto recovered = VoteJournal::open(path);
        check(recovered.binding_count() == 1, "journal recovered cleanly after SIGKILL");
        check(recovered.admit(b1) == VoteRefusal::Equivocation,
              "post-SIGKILL conflicting block at (12, 1) is strictly refused");
        check(recovered.admit(b2) == VoteRefusal::Equivocation,
              "post-SIGKILL conflicting block at (12, 2) is strictly refused");
        check(recovered.admit(a) == VoteRefusal::None,
              "post-SIGKILL identical vote at (12, 1) remains idempotent");
    }

    // [4] High-water mark persistence, monotonicity, and compaction
    std::printf("\n[4] high-water mark persistence, monotonicity, and compaction\n");
    {
        ScratchDir tmp;
        const auto path = tmp.file();
        {
            auto j = VoteJournal::open(path);
            check(j.admit(make_pos(1, 1, 0x01)) == VoteRefusal::None, "height 1 admitted");
            check(j.admit(make_pos(2, 1, 0x02)) == VoteRefusal::None, "height 2 admitted");
            check(j.admit(make_pos(3, 1, 0x03)) == VoteRefusal::None, "height 3 admitted");
            check(j.advance_high_water_mark(3), "high-water mark advanced to 3");
            check(j.finalized_through() == 3, "finalized_through == 3");
            check(j.binding_count() == 1 && j.standing(3).has_value() && !j.standing(1).has_value(),
                  "slots strictly below 3 compacted while tip slot 3 retained");
            check(j.advance_high_water_mark(1), "lower high-water mark call is a safe no-op");
            check(j.finalized_through() == 3, "high-water mark never regresses");
        }
        {
            auto j = VoteJournal::open(path);
            check(j.finalized_through() == 3, "high-water mark 3 survived restart");
            check(j.admit(make_pos(1, 1, 0x99)) == VoteRefusal::BelowHighWaterMark,
                  "pruned height 1 below high-water mark is refused after restart");
            check(j.admit(make_pos(3, 1, 0x03)) == VoteRefusal::BelowHighWaterMark,
                  "height at high-water mark 3 is refused after restart");
            check(j.admit(make_pos(4, 1, 0x04)) == VoteRefusal::None,
                  "height 4 above high-water mark is admitted after restart");
        }
    }

    // [5] Corruption fail-closed and orphaned .tmp cleanup
    std::printf("\n[5] corruption fails closed and stale .tmp is ignored\n");
    {
        ScratchDir tmp;
        const auto path = tmp.file();
        {
            auto j = VoteJournal::open(path);
            check(j.admit(make_pos(7, 1, 0x7a)) == VoteRefusal::None, "seeded height 7");
        }
        // Simulate a crash mid-write leaving a torn .tmp beside the intact snapshot.
        {
            std::ofstream torn(path.string() + ".tmp", std::ios::binary | std::ios::trunc);
            torn << "partial-torn-write";
        }
        {
            auto j = VoteJournal::open(path);
            check(j.standing(7).has_value(), "intact snapshot survived stale .tmp");
            check(!std::filesystem::exists(path.string() + ".tmp"), "stale .tmp removed on open");
        }
        // Corrupt 1 byte of the persisted snapshot -> open MUST throw (fail closed).
        {
            std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
            f.seekg(12);
            char c = 0;
            f.read(&c, 1);
            c ^= 0x01;
            f.seekp(12);
            f.write(&c, 1);
        }
        bool threw_corrupt = false;
        try {
            (void)VoteJournal::open(path);
        } catch (const std::exception&) {
            threw_corrupt = true;
        }
        check(threw_corrupt, "bit-flipped journal fails closed (throws on open)");

        // Truncate snapshot -> open MUST throw.
        std::filesystem::resize_file(path, 10);
        bool threw_trunc = false;
        try {
            (void)VoteJournal::open(path);
        } catch (const std::exception&) {
            threw_trunc = true;
        }
        check(threw_trunc, "truncated journal fails closed (throws on open)");
    }

    // [6] Exclusive lock prevents concurrent writers
    std::printf("\n[6] exclusive process lock prevents concurrent signing\n");
    {
        ScratchDir tmp;
        const auto path = tmp.file();
        auto held = VoteJournal::open(path);
        bool threw_locked = false;
        try {
            (void)VoteJournal::open(path);
        } catch (const std::exception&) {
            threw_locked = true;
        }
        check(threw_locked, "second open on locked journal is refused");
    }

    // [7] Unwritable directory fails closed (NotDurable)
    std::printf("\n[7] unwritable directory fails closed without mutating memory\n");
    if (::geteuid() != 0) {
        ScratchDir tmp;
        const auto path = tmp.file();
        auto j = VoteJournal::open(path);
        check(j.admit(make_pos(1, 1, 0x01)) == VoteRefusal::None, "initial write succeeds");
        ::chmod(tmp.dir.c_str(), 0500);
        const auto r = j.admit(make_pos(2, 1, 0x02));
        check(r == VoteRefusal::NotDurable, "write in read-only dir returns NotDurable");
        check(!j.standing(2).has_value(), "failed persist did not mutate in-memory state");
        ::chmod(tmp.dir.c_str(), 0700);
        check(j.admit(make_pos(2, 1, 0x02)) == VoteRefusal::None,
              "after permissions restored, height 2 persists cleanly");
    } else {
        check(true, "skipping chmod test under root");
    }

    // [8] Live 4-validator TCP Node2Host crash/restart double-sign rejection
    std::printf("\n[8] live 4-validator TCP mesh: crash/restart double-sign refusal + migration HWM\n");
    {
        ScratchDir tmp;
        const auto journal0 = tmp.file("seat0.votes.journal");

        constexpr std::uint32_t kN     = 4;
        constexpr std::uint64_t kStake = 25;
        constexpr int           kBeta  = 2;

        std::vector<Key>       keys;
        std::vector<Validator> set;
        for (std::uint8_t i = 0; i < kN; ++i) {
            keys.push_back(make_key(std::uint8_t(0xC0 + i)));
            set.push_back({keys.back().pk, kStake});
        }
        test::Names names(kN);

        auto build_cluster = [&](std::uint64_t seat0_accepted,
                                 std::vector<std::unique_ptr<Node2Host>>& hosts) {
            hosts.clear();
            std::vector<std::uint16_t> ports(kN);
            for (std::uint32_t i = 0; i < kN; ++i) {
                HostConfig cfg;
                cfg.index        = i;
                cfg.port         = 0;
                cfg.sk           = keys[i].sk;
                cfg.pk           = keys[i].pk;
                cfg.validators   = set;
                cfg.wave         = WaveConfig{kN, two_thirds_count(kN), kBeta};
                cfg.link         = names.link(i);
                cfg.accepted     = (i == 0) ? seat0_accepted : 0;
                if (i == 0) cfg.vote_journal = journal0;
                hosts.push_back(std::make_unique<Node2Host>(std::move(cfg)));
                ports[i] = hosts[i]->listen_bind();
            }
            std::vector<std::thread> setup;
            for (std::uint32_t i = 0; i < kN; ++i)
                setup.emplace_back([&, i] {
                    std::map<std::uint32_t, PeerAddr> peers;
                    for (std::uint32_t j = 0; j < kN; ++j)
                        if (j != i) peers[j] = PeerAddr{"127.0.0.1", ports[j]};
                    (void)hosts[i]->connect_mesh(peers, 10000);
                });
            for (auto& t : setup) t.join();
        };

        const auto posA = make_pos(5, 1, 0xaa);
        const auto posB = make_pos(5, 1, 0xbb);  // conflicting sibling at height 5
        const auto pos6 = make_pos(6, 1, 0x66);
        const auto pos7 = make_pos(7, 1, 0x77);

        // Run 1: host 0 signs & persists Block A at height 5, then "crashes" before height 5 finalizes.
        {
            std::vector<std::unique_ptr<Node2Host>> hosts;
            build_cluster(/*seat0_accepted=*/0, hosts);
            hosts[0]->submit(posA);
            for (int r = 0; r < kBeta; ++r) hosts[0]->round(posA.block_id);
            check(hosts[0]->vote_journal() && hosts[0]->vote_journal()->standing(5).has_value(),
                  "host 0 durably recorded vote for Block A at height 5 before crash");
        }  // host 0 destroyed (simulated restart)

        // Run 2: host 0 restarts with same journal; all 4 hosts offered conflicting Block B at height 5.
        {
            std::vector<std::unique_ptr<Node2Host>> hosts;
            build_cluster(/*seat0_accepted=*/0, hosts);
            for (auto& h : hosts) h->submit(posB);
            for (int r = 0; r < kBeta; ++r)
                for (auto& h : hosts) h->round(posB.block_id);
            for (int r = 0; r < 50; ++r)
                for (auto& h : hosts) h->pump();

            const auto certB = hosts[1]->cert(posB.block_id);
            check(certB.has_value() && hosts[1]->verifyCert(*certB),
                  "other 3 validators formed a valid 3-of-4 cert for Block B");
            check(certB && !signed_by(certB->voters, keys[0].pk),
                  "restarted host 0 REFUSED to double-sign conflicting Block B on the wire");
            check(hosts[0]->votes_refused() > 0, "host 0 recorded the equivocation refusal");

            // Now finalize height 6 across all 4 validators (proving host 0 is still live above height 5).
            for (auto& h : hosts) h->submit(pos6);
            for (int r = 0; r < kBeta; ++r)
                for (auto& h : hosts) h->round(pos6.block_id);
            for (int r = 0; r < 50; ++r)
                for (auto& h : hosts) h->pump();

            const auto cert6 = hosts[0]->accept(pos6);
            check(cert6.has_value() && signed_by(cert6->voters, keys[0].pk) &&
                      cert6->voters.size() == kN,
                  "host 0 signed and accepted open height 6 (all 4 voters in cert)");
            check(hosts[0]->vote_journal()->finalized_through() == 6,
                  "host 0 durably advanced high-water mark to 6");
        }

        // Run 3: validator migration / restart with HostConfig::accepted == 0 (only votes.journal migrated!).
        {
            std::vector<std::unique_ptr<Node2Host>> hosts;
            build_cluster(/*seat0_accepted=*/0, hosts);
            check(hosts[0]->vote_journal()->finalized_through() == 6,
                  "migrated host 0 recovered high-water mark 6 from votes.journal alone");

            // Attempt to re-sign height 6 (at HWM) -> host 0 must stay mute.
            const auto pos6_alt = make_pos(6, 1, 0x6f);
            for (auto& h : hosts) h->submit(pos6_alt);
            for (int r = 0; r < kBeta; ++r)
                for (auto& h : hosts) h->round(pos6_alt.block_id);
            for (int r = 0; r < 50; ++r)
                for (auto& h : hosts) h->pump();

            const auto cert6_alt = hosts[1]->cert(pos6_alt.block_id);
            check(cert6_alt.has_value() && !signed_by(cert6_alt->voters, keys[0].pk),
                  "migrated host 0 refused to sign conflicting block at high-water mark height 6");

            // Height 7 (above HWM) -> host 0 signs normally.
            for (auto& h : hosts) h->submit(pos7);
            for (int r = 0; r < kBeta; ++r)
                for (auto& h : hosts) h->round(pos7.block_id);
            for (int r = 0; r < 50; ++r)
                for (auto& h : hosts) h->pump();

            const auto cert7 = hosts[1]->cert(pos7.block_id);
            check(cert7.has_value() && signed_by(cert7->voters, keys[0].pk) &&
                      cert7->voters.size() == kN,
                  "migrated host 0 signs open height 7 normally");
        }
    }

    std::printf("\n---------------------------------------------------------------------------\n");
    if (g_fail) {
        std::printf("==== node VOTE JOURNAL: FAIL (%d) ====\n", g_fail);
        return 1;
    }
    std::printf("==== node VOTE JOURNAL: PASS ====\n");
    return 0;
}

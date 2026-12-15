// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// run_test.cpp — what run() refuses before it starts anything.
//
// Each case runs with --publish on a fresh directory, which on a good spec
// makes this validator's keys, prints its committee line and returns 0 — so a
// refusal here is a 2 that a good spec does not get, rather than the usage
// error a missing committee would also produce.

#include "lux/node/network.hpp"
#include "lux/node/spec.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>
#include <filesystem>
#include <set>
#include <sstream>
#include <fstream>
#include <string>
#include <vector>

using namespace lux::node;

namespace {

int  g_fail = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

// run() on `specs` with `args`, publishing into `dir`.
int publish_into(const std::string& dir, std::span<const Spec> specs, std::vector<std::string> args) {
    args.insert(args.begin(), "run_test");
    args.insert(args.end(), {"--data", dir, "--publish"});
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    return run(specs, int(args.size()), argv.data());
}

// run() on `specs` with `args`, publishing into a directory of its own.
int publish(std::span<const Spec> specs, std::vector<std::string> args) {
    char tmpl[] = "/tmp/lux-run-XXXXXX";
    const char* dir = ::mkdtemp(tmpl);
    if (dir == nullptr) return -1;
    const int rc = publish_into(dir, specs, std::move(args));
    std::filesystem::remove_all(dir);
    return rc;
}

int run_with(std::span<const Spec> specs, std::vector<std::string> args) {
    args.insert(args.begin(), "run_test");
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    return run(specs, int(args.size()), argv.data());
}

std::string read_all(const std::string& path) {
    std::ifstream in(path);
    std::ostringstream out;
    out << in.rdbuf();
    return out.str();
}

}  // namespace

int main() {
    std::printf("node — what run() refuses before it starts anything\n\n");

    const Spec good{"local", "lux-cpp/test/v0", "http://127.0.0.1", 1337, 31337,
                    R"({"config":{"chainId":31337},"alloc":{}})", "/nonexistent/vm"};

    check(publish(std::array{good}, {}) == 0, "a good spec publishes this validator's line");
    {
        // What a container with no shell hands on: the line, beside the keys,
        // and the same line again, since the keys are reused.
        char tmpl[] = "/tmp/lux-run-XXXXXX";
        const std::string dir = ::mkdtemp(tmpl);
        const int first = publish_into(dir, std::array{good}, {});
        const std::string once = read_all(dir + "/published");
        const int second = publish_into(dir, std::array{good}, {});
        const std::string twice = read_all(dir + "/published");
        check(first == 0 && second == 0 && !once.empty() && once.back() == '\n' &&
                  once.find('\n') == once.size() - 1,
              "--publish writes the one line to <data>/published");
        check(once == twice, "and a second --publish, on the same keys, writes the same line");
        std::filesystem::remove_all(dir);
    }

    Spec other  = good;
    other.chain = 31338;
    check(publish(std::array{other}, {}) == 2, "a genesis naming another chain is refused");

    Spec nested    = good;
    nested.genesis = R"({"networkID":1337,"cChainGenesis":"{\"config\":{\"chainId\":31337}}"})";
    check(publish(std::array{nested}, {}) == 0,
          "a network genesis carrying the chain as a string is read through");

    Spec broken    = good;
    broken.genesis = "{";
    check(publish(std::array{broken}, {}) == 2, "a genesis that is not JSON is refused");

    Spec nameless    = good;
    nameless.genesis = R"({"alloc":{}})";
    check(publish(std::array{nameless}, {}) == 2, "a genesis naming no chain is refused");

    const Spec second{"testnet", good.client, good.endpoint, 2, 31338,
                      R"({"config":{"chainId":31338}})", good.vm};
    check(publish(std::array{good, second}, {"--network", "testnet"}) == 0,
          "--network selects a spec by its name");
    check(publish(std::array{good, second}, {"--network", "mainnet"}) == 2,
          "a network no spec has is refused rather than rounded to one");

    {
        // A mesh host is an address, and one that is not is refused before the
        // chain, the RPC or the mesh is started — with a line that says so.
        char tmpl[] = "/tmp/lux-run-XXXXXX";
        const std::string dir = ::mkdtemp(tmpl);
        (void)publish_into(dir, std::array{good}, {});
        std::ofstream(dir + "/committee") << read_all(dir + "/published");
        const int rc = run_with(std::array{good}, {"--data", dir, "--committee", dir + "/committee", "--peers",
                                                   "127.0.0.1:1", "--mesh-host", "pod.local"});
        check(rc == 2, "--mesh-host that is not an IPv4 address is refused before anything starts");
        std::filesystem::remove_all(dir);
    }

    // --help exits cleanly without touching disk or requiring committee/peers.
    check(run_with(std::array{good}, {"--help"}) == 0, "--help prints usage and exits 0");
    check(run_with(std::array{good}, {"-h"}) == 0, "-h prints usage and exits 0");

    // Canonical 9-environment CLI resolution: --network <lux|hanzo|zoo>
    // --environment <mainnet|testnet|devnet> --genesis-file <path>.
    {
        char tmpl[] = "/tmp/lux-run-9env-XXXXXX";
        const std::string dir = ::mkdtemp(tmpl);
        std::set<std::string> published;
        bool all_ok = true;
        for (const auto& env : environments()) {
            const std::string gpath = dir + "/" + env.network + "-" + env.environment + ".json";
            std::ofstream(gpath) << R"({"config":{"chainId":)" << env.evm_chain_id
                                 << R"(},"alloc":{}})";
            const int rc = publish_into(
                dir, std::array{good},
                {"--network", env.network, "--environment", env.environment,
                 "--genesis-file", gpath});
            if (rc != 0) all_ok = false;
            published.insert(read_all(dir + "/published"));
        }
        check(all_ok, "all 9 --network/--environment pairs publish cleanly with --genesis-file");
        check(published.size() == 9,
              "all 9 --network/--environment pairs produce distinct published committee lines");

        // Refused without --genesis-file when no built-in genesis exists.
        check(publish(std::array{good}, {"--network", "hanzo", "--environment", "mainnet"}) == 2,
              "registry environment without built-in genesis is refused when --genesis-file is omitted");

        // Refused when --genesis-file chainId disagrees with selected environment.
        const std::string wrong = dir + "/wrong.json";
        std::ofstream(wrong) << R"({"config":{"chainId":96369},"alloc":{}})";
        check(publish(std::array{good}, {"--network", "zoo", "--environment", "mainnet",
                                         "--genesis-file", wrong}) == 2,
              "--genesis-file with mismatched chainId is refused");

        // Unknown network/environment pair is refused.
        check(publish(std::array{good}, {"--network", "lux", "--environment", "bogus"}) == 2,
              "unknown --environment is refused");

        std::filesystem::remove_all(dir);
    }

    std::printf("\n%s\n", g_fail == 0 ? "PASS" : "FAIL");
    return g_fail == 0 ? 0 : 1;
}

// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// run.cpp — a node on one network: its EVM run as a plugin, decided by BLS
// quorum-certificate consensus over a real TCP mesh, and served over JSON-RPC.
//
//   <daemon> [--network NAME] --committee <file> --peers <a:p,b:p,...>
//            [--data DIR] [--rpc-port R] [--rpc-host H] [--mesh-host H]
//            [--deadline-ms D] [--blocks B] [--import-chain-data PATH]
//            [--archive-rpc URL] [--vm PATH]
//            [--staking-kms-endpoint URL --staking-kms-secret-path PATH
//             --staking-kms-credentials-file FILE
//             [--staking-kms-iam-endpoint URL] [--staking-kms-env ENV]]
//   <daemon> [--network NAME] --data DIR --publish      (also writes DIR/published)
//
// THE VALIDATOR SET IS READ, NOT DERIVED. A committee file names every
// validator of this network by the ML-DSA-65 public key it published, the BLS
// key it votes with, and its proof of possession — and it is the SAME file the
// Rust node reads and the same commitment the Go node computes, so one
// description drives all three. `--publish` prints this node's own line for it.
//
// This node finds ITSELF in that file, by name: its seat is where its own
// identity sits, and the peer list is positional against the same order, so the
// third address belongs to the third line. The entry at this node's own seat is
// where it listens.
//
// THE EVM IS A PLUGIN, started the way the Go node starts one and spoken to
// over the same ZAP protocol (plugin.hpp). The chain's genesis, its history,
// its state and its JSON-RPC are the plugin's; this node decides its blocks and
// relays its RPC. One height: the proposer — height mod n — asks the plugin to
// build and gossips the bytes; every other validator hands those bytes to ITS
// plugin to parse and verify; the quorum certificate then decides the block
// and each plugin is told to accept it.

#include "lux/consensus/threshold.hpp"
#include "lux/node/committee.hpp"
#include "lux/node/driver.hpp"
#include "lux/node/sync.hpp"
#include "lux/node/engine.hpp"
#include "lux/node/kms.hpp"
#include "lux/node/network.hpp"
#include "lux/node/node_host.hpp"
#include "lux/node/plugin.hpp"
#include "lux/node/rpc.hpp"
#include "lux/node/signer.hpp"
#include "lux/node/spec.hpp"

#include <arpa/inet.h>

#include <array>
#include <cctype>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <nlohmann/json.hpp>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace lux::node {

using namespace lux::consensus;

namespace {

long arg(int argc, char** argv, const char* flag, long dflt) {
    for (int i = 1; i + 1 < argc; ++i)
        if (std::strcmp(argv[i], flag) == 0) return std::strtol(argv[i + 1], nullptr, 10);
    return dflt;
}

std::string arg_str(int argc, char** argv, const char* flag, std::string dflt) {
    for (int i = 1; i + 1 < argc; ++i)
        if (std::strcmp(argv[i], flag) == 0) return argv[i + 1];
    return dflt;
}

bool has_flag(int argc, char** argv, const char* flag) {
    for (int i = 1; i < argc; ++i)
        if (std::strcmp(argv[i], flag) == 0) return true;
    return false;
}

// Every validator's mesh address, in committee order.
//
// A peer list is POSITIONS, not names: the names are already fixed by the
// committee, so the third address belongs to the third line. Empty entries are
// skipped BEFORE a position is taken, which is what the Rust node does with the
// same string — a list is a list of addresses, not of commas.
std::vector<PeerAddr> mesh_addresses(const std::string& list) {
    std::vector<PeerAddr> out;
    for (std::size_t at = 0; at <= list.size();) {
        const std::size_t cut = std::min(list.find(',', at), list.size());
        std::string       one = list.substr(at, cut - at);
        at                    = cut + 1;
        const auto space      = [](char c) { return c == ' ' || c == '\t'; };
        while (!one.empty() && space(one.front())) one.erase(one.begin());
        while (!one.empty() && space(one.back())) one.pop_back();
        if (one.empty()) continue;

        const std::size_t colon = one.rfind(':');
        if (colon == std::string::npos || colon + 1 == one.size() || colon == 0)
            throw std::runtime_error("--peers " + one + ": expected host:port");
        const long port = std::strtol(one.c_str() + colon + 1, nullptr, 10);
        if (port <= 0 || port > 65535)
            throw std::runtime_error("--peers " + one + ": that is not a port");
        out.push_back(PeerAddr{one.substr(0, colon), std::uint16_t(port)});
    }
    return out;
}

std::string read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read " + path);
    std::ostringstream out;
    out << f.rdbuf();
    return out.str();
}

std::string hex(std::span<const std::uint8_t> b) {
    std::string s = "0x";
    char        t[3];
    for (auto c : b) { std::snprintf(t, sizeof(t), "%02x", c); s += t; }
    return s;
}

std::string lower_str(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string spec_network_name(const Spec& s) {
    if (!s.network_name.empty()) return lower_str(s.network_name);
    return lower_str(network_of(s.chain).name);
}

std::string spec_environment_name(const Spec& s) {
    if (!s.environment.empty()) return lower_str(s.environment);
    return lower_str(s.name);
}

void print_usage(FILE* out, const char* prog) {
    std::fprintf(
        out,
        "usage: %s [--network <lux|hanzo|zoo|SPEC>] [--environment <mainnet|testnet|devnet>]\n"
        "             [--genesis-file PATH] --committee FILE --peers a:p,b:p,... [--data DIR]\n"
        "             [--rpc-port R] [--rpc-host H] [--mesh-host H] [--deadline-ms D]\n"
        "             [--blocks B] [--archive-rpc URL] [--import-chain-data PATH] [--vm PATH]\n"
        "             [--vote-binding <transport|executed>] [--executed-binding-height H]\n"
        "             [--staking-kms-endpoint URL --staking-kms-secret-path PATH\n"
        "              --staking-kms-credentials-file FILE [--staking-kms-iam-endpoint URL]\n"
        "              [--staking-kms-env ENV]]\n"
        "       %s [--network <lux|hanzo|zoo|SPEC>] [--environment <mainnet|testnet|devnet>]\n"
        "             [--genesis-file PATH] --data DIR --publish\n"
        "       %s --help\n"
        "\n"
        "Canonical 9-environment registry (--network x --environment):\n"
        "  lux   : mainnet (1/96369),  testnet (2/96368),  devnet (3/96367)\n"
        "  hanzo : mainnet (1/36963),  testnet (2/36962),  devnet (3/36964)\n"
        "  zoo   : mainnet (1/200200), testnet (2/200201), devnet (3/200202)\n"
        "\n"
        "--committee names the validators of this network, one published line each;\n"
        "--publish makes a line for it. --peers gives every validator's mesh address\n"
        "in committee order, and the entry at this node's own seat is where it listens;\n"
        "--mesh-host is the address it binds (127.0.0.1; 0.0.0.0 in a pod).\n"
        "--genesis-file loads a chain genesis JSON (required for environments without\n"
        "a built-in genesis; its config.chainId must match the selected environment).\n"
        "--staking-kms-* reads the validator's keys from the key service, holds them in\n"
        "memory, and never writes them: any failure to get them is a refusal to start.\n",
        prog, prog, prog);
}

// A daemon stops when it is asked to, and finishes the height it is in. The
// handler does nothing but set this — everything that must be torn down is torn
// down on the way out of main, on the main thread.
std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop.store(true); }

}  // namespace

int run(std::span<const Spec> specs, int argc, char** argv) {
    const char* prog = (argc > 0 && argv[0]) ? argv[0] : "node";
    if (const char* slash = std::strrchr(prog, '/')) prog = slash + 1;

    if (has_flag(argc, argv, "--help") || has_flag(argc, argv, "-h")) {
        print_usage(stdout, prog);
        return 0;
    }

    // The network and environment. None named is the first spec; a name or
    // (network, environment) pair that matches neither a built-in spec nor the
    // canonical 9-environment registry is refused rather than rounded to one.
    if (specs.empty()) {
        std::fprintf(stderr, "%s: no network to run\n", prog);
        return 2;
    }
    const bool        has_net = has_flag(argc, argv, "--network");
    const bool        has_env = has_flag(argc, argv, "--environment");
    const std::string net_arg = arg_str(argc, argv, "--network", "");
    const std::string env_arg = arg_str(argc, argv, "--environment", "");

    Spec resolved;
    bool found_spec = false;
    if (!has_net && !has_env) {
        resolved   = specs.front();
        found_spec = true;
    } else if (has_env) {
        const std::string target_net =
            has_net ? lower_str(net_arg) : spec_network_name(specs.front());
        const std::string target_env = lower_str(env_arg);
        for (const auto& s : specs) {
            if (spec_network_name(s) == target_net && spec_environment_name(s) == target_env) {
                resolved   = s;
                found_spec = true;
                break;
            }
        }
        if (!found_spec) {
            if (const auto reg = find_environment(target_net, target_env)) {
                resolved = Spec{
                    .name         = reg->network + "-" + reg->environment,
                    .client       = specs.front().client,
                    .endpoint     = reg->endpoint,
                    .network      = reg->network_id,
                    .chain        = reg->evm_chain_id,
                    .genesis      = {},
                    .vm           = specs.front().vm,
                    .network_name = reg->network,
                    .environment  = reg->environment,
                };
                found_spec = true;
            }
        }
        if (!found_spec) {
            std::fprintf(stderr,
                         "%s: unknown network/environment %s/%s; expected "
                         "--network <lux|hanzo|zoo> --environment <mainnet|testnet|devnet>\n",
                         prog, target_net.c_str(), target_env.c_str());
            return 2;
        }
    } else {
        // Legacy single-flag `--network NAME` matches built-in spec names first,
        // then canonical network brands (defaulting to mainnet).
        for (const auto& s : specs) {
            if (s.name == net_arg) {
                resolved   = s;
                found_spec = true;
                break;
            }
        }
        if (!found_spec && is_canonical_network(net_arg)) {
            const std::string target_net = lower_str(net_arg);
            for (const auto& s : specs) {
                if (spec_network_name(s) == target_net &&
                    spec_environment_name(s) == "mainnet") {
                    resolved   = s;
                    found_spec = true;
                    break;
                }
            }
            if (!found_spec) {
                if (const auto reg = find_environment(target_net, "mainnet")) {
                    resolved = Spec{
                        .name         = reg->network + "-" + reg->environment,
                        .client       = specs.front().client,
                        .endpoint     = reg->endpoint,
                        .network      = reg->network_id,
                        .chain        = reg->evm_chain_id,
                        .genesis      = {},
                        .vm           = specs.front().vm,
                        .network_name = reg->network,
                        .environment  = reg->environment,
                    };
                    found_spec = true;
                }
            }
        }
        if (!found_spec) {
            std::string names;
            for (const auto& s : specs) names += (names.empty() ? "" : ", ") + s.name;
            std::fprintf(stderr, "%s: no network %s; this daemon runs %s (or lux/hanzo/zoo)\n",
                         prog, net_arg.c_str(), names.c_str());
            return 2;
        }
    }

    const std::string genesis_file = arg_str(argc, argv, "--genesis-file", "");
    if (!genesis_file.empty()) {
        try {
            resolved.genesis = read_file(genesis_file);
        } catch (const std::exception& e) {
            std::fprintf(stderr, "%s: --genesis-file: %s\n", prog, e.what());
            return 2;
        }
    }
    if (resolved.genesis.empty()) {
        std::fprintf(stderr, "%s: %s has no built-in genesis; pass --genesis-file PATH\n", prog,
                     resolved.name.c_str());
        return 2;
    }

    const Spec*        spec           = &resolved;
    const std::string& client_version = spec->client;

    // A spec's genesis names its own chain. One that named another would start
    // a node that signs for one chain and executes a different one, so the two
    // numbers are held to each other before anything is started.
    try {
        auto doc = nlohmann::json::parse(spec->genesis);
        if (doc.contains("cChainGenesis")) {
            const auto inner = doc["cChainGenesis"];
            doc = inner.is_string() ? nlohmann::json::parse(inner.get<std::string>()) : inner;
        }
        const auto named = doc.at("config").at("chainId").get<std::uint64_t>();
        if (named != spec->chain) {
            std::fprintf(stderr, "%s: the %s genesis is chain %llu, and %s is chain %llu\n", prog,
                         spec->name.c_str(), static_cast<unsigned long long>(named),
                         spec->name.c_str(), static_cast<unsigned long long>(spec->chain));
            return 2;
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: the %s genesis is not a genesis document: %s\n", prog,
                     spec->name.c_str(), e.what());
        return 2;
    }

    // The keys first: everything else is named by them. A validator that has
    // none makes them here, once, and keeps them.
    // The flags before the keys, so a mistyped command line leaves no keystore
    // behind: making a validator identity is a thing to do on purpose.
    const bool        publish        = has_flag(argc, argv, "--publish");
    const std::string data           = arg_str(argc, argv, "--data", ".lux");
    const auto        eth            = spec->chain;
    const std::string committee_path = arg_str(argc, argv, "--committee", "");
    const std::string peer_list      = arg_str(argc, argv, "--peers", "");
    const std::string binding_arg    = arg_str(argc, argv, "--vote-binding", "transport");
    const auto        parsed_binding = parse_binding(binding_arg);
    if (!parsed_binding) {
        std::fprintf(stderr,
                     "%s: unknown --vote-binding %s (expected transport or executed)\n",
                     prog, binding_arg.c_str());
        return 2;
    }
    BindingPolicy vote_binding{*parsed_binding, std::nullopt};
    if (has_flag(argc, argv, "--executed-binding-height")) {
        const std::string h_str = arg_str(argc, argv, "--executed-binding-height", "");
        if (h_str.empty() || h_str[0] == '-') {
            std::fprintf(stderr, "%s: --executed-binding-height requires a non-negative integer\n", prog);
            return 2;
        }
        char* end = nullptr;
        const unsigned long long h_val = std::strtoull(h_str.c_str(), &end, 10);
        if (end == h_str.c_str() || *end != '\0') {
            std::fprintf(stderr, "%s: invalid --executed-binding-height %s\n", prog, h_str.c_str());
            return 2;
        }
        vote_binding.executed_at_height = static_cast<std::uint64_t>(h_val);
    }
    if (!publish && (committee_path.empty() || peer_list.empty())) {
        print_usage(stderr, prog);
        return 2;
    }

    // THE CHAIN A COMMITTEE LINE IS GOOD ON. It is not in the name — a node
    // answers to one name everywhere — it is what every proof in the file is
    // signed over, so a line published for another network authorises nothing
    // here. Needed before the file is read, and it is the same 32 bytes every
    // vote carries.
    const Id chain_id = lux::node::chain_id(eth);

    // The chains this node answers for are its network's to name, and the chain
    // id names the network (network.hpp). A Zoo node is `zoo`, never `c`.
    const Network     net  = network_of(eth);
    const std::string self = net.served.front();

    // The keys: everything else is named by them.
    // With --staking-kms-endpoint the keys are the key service's, held in
    // memory and written nowhere; there is no path from a failed read to a
    // freshly made key.
    std::unique_ptr<Signer> mep;
    try {
        if (const auto held = kms::from_args(argc, argv)) {
            const kms::Keys keys = kms::fetch(*held);
            mep = std::make_unique<Signer>(Signer::of(
                pq::Identity::of(keys.mldsa_public, keys.mldsa_secret), keys.bls_secret));
            std::filesystem::create_directories(data);
        } else {
            mep = std::make_unique<Signer>(Signer::open(data));
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: %s\n", prog, e.what());
        return 2;
    }
    const Signer& me = *mep;

    // What this validator publishes so others can put it in their committee.
    // Public halves only; the proof is over this validator's own name.
    // Written beside the keys as well as printed, so a container with no shell
    // can hand it on: a committee of one line is a committee of this validator,
    // which is what an archive runs as. The keys are reused when present, so a
    // second --publish writes the same line.
    if (publish) {
        const std::string line = me.publish(chain_id);
        const std::string at   = data + "/published";
        std::ofstream     out(at, std::ios::trunc);
        out << line << "\n";
        if (!out) {
            std::fprintf(stderr, "%s: cannot write %s\n", prog, at.c_str());
            return 2;
        }
        std::printf("%s\n", line.c_str());
        return 0;
    }

    // The network, as it was written down. A malformed committee is not a
    // smaller committee — it is a network this node has not been told about, so
    // it refuses rather than starting on part of one.
    std::unique_ptr<Committee> committeep;
    std::vector<Validator>     set;
    std::vector<PeerAddr>      addresses;
    try {
        committeep = std::make_unique<Committee>(Committee::read(read_file(committee_path), chain_id));
        // Possession is checked HERE, at the door, and not taken on trust: a
        // member whose proof does not bind its name to its key is refused.
        set       = committeep->validators();
        addresses = mesh_addresses(peer_list);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: %s: %s\n", prog, committee_path.c_str(), e.what());
        return 2;
    }
    const Committee& committee = *committeep;
    const long       n         = long(committee.size());

    // WHERE THIS NODE SITS COMES FROM THE FILE, not from a flag. Its seat is
    // where its own identity is listed, so two processes cannot be told they
    // are the same validator, and a validator cannot be handed a seat it holds
    // no key for.
    const auto seat = committee.seat(me.node());
    if (!seat) {
        std::fprintf(stderr,
                     "%s: this validator (%s) is not in %s; add the line --publish prints\n",
                     prog, hex(me.node()).c_str(), committee_path.c_str());
        return 2;
    }
    const long index = long(*seat);

    if (addresses.size() > std::size_t(n)) {
        std::fprintf(stderr, "%s: --peers has more addresses than the committee has validators\n",
                     prog);
        return 2;
    }
    if (addresses.size() <= std::size_t(index)) {
        std::fprintf(stderr, "%s: --peers has no address for this validator's own seat (%ld)\n",
                     prog, index);
        return 2;
    }

    const long deadline_ms = arg(argc, argv, "--deadline-ms", 15000);
    const long rpc_port    = arg(argc, argv, "--rpc-port", 0);
    // 127.0.0.1 serves this machine only; a node behind a door or an ingress
    // runs with --rpc-host 0.0.0.0.
    const std::string rpc_host = arg_str(argc, argv, "--rpc-host", "127.0.0.1");
    // The same for the validator mesh: 127.0.0.1 is this machine only, and a
    // validator whose peers are other pods runs with --mesh-host 0.0.0.0. Its
    // own --peers entry is the address the OTHERS dial — in a cluster a Service
    // address the pod does not hold — so it is not what the pod binds.
    const std::string mesh_host = arg_str(argc, argv, "--mesh-host", "127.0.0.1");
    {
        in_addr parsed{};
        if (::inet_pton(AF_INET, mesh_host.c_str(), &parsed) != 1) {
            std::fprintf(stderr, "%s: --mesh-host %s: expected an IPv4 address (0.0.0.0 binds every interface)\n",
                         prog, mesh_host.c_str());
            return 2;
        }
    }
    const long blocks      = arg(argc, argv, "--blocks", 0);  // 0 = until stopped

    // Go's flag, spelled Go's way, so one runbook drives all three
    // implementations: luxd passes --import-chain-data through to the C-Chain's
    // config and the VM reads the export at startup, before the chain serves
    // anything. Same name, same moment, same idempotence.
    const std::string import_path = arg_str(argc, argv, "--import-chain-data", "");

    std::string archive_rpc = arg_str(argc, argv, "--archive-rpc", "");
    if (archive_rpc.empty()) {
        if (const char* env = std::getenv("LUX_ARCHIVE_RPC")) archive_rpc = env;
        else if (const char* env2 = std::getenv("ZOO_ARCHIVE_RPC")) archive_rpc = env2;
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    // The commitment to that set, which every vote binds. Go's encoding, over
    // the names and the UNCOMPRESSED keys the committee file already carries —
    // so a validator here signs the same message a Go one does, and the number
    // is a function of the file rather than of anything this process invented.
    const Id set_root = committee.root();

    HostConfig cfg;
    cfg.index      = std::uint32_t(index);
    cfg.host       = mesh_host;
    cfg.port       = addresses[std::size_t(index)].port;
    cfg.sk         = me.secret();
    cfg.pk         = me.key();
    cfg.validators = set;
    // HOW THIS NODE GREETS. The same identity the committee names it by, the
    // same chain that names it, and the committee itself as the answer to "who
    // is this?" — so a peer's seat is what it signed for, not what it typed.
    cfg.link.me    = me.identity();
    cfg.link.chain = chain_id;
    cfg.link.seat  = [&committee](const Node& who) -> std::optional<std::uint32_t> {
        const auto at = committee.seat(who);
        if (!at) return std::nullopt;
        return static_cast<std::uint32_t>(*at);
    };
    // The committee IS the validator set: this node samples nobody, so a round is
    // "can I still reach a supermajority of the set". feasible() sizes k, the
    // threshold and β from n in one place, so a 5-node and a 33-node cluster run
    // the same rule rather than a literal — and it is the SAME count the stake
    // floor uses, which it has to be: 0.8·n is not the strict-⅔ rule, and at n=4
    // it asks for 4 of 4 while the floor it just cleared asks for 3. A daemon
    // whose stated fault tolerance is defeated by its own threshold reports the
    // mesh up and then never decides a round.
    cfg.wave = WaveConfig::feasible(std::uint32_t(n));

    // consensus throws at its boundary on a set/wave combination that cannot
    // reach a decision. A daemon says so and exits; it does not abort.
    // THE CHAIN, in its own process. What it is told is what Go tells it: the
    // network, its id, the validator running it, its genesis, and a config that
    // carries --import-chain-data through, so the plugin reads the export before
    // it serves anything — Go's flag, Go's moment, Go's idempotence.
    plugin::Start with;
    with.network = spec->network;
    with.chain   = chain_id;
    with.node    = me.node();
    with.genesis.assign(spec->genesis.begin(), spec->genesis.end());
    const std::string config =
        import_path.empty() ? std::string("{}")
                            : nlohmann::json{{"import-chain-data", import_path}}.dump();
    with.config.assign(config.begin(), config.end());
    with.data_dir = data + "/chains/" + self;
    with.alias    = self;

    // Where the plugin is: the spec says where the image puts it, and --vm is
    // for a node run anywhere else.
    const std::string vm = arg_str(argc, argv, "--vm", spec->vm);

    std::unique_ptr<Node2Host>     hostp;
    std::unique_ptr<plugin::Chain> chainp;
    std::vector<plugin::Handler>   handlers;
    try {
        chainp = plugin::Chain::start(vm, with);
        chainp->enter(plugin::Phase::Bootstrapping);
        chainp->enter(plugin::Phase::Ready);
        handlers         = chainp->handlers();
        cfg.accepted     = chainp->last_accepted_height();
        cfg.vote_journal = std::filesystem::path(with.data_dir) / "votes.journal";
        hostp            = std::make_unique<Node2Host>(std::move(cfg));
    } catch (const std::exception& e) {
        std::fprintf(stderr, "node %ld: cannot start — %s\n", index, e.what());
        return 2;
    }
    Node2Host&     host  = *hostp;
    plugin::Chain& chain = *chainp;

    std::uint16_t port = 0;
    try {
        port = host.listen_bind();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "node %ld: cannot listen — %s\n", index, e.what());
        return 2;
    }
    std::printf("node %ld: chain %s — the network its validators are entitled on\n", index,
                hex(chain_id).c_str());
    std::printf("node %ld: validator %s, seat %ld of %ld in %s\n", index,
                hex(me.node()).c_str(), index, n, committee_path.c_str());
    const std::string eff_net_name = spec_network_name(*spec);
    const std::string eff_env_name = spec_environment_name(*spec);
    const std::string domain_str   = make_signing_domain(
        eff_net_name.empty() ? self : eff_net_name, eff_env_name, spec->network, eth);
    std::printf("node %ld: consensus %s:%u  chain %s (eth chainId %llu, network %u, domain %s)\n",
                index, mesh_host.c_str(), port, self.c_str(), static_cast<unsigned long long>(eth),
                spec->network, domain_str.c_str());
    std::printf("node %ld: vm %s %s, tip %s at height %llu\n", index, vm.c_str(),
                chain.version().c_str(), hex(chain.last_accepted()).c_str(),
                static_cast<unsigned long long>(chain.last_accepted_height()));
    std::printf("node %ld: validator set root %s\n", index, hex(set_root).c_str());
    std::fflush(stdout);

    // ── the RPC, up before consensus ────────────────────────────────────────
    // It must answer while the mesh is still forming, so that "is it listening"
    // and "has it reached quorum" are separable questions.
    std::unique_ptr<Rpc> rpcp;
    try {
        rpcp = std::make_unique<Rpc>(std::uint16_t(rpc_port), rpc_host);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "node %ld: cannot serve RPC — %s\n", index, e.what());
        return 2;
    }
    Rpc& rpc = *rpcp;
    if (!archive_rpc.empty()) {
        rpc.set_archive_rpc(archive_rpc);
    }
    // The chain's JSON-RPC is its plugin's, relayed under every alias the chain
    // answers to. The plugin names the prefix it serves it under.
    rpc.network(net);
    // A committee below the Quasar floor certifies nothing: a transaction sent
    // here would be built, voted on by this node alone and given back at every
    // height, with its sender told it was taken. It is refused at the door.
    if (committee.size() < kMinBFTCommittee) {
        const std::string why = "this node certifies no blocks (its committee has " +
                                std::to_string(committee.size()) + " validator" +
                                (committee.size() == 1 ? "" : "s") + ", and a block needs " +
                                std::to_string(kMinBFTCommittee) +
                                "), so it accepts no transactions";
        rpc.refuse("eth_sendRawTransaction", why);
        rpc.refuse("eth_sendTransaction", why);
    }
    for (const auto& h : handlers)
        if (h.prefix == "/rpc")
            for (const auto& alias : net.served) rpc.relay(alias, h.addr, h.prefix);
    const std::string& public_api = spec->endpoint;
    rpc.about(Rpc::Json{
        {"client", client_version},
        {"mode", "light"},
        {"index", index},
        {"validators", n},
        {"endpoint", public_api},
        // The chains, and the rpc endpoint among them, are filled in by the Rpc
        // from the network it was given, so they are listed in one place.
        {"endpoints", Rpc::Json::object({
            {"health", "/v1/health"},
            {"public", public_api}
        })}
    });
    // ── the pool is the committee's, not one seat's ─────────────────────────
    //
    // Only the proposer of a height builds, and it builds from ITS chain's pool.
    // A transaction a client handed to any other seat must therefore travel: the
    // seat whose chain admitted it sends it to every peer, and a peer hands what
    // it hears straight to its own chain. One hop over a full mesh reaches every
    // seat, so nothing heard is sent on. Both directions cross threads — the RPC
    // admits on its own, the pump delivers inside consensus — so each side only
    // queues, and the driver moves the queues between rounds. The watch is set
    // before the RPC starts: its threads read the watch list unlocked.
    std::vector<std::string> admitted, heard;
    std::mutex               pool_mu;
    const std::string        own = net.served.empty() ? std::string() : net.served.front();
    rpc.watch("eth_sendRawTransaction", [&](const Rpc::Json& call) {
        const auto& p = call.contains("params") ? call["params"] : Rpc::Json();
        if (!p.is_array() || p.empty() || !p[0].is_string()) return;
        const std::lock_guard<std::mutex> lock(pool_mu);
        if (admitted.size() < 1024) admitted.push_back(p[0].get<std::string>());
    });
    rpc.start();
    std::printf("node %ld: mode light node (frontier resident)\n", index);
    if (!archive_rpc.empty()) {
        std::printf("node %ld: archive RPC %s (proxying historical & P/X state)\n", index, archive_rpc.c_str());
    }
    std::printf("node %ld: rpc http://%s:%u/v1/chain/%s\n", index, rpc_host.c_str(), rpc.port(), self.c_str());
    std::fflush(stdout);

    // ── the mesh ────────────────────────────────────────────────────────────
    std::map<std::uint32_t, PeerAddr> peers;
    for (std::size_t j = 0; j < addresses.size(); ++j)
        if (long(j) != index) peers[std::uint32_t(j)] = addresses[j];

    // Proposed blocks arrive here and wait to be executed. Only the bytes are
    // kept — parsing is execution, and it happens on the driver's thread where
    // the chain is single-threaded, never on the pump.
    // Kept per sender, its two newest: one seat sending many blocks crowds out
    // only itself (the Driver reads senders in turn too).
    std::map<std::uint32_t, std::deque<std::vector<std::uint8_t>>> inbox;
    std::mutex                                                     inbox_mu;
    std::function<void(std::uint32_t, std::vector<std::uint8_t>)>  driver_offer =
        [](std::uint32_t, std::vector<std::uint8_t>) {};
    constexpr std::size_t kHeard = 1024;  // past it a peer is flooding, and what it floods is dropped
    host.on(kBlockMsgType, [&](std::uint32_t seat, const std::vector<std::uint8_t>& raw) {
        const std::lock_guard<std::mutex> lock(inbox_mu);
        auto& q = inbox[seat];
        if (q.size() >= 2) q.pop_front();
        q.push_back(raw);
    });

    host.on(kTxMsgType, [&](const std::vector<std::uint8_t>& raw) {
        // A peer's transaction is a 0x-prefixed hex string and nothing else; the
        // chain decides whether it is a transaction.
        if (raw.size() < 4 || raw[0] != '0' || raw[1] != 'x') return;
        for (std::size_t i = 2; i < raw.size(); ++i)
            if (!std::isxdigit(raw[i])) return;
        const std::lock_guard<std::mutex> lock(pool_mu);
        if (heard.size() < kHeard) heard.emplace_back(raw.begin(), raw.end());
    });
    // Admitted transactions go out on the mesh from the driver's thread, which
    // owns the mesh. Heard ones are handed to the chain from a thread of their
    // own: each is a call that can wait seconds on a slow chain, and the driver
    // runs inside votes.
    auto share = [&] {
        std::vector<std::string> out;
        {
            const std::lock_guard<std::mutex> lock(pool_mu);
            out.swap(admitted);
        }
        for (const auto& t : out)
            if (t.size() <= kMaxMeshFrame)
                host.gossip(kTxMsgType, std::vector<std::uint8_t>(t.begin(), t.end()));
    };
    struct Poster {
        std::atomic<bool> stop{false};
        std::thread       thread;
        ~Poster() {
            stop.store(true);
            if (thread.joinable()) thread.join();
        }
    } poster;
    poster.thread = std::thread([&] {
        while (!poster.stop.load()) {
            std::vector<std::string> in;
            {
                const std::lock_guard<std::mutex> lock(pool_mu);
                in.swap(heard);
            }
            for (const auto& t : in) {
                if (poster.stop.load()) break;
                (void)rpc.post(own, Rpc::Json{{"jsonrpc", "2.0"}, {"id", 1},
                                              {"method", "eth_sendRawTransaction"},
                                              {"params", Rpc::Json::array({t})}}.dump());
            }
            if (in.empty()) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });

    const std::size_t reached = host.connect_mesh(peers, int(deadline_ms));
    // ONE LINE, ONE VOTE. A committee carries weight 1 per validator, so the
    // set's total is the number of validators and the reachable stake is the
    // number this node can still see, itself included. The stake a P-chain
    // computed is a different fact from a different source, and when this node
    // reads one the two numbers below are what change.
    const std::uint64_t total_stake = std::uint64_t(n);
    const std::uint64_t reachable   = std::uint64_t(reached + 1);
    if (reachable <= two_thirds_stake_floor(total_stake)) {
        std::printf("node %ld: NO QUORUM REACHABLE (peers=%zu/%ld, stake %llu of %llu, floor %llu)\n",
                    index, reached, n - 1,
                    static_cast<unsigned long long>(reachable),
                    static_cast<unsigned long long>(total_stake),
                    static_cast<unsigned long long>(two_thirds_stake_floor(total_stake)));
        rpc.stop();
        return 1;
    }
    std::printf("node %ld: mesh up (%zu of %ld peers, reachable stake %llu > floor %llu)\n",
                index, reached, n - 1,
                static_cast<unsigned long long>(reachable),
                static_cast<unsigned long long>(two_thirds_stake_floor(total_stake)));
    std::fflush(stdout);

    Engine engine(std::move(chainp), host, rpc.guard(), vote_binding, set_root,
                  std::filesystem::path(with.data_dir) / "certs");

    // ── catching up (sync.hpp) ──────────────────────────────────────────────
    Sync sync(engine, host, std::uint32_t(n), [&](std::uint64_t h, std::size_t voters) {
        std::printf("node %ld: block %llu taken with %zu-voter Quasar cert (catching up)\n", index,
                    static_cast<unsigned long long>(h), voters);
        std::fflush(stdout);
    });

    // ── a tip nobody here decided ───────────────────────────────────────────
    //
    // Reading an export moves the tip and leaves every consensus frontier below
    // it missing, so this node knows a height it cannot walk down from. It
    // stays UP — the RPC answers, so the imported history is readable and the
    // state is visible rather than silent — and it does not enter the height
    // loop. The engine would refuse each height anyway; saying so once, plainly,
    // is the difference between a refusal and a node that looks wedged.
    if (engine.vm().frontier() < engine.vm().last_accepted_height()) {
        std::printf("node %ld: NOT A CAUGHT-UP VALIDATOR — tip is height %llu, this node's own "
                    "decisions stop at height %llu\n", index,
                    static_cast<unsigned long long>(engine.vm().last_accepted_height()),
                    static_cast<unsigned long long>(engine.vm().frontier()));
        std::printf("node %ld: cause: an export was read; it writes blocks and no certificates, "
                    "so nothing below the tip was decided here\n", index);
        std::printf("node %ld: effect: this node will NOT build blocks and will NOT vote until "
                    "those heights are rebuilt from certified peer state\n", index);
        std::fflush(stdout);
        while (!g_stop.load()) {
            host.pump();
            {
                const std::lock_guard<std::mutex> lock(inbox_mu);
                inbox.clear();  // no height is worked here, so no block is kept
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        std::printf("node %ld: stopping at height %llu\n", index,
                    static_cast<unsigned long long>(engine.height()));
        std::fflush(stdout);
        rpc.stop();
        return 0;
    }

    // ── the chain, one height at a time ─────────────────────────────────────
    //
    // The Driver runs each height in rounds, so a proposer that is down costs its
    // heights a round rather than halting the chain (driver.hpp).
    Driver driver(engine, host, std::uint32_t(index), std::uint32_t(n), int(deadline_ms),
                  Driver::Hooks{
                      .between =
                          [&] {
                              host.pump();
                              share();
                              sync.serve();
                              sync.ask();  // at most every 250 ms a height; a vote may miss its certificate
                              std::map<std::uint32_t, std::deque<std::vector<std::uint8_t>>> in;
                              {
                                  const std::lock_guard<std::mutex> lock(inbox_mu);
                                  in.swap(inbox);
                              }
                              for (auto& [seat, q] : in)
                                  for (auto& b : q) driver_offer(seat, std::move(b));
                          },
                      .ask  = [&] { sync.ask(); },
                      .stop = [&] { return g_stop.load(); },
                      .now  = nullptr,
                  });
    driver_offer = [&](std::uint32_t seat, std::vector<std::uint8_t> b) { driver.offer(seat, std::move(b)); };

    sync.ask();  // a seat that restarted may already be behind
    int rc = 0;
    // A bounded run (--blocks) gives each height a full rotation of rounds and
    // one more; past that the height is not going to certify.
    const auto wait = blocks == 0
                          ? std::chrono::milliseconds(std::chrono::hours(24))
                          : std::chrono::milliseconds(deadline_ms * (n + 1));
    for (long produced = 0; !g_stop.load() && (blocks == 0 || produced < blocks);) {
        const std::uint64_t height = engine.height() + 1;
        Driver::Outcome     o;
        try {
            o = driver.height(wait);
        } catch (const std::exception& e) {
            // The chain could not take a height the committee decided: nothing
            // this node does next would be right, so it says why and stops.
            std::printf("node %ld: height %llu: chain failed: %s — stopping\n", index,
                        static_cast<unsigned long long>(height), e.what());
            std::fflush(stdout);
            rc = 3;
            break;
        }
        if (g_stop.load()) break;
        if (!o.advanced) {
            if (blocks != 0) {
                std::printf("node %ld: height %llu NOT CERTIFIED before deadline — stopping\n",
                            index, static_cast<unsigned long long>(height));
                rc = 1;
                break;
            }
            continue;
        }
        ++produced;
        if (!o.decided) continue;  // taken from peers; Sync said so
        std::printf("node %ld: block %llu %s %s  voters %zu  stake %llu  round %llu\n",
                    index,
                    static_cast<unsigned long long>(o.decided->block->height()),
                    o.led ? "led " : "flwd",
                    hex(o.decided->block->id()).c_str(),
                    o.decided->cert.voters.size(),
                    static_cast<unsigned long long>(o.decided->cert.voted_stake),
                    static_cast<unsigned long long>(o.round));
        std::fflush(stdout);
    }

    std::printf("node %ld: stopping at height %llu\n", index,
                static_cast<unsigned long long>(engine.height()));
    std::fflush(stdout);
    rpc.stop();
    return rc;
}

}  // namespace lux::node

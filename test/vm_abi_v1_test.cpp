// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// vm_abi_v1_test.cpp — Verifies HIP-1484 / LP-0180 / ZIP-0821:
//   1. All 4 normative hanzo_vm_abi_v1 vectors byte-for-byte
//   2. hanzo_vm_wasm_v1 manifest commitment byte-for-byte
//   3. Native dlopen loading of libhanzo_vm_ref_v1 (C99 plugin) + all opcodes
//   4. Deterministic WASM Core 2.0 Subset execution + exact fuel exhaustion
//      (HANZO_VM_ERR_OUT_OF_FUEL = 8) with atomic KV rollback + all 10
//      forbidden-feature load-time rejections
//   5. In-process cevm HVM1 adapter executing real EVM blocks via
//      HANZO_VM_OP_VERIFY_BLOCK -> 32-byte Ethereum MPT execution_state_root

#include "lux/node/vm_abi_v1.hpp"

#include <chain.hpp>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

using namespace lux::node::vm_abi;

namespace {

int g_fail = 0;

void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

std::vector<std::uint8_t> from_hex(std::string_view s) {
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.remove_prefix(2);
    std::vector<std::uint8_t> out;
    out.reserve(s.size() / 2);
    auto nib = [](char c) -> std::uint8_t {
        if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(10 + (c - 'a'));
        if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(10 + (c - 'A'));
        return 0;
    };
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nib(s[i]) << 4) | nib(s[i + 1])));
    }
    return out;
}

void push_uleb32(std::vector<std::uint8_t>& b, std::uint32_t v) {
    do {
        auto byte = static_cast<std::uint8_t>(v & 0x7Fu);
        v >>= 7;
        if (v != 0) byte |= 0x80u;
        b.push_back(byte);
    } while (v != 0);
}

void push_sleb64(std::vector<std::uint8_t>& b, std::int64_t v) {
    while (true) {
        auto byte = static_cast<std::uint8_t>(v & 0x7Fu);
        v >>= 7;
        const bool done = (v == 0 && (byte & 0x40u) == 0) || (v == -1 && (byte & 0x40u) != 0);
        if (!done) byte |= 0x80u;
        b.push_back(byte);
        if (done) break;
    }
}

void push_name(std::vector<std::uint8_t>& b, std::string_view s) {
    push_uleb32(b, static_cast<std::uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

void append_sec(std::vector<std::uint8_t>& out, std::uint8_t id, const std::vector<std::uint8_t>& body) {
    out.push_back(id);
    push_uleb32(out, static_cast<std::uint32_t>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
}

// Identical WebAssembly Core 2.0 Deterministic Subset binary to Go & Rust tests.
std::vector<std::uint8_t> build_valid_deterministic_wasm() {
    std::vector<std::uint8_t> type_sec;
    push_uleb32(type_sec, 4);
    for (auto x : {0x60, 4, 0x7F, 0x7F, 0x7F, 0x7F, 1, 0x7F}) type_sec.push_back(static_cast<std::uint8_t>(x));
    for (auto x : {0x60, 3, 0x7F, 0x7F, 0x7F, 1, 0x7F}) type_sec.push_back(static_cast<std::uint8_t>(x));
    for (auto x : {0x60, 1, 0x7F, 1, 0x7F}) type_sec.push_back(static_cast<std::uint8_t>(x));
    for (auto x : {0x60, 2, 0x7F, 0x7F, 0}) type_sec.push_back(static_cast<std::uint8_t>(x));

    std::vector<std::uint8_t> imp_sec;
    push_uleb32(imp_sec, 2);
    push_name(imp_sec, kWasmImportModule);
    push_name(imp_sec, "kv_put");
    imp_sec.push_back(0x00);
    push_uleb32(imp_sec, 0);
    push_name(imp_sec, kWasmImportModule);
    push_name(imp_sec, "sha3_256");
    imp_sec.push_back(0x00);
    push_uleb32(imp_sec, 1);

    std::vector<std::uint8_t> func_sec;
    push_uleb32(func_sec, 8);
    for (std::uint32_t ti : {2u, 3u, 0u, 0u, 0u, 0u, 0u, 0u}) push_uleb32(func_sec, ti);

    std::vector<std::uint8_t> mem_sec = {1, 0x00, 0x01};

    std::vector<std::uint8_t> glob_sec = {1, 0x7F, 0x01, 0x41};
    push_sleb64(glob_sec, 1024);
    glob_sec.push_back(0x0B);

    std::vector<std::uint8_t> exp_sec;
    push_uleb32(exp_sec, 9);
    push_name(exp_sec, "memory");
    exp_sec.push_back(0x02);
    push_uleb32(exp_sec, 0);
    const std::pair<const char*, std::uint32_t> exps[] = {
        {"hanzo_vm_alloc", 2},
        {"hanzo_vm_free", 3},
        {"hanzo_vm_init", 4},
        {"hanzo_vm_verify_block", 5},
        {"hanzo_vm_build_block", 6},
        {"hanzo_vm_state_root", 7},
        {"hanzo_vm_snapshot_export", 8},
        {"hanzo_vm_snapshot_import", 9},
    };
    for (const auto& [name, idx] : exps) {
        push_name(exp_sec, name);
        exp_sec.push_back(0x00);
        push_uleb32(exp_sec, idx);
    }

    std::vector<std::uint8_t> data_sec = {1, 0x00, 0x41, 16, 0x0B, 3, 'b', 'l', 'k'};

    auto wrap_body = [](std::initializer_list<std::uint8_t> locals,
                        const std::vector<std::uint8_t>& instrs) {
        std::vector<std::uint8_t> b(locals);
        b.insert(b.end(), instrs.begin(), instrs.end());
        b.push_back(0x0B);
        std::vector<std::uint8_t> out;
        push_uleb32(out, static_cast<std::uint32_t>(b.size()));
        out.insert(out.end(), b.begin(), b.end());
        return out;
    };

    const std::vector<std::uint8_t> alloc_code = {
        0x23, 0x00, 0x21, 0x01, 0x20, 0x01, 0x20, 0x00, 0x6A, 0x24, 0x00, 0x20, 0x01};
    const auto free_body = wrap_body({0x00}, {});
    const auto stub_body = wrap_body(
        {0x00}, {0x20, 0x02, 0x41, 0x00, 0x36, 0x02, 0x00, 0x20, 0x03, 0x41, 0x00, 0x36, 0x02, 0x00, 0x41, 0x00});

    std::vector<std::uint8_t> vb = {
        0x20, 0x01, 0x41, 24, 0x4B, 0x04, 0x40, 0x20, 0x00, 0x2D, 0x00, 24, 0x21, 0x05, 0x0B,
        0x41, 16, 0x41, 3, 0x20, 0x00, 0x41, 24, 0x6A, 0x20, 0x01, 0x41, 24, 0x6B, 0x10, 0x00, 0x1A,
        0x02, 0x40, 0x03, 0x40, 0x20, 0x04, 0x20, 0x05, 0x4F, 0x0D, 0x01, 0x20, 0x04, 0x41, 0x01,
        0x6A, 0x21, 0x04, 0x0C, 0x00, 0x0B, 0x0B,
        0x20, 0x00, 0x20, 0x01, 0x41};
    push_sleb64(vb, 8192 + 24);
    vb.insert(vb.end(), {0x10, 0x01, 0x1A});
    for (std::uint32_t off = 0; off < 24; off += 4) {
        vb.push_back(0x41);
        push_sleb64(vb, static_cast<std::int64_t>(8192 + off));
        vb.insert(vb.end(), {0x20, 0x00, 0x28, 0x02});
        push_uleb32(vb, off);
        vb.insert(vb.end(), {0x36, 0x02, 0x00});
    }
    vb.push_back(0x41);
    push_sleb64(vb, 8192 + 8);
    vb.insert(vb.end(), {0x41, 0x00, 0x36, 0x02, 0x00});
    vb.push_back(0x41);
    push_sleb64(vb, 8192 + 20);
    vb.push_back(0x41);
    push_sleb64(vb, 0x20000000);
    vb.insert(vb.end(), {0x36, 0x02, 0x00});
    vb.insert(vb.end(), {0x20, 0x02, 0x41});
    push_sleb64(vb, 8192);
    vb.insert(vb.end(), {0x36, 0x02, 0x00, 0x20, 0x03, 0x41, 56, 0x36, 0x02, 0x00, 0x41, 0x00});

    std::vector<std::uint8_t> code_sec;
    push_uleb32(code_sec, 8);
    auto append_vec = [&](const std::vector<std::uint8_t>& v) {
        code_sec.insert(code_sec.end(), v.begin(), v.end());
    };
    append_vec(wrap_body({0x01, 0x01, 0x7F}, alloc_code));
    append_vec(free_body);
    append_vec(stub_body);
    append_vec(wrap_body({0x01, 0x02, 0x7F}, vb));
    append_vec(stub_body);
    append_vec(stub_body);
    append_vec(stub_body);
    append_vec(stub_body);

    std::vector<std::uint8_t> out = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_sec(out, 1, type_sec);
    append_sec(out, 2, imp_sec);
    append_sec(out, 3, func_sec);
    append_sec(out, 5, mem_sec);
    append_sec(out, 6, glob_sec);
    append_sec(out, 7, exp_sec);
    append_sec(out, 10, code_sec);
    append_sec(out, 11, data_sec);
    return out;
}

std::vector<std::uint8_t> build_forbidden_wasm(std::string_view imp_mod, std::string_view imp_fn,
                                               std::uint8_t mem_flags,
                                               std::initializer_list<std::uint8_t> extra_instr,
                                               bool drop_export, bool use_float_type) {
    std::vector<std::uint8_t> type_sec;
    push_uleb32(type_sec, 1);
    if (use_float_type) {
        type_sec.insert(type_sec.end(), {0x60, 1, 0x7D, 0});
    } else {
        type_sec.insert(type_sec.end(), {0x60, 0, 0});
    }

    const bool has_imp = !imp_mod.empty();
    std::vector<std::uint8_t> imp_sec;
    if (has_imp) {
        push_uleb32(imp_sec, 1);
        push_name(imp_sec, imp_mod);
        push_name(imp_sec, imp_fn);
        imp_sec.push_back(0x00);
        push_uleb32(imp_sec, 0);
    }

    std::vector<std::uint8_t> func_sec = {1, 0};
    std::vector<std::uint8_t> mem_sec  = {1, mem_flags, 1};
    if ((mem_flags & 0x01u) != 0) mem_sec.push_back(2);

    const std::size_t n_exp = drop_export ? (kWasmRequiredExports.size() - 1) : kWasmRequiredExports.size();
    std::vector<std::uint8_t> exp_sec;
    push_uleb32(exp_sec, static_cast<std::uint32_t>(n_exp));
    const std::uint32_t fn_idx = has_imp ? 1u : 0u;
    for (std::size_t i = 0; i < n_exp; ++i) {
        const auto name = kWasmRequiredExports[i];
        push_name(exp_sec, name);
        if (name == "memory") {
            exp_sec.push_back(0x02);
            push_uleb32(exp_sec, 0);
        } else {
            exp_sec.push_back(0x00);
            push_uleb32(exp_sec, fn_idx);
        }
    }

    std::vector<std::uint8_t> body = {0x00};
    body.insert(body.end(), extra_instr.begin(), extra_instr.end());
    body.push_back(0x0B);
    std::vector<std::uint8_t> code_sec;
    push_uleb32(code_sec, 1);
    push_uleb32(code_sec, static_cast<std::uint32_t>(body.size()));
    code_sec.insert(code_sec.end(), body.begin(), body.end());

    std::vector<std::uint8_t> out = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    append_sec(out, 1, type_sec);
    if (has_imp) append_sec(out, 2, imp_sec);
    append_sec(out, 3, func_sec);
    append_sec(out, 5, mem_sec);
    append_sec(out, 7, exp_sec);
    append_sec(out, 10, code_sec);
    return out;
}

void test_hip1484_vectors() {
    std::printf("HIP-1484 vmAbiV1Vectors + wasmVmManifestVector\n");
    struct Vec {
        const char*          name;
        hanzo_vm_opcode_v1_t op;
        std::uint32_t        flags;
        std::uint64_t        chain_id;
        const char*          payload_hex;
        const char*          header_hex;
        const char*          envelope_hex;
        const char*          sha3_hex;
        hanzo_vm_status_v1_t expected_status;
    };
    const Vec vecs[] = {
        {"init-lux-mainnet", HANZO_VM_OP_INIT, 0, 96369,
         "0x7f71fce92c708becad0c1210e70e5d2fcb28ba31e6fbd9d33f64ce6e6ca0a3ef",
         "0x48564d310001000100000000000000000001787100000020",
         "0x48564d3100010001000000000000000000017871000000207f71fce92c708becad0c1210e70e5d2fcb28ba31e6fbd9d33f64ce6e6ca0a3ef",
         "0xc15ec31c7e79c8967f513815ff48cf5d703151a5226bf9893d65072975da8da7",
         HANZO_VM_OK},
        {"verify-block-hanzo-mainnet", HANZO_VM_OP_VERIFY_BLOCK, kFlagCanonicalExec, 36963,
         "0xefe63d397b5dd08da8ee6b0612ce05e518ab476a2bd0dedfa9ff58688b99dc66",
         "0x48564d310001000200000001000000000000906300000020",
         "0x48564d310001000200000001000000000000906300000020efe63d397b5dd08da8ee6b0612ce05e518ab476a2bd0dedfa9ff58688b99dc66",
         "0x893d4d74bd7dbbf47a4b694411ec12fb243cf32e67ac7816699f08944ef10668",
         HANZO_VM_OK},
        {"state-root-zoo-mainnet", HANZO_VM_OP_STATE_ROOT, 0, 200200,
         "0x",
         "0x48564d3100010004000000000000000000030e0800000000",
         "0x48564d3100010004000000000000000000030e0800000000",
         "0xe2cc80228232d0d4020686e499a4ba1c0aa9c28756de73f68e3852a36186be3d",
         HANZO_VM_OK},
        {"reject-wrong-flags-non-deterministic", HANZO_VM_OP_VERIFY_BLOCK, kFlagNonDetGuard, 96367,
         "0xdeadbeef",
         "0x48564d310001000280000000000000000001786f00000004",
         "0x48564d310001000280000000000000000001786f00000004deadbeef",
         "0xbce5d8579e28a1470eea7c0db83270c40c3765deff72b9563aa18ddefd6d49a1",
         HANZO_VM_ERR_NON_DETERMINISTIC},
    };

    for (const auto& tc : vecs) {
        auto env = Envelope::make(tc.op, tc.flags, tc.chain_id, from_hex(tc.payload_hex));
        auto hdr = env.encode_header();
        auto want_hdr = from_hex(tc.header_hex);
        check(want_hdr.size() == hdr.size() && std::memcmp(hdr.data(), want_hdr.data(), hdr.size()) == 0,
              std::string(tc.name) + " header bytes");
        auto raw = env.encode();
        check(raw == from_hex(tc.envelope_hex), std::string(tc.name) + " envelope bytes");
        auto sum = env.sha3_256();
        auto want_sum = from_hex(tc.sha3_hex);
        check(want_sum.size() == 32 && std::memcmp(sum.data(), want_sum.data(), 32) == 0,
              std::string(tc.name) + " envelope sha3_256");
        auto dec = decode_envelope(raw);
        check(dec.status == tc.expected_status, std::string(tc.name) + " decode status");
    }

    auto sample_vec = from_hex("0xde322c665caffd6ec1e375699c35813ae8850017fc9276e2a6a733418693b460");
    Bytes32 sample{};
    std::memcpy(sample.data(), sample_vec.data(), 32);
    auto [pre, dig] = compute_wasm_manifest(kDefaultMaxFuelPerBlock, sample);
    auto want_pre = from_hex(
        "0x68616e7a6f2f766d2d7761736d2d6d616e69666573742f7631000000000002faf080de322c665caffd6ec1e375699c35813ae8850017fc9276e2a6a733418693b4606d656d6f72790068616e7a6f5f766d5f616c6c6f630068616e7a6f5f766d5f667265650068616e7a6f5f766d5f696e69740068616e7a6f5f766d5f7665726966795f626c6f636b0068616e7a6f5f766d5f6275696c645f626c6f636b0068616e7a6f5f766d5f73746174655f726f6f740068616e7a6f5f766d5f736e617073686f745f6578706f72740068616e7a6f5f766d5f736e617073686f745f696d706f7274");
    auto want_dig = from_hex("0xa31e8d5d2ebdd22fbcdb0bbaef69197a193f2897c5c31bc6ab8aba68366cd3b5");
    check(pre == want_pre, "wasmVmManifestVector preimage");
    check(std::memcmp(dig.data(), want_dig.data(), 32) == 0, "wasmVmManifestVector sha3_256");
}

void test_native_dlopen_host(const std::string& lib_path) {
    std::printf("NativeVmHost dlopen (%s)\n", lib_path.c_str());
    MemHost host;
    const std::uint64_t kChainID = 96369;
    auto init_env = Envelope::make(
        HANZO_VM_OP_INIT, 0, kChainID,
        from_hex("0x7f71fce92c708becad0c1210e70e5d2fcb28ba31e6fbd9d33f64ce6e6ca0a3ef"));

    NativeVmHost vm;
    std::string err;
    check(NativeVmHost::load(lib_path, host, init_env, vm, &err) == HANZO_VM_OK,
          "dlopen load ref_vm_v1 (" + err + ")");

    auto sr = vm.call(Envelope::make(HANZO_VM_OP_STATE_ROOT, 0, kChainID));
    auto empty_root = host.state_root(kChainID);
    check(sr.status == HANZO_VM_OK && sr.envelope.payload.size() == 32 &&
              std::memcmp(sr.envelope.payload.data(), empty_root.data(), 32) == 0,
          "native empty state_root matches MemHost");

    auto vb = vm.call(Envelope::make(
        HANZO_VM_OP_VERIFY_BLOCK, kFlagCanonicalExec, kChainID,
        from_hex("0xefe63d397b5dd08da8ee6b0612ce05e518ab476a2bd0dedfa9ff58688b99dc66")));
    auto root1 = host.state_root(kChainID);
    check(vb.status == HANZO_VM_OK && vb.envelope.payload.size() == 32 &&
              std::memcmp(vb.envelope.payload.data(), root1.data(), 32) == 0,
          "native verify_block updates KV and matches state_root");

    auto bad = Envelope::make(HANZO_VM_OP_VERIFY_BLOCK, kFlagNonDetGuard, kChainID, from_hex("0xdeadbeef"));
    auto bad_res = vm.call_raw(bad.encode());
    check(bad_res.status == HANZO_VM_ERR_NON_DETERMINISTIC,
          "bad flags bit 31 returns HANZO_VM_ERR_NON_DETERMINISTIC (16)");
    auto sr_after = vm.call(Envelope::make(HANZO_VM_OP_STATE_ROOT, 0, kChainID));
    check(sr_after.status == HANZO_VM_OK &&
              std::memcmp(sr_after.envelope.payload.data(), root1.data(), 32) == 0,
          "state unchanged after non-deterministic flag rejection");

    auto dom = vm.call_raw(Envelope::make(HANZO_VM_OP_STATE_ROOT, 0, 36963).encode());
    check(dom.status == HANZO_VM_ERR_DOMAIN_MISMATCH, "wrong chain ID returns HANZO_VM_ERR_DOMAIN_MISMATCH (5)");

    auto snap = vm.call(Envelope::make(HANZO_VM_OP_SNAPSHOT_EXPORT, 0, kChainID));
    check(snap.status == HANZO_VM_OK && !snap.envelope.payload.empty(), "snapshot_export succeeds");

    MemHost host2;
    NativeVmHost vm2;
    check(NativeVmHost::load(lib_path, host2, init_env, vm2) == HANZO_VM_OK, "dlopen second instance");
    auto imp = vm2.call(Envelope::make(HANZO_VM_OP_SNAPSHOT_IMPORT, 0, kChainID, snap.envelope.payload));
    check(imp.status == HANZO_VM_OK && imp.envelope.payload.size() == 32 &&
              std::memcmp(imp.envelope.payload.data(), root1.data(), 32) == 0 &&
              host2.state_root(kChainID) == root1,
          "snapshot_import restores identical state_root");
}

void test_wasm_host() {
    std::printf("WasmVmHost deterministic execution, fuel rollback & load-time rejections\n");
    auto wasm = build_valid_deterministic_wasm();
    MemHost host;
    WasmVmHost vm;
    std::string err;
    check(WasmVmHost::load(wasm, 500, vm, &err) == HANZO_VM_OK,
          "load valid deterministic WASM (" + err + ")");

    auto raw_sha3 = sha3_256(wasm);
    auto [_, want_manifest] = compute_wasm_manifest(500, raw_sha3);
    check(vm.info().manifest_sha3_256 == want_manifest, "manifest commitment matches raw WASM");

    auto req = Envelope::make(HANZO_VM_OP_VERIFY_BLOCK, kFlagCanonicalExec, 36963, {5, 0xAA, 0xBB, 0xCC});
    auto resp = vm.call(host, req);
    auto want_dig = req.sha3_256();
    check(resp.status == HANZO_VM_OK && resp.envelope.payload.size() == 32 &&
              std::memcmp(resp.envelope.payload.data(), want_dig.data(), 32) == 0,
          "WASM verify_block produces exact SHA3-256 response");
    check(vm.last_fuel_used() > 0 && vm.last_fuel_used() <= 500, "fuel consumed within budget");

    auto root_before_oof = host.state_root(36963);
    auto oof = Envelope::make(HANZO_VM_OP_VERIFY_BLOCK, kFlagCanonicalExec, 36963, {200, 0xFF, 0xEE, 0xDD});
    auto oof_res = vm.call(host, oof);
    check(oof_res.status == HANZO_VM_ERR_OUT_OF_FUEL,
          "fuel exhaustion returns HANZO_VM_ERR_OUT_OF_FUEL (8)");
    check(host.state_root(36963) == root_before_oof,
          "out-of-fuel block rolls back KV mutations atomically");

    auto req2 = Envelope::make(HANZO_VM_OP_VERIFY_BLOCK, 0, 36963, {2, 0x11, 0x22});
    auto resp2 = vm.call(host, req2);
    auto want_dig2 = req2.sha3_256();
    check(resp2.status == HANZO_VM_OK && resp2.envelope.payload.size() == 32 &&
              std::memcmp(resp2.envelope.payload.data(), want_dig2.data(), 32) == 0,
          "WASM host recovers cleanly after out-of-fuel rollback");

    struct Neg {
        const char*               name;
        std::vector<std::uint8_t> bytes;
        hanzo_vm_status_v1_t      want;
    };
    const Neg negs[] = {
        {"shared-memory", build_forbidden_wasm("", "", 0x03, {}, false, false), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"threads-atomic", build_forbidden_wasm("", "", 0x00, {0xFE, 0x03, 0x00}, false, false), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"relaxed-simd", build_forbidden_wasm("", "", 0x00, {0xFD, 0x80, 0x02}, false, false), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"wasi-clock", build_forbidden_wasm("wasi_snapshot_preview1", "clock_time_get", 0x00, {}, false, false), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"wasi-random", build_forbidden_wasm("wasi_snapshot_preview1", "random_get", 0x00, {}, false, false), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"wasi-fd-read", build_forbidden_wasm("wasi_snapshot_preview1", "fd_read", 0x00, {}, false, false), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"wasi-sock-recv", build_forbidden_wasm("wasi_snapshot_preview1", "sock_recv", 0x00, {}, false, false), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"float-op", build_forbidden_wasm("", "", 0x00, {0x43, 0, 0, 0, 0, 0x1A}, false, false), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"float-type", build_forbidden_wasm("", "", 0x00, {}, false, true), HANZO_VM_ERR_NON_DETERMINISTIC},
        {"missing-export", build_forbidden_wasm("", "", 0x00, {}, true, false), HANZO_VM_ERR_BAD_FRAME},
    };
    for (const auto& n : negs) {
        WasmVmHost bad_vm;
        const auto st = WasmVmHost::load(n.bytes, 0, bad_vm);
        check(st == n.want, std::string("reject ") + n.name);
    }
}

void test_cevm_inprocess_adapter() {
    std::printf("In-process cevm HVM1 adapter (build_block + verify_block -> execution_state_root)\n");
    const std::uint64_t kChainID = 31337;
    const std::string genesis_json =
        R"({"config":{"chainId":31337,"quasarTimestamp":253399622400,)"
        R"("feeConfig":{"gasLimit":8000000,"targetBlockRate":2,"minBaseFee":1,)"
        R"("targetGas":15000000,"baseFeeChangeDenominator":36,"minBlockGasCost":0,)"
        R"("maxBlockGasCost":1000000,"blockGasCostStep":200000}},)"
        R"("alloc":{"913e0e315432c446261dd1736c729d899c4a537a":{"balance":"0x10000000000000000"}},)"
        R"("timestamp":"0x1000","gasLimit":"0x7a1200","difficulty":"0x0","baseFeePerGas":"0x1"})";
    const std::vector<std::uint8_t> gen_bytes(genesis_json.begin(), genesis_json.end());

    // Two signed EIP-155 legacy transfers for chain 31337 (0.001 ETH each, 1 wei gas price).
    const std::vector<std::uint8_t> kTx0 = {
        0xf8, 0x66, 0x80, 0x01, 0x82, 0x52, 0x08, 0x94, 0x70, 0x99, 0x79, 0x70, 0xc5, 0x18, 0x12,
        0xdc, 0x3a, 0x01, 0x0c, 0x7d, 0x01, 0xb5, 0x0e, 0x0d, 0x17, 0xdc, 0x79, 0xc8, 0x87, 0x03,
        0x8d, 0x7e, 0xa4, 0xc6, 0x80, 0x00, 0x80, 0x82, 0xf4, 0xf6, 0xa0, 0x51, 0x59, 0x93, 0x06,
        0xac, 0xed, 0x09, 0x2e, 0xb4, 0x9d, 0xd3, 0x8d, 0x04, 0x32, 0x1a, 0xa9, 0xe8, 0xae, 0x9d,
        0xfb, 0x7a, 0x1b, 0xb1, 0x88, 0x93, 0x23, 0x9a, 0xa5, 0x33, 0xf9, 0x73, 0x06, 0x9e, 0xd5,
        0x45, 0x5a, 0x7b, 0x90, 0x1e, 0x5c, 0x21, 0x30, 0xad, 0x2a, 0x7c, 0xee, 0x4d, 0x79, 0xfc,
        0xaf, 0x34, 0x9f, 0x1b, 0xfe, 0x37, 0x17, 0x08, 0x36, 0x8a, 0x1d, 0xfb, 0x54, 0x31};
    const std::vector<std::uint8_t> kTx1 = {
        0xf8, 0x68, 0x01, 0x01, 0x82, 0x52, 0x08, 0x94, 0x70, 0x99, 0x79, 0x70, 0xc5, 0x18, 0x12,
        0xdc, 0x3a, 0x01, 0x0c, 0x7d, 0x01, 0xb5, 0x0e, 0x0d, 0x17, 0xdc, 0x79, 0xc8, 0x87, 0x03,
        0x8d, 0x7e, 0xa4, 0xc6, 0x80, 0x00, 0x80, 0x82, 0xf4, 0xf5, 0xa0, 0x7c, 0x70, 0x16, 0x35,
        0x15, 0xc0, 0xdc, 0x70, 0xc6, 0xe5, 0xfb, 0x89, 0x36, 0xc9, 0x76, 0x36, 0x97, 0x7d, 0x43,
        0xdc, 0x02, 0x05, 0x0d, 0x08, 0x14, 0xc5, 0x8c, 0xb6, 0x13, 0xa2, 0x91, 0xbe, 0xa0, 0x12,
        0x3f, 0x4b, 0x97, 0xf6, 0x8e, 0x18, 0xcb, 0x31, 0x0f, 0xac, 0xb1, 0xe5, 0x4c, 0x1b, 0x9e,
        0x4a, 0xaa, 0x63, 0xb3, 0x1f, 0x27, 0x01, 0xda, 0xe4, 0x20, 0xad, 0xad, 0xb3, 0x05, 0x77,
        0xe4};

    auto build_payload = [](std::uint64_t ts, const std::vector<std::uint8_t>& tx) {
        std::vector<std::uint8_t> p(8 + 4 + tx.size());
        for (int i = 0; i < 8; ++i) p[i] = static_cast<std::uint8_t>(ts >> (56 - 8 * i));
        const auto n = static_cast<std::uint32_t>(tx.size());
        p[8]  = static_cast<std::uint8_t>(n >> 24);
        p[9]  = static_cast<std::uint8_t>(n >> 16);
        p[10] = static_cast<std::uint8_t>(n >> 8);
        p[11] = static_cast<std::uint8_t>(n);
        std::memcpy(p.data() + 12, tx.data(), tx.size());
        return p;
    };

    // Wrong chainId in init envelope MUST return HANZO_VM_ERR_DOMAIN_MISMATCH (5).
    MemHost bad_host;
    NativeVmHost bad_vm;
    check(NativeVmHost::attach(&cevm_inprocess_entry, bad_host,
                               Envelope::make(HANZO_VM_OP_INIT, 0, 36963, gen_bytes), bad_vm) ==
              HANZO_VM_ERR_DOMAIN_MISMATCH,
          "cevm rejects mismatched evmChainId at init");

    // Initialize two independent in-process cevm instances (proposer & verifier).
    MemHost host_prop, host_ver;
    NativeVmHost proposer, verifier;
    auto init_env = Envelope::make(HANZO_VM_OP_INIT, 0, kChainID, gen_bytes);
    check(NativeVmHost::attach(&cevm_inprocess_entry, host_prop, init_env, proposer) == HANZO_VM_OK,
          "cevm proposer attached in-process");
    check(NativeVmHost::attach(&cevm_inprocess_entry, host_ver, init_env, verifier) == HANZO_VM_OK,
          "cevm verifier attached in-process");

    auto sr0_p = proposer.call(Envelope::make(HANZO_VM_OP_STATE_ROOT, 0, kChainID));
    auto sr0_v = verifier.call(Envelope::make(HANZO_VM_OP_STATE_ROOT, 0, kChainID));
    check(sr0_p.status == HANZO_VM_OK && sr0_v.status == HANZO_VM_OK &&
              sr0_p.envelope.payload.size() == 32 &&
              sr0_p.envelope.payload == sr0_v.envelope.payload,
          "cevm genesis execution_state_root matches across instances");

    // Proposer builds real EVM block 1 executing signed transfer TX0 via HANZO_VM_OP_BUILD_BLOCK.
    auto b1 = proposer.call(
        Envelope::make(HANZO_VM_OP_BUILD_BLOCK, kFlagCanonicalExec, kChainID, build_payload(0x1002, kTx0)));
    auto sr1_p = proposer.call(Envelope::make(HANZO_VM_OP_STATE_ROOT, 0, kChainID));
    check(b1.status == HANZO_VM_OK && !b1.envelope.payload.empty() &&
              sr1_p.status == HANZO_VM_OK && sr1_p.envelope.payload != sr0_p.envelope.payload,
          "cevm HANZO_VM_OP_BUILD_BLOCK executes TX0 and advances Ethereum MPT state_root");

    // Verifier executes block 1 independently via HANZO_VM_OP_VERIFY_BLOCK -> 32-byte execution_state_root.
    auto vb = verifier.call(
        Envelope::make(HANZO_VM_OP_VERIFY_BLOCK, kFlagCanonicalExec, kChainID, b1.envelope.payload));
    check(vb.status == HANZO_VM_OK && vb.envelope.payload.size() == 32 &&
              vb.envelope.payload == sr1_p.envelope.payload,
          "cevm HANZO_VM_OP_VERIFY_BLOCK returns exact 32-byte execution_state_root");

    // Proposer builds block 2 executing TX1; corrupt claimed stateRoot -> HANZO_VM_ERR_STATE_DIVERGENCE (6).
    auto b2 = proposer.call(
        Envelope::make(HANZO_VM_OP_BUILD_BLOCK, kFlagCanonicalExec, kChainID, build_payload(0x1004, kTx1)));
    check(b2.status == HANZO_VM_OK, "cevm builds block 2 with TX1");
    auto decoded_b2 = cevm::chain::Block::decode(b2.envelope.payload);
    decoded_b2.header.state_root.bytes[0] ^= 0xFF;
    auto blk2_bad = cevm::chain::Block::encode(decoded_b2.header, decoded_b2.txs);
    auto vb_bad = verifier.call_raw(
        Envelope::make(HANZO_VM_OP_VERIFY_BLOCK, kFlagCanonicalExec, kChainID, blk2_bad).encode());
    check(vb_bad.status == HANZO_VM_ERR_STATE_DIVERGENCE,
          "cevm returns HANZO_VM_ERR_STATE_DIVERGENCE (6) on mismatched stateRoot");

    // Non-deterministic flag bit 31 MUST return HANZO_VM_ERR_NON_DETERMINISTIC (16).
    auto nd = verifier.call_raw(
        Envelope::make(HANZO_VM_OP_VERIFY_BLOCK, kFlagNonDetGuard, kChainID, b1.envelope.payload).encode());
    check(nd.status == HANZO_VM_ERR_NON_DETERMINISTIC,
          "cevm rejects bit 31 flag with HANZO_VM_ERR_NON_DETERMINISTIC (16)");
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <path-to-libhanzo_vm_ref_v1>\n", argv[0]);
        return 2;
    }
    test_hip1484_vectors();
    test_native_dlopen_host(argv[1]);
    test_wasm_host();
    test_cevm_inprocess_adapter();
    if (g_fail != 0) {
        std::printf("\nFAILED: %d check(s)\n", g_fail);
        return 1;
    }
    std::printf("\nALL VM ABI v1 & WASM HOST CHECKS PASSED\n");
    return 0;
}

// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// vm_abi_v1.hpp — Joint HIP-1484 / LP-0180 / ZIP-0821 versioned VM C ABI
// (`hanzo_vm_abi_v1`), native shared-library (`dlopen`) host loader,
// deterministic WebAssembly Core 2.0 Subset host (`hanzo_vm_wasm_v1`), and
// in-process `cevm` HVM1 adapter (`verify_block -> execution_state_root`).

#pragma once

#include "lux/node/hanzo_vm_abi_v1.h"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lux::node::vm_abi {

using Bytes32 = std::array<std::uint8_t, 32>;

inline constexpr std::uint32_t kMagic                  = HANZO_VM_ABI_MAGIC;
inline constexpr std::uint16_t kAbiVersion             = HANZO_VM_ABI_VERSION;
inline constexpr std::size_t   kHeaderSize             = HANZO_VM_HEADER_SIZE;
inline constexpr std::uint32_t kFlagCanonicalExec      = HANZO_VM_FLAG_CANONICAL_EXEC;
inline constexpr std::uint32_t kFlagsKnownMask         = HANZO_VM_FLAGS_KNOWN_MASK;
inline constexpr std::uint32_t kFlagNonDetGuard        = HANZO_VM_FLAG_NON_DETERMINISTIC_GUARD;
inline constexpr std::uint64_t kDefaultMaxFuelPerBlock = HANZO_VM_WASM_DEFAULT_MAX_FUEL;
inline constexpr std::string_view kWasmImportModule    = "hanzo_vm_host_v1";

inline constexpr std::array<std::string_view, 9> kWasmRequiredExports = {
    "memory",
    "hanzo_vm_alloc",
    "hanzo_vm_free",
    "hanzo_vm_init",
    "hanzo_vm_verify_block",
    "hanzo_vm_build_block",
    "hanzo_vm_state_root",
    "hanzo_vm_snapshot_export",
    "hanzo_vm_snapshot_import",
};

struct Envelope {
    hanzo_vm_header_v1_t     header{};
    std::vector<std::uint8_t> payload;

    static Envelope make(hanzo_vm_opcode_v1_t op, std::uint32_t flags,
                         std::uint64_t evm_chain_id,
                         std::vector<std::uint8_t> payload_bytes = {});

    [[nodiscard]] std::array<std::uint8_t, kHeaderSize> encode_header() const noexcept;
    [[nodiscard]] std::vector<std::uint8_t> encode() const;
    [[nodiscard]] Bytes32 sha3_256() const noexcept;
};

struct DecodeResult {
    hanzo_vm_status_v1_t status = HANZO_VM_OK;
    Envelope             envelope;
    std::string          error;
};

[[nodiscard]] DecodeResult decode_envelope(std::span<const std::uint8_t> raw);

[[nodiscard]] Bytes32 sha3_256(std::span<const std::uint8_t> data) noexcept;

/// Canonical sorted-KV SHA3-256 state root (HIP-1484 Section 3.3 #2 & #4).
[[nodiscard]] Bytes32 compute_state_root(
    std::uint64_t evm_chain_id,
    const std::map<std::vector<std::uint8_t>, std::vector<std::uint8_t>>& kv);

/// HIP-1484 Section 3.2 `hanzo_vm_wasm_v1` manifest preimage & SHA3-256 digest.
[[nodiscard]] std::pair<std::vector<std::uint8_t>, Bytes32> compute_wasm_manifest(
    std::uint64_t max_fuel_per_block, const Bytes32& module_sha3_256);

// ── Host backend & transactional overlay ──────────────────────────────────

class HostBackend {
public:
    virtual ~HostBackend() = default;
    virtual std::optional<std::vector<std::uint8_t>> kv_get(std::span<const std::uint8_t> key) = 0;
    virtual void kv_put(std::span<const std::uint8_t> key, std::span<const std::uint8_t> val) = 0;
    virtual void kv_del(std::span<const std::uint8_t> key) = 0;
    virtual void emit_warp(std::span<const std::uint8_t> payload) = 0;
    virtual bool verify_mldsa65(std::span<const std::uint8_t> pk,
                                std::span<const std::uint8_t> msg,
                                std::span<const std::uint8_t> sig) const {
        return pk.size() == 1952 && sig.size() == 3309 && !msg.empty();
    }
};

class MemHost final : public HostBackend {
public:
    std::optional<std::vector<std::uint8_t>> kv_get(std::span<const std::uint8_t> key) override;
    void kv_put(std::span<const std::uint8_t> key, std::span<const std::uint8_t> val) override;
    void kv_del(std::span<const std::uint8_t> key) override;
    void emit_warp(std::span<const std::uint8_t> payload) override;

    [[nodiscard]] Bytes32 state_root(std::uint64_t evm_chain_id) const;
    [[nodiscard]] const std::map<std::vector<std::uint8_t>, std::vector<std::uint8_t>>& kv() const noexcept {
        return kv_;
    }

private:
    std::map<std::vector<std::uint8_t>, std::vector<std::uint8_t>> kv_;
    std::vector<std::vector<std::uint8_t>>                         warps_;
};

class TxOverlay {
public:
    explicit TxOverlay(HostBackend& base) noexcept : base_(base) {}

    std::optional<std::vector<std::uint8_t>> kv_get(std::span<const std::uint8_t> key) const;
    void kv_put(std::span<const std::uint8_t> key, std::span<const std::uint8_t> val);
    void kv_del(std::span<const std::uint8_t> key);
    void emit_warp(std::span<const std::uint8_t> payload);
    bool verify_mldsa65(std::span<const std::uint8_t> pk,
                        std::span<const std::uint8_t> msg,
                        std::span<const std::uint8_t> sig) const;
    void commit();

private:
    HostBackend&                                                   base_;
    std::map<std::vector<std::uint8_t>, std::vector<std::uint8_t>> puts_;
    std::set<std::vector<std::uint8_t>>                            dels_;
    std::vector<std::vector<std::uint8_t>>                         warps_;
};

// ── Native dlopen C99 ABI host loader ─────────────────────────────────────

struct CallResult {
    hanzo_vm_status_v1_t      status = HANZO_VM_OK;
    Envelope                  envelope;
    std::vector<std::uint8_t> raw;
    std::string               error;
};

class NativeVmHost {
public:
    NativeVmHost() = default;
    ~NativeVmHost();

    NativeVmHost(const NativeVmHost&) = delete;
    NativeVmHost& operator=(const NativeVmHost&) = delete;
    NativeVmHost(NativeVmHost&& other) noexcept;
    NativeVmHost& operator=(NativeVmHost&& other) noexcept;

    /// Load a shared library (.dylib/.so) exporting `hanzo_vm_abi_v1_entry`.
    static hanzo_vm_status_v1_t load(const std::string& lib_path,
                                     HostBackend& backend,
                                     const Envelope& init_env,
                                     NativeVmHost& out,
                                     std::string* err_out = nullptr);

    /// Attach directly to an in-process `hanzo_vm_abi_v1_entry_fn` without dlopen.
    static hanzo_vm_status_v1_t attach(hanzo_vm_abi_v1_entry_fn entry_fn,
                                       HostBackend& backend,
                                       const Envelope& init_env,
                                       NativeVmHost& out,
                                       std::string* err_out = nullptr);

    [[nodiscard]] CallResult call_raw(std::span<const std::uint8_t> raw_req) const;
    [[nodiscard]] CallResult call(const Envelope& req) const;

    void close() noexcept;

private:
    void*                      dl_handle_ = nullptr;
    void*                      vm_ctx_    = nullptr;
    const hanzo_vm_vtable_v1_t* vtable_   = nullptr;
    hanzo_vm_host_v1_t         host_{};
};

// ── Deterministic WASM Core 2.0 Subset VM host (hanzo_vm_wasm_v1) ─────────

struct WasmValidationInfo {
    Bytes32                   module_sha3_256{};
    std::vector<std::uint8_t> manifest_preimage;
    Bytes32                   manifest_sha3_256{};
    std::uint64_t             max_fuel_per_block = kDefaultMaxFuelPerBlock;
    std::size_t               imported_funcs     = 0;
    std::size_t               defined_funcs      = 0;
};

class WasmVmHost {
public:
    WasmVmHost();
    ~WasmVmHost();
    WasmVmHost(WasmVmHost&&) noexcept;
    WasmVmHost& operator=(WasmVmHost&&) noexcept;

    static hanzo_vm_status_v1_t load(std::span<const std::uint8_t> wasm_bytes,
                                     std::uint64_t max_fuel_per_block,
                                     WasmVmHost& out,
                                     std::string* err_out = nullptr);

    [[nodiscard]] const WasmValidationInfo& info() const noexcept;
    [[nodiscard]] std::uint64_t last_fuel_used() const noexcept;

    [[nodiscard]] CallResult call(HostBackend& backend, const Envelope& req);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ── In-process cevm HVM1 entry function (zero subprocesses) ───────────────

/// Direct in-process `hanzo_vm_abi_v1_entry_fn` backed by `cevm::chain::Chain`.
/// Use with `NativeVmHost::attach(&cevm_inprocess_entry, ...)`.
int32_t cevm_inprocess_entry(const hanzo_vm_host_v1_t* host,
                             hanzo_vm_buf_v1_t init_envelope,
                             void** out_vm_ctx,
                             const hanzo_vm_vtable_v1_t** out_vtable) noexcept;

}  // namespace lux::node::vm_abi

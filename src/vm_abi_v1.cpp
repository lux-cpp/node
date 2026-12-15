// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/vm_abi_v1.hpp"
#include "lux/node/keccak.hpp"

#include <chain.hpp>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <limits>
#include <stdexcept>

namespace lux::node::vm_abi {

namespace {

inline void put_be32(std::uint8_t* out, std::uint32_t v) noexcept {
    out[0] = static_cast<std::uint8_t>(v >> 24);
    out[1] = static_cast<std::uint8_t>(v >> 16);
    out[2] = static_cast<std::uint8_t>(v >> 8);
    out[3] = static_cast<std::uint8_t>(v);
}

inline void put_be64(std::uint8_t* out, std::uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        out[i] = static_cast<std::uint8_t>(v >> (56 - 8 * i));
    }
}

inline std::uint32_t get_le32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline void put_le32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
    p[2] = static_cast<std::uint8_t>(v >> 16);
    p[3] = static_cast<std::uint8_t>(v >> 24);
}

// ── C ABI host callback trampolines ───────────────────────────────────────

int32_t cpp_host_kv_get(void* ctx, hanzo_vm_buf_v1_t key, hanzo_vm_buf_v1_t* out) noexcept {
    if (!ctx || !out) return HANZO_VM_ERR_BAD_FRAME;
    out->ptr = nullptr;
    out->len = 0;
    try {
        auto* backend = static_cast<HostBackend*>(ctx);
        std::span<const std::uint8_t> ks(key.ptr, key.ptr ? key.len : 0);
        auto val = backend->kv_get(ks);
        if (!val.has_value()) return HANZO_VM_OK;
        if (!val->empty()) {
            auto* mem = static_cast<std::uint8_t*>(std::malloc(val->size()));
            if (!mem) return HANZO_VM_ERR_BAD_FRAME;
            std::memcpy(mem, val->data(), val->size());
            out->ptr = mem;
            out->len = static_cast<std::uint32_t>(val->size());
        }
        return HANZO_VM_OK;
    } catch (...) {
        return HANZO_VM_ERR_BAD_FRAME;
    }
}

int32_t cpp_host_kv_put(void* ctx, hanzo_vm_buf_v1_t key, hanzo_vm_buf_v1_t val) noexcept {
    if (!ctx) return HANZO_VM_ERR_BAD_FRAME;
    try {
        auto* backend = static_cast<HostBackend*>(ctx);
        backend->kv_put(
            std::span<const std::uint8_t>(key.ptr, key.ptr ? key.len : 0),
            std::span<const std::uint8_t>(val.ptr, val.ptr ? val.len : 0));
        return HANZO_VM_OK;
    } catch (...) {
        return HANZO_VM_ERR_BAD_FRAME;
    }
}

int32_t cpp_host_kv_del(void* ctx, hanzo_vm_buf_v1_t key) noexcept {
    if (!ctx) return HANZO_VM_ERR_BAD_FRAME;
    try {
        auto* backend = static_cast<HostBackend*>(ctx);
        backend->kv_del(std::span<const std::uint8_t>(key.ptr, key.ptr ? key.len : 0));
        return HANZO_VM_OK;
    } catch (...) {
        return HANZO_VM_ERR_BAD_FRAME;
    }
}

int32_t cpp_host_emit_warp(void* ctx, hanzo_vm_buf_v1_t payload) noexcept {
    if (!ctx) return HANZO_VM_ERR_BAD_FRAME;
    try {
        auto* backend = static_cast<HostBackend*>(ctx);
        backend->emit_warp(std::span<const std::uint8_t>(payload.ptr, payload.ptr ? payload.len : 0));
        return HANZO_VM_OK;
    } catch (...) {
        return HANZO_VM_ERR_BAD_FRAME;
    }
}

void cpp_host_free_buf(void* /*ctx*/, hanzo_vm_buf_v1_t buf) noexcept {
    std::free(const_cast<std::uint8_t*>(buf.ptr));
}

hanzo_vm_host_v1_t make_c_host(HostBackend& backend) noexcept {
    hanzo_vm_host_v1_t h{};
    h.abi_version   = HANZO_VM_ABI_VERSION;
    h.ctx           = &backend;
    h.kv_get        = cpp_host_kv_get;
    h.kv_put        = cpp_host_kv_put;
    h.kv_del        = cpp_host_kv_del;
    h.emit_warp     = cpp_host_emit_warp;
    h.free_host_buf = cpp_host_free_buf;
    return h;
}

}  // namespace

// ── Envelope & SHA3-256 helpers ───────────────────────────────────────────

Bytes32 sha3_256(std::span<const std::uint8_t> data) noexcept {
    Bytes32 out{};
    lux::node::keccak::sha3_256(data, out);
    return out;
}

Envelope Envelope::make(hanzo_vm_opcode_v1_t op, std::uint32_t flags,
                        std::uint64_t evm_chain_id,
                        std::vector<std::uint8_t> payload_bytes) {
    Envelope e;
    e.header.magic        = kMagic;
    e.header.abi_version  = kAbiVersion;
    e.header.opcode       = static_cast<std::uint16_t>(op);
    e.header.flags        = flags;
    e.header.evm_chain_id = evm_chain_id;
    e.header.payload_len  = static_cast<std::uint32_t>(payload_bytes.size());
    e.payload             = std::move(payload_bytes);
    return e;
}

std::array<std::uint8_t, kHeaderSize> Envelope::encode_header() const noexcept {
    std::array<std::uint8_t, kHeaderSize> out{};
    hanzo_vm_header_v1_t h = header;
    if (h.magic == 0) h.magic = kMagic;
    if (h.abi_version == 0) h.abi_version = kAbiVersion;
    h.payload_len = static_cast<std::uint32_t>(payload.size());
    hanzo_vm_encode_header_v1(&h, out.data());
    return out;
}

std::vector<std::uint8_t> Envelope::encode() const {
    auto hdr = encode_header();
    std::vector<std::uint8_t> out(kHeaderSize + payload.size());
    std::memcpy(out.data(), hdr.data(), kHeaderSize);
    if (!payload.empty()) {
        std::memcpy(out.data() + kHeaderSize, payload.data(), payload.size());
    }
    return out;
}

Bytes32 Envelope::sha3_256() const noexcept {
    auto raw = encode();
    return vm_abi::sha3_256(raw);
}

DecodeResult decode_envelope(std::span<const std::uint8_t> raw) {
    DecodeResult r;
    hanzo_vm_header_v1_t hdr{};
    const int32_t rc = hanzo_vm_decode_header_v1(
        raw.data(), static_cast<std::uint32_t>(raw.size()), &hdr);
    if (rc != HANZO_VM_OK) {
        r.status = static_cast<hanzo_vm_status_v1_t>(rc);
        r.error  = "invalid HVM1 envelope header";
        return r;
    }
    r.status          = HANZO_VM_OK;
    r.envelope.header = hdr;
    r.envelope.payload.assign(raw.begin() + kHeaderSize, raw.end());
    return r;
}

Bytes32 compute_state_root(
    std::uint64_t evm_chain_id,
    const std::map<std::vector<std::uint8_t>, std::vector<std::uint8_t>>& kv) {
    static constexpr char kDomain[] = "hanzo/vm-state-root/v1";
    lux::node::keccak::Sponge sp(0x06, 136);
    sp.absorb(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(kDomain), sizeof(kDomain)));
    std::uint8_t u64[8];
    put_be64(u64, evm_chain_id);
    sp.absorb(u64);
    std::uint8_t u32[4];
    put_be32(u32, static_cast<std::uint32_t>(kv.size()));
    sp.absorb(u32);
    for (const auto& [k, v] : kv) {
        put_be32(u32, static_cast<std::uint32_t>(k.size()));
        sp.absorb(u32);
        sp.absorb(k);
        put_be32(u32, static_cast<std::uint32_t>(v.size()));
        sp.absorb(u32);
        sp.absorb(v);
    }
    Bytes32 out{};
    sp.squeeze(out);
    return out;
}

std::pair<std::vector<std::uint8_t>, Bytes32> compute_wasm_manifest(
    std::uint64_t max_fuel_per_block, const Bytes32& module_sha3_256) {
    static constexpr char kPrefix[] = "hanzo/vm-wasm-manifest/v1";
    std::vector<std::uint8_t> pre;
    pre.insert(pre.end(),
               reinterpret_cast<const std::uint8_t*>(kPrefix),
               reinterpret_cast<const std::uint8_t*>(kPrefix) + sizeof(kPrefix));
    std::uint8_t u64[8];
    put_be64(u64, max_fuel_per_block);
    pre.insert(pre.end(), u64, u64 + 8);
    pre.insert(pre.end(), module_sha3_256.begin(), module_sha3_256.end());
    for (std::size_t i = 0; i < kWasmRequiredExports.size(); ++i) {
        const auto name = kWasmRequiredExports[i];
        pre.insert(pre.end(), name.begin(), name.end());
        if (i + 1 < kWasmRequiredExports.size()) {
            pre.push_back(0);
        }
    }
    return {pre, sha3_256(pre)};
}

// ── MemHost & TxOverlay ───────────────────────────────────────────────────

std::optional<std::vector<std::uint8_t>> MemHost::kv_get(std::span<const std::uint8_t> key) {
    std::vector<std::uint8_t> k(key.begin(), key.end());
    auto it = kv_.find(k);
    if (it == kv_.end()) return std::nullopt;
    return it->second;
}

void MemHost::kv_put(std::span<const std::uint8_t> key, std::span<const std::uint8_t> val) {
    kv_[std::vector<std::uint8_t>(key.begin(), key.end())] =
        std::vector<std::uint8_t>(val.begin(), val.end());
}

void MemHost::kv_del(std::span<const std::uint8_t> key) {
    kv_.erase(std::vector<std::uint8_t>(key.begin(), key.end()));
}

void MemHost::emit_warp(std::span<const std::uint8_t> payload) {
    warps_.emplace_back(payload.begin(), payload.end());
}

Bytes32 MemHost::state_root(std::uint64_t evm_chain_id) const {
    return compute_state_root(evm_chain_id, kv_);
}

std::optional<std::vector<std::uint8_t>> TxOverlay::kv_get(std::span<const std::uint8_t> key) const {
    std::vector<std::uint8_t> k(key.begin(), key.end());
    if (dels_.contains(k)) return std::nullopt;
    if (auto it = puts_.find(k); it != puts_.end()) return it->second;
    return base_.kv_get(key);
}

void TxOverlay::kv_put(std::span<const std::uint8_t> key, std::span<const std::uint8_t> val) {
    std::vector<std::uint8_t> k(key.begin(), key.end());
    dels_.erase(k);
    puts_[std::move(k)] = std::vector<std::uint8_t>(val.begin(), val.end());
}

void TxOverlay::kv_del(std::span<const std::uint8_t> key) {
    std::vector<std::uint8_t> k(key.begin(), key.end());
    puts_.erase(k);
    dels_.insert(std::move(k));
}

void TxOverlay::emit_warp(std::span<const std::uint8_t> payload) {
    warps_.emplace_back(payload.begin(), payload.end());
}

bool TxOverlay::verify_mldsa65(std::span<const std::uint8_t> pk,
                               std::span<const std::uint8_t> msg,
                               std::span<const std::uint8_t> sig) const {
    return base_.verify_mldsa65(pk, msg, sig);
}

void TxOverlay::commit() {
    for (const auto& k : dels_) base_.kv_del(k);
    for (const auto& [k, v] : puts_) base_.kv_put(k, v);
    for (const auto& w : warps_) base_.emit_warp(w);
}

// ── NativeVmHost (dlopen + in-process attach) ─────────────────────────────

NativeVmHost::~NativeVmHost() { close(); }

NativeVmHost::NativeVmHost(NativeVmHost&& other) noexcept
    : dl_handle_(other.dl_handle_),
      vm_ctx_(other.vm_ctx_),
      vtable_(other.vtable_),
      host_(other.host_) {
    other.dl_handle_ = nullptr;
    other.vm_ctx_    = nullptr;
    other.vtable_    = nullptr;
}

NativeVmHost& NativeVmHost::operator=(NativeVmHost&& other) noexcept {
    if (this != &other) {
        close();
        dl_handle_       = other.dl_handle_;
        vm_ctx_          = other.vm_ctx_;
        vtable_          = other.vtable_;
        host_            = other.host_;
        other.dl_handle_ = nullptr;
        other.vm_ctx_    = nullptr;
        other.vtable_    = nullptr;
    }
    return *this;
}

void NativeVmHost::close() noexcept {
    if (vtable_ && vtable_->destroy && vm_ctx_) {
        vtable_->destroy(vm_ctx_);
    }
    vm_ctx_ = nullptr;
    vtable_ = nullptr;
    if (dl_handle_) {
        ::dlclose(dl_handle_);
        dl_handle_ = nullptr;
    }
}

hanzo_vm_status_v1_t NativeVmHost::attach(hanzo_vm_abi_v1_entry_fn entry_fn,
                                          HostBackend& backend,
                                          const Envelope& init_env,
                                          NativeVmHost& out,
                                          std::string* err_out) {
    out.close();
    if (!entry_fn) {
        if (err_out) *err_out = "null entry function";
        return HANZO_VM_ERR_BAD_FRAME;
    }
    const auto raw_init = init_env.encode();
    auto dec = decode_envelope(raw_init);
    if (dec.status != HANZO_VM_OK) {
        if (err_out) *err_out = dec.error;
        return dec.status;
    }
    out.host_ = make_c_host(backend);
    hanzo_vm_buf_v1_t init_buf{raw_init.data(), static_cast<std::uint32_t>(raw_init.size())};
    void* ctx = nullptr;
    const hanzo_vm_vtable_v1_t* vt = nullptr;
    const int32_t rc = entry_fn(&out.host_, init_buf, &ctx, &vt);
    if (rc != HANZO_VM_OK) {
        if (err_out) *err_out = "hanzo_vm_abi_v1_entry failed";
        return static_cast<hanzo_vm_status_v1_t>(rc);
    }
    if (!vt || vt->magic != kMagic) {
        if (vt && vt->destroy && ctx) vt->destroy(ctx);
        if (err_out) *err_out = "invalid vtable magic";
        return HANZO_VM_ERR_INVALID_MAGIC;
    }
    if (vt->abi_version != kAbiVersion) {
        if (vt->destroy && ctx) vt->destroy(ctx);
        if (err_out) *err_out = "unsupported vtable version";
        return HANZO_VM_ERR_UNSUPPORTED_VER;
    }
    out.vm_ctx_ = ctx;
    out.vtable_ = vt;
    return HANZO_VM_OK;
}

hanzo_vm_status_v1_t NativeVmHost::load(const std::string& lib_path,
                                        HostBackend& backend,
                                        const Envelope& init_env,
                                        NativeVmHost& out,
                                        std::string* err_out) {
    out.close();
    void* handle = ::dlopen(lib_path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        if (err_out) {
            const char* e = ::dlerror();
            *err_out = e ? e : "dlopen failed";
        }
        return HANZO_VM_ERR_BAD_FRAME;
    }
    ::dlerror();
    void* sym = ::dlsym(handle, "hanzo_vm_abi_v1_entry");
    if (!sym) {
        if (err_out) *err_out = "symbol hanzo_vm_abi_v1_entry not found";
        ::dlclose(handle);
        return HANZO_VM_ERR_BAD_FRAME;
    }
    auto entry_fn = reinterpret_cast<hanzo_vm_abi_v1_entry_fn>(sym);
    const auto st = attach(entry_fn, backend, init_env, out, err_out);
    if (st != HANZO_VM_OK) {
        ::dlclose(handle);
        return st;
    }
    out.dl_handle_ = handle;
    return HANZO_VM_OK;
}

CallResult NativeVmHost::call_raw(std::span<const std::uint8_t> raw_req) const {
    CallResult r;
    if (!vtable_ || !vm_ctx_) {
        r.status = HANZO_VM_ERR_BAD_FRAME;
        r.error  = "native vm not initialized";
        return r;
    }
    hanzo_vm_buf_v1_t req{raw_req.data(), static_cast<std::uint32_t>(raw_req.size())};
    hanzo_vm_buf_v1_t resp{nullptr, 0};
    const int32_t rc = vtable_->call(vm_ctx_, &host_, req, &resp);
    if (resp.ptr) {
        r.raw.assign(resp.ptr, resp.ptr + resp.len);
        if (vtable_->free_buf) vtable_->free_buf(vm_ctx_, resp);
    }
    r.status = static_cast<hanzo_vm_status_v1_t>(rc);
    return r;
}

CallResult NativeVmHost::call(const Envelope& req) const {
    auto r = call_raw(req.encode());
    if (r.status != HANZO_VM_OK) return r;
    auto dec = decode_envelope(r.raw);
    r.status   = dec.status;
    r.envelope = std::move(dec.envelope);
    r.error    = std::move(dec.error);
    return r;
}

// ── Deterministic WASM Core 2.0 Subset VM host (hanzo_vm_wasm_v1) ─────────

namespace {

bool is_allowed_host_func(std::string_view name) noexcept {
    return name == "kv_get" || name == "kv_put" || name == "kv_del" ||
           name == "sha3_256" || name == "verify_mldsa65" || name == "emit_warp";
}

bool is_forbidden_wasi_func(std::string_view name) noexcept {
    return name == "wasi_clock_time_get" || name == "clock_time_get" ||
           name == "wasi_random_get" || name == "random_get" ||
           name == "wasi_fd_read" || name == "fd_read" ||
           name == "wasi_sock_recv" || name == "sock_recv";
}

bool is_float_opcode(std::uint8_t op) noexcept {
    return (op == 0x2A || op == 0x2B) || (op == 0x38 || op == 0x39) ||
           (op == 0x43 || op == 0x44) || (op >= 0x5B && op <= 0x66) ||
           (op >= 0x8B && op <= 0xA6) || (op >= 0xA8 && op <= 0xBB) ||
           (op >= 0xBD && op <= 0xBF);
}

struct WasmReader {
    const std::uint8_t* b = nullptr;
    std::size_t len = 0;
    std::size_t pos = 0;

    bool read_byte(std::uint8_t& out) noexcept {
        if (pos >= len) return false;
        out = b[pos++];
        return true;
    }

    bool read_u32(std::uint32_t& out) noexcept {
        std::uint32_t res = 0;
        unsigned shift = 0;
        while (true) {
            std::uint8_t byte = 0;
            if (!read_byte(byte)) return false;
            res |= static_cast<std::uint32_t>(byte & 0x7Fu) << shift;
            if ((byte & 0x80u) == 0) {
                out = res;
                return true;
            }
            shift += 7;
            if (shift >= 35) return false;
        }
    }

    bool read_s32(std::int32_t& out) noexcept {
        std::int32_t res = 0;
        unsigned shift = 0;
        std::uint8_t byte = 0;
        while (true) {
            if (!read_byte(byte)) return false;
            res |= static_cast<std::int32_t>(byte & 0x7Fu) << shift;
            shift += 7;
            if ((byte & 0x80u) == 0) break;
            if (shift >= 35) return false;
        }
        if (shift < 32 && (byte & 0x40u) != 0) {
            res |= static_cast<std::int32_t>(~0u << shift);
        }
        out = res;
        return true;
    }

    bool read_s64(std::int64_t& out) noexcept {
        std::int64_t res = 0;
        unsigned shift = 0;
        std::uint8_t byte = 0;
        while (true) {
            if (!read_byte(byte)) return false;
            res |= static_cast<std::int64_t>(byte & 0x7Fu) << shift;
            shift += 7;
            if ((byte & 0x80u) == 0) break;
            if (shift >= 70) return false;
        }
        if (shift < 64 && (byte & 0x40u) != 0) {
            res |= static_cast<std::int64_t>(~0ULL << shift);
        }
        out = res;
        return true;
    }

    bool read_name(std::string& out) {
        std::uint32_t n = 0;
        if (!read_u32(n) || pos + n > len) return false;
        out.assign(reinterpret_cast<const char*>(b + pos), n);
        pos += n;
        return true;
    }
};

struct WasmFuncType {
    std::vector<std::uint8_t> params;
    std::vector<std::uint8_t> results;
};

struct WasmImportFunc {
    std::string   name;
    std::uint32_t type_idx = 0;
};

struct WasmDefinedFunc {
    std::uint32_t             type_idx = 0;
    std::vector<std::uint8_t> locals;
    std::vector<std::uint8_t> body;
};

struct WasmGlobalDef {
    bool         mutable_flag = false;
    std::int64_t init         = 0;
};

struct WasmDataSeg {
    std::size_t               offset = 0;
    std::vector<std::uint8_t> bytes;
};

hanzo_vm_status_v1_t reject_float_vt(std::uint8_t vt, std::string* err) {
    if (vt == 0x7D || vt == 0x7C) {
        if (err) *err = "forbidden unsealed-nan-float-ops value type";
        return HANZO_VM_ERR_NON_DETERMINISTIC;
    }
    return HANZO_VM_OK;
}

hanzo_vm_status_v1_t read_valtypes(WasmReader& r, std::vector<std::uint8_t>& out, std::string* err) {
    std::uint32_t n = 0;
    if (!r.read_u32(n)) return HANZO_VM_ERR_BAD_FRAME;
    out.clear();
    out.reserve(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        std::uint8_t vt = 0;
        if (!r.read_byte(vt)) return HANZO_VM_ERR_BAD_FRAME;
        auto st = reject_float_vt(vt, err);
        if (st != HANZO_VM_OK) return st;
        out.push_back(vt);
    }
    return HANZO_VM_OK;
}

hanzo_vm_status_v1_t check_limits(WasmReader& r, bool is_memory, std::uint32_t& min_out, std::string* err) {
    std::uint8_t flags = 0;
    if (!r.read_byte(flags)) return HANZO_VM_ERR_BAD_FRAME;
    if (is_memory && (flags & 0x02u) != 0) {
        if (err) *err = "forbidden shared-memory / threads memory flag";
        return HANZO_VM_ERR_NON_DETERMINISTIC;
    }
    if (!r.read_u32(min_out)) return HANZO_VM_ERR_BAD_FRAME;
    if ((flags & 0x01u) != 0) {
        std::uint32_t mx = 0;
        if (!r.read_u32(mx)) return HANZO_VM_ERR_BAD_FRAME;
    }
    return HANZO_VM_OK;
}

hanzo_vm_status_v1_t scan_expr(WasmReader& r, std::string* err) {
    std::size_t depth = 1;
    while (depth > 0) {
        std::uint8_t op = 0;
        if (!r.read_byte(op)) return HANZO_VM_ERR_BAD_FRAME;
        if (is_float_opcode(op)) {
            if (err) *err = "forbidden unsealed-nan-float-ops instruction";
            return HANZO_VM_ERR_NON_DETERMINISTIC;
        }
        switch (op) {
        case 0x00: case 0x01: case 0x05: case 0x0F: case 0x1A: case 0x1B:
            break;
        case 0x02: case 0x03: case 0x04: {
            std::uint8_t bt = 0;
            if (!r.read_byte(bt)) return HANZO_VM_ERR_BAD_FRAME;
            auto st = reject_float_vt(bt, err);
            if (st != HANZO_VM_OK) return st;
            if (bt != 0x40 && bt != 0x7F && bt != 0x7E && bt != 0x7B && bt != 0x70 && bt != 0x6F) {
                r.pos--;
                std::int64_t ti = 0;
                if (!r.read_s64(ti)) return HANZO_VM_ERR_BAD_FRAME;
            }
            depth++;
            break;
        }
        case 0x0B:
            depth--;
            break;
        case 0x0C: case 0x0D: case 0x10:
        case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: case 0x26:
        case 0xD2: {
            std::uint32_t tmp = 0;
            if (!r.read_u32(tmp)) return HANZO_VM_ERR_BAD_FRAME;
            break;
        }
        case 0x0E: {
            std::uint32_t cnt = 0;
            if (!r.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i <= cnt; ++i) {
                std::uint32_t t = 0;
                if (!r.read_u32(t)) return HANZO_VM_ERR_BAD_FRAME;
            }
            break;
        }
        case 0x11: {
            std::uint32_t a = 0, b = 0;
            if (!r.read_u32(a) || !r.read_u32(b)) return HANZO_VM_ERR_BAD_FRAME;
            break;
        }
        case 0x1C: {
            std::vector<std::uint8_t> tmp;
            auto st = read_valtypes(r, tmp, err);
            if (st != HANZO_VM_OK) return st;
            break;
        }
        case 0x28: case 0x29: case 0x2C: case 0x2D: case 0x2E: case 0x2F:
        case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35:
        case 0x36: case 0x37: case 0x3A: case 0x3B: case 0x3C: case 0x3D: case 0x3E: {
            std::uint32_t a = 0, o = 0;
            if (!r.read_u32(a) || !r.read_u32(o)) return HANZO_VM_ERR_BAD_FRAME;
            break;
        }
        case 0x3F: case 0x40: case 0xD0: {
            std::uint8_t tmp = 0;
            if (!r.read_byte(tmp)) return HANZO_VM_ERR_BAD_FRAME;
            break;
        }
        case 0x41: {
            std::int32_t v = 0;
            if (!r.read_s32(v)) return HANZO_VM_ERR_BAD_FRAME;
            break;
        }
        case 0x42: {
            std::int64_t v = 0;
            if (!r.read_s64(v)) return HANZO_VM_ERR_BAD_FRAME;
            break;
        }
        case 0xFC: {
            std::uint32_t sub = 0;
            if (!r.read_u32(sub)) return HANZO_VM_ERR_BAD_FRAME;
            if (sub <= 7) {
                if (err) *err = "forbidden unsealed-nan-float-ops trunc_sat";
                return HANZO_VM_ERR_NON_DETERMINISTIC;
            }
            if (sub == 8 || sub == 10 || sub == 12 || sub == 14) {
                std::uint32_t a = 0, b = 0;
                if (!r.read_u32(a) || !r.read_u32(b)) return HANZO_VM_ERR_BAD_FRAME;
            } else if (sub == 9 || sub == 11 || sub == 13 || (sub >= 15 && sub <= 17)) {
                std::uint32_t a = 0;
                if (!r.read_u32(a)) return HANZO_VM_ERR_BAD_FRAME;
            }
            break;
        }
        case 0xFD: {
            std::uint32_t sub = 0;
            if (!r.read_u32(sub)) return HANZO_VM_ERR_BAD_FRAME;
            if (err) {
                *err = (sub >= 0x100) ? "forbidden relaxed-simd instruction"
                                      : "SIMD instruction disallowed in strict integer subset";
            }
            return HANZO_VM_ERR_NON_DETERMINISTIC;
        }
        case 0xFE:
            if (err) *err = "forbidden threads/atomic instruction prefix 0xFE";
            return HANZO_VM_ERR_NON_DETERMINISTIC;
        default:
            break;
        }
    }
    return HANZO_VM_OK;
}

bool eval_const_expr(const std::uint8_t* data, std::size_t len, std::int64_t& out) noexcept {
    WasmReader r{data, len, 0};
    std::uint8_t op = 0;
    if (!r.read_byte(op)) return false;
    if (op == 0x41) {
        std::int32_t v = 0;
        if (!r.read_s32(v)) return false;
        out = v;
        return true;
    }
    if (op == 0x42) {
        return r.read_s64(out);
    }
    return false;
}

enum class FrameKind { Function, Block, Loop, If };
struct CtrlFrame {
    FrameKind   kind;
    std::size_t start_pc;
    std::size_t end_pc;
};

}  // namespace

struct WasmVmHost::Impl {
    std::vector<WasmFuncType>                    types;
    std::vector<WasmImportFunc>                  imports;
    std::vector<WasmDefinedFunc>                 funcs;
    std::size_t                                  initial_mem_pages = 1;
    std::vector<WasmGlobalDef>                   global_defs;
    std::map<std::string, std::pair<std::uint8_t, std::uint32_t>> exports;
    std::vector<WasmDataSeg>                     data_segs;
    WasmValidationInfo                           info;

    std::vector<std::uint8_t> memory;
    std::vector<std::int64_t> globals;
    std::uint64_t             last_fuel_used = 0;

    void reset_instance() {
        memory.assign(std::max<std::size_t>(1, initial_mem_pages) * 65536, 0);
        for (const auto& seg : data_segs) {
            if (seg.offset + seg.bytes.size() <= memory.size()) {
                std::memcpy(memory.data() + seg.offset, seg.bytes.data(), seg.bytes.size());
            }
        }
        globals.clear();
        for (const auto& g : global_defs) globals.push_back(g.init);
    }

    hanzo_vm_status_v1_t exec_host_import(std::size_t imp_idx,
                                          const std::vector<std::int64_t>& args,
                                          TxOverlay& overlay,
                                          std::vector<std::int64_t>& rets) {
        const auto& name = imports[imp_idx].name;
        if (name == "kv_get") {
            const auto kp = static_cast<std::size_t>(static_cast<std::uint32_t>(args[0]));
            const auto kl = static_cast<std::size_t>(static_cast<std::uint32_t>(args[1]));
            const auto op = static_cast<std::size_t>(static_cast<std::uint32_t>(args[2]));
            const auto oc = static_cast<std::size_t>(static_cast<std::uint32_t>(args[3]));
            if (kp + kl > memory.size() || op + oc > memory.size()) {
                rets = {-2};
                return HANZO_VM_OK;
            }
            auto v = overlay.kv_get(std::span<const std::uint8_t>(memory.data() + kp, kl));
            if (!v.has_value()) {
                rets = {-1};
                return HANZO_VM_OK;
            }
            if (v->size() > oc) {
                rets = {-3};
                return HANZO_VM_OK;
            }
            std::memcpy(memory.data() + op, v->data(), v->size());
            rets = {static_cast<std::int64_t>(v->size())};
            return HANZO_VM_OK;
        }
        if (name == "kv_put") {
            const auto kp = static_cast<std::size_t>(static_cast<std::uint32_t>(args[0]));
            const auto kl = static_cast<std::size_t>(static_cast<std::uint32_t>(args[1]));
            const auto vp = static_cast<std::size_t>(static_cast<std::uint32_t>(args[2]));
            const auto vl = static_cast<std::size_t>(static_cast<std::uint32_t>(args[3]));
            if (kp + kl > memory.size() || vp + vl > memory.size()) {
                rets = {HANZO_VM_ERR_BAD_FRAME};
                return HANZO_VM_OK;
            }
            overlay.kv_put(std::span<const std::uint8_t>(memory.data() + kp, kl),
                           std::span<const std::uint8_t>(memory.data() + vp, vl));
            rets = {HANZO_VM_OK};
            return HANZO_VM_OK;
        }
        if (name == "kv_del") {
            const auto kp = static_cast<std::size_t>(static_cast<std::uint32_t>(args[0]));
            const auto kl = static_cast<std::size_t>(static_cast<std::uint32_t>(args[1]));
            if (kp + kl > memory.size()) {
                rets = {HANZO_VM_ERR_BAD_FRAME};
                return HANZO_VM_OK;
            }
            overlay.kv_del(std::span<const std::uint8_t>(memory.data() + kp, kl));
            rets = {HANZO_VM_OK};
            return HANZO_VM_OK;
        }
        if (name == "sha3_256") {
            const auto dp = static_cast<std::size_t>(static_cast<std::uint32_t>(args[0]));
            const auto dl = static_cast<std::size_t>(static_cast<std::uint32_t>(args[1]));
            const auto op = static_cast<std::size_t>(static_cast<std::uint32_t>(args[2]));
            if (dp + dl > memory.size() || op + 32 > memory.size()) {
                rets = {HANZO_VM_ERR_BAD_FRAME};
                return HANZO_VM_OK;
            }
            const auto sum = vm_abi::sha3_256(std::span<const std::uint8_t>(memory.data() + dp, dl));
            std::memcpy(memory.data() + op, sum.data(), 32);
            rets = {HANZO_VM_OK};
            return HANZO_VM_OK;
        }
        if (name == "verify_mldsa65") {
            const auto pkp = static_cast<std::size_t>(static_cast<std::uint32_t>(args[0]));
            const auto pkl = static_cast<std::size_t>(static_cast<std::uint32_t>(args[1]));
            const auto mp  = static_cast<std::size_t>(static_cast<std::uint32_t>(args[2]));
            const auto ml  = static_cast<std::size_t>(static_cast<std::uint32_t>(args[3]));
            const auto sp  = static_cast<std::size_t>(static_cast<std::uint32_t>(args[4]));
            const auto sl  = static_cast<std::size_t>(static_cast<std::uint32_t>(args[5]));
            if (pkp + pkl > memory.size() || mp + ml > memory.size() || sp + sl > memory.size()) {
                rets = {0};
                return HANZO_VM_OK;
            }
            const bool ok = overlay.verify_mldsa65(
                std::span<const std::uint8_t>(memory.data() + pkp, pkl),
                std::span<const std::uint8_t>(memory.data() + mp, ml),
                std::span<const std::uint8_t>(memory.data() + sp, sl));
            rets = {ok ? 1 : 0};
            return HANZO_VM_OK;
        }
        if (name == "emit_warp") {
            const auto pp = static_cast<std::size_t>(static_cast<std::uint32_t>(args[0]));
            const auto pl = static_cast<std::size_t>(static_cast<std::uint32_t>(args[1]));
            if (pp + pl > memory.size()) {
                rets = {HANZO_VM_ERR_BAD_FRAME};
                return HANZO_VM_OK;
            }
            overlay.emit_warp(std::span<const std::uint8_t>(memory.data() + pp, pl));
            rets = {HANZO_VM_OK};
            return HANZO_VM_OK;
        }
        return HANZO_VM_ERR_NON_DETERMINISTIC;
    }

    hanzo_vm_status_v1_t exec_func(std::uint32_t func_idx,
                                   const std::vector<std::int64_t>& args,
                                   TxOverlay& overlay,
                                   std::uint64_t& fuel_used,
                                   std::uint64_t max_fuel,
                                   std::vector<std::int64_t>& rets) {
        rets.clear();
        if (func_idx < imports.size()) {
            return exec_host_import(func_idx, args, overlay, rets);
        }
        const std::size_t def_idx = func_idx - imports.size();
        if (def_idx >= funcs.size()) return HANZO_VM_ERR_BAD_FRAME;
        const auto& def   = funcs[def_idx];
        const auto& ftype = types[def.type_idx];
        const auto& body  = def.body;

        // Precompute branch targets for block/loop/if/else/end.
        std::map<std::size_t, std::size_t> end_of, else_of;
        {
            std::vector<std::size_t> open;
            WasmReader r{body.data(), body.size(), 0};
            while (r.pos < r.len) {
                const std::size_t op_pc = r.pos;
                std::uint8_t op = 0;
                if (!r.read_byte(op)) break;
                if (op == 0x02 || op == 0x03 || op == 0x04) {
                    std::uint8_t bt = 0;
                    r.read_byte(bt);
                    if (bt != 0x40 && bt != 0x7F && bt != 0x7E && bt != 0x7B && bt != 0x70 && bt != 0x6F) {
                        r.pos--;
                        std::int64_t ti = 0;
                        r.read_s64(ti);
                    }
                    open.push_back(op_pc);
                } else if (op == 0x05) {
                    if (!open.empty()) else_of[open.back()] = op_pc;
                } else if (op == 0x0B) {
                    if (!open.empty()) {
                        end_of[open.back()] = op_pc;
                        open.pop_back();
                    }
                } else if (op == 0x0C || op == 0x0D || op == 0x10 ||
                           (op >= 0x20 && op <= 0x26) || op == 0xD2) {
                    std::uint32_t t = 0;
                    r.read_u32(t);
                } else if (op == 0x0E) {
                    std::uint32_t cnt = 0, t = 0;
                    r.read_u32(cnt);
                    for (std::uint32_t i = 0; i <= cnt; ++i) r.read_u32(t);
                } else if (op == 0x11) {
                    std::uint32_t a = 0, b = 0;
                    r.read_u32(a);
                    r.read_u32(b);
                } else if ((op >= 0x28 && op <= 0x3E) && op != 0x2A && op != 0x2B && op != 0x38 && op != 0x39) {
                    std::uint32_t a = 0, o = 0;
                    r.read_u32(a);
                    r.read_u32(o);
                } else if (op == 0x3F || op == 0x40 || op == 0xD0) {
                    std::uint8_t t = 0;
                    r.read_byte(t);
                } else if (op == 0x41) {
                    std::int32_t v = 0;
                    r.read_s32(v);
                } else if (op == 0x42) {
                    std::int64_t v = 0;
                    r.read_s64(v);
                }
            }
        }

        std::vector<std::int64_t> locals(args.size() + def.locals.size(), 0);
        std::copy(args.begin(), args.end(), locals.begin());
        std::vector<std::int64_t> stack;
        std::vector<CtrlFrame> frames;
        frames.push_back(CtrlFrame{FrameKind::Function, 0, body.size()});

        auto pop = [&](std::int64_t& out) -> bool {
            if (stack.empty()) return false;
            out = stack.back();
            stack.pop_back();
            return true;
        };
        auto do_branch = [&](std::size_t depth, std::size_t& pc) -> bool {
            if (depth >= frames.size()) return false;
            const std::size_t tidx = frames.size() - 1 - depth;
            const auto target = frames[tidx];
            if (target.kind == FrameKind::Loop) {
                frames.resize(tidx + 1);
                pc = target.start_pc;
            } else {
                frames.resize(tidx);
                pc = target.end_pc + 1;
            }
            return true;
        };

        std::size_t pc = 0;
        while (pc < body.size()) {
            const std::size_t op_pc = pc;
            const std::uint8_t op = body[pc++];
            if (op != 0x05 && op != 0x0B) {
                fuel_used++;
                if (fuel_used > max_fuel) return HANZO_VM_ERR_OUT_OF_FUEL;
            }
            WasmReader im{body.data(), body.size(), pc};
            switch (op) {
            case 0x00: return HANZO_VM_ERR_VERIFY_FAILED;
            case 0x01: break;
            case 0x02: case 0x03: {
                std::uint8_t bt = 0;
                im.read_byte(bt);
                if (bt != 0x40 && bt != 0x7F && bt != 0x7E && bt != 0x7B && bt != 0x70 && bt != 0x6F) {
                    im.pos--;
                    std::int64_t ti = 0;
                    im.read_s64(ti);
                }
                pc = im.pos;
                frames.push_back(CtrlFrame{op == 0x02 ? FrameKind::Block : FrameKind::Loop, pc, end_of[op_pc]});
                break;
            }
            case 0x04: {
                std::uint8_t bt = 0;
                im.read_byte(bt);
                if (bt != 0x40 && bt != 0x7F && bt != 0x7E && bt != 0x7B && bt != 0x70 && bt != 0x6F) {
                    im.pos--;
                    std::int64_t ti = 0;
                    im.read_s64(ti);
                }
                pc = im.pos;
                std::int64_t cond = 0;
                if (!pop(cond)) return HANZO_VM_ERR_BAD_FRAME;
                if (static_cast<std::int32_t>(cond) != 0) {
                    frames.push_back(CtrlFrame{FrameKind::If, pc, end_of[op_pc]});
                } else if (auto it = else_of.find(op_pc); it != else_of.end()) {
                    frames.push_back(CtrlFrame{FrameKind::If, it->second + 1, end_of[op_pc]});
                    pc = it->second + 1;
                } else {
                    pc = end_of[op_pc] + 1;
                }
                break;
            }
            case 0x05: {
                if (frames.empty()) return HANZO_VM_ERR_BAD_FRAME;
                pc = frames.back().end_pc + 1;
                frames.pop_back();
                break;
            }
            case 0x0B:
                frames.pop_back();
                if (frames.empty()) pc = body.size();
                break;
            case 0x0C: {
                std::uint32_t d = 0;
                im.read_u32(d);
                pc = im.pos;
                if (!do_branch(d, pc)) return HANZO_VM_ERR_BAD_FRAME;
                break;
            }
            case 0x0D: {
                std::uint32_t d = 0;
                im.read_u32(d);
                pc = im.pos;
                std::int64_t cond = 0;
                if (!pop(cond)) return HANZO_VM_ERR_BAD_FRAME;
                if (static_cast<std::int32_t>(cond) != 0) {
                    if (!do_branch(d, pc)) return HANZO_VM_ERR_BAD_FRAME;
                }
                break;
            }
            case 0x0F:
                pc = body.size();
                break;
            case 0x10: {
                std::uint32_t callee = 0;
                im.read_u32(callee);
                pc = im.pos;
                const std::uint32_t cti = (callee < imports.size())
                    ? imports[callee].type_idx
                    : funcs[callee - imports.size()].type_idx;
                const std::size_t np = types[cti].params.size();
                if (stack.size() < np) return HANZO_VM_ERR_BAD_FRAME;
                std::vector<std::int64_t> cargs(stack.end() - static_cast<std::ptrdiff_t>(np), stack.end());
                stack.resize(stack.size() - np);
                std::vector<std::int64_t> crets;
                auto st = exec_func(callee, cargs, overlay, fuel_used, max_fuel, crets);
                if (st != HANZO_VM_OK) return st;
                stack.insert(stack.end(), crets.begin(), crets.end());
                break;
            }
            case 0x1A: { std::int64_t d = 0; if (!pop(d)) return HANZO_VM_ERR_BAD_FRAME; break; }
            case 0x1B: {
                std::int64_t c = 0, b = 0, a = 0;
                if (!pop(c) || !pop(b) || !pop(a)) return HANZO_VM_ERR_BAD_FRAME;
                stack.push_back(static_cast<std::int32_t>(c) != 0 ? a : b);
                break;
            }
            case 0x20: { std::uint32_t idx = 0; im.read_u32(idx); pc = im.pos; stack.push_back(locals[idx]); break; }
            case 0x21: { std::uint32_t idx = 0; im.read_u32(idx); pc = im.pos; if (!pop(locals[idx])) return HANZO_VM_ERR_BAD_FRAME; break; }
            case 0x22: { std::uint32_t idx = 0; im.read_u32(idx); pc = im.pos; if (stack.empty()) return HANZO_VM_ERR_BAD_FRAME; locals[idx] = stack.back(); break; }
            case 0x23: { std::uint32_t idx = 0; im.read_u32(idx); pc = im.pos; stack.push_back(globals[idx]); break; }
            case 0x24: { std::uint32_t idx = 0; im.read_u32(idx); pc = im.pos; if (!pop(globals[idx])) return HANZO_VM_ERR_BAD_FRAME; break; }
            case 0x28: {
                std::uint32_t al = 0, off = 0;
                im.read_u32(al); im.read_u32(off); pc = im.pos;
                std::int64_t base = 0;
                if (!pop(base)) return HANZO_VM_ERR_BAD_FRAME;
                const std::size_t addr = static_cast<std::uint32_t>(base) + off;
                if (addr + 4 > memory.size()) return HANZO_VM_ERR_VERIFY_FAILED;
                stack.push_back(static_cast<std::int32_t>(get_le32(memory.data() + addr)));
                break;
            }
            case 0x2D: {
                std::uint32_t al = 0, off = 0;
                im.read_u32(al); im.read_u32(off); pc = im.pos;
                std::int64_t base = 0;
                if (!pop(base)) return HANZO_VM_ERR_BAD_FRAME;
                const std::size_t addr = static_cast<std::uint32_t>(base) + off;
                if (addr + 1 > memory.size()) return HANZO_VM_ERR_VERIFY_FAILED;
                stack.push_back(memory[addr]);
                break;
            }
            case 0x36: {
                std::uint32_t al = 0, off = 0;
                im.read_u32(al); im.read_u32(off); pc = im.pos;
                std::int64_t val = 0, base = 0;
                if (!pop(val) || !pop(base)) return HANZO_VM_ERR_BAD_FRAME;
                const std::size_t addr = static_cast<std::uint32_t>(base) + off;
                if (addr + 4 > memory.size()) return HANZO_VM_ERR_VERIFY_FAILED;
                put_le32(memory.data() + addr, static_cast<std::uint32_t>(val));
                break;
            }
            case 0x3A: {
                std::uint32_t al = 0, off = 0;
                im.read_u32(al); im.read_u32(off); pc = im.pos;
                std::int64_t val = 0, base = 0;
                if (!pop(val) || !pop(base)) return HANZO_VM_ERR_BAD_FRAME;
                const std::size_t addr = static_cast<std::uint32_t>(base) + off;
                if (addr + 1 > memory.size()) return HANZO_VM_ERR_VERIFY_FAILED;
                memory[addr] = static_cast<std::uint8_t>(val);
                break;
            }
            case 0x41: { std::int32_t v = 0; im.read_s32(v); pc = im.pos; stack.push_back(v); break; }
            case 0x42: { std::int64_t v = 0; im.read_s64(v); pc = im.pos; stack.push_back(v); break; }
            case 0x45: { std::int64_t a = 0; if (!pop(a)) return HANZO_VM_ERR_BAD_FRAME; stack.push_back(static_cast<std::int32_t>(a) == 0 ? 1 : 0); break; }
            case 0x46: case 0x47: case 0x48: case 0x49: case 0x4A: case 0x4B:
            case 0x4C: case 0x4D: case 0x4E: case 0x4F:
            case 0x6A: case 0x6B: case 0x6C: case 0x71: case 0x72: case 0x73:
            case 0x74: case 0x75: case 0x76: {
                std::int64_t bi = 0, ai = 0;
                if (!pop(bi) || !pop(ai)) return HANZO_VM_ERR_BAD_FRAME;
                const auto a = static_cast<std::int32_t>(ai);
                const auto b = static_cast<std::int32_t>(bi);
                const auto ua = static_cast<std::uint32_t>(a);
                const auto ub = static_cast<std::uint32_t>(b);
                std::int32_t out = 0;
                switch (op) {
                case 0x46: out = (a == b); break;
                case 0x47: out = (a != b); break;
                case 0x48: out = (a < b); break;
                case 0x49: out = (ua < ub); break;
                case 0x4A: out = (a > b); break;
                case 0x4B: out = (ua > ub); break;
                case 0x4C: out = (a <= b); break;
                case 0x4D: out = (ua <= ub); break;
                case 0x4E: out = (a >= b); break;
                case 0x4F: out = (ua >= ub); break;
                case 0x6A: out = static_cast<std::int32_t>(ua + ub); break;
                case 0x6B: out = static_cast<std::int32_t>(ua - ub); break;
                case 0x6C: out = static_cast<std::int32_t>(ua * ub); break;
                case 0x71: out = a & b; break;
                case 0x72: out = a | b; break;
                case 0x73: out = a ^ b; break;
                case 0x74: out = static_cast<std::int32_t>(ua << (ub & 31u)); break;
                case 0x75: out = a >> (ub & 31u); break;
                case 0x76: out = static_cast<std::int32_t>(ua >> (ub & 31u)); break;
                default: break;
                }
                stack.push_back(out);
                break;
            }
            default:
                return HANZO_VM_ERR_VERIFY_FAILED;
            }
        }

        const std::size_t nr = ftype.results.size();
        if (stack.size() >= nr) {
            rets.assign(stack.end() - static_cast<std::ptrdiff_t>(nr), stack.end());
        }
        return HANZO_VM_OK;
    }
};

WasmVmHost::WasmVmHost() = default;
WasmVmHost::~WasmVmHost() = default;
WasmVmHost::WasmVmHost(WasmVmHost&&) noexcept = default;
WasmVmHost& WasmVmHost::operator=(WasmVmHost&&) noexcept = default;

const WasmValidationInfo& WasmVmHost::info() const noexcept { return impl_->info; }
std::uint64_t WasmVmHost::last_fuel_used() const noexcept { return impl_->last_fuel_used; }

hanzo_vm_status_v1_t WasmVmHost::load(std::span<const std::uint8_t> wasm_bytes,
                                      std::uint64_t max_fuel_per_block,
                                      WasmVmHost& out,
                                      std::string* err_out) {
    if (max_fuel_per_block == 0) max_fuel_per_block = kDefaultMaxFuelPerBlock;
    if (wasm_bytes.size() < 8 ||
        wasm_bytes[0] != 0x00 || wasm_bytes[1] != 0x61 ||
        wasm_bytes[2] != 0x73 || wasm_bytes[3] != 0x6d) {
        if (err_out) *err_out = "invalid wasm magic";
        return HANZO_VM_ERR_BAD_FRAME;
    }
    if (wasm_bytes[4] != 0x01 || wasm_bytes[5] != 0x00 ||
        wasm_bytes[6] != 0x00 || wasm_bytes[7] != 0x00) {
        if (err_out) *err_out = "unsupported wasm version";
        return HANZO_VM_ERR_UNSUPPORTED_VER;
    }

    auto impl = std::make_unique<Impl>();
    WasmReader r{wasm_bytes.data(), wasm_bytes.size(), 8};
    std::vector<std::uint32_t> func_type_indices;

    while (r.pos < r.len) {
        std::uint8_t sec_id = 0;
        std::uint32_t sec_len = 0;
        if (!r.read_byte(sec_id) || !r.read_u32(sec_len) || r.pos + sec_len > r.len) {
            if (err_out) *err_out = "truncated wasm section";
            return HANZO_VM_ERR_BAD_FRAME;
        }
        WasmReader sub{r.b + r.pos, sec_len, 0};
        r.pos += sec_len;

        switch (sec_id) {
        case 0: break;
        case 1: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint8_t tag = 0;
                if (!sub.read_byte(tag)) return HANZO_VM_ERR_BAD_FRAME;
                if (tag != 0x60) return HANZO_VM_ERR_NON_DETERMINISTIC;
                WasmFuncType ft;
                auto st = read_valtypes(sub, ft.params, err_out);
                if (st != HANZO_VM_OK) return st;
                st = read_valtypes(sub, ft.results, err_out);
                if (st != HANZO_VM_OK) return st;
                impl->types.push_back(std::move(ft));
            }
            break;
        }
        case 2: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::string mod_name, field_name;
                std::uint8_t kind = 0;
                if (!sub.read_name(mod_name) || !sub.read_name(field_name) || !sub.read_byte(kind)) {
                    return HANZO_VM_ERR_BAD_FRAME;
                }
                if (is_forbidden_wasi_func(field_name) || mod_name.starts_with("wasi")) {
                    if (err_out) *err_out = "forbidden ambient WASI import " + mod_name + "." + field_name;
                    return HANZO_VM_ERR_NON_DETERMINISTIC;
                }
                if (mod_name != kWasmImportModule) {
                    if (err_out) *err_out = "disallowed import module " + mod_name;
                    return HANZO_VM_ERR_NON_DETERMINISTIC;
                }
                if (kind == 0x00) {
                    if (!is_allowed_host_func(field_name)) {
                        if (err_out) *err_out = "disallowed host import " + field_name;
                        return HANZO_VM_ERR_NON_DETERMINISTIC;
                    }
                    std::uint32_t ti = 0;
                    if (!sub.read_u32(ti)) return HANZO_VM_ERR_BAD_FRAME;
                    impl->imports.push_back(WasmImportFunc{std::move(field_name), ti});
                } else if (kind == 0x01) {
                    std::uint8_t et = 0;
                    std::uint32_t mn = 0;
                    if (!sub.read_byte(et)) return HANZO_VM_ERR_BAD_FRAME;
                    auto st = check_limits(sub, false, mn, err_out);
                    if (st != HANZO_VM_OK) return st;
                } else if (kind == 0x02) {
                    std::uint32_t mn = 0;
                    auto st = check_limits(sub, true, mn, err_out);
                    if (st != HANZO_VM_OK) return st;
                    impl->initial_mem_pages = mn;
                } else if (kind == 0x03) {
                    std::uint8_t vt = 0, mut = 0;
                    if (!sub.read_byte(vt)) return HANZO_VM_ERR_BAD_FRAME;
                    auto st = reject_float_vt(vt, err_out);
                    if (st != HANZO_VM_OK) return st;
                    if (!sub.read_byte(mut)) return HANZO_VM_ERR_BAD_FRAME;
                } else {
                    return HANZO_VM_ERR_BAD_FRAME;
                }
            }
            break;
        }
        case 3: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint32_t ti = 0;
                if (!sub.read_u32(ti)) return HANZO_VM_ERR_BAD_FRAME;
                func_type_indices.push_back(ti);
            }
            break;
        }
        case 4: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint8_t et = 0;
                std::uint32_t mn = 0;
                if (!sub.read_byte(et)) return HANZO_VM_ERR_BAD_FRAME;
                auto st = check_limits(sub, false, mn, err_out);
                if (st != HANZO_VM_OK) return st;
            }
            break;
        }
        case 5: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint32_t mn = 0;
                auto st = check_limits(sub, true, mn, err_out);
                if (st != HANZO_VM_OK) return st;
                impl->initial_mem_pages = mn;
            }
            break;
        }
        case 6: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint8_t vt = 0, mut = 0;
                if (!sub.read_byte(vt)) return HANZO_VM_ERR_BAD_FRAME;
                auto st = reject_float_vt(vt, err_out);
                if (st != HANZO_VM_OK) return st;
                if (!sub.read_byte(mut)) return HANZO_VM_ERR_BAD_FRAME;
                const std::size_t s = sub.pos;
                st = scan_expr(sub, err_out);
                if (st != HANZO_VM_OK) return st;
                std::int64_t init_v = 0;
                if (!eval_const_expr(sub.b + s, sub.pos - s, init_v)) return HANZO_VM_ERR_BAD_FRAME;
                impl->global_defs.push_back(WasmGlobalDef{mut != 0, init_v});
            }
            break;
        }
        case 7: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::string name;
                std::uint8_t kind = 0;
                std::uint32_t idx = 0;
                if (!sub.read_name(name) || !sub.read_byte(kind) || !sub.read_u32(idx)) {
                    return HANZO_VM_ERR_BAD_FRAME;
                }
                impl->exports[std::move(name)] = {kind, idx};
            }
            break;
        }
        case 10: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint32_t blen = 0;
                if (!sub.read_u32(blen) || sub.pos + blen > sub.len) return HANZO_VM_ERR_BAD_FRAME;
                WasmReader br{sub.b + sub.pos, blen, 0};
                sub.pos += blen;
                std::uint32_t lgroups = 0;
                if (!br.read_u32(lgroups)) return HANZO_VM_ERR_BAD_FRAME;
                WasmDefinedFunc df;
                for (std::uint32_t g = 0; g < lgroups; ++g) {
                    std::uint32_t lcnt = 0;
                    std::uint8_t vt = 0;
                    if (!br.read_u32(lcnt) || !br.read_byte(vt)) return HANZO_VM_ERR_BAD_FRAME;
                    auto st = reject_float_vt(vt, err_out);
                    if (st != HANZO_VM_OK) return st;
                    df.locals.insert(df.locals.end(), lcnt, vt);
                }
                const std::size_t code_start = br.pos;
                auto st = scan_expr(br, err_out);
                if (st != HANZO_VM_OK) return st;
                if (i >= func_type_indices.size()) return HANZO_VM_ERR_BAD_FRAME;
                df.type_idx = func_type_indices[i];
                df.body.assign(br.b + code_start, br.b + br.pos);
                impl->funcs.push_back(std::move(df));
            }
            break;
        }
        case 11: {
            std::uint32_t cnt = 0;
            if (!sub.read_u32(cnt)) return HANZO_VM_ERR_BAD_FRAME;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint32_t mode = 0;
                if (!sub.read_u32(mode)) return HANZO_VM_ERR_BAD_FRAME;
                std::optional<std::size_t> off;
                if (mode == 0) {
                    const std::size_t s = sub.pos;
                    auto st = scan_expr(sub, err_out);
                    if (st != HANZO_VM_OK) return st;
                    std::int64_t v = 0;
                    if (!eval_const_expr(sub.b + s, sub.pos - s, v)) return HANZO_VM_ERR_BAD_FRAME;
                    off = static_cast<std::size_t>(v);
                } else if (mode == 1) {
                    // passive
                } else if (mode == 2) {
                    std::uint32_t mi = 0;
                    if (!sub.read_u32(mi)) return HANZO_VM_ERR_BAD_FRAME;
                    const std::size_t s = sub.pos;
                    auto st = scan_expr(sub, err_out);
                    if (st != HANZO_VM_OK) return st;
                    std::int64_t v = 0;
                    if (!eval_const_expr(sub.b + s, sub.pos - s, v)) return HANZO_VM_ERR_BAD_FRAME;
                    off = static_cast<std::size_t>(v);
                } else {
                    return HANZO_VM_ERR_BAD_FRAME;
                }
                std::uint32_t dlen = 0;
                if (!sub.read_u32(dlen) || sub.pos + dlen > sub.len) return HANZO_VM_ERR_BAD_FRAME;
                if (off.has_value()) {
                    impl->data_segs.push_back(WasmDataSeg{
                        *off, std::vector<std::uint8_t>(sub.b + sub.pos, sub.b + sub.pos + dlen)});
                }
                sub.pos += dlen;
            }
            break;
        }
        default:
            break;
        }
    }

    for (auto req : kWasmRequiredExports) {
        auto it = impl->exports.find(std::string(req));
        if (it == impl->exports.end()) {
            if (err_out) *err_out = "missing required export " + std::string(req);
            return HANZO_VM_ERR_BAD_FRAME;
        }
        if (req == "memory" && it->second.first != 0x02) return HANZO_VM_ERR_BAD_FRAME;
        if (req != "memory" && it->second.first != 0x00) return HANZO_VM_ERR_BAD_FRAME;
    }

    impl->info.module_sha3_256    = sha3_256(wasm_bytes);
    impl->info.max_fuel_per_block = max_fuel_per_block;
    auto [pre, dig]               = compute_wasm_manifest(max_fuel_per_block, impl->info.module_sha3_256);
    impl->info.manifest_preimage  = std::move(pre);
    impl->info.manifest_sha3_256  = dig;
    impl->info.imported_funcs     = impl->imports.size();
    impl->info.defined_funcs      = impl->funcs.size();
    impl->reset_instance();

    out.impl_ = std::move(impl);
    return HANZO_VM_OK;
}

CallResult WasmVmHost::call(HostBackend& backend, const Envelope& req) {
    CallResult r;
    const auto raw_req = req.encode();
    auto dec = decode_envelope(raw_req);
    if (dec.status != HANZO_VM_OK) {
        r.status = dec.status;
        r.error  = dec.error;
        return r;
    }

    std::string export_name;
    switch (dec.envelope.header.opcode) {
    case HANZO_VM_OP_INIT:            export_name = "hanzo_vm_init"; break;
    case HANZO_VM_OP_VERIFY_BLOCK:    export_name = "hanzo_vm_verify_block"; break;
    case HANZO_VM_OP_BUILD_BLOCK:     export_name = "hanzo_vm_build_block"; break;
    case HANZO_VM_OP_STATE_ROOT:      export_name = "hanzo_vm_state_root"; break;
    case HANZO_VM_OP_SNAPSHOT_EXPORT: export_name = "hanzo_vm_snapshot_export"; break;
    case HANZO_VM_OP_SNAPSHOT_IMPORT: export_name = "hanzo_vm_snapshot_import"; break;
    case HANZO_VM_OP_SHUTDOWN:
        r.status   = HANZO_VM_OK;
        r.envelope = Envelope::make(HANZO_VM_OP_SHUTDOWN, 0, dec.envelope.header.evm_chain_id);
        return r;
    default:
        r.status = HANZO_VM_ERR_INVALID_OPCODE;
        return r;
    }

    auto saved_memory  = impl_->memory;
    auto saved_globals = impl_->globals;
    TxOverlay overlay(backend);
    std::uint64_t fuel_used = 0;
    const std::uint64_t max_fuel = impl_->info.max_fuel_per_block;

    auto rollback = [&](hanzo_vm_status_v1_t st, std::string msg) -> CallResult {
        impl_->memory         = std::move(saved_memory);
        impl_->globals        = std::move(saved_globals);
        impl_->last_fuel_used = fuel_used;
        r.status              = st;
        r.error               = std::move(msg);
        return r;
    };

    const auto alloc_idx = impl_->exports["hanzo_vm_alloc"].second;
    const auto free_idx  = impl_->exports["hanzo_vm_free"].second;
    const auto op_idx    = impl_->exports[export_name].second;

    std::vector<std::int64_t> rets;
    auto st = impl_->exec_func(alloc_idx, {static_cast<std::int64_t>(raw_req.size() + 8)},
                               overlay, fuel_used, max_fuel, rets);
    if (st != HANZO_VM_OK) return rollback(st, "hanzo_vm_alloc failed");

    const std::size_t base_ptr     = static_cast<std::uint32_t>(rets.empty() ? 0 : rets[0]);
    const std::size_t out_meta_ptr = base_ptr + raw_req.size();
    if (out_meta_ptr + 8 > impl_->memory.size()) {
        return rollback(HANZO_VM_ERR_BAD_FRAME, "wasm alloc OOB");
    }
    std::memcpy(impl_->memory.data() + base_ptr, raw_req.data(), raw_req.size());

    st = impl_->exec_func(op_idx,
                          {static_cast<std::int64_t>(base_ptr),
                           static_cast<std::int64_t>(raw_req.size()),
                           static_cast<std::int64_t>(out_meta_ptr),
                           static_cast<std::int64_t>(out_meta_ptr + 4)},
                          overlay, fuel_used, max_fuel, rets);
    if (st != HANZO_VM_OK) return rollback(st, "wasm op failed");

    const auto op_status = static_cast<hanzo_vm_status_v1_t>(rets.empty() ? HANZO_VM_ERR_BAD_FRAME : rets[0]);
    const std::size_t resp_ptr = get_le32(impl_->memory.data() + out_meta_ptr);
    const std::size_t resp_len = get_le32(impl_->memory.data() + out_meta_ptr + 4);
    std::vector<std::uint8_t> raw_resp;
    if (resp_len > 0 && resp_ptr + resp_len <= impl_->memory.size()) {
        raw_resp.assign(impl_->memory.data() + resp_ptr, impl_->memory.data() + resp_ptr + resp_len);
        std::vector<std::int64_t> ign;
        impl_->exec_func(free_idx, {static_cast<std::int64_t>(resp_ptr), static_cast<std::int64_t>(resp_len)},
                         overlay, fuel_used, max_fuel, ign);
    }
    {
        std::vector<std::int64_t> ign;
        impl_->exec_func(free_idx,
                         {static_cast<std::int64_t>(base_ptr), static_cast<std::int64_t>(raw_req.size() + 8)},
                         overlay, fuel_used, max_fuel, ign);
    }

    if (op_status != HANZO_VM_OK) return rollback(op_status, "wasm returned non-OK status");

    impl_->last_fuel_used = fuel_used;
    overlay.commit();

    if (raw_resp.empty()) {
        r.status   = HANZO_VM_OK;
        r.envelope = Envelope::make(static_cast<hanzo_vm_opcode_v1_t>(dec.envelope.header.opcode),
                                    0, dec.envelope.header.evm_chain_id);
        return r;
    }
    auto dec_resp = decode_envelope(raw_resp);
    r.status      = dec_resp.status;
    r.envelope    = std::move(dec_resp.envelope);
    r.raw         = std::move(raw_resp);
    r.error       = std::move(dec_resp.error);
    return r;
}

// ── In-process cevm HVM1 adapter (zero subprocesses) ──────────────────────

namespace {

struct CevmInprocCtx {
    std::uint64_t                       evm_chain_id = 0;
    std::unique_ptr<cevm::chain::Chain> chain;
};

int32_t cevm_make_resp(std::uint16_t opcode, std::uint64_t chain_id,
                       const std::uint8_t* payload, std::uint32_t plen,
                       hanzo_vm_buf_v1_t* resp_out) noexcept {
    const std::uint32_t total = HANZO_VM_HEADER_SIZE + plen;
    auto* buf = static_cast<std::uint8_t*>(std::malloc(total));
    if (!buf) return HANZO_VM_ERR_BAD_FRAME;
    hanzo_vm_header_v1_t hdr{};
    hdr.magic        = HANZO_VM_ABI_MAGIC;
    hdr.abi_version  = HANZO_VM_ABI_VERSION;
    hdr.opcode       = opcode;
    hdr.flags        = 0;
    hdr.evm_chain_id = chain_id;
    hdr.payload_len  = plen;
    hanzo_vm_encode_header_v1(&hdr, buf);
    if (plen > 0 && payload) std::memcpy(buf + HANZO_VM_HEADER_SIZE, payload, plen);
    resp_out->ptr = buf;
    resp_out->len = total;
    return HANZO_VM_OK;
}

int32_t cevm_inproc_call(void* vm_ctx, const hanzo_vm_host_v1_t* host,
                         hanzo_vm_buf_v1_t req_envelope,
                         hanzo_vm_buf_v1_t* resp_envelope) noexcept {
    if (!vm_ctx || !resp_envelope) return HANZO_VM_ERR_BAD_FRAME;
    resp_envelope->ptr = nullptr;
    resp_envelope->len = 0;

    hanzo_vm_header_v1_t hdr{};
    const int32_t rc = hanzo_vm_decode_header_v1(req_envelope.ptr, req_envelope.len, &hdr);
    if (rc != HANZO_VM_OK) return rc;

    auto* ctx = static_cast<CevmInprocCtx*>(vm_ctx);
    if (hdr.evm_chain_id != ctx->evm_chain_id) return HANZO_VM_ERR_DOMAIN_MISMATCH;

    const std::uint8_t* payload = req_envelope.ptr + HANZO_VM_HEADER_SIZE;
    const std::uint32_t plen    = hdr.payload_len;

    try {
        switch (hdr.opcode) {
        case HANZO_VM_OP_INIT: {
            const auto& root = ctx->chain->tip().block.header.state_root;
            return cevm_make_resp(HANZO_VM_OP_INIT, ctx->evm_chain_id, root.bytes, 32, resp_envelope);
        }
        case HANZO_VM_OP_VERIFY_BLOCK: {
            if (plen == 0) return HANZO_VM_ERR_VERIFY_FAILED;
            auto block = cevm::chain::Block::decode(std::span<const std::uint8_t>(payload, plen));
            try {
                ctx->chain->append(std::move(block));
            } catch (const std::exception& e) {
                if (std::string_view(e.what()).find("stateRoot") != std::string_view::npos) {
                    return HANZO_VM_ERR_STATE_DIVERGENCE;
                }
                return HANZO_VM_ERR_VERIFY_FAILED;
            }
            ctx->chain->accept(ctx->chain->height());
            const auto& root = ctx->chain->tip().block.header.state_root;
            if (host && host->kv_put) {
                static constexpr std::uint8_t kRootKey[] = {'e', 'v', 'm', ':', 'r', 'o', 'o', 't'};
                host->kv_put(host->ctx, hanzo_vm_buf_v1_t{kRootKey, sizeof(kRootKey)},
                             hanzo_vm_buf_v1_t{root.bytes, 32});
            }
            return cevm_make_resp(HANZO_VM_OP_VERIFY_BLOCK, ctx->evm_chain_id, root.bytes, 32, resp_envelope);
        }
        case HANZO_VM_OP_BUILD_BLOCK: {
            std::uint64_t ts = ctx->chain->tip().block.header.time + 2;
            std::vector<cevm::chain::Tx> pending;
            if (plen >= 8) {
                ts = 0;
                for (int i = 0; i < 8; ++i) ts = (ts << 8) | payload[i];
                std::size_t pos = 8;
                while (pos + 4 <= plen) {
                    const std::uint32_t tx_len =
                        (std::uint32_t(payload[pos]) << 24) |
                        (std::uint32_t(payload[pos + 1]) << 16) |
                        (std::uint32_t(payload[pos + 2]) << 8) |
                        std::uint32_t(payload[pos + 3]);
                    pos += 4;
                    if (pos + tx_len > plen) return HANZO_VM_ERR_BAD_FRAME;
                    std::vector<std::uint8_t> env(payload + pos, payload + pos + tx_len);
                    auto raw_tx = cevm::decode_raw_tx(env);
                    cevm::recover_sender(raw_tx);
                    pending.push_back(cevm::chain::Tx{std::move(env), std::move(raw_tx)});
                    pos += tx_len;
                }
            }
            ctx->chain->build(std::move(pending), ts);
            const auto& bytes = ctx->chain->tip().block.bytes;
            return cevm_make_resp(HANZO_VM_OP_BUILD_BLOCK, ctx->evm_chain_id,
                                  bytes.data(), static_cast<std::uint32_t>(bytes.size()), resp_envelope);
        }
        case HANZO_VM_OP_STATE_ROOT: {
            const auto& root = ctx->chain->tip().block.header.state_root;
            return cevm_make_resp(HANZO_VM_OP_STATE_ROOT, ctx->evm_chain_id, root.bytes, 32, resp_envelope);
        }
        case HANZO_VM_OP_SNAPSHOT_EXPORT: {
            const auto& root = ctx->chain->tip().block.header.state_root;
            return cevm_make_resp(HANZO_VM_OP_SNAPSHOT_EXPORT, ctx->evm_chain_id, root.bytes, 32, resp_envelope);
        }
        case HANZO_VM_OP_SNAPSHOT_IMPORT: {
            if (plen != 32) return HANZO_VM_ERR_SNAPSHOT_CORRUPT;
            const auto& root = ctx->chain->tip().block.header.state_root;
            if (std::memcmp(payload, root.bytes, 32) != 0) return HANZO_VM_ERR_STATE_DIVERGENCE;
            return cevm_make_resp(HANZO_VM_OP_SNAPSHOT_IMPORT, ctx->evm_chain_id, root.bytes, 32, resp_envelope);
        }
        case HANZO_VM_OP_SHUTDOWN:
            return cevm_make_resp(HANZO_VM_OP_SHUTDOWN, ctx->evm_chain_id, nullptr, 0, resp_envelope);
        default:
            return HANZO_VM_ERR_INVALID_OPCODE;
        }
    } catch (...) {
        return HANZO_VM_ERR_VERIFY_FAILED;
    }
}

void cevm_inproc_free_buf(void* /*vm_ctx*/, hanzo_vm_buf_v1_t buf) noexcept {
    std::free(const_cast<std::uint8_t*>(buf.ptr));
}

void cevm_inproc_destroy(void* vm_ctx) noexcept {
    delete static_cast<CevmInprocCtx*>(vm_ctx);
}

const hanzo_vm_vtable_v1_t kCevmInprocVtable = {
    HANZO_VM_ABI_MAGIC,
    HANZO_VM_ABI_VERSION,
    cevm_inproc_call,
    cevm_inproc_free_buf,
    cevm_inproc_destroy,
};

}  // namespace

int32_t cevm_inprocess_entry(const hanzo_vm_host_v1_t* host,
                             hanzo_vm_buf_v1_t init_envelope,
                             void** out_vm_ctx,
                             const hanzo_vm_vtable_v1_t** out_vtable) noexcept {
    if (!host || !out_vm_ctx || !out_vtable) return HANZO_VM_ERR_BAD_FRAME;
    if (host->abi_version != HANZO_VM_ABI_VERSION) return HANZO_VM_ERR_UNSUPPORTED_VER;

    hanzo_vm_header_v1_t hdr{};
    const int32_t rc = hanzo_vm_decode_header_v1(init_envelope.ptr, init_envelope.len, &hdr);
    if (rc != HANZO_VM_OK) return rc;
    if (hdr.opcode != HANZO_VM_OP_INIT) return HANZO_VM_ERR_INVALID_OPCODE;

    try {
        std::string genesis_json(
            reinterpret_cast<const char*>(init_envelope.ptr + HANZO_VM_HEADER_SIZE),
            hdr.payload_len);
        auto genesis = cevm::chain::Genesis::parse(genesis_json);
        if (genesis.config.chain_id != hdr.evm_chain_id) return HANZO_VM_ERR_DOMAIN_MISMATCH;

        auto ctx = std::make_unique<CevmInprocCtx>();
        ctx->evm_chain_id = hdr.evm_chain_id;
        ctx->chain = std::make_unique<cevm::chain::Chain>(genesis);
        *out_vm_ctx = ctx.release();
        *out_vtable = &kCevmInprocVtable;
        return HANZO_VM_OK;
    } catch (...) {
        return HANZO_VM_ERR_BAD_FRAME;
    }
}

}  // namespace lux::node::vm_abi

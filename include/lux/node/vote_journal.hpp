// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// vote_journal.hpp — durable, fsync-backed anti-equivocation vote journal and
// monotonic committed high-water mark.
//
// An in-memory equivocation table protects a single process lifetime; a crash
// (SIGKILL, power loss, container eviction) or validator migration clears it.
// This journal persists both the monotonic finalized high-water mark and every
// live per-height/round vote binding to stable storage BEFORE any consensus
// vote may be emitted on the wire.
//
// Durability protocol (fail-closed):
//   1. Exclusive non-blocking flock on `<path>.lock` (prevents two processes
//      sharing a validator data dir from double-signing concurrently).
//   2. Atomic snapshot replacement: write `<path>.tmp` (0600) -> fsync(tmp) ->
//      close(tmp) -> rename(tmp, path) -> fsync(parent_dir).
//   3. CRC32C checksum over the full snapshot; any corrupt or truncated file on
//      open throws rather than starting with empty equivocation memory.

#pragma once

#include "lux/consensus/quorum_cert_engine.hpp"  // VotePosition, Id

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace lux::node {

// Why a vote was refused by the durable journal. Every non-None value is a
// fail-closed refusal: the caller must neither emit nor re-try signing a
// conflicting vote.
enum class VoteRefusal {
    None,
    BelowHighWaterMark,  // height <= committed finalized high-water mark
    Equivocation,        // conflicting block/statement at this height or round regression
    NotDurable,          // disk write/fsync/rename failed — never emit what is not durable
    InvalidStatement,    // canonical vote encoding failed or was rejected
};

[[nodiscard]] const char* vote_refusal_name(VoteRefusal r) noexcept;

// One persisted vote binding for a consensus height.
struct VoteRecord {
    std::uint64_t             height = 0;
    std::uint32_t             round  = 0;
    lux::consensus::Id        canonical_id{};
    std::vector<std::uint8_t> message;  // exact 226-byte canonical_vote_message
};

// Atomically and durably replace `path` with `data`:
// write `<path>.tmp` (0600) -> fsync(tmp) -> close(tmp) -> rename -> fsync(dir).
// Returns false on any I/O failure and unlinks any partial temp file.
[[nodiscard]] bool write_file_atomic(const std::filesystem::path& path,
                                     std::span<const std::uint8_t> data) noexcept;

class VoteJournal {
public:
    // Open or initialize a durable vote journal at `path`.
    // Throws std::runtime_error if another process holds `<path>.lock`, if
    // `<path>` is corrupt/truncated, or if the parent directory cannot be prepared.
    [[nodiscard]] static VoteJournal open(const std::filesystem::path& path);

    ~VoteJournal();
    VoteJournal(VoteJournal&& other) noexcept;
    VoteJournal& operator=(VoteJournal&& other) noexcept;

    VoteJournal(const VoteJournal&)            = delete;
    VoteJournal& operator=(const VoteJournal&) = delete;

    // Pure non-mutating check: would `pos` be refused by the current journal
    // state? Does not perform disk I/O.
    [[nodiscard]] VoteRefusal check(const lux::consensus::VotePosition& pos,
                                    bool accept = true) const;

    // Admit and durably persist a vote BEFORE emitting it on the wire.
    //   - Returns VoteRefusal::None once durable on disk (or immediately if the
    //     identical vote message is already recorded, enabling safe retry after
    //     a crash between persist and wire send).
    //   - Returns VoteRefusal::BelowHighWaterMark if `pos.height <= finalized_through()`.
    //   - Returns VoteRefusal::Equivocation if a conflicting canonical block is
    //     already bound at `pos.height` (same or different round), if a different
    //     statement is bound at `(pos.height, pos.round)`, or if `pos.round`
    //     regresses below the previously committed round at `pos.height`.
    //   - Returns VoteRefusal::NotDurable if persistence fails (in-memory state
    //     remains unchanged; caller must fail closed).
    [[nodiscard]] VoteRefusal admit(const lux::consensus::VotePosition& pos,
                                    bool accept = true);

    // Atomically and durably advance the monotonic committed high-water mark to
    // `height`, compacting per-height slots strictly below `height` (retaining
    // the tip slot `height` as belt-and-suspenders). A lower `height` is a
    // no-op and never regresses the high-water mark. Returns false on I/O failure.
    [[nodiscard]] bool advance_high_water_mark(std::uint64_t height);

    [[nodiscard]] std::uint64_t finalized_through() const;
    [[nodiscard]] std::size_t   binding_count() const;
    [[nodiscard]] std::optional<VoteRecord> standing(std::uint64_t height) const;
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
    [[nodiscard]] bool exists() const noexcept;

private:
    VoteJournal(std::filesystem::path path, int lock_fd, std::uint64_t finalized_through,
                std::map<std::uint64_t, VoteRecord> bindings);

    [[nodiscard]] VoteRefusal check_locked(const lux::consensus::VotePosition& pos, bool accept,
                                           std::vector<std::uint8_t>& out_msg,
                                           bool& already_exact) const;

    std::filesystem::path               path_;
    int                                 lock_fd_ = -1;
    std::uint64_t                       finalized_through_ = 0;
    std::map<std::uint64_t, VoteRecord> bindings_;
    mutable std::mutex                  mu_;
};

}  // namespace lux::node

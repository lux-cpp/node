// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/vote_journal.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>

namespace lux::node {

namespace {

constexpr char        kMagic[8]     = {'L', 'U', 'X', 'V', 'J', 'R', 'N', 'L'};
constexpr std::uint8_t kVersion     = 1;
constexpr std::size_t kHeaderLen    = 8 + 1 + 8 + 4;  // magic | ver | finalized_through | count
constexpr std::size_t kVoteMsgLen   = 226;
constexpr std::size_t kRecordLen    = 8 + 4 + 32 + kVoteMsgLen;  // height | round | canonical_id | msg
constexpr std::size_t kTrailerLen   = 4;                         // CRC32C

constexpr char        kVoteDomain[] = "LUX/chain/vote/v2\x00";
constexpr std::size_t kVoteDomainLen = sizeof(kVoteDomain) - 1;  // 18 bytes including NUL

// Castagnoli CRC32C (polynomial 0x82F63B78, reflected), matching Go's
// crc32.MakeTable(crc32.Castagnoli) in engine/chain/vote_guard.go.
std::uint32_t crc32c(std::span<const std::uint8_t> data) noexcept {
    static const auto table = [] {
        std::array<std::uint32_t, 256> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int b = 0; b < 8; ++b)
                c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
            t[i] = c;
        }
        return t;
    }();
    std::uint32_t crc = 0xFFFFFFFFu;
    for (std::uint8_t b : data) crc = table[(crc ^ b) & 0xFFu] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

void put_be32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(std::uint8_t(v >> 24));
    out.push_back(std::uint8_t(v >> 16));
    out.push_back(std::uint8_t(v >> 8));
    out.push_back(std::uint8_t(v));
}

void put_be64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int s = 56; s >= 0; s -= 8) out.push_back(std::uint8_t(v >> s));
}

std::uint16_t get_be16(const std::uint8_t* p) noexcept {
    return std::uint16_t((std::uint16_t(p[0]) << 8) | std::uint16_t(p[1]));
}

std::uint32_t get_be32(const std::uint8_t* p) noexcept {
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
           (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
}

std::uint64_t get_be64(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | std::uint64_t(p[i]);
    return v;
}

bool fsync_dir(const std::filesystem::path& dir) noexcept {
    const int dfd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY);
    if (dfd < 0) return false;
    int rc = 0;
    do {
        rc = ::fsync(dfd);
    } while (rc < 0 && errno == EINTR);
    const int saved = errno;
    ::close(dfd);
    // Tolerate EINVAL on filesystems that do not support fsync on directories;
    // any real I/O error fails closed.
    if (rc < 0 && saved != EINVAL && saved != EROFS) return false;
    return true;
}

bool validate_canonical_message(std::span<const std::uint8_t> msg, std::uint64_t expected_height,
                                std::uint32_t expected_round,
                                const lux::consensus::Id& expected_canonical_id) noexcept {
    if (msg.size() != kVoteMsgLen) return false;
    if (std::memcmp(msg.data(), kVoteDomain, kVoteDomainLen) != 0) return false;
    if (get_be16(msg.data() + 18) != lux::consensus::kQuorumCertVersion) return false;
    if (msg[20] != lux::consensus::kQCFinality) return false;
    // chain_id: [21..52], height: [53..60], round: [61..64], canonical_id: [65..96]
    if (get_be64(msg.data() + 53) != expected_height) return false;
    if (get_be32(msg.data() + 61) != expected_round) return false;
    if (std::memcmp(msg.data() + 65, expected_canonical_id.data(), 32) != 0) return false;
    if (msg[225] != 0x00 && msg[225] != 0x01) return false;
    return true;
}

// True iff two 226-byte canonical vote messages agree on every axis except `round`
// (offsets [61..64]). Used to allow advancing round for the identical canonical
// block while rejecting any change to chain_id, parent, execution_state_root,
// payload_root, validator_set_root, or accept bit.
bool same_statement_except_round(std::span<const std::uint8_t> a,
                                 std::span<const std::uint8_t> b) noexcept {
    if (a.size() != kVoteMsgLen || b.size() != kVoteMsgLen) return false;
    return std::memcmp(a.data(), b.data(), 61) == 0 &&
           std::memcmp(a.data() + 65, b.data() + 65, kVoteMsgLen - 65) == 0;
}

std::vector<std::uint8_t> encode_snapshot(std::uint64_t finalized_through,
                                          const std::map<std::uint64_t, VoteRecord>& bindings) {
    std::vector<std::uint8_t> buf;
    buf.reserve(kHeaderLen + bindings.size() * kRecordLen + kTrailerLen);
    buf.insert(buf.end(), kMagic, kMagic + sizeof(kMagic));
    buf.push_back(kVersion);
    put_be64(buf, finalized_through);
    put_be32(buf, static_cast<std::uint32_t>(bindings.size()));
    for (const auto& [h, rec] : bindings) {
        put_be64(buf, h);
        put_be32(buf, rec.round);
        buf.insert(buf.end(), rec.canonical_id.begin(), rec.canonical_id.end());
        buf.insert(buf.end(), rec.message.begin(), rec.message.end());
    }
    const std::uint32_t sum = crc32c(buf);
    put_be32(buf, sum);
    return buf;
}

void decode_snapshot(std::span<const std::uint8_t> data, std::uint64_t& out_finalized,
                     std::map<std::uint64_t, VoteRecord>& out_bindings) {
    if (data.size() < kHeaderLen + kTrailerLen)
        throw std::runtime_error("vote journal: snapshot too short");
    if (std::memcmp(data.data(), kMagic, sizeof(kMagic)) != 0)
        throw std::runtime_error("vote journal: bad magic");
    if (data[8] != kVersion)
        throw std::runtime_error("vote journal: unsupported version");

    const std::uint64_t finalized = get_be64(data.data() + 9);
    const std::uint32_t count     = get_be32(data.data() + 17);

    const std::size_t body_len = data.size() - kTrailerLen;
    const std::size_t payload  = body_len - kHeaderLen;
    if (payload % kRecordLen != 0 || payload / kRecordLen != count)
        throw std::runtime_error("vote journal: snapshot length mismatch");

    const std::uint32_t want_crc = get_be32(data.data() + body_len);
    const std::uint32_t got_crc  = crc32c(data.subspan(0, body_len));
    if (want_crc != got_crc)
        throw std::runtime_error("vote journal: CRC32C checksum mismatch (corrupt)");

    std::map<std::uint64_t, VoteRecord> bindings;
    std::size_t off = kHeaderLen;
    for (std::uint32_t i = 0; i < count; ++i) {
        VoteRecord rec;
        rec.height = get_be64(data.data() + off);
        off += 8;
        rec.round = get_be32(data.data() + off);
        off += 4;
        std::memcpy(rec.canonical_id.data(), data.data() + off, 32);
        off += 32;
        rec.message.assign(data.data() + off, data.data() + off + kVoteMsgLen);
        off += kVoteMsgLen;

        if (!validate_canonical_message(rec.message, rec.height, rec.round, rec.canonical_id))
            throw std::runtime_error("vote journal: corrupt vote record");

        const auto [it, inserted] = bindings.emplace(rec.height, std::move(rec));
        if (!inserted)
            throw std::runtime_error("vote journal: duplicate height record");
    }

    out_finalized = finalized;
    out_bindings  = std::move(bindings);
}

bool read_all_if_exists(const std::filesystem::path& path, std::vector<std::uint8_t>& out,
                        bool& exists) {
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        if (errno == ENOENT) {
            exists = false;
            return true;
        }
        return false;
    }
    exists = true;
    out.clear();
    std::uint8_t buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        out.insert(out.end(), buf, buf + n);
    }
    ::close(fd);
    return true;
}

}  // namespace

const char* vote_refusal_name(VoteRefusal r) noexcept {
    switch (r) {
        case VoteRefusal::None:               return "none";
        case VoteRefusal::BelowHighWaterMark: return "below-high-water-mark";
        case VoteRefusal::Equivocation:       return "equivocation";
        case VoteRefusal::NotDurable:         return "not-durable";
        case VoteRefusal::InvalidStatement:   return "invalid-statement";
    }
    return "unknown";
}

bool write_file_atomic(const std::filesystem::path& path,
                       std::span<const std::uint8_t> data) noexcept {
    const std::filesystem::path tmp = path.string() + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;

    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        if (n == 0) {
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        off += static_cast<std::size_t>(n);
    }

    int rc = 0;
    do {
        rc = ::fsync(fd);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        ::close(fd);
        ::unlink(tmp.c_str());
        return false;
    }

    if (::close(fd) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }

    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }

    return fsync_dir(path.parent_path());
}

VoteJournal::VoteJournal(std::filesystem::path path, int lock_fd, std::uint64_t finalized_through,
                         std::map<std::uint64_t, VoteRecord> bindings)
    : path_(std::move(path)),
      lock_fd_(lock_fd),
      finalized_through_(finalized_through),
      bindings_(std::move(bindings)) {}

VoteJournal::~VoteJournal() {
    if (lock_fd_ >= 0) {
        ::flock(lock_fd_, LOCK_UN);
        ::close(lock_fd_);
        lock_fd_ = -1;
    }
}

VoteJournal::VoteJournal(VoteJournal&& other) noexcept
    : path_(std::move(other.path_)),
      lock_fd_(other.lock_fd_),
      finalized_through_(other.finalized_through_),
      bindings_(std::move(other.bindings_)) {
    other.lock_fd_ = -1;
}

VoteJournal& VoteJournal::operator=(VoteJournal&& other) noexcept {
    if (this == &other) return *this;
    if (lock_fd_ >= 0) {
        ::flock(lock_fd_, LOCK_UN);
        ::close(lock_fd_);
    }
    path_              = std::move(other.path_);
    lock_fd_           = other.lock_fd_;
    finalized_through_ = other.finalized_through_;
    bindings_          = std::move(other.bindings_);
    other.lock_fd_     = -1;
    return *this;
}

VoteJournal VoteJournal::open(const std::filesystem::path& path) {
    if (path.empty()) throw std::runtime_error("vote journal: empty path");
    if (path.has_parent_path()) std::filesystem::create_directories(path.parent_path());

    // Exclusive process lock on companion lock file (stable inode across atomic
    // renames of `path`). Prevents two validator instances sharing one data dir
    // from double-signing concurrently.
    const std::filesystem::path lock_path = path.string() + ".lock";
    const int lfd = ::open(lock_path.c_str(), O_RDWR | O_CREAT, 0600);
    if (lfd < 0)
        throw std::runtime_error("vote journal: cannot open lock " + lock_path.string());
    if (::flock(lfd, LOCK_EX | LOCK_NB) != 0) {
        ::close(lfd);
        throw std::runtime_error("vote journal: " + path.string() +
                                 " is already held by another process");
    }

    // Remove any orphaned temp file from a prior crash mid-write (never renamed
    // ⇒ never emitted on the wire).
    const std::filesystem::path tmp_path = path.string() + ".tmp";
    (void)::unlink(tmp_path.c_str());

    std::vector<std::uint8_t> raw;
    bool file_exists = false;
    if (!read_all_if_exists(path, raw, file_exists)) {
        ::flock(lfd, LOCK_UN);
        ::close(lfd);
        throw std::runtime_error("vote journal: cannot read " + path.string());
    }

    std::uint64_t finalized = 0;
    std::map<std::uint64_t, VoteRecord> bindings;
    if (file_exists) {
        try {
            decode_snapshot(raw, finalized, bindings);
        } catch (...) {
            ::flock(lfd, LOCK_UN);
            ::close(lfd);
            throw;
        }
    }

    return VoteJournal(path, lfd, finalized, std::move(bindings));
}

VoteRefusal VoteJournal::check_locked(const lux::consensus::VotePosition& pos, bool accept,
                                      std::vector<std::uint8_t>& out_msg,
                                      bool& already_exact) const {
    already_exact = false;
    out_msg       = lux::consensus::canonical_vote_message(pos, accept);
    if (out_msg.size() != kVoteMsgLen) return VoteRefusal::InvalidStatement;

    // Monotonic high-water mark: never sign at or below a finalized height
    // (also closes height 0 unconditionally when finalized_through_ == 0).
    if (pos.height <= finalized_through_) return VoteRefusal::BelowHighWaterMark;

    const auto cid = lux::consensus::canonical_id_of(pos);
    const auto it  = bindings_.find(pos.height);
    if (it == bindings_.end()) return VoteRefusal::None;

    const VoteRecord& standing = it->second;
    if (standing.message == out_msg) {
        already_exact = true;
        return VoteRefusal::None;
    }

    // A different canonical block at the same height (same or different round)
    // is strict equivocation.
    if (standing.canonical_id != cid) return VoteRefusal::Equivocation;

    // Same canonical block, but same or lower round with different statement
    // (e.g., flipped accept bit, changed execution_state_root, or round regression).
    if (pos.round <= standing.round) return VoteRefusal::Equivocation;

    // Strictly higher round for the same canonical block: every other signed
    // axis must remain identical.
    if (!same_statement_except_round(standing.message, out_msg)) return VoteRefusal::Equivocation;

    return VoteRefusal::None;
}

VoteRefusal VoteJournal::check(const lux::consensus::VotePosition& pos, bool accept) const {
    const std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::uint8_t> msg;
    bool exact = false;
    return check_locked(pos, accept, msg, exact);
}

VoteRefusal VoteJournal::admit(const lux::consensus::VotePosition& pos, bool accept) {
    const std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::uint8_t> msg;
    bool exact = false;
    const VoteRefusal r = check_locked(pos, accept, msg, exact);
    if (r != VoteRefusal::None) return r;
    if (exact) return VoteRefusal::None;  // already durable on disk

    VoteRecord rec;
    rec.height       = pos.height;
    rec.round        = pos.round;
    rec.canonical_id = lux::consensus::canonical_id_of(pos);
    rec.message      = std::move(msg);

    auto next         = bindings_;
    next[pos.height]  = rec;
    const auto encoded = encode_snapshot(finalized_through_, next);
    if (!write_file_atomic(path_, encoded)) return VoteRefusal::NotDurable;

    bindings_ = std::move(next);
    return VoteRefusal::None;
}

bool VoteJournal::advance_high_water_mark(std::uint64_t height) {
    const std::lock_guard<std::mutex> lock(mu_);
    if (height <= finalized_through_) return true;

    // Compact slots strictly below `height`, retaining the tip slot `height`
    // as a second belt alongside the durable high-water mark.
    std::map<std::uint64_t, VoteRecord> pruned;
    for (const auto& [h, rec] : bindings_) {
        if (h >= height) pruned.emplace(h, rec);
    }

    const auto encoded = encode_snapshot(height, pruned);
    if (!write_file_atomic(path_, encoded)) return false;

    finalized_through_ = height;
    bindings_          = std::move(pruned);
    return true;
}

std::uint64_t VoteJournal::finalized_through() const {
    const std::lock_guard<std::mutex> lock(mu_);
    return finalized_through_;
}

std::size_t VoteJournal::binding_count() const {
    const std::lock_guard<std::mutex> lock(mu_);
    return bindings_.size();
}

std::optional<VoteRecord> VoteJournal::standing(std::uint64_t height) const {
    const std::lock_guard<std::mutex> lock(mu_);
    const auto it = bindings_.find(height);
    if (it == bindings_.end()) return std::nullopt;
    return it->second;
}

bool VoteJournal::exists() const noexcept {
    struct stat st {};
    if (::stat(path_.c_str(), &st) == 0) return true;
    return errno != ENOENT;
}

}  // namespace lux::node

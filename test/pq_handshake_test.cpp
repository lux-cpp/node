// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// pq_handshake_test.cpp — the strict-PQ peer handshake, in two halves that
// check different things, because either alone would pass while the wire was
// wrong.
//
// The first half is known-answer. Three derivations decide every byte the
// handshake commits to, and all three are pure functions with no key material
// in them, so the Go implementation can be asked directly for the answer. The
// hexadecimal below was PRINTED BY GO — `ids.NodeIDSchemeMLDSA65.DeriveMLDSA`,
// `kem.HashTranscript` and `KEMSession.DeriveAEADKey`, called on these exact
// inputs — and pasted here unaltered. Nothing in this repository can produce
// those strings, which is the point: a round trip between two C++ ends proves
// only that this port agrees with itself, and a port that agrees with itself
// about the wrong domain string, the wrong left_encode, or the wrong output
// length is precisely the failure that reaches production.
//
// The second half is a real socket. `run_initiator` is driven over an
// AF_UNIX stream pair against a responder written from `RespondHandshake`,
// through the same `pq::frame` / `pq::body_size` the peer path uses, so the
// framing, the FIPS 204 context strings, the signature transcript and the
// NodeID binding are all exercised on bytes that crossed a file descriptor.
// The two ends then compare the AEAD key they each derived. That comparison
// is the one that catches an asymmetric transcript: the responder builds the
// RESPONSE ALONE from its own fields, while the initiator recovers it from a
// parse, so a side that folds the whole INIT back into the binding derives a
// different key and the handshake that "succeeded" is caught here.

#include "lux/node/peer.hpp"
#include "lux/node/peer_wire.hpp"
#include "lux/node/pq_handshake.hpp"

#ifdef LUX_NODE_HAS_ZSTD
#include <zstd.h>
#endif

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace pq = lux::node::pq;

namespace {

int g_fail = 0;
void check(bool ok, const std::string& what) {
    std::printf("  %s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

std::string hex(std::span<const std::uint8_t> b) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (auto c : b) { s += d[c >> 4]; s += d[c & 0xF]; }
    return s;
}


void put_u32_be(std::vector<std::uint8_t>& b, std::uint32_t v) {
    b.push_back(std::uint8_t(v >> 24));
    b.push_back(std::uint8_t(v >> 16));
    b.push_back(std::uint8_t(v >> 8));
    b.push_back(std::uint8_t(v));
}
void append_lp(std::vector<std::uint8_t>& b, std::span<const std::uint8_t> d) {
    put_u32_be(b, std::uint32_t(d.size()));
    b.insert(b.end(), d.begin(), d.end());
}

// ── the socket, blocking with a bound ───────────────────────────────────
// Both ends are blocking, and both carry a receive timeout, so a side that
// stops talking fails the test in five seconds instead of hanging the suite
// forever. A non-blocking pair would need this file to reimplement the
// reassembly `FrameReader` already owns, and would test that instead of the
// handshake.
//
// Writing to a socket whose peer has gone raises SIGPIPE, and the default
// disposition of SIGPIPE kills the process — a test that dies that way looks
// like a failure with no failing assertion in its output, which is worse than
// the bug it was meant to find. The two platforms disarm it in two places:
// BSD and Darwin take a socket option, Linux takes a send flag. Both are set
// below, and each is a no-op where the other applies.
#ifdef MSG_NOSIGNAL
inline constexpr int kSendFlags = MSG_NOSIGNAL;
#else
inline constexpr int kSendFlags = 0;
#endif

void no_sigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int on = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#else
    (void)fd;
#endif
}

void write_all(int fd, std::span<const std::uint8_t> data) {
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::send(fd, data.data() + off, data.size() - off, kSendFlags);
        if (n <= 0) throw std::runtime_error("send failed");
        off += std::size_t(n);
    }
}

std::vector<std::uint8_t> read_exact(int fd, std::size_t want) {
    std::vector<std::uint8_t> out(want);
    std::size_t got = 0;
    while (got < want) {
        const ssize_t n = ::recv(fd, out.data() + got, want - got, 0);
        if (n <= 0) throw std::runtime_error("recv failed or peer hung up");
        got += std::size_t(n);
    }
    return out;
}

void write_frame(int fd, std::span<const std::uint8_t> body) { write_all(fd, pq::frame(body)); }

std::vector<std::uint8_t> read_frame(int fd) {
    const auto header = read_exact(fd, 4);
    return read_exact(fd, pq::body_size(std::span<const std::uint8_t, 4>(header.data(), 4)));
}

// ── the responder ───────────────────────────────────────────────────────
// `RespondHandshake` plus `RunPQHandshakeConn`'s ingress branch, transcribed:
// parse INIT, verify it under the initiator context, encapsulate, sign
// init.canonicalBytes() ++ its own fields under the responder context, and
// bind the transcript from the RESPONSE ALONE.

struct Responder {
    std::vector<std::uint8_t>    pk, sk;
    std::array<std::uint8_t, 32> aead{};
    bool                          init_signature_ok   = false;
    bool                          finish_signature_ok = false;
    // Why this responder gave up, when it did. Empty means it did not.
    std::string                   failed;

    // Knobs for the refusal cases. Each one changes exactly one byte of what
    // a correct responder would say.
    std::uint8_t                 version = pq::kProtocolVersionV2;
    std::uint8_t                 profile = pq::kProfileStrictPQ;
    std::array<std::uint8_t, 32> chain{};
    std::vector<std::uint8_t>    channel;
    bool                         lie_about_node_id = false;
    bool                         corrupt_signature = false;
    bool                         expect_finish     = true;

    Responder() {
        const auto id = pq::Identity::make();
        pk            = id.public_key();
        sk            = id.secret_key();
    }

    void serve(int fd) {
        const auto init = read_frame(fd);

        // Parse INIT. Positions are fixed by the field widths above the two
        // length-prefixed keys: 1 + 1 + 32 + 1 + 20.
        std::size_t at = 1 + 1 + 32 + 1 + 20;
        auto take = [&] {
            const std::uint32_t n = (std::uint32_t(init[at]) << 24) | (std::uint32_t(init[at + 1]) << 16) |
                                    (std::uint32_t(init[at + 2]) << 8) | std::uint32_t(init[at + 3]);
            at += 4;
            std::vector<std::uint8_t> v(init.begin() + std::ptrdiff_t(at),
                                        init.begin() + std::ptrdiff_t(at + n));
            at += n;
            return v;
        };
        const auto init_mldsa_pub = take();
        const auto init_kem_pub   = take();
        const std::size_t prefix_len = at;  // transcriptPrefix ends where Sig begins
        const auto init_sig = take();

        init_signature_ok = pq::verify(
            init_mldsa_pub, pq::kContextInitiator,
            pq::channel_bound(std::span<const std::uint8_t>(init.data(), prefix_len), channel),
            init_sig);

        const auto encap = pq::kem_encapsulate(init_kem_pub);
        if (!encap) throw std::runtime_error("mlkem768_encapsulate failed");
        const auto& ct     = encap->ciphertext;
        const auto& shared = encap->shared_secret;

        auto node_id = pq::derive_node_id(pk);
        if (lie_about_node_id) node_id[0] ^= 0xFF;

        std::vector<std::uint8_t> fields;
        fields.push_back(version);
        fields.push_back(profile);
        fields.insert(fields.end(), chain.begin(), chain.end());
        fields.push_back(pq::kKEMSchemeMLKEM768);
        fields.insert(fields.end(), node_id.begin(), node_id.end());
        append_lp(fields, pk);
        append_lp(fields, ct);

        std::vector<std::uint8_t> signed_over = init;
        signed_over.insert(signed_over.end(), fields.begin(), fields.end());

        std::vector<std::uint8_t> sig =
            pq::sign(sk, pq::kContextResponder, pq::channel_bound(signed_over, channel));
        if (sig.empty()) {
            failed = "pq::sign (responder) failed";
            throw std::runtime_error(failed);
        }
        if (corrupt_signature) sig[0] ^= 0x01;

        std::vector<std::uint8_t> resp = fields;
        append_lp(resp, sig);

        const auto bound = pq::bind_transcript(init, resp, pq::kProfileStrictPQ,
                                               std::array<std::uint8_t, 32>{}, init_mldsa_pub, pk);
        aead = pq::aead_key(pq::kKEMSchemeMLKEM768, shared, pq::transcript_hash(bound));

        write_frame(fd, resp);

        if (expect_finish) {
            const auto finish_sig = read_frame(fd);
            finish_signature_ok = pq::verify(
                init_mldsa_pub, pq::kContextFinish, pq::channel_bound(bound, channel), finish_sig);
        }
    }
};

// A pair of connected stream sockets, each with a receive timeout.
struct Pair {
    int a = -1, b = -1;
    Pair() {
        int fds[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) throw std::runtime_error("socketpair failed");
        a = fds[0];
        b = fds[1];
        // Thirty seconds is not a latency budget — a handshake here costs
        // tens of milliseconds. It is only there so a side that stops talking
        // ends the test instead of wedging the suite, and it is set far above
        // anything a loaded machine can produce so that scheduling delay can
        // never be read as a protocol failure.
        timeval tv{30, 0};
        for (int fd : {a, b}) {
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            no_sigpipe(fd);
        }
    }
    ~Pair() {
        if (a >= 0) ::close(a);
        if (b >= 0) ::close(b);
    }
};

// A thread that is joined however this scope ends. A `std::thread` still
// joinable when it is destroyed calls `std::terminate`, so a path that leaves
// one behind turns a readable assertion failure into a process that dies with
// no failing line in its output.
struct Join {
    std::thread t;
    ~Join() {
        if (t.joinable()) t.join();
    }
};

// One handshake against `r`, initiator on one end and `r.serve` on a thread
// at the other. A responder that throws closes its end, so the initiator sees
// end-of-stream at once rather than waiting out its receive timeout.
pq::Outcome exchange(const pq::Identity& id, Responder& r,
                     std::span<const std::uint8_t> initiator_channel = {}) {
    Pair p;
    Join responder{std::thread([&] {
        try {
            r.serve(p.b);
        } catch (...) {
            ::shutdown(p.b, SHUT_RDWR);
        }
    })};
    pq::Outcome out;
    try {
        out = pq::run_initiator(
            id, [&](std::span<const std::uint8_t> body) { write_frame(p.a, body); },
            [&] { return read_frame(p.a); }, {}, initiator_channel);
    } catch (const std::exception& e) {
        out.ok    = false;
        out.error = e.what();
    }
    return out;
}

}  // namespace

int main() {
    std::printf("================================================================================\n");
    std::printf("node PQ HANDSHAKE — the strict-PQ peer handshake, against Go's own answers\n");
    std::printf("================================================================================\n");

    // ── 1. Known-answer: the NodeID derivation ──────────────────────────
    // ids.NodeIDSchemeMLDSA65.DeriveMLDSA(chainID, pubKey), first 20 bytes of
    // SHAKE256-384 over left_encode-framed "NODE_ID_V1", chain, scheme, key.
    std::printf("\nDeriveMLDSA (luxfi/ids), answers printed by Go:\n");
    {
        std::vector<std::uint8_t> pub(1952);
        for (std::size_t i = 0; i < pub.size(); ++i) pub[i] = std::uint8_t(i * 7 % 251);

        const auto id = pq::derive_node_id(pub);
        check(hex(id) == "94d642e344455e1edf479aece51d5c139c0e42a7",
              "a 1952-byte ML-DSA-65 key under ids.Empty derives Go's NodeID");

        // The chain id is a real field, not padding: the same key on another
        // chain is another validator, which is what stops a cross-chain
        // replay of a registration.
        std::array<std::uint8_t, 32> chain{};
        for (std::size_t i = 0; i < chain.size(); ++i) chain[i] = std::uint8_t(0xA0 + i);
        check(hex(pq::derive_node_id(pub, chain)) == "1c9b9987eb447b3eec1e261376f1f953a6f77d6e",
              "the same key under a non-zero chain id derives a different NodeID, Go's");

        // A three-byte key exercises a left_encode of a length that is not a
        // round number of bytes, where an off-by-one in the SP 800-185
        // framing would otherwise stay hidden.
        const std::vector<std::uint8_t> lux{'l', 'u', 'x'};
        check(hex(pq::derive_node_id(lux)) == "98c9bde92f13f06742421278e07bcdd85ece992f",
              "a 3-byte key derives Go's NodeID, so left_encode agrees on short lengths");
    }

    // ── 2. Known-answer: the transcript hash and the session key ────────
    std::printf("\nkem.HashTranscript and KEMSession.DeriveAEADKey, answers printed by Go:\n");
    {
        const std::string_view msg = "NODE_TRANSCRIPT vector 0123456789";
        const auto             th  = pq::transcript_hash(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(msg.data()), msg.size()));
        check(hex(th) == "dc54f333215b2e5d6c07e9e7801e7596f49ca467165e7b0acaed560b67ea2346"
                         "9a96796197aba596bcae9335effc0545",
              "TupleHash256 over one element, customization NODE_TRANSCRIPT_V1, matches Go");

        check(hex(pq::transcript_hash({})) == "82738f39b7ee3bb80a5e7f04dcd169b0f3982e443dbd6fcdce9aa312"
                                              "694ab3dcb39a454c0cc8972097d838963d63024c",
              "the empty transcript hashes to Go's value, pinning the right_encode tail");

        std::array<std::uint8_t, 32> ss{};
        for (std::size_t i = 0; i < ss.size(); ++i) ss[i] = std::uint8_t(i);
        std::array<std::uint8_t, 48> th_fixed{};
        for (std::size_t i = 0; i < th_fixed.size(); ++i) th_fixed[i] = std::uint8_t(255 - i);

        check(hex(pq::aead_key(pq::kKEMSchemeMLKEM768, ss, th_fixed)) ==
                  "0c688297d061d730faec2b16982d5cad583197d783fbfc7fb2df9379e054cc81",
              "cSHAKE256(KEMDerive, NODE_AEAD_V1) over scheme+secret+transcript matches Go");

        // The scheme byte is inside the key derivation, so ML-KEM-1024 over
        // the identical secret and transcript is a different session key.
        check(hex(pq::aead_key(0x02, ss, th_fixed)) ==
                  "ab6365fd40f3c399d3ac73dd425ff80b4c887774435c65d196463e953eca91a9",
              "the scheme byte reaches the key: 0x02 gives Go's ML-KEM-1024 answer");
    }

    // ── 3. Framing ──────────────────────────────────────────────────────
    // ── the ABI itself ──────────────────────────────────────────────────────
    //
    // THE ONE THING NO COMPILER CHECKS. `mldsa65_sign_ctx_det` and
    // `mldsa65_verify_ctx` take four (char*, int) pairs, so every permutation of
    // secret, message and context compiles, links and runs. Two builds of
    // libluxcrypto have shipped with the message and the context the other way
    // round from each other, and this file has been on both sides of it.
    //
    // A SHORT MESSAGE CANNOT TELL THEM APART. FIPS 204 caps a context at 255
    // bytes and says nothing about message length, so with the two swapped
    // everything up to 255 bytes still signs and verifies; 256 and up return
    // -2. Measured against the published library:
    //
    //   length     1  100  254  255  256  512  3199  6512  9615  16384
    //   correct    0    0    0    0    0    0     0     0     0      0
    //   swapped    0    0    0    0   -2   -2    -2    -2    -2     -2
    //
    // So this signs 6512 bytes — the length of a real INIT — and refuses to
    // believe a shorter one would have told us anything.
    std::printf("\nThe C ABI, round-tripped (the order nothing else checks):\n");
    {
        const auto id = pq::Identity::make();

        std::vector<std::uint8_t> transcript(6512, 0xAB);
        const auto sig = pq::sign(id.secret_key(), pq::kContextInitiator, transcript);
        check(!sig.empty(), "a 6512-byte transcript signs — the length of a real INIT");
        check(pq::verify(id.public_key(), pq::kContextInitiator, transcript, sig),
              "and verifies under the context it was signed with");
        check(!pq::verify(id.public_key(), pq::kContextResponder, transcript, sig),
              "and not under the other role's context");

        // Deterministic, which is what lets a handshake be published.
        const auto again = pq::sign(id.secret_key(), pq::kContextInitiator, transcript);
        check(again == sig, "signing it twice gives the same bytes");

        // The boundary that hides a swap: 255 bytes proves nothing, 256 does.
        const std::vector<std::uint8_t> under(255, 0xCD), over(256, 0xCD);
        const auto                      su = pq::sign(id.secret_key(), pq::kContextInitiator, under);
        const auto                      so = pq::sign(id.secret_key(), pq::kContextInitiator, over);
        check(!su.empty() && pq::verify(id.public_key(), pq::kContextInitiator, under, su),
              "255 bytes signs and verifies — as it would with the arguments swapped");
        check(!so.empty() && pq::verify(id.public_key(), pq::kContextInitiator, over, so),
              "256 bytes does too, which is the byte that says the order is right");
    }

    std::printf("\nFraming (network/peer/pq_frame.go), 4-byte big-endian, 16 KiB:\n");
    {
        const std::vector<std::uint8_t> body{0xDE, 0xAD, 0xBE, 0xEF};
        const auto                      f = pq::frame(body);
        check(f.size() == 8 && f[0] == 0 && f[1] == 0 && f[2] == 0 && f[3] == 4,
              "a frame is a 4-byte big-endian length and the payload, with no tag byte");
        check(pq::body_size(std::span<const std::uint8_t, 4>(f.data(), 4)) == 4,
              "the header reads back as the payload length");

        bool refused = false;
        try {
            const std::array<std::uint8_t, 4> over{0x00, 0x00, 0x40, 0x01};  // 16385
            (void)pq::body_size(over);
        } catch (const std::exception&) { refused = true; }
        check(refused, "one byte over the 16 KiB cap is refused before any buffer is allocated");

        const std::array<std::uint8_t, 4> at_cap{0x00, 0x00, 0x40, 0x00};  // 16384
        check(pq::body_size(at_cap) == pq::kFrameMax, "the cap itself is admissible, not off by one");
    }

    // ── 4. bindAEADTranscript ───────────────────────────────────────────
    std::printf("\nbindAEADTranscript, by length:\n");
    {
        const std::vector<std::uint8_t> init(100, 0x11), resp(50, 0x22), ipub(8, 0x33), rpub(9, 0x44);
        const auto bound = pq::bind_transcript(init, resp, 0x01, {}, ipub, rpub);
        check(bound.size() == 100 + 50 + 1 + 32 + 8 + 9,
              "the binding is each input exactly once — a duplicated message shows up here");
        check(bound[100 + 50] == 0x01 && bound.back() == 0x44,
              "profile follows the two messages, and the responder's key is last");
    }

    // ── 5. The handshake, over a socket ─────────────────────────────────
    std::printf("\nOver an AF_UNIX stream pair, against a responder built from RespondHandshake:\n");
    const auto dir = std::filesystem::temp_directory_path() / "node-pq-handshake-test";
    std::filesystem::remove_all(dir);
    const auto id = pq::Identity::open(dir);

    {
        Responder r;
        const std::vector<std::uint8_t> ch(32, 0x5A);
        r.channel      = ch;
        const auto out = exchange(id, r, ch);
        check(out.ok, std::string("the V2 handshake completes") + (out.ok ? "" : ": " + out.error));
        check(r.failed.empty(), "the responder got through its own half: " +
                                    (r.failed.empty() ? std::string("no complaint") : r.failed));
        check(r.init_signature_ok,
              "the responder verifies this node's INIT under NODE_PQ_HANDSHAKE_V2/initiator");
        check(r.finish_signature_ok,
              "the responder verifies this node's 3rd FINISH frame under NODE_PQ_HANDSHAKE_V2/finish");
        check(out.peer_node_id == pq::derive_node_id(r.pk),
              "the peer NodeID returned is the one its ML-DSA key derives");
        check(out.peer_mldsa_pub == r.pk, "the peer's ML-DSA key survives the round trip intact");
        check(out.aead_key == r.aead,
              "both ends derive the SAME session key — the transcripts agree byte for byte");
        std::printf("       session key %s\n", hex(out.aead_key).c_str());
        std::printf("       peer NodeID %s\n", hex(out.peer_node_id).c_str());
    }

    // Full C++ run_initiator <-> run_responder V2 exchange with 32-byte channel.
    {
        const auto other = pq::Identity::make();
        const std::vector<std::uint8_t> ch(32, 0x3C);
        Pair p;
        pq::Outcome resp_out;
        Join responder{std::thread([&] {
            resp_out = pq::run_responder(
                other, [&](std::span<const std::uint8_t> body) { write_frame(p.b, body); },
                [&] { return read_frame(p.b); }, {}, ch);
        })};
        const auto init_out = pq::run_initiator(
            id, [&](std::span<const std::uint8_t> body) { write_frame(p.a, body); },
            [&] { return read_frame(p.a); }, {}, ch);
        responder.t.join();
        check(init_out.ok && resp_out.ok, "C++ run_initiator <-> run_responder V2 completes");
        check(init_out.aead_key == resp_out.aead_key, "both sides derive identical V2 AEAD key");
        check(init_out.peer_node_id == other.node_id() && resp_out.peer_node_id == id.node_id(),
              "both sides bind each other's ML-DSA NodeID");
    }

    // Strict V1 (0x01) downgrade refusal on BOTH initiator and responder sides.
    {
        Responder r;
        r.version       = 0x01;
        r.expect_finish = false;
        const auto out  = exchange(id, r);
        check(!out.ok, "initiator refuses V1 (0x01) RESP downgrade: " + out.error);
    }
    {
        const auto other = pq::Identity::make();
        Pair p;
        Join v1_client{std::thread([&] {
            std::vector<std::uint8_t> init_v1;
            init_v1.push_back(0x01);  // V1 downgraded version byte
            init_v1.push_back(pq::kProfileStrictPQ);
            init_v1.insert(init_v1.end(), 32, 0);
            init_v1.push_back(pq::kKEMSchemeMLKEM768);
            const auto nid = id.node_id();
            init_v1.insert(init_v1.end(), nid.begin(), nid.end());
            append_lp(init_v1, id.public_key());
            std::vector<std::uint8_t> dummy_kem(pq::kMLKEM768PublicKeySize, 0x11);
            append_lp(init_v1, dummy_kem);
            std::vector<std::uint8_t> dummy_sig(pq::kMLDSA65SignatureSize, 0x22);
            append_lp(init_v1, dummy_sig);
            write_frame(p.a, init_v1);
        })};
        const auto out = pq::run_responder(
            other, [&](std::span<const std::uint8_t> body) { write_frame(p.b, body); },
            [&] { return read_frame(p.b); });
        check(!out.ok, "responder refuses V1 (0x01) INIT downgrade: " + out.error);
    }

    // Channel binding mismatch MUST fail.
    {
        Responder r;
        r.channel       = std::vector<std::uint8_t>(32, 0xAA);
        r.expect_finish = false;
        const std::vector<std::uint8_t> other_ch(32, 0xBB);
        const auto out = exchange(id, r, other_ch);
        check(!out.ok, "mismatched TLS channel exporter is refused: " + out.error);
    }

    // Each refusal below is a byte a hostile or misconfigured peer controls.
    {
        Responder r;
        r.profile       = 0x02;  // peer.ProfilePermissive
        r.expect_finish = false;
        const auto out  = exchange(id, r);
        check(!out.ok, "a responder answering with another profile is refused: " + out.error);
    }
    {
        Responder r;
        r.chain[0]      = 0x01;
        r.expect_finish = false;
        const auto out  = exchange(id, r);
        check(!out.ok, "a responder answering for another chain is refused: " + out.error);
    }
    {
        Responder r;
        r.lie_about_node_id = true;
        r.expect_finish     = false;
        const auto out      = exchange(id, r);
        check(!out.ok, "a NodeID its own key does not derive is refused: " + out.error);
    }
    {
        Responder r;
        r.corrupt_signature = true;
        r.expect_finish     = false;
        const auto out      = exchange(id, r);
        check(!out.ok, "one flipped signature bit is refused: " + out.error);
    }

    // A truncated RESP is a stranger's bytes, not a transport failure: the
    // handshake reports it rather than letting an exception out of a decoder.
    {
        Pair p;
        Join responder{std::thread([&] {
            try {
                (void)read_frame(p.b);
                const std::vector<std::uint8_t> stub{pq::kProtocolVersionV2, pq::kProfileStrictPQ};
                write_frame(p.b, stub);
            } catch (...) {
                ::shutdown(p.b, SHUT_RDWR);
            }
        })};
        pq::Outcome out;
        try {
            out = pq::run_initiator(
                id, [&](std::span<const std::uint8_t> body) { write_frame(p.a, body); },
                [&] { return read_frame(p.a); });
        } catch (const std::exception& e) {
            out.ok    = false;
            out.error = "escaped: " + std::string(e.what());
        }
        check(!out.ok && out.error.rfind("escaped:", 0) != 0,
              "a truncated RESP is an outcome, not an exception: " + out.error);
    }

    // Devnet (3) StrictPQ convergence (matching Go genesis v1.16.27 8dcc494).
    std::printf("\nStrictPQ network profile convergence (including devnet 3):\n");
    {
        using lux::node::peer::Profile;
        using lux::node::peer::profile_of;
        check(profile_of(1) == Profile::StrictPQ, "mainnet (1) is Profile::StrictPQ");
        check(profile_of(2) == Profile::StrictPQ, "testnet (2) is Profile::StrictPQ");
        check(profile_of(3) == Profile::StrictPQ, "devnet (3) is Profile::StrictPQ (genesis v1.16.27)");
        check(profile_of(1337) == Profile::StrictPQ, "localnet (1337) is Profile::StrictPQ");
    }

#ifdef LUX_NODE_HAS_ZSTD
    // Tag::CompressedZstd (1) frame decompression + nested refusal.
    std::printf("\nTag::CompressedZstd (1) frame decompression:\n");
    {
        namespace pw = lux::node::peer_wire;
        pw::Writer inner_w;
        inner_w.u32(100);
        inner_w.u32(0);
        const auto inner_framed = inner_w.frame(pw::Tag::Pong);
        // Strip the 4-byte length prefix so inner_body is [Tag::Pong][u32(100)][u32(0)].
        const std::vector<std::uint8_t> inner_body(inner_framed.begin() + 4, inner_framed.end());

        std::vector<std::uint8_t> compressed(ZSTD_compressBound(inner_body.size()));
        const std::size_t csize =
            ZSTD_compress(compressed.data(), compressed.size(), inner_body.data(), inner_body.size(), 1);
        check(!ZSTD_isError(csize), "zstd compresses inner Pong body");
        compressed.resize(csize);

        pw::Writer outer_w;
        outer_w.bytes(compressed);
        const auto outer_framed = outer_w.frame(pw::Tag::CompressedZstd);
        const std::vector<std::uint8_t> outer_body(outer_framed.begin() + 4, outer_framed.end());

        const auto unwrapped = lux::node::peer::unwrap_zstd_frame(outer_body);
        check(unwrapped == inner_body, "unwrap_zstd_frame recovers exact inner [tag][body]");

        // Nested CompressedZstd MUST be refused (single-level only).
        std::vector<std::uint8_t> double_c(ZSTD_compressBound(outer_body.size()));
        const std::size_t dcsize =
            ZSTD_compress(double_c.data(), double_c.size(), outer_body.data(), outer_body.size(), 1);
        double_c.resize(dcsize);
        pw::Writer dbl_w;
        dbl_w.bytes(double_c);
        const auto dbl_framed = dbl_w.frame(pw::Tag::CompressedZstd);
        const std::vector<std::uint8_t> dbl_body(dbl_framed.begin() + 4, dbl_framed.end());
        bool rejected_nested = false;
        try {
            (void)lux::node::peer::unwrap_zstd_frame(dbl_body);
        } catch (const std::exception&) { rejected_nested = true; }
        check(rejected_nested, "nested CompressedZstd frame is strictly refused");
    }
#endif

    // The identity is the node's, not the session's: a second open of the
    // same directory is the same validator.
    {
        const auto again = pq::Identity::open(dir);
        check(again.node_id() == id.node_id() && again.public_key() == id.public_key(),
              "reopening the key directory yields the same validator, not a new one");
    }
    std::filesystem::remove_all(dir);

    std::printf("--------------------------------------------------------------------------------\n");
    if (g_fail) {
        std::printf("==== node PQ HANDSHAKE: FAIL (%d) ====\n", g_fail);
        return 1;
    }
    std::printf("==== node PQ HANDSHAKE: PASS — Go's answers, and one key from two ends ====\n");
    return 0;
}

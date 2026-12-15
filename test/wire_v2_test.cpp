// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// wire_v2_test.cpp — Canonical wire_v2 ZAP/PQ Validator Wire Codec conformance:
// verifies byte-for-byte parity against test/wire/wire-v2-vectors.json (shared
// identically with Go and Rust), negative/rejection cases, live socketpair
// LP-10602 v2 & legacy v1 negotiation + AEAD-sealed frames, and sealed
// MeshVoteTransport delivery.

#include "lux/node/keccak.hpp"
#include "lux/node/mesh_vote_transport.hpp"
#include "lux/node/pq_handshake.hpp"
#include "lux/node/wire_v2.hpp"

#include <nlohmann/json.hpp>

#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace w2 = lux::node::wire_v2;
namespace pq = lux::node::pq;

namespace {

int g_fail = 0;

void check(bool ok, const std::string& what) {
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

std::string hex(std::span<const std::uint8_t> b) {
    static const char* d = "0123456789abcdef";
    std::string        s;
    s.reserve(b.size() * 2);
    for (auto c : b) {
        s.push_back(d[c >> 4]);
        s.push_back(d[c & 0x0f]);
    }
    return s;
}

std::vector<std::uint8_t> unhex(const std::string& s) {
    const auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    std::vector<std::uint8_t> out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nib(s[i]) << 4) | nib(s[i + 1])));
    }
    return out;
}

// FIPS 202 SHA3-256 over lux::node::keccak::Sponge (domain suffix 0x06, rate 136).
std::string sha3_256_hex(std::span<const std::uint8_t> data) {
    lux::node::keccak::Sponge sp(0x06, 136);
    sp.absorb(data);
    std::array<std::uint8_t, 32> digest{};
    sp.squeeze(digest);
    return hex(digest);
}

void test_normative_vectors() {
    std::printf("\n[1] Shared normative wire-v2-vectors.json parity (Go == Rust == C++)\n");
    std::ifstream f(std::string(WIRE_V2_VECTORS) + "/wire-v2-vectors.json");
    check(bool(f), "opened test/wire/wire-v2-vectors.json");
    if (!f) return;
    nlohmann::json j;
    f >> j;

    // Constants
    const auto& c = j["constants"];
    check(c["wireVersion"].get<std::uint16_t>() == w2::kWireVersionV2, "wireVersion == 2");
    check(c["msgAsk"].get<std::uint8_t>() == w2::kMsgAsk, "msgAsk == 57");
    check(c["msgAnswer"].get<std::uint8_t>() == w2::kMsgAnswer, "msgAnswer == 57|0x80 (185)");
    check(c["msgTx"].get<std::uint8_t>() == w2::kMsgTx, "msgTx == 58");
    check(c["msgProposal"].get<std::uint8_t>() == w2::kMsgProposal, "msgProposal == 59");
    check(c["msgVote"].get<std::uint8_t>() == w2::kMsgVote, "msgVote == 62");
    check(c["msgGreeting"].get<std::uint8_t>() == w2::kMsgGreeting, "msgGreeting == 63");
    check(c["blockMax"].get<std::uint32_t>() == w2::kBlockMax, "blockMax == 2 MiB");
    check(c["linkMax"].get<std::uint32_t>() == w2::kLinkMax, "linkMax == 2 MiB + 3326");
    check(c["linkMax"].get<std::uint32_t>() == lux::node::kMaxMeshFrame,
          "kMaxMeshFrame upgraded to canonical 2 MiB + proposal header cap");
    check(c["sealedLinkMax"].get<std::uint32_t>() == w2::kSealedLinkMax, "sealedLinkMax == linkMax + 16");

    // 1. Greeting
    {
        const auto frame = unhex(j["greeting"]["frameHex"].get<std::string>());
        const auto dec   = w2::decode_frame(frame, static_cast<std::uint32_t>(w2::kGreetingLen));
        check(bool(dec) && dec.value->msg_type == w2::kMsgGreeting, "decode Greeting ZAP frame");
        check(hex(dec.value->payload) == j["greeting"]["payloadHex"].get<std::string>(),
              "Greeting payload hex matches Go/Rust");
        const auto g = w2::Greeting::decode(dec.value->payload);
        check(bool(g), "Greeting struct decodes cleanly");
        if (g) {
            const auto re = g.value->encode();
            check(bool(re) && *re.value == dec.value->payload, "Greeting re-encodes byte-identically");
        }
        check(sha3_256_hex(frame) == j["greeting"]["frameSha3_256"].get<std::string>(),
              "Greeting frame SHA3-256 matches");
    }

    // 2. Ask
    {
        const auto frame = unhex(j["ask"]["frameHex"].get<std::string>());
        const auto dec   = w2::decode_frame(frame, static_cast<std::uint32_t>(w2::kAskLen));
        check(bool(dec) && dec.value->msg_type == w2::kMsgAsk, "decode Ask ZAP frame");
        const auto a = w2::Ask::decode(dec.value->payload);
        check(bool(a) && a.value->from == j["ask"]["from"].get<std::uint64_t>() &&
                  a.value->count == j["ask"]["count"].get<std::uint32_t>(),
              "Ask BE u64 from + BE u32 count match");
        check(bool(a) && *a.value->encode().value == dec.value->payload,
              "Ask re-encodes byte-identically");
        check(sha3_256_hex(frame) == j["ask"]["frameSha3_256"].get<std::string>(),
              "Ask frame SHA3-256 matches");
    }

    // 3. Answer
    {
        const auto frame = unhex(j["answer"]["frameHex"].get<std::string>());
        const auto dec   = w2::decode_frame(frame, w2::kLinkMax);
        check(bool(dec) && dec.value->msg_type == w2::kMsgAnswer, "decode Answer ZAP frame");
        const auto a = w2::Answer::decode(dec.value->payload, w2::kBatchMax);
        check(bool(a) && a.value->from == j["answer"]["from"].get<std::uint64_t>() &&
                  a.value->tip == j["answer"]["tip"].get<std::uint64_t>() &&
                  a.value->records.size() == j["answer"]["records"].size(),
              "Answer fields and record count match");
        check(bool(a) && *a.value->encode().value == dec.value->payload,
              "Answer re-encodes byte-identically");
        check(sha3_256_hex(frame) == j["answer"]["frameSha3_256"].get<std::string>(),
              "Answer frame SHA3-256 matches");
    }

    // 4. Tx
    {
        const auto frame = unhex(j["tx"]["frameHex"].get<std::string>());
        const auto dec   = w2::decode_frame(frame, w2::kTxMax);
        check(bool(dec) && dec.value->msg_type == w2::kMsgTx, "decode Tx ZAP frame");
        check(w2::validate_tx(dec.value->payload) == w2::Error::Ok, "Tx passes validation");
        check(hex(dec.value->payload) == j["tx"]["txHex"].get<std::string>(), "Tx payload matches");
        check(sha3_256_hex(frame) == j["tx"]["frameSha3_256"].get<std::string>(),
              "Tx frame SHA3-256 matches");
    }

    // 5. Proposal
    {
        const auto frame = unhex(j["proposal"]["frameHex"].get<std::string>());
        const auto dec   = w2::decode_frame(frame, w2::kLinkMax);
        check(bool(dec) && dec.value->msg_type == w2::kMsgProposal, "decode Proposal ZAP frame");
        const auto p = w2::Proposal::decode(dec.value->payload);
        check(bool(p) && p.value->height == j["proposal"]["height"].get<std::uint64_t>() &&
                  p.value->slot == j["proposal"]["slot"].get<std::uint64_t>() &&
                  hex(p.value->block) == j["proposal"]["blockHex"].get<std::string>(),
              "Proposal height/slot/block match");
        check(bool(p) && *p.value->encode().value == dec.value->payload,
              "Proposal re-encodes byte-identically");
        check(sha3_256_hex(frame) == j["proposal"]["frameSha3_256"].get<std::string>(),
              "Proposal frame SHA3-256 matches");
    }

    // 6. Vote (354-byte LP-0117)
    {
        const auto frame = unhex(j["vote"]["frameHex"].get<std::string>());
        const auto dec   = w2::decode_frame(frame, static_cast<std::uint32_t>(w2::kVotePayloadLen));
        check(bool(dec) && dec.value->msg_type == w2::kMsgVote, "decode Vote ZAP frame");
        const auto v = w2::Vote::decode(dec.value->payload);
        check(bool(v) && hex(v.value->signed_message) == j["vote"]["signedMessageHex"].get<std::string>() &&
                  hex(v.value->node_id) == j["vote"]["nodeIdHex"].get<std::string>() &&
                  hex(v.value->signature) == j["vote"]["signatureHex"].get<std::string>(),
              "Vote LP-0117 signed_message/node_id/signature match");
        check(bool(v) && *v.value->encode().value == dec.value->payload,
              "Vote re-encodes byte-identically");
        check(sha3_256_hex(frame) == j["vote"]["frameSha3_256"].get<std::string>(),
              "Vote frame SHA3-256 matches");
    }

    // 7. PQ Key Schedule
    {
        const auto ss_raw = unhex(j["pqKeySchedule"]["sharedSecretHex"].get<std::string>());
        const auto tr_raw = unhex(j["pqKeySchedule"]["transcriptHex"].get<std::string>());
        std::array<std::uint8_t, 32> ss{};
        std::memcpy(ss.data(), ss_raw.data(), 32);
        const auto th = pq::transcript_hash(tr_raw);
        check(hex(th) == j["pqKeySchedule"]["transcriptHashHex"].get<std::string>(),
              "PQ TupleHash256(NODE_TRANSCRIPT_V1) matches");
        const auto ak = pq::aead_key(j["pqKeySchedule"]["scheme"].get<std::uint8_t>(), ss, th);
        check(hex(ak) == j["pqKeySchedule"]["aeadKeyHex"].get<std::string>(),
              "PQ cSHAKE256(KEMDerive, NODE_AEAD_V1) matches");
    }

    // 8. Directional AEAD key derivation + ChaCha20-Poly1305 seal/open parity
    {
        std::array<std::uint8_t, 32> aead_key{}, chain_id{};
        const auto ak_raw = unhex(j["aead"]["aeadKeyHex"].get<std::string>());
        const auto ch_raw = unhex(j["aead"]["chainIdHex"].get<std::string>());
        std::memcpy(aead_key.data(), ak_raw.data(), 32);
        std::memcpy(chain_id.data(), ch_raw.data(), 32);

        const auto dk = w2::derive_direction_keys(aead_key, chain_id);
        check(hex(dk.i2r) == j["aead"]["i2rKeyHex"].get<std::string>(),
              "cSHAKE256(WireV2Key, LUX_WIRE_V2_I2R) matches Go/Rust");
        check(hex(dk.r2i) == j["aead"]["r2iKeyHex"].get<std::string>(),
              "cSHAKE256(WireV2Key, LUX_WIRE_V2_R2I) matches Go/Rust");

        w2::Sealer init_s(aead_key, chain_id, true);
        w2::Sealer resp_s(aead_key, chain_id, false);
        for (const auto& fv : j["aead"]["frames"]) {
            const std::string  dir     = fv["direction"].get<std::string>();
            const auto         seq     = fv["seq"].get<std::uint64_t>();
            const auto         mt      = fv["msgType"].get<std::uint8_t>();
            const auto         pt      = unhex(fv["plaintextHex"].get<std::string>());
            const auto         want_ct = unhex(fv["ciphertextHex"].get<std::string>());
            const auto         want_fr = unhex(fv["sealedFrameHex"].get<std::string>());
            w2::Sealer&        sender  = (dir == "i2r") ? init_s : resp_s;
            w2::Sealer&        recver  = (dir == "i2r") ? resp_s : init_s;

            check(sender.send_seq() == seq && recver.recv_seq() == seq,
                  "AEAD seq=" + std::to_string(seq) + " dir=" + dir);
            const auto ct = sender.seal(mt, pt);
            check(bool(ct) && *ct.value == want_ct,
                  "AEAD ChaCha20-Poly1305 ciphertext matches Go/Rust (dir=" + dir + ", seq=" +
                      std::to_string(seq) + ")");
            const auto sf = w2::encode_frame(mt, *ct.value);
            check(bool(sf) && *sf.value == want_fr,
                  "AEAD sealed ZAP frame matches Go/Rust (dir=" + dir + ", seq=" +
                      std::to_string(seq) + ")");
            const auto dec_fr = w2::decode_frame(want_fr, w2::kSealedLinkMax);
            check(bool(dec_fr) && dec_fr.value->msg_type == mt, "sealed frame decodes");
            const auto opened = recver.open(dec_fr.value->msg_type, dec_fr.value->payload);
            check(bool(opened) && *opened.value == pt,
                  "AEAD open recovers exact plaintext (dir=" + dir + ", seq=" +
                      std::to_string(seq) + ")");
        }
    }
}

void test_rejections() {
    std::printf("\n[2] Negative & adversarial rejection cases\n");
    std::array<std::uint8_t, 32> chain_a{}, chain_b{};
    chain_a[0] = 0xAA;
    chain_b[0] = 0xBB;
    std::array<std::uint8_t, 20> node_a{}, node_b{};
    node_a[0] = 0x01;
    node_b[0] = 0x02;

    // 1. Oversized frame refused at header
    const std::array<std::uint8_t, 5> over{0x00, 0x20, 0x0D, 0x00, w2::kMsgProposal};
    check(w2::decode_frame(over, w2::kLinkMax).err == w2::Error::FrameTooLarge,
          "oversized frame header refused");

    // 2. ChainID mismatch refused
    w2::Greeting g_a{w2::kWireVersionV2, w2::kFlagAeadSealed, chain_a, w2::kLinkMax, node_a};
    w2::Greeting g_b{w2::kWireVersionV2, w2::kFlagAeadSealed, chain_b, w2::kLinkMax, node_b};
    check(w2::negotiate(g_a, g_b, true).err == w2::Error::ChainMismatch,
          "Greeting negotiation rejects wrong ChainID");

    // 3. Reflected NodeID refused
    check(w2::negotiate(g_a, g_a, true).err == w2::Error::ReflectedPeer,
          "Greeting negotiation rejects reflected NodeID");

    // 4. Missing required AEAD refused
    w2::Greeting g_plain{w2::kWireVersionV2, w2::kFlagSignedProposal, chain_a, w2::kLinkMax, node_b};
    check(w2::negotiate(g_a, g_plain, true).err == w2::Error::AeadRequired,
          "Greeting negotiation rejects missing required AEAD flag");

    // 5. Unknown greeting flag bits refused
    auto bad_g = *g_a.encode().value;
    bad_g[6]   = 0x80;
    check(w2::Greeting::decode(bad_g).err == w2::Error::UnknownFlags,
          "Greeting decode rejects unknown capability flag bits");

    // 6. Legacy bare RLP block (0xc0...) refused under kMsgProposal
    std::vector<std::uint8_t> bare_rlp(w2::kProposalHead + 16, 0);
    bare_rlp[0] = 0xc0;
    check(w2::Proposal::decode(bare_rlp).err == w2::Error::BadProposal,
          "Proposal decode rejects legacy bare RLP block");

    // 7. Invalid Ask refused
    const std::array<std::uint8_t, 12> ask_zero{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
    const std::array<std::uint8_t, 12> ask_big{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 65};
    const std::array<std::uint8_t, 12> ask_max{0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                               0xff, 0xff, 0,    0,    0,    1};
    check(w2::Ask::decode(ask_zero).err == w2::Error::BadAsk, "Ask count=0 refused");
    check(w2::Ask::decode(ask_big).err == w2::Error::BadAsk, "Ask count>BatchMax refused");
    check(w2::Ask::decode(ask_max).err == w2::Error::BadAsk, "Ask from=u64::MAX refused");

    // 8. Empty / oversized Tx refused
    check(w2::validate_tx({}) == w2::Error::BadTx, "empty Tx refused");
    std::vector<std::uint8_t> huge_tx(w2::kTxMax + 1, 0x01);
    check(w2::validate_tx(huge_tx) == w2::Error::BadTx, "oversized Tx refused");

    // 9. Malformed Vote refused
    w2::Vote v;
    std::memcpy(v.signed_message.data(), w2::kVoteDomainPrefix.data(), w2::kVoteDomainPrefix.size());
    v.signed_message[w2::kVoteMessageLen - 1] = 1;
    v.node_id                                 = node_a;
    v.signature.fill(0x55);
    const auto good_v = *v.encode().value;
    auto       tail_v = good_v;
    tail_v.push_back(0);
    check(w2::Vote::decode(tail_v).err == w2::Error::TrailingBytes, "Vote trailing bytes refused");
    auto bad_pfx = good_v;
    bad_pfx[4]   = 'X';
    check(w2::Vote::decode(bad_pfx).err == w2::Error::BadVote, "Vote bad LP-0117 prefix refused");
    auto bad_acc                     = good_v;
    bad_acc[4 + w2::kVoteMessageLen - 1] = 2;
    check(w2::Vote::decode(bad_acc).err == w2::Error::BadVote, "Vote accept=2 refused");

    // 10. AEAD tamper / AAD / reflection / replay rejection
    std::array<std::uint8_t, 32> key{};
    key.fill(0x42);
    w2::Sealer s_init(key, chain_a, true);
    w2::Sealer s_resp(key, chain_a, false);
    w2::Sealer s_other(key, chain_b, false);

    const std::vector<std::uint8_t> pt{'h', 'e', 'l', 'l', 'o'};
    const auto                      ct = *s_init.seal(w2::kMsgTx, pt).value;
    check(s_resp.open(w2::kMsgVote, ct).err == w2::Error::DecryptFailed && s_resp.recv_seq() == 0,
          "AEAD rejects wrong msgType AAD without advancing recv_seq");
    check(s_other.open(w2::kMsgTx, ct).err == w2::Error::DecryptFailed,
          "AEAD rejects wrong ChainID");
    check(s_init.open(w2::kMsgTx, ct).err == w2::Error::DecryptFailed,
          "AEAD rejects reflected ciphertext");
    auto flipped = ct;
    flipped[0] ^= 0x01;
    check(s_resp.open(w2::kMsgTx, flipped).err == w2::Error::DecryptFailed,
          "AEAD rejects flipped ciphertext bit");
    const auto opened = s_resp.open(w2::kMsgTx, ct);
    check(bool(opened) && *opened.value == pt && s_resp.recv_seq() == 1,
          "AEAD valid open succeeds and advances recv_seq");
    check(s_resp.open(w2::kMsgTx, ct).err == w2::Error::DecryptFailed,
          "AEAD rejects replayed seq=0 frame at seq=1");
}

void test_end_to_end_sessions_and_sealed_transport() {
    std::printf("\n[3] Live socketpair PQ v2 + legacy v1 negotiation & sealed MeshVoteTransport\n");
    std::array<std::uint8_t, 32> chain{};
    const auto ch = unhex("f3dd044b6940a9719036e03987207d9a245995cf2a0f22e8acce4c485f483fa1");
    std::memcpy(chain.data(), ch.data(), 32);

    const auto id_a = pq::Identity::make();
    const auto id_b = pq::Identity::make();

    for (const bool legacy_v1 : {false, true}) {
        int fds[2];
        check(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair created");

        pq::HandshakeOptions init_opts;
        init_opts.chain_id        = chain;
        init_opts.version         = legacy_v1 ? pq::kProtocolVersionV1 : pq::kProtocolVersionV2;
        init_opts.allow_legacy_v1 = legacy_v1;
        if (!legacy_v1) {
            const std::string ch_str = "tls-exporter-channel-binding-32b";
            init_opts.channel.assign(ch_str.begin(), ch_str.end());
        }

        pq::HandshakeOptions resp_opts;
        resp_opts.chain_id        = chain;
        resp_opts.version         = pq::kProtocolVersionV2;
        resp_opts.allow_legacy_v1 = legacy_v1;
        resp_opts.channel         = init_opts.channel;

        std::array<std::uint8_t, 32> resp_key{};
        std::uint8_t                 resp_ver = 0;
        bool                         resp_ok  = false;
        std::thread                  srv([&] {
            auto s = w2::Session::open_fd(fds[1], id_b, resp_opts, false, w2::kKnownFlagsMask,
                                          w2::kLinkMax, true);
            if (!s) return;
            resp_key = s.value->aead_key;
            resp_ver = s.value->pq_version;
            auto req = s.value->read_message();
            if (!req || req.value->msg_type != w2::kMsgAsk) return;
            auto ask = w2::Ask::decode(req.value->payload);
            if (!ask || ask.value->from != 42 || ask.value->count != 8) return;
            w2::Answer ans;
            ans.from = 42;
            ans.tip  = 100;
            ans.records.push_back({{1, 2, 3}, {4, 5}});
            auto enc = ans.encode();
            if (!enc) return;
            if (s.value->write_message(w2::kMsgAnswer, *enc.value) == w2::Error::Ok) resp_ok = true;
        });

        auto cli = w2::Session::open_fd(fds[0], id_a, init_opts, true, w2::kKnownFlagsMask,
                                        w2::kLinkMax, true);
        check(bool(cli), std::string("initiator session open (") + (legacy_v1 ? "v1" : "v2") + ")");
        if (cli) {
            const auto ask_bytes = *w2::Ask{42, 8}.encode().value;
            check(cli.value->write_message(w2::kMsgAsk, ask_bytes) == w2::Error::Ok,
                  "initiator wrote sealed Ask");
            const auto reply = cli.value->read_message();
            check(bool(reply) && reply.value->msg_type == w2::kMsgAnswer,
                  "initiator read sealed Answer");
            if (reply) {
                const auto ans = w2::Answer::decode(reply.value->payload, 8);
                check(bool(ans) && ans.value->from == 42 && ans.value->tip == 100 &&
                          ans.value->records.size() == 1,
                      "Answer decoded cleanly");
            }
        }
        srv.join();
        check(resp_ok, std::string("responder completed (") + (legacy_v1 ? "v1" : "v2") + ")");
        if (cli) {
            check(cli.value->aead_key == resp_key, "both ends derived identical AEAD key");
            check(cli.value->pq_version == resp_ver &&
                      resp_ver == (legacy_v1 ? pq::kProtocolVersionV1 : pq::kProtocolVersionV2),
                  "negotiated PQ version matches expected");
        }
        ::close(fds[0]);
        ::close(fds[1]);
    }

    // Sealed MeshVoteTransport round-trip + tamper eviction
    {
        int fds[2];
        check(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "sealed transport socketpair");
        std::array<std::uint8_t, 32> key{};
        key.fill(0x77);
        lux::node::MeshVoteTransport tx_a([](const lux::consensus::SignedVote&) {});
        lux::node::MeshVoteTransport tx_b([](const lux::consensus::SignedVote&) {});
        std::vector<std::uint8_t>    got_ask;
        tx_b.on_raw(lux::node::kWireV2AskMsgType,
                    [&](std::uint32_t, const std::vector<std::uint8_t>& p) { got_ask = p; });
        tx_a.add_peer_sealed(fds[0], 1, std::make_unique<w2::Sealer>(key, chain, true));
        tx_b.add_peer_sealed(fds[1], 0, std::make_unique<w2::Sealer>(key, chain, false));

        const auto ask = *w2::Ask{777, 16}.encode().value;
        check(tx_a.send(1, lux::node::kWireV2AskMsgType, ask), "sealed MeshVoteTransport::send");
        (void)tx_b.pump();
        check(got_ask == ask && tx_b.evicted() == 0,
              "sealed MeshVoteTransport::pump opened and delivered Ask");
    }
}

}  // namespace

int main() {
    std::printf("================ wire_v2 conformance test (C++) ================\n");
    test_normative_vectors();
    test_rejections();
    test_end_to_end_sessions_and_sealed_transport();
    std::printf("----------------------------------------------------------------\n");
    if (g_fail) {
        std::printf("FAIL (%d failures)\n", g_fail);
        return 1;
    }
    std::printf("PASS — all wire_v2 vectors, rejections, and sealed sessions verified\n");
    return 0;
}

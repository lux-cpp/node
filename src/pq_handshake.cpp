// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#include "lux/node/pq_handshake.hpp"

#include "lux/node/keccak.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cstring>
#include <fstream>
#include <stdexcept>

#if defined(LUX_NODE_PQ_LUXCPP_CRYPTO)
// Pure C/C++ FIPS 204 ML-DSA-65 + FIPS 203 ML-KEM-768 via luxcpp/crypto's
// native PQClean C ABI (zero Go runtime archive).
#include <lux/crypto/pq_cabi.h>
#elif defined(LUX_NODE_NATIVE_PQ)
// Pure C/C++ FIPS 204 ML-DSA-65 + FIPS 203 ML-KEM-768 via AWS-LC's formally
// verified mldsa-native / mlkem-native implementations (already linked for
// TLS 1.3 X25519MLKEM768). Eliminates the Go c-archive (libluxcrypto.a) and
// embedded Go runtime completely.
#include <ml_dsa.h>
#include <ml_kem.h>
#include <openssl/mem.h>
#else
// Legacy Go c-archive fallback (-DLUX_NODE_PQ_BACKEND=GO_LIBLUXCRYPTO).
#include <libluxcrypto.h>
#endif

namespace lux::node::pq {

#ifdef LUX_NODE_NATIVE_PQ
static_assert(kMLDSA65PublicKeySize == MLDSA65_PUBLIC_KEY_BYTES);
static_assert(kMLDSA65SecretKeySize == MLDSA65_PRIVATE_KEY_BYTES);
static_assert(kMLDSA65SignatureSize == MLDSA65_SIGNATURE_BYTES);
static_assert(kMLKEM768PublicKeySize == MLKEM768_PUBLIC_KEY_BYTES);
static_assert(kMLKEM768SecretKeySize == MLKEM768_SECRET_KEY_BYTES);
static_assert(kMLKEM768CiphertextSize == MLKEM768_CIPHERTEXT_BYTES);
static_assert(kMLKEM768SharedSecretSize == MLKEM768_SHARED_SECRET_LEN);
#endif

namespace {

// Deterministic FIPS 204 ML-DSA-65 signing with context (LP-10602).
// Under AWS-LC (`LUX_NODE_NATIVE_PQ`), calls `ml_dsa_65_sign_internal` with
// pure-ML-DSA domain prefix `0x00 || len(ctx) || ctx` and all-zero `rnd`
// (exact FIPS 204 Algorithm 2 deterministic variant, byte-for-byte identical
// to Go's `cloudflare/circl mldsa65.SignTo(..., randomized=false)`).

bool kem_keypair_impl(std::vector<std::uint8_t>& pk, std::vector<std::uint8_t>& sk) {
#ifdef LUX_NODE_NATIVE_PQ
    pk.resize(kMLKEM768PublicKeySize);
    sk.resize(kMLKEM768SecretKeySize);
    std::size_t pkl = pk.size(), skl = sk.size();
    if (ml_kem_768_keypair(pk.data(), &pkl, sk.data(), &skl) != ML_KEM_SUCCESS) return false;
    pk.resize(pkl);
    sk.resize(skl);
    return true;
#else
    pk.resize(static_cast<std::size_t>(mlkem768_pk_size()));
    sk.resize(static_cast<std::size_t>(mlkem768_sk_size()));
    int pkl = int(pk.size()), skl = int(sk.size());
    if (mlkem768_keypair(reinterpret_cast<char*>(pk.data()), &pkl,
                         reinterpret_cast<char*>(sk.data()), &skl) != 0)
        return false;
    pk.resize(std::size_t(pkl));
    sk.resize(std::size_t(skl));
    return true;
#endif
}

bool kem_decapsulate_impl(std::span<const std::uint8_t> sk,
                          std::span<const std::uint8_t> ct,
                          std::array<std::uint8_t, 32>& shared_secret) {
#ifdef LUX_NODE_NATIVE_PQ
    if (sk.size() != kMLKEM768SecretKeySize || ct.size() != kMLKEM768CiphertextSize) return false;
    std::size_t ssl = shared_secret.size();
    return ml_kem_768_decapsulate(shared_secret.data(), &ssl, ct.data(), sk.data()) == ML_KEM_SUCCESS &&
           ssl == shared_secret.size();
#else
    int ss_len = int(shared_secret.size());
    return mlkem768_decapsulate(
               reinterpret_cast<char*>(const_cast<std::uint8_t*>(sk.data())), int(sk.size()),
               const_cast<char*>(reinterpret_cast<const char*>(ct.data())), int(ct.size()),
               reinterpret_cast<char*>(shared_secret.data()), &ss_len) == 0;
#endif
}

}  // namespace

std::vector<std::uint8_t> sign(std::span<const std::uint8_t> secret, std::string_view ctx,
                               std::span<const std::uint8_t> message) {
#ifdef LUX_NODE_NATIVE_PQ
    if (secret.size() != kMLDSA65SecretKeySize || ctx.size() > 255) return {};
    std::array<std::uint8_t, 2 + 255> pre{};
    pre[0] = 0x00;  // pure ML-DSA (FIPS 204 Algorithm 2, M' prefix)
    pre[1] = static_cast<std::uint8_t>(ctx.size());
    if (!ctx.empty()) std::memcpy(pre.data() + 2, ctx.data(), ctx.size());

    static constexpr std::uint8_t kZeroRnd[MLDSA65_SIGNATURE_SEED_BYTES]{};
    static constexpr std::uint8_t kEmpty = 0;
    const std::uint8_t*           mptr   = message.empty() ? &kEmpty : message.data();

    std::vector<std::uint8_t> sig(kMLDSA65SignatureSize);
    std::size_t               sig_len = sig.size();
    if (ml_dsa_65_sign_internal(secret.data(), sig.data(), &sig_len,
                                mptr, message.size(),
                                pre.data(), 2 + ctx.size(),
                                kZeroRnd) != ML_DSA_SUCCESS) {
        return {};
    }
    sig.resize(sig_len);
    return sig;
#else
    std::vector<std::uint8_t> sig(static_cast<std::size_t>(mldsa65_sig_size()));
    int                       len = int(sig.size());
    const int                 rc  = mldsa65_sign_ctx_det(
        const_cast<char*>(reinterpret_cast<const char*>(secret.data())), int(secret.size()),
        const_cast<char*>(reinterpret_cast<const char*>(message.data())), int(message.size()),
        const_cast<char*>(ctx.data()), int(ctx.size()),
        reinterpret_cast<char*>(sig.data()), &len);
    if (rc != 0) return {};
    sig.resize(std::size_t(len));
    return sig;
#endif
}

bool verify(std::span<const std::uint8_t> public_key, std::string_view ctx,
            std::span<const std::uint8_t> message, std::span<const std::uint8_t> sig) {
#ifdef LUX_NODE_NATIVE_PQ
    if (public_key.size() != kMLDSA65PublicKeySize || sig.size() != kMLDSA65SignatureSize ||
        ctx.size() > 255) {
        return false;
    }
    static constexpr std::uint8_t kEmpty = 0;
    const std::uint8_t*           mptr   = message.empty() ? &kEmpty : message.data();
    const std::uint8_t*           cptr   = ctx.empty()
                                               ? &kEmpty
                                               : reinterpret_cast<const std::uint8_t*>(ctx.data());
    return ml_dsa_65_verify(public_key.data(), sig.data(), sig.size(),
                            mptr, message.size(), cptr, ctx.size()) == ML_DSA_SUCCESS;
#else
    return mldsa65_verify_ctx(
               const_cast<char*>(reinterpret_cast<const char*>(public_key.data())), int(public_key.size()),
               const_cast<char*>(reinterpret_cast<const char*>(message.data())), int(message.size()),
               const_cast<char*>(ctx.data()), int(ctx.size()),
               const_cast<char*>(reinterpret_cast<const char*>(sig.data())), int(sig.size())) == 0;
#endif
}

std::optional<KemEncapsulation> kem_encapsulate(std::span<const std::uint8_t> peer_kem_pub) {
#ifdef LUX_NODE_NATIVE_PQ
    if (peer_kem_pub.size() != kMLKEM768PublicKeySize) return std::nullopt;
    KemEncapsulation out;
    out.ciphertext.resize(kMLKEM768CiphertextSize);
    std::size_t ctl = out.ciphertext.size(), ssl = out.shared_secret.size();
    if (ml_kem_768_encapsulate(out.ciphertext.data(), &ctl,
                               out.shared_secret.data(), &ssl,
                               peer_kem_pub.data()) != ML_KEM_SUCCESS ||
        ssl != out.shared_secret.size()) {
        return std::nullopt;
    }
    out.ciphertext.resize(ctl);
    return out;
#else
    KemEncapsulation out;
    out.ciphertext.resize(static_cast<std::size_t>(mlkem768_ct_size()));
    int ctl = int(out.ciphertext.size()), ssl = int(out.shared_secret.size());
    if (mlkem768_encapsulate(
            const_cast<char*>(reinterpret_cast<const char*>(peer_kem_pub.data())),
            int(peer_kem_pub.size()),
            reinterpret_cast<char*>(out.ciphertext.data()), &ctl,
            reinterpret_cast<char*>(out.shared_secret.data()), &ssl) != 0) {
        return std::nullopt;
    }
    out.ciphertext.resize(std::size_t(ctl));
    return out;
#endif
}

std::optional<std::array<std::uint8_t, 32>> kem_decapsulate(
    std::span<const std::uint8_t> kem_sk, std::span<const std::uint8_t> ciphertext) {
    std::array<std::uint8_t, 32> ss{};
    if (!kem_decapsulate_impl(kem_sk, ciphertext, ss)) return std::nullopt;
    return ss;
}

namespace {

void write_private(const std::filesystem::path& path, std::span<const std::uint8_t> data) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) throw std::runtime_error("pq: cannot create " + path.string());
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) { ::close(fd); throw std::runtime_error("pq: write failed: " + path.string()); }
        off += std::size_t(n);
    }
    ::close(fd);
}
std::vector<std::uint8_t> read_all(const std::filesystem::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("pq: cannot open " + path.string());
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

void put_u32_be(std::vector<std::uint8_t>& b, std::uint32_t v) {
    b.push_back(std::uint8_t(v >> 24));
    b.push_back(std::uint8_t(v >> 16));
    b.push_back(std::uint8_t(v >> 8));
    b.push_back(std::uint8_t(v));
}
void append_lp(std::vector<std::uint8_t>& b, std::span<const std::uint8_t> data) {
    put_u32_be(b, std::uint32_t(data.size()));
    b.insert(b.end(), data.begin(), data.end());
}
std::span<const std::uint8_t> bytes_of(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

// A tiny bounds-checked cursor over an untrusted RESP frame — mirrors Go's
// pqReader in pq_frame.go: every accessor reports failure rather than
// reading past the end.
class Cursor {
public:
    explicit Cursor(std::span<const std::uint8_t> b) : d_(b) {}
    std::size_t remaining() const { return d_.size() - at_; }
    std::uint8_t u8() {
        if (remaining() < 1) throw std::runtime_error("pq: RESP truncated (u8)");
        return d_[at_++];
    }
    void fixed(std::span<std::uint8_t> out) {
        if (remaining() < out.size()) throw std::runtime_error("pq: RESP truncated (fixed)");
        std::memcpy(out.data(), d_.data() + at_, out.size());
        at_ += out.size();
    }
    std::vector<std::uint8_t> bytes() {
        if (remaining() < 4) throw std::runtime_error("pq: RESP truncated (len)");
        std::uint32_t n = (std::uint32_t(d_[at_]) << 24) | (std::uint32_t(d_[at_ + 1]) << 16) |
                          (std::uint32_t(d_[at_ + 2]) << 8) | std::uint32_t(d_[at_ + 3]);
        at_ += 4;
        if (std::uint64_t(n) > remaining()) throw std::runtime_error("pq: RESP truncated (body)");
        std::vector<std::uint8_t> out(d_.begin() + std::ptrdiff_t(at_), d_.begin() + std::ptrdiff_t(at_ + n));
        at_ += n;
        return out;
    }

private:
    std::span<const std::uint8_t> d_;
    std::size_t                   at_ = 0;
};

}  // namespace

std::vector<std::uint8_t> frame(std::span<const std::uint8_t> payload) {
    if (payload.size() > kFrameMax)
        throw std::runtime_error("pq: frame payload exceeds the 16 KiB cap");
    std::vector<std::uint8_t> out;
    out.reserve(4 + payload.size());
    put_u32_be(out, std::uint32_t(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::uint32_t body_size(std::span<const std::uint8_t, 4> header) {
    const std::uint32_t n = (std::uint32_t(header[0]) << 24) | (std::uint32_t(header[1]) << 16) |
                            (std::uint32_t(header[2]) << 8) | std::uint32_t(header[3]);
    if (n > kFrameMax) throw std::runtime_error("pq: peer announced a frame over the 16 KiB cap");
    return n;
}

std::vector<std::uint8_t> bind_transcript(std::span<const std::uint8_t> init_canonical,
                                          std::span<const std::uint8_t> resp_canonical,
                                          std::uint8_t profile,
                                          const std::array<std::uint8_t, 32>& chain_id,
                                          std::span<const std::uint8_t> init_mldsa_pub,
                                          std::span<const std::uint8_t> resp_mldsa_pub) {
    std::vector<std::uint8_t> out;
    out.reserve(init_canonical.size() + resp_canonical.size() + 1 + chain_id.size() +
                init_mldsa_pub.size() + resp_mldsa_pub.size());
    out.insert(out.end(), init_canonical.begin(), init_canonical.end());
    out.insert(out.end(), resp_canonical.begin(), resp_canonical.end());
    out.push_back(profile);
    out.insert(out.end(), chain_id.begin(), chain_id.end());
    out.insert(out.end(), init_mldsa_pub.begin(), init_mldsa_pub.end());
    out.insert(out.end(), resp_mldsa_pub.begin(), resp_mldsa_pub.end());
    return out;
}

std::array<std::uint8_t, 48> transcript_hash(std::span<const std::uint8_t> transcript) {
    auto x  = keccak::encode_string(transcript);
    auto re = keccak::right_encode(48ull * 8);
    x.insert(x.end(), re.begin(), re.end());
    std::array<std::uint8_t, 48> out{};
    keccak::cshake256(x, out, "TupleHash", "NODE_TRANSCRIPT_V1");
    return out;
}

std::array<std::uint8_t, 32> aead_key(std::uint8_t scheme,
                                      const std::array<std::uint8_t, 32>& shared_secret,
                                      const std::array<std::uint8_t, 48>& transcript) {
    std::vector<std::uint8_t> in;
    in.reserve(1 + shared_secret.size() + transcript.size());
    in.push_back(scheme);
    in.insert(in.end(), shared_secret.begin(), shared_secret.end());
    in.insert(in.end(), transcript.begin(), transcript.end());
    std::array<std::uint8_t, 32> out{};
    keccak::cshake256(in, out, "KEMDerive", "NODE_AEAD_V1");
    return out;
}

std::array<std::uint8_t, 20> derive_node_id(std::span<const std::uint8_t> mldsa_pub,
                                            const std::array<std::uint8_t, 32>& chain_id) {
    std::vector<std::uint8_t> x;
    static constexpr std::string_view kDomain = "NODE_ID_V1";
    auto app = [&](std::span<const std::uint8_t> field, std::uint64_t bits) {
        auto le = keccak::left_encode(bits);
        x.insert(x.end(), le.begin(), le.end());
        x.insert(x.end(), field.begin(), field.end());
    };
    app(bytes_of(kDomain), kDomain.size() * 8);
    app(std::span<const std::uint8_t>(chain_id.data(), chain_id.size()), chain_id.size() * 8);
    const std::uint8_t scheme = 0x42;  // ids.NodeIDSchemeMLDSA65
    app(std::span<const std::uint8_t>(&scheme, 1), 8);
    app(mldsa_pub, std::uint64_t(mldsa_pub.size()) * 8);

    std::array<std::uint8_t, 48> full{};
    keccak::shake256(x, full);
    std::array<std::uint8_t, 20> id{};
    std::memcpy(id.data(), full.data(), 20);
    return id;
}

Identity Identity::open(const std::filesystem::path& dir) {
    std::filesystem::create_directories(dir);
    const auto pk_path = dir / "mldsa.pub.raw";
    const auto sk_path = dir / "mldsa.key.raw";

    Identity id;
    if (std::filesystem::exists(pk_path) && std::filesystem::exists(sk_path)) {
        id.pk_ = read_all(pk_path);
        id.sk_ = read_all(sk_path);
    } else {
        id = make();
        write_private(pk_path, id.pk_);
        write_private(sk_path, id.sk_);
    }
    return id;
}

Identity Identity::make() {
#ifdef LUX_NODE_NATIVE_PQ
    std::vector<std::uint8_t> pk(kMLDSA65PublicKeySize), sk(kMLDSA65SecretKeySize);
    std::uint8_t              seed[MLDSA65_KEYGEN_SEED_BYTES]{};
    const int                 rc = ml_dsa_65_keypair(pk.data(), sk.data(), seed);
    OPENSSL_cleanse(seed, sizeof(seed));
    if (rc != ML_DSA_SUCCESS) throw std::runtime_error("pq: ml_dsa_65_keypair failed");
    return of(std::move(pk), std::move(sk));
#else
    const auto                pk_size = static_cast<std::size_t>(mldsa65_pk_size());
    const auto                sk_size = static_cast<std::size_t>(mldsa65_sk_size());
    std::vector<std::uint8_t> pk(pk_size), sk(sk_size);
    int                       pk_len = int(pk_size), sk_len = int(sk_size);
    if (mldsa65_keypair(reinterpret_cast<char*>(pk.data()), &pk_len,
                        reinterpret_cast<char*>(sk.data()), &sk_len) != 0)
        throw std::runtime_error("pq: mldsa65_keypair failed");
    pk.resize(std::size_t(pk_len));
    sk.resize(std::size_t(sk_len));
    return of(std::move(pk), std::move(sk));
#endif
}

Identity Identity::of(std::vector<std::uint8_t> public_key, std::vector<std::uint8_t> secret_key) {
    Identity id;
    id.pk_ = std::move(public_key);
    id.sk_ = std::move(secret_key);
    return id;
}

std::array<std::uint8_t, 20> Identity::node_id(const std::array<std::uint8_t, 32>& chain) const {
    return derive_node_id(pk_, chain);
}

Outcome run_initiator(const Identity& id,
                      const std::function<void(std::span<const std::uint8_t>)>& write_frame,
                      const std::function<std::vector<std::uint8_t>()>& read_frame,
                      const std::array<std::uint8_t, 32>& chain_id) {
    Outcome out;

    // 1. Fresh ML-KEM-768 keypair for this session only (never persisted —
    //    matches Go's InitiateHandshake, which calls GenerateKEMKeypair anew
    //    on every dial).
    std::vector<std::uint8_t> kem_pk, kem_sk;
    if (!kem_keypair_impl(kem_pk, kem_sk)) {
        out.error = "mlkem768_keypair failed";
        return out;
    }

    // 2. INIT transcriptPrefix: ProtocolVersion, Profile, ChainID, KEMScheme,
    //    NodeID, MLDSAPub, KEMPub — HandshakeInit.transcriptPrefix, field for
    //    field.
    std::vector<std::uint8_t> init_prefix;
    init_prefix.push_back(kProtocolVersionV1);
    init_prefix.push_back(kProfileStrictPQ);
    init_prefix.insert(init_prefix.end(), chain_id.begin(), chain_id.end());
    init_prefix.push_back(kKEMSchemeMLKEM768);
    const auto me = id.node_id();
    init_prefix.insert(init_prefix.end(), me.begin(), me.end());
    append_lp(init_prefix, id.public_key());
    append_lp(init_prefix, kem_pk);

    // 3. Sign the prefix under the initiator context, then append the
    //    length-prefixed signature to get canonicalBytes.
    const std::vector<std::uint8_t> sig = sign(id.secret_key(), kContextInitiator, init_prefix);
    if (sig.empty()) {
        out.error = "mldsa65_sign_ctx (INIT) failed";
        return out;
    }
    std::vector<std::uint8_t> init_bytes = init_prefix;
    append_lp(init_bytes, sig);

    write_frame(init_bytes);

    // 4. Read and parse RESP. The transport call is the caller's to fail —
    //    a Quiet or a closed link belongs to peer_tls and propagates — but
    //    the bytes it returns are a stranger's, so a truncated or overlong
    //    field is this function's `ok == false`, not an exception escaping
    //    into a caller that has no better answer for it.
    const auto resp_bytes = read_frame();

    std::uint8_t                 resp_version = 0, resp_profile = 0, resp_kem_scheme = 0;
    std::array<std::uint8_t, 32> resp_chain{};
    std::array<std::uint8_t, 20> resp_node_id{};
    std::vector<std::uint8_t>    resp_mldsa_pub, resp_kem_ct, resp_sig;
    try {
        Cursor r(resp_bytes);
        resp_version = r.u8();
        resp_profile = r.u8();
        r.fixed(resp_chain);
        resp_kem_scheme = r.u8();
        r.fixed(resp_node_id);
        resp_mldsa_pub = r.bytes();
        resp_kem_ct    = r.bytes();
        resp_sig       = r.bytes();
        if (r.remaining() != 0) { out.error = "RESP has trailing bytes"; return out; }
    } catch (const std::exception& e) {
        out.error = e.what();
        return out;
    }

    // 5. Every cross-axis check, and every length, BEFORE any signature work
    //    — Go's validateRemoteResp, in its order and for its stated reason:
    //    a peer that sends garbage should not be able to spend this node's
    //    ML-DSA verifier on it. The lengths are not a formality either;
    //    these buffers cross into a cgo boundary that trusts them.
    if (resp_version != kProtocolVersionV1) { out.error = "RESP: unexpected ProtocolVersion"; return out; }
    if (resp_profile != kProfileStrictPQ) { out.error = "RESP: unexpected Profile"; return out; }
    if (resp_chain != chain_id) { out.error = "RESP: ChainID mismatch"; return out; }
    if (resp_kem_scheme != kKEMSchemeMLKEM768) { out.error = "RESP: unexpected KEMScheme"; return out; }
    if (resp_node_id == std::array<std::uint8_t, 20>{}) { out.error = "RESP: NodeID is zero"; return out; }
    if (resp_mldsa_pub.size() != kMLDSA65PublicKeySize) {
        out.error = "RESP: ML-DSA public key is the wrong size";
        return out;
    }
    if (resp_kem_ct.size() != kMLKEM768CiphertextSize) {
        out.error = "RESP: KEM ciphertext is the wrong size";
        return out;
    }
    if (resp_sig.size() != kMLDSA65SignatureSize) {
        out.error = "RESP: signature is the wrong size";
        return out;
    }

    // 6. What the responder signed is the WHOLE INIT followed by its own
    //    fields up to (excluding) Sig — resp.transcriptPrefix(init). Its
    //    canonicalBytes are those fields ALONE plus the signature: the two
    //    byte strings share a tail, not a head, and conflating them puts
    //    the INIT into the transcript twice.
    std::vector<std::uint8_t> resp_fields;
    resp_fields.push_back(resp_version);
    resp_fields.push_back(resp_profile);
    resp_fields.insert(resp_fields.end(), resp_chain.begin(), resp_chain.end());
    resp_fields.push_back(resp_kem_scheme);
    resp_fields.insert(resp_fields.end(), resp_node_id.begin(), resp_node_id.end());
    append_lp(resp_fields, resp_mldsa_pub);
    append_lp(resp_fields, resp_kem_ct);

    std::vector<std::uint8_t> resp_prefix = init_bytes;
    resp_prefix.insert(resp_prefix.end(), resp_fields.begin(), resp_fields.end());

    if (!verify(resp_mldsa_pub, kContextResponder, resp_prefix, resp_sig)) {
        out.error = "responder signature failed";
        return out;
    }

    // 7. Decapsulate to recover the shared secret.
    std::array<std::uint8_t, 32> shared_secret{};
    if (!kem_decapsulate_impl(kem_sk, resp_kem_ct, shared_secret)) {
        out.error = "mlkem768_decapsulate failed";
        return out;
    }

    // 8. Bind both messages and both identities, hash, and derive the key.
    std::vector<std::uint8_t> resp_canonical = resp_fields;
    append_lp(resp_canonical, resp_sig);

    const auto bound  = bind_transcript(init_bytes, resp_canonical, kProfileStrictPQ, chain_id,
                                        id.public_key(), resp_mldsa_pub);
    const auto digest = transcript_hash(bound);
    const auto key    = aead_key(kKEMSchemeMLKEM768, shared_secret, digest);

    // 9. Bind the responder's claimed NodeID to the ML-DSA key it just
    //    proved possession of — verifyPQIdentityBinding, the same predicate
    //    luxd applies to OUR init. A signature over a transcript naming a
    //    NodeID proves only that the signer chose to name it; this is what
    //    ties the name to the key.
    //
    //    AT CHAIN ZERO, which is what Go does and what a name IS: `peer.go`
    //    derives the binding under `ids.Empty` whatever chain the handshake
    //    carries, because a node does not change its name when it joins another
    //    chain. The chain the link carries scopes the SESSION; the chain a
    //    committee line carries scopes the ENTITLEMENT (LP-10603). Neither of
    //    them scopes the name.
    const auto derived = derive_node_id(resp_mldsa_pub);
    if (derived != resp_node_id) {
        out.error = "peer identity binding failed: claimed NodeID does not match its ML-DSA key";
        return out;
    }

    out.ok             = true;
    out.peer_node_id   = resp_node_id;
    out.peer_mldsa_pub = resp_mldsa_pub;
    out.aead_key       = key;
    out.shared_secret  = shared_secret;
    return out;
}

Outcome run_responder(const Identity& id,
                      const std::function<void(std::span<const std::uint8_t>)>& write_frame,
                      const std::function<std::vector<std::uint8_t>()>& read_frame,
                      const std::array<std::uint8_t, 32>& chain_id) {
    Outcome out;

    // 1. Read INIT. A stranger's bytes, so every failure below is an outcome.
    const auto init_bytes = read_frame();

    std::uint8_t                 version = 0, profile = 0, scheme = 0;
    std::array<std::uint8_t, 32> chain{};
    std::array<std::uint8_t, 20> peer_node_id{};
    std::vector<std::uint8_t>    peer_mldsa_pub, peer_kem_pub, peer_sig;
    std::size_t                  prefix_len = 0;
    try {
        Cursor r(init_bytes);
        version = r.u8();
        profile = r.u8();
        r.fixed(chain);
        scheme = r.u8();
        r.fixed(peer_node_id);
        peer_mldsa_pub = r.bytes();
        peer_kem_pub   = r.bytes();
        // Where the signature begins is where the signed prefix ends. Read off
        // the cursor rather than recomputed from the field widths: two ways to
        // say the same length is one way to have them disagree.
        prefix_len = init_bytes.size() - r.remaining();
        peer_sig   = r.bytes();
        if (r.remaining() != 0) { out.error = "INIT has trailing bytes"; return out; }
    } catch (const std::exception& e) {
        out.error = e.what();
        return out;
    }

    // 2. Every axis and every length BEFORE the verifier runs — validateRemoteInit,
    //    in its order and for its reason: a stranger does not get to spend this
    //    node's ML-DSA verifier on bytes that were never going to be admitted.
    if (version != kProtocolVersionV1) { out.error = "INIT: unexpected ProtocolVersion"; return out; }
    if (profile != kProfileStrictPQ) { out.error = "INIT: unexpected Profile"; return out; }
    if (chain != chain_id) { out.error = "INIT: ChainID mismatch"; return out; }
    if (scheme != kKEMSchemeMLKEM768) { out.error = "INIT: unexpected KEMScheme"; return out; }
    if (peer_node_id == std::array<std::uint8_t, 20>{}) { out.error = "INIT: NodeID is zero"; return out; }
    if (peer_mldsa_pub.size() != kMLDSA65PublicKeySize) {
        out.error = "INIT: ML-DSA public key is the wrong size";
        return out;
    }
    if (peer_kem_pub.size() != kMLKEM768PublicKeySize) {
        out.error = "INIT: KEM public key is the wrong size";
        return out;
    }
    if (peer_sig.size() != kMLDSA65SignatureSize) {
        out.error = "INIT: signature is the wrong size";
        return out;
    }
    if (!verify(peer_mldsa_pub, kContextInitiator,
                    std::span<const std::uint8_t>(init_bytes.data(), prefix_len), peer_sig)) {
        out.error = "initiator signature failed";
        return out;
    }
    if (derive_node_id(peer_mldsa_pub) != peer_node_id) {
        out.error = "peer identity binding failed: claimed NodeID does not match its ML-DSA key";
        return out;
    }

    // 3. Encapsulate against the initiator's KEM key. This side HOLDS the
    //    secret rather than recovering it — the asymmetry the initiator's
    //    decapsulate mirrors.
    const auto encap = kem_encapsulate(peer_kem_pub);
    if (!encap) {
        out.error = "mlkem768_encapsulate failed";
        return out;
    }
    const auto& kem_ct        = encap->ciphertext;
    const auto& shared_secret = encap->shared_secret;

    // 4. This node's own fields, signed with the WHOLE INIT in front of them.
    const auto            me = id.node_id();
    std::vector<std::uint8_t> fields;
    fields.push_back(kProtocolVersionV1);
    fields.push_back(kProfileStrictPQ);
    fields.insert(fields.end(), chain_id.begin(), chain_id.end());
    fields.push_back(kKEMSchemeMLKEM768);
    fields.insert(fields.end(), me.begin(), me.end());
    append_lp(fields, id.public_key());
    append_lp(fields, kem_ct);

    std::vector<std::uint8_t> signed_over = init_bytes;
    signed_over.insert(signed_over.end(), fields.begin(), fields.end());

    const std::vector<std::uint8_t> sig = sign(id.secret_key(), kContextResponder, signed_over);
    if (sig.empty()) {
        out.error = "mldsa65_sign_ctx (RESP) failed";
        return out;
    }

    std::vector<std::uint8_t> resp_canonical = fields;
    append_lp(resp_canonical, sig);
    write_frame(resp_canonical);

    // 5. The same binding, the same hash, the same key — read off the same two
    //    byte strings the initiator reads them off.
    const auto bound  = bind_transcript(init_bytes, resp_canonical, kProfileStrictPQ, chain_id,
                                        peer_mldsa_pub, id.public_key());
    const auto digest = transcript_hash(bound);

    out.ok                 = true;
    out.peer_node_id       = peer_node_id;
    out.peer_mldsa_pub     = peer_mldsa_pub;
    out.aead_key           = aead_key(kKEMSchemeMLKEM768, shared_secret, digest);
    out.shared_secret      = shared_secret;
    out.negotiated_version = kProtocolVersionV1;
    return out;
}

namespace {

std::vector<std::uint8_t> channel_bound(std::span<const std::uint8_t> msg,
                                        std::span<const std::uint8_t> channel) {
    std::vector<std::uint8_t> out;
    out.reserve(msg.size() + 4 + channel.size());
    out.insert(out.end(), msg.begin(), msg.end());
    append_lp(out, channel);
    return out;
}

}  // namespace

Outcome run_initiator_with(const Identity& id,
                           const std::function<void(std::span<const std::uint8_t>)>& write_frame,
                           const std::function<std::vector<std::uint8_t>()>& read_frame,
                           const HandshakeOptions& opts) {
    if (opts.version == kProtocolVersionV1) {
        if (!opts.allow_legacy_v1) {
            Outcome out;
            out.error = "legacy PQ handshake v1 not allowed";
            return out;
        }
        return run_initiator(id, write_frame, read_frame, opts.chain_id);
    }
    Outcome out;
    if (opts.version != kProtocolVersionV2) {
        out.error = "unsupported local PQ handshake version";
        return out;
    }

    std::vector<std::uint8_t> kem_pk, kem_sk;
    if (!kem_keypair_impl(kem_pk, kem_sk)) {
        out.error = "mlkem768_keypair failed";
        return out;
    }

    std::vector<std::uint8_t> init_prefix;
    init_prefix.push_back(kProtocolVersionV2);
    init_prefix.push_back(kProfileStrictPQ);
    init_prefix.insert(init_prefix.end(), opts.chain_id.begin(), opts.chain_id.end());
    init_prefix.push_back(kKEMSchemeMLKEM768);
    const auto me = id.node_id();
    init_prefix.insert(init_prefix.end(), me.begin(), me.end());
    append_lp(init_prefix, id.public_key());
    append_lp(init_prefix, kem_pk);

    const auto init_sign_input = channel_bound(init_prefix, opts.channel);
    const auto sig = sign(id.secret_key(), kContextV2Initiator, init_sign_input);
    if (sig.empty()) {
        out.error = "mldsa65_sign_ctx (INIT v2) failed";
        return out;
    }
    std::vector<std::uint8_t> init_bytes = init_prefix;
    append_lp(init_bytes, sig);
    write_frame(init_bytes);

    const auto resp_bytes = read_frame();
    std::uint8_t                 resp_version = 0, resp_profile = 0, resp_kem_scheme = 0;
    std::array<std::uint8_t, 32> resp_chain{};
    std::array<std::uint8_t, 20> resp_node_id{};
    std::vector<std::uint8_t>    resp_mldsa_pub, resp_kem_ct, resp_sig;
    try {
        Cursor r(resp_bytes);
        resp_version = r.u8();
        resp_profile = r.u8();
        r.fixed(resp_chain);
        resp_kem_scheme = r.u8();
        r.fixed(resp_node_id);
        resp_mldsa_pub = r.bytes();
        resp_kem_ct    = r.bytes();
        resp_sig       = r.bytes();
        if (r.remaining() != 0) { out.error = "RESP has trailing bytes"; return out; }
    } catch (const std::exception& e) {
        out.error = e.what();
        return out;
    }

    if (resp_version != kProtocolVersionV2) { out.error = "RESP: unexpected ProtocolVersion"; return out; }
    if (resp_profile != kProfileStrictPQ) { out.error = "RESP: unexpected Profile"; return out; }
    if (resp_chain != opts.chain_id) { out.error = "RESP: ChainID mismatch"; return out; }
    if (resp_kem_scheme != kKEMSchemeMLKEM768) { out.error = "RESP: unexpected KEMScheme"; return out; }
    if (resp_node_id == std::array<std::uint8_t, 20>{}) { out.error = "RESP: NodeID is zero"; return out; }
    if (resp_mldsa_pub.size() != kMLDSA65PublicKeySize) { out.error = "RESP: ML-DSA public key wrong size"; return out; }
    if (resp_kem_ct.size() != kMLKEM768CiphertextSize) { out.error = "RESP: KEM ciphertext wrong size"; return out; }
    if (resp_sig.size() != kMLDSA65SignatureSize) { out.error = "RESP: signature wrong size"; return out; }

    std::vector<std::uint8_t> resp_fields;
    resp_fields.push_back(resp_version);
    resp_fields.push_back(resp_profile);
    resp_fields.insert(resp_fields.end(), resp_chain.begin(), resp_chain.end());
    resp_fields.push_back(resp_kem_scheme);
    resp_fields.insert(resp_fields.end(), resp_node_id.begin(), resp_node_id.end());
    append_lp(resp_fields, resp_mldsa_pub);
    append_lp(resp_fields, resp_kem_ct);

    std::vector<std::uint8_t> resp_prefix = init_bytes;
    resp_prefix.insert(resp_prefix.end(), resp_fields.begin(), resp_fields.end());
    const auto resp_sign_input = channel_bound(resp_prefix, opts.channel);
    if (!verify(resp_mldsa_pub, kContextV2Responder, resp_sign_input, resp_sig)) {
        out.error = "responder signature failed";
        return out;
    }

    std::array<std::uint8_t, 32> shared_secret{};
    if (!kem_decapsulate_impl(kem_sk, resp_kem_ct, shared_secret)) {
        out.error = "mlkem768_decapsulate failed";
        return out;
    }

    std::vector<std::uint8_t> resp_canonical = resp_fields;
    append_lp(resp_canonical, resp_sig);
    const auto bound = bind_transcript(init_bytes, resp_canonical, kProfileStrictPQ, opts.chain_id,
                                       id.public_key(), resp_mldsa_pub);
    const auto finish_input = channel_bound(bound, opts.channel);
    const auto finish_sig = sign(id.secret_key(), kContextV2Finish, finish_input);
    if (finish_sig.empty()) {
        out.error = "mldsa65_sign_ctx (FINISH v2) failed";
        return out;
    }
    write_frame(finish_sig);

    const auto digest = transcript_hash(bound);
    const auto key    = aead_key(kKEMSchemeMLKEM768, shared_secret, digest);
    if (derive_node_id(resp_mldsa_pub) != resp_node_id) {
        out.error = "peer identity binding failed: claimed NodeID does not match its ML-DSA key";
        return out;
    }

    out.ok                 = true;
    out.peer_node_id       = resp_node_id;
    out.peer_mldsa_pub     = resp_mldsa_pub;
    out.aead_key           = key;
    out.shared_secret      = shared_secret;
    out.negotiated_version = kProtocolVersionV2;
    return out;
}

Outcome run_responder_with(const Identity& id,
                           const std::function<void(std::span<const std::uint8_t>)>& write_frame,
                           const std::function<std::vector<std::uint8_t>()>& read_frame,
                           const HandshakeOptions& opts) {
    Outcome out;
    const auto init_bytes = read_frame();

    std::uint8_t                 version = 0, profile = 0, scheme = 0;
    std::array<std::uint8_t, 32> chain{};
    std::array<std::uint8_t, 20> peer_node_id{};
    std::vector<std::uint8_t>    peer_mldsa_pub, peer_kem_pub, peer_sig;
    std::size_t                  prefix_len = 0;
    try {
        Cursor r(init_bytes);
        version = r.u8();
        profile = r.u8();
        r.fixed(chain);
        scheme = r.u8();
        r.fixed(peer_node_id);
        peer_mldsa_pub = r.bytes();
        peer_kem_pub   = r.bytes();
        prefix_len     = init_bytes.size() - r.remaining();
        peer_sig       = r.bytes();
        if (r.remaining() != 0) { out.error = "INIT has trailing bytes"; return out; }
    } catch (const std::exception& e) {
        out.error = e.what();
        return out;
    }

    const bool ok_ver = (version == kProtocolVersionV2) ||
                        (version == kProtocolVersionV1 && opts.allow_legacy_v1);
    if (!ok_ver) { out.error = "INIT: unexpected ProtocolVersion"; return out; }
    if (profile != kProfileStrictPQ) { out.error = "INIT: unexpected Profile"; return out; }
    if (chain != opts.chain_id) { out.error = "INIT: ChainID mismatch"; return out; }
    if (scheme != kKEMSchemeMLKEM768) { out.error = "INIT: unexpected KEMScheme"; return out; }
    if (peer_node_id == std::array<std::uint8_t, 20>{}) { out.error = "INIT: NodeID is zero"; return out; }
    if (peer_mldsa_pub.size() != kMLDSA65PublicKeySize) { out.error = "INIT: ML-DSA public key wrong size"; return out; }
    if (peer_kem_pub.size() != kMLKEM768PublicKeySize) { out.error = "INIT: KEM public key wrong size"; return out; }
    if (peer_sig.size() != kMLDSA65SignatureSize) { out.error = "INIT: signature wrong size"; return out; }

    const std::span<const std::uint8_t> init_prefix_span(init_bytes.data(), prefix_len);
    const bool init_verified = (version == kProtocolVersionV1)
                                   ? verify(peer_mldsa_pub, kContextInitiator, init_prefix_span, peer_sig)
                                   : verify(peer_mldsa_pub, kContextV2Initiator,
                                            channel_bound(init_prefix_span, opts.channel), peer_sig);
    if (!init_verified) {
        out.error = "initiator signature failed";
        return out;
    }
    if (derive_node_id(peer_mldsa_pub) != peer_node_id) {
        out.error = "peer identity binding failed: claimed NodeID does not match its ML-DSA key";
        return out;
    }

    const auto encap = kem_encapsulate(peer_kem_pub);
    if (!encap) {
        out.error = "mlkem768_encapsulate failed";
        return out;
    }

    const auto                me = id.node_id();
    std::vector<std::uint8_t> fields;
    fields.push_back(version);
    fields.push_back(kProfileStrictPQ);
    fields.insert(fields.end(), opts.chain_id.begin(), opts.chain_id.end());
    fields.push_back(kKEMSchemeMLKEM768);
    fields.insert(fields.end(), me.begin(), me.end());
    append_lp(fields, id.public_key());
    append_lp(fields, encap->ciphertext);

    std::vector<std::uint8_t> signed_over = init_bytes;
    signed_over.insert(signed_over.end(), fields.begin(), fields.end());

    const auto sig = (version == kProtocolVersionV1)
                         ? sign(id.secret_key(), kContextResponder, signed_over)
                         : sign(id.secret_key(), kContextV2Responder,
                                channel_bound(signed_over, opts.channel));
    if (sig.empty()) {
        out.error = "mldsa65_sign_ctx (RESP) failed";
        return out;
    }

    std::vector<std::uint8_t> resp_canonical = fields;
    append_lp(resp_canonical, sig);
    write_frame(resp_canonical);

    const auto bound = bind_transcript(init_bytes, resp_canonical, kProfileStrictPQ, opts.chain_id,
                                       peer_mldsa_pub, id.public_key());
    if (version >= kProtocolVersionV2) {
        const auto finish_sig = read_frame();
        if (finish_sig.size() != kMLDSA65SignatureSize) {
            out.error = "FINISH: signature wrong size";
            return out;
        }
        if (!verify(peer_mldsa_pub, kContextV2Finish, channel_bound(bound, opts.channel), finish_sig)) {
            out.error = "initiator FINISH signature failed";
            return out;
        }
    }

    const auto digest      = transcript_hash(bound);
    out.ok                 = true;
    out.peer_node_id       = peer_node_id;
    out.peer_mldsa_pub     = peer_mldsa_pub;
    out.aead_key           = aead_key(kKEMSchemeMLKEM768, encap->shared_secret, digest);
    out.shared_secret      = encap->shared_secret;
    out.negotiated_version = version;
    return out;
}

}  // namespace lux::node::pq

// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// kms_test.cpp — a validator's keys, read from the key service.
//
// Three layers, each against something real. The secret's PARSE is pure and is
// held to every way a value can be wrong. The FLOW — sign in, read, parse — runs
// against a loopback server that records exactly what it was asked, so the wire
// is asserted rather than assumed: the grant, the bearer, the path, the env.
// And run() is driven end to end, because the property that matters is not that
// a good read works but that a bad one never ends in a node holding a key it
// made for itself.

#include "lux/consensus/bls.hpp"
#include "lux/node/kms.hpp"
#include "lux/node/network.hpp"
#include "lux/node/signer.hpp"
#include "lux/node/spec.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>
#include <vector>

using namespace lux::node;
using json = nlohmann::json;

namespace {

int  g_fail = 0;
int  g_run  = 0;
void check(bool ok, const std::string& what) {
    ++g_run;
    std::printf("  %s  %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

std::string hex(const std::uint8_t* p, std::size_t n) {
    static const char* d = "0123456789abcdef";
    std::string        s;
    for (std::size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
std::string hex(const std::vector<std::uint8_t>& v) { return hex(v.data(), v.size()); }

// What the daemon would be holding, made here once and used throughout.
struct Fixture {
    pq::Identity                 identity = pq::Identity::make();
    std::array<std::uint8_t, 32> bls{};
    Fixture() {
        std::uint8_t material[32];
        for (int i = 0; i < 32; ++i) material[i] = std::uint8_t(0x30 + i);
        if (lux::consensus::bls::keygen(material, bls.data()) != 0) std::abort();
    }
    json doc() const {
        return {{"signer_key", hex(bls.data(), bls.size())},
                {"mldsa_public_key", hex(identity.public_key())},
                {"mldsa_secret_key", hex(identity.secret_key())}};
    }
};
const Fixture& fx() { static const Fixture f; return f; }

// Does parse() refuse `value`, and with a message containing `needle`?
bool refused(const std::string& value, const std::string& needle) {
    try { (void)kms::parse(value); } catch (const std::exception& e) {
        return std::string(e.what()).find(needle) != std::string::npos;
    }
    return false;
}
bool refused_fetch(const kms::Config& c, const std::string& needle, std::string* msg = nullptr) {
    try { (void)kms::fetch(c); } catch (const std::exception& e) {
        if (msg) *msg = e.what();
        return std::string(e.what()).find(needle) != std::string::npos;
    }
    return false;
}

// ── a loopback server ──────────────────────────────────────────────────────

struct Req {
    std::string                        method, target, body;
    std::map<std::string, std::string> headers;  // names lower-cased
};
struct Reply {
    int         status = 200;
    std::string body;
    std::string head;      // extra header lines, each ending \r\n
    bool        chunked = false;
    long        lie     = 0;  // added to Content-Length: a response cut short
};

class Server {
public:
    Server(std::function<Reply(const Req&)> h, SSL_CTX* tls = nullptr) : handler_(std::move(h)), tls_(tls) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in a{};
        a.sin_family      = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || ::listen(fd_, 8) != 0) std::abort();
        socklen_t len = sizeof(a);
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len);
        port_   = ntohs(a.sin_port);
        thread_ = std::thread([this] { loop(); });
    }
    ~Server() {
        stop_ = true;
        thread_.join();
        ::close(fd_);
    }
    std::string url() const { return std::string(tls_ ? "https" : "http") + "://127.0.0.1:" + std::to_string(port_); }
    std::vector<Req> seen() {
        std::lock_guard<std::mutex> g(mu_);
        return seen_;
    }

private:
    void loop() {
        while (!stop_) {
            pollfd p{fd_, POLLIN, 0};
            if (::poll(&p, 1, 50) != 1) continue;
            const int c = ::accept(fd_, nullptr, nullptr);
            if (c < 0) continue;
            serve(c);
            ::close(c);
        }
    }

    void serve(int c) {
        SSL* ssl = nullptr;
        if (tls_) {
            ssl = SSL_new(tls_);
            SSL_set_fd(ssl, c);
            if (SSL_accept(ssl) != 1) { SSL_free(ssl); return; }  // the client walked away
        }
        const auto rd = [&](char* b, std::size_t n) {
            return ssl ? SSL_read(ssl, b, int(n)) : int(::recv(c, b, n, 0));
        };
        const auto wr = [&](const std::string& s) {
            for (std::size_t off = 0; off < s.size();) {
                const int n = ssl ? SSL_write(ssl, s.data() + off, int(s.size() - off))
                                  : int(::send(c, s.data() + off, s.size() - off, 0));
                if (n <= 0) return;
                off += std::size_t(n);
            }
        };

        std::string raw;
        char        buf[2048];
        std::size_t head = std::string::npos;
        while ((head = raw.find("\r\n\r\n")) == std::string::npos) {
            const int n = rd(buf, sizeof(buf));
            if (n <= 0) { if (ssl) SSL_free(ssl); return; }
            raw.append(buf, std::size_t(n));
        }
        Req         r;
        std::string line;
        {
            std::size_t at = raw.find("\r\n");
            line           = raw.substr(0, at);
            r.method       = line.substr(0, line.find(' '));
            r.target       = line.substr(line.find(' ') + 1, line.rfind(' ') - line.find(' ') - 1);
            while (at < head) {
                const std::size_t next = raw.find("\r\n", at + 2);
                const std::string h    = raw.substr(at + 2, next - at - 2);
                at                     = next;
                const auto colon       = h.find(':');
                if (colon == std::string::npos) continue;
                std::string k = h.substr(0, colon), v = h.substr(colon + 1);
                for (auto& ch : k) ch = char(std::tolower(static_cast<unsigned char>(ch)));
                v.erase(0, v.find_first_not_of(' '));
                r.headers[k] = v;
            }
        }
        std::size_t want = r.headers.count("content-length") ? std::stoul(r.headers["content-length"]) : 0;
        r.body           = raw.substr(head + 4);
        while (r.body.size() < want) {
            const int n = rd(buf, sizeof(buf));
            if (n <= 0) break;
            r.body.append(buf, std::size_t(n));
        }
        {
            std::lock_guard<std::mutex> g(mu_);
            seen_.push_back(r);
        }

        const Reply y = handler_(r);
        std::string out = "HTTP/1.1 " + std::to_string(y.status) + " X\r\nContent-Type: application/json\r\n" + y.head;
        if (y.chunked) {
            out += "Transfer-Encoding: chunked\r\n\r\n";
            const std::size_t half = y.body.size() / 2;
            const auto        chunk = [&](const std::string& s) {
                char n[16];
                std::snprintf(n, sizeof(n), "%zx", s.size());
                return std::string(n) + "\r\n" + s + "\r\n";
            };
            out += chunk(y.body.substr(0, half)) + chunk(y.body.substr(half)) + "0\r\n\r\n";
        } else {
            out += "Content-Length: " + std::to_string(long(y.body.size()) + y.lie) + "\r\n\r\n" + y.body;
        }
        wr(out);
        if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
    }

    std::function<Reply(const Req&)> handler_;
    SSL_CTX*                         tls_;
    int                              fd_   = -1;
    std::uint16_t                    port_ = 0;
    std::atomic<bool>                stop_{false};
    std::thread                      thread_;
    std::mutex                       mu_;
    std::vector<Req>                 seen_;
};

// One server that is both the identity service and the key service, which is
// what a single-host deployment looks like and costs the tests nothing.
struct Service {
    std::string token  = "tok-9f3a";
    std::string env    = "mainnet";
    std::string path   = "/v1/kms/secrets/staking/node-0";
    std::string value  = fx().doc().dump();
    int         iam_status = 200;
    int         kms_status = 200;
    bool        wrapped    = true;
    bool        chunked    = false;
    long        lie        = 0;

    Reply operator()(const Req& r) const {
        Reply y;
        y.chunked = chunked;
        y.lie     = lie;
        if (r.method == "POST" && r.target == "/v1/iam/oauth/token") {
            y.status = iam_status;
            y.body   = iam_status == 200 ? json{{"access_token", token}, {"expires_in", 3600}}.dump() : "{\"error\":\"invalid_client\"}";
            return y;
        }
        y.status = kms_status;
        if (kms_status != 200) { y.body = "{\"error\":\"denied\"}"; return y; }
        if (r.headers.count("authorization") == 0 || r.headers.at("authorization") != "Bearer " + token) {
            y.status = 401;
            return y;
        }
        if (r.target != path + "?env=" + env) { y.status = 404; return y; }
        y.body = wrapped ? json{{"secret", {{"value", value}}}}.dump() : json{{"value", value}}.dump();
        return y;
    }
};

std::string scratch() {
    char tmpl[] = "/tmp/lux-kms-XXXXXX";
    return ::mkdtemp(tmpl);
}

std::string write_creds(const std::string& dir, const json& doc, const char* name = "credentials.json") {
    const std::string p = dir + "/" + name;
    std::ofstream(p) << doc.dump();
    return p;
}

kms::Config config(const std::string& url, const std::string& creds) {
    return {url, url, creds, "/staking/node-0", "mainnet"};
}

bool same_keys(const kms::Keys& k) {
    return k.bls_secret == fx().bls && k.mldsa_public == fx().identity.public_key() &&
           k.mldsa_secret == fx().identity.secret_key();
}

// ── a self-signed certificate, for the TLS path ────────────────────────────

struct Cert {
    std::string pem_path;
    SSL_CTX*    server = nullptr;
};

Cert make_cert(const std::string& dir, const std::string& name, const std::string& san) {
    EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(ec);
    EVP_PKEY* key = EVP_PKEY_new();
    EVP_PKEY_assign_EC_KEY(key, ec);
    X509* x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, key);
    X509_NAME* n = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("kms-test"), -1, -1, 0);
    X509_set_issuer_name(x, n);
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x, x, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, &ctx, NID_subject_alt_name, san.c_str());
    X509_add_ext(x, ext, -1);
    X509_EXTENSION_free(ext);
    X509_sign(x, key, EVP_sha256());

    Cert c;
    c.pem_path = dir + "/" + name + ".pem";
    FILE* f    = std::fopen(c.pem_path.c_str(), "w");
    PEM_write_X509(f, x);
    std::fclose(f);
    c.server = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(c.server, x);
    SSL_CTX_use_PrivateKey(c.server, key);
    X509_free(x);
    EVP_PKEY_free(key);
    return c;
}

}  // namespace

int main() {
    std::printf("node — a validator's keys, read from the key service\n\n");

    // ── the secret ─────────────────────────────────────────────────────────
    {
        const auto k = kms::parse(fx().doc().dump());
        check(same_keys(k), "a good value yields the three keys, byte for byte");

        const auto sig = Signer::of(pq::Identity::of(k.mldsa_public, k.mldsa_secret), k.bls_secret);
        check(sig.node() == fx().identity.node_id() && sig.secret() == fx().bls,
              "Signer::of holds them: the name is the ML-DSA key's, the vote is the BLS key's");

        json with_tls = fx().doc();
        with_tls["tls_key"]  = "-----BEGIN PRIVATE KEY-----";
        with_tls["tls_cert"] = "-----BEGIN CERTIFICATE-----";
        with_tls["note"]     = 7;
        check(same_keys(kms::parse(with_tls.dump())), "luxd's tls_key / tls_cert (and anything else) are accepted and unread");

        json upper = fx().doc();
        for (auto& [name, v] : upper.items())
            for (auto& ch : v.get_ref<std::string&>()) ch = char(std::toupper(static_cast<unsigned char>(ch)));
        check(same_keys(kms::parse(upper.dump())), "hex is read in either case");
    }
    for (const char* field : {"signer_key", "mldsa_public_key", "mldsa_secret_key"}) {
        json d = fx().doc();
        d.erase(field);
        check(refused(d.dump(), field), std::string("a value without ") + field + " is refused, by name");

        json empty = fx().doc();
        empty[field] = "";
        check(refused(empty.dump(), field), std::string("an empty ") + field + " is refused");

        json num = fx().doc();
        num[field] = 12;
        check(refused(num.dump(), field), std::string(field) + " that is not a string is refused");

        json bad = fx().doc();
        bad[field].get_ref<std::string&>()[2] = 'g';
        check(refused(bad.dump(), "not hex"), std::string(field) + " with a non-hex digit is refused");

        json odd = fx().doc();
        odd[field].get_ref<std::string&>().pop_back();
        check(refused(odd.dump(), field), std::string(field) + " of odd length is refused");

        json pre = fx().doc();
        pre[field] = "0x" + pre[field].get<std::string>().substr(2);
        check(refused(pre.dump(), field), std::string(field) + " with a 0x prefix is refused");

        json longer = fx().doc();
        longer[field].get_ref<std::string&>() += "00";
        check(refused(longer.dump(), field), std::string(field) + " a byte too long is refused");
    }
    {
        json other = fx().doc();
        other["mldsa_public_key"] = hex(pq::Identity::make().public_key());
        check(refused(other.dump(), "partner"), "a public key that is not the secret key's partner is refused");

        check(refused("", "JSON object"), "an empty value is refused");
        check(refused("not json", "JSON object"), "a value that is not JSON is refused");
        check(refused("[1,2]", "JSON object"), "a JSON array is refused");
        check(refused("\"abc\"", "JSON object"), "a JSON string is refused");
    }

    // ── the flags ──────────────────────────────────────────────────────────
    {
        const auto args = [](std::vector<std::string> v) -> std::optional<kms::Config> {
            v.insert(v.begin(), "daemon");
            std::vector<char*> argv;
            for (auto& a : v) argv.push_back(a.data());
            argv.push_back(nullptr);
            return kms::from_args(int(v.size()), argv.data());
        };
        const auto args_refused = [&](std::vector<std::string> v, const std::string& needle) {
            try { (void)args(std::move(v)); } catch (const std::exception& e) {
                return std::string(e.what()).find(needle) != std::string::npos;
            }
            return false;
        };

        check(!args({"--data", "d", "--committee", "c"}).has_value(), "no --staking-kms-* flag means the keys are on disk");

        const auto c = args({"--staking-kms-endpoint", "https://kms.example", "--staking-kms-secret-path", "/staking/node-3",
                             "--staking-kms-credentials-file", "/run/c.json", "--staking-kms-env", "mainnet"});
        check(c && c->endpoint == "https://kms.example" && c->secret_path == "/staking/node-3" &&
                  c->credentials_file == "/run/c.json" && c->env == "mainnet" && c->iam_endpoint == "https://hanzo.id",
              "the five flags, with the identity service defaulting to https://hanzo.id");

        const auto e = args({"--staking-kms-endpoint=http://k:1", "--staking-kms-iam-endpoint=http://i:2",
                             "--staking-kms-secret-path=/a/b", "--staking-kms-credentials-file=/c"});
        check(e && e->endpoint == "http://k:1" && e->iam_endpoint == "http://i:2" && e->env.empty(),
              "--flag=value is read as --flag value");

        check(args_refused({"--staking-kms-secret-path", "/a/b"}, "--staking-kms-endpoint"),
              "kms flags without an endpoint are refused, not ignored");
        check(args_refused({"--staking-kms-endpoint", "http://k", "--staking-kms-bogus", "x"}, "unknown flag"),
              "an unknown --staking-kms-* flag is refused");
        check(args_refused({"--staking-kms-endpoint"}, "needs a value"), "a flag with no value is refused");
        check(args_refused({"--staking-kms-endpoint", "--data", "d"}, "needs a value"),
              "a flag whose value is the next flag is refused");
    }

    // ── the wire ───────────────────────────────────────────────────────────
    const std::string dir   = scratch();
    const std::string creds = write_creds(dir, {{"client_id", "zood-node-0"}, {"client_secret", "s3cr3t&=+ value"}, {"org", "zoo"}});
    {
        Service svc;
        Server  srv(svc);
        const auto k = kms::fetch(config(srv.url(), creds));
        check(same_keys(k), "sign in, read, parse: the keys come back");

        const auto seen = srv.seen();
        check(seen.size() == 2, "two requests: one sign-in, one read");
        if (seen.size() == 2) {
            const auto& t = seen[0];
            check(t.method == "POST" && t.target == "/v1/iam/oauth/token", "the sign-in is POST /v1/iam/oauth/token");
            check(t.headers.at("content-type") == "application/x-www-form-urlencoded", "...as a form");
            check(t.body == "grant_type=client_credentials&client_id=zood-node-0&client_secret=s3cr3t%26%3D%2B+value",
                  "...with the client_credentials grant and the identity, form-encoded");
            const auto& g = seen[1];
            check(g.method == "GET" && g.target == "/v1/kms/secrets/staking/node-0?env=mainnet",
                  "the read is GET /v1/kms/secrets/<path>/<name>?env=<env>");
            check(g.headers.at("authorization") == "Bearer tok-9f3a", "...carrying the token as a bearer");
            check(g.headers.at("host").rfind("127.0.0.1:", 0) == 0 && g.headers.at("connection") == "close",
                  "...to the named host, one request per connection");
        }
    }
    {
        Service svc;
        svc.env = "default";
        Server srv(svc);
        auto   c = config(srv.url(), creds);
        c.env    = "";
        c.secret_path = "//staking/node-0/";
        check(same_keys(kms::fetch(c)), "an empty env is \"default\", and slashes around the path are trimmed");
    }
    {
        Service svc;
        svc.path = "/v1/kms/secrets/a%20b/node-0";
        Server srv(svc);
        auto   c = config(srv.url(), creds);
        c.secret_path = "/a b/node-0";
        check(same_keys(kms::fetch(c)), "a path segment is percent-escaped");
    }
    {
        Service svc;
        svc.wrapped = false;
        Server srv(svc);
        check(same_keys(kms::fetch(config(srv.url(), creds))), "the flat {\"value\":...} answer is read too");
    }
    {
        Service svc;
        svc.chunked = true;
        Server srv(svc);
        check(same_keys(kms::fetch(config(srv.url(), creds))), "a chunked answer is read");
    }
    {
        Service svc;
        svc.lie = 50;
        Server srv(svc);
        check(refused_fetch(config(srv.url(), creds), "cut short"), "an answer shorter than it says is refused");
    }
    {
        Service svc;
        svc.kms_status = 403;
        Server srv(svc);
        std::string msg;
        check(refused_fetch(config(srv.url(), creds), "status 403", &msg), "HTTP 403 from the key service is refused");
        check(msg.find("s3cr3t") == std::string::npos && msg.find("tok-9f3a") == std::string::npos,
              "...and the message carries neither the client secret nor the token");
    }
    {
        Service svc;
        Server  srv(svc);
        auto    c = config(srv.url(), creds);
        c.env     = "testnet";
        check(refused_fetch(c, "not in env testnet"), "a secret under another env is refused (404), naming the env");
    }
    {
        Service svc;
        svc.iam_status = 401;
        Server srv(svc);
        check(refused_fetch(config(srv.url(), creds), "refused the sign-in: status 401"), "HTTP 401 from the identity service is refused");
        check(srv.seen().size() == 1, "...and the key service is never asked");
    }
    {
        Server srv([](const Req&) { Reply y; y.body = "{\"expires_in\":5}"; return y; });
        check(refused_fetch(config(srv.url(), creds), "no access token"), "a sign-in that returns no token is refused");
    }
    {
        Server srv([](const Req&) { Reply y; y.body = "<html>"; return y; });
        check(refused_fetch(config(srv.url(), creds), "no access token"), "a sign-in answered with something that is not JSON is refused");
    }
    {
        Service svc;
        svc.value = "{\"signer_key\":\"00\"}";
        Server srv(svc);
        check(refused_fetch(config(srv.url(), creds), "mldsa_public_key") || refused_fetch(config(srv.url(), creds), "signer_key"),
              "a secret that is not a key document is refused");
    }
    {
        Service svc;
        svc.value = "";
        Server srv(svc);
        check(refused_fetch(config(srv.url(), creds), "empty"), "an empty secret is refused");
    }
    {
        // A redirect is where a bearer token goes to somewhere it was not sent.
        Server other([](const Req&) { Reply y; y.body = "{}"; return y; });
        Server srv([&](const Req& r) {
            Reply y;
            if (r.target == "/v1/iam/oauth/token") { y.body = "{\"access_token\":\"t\"}"; return y; }
            y.status = 302;
            y.head   = "Location: " + other.url() + "/x\r\n";
            return y;
        });
        check(refused_fetch(config(srv.url(), creds), "status 302"), "a redirect is refused");
        check(other.seen().empty(), "...and not followed: the token went nowhere else");
    }

    // ── the configuration ──────────────────────────────────────────────────
    {
        Service svc;
        Server  srv(svc);
        const auto with = [&](const json& d) { return config(srv.url(), write_creds(dir, d, "c2.json")); };
        const json whole = {{"client_id", "i"}, {"client_secret", "s"}, {"org", "o"}};
        for (const char* gone : {"client_id", "client_secret", "org"}) {
            json d = whole;
            d.erase(gone);
            check(refused_fetch(with(d), "needs client_id, client_secret and org"),
                  std::string("a credentials file without ") + gone + " is refused");
        }
        check(refused_fetch(config(srv.url(), dir + "/absent.json"), "cannot read the credentials file"),
              "a credentials file that is not there is refused");
        std::ofstream(dir + "/junk.json") << "{";
        check(refused_fetch(config(srv.url(), dir + "/junk.json"), "not a JSON object"), "a credentials file that is not JSON is refused");
        check(srv.seen().empty(), "...none of which reached the network");

        auto c = config("ftp://x", creds);
        check(refused_fetch(c, "http(s) URL"), "a key service that is not http(s) is refused");
        c = config(srv.url(), creds);
        c.iam_endpoint = "hanzo.id";
        check(refused_fetch(c, "http(s) URL"), "an identity service with no scheme is refused");
        c = config(srv.url(), creds);
        c.secret_path = "//";
        check(refused_fetch(c, "secret path"), "an empty secret path is refused");
        c.secret_path = "/a//b";
        check(refused_fetch(c, "empty segment"), "a secret path with an empty segment is refused");

        // A port nothing listens on.
        int s = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family      = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a));
        socklen_t len = sizeof(a);
        ::getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
        ::close(s);
        check(refused_fetch(config("http://127.0.0.1:" + std::to_string(ntohs(a.sin_port)), creds), "cannot connect"),
              "a service that is not there is refused");
    }

    // ── TLS: the certificate is checked, and so is its name ────────────────
    {
        Service svc;
        const Cert good = make_cert(dir, "good", "IP:127.0.0.1");
        const Cert wrong_name = make_cert(dir, "wrong-name", "IP:10.9.9.9");
        const Cert stranger = make_cert(dir, "stranger", "IP:127.0.0.1");

        ::setenv("SSL_CERT_FILE", good.pem_path.c_str(), 1);
        {
            Server srv(svc, good.server);
            check(same_keys(kms::fetch(config(srv.url(), creds))), "https: a certificate the host trusts, for that host, is accepted");
        }
        {
            Server srv(svc, stranger.server);
            check(refused_fetch(config(srv.url(), creds), "TLS handshake"), "https: a certificate the host does not trust is refused");
            check(srv.seen().empty(), "...before a single request is sent");
        }
        ::setenv("SSL_CERT_FILE", wrong_name.pem_path.c_str(), 1);
        {
            Server srv(svc, wrong_name.server);
            check(refused_fetch(config(srv.url(), creds), "TLS handshake"), "https: a trusted certificate for another address is refused");
            check(srv.seen().empty(), "...and the credentials never leave");
        }
        ::setenv("SSL_CERT_FILE", (dir + "/absent.pem").c_str(), 1);
        {
            Server srv(svc, good.server);
            check(refused_fetch(config(srv.url(), creds), "SSL_CERT_FILE"), "https: an unreadable CA bundle is an error, not an unverified link");
        }
        ::unsetenv("SSL_CERT_FILE");
    }

    // ── the daemon: a failed read never becomes a made key ─────────────────
    {
        const Spec good{"local", "lux-cpp/test/v0", "http://127.0.0.1", 1337, 31337,
                        R"({"config":{"chainId":31337},"alloc":{}})", "/nonexistent/vm"};
        const auto run_with = [&](std::vector<std::string> args) {
            args.insert(args.begin(), "kms_test");
            std::vector<char*> argv;
            for (auto& a : args) argv.push_back(a.data());
            argv.push_back(nullptr);
            return run(std::array{good}, int(args.size()), argv.data());
        };
        const auto empty_dir = [](const std::string& d) {
            return !std::filesystem::exists(d) || std::filesystem::is_empty(d);
        };
        const auto kms_args = [&](const std::string& url, const std::string& data) {
            return std::vector<std::string>{"--data", data, "--publish", "--staking-kms-endpoint", url,
                                            "--staking-kms-iam-endpoint", url, "--staking-kms-credentials-file", creds,
                                            "--staking-kms-secret-path", "/staking/node-0", "--staking-kms-env", "mainnet"};
        };

        {
            Service svc;
            Server  srv(svc);
            const std::string data = scratch() + "/node";
            const int rc = run_with(kms_args(srv.url(), data));
            check(rc == 0, "run --publish with the key service publishes this validator's line");

            std::ifstream  in(data + "/published");
            std::string    line;
            std::getline(in, line);
            const auto k = kms::parse(svc.value);
            const auto want = Signer::of(pq::Identity::of(k.mldsa_public, k.mldsa_secret), k.bls_secret)
                                  .publish(chain_id(31337));
            check(line == want, "...and it is the line of the keys in the secret");

            std::vector<std::string> files;
            for (const auto& e : std::filesystem::directory_iterator(data)) files.push_back(e.path().filename());
            check(files == std::vector<std::string>{"published"}, "...and the only file written is that public line: no key reached the disk");
            std::filesystem::remove_all(std::filesystem::path(data).parent_path());
        }
        for (int status : {403, 404, 500}) {
            Service svc;
            svc.kms_status = status;
            Server srv(svc);
            const std::string data = scratch();
            check(run_with(kms_args(srv.url(), data)) == 2,
                  "run with the key service answering " + std::to_string(status) + " refuses to start");
            check(empty_dir(data), "...and made no key");
            std::filesystem::remove_all(data);
        }
        {
            Service svc;
            svc.iam_status = 401;
            Server srv(svc);
            const std::string data = scratch();
            check(run_with(kms_args(srv.url(), data)) == 2 && empty_dir(data), "a sign-in refusal is a refusal to start, with no key made");
            std::filesystem::remove_all(data);
        }
        {
            const std::string data = scratch();
            auto args = kms_args("http://127.0.0.1:9", data);
            check(run_with(args) == 2 && empty_dir(data), "an unreachable key service is a refusal to start, with no key made");
            std::filesystem::remove_all(data);
        }
        {
            const std::string data = scratch();
            check(run_with({"--data", data, "--publish", "--staking-kms-secret-path", "/staking/node-0"}) == 2 && empty_dir(data),
                  "a kms flag without an endpoint is a refusal to start, never a fresh key");
            std::filesystem::remove_all(data);
        }
    }

    std::filesystem::remove_all(dir);
    std::printf("\n%d checks, %d failed\n%s\n", g_run, g_fail, g_fail == 0 ? "PASS" : "FAIL");
    return g_fail == 0 ? 0 : 1;
}

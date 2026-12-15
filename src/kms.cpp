// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco
//
// kms.cpp — see kms.hpp. The HTTP client below is the whole of what two JSON
// calls need: HTTP/1.1, one request per connection, TLS over AWS-LC with the
// peer's certificate and name verified, no redirects (a bearer token is not
// forwarded anywhere it was not sent), and a bounded response.

#include "lux/node/kms.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>

#include "lux/node/pq_handshake.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <stdexcept>

namespace lux::node::kms {
namespace {

using json = nlohmann::json;

constexpr auto        kDeadline    = std::chrono::seconds(30);
constexpr int         kConnectMs   = 10'000;
constexpr int         kIoSeconds   = 15;
constexpr std::size_t kMaxResponse = 1u << 20;
constexpr const char* kDefaultIam  = "https://hanzo.id";

[[noreturn]] void refuse(const std::string& what) { throw std::runtime_error("kms: " + what); }

// ── hex ────────────────────────────────────────────────────────────────────

std::vector<std::uint8_t> unhex(const std::string& field, const std::string& s, std::size_t bytes) {
    if (s.size() != bytes * 2)
        refuse(field + " must be " + std::to_string(bytes) + " bytes of hex");
    const auto nib = [&](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        refuse(field + " is not hex");
    };
    std::vector<std::uint8_t> out(bytes);
    for (std::size_t i = 0; i < bytes; ++i)
        out[i] = std::uint8_t(nib(s[2 * i]) << 4 | nib(s[2 * i + 1]));
    return out;
}

std::string field_of(const json& doc, const char* name) {
    const auto it = doc.find(name);
    if (it == doc.end() || !it->is_string() || it->get_ref<const std::string&>().empty())
        refuse(std::string("the secret needs ") + name);
    return it->get<std::string>();
}

// ── url ────────────────────────────────────────────────────────────────────

struct Url {
    bool        tls = false;
    std::string host;  // without brackets
    std::string port;
    std::string base;  // path prefix, no trailing slash
};

Url parse_url(const std::string& what, const std::string& u) {
    Url         out;
    std::size_t at = 0;
    if (u.rfind("https://", 0) == 0) { out.tls = true; at = 8; }
    else if (u.rfind("http://", 0) == 0) { at = 7; }
    else refuse(what + " " + u + " must be an http(s) URL");

    const std::size_t end       = std::min(u.find('/', at), u.size());
    std::string       authority = u.substr(at, end - at);
    out.base                    = u.substr(end);
    while (!out.base.empty() && out.base.back() == '/') out.base.pop_back();
    if (authority.empty() || authority.find('@') != std::string::npos ||
        out.base.find_first_of("?#") != std::string::npos)
        refuse(what + " " + u + " is not a plain base URL");

    std::string port = out.tls ? "443" : "80";
    if (authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string::npos) refuse(what + " " + u + " has an unclosed address");
        out.host = authority.substr(1, close - 1);
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') refuse(what + " " + u + " is not a plain base URL");
            port = authority.substr(close + 2);
        }
    } else {
        const auto colon = authority.rfind(':');
        out.host         = authority.substr(0, colon);
        if (colon != std::string::npos) port = authority.substr(colon + 1);
    }
    if (out.host.empty() || port.empty() ||
        !std::all_of(port.begin(), port.end(), [](unsigned char c) { return std::isdigit(c); }) ||
        std::stoul(port) == 0 || std::stoul(port) > 65535)
        refuse(what + " " + u + " has no usable host and port");
    out.port = port;
    return out;
}

std::string escape(const std::string& s, bool path) {
    static const char* hex = "0123456789ABCDEF";
    std::string        out;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') out += char(c);
        else if (c == ' ' && !path) out += '+';
        else { out += '%'; out += hex[c >> 4]; out += hex[c & 15]; }
    }
    return out;
}

// ── a connection ───────────────────────────────────────────────────────────

class Conn {
public:
    Conn(const Conn&)            = delete;
    Conn& operator=(const Conn&) = delete;
    Conn(Conn&& o) noexcept : fd_(o.fd_), ctx_(o.ctx_), ssl_(o.ssl_) { o.fd_ = -1; o.ctx_ = nullptr; o.ssl_ = nullptr; }
    ~Conn() {
        if (ssl_) SSL_free(ssl_);
        if (ctx_) SSL_CTX_free(ctx_);
        if (fd_ >= 0) ::close(fd_);
    }

    static Conn open(const Url& u) {
        Conn c;
        c.fd_ = dial(u);
        if (u.tls) c.handshake(u.host);
        return c;
    }

    void write_all(const std::string& data) {
        for (std::size_t off = 0; off < data.size();) {
            const int n = ssl_ ? SSL_write(ssl_, data.data() + off, int(data.size() - off))
                               : int(::send(fd_, data.data() + off, data.size() - off, 0));
            if (n <= 0) refuse("the request could not be sent");
            off += std::size_t(n);
        }
    }

    // 0 at the end of the stream.
    std::size_t read_some(char* buf, std::size_t len) {
        const int n = ssl_ ? SSL_read(ssl_, buf, int(len)) : int(::recv(fd_, buf, len, 0));
        if (n > 0) return std::size_t(n);
        if (ssl_ && SSL_get_error(ssl_, n) != SSL_ERROR_ZERO_RETURN && SSL_get_error(ssl_, n) != SSL_ERROR_SYSCALL)
            refuse("the TLS stream failed");
        if (!ssl_ && n < 0) refuse("the response could not be read");
        return 0;
    }

private:
    Conn() = default;

    static int dial(const Url& u) {
        addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* found   = nullptr;
        if (::getaddrinfo(u.host.c_str(), u.port.c_str(), &hints, &found) != 0)
            refuse("cannot resolve " + u.host);
        int fd = -1;
        for (const addrinfo* a = found; a != nullptr && fd < 0; a = a->ai_next) {
            const int s = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
            if (s < 0) continue;
            const int flags = ::fcntl(s, F_GETFL, 0);
            ::fcntl(s, F_SETFL, flags | O_NONBLOCK);
            bool ok = ::connect(s, a->ai_addr, a->ai_addrlen) == 0;
            if (!ok && errno == EINPROGRESS) {
                pollfd p{s, POLLOUT, 0};
                int    err = 0;
                socklen_t el = sizeof(err);
                ok = ::poll(&p, 1, kConnectMs) == 1 &&
                     ::getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0;
            }
            if (!ok) { ::close(s); continue; }
            ::fcntl(s, F_SETFL, flags);
            timeval tv{kIoSeconds, 0};
            ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
            const int one = 1;
            ::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            fd = s;
        }
        ::freeaddrinfo(found);
        if (fd < 0) refuse("cannot connect to " + u.host + ":" + u.port);
        return fd;
    }

    void handshake(const std::string& host) {
        ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ctx_) refuse("TLS is unavailable");
        SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
        SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
        trust_roots(ctx_);
        ssl_ = SSL_new(ctx_);
        if (!ssl_) refuse("TLS is unavailable");
        SSL_set_fd(ssl_, fd_);
        // The certificate must be for THIS host: an address when one is given,
        // a name otherwise, and the name goes out as SNI.
        X509_VERIFY_PARAM* param = SSL_get0_param(ssl_);
        in6_addr           raw{};
        const bool         ip = ::inet_pton(AF_INET, host.c_str(), &raw) == 1 ||
                        ::inet_pton(AF_INET6, host.c_str(), &raw) == 1;
        if (ip) {
            if (X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str()) != 1) refuse("bad host address");
        } else {
            SSL_set_tlsext_host_name(ssl_, host.c_str());
            if (X509_VERIFY_PARAM_set1_host(param, host.c_str(), host.size()) != 1) refuse("bad host name");
        }
        if (SSL_connect(ssl_) != 1)
            refuse("the TLS handshake with " + host + " failed (certificate or protocol)");
    }

    // SSL_CERT_FILE, then the system's bundle. A host with neither has nothing
    // to verify against, and that is an error rather than an unverified link.
    static void trust_roots(SSL_CTX* ctx) {
        const char* env = std::getenv("SSL_CERT_FILE");
        if (env != nullptr && *env != '\0') {
            if (SSL_CTX_load_verify_locations(ctx, env, nullptr) != 1)
                refuse(std::string("SSL_CERT_FILE ") + env + " cannot be read");
            return;
        }
        for (const char* f : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                              "/etc/ssl/cert.pem"})
            if (SSL_CTX_load_verify_locations(ctx, f, nullptr) == 1) return;
        refuse("no CA bundle: set SSL_CERT_FILE");
    }

    int      fd_  = -1;
    SSL_CTX* ctx_ = nullptr;
    SSL*     ssl_ = nullptr;
};

struct Response {
    int         status = 0;
    std::string body;
};

std::string lower(std::string s) {
    for (auto& c : s) c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string snippet(const std::string& body) {
    std::string out;
    for (unsigned char c : body.substr(0, 200)) out += std::isprint(c) ? char(c) : ' ';
    return out;
}

// One request, one response, then the connection is closed.
Response request(const Url& u, const std::string& method, const std::string& target,
                 const std::string& extra_headers, const std::string& body) {
    static std::once_flag once;
    std::call_once(once, [] { std::signal(SIGPIPE, SIG_IGN); });

    const auto deadline = std::chrono::steady_clock::now() + kDeadline;
    Conn       c        = Conn::open(u);

    const bool default_port = u.port == (u.tls ? "443" : "80");
    std::string host        = u.host.find(':') != std::string::npos ? "[" + u.host + "]" : u.host;
    if (!default_port) host += ":" + u.port;
    std::string req = method + " " + target + " HTTP/1.1\r\nHost: " + host +
                      "\r\nUser-Agent: lux-node\r\nAccept: application/json\r\nConnection: close\r\n" +
                      extra_headers;
    if (method == "POST") req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    req += "\r\n" + body;
    c.write_all(req);

    std::string raw;
    char        buf[4096];
    std::size_t head_end = std::string::npos;
    for (;;) {
        if (std::chrono::steady_clock::now() > deadline) refuse("the response took too long");
        const std::size_t n = c.read_some(buf, sizeof(buf));
        if (n == 0) break;
        raw.append(buf, n);
        if (raw.size() > kMaxResponse) refuse("the response is too large");
        if (head_end == std::string::npos) head_end = raw.find("\r\n\r\n");
    }
    if (head_end == std::string::npos) refuse("the response has no header");

    Response out;
    {
        std::istringstream head(raw.substr(0, head_end));
        std::string        line;
        std::getline(head, line);
        if (line.rfind("HTTP/1.", 0) != 0 || line.size() < 12) refuse("the response is not HTTP");
        out.status = std::atoi(line.c_str() + 9);
        bool        chunked = false;
        long long   length  = -1;
        while (std::getline(head, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            const std::string k = lower(line.substr(0, colon));
            std::string       v = lower(line.substr(colon + 1));
            v.erase(0, v.find_first_not_of(" \t"));
            if (k == "transfer-encoding" && v.find("chunked") != std::string::npos) chunked = true;
            if (k == "content-length") length = std::atoll(v.c_str());
        }
        const std::string rest = raw.substr(head_end + 4);
        if (chunked) {
            std::size_t at = 0;
            for (;;) {
                const auto eol = rest.find("\r\n", at);
                if (eol == std::string::npos) refuse("the response ends inside a chunk");
                const unsigned long size = std::strtoul(rest.c_str() + at, nullptr, 16);
                at                       = eol + 2;
                if (size == 0) break;
                if (at + size > rest.size()) refuse("the response ends inside a chunk");
                out.body.append(rest, at, size);
                at += size + 2;
            }
        } else {
            if (length >= 0 && std::size_t(length) > rest.size()) refuse("the response is cut short");
            out.body = length >= 0 ? rest.substr(0, std::size_t(length)) : rest;
        }
    }
    OPENSSL_cleanse(raw.data(), raw.size());
    return out;
}

// ── the two calls ──────────────────────────────────────────────────────────

struct Credentials {
    std::string client_id, client_secret;
};

Credentials read_credentials(const std::string& file_arg) {
    std::string file = file_arg;
    if (file.rfind("~/", 0) == 0) {
        const char* home = std::getenv("HOME");
        if (home == nullptr || *home == '\0') refuse("credentials file " + file + " needs HOME");
        file = std::string(home) + file.substr(1);
    }
    std::ifstream in(file, std::ios::binary);
    if (!in) refuse("cannot read the credentials file " + file);
    std::ostringstream text;
    text << in.rdbuf();
    json doc = json::parse(text.str(), nullptr, false);
    if (!doc.is_object()) refuse("the credentials file is not a JSON object");
    const auto get = [&](const char* k) {
        const auto it = doc.find(k);
        return it != doc.end() && it->is_string() ? it->get<std::string>() : std::string();
    };
    Credentials c{get("client_id"), get("client_secret")};
    if (c.client_id.empty() || c.client_secret.empty() || get("org").empty())
        refuse("the credentials file needs client_id, client_secret and org");
    return c;
}

std::string token(const Url& iam, const Credentials& c) {
    const std::string form = "grant_type=client_credentials&client_id=" + escape(c.client_id, false) +
                             "&client_secret=" + escape(c.client_secret, false);
    const Response r = request(iam, "POST", iam.base + "/v1/iam/oauth/token",
                               "Content-Type: application/x-www-form-urlencoded\r\n", form);
    if (r.status != 200)
        refuse("the identity service refused the sign-in: status " + std::to_string(r.status) + ": " +
               snippet(r.body));
    const json doc = json::parse(r.body, nullptr, false);
    const auto it  = doc.is_object() ? doc.find("access_token") : doc.end();
    if (it == doc.end() || !it->is_string() || it->get_ref<const std::string&>().empty())
        refuse("the identity service returned no access token");
    std::string t = it->get<std::string>();
    if (t.find_first_of("\r\n") != std::string::npos) refuse("the access token is malformed");
    return t;
}

std::string secret(const Url& kms, const Config& cfg, const std::string& bearer) {
    std::string trimmed = cfg.secret_path;
    while (!trimmed.empty() && trimmed.front() == '/') trimmed.erase(0, 1);
    while (!trimmed.empty() && trimmed.back() == '/') trimmed.pop_back();
    if (trimmed.empty()) refuse("the secret path must not be empty");

    std::string target = kms.base + "/v1/kms/secrets";
    for (std::size_t at = 0; at <= trimmed.size();) {
        const std::size_t cut = std::min(trimmed.find('/', at), trimmed.size());
        const std::string seg = trimmed.substr(at, cut - at);
        if (seg.empty()) refuse("the secret path " + cfg.secret_path + " has an empty segment");
        target += "/" + escape(seg, true);
        at = cut + 1;
    }
    target += "?env=" + escape(cfg.env.empty() ? "default" : cfg.env, false);

    const Response r = request(kms, "GET", target, "Authorization: Bearer " + bearer + "\r\n", "");
    if (r.status == 404) refuse("the secret " + cfg.secret_path + " is not in env " +
                                (cfg.env.empty() ? "default" : cfg.env));
    if (r.status != 200)
        refuse("the key service refused the read: status " + std::to_string(r.status) + ": " + snippet(r.body));
    json doc = json::parse(r.body, nullptr, false);
    std::string value;
    if (doc.is_object()) {
        const auto s = doc.find("secret");
        if (s != doc.end() && s->is_object() && s->contains("value") && (*s)["value"].is_string())
            value = (*s)["value"].get<std::string>();
        else if (doc.contains("value") && doc["value"].is_string())
            value = doc["value"].get<std::string>();
    }
    if (value.empty()) refuse("the secret " + cfg.secret_path + " is empty or not a secret");
    return value;
}

}  // namespace

Keys parse(std::string_view value) {
    const json doc = json::parse(value, nullptr, false);
    if (!doc.is_object()) refuse("the secret is not a JSON object");

    Keys k;
    const auto bls = unhex("signer_key", field_of(doc, "signer_key"), k.bls_secret.size());
    std::copy(bls.begin(), bls.end(), k.bls_secret.begin());
    k.mldsa_public = unhex("mldsa_public_key", field_of(doc, "mldsa_public_key"),
                           pq::kMLDSA65PublicKeySize);
    k.mldsa_secret = unhex("mldsa_secret_key", field_of(doc, "mldsa_secret_key"),
                           pq::kMLDSA65SecretKeySize);

    // The two halves must be one keypair: a validator named by one key and
    // signing with another is refused at the door by every peer, and looks like
    // a network fault. Signing and verifying says so here.
    static constexpr std::string_view kCtx = "KMS_KEY_CHECK_V1";
    static constexpr std::uint8_t     kMsg[] = {'k', 'e', 'y'};
    const auto sig = pq::sign(k.mldsa_secret, kCtx, kMsg);
    if (sig.empty() || !pq::verify(k.mldsa_public, kCtx, kMsg, sig))
        refuse("mldsa_public_key is not the partner of mldsa_secret_key");
    return k;
}

Keys fetch(const Config& cfg) {
    const Url iam = parse_url("IAM endpoint", cfg.iam_endpoint);
    const Url kms = parse_url("KMS endpoint", cfg.endpoint);
    if (cfg.credentials_file.empty()) refuse("the credentials file must not be empty");
    if (cfg.secret_path.empty()) refuse("the secret path must not be empty");

    Credentials creds = read_credentials(cfg.credentials_file);
    std::string bearer = token(iam, creds);
    OPENSSL_cleanse(creds.client_secret.data(), creds.client_secret.size());
    std::string value = secret(kms, cfg, bearer);
    OPENSSL_cleanse(bearer.data(), bearer.size());
    Keys keys = parse(value);
    OPENSSL_cleanse(value.data(), value.size());
    return keys;
}

std::optional<Config> from_args(int argc, char** argv) {
    static constexpr std::string_view kPrefix = "--staking-kms-";
    Config                            cfg;
    cfg.iam_endpoint = kDefaultIam;
    bool seen        = false;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg.substr(0, kPrefix.size()) != kPrefix) continue;
        seen = true;
        const auto  eq   = arg.find('=');
        std::string name = std::string(arg.substr(0, eq));
        std::string value;
        if (eq != std::string_view::npos) {
            value = std::string(arg.substr(eq + 1));
        } else {
            if (i + 1 >= argc || std::strncmp(argv[i + 1], "--", 2) == 0)
                refuse(name + " needs a value");
            value = argv[++i];
        }
        if (name == "--staking-kms-endpoint") cfg.endpoint = value;
        else if (name == "--staking-kms-iam-endpoint") cfg.iam_endpoint = value;
        else if (name == "--staking-kms-credentials-file") cfg.credentials_file = value;
        else if (name == "--staking-kms-secret-path") cfg.secret_path = value;
        else if (name == "--staking-kms-env") cfg.env = value;
        else refuse("unknown flag " + name);
    }
    if (!seen) return std::nullopt;
    if (cfg.endpoint.empty()) refuse("--staking-kms-* flags need --staking-kms-endpoint");
    return cfg;
}

}  // namespace lux::node::kms

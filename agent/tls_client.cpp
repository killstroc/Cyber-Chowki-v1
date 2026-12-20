#include "tls_client.h"
#include "crypto_util.h"
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
namespace ca {
std::string certFingerprintOf(void* x) {
    unsigned char md[EVP_MAX_MD_SIZE]; unsigned n = 0; X509_digest((X509*)x, EVP_sha256(), md, &n);
    std::string s; char b[4]; for (unsigned i = 0; i < n; i++) { snprintf(b, sizeof b, i ? ":%02X" : "%02X", md[i]); s += b; } return s;
}
static std::string upper(std::string s) { for (auto& c : s) c = (char)toupper((unsigned char)c); return s; }
static bool waitFd(int fd, short ev, int ms) { pollfd p{fd, ev, 0}; int r; do { r = poll(&p, 1, ms); } while (r < 0 && errno == EINTR); return r > 0; }
bool TlsClient::connect(const std::string& ip, int port, const std::string& pin, int timeoutS, std::string& err) {
    close();
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port); if (inet_pton(AF_INET, ip.c_str(), &a.sin_addr) != 1) { err = "bad console address"; return false; }
    fd_ = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0); if (fd_ < 0) { err = "socket failed"; return false; }
    int one = 1, idle = 30, intvl = 10, cnt = 3; setsockopt(fd_, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one); setsockopt(fd_, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle); setsockopt(fd_, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl); setsockopt(fd_, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof cnt);
    int rc = ::connect(fd_, (sockaddr*)&a, sizeof a);
    if (rc < 0 && errno != EINPROGRESS) { err = std::string("connect failed: ") + strerror(errno); close(); return false; }
    if (rc < 0) { if (!waitFd(fd_, POLLOUT, timeoutS * 1000)) { err = "connect timed out"; close(); return false; } int so = 0; socklen_t sl = sizeof so; getsockopt(fd_, SOL_SOCKET, SO_ERROR, &so, &sl); if (so) { err = std::string("connect failed: ") + strerror(so); close(); return false; } }
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method()); ctx_ = ctx; if (!ctx) { err = "TLS init failed"; close(); return false; }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION); SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);   // S-15: TLS 1.3 only
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);                                                       // trust comes from the pinned fingerprint below, not from a CA
    SSL* ssl = SSL_new(ctx); ssl_ = ssl; SSL_set_fd(ssl, fd_); SSL_set_connect_state(ssl);
    long long deadline = (long long)time(nullptr) + timeoutS;
    for (;;) {
        int r = SSL_do_handshake(ssl); if (r == 1) break;
        int e = SSL_get_error(ssl, r); long long left = deadline - (long long)time(nullptr);
        if (left <= 0 || (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)) { err = "TLS 1.3 handshake failed"; close(); return false; }
        if (!waitFd(fd_, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, (int)left * 1000)) { err = "TLS handshake timed out"; close(); return false; }
    }
    X509* cert = SSL_get1_peer_certificate(ssl); if (!cert) { err = "server sent no certificate"; close(); return false; }
    peerFp_ = certFingerprintOf(cert); X509_free(cert);
    if (SSL_version(ssl) != TLS1_3_VERSION) { err = "TLS 1.3 required"; close(); return false; }
    if (!cc::constantTimeEq(upper(peerFp_), upper(pin))) { err = "CERTIFICATE MISMATCH: the Console presented a different certificate (" + peerFp_ + "); connection refused"; close(); return false; }
    return true;
}
bool TlsClient::writeAll(const std::string& d, int timeoutMs) {
    SSL* ssl = (SSL*)ssl_; if (!ssl) return false; size_t off = 0;
    while (off < d.size()) {
        int r = SSL_write(ssl, d.data() + off, (int)(d.size() - off)); if (r > 0) { off += (size_t)r; continue; }
        int e = SSL_get_error(ssl, r); if (e != SSL_ERROR_WANT_WRITE && e != SSL_ERROR_WANT_READ) return false;
        if (!waitFd(fd_, e == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN, timeoutMs)) return false;
    }
    return true;
}
int TlsClient::readSome(std::string& out, int timeoutMs) {
    SSL* ssl = (SSL*)ssl_; if (!ssl) return -1; char buf[16384];
    if (SSL_pending(ssl) == 0 && !waitFd(fd_, POLLIN, timeoutMs)) return 0;
    int r = SSL_read(ssl, buf, sizeof buf); if (r > 0) { out.append(buf, (size_t)r); return 1; }
    int e = SSL_get_error(ssl, r); if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0; return -1;
}
void TlsClient::close() {
    if (ssl_) { SSL_shutdown((SSL*)ssl_); SSL_free((SSL*)ssl_); ssl_ = nullptr; } if (ctx_) { SSL_CTX_free((SSL_CTX*)ctx_); ctx_ = nullptr; } if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
}
std::string TlsClient::localIp() const { sockaddr_in a{}; socklen_t l = sizeof a; if (fd_ < 0 || getsockname(fd_, (sockaddr*)&a, &l) != 0) return ""; char b[32]; inet_ntop(AF_INET, &a.sin_addr, b, sizeof b); return b; }
}

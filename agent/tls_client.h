#pragma once
// TLS 1.3-only client with a pinned server certificate (SPEC 7.2, S-15). Blocking OpenSSL, one connection at a time.
#include <string>
namespace ca {
class TlsClient {
public:
    ~TlsClient() { close(); }
    // Connects, handshakes (TLS 1.3 only), then compares SHA-256 of the server certificate with `pinnedFingerprint` ("AB:CD:..").
    // A different certificate is refused before a single application byte is sent.
    bool connect(const std::string& ip, int port, const std::string& pinnedFingerprint, int timeoutSeconds, std::string& err);
    bool writeAll(const std::string& data, int timeoutMs = 10000);
    // Waits up to timeoutMs for data. Returns 1 = got data appended to out, 0 = timeout, -1 = closed or failed.
    int readSome(std::string& out, int timeoutMs);
    void close();
    bool open() const { return ssl_ != nullptr; }
    std::string peerFingerprint() const { return peerFp_; }
    std::string localIp() const;
private:
    void* ctx_ = nullptr; void* ssl_ = nullptr; int fd_ = -1; std::string peerFp_;
};
std::string certFingerprintOf(void* x509);                  // "AB:CD:.." uppercase
}

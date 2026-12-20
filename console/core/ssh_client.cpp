#include "ssh_client.h"
#include "ssh_actions.h"
#include "validation.h"
#include "crypto_util.h"
#include <libssh/libssh.h>
#include <sodium.h>
#include <chrono>
#include <cstring>
namespace cc {
const char* sshStatusText(SshStatus s) {
    switch (s) {
        case SshStatus::Ok: return "ok"; case SshStatus::InvalidAction: return "action refused"; case SshStatus::InvalidTarget: return "target refused";
        case SshStatus::ConnectFailed: return "cannot connect"; case SshStatus::HostKeyUnknown: return "host key not pinned yet"; case SshStatus::HostKeyMismatch: return "HOST KEY MISMATCH, connection refused";
        case SshStatus::AuthFailed: return "authentication failed"; case SshStatus::ChannelFailed: return "channel failed"; case SshStatus::Timeout: return "timed out"; case SshStatus::BadKey: return "private key unusable";
    }
    return "error";
}
namespace {
struct Session {
    ssh_session s = nullptr;
    Session() { s = ssh_new(); }
    ~Session() { if (s) { if (ssh_is_connected(s)) ssh_disconnect(s); ssh_free(s); } }
};
// Configure a session so nothing outside our own rules influences it (no ~/.ssh/config, no known_hosts, no agent).
bool configure(Session& se, const std::string& ip, int port, const std::string& user, int timeout) {
    if (!se.s) return false;
    int no = 0, v = 0; long t = timeout;
    ssh_options_set(se.s, SSH_OPTIONS_PROCESS_CONFIG, &no);
    ssh_options_set(se.s, SSH_OPTIONS_HOST, ip.c_str()); ssh_options_set(se.s, SSH_OPTIONS_PORT, &port);
    if (!user.empty()) ssh_options_set(se.s, SSH_OPTIONS_USER, user.c_str());
    ssh_options_set(se.s, SSH_OPTIONS_TIMEOUT, &t);
    ssh_options_set(se.s, SSH_OPTIONS_KNOWNHOSTS, "/dev/null"); ssh_options_set(se.s, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null");
    ssh_options_set(se.s, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519");            // always pin the same key type
    ssh_options_set(se.s, SSH_OPTIONS_PUBLICKEY_ACCEPTED_TYPES, "ssh-ed25519");
    (void)v; return true;
}
bool fingerprintOf(ssh_session s, std::string& out) {
    ssh_key key = nullptr;
    if (ssh_get_server_publickey(s, &key) != SSH_OK) return false;
    unsigned char* h = nullptr; size_t len = 0;
    int rc = ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &h, &len); ssh_key_free(key);
    if (rc != SSH_OK) return false;
    char* f = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, h, len); ssh_clean_pubkey_hash(&h);
    if (!f) return false; out = f; ssh_string_free_char(f); return true;
}
bool targetOk(const std::string& ip, int port) { return isPrivateIPv4(ip) && port >= 1 && port <= 65535; }
}

SshResult sshFetchHostKey(const std::string& ip, int port, int timeout) {
    SshResult r;
    if (!targetOk(ip, port)) { r.status = SshStatus::InvalidTarget; r.message = "only private IPv4 addresses are allowed"; return r; }
    Session se; if (!configure(se, ip, port, "", timeout)) { r.message = "libssh init failed"; return r; }
    if (ssh_connect(se.s) != SSH_OK) { r.status = SshStatus::ConnectFailed; r.message = ssh_get_error(se.s); return r; }
    if (!fingerprintOf(se.s, r.seenFingerprint)) { r.status = SshStatus::ConnectFailed; r.message = "server sent no usable ed25519 host key"; return r; }
    r.status = SshStatus::HostKeyUnknown; r.message = "host key read; not authenticated"; return r;     // disconnects in the destructor: no credentials were sent
}

SshResult sshRun(const SshTarget& t, const std::string& action, int timeout) {
    SshResult r; std::string e;
    // 1. Nothing leaves this machine unless the action and the target are valid.
    if (!validateSshAction(action, &e)) { r.status = SshStatus::InvalidAction; r.message = e; return r; }
    if (!targetOk(t.ip, t.port)) { r.status = SshStatus::InvalidTarget; r.message = "only private IPv4 addresses are allowed"; return r; }
    if (t.pinnedFingerprint.empty()) { r.status = SshStatus::HostKeyUnknown; r.message = "the PC's host key has not been confirmed yet"; return r; }
    Session se; if (!configure(se, t.ip, t.port, t.user, timeout)) { r.message = "libssh init failed"; return r; }
    if (ssh_connect(se.s) != SSH_OK) { r.status = SshStatus::ConnectFailed; r.message = ssh_get_error(se.s); return r; }
    // 2. Host key check BEFORE authentication (S-22): on a mismatch the private key is never used.
    if (!fingerprintOf(se.s, r.seenFingerprint)) { r.status = SshStatus::ConnectFailed; r.message = "server sent no usable ed25519 host key"; return r; }
    if (r.seenFingerprint.size() != t.pinnedFingerprint.size() || !constantTimeEq(r.seenFingerprint, t.pinnedFingerprint)) {
        r.status = SshStatus::HostKeyMismatch; r.message = "the PC presented a different host key than the one pinned (" + t.pinnedFingerprint + " expected, " + r.seenFingerprint + " seen)"; return r; }
    // 3. Authenticate with this PC's own key.
    ssh_key pk = nullptr;
    if (ssh_pki_import_privkey_base64(t.privateKey.c_str(), nullptr, nullptr, nullptr, &pk) != SSH_OK || !pk) { r.status = SshStatus::BadKey; r.message = "the stored private key cannot be read"; return r; }
    int rc = ssh_userauth_publickey(se.s, nullptr, pk); ssh_key_free(pk);
    if (rc != SSH_AUTH_SUCCESS) { r.status = SshStatus::AuthFailed; r.message = "the PC refused the key (is setup-user-pc.sh installed with this PC's public key?)"; return r; }
    // 4. One session, one fixed action, read the JSON reply, close.
    ssh_channel ch = ssh_channel_new(se.s);
    if (!ch) { r.status = SshStatus::ChannelFailed; r.message = "cannot create channel"; return r; }
    struct ChGuard { ssh_channel c; ~ChGuard() { if (ssh_channel_is_open(c)) ssh_channel_close(c); ssh_channel_free(c); } } guard{ch};
    if (ssh_channel_open_session(ch) != SSH_OK) { r.status = SshStatus::ChannelFailed; r.message = ssh_get_error(se.s); return r; }
    if (ssh_channel_request_exec(ch, action.c_str()) != SSH_OK) { r.status = SshStatus::ChannelFailed; r.message = ssh_get_error(se.s); return r; }
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout); char buf[4096]; const size_t LIMIT = 262144;
    while (true) {
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) { r.status = SshStatus::Timeout; r.message = "the PC did not answer in time"; return r; }
        int n = ssh_channel_read_timeout(ch, buf, sizeof buf, 0, (int)std::min<long long>(left, 500));
        if (n == SSH_ERROR) { r.status = SshStatus::ChannelFailed; r.message = ssh_get_error(se.s); return r; }
        if (n > 0) { if (r.out.size() + n > LIMIT) { r.status = SshStatus::ChannelFailed; r.message = "reply too large"; return r; } r.out.append(buf, n); continue; }
        if (ssh_channel_is_eof(ch)) break;
    }
    int en; while ((en = ssh_channel_read_timeout(ch, buf, sizeof buf, 1, 200)) > 0 && r.err.size() < 8192) r.err.append(buf, en);
    uint32_t ex = 0; if (ssh_channel_get_exit_state(ch, &ex, nullptr, nullptr) == SSH_OK) r.exitStatus = (int)ex;
    r.status = SshStatus::Ok; r.message = "ok"; return r;
}

bool sshGenerateKey(std::string& priv, std::string& pub, std::string* err) {
    ssh_key k = nullptr; char* b64 = nullptr; char* pb = nullptr; bool ok = false;
    if (ssh_pki_generate_key(SSH_KEYTYPE_ED25519, nullptr, &k) != SSH_OK) { if (err) *err = "key generation failed"; return false; }
    if (ssh_pki_export_privkey_base64(k, nullptr, nullptr, nullptr, &b64) == SSH_OK && ssh_pki_export_pubkey_base64(k, &pb) == SSH_OK) {
        priv = b64; pub = std::string("ssh-ed25519 ") + pb; ok = true; }
    else if (err) *err = "key export failed";
    if (b64) { sodium_memzero(b64, strlen(b64)); ssh_string_free_char(b64); }
    if (pb) ssh_string_free_char(pb);
    ssh_key_free(k); return ok;
}
}

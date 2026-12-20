// SSH client tests against a LOCAL fake SSH server built with the libssh server API.
// The server binds to one of this machine's own private addresses (the client refuses loopback by design).
#include "ssh_client.h"
#include "ssh_actions.h"
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <unistd.h>
#include <poll.h>
#include <mutex>
#include <thread>
#include <vector>
using namespace cc;
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)

static std::string localPrivateIp() {
    ifaddrs* ifs = nullptr; std::string found; if (getifaddrs(&ifs) != 0) return "";
    for (auto* i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        char b[32]; inet_ntop(AF_INET, &((sockaddr_in*)i->ifa_addr)->sin_addr, b, sizeof b); std::string s = b;
        if (s.rfind("192.168.", 0) == 0 || s.rfind("10.", 0) == 0 || s.rfind("172.16.", 0) == 0) { found = s; if (s.rfind("192.168.100.", 0) == 0) break; }
    }
    freeifaddrs(ifs); return found;
}
static std::string fingerprintOfKey(ssh_key k) {
    unsigned char* h = nullptr; size_t len = 0; ssh_get_publickey_hash(k, SSH_PUBLICKEY_HASH_SHA256, &h, &len);
    char* f = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, h, len); std::string s = f; ssh_string_free_char(f); ssh_clean_pubkey_hash(&h); return s;
}

struct FakeServer {
    std::string ip; int port; ssh_key hostKey = nullptr, authorized = nullptr; std::string hostFp, reply;
    std::atomic<int> connections{0}, authAttempts{0}, authSuccess{0}; std::atomic<bool> stop{false}, hang{false};
    std::mutex mu; std::vector<std::string> commands; std::thread th;
    FakeServer(const std::string& ip_, int port_, const std::string& authorizedPub, bool hangOnExec = false) : ip(ip_), port(port_) {
        hang = hangOnExec;
        ssh_pki_generate_key(SSH_KEYTYPE_ED25519, nullptr, &hostKey); hostFp = fingerprintOfKey(hostKey);
        // authorizedPub is "ssh-ed25519 AAAA..."
        ssh_pki_import_pubkey_base64(authorizedPub.substr(12).c_str(), SSH_KEYTYPE_ED25519, &authorized);
        reply = "{\"ok\":true,\"change_id\":\"c-0001\",\"previous\":\"open\"}\n";
        th = std::thread([this] { serve(); });
        std::this_thread::sleep_for(std::chrono::milliseconds(300));       // let it listen
    }
    ~FakeServer() { stop = true; if (th.joinable()) th.join(); if (hostKey) ssh_key_free(hostKey); if (authorized) ssh_key_free(authorized); }
    void serve() {
        ssh_bind b = ssh_bind_new(); ssh_bind_options_set(b, SSH_BIND_OPTIONS_BINDADDR, ip.c_str()); std::string ps = std::to_string(port);
        ssh_bind_options_set(b, SSH_BIND_OPTIONS_BINDPORT_STR, ps.c_str()); ssh_key dup = ssh_key_dup(hostKey); ssh_bind_options_set(b, SSH_BIND_OPTIONS_IMPORT_KEY, dup);   // the bind takes ownership of the key it imports
        if (ssh_bind_listen(b) < 0) { printf("fake server cannot listen: %s\n", ssh_get_error(b)); ssh_bind_free(b); return; }
        ssh_bind_set_blocking(b, 0);
        while (!stop) {
            pollfd pfd{ssh_bind_get_fd(b), POLLIN, 0}; if (poll(&pfd, 1, 100) <= 0) continue;   // wake regularly so the stop flag is seen
            ssh_session s = ssh_new(); ssh_set_blocking(s, 1);
            if (ssh_bind_accept(b, s) != SSH_OK) { ssh_free(s); std::this_thread::sleep_for(std::chrono::milliseconds(20)); continue; }
            connections++; handle(s); ssh_disconnect(s); ssh_free(s);
        }
        ssh_bind_free(b);
    }
    void handle(ssh_session s) {
        ssh_set_auth_methods(s, SSH_AUTH_METHOD_PUBLICKEY);
        if (ssh_handle_key_exchange(s) != SSH_OK) return;
        ssh_channel chan = nullptr; ssh_message m;
        while (!stop && (m = ssh_message_get(s))) {
            int type = ssh_message_type(m), sub = ssh_message_subtype(m); bool done = false;
            if (type == SSH_REQUEST_AUTH) {
                authAttempts++;
                if (sub == SSH_AUTH_METHOD_PUBLICKEY && ssh_key_cmp(ssh_message_auth_pubkey(m), authorized, SSH_KEY_CMP_PUBLIC) == 0) {
                    if (ssh_message_auth_publickey_state(m) == SSH_PUBLICKEY_STATE_NONE) ssh_message_auth_reply_pk_ok_simple(m);
                    else { authSuccess++; ssh_message_auth_reply_success(m, 0); }
                } else { ssh_message_auth_set_methods(m, SSH_AUTH_METHOD_PUBLICKEY); ssh_message_reply_default(m); }
            } else if (type == SSH_REQUEST_CHANNEL_OPEN && sub == SSH_CHANNEL_SESSION && authSuccess > 0) {
                chan = ssh_message_channel_request_open_reply_accept(m);
            } else if (type == SSH_REQUEST_CHANNEL && sub == SSH_CHANNEL_REQUEST_EXEC && chan && authSuccess > 0) {
                { std::lock_guard<std::mutex> g(mu); commands.push_back(ssh_message_channel_request_command(m)); }
                ssh_message_channel_request_reply_success(m);
                if (hang) { ssh_message_free(m); while (!stop) std::this_thread::sleep_for(std::chrono::milliseconds(50)); return; }
                ssh_channel_write(chan, reply.data(), (uint32_t)reply.size()); ssh_channel_request_send_exit_status(chan, 0); ssh_channel_send_eof(chan); ssh_channel_close(chan); done = true;
            } else ssh_message_reply_default(m);
            ssh_message_free(m); if (done) break;
        }
    }
    std::vector<std::string> cmds() { std::lock_guard<std::mutex> g(mu); return commands; }
};

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    std::string ip = localPrivateIp();
    // ---- key generation does not need a server
    std::string priv, pub, err; CHECK(sshGenerateKey(priv, pub, &err));
    CHECK(priv.rfind("-----BEGIN OPENSSH PRIVATE KEY-----", 0) == 0 && pub.rfind("ssh-ed25519 AAAA", 0) == 0 && pub.find('\n') == std::string::npos);
    std::string priv2, pub2; CHECK(sshGenerateKey(priv2, pub2) && priv2 != priv && pub2 != pub);       // one key pair per PC
    // ---- refusals that must happen before any network traffic (no server needed)
    SshTarget t; t.ip = "127.0.0.1"; t.privateKey = priv; t.pinnedFingerprint = "SHA256:x";
    CHECK(sshRun(t, "list_findings").status == SshStatus::InvalidTarget);
    for (const char* bad : {"8.8.8.8", "169.254.1.1", "224.0.0.1", "192.168.1.256", "192.168.1.5; id", "", "$(id)"}) { t.ip = bad; CHECK(sshRun(t, "list_findings").status == SshStatus::InvalidTarget); CHECK(sshFetchHostKey(bad).status == SshStatus::InvalidTarget); }
    if (ip.empty()) { printf("SKIPPED fake-server tests: this machine has no private IPv4 address\n"); printf("%d checks, %d failed\n", total, fails); return fails ? 1 : 0; }

    int port = 22000 + (int)(getpid() % 2000);
    FakeServer srv(ip, port, pub);
    SshTarget good; good.ip = ip; good.port = port; good.privateKey = priv; good.pinnedFingerprint = srv.hostFp;

    printf("[ injection and unknown]\n");
    // ---- injection and unknown actions never reach the server (it must see zero connections)
    for (const char* bad : {"list_findings; id", "list_findings & id", "list_findings | id", "list_findings $(id)", "list_findings `id`", "list_findings\nid", "close_port 23 tcp\nls",
                            "close_port 22 tcp", "close_port 8443 tcp", "close_port 23 tcp extra", "rm -rf /", "unknown_action", "stop_service sshd", "set_path_perm /etc root 750",
                            "set_path_perm /srv/shared root 777", "rollback ../x", "close_port 99999999999999999999 tcp", ""}) {
        SshResult r = sshRun(good, bad); CHECK(r.status == SshStatus::InvalidAction);
    }
    CHECK(srv.connections == 0 && srv.cmds().empty());

    printf("[ first connection]\n");
    // ---- first connection: not pinned -> the key is shown, no credentials sent
    SshTarget unpinned = good; unpinned.pinnedFingerprint.clear();
    SshResult r = sshRun(unpinned, "list_findings"); CHECK(r.status == SshStatus::HostKeyUnknown && srv.connections == 0);   // refused locally, never connects
    r = sshFetchHostKey(ip, port); CHECK(r.status == SshStatus::HostKeyUnknown && r.seenFingerprint == srv.hostFp && r.seenFingerprint.rfind("SHA256:", 0) == 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(200)); CHECK(srv.authAttempts == 0);       // fetching the host key sent no credentials

    printf("[ pinned and correct]\n");
    // ---- pinned and correct: authenticates and sends EXACTLY the action string
    std::string action; CHECK(actClosePort(23, "tcp", action));
    r = sshRun(good, action, 8); CHECK(r.ok() && r.exitStatus == 0);
    auto rep = r.out; CHECK(rep.find("\"change_id\":\"c-0001\"") != std::string::npos);
    CHECK(srv.cmds().size() == 1 && srv.cmds()[0] == "close_port 23 tcp" && srv.authSuccess == 1);

    printf("[ host key mismatch]\n");
    // ---- host key mismatch: refused BEFORE authentication, the private key is never used
    int authBefore = srv.authAttempts; size_t cmdsBefore = srv.cmds().size();
    SshTarget evil = good; evil.pinnedFingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    r = sshRun(evil, "list_findings", 8); CHECK(r.status == SshStatus::HostKeyMismatch && r.seenFingerprint == srv.hostFp && r.message.find("different host key") != std::string::npos);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(srv.authAttempts == authBefore && srv.cmds().size() == cmdsBefore);                         // zero auth attempts, zero commands
    SshTarget swapped = good; swapped.pinnedFingerprint = fingerprintOfKey(srv.authorized); CHECK(sshRun(swapped, "list_findings", 8).status == SshStatus::HostKeyMismatch);   // a different valid-looking key
    SshTarget longer = good; longer.pinnedFingerprint = srv.hostFp + "x"; CHECK(sshRun(longer, "list_findings", 8).status == SshStatus::HostKeyMismatch);
    CHECK(srv.authAttempts == authBefore);

    printf("[ wrong client key]\n");
    // ---- wrong client key / unreadable key
    SshTarget wrongKey = good; wrongKey.privateKey = priv2; r = sshRun(wrongKey, "list_findings", 8); CHECK(r.status == SshStatus::AuthFailed);
    SshTarget junk = good; junk.privateKey = "not a key"; r = sshRun(junk, "list_findings", 8); CHECK(r.status == SshStatus::BadKey);
    CHECK(srv.cmds().size() == cmdsBefore);

    printf("[ no server listening]\n");
    // ---- no server listening on that port: clean failure, no hang
    SshTarget dead = good; dead.port = port + 1; auto t0 = std::chrono::steady_clock::now(); r = sshRun(dead, "list_findings", 4);
    CHECK(r.status == SshStatus::ConnectFailed && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(6));
    CHECK(sshFetchHostKey(ip, port + 1, 3).status == SshStatus::ConnectFailed);

    printf("[ timeout]\n");
    // ---- timeout: a server that accepts the command but never answers
    { FakeServer slow(ip, port + 2, pub, true); SshTarget st = good; st.port = port + 2; st.pinnedFingerprint = slow.hostFp;
      t0 = std::chrono::steady_clock::now(); r = sshRun(st, "list_findings", 2);
      CHECK(r.status == SshStatus::Timeout && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(6)); CHECK(slow.cmds().size() == 1); }

    printf("%d checks, %d failed\n", total, fails); return fails ? 1 : 0;
}

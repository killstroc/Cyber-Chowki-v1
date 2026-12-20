#pragma once
// Console-side SSH client on libssh (SPEC 7.7). Blocking; the UI runs it in a worker thread.
// Rules: private IP only; the action must pass validateSshAction; the stored host key is checked BEFORE authentication
// and a mismatch aborts without sending the key; one fixed action per session; no config files, no agent, no known_hosts.
#include <string>
namespace cc {
struct SshTarget {
    std::string ip; int port = 22; std::string user = "cyberchowki";
    std::string privateKey;          // OpenSSH-format ed25519 key text (from the encrypted database)
    std::string pinnedFingerprint;   // "SHA256:..." pinned at first connection; empty = not pinned yet
};
enum class SshStatus { Ok, InvalidAction, InvalidTarget, ConnectFailed, HostKeyUnknown, HostKeyMismatch, AuthFailed, ChannelFailed, Timeout, BadKey };
struct SshResult {
    SshStatus status = SshStatus::ConnectFailed; std::string message;
    std::string seenFingerprint;     // what the server presented (shown to the admin on first connection / mismatch)
    std::string out, err; int exitStatus = -1;
    bool ok() const { return status == SshStatus::Ok; }
};
const char* sshStatusText(SshStatus s);
SshResult sshRun(const SshTarget& t, const std::string& action, int timeoutSeconds = 20);
// First connection: read the host key fingerprint WITHOUT authenticating, so the admin can confirm it (SPEC 7.3 step 4).
SshResult sshFetchHostKey(const std::string& ip, int port = 22, int timeoutSeconds = 10);
// One ed25519 key pair per PC. priv = OpenSSH private key text, pub = "ssh-ed25519 AAAA..." for authorized_keys.
bool sshGenerateKey(std::string& priv, std::string& pub, std::string* err = nullptr);
}

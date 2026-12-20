#pragma once
// Orchestrates SSH checks and changes without any GUI or threads (SPEC 7.3, 7.7).
//   plan()     main thread: validate the action, load key and pinned host key from the encrypted DB
//   sshRun()   worker thread (done by the UI controller, or directly in tests)
//   complete() main thread: turn the SSH result into database changes, audit entries and a report
// The helper's reply is untrusted data and is parsed strictly (ssh_reply.h).
#include "org_service.h"
#include "pc_ssh_store.h"
#include "ssh_client.h"
#include <string>
namespace cc {
bool sshTimeoutText(const std::string& libsshMessage);       // true for a connection timeout: shown as "SSH from the Console looks blocked (check the PC's firewall)"
struct SshPlan {
    bool ok = false; std::string error; SshTarget target; std::string action;
    bool needHostKey = false;      // no pinned host key yet: fetch it, show it to the admin, pin it, then plan again
};
extern const char* const kOlderInstallText;      // "This PC runs an older install. Press Reconnect to update it."
struct SshOutcome {
    bool ok = false; std::string message; HelperReply reply; SshStatus status = SshStatus::Ok;
    bool hostKeyMismatch = false, olderInstall = false; std::string seenFingerprint;   // olderInstall: the PC still has the install from before the rename (the Console cannot log in to the new account)
    std::string rawJson;           // the helper's answer, for read actions (acl-get, list-dir); the UI parses it with the strict parsers in acl_reply.h
};
class PcAdmin {
public:
    PcAdmin(OrgService& org, PcSshStore& keys) : org_(org), keys_(keys) {}
    UserRepo& users() { return org_.users(); }
    bool publicKey(long long userId, std::string& pub, std::string* err = nullptr) { return keys_.ensureKey(userId, pub, err); }
    SshPlan plan(long long userId, const std::string& action);
    bool pinHostKey(long long userId, const std::string& fingerprint);       // only after the admin confirmed it
    void forgetHostKey(long long userId);
    SshOutcome complete(long long userId, const std::string& action, const SshResult& r);
    // convenience for tests and the Real-VM tool: plan + run + complete, synchronously (host key must already be pinned)
    SshOutcome runNow(long long userId, const std::string& action, int timeoutSeconds = 20);
private:
    OrgService& org_; PcSshStore& keys_;
};
}

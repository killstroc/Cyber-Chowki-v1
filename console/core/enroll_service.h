#pragma once
// One-command "Add PC" (NEXT_TASK_7 step 6). Pure logic, no Qt, no sockets: the TLS server hands it parsed HTTP requests.
//
//   The admin types ONE short command on the user PC:   curl -fsSk https://<console>:<port>/e/<code>|sudo bash
//   /e/<code>  the bootstrap script (plain text, served ONCE)   /a/<code> Agent   /h/<code> helper   /s/<code> setup script
//   /d/<code>  (POST) the PC's SSH host key fingerprint: the Console pins it and the enrollment is finished.
//
// Rules: the code is 26 characters from a 31-character alphabet (128.8 bits), kept only as a SHA-256 hash, single use, 15 minutes,
// bound to the PC's IP, cancelled on request; anything else gets a bare 404 and is rate limited. No PC password ever reaches the Console.
#include "org_service.h"
#include "pc_admin.h"
#include <functional>
#include <map>
#include <string>
#include <vector>
namespace cc {

constexpr int kEnrollMinutes = 15;
constexpr int kEnrollCodeLen = 26;

struct EnrollAssets { std::string agent, helper, setup; };                           // the bytes of the three files the PC downloads
using AssetLoader = std::function<bool(EnrollAssets&, std::string* err)>;
// Looks for cyberchowki-agent, cyberchowki-helper and setup-user-pc.sh in each folder (and in <folder>/userpc), first match wins.
AssetLoader defaultEnrollAssets(std::vector<std::string> folders);
// The folders searched for the user-PC bundle, in this order: CYBERCHOWKI_USERPC_DIR (envDir, may be null/empty), the folder next to the binary (appDir),
// the installed share folder (shareDir, /usr/share/cyberchowki/userpc), then the dev tree (appDir/.. and projectDir, both skipped when projectDir is empty).
std::vector<std::string> userpcFolders(const char* envDir, const std::string& appDir, const std::string& shareDir, const std::string& projectDir);

struct PageRequest { std::string method, path, body; };
enum class PageParse { NeedMore, Ok, Bad };
// Strict HTTP/1.1 request reader: GET or POST only, no chunking, no query strings, headers <= 8 KiB, body <= 512 bytes.
PageParse parsePageRequest(const std::string& buf, PageRequest& out);
struct PageReply { int status = 404; std::string type = "text/plain"; std::string body; };
std::string formatPageReply(const PageReply& r);                                      // status line + Content-Length + Connection: close, no Server header

std::string spkiPin(const std::string& certPemPath);                                  // base64 SHA-256 of the certificate's public key (what curl --pinnedpubkey wants), "" on error
std::string newEnrollCode();                                                          // 26 random characters, never ambiguous (no i l o 0 1)
bool validEnrollCode(const std::string& s);

struct EnrollStart { bool ok = false; std::string error, code, command, pinnedCommand, expiresAt; long long userId = 0; };
struct EnrollProgress {
    bool known = false, scriptServed = false, filesServed = false, hostKeyPinned = false, agentOnline = false, cancelled = false, expired = false, failed = false;
    std::string failure; long long userId = 0, secondsLeft = 0;
};

class EnrollService {
public:
    using Clock = std::function<long long()>;
    EnrollService(OrgService& org, PcAdmin& admin, std::string spkiPinBase64, std::string certFingerprint, int port, Clock clock, AssetLoader loader)
        : org_(org), admin_(admin), pin_(std::move(spkiPinBase64)), fp_(std::move(certFingerprint)), port_(port), clock_(std::move(clock)), loader_(std::move(loader)) {}

    // Step 1 is done: registers the PC (Pending), makes the code and the commands. consoleHost = the Console's lab IPv4 address.
    EnrollStart begin(const std::string& name, const std::string& ip, const std::string& group, const std::string& pcUser, const std::string& consoleHost);
    // Same, for a PC that is already in the list (Pending, Offline, or enrolled before a Reset of the PC side): a new code and a new token, nothing is created, cancel never removes it.
    EnrollStart beginForExisting(long long userId, const std::string& consoleHost);
    EnrollProgress progress(const std::string& code);
    long long detach(const std::string& code);                                        // the admin chose the manual way: the code stops working but the Pending PC stays; returns its id (0 = unknown)
    bool cancel(const std::string& code);                                             // invalidates the code; a PC that never enrolled is removed again
    void sweep();                                                                     // expires old codes (also run by every request and progress())
    PageReply handle(const PageRequest& req, const std::string& peerIp);              // the whole HTTP side; 404 for everything that is not exactly right

    static std::string shortCommand(const std::string& host, int port, const std::string& code);
    std::string pinnedCommand(const std::string& host, int port, const std::string& code) const;
    const std::string& pin() const { return pin_; }

private:
    struct Session {
        std::string name, ip, host, token, pub, deviceAtStart; long long userId = 0, created = 0, expires = 0, keep = 0;
        std::string agentSha, helperSha, setupSha; int agentGets = 0, helperGets = 0, setupGets = 0;
        bool existing = false, script = false, hostKey = false, cancelled = false, expired = false, failed = false; std::string failure;
    };
    PageReply refuse(const std::string& peer, const std::string& why);
    bool limited(const std::string& peer);
    std::string scriptFor(const Session& s, const std::string& code) const;      // "" if any value fails its strict check
    void removePending(Session& s, const char* why);
    OrgService& org_; PcAdmin& admin_; std::string pin_, fp_; int port_; Clock clock_; AssetLoader loader_;
    std::map<std::string, Session> sessions_;                                         // key: SHA-256 hex of the code (the code itself is never stored)
    std::map<std::string, std::vector<long long>> fails_; std::map<std::string, long long> lastAudit_, blockedUntil_;
};
}

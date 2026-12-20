#pragma once
// Users, groups, enrollment tokens and stored scan ports (SPEC 5.3, 5.4, S-10, S-16). Database only: no audit, no GUI.
#include "database.h"
#include "port_info.h"
#include "nmap_parser.h"
#include <functional>
#include <set>
#include <string>
#include <vector>
namespace cc {
struct UserRow { long long id = 0; std::string name, ip, group, site, status, lastSeen, createdAt, pcUser; bool isolated = false;     // pcUser: the account name on the PC ("" = default from the name)
    std::string displayStatus() const { return isolated ? "Isolated" : status == "online" ? "Online" : status == "offline" ? "Offline" : "Pending"; } };
struct PortRow { long long id = 0, userId = 0; std::string proto; int port = 0; std::string service, severity, state, banner, seenAt; bool adminClosed = false, unreported = false, unverified = false; };       // unverified: reopened after the scan, the firewall state is not confirmed (set by OrgService, never stored)      // unreported: Nmap sees it open but the Agent did not list it (cross-check)
struct IssuedToken { std::string token; std::string expiresAt; };     // plaintext token exists only here, once
class UserRepo {
public:
    using Clock = std::function<long long()>;
    UserRepo(Database& db, Clock clock) : db_(db), clock_(std::move(clock)) {}
    int maxUsers() const;
    std::string deviceId(long long userId) const;                  // the enrolled Agent device of this PC ("" = none)
    int count() const;
    // "" if acceptable, otherwise a message. excludeId lets an edit keep its own IP.
    std::string validate(const std::string& name, const std::string& ip, const std::string& group, long long excludeId = 0, bool isNew = true) const;
    long long add(const std::string& name, const std::string& ip, const std::string& group, const std::string& site, std::string* err);
    bool edit(long long id, const std::string& name, const std::string& ip, const std::string& group, std::string* err);
    bool remove(long long id);                       // ON DELETE CASCADE removes ports, findings, alerts, tokens, changes
    std::vector<UserRow> all() const;
    bool find(long long id, UserRow& out) const;
    bool setPcUser(long long id, const std::string& pcUser, std::string* err);       // "" = back to the default; otherwise a valid Linux account name
    std::vector<std::string> groups() const;         // Finance, HR, IT plus any custom group in use
    // S-16: 32 random bytes, stored hashed, valid 15 minutes, single use. A new token replaces older unused ones.
    IssuedToken issueToken(long long userId);
    bool consumeToken(const std::string& token, long long* userId = nullptr);   // false if unknown, expired or already used
    // scan results
    // extraFiltered / extraClosed: the ports Nmap did not list one by one ("95 filtered ports"); kept for the "hidden by the firewall" line.
    void storeScan(long long userId, const std::vector<ScanPort>& ports, int extraFiltered = 0, int extraClosed = 0);
    struct ScanMeta { bool known = false; std::string ts; int extraFiltered = 0, extraClosed = 0; };
    ScanMeta scanMeta(long long userId) const;
    // The ports the Console blocked on that PC (helper firewall rule). A blocked port that no scan lists still gets a row (state closed), so it never disappears from the table.
    void setBlocked(long long userId, const std::string& proto, int port, bool blocked);
    std::set<std::pair<std::string, int>> blockedPorts(long long userId) const;
    std::vector<PortRow> ports(long long userId) const;
    std::string lastScan(long long userId) const;
private:
    Database& db_; Clock clock_;
};
}

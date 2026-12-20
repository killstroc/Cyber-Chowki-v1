#include "user_repo.h"
#include "sqlhelp.h"
#include "validation.h"
#include "crypto_util.h"
#include "risk.h"
#include "timeutil.h"
#include <algorithm>
#include <set>
namespace cc {
std::string UserRepo::deviceId(long long userId) const { Stmt s(db_.handle(), "SELECT COALESCE(device_id,'') FROM users WHERE id=?"); s.num(1, userId); return s.row() ? s.str(0) : std::string(); }
int UserRepo::maxUsers() const { Stmt s(db_.handle(), "SELECT max_users FROM org WHERE id=1"); return s.row() ? (int)s.i64(0) : 10; }
int UserRepo::count() const { Stmt s(db_.handle(), "SELECT COUNT(*) FROM users"); return s.row() ? (int)s.i64(0) : 0; }
static bool cleanText(const std::string& s, size_t maxLen) {
    if (s.empty() || s.size() > maxLen) return false;
    for (unsigned char c : s) if (c < 32 || c == 127) return false;
    return s.find_first_not_of(' ') != std::string::npos;
}
std::string UserRepo::validate(const std::string& name, const std::string& ip, const std::string& group, long long excludeId, bool isNew) const {
    if (!cleanText(name, 60)) return "Enter a name (1 to 60 characters).";
    if (!cleanText(group, 40)) return "Choose or type a group (1 to 40 characters).";
    if (!isPrivateIPv4(ip)) return "Only private addresses are allowed (10.x, 172.16-31.x, 192.168.x).";     // S-10
    Stmt s(db_.handle(), "SELECT id FROM users WHERE ip=?"); s.text(1, ip);
    if (s.row() && s.i64(0) != excludeId) return "That IP address is already registered.";
    if (isNew && count() >= maxUsers()) return "User limit reached (" + std::to_string(maxUsers()) + "). Remove a user first.";
    return "";
}
long long UserRepo::add(const std::string& name, const std::string& ip, const std::string& group, const std::string& site, std::string* err) {
    std::string e = validate(name, ip, group);
    if (!e.empty()) { if (err) *err = e; return -1; }
    Stmt s(db_.handle(), "INSERT INTO users(name,ip,grp,site,status,created_at) VALUES(?,?,?,?, 'pending', ?)");
    s.text(1, name).text(2, ip).text(3, group).text(4, site.empty() ? "HQ" : site).text(5, isoTime(clock_()));
    if (!s.done()) { if (err) *err = "Could not save the user."; return -1; }
    return sqlite3_last_insert_rowid(db_.handle());
}
bool UserRepo::edit(long long id, const std::string& name, const std::string& ip, const std::string& group, std::string* err) {
    UserRow u; if (!find(id, u)) { if (err) *err = "User not found."; return false; }
    std::string e = validate(name, ip, group, id, false);
    if (!e.empty()) { if (err) *err = e; return false; }
    Stmt s(db_.handle(), "UPDATE users SET name=?, ip=?, grp=? WHERE id=?"); s.text(1, name).text(2, ip).text(3, group).num(4, id);
    if (!s.done()) { if (err) *err = "Could not save the user."; return false; }
    return true;
}
bool UserRepo::setPcUser(long long id, const std::string& pcUser, std::string* err) {
    UserRow u; if (!find(id, u)) { if (err) *err = "User not found."; return false; }
    bool ok = pcUser.empty() || (pcUser.size() <= 32 && (islower((unsigned char)pcUser[0]) || pcUser[0] == '_') && pcUser != "recursive" && pcUser != "member");
    for (unsigned char c : pcUser) if (!(islower(c) || isdigit(c) || c == '_' || c == '-')) ok = false;
    if (!ok) { if (err) *err = "The PC account must be a Linux account name: lower-case letters, digits, _ and -, starting with a letter or _ (32 characters at most)."; return false; }
    Stmt s(db_.handle(), "UPDATE users SET pc_user=? WHERE id=?"); s.text(1, pcUser).num(2, id); if (!s.done()) { if (err) *err = "Could not save the PC account."; return false; } return true;
}
bool UserRepo::remove(long long id) { Stmt s(db_.handle(), "DELETE FROM users WHERE id=?"); s.num(1, id); return s.done() && sqlite3_changes(db_.handle()) > 0; }
static UserRow readUser(Stmt& s) {
    UserRow u; u.id = s.i64(0); u.name = s.str(1); u.ip = s.str(2); u.group = s.str(3); u.site = s.str(4); u.status = s.str(5);
    u.isolated = s.i64(6) != 0; u.lastSeen = s.str(7); u.createdAt = s.str(8); u.pcUser = s.str(9); return u;
}
static const char* USER_COLS = "SELECT id,name,ip,grp,site,status,isolated,COALESCE(last_seen,''),created_at,COALESCE(pc_user,'') FROM users";
std::vector<UserRow> UserRepo::all() const {
    std::vector<UserRow> v; Stmt s(db_.handle(), (std::string(USER_COLS) + " ORDER BY grp, name").c_str()); while (s.row()) v.push_back(readUser(s)); return v;
}
bool UserRepo::find(long long id, UserRow& out) const {
    Stmt s(db_.handle(), (std::string(USER_COLS) + " WHERE id=?").c_str()); s.num(1, id); if (!s.row()) return false; out = readUser(s); return true;
}
std::vector<std::string> UserRepo::groups() const {
    std::vector<std::string> g = {"Finance", "HR", "IT"}; std::set<std::string> seen(g.begin(), g.end());
    Stmt s(db_.handle(), "SELECT DISTINCT grp FROM users ORDER BY grp"); while (s.row()) if (seen.insert(s.str(0)).second) g.push_back(s.str(0));
    return g;
}
IssuedToken UserRepo::issueToken(long long userId) {
    IssuedToken t; t.token = randomHex(32);                                   // 32 random bytes (CSPRNG)
    t.expiresAt = isoTime(clock_() + 15 * 60);
    { Stmt d(db_.handle(), "DELETE FROM enrollment_tokens WHERE user_id=? AND used_at IS NULL"); d.num(1, userId); d.done(); }
    Stmt s(db_.handle(), "INSERT INTO enrollment_tokens(user_id,token_hash,expires_at) VALUES(?,?,?)");
    s.num(1, userId).text(2, sha256Hex(t.token)).text(3, t.expiresAt); s.done();    // only the hash is stored
    return t;
}
bool UserRepo::consumeToken(const std::string& token, long long* userId) {
    Stmt s(db_.handle(), "SELECT id,user_id,expires_at FROM enrollment_tokens WHERE token_hash=? AND used_at IS NULL"); s.text(1, sha256Hex(token));
    if (!s.row()) return false;
    long long id = s.i64(0), uid = s.i64(1); std::string exp = s.str(2);
    if (isoTime(clock_()) >= exp) return false;                                // expired
    Stmt u(db_.handle(), "UPDATE enrollment_tokens SET used_at=? WHERE id=? AND used_at IS NULL"); u.text(1, isoTime(clock_())).num(2, id);
    if (!u.done() || sqlite3_changes(db_.handle()) != 1) return false;         // single use
    if (userId) *userId = uid; return true;
}
namespace {
const char* sevName(int port, const std::string& proto) { Sev sv = classifyPort(port, proto); return sv == Sev::High ? "High" : sv == Sev::Medium ? "Medium" : "Low"; }
}
std::set<std::pair<std::string, int>> UserRepo::blockedPorts(long long userId) const {
    std::set<std::pair<std::string, int>> v; Stmt s(db_.handle(), "SELECT proto,port FROM blocked_ports WHERE user_id=?"); s.num(1, userId); while (s.row()) v.insert({s.str(0), (int)s.i64(1)}); return v;
}
void UserRepo::setBlocked(long long userId, const std::string& proto, int port, bool blocked) {
    if (blocked) { Stmt b(db_.handle(), "INSERT OR IGNORE INTO blocked_ports(user_id,proto,port,since) VALUES(?,?,?,?)"); b.num(1, userId).text(2, proto).num(3, port).text(4, isoTime(clock_())); b.done(); }
    else { Stmt b(db_.handle(), "DELETE FROM blocked_ports WHERE user_id=? AND proto=? AND port=?"); b.num(1, userId).text(2, proto).num(3, port); b.done(); }
    { Stmt u(db_.handle(), "UPDATE ports SET admin_closed=? WHERE user_id=? AND port=? AND proto=?"); u.num(1, blocked ? 1 : 0).num(2, userId).num(3, port).text(4, proto); u.done(); }
    if (blocked) {                                                             // no scan row for it (Nmap folded it into "closed ports"): add one, marked as ours
        Stmt i(db_.handle(), "INSERT OR IGNORE INTO ports(user_id,proto,port,service,severity,state,banner,admin_closed,seen_at) VALUES(?,?,?,'',?,'closed','[console-block]',1,?)"); i.num(1, userId).text(2, proto).num(3, port).text(4, sevName(port, proto)).text(5, isoTime(clock_())); i.done();
    } else { Stmt d(db_.handle(), "DELETE FROM ports WHERE user_id=? AND proto=? AND port=? AND banner='[console-block]'"); d.num(1, userId).text(2, proto).num(3, port); d.done(); }   // our own placeholder row goes away with the block
}
UserRepo::ScanMeta UserRepo::scanMeta(long long userId) const {
    ScanMeta m; Stmt s(db_.handle(), "SELECT ts,extra_filtered,extra_closed FROM scan_meta WHERE user_id=?"); s.num(1, userId); if (s.row()) { m.known = true; m.ts = s.str(0); m.extraFiltered = (int)s.i64(1); m.extraClosed = (int)s.i64(2); } return m;
}
void UserRepo::storeScan(long long userId, const std::vector<ScanPort>& ports, int extraFiltered, int extraClosed) {
    std::set<std::pair<std::string, int>> closedByAdmin = blockedPorts(userId);
    { Stmt s(db_.handle(), "SELECT proto,port FROM ports WHERE user_id=? AND admin_closed=1"); s.num(1, userId); while (s.row()) closedByAdmin.insert({s.str(0), (int)s.i64(1)}); }
    db_.exec("BEGIN");
    { Stmt d(db_.handle(), "DELETE FROM ports WHERE user_id=?"); d.num(1, userId); d.done(); }
    std::string now = isoTime(clock_());
    for (const auto& p : ports) {
        Stmt i(db_.handle(), "INSERT OR REPLACE INTO ports(user_id,proto,port,service,severity,state,banner,admin_closed,seen_at) VALUES(?,?,?,?,?,?,?,?,?)");
        Sev sv = classifyPort(p.port, p.proto); const char* sn = sv == Sev::High ? "High" : sv == Sev::Medium ? "Medium" : "Low";
        i.num(1, userId).text(2, p.proto).num(3, p.port).text(4, p.service).text(5, sn).text(6, p.state).text(7, p.banner)
         .num(8, closedByAdmin.count({p.proto, p.port}) ? 1 : 0).text(9, now); i.done();
    }
    for (auto& bp : closedByAdmin) {                                           // blocked by the Console but not listed by this scan: keep it visible
        bool listed = false; for (auto& p : ports) if (p.proto == bp.first && p.port == bp.second) listed = true; if (listed) continue;
        Stmt i(db_.handle(), "INSERT OR REPLACE INTO ports(user_id,proto,port,service,severity,state,banner,admin_closed,seen_at) VALUES(?,?,?,'',?,'closed','[console-block]',1,?)"); i.num(1, userId).text(2, bp.first).num(3, bp.second).text(4, sevName(bp.second, bp.first)).text(5, now); i.done();
        Stmt b(db_.handle(), "INSERT OR IGNORE INTO blocked_ports(user_id,proto,port,since) VALUES(?,?,?,?)"); b.num(1, userId).text(2, bp.first).num(3, bp.second).text(4, now); b.done();
    }
    { Stmt m(db_.handle(), "INSERT OR REPLACE INTO scan_meta(user_id,ts,extra_filtered,extra_closed) VALUES(?,?,?,?)"); m.num(1, userId).text(2, now).num(3, extraFiltered).num(4, extraClosed); m.done(); }
    db_.exec("COMMIT");
}
std::vector<PortRow> UserRepo::ports(long long userId) const {
    std::vector<PortRow> v; Stmt s(db_.handle(), "SELECT id,user_id,proto,port,COALESCE(service,''),severity,state,COALESCE(banner,''),admin_closed,seen_at,unreported FROM ports WHERE user_id=? ORDER BY proto,port"); s.num(1, userId);
    while (s.row()) { PortRow p; p.id = s.i64(0); p.userId = s.i64(1); p.proto = s.str(2); p.port = (int)s.i64(3); p.service = s.str(4); p.severity = s.str(5); p.state = s.str(6); p.banner = s.str(7); p.adminClosed = s.i64(8) != 0; p.seenAt = s.str(9); p.unreported = s.i64(10) != 0; v.push_back(p); }
    return v;
}
std::string UserRepo::lastScan(long long userId) const { Stmt s(db_.handle(), "SELECT COALESCE((SELECT ts FROM scan_meta WHERE user_id=?1), (SELECT MAX(seen_at) FROM ports WHERE user_id=?1))"); s.num(1, userId); return s.row() ? s.str(0) : ""; }
}

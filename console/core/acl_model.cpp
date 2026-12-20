#include "acl_model.h"
#include <algorithm>
#include <cctype>
#include <sstream>
namespace cc {
// ------------------------------------------------------------------------------------------------ names
std::string linuxGroupFor(const std::string& g) {
    std::string t; bool lastUnderscore = false;
    for (unsigned char c : g) { char d = (char)tolower(c); if (isalnum((unsigned char)d) && d >= 0 && d < 128) { t += d; lastUnderscore = false; } else if (!t.empty() && !lastUnderscore) { t += '_'; lastUnderscore = true; } }
    while (!t.empty() && t.back() == '_') t.pop_back();
    if (t.size() > 21) { t.resize(21); while (!t.empty() && t.back() == '_') t.pop_back(); }
    return t.empty() ? "" : "cc_" + t;
}
bool validLinuxGroup(const std::string& g) {
    if (g.size() < 4 || g.size() > 24 || g.compare(0, 3, "cc_") != 0) return false;
    for (size_t i = 3; i < g.size(); i++) if (!(islower((unsigned char)g[i]) || isdigit((unsigned char)g[i]) || g[i] == '_')) return false;
    return true;
}
bool validPcUser(const std::string& u) {
    if (u.empty() || u.size() > 32) return false;
    if (!(islower((unsigned char)u[0]) || u[0] == '_')) return false;
    for (unsigned char c : u) if (!(islower(c) || isdigit(c) || c == '_' || c == '-')) return false;
    return u != "recursive" && u != "member";                      // would be confused with the keywords of acl-set
}
std::string defaultPcUser(const std::string& name) {
    std::string w; for (unsigned char c : name) { if (c == ' ' || c == '\t') { if (!w.empty()) break; continue; } char d = (char)tolower(c); if (islower((unsigned char)d) || isdigit((unsigned char)d) || d == '_' || d == '-') w += d; }
    if (!w.empty() && isdigit((unsigned char)w[0])) w = "u" + w;
    if (w.size() > 32) w.resize(32);
    return validPcUser(w) ? w : "";
}
std::string effectivePcUser(const UserRow& u) { return validPcUser(u.pcUser) ? u.pcUser : defaultPcUser(u.name); }
// ------------------------------------------------------------------------------------------------ paths and roots (mirror of the helper)
static const char* kDeny[] = {"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/dev", "/proc", "/sys", "/run", "/root",
                              "/var/lib/cyberchowki-agent", "/var/lib/cyberchowki-helper", "/etc/cyberchowki-agent", "/etc/cyberchowki-helper", "/usr/local/bin"};
static bool safeChars(const std::string& t) { if (t.empty() || t.size() > 128) return false; for (unsigned char c : t) if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == '/' || c == ':')) return false; return true; }
static bool startsWithDir(const std::string& p, const std::string& d) { return p == d || (p.size() > d.size() && p.compare(0, d.size(), d) == 0 && p[d.size()] == '/'); }
static bool denied(const std::string& p) {
    if (p == "/" || p == "/home") return true;
    for (const char* d : kDeny) if (startsWithDir(p, d)) return true;
    if (p.compare(0, 20, "/var/lib/cyberchowki") == 0) return true;                           // /var/lib/cyberchowki*, whatever follows
    if (p.compare(0, 6, "/home/") == 0) { size_t e = p.find('/', 6); if (p.substr(6, e == std::string::npos ? std::string::npos : e - 6) != "shared") return true; }
    return false;
}
static bool lexicalPath(const std::string& p, std::string* why) {
    auto no = [&](const char* m) { if (why) *why = m; return false; };
    if (p.empty() || p[0] != '/' || p == "/" || p.back() == '/' || p.find("//") != std::string::npos) return no("the path must be absolute and written plainly");
    std::istringstream ss(p.substr(1)); std::string part; while (std::getline(ss, part, '/')) if (part.empty() || part == "." || part == "..") return no("the path must not contain . or ..");
    if (!safeChars(p)) return no("the path has characters that are not allowed (use letters, digits and _ - . / only)");
    if (denied(p)) return no("this folder is protected and can never be managed");
    return true;
}
bool validManagedRoot(const std::string& r, std::string* why) {
    if (!lexicalPath(r, why)) return false;
    for (const char* bad : {"/var", "/var/lib", "/home", "/usr", "/etc"}) if (r == bad) { if (why) *why = "this folder contains protected folders"; return false; }
    for (const char* d : kDeny) if (std::string(d).compare(0, r.size() + 1, r + "/") == 0) { if (why) *why = "this folder contains protected folders"; return false; }
    if (std::string("/var/lib/cyberchowki").compare(0, r.size() + 1, r + "/") == 0) { if (why) *why = "this folder contains protected folders"; return false; }
    return true;
}
std::vector<std::string> parseRootList(const std::string& text, std::vector<std::string>* rejected) {
    std::vector<std::string> out; std::istringstream ss(text); std::string ln;
    while (std::getline(ss, ln)) { size_t h = ln.find('#'); if (h != std::string::npos) ln.resize(h); size_t a = ln.find_first_not_of(" \t\r"), b = ln.find_last_not_of(" \t\r"); if (a == std::string::npos) continue; ln = ln.substr(a, b - a + 1);
        if (validManagedRoot(ln)) { if (std::find(out.begin(), out.end(), ln) == out.end() && ln != kDefaultManagedRoot) out.push_back(ln); } else if (rejected) rejected->push_back(ln); }
    return out;
}
std::vector<std::string> managedRoots(const std::vector<std::string>& extra) { std::vector<std::string> v = {kDefaultManagedRoot}; for (auto& e : extra) if (validManagedRoot(e) && std::find(v.begin(), v.end(), e) == v.end()) v.push_back(e); return v; }
bool pathInsideRoots(const std::string& p, const std::vector<std::string>& roots) { for (auto& r : roots) if (startsWithDir(p, r)) return true; return false; }
// ------------------------------------------------------------------------------------------------ flags
bool AclFlags::parse(const std::string& s, AclFlags& o) {
    if (s.size() != 3 || (s[0] != 'r' && s[0] != '-') || (s[1] != 'w' && s[1] != '-') || (s[2] != 'x' && s[2] != '-')) return false;
    o.r = s[0] == 'r'; o.w = s[1] == 'w'; o.x = s[2] == 'x'; return true;
}
std::string AclFlags::human() const {
    if (!r && !w && !x) return "no access";
    std::string t; if (r) t += "read"; if (w) t += std::string(t.empty() ? "" : " + ") + "write"; if (r || w) { if (x) t += " + execute"; else t += ", no execute"; } else t += "execute only";
    return t;
}
// ------------------------------------------------------------------------------------------------ actions
static std::vector<std::string> tokens(const std::string& a) { std::vector<std::string> t; std::istringstream ss(a); std::string x; while (ss >> x) t.push_back(x); return t; }
bool isAclAction(const std::string& a) { auto t = tokens(a); return !t.empty() && (t[0] == "acl-get" || t[0] == "acl-set" || t[0] == "acl-undo" || t[0] == "list-dir"); }
static bool changeId(const std::string& s) { if (s.size() < 6 || s.size() > 12 || s.compare(0, 2, "c-") != 0) return false; for (size_t i = 2; i < s.size(); i++) if (!isdigit((unsigned char)s[i])) return false; return true; }
bool validateAclAction(const std::string& action, std::string* err) {
    auto no = [&](const std::string& m) { if (err) *err = "action refused: " + m; return false; };
    if (action.empty() || action.size() > 512) return no("bad length");
    for (unsigned char c : action) if (c != ' ' && !(isalnum(c) || c == '_' || c == '-' || c == '.' || c == '/' || c == ':')) return no("illegal characters");     // only the space separates tokens
    auto t = tokens(action); if (t.empty()) return no("empty");
    for (auto& x : t) if (!safeChars(x)) return no("illegal characters");
    std::string why;
    if (t[0] == "acl-get" || t[0] == "list-dir") { if (t.size() != 2) return no("wrong argument count"); if (!lexicalPath(t[1], &why)) return no(why); return true; }
    if (t[0] == "acl-undo") { if (t.size() != 2) return no("wrong argument count"); if (!changeId(t[1])) return no("bad change id"); return true; }
    if (t[0] == "acl-set") {
        if (t.size() < 4 || t.size() > 7) return no("wrong argument count");
        if (!lexicalPath(t[1], &why)) return no(why);
        if (!validLinuxGroup(t[2])) return no("bad group name");
        AclFlags f; if (!AclFlags::parse(t[3], f)) return no("bad rwx");
        size_t i = 4; if (i < t.size() && t[i] == "recursive") i++;
        if (i < t.size()) { if (t.size() - i != 2 || t[i] != "member" || !validPcUser(t[i + 1])) return no("bad option"); }
        return true;
    }
    return no("unknown action");
}
static bool inRoots(const std::string& path, const std::vector<std::string>& roots, std::string* err) { if (pathInsideRoots(path, roots)) return true; if (err) *err = "That path is not inside a managed folder."; return false; }
bool aclGetAction(const std::string& p, const std::vector<std::string>& roots, std::string& out, std::string* err) { std::string a = "acl-get " + p; if (!inRoots(p, roots, err) || !validateAclAction(a, err)) return false; out = a; return true; }
bool listDirAction(const std::string& p, const std::vector<std::string>& roots, std::string& out, std::string* err) { std::string a = "list-dir " + p; if (!inRoots(p, roots, err) || !validateAclAction(a, err)) return false; out = a; return true; }
bool aclUndoAction(const std::string& id, std::string& out, std::string* err) { std::string a = "acl-undo " + id; if (!validateAclAction(a, err)) return false; out = a; return true; }
bool aclSetAction(const std::string& p, const std::string& cg, const AclFlags& f, bool rec, const std::string& user, const std::vector<std::string>& roots, std::string& out, std::string* err) {
    std::string g = linuxGroupFor(cg); if (g.empty()) { if (err) *err = "The group name has no letters or digits that a Linux group can use."; return false; }
    if (!user.empty() && !validPcUser(user)) { if (err) *err = "The PC account name '" + user + "' is not a valid Linux account name."; return false; }
    if (!inRoots(p, roots, err)) return false;
    std::string a = "acl-set " + p + " " + g + " " + f.rwx() + (rec ? " recursive" : "") + (user.empty() ? "" : " member " + user);
    if (!validateAclAction(a, err)) return false; out = a; return true;
}
std::string aclPreviewText(const std::string& cg, const AclFlags& f, const std::string& path, bool rec) { return "Group " + cg + ": " + f.human() + ", on " + path + (rec ? ", recursive" : ""); }
std::vector<AclPlanItem> planAclForGroup(const std::vector<UserRow>& users, const std::string& cg, const std::string& path, const AclFlags& f, bool rec, const std::vector<std::string>& roots, std::vector<std::string>* skipped) {
    std::vector<AclPlanItem> plan;
    for (auto& u : users) {
        if (u.group != cg) continue;
        std::string act, err; const std::string pu = effectivePcUser(u);
        if (pu.empty() || !aclSetAction(path, cg, f, rec, pu, roots, act, &err)) { if (skipped) skipped->push_back(u.name + (pu.empty() ? ": no valid PC account name (set it on the Users page)" : ": " + err)); continue; }
        plan.push_back({u.id, u.name, u.ip, act});
    }
    return plan;
}
}

#include "paths.h"
#include <climits>
#include <cstdlib>
#include <sys/stat.h>
namespace ca {
bool isCleanAbsolutePath(const std::string& p) {
    if (p.empty() || p.size() > 4096 || p[0] != '/') return false;
    for (unsigned char c : p) if (c < 0x20 || c == 0x7f) return false;
    size_t i = 0;
    while (i <= p.size()) { size_t e = p.find('/', i); if (e == std::string::npos) e = p.size(); std::string comp = p.substr(i, e - i); if (comp == "..") return false; i = e + 1; }
    return true;
}
bool canonicalize(const std::string& p, std::string& out) {
    if (!isCleanAbsolutePath(p)) return false;
    char buf[PATH_MAX]; if (!realpath(p.c_str(), buf)) return false; out = buf; return true;
}
static bool userName(const std::string& s) {
    if (s.empty() || s.size() > 32) return false; if (!((s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) return false;
    for (char c : s) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return false; return true;
}
bool isAllowedWatchDir(const std::string& d) {
    if (!isCleanAbsolutePath(d) || d == "/") return false;
    auto under = [&](const std::string& root) { return d == root || d.compare(0, root.size() + 1, root + "/") == 0; };
    if (under("/tmp") || under("/media") || under("/run/media")) return true;
    auto personal = [&](const std::string& rest) {            // rest = "<name>/Downloads/..." or "Downloads/..."
        for (const char* f : {"Downloads", "Desktop", "Documents"}) { std::string s = f; if (rest == s || rest.compare(0, s.size() + 1, s + "/") == 0) return true; } return false; };
    if (d.compare(0, 6, "/home/") == 0) { std::string r = d.substr(6); size_t sl = r.find('/'); if (sl == std::string::npos) return false; return userName(r.substr(0, sl)) && personal(r.substr(sl + 1)); }
    if (d.compare(0, 6, "/root/") == 0) return personal(d.substr(6));
    return false;
}
bool isUnder(const std::string& p, const std::string& dir) { return p.size() > dir.size() + 1 && p.compare(0, dir.size(), dir) == 0 && p[dir.size()] == '/'; }
bool isUnderAny(const std::string& p, const std::vector<std::string>& dirs) { for (auto& d : dirs) if (isUnder(p, d)) return true; return false; }
bool resolveWatchedFile(const std::string& path, const std::vector<std::string>& watched, std::string& canon, std::string& err) {
    if (!isCleanAbsolutePath(path)) { err = "bad path"; return false; }
    if (!canonicalize(path, canon)) { err = "file not found"; return false; }
    struct stat st; if (lstat(canon.c_str(), &st) != 0) { err = "file not found"; return false; }
    if (!S_ISREG(st.st_mode)) { err = "not a regular file"; return false; }
    if (!isUnderAny(canon, watched)) { err = "file is outside the watched folders"; return false; }
    return true;
}
bool resolveWatchDir(const std::string& path, std::string& canon, std::string& err) {
    if (!isCleanAbsolutePath(path)) { err = "bad path"; return false; }
    if (!canonicalize(path, canon)) { err = "folder not found"; return false; }
    struct stat st; if (stat(canon.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) { err = "not a folder"; return false; }
    if (!isAllowedWatchDir(canon)) { err = "folder is not on the allow-list"; return false; }
    return true;
}
}

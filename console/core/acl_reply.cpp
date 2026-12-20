#include "acl_reply.h"
#include <nlohmann/json.hpp>
#include <cctype>
namespace cc {
using json = nlohmann::json;
static std::string sstr(const json& j, const char* k, size_t max = 200) {
    if (!j.is_object() || !j.contains(k) || !j[k].is_string()) return "";
    std::string s = j[k].get<std::string>(); if (s.size() > max) s.resize(max); for (auto& c : s) if ((unsigned char)c < 32) c = ' '; return s;
}
static bool rwxOk(const std::string& p) { return p.size() == 3 && (p[0] == 'r' || p[0] == '-') && (p[1] == 'w' || p[1] == '-') && (p[2] == 'x' || p[2] == '-'); }
bool plainEntryName(const std::string& n) {
    if (n.empty() || n.size() > 100 || n == "." || n == "..") return false;
    for (unsigned char c : n) if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == ':')) return false;
    return true;
}
AclInfo parseAclGet(const std::string& text) {
    AclInfo r; if (text.size() > 262144) { r.error = "reply too large"; return r; }
    json j = json::parse(text, nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("ok") || !j["ok"].is_boolean()) { r.error = "the PC did not return valid JSON"; return r; }
    r.parsed = true; r.ok = j["ok"].get<bool>(); r.error = sstr(j, "error"); if (!r.ok) return r;
    r.path = sstr(j, "path", 128); r.type = sstr(j, "type", 8); r.owner = sstr(j, "owner", 40); r.group = sstr(j, "group", 40); r.mode = sstr(j, "mode", 5); r.method = sstr(j, "method", 12);
    if (r.type != "dir" && r.type != "file") { r.ok = false; r.error = "the PC returned an unknown item type"; return r; }
    if (r.method != "getfacl" && r.method != "stat") { r.ok = false; r.error = "the PC returned an unknown method"; return r; }
    if (j.contains("entries") && j["entries"].is_array()) for (auto& e : j["entries"]) {
        if (r.entries.size() >= 64 || !e.is_object()) continue; AclEntry a; a.kind = sstr(e, "kind", 8); a.name = sstr(e, "name", 40); a.perms = sstr(e, "perms", 3);
        if (e.contains("default") && e["default"].is_boolean()) a.isDefault = e["default"].get<bool>();
        if ((a.kind != "user" && a.kind != "group" && a.kind != "mask" && a.kind != "other") || !rwxOk(a.perms)) continue; r.entries.push_back(a);
    }
    return r;
}
DirListing parseListDir(const std::string& text) {
    DirListing r; if (text.size() > 262144) { r.error = "reply too large"; return r; }
    json j = json::parse(text, nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("ok") || !j["ok"].is_boolean()) { r.error = "the PC did not return valid JSON"; return r; }
    r.parsed = true; r.ok = j["ok"].get<bool>(); r.error = sstr(j, "error"); if (!r.ok) return r;
    r.path = sstr(j, "path", 128); if (j.contains("truncated") && j["truncated"].is_boolean()) r.truncated = j["truncated"].get<bool>();
    if (j.contains("skipped") && j["skipped"].is_number_integer()) r.skipped = (int)std::min<long long>(std::max<long long>(j["skipped"].get<long long>(), 0), 100000);
    if (j.contains("entries") && j["entries"].is_array()) for (auto& e : j["entries"]) {
        if (r.entries.size() >= 300 || !e.is_object()) continue; DirEntry d; d.name = sstr(e, "name", 100); d.type = sstr(e, "type", 6);
        if (e.contains("size") && e["size"].is_number_integer()) d.size = std::max<long long>(0, std::min<long long>(e["size"].get<long long>(), 1LL << 50));
        if (!plainEntryName(d.name) || (d.type != "dir" && d.type != "file" && d.type != "link" && d.type != "other")) { r.skipped++; continue; }     // a name that could not be used in a path is not shown
        r.entries.push_back(d);
    }
    return r;
}
std::string accessOfGroup(const AclInfo& i, const std::string& g) {
    for (auto& e : i.entries) if (e.kind == "group" && e.name == g && !e.isDefault) { bool r = e.perms[0] == 'r', w = e.perms[1] == 'w', x = e.perms[2] == 'x'; if (!r && !w && !x) return "no access";
        std::string t; if (r) t += "read"; if (w) t += std::string(t.empty() ? "" : " + ") + "write"; if (x) t += std::string(t.empty() ? "" : " + ") + "execute"; return t; }
    return "no access";
}
}

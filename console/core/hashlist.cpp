#include "hashlist.h"
#include "database.h"
#include "scanner.h"
#include "sqlhelp.h"
#include "timeutil.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <cctype>
#include <map>
#include <set>
namespace cc {
using json = nlohmann::json;
bool validSha256(const std::string& s) { if (s.size() != 64) return false; for (unsigned char c : s) if (!isxdigit(c)) return false; return true; }
static std::string lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
std::string sanitizeLabel(const std::string& raw, const std::string& fallback) {
    std::string t; for (unsigned char c : raw) { if (c < 32 || c == 127) c = ' '; if (c >= 128) continue; if (c == ' ' && (t.empty() || t.back() == ' ')) continue; t += (char)c; }
    while (!t.empty() && t.back() == ' ') t.pop_back(); if (t.size() > 60) { t.resize(60); while (!t.empty() && t.back() == ' ') t.pop_back(); }
    return t.empty() ? fallback : t;
}
static bool looksLikeText(const std::string& t) {
    const size_t n = std::min<size_t>(t.size(), 4096); size_t bad = 0;
    for (size_t i = 0; i < n; i++) { unsigned char c = t[i]; if (c == 0 || (c < 9) || (c > 13 && c < 32) || c == 127) bad++; }
    return bad == 0 || bad * 50 < n;                                    // a stray control character is fine; real binary data is not
}
ParseResult parseHashText(const std::string& text, const std::string& defLabel, const std::string& source, size_t maxEntries) {
    ParseResult r; if (text.size() > kMaxImportBytes) { r.rejected = true; r.reason = "the file is larger than 20 MB"; return r; }
    if (text.find('\0') != std::string::npos || !looksLikeText(text)) { r.rejected = true; r.reason = "the file is not a text list (it looks like binary data)"; return r; }
    std::set<std::string> seen; size_t pos = 0; const std::string fb = sanitizeLabel(defLabel, "imported");
    while (pos <= text.size()) {
        size_t e = text.find('\n', pos); std::string line = text.substr(pos, e == std::string::npos ? std::string::npos : e - pos); pos = e == std::string::npos ? text.size() + 1 : e + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t a = line.find_first_not_of(" \t"); if (a == std::string::npos) continue; if (line[a] == '#') continue;                    // empty and comment lines are neither errors nor entries
        std::string comment; size_t h = line.find('#'); if (h != std::string::npos) { comment = line.substr(h + 1); line.resize(h); }
        std::string hash; size_t i = 0;
        while (i <= line.size() && hash.empty()) {                         // the first column that is exactly 64 hex characters
            size_t j = line.find_first_of(",\t", i); std::string col = line.substr(i, j == std::string::npos ? std::string::npos : j - i); i = j == std::string::npos ? line.size() + 1 : j + 1;
            size_t x = col.find_first_not_of(" \"'"), y = col.find_last_not_of(" \"'\r"); if (x == std::string::npos) continue; col = col.substr(x, y - x + 1); if (validSha256(col)) hash = lower(col);
        }
        if (hash.empty()) { r.skipped++; continue; }
        if (!seen.insert(hash).second) { r.duplicates++; continue; }
        if (r.entries.size() >= maxEntries) { r.overCap++; continue; }
        r.entries.push_back({hash, sanitizeLabel(comment, fb), source});
    }
    return r;
}
ParseResult parseMalwareBazaar(const std::string& text, const std::string& source) {
    ParseResult r; if (text.size() > kMaxImportBytes) { r.rejected = true; r.reason = "the answer is larger than 20 MB"; return r; }
    json j = json::parse(text, nullptr, false); if (j.is_discarded() || !j.is_object()) { r.rejected = true; r.reason = "the answer is not valid JSON"; return r; }
    const std::string st = j.contains("query_status") && j["query_status"].is_string() ? j["query_status"].get<std::string>() : "";
    if (st == "no_results") { r.rejected = true; r.reason = "MalwareBazaar returned no samples"; return r; }
    if (st != "ok") { r.rejected = true; r.reason = st.empty() ? "unexpected answer from MalwareBazaar" : "MalwareBazaar said: " + sanitizeLabel(st, "error"); return r; }
    if (!j.contains("data") || !j["data"].is_array()) { r.rejected = true; r.reason = "the answer has no sample list"; return r; }
    std::set<std::string> seen;
    for (auto& d : j["data"]) {
        if (!d.is_object() || !d.contains("sha256_hash") || !d["sha256_hash"].is_string()) { r.skipped++; continue; }
        const std::string h = lower(d["sha256_hash"].get<std::string>()); if (!validSha256(h)) { r.skipped++; continue; }
        if (!seen.insert(h).second) { r.duplicates++; continue; } if (r.entries.size() >= kMaxHashList) { r.overCap++; continue; }
        std::string sig = d.contains("signature") && d["signature"].is_string() ? d["signature"].get<std::string>() : "";
        r.entries.push_back({h, sanitizeLabel(sig, "Linux malware (MalwareBazaar)"), source});
    }
    return r;
}
static bool linuxFamily(const std::string& malware) { std::string m = lower(malware); return m.compare(0, 4, "elf.") == 0; }          // Malpedia names carry the platform: elf.mirai, win.dridex, apk.*
ParseResult parseThreatFox(const std::string& text, const std::string& source) {
    ParseResult r; if (text.size() > kMaxImportBytes) { r.rejected = true; r.reason = "the answer is larger than 20 MB"; return r; }
    json j = json::parse(text, nullptr, false); if (j.is_discarded() || !j.is_object()) { r.rejected = true; r.reason = "the answer is not valid JSON"; return r; }
    const std::string st = j.contains("query_status") && j["query_status"].is_string() ? j["query_status"].get<std::string>() : "";
    if (st == "no_result" || st == "no_results") { r.rejected = true; r.reason = "ThreatFox returned no indicators"; return r; }
    if (st != "ok") { r.rejected = true; r.reason = st.empty() ? "unexpected answer from ThreatFox" : "ThreatFox said: " + sanitizeLabel(st, "error"); return r; }
    if (!j.contains("data") || !j["data"].is_array()) { r.rejected = true; r.reason = "the answer has no indicator list"; return r; }
    std::set<std::string> seen;
    for (auto& d : j["data"]) {
        if (!d.is_object()) { r.skipped++; continue; }
        const std::string type = d.contains("ioc_type") && d["ioc_type"].is_string() ? d["ioc_type"].get<std::string>() : "";
        if (type != "sha256_hash") continue;                                                                      // domains, URLs, IPs, MD5 are not file fingerprints we can match: not an error
        const std::string mal = d.contains("malware") && d["malware"].is_string() ? d["malware"].get<std::string>() : ""; if (!linuxFamily(mal)) continue;      // Windows, Android and other families are left out on purpose
        const std::string h = d.contains("ioc") && d["ioc"].is_string() ? lower(d["ioc"].get<std::string>()) : ""; if (!validSha256(h)) { r.skipped++; continue; }
        if (!seen.insert(h).second) { r.duplicates++; continue; } if (r.entries.size() >= kMaxHashList) { r.overCap++; continue; }
        std::string pr = d.contains("malware_printable") && d["malware_printable"].is_string() ? d["malware_printable"].get<std::string>() : mal.substr(4);
        r.entries.push_back({h, sanitizeLabel(pr, sanitizeLabel(mal.substr(4), "Linux malware")), source});
    }
    return r;
}
// ------------------------------------------------------------------ store
size_t HashListStore::count() const { Stmt s(db_.handle(), "SELECT COUNT(*) FROM known_bad_hashes"); return s.row() ? (size_t)s.i64(0) : 0; }
static std::string setting(Database& db, const char* k) { Stmt s(db.handle(), "SELECT value FROM settings WHERE key=?"); s.text(1, k); return s.row() ? s.str(0) : ""; }
static void setSetting(Database& db, const char* k, const std::string& v) { Stmt s(db.handle(), "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)"); s.text(1, k).text(2, v); s.done(); }
ListInfo HashListStore::info() const { ListInfo i; i.count = count(); i.updatedAt = setting(db_, "hashlist_updated"); i.lastSource = setting(db_, "hashlist_source"); i.builtinLoaded = setting(db_, "hashlist_builtin_loaded") == "1"; return i; }
void HashListStore::touch(const std::string& source) { setSetting(db_, "hashlist_updated", isoTime(clock_())); setSetting(db_, "hashlist_source", source); }
ListStats HashListStore::import(const std::vector<HashEntry>& entries, const std::string& source) {
    ListStats st; sqlite3_exec(db_.handle(), "BEGIN", nullptr, nullptr, nullptr); size_t total = count();
    for (auto& e : entries) {
        if (!validSha256(e.sha256)) continue; const std::string h = lower(e.sha256), label = sanitizeLabel(e.label, "known-bad list");
        Stmt g(db_.handle(), "SELECT label FROM known_bad_hashes WHERE sha256=?"); g.text(1, h);
        if (g.row()) { if (g.str(0) == label) { st.unchanged++; continue; } Stmt u(db_.handle(), "UPDATE known_bad_hashes SET label=?, source=? WHERE sha256=?"); u.text(1, label).text(2, e.source.empty() ? source : e.source).text(3, h); u.done(); st.updated++; continue; }
        if (total >= kMaxHashList) { st.overCap++; continue; }
        Stmt i(db_.handle(), "INSERT INTO known_bad_hashes(sha256,label,source,added_at) VALUES(?,?,?,?)"); i.text(1, h).text(2, label).text(3, e.source.empty() ? source : e.source).text(4, isoTime(clock_())); if (i.done()) { st.added++; total++; }
    }
    sqlite3_exec(db_.handle(), "COMMIT", nullptr, nullptr, nullptr); st.total = count(); touch(source); return st;
}
bool HashListStore::add(const std::string& sha, const std::string& label, const std::string& source, std::string* err) {
    std::string h = lower(sha); size_t a = h.find_first_not_of(" \t"), b = h.find_last_not_of(" \t\r\n"); h = a == std::string::npos ? "" : h.substr(a, b - a + 1);
    if (!validSha256(h)) { if (err) *err = "A SHA-256 hash has exactly 64 characters: digits 0-9 and letters a-f."; return false; }
    Stmt g(db_.handle(), "SELECT 1 FROM known_bad_hashes WHERE sha256=?"); g.text(1, h); if (!g.row() && count() >= kMaxHashList) { if (err) *err = "The list is full (200000 entries)."; return false; }
    import({{h, label, source}}, source); return true;
}
bool HashListStore::remove(const std::string& sha) { Stmt s(db_.handle(), "DELETE FROM known_bad_hashes WHERE sha256=?"); s.text(1, lower(sha)); const bool ok = s.done() && sqlite3_changes(db_.handle()) > 0; if (ok) touch("removed one entry"); return ok; }
static HashEntry rowOf(Stmt& s) { return {s.str(0), s.str(1), s.str(2)}; }
std::vector<HashEntry> HashListStore::search(const std::string& f, size_t limit) const {
    std::vector<HashEntry> v; const std::string q = lower(f); std::string esc; for (char c : q) { if (c == '%' || c == '_' || c == '\\') esc += '\\'; esc += c; }      // the admin's text is matched literally
    Stmt s(db_.handle(), "SELECT sha256,label,COALESCE(source,'') FROM known_bad_hashes WHERE sha256 LIKE ? ESCAPE '\\' OR lower(label) LIKE ? ESCAPE '\\' ORDER BY label, sha256 LIMIT ?");
    s.text(1, q.empty() ? "%" : esc + "%"); s.text(2, q.empty() ? "%" : "%" + esc + "%"); s.num(3, (long long)limit); while (s.row()) v.push_back(rowOf(s)); return v;
}
std::vector<HashEntry> HashListStore::all() const { std::vector<HashEntry> v; Stmt s(db_.handle(), "SELECT sha256,label,COALESCE(source,'') FROM known_bad_hashes ORDER BY sha256"); while (s.row()) v.push_back(rowOf(s)); return v; }
std::string HashListStore::version() const { std::map<std::string, std::string> m; Stmt s(db_.handle(), "SELECT sha256,label FROM known_bad_hashes"); while (s.row()) m[s.str(0)] = s.str(1); return ca::hashlistVersion(m); }
ListStats HashListStore::resetToBuiltin(const std::string& text) {
    sqlite3_exec(db_.handle(), "DELETE FROM known_bad_hashes", nullptr, nullptr, nullptr);
    ParseResult p = parseHashText(text, "built-in", "built-in"); ListStats st = import(p.entries, "built-in list"); setSetting(db_, "hashlist_builtin_loaded", "1"); return st;
}
bool HashListStore::ensureBuiltin(const std::string& text) {
    if (setting(db_, "hashlist_builtin_loaded") == "1") return false;
    ParseResult p = parseHashText(text, "built-in", "built-in"); import(p.entries, "built-in list"); setSetting(db_, "hashlist_builtin_loaded", "1"); return true;
}
}

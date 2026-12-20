#include "services_info.h"
#include "validation.h"
#include <nlohmann/json.hpp>
#include <sstream>
#include <map>
#include <set>
namespace cc {
namespace {
using nlohmann::json;
std::vector<std::string> splitWs(const std::string& line, size_t maxParts) {          // whitespace split; the last part keeps the rest of the line
    std::vector<std::string> v; size_t i = 0, n = line.size();
    while (i < n && v.size() < maxParts - 1) { while (i < n && isspace((unsigned char)line[i])) i++; if (i >= n) break; size_t j = i; while (j < n && !isspace((unsigned char)line[j])) j++; v.push_back(line.substr(i, j - i)); i = j; }
    while (i < n && isspace((unsigned char)line[i])) i++; if (i < n) v.push_back(line.substr(i)); return v;
}
bool globMatch(const std::string& p, const std::string& s, size_t pi = 0, size_t si = 0) {
    for (; pi < p.size(); pi++) { if (p[pi] == '*') { for (size_t k = si; k <= s.size(); k++) if (globMatch(p, s, pi + 1, k)) return true; return false; } if (si >= s.size() || p[pi] != s[si]) return false; si++; }
    return si == s.size();
}
bool patternMatches(const std::string& patterns, const std::string& name) { std::stringstream ss(patterns); std::string p; while (std::getline(ss, p, '|')) if (!p.empty() && globMatch(p, name)) return true; return false; }
std::string cleanText(std::string t) { std::string o; for (unsigned char c : t) if (c >= 32 && c != 127) o += (char)c; if (o.size() > 200) o.resize(200); return o; }
}
std::string serviceStateText(const std::string& active, const std::string& sub) {
    if (active == "failed" || sub == "failed") return "Failed"; if (active == "active" && sub == "exited") return "Exited"; if (active == "active" || active == "activating" || active == "reloading") return "Running"; return "Inactive";
}
std::vector<ServiceRow> parseServices(const std::string& unitsText, const std::string& filesText, const std::string& knowledgeJson) {
    std::map<std::string, std::string> enabledOf; { std::stringstream ss(filesText); std::string ln; while (std::getline(ss, ln)) { auto p = splitWs(ln, 3); if (p.size() >= 2 && isValidServiceUnit(p[0])) enabledOf[p[0]] = p[1]; } }
    json know = json::parse(knowledgeJson, nullptr, false); const json* arr = know.is_object() && know.contains("services") && know["services"].is_array() ? &know["services"] : nullptr;
    std::vector<ServiceRow> rows; std::set<std::string> seen; std::stringstream ss(unitsText); std::string ln;
    while (std::getline(ss, ln)) {
        size_t st = 0; while (st < ln.size() && (ln[st] == ' ' || ln[st] == '*' || ln[st] == '\xe2' || ln[st] == '\x97' || ln[st] == '\x8f')) st++;          // a bullet in front of failed units (plain output has none, but be safe)
        auto p = splitWs(ln.substr(st), 5); if (p.size() < 4 || !isValidServiceUnit(p[0])) continue; if (!seen.insert(p[0]).second) continue;
        ServiceRow r; r.unit = p[0]; r.load = p[1]; r.active = p[2]; r.sub = p[3]; r.description = p.size() > 4 ? cleanText(p[4]) : ""; auto it = enabledOf.find(r.unit); r.enabled = it != enabledOf.end() ? it->second : (r.unit.find('@') != std::string::npos ? "static" : "unknown");
        if (r.load == "not-found") continue; rows.push_back(r);
    }
    for (auto& f : enabledOf) if (!seen.count(f.first)) { ServiceRow r; r.unit = f.first; r.load = "loaded"; r.active = "inactive"; r.sub = "dead"; r.enabled = f.second; rows.push_back(r); seen.insert(f.first); }          // listed only in the unit files: installed but not loaded
    for (auto& r : rows) {
        r.stateText = serviceStateText(r.active, r.sub); std::string base = r.unit.substr(0, r.unit.size() - 8); std::string instance = base; size_t at = base.find('@'); if (at != std::string::npos) instance = base.substr(0, at + 1) + "*";
        const json* hit = nullptr; if (arr) for (auto& e : *arr) { if (!e.is_object()) continue; const std::string pat = e.value("match", ""); if (patternMatches(pat, base) || patternMatches(pat, instance)) { hit = &e; break; } }
        if (hit) { r.known = true; r.what = (*hit).value("what", ""); r.needed = (*hit).value("needed", "Unknown, review"); r.severity = (*hit).value("severity", "Info"); r.fix = (*hit).value("fix", ""); r.isProtected = (*hit).value("protected", false); }
        else { r.what = "Unknown service: " + (r.description.empty() ? r.unit : r.description); r.needed = "Unknown, review"; r.severity = "Low"; r.fix = "Find out what it is. Stop and disable it if nothing uses it."; }
        if (isProtectedUnit(r.unit)) r.isProtected = true;                                        // the hard list wins over the table
        if (r.isProtected) { r.fix = r.needed == "Required" || r.fix.empty() ? "Keep it. The PC and the Console need it." : r.fix; }
    }
    return rows;
}
std::vector<ServiceRow> visibleServices(const std::vector<ServiceRow>& all, bool showAll) {
    std::vector<ServiceRow> v; for (auto& r : all) if (showAll || r.runningNow() || r.enabled == "enabled" || r.active == "failed") v.push_back(r); return v;
}
ServiceSummary summarizeServices(const std::vector<ServiceRow>& rows) {
    ServiceSummary s; for (auto& r : rows) { if (r.runningNow()) s.running++; if (r.needed == "Unknown, review") s.unknown++; if (r.needed == "Not needed, risky" && r.runningNow()) s.needAttention++; if (r.stateText == "Failed") s.needAttention++; } return s;
}
int serviceRiskPoints(const ServiceRow& r) { if (!r.riskyAndActive()) return 0; return r.severity == "High" ? 5 : r.severity == "Medium" ? 3 : r.severity == "Low" ? 1 : 0; }
}

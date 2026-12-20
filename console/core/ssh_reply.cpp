#include "ssh_reply.h"
#include "ssh_actions.h"
#include <nlohmann/json.hpp>
namespace cc {
using json = nlohmann::json;
static std::string str(const json& j, const char* k, size_t max = 200) {
    if (!j.is_object() || !j.contains(k) || !j[k].is_string()) return "";
    std::string s = j[k].get<std::string>(); if (s.size() > max) s.resize(max);
    for (auto& c : s) if ((unsigned char)c < 32) c = ' ';      // no control characters reach the UI
    return s;
}
HelperReply parseHelperReply(const std::string& text) {
    HelperReply r; if (text.size() > 262144) { r.error = "reply too large"; return r; }
    json j = json::parse(text, nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("ok") || !j["ok"].is_boolean()) { r.error = "the PC did not return valid JSON"; return r; }
    r.parsed = true; r.ok = j["ok"].get<bool>(); r.error = str(j, "error"); r.changeId = str(j, "change_id", 16); r.previous = str(j, "previous"); r.note = str(j, "note"); { const std::string uf = str(j, "ufw", 12); if (uf == "restored" || uf == "removed") r.ufw = uf; } r.current = str(j, "current");
    if (j.contains("dry_run") && j["dry_run"].is_boolean()) r.dryRun = j["dry_run"].get<bool>();
    r.method = str(j, "method", 16); if (r.method != "setfacl" && r.method != "chgrp+chmod") r.method.clear();
    r.membership = str(j, "membership", 8); if (r.membership != "added" && r.membership != "already" && r.membership != "none") r.membership.clear();
    if (j.contains("items") && j["items"].is_number_integer()) r.items = (int)std::min<long long>(std::max<long long>(j["items"].get<long long>(), 0), 100000);
    if (j.contains("created_group") && j["created_group"].is_boolean()) r.createdGroup = j["created_group"].get<bool>();
    if (!r.changeId.empty() && !isValidChangeId(r.changeId)) { r.parsed = false; r.ok = false; r.error = "the PC returned a malformed change id"; return r; }
    if (j.contains("findings") && j["findings"].is_array()) {
        for (auto& f : j["findings"]) {
            if (r.findings.size() >= 200 || !f.is_object()) continue;
            Finding x; x.category = str(f, "category", 20); x.item = str(f, "item", 80); x.current = str(f, "current", 80); x.status = str(f, "status", 8); x.fixLabel = str(f, "fix_label", 40);
            if (x.item.empty() || (x.status != "bad" && x.status != "warn" && x.status != "ok")) continue;
            std::string fa = str(f, "fix_action", 200);
            if (!fa.empty() && validateSshAction(fa)) x.fixAction = fa; else x.fixLabel.clear();     // never trust a suggested action blindly
            r.findings.push_back(x);
        }
    }
    if (j.contains("closed_ports") && j["closed_ports"].is_array()) for (auto& p : j["closed_ports"]) if (p.is_string() && r.closedPorts.size() < 200) r.closedPorts.push_back(p.get<std::string>().substr(0, 12));
    return r;
}
}

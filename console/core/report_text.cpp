#include "report_text.h"
#include <nlohmann/json.hpp>
#include <cstdio>
namespace cc {
std::string reportSummaryText(const std::string& s) {
    auto j = nlohmann::json::parse(s, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return "This report snapshot could not be read.";
    auto str = [&](const char* k) { return j.contains(k) && j[k].is_string() ? j[k].get<std::string>() : std::string("-"); };
    auto num = [&](const char* k) { return j.contains(k) && j[k].is_number() ? j[k].get<double>() : 0.0; };
    char b[256]; std::string o = "Cyber Chowki Security Report " + str("number") + "\nConfidential - Internal use only\n\n";
    o += "Time (UTC):  " + str("time") + "\nPrepared by: " + str("prepared_by") + "\nAction:      " + str("trigger") + "\nDetails:     " + str("details") + "\nAudit ref:   " + str("audit_ref") + "\n\n";
    snprintf(b, sizeof b, "Organization risk: %.1f before, %.1f after.\n", num("risk_before"), num("risk_after")); o += b;
    size_t users = j.contains("users") ? j["users"].size() : 0, ports = j.contains("open_ports") ? j["open_ports"].size() : 0;
    snprintf(b, sizeof b, "%zu monitored user(s), %zu open port(s).\n\nGroups:\n", users, ports); o += b;
    if (j.contains("groups")) for (auto& g : j["groups"]) { snprintf(b, sizeof b, "  %-20s average risk %.1f\n", g.value("name", "?").c_str(), g.value("avg_risk", 0.0)); o += b; }
    o += "\nUsers:\n"; if (j.contains("users")) for (auto& u : j["users"]) { snprintf(b, sizeof b, "  %-18s %-16s risk %3d (%s)\n", u.value("name", "?").c_str(), u.value("ip", "?").c_str(), u.value("risk", 0), u.value("level", "?").c_str()); o += b; }
    o += "\nOpen ports:\n"; if (j.contains("open_ports")) for (auto& p : j["open_ports"]) { snprintf(b, sizeof b, "  %-18s %s/%d %s (%s)\n", p.value("user", "?").c_str(), p.value("proto", "?").c_str(), p.value("port", 0), p.value("service", "").c_str(), p.value("severity", "?").c_str()); o += b; }
    if (j.contains("port_table")) { o += "\nPorts the firewall lets in (Firewall / State / Behind it / Severity):\n"; for (auto& p : j["port_table"]) { snprintf(b, sizeof b, "  %-18s %s/%d %s | %s | %s | %s | %s%s\n", p.value("user", "?").c_str(), p.value("proto", "?").c_str(), p.value("port", 0), p.value("service", "").c_str(), p.value("firewall", "").c_str(), p.value("state", "").c_str(), p.value("behind", "").c_str(), p.value("severity", "?").c_str(), p.value("unreported", false) ? " UNREPORTED" : ""); o += b; }
        if (j.contains("hidden_ports")) for (auto& h : j["hidden_ports"]) o += "  " + h.value("user", "?") + ": " + h.value("line", "") + "\n"; }
    return o;
}
}

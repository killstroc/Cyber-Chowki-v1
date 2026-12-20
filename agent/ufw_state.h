#pragma once
// Read-only view of the PC's ufw firewall for the scan (NEXT_TASK_14). Pure parser of the text of "ufw status"; the Agent runs that command (argument list, read only) and reports the result.
// JSON: {"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":80},{"proto":"tcp","port":6000,"to":6010}]}
//  - allow = every ALLOW/LIMIT rule for incoming traffic (IPv4 and IPv6 look the same), a rule without a protocol counts for tcp and udp
//  - complete=false when a rule could not be read as a port (an application profile, "Anywhere"): the Console then does not trust the list to hide anything
#include <cstdlib>
#include <sstream>
#include <string>
#include <vector>
namespace ca {
inline std::string parseUfwStatus(const std::string& text) {
    std::istringstream in(text); std::string line; bool active = false, header = false, complete = true; std::string allow;
    auto add = [&](const std::string& proto, long a, long b) { if (!allow.empty()) allow += ","; allow += "{\"proto\":\"" + proto + "\",\"port\":" + std::to_string(a) + (b > a ? ",\"to\":" + std::to_string(b) : "") + "}"; };
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.rfind("Status:", 0) == 0) { active = line.find("active") != std::string::npos && line.find("inactive") == std::string::npos; header = true; continue; }
        if (line.empty() || line[0] == '-' || line.rfind("To ", 0) == 0 || line.rfind("Logging:", 0) == 0 || line.rfind("Default:", 0) == 0 || line.rfind("New profiles:", 0) == 0) continue;
        // columns are separated by two or more spaces: To, Action, From
        std::vector<std::string> col; size_t i = 0; while (i < line.size()) { size_t j = i; while (j < line.size() && !(line[j] == ' ' && j + 1 < line.size() && line[j + 1] == ' ')) j++; col.push_back(line.substr(i, j - i)); while (j < line.size() && line[j] == ' ') j++; i = j; }
        if (col.size() < 2) continue; std::string to = col[0], act = col[1]; const size_t v6 = to.find(" (v6)"); if (v6 != std::string::npos) to.erase(v6);
        if (act.rfind("ALLOW", 0) != 0 && act.rfind("LIMIT", 0) != 0) continue;            // deny, reject: not an allow
        if (act.find("OUT") != std::string::npos || act.find("FWD") != std::string::npos) continue; // only traffic into the PC counts
        std::string proto; const size_t sl = to.find('/'); std::string ports = to; if (sl != std::string::npos) { proto = to.substr(sl + 1); ports = to.substr(0, sl); }
        bool okp = !ports.empty(); for (char c : ports) if (!(isdigit((unsigned char)c) || c == ':' || c == ',')) okp = false;
        if (!okp || (!proto.empty() && proto != "tcp" && proto != "udp")) { complete = false; continue; }
        std::istringstream ps(ports); std::string part;
        while (std::getline(ps, part, ',')) { long a = 0, b = 0; const size_t c = part.find(':'); if (c == std::string::npos) a = b = atol(part.c_str()); else { a = atol(part.substr(0, c).c_str()); b = atol(part.substr(c + 1).c_str()); }
            if (a < 1 || b < a || b > 65535) { complete = false; continue; } if (proto.empty() || proto == "tcp") add("tcp", a, b); if (proto.empty() || proto == "udp") add("udp", a, b); }
    }
    if (!header) return "";                                                                  // not ufw's output at all: unknown
    return std::string("{\"installed\":true,\"active\":") + (active ? "true" : "false") + ",\"complete\":" + (complete ? "true" : "false") + ",\"allow\":[" + allow + "]}";
}
}

#include "isolation.h"
#include "validation.h"
namespace ca {
const char* const kIsolationTable = "cyberchowki_isolate";
std::string isolationRuleset(const std::string& ip, int port, std::string* err) {
    if (!cc::isPrivateIPv4(ip)) { if (err) *err = "console address missing or not a private IPv4"; return ""; }
    if (port < 1 || port > 65535) { if (err) *err = "bad console port"; return ""; }
    const std::string p = std::to_string(port);
    // Priority -150 runs before the helper's table. Policy drop for both directions; everything allowed is listed here.
    return std::string("add table inet ") + kIsolationTable + "\n" +
           "delete table inet " + kIsolationTable + "\n" +
           "table inet " + kIsolationTable + " {\n" +
           "  chain input {\n    type filter hook input priority -150; policy drop;\n"
           "    iifname \"lo\" accept\n    ct state established,related accept\n"
           "    ip saddr " + ip + " tcp dport 22 accept\n"
           "  }\n  chain output {\n    type filter hook output priority -150; policy drop;\n"
           "    oifname \"lo\" accept\n    ct state established,related accept\n"
           "    ip daddr " + ip + " tcp dport " + p + " accept\n"
           "  }\n}\n";
}
std::string isolationDeleteScript() { return std::string("add table inet ") + kIsolationTable + "\ndelete table inet " + kIsolationTable + "\n"; }
}

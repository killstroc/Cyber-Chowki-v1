#include "stop_rules.h"
#include <algorithm>
namespace ca {
namespace {
std::string base(const std::string& s) { const size_t p = s.rfind('/'); return p == std::string::npos ? s : s.substr(p + 1); }
std::string lowerOf(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
// Programs the Console depends on to reach the PC (SSH), the Cyber Chowki programs themselves, and what keeps the PC on the network.
bool deny(const std::string& raw) {
    static const char* names[] = {"sshd", "ssh", "cyberchowki-agent", "cyberchowki-helper", "systemd", "init", "systemd-networkd", "systemd-resolved", "networkmanager", "dhclient", "dhcpcd", "wpa_supplicant", "dbus-daemon", "dbus-broker", "udevd", "systemd-udevd"};
    std::string n = lowerOf(raw); if (n.size() > 8 && n.compare(n.size() - 8, 8, ".service") == 0) n.resize(n.size() - 8); if (n.size() > 7 && n.compare(n.size() - 7, 7, ".socket") == 0) n.resize(n.size() - 7);
    for (const char* x : names) if (n == x) return true;
    return n.rfind("cyberchowki", 0) == 0 || n.rfind("ssh", 0) == 0;
}
}
bool protectedProgramName(const std::string& program) { return deny(base(program)); }
std::string stopRefusal(const std::string& proto, int port, const PortOwner& o, int selfPid) {
    if (proto == "tcp" && port == 22) return "Port 22 is SSH: the Console reaches this PC through it, so it is never stopped.";
    if (o.pid == 1) return "This port belongs to systemd (a socket-activated service). Stopping it is not safe from here; use Close port.";
    if (selfPid > 0 && o.pid == selfPid) return "This is the Cyber Chowki Agent itself.";
    for (const std::string& s : {o.program, base(o.exe), o.unit}) if (!s.empty() && deny(s))
        return "'" + (o.program.empty() ? s : o.program) + "' is needed to reach this PC (SSH, the Cyber Chowki programs or the network), so it is never stopped.";
    return "";
}
}

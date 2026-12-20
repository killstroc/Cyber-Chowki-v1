#pragma once
#include <string>
#include <vector>
namespace cc {
// S-10: only 10/8, 172.16/12, 192.168/16. Refuses loopback, link-local, multicast, public, malformed.
bool isPrivateIPv4(const std::string& ip);
bool isValidPort(int p);
bool isValidProto(const std::string& p);              // tcp | udp
// SSH action grammar (spec 7.7). Returns true and fills tokens only if the whole string is allowed.
bool parseSshAction(const std::string& line, std::vector<std::string>& tokens, std::string& err);
bool isValidServiceUnit(const std::string& unit);       // ^[a-zA-Z0-9@._-]+\.service$
bool isProtectedUnit(const std::string& unit);         // ssh, cyberchowki-*, NetworkManager*, dbus*, systemd-*, polkit, getty*, serial-getty*, lightdm/gdm/sddm, user@*, udev*, ufw, nftables
// Path must be absolute, no "..", no NUL, no shell metachar, and under one of the allowed roots.
bool isSafePathUnder(const std::string& path, const std::vector<std::string>& allowedRoots);
}

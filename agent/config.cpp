#include "config.h"
#include "validation.h"
#include <cctype>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
namespace ca {
static bool write0600(const std::string& path, const std::string& data) {
    std::string tmp = path + ".tmp"; int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600); if (fd < 0) return false;
    bool ok = write(fd, data.data(), data.size()) == (ssize_t)data.size() && fsync(fd) == 0; close(fd); return ok && rename(tmp.c_str(), path.c_str()) == 0;
}
static json readJson(const std::string& p) { std::ifstream f(p); std::stringstream ss; ss << f.rdbuf(); return json::accept(ss.str()) ? json::parse(ss.str()) : json(); }
bool validFingerprint(const std::string& f) {
    if (f.size() != 95) return false;
    for (size_t i = 0; i < f.size(); i++) { if (i % 3 == 2) { if (f[i] != ':') return false; } else if (!isxdigit((unsigned char)f[i])) return false; } return true;
}
bool parseConsoleAddress(const std::string& s, std::string& ip, int& port) {
    size_t c = s.rfind(':'); if (c == std::string::npos) return false; ip = s.substr(0, c); std::string p = s.substr(c + 1);
    if (p.empty() || p.size() > 5) return false; for (char ch : p) if (!isdigit((unsigned char)ch)) return false; port = atoi(p.c_str());
    return port >= 1 && port <= 65535 && cc::isPrivateIPv4(ip);
}
bool loadAgentConfig(const std::string& path, AgentConfig& c, std::string* err) {
    json j = readJson(path); if (!j.is_object()) { if (err) *err = "cannot read " + path; return false; }
    struct stat st; if (stat(path.c_str(), &st) == 0 && (st.st_mode & 077)) { if (err) *err = path + " must not be readable by other users (chmod 600)"; return false; }
    c.consoleIp = j.value("console_host", ""); c.consolePort = j.value("console_port", 8443); c.certFingerprint = j.value("cert_fingerprint", "");
    if (j.contains("state_dir") && j["state_dir"].is_string()) c.stateDir = j["state_dir"]; if (j.contains("log_file") && j["log_file"].is_string()) c.logFile = j["log_file"];
    c.watchedDirs.clear(); if (j.contains("watched_dirs") && j["watched_dirs"].is_array()) for (auto& d : j["watched_dirs"]) if (d.is_string()) c.watchedDirs.push_back(d);
    if (!cc::isPrivateIPv4(c.consoleIp) || c.consolePort < 1 || c.consolePort > 65535 || !validFingerprint(c.certFingerprint)) { if (err) *err = "agent.conf has a bad console address or certificate fingerprint"; return false; }
    json d = readJson(c.stateDir + "/device.json"); if (d.is_object()) { c.deviceId = d.value("device_id", ""); c.deviceKey = d.value("device_key", ""); }
    return true;
}
bool saveAgentConfig(const std::string& path, const AgentConfig& c, std::string* err) {
    json j = {{"console_host", c.consoleIp}, {"console_port", c.consolePort}, {"cert_fingerprint", c.certFingerprint}, {"state_dir", c.stateDir}, {"log_file", c.logFile}, {"watched_dirs", c.watchedDirs}};
    size_t sl = path.rfind('/'); if (sl != std::string::npos && sl > 0) { std::string d = path.substr(0, sl); mkdir(d.c_str(), 0700); }
    if (!write0600(path, j.dump(2))) { if (err) *err = "cannot write " + path; return false; } return true;
}
bool saveDevice(const AgentConfig& c, std::string* err) {
    mkdir(c.stateDir.c_str(), 0700); chmod(c.stateDir.c_str(), 0700);
    if (!write0600(c.stateDir + "/device.json", json({{"device_id", c.deviceId}, {"device_key", c.deviceKey}}).dump())) { if (err) *err = "cannot write the device file"; return false; } return true;
}
}

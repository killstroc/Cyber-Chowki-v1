#include "ssh_actions.h"
#include "validation.h"
#include "acl_model.h"
#include <cctype>
namespace cc {
const std::vector<std::string>& sshAllowedPaths() {
    static const std::vector<std::string> p = {"/srv/shared", "/home/shared", "/opt/shared", "/var/www/uploads"};
    return p;
}
bool isValidChangeId(const std::string& s) {
    if (s.size() < 6 || s.size() > 12 || s.compare(0, 2, "c-") != 0) return false;
    for (size_t i = 2; i < s.size(); i++) if (!isdigit((unsigned char)s[i])) return false;
    return true;
}
bool isValidGroupName(const std::string& g) {
    if (g.empty() || g.size() > 32) return false;
    if (!(islower((unsigned char)g[0]) || g[0] == '_')) return false;
    for (unsigned char c : g) if (!(islower(c) || isdigit(c) || c == '_' || c == '-')) return false;
    return true;
}
bool validateSshAction(const std::string& action, std::string* err) {
    if (isAclAction(action)) return validateAclAction(action, err);                       // folder and file access: acl-get, acl-set, acl-undo, list-dir (acl_model.cpp)
    std::vector<std::string> t; std::string e;
    auto fail = [&](const std::string& m) { if (err) *err = m; return false; };
    if (!parseSshAction(action, t, e)) return fail("action refused: " + e);
    const std::string& a = t[0];
    if ((a == "close_port" || a == "open_port") && std::stoi(t[1]) == kConsolePort) return fail("action refused: the Console port can never be closed");
    if (a == "set_path_perm") {
        bool ok = false; for (const auto& p : sshAllowedPaths()) if (t[1] == p) ok = true;
        if (!ok) return fail("action refused: path is not on the allow-list");
        if (!isValidGroupName(t[2])) return fail("action refused: bad group name");
    }
    if (a == "rollback" && !isValidChangeId(t[1])) return fail("action refused: bad change id");
    return true;
}
static bool finish(const std::string& s, std::string& out, std::string* err) { if (!validateSshAction(s, err)) return false; out = s; return true; }
bool actListFindings(std::string& out) { return finish("list_findings", out, nullptr); }
bool actClosePort(int port, const std::string& proto, std::string& out, std::string* err) { return finish("close_port " + std::to_string(port) + " " + proto, out, err); }
bool actOpenPort(int port, const std::string& proto, std::string& out, std::string* err) { return finish("open_port " + std::to_string(port) + " " + proto, out, err); }
bool actStopService(const std::string& n, std::string& out, std::string* err) { return finish("stop_service " + n, out, err); }
bool actStartService(const std::string& n, std::string& out, std::string* err) { return finish("start_service " + n, out, err); }
bool actSetSshdOption(const std::string& k, const std::string& v, std::string& out, std::string* err) { return finish("set_sshd_option " + k + " " + v, out, err); }
bool actSetPathPerm(const std::string& p, const std::string& g, const std::string& m, std::string& out, std::string* err) { return finish("set_path_perm " + p + " " + g + " " + m, out, err); }
bool actListServices(std::string& out) { return finish("list_services", out, nullptr); }
bool actStopUnit(const std::string& u, std::string& out, std::string* err) { return finish("stop_unit " + u, out, err); }
bool actStartUnit(const std::string& u, std::string& out, std::string* err) { return finish("start_unit " + u, out, err); }
bool actRollback(const std::string& id, std::string& out, std::string* err) { return finish("rollback " + id, out, err); }
}

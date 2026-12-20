#pragma once
// The ONLY way the Console builds an SSH action string (SPEC 7.7, S-12, S-23). Every builder produces
// "action arg1 arg2", validates it with cc::parseSshAction plus the extra rules below, and refuses anything else.
// Nothing here ever takes a free-form string from the user interface.
#include <string>
#include <vector>
namespace cc {
// Folders the helper may change permissions on (mirrored in userpc/cyberchowki-helper).
const std::vector<std::string>& sshAllowedPaths();
const int kConsolePort = 8443;                      // the Agent's Console port: never closed by close_port
bool isValidChangeId(const std::string& id);        // c-0007
bool isValidGroupName(const std::string& g);        // lower-case unix group name
// parseSshAction + the extra Console-side rules (allow-listed path, group name, change id, Console port).
bool validateSshAction(const std::string& action, std::string* err = nullptr);

bool actListFindings(std::string& out);
bool actClosePort(int port, const std::string& proto, std::string& out, std::string* err = nullptr);
bool actOpenPort(int port, const std::string& proto, std::string& out, std::string* err = nullptr);
bool actStopService(const std::string& name, std::string& out, std::string* err = nullptr);
bool actStartService(const std::string& name, std::string& out, std::string* err = nullptr);
bool actSetSshdOption(const std::string& key, const std::string& value, std::string& out, std::string* err = nullptr);
bool actSetPathPerm(const std::string& path, const std::string& group, const std::string& mode, std::string& out, std::string* err = nullptr);
bool actListServices(std::string& out);
bool actStopUnit(const std::string& unit, std::string& out, std::string* err = nullptr);
bool actStartUnit(const std::string& unit, std::string& out, std::string* err = nullptr);
bool actRollback(const std::string& changeId, std::string& out, std::string* err = nullptr);
}

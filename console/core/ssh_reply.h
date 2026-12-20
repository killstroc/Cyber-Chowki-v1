#pragma once
// Parses the helper's JSON reply. The reply is DATA from another machine: every field is type-checked, sizes are
// limited, and a suggested fix action is only kept if it passes the same validation as an outgoing action.
#include <string>
#include <vector>
namespace cc {
struct Finding {
    std::string category;      // service | sshd | path | firewall | account
    std::string item;          // "Service vsftpd", "sshd PermitRootLogin", "Folder /srv/shared"
    std::string current;       // "active", "yes", "777 root"
    std::string status;        // bad | warn | ok
    std::string fixLabel;      // "Stop service" (empty if there is no fix)
    std::string fixAction;     // validated action string, or empty
};
struct HelperReply {
    bool parsed = false, ok = false;
    std::string error, changeId, previous, note, current, ufw;   // ufw: "restored" / "removed" when the helper put back / took out a ufw allow rule for a port (NEXT_TASK_14)
    bool dryRun = false;
    std::string method, membership;          // acl-set: "setfacl" | "chgrp+chmod", and "added" | "already" | "none"
    int items = 0; bool createdGroup = false;
    std::vector<Finding> findings;
    std::vector<std::string> closedPorts;     // "23/tcp" currently blocked by the helper
};
HelperReply parseHelperReply(const std::string& json);
}

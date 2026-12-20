#pragma once
// Folder and file access per group (NEXT_TASK_6B step 5). Pure logic, no GUI, no network: names, managed roots, the rwx flags, the exact action strings
// (checked by the same rules as the helper on the PC: tests/fixtures/acl_action_cases.txt is shared by both) and the plain-language preview.
#include "user_repo.h"
#include <string>
#include <vector>
namespace cc {
constexpr const char* kDefaultManagedRoot = "/srv/cyberchowki-share";     // created by setup-user-pc.sh (root, 0750)
// ---- names
std::string linuxGroupFor(const std::string& consoleGroup);              // "Sales Team" -> "cc_sales_team": lower-case a-z0-9_, 24 characters at most in total; "" when nothing usable is left
bool validLinuxGroup(const std::string& g);                               // cc_ + 1..21 of a-z0-9_
std::string defaultPcUser(const std::string& displayName);                // "Sara Khan" -> "sara"; "" if no valid account name can be made
bool validPcUser(const std::string& u);                                   // [a-z_][a-z0-9_-]{0,31}
std::string effectivePcUser(const UserRow& u);                            // the stored PC account, or the default from the name
// ---- managed roots (same rules as the helper: never /, /etc, /usr, /bin, /boot, /var/lib/cyberchowki*, other users' homes, the helper and agent folders)
bool validManagedRoot(const std::string& root, std::string* why = nullptr);
std::vector<std::string> parseRootList(const std::string& text, std::vector<std::string>* rejected = nullptr);   // one path per line, '#' comments; invalid ones go to *rejected
std::vector<std::string> managedRoots(const std::vector<std::string>& extra);                                      // default root first, then the valid extras
bool pathInsideRoots(const std::string& path, const std::vector<std::string>& roots);
// ---- flags
struct AclFlags {
    bool r = false, w = false, x = false;
    std::string rwx() const { return std::string(r ? "r" : "-") + (w ? "w" : "-") + (x ? "x" : "-"); }
    static bool parse(const std::string& s, AclFlags& out);
    std::string human() const;                                            // "read + write, no execute"
};
// ---- actions: every builder validates everything and refuses with a reason
bool validateAclAction(const std::string& action, std::string* err = nullptr);        // grammar only; same verdicts as the helper's parse_action
bool isAclAction(const std::string& action);                                           // first word is one of the four
bool aclGetAction(const std::string& path, const std::vector<std::string>& roots, std::string& out, std::string* err = nullptr);
bool listDirAction(const std::string& path, const std::vector<std::string>& roots, std::string& out, std::string* err = nullptr);
bool aclUndoAction(const std::string& changeId, std::string& out, std::string* err = nullptr);
// pcUser may be empty (no membership change). The group is the CONSOLE group name; it is turned into cc_<group>.
bool aclSetAction(const std::string& path, const std::string& consoleGroup, const AclFlags& flags, bool recursive, const std::string& pcUser,
                  const std::vector<std::string>& roots, std::string& out, std::string* err = nullptr);
// "Group sales: read + write, no execute, on /srv/cyberchowki-share/reports, recursive"
std::string aclPreviewText(const std::string& consoleGroup, const AclFlags& flags, const std::string& path, bool recursive);
// One action per PC whose user is in the group (their own PC account joins the cc_ group). PCs with no usable PC account are listed in *skipped.
struct AclPlanItem { long long userId = 0; std::string pcName, ip, action; };
std::vector<AclPlanItem> planAclForGroup(const std::vector<UserRow>& allUsers, const std::string& consoleGroup, const std::string& path, const AclFlags& flags, bool recursive,
                                         const std::vector<std::string>& roots, std::vector<std::string>* skipped = nullptr);
}

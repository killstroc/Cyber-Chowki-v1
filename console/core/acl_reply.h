#pragma once
// Strict parsing of the helper's answers to acl-get and list-dir. The reply is DATA from another machine: types are checked, sizes are capped,
// control characters are removed, names must be plain names, and nothing is ever executed or used as a path without being checked again.
#include <string>
#include <vector>
namespace cc {
struct AclEntry { std::string kind, name, perms; bool isDefault = false; };                    // kind: user | group | mask | other
struct AclInfo { bool parsed = false, ok = false; std::string error, path, type, owner, group, mode, method; std::vector<AclEntry> entries; };
AclInfo parseAclGet(const std::string& json);
struct DirEntry { std::string name, type; long long size = 0; };                                 // type: dir | file | link | other
struct DirListing { bool parsed = false, ok = false, truncated = false; std::string error, path; int skipped = 0; std::vector<DirEntry> entries; };
DirListing parseListDir(const std::string& json);
bool plainEntryName(const std::string& n);                                                      // what may become part of a path: [A-Za-z0-9_.:-], 1..100, not . or ..
// What the current access of a path means for one Linux group, e.g. "read + write" (from the entries of acl-get).
std::string accessOfGroup(const AclInfo& i, const std::string& linuxGroup);
}

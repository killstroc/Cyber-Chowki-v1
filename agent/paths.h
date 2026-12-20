#pragma once
// Path rules for the Agent (SPEC 7.5): canonicalise first (symlinks resolved), then check against the allow-list.
#include <string>
#include <vector>
namespace ca {
// Absolute, no NUL/control characters, no ".." component, <= 4096 bytes. Pure text check.
bool isCleanAbsolutePath(const std::string& p);
// realpath(): every symlink resolved. False if it does not exist or is not clean.
bool canonicalize(const std::string& p, std::string& out);
// Folders a watcher / scan may use: /tmp, /media, /run/media, /home/<user>/{Downloads,Desktop,Documents}, /root/{Downloads,Desktop,Documents} and anything below them.
bool isAllowedWatchDir(const std::string& canonicalDir);
bool isUnder(const std::string& canonicalPath, const std::string& canonicalDir);     // strictly inside (path != dir)
bool isUnderAny(const std::string& canonicalPath, const std::vector<std::string>& dirs);
// For quarantine_file: clean, canonical, a regular file (not a symlink, not a directory), inside one of the watched folders.
bool resolveWatchedFile(const std::string& path, const std::vector<std::string>& watchedCanonical, std::string& canonical, std::string& err);
// For scan_folder / update_config: clean, canonical directory, on the allow-list.
bool resolveWatchDir(const std::string& path, std::string& canonical, std::string& err);
}

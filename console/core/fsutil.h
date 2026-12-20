#pragma once
// File-permission helpers (S-3): private directory 0700, files 0600.
#include <string>
namespace cc {
bool ensurePrivateDir(const std::string& path);      // mkdir -p, then chmod 0700
void restrictFile(const std::string& path);          // chmod 0600 if it exists
std::string defaultDataDir();                        // ~/.local/share/cyberchowki
bool readFile(const std::string& path, std::string& out);
bool writeSecretFile(const std::string& path, const std::string& data);   // created 0600
bool writeSecretFileSync(const std::string& path, const std::string& data); // created 0600, data and directory entry flushed to disk (fsync)
bool copyFileSync(const std::string& from, const std::string& to);          // copy, 0600, fsync
bool syncDir(const std::string& dir);
}

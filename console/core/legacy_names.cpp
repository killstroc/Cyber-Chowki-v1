#include "legacy_names.h"
#include "sender_file.h"
#include "fsutil.h"
#include <dirent.h>
#include <sys/stat.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <cstdio>
namespace cc {
std::string oldSenderDir() {
    if (const char* x = getenv("XDG_CONFIG_HOME")) if (*x) return std::string(x) + "/cyberchoki";
    const char* h = getenv("HOME"); return std::string(h ? h : ".") + "/.config/cyberchoki";
}
static bool isDir(const std::string& p) { struct stat st; return stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode); }
static bool exists(const std::string& p) { struct stat st; return lstat(p.c_str(), &st) == 0; }
static void tighten(const std::string& dir) {                      // keep mode 600 on every file and 700 on the folder
    chmod(dir.c_str(), 0700); DIR* d = opendir(dir.c_str()); if (!d) return;
    while (dirent* e = readdir(d)) { std::string n = e->d_name; if (n == "." || n == "..") continue; const std::string f = dir + "/" + n; struct stat st; if (lstat(f.c_str(), &st) == 0 && S_ISREG(st.st_mode)) chmod(f.c_str(), 0600); }
    closedir(d);
}
MigrateOutcome migrateConfigDir(const std::string& oldDir, const std::string& newDir) {
    MigrateOutcome o; if (oldDir == newDir || !isDir(oldDir)) return o;
    if (exists(newDir)) { o.result = MigrateResult::BothKept; o.notice = "Both " + oldDir + " (old name) and " + newDir + " exist. The new folder is used; the old one was left as it is. Remove it yourself when you are sure nothing in it is needed."; return o; }
    const std::string parent = newDir.substr(0, newDir.find_last_of('/') == std::string::npos ? 0 : newDir.find_last_of('/'));
    if (!parent.empty()) { struct stat st; if (stat(parent.c_str(), &st) != 0) mkdir(parent.c_str(), 0700); }
    if (rename(oldDir.c_str(), newDir.c_str()) == 0) { tighten(newDir); o.result = MigrateResult::Moved; o.notice = "The sender folder " + oldDir + " was moved to " + newDir + " (the product is now spelled Chowki everywhere)."; return o; }
    // rename is not possible (other file system): copy every file, check, and leave the old folder where it is (so nothing can be lost)
    if (mkdir(newDir.c_str(), 0700) != 0) { o.result = MigrateResult::Failed; o.notice = "Could not move " + oldDir + " to " + newDir + ": " + strerror(errno) + ". Move it by hand: mv " + oldDir + " " + newDir; return o; }
    bool ok = true; DIR* d = opendir(oldDir.c_str());
    while (d) { dirent* e = readdir(d); if (!e) break; std::string n = e->d_name; if (n == "." || n == "..") continue; struct stat st; const std::string f = oldDir + "/" + n; if (lstat(f.c_str(), &st) == 0 && S_ISREG(st.st_mode) && !copyFileSync(f, newDir + "/" + n)) ok = false; }
    if (d) closedir(d); tighten(newDir);
    if (!ok) { o.result = MigrateResult::Failed; o.notice = "Could not copy every file of " + oldDir + " to " + newDir + ". The old folder was left as it is. Move it by hand: mv " + oldDir + " " + newDir; return o; }
    o.result = MigrateResult::Moved; o.notice = "The sender folder " + oldDir + " was copied to " + newDir + "; the old folder was left in place (remove it when you are sure)."; return o;
}
bool devFromEnvironment(std::string* notice) { return devFromEnv(getenv("CYBERCHOWKI_DEV"), getenv("CYBERCHOKI_DEV"), notice); }
bool devFromEnv(const char* nv, const char* ov, std::string* notice) {
    if (nv && std::string(nv) == "1") return true;
    if (ov && std::string(ov) == "1") { if (notice) *notice = "CYBERCHOKI_DEV is the old name of this variable. Use CYBERCHOWKI_DEV=1 from now on (the old one still works for now)."; return true; }
    return false;
}
}

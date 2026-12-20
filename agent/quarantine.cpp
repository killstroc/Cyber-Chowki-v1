#include "quarantine.h"
#include "paths.h"
#include <nlohmann/json.hpp>
#include <cerrno>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
namespace ca {
using json = nlohmann::json;
static std::string iso(long long t) { time_t tt = (time_t)t; struct tm g; gmtime_r(&tt, &g); char b[32]; strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &g); return b; }
bool Quarantine::init(std::string* err) {
    if (mkdir(dir_.c_str(), 0700) != 0 && errno != EEXIST) { if (err) *err = std::string("cannot create quarantine folder: ") + strerror(errno); return false; }
    chmod(dir_.c_str(), 0700); return load();
}
bool Quarantine::load() {
    entries_.clear(); next_ = 1; std::ifstream f(dir_ + "/index.json"); if (!f) return true;
    std::stringstream ss; ss << f.rdbuf(); if (!json::accept(ss.str())) return false; json j = json::parse(ss.str());
    if (!j.is_object()) return false; next_ = j.value("next", 1ll);
    if (j.contains("entries") && j["entries"].is_array()) for (auto& e : j["entries"]) {
        QuarantineEntry q; q.id = e.value("id", ""); q.original = e.value("original", ""); q.sha256 = e.value("sha256", ""); q.ts = e.value("ts", ""); q.size = e.value("size", 0ll); q.mode = e.value("mode", 0u);
        if (!q.id.empty()) entries_.push_back(q); }
    return true;
}
bool Quarantine::save(std::string* err) {
    json j; j["next"] = next_; j["entries"] = json::array();
    for (auto& q : entries_) j["entries"].push_back({{"id", q.id}, {"original", q.original}, {"sha256", q.sha256}, {"ts", q.ts}, {"size", q.size}, {"mode", q.mode}});
    std::string tmp = dir_ + "/index.json.tmp"; int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { if (err) *err = "cannot write the quarantine index"; return false; }
    std::string s = j.dump(); bool ok = write(fd, s.data(), s.size()) == (ssize_t)s.size() && fsync(fd) == 0; close(fd);
    if (!ok || rename(tmp.c_str(), (dir_ + "/index.json").c_str()) != 0) { if (err) *err = "cannot write the quarantine index"; return false; } return true;
}
bool Quarantine::find(const std::string& id, QuarantineEntry& out) const { for (auto& q : entries_) if (q.id == id) { out = q; return true; } return false; }
static bool copyFile(const std::string& from, const std::string& to) {
    int in = open(from.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC); if (in < 0) return false;
    int out = open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600); if (out < 0) { close(in); return false; }
    char b[65536]; ssize_t n; bool ok = true; while ((n = read(in, b, sizeof b)) > 0) if (write(out, b, (size_t)n) != n) { ok = false; break; }
    if (n < 0) ok = false; if (ok) ok = fsync(out) == 0; close(in); close(out); if (!ok) unlink(to.c_str()); return ok;
}
bool Quarantine::put(const std::string& path, const std::string& sha, long long now, QuarantineEntry& out, std::string* err) {
    struct stat before; if (lstat(path.c_str(), &before) != 0 || !S_ISREG(before.st_mode)) { if (err) *err = "not a regular file"; return false; }
    char idb[32]; snprintf(idb, sizeof idb, "q-%04lld", next_); QuarantineEntry q; q.id = idb; q.original = path; q.sha256 = sha; q.size = before.st_size; q.mode = before.st_mode & 07777; q.ts = iso(now);
    const std::string dst = pathOf(q.id);
    if (rename(path.c_str(), dst.c_str()) != 0) {
        if (errno != EXDEV) { if (err) *err = std::string("cannot move the file: ") + strerror(errno); return false; }
        if (!copyFile(path, dst)) { if (err) *err = "cannot copy the file into quarantine"; return false; }
        if (unlink(path.c_str()) != 0) { unlink(dst.c_str()); if (err) *err = "cannot remove the original"; return false; }
    }
    chmod(dst.c_str(), 0600);                                                   // owner read/write only: no execute bit anywhere
    next_++; entries_.push_back(q);
    if (!save(err)) { return false; }
    out = q; return true;
}
bool Quarantine::restore(const std::string& id, const std::vector<std::string>& watched, std::string* err) {
    QuarantineEntry q; if (!find(id, q)) { if (err) *err = "unknown quarantine id"; return false; }
    // re-check the original location: its folder must still resolve inside the watched folders (a symlink swap must not redirect the restore)
    size_t sl = q.original.rfind('/'); std::string dir = sl == 0 ? "/" : q.original.substr(0, sl), canonDir;
    bool inside = false;
    if (canonicalize(dir, canonDir)) for (auto& w : watched) if (canonDir == w || isUnder(canonDir, w)) inside = true;
    if (!inside) { if (err) *err = "original folder is missing or no longer inside the watched folders"; return false; }
    const std::string target = canonDir + q.original.substr(sl);
    struct stat st; if (lstat(target.c_str(), &st) == 0) { if (err) *err = "a file already exists at the original path"; return false; }
    if (link(pathOf(id).c_str(), target.c_str()) != 0) {                         // hard link first: never overwrites, atomic
        if (errno != EXDEV) { if (err) *err = std::string("cannot restore: ") + strerror(errno); return false; }
        if (!copyFile(pathOf(id), target)) { if (err) *err = "cannot restore the file"; return false; } }
    chmod(target.c_str(), q.mode & 0666); unlink(pathOf(id).c_str());           // restored without execute bits on purpose
    for (size_t i = 0; i < entries_.size(); i++) if (entries_[i].id == id) { entries_.erase(entries_.begin() + i); break; }
    return save(err);
}
bool Quarantine::remove(const std::string& id, std::string* err) {
    QuarantineEntry q; if (!find(id, q)) { if (err) *err = "unknown quarantine id"; return false; }
    if (unlink(pathOf(id).c_str()) != 0 && errno != ENOENT) { if (err) *err = "cannot delete the file"; return false; }
    for (size_t i = 0; i < entries_.size(); i++) if (entries_[i].id == id) { entries_.erase(entries_.begin() + i); break; }
    return save(err);
}
}

#include "fsutil.h"
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdlib>
#include <fstream>
#include <sstream>
namespace cc {
bool ensurePrivateDir(const std::string& path) {
    std::string cur;
    for (size_t i = 0; i <= path.size(); i++) {
        if (i == path.size() || path[i] == '/') {
            if (!cur.empty()) { struct stat st; if (stat(cur.c_str(), &st) != 0 && mkdir(cur.c_str(), 0700) != 0) return false; }
        }
        if (i < path.size()) cur += path[i];
    }
    return chmod(path.c_str(), 0700) == 0;
}
void restrictFile(const std::string& p) { struct stat st; if (stat(p.c_str(), &st) == 0) chmod(p.c_str(), 0600); }
std::string defaultDataDir() {
    const char* x = std::getenv("XDG_DATA_HOME"); const char* h = std::getenv("HOME");
    if (x && *x) return std::string(x) + "/cyberchowki";
    return std::string(h ? h : "/tmp") + "/.local/share/cyberchowki";
}
bool readFile(const std::string& p, std::string& out) {
    std::ifstream f(p, std::ios::binary); if (!f) return false;
    std::stringstream ss; ss << f.rdbuf(); out = ss.str(); return true;
}
bool writeSecretFileSync(const std::string& p, const std::string& d) {
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600); if (fd < 0) return false;
    size_t off = 0; while (off < d.size()) { ssize_t n = ::write(fd, d.data() + off, d.size() - off); if (n <= 0) { ::close(fd); return false; } off += (size_t)n; }
    const bool ok = fsync(fd) == 0; ::close(fd); chmod(p.c_str(), 0600); const size_t sl = p.rfind('/'); if (sl != std::string::npos) syncDir(p.substr(0, sl)); return ok;
}
bool syncDir(const std::string& dir) { int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY); if (fd < 0) return false; const bool ok = fsync(fd) == 0; ::close(fd); return ok; }
bool copyFileSync(const std::string& from, const std::string& to) { std::string d; return readFile(from, d) && writeSecretFileSync(to, d); }
bool writeSecretFile(const std::string& p, const std::string& d) {
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600); if (fd < 0) return false;
    ssize_t n = ::write(fd, d.data(), d.size()); ::close(fd);
    chmod(p.c_str(), 0600); return n == (ssize_t)d.size();
}
}

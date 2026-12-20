// The Linux implementation of IPlatform: inotify watcher, nftables through an argument list (never a shell), /proc socket table.
#include "platform.h"
#include "paths.h"
#include <arpa/inet.h>
#include <algorithm>
#include <csignal>
#include <fcntl.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fstream>
#include <map>
#include <mutex>
#include <poll.h>
#include <set>
#include <sstream>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
namespace ca {
namespace {
constexpr int kMaxWatches = 2048, kMaxDepth = 4; constexpr long long kSettleSeconds = 2;

class InotifyWatcher : public IWatcher {
public:
    InotifyWatcher() { fd_ = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); wake_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC); }
    ~InotifyWatcher() override { if (fd_ >= 0) close(fd_); if (wake_ >= 0) close(wake_); }
    void setDirs(const std::vector<std::string>& dirs) override { { std::lock_guard<std::mutex> g(mu_); wanted_ = dirs; rebuild_ = true; } wake(); }
    void wake() override { uint64_t one = 1; if (write(wake_, &one, sizeof one) < 0) {} }
    void poll(int timeoutMs, std::vector<std::string>& ready) override {
        if (fd_ < 0) { usleep(timeoutMs * 1000); return; }
        { std::lock_guard<std::mutex> g(mu_); if (rebuild_) { rebuild_ = false; rebuild(); } }
        pollfd p[2] = {{fd_, POLLIN, 0}, {wake_, POLLIN, 0}}; int slice = pending_.empty() ? timeoutMs : std::min(timeoutMs, 500);
        int r = ::poll(p, 2, slice); if (r > 0 && (p[1].revents & POLLIN)) { uint64_t v; if (read(wake_, &v, sizeof v) < 0) {} }
        if (r > 0 && (p[0].revents & POLLIN)) readEvents(ready);
        settle(ready);
    }
private:
    void rebuild() {
        for (auto& w : wd_) inotify_rm_watch(fd_, w.first); wd_.clear(); pending_.clear();
        for (auto& d : wanted_) addTree(d, 0);
    }
    void addTree(const std::string& dir, int depth) {
        if ((int)wd_.size() >= kMaxWatches) return;
        int w = inotify_add_watch(fd_, dir.c_str(), IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_MODIFY | IN_ONLYDIR | IN_DONT_FOLLOW);
        if (w < 0) return; wd_[w] = dir; if (depth >= kMaxDepth) return;
        DIR* d = opendir(dir.c_str()); if (!d) return;
        while (dirent* e = readdir(d)) { std::string n = e->d_name; if (n == "." || n == "..") continue; std::string full = dir + "/" + n; struct stat st; if (lstat(full.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) addTree(full, depth + 1); }
        closedir(d);
    }
    void readEvents(std::vector<std::string>& ready) {
        alignas(inotify_event) char buf[16384]; ssize_t n;
        while ((n = read(fd_, buf, sizeof buf)) > 0) {
            for (char* q = buf; q < buf + n;) {
                auto* ev = (inotify_event*)q; q += sizeof(inotify_event) + ev->len; if (!(ev->len > 0) || !wd_.count(ev->wd)) continue;
                std::string full = wd_[ev->wd] + "/" + ev->name;
                if (ev->mask & IN_ISDIR) { if (ev->mask & (IN_CREATE | IN_MOVED_TO)) addTree(full, 1); continue; }     // new sub-folder: watch it too (bounded)
                if (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) { pending_.erase(full); ready.push_back(full); }          // finished writing
                else if (ev->mask & (IN_CREATE | IN_MODIFY)) { struct stat st; long long sz = lstat(full.c_str(), &st) == 0 ? st.st_size : -1; auto& p = pending_[full]; if (p.size != sz) { p.size = sz; p.since = now(); } }
            }
        }
    }
    void settle(std::vector<std::string>& ready) {          // size unchanged for 2 s counts as finished (writers that never close the file)
        for (auto it = pending_.begin(); it != pending_.end();) {
            struct stat st; if (lstat(it->first.c_str(), &st) != 0) { it = pending_.erase(it); continue; }
            if (st.st_size != it->second.size) { it->second.size = st.st_size; it->second.since = now(); ++it; continue; }
            if (now() - it->second.since >= kSettleSeconds) { ready.push_back(it->first); it = pending_.erase(it); } else ++it;
        }
    }
    static long long now() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec; }
    struct Pend { long long size = -2, since = 0; };
    int fd_ = -1, wake_ = -1; std::mutex mu_; std::vector<std::string> wanted_; bool rebuild_ = false; std::map<int, std::string> wd_; std::map<std::string, Pend> pending_;
};

class LinuxPlatform : public IPlatform {
public:
    bool applyFirewall(const std::string& script, std::string& err) override {
        const char* nft = nullptr; for (const char* c : {"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}) if (access(c, X_OK) == 0) { nft = c; break; }
        if (!nft) { err = "nft is not installed"; return false; }
        int in[2], out[2]; if (pipe(in) != 0) { err = "pipe failed"; return false; } if (pipe(out) != 0) { close(in[0]); close(in[1]); err = "pipe failed"; return false; }
        pid_t pid = fork(); if (pid < 0) { err = "fork failed"; return false; }
        if (pid == 0) { dup2(in[0], 0); dup2(out[1], 1); dup2(out[1], 2); close(in[0]); close(in[1]); close(out[0]); close(out[1]); char* argv[] = {(char*)"nft", (char*)"-f", (char*)"-", nullptr}; char* envp[] = {nullptr}; execve(nft, argv, envp); _exit(127); }
        close(in[0]); close(out[1]); size_t off = 0; while (off < script.size()) { ssize_t w = write(in[1], script.data() + off, script.size() - off); if (w <= 0) break; off += (size_t)w; } close(in[1]);
        std::string o; char b[512]; ssize_t n; while ((n = read(out[0], b, sizeof b)) > 0 && o.size() < 2000) o.append(b, (size_t)n); close(out[0]);
        int st = 0; waitpid(pid, &st, 0); if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return true;
        err = "nft failed: " + (o.empty() ? std::string("exit ") + std::to_string(WIFEXITED(st) ? WEXITSTATUS(st) : -1) : o.substr(0, 200)); return false;
    }
    // ---- who owns which listening socket: /proc/net/{tcp,tcp6,udp,udp6} give port + inode, /proc/<pid>/fd the inode's owners
    struct Listen { std::string proto; int port; unsigned long inode; bool loop; };
    static int ephemeralLow() { static int low = [] { std::ifstream f("/proc/sys/net/ipv4/ip_local_port_range"); int a = 32768, b = 60999; if (f >> a >> b) { if (a < 1024) a = 1024; } return a; }(); return low; }
    static std::vector<Listen> listenTable() {
        std::vector<Listen> v; auto parse = [&](const char* file, const char* proto, bool tcp) { std::ifstream f(file); std::string l; std::getline(f, l);
            while (std::getline(f, l)) { std::istringstream is(l); std::string sl, local, rem, st, q, tr, rt, uid, to, ino; is >> sl >> local >> rem >> st >> q >> tr >> rt >> uid >> to >> ino; if (tcp && st != "0A") continue;
                size_t c = local.rfind(':'); if (c == std::string::npos) continue; int port = (int)strtol(local.substr(c + 1).c_str(), nullptr, 16);
                // UDP: a bound socket is state 07. A server such as "nc -u -l" connect()s its socket to the first sender, and the socket then shows as 01 (established); it is still a listener. Client sockets are told apart by their
                // ephemeral local port, so state 01 counts only below the ephemeral range (a server on a port inside that range that already talked to a peer is not seen: documented).
                if (!tcp && st != "07" && !(st == "01" && port > 0 && port < ephemeralLow())) continue; const std::string addr = local.substr(0, c);
                const bool loop = addr == "0100007F" || addr == "00000000000000000000000001000000";                // 127.0.0.1 or ::1 only: reachable from this PC, not from the network
                if (port > 0) v.push_back({proto, port, strtoul(ino.c_str(), nullptr, 10), loop}); } };
        parse("/proc/net/tcp", "tcp", true); parse("/proc/net/tcp6", "tcp", true); parse("/proc/net/udp", "udp", false); parse("/proc/net/udp6", "udp", false); return v;
    }
    static std::string readSmall(const std::string& path) { std::ifstream f(path); std::string l; std::getline(f, l); return l; }
    static std::string unitOf(int pid) {                                   // "apache2.service" when the process runs inside /system.slice/<name>.service, else ""
        std::ifstream f("/proc/" + std::to_string(pid) + "/cgroup"); std::string l;
        while (std::getline(f, l)) { const size_t c = l.rfind(':'); const std::string path = c == std::string::npos ? l : l.substr(c + 1); if (path.rfind("/system.slice/", 0) != 0) continue;
            const size_t e = path.rfind('/'); std::string last = path.substr(e + 1); if (last.size() > 8 && last.compare(last.size() - 8, 8, ".service") == 0 && last.size() < 100) return last; }
        return "";
    }
    static std::multimap<unsigned long, PortOwner> inodeOwners(const std::set<unsigned long>& wanted) {      // only the sockets we ask about; bounded work
        std::multimap<unsigned long, PortOwner> m; DIR* d = opendir("/proc"); if (!d) return m;
        while (dirent* e = readdir(d)) { if (e->d_name[0] < '1' || e->d_name[0] > '9') continue; const int pid = atoi(e->d_name); if (pid <= 0) continue;
            const std::string fdDir = std::string("/proc/") + e->d_name + "/fd"; DIR* fd = opendir(fdDir.c_str()); if (!fd) continue; PortOwner o; bool filled = false; int seen = 0;
            while (dirent* f = readdir(fd)) { if (f->d_name[0] == '.') continue; if (++seen > 4096) break; char buf[64]; ssize_t n = readlink((fdDir + "/" + f->d_name).c_str(), buf, sizeof buf - 1); if (n <= 0) continue; buf[n] = 0;
                if (strncmp(buf, "socket:[", 8) != 0) continue; const unsigned long ino = strtoul(buf + 8, nullptr, 10); if (!wanted.count(ino)) continue;
                if (!filled) { o.pid = pid; o.program = readSmall(std::string("/proc/") + e->d_name + "/comm"); char x[512]; ssize_t k = readlink((std::string("/proc/") + e->d_name + "/exe").c_str(), x, sizeof x - 1); if (k > 0) { x[k] = 0; o.exe = x; } o.unit = unitOf(pid); filled = true; }
                m.insert({ino, o}); }
            closedir(fd); }
        closedir(d); return m;
    }
    std::vector<PortOwner> portOwners(const std::string& proto, int port) override {
        std::set<unsigned long> inodes; for (auto& l : listenTable()) if (l.proto == proto && l.port == port) inodes.insert(l.inode);
        std::vector<PortOwner> out; if (inodes.empty()) return out; std::set<int> seen;
        for (auto& kv : inodeOwners(inodes)) if (seen.insert(kv.second.pid).second) out.push_back(kv.second);
        std::sort(out.begin(), out.end(), [](const PortOwner& a, const PortOwner& b) { return a.pid < b.pid; });
        if (out.empty()) { PortOwner o; o.program = ""; out.push_back(o); out.back().pid = -1; }               // listening, but the owner cannot be read (not root, or it just ended)
        return out;
    }
    int selfPid() override { return (int)getpid(); }
    bool stopUnit(const std::string& unit, std::string& err) override {
        if (unit.empty() || unit.size() > 100 || unit.size() < 9 || unit.compare(unit.size() - 8, 8, ".service") != 0) { err = "bad unit name"; return false; }
        for (char c : unit) if (!isalnum((unsigned char)c) && c != '.' && c != '_' && c != '@' && c != ':' && c != '-') { err = "bad unit name"; return false; }
        const char* sc = nullptr; for (const char* c : {"/usr/bin/systemctl", "/bin/systemctl"}) if (access(c, X_OK) == 0) { sc = c; break; } if (!sc) { err = "systemctl is not installed"; return false; }
        pid_t pid = fork(); if (pid < 0) { err = "fork failed"; return false; }
        if (pid == 0) { int nul = open("/dev/null", O_RDWR); if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); } char* argv[] = {(char*)"systemctl", (char*)"stop", (char*)unit.c_str(), nullptr}; char* envp[] = {(char*)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", nullptr}; execve(sc, argv, envp); _exit(127); }
        for (int i = 0; i < 300; i++) { int st = 0; pid_t r = waitpid(pid, &st, WNOHANG); if (r == pid) { if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return true; err = "systemctl stop failed (exit " + std::to_string(WIFEXITED(st) ? WEXITSTATUS(st) : -1) + ")"; return false; } usleep(100000); }
        kill(pid, SIGKILL); waitpid(pid, nullptr, 0); err = "systemctl stop did not finish within 30 seconds"; return false;
    }
    bool stopPid(int pid, std::string& err) override {
        if (pid <= 1 || pid == (int)getpid()) { err = "refused"; return false; }
        if (kill(pid, SIGTERM) != 0) { if (errno == ESRCH) return true; err = std::string("cannot signal the process: ") + strerror(errno); return false; }
        for (int i = 0; i < 100; i++) { const std::string st = readSmall("/proc/" + std::to_string(pid) + "/stat"); if (st.empty()) return true; const size_t r = st.rfind(')'); if (r != std::string::npos && r + 2 < st.size() && st[r + 2] == 'Z') return true; usleep(50000); }
        err = "the process is still running 5 seconds after being asked to stop (it is not forced)"; return false;
    }
    std::string listeningSockets() override {
        auto table = listenTable(); std::set<unsigned long> inodes; for (auto& l : table) inodes.insert(l.inode); auto owners = inodeOwners(inodes);
        std::map<std::pair<std::string, int>, PortOwner> best; std::map<std::pair<std::string, int>, bool> allLoop; for (auto& l : table) { auto key = std::make_pair(l.proto, l.port); { auto al = allLoop.find(key); if (al == allLoop.end()) allLoop[key] = l.loop; else al->second = al->second && l.loop; } PortOwner o; bool have = false; auto r = owners.equal_range(l.inode);
            for (auto it = r.first; it != r.second; ++it) if (!have || it->second.pid < o.pid) { o = it->second; have = true; }
            auto f = best.find(key); if (f == best.end() || (!have ? false : (f->second.pid == 0 || o.pid < f->second.pid))) best[key] = have ? o : PortOwner(); }
        std::string j = "["; bool first = true; int n = 0; for (auto& kv : best) { if (++n > 400) break; if (!first) j += ","; first = false; const PortOwner& o = kv.second;
            j += "{\"proto\":\"" + kv.first.first + "\",\"port\":" + std::to_string(kv.first.second);
            auto clean = [](std::string x) { std::string r; for (char c : x) if (isalnum((unsigned char)c) || c == '.' || c == '_' || c == '@' || c == ':' || c == '+' || c == '-') r += c; return r.substr(0, 64); };
            if (!o.program.empty()) j += ",\"program\":\"" + clean(o.program) + "\",\"pid\":" + std::to_string(o.pid); if (!o.unit.empty()) j += ",\"unit\":\"" + clean(o.unit) + "\"";
            if (allLoop[kv.first]) j += ",\"loop\":true";
            j += "}"; }
        return j + "]";
    }
    std::string ufwStatusText() override {                      // "ufw status": read only, argument list, fixed environment
        const char* ufw = nullptr; for (const char* c : {"/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw"}) if (access(c, X_OK) == 0) { ufw = c; break; }
        if (!ufw) return "none";
        int out[2]; if (pipe(out) != 0) return ""; pid_t pid = fork(); if (pid < 0) { close(out[0]); close(out[1]); return ""; }
        if (pid == 0) { int nul = open("/dev/null", O_RDWR); if (nul >= 0) dup2(nul, 0); dup2(out[1], 1); dup2(out[1], 2); close(out[0]); close(out[1]); char* argv[] = {(char*)"ufw", (char*)"status", nullptr}; char* envp[] = {(char*)"LC_ALL=C", (char*)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", nullptr}; execve(ufw, argv, envp); _exit(127); }
        close(out[1]); std::string o; char b[1024]; ssize_t n; while ((n = read(out[0], b, sizeof b)) > 0 && o.size() < 200000) o.append(b, (size_t)n); close(out[0]);
        int st = 0; waitpid(pid, &st, 0); if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0)) return ""; return o;
    }
    std::string hostName() override { char b[256] = {0}; gethostname(b, sizeof b - 1); return b; }
    std::string osName() override {
        std::ifstream f("/etc/os-release"); std::string l, id = "linux", ver; while (std::getline(f, l)) { auto val = [&](const char* k) { std::string key = std::string(k) + "="; if (l.rfind(key, 0) != 0) return std::string(); std::string v = l.substr(key.size()); if (v.size() >= 2 && v.front() == '"') v = v.substr(1, v.size() - 2); return v; };
            if (!val("ID").empty()) id = val("ID"); if (!val("VERSION_ID").empty()) ver = val("VERSION_ID"); } return id + ver;
    }
    std::string localIpFor(const std::string& consoleIp) override {
        int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0); if (s < 0) return ""; sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(9); inet_pton(AF_INET, consoleIp.c_str(), &a.sin_addr);
        std::string r; if (connect(s, (sockaddr*)&a, sizeof a) == 0) { sockaddr_in l{}; socklen_t ll = sizeof l; if (getsockname(s, (sockaddr*)&l, &ll) == 0) { char b[32]; inet_ntop(AF_INET, &l.sin_addr, b, sizeof b); r = b; } } close(s); return r;
    }
    std::unique_ptr<IWatcher> createWatcher() override { return std::unique_ptr<IWatcher>(new InotifyWatcher()); }
};
}
std::unique_ptr<IPlatform> makeLinuxPlatform() { return std::unique_ptr<IPlatform>(new LinuxPlatform()); }
}

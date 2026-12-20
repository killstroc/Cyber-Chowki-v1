#include "reports_dir.h"
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
namespace cc {
static bool dirUsable(const std::string& d) { struct stat st; return stat(d.c_str(), &st) == 0 && S_ISDIR(st.st_mode) && access(d.c_str(), W_OK | X_OK) == 0; }
static bool makeOwnDir(const std::string& d) {                       // create (or tighten) a folder of ours with mode 0700
    struct stat st;
    if (stat(d.c_str(), &st) == 0) { if (!S_ISDIR(st.st_mode)) return false; if (st.st_uid == geteuid() && (st.st_mode & 0777) != 0700) chmod(d.c_str(), 0700); return dirUsable(d); }
    if (mkdir(d.c_str(), 0700) != 0 && errno != EEXIST) return false; chmod(d.c_str(), 0700); return dirUsable(d);
}
std::string defaultReportsDir(const std::string& binaryDir, const std::string& home) {
    std::string bd = binaryDir; while (bd.size() > 1 && bd.back() == '/') bd.pop_back();
    size_t slash = bd.rfind('/'); std::string parent = slash == std::string::npos ? "" : (slash == 0 ? "/" : bd.substr(0, slash));
    if (!parent.empty()) { std::string d = (parent == "/" ? "" : parent) + "/reports"; if (makeOwnDir(d)) return d; }
    if (!home.empty()) { std::string d = home + "/Documents"; struct stat st; if (stat(d.c_str(), &st) == 0) { if (dirUsable(d)) return d; } else if (mkdir(d.c_str(), 0700) == 0) return d; }
    return "";
}
bool validReportNumber(const std::string& n) {
    if (n.size() < 12 || n.compare(0, 3, "CC-") != 0 || n[7] != '-') return false;
    for (int i = 3; i < 7; i++) if (n[i] < '0' || n[i] > '9') return false;
    for (size_t i = 8; i < n.size(); i++) if (n[i] < '0' || n[i] > '9') return false;
    return n.size() - 8 >= 4 && n.size() <= 20;
}
std::string reportFileName(const std::string& n) {
    if (validReportNumber(n)) return n + ".pdf";
    std::string t; for (char c : n) t += (isalnum((unsigned char)c) || c == '-' || c == '_') ? c : '_'; if (t.empty() || t == "." || t == "..") t = "report";
    return t.substr(0, 60) + ".pdf";
}
}

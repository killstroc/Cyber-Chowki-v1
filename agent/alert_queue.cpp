#include "alert_queue.h"
#include <nlohmann/json.hpp>
#include <cstring>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <unistd.h>
namespace ca {
using json = nlohmann::json;
bool AlertQueue::load(std::string*) {
    std::lock_guard<std::mutex> g(mu_); items_.clear(); std::ifstream f(file_); std::string ln;
    while (std::getline(f, ln)) { if (!json::accept(ln)) continue; json j = json::parse(ln); if (!j.is_object() || !j.contains("alert_id") || !j["alert_id"].is_string()) continue; items_.push_back({j["alert_id"], ln}); }
    return true;
}
bool AlertQueue::push(const std::string& id, const std::string& msg, std::string* err) {
    std::lock_guard<std::mutex> g(mu_);
    for (auto& i : items_) if (i.alertId == id) return true;
    int fd = open(file_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) { if (err) *err = std::string("cannot open the alert queue: ") + strerror(errno); return false; }
    std::string line = msg + "\n"; bool ok = write(fd, line.data(), line.size()) == (ssize_t)line.size() && fsync(fd) == 0; close(fd);
    if (!ok) { if (err) *err = "cannot write the alert queue"; return false; }
    items_.push_back({id, msg}); return true;
}
bool AlertQueue::rewrite() {
    std::string tmp = file_ + ".tmp"; int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600); if (fd < 0) return false;
    bool ok = true; for (auto& i : items_) { std::string l = i.json + "\n"; if (write(fd, l.data(), l.size()) != (ssize_t)l.size()) ok = false; }
    if (ok) ok = fsync(fd) == 0; close(fd); return ok && rename(tmp.c_str(), file_.c_str()) == 0;
}
bool AlertQueue::ack(const std::string& id) {
    std::lock_guard<std::mutex> g(mu_);
    for (size_t k = 0; k < items_.size(); k++) if (items_[k].alertId == id) { items_.erase(items_.begin() + k); return rewrite(); }
    return false;
}
std::vector<QueuedAlert> AlertQueue::pending() const { std::lock_guard<std::mutex> g(mu_); return items_; }
size_t AlertQueue::size() const { std::lock_guard<std::mutex> g(mu_); return items_.size(); }
}

#pragma once
// Alerts that could not be delivered stay on disk (0600, JSON lines) until the Console acknowledges them.
// Detection keeps working while the Console is offline; nothing is lost across Agent restarts.
#include <mutex>
#include <string>
#include <vector>
namespace ca {
struct QueuedAlert { std::string alertId, json; };       // json = the complete malware_alert message
class AlertQueue {
public:
    explicit AlertQueue(std::string file) : file_(std::move(file)) {}
    bool load(std::string* err = nullptr);
    bool push(const std::string& alertId, const std::string& messageJson, std::string* err = nullptr);   // appended + fsync
    bool ack(const std::string& alertId);                   // removes it (atomic rewrite)
    std::vector<QueuedAlert> pending() const;
    size_t size() const;
private:
    bool rewrite(); std::string file_; mutable std::mutex mu_; std::vector<QueuedAlert> items_;
};
}

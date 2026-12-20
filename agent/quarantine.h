#pragma once
// Quarantine folder with an index (SPEC 7.5). Root-only (dir 0700, files 0600, execute bits removed).
// The directory is a parameter so the logic is tested without root.
#include <string>
#include <vector>
namespace ca {
struct QuarantineEntry { std::string id, original, sha256, ts; long long size = 0; unsigned mode = 0; };
class Quarantine {
public:
    explicit Quarantine(std::string dir) : dir_(std::move(dir)) {}
    bool init(std::string* err = nullptr);
    // path must already be canonical and checked by the caller (paths.h); entry gets the next id q-NNNN
    bool put(const std::string& canonicalPath, const std::string& sha256, long long now, QuarantineEntry& out, std::string* err);
    bool restore(const std::string& id, const std::vector<std::string>& watchedCanonical, std::string* err);
    bool remove(const std::string& id, std::string* err);                 // permanent delete of the quarantined copy
    bool find(const std::string& id, QuarantineEntry& out) const;
    std::vector<QuarantineEntry> list() const { return entries_; }
private:
    bool load(); bool save(std::string* err); std::string pathOf(const std::string& id) const { return dir_ + "/" + id + ".bin"; }
    std::string dir_; std::vector<QuarantineEntry> entries_; long long next_ = 1;
};
}

#pragma once
// The known-bad file list (NEXT_TASK_7 step 1): strict parsing of what the admin imports or downloads, and the store in the encrypted database.
// No GUI, no network here. The list is a list of SHA-256 fingerprints with a label; an Agent raises an alert only when a file with EXACTLY that hash appears.
#include <functional>
#include <string>
#include <vector>
namespace cc {
class Database;
constexpr size_t kMaxHashList = 200000;            // entries in the whole list
constexpr size_t kMaxImportBytes = 20u << 20;      // a file or an answer larger than this is refused
constexpr const char* kEicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
struct HashEntry { std::string sha256, label, source; };
struct ParseResult {
    std::vector<HashEntry> entries;                // valid, lower case, no duplicates inside the input
    int skipped = 0;                               // lines that were not a valid hash line (comments and empty lines are not counted)
    int duplicates = 0;                            // the same hash again in the same input
    int overCap = 0;                               // valid hashes dropped because the input held more than the list limit
    bool rejected = false; std::string reason;     // the whole input was refused (too large, not text, wrong answer)
};
bool validSha256(const std::string& s);            // exactly 64 hex characters
std::string sanitizeLabel(const std::string& raw, const std::string& fallback);     // printable, at most 60 characters, never empty
// One hash per line; '#' starts a comment (text after it becomes the label); extra columns separated by comma or tab are allowed and the first 64-hex column is used
// (so a MalwareBazaar or abuse.ch SHA-256 export works as it is). Quotes around a column are ignored.
ParseResult parseHashText(const std::string& text, const std::string& defaultLabel, const std::string& source, size_t maxEntries = kMaxHashList);
// Answers of the abuse.ch services (see docs/LIMITATIONS.md for what was and was not tested against the live services).
ParseResult parseMalwareBazaar(const std::string& json, const std::string& source);     // get_file_type answer: sha256_hash + signature
ParseResult parseThreatFox(const std::string& json, const std::string& source);         // get_iocs answer: sha256 IOCs of Linux (elf.*) families only
struct ListStats { int added = 0, updated = 0, unchanged = 0, overCap = 0; size_t total = 0; };
struct ListInfo { size_t count = 0; std::string updatedAt, lastSource; bool builtinLoaded = false; };
class HashListStore {
public:
    using Clock = std::function<long long()>;
    HashListStore(Database& db, Clock clock) : db_(db), clock_(std::move(clock)) {}
    size_t count() const; ListInfo info() const;
    ListStats import(const std::vector<HashEntry>& entries, const std::string& source);      // add or relabel; never above the list limit
    bool add(const std::string& sha256, const std::string& label, const std::string& source, std::string* err);
    bool remove(const std::string& sha256);
    std::vector<HashEntry> search(const std::string& filter, size_t limit) const;           // by hash prefix or label text
    std::vector<HashEntry> all() const;                                                      // sorted by hash
    std::string version() const;                                                             // same fingerprint the Agents report
    ListStats resetToBuiltin(const std::string& builtinText);                                // empties the list, then loads the built-in one
    bool ensureBuiltin(const std::string& builtinText);                                      // first run: loads it once; returns true if it loaded
private:
    void touch(const std::string& source); Database& db_; Clock clock_;
};
}

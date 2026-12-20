#pragma once
// Per-PC SSH key pair and pinned host key, stored inside the SQLCipher database (S-21, S-22). The private key is never
// written to a plain file and never logged.
#include "database.h"
#include <functional>
#include <string>
namespace cc {
class PcSshStore {
public:
    using Clock = std::function<long long()>;
    PcSshStore(Database& db, Clock c) : db_(db), clock_(std::move(c)) {}
    bool hasKey(long long userId) const;
    bool ensureKey(long long userId, std::string& publicKey, std::string* err = nullptr);   // creates one ed25519 pair per PC if missing
    std::string privateKey(long long userId) const;
    std::string publicKey(long long userId) const;
    std::string hostKey(long long userId) const;                 // pinned fingerprint or ""
    bool pinHostKey(long long userId, const std::string& fingerprint);
    void clearHostKey(long long userId);                          // e.g. after the admin changes the PC's IP
private:
    Database& db_; Clock clock_;
};
}

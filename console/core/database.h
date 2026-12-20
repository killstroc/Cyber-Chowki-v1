#pragma once
// Encrypted SQLCipher database (S-2, S-3). Uses the C API: sqlite3_key with a raw 256-bit key.
#include <string>
struct sqlite3;
namespace cc {
class Database {
public:
    ~Database() { close(); }
    // key is the raw 32-byte database sub-key. Returns false if the key is wrong or the file is not a database.
    bool open(const std::string& path, const std::string& key, std::string* err = nullptr);
    void close();
    bool rekey(const std::string& newKey, std::string* err = nullptr);   // change the SQLCipher key of the open database (raw 32-byte key)
    // NEXT_TASK_11: write a complete copy of this open database to a NEW file encrypted with newKey (SQLCipher export); this database stays as it is. The file is fsynced.
    bool exportTo(const std::string& path, const std::string& newKey, std::string* err = nullptr);
    bool isOpen() const { return db_ != nullptr; }
    sqlite3* handle() const { return db_; }
    bool exec(const std::string& sql, std::string* err = nullptr);
    bool createSchema(std::string* err = nullptr);    // SPEC section 11 tables (audit_log is created by AuditLog)
    // Wipe operational data for Reset Organization. Never touches audit_log, admin, org or settings.
    bool wipeOperationalData(std::string* err = nullptr);
    std::string getMeta(const std::string& key) const;
    bool setMeta(const std::string& key, const std::string& value);
private:
    sqlite3* db_ = nullptr;
};
}

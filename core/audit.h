#pragma once
#include <string>
#include <vector>
#include <set>
struct sqlite3;
namespace cc {
struct AuditEntry{ long long id=0; std::string ts,actor,action,details,prevHash,hash; };
struct AuditVerify{
    std::vector<long long> badHash;      // entries whose own content no longer matches their hash (edited)
    std::vector<long long> brokenLinks;  // entry n whose prev_hash != stored hash of n-1 (deleted/reordered)
    bool truncated=false;                // count / last hash differ from HMAC checkpoint
    bool checkpointInvalid=false;        // checkpoint file itself was altered
    long long total=0;
    bool ok() const { return badHash.empty()&&brokenLinks.empty()&&!truncated&&!checkpointInvalid; }
};
std::string auditHash(const std::string& prev,const std::string& ts,const std::string& actor,const std::string& action,const std::string& details);
class AuditLog{
public:
    // db must already be open (SQLCipher-keyed on the real build). checkpointPath is an HMAC-protected small file.
    AuditLog(sqlite3* db,std::string checkpointPath,std::string checkpointKey);
    bool init(std::string* err=nullptr);
    long long append(const std::string& actor,const std::string& action,const std::string& details,const std::string& ts="");
    std::vector<AuditEntry> all() const;
    AuditVerify verify() const;
    // Password change: re-seal the checkpoint with a new key. Refuses (returns false) unless the chain verifies right now, so it can never hide tampering.
    bool rekey(const std::string& newKey);
    // After the database FILE was replaced (password change): point at the reopened database and use the key for the checkpoint. Holders of this object keep a valid reference.
    void rebind(sqlite3* db,const std::string& newKey){ db_=db; cpKey_=newKey; }
private:
    sqlite3* db_; std::string cpPath_,cpKey_;
    std::string lastHash() const; long long count() const;
    void writeCheckpoint(long long n,const std::string& last) const;
};
}

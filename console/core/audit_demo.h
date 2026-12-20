#pragma once
// Demo tools for the Audit Log page: show how tampering is detected, then put the log back. Not a way to edit the log:
//  * both actions need the admin password and are written to the audit log like any other action,
//  * "simulate" writes typed values straight into audit_log rows (bypassing append, like an attacker would) after saving each ORIGINAL row in audit_demo_backup,
//  * "restore" touches only rows saved by the demo, and only if the log with those originals put back would verify completely (hashes, links, numbering),
//  * the HMAC checkpoint file is never edited by hand: it only changes through normal appends.
#include "audit_view.h"
#include "auth_service.h"
#include <string>
#include <vector>
namespace cc {
struct AuditEdit { long long originalId = 0; AuditEntry values; };      // values.id / ts / actor / action / details / hash are what the attacker typed; prevHash is not shown and stays as it was
class AuditDemo {
public:
    explicit AuditDemo(AuthService& auth) : auth_(auth) {}
    bool hasBackup() const;
    std::vector<long long> backedUpIds() const;                         // original ids of the saved rows
    bool numberChangeActive() const;                                    // a saved row had its number (#) changed and is not restored yet
    bool authorize(const std::string& password, std::string* err);      // password check for opening the editor; a refusal is recorded
    // Edits that change nothing are ignored. Returns false (and changes nothing) on a wrong password, bad values, a number that is already used, or an entry that was already damaged.
    bool simulateTamper(const std::string& password, const std::vector<AuditEdit>& edits, std::string* err);
    bool restore(const std::string& password, std::string* err);
private:
    bool ensureTable() const;
    AuthService& auth_;
};
}

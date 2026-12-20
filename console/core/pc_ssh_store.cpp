#include "pc_ssh_store.h"
#include "ssh_client.h"
#include "sqlhelp.h"
#include "timeutil.h"
#include <sodium.h>
namespace cc {
bool PcSshStore::hasKey(long long id) const { Stmt s(db_.handle(), "SELECT 1 FROM pc_ssh WHERE user_id=?"); s.num(1, id); return s.row(); }
bool PcSshStore::ensureKey(long long id, std::string& pub, std::string* err) {
    if (hasKey(id)) { pub = publicKey(id); return true; }
    std::string priv; if (!sshGenerateKey(priv, pub, err)) return false;
    Stmt s(db_.handle(), "INSERT INTO pc_ssh(user_id,private_key,public_key) VALUES(?,?,?)"); s.num(1, id).text(2, priv).text(3, pub);
    bool ok = s.done(); if (!priv.empty()) sodium_memzero(&priv[0], priv.size());
    if (!ok && err) *err = "could not store the key"; return ok;
}
std::string PcSshStore::privateKey(long long id) const { Stmt s(db_.handle(), "SELECT private_key FROM pc_ssh WHERE user_id=?"); s.num(1, id); return s.row() ? s.str(0) : ""; }
std::string PcSshStore::publicKey(long long id) const { Stmt s(db_.handle(), "SELECT public_key FROM pc_ssh WHERE user_id=?"); s.num(1, id); return s.row() ? s.str(0) : ""; }
std::string PcSshStore::hostKey(long long id) const { Stmt s(db_.handle(), "SELECT COALESCE(host_key,'') FROM pc_ssh WHERE user_id=?"); s.num(1, id); return s.row() ? s.str(0) : ""; }
bool PcSshStore::pinHostKey(long long id, const std::string& fp) {
    if (fp.rfind("SHA256:", 0) != 0 || fp.size() > 80 || !hasKey(id)) return false;
    Stmt s(db_.handle(), "UPDATE pc_ssh SET host_key=?, host_key_pinned_at=? WHERE user_id=?"); s.text(1, fp).text(2, isoTime(clock_())).num(3, id); return s.done();
}
void PcSshStore::clearHostKey(long long id) { Stmt s(db_.handle(), "UPDATE pc_ssh SET host_key=NULL, host_key_pinned_at=NULL WHERE user_id=?"); s.num(1, id); s.done(); }
}

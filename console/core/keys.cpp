#include "keys.h"
#include <sodium.h>
namespace cc {
KdfParams defaultKdf() { return {crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE}; }
KdfParams fastTestKdf() { return {crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN}; }
bool initCrypto() { return sodium_init() >= 0; }
std::string hashPassword(const std::string& pw, const KdfParams& p) {
    char out[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str_alg(out, pw.c_str(), pw.size(), p.ops, p.mem, crypto_pwhash_ALG_ARGON2ID13) != 0) return "";
    return out;
}
bool verifyPassword(const std::string& h, const std::string& pw) {
    return !h.empty() && crypto_pwhash_str_verify(h.c_str(), pw.c_str(), pw.size()) == 0;
}
std::string newSalt() { std::string s(crypto_pwhash_SALTBYTES, '\0'); randombytes_buf(&s[0], s.size()); return s; }
bool deriveMasterKey(const std::string& pw, const std::string& salt, const KdfParams& p, std::string& out) {
    if (salt.size() != crypto_pwhash_SALTBYTES) return false;
    out.assign(crypto_kdf_KEYBYTES, '\0');
    return crypto_pwhash((unsigned char*)&out[0], out.size(), pw.c_str(), pw.size(), (const unsigned char*)salt.data(),
                         p.ops, p.mem, crypto_pwhash_ALG_ARGON2ID13) == 0;
}
std::string subKey(const std::string& master, unsigned long long id) {
    std::string k(32, '\0');
    crypto_kdf_derive_from_key((unsigned char*)&k[0], k.size(), id, "CChowki1", (const unsigned char*)master.data());
    return k;
}
std::string toHex(const std::string& raw) {
    std::string h(raw.size() * 2 + 1, '\0');
    sodium_bin2hex(&h[0], h.size(), (const unsigned char*)raw.data(), raw.size());
    h.resize(raw.size() * 2); return h;
}
void wipe(std::string& s) { if (!s.empty()) sodium_memzero(&s[0], s.size()); s.clear(); }
}

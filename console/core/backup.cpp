#include "backup.h"
#include <sodium.h>
#include <cstring>
namespace cc {
static const char* kNames[] = {"cyberchowki.db", "master.salt", "audit.checkpoint", "console_cert.pem", "console_key.pem", "backup.info", "recovery.wraps"};
const char* const* backupFileNames(size_t& n) { n = sizeof kNames / sizeof *kNames; return kNames; }
KdfParams backupKdf() { return {crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE}; }
bool validBackupPassphrase(const std::string& p, std::string* why) { if (p.size() < 12) { if (why) *why = "The backup passphrase must be at least 12 characters"; return false; } if (p.size() > 200) { if (why) *why = "The backup passphrase is too long"; return false; } return true; }
static const size_t kHdr = 4 + 1 + 4 + 8 + 16 + 24;
static void put32(std::string& s, uint32_t v) { for (int i = 0; i < 4; i++) s += (char)((v >> (8 * i)) & 0xff); }
static void put64(std::string& s, uint64_t v) { for (int i = 0; i < 8; i++) s += (char)((v >> (8 * i)) & 0xff); }
static uint64_t get(const std::string& s, size_t at, int n) { uint64_t v = 0; for (int i = 0; i < n; i++) v |= (uint64_t)(unsigned char)s[at + i] << (8 * i); return v; }
static bool allowed(const std::string& n) { for (auto x : kNames) if (n == x) return true; return false; }
static bool key(const std::string& pass, const std::string& salt, unsigned long long ops, size_t mem, unsigned char out[32]) { return crypto_pwhash(out, 32, pass.data(), pass.size(), (const unsigned char*)salt.data(), ops, mem, crypto_pwhash_ALG_ARGON2ID13) == 0; }
std::string packBackup(const BackupFiles& files, const std::string& pass, const KdfParams& kdf, std::string* err) {
    initCrypto(); std::string plain;
    for (auto& f : files) { if (!allowed(f.first)) { if (err) *err = "unexpected file " + f.first; return ""; } put32(plain, (uint32_t)f.first.size()); plain += f.first; put64(plain, f.second.size()); plain += f.second; }
    std::string salt(16, 0), nonce(24, 0); randombytes_buf(&salt[0], 16); randombytes_buf(&nonce[0], 24);
    std::string hdr = "CCBK"; hdr += (char)1; put32(hdr, (uint32_t)kdf.ops); put64(hdr, kdf.mem); hdr += salt; hdr += nonce;
    unsigned char k[32]; if (!key(pass, salt, kdf.ops, kdf.mem, k)) { if (err) *err = "Key derivation failed (not enough memory?)"; return ""; }
    std::string ct(plain.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES, 0); unsigned long long clen = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt((unsigned char*)&ct[0], &clen, (const unsigned char*)plain.data(), plain.size(), (const unsigned char*)hdr.data(), hdr.size(), nullptr, (const unsigned char*)nonce.data(), k);
    sodium_memzero(k, sizeof k); sodium_memzero(&plain[0], plain.size()); ct.resize(clen); return hdr + ct;
}
bool unpackBackup(const std::string& b, const std::string& pass, BackupFiles& out, std::string* err) {
    initCrypto(); out.clear(); auto bad = [&](const char* m) { if (err) *err = m; return false; };
    if (b.size() < kHdr + crypto_aead_xchacha20poly1305_ietf_ABYTES || b.compare(0, 4, "CCBK") != 0 || b[4] != 1) return bad("This is not a Cyber Chowki backup file");
    const uint64_t ops = get(b, 5, 4), mem = get(b, 9, 8);
    if (ops < 1 || ops > 10 || mem < crypto_pwhash_MEMLIMIT_MIN || mem > (1ull << 30)) return bad("The backup header is not valid");        // a hostile file cannot make us allocate gigabytes
    std::string salt = b.substr(17, 16), nonce = b.substr(33, 24), hdr = b.substr(0, kHdr); unsigned char k[32];
    if (!key(pass, salt, ops, (size_t)mem, k)) return bad("Key derivation failed (not enough memory?)");
    std::string plain(b.size() - kHdr, 0); unsigned long long plen = 0;
    int rc = crypto_aead_xchacha20poly1305_ietf_decrypt((unsigned char*)&plain[0], &plen, nullptr, (const unsigned char*)b.data() + kHdr, b.size() - kHdr, (const unsigned char*)hdr.data(), hdr.size(), (const unsigned char*)nonce.data(), k);
    sodium_memzero(k, sizeof k); if (rc != 0) return bad("Wrong passphrase, or the backup file was modified");
    plain.resize(plen); size_t at = 0;
    while (at < plain.size()) {
        if (plain.size() - at < 4) return bad("The backup content is damaged"); uint64_t nl = get(plain, at, 4); at += 4; if (nl == 0 || nl > 64 || plain.size() - at < nl + 8) return bad("The backup content is damaged");
        std::string name = plain.substr(at, nl); at += nl; uint64_t sz = get(plain, at, 8); at += 8; if (sz > plain.size() - at) return bad("The backup content is damaged");
        if (!allowed(name) || out.count(name)) return bad("The backup contains an unexpected file"); out[name] = plain.substr(at, sz); at += sz;
    }
    sodium_memzero(&plain[0], plain.size());
    for (const char* need : {"cyberchowki.db", "master.salt", "audit.checkpoint"}) if (!out.count(need) || out[need].empty()) return bad("The backup is missing required data");
    return true;
}
}

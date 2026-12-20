#pragma once
// Argon2id password hashing (S-1) and master-key derivation (S-2) with libsodium.
#include <string>
namespace cc {
struct KdfParams { unsigned long long ops; size_t mem; };
KdfParams defaultKdf();   // libsodium INTERACTIVE (64 MiB); tests use a cheaper setting
KdfParams fastTestKdf();
bool initCrypto();                                   // sodium_init
std::string hashPassword(const std::string& pw, const KdfParams& p);   // crypto_pwhash_str ("$argon2id$...")
bool verifyPassword(const std::string& hash, const std::string& pw);
std::string newSalt();                               // 16 random bytes
// Master key = Argon2id(password, salt), 32 bytes (raw string).
bool deriveMasterKey(const std::string& pw, const std::string& salt, const KdfParams& p, std::string& out);
// Subkeys via crypto_kdf from the master key. id 1 = database key, id 2 = HMAC key.
std::string subKey(const std::string& master, unsigned long long id);
std::string toHex(const std::string& raw);
void wipe(std::string& s);
}

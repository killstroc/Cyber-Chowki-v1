#pragma once
// Encrypted backup container (Increment 5). Format: "CCBK" | version 1 | Argon2id ops (u32) | mem (u64) | salt (16) | nonce (24) | XChaCha20-Poly1305 ciphertext.
// The header is authenticated as additional data, so ANY change to the file (or a wrong passphrase) makes decryption fail. No Qt, no database code.
#include "keys.h"
#include <map>
#include <string>
namespace cc {
using BackupFiles = std::map<std::string, std::string>;       // file name -> bytes. Only the names in backupFileNames() are allowed.
KdfParams backupKdf();                                         // libsodium MODERATE (256 MiB, 3 passes)
const char* const* backupFileNames(size_t& count);
bool validBackupPassphrase(const std::string& p, std::string* why = nullptr);   // at least 12 characters
// Returns the encrypted file content, or "" on failure (err says why).
std::string packBackup(const BackupFiles& files, const std::string& passphrase, const KdfParams& kdf, std::string* err = nullptr);
// Returns false for a wrong passphrase, a modified or truncated file, a hostile header or an unexpected payload. err is deliberately the same text for the first two.
bool unpackBackup(const std::string& blob, const std::string& passphrase, BackupFiles& out, std::string* err = nullptr);
}

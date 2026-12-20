#pragma once
// Backup codes (S-6): 8 one-time codes shown once, stored only as HMAC hashes.
#include <string>
#include <vector>
namespace cc {
std::vector<std::string> generateBackupCodes(int n = 8);          // 20 characters (100 bits), e.g. "K7QD-M2XP-9WTA-H4RN-6CEJ"
std::string normalizeBackupCode(const std::string& s);            // upper-case, strips dashes/spaces
std::string hashBackupCode(const std::string& hmacKey, const std::string& code);
}

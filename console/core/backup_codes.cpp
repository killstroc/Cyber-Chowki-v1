#include "backup_codes.h"
#include "crypto_util.h"
#include <sodium.h>
#include <cctype>
namespace cc {
// No 0/O/1/I so codes are easy to read aloud. 20 chars * 5 bits = 100 bits of entropy (NEXT_TASK_16: the same codes protect the recovery wraps).
static const char ALPHA[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
std::vector<std::string> generateBackupCodes(int n) {
    std::vector<std::string> v;
    for (int i = 0; i < n; i++) {
        std::string c;
        for (int j = 0; j < 20; j++) { if (j && j % 4 == 0) c += '-'; c += ALPHA[randombytes_uniform(32)]; }
        v.push_back(c);
    }
    return v;
}
std::string normalizeBackupCode(const std::string& s) {
    std::string o; for (unsigned char c : s) if (std::isalnum(c)) o += (char)std::toupper(c); return o;
}
std::string hashBackupCode(const std::string& key, const std::string& code) { return hmacSha256Hex(key, normalizeBackupCode(code)); }
}

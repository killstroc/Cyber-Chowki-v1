#pragma once
// NEXT_TASK_16: recovery wraps. Each of the 8 recovery codes protects a second copy of the master key (from which the database key and the HMAC key come):
//   wrap_i = XChaCha20-Poly1305( key = Argon2id(code_i, salt_i), plaintext = master key ).
// File "recovery.wraps" (mode 600), text: first line "CCW1 <id>", then one line per code "<salt hex> <nonce hex> <ciphertext hex>". No code is stored, only these wraps.
// A code carries about 100 bits (20 characters of a 32-letter alphabet), so the file is useless without a code. Pure logic, no GUI.
#include "keys.h"
#include <string>
#include <vector>
namespace cc {
std::string buildWraps(const std::vector<std::string>& codes, const std::string& master, const KdfParams& p, const std::string& id);
bool wrapsWellFormed(const std::string& fileText, std::string* idOut = nullptr);     // header, 8 lines, hex fields of the right size
bool unwrapMaster(const std::string& fileText, const std::string& code, const KdfParams& p, std::string& masterOut);   // tries every wrap (the same work for a right and a wrong code)
std::string newWrapsId();
}

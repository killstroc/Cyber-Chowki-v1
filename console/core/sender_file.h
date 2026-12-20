#pragma once
// The project e-mail sender (NEXT_TASK_11, Part 2): ONE Gmail address plus its app password, configured once on the Console machine by cyberchowki-set-sender.
// It lives OUTSIDE the repository and outside the organisation database (the database does not exist before registration), in two files mode 600:
//   sender.conf  {"address":"...","blob":"<hex>"}   blob = nonce(16) | ciphertext | tag(32): HMAC-SHA256 counter-mode stream, then HMAC-SHA256 over nonce|ciphertext
//   sender.key   64 hex characters (random key)
// Honest limit (docs/LIMITATIONS.md): whoever can read BOTH files can read the app password. The Python script cyberchowki-set-sender writes the same format.
// Reset organization, Delete organisation, backup restore and uninstall never touch these files.
#include <string>
namespace cc {
struct SenderFile { std::string address, appPassword; };
std::string senderDir();                                          // $CYBERCHOWKI_SENDER_DIR, else $XDG_CONFIG_HOME/cyberchowki, else ~/.config/cyberchowki
std::string sealSender(const std::string& plain, const std::string& keyHex, const std::string& nonce16);        // blob as hex
bool openSender(const std::string& blobHex, const std::string& keyHex, std::string& plain);
bool writeSenderFile(const std::string& dir, const SenderFile& s, std::string* err);                           // tests and tools; mode 600, key in its own file
// false with err = "" when there is no sender file; err set when it exists but cannot be used (permissions too open, damaged, wrong key)
bool readSenderFile(const std::string& dir, SenderFile& out, std::string* err);
}

#pragma once
// Self-signed Console TLS certificate (SPEC 7.2). EC P-256, private key stored 0600 (S-3, S-18).
#include <string>
namespace cc {
struct ConsoleCert { std::string certPath, keyPath, fingerprint; };   // fingerprint: SHA-256 of the DER cert, "AB:CD:..."
// Creates cert.pem / key.pem in dir on first run; later runs just load the existing certificate.
bool ensureConsoleCert(const std::string& dir, ConsoleCert& out, std::string* err = nullptr);
}

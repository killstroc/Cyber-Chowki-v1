#pragma once
#include <string>
#include <vector>
namespace cc {
std::string sha256Hex(const std::string& data);
std::string hmacSha256Hex(const std::string& key, const std::string& data);
bool constantTimeEq(const std::string& a, const std::string& b);
std::string randomHex(size_t bytes);   // cryptographically secure
}

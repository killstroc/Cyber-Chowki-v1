#pragma once
// Sends one plain-text e-mail through SMTP over TLS with libcurl (Gmail: smtp.gmail.com:465, an app password). No Qt.
// The server certificate is always verified. The password is never logged, and is removed from any error text.
#include <string>
namespace cc {
struct SmtpConfig {
    std::string host = "smtp.gmail.com"; int port = 465; std::string user, password, from;       // from defaults to user
    bool insecureForTests = false;                                                                  // plain SMTP without TLS, ONLY for the in-process test server on 127.0.0.1
    int timeoutSeconds = 20;          // whole transfer
    int connectTimeoutSeconds = 10;   // TCP connect
    bool ipv4Only = true;             // the lab VMs have IPv6 routes but no working IPv6 path; trying it first stalls every send
};
enum class MailFailure { None, Unreachable, TlsProblem, LoginDenied, Rejected, Other };
struct MailResult { bool ok = false; MailFailure kind = MailFailure::None; std::string detail; };   // detail = technical text for the audit log, never shown at login
// Plain-language text for the admin. Never contains the technical detail.
std::string plainMailMessage(MailFailure kind);
MailFailure classifyCurlCode(int curlCode);
// Header-injection guard: no CR, LF or NUL, not empty, bounded length.
bool safeHeaderValue(const std::string& v, size_t maxLen = 200);
// Builds the RFC 5322 message (CRLF line endings, UTF-8 text).
std::string buildMessage(const std::string& from, const std::string& to, const std::string& subject, const std::string& body, long long unixTime, const std::string& messageIdSeed);
std::string uniqueMessageSeed();                                   // a fresh Message-ID seed for every mail
bool sendMail(const SmtpConfig& cfg, const std::string& to, const std::string& subject, const std::string& body, std::string* err);
MailResult sendMailEx(const SmtpConfig& cfg, const std::string& to, const std::string& subject, const std::string& body);
std::string redactSecret(std::string text, const std::string& secret);
}

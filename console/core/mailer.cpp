#include "mailer.h"
#include <curl/curl.h>
#include <cstring>
#include <ctime>
#include <atomic>
#include <cstdio>
namespace cc {
bool safeHeaderValue(const std::string& v, size_t maxLen) { if (v.empty() || v.size() > maxLen) return false; for (unsigned char c : v) if (c == '\r' || c == '\n' || c == 0 || (c < 0x20 && c != '\t')) return false; return true; }
std::string redactSecret(std::string t, const std::string& secret) { if (secret.size() < 4) return t; for (size_t p = 0; (p = t.find(secret, p)) != std::string::npos; p += 8) t.replace(p, secret.size(), "[hidden]"); return t; }
std::string buildMessage(const std::string& from, const std::string& to, const std::string& subject, const std::string& body, long long t, const std::string& seed) {
    char date[64]; time_t tt = (time_t)t; struct tm g; gmtime_r(&tt, &g); strftime(date, sizeof date, "%a, %d %b %Y %H:%M:%S +0000", &g);
    std::string domain = from.find('@') != std::string::npos ? from.substr(from.find('@') + 1) : "localhost", b;
    for (char c : body) { if (c == '\n') b += "\r\n"; else if (c != '\r') b += c; }
    return "Date: " + std::string(date) + "\r\nFrom: Cyber Chowki <" + from + ">\r\nTo: <" + to + ">\r\nSubject: " + subject + "\r\nMessage-ID: <" + seed + "@" + domain + ">\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + b + "\r\n";
}
struct Upload { const std::string* data; size_t pos = 0; };
static size_t readCb(char* buf, size_t sz, size_t n, void* u) { auto* up = (Upload*)u; size_t room = sz * n, left = up->data->size() - up->pos, k = room < left ? room : left; memcpy(buf, up->data->data() + up->pos, k); up->pos += k; return k; }
std::string plainMailMessage(MailFailure k) {
    switch (k) {
        case MailFailure::None: return "";
        case MailFailure::Unreachable: return "Could not reach Gmail. Check the internet connection, or use a backup code.";
        case MailFailure::TlsProblem: return "Could not make a secure connection to Gmail. Check the date and time on this PC, or use a backup code.";
        case MailFailure::LoginDenied: return "Gmail refused the sender account. Check the Gmail address and app password in Settings, or use a backup code.";
        case MailFailure::Rejected: return "Gmail did not accept the message. Try again, or use a backup code.";
        default: return "The e-mail could not be sent. Try again, or use a backup code.";
    }
}
MailFailure classifyCurlCode(int c) {
    switch (c) {
        case CURLE_COULDNT_RESOLVE_HOST: case CURLE_COULDNT_RESOLVE_PROXY: case CURLE_COULDNT_CONNECT: case CURLE_OPERATION_TIMEDOUT: case CURLE_RECV_ERROR: case CURLE_SEND_ERROR: case CURLE_GOT_NOTHING: return MailFailure::Unreachable;
        case CURLE_SSL_CONNECT_ERROR: case CURLE_PEER_FAILED_VERIFICATION: case CURLE_SSL_CERTPROBLEM: case CURLE_SSL_CIPHER: case CURLE_SSL_CACERT_BADFILE: case CURLE_USE_SSL_FAILED: return MailFailure::TlsProblem;
        case CURLE_LOGIN_DENIED: return MailFailure::LoginDenied;
        case CURLE_REMOTE_ACCESS_DENIED: case CURLE_UPLOAD_FAILED: case CURLE_WEIRD_SERVER_REPLY: return MailFailure::Rejected;
        default: return MailFailure::Other;
    }
}
// every mail gets a fresh Message-ID (time + a process counter + random bytes); no In-Reply-To / References header is ever written, so Gmail never threads two mails
std::string uniqueMessageSeed() {
    static std::atomic<unsigned long long> n{0}; unsigned char r[8] = {0}; FILE* f = fopen("/dev/urandom", "rb"); if (f) { if (fread(r, 1, 8, f) != 8) {} fclose(f); }
    char b[96]; snprintf(b, sizeof b, "%lld.%llu.%02x%02x%02x%02x%02x%02x", (long long)time(nullptr), ++n, r[0], r[1], r[2], r[3], r[4], r[5]); return b;
}
MailResult sendMailEx(const SmtpConfig& c, const std::string& to, const std::string& subject, const std::string& body) {
    MailResult res; auto fail = [&](MailFailure k, const std::string& m) { res.ok = false; res.kind = k; res.detail = redactSecret(m, c.password); return res; };
    const std::string from = c.from.empty() ? c.user : c.from;
    if (c.user.empty() && !c.insecureForTests) return fail(MailFailure::Other, "No sender account is configured");
    if (!safeHeaderValue(to) || !safeHeaderValue(subject) || !safeHeaderValue(from) || !safeHeaderValue(c.host, 100)) return fail(MailFailure::Other, "Refused: an address or subject contains forbidden characters");
    if (to.find_first_of("<>, ;\"") != std::string::npos || from.find_first_of("<>, ;\"") != std::string::npos) return fail(MailFailure::Other, "Refused: invalid e-mail address");
    if (c.port < 1 || c.port > 65535) return fail(MailFailure::Other, "Invalid SMTP port");
    CURL* h = curl_easy_init(); if (!h) return fail(MailFailure::Other, "Could not start the mail library");
    std::string msg = buildMessage(from, to, subject, body, (long long)time(nullptr), uniqueMessageSeed()); Upload up{&msg};
    const std::string host = c.host.find(':') != std::string::npos ? "[" + c.host + "]" : c.host;       // IPv6 literal
    const std::string url = std::string(c.insecureForTests ? "smtp://" : "smtps://") + host + ":" + std::to_string(c.port);
    struct curl_slist* rcpt = curl_slist_append(nullptr, ("<" + to + ">").c_str()); char eb[CURL_ERROR_SIZE] = {0};
    curl_easy_setopt(h, CURLOPT_URL, url.c_str()); curl_easy_setopt(h, CURLOPT_MAIL_FROM, ("<" + from + ">").c_str()); curl_easy_setopt(h, CURLOPT_MAIL_RCPT, rcpt);
    if (!c.user.empty()) { curl_easy_setopt(h, CURLOPT_USERNAME, c.user.c_str()); curl_easy_setopt(h, CURLOPT_PASSWORD, c.password.c_str()); }
    if (!c.insecureForTests) { curl_easy_setopt(h, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL); curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L); curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L); curl_easy_setopt(h, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2); }
    curl_easy_setopt(h, CURLOPT_IPRESOLVE, c.ipv4Only ? (long)CURL_IPRESOLVE_V4 : (long)CURL_IPRESOLVE_WHATEVER);
    curl_easy_setopt(h, CURLOPT_READFUNCTION, readCb); curl_easy_setopt(h, CURLOPT_READDATA, &up); curl_easy_setopt(h, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(h, CURLOPT_TIMEOUT, (long)c.timeoutSeconds); curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, (long)c.connectTimeoutSeconds); curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L); curl_easy_setopt(h, CURLOPT_VERBOSE, 0L); curl_easy_setopt(h, CURLOPT_ERRORBUFFER, eb);
    CURLcode rc = curl_easy_perform(h); curl_slist_free_all(rcpt); curl_easy_cleanup(h);
    if (rc == CURLE_OK) { res.ok = true; return res; }
    std::string m = eb[0] ? eb : curl_easy_strerror(rc); if (rc == CURLE_LOGIN_DENIED) m += " (check the Gmail address and the app password; a normal Gmail password does not work)";
    return fail(classifyCurlCode((int)rc), m);
}
bool sendMail(const SmtpConfig& c, const std::string& to, const std::string& subject, const std::string& body, std::string* err) {
    MailResult r = sendMailEx(c, to, subject, body); if (!r.ok && err) *err = r.detail; return r.ok;
}
}

#pragma once
// One HTTPS request with libcurl, used only when the admin presses a download button (never automatically). No Qt, safe to call on a worker thread.
// HTTPS only, certificate always verified, IPv4, no redirects, hard limits on time and size. Secrets (the Auth-Key) travel in a header, never in the URL, and are removed from any error text.
#include <string>
#include <vector>
namespace cc {
struct HttpRequest {
    std::string url; bool post = false; std::string body; std::vector<std::string> headers;      // headers as "Name: value"
    int connectTimeoutSeconds = 10, totalTimeoutSeconds = 30; size_t maxBytes = 20u << 20;
    std::string secret;                                  // removed from error messages if it ever appears there
    bool allowPlainHttpForTests = false;                 // ONLY for the in-process test server on this machine
};
struct HttpResult { bool ok = false; long status = 0; std::string body, error; bool tooLarge = false, timedOut = false, unreachable = false; };
HttpResult httpFetch(const HttpRequest& r);
}

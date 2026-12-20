#include "http_fetch.h"
#include <curl/curl.h>
namespace cc {
namespace {
struct Sink { std::string* out; size_t max; bool over = false; };
size_t writeCb(char* p, size_t sz, size_t n, void* u) { auto* s = static_cast<Sink*>(u); const size_t k = sz * n; if (s->out->size() + k > s->max) { s->over = true; return 0; } s->out->append(p, k); return k; }       // 0 aborts the transfer
std::string redact(std::string t, const std::string& secret) { if (secret.size() < 6) return t; for (size_t p = 0; (p = t.find(secret, p)) != std::string::npos; p += 8) t.replace(p, secret.size(), "[hidden]"); return t; }
}
HttpResult httpFetch(const HttpRequest& r) {
    HttpResult res; auto fail = [&](const std::string& m) { res.ok = false; res.error = redact(m, r.secret); return res; };
    if (r.url.compare(0, 8, "https://") != 0 && !(r.allowPlainHttpForTests && r.url.compare(0, 7, "http://") == 0)) return fail("Only https addresses are allowed.");
    CURL* h = curl_easy_init(); if (!h) return fail("Could not start the download library.");
    Sink sink{&res.body, r.maxBytes}; char eb[CURL_ERROR_SIZE] = {0}; struct curl_slist* hdr = nullptr; for (auto& x : r.headers) hdr = curl_slist_append(hdr, x.c_str());
    curl_easy_setopt(h, CURLOPT_URL, r.url.c_str()); curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, writeCb); curl_easy_setopt(h, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, r.allowPlainHttpForTests ? "http,https" : "https"); curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(h, CURLOPT_IPRESOLVE, (long)CURL_IPRESOLVE_V4); curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, (long)r.connectTimeoutSeconds); curl_easy_setopt(h, CURLOPT_TIMEOUT, (long)r.totalTimeoutSeconds);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L); curl_easy_setopt(h, CURLOPT_ERRORBUFFER, eb); curl_easy_setopt(h, CURLOPT_USERAGENT, "CyberChowki-Console/1.0 (student lab; admin-initiated download)");
    if (!r.allowPlainHttpForTests) { curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L); curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L); curl_easy_setopt(h, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2); }
    if (hdr) curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdr);
    if (r.post) { curl_easy_setopt(h, CURLOPT_POST, 1L); curl_easy_setopt(h, CURLOPT_POSTFIELDS, r.body.c_str()); curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, (long)r.body.size()); }
    CURLcode rc = curl_easy_perform(h); long code = 0; curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code); curl_slist_free_all(hdr); curl_easy_cleanup(h);
    res.status = code;
    if (sink.over) { res.tooLarge = true; res.body.clear(); return fail("The answer is larger than " + std::to_string(r.maxBytes >> 20) + " MB and was refused."); }
    if (rc == CURLE_OPERATION_TIMEDOUT) { res.timedOut = true; res.unreachable = true; return fail("The server did not answer in time."); }
    if (rc == CURLE_COULDNT_RESOLVE_HOST || rc == CURLE_COULDNT_CONNECT) { res.unreachable = true; return fail(std::string("Could not connect: ") + (eb[0] ? eb : curl_easy_strerror(rc))); }
    if (rc == CURLE_PEER_FAILED_VERIFICATION || rc == CURLE_SSL_CONNECT_ERROR) return fail(std::string("The secure connection could not be verified: ") + (eb[0] ? eb : curl_easy_strerror(rc)));
    if (rc != CURLE_OK) { res.unreachable = rc == CURLE_RECV_ERROR || rc == CURLE_SEND_ERROR || rc == CURLE_GOT_NOTHING; return fail(eb[0] ? eb : curl_easy_strerror(rc)); }
    res.ok = true; return res;
}
}

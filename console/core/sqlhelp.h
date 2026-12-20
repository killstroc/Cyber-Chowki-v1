#pragma once
// Tiny RAII wrapper around sqlite3_stmt so repositories stay short. Always uses bound parameters (no string-built SQL).
#include <sqlite3.h>
#include <string>
namespace cc {
class Stmt {
public:
    Stmt(sqlite3* db, const char* sql) { if (sqlite3_prepare_v2(db, sql, -1, &s_, nullptr) != SQLITE_OK) s_ = nullptr; }
    ~Stmt() { if (s_) sqlite3_finalize(s_); }
    Stmt(const Stmt&) = delete; Stmt& operator=(const Stmt&) = delete;
    bool ok() const { return s_ != nullptr; }
    Stmt& text(int i, const std::string& v) { if (s_) sqlite3_bind_text(s_, i, v.c_str(), -1, SQLITE_TRANSIENT); return *this; }
    Stmt& num(int i, long long v) { if (s_) sqlite3_bind_int64(s_, i, v); return *this; }
    Stmt& real(int i, double v) { if (s_) sqlite3_bind_double(s_, i, v); return *this; }
    Stmt& null(int i) { if (s_) sqlite3_bind_null(s_, i); return *this; }
    bool row() { return s_ && sqlite3_step(s_) == SQLITE_ROW; }
    bool done() { return s_ && sqlite3_step(s_) == SQLITE_DONE; }
    std::string str(int c) const { auto p = sqlite3_column_text(s_, c); return p ? (const char*)p : ""; }
    long long i64(int c) const { return sqlite3_column_int64(s_, c); }
    double dbl(int c) const { return sqlite3_column_double(s_, c); }
private:
    sqlite3_stmt* s_ = nullptr;
};
}

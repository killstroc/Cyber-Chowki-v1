#pragma once
// NEXT_TASK_8 block 8: is the internet reachable? A normal DNS lookup plus a plain TCP connect to the mail server port the Console already uses (nothing is sent).
// The private lab network is never "the internet": only the public mail host counts. Runs on a worker thread; the UI never waits for it.
namespace cc {
bool internetReachable(int timeoutMs = 3000);
inline const char* offlineLine() { return "No internet connection. E-mail codes and list downloads are unavailable."; }
inline const char* offlineCodeText() { return "No internet connection: the code cannot be sent. Check your network and try again."; }
}

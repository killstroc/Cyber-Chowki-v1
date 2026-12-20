#pragma once
// NEXT_TASK_15 part B: the hint under every e-mailed-code field. Text only (no GUI), so one test can check what each window shows.
#include <string>
namespace cc {
inline std::string spamHintText() { return "Didn't get the code? Check your Spam folder. It can take up to a minute."; }
inline std::string devHintText() { return "The code was printed in the terminal that started the Console."; }
inline std::string codeHintText(bool dev) { return dev ? devHintText() : spamHintText(); }          // dev mode: the code is in the terminal, no mail is sent
inline std::string testMailSentText(const std::string& address, bool dev) { return "Test e-mail sent to " + address + "." + (dev ? "" : " Check the inbox and the Spam folder."); }
}

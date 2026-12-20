#pragma once
// NEXT_TASK_15 part C: the product was first installed under the spelling "choki" (without the w). This is the ONLY place in the Console that still names
// the old spelling: it moves the old sender config folder to the new one and accepts the old dev-mode variable (with a notice). Remove it in a later task.
#include <string>
namespace cc {
std::string oldSenderDir();                                      // $XDG_CONFIG_HOME/cyberchoki or ~/.config/cyberchoki (the old default; never used for new files)
enum class MigrateResult { NothingToMove, Moved, BothKept, Failed };
struct MigrateOutcome { MigrateResult result = MigrateResult::NothingToMove; std::string notice; };
// Moves oldDir to newDir when only the old one exists (one rename: sender.conf and sender.key stay together, modes are kept and forced to 600/700).
// When both exist the NEW one is kept and the old one is left untouched (never deleted); notice says so. The sender files are never lost: on any problem the old folder stays.
MigrateOutcome migrateConfigDir(const std::string& oldDir, const std::string& newDir);
// CYBERCHOWKI_DEV=1 turns dev mode on. The old variable still works for now and sets *notice (one line).
bool devFromEnv(const char* newValue, const char* oldValue, std::string* notice);
bool devFromEnvironment(std::string* notice);                      // the same, reading the real environment (what main() uses)
}

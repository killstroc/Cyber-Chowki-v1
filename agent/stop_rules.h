#pragma once
// Which listening programs the Agent refuses to stop (NEXT_TASK_9). Pure, so it is unit tested. The Console shows the same refusals in advance
// (buttons disabled with the reason), but the Agent never trusts that: it decides again from what it finds on the PC.
#include "platform.h"
#include <string>
namespace ca {
// "" = may be stopped, otherwise the plain reason. selfPid = the Agent's own pid.
std::string stopRefusal(const std::string& proto, int port, const PortOwner& owner, int selfPid);
// Same rule for the Console's view when it only knows the program name (no pid): true = refuse.
bool protectedProgramName(const std::string& program);
}

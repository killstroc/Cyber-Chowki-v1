#pragma once
// Plain-text rendering of a stored report snapshot (the full document layout and PDF come in Increment 5).
#include <string>
namespace cc {
std::string reportSummaryText(const std::string& snapshotJson);
}

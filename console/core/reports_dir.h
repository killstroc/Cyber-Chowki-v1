#pragma once
// Where exported report PDFs go. Pure file logic, no Qt.
#include <string>
namespace cc {
// <parent of the folder holding the Console binary>/reports (for ~/cyberchowki/build/cyberchowki-console that is ~/cyberchowki/reports).
// Created with mode 0700 (an existing folder of ours is tightened to 0700). If that cannot be created or written, falls back to <home>/Documents.
// Returns "" if neither works.
std::string defaultReportsDir(const std::string& binaryDir, const std::string& home);
// "CC-2026-0007" -> "CC-2026-0007.pdf". Anything that is not a plain report number is reduced to safe characters, so a name can never contain a path.
std::string reportFileName(const std::string& reportNumber);
bool validReportNumber(const std::string& number);   // CC-YYYY-NNNN (4 digits, 4 or more digits)
}

#pragma once
// One place that builds every page and puts it into the main window. The real app, the screenshot tool and the tests all call this,
// so a page that crashes while it is being constructed is caught by the tests, not by the admin right after login.
#include "app_context.h"
class MainWindow; class ScanPage; class SettingsPage;
struct InstalledPages { ScanPage* scan = nullptr; SettingsPage* settings = nullptr; };
InstalledPages installPages(MainWindow& win, AppContext& ctx);

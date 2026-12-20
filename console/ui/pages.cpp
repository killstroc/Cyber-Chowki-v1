#include "pages.h"
#include "audit_page.h"
#include "developer_page.h"
#include "main_window.h"
#include "malware_page.h"
#include "overview_page.h"
#include "permissions_page.h"
#include "reports_page.h"
#include "risk_page.h"
#include "scan_page.h"
#include "settings_page.h"
#include "users_page.h"
InstalledPages installPages(MainWindow& win, AppContext& ctx) {
    InstalledPages p; p.scan = new ScanPage(ctx); p.settings = new SettingsPage(ctx);
    win.replacePage(0, new OverviewPage(ctx)); win.replacePage(1, new RiskPage(ctx)); win.replacePage(2, new UsersPage(ctx)); win.replacePage(3, p.scan);
    win.replacePage(4, new PermissionsPage(ctx)); win.replacePage(5, new MalwarePage(ctx)); auto* audit = new AuditPage(ctx); win.replacePage(6, audit);
    win.replacePage(7, new ReportsPage(ctx)); win.replacePage(8, new DeveloperPage); win.replacePage(9, p.settings);
    QObject::connect(audit, &AuditPage::restoreFromBackupRequested, p.settings, &SettingsPage::restoreBackup); return p;
}

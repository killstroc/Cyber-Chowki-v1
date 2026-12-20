#include "permissions_page.h"
#include "widgets.h"
#include "ssh_controller.h"
#include "users_page.h"
#include "folder_access_card.h"
#include <QFrame>
#include <QScrollArea>
#include <QSplitter>
#include <QComboBox>
#include <QSizePolicy>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include "table_slider.h"
#include "ssh_actions.h"
#include "services_info.h"
#include <QTimer>
#include <QCheckBox>
#include "status_clear.h"

static QString S(const std::string& s) { return QString::fromStdString(s); }
static const char* kTable = "QTableWidget{background:transparent;border:none;gridline-color:transparent;font-size:13px} QTableWidget::item{border-bottom:1px solid rgba(255,255,255,13);padding:6px 8px} QHeaderView::section{background:transparent;color:#748599;border:none;border-bottom:1px solid #121b26;padding:10px 8px;font-family:'Sora Medium';font-size:13px}";

PermissionsPage::PermissionsPage(AppContext& ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* l = new QVBoxLayout(this); l->setContentsMargins(20, 60, 20, 20); l->setSpacing(24);          // NEXT_TASK_27: 24 px between the cards
    auto* t = new QLabel("Permissions"); t->setObjectName("pageTitle"); l->addWidget(t);
    auto* sub = new QLabel("Checks a PC over SSH (key login, host key pinned) and fixes risky settings. Every change keeps the previous value so it can be undone, and is written to the audit log and listed in the session report.");
    sub->setProperty("muted", true); sub->setWordWrap(true); l->addWidget(sub);          // the preview: title, one muted line, then two cards stacked
    // two cards side by side: the service permission card (unchanged: findings, fixes, history, Undo) and the new "Folder and file access" card
    
    auto* left = new QFrame; left->setObjectName("card"); auto* ll = new QVBoxLayout(left); ll->setContentsMargins(16, 16, 16, 16); ll->setSpacing(12);
    auto newCard = [&](QVBoxLayout*& lay) { auto* f = new QFrame; f->setObjectName("card"); lay = new QVBoxLayout(f); lay->setContentsMargins(16, 16, 16, 16); lay->setSpacing(12); return f; };          // one section = one card
    QVBoxLayout *l2 = nullptr, *l3 = nullptr, *l4 = nullptr; QFrame *c2 = newCard(l2), *c3 = newCard(l3), *c4 = newCard(l4);
    auto* lt = new QLabel("Service permissions"); lt->setStyleSheet("font-family:'Sora SemiBold';font-size:15px;color:#ffffff"); ll->addWidget(lt);
    auto* row = new QHBoxLayout; target_ = new QComboBox; target_->setMinimumWidth(160); target_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    check_ = new QPushButton("Check now"); check_->setProperty("primary", true); setup_ = new QPushButton("Setup command…"); forget_ = new QPushButton("Forget trusted host key"); forget_->setProperty("link", true);
    row->addWidget(new QLabel("PC")); row->addWidget(target_, 1); ll->addLayout(row);
    auto* row2 = new QHBoxLayout; row2->addWidget(check_); row2->addWidget(setup_); row2->addStretch(); ll->addLayout(row2); ll->addWidget(forget_, 0, Qt::AlignLeft);
    status_ = new QLabel; status_->setWordWrap(true); last_ = new QLabel; last_->setProperty("muted", true); last_->setWordWrap(true);
    find_ = new QTableWidget(0, 4); find_->setHorizontalHeaderLabels({"Setting", "Current value", "Status", "Fix"});
    hist_ = new QTableWidget(0, 5); hist_->setHorizontalHeaderLabels({"Change", "What", "Previous", "Now", "Undo"});
    for (auto* tb : {find_, hist_}) { tb->setEditTriggers(QAbstractItemView::NoEditTriggers); tb->verticalHeader()->hide(); tb->setSelectionMode(QAbstractItemView::NoSelection); tb->setStyleSheet(kTable); }
    findSlider_ = new TableSlider(find_); findSlider_->setMinWidths({200, 240, 110, 120}); findSlider_->setWrapColumns({0, 1}); findSlider_->setStretchColumns({0, 1}); findSlider_->setMaxHeight(420);          // NEXT_TASK_26 A4b/4c: slider cards, Setting and Current value take the extra width
    histSlider_ = new TableSlider(hist_); histSlider_->setMinWidths({170, 220, 170, 170, 100}); histSlider_->setWrapColumns({1, 2, 3}); histSlider_->setStretchColumns({1, 2, 3}); histSlider_->setMaxHeight(420);
    auto* h1 = new QLabel("Findings"); h1->setStyleSheet("font-family:'Sora SemiBold';font-size:15px;color:#ffffff"); l2->addWidget(h1); l2->addWidget(findSlider_);
    // NEXT_TASK_26 B1/B2: every service of the PC, with what it is for and whether it is needed
    { auto* h3 = new QLabel("Services on this PC"); h3->setStyleSheet("font-family:'Sora SemiBold';font-size:15px;color:#ffffff"); l3->addWidget(h3);
      svcSummary_ = new QLabel; svcSummary_->setObjectName("servicesSummary"); svcSummary_->setWordWrap(true); l3->addWidget(svcSummary_);
      auto* sr = new QHBoxLayout; showAll_ = new QCheckBox("Show all (also disabled and inactive)"); showAll_->setObjectName("servicesShowAll"); svcWhen_ = new QLabel; svcWhen_->setProperty("muted", true); sr->addWidget(showAll_); sr->addStretch(1); sr->addWidget(svcWhen_); l3->addLayout(sr);
      svc_ = new QTableWidget(0, 8); svc_->setObjectName("servicesTable"); svc_->setHorizontalHeaderLabels({"Service", "State", "Enabled", "What it is for", "Needed?", "Severity", "Recommended fix", "Action"});
      svc_->setEditTriggers(QAbstractItemView::NoEditTriggers); svc_->verticalHeader()->hide(); svc_->setSelectionMode(QAbstractItemView::NoSelection); svc_->setStyleSheet(kTable);
      svcSlider_ = new TableSlider(svc_); svcSlider_->setMinWidths({190, 110, 100, 320, 180, 100, 300, 190}); svcSlider_->setWrapColumns({3, 6}); svcSlider_->setStretchColumns({3, 6}); svcSlider_->setMaxHeight(420); l3->addWidget(svcSlider_);
      connect(showAll_, &QCheckBox::toggled, this, [this] { fillServices(current()); }); }
    auto* h2 = new QLabel("Changes made from this Console"); h2->setStyleSheet("font-family:'Sora SemiBold';font-size:15px;color:#ffffff"); l4->addWidget(h2); l4->addWidget(histSlider_);
    ll->addWidget(status_); new StatusAutoClear(this, status_); ll->addWidget(last_); l->addWidget(left); l->addWidget(c2); l->addWidget(c3); l->addWidget(c4); folder_ = new FolderAccessCard(ctx); l->addWidget(folder_); l->addStretch(1);
    connect(check_, &QPushButton::clicked, this, &PermissionsPage::check); connect(setup_, &QPushButton::clicked, this, &PermissionsPage::showSetup); connect(forget_, &QPushButton::clicked, this, &PermissionsPage::forget);
    connect(target_, &QComboBox::currentIndexChanged, this, [this] { status_->clear(); refresh(); });
    connect(ctx.bus, &DataBus::changed, this, &PermissionsPage::refresh);
    connect(ctx.ssh, &SshController::finished, this, [this](long long id, const QString& act, bool ok, const QString& msg, bool mismatch) {
        if (chainServices_ && act == "list_findings") { chainServices_ = false; if (ok) QTimer::singleShot(0, this, [this, id] { ctx_.ssh->run(id, "list_services", this); }); }
        setBusy(false); status_->setStyleSheet(ok ? "color:#7cc08a;font-weight:600" : mismatch ? "color:#e5736b;font-weight:700" : "color:#e8b84f;font-weight:600");
        status_->setText(msg); (void)id; emit ctx_.bus->changed(); });
    connect(ctx.ssh, &SshController::started, this, [this] { setBusy(true); status_->setStyleSheet(""); status_->setText("Working…"); });
    refresh();
}
long long PermissionsPage::current() const { return target_->currentData().toLongLong(); }
void PermissionsPage::selectUser(long long id) { int i = target_->findData((qlonglong)id); if (i >= 0) target_->setCurrentIndex(i); }
void PermissionsPage::setBusy(bool b) { check_->setEnabled(!b); target_->setEnabled(!b); for (auto* tb : {find_, hist_, svc_}) tb->setEnabled(!b); }
void PermissionsPage::refresh() {
    if (ctx_.ssh->busy()) return;
    long long keep = current(); target_->blockSignals(true); target_->clear();
    for (auto& u : ctx_.org->users().all()) target_->addItem(S(u.name) + "  (" + S(u.ip) + ")", (qlonglong)u.id);
    int i = target_->findData((qlonglong)keep); target_->setCurrentIndex(i < 0 && target_->count() ? 0 : i); target_->blockSignals(false);
    long long id = current(); bool has = id != 0; check_->setEnabled(has); setup_->setEnabled(has); forget_->setEnabled(has);
    find_->setRowCount(0); hist_->setRowCount(0); fillServices(id);
    if (!has) { last_->setText("Add a PC on the Users & Groups page first."); return; }
    std::string lc = ctx_.org->lastCheck(id); last_->setText(lc.empty() ? "Not checked yet. Run the setup command on the PC, then press Check now." : "Last check: " + S(lc) + " UTC");
    int fixW = 0;
    const bool haveSvc = ctx_.org->servicesOf(id).have;          // the services table replaces the old "Service ..." rows (no duplicates)
    for (auto& f : ctx_.org->findings(id)) {
        if (haveSvc && S(f.item).startsWith("Service ")) continue;
        int r = find_->rowCount(); find_->insertRow(r);
        const QString st = f.status == "bad" ? "Risky" : f.status == "warn" ? "Warning" : "OK";
        const QColor c = f.status == "bad" ? QColor("#e5736b") : f.status == "warn" ? QColor("#e8b84f") : QColor("#7cc08a");
        auto* a = new QTableWidgetItem(S(f.item)); auto* b = new QTableWidgetItem(S(f.current)); auto* s = new QTableWidgetItem(st); s->setForeground(c);
        s->setForeground(Qt::transparent); s->setToolTip(st); find_->setItem(r, 0, a); find_->setItem(r, 1, b); find_->setItem(r, 2, s);
        { auto* pl = new QLabel(st); pl->setAlignment(Qt::AlignCenter); pl->setObjectName("statusBadge"); fitBadge(pl); const bool bad = f.status == "bad", warn = f.status == "warn"; pl->setStyleSheet(QString("background:%1;color:%2;border-radius:7px;padding:3px 10px;font-family:'Sora SemiBold';font-size:11px").arg(bad ? "rgba(255,92,108,41)" : warn ? "rgba(255,180,84,41)" : "rgba(74,222,128,38)", bad ? "#ff8794" : warn ? "#ffc277" : "#6baaea")); auto* pw = new QWidget; pw->setObjectName("wrap"); auto* pv = new QHBoxLayout(pw); pv->setContentsMargins(8, 0, 8, 0); pv->addWidget(pl); pv->addStretch(); find_->setCellWidget(r, 2, pw); } find_->setItem(r, 3, new QTableWidgetItem(f.fixAction.empty() ? "" : ""));
        if (!f.fixAction.empty()) { auto* btn = tableButton(S(f.fixLabel.empty() ? "Fix" : f.fixLabel)); fixW = qMax(fixW, btn->minimumWidth()); const QString act = S(f.fixAction), lab = S(f.fixLabel);
            connect(btn, &QPushButton::clicked, this, [this, act, lab] { fix(act, lab); }); find_->setCellWidget(r, 3, cellWrap(btn, Qt::AlignLeft | Qt::AlignVCenter)); }
    }
    for (auto& c : ctx_.org->changes(id)) {
        int r = hist_->rowCount(); hist_->insertRow(r);
        hist_->setItem(r, 0, new QTableWidgetItem(S(c.changeId) + "  " + S(c.ts))); hist_->setItem(r, 1, new QTableWidgetItem(S(c.action) + (c.rolledBack ? "  (undone)" : "")));
        hist_->setItem(r, 2, new QTableWidgetItem(S(c.previous))); hist_->setItem(r, 3, new QTableWidgetItem(S(c.now))); hist_->setItem(r, 4, new QTableWidgetItem(""));
        if (c.rolledBack) for (int k = 0; k < 4; k++) hist_->item(r, k)->setForeground(QColor("#5d6f86"));
        else { auto* btn = tableButton("Undo", 58); btn->setObjectName("undoBtn"); const QString cid = S(c.changeId); connect(btn, &QPushButton::clicked, this, [this, cid] { undo(cid); }); hist_->setCellWidget(r, 4, cellWrap(btn)); }
    }
    findSlider_->setMinWidths({200, 240, 110, qMax(120, fixW + 28)}); findSlider_->refit(); histSlider_->setMinWidths({170, 220, 170, 170, qMax(90, QFontMetrics(hist_->font()).horizontalAdvance("Undo") + 32 + 20)}); histSlider_->refit();
}
void PermissionsPage::check() { if (current()) { chainServices_ = true; ctx_.ssh->run(current(), "list_findings", this); } }          // then the services (the same button)
void PermissionsPage::fix(const QString& action, const QString& label) {
    cc::UserRow u; if (!ctx_.org->users().find(current(), u)) return;
    if (QMessageBox::question(this, "Apply fix", QString("Apply on %1 (%2):\n\n%3\n%4\n\nThe previous value is saved so you can undo this.").arg(S(u.name), S(u.ip), label, action)) != QMessageBox::Yes) return;
    ctx_.ssh->run(current(), action, this);
}
void PermissionsPage::undo(const QString& changeId) {
    cc::UserRow u; if (!ctx_.org->users().find(current(), u)) return;
    if (QMessageBox::question(this, "Undo change", QString("Undo change %1 on %2 (%3)? The previous value is put back.").arg(changeId, S(u.name), S(u.ip))) != QMessageBox::Yes) return;
    ctx_.ssh->run(current(), "rollback " + changeId, this);
}
void PermissionsPage::forget() {
    cc::UserRow u; if (!ctx_.org->users().find(current(), u)) return;
    if (QMessageBox::question(this, "Forget trusted host key", QString("Forget the pinned SSH host key of %1? You must confirm the fingerprint again at the next connection. Use this only if the PC was reinstalled on purpose.").arg(S(u.name))) != QMessageBox::Yes) return;
    ctx_.admin->forgetHostKey(current()); status_->setStyleSheet(""); status_->setText("Host key forgotten. It will be asked for again at the next check."); emit ctx_.bus->changed();
}
void PermissionsPage::showSetup() {
    cc::UserRow u; if (!ctx_.org->users().find(current(), u)) return;
    std::string pub, err; if (!ctx_.admin->publicKey(current(), pub, &err)) { QMessageBox::warning(this, "SSH key", S("Could not create the key: " + err)); return; }
    TokenDialog d(ctx_, S(u.name), QString(), QString(), current(), this); d.exec();
}

void PermissionsPage::stopUnit(const QString& unit) {
    cc::UserRow u; if (!ctx_.org->users().find(current(), u)) return; std::string act, err; if (!cc::actStopUnit(unit.toStdString(), act, &err)) { status_->setText(S(err)); return; }
    if (QMessageBox::question(this, "Stop and disable", QString("Stop %1 on %2 (%3) and disable it?\n\nIts previous state (running or not, enabled or not) is saved so you can undo this. It is written to the audit log.").arg(unit, S(u.name), S(u.ip))) != QMessageBox::Yes) return;
    ctx_.ssh->run(current(), S(act), this);
}
void PermissionsPage::fillServices(long long id) {
    svc_->setRowCount(0); auto d = ctx_.org->servicesOf(id);
    if (!d.have) { svcSummary_->setText("Not checked yet. Press Check now."); svcWhen_->setText(""); svcSlider_->refit(); return; }
    auto all = cc::parseServices(d.units, d.files); auto rows = cc::visibleServices(all, showAll_->isChecked()); auto sm = cc::summarizeServices(rows);
    svcSummary_->setText(QString("%1 service%2 running, %3 need%4 attention, %5 unknown (%6 shown)").arg(sm.running).arg(sm.running == 1 ? "" : "s").arg(sm.needAttention).arg(sm.needAttention == 1 ? "s" : "").arg(sm.unknown).arg(rows.size())); svcWhen_->setText("Last check: " + S(d.ts) + " UTC");
    for (auto& r : rows) {
        const int row = svc_->rowCount(); svc_->insertRow(row); const QString needed = S(r.needed), sev = S(r.severity);
        auto item = [&](int c, const QString& t, const QColor& col = QColor()) { auto* it = new QTableWidgetItem(t); if (col.isValid()) it->setForeground(col); svc_->setItem(row, c, it); };
        item(0, S(r.unit.substr(0, r.unit.size() - 8))); item(2, S(r.enabled)); item(3, S(r.what)); item(4, needed, needed == "Not needed, risky" ? QColor("#ff8794") : needed == "Unknown, review" ? QColor("#ffc277") : QColor("#cfe0f5"));
        item(5, sev, sev == "High" ? QColor("#ff6b6b") : sev == "Medium" ? QColor("#ffb02e") : sev == "Low" ? QColor("#7cc08a") : QColor("#8a9bb0")); item(6, S(r.fix)); svc_->setItem(row, 1, new QTableWidgetItem(""));
        { auto* pl = new QLabel(S(r.stateText)); pl->setObjectName("statusBadge"); pl->setAlignment(Qt::AlignCenter); fitBadge(pl); const QString st = S(r.stateText); const bool bad = st == "Failed", ok = st == "Running";
          pl->setStyleSheet(QString("background:%1;color:%2;border-radius:7px;padding:3px 10px;font-family:'Sora SemiBold';font-size:11px").arg(bad ? "rgba(255,92,108,41)" : ok ? "rgba(74,222,128,38)" : "rgba(120,140,170,38)", bad ? "#ff8794" : ok ? "#6baaea" : "#9fb0c8")); svc_->setCellWidget(row, 1, cellWrap(pl, Qt::AlignLeft | Qt::AlignVCenter)); }
        svc_->setItem(row, 7, new QTableWidgetItem(""));
        if (r.isProtected) { auto* n = new QLabel("Protected, never stopped"); n->setObjectName("protectedNote"); n->setWordWrap(true); n->setStyleSheet("color:#5d6f86"); svc_->setCellWidget(row, 7, cellWrap(n, Qt::AlignLeft | Qt::AlignVCenter)); }
        else if (r.needed == "Not needed, risky" || r.needed == "Optional") { auto* b = tableButton("Stop and disable"); b->setObjectName("stopUnitBtn"); b->setEnabled(r.runningNow() || r.enabled == "enabled"); const QString unit = S(r.unit); connect(b, &QPushButton::clicked, this, [this, unit] { stopUnit(unit); }); svc_->setCellWidget(row, 7, cellWrap(b, Qt::AlignLeft | Qt::AlignVCenter)); }
        else { auto* n = new QLabel(r.needed == "Unknown, review" ? "Review before changing" : "Needed, no action"); n->setObjectName("noActionNote"); n->setStyleSheet("color:#5d6f86"); svc_->setCellWidget(row, 7, cellWrap(n, Qt::AlignLeft | Qt::AlignVCenter)); }
    }
    svcSlider_->refit();
}

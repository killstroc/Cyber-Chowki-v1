#include "audit_page.h"
#include "audit_view.h"
#include "audit_demo.h"
#include "auth_service.h"
#include "password_edit.h"
#include <QCheckBox>
#include <QDialog>
#include <QFrame>
#include <QMessageBox>
#include "tamper_editor.h"
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QFontDatabase>
#include <algorithm>

static QString S(const std::string& s) { return QString::fromStdString(s); }
static void say(QLabel* l, const QString& t, bool bad) { l->setStyleSheet(bad ? "color:#ff8a80" : "color:#9be7b0"); l->setText(t); }
AuditPage::AuditPage(AppContext& ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* l = new QVBoxLayout(this); l->setContentsMargins(20, 60, 20, 20); l->setSpacing(10);
    auto* top = new QHBoxLayout; auto* t = new QLabel("Audit Log"); t->setObjectName("pageTitle"); top->addWidget(t); top->addSpacing(16);
    auto* verify = new QPushButton("Verify chain"); verify->setProperty("primary", true); top->addStretch(); count_ = new QLabel; count_->setProperty("muted", true); l->addLayout(top);
    auto* sub = new QLabel("Every action is recorded in a hash chain with a protected checkpoint. Entries can be read and checked here, never edited or deleted."); sub->setProperty("muted", true); sub->setWordWrap(true); sub->setContentsMargins(0, 4, 0, 4); l->addWidget(sub);
    { auto* vr = new QHBoxLayout; vr->setContentsMargins(0, 8, 0, 8); vr->addWidget(verify); vr->addStretch(); vr->addWidget(count_); l->addLayout(vr); }          // the preview: title, text, then the buttons row
    banner_ = new QLabel; banner_->setWordWrap(true); banner_->hide(); l->addWidget(banner_);
    auto* f = new QHBoxLayout; search_ = new QLineEdit; search_->setPlaceholderText("Search actor, action, details, hash…"); search_->setMinimumWidth(260); search_->setMaxLength(100); action_ = new QComboBox;
    from_ = new QLineEdit; from_->setPlaceholderText("From (YYYY-MM-DD)"); to_ = new QLineEdit; to_->setPlaceholderText("To (YYYY-MM-DD)"); from_->setMaximumWidth(150); from_->setMaxLength(10); to_->setMaxLength(10); to_->setMaximumWidth(150); auto* clear = new QPushButton("Clear filters"); clear->setProperty("link", true);
    f->addWidget(search_); f->addWidget(action_); f->addWidget(from_); f->addWidget(to_); f->addWidget(clear); f->addStretch(); l->addLayout(f);
    table_ = new QTableWidget(0, 7); table_->setHorizontalHeaderLabels({"#", "Time (UTC)", "Actor", "Action", "Details", "Prev hash", "Entry hash"});
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers); table_->setSelectionBehavior(QAbstractItemView::SelectRows); table_->verticalHeader()->hide(); table_->horizontalHeader()->setStretchLastSection(false); table_->setWordWrap(true); table_->setTextElideMode(Qt::ElideNone);
    table_->setShowGrid(false); table_->setAlternatingRowColors(false);          // the look comes from theme.qss (.tb: 13px, th muted, 1px var(--bd) lines)
    table_->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded); table_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);          // NEXT_TASK_26 A4: the table sits in a card; when it is wider than the card it slides inside the card, texts wrap and never end in "..."
    { auto* tc = new QFrame; tc->setObjectName("card"); auto* tl = new QVBoxLayout(tc); tl->setContentsMargins(16, 10, 16, 12); table_->setFrameShape(QFrame::NoFrame); table_->setStyleSheet("QTableWidget{background:transparent;border:none} QTableWidget::item{border-bottom:1px solid rgba(255,255,255,13);padding:6px 8px}"); tl->addWidget(table_); l->addWidget(tc, 1); }
    auto* demo = new QFrame; demo->setObjectName("card"); auto* dl = new QVBoxLayout(demo); auto* dh = new QLabel("Demo tools (shows how tampering is detected)"); dh->setStyleSheet("font-family:'Sora SemiBold';font-size:15px;color:#ffffff"); dl->addWidget(dh);
    auto* dd = new QLabel("These buttons edit one log entry on purpose, so you can watch <b>Verify chain</b> catch it, and then put the original back. Both need your password and both are recorded in the log. Real entries can never be edited or deleted from this page, and Restore only touches the entry saved by the demo."); dd->setWordWrap(true); dd->setTextFormat(Qt::RichText); dd->setProperty("muted", true); dl->addWidget(dd);
    auto* dr = new QHBoxLayout; simulate_ = new QPushButton("Simulate tampering"); restoreLog_ = new QPushButton("Restore log"); auto* fromBackup = new QPushButton("Restore from encrypted backup..."); fromBackup->setProperty("link", true);
    dr->addWidget(simulate_); dr->addWidget(restoreLog_); dr->addStretch(); dr->addWidget(fromBackup); dl->addLayout(dr); l->addWidget(demo);
    connect(simulate_, &QPushButton::clicked, this, &AuditPage::simulateTamper); connect(restoreLog_, &QPushButton::clicked, this, &AuditPage::restoreLog); connect(fromBackup, &QPushButton::clicked, this, &AuditPage::restoreFromBackupRequested);
    connect(verify, &QPushButton::clicked, this, &AuditPage::verify);
    connect(search_, &QLineEdit::textChanged, this, &AuditPage::fill); connect(action_, &QComboBox::currentIndexChanged, this, &AuditPage::fill); connect(from_, &QLineEdit::textChanged, this, &AuditPage::fill); connect(to_, &QLineEdit::textChanged, this, &AuditPage::fill);
    connect(clear, &QPushButton::clicked, this, [this] { search_->clear(); from_->clear(); to_->clear(); action_->setCurrentIndex(0); });
    connect(ctx.bus, &DataBus::changed, this, &AuditPage::refresh); refresh();
}
void AuditPage::refresh() {
    const QString keep = action_->currentData().toString(); action_->blockSignals(true); action_->clear(); action_->addItem("All actions", "");
    updateDemoButtons(); for (auto& a : cc::auditActions(ctx_.audit->all())) action_->addItem(S(a), S(a)); int i = action_->findData(keep); action_->setCurrentIndex(i < 0 ? 0 : i); action_->blockSignals(false); fill();
}
void AuditPage::fill() {
    const bool d1 = cc::validDateText(from_->text().trimmed().toStdString()), d2 = cc::validDateText(to_->text().trimmed().toStdString());
    from_->setStyleSheet(d1 ? "" : "border:1px solid #e5736b"); to_->setStyleSheet(d2 ? "" : "border:1px solid #e5736b");
    cc::AuditFilter f; f.text = search_->text().trimmed().toStdString(); f.action = action_->currentData().toString().toStdString(); if (d1) f.dateFrom = from_->text().trimmed().toStdString(); if (d2) f.dateTo = to_->text().trimmed().toStdString();
    auto all = ctx_.audit->all(); auto rows = cc::filterAudit(all, f); count_->setText(QString("%1 of %2 entries").arg(rows.size()).arg(all.size()));
    table_->setRowCount(0);
    for (auto& e : rows) {
        int r = table_->rowCount(); table_->insertRow(r); const QStringList c = {QString::number(e.id), S(e.ts), S(e.actor), S(e.action), S(e.details), S(e.prevHash).left(10) + "…", S(e.hash).left(10) + "…"};
        const bool isBad = std::find(bad_.begin(), bad_.end(), e.id) != bad_.end(), isBroken = std::find(broken_.begin(), broken_.end(), e.id) != broken_.end();
        for (int i = 0; i < c.size(); i++) { auto* it = new QTableWidgetItem(c[i]); it->setToolTip(i == 4 ? S(e.details) : i == 5 ? S(e.prevHash) : i == 6 ? S(e.hash) : QString()); if (i >= 5) { QFont mf = QFontDatabase::systemFont(QFontDatabase::FixedFont); mf.setPixelSize(11); it->setFont(mf); }
            if (isBad) { it->setForeground(QColor("#e5736b")); it->setBackground(QColor(229, 115, 107, 48)); } else if (isBroken) { it->setForeground(QColor("#e8b84f")); it->setBackground(QColor("#33280f")); } table_->setItem(r, i, it); }
    }
    fitColumns();
}
void AuditPage::verify() {
    cc::ChainReport v = cc::verifyChain(*ctx_.audit);                  // verify first, then record that it was done (the new entry is not part of this result)
    cc::VerifyBanner b = cc::describeChain(v); bad_ = v.red(); broken_.clear(); for (long long id : v.core.brokenLinks) if (std::find(bad_.begin(), bad_.end(), id) == bad_.end()) broken_.push_back(id);
    QString html = QString("<b>%1</b>").arg(S(b.headline).toHtmlEscaped()); if (!b.summary.empty()) html += "<br><b>" + S(b.summary).toHtmlEscaped() + "</b>"; html += "<br>" + S(b.detail).toHtmlEscaped();
    banner_->setText(html); banner_->setTextFormat(Qt::RichText);
    banner_->setStyleSheet(b.ok ? "background:#12301f;color:#9be7b0;border:1px solid #2c7a47;border-radius:8px;padding:10px" : "background:#3a1418;color:#ffb3ad;border:1px solid #b3392f;border-radius:8px;padding:10px"); banner_->show();
    cc::AuditDemo demo(*ctx_.auth);
    if (!b.ok && demo.numberChangeActive()) { banner_->setText(banner_->text() + "<br><i>This check is not written to the log while the demo has a number (#) changed, so that Restore log can put the log back exactly.</i>"); emit ctx_.bus->changed(); return; }
    ctx_.org->auditOnly("audit_verified", b.ok ? "Verify chain: OK, " + std::to_string(v.core.total) + " entries" : "Verify chain: FAILED. " + b.summary + " " + b.detail);
    emit ctx_.bus->changed();
}

void AuditPage::updateDemoButtons() { cc::AuditDemo d(*ctx_.auth); const bool has = d.hasBackup(); restoreLog_->setEnabled(has); restoreLog_->setToolTip(has ? "" : "Nothing to restore: no tampering has been simulated."); simulate_->setToolTip(has ? "You can edit more rows; Restore log puts back every original." : ""); }
void AuditPage::simulateTamper() {
    cc::AuditDemo demo(*ctx_.auth); auto all = ctx_.audit->all(); if (all.size() < 3) { QMessageBox::information(this, "Simulate tampering", "The log is too short for the demo. Use the Console a little first."); return; }
    // 1. the admin password first
    QString pass; { QDialog d(this); d.setWindowTitle("Simulate tampering"); d.setFixedWidth(420); auto* l = new QVBoxLayout(&d);
        auto* t = new QLabel("This demo edits real rows of the audit table so you can watch <b>Verify chain</b> catch it. Enter your admin password to continue."); t->setWordWrap(true); t->setTextFormat(Qt::RichText); l->addWidget(t);
        auto* pw = new PasswordLineEdit; pw->setMaxLength(256); pw->setPlaceholderText("Admin password"); l->addWidget(pw); auto* msg = new QLabel; msg->setWordWrap(true); l->addWidget(msg);
        auto* go = new QPushButton("Continue"); go->setProperty("primary", true); go->setDefault(true); auto* cancel = new QPushButton("Cancel"); l->addWidget(go); l->addWidget(cancel); connect(cancel, &QPushButton::clicked, &d, &QDialog::reject);
        auto tryIt = [&] { if (pw->text().isEmpty()) return; std::string err; if (!demo.authorize(pw->text().toStdString(), &err)) { say(msg, S(err), true); pw->clear(); return; } pass = pw->text(); d.accept(); };
        connect(go, &QPushButton::clicked, &d, tryIt); connect(pw, &QLineEdit::returnPressed, &d, tryIt);
        if (d.exec() != QDialog::Accepted) { emit ctx_.bus->changed(); return; } }
    // 2. the editor popup: every cell can be typed into
    TamperEditorDialog editor(all, this);
    if (editor.exec() != QDialog::Accepted) return;                                                   // Cancel: nothing was changed
    auto edits = editor.edits(); std::string err;
    if (!demo.simulateTamper(pass.toStdString(), edits, &err)) { QMessageBox::warning(this, "Simulate tampering", S(err)); emit ctx_.bus->changed(); return; }
    banner_->hide(); bad_.clear(); broken_.clear(); emit ctx_.bus->changed();                         // the old banner (if any) is stale; the admin presses Verify chain to see the detection
    QMessageBox::information(this, "Tampering simulated", QString("%1 entr%2 changed directly in the database. Now press \"Verify chain\" and watch it get caught.").arg(edits.size()).arg(edits.size() == 1 ? "y was" : "ies were"));
}
void AuditPage::restoreLog() {
    cc::AuditDemo demo(*ctx_.auth); if (!demo.hasBackup()) { updateDemoButtons(); return; }
    QDialog d(this); d.setWindowTitle("Restore log"); d.setFixedWidth(440); auto* l = new QVBoxLayout(&d);
    auto* t = new QLabel(QString("This puts back the original of every entry saved by the demo (%1), fixes changed numbers, deletes the demo backup and checks the chain again. The restore is recorded in the log.").arg(demo.backedUpIds().size())); t->setWordWrap(true); l->addWidget(t);
    l->addWidget(new QLabel("Admin password")); auto* pw = new PasswordLineEdit; pw->setMaxLength(256); l->addWidget(pw); auto* msg = new QLabel; msg->setWordWrap(true); l->addWidget(msg);
    auto* go = new QPushButton("Restore log"); go->setProperty("primary", true); auto* cancel = new QPushButton("Cancel"); l->addWidget(go); l->addWidget(cancel); connect(cancel, &QPushButton::clicked, &d, &QDialog::reject);
    connect(go, &QPushButton::clicked, &d, [&] {
        if (pw->text().isEmpty()) return; if (QMessageBox::question(&d, "Confirm", "Restore the original log entries now?", QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
        std::string err; if (!demo.restore(pw->text().toStdString(), &err)) { say(msg, S(err), true); pw->clear(); return; } d.accept(); });
    if (d.exec() != QDialog::Accepted) { emit ctx_.bus->changed(); return; }
    verify();                                                                                          // green banner: the chain is intact again
}

void AuditPage::fitColumns() {          // fixed widths from the header text and content; Details takes the rest (at least 300 px) and wraps; hashes are shown shortened on purpose (the tooltip has the whole hash)
    auto* hh = table_->horizontalHeader(); hh->setSectionResizeMode(QHeaderView::Interactive); const QFontMetrics hm(hh->font()); int others = 0;
    for (int c = 0; c < 7; c++) { if (c == 4) continue; int w = hm.horizontalAdvance(table_->horizontalHeaderItem(c)->text()) + 40; const int mins[7] = {60, 170, 110, 160, 0, 130, 130};
        for (int r = 0; r < std::min(table_->rowCount(), 300); r++) if (auto* it = table_->item(r, c)) w = std::max(w, QFontMetrics(it->font()).horizontalAdvance(it->text()) + 24);
        w = std::max(w, mins[c]); table_->setColumnWidth(c, w); others += w; }
    table_->setColumnWidth(4, std::max(300, table_->viewport()->width() - others)); table_->resizeRowsToContents();
}
void AuditPage::resizeEvent(QResizeEvent* e) { QWidget::resizeEvent(e); if (table_) fitColumns(); }

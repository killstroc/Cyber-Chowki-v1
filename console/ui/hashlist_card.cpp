#include "net_status.h"
#include "connectivity.h"
#include "hashlist_card.h"
#include "abusech.h"
#include "agent_controller.h"
#include "auth_service.h"
#include "builtin_hashlist.h"
#include "crypto_util.h"
#include "hashlist.h"
#include "org_service.h"
#include "password_edit.h"
#include <QApplication>
#include <QDialog>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrent>
static QString S(const std::string& s) { return QString::fromStdString(s); }
std::string HashListCard::demoFileText() { return "Cyber Chowki demo file: harmless text, not malware\n"; }
std::string HashListCard::demoFileSha256() { return cc::sha256Hex(demoFileText()); }
QString HashListCard::demoFileCommand() { return "printf 'Cyber Chowki demo file: harmless text, not malware\\n' > ~/Downloads/demo-malware.txt && sha256sum ~/Downloads/demo-malware.txt"; }

HashListCard::HashListCard(AppContext& ctx, QWidget* parent) : QFrame(parent), ctx_(ctx) {
    setObjectName("card"); auto* l = new QVBoxLayout(this); auto* h = new QLabel("Known-bad file list"); h->setStyleSheet("font-weight:600"); l->addWidget(h);
    auto* d = new QLabel("These are real SHA-256 fingerprints of known malware files. An Agent raises an alert only when a file with <b>exactly</b> one of these fingerprints appears on a monitored PC, so the list is only as good as what you put into it. "
                         "<b>The Console never downloads anything by itself</b>: lists change only when you press a button here. The lab never runs live malware: the demo uses the EICAR test file and a harmless \"Demo malware\" file (see the helper below). "
                         "A free list: the SHA-256 export of MalwareBazaar, or the downloads below with your own free abuse.ch Auth-Key.");
    d->setWordWrap(true); d->setTextFormat(Qt::RichText); d->setProperty("muted", true); l->addWidget(d);
    info_ = new QLabel; info_->setWordWrap(true); l->addWidget(info_);
    auto* r1 = new QHBoxLayout; auto* imp = new QPushButton("Import list from file…"), *add = new QPushButton("Add one hash…"), *man = new QPushButton("Manage list…"), *rst = new QPushButton("Reset to built-in");
    for (auto* b : {imp, add, man, rst}) r1->addWidget(b); r1->addStretch(); l->addLayout(r1);
    auto* r2 = new QHBoxLayout; tf_ = new QPushButton("Update from ThreatFox"); mb_ = new QPushButton("Download Linux malware from MalwareBazaar"); r2->addWidget(tf_); r2->addWidget(mb_); r2->addStretch(); l->addLayout(r2);
    auto* r3 = new QHBoxLayout; key_ = new PasswordLineEdit; key_->setMaxLength(128); key_->setPlaceholderText("abuse.ch Auth-Key (free, from auth.abuse.ch)"); auto* sk = new QPushButton("Save key"), *rk = new QPushButton("Remove key"); r3->addWidget(key_, 1); r3->addWidget(sk); r3->addWidget(rk); l->addLayout(r3);
    keyState_ = new QLabel; keyState_->setProperty("muted", true); keyState_->setWordWrap(true); l->addWidget(keyState_);
    auto* r4 = new QHBoxLayout; auto* push = new QPushButton("Push to all PCs now"); auto* demo = new QPushButton("Demo malware file…"); r4->addWidget(push); r4->addWidget(demo); r4->addStretch(); l->addLayout(r4);
    status_ = new QLabel; status_->setWordWrap(true); status_->setTextInteractionFlags(Qt::TextSelectableByMouse); l->addWidget(status_);
    connect(imp, &QPushButton::clicked, this, &HashListCard::importFile); connect(add, &QPushButton::clicked, this, &HashListCard::addOne); connect(man, &QPushButton::clicked, this, &HashListCard::manage); connect(rst, &QPushButton::clicked, this, &HashListCard::resetBuiltin);
    connect(tf_, &QPushButton::clicked, this, &HashListCard::downloadThreatFox); connect(mb_, &QPushButton::clicked, this, &HashListCard::downloadBazaar); connect(sk, &QPushButton::clicked, this, &HashListCard::saveKey); connect(rk, &QPushButton::clicked, this, &HashListCard::removeKey);
    connect(push, &QPushButton::clicked, this, &HashListCard::pushNow); connect(demo, &QPushButton::clicked, this, &HashListCard::demoHelper);
    if (ctx.bus) connect(ctx.bus, &DataBus::changed, this, &HashListCard::refresh); refresh();
}
void HashListCard::done(const QString& t, bool bad) { status_->setStyleSheet(bad ? "color:#e5736b" : "color:#7cc08a"); status_->setText(t); }
void HashListCard::refresh() {
    if (!ctx_.hashes) return; auto i = ctx_.hashes->info();
    info_->setText(QString("<b>%1</b> entries in the list. Last change: %2%3.").arg(i.count).arg(i.updatedAt.empty() ? QString("never") : S(i.updatedAt) + " UTC", i.lastSource.empty() ? QString() : " (" + S(i.lastSource).toHtmlEscaped() + ")")); info_->setTextFormat(Qt::RichText);
    const bool has = ctx_.auth && ctx_.auth->hasAbuseChKey(); keyState_->setText(has ? "An Auth-Key is saved (encrypted in the database; it is never shown again)." : "No Auth-Key saved. Both downloads need your own free abuse.ch Auth-Key (https://auth.abuse.ch/).");
    tf_->setEnabled(!busy_); mb_->setEnabled(!busy_);
}
void HashListCard::pushAfterChange() {
    if (!ctx_.agentCtl) return; int online = 0, cur = 0; const int n = ctx_.agentCtl->pushHashlistToAll(false, &online, &cur);
    QString base = status_->text(); for (const char* mark : {"\nSent to ", "\nNo PC is online"}) { const int i = base.indexOf(mark); if (i >= 0) base = base.left(i); }          // NEXT_TASK_26 4g: one line, never twice
    done(base + (online == 0 ? "\nNo PC is online; each Agent gets the list when it connects." : QString("\nSent to %1 of %2 online PC(s)%3; offline PCs get it when they come back.").arg(n).arg(online).arg(cur ? QString(" (%1 already had this list)").arg(cur) : QString())), false);
}
void HashListCard::importFile() {
    if (!ctx_.hashes) return; const QString path = QFileDialog::getOpenFileName(this, "Import known-bad list", QString(), "Text lists (*.txt *.csv *.list);;All files (*)"); if (path.isEmpty()) return;
    QFileInfo fi(path); if (fi.size() > (qint64)cc::kMaxImportBytes) { done("The file is larger than 20 MB, so it was not read.", true); return; }
    QFile f(path); if (!f.open(QIODevice::ReadOnly)) { done("Could not read that file.", true); return; } const std::string text = f.read(cc::kMaxImportBytes + 1).toStdString();
    auto r = cc::parseHashText(text, fi.fileName().toStdString(), "file: " + fi.fileName().toStdString());
    if (r.rejected) { done("Not imported: " + S(r.reason) + ".", true); return; }
    if (r.entries.empty()) { done(QString("Nothing to import: no valid SHA-256 line found (%1 line(s) skipped).").arg(r.skipped), true); return; }
    if (QMessageBox::question(this, "Import list", QString("Add %1 hash(es) from %2 to the list?\n%3 line(s) will be skipped as invalid, %4 duplicate(s) ignored%5.").arg(r.entries.size()).arg(fi.fileName()).arg(r.skipped).arg(r.duplicates).arg(r.overCap ? QString(", %1 over the 200000 limit dropped").arg(r.overCap) : QString()), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    auto st = ctx_.hashes->import(r.entries, "file: " + fi.fileName().toStdString());
    ctx_.org->hashListChanged("known-bad list: imported file " + fi.fileName().toStdString() + ": " + std::to_string(st.added) + " added, " + std::to_string(st.updated) + " relabelled, " + std::to_string(st.unchanged) + " unchanged, " + std::to_string(r.skipped) + " lines skipped, " + std::to_string(r.duplicates) + " duplicates, " + std::to_string(st.overCap + r.overCap) + " over the limit; list now " + std::to_string(st.total) + " entries");
    done(QString("Imported: %1 added, %2 relabelled, %3 already there. Skipped %4 invalid line(s), %5 duplicate(s).").arg(st.added).arg(st.updated).arg(st.unchanged).arg(r.skipped).arg(r.duplicates), false); pushAfterChange(); emit ctx_.bus->changed();
}
void HashListCard::addOne() {
    if (!ctx_.hashes) return; QDialog d(this); d.setWindowTitle("Add one hash"); d.setFixedWidth(560); auto* l = new QVBoxLayout(&d);
    l->addWidget(new QLabel("SHA-256 of the file (64 characters, digits 0-9 and letters a-f). On a PC: sha256sum FILE")); auto* hash = new QLineEdit; hash->setMaxLength(80); hash->setPlaceholderText("64 hex characters"); l->addWidget(hash);
    l->addWidget(new QLabel("Label (shown in the alert)")); auto* label = new QLineEdit; label->setMaxLength(60); label->setText("Manual entry"); l->addWidget(label); auto* msg = new QLabel; msg->setWordWrap(true); l->addWidget(msg);
    auto* ok = new QPushButton("Add"); ok->setProperty("primary", true); auto* cancel = new QPushButton("Cancel"); l->addWidget(ok); l->addWidget(cancel); connect(cancel, &QPushButton::clicked, &d, &QDialog::reject);
    connect(ok, &QPushButton::clicked, &d, [&] { std::string e; if (!ctx_.hashes->add(hash->text().toStdString(), label->text().toStdString(), "added by hand", &e)) { msg->setStyleSheet("color:#e5736b"); msg->setText(S(e)); return; } d.accept(); });
    if (d.exec() != QDialog::Accepted) return;
    ctx_.org->hashListChanged("known-bad list: one hash added by hand (" + hash->text().trimmed().toLower().toStdString() + ", label \"" + cc::sanitizeLabel(label->text().toStdString(), "known-bad list") + "\"); list now " + std::to_string(ctx_.hashes->count()) + " entries");
    done("Added.", false); pushAfterChange(); emit ctx_.bus->changed();
}
void HashListCard::manage() {
    if (!ctx_.hashes) return; QDialog d(this); d.setWindowTitle("Known-bad list"); d.resize(900, 520); auto* l = new QVBoxLayout(&d); auto* filter = new QLineEdit; filter->setPlaceholderText("Search by hash start or label (shows at most 500)"); filter->setMaxLength(80); l->addWidget(filter);
    auto* t = new QTableWidget(0, 3); t->setHorizontalHeaderLabels({"SHA-256", "Label", "Source"}); t->setEditTriggers(QAbstractItemView::NoEditTriggers); t->setSelectionBehavior(QAbstractItemView::SelectRows); t->verticalHeader()->hide(); t->horizontalHeader()->setStretchLastSection(true); l->addWidget(t, 1);
    auto* rm = new QPushButton("Remove selected entry"); rm->setProperty("danger", true); auto* close = new QPushButton("Close"); auto* row = new QHBoxLayout; row->addWidget(rm); row->addStretch(); row->addWidget(close); l->addLayout(row);
    auto fill = [&] { t->setRowCount(0); for (auto& e : ctx_.hashes->search(filter->text().toStdString(), 500)) { int r = t->rowCount(); t->insertRow(r); t->setItem(r, 0, new QTableWidgetItem(S(e.sha256))); t->setItem(r, 1, new QTableWidgetItem(S(e.label))); t->setItem(r, 2, new QTableWidgetItem(S(e.source))); } t->resizeColumnToContents(0); };
    fill(); connect(filter, &QLineEdit::textChanged, &d, fill); connect(close, &QPushButton::clicked, &d, &QDialog::accept);
    connect(rm, &QPushButton::clicked, &d, [&] { int r = t->currentRow(); if (r < 0) return; const std::string h = t->item(r, 0)->text().toStdString(), lab = t->item(r, 1)->text().toStdString();
        if (QMessageBox::question(&d, "Remove entry", "Remove this hash from the list?\n" + S(h) + "\n" + S(lab), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
        if (ctx_.hashes->remove(h)) { ctx_.org->hashListChanged("known-bad list: one hash removed (" + h + ", label \"" + lab + "\"); list now " + std::to_string(ctx_.hashes->count()) + " entries"); fill(); } });
    d.exec(); pushAfterChange(); emit ctx_.bus->changed();
}
void HashListCard::resetBuiltin() {
    if (!ctx_.hashes) return; if (QMessageBox::question(this, "Reset to built-in", "Remove EVERY entry (including the ones you imported or downloaded) and load only the built-in list (the EICAR test file)?", QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    auto st = ctx_.hashes->resetToBuiltin(cc::builtinHashlistText()); ctx_.org->hashListChanged("known-bad list reset to the built-in list (" + std::to_string(st.total) + " entries)"); done(QString("Reset: the list now has %1 built-in entr%2.").arg(st.total).arg(st.total == 1 ? "y" : "ies"), false); pushAfterChange(); emit ctx_.bus->changed();
}
void HashListCard::saveKey() {
    std::string e; if (!ctx_.auth->setAbuseChKey(key_->text().toStdString(), &e)) { done(S(e), true); return; } key_->clear(); done("Auth-Key saved. It is stored encrypted and will not be shown again.", false); refresh();
}
void HashListCard::removeKey() { if (ctx_.auth->clearAbuseChKey()) done("Auth-Key removed.", false); refresh(); }
void HashListCard::downloadThreatFox() { download(false); }
void HashListCard::downloadBazaar() { download(true); }
void HashListCard::download(bool bazaar) {
    if (!ctx_.hashes || busy_) return;
    if (ctx_.net && !ctx_.net->online()) { done(cc::offlineLine(), true); return; }          // no long timeout: say it plainly (importing a local file still works offline)
    const std::string key = ctx_.auth->abuseChKey();
    if (key.empty()) { done("Save your free abuse.ch Auth-Key first (https://auth.abuse.ch/). Since 21 October 2026 abuse.ch no longer offers open downloads.", true); return; }
    const QString service = bazaar ? "MalwareBazaar" : "ThreatFox";
    if (QMessageBox::question(this, "Download", bazaar ? "Ask MalwareBazaar (abuse.ch) for the most recent Linux (ELF) malware samples, at most 1000, and add their SHA-256 fingerprints to the list?\nOnly fingerprints are downloaded, never the files themselves."
                                                    : "Ask ThreatFox (abuse.ch) for indicators of the last 7 days and add the SHA-256 fingerprints of Linux (elf.*) malware families to the list?\nWindows, Android and other families are left out.", QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    busy_ = true; refresh(); done("Downloading from " + service + "… (the window stays usable; at most 30 seconds)", false);
    const cc::HttpRequest req = bazaar ? cc::malwareBazaarRequest(key) : cc::threatFoxRequest(key, 7); const std::string src = bazaar ? "MalwareBazaar (abuse.ch)" : "ThreatFox (abuse.ch)";
    auto* w = new QFutureWatcher<cc::HttpResult>(this);
    connect(w, &QFutureWatcher<cc::HttpResult>::finished, this, [this, w, bazaar, service, src] {
        cc::HttpResult res = w->result(); w->deleteLater(); busy_ = false;                                       // back on the interface thread: the database is touched here
        if (!res.ok || res.status != 200) { ctx_.org->hashListChanged("known-bad list: download from " + src + " failed: " + cc::describeFetchFailure(res, src)); done(S(cc::describeFetchFailure(res, service.toStdString())), true); refresh(); return; }
        cc::ParseResult pr = bazaar ? cc::parseMalwareBazaar(res.body, src) : cc::parseThreatFox(res.body, src);
        if (pr.rejected) { done(service + ": " + S(pr.reason) + ".", true); refresh(); return; }
        if (pr.entries.empty()) { done(service + " answered, but no Linux malware fingerprints were in the answer.", true); refresh(); return; }
        auto st = ctx_.hashes->import(pr.entries, src);
        ctx_.org->hashListChanged("known-bad list: downloaded from " + src + " (admin pressed the button): " + std::to_string(st.added) + " added, " + std::to_string(st.updated) + " relabelled, " + std::to_string(st.unchanged) + " unchanged, " + std::to_string(pr.skipped) + " skipped; list now " + std::to_string(st.total) + " entries");
        done(QString("%1: %2 new Linux malware fingerprint(s) added, %3 relabelled, %4 already known.").arg(service).arg(st.added).arg(st.updated).arg(st.unchanged), false); pushAfterChange(); emit ctx_.bus->changed(); });
    w->setFuture(QtConcurrent::run([req] { return cc::httpFetch(req); }));
}
void HashListCard::pushNow() {
    if (!ctx_.agentCtl) return; int online = 0; const int n = ctx_.agentCtl->pushHashlistToAll(true, &online);
    done(online == 0 ? "No PC is online. Each Agent gets the list when it connects." : QString("The list was sent to %1 of %2 online PC(s). Offline PCs get it when they come back.").arg(n).arg(online), false);
    ctx_.org->hashListChanged("known-bad list pushed to " + std::to_string(n) + " of " + std::to_string(online) + " online PC(s) (admin pressed 'Push to all PCs now')");
}
void HashListCard::demoHelper() {
    if (!ctx_.hashes) return; QDialog d(this); d.setWindowTitle("Demo malware file"); d.setMinimumWidth(720); auto* l = new QVBoxLayout(&d);
    auto* t = new QLabel("For the demo you do not need real malware. Write a <b>harmless text file</b> on the user PC and add its fingerprint to the list as \"Demo malware\":<br><br>"
                         "1. On the user PC run this one line (it writes the file into Downloads and prints its SHA-256):"); t->setWordWrap(true); t->setTextFormat(Qt::RichText); l->addWidget(t);
    auto* cmd = new QLineEdit(demoFileCommand()); cmd->setReadOnly(true); cmd->setCursorPosition(0); l->addWidget(cmd);
    auto* t2 = new QLabel("2. The file always has this SHA-256 (it is computed from the text above, so it should match what the PC prints):"); t2->setWordWrap(true); l->addWidget(t2);
    auto* hv = new QLineEdit(S(demoFileSha256())); hv->setReadOnly(true); l->addWidget(hv);
    auto* t3 = new QLabel("3. Press the button. The Agents get the list; when the file is on a PC (or appears in Downloads) the alert reads <b>Hash match: known-bad list (Demo malware)</b>."); t3->setWordWrap(true); t3->setTextFormat(Qt::RichText); l->addWidget(t3);
    auto* add = new QPushButton("Add this hash as \"Demo malware\""); add->setProperty("primary", true); auto* close = new QPushButton("Close"); l->addWidget(add); l->addWidget(close); connect(close, &QPushButton::clicked, &d, &QDialog::reject);
    connect(add, &QPushButton::clicked, &d, [&] { std::string e; if (!ctx_.hashes->add(demoFileSha256(), "Demo malware", "demo helper", &e)) { QMessageBox::warning(&d, "Demo malware", S(e)); return; } d.accept(); });
    if (d.exec() != QDialog::Accepted) return;
    ctx_.org->hashListChanged("known-bad list: demo hash added (" + demoFileSha256() + ", label \"Demo malware\"); list now " + std::to_string(ctx_.hashes->count()) + " entries"); done("Added \"Demo malware\".", false); pushAfterChange(); emit ctx_.bus->changed();
}

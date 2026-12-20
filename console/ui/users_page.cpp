#include "users_page.h"
#include "widgets.h"
#include "pc_admin.h"
#include "connect_pc_dialog.h"
#include "acl_model.h"
#include <QComboBox>
#include <QLineEdit>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QScrollArea>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QClipboard>
#include <QGuiApplication>
#include <QStyle>
#include <QPainter>
#include <QMouseEvent>
#include <functional>
#include "flow_layout.h"

static void repolish(QWidget* w) { w->style()->unpolish(w); w->style()->polish(w); }

// ---------------------------------------------------------------- add / edit dialog
UserDialog::UserDialog(AppContext& ctx, long long editId, QWidget* parent) : QDialog(parent), ctx_(ctx), id_(editId) {
    setWindowTitle(editId ? "Edit user" : "Add user"); setFixedWidth(420);
    auto* l = new QVBoxLayout(this); l->setContentsMargins(24, 20, 24, 18);
    auto* h = new QLabel(editId ? "Edit user" : "Add user"); h->setProperty("h1", true); l->addWidget(h);
    l->addWidget(new QLabel("Name")); name_ = new QLineEdit; name_->setMaxLength(60); l->addWidget(name_);
    l->addWidget(new QLabel("IP address (private network only)")); ip_ = new QLineEdit; ip_->setMaxLength(15); ip_->setPlaceholderText("192.168.100.20"); l->addWidget(ip_);
    l->addWidget(new QLabel("Group")); group_ = new QComboBox; group_->setEditable(true); group_->lineEdit()->setMaxLength(40);
    for (const auto& g : ctx.org->users().groups()) group_->addItem(QString::fromStdString(g));
    l->addWidget(group_);
    l->addWidget(new QLabel("Account name on this user's PC (used for folder access)")); pcUser_ = new QLineEdit; pcUser_->setMaxLength(32); l->addWidget(pcUser_);
    msg_ = new QLabel; msg_->setWordWrap(true); msg_->setProperty("bad", true); l->addWidget(msg_);
    auto* row = new QHBoxLayout; row->addStretch(); auto* cancel = new QPushButton("Cancel"); ok_ = new QPushButton(editId ? "Save" : "Add user"); ok_->setProperty("primary", true); ok_->setDefault(true);
    row->addWidget(cancel); row->addWidget(ok_); l->addLayout(row);
    if (editId) { cc::UserRow u; if (ctx.org->users().find(editId, u)) { name_->setText(QString::fromStdString(u.name)); ip_->setText(QString::fromStdString(u.ip)); group_->setCurrentText(QString::fromStdString(u.group)); pcUser_->setText(QString::fromStdString(u.pcUser)); } }
    else group_->setCurrentText("IT");
    connect(name_, &QLineEdit::textChanged, this, &UserDialog::check); connect(ip_, &QLineEdit::textChanged, this, &UserDialog::check);
    connect(group_, &QComboBox::editTextChanged, this, &UserDialog::check); connect(pcUser_, &QLineEdit::textChanged, this, &UserDialog::check);
    connect(cancel, &QPushButton::clicked, this, &QDialog::reject); connect(ok_, &QPushButton::clicked, this, &QDialog::accept);   // Enter saves, Esc closes
    check();
}
QString UserDialog::name() const { return name_->text().trimmed(); }
QString UserDialog::ip() const { return ip_->text().trimmed(); }
QString UserDialog::group() const { return group_->currentText().trimmed(); }
QString UserDialog::pcUser() const { return pcUser_->text().trimmed(); }
void UserDialog::check() {
    bool started = !name().isEmpty() || !ip().isEmpty();
    std::string e = ctx_.org->users().validate(name().toStdString(), ip().toStdString(), group().toStdString(), id_, id_ == 0);
    pcUser_->setPlaceholderText(QString("default: %1").arg(QString::fromStdString(cc::defaultPcUser(name().toStdString())).isEmpty() ? QString("(none, type one)") : QString::fromStdString(cc::defaultPcUser(name().toStdString()))));
    if (e.empty() && !pcUser().isEmpty() && !cc::validPcUser(pcUser().toStdString())) e = "The PC account must be a Linux account name: lower-case letters, digits, _ and -, starting with a letter or _.";
    msg_->setText(started ? QString::fromStdString(e) : QString()); ok_->setEnabled(e.empty());
}

// ---------------------------------------------------------------- enrollment token
TokenDialog::TokenDialog(AppContext& ctx, const QString& userName, const QString& token, const QString& expires, long long userId, QWidget* parent) : QDialog(parent) {
    setWindowTitle("Enrollment token"); setMinimumWidth(800);
    auto* l = new QVBoxLayout(this); l->setContentsMargins(24, 20, 24, 18);
    auto* h = new QLabel(QString("Enroll %1").arg(userName.toHtmlEscaped())); h->setProperty("h1", true); l->addWidget(h);
    std::string pub, kerr; const bool haveKey = ctx.admin && ctx.admin->publicKey(userId, pub, &kerr);
    auto* n = new QLabel(token.isEmpty() ? "Run this on the user PC (as root) to allow the Console to check and fix it over SSH. The PC gets its own key; the private half stays encrypted in the Console database."
                                         : "The PC is <b>Pending</b>. The one-time token is shown <b>only now</b> (it is stored hashed), is valid for 15 minutes and works once. "
                                           "When the setup script on the PC finishes, the Agent enrolls with this token and the PC turns Online. The SSH key below lets the Console check and fix this PC.");
    n->setWordWrap(true); n->setProperty("muted", true); l->addWidget(n);
    QString cmd = QString("sudo ./setup-user-pc.sh --console %1:%2").arg(consoleAddress()).arg(ctx.agentPort);
    if (!token.isEmpty()) cmd += QString(" --token %1 --cert-fingerprint %2").arg(token, QString::fromStdString(ctx.cert.fingerprint));
    cmd += haveKey ? QString(" --ssh-pubkey \"%1\"").arg(QString::fromStdString(pub)) : QString(" --ssh-pubkey \"<key could not be created>\"");
    auto row = [&](const QString& title, const QString& value) { l->addWidget(new QLabel(title)); auto* e = new QLineEdit(value); e->setReadOnly(true); e->setCursorPosition(0); l->addWidget(e); };
    if (!token.isEmpty()) { row("One-time token", token); row("Console certificate fingerprint (SHA-256)", QString::fromStdString(ctx.cert.fingerprint)); row("Expires (UTC)", expires); }
    row("This PC's SSH public key (the private key never leaves the Console)", haveKey ? QString::fromStdString(pub) : QString("error: ") + QString::fromStdString(kerr));
    l->addWidget(new QLabel("Setup command, to run on the user PC from the folder that contains setup-user-pc.sh and cyberchowki-helper (SPEC 7.3)")); auto* c = new QPlainTextEdit(cmd); c->setReadOnly(true); c->setFixedHeight(110); l->addWidget(c);
    auto* row2 = new QHBoxLayout; auto* copy = new QPushButton("Copy command"); auto* close = new QPushButton("Close"); close->setProperty("primary", true);
    row2->addWidget(copy); row2->addStretch(); row2->addWidget(close); l->addLayout(row2);
    connect(copy, &QPushButton::clicked, this, [cmd] { QGuiApplication::clipboard()->setText(cmd); });
    connect(close, &QPushButton::clicked, this, &QDialog::accept);
}

// ---------------------------------------------------------------- page
// The preview's "green glass" panel (.ug): head, filters, group sections with a responsive card grid (.ugg: auto-fill, min 250 px, gap 12).
namespace {
class RiskBar : public QWidget {              // .ugb: 6 px, radius 3, track rgba(255,255,255,.08)
public:
    RiskBar(int pct, const QColor& c, QWidget* p = nullptr) : QWidget(p), pct_(pct), c_(c) { setFixedHeight(6); }
protected:
    void paintEvent(QPaintEvent*) override { QPainter p(this); p.setRenderHint(QPainter::Antialiasing); p.setPen(Qt::NoPen); p.setBrush(QColor(255, 255, 255, 20)); p.drawRoundedRect(rect(), 3, 3); p.setBrush(c_); p.drawRoundedRect(QRectF(0, 0, width() * qBound(0, pct_, 100) / 100.0, height()), 3, 3); }
private: int pct_; QColor c_;
};
class CardGrid : public QWidget {             // columns = how many 250 px cards fit; they share the width equally
public:
    explicit CardGrid(QWidget* p = nullptr) : QWidget(p) { setObjectName("wrap"); g_ = new QGridLayout(this); g_->setContentsMargins(0, 0, 0, 0); g_->setSpacing(12); }
    void add(QWidget* w) { items_ << w; place(); }
protected:
    void resizeEvent(QResizeEvent* e) override { QWidget::resizeEvent(e); const int c = qMax(1, (width() + 12) / (250 + 12)); if (c != cols_) place(); }
private:
    void place() { cols_ = qMax(1, (qMax(width(), 262) + 12) / (250 + 12)); for (auto* w : items_) g_->removeWidget(w); for (int i = 0; i < items_.size(); i++) g_->addWidget(items_[i], i / cols_, i % cols_); for (int c = 0; c < 8; c++) g_->setColumnStretch(c, c < cols_ ? 1 : 0); }
    QGridLayout* g_; QList<QWidget*> items_; int cols_ = 0;
};
class ClickCard : public QFrame {             // the whole card opens Edit (the preview: "click a card to edit"); buttons inside take their own clicks
public:
    std::function<void()> onClick; explicit ClickCard(QWidget* p = nullptr) : QFrame(p) { setCursor(Qt::PointingHandCursor); }
protected: void mouseReleaseEvent(QMouseEvent* e) override { QFrame::mouseReleaseEvent(e); if (e->button() == Qt::LeftButton && rect().contains(e->pos()) && onClick) onClick(); }
};
static QLabel* chipLabel(const QString& t, QWidget* parent = nullptr) { auto* l = new QLabel(t, parent); l->setStyleSheet("border:1px solid rgba(255,255,255,26);background:rgba(255,255,255,9);border-radius:9px;padding:5px 10px;font-size:12px;color:#c2cfe4"); return l; }
}
UsersPage::UsersPage(AppContext& ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    setStyleSheet("QFrame#ugPanel{background:qradialgradient(cx:0.25,cy:0,radius:1.3,fx:0.25,fy:0,stop:0 #0a1120,stop:0.62 #070d0f,stop:1 #05090a);border:1px solid #1c263b;border-radius:22px}"
        "QFrame#ugCard{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 rgba(75,130,231,18),stop:1 rgba(255,255,255,4));border:1px solid rgba(109,143,202,41);border-radius:16px} QFrame#ugCard:hover{border:1px solid rgba(230,201,122,140)}"
        "QFrame#ugCard[iso=\"true\"]{border:1px dashed rgba(255,107,122,115)} QFrame#ugCard QLabel{background:transparent}"
        "QPushButton#ugi{width:28px;height:28px;padding:0;border-radius:8px;border:1px solid rgba(255,255,255,26);background:rgba(255,255,255,10);color:#9eb4d9;font-size:13px} QPushButton#ugi:hover{background:rgba(255,255,255,26)}"
        "QPushButton#ugp{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #4b82e7,stop:1 #274c92);color:#030e21;border:0;border-radius:10px;padding:8px 16px;font-family:'Sora SemiBold'} QPushButton#ugp:hover{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #6395f0,stop:1 #3560a8)}"
        "QPushButton#ugLink{border:1px solid rgba(255,255,255,26);background:rgba(255,255,255,9);border-radius:9px;padding:5px 10px;font-size:12px;color:#c2cfe4} QPushButton#ugLink:hover{border-color:rgba(108,158,223,178);background:rgba(66,130,218,36);color:#fff}");
    auto* outer = new QVBoxLayout(this); outer->setContentsMargins(0, 0, 0, 0);
    auto* panel = new QFrame; panel->setObjectName("ugPanel"); outer->addWidget(panel); auto* l = new QVBoxLayout(panel); l->setContentsMargins(18, 18, 18, 18); l->setSpacing(0);
    auto* top = new QHBoxLayout; auto* tl = new QVBoxLayout; tl->setSpacing(2);
    auto* t = new QLabel("Users & Groups"); t->setObjectName("pageTitle"); t->setStyleSheet("background:transparent;color:#fff;font-family:'Sora';font-weight:bold;font-size:20px"); tl->addWidget(t);
    count_ = new QLabel; count_->setStyleSheet("color:#7e92b4;background:transparent"); tl->addWidget(count_); top->addLayout(tl); top->addStretch();
    auto* add = new QPushButton(QString::fromUtf8("\xEF\xBC\x8B Add user")); add->setObjectName("ugp"); add->setProperty("primary", true); add->setCursor(Qt::PointingHandCursor); top->addWidget(add, 0, Qt::AlignTop); l->addLayout(top);
    auto* f = new QHBoxLayout; f->setSpacing(8); f->setContentsMargins(0, 14, 0, 0); fGroup_ = new QComboBox; fStatus_ = new QComboBox; fLevel_ = new QComboBox;
    fStatus_->addItems({"Any status", "Pending", "Online", "Offline", "Isolated"}); fLevel_->addItems({"Any risk level", "High", "Medium", "Low"});
    auto* clear = new QPushButton("Clear filters"); clear->setProperty("link", true); clear->setCursor(Qt::PointingHandCursor);
    f->addWidget(fGroup_); f->addWidget(fStatus_); f->addWidget(fLevel_); f->addWidget(clear); f->addStretch(); l->addLayout(f);
    auto* host = new QWidget; host->setObjectName("wrap"); body_ = new QVBoxLayout(host); body_->setContentsMargins(0, 6, 0, 0); body_->setSpacing(0); l->addWidget(host, 1);          // the whole page scrolls
    connect(add, &QPushButton::clicked, this, &UsersPage::addUser);
    for (auto* c : {fGroup_, fStatus_, fLevel_}) connect(c, &QComboBox::currentIndexChanged, this, &UsersPage::refresh);
    connect(clear, &QPushButton::clicked, this, [this] { fGroup_->setCurrentIndex(0); fStatus_->setCurrentIndex(0); fLevel_->setCurrentIndex(0); });
    connect(ctx.bus, &DataBus::changed, this, &UsersPage::refresh);
    refresh();
}
void UsersPage::refresh() {
    auto users = ctx_.org->users().all(); auto risk = ctx_.org->risk();
    QString g0 = fGroup_->currentIndex() > 0 ? fGroup_->currentText() : QString();
    fGroup_->blockSignals(true); fGroup_->clear(); fGroup_->addItem("All groups"); for (const auto& g : ctx_.org->users().groups()) fGroup_->addItem(QString::fromStdString(g));
    int gi = fGroup_->findText(g0); fGroup_->setCurrentIndex(gi < 0 ? 0 : gi); fGroup_->blockSignals(false);
    count_->setText(QString("%1/%2 users · %3 groups · click a card to edit").arg(users.size()).arg(ctx_.org->users().maxUsers()).arg(ctx_.org->users().groups().size()));
    while (auto* it = body_->takeAt(0)) { if (auto* w = it->widget()) w->deleteLater(); delete it; }
    std::map<long long, const cc::UserRisk*> rk; for (auto& u : risk.users) rk[u.userId] = &u;
    QString fg = fGroup_->currentIndex() > 0 ? fGroup_->currentText() : QString(), fs = fStatus_->currentIndex() > 0 ? fStatus_->currentText() : QString(), fl = fLevel_->currentIndex() > 0 ? fLevel_->currentText() : QString();
    std::map<QString, QList<cc::UserRow>> byGroup; int shown = 0;
    for (auto& u : users) {
        auto* r = rk[u.id]; QString lvl = r ? QString::fromStdString(r->risk.level) : "Low";
        if (!fg.isEmpty() && QString::fromStdString(u.group) != fg) continue; if (!fs.isEmpty() && QString::fromStdString(u.displayStatus()) != fs) continue; if (!fl.isEmpty() && lvl != fl) continue;
        byGroup[QString::fromStdString(u.group)].append(u); shown++;
    }
    if (!shown) { auto* e = new QLabel(users.empty() ? "No users yet. Press “Add user” to register a PC." : "No users match these filters."); e->setObjectName("empty"); e->setStyleSheet("color:#7e92b4;background:transparent;padding-top:20px"); body_->addWidget(e); body_->addStretch(); return; }
    static const char* PAL[5][2] = {{"#4b82e7", "#274c92"}, {"#e6c97a", "#b58a3c"}, {"#a78bfa", "#6d4fd6"}, {"#ff9a9a", "#d6525c"}, {"#7cc6ff", "#3d82c9"}};
    for (auto& kv : byGroup) {
        auto* box = new QWidget; box->setObjectName("wrap"); auto* bl = new QVBoxLayout(box); bl->setContentsMargins(0, 20, 0, 0); bl->setSpacing(10);
        double avg = risk.groupAvg.count(kv.first.toStdString()) ? risk.groupAvg[kv.first.toStdString()] : 0;
        auto* gh = new QHBoxLayout; gh->setSpacing(10); auto* gn = new QLabel(kv.first); gn->setStyleSheet("font-family:'Sora SemiBold';font-size:14px;color:#eaf0fa;background:transparent"); gh->addWidget(gn);
        auto* gc = new QLabel(QString::number(kv.second.size())); gc->setStyleSheet("background:rgba(75,130,231,31);color:#8db0eb;border-radius:7px;padding:1px 9px;font-size:12px"); gh->addWidget(gc); gh->addStretch();
        auto* ga = new QLabel(QString("avg risk %1").arg(avg, 0, 'f', avg == int(avg) ? 0 : 1)); ga->setToolTip(QString("%1 PC(s), average risk %2").arg(kv.second.size()).arg(avg, 0, 'f', 1)); ga->setStyleSheet("color:#7e92b4;font-size:12px;background:transparent"); gh->addWidget(ga); bl->addLayout(gh);
        auto* grid = new CardGrid;
        for (auto& u : kv.second) {
            auto* r = rk[u.id]; const int sc = r ? r->risk.score : 0; const QString lvl = r ? QString::fromStdString(r->risk.level) : "Low"; const char lv = lvl == "High" ? 'H' : lvl == "Medium" ? 'M' : 'L';
            const QColor col = lv == 'H' ? QColor("#ff6b7a") : lv == 'M' ? QColor("#ffb454") : QColor("#4ade80");
            auto* card = new ClickCard; card->setObjectName("ugCard"); card->setProperty("iso", u.isolated); card->setMinimumWidth(250); auto* cl = new QVBoxLayout(card); cl->setContentsMargins(14, 14, 14, 14); cl->setSpacing(0);
            auto* hd = new QHBoxLayout; hd->setSpacing(12);
            QString ini; for (const QString& w : QString::fromStdString(u.name).trimmed().split(' ', Qt::SkipEmptyParts).mid(0, 2)) ini += w.left(1).toUpper(); if (ini.isEmpty()) ini = "?";
            auto* av = new QLabel(ini); av->setFixedSize(46, 46); av->setAlignment(Qt::AlignCenter); const auto* pal = PAL[(u.id - 1) % 5];
            av->setStyleSheet(QString("background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 %1,stop:1 %2);border-radius:23px;color:#050f21;font-weight:bold;font-size:15px").arg(pal[0], pal[1])); hd->addWidget(av);
            auto* nm = new QVBoxLayout; nm->setSpacing(0); auto* n1 = new QLabel(QString::fromStdString(u.name)); n1->setStyleSheet("color:#fff;font-family:'Sora SemiBold'"); auto* n2 = new QLabel(QString::fromStdString(u.ip) + (u.site.empty() ? "" : "  ·  " + QString::fromStdString(u.site))); n2->setStyleSheet("color:#7e92b4;font-family:monospace;font-size:11.5px"); nm->addWidget(n1); nm->addWidget(n2); hd->addLayout(nm, 1);
            auto* e = new QPushButton(QString::fromUtf8("\xE2\x9C\x8E")), *rm = new QPushButton(QString::fromUtf8("\xF0\x9F\x97\x91")); e->setObjectName("ugi"); rm->setObjectName("ugi"); e->setToolTip("Edit user"); rm->setToolTip("Remove user"); e->setFixedSize(28, 28); rm->setFixedSize(28, 28);
            hd->addWidget(e, 0, Qt::AlignTop); hd->addWidget(rm, 0, Qt::AlignTop); cl->addLayout(hd);
            if (ctx_.org->olderInstall(u.id)) { auto* ol = new QLabel(QString::fromUtf8(cc::kOlderInstallText)); ol->setObjectName("olderInstall"); ol->setWordWrap(true); ol->setStyleSheet("color:#e8b84f;margin-top:8px"); cl->addWidget(ol); }     // the PC still has the install from before the rename
            cl->addSpacing(13); cl->addWidget(new RiskBar(sc, col)); cl->addSpacing(6);
            auto* mr = new QHBoxLayout; auto* m1 = new QLabel(QString("Risk %1/100").arg(sc)); m1->setStyleSheet("font-size:12px;color:#9eb4d9"); mr->addWidget(m1); mr->addStretch();
            const char* bg[3] = {"rgba(255,92,108,41)", "rgba(255,180,84,41)", "rgba(74,222,128,38)"}; const char* fgc[3] = {"#ff8794", "#ffc277", "#6baaea"}; const int ix = lv == 'H' ? 0 : lv == 'M' ? 1 : 2;
            auto* m2 = new QLabel(lvl); m2->setStyleSheet(QString("background:%1;color:%2;border-radius:7px;padding:3px 10px;font-family:'Sora SemiBold';font-size:11px").arg(bg[ix], fgc[ix])); m2->setObjectName("statusBadge"); fitBadge(m2); mr->addWidget(m2); cl->addLayout(mr); cl->addSpacing(10);
            auto* chips = new QWidget; chips->setObjectName("wrap"); auto* fl2 = new FlowLayout(chips, 6, 6);
            const QString st = QString::fromStdString(u.displayStatus()); const QColor dc = u.isolated ? QColor("#ff6b7a") : u.status == "online" ? QColor("#4ade80") : u.status == "offline" ? QColor("#e8b84f") : QColor("#748599");
            fl2->addWidget(chipLabel(QString("<span style='color:%1'>●</span>&nbsp; %2").arg(dc.name(), st.toHtmlEscaped())));
            const int np = r ? r->openPorts : 0, na = r ? r->alerts : 0;
            auto* pc = new QPushButton(QString::fromUtf8("\xF0\x9F\x94\x93 %1 port%2").arg(np).arg(np == 1 ? "" : "s")); pc->setObjectName("ugLink"); pc->setToolTip("Open Network Scan for this user"); pc->setCursor(Qt::PointingHandCursor); fl2->addWidget(pc);
            fl2->addWidget(chipLabel(QString::fromUtf8("\xF0\x9F\xA6\xA0 %1 alert%2").arg(na).arg(na == 1 ? "" : "s")));
            auto* rc = new QPushButton("Reconnect"), *tk = new QPushButton("New token"); for (auto* b : {rc, tk}) { b->setObjectName("ugLink"); b->setCursor(Qt::PointingHandCursor); fl2->addWidget(b); }
            rc->setToolTip("Shows one short command to type on the PC. Use it when the PC is Pending or Offline, or after you reset the PC or the Console: the PC takes a new identity from this Console.");
            cl->addWidget(chips);
            const long long id = u.id; card->onClick = [this, id] { editUser(id); }; connect(e, &QPushButton::clicked, this, [this, id] { editUser(id); }); connect(rc, &QPushButton::clicked, this, [this, id] { reconnect(id); }); connect(tk, &QPushButton::clicked, this, [this, id] { newToken(id); }); connect(rm, &QPushButton::clicked, this, [this, id] { removeUser(id); });
            connect(pc, &QPushButton::clicked, this, [this, id] { emit ctx_.bus->openScan(id); });
            grid->add(card);
        }
        bl->addWidget(grid); body_->addWidget(box);
    }
    body_->addStretch();
}
void UsersPage::addUser() {
    UserDialog d(ctx_, 0, this); if (d.exec() != QDialog::Accepted) return;
    // step 2: the one-command flow (the PC is registered as Pending and gets a one-time code); "Advanced" falls back to the old manual token dialog
    auto st = ctx_.enroll->begin(d.name().toStdString(), d.ip().toStdString(), d.group().toStdString(), d.pcUser().toStdString(), consoleAddress().toStdString());
    if (!st.ok) { QMessageBox::warning(this, "Cannot add user", QString::fromStdString(st.error)); return; }
    emit ctx_.bus->changed();
    ConnectPcDialog cd(ctx_, st, d.name(), this); cd.exec(); emit ctx_.bus->changed();
    if (cd.manualRequested()) { auto t = ctx_.org->newToken(cd.userId()); emit ctx_.bus->changed(); TokenDialog td(ctx_, d.name(), QString::fromStdString(t.token), QString::fromStdString(t.expiresAt), cd.userId(), this); td.exec(); }
}
void UsersPage::editUser(long long id) {
    UserDialog d(ctx_, id, this); if (d.exec() != QDialog::Accepted) return;
    std::string e; if (!ctx_.org->editUser(id, d.name().toStdString(), d.ip().toStdString(), d.group().toStdString(), &e)) { QMessageBox::warning(this, "Cannot save", QString::fromStdString(e)); return; }
    { cc::UserRow cur; if (ctx_.org->users().find(id, cur) && cur.pcUser != d.pcUser().toStdString()) { std::string pe; if (!ctx_.org->setPcUser(id, d.pcUser().toStdString(), &pe)) QMessageBox::warning(this, "PC account", QString::fromStdString(pe)); } }
    emit ctx_.bus->changed();
}
void UsersPage::removeUser(long long id) {
    cc::UserRow u; if (!ctx_.org->users().find(id, u)) return;
    if (QMessageBox::warning(this, "Remove user", QString("Remove %1 (%2)?\nAll its ports, findings, alerts, tokens and changes are deleted. This cannot be undone.").arg(QString::fromStdString(u.name), QString::fromStdString(u.ip)),
                             QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    std::string e; if (!ctx_.org->removeUser(id, &e)) { QMessageBox::warning(this, "Cannot remove", QString::fromStdString(e)); return; }
    emit ctx_.bus->changed();
}
void UsersPage::reconnect(long long id) {
    cc::UserRow u; if (!ctx_.org->users().find(id, u)) return;
    auto st = ctx_.enroll->beginForExisting(id, consoleAddress().toStdString());
    if (!st.ok) { QMessageBox::warning(this, "Cannot reconnect", QString::fromStdString(st.error)); return; }
    emit ctx_.bus->changed(); const QString name = QString::fromStdString(u.name);
    ConnectPcDialog cd(ctx_, st, name, this); cd.exec(); emit ctx_.bus->changed();
    if (cd.manualRequested()) { auto t = ctx_.org->newToken(id); emit ctx_.bus->changed(); TokenDialog td(ctx_, name, QString::fromStdString(t.token), QString::fromStdString(t.expiresAt), id, this); td.exec(); }
}
void UsersPage::newToken(long long id) {
    cc::UserRow u; if (!ctx_.org->users().find(id, u)) return;
    if (QMessageBox::question(this, "New enrollment token", QString("Create a new token for %1? Any older unused token stops working.").arg(QString::fromStdString(u.name))) != QMessageBox::Yes) return;
    auto t = ctx_.org->newToken(id); emit ctx_.bus->changed();
    TokenDialog d(ctx_, QString::fromStdString(u.name), QString::fromStdString(t.token), QString::fromStdString(t.expiresAt), id, this); d.exec();
}

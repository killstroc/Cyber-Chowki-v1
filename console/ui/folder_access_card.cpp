#include "folder_access_card.h"
#include "table_slider.h"
#include "acl_model.h"
#include "auth_service.h"
#include "ssh_controller.h"
#include <QCheckBox>
#include <QColor>
#include <QSignalBlocker>
#include <set>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>
static QString S(const std::string& s) { return QString::fromStdString(s); }
static const char* kTable = "QTableWidget,QTreeWidget{background:#0a0f15;border:1px solid #141e2a;gridline-color:#141e2a} QHeaderView::section{background:#0f161f;color:#748599;border:none;padding:4px} QTreeWidget::item:selected{background:#16263d}";
enum { RolePath = Qt::UserRole + 1, RoleType, RoleLoaded, RoleDepth };

FolderAccessCard::FolderAccessCard(AppContext& ctx, QWidget* parent) : QFrame(parent), ctx_(ctx) {
    // NEXT_TASK_27: two separate cards (access, and the changes made) with 24 px between them; this widget itself is only the holder
    auto* outer = new QVBoxLayout(this); outer->setContentsMargins(0, 0, 0, 0); outer->setSpacing(24);
    auto* mainCard = new QFrame; mainCard->setObjectName("card"); auto* l = new QVBoxLayout(mainCard); l->setContentsMargins(16, 16, 16, 16); l->setSpacing(12); outer->addWidget(mainCard);
    auto* histCard = new QFrame; histCard->setObjectName("card"); auto* hl = new QVBoxLayout(histCard); hl->setContentsMargins(16, 16, 16, 16); hl->setSpacing(12); outer->addWidget(histCard);
    auto* h = new QLabel("Folder and file access"); h->setStyleSheet("font-family:'Sora SemiBold';font-size:15px;color:#ffffff"); l->addWidget(h);
    auto* sub = new QLabel("Choose what a group may do inside the managed shared folder of its PCs. The Console only reads the folder tree; nothing changes until you press Apply, and every change can be undone."); sub->setProperty("muted", true); sub->setWordWrap(true); l->addWidget(sub);
    auto* row = new QHBoxLayout; group_ = new QComboBox; group_->setMinimumWidth(120); pc_ = new QComboBox; pc_->setMinimumWidth(200); row->addWidget(new QLabel("Group")); row->addWidget(group_); row->addWidget(new QLabel("PC")); row->addWidget(pc_, 1); l->addLayout(row);
    roots_ = new QLabel; roots_->setProperty("muted", true); roots_->setWordWrap(true); l->addWidget(roots_);
    tree_ = new QTreeWidget; tree_->setHeaderLabels({"Managed folders (from the PC, read only)"}); tree_->setStyleSheet(kTable); tree_->setMinimumHeight(150); l->addWidget(tree_, 2);
    pathLabel_ = new QLabel("Select a folder or file above."); pathLabel_->setWordWrap(true); pathLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse); l->addWidget(pathLabel_);
    auto* fr = new QHBoxLayout; r_ = new QCheckBox("Read"); w_ = new QCheckBox("Write"); x_ = new QCheckBox("Execute (enter folders)"); recursive_ = new QCheckBox("Apply to everything inside");
    for (auto* c : {r_, w_, x_}) fr->addWidget(c); fr->addStretch(); l->addLayout(fr); l->addWidget(recursive_);
    preview_ = new QLabel; preview_->setWordWrap(true); preview_->setStyleSheet("background:#0f1a2b;border:1px solid #1c3150;border-radius:8px;padding:8px;color:#cfe0f5"); l->addWidget(preview_);
    auto* ar = new QHBoxLayout; apply_ = new QPushButton("Apply"); apply_->setProperty("primary", true); apply_->setEnabled(false); ar->addWidget(apply_); status_ = new QLabel; status_->setWordWrap(true); ar->addWidget(status_, 1); l->addLayout(ar);
    auto* h2 = new QLabel("Current access to the selected item"); h2->setStyleSheet("font-weight:600"); l->addWidget(h2);
    access_ = new QTableWidget(0, 2); access_->setHorizontalHeaderLabels({"Who", "Access"}); access_->setEditTriggers(QAbstractItemView::NoEditTriggers); access_->verticalHeader()->hide(); access_->setStyleSheet(kTable); accessSlider_ = new TableSlider(access_); accessSlider_->setMinWidths({240, 280}); accessSlider_->setWrapColumns({0, 1}); accessSlider_->setStretchColumns({0, 1}); accessSlider_->setMinHeight(34 * 5 + 44); l->addWidget(accessSlider_);          // NEXT_TASK_26 4d: room for 5 rows
    auto* h3 = new QLabel("Folder access changes made from this Console"); h3->setStyleSheet("font-weight:600"); hl->addWidget(h3);
    hist_ = new QTableWidget(0, 6); hist_->setHorizontalHeaderLabels({"Change", "PC", "What", "Previous", "Now", "Undo"}); hist_->setEditTriggers(QAbstractItemView::NoEditTriggers); hist_->verticalHeader()->hide(); hist_->setStyleSheet(kTable); histSlider_ = new TableSlider(hist_); histSlider_->setMinWidths({170, 150, 260, 170, 170, 110}); histSlider_->setWrapColumns({2, 3, 4}); histSlider_->setStretchColumns({2, 3, 4}); histSlider_->setMaxHeight(420); hl->addWidget(histSlider_);
    retry_ = new QTimer(this); retry_->setSingleShot(true); connect(retry_, &QTimer::timeout, this, &FolderAccessCard::pump);
    connect(group_, &QComboBox::currentIndexChanged, this, [this] { if (updating_) return; fillPcs(); loadRoots(); fillHistory(); updatePreview(); });
    connect(pc_, &QComboBox::currentIndexChanged, this, [this] { if (updating_) return; loadRoots(); fillHistory(); });
    connect(tree_, &QTreeWidget::itemExpanded, this, &FolderAccessCard::expandItem); connect(tree_, &QTreeWidget::itemSelectionChanged, this, &FolderAccessCard::selectItem);
    for (auto* c : {r_, w_, x_, recursive_}) connect(c, &QCheckBox::toggled, this, &FolderAccessCard::updatePreview);
    connect(apply_, &QPushButton::clicked, this, &FolderAccessCard::apply);
    connect(ctx.ssh, &SshController::replied, this, &FolderAccessCard::onReplied); connect(ctx.ssh, &SshController::finished, this, &FolderAccessCard::onFinished);
    connect(ctx.bus, &DataBus::changed, this, [this] { if (!busy_ && queue_.isEmpty()) refresh(); });
    refresh();
}
long long FolderAccessCard::browsePc() const { long long id = pc_->currentData().toLongLong(); if (id) return id; auto v = targetPcs(); return v.empty() ? 0 : v.front(); }
std::vector<long long> FolderAccessCard::targetPcs() const {
    std::vector<long long> v; const std::string g = group_->currentText().toStdString(); long long sel = pc_->currentData().toLongLong();
    for (auto& u : ctx_.org->users().all()) if (u.group == g && (sel == 0 || u.id == sel)) v.push_back(u.id); return v;
}
void FolderAccessCard::setStatus(const QString& t, bool bad) { status_->setStyleSheet(bad ? "color:#e5736b" : "color:#7cc08a"); status_->setText(t); }
void FolderAccessCard::fillPcs() {
    const long long keepPc = pc_->currentData().toLongLong(); const std::string g = group_->currentText().toStdString(); updating_ = true; pc_->clear();
    int n = 0; for (auto& u : ctx_.org->users().all()) if (u.group == g) n++;
    pc_->addItem(QString("All PCs in this group (%1)").arg(n), (qlonglong)0); for (auto& u : ctx_.org->users().all()) if (u.group == g) pc_->addItem(S(u.name) + "  (" + S(u.ip) + ")", (qlonglong)u.id);
    int pi = pc_->findData((qlonglong)keepPc); pc_->setCurrentIndex(pi < 0 ? 0 : pi); updating_ = false;
}
void FolderAccessCard::refresh() {
    updating_ = true; const QString keepG = group_->currentText(); group_->clear();
    std::set<std::string> groups; for (auto& u : ctx_.org->users().all()) groups.insert(u.group); for (auto& g : groups) group_->addItem(S(g));
    int gi = group_->findText(keepG); group_->setCurrentIndex(gi < 0 && group_->count() ? 0 : gi); updating_ = false;
    fillPcs();
    int n = 0; for (auto& u : ctx_.org->users().all()) if (u.group == group_->currentText().toStdString()) n++;
    std::string roots; for (auto& r : cc::managedRoots(ctx_.auth ? ctx_.auth->extraAclRoots() : std::vector<std::string>{})) roots += (roots.empty() ? "" : ", ") + r;
    roots_->setText("Managed folders: " + S(roots) + ". Extra folders are added in Settings and on each PC (setup-user-pc.sh --acl-root).");
    if (n == 0) { tree_->clear(); items_.clear(); path_.clear(); pathLabel_->setText(group_->count() ? "No PCs in this group yet." : "Add PCs on the Users & Groups page first."); access_->setRowCount(0); }
    else if (tree_->topLevelItemCount() == 0) loadRoots();
    fillHistory(); updatePreview();
}
void FolderAccessCard::loadRoots() {
    tree_->clear(); items_.clear(); path_.clear(); pathType_.clear(); access_->setRowCount(0); pathLabel_->setText(browsePc() ? "Select a folder or file above." : "No PCs in this group yet.");
    if (!browsePc()) { updatePreview(); return; }
    for (auto& r : cc::managedRoots(ctx_.auth ? ctx_.auth->extraAclRoots() : std::vector<std::string>{})) {
        auto* it = new QTreeWidgetItem(tree_, QStringList(S(r))); it->setData(0, RolePath, S(r)); it->setData(0, RoleType, "dir"); it->setData(0, RoleLoaded, false); it->setData(0, RoleDepth, 0); it->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator); items_.insert(S(r), it);
    }
    updatePreview();
}
void FolderAccessCard::expandItem(QTreeWidgetItem* it) {
    if (it->data(0, RoleLoaded).toBool() || it->data(0, RoleType).toString() != "dir") return; it->setData(0, RoleLoaded, true);
    std::string act, err; const QString path = it->data(0, RolePath).toString(); auto roots = cc::managedRoots(ctx_.auth->extraAclRoots());
    if (!cc::listDirAction(path.toStdString(), roots, act, &err)) { setStatus(S(err), true); return; }
    qDeleteAll(it->takeChildren()); auto* wait = new QTreeWidgetItem(it, QStringList("loading…")); wait->setFlags(Qt::NoItemFlags);
    enqueue({Job::List, browsePc(), S(act), path, ""});
}
void FolderAccessCard::selectItem() {
    auto sel = tree_->selectedItems(); if (sel.isEmpty()) return; auto* it = sel.front(); if (!it->flags().testFlag(Qt::ItemIsSelectable)) return;
    stickyError_ = false;                                                                   // the admin picked something: an old error message is no longer needed
    path_ = it->data(0, RolePath).toString(); pathType_ = it->data(0, RoleType).toString(); pathLabel_->setText("Selected: " + path_ + (pathType_ == "dir" ? "  (folder)" : "  (file)")); recursive_->setEnabled(pathType_ == "dir"); if (pathType_ != "dir") recursive_->setChecked(false);
    std::string act, err; if (!cc::aclGetAction(path_.toStdString(), cc::managedRoots(ctx_.auth->extraAclRoots()), act, &err)) { setStatus(S(err), true); return; }
    access_->setRowCount(0); enqueue({Job::Get, browsePc(), S(act), path_, ""}); updatePreview();
}
QString FolderAccessCard::previewText() const {
    if (path_.isEmpty() || group_->currentText().isEmpty()) return "Select a group and a folder or file to see what would change.";
    cc::AclFlags f; f.r = r_->isChecked(); f.w = w_->isChecked(); f.x = x_->isChecked();
    QString t = S(cc::aclPreviewText(group_->currentText().toStdString(), f, path_.toStdString(), recursive_->isChecked()));
    const size_t n = targetPcs().size(); t += n > 1 ? QString("\nOn %1 PCs of this group. Everyone else gets no access.").arg(n) : QString("\nOn 1 PC. Everyone else gets no access.");
    if (pathType_ == "file" && (f.r || f.w)) t += "\nTo reach this file the group also needs Execute (enter folders) on the folders above it.";          // NEXT_TASK_26 4e: Read on a file alone gives "Permission denied"
    return t;
}
bool FolderAccessCard::applyEnabled() const { return apply_->isEnabled(); }
void FolderAccessCard::updatePreview() {
    preview_->setText(previewText()); const bool ok = !path_.isEmpty() && !targetPcs().empty() && !busy_ && queue_.isEmpty() && !ctx_.ssh->busy(); apply_->setEnabled(ok);
}
void FolderAccessCard::enqueue(const Job& j) { if (!j.userId) { setStatus("No PC to ask.", true); return; } queue_.enqueue(j); pump(); }
void FolderAccessCard::pump() {
    if (busy_ || queue_.isEmpty()) return;
    if (ctx_.ssh->busy()) { if (++retries_ > 40) { queue_.clear(); retries_ = 0; setStatus("Another SSH action did not finish; try again.", true); return; } retry_->start(500); return; }
    retries_ = 0; inflight_ = queue_.dequeue(); busy_ = true; apply_->setEnabled(false);
    if (inflight_.kind == Job::List || inflight_.kind == Job::Get) { if (!stickyError_) setStatus("Reading from the PC…", false); } else setStatus("Working…", false);
    if (runner_) runner_(inflight_.userId, inflight_.action); else ctx_.ssh->run(inflight_.userId, inflight_.action, this);       // may answer synchronously when the action is refused
}
void FolderAccessCard::onReplied(long long userId, const QString& action, const QString& raw, bool) { if (busy_ && userId == inflight_.userId && action == inflight_.action) lastRaw_ = raw; }
void FolderAccessCard::onFinished(long long userId, const QString& action, bool ok, const QString& msg) {
    if (!busy_ || userId != inflight_.userId || action != inflight_.action) return;           // not ours (another card or page)
    const Job job = inflight_; busy_ = false; const QString raw = lastRaw_; lastRaw_.clear();
    if (job.kind == Job::List) {
        auto* parent = items_.value(job.path); if (parent) qDeleteAll(parent->takeChildren());
        cc::DirListing d = ok ? cc::parseListDir(raw.toStdString()) : cc::DirListing();
        if (!ok || !d.ok) { if (parent) { parent->setData(0, RoleLoaded, false); auto* e = new QTreeWidgetItem(parent, QStringList(ok ? S(d.error) : msg)); e->setFlags(Qt::NoItemFlags); e->setForeground(0, QColor("#e5736b")); } setStatus(ok ? S(d.error) : msg, true); }
        else { fillChildren(job.path, d); setStatus(d.truncated ? "Only the first entries are shown (the folder is large)." : "", d.truncated); }
    } else if (job.kind == Job::Get) {
        cc::AclInfo i = ok ? cc::parseAclGet(raw.toStdString()) : cc::AclInfo(); if (!ok || !i.ok) setStatus(ok ? S(i.error) : msg, true); else { lastInfo_ = i; fillAccess(i); setStatus("", false); }
    } else {                                                                                   // Set or Undo: a real change, summarised per PC
        applySummary_ << (job.pcName.isEmpty() ? QString() : job.pcName + ": ") + msg; if (applyLeft_ > 0) applyLeft_--;
        if (!ok) { setStatus(applySummary_.join("\n"), true); stickyError_ = true; }
        else if (applyLeft_ <= 0 && !stickyError_) setStatus(applySummary_.join("\n"), false);
        if (applyLeft_ <= 0) { applySummary_.clear(); emit ctx_.bus->changed(); if (!stickyError_ && !path_.isEmpty()) selectItem(); }                  // after a failure the item is not re-read, so the message stays
    }
    fillHistory(); updatePreview(); pump();
}
void FolderAccessCard::fillChildren(const QString& path, const cc::DirListing& d) {
    auto* parent = items_.value(path); if (!parent) return; const int depth = parent->data(0, RoleDepth).toInt() + 1;
    for (auto& e : d.entries) {
        const QString p = path + "/" + S(e.name); auto* it = new QTreeWidgetItem(parent, QStringList(S(e.name) + (e.type == "dir" ? "/" : e.type == "link" ? "  (link, not followed)" : e.type == "file" ? QString("   %1 B").arg(e.size) : "")));
        it->setData(0, RolePath, p); it->setData(0, RoleType, S(e.type)); it->setData(0, RoleLoaded, false); it->setData(0, RoleDepth, depth); items_.insert(p, it);
        if (e.type == "link" || e.type == "other") { it->setFlags(Qt::ItemIsEnabled); it->setForeground(0, QColor("#5d6f86")); }           // shown, never selectable (the helper refuses symlinks)
        else if (e.type == "dir" && depth < 4) it->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);                                   // depth cap: deeper folders are not expanded here
    }
    if (d.entries.empty()) { auto* e = new QTreeWidgetItem(parent, QStringList("(empty)")); e->setFlags(Qt::NoItemFlags); }
    if (d.skipped) { auto* e = new QTreeWidgetItem(parent, QStringList(QString("%1 item(s) with unusual names are not shown").arg(d.skipped))); e->setFlags(Qt::NoItemFlags); }
}
void FolderAccessCard::fillAccess(const cc::AclInfo& i) {
    access_->setRowCount(0); auto add = [&](const QString& who, const QString& what, bool hi = false) { int r = access_->rowCount(); access_->insertRow(r); access_->setItem(r, 0, new QTableWidgetItem(who)); access_->setItem(r, 1, new QTableWidgetItem(what)); if (hi) for (int c = 0; c < 2; c++) access_->item(r, c)->setBackground(QColor("#16263d")); };
    auto human = [](const QString& rwx) { if (rwx == "---") return QString("no access"); QStringList p; if (rwx[0] == 'r') p << "read"; if (rwx[1] == 'w') p << "write"; if (rwx[2] == 'x') p << "execute"; return p.join(" + "); };
    const std::string myGroup = cc::linuxGroupFor(group_->currentText().toStdString());
    for (auto& e : i.entries) {
        if (e.isDefault) continue; QString who;
        if (e.kind == "user") who = e.name.empty() ? "Owner (" + S(i.owner) + ")" : "User " + S(e.name); else if (e.kind == "group") who = e.name.empty() ? "Owning group (" + S(i.group) + ")" : "Group " + S(e.name); else if (e.kind == "other") who = "Everyone else"; else who = "Mask (upper limit)";
        add(who, human(S(e.perms)) + (i.method == "stat" ? "  [no ACL tool on the PC: group bits only]" : ""), e.kind == "group" && e.name == myGroup);
    }
    accessSlider_->refit();
    // show the selected group's current flags in the checkboxes, so the admin starts from what is there
    cc::AclFlags f; QString cur; for (auto& e : i.entries) if (e.kind == "group" && e.name == myGroup && !e.isDefault) cur = S(e.perms);
    if (cur.isEmpty() && !myGroup.empty() && i.method == "stat") { /* group bits only: nothing to preselect */ }
    if (!cur.isEmpty() && cc::AclFlags::parse(cur.toStdString(), f)) { QSignalBlocker b1(r_), b2(w_), b3(x_); r_->setChecked(f.r); w_->setChecked(f.w); x_->setChecked(f.x); }
    else { QSignalBlocker b1(r_), b2(w_), b3(x_); r_->setChecked(false); w_->setChecked(false); x_->setChecked(false); }
    updatePreview();
}
void FolderAccessCard::fillHistory() {
    hist_->setRowCount(0); std::string g = group_->currentText().toStdString();
    for (auto& u : ctx_.org->users().all()) {
        if (u.group != g || (pc_->currentData().toLongLong() && u.id != pc_->currentData().toLongLong())) continue;
        for (auto& c : ctx_.org->aclChanges(u.id)) {
            int r = hist_->rowCount(); hist_->insertRow(r); QString what = S(c.action); what.replace("acl-set ", "");
            hist_->setItem(r, 0, new QTableWidgetItem(S(c.changeId) + "  " + S(c.ts))); hist_->setItem(r, 1, new QTableWidgetItem(S(u.name))); hist_->setItem(r, 2, new QTableWidgetItem(what + (c.rolledBack ? "  (undone)" : "")));
            hist_->setItem(r, 3, new QTableWidgetItem(S(c.previous))); hist_->setItem(r, 4, new QTableWidgetItem(S(c.now))); hist_->setItem(r, 5, new QTableWidgetItem(""));
            if (c.rolledBack) for (int k = 0; k < 5; k++) hist_->item(r, k)->setForeground(QColor("#5d6f86"));
            else { auto* b = tableButton("Undo", 58); b->setObjectName("undoBtn"); const QString cid = S(c.changeId), pcn = S(u.name); const long long uid = u.id; connect(b, &QPushButton::clicked, this, [this, pcn, uid, cid] { undo(pcn, uid, cid); }); hist_->setCellWidget(r, 5, cellWrap(b)); }
        }
    }
    histSlider_->refit();
}
void FolderAccessCard::apply() {
    cc::AclFlags f; f.r = r_->isChecked(); f.w = w_->isChecked(); f.x = x_->isChecked(); const std::string g = group_->currentText().toStdString(); auto roots = cc::managedRoots(ctx_.auth->extraAclRoots());
    std::vector<std::string> skipped; std::vector<cc::UserRow> pcs; for (long long id : targetPcs()) { cc::UserRow u; if (ctx_.org->users().find(id, u)) pcs.push_back(u); }
    auto plan = cc::planAclForGroup(pcs, g, path_.toStdString(), f, recursive_->isChecked(), roots, &skipped);
    if (plan.empty()) { setStatus(skipped.empty() ? "Nothing to do." : S(skipped.front()), true); return; }
    // NEXT_TASK_26 4e: the ACL already has exactly these rights (as last read from the PC): run nothing and record nothing
    if (!recursive_->isChecked() && pcs.size() == 1 && lastInfo_.ok && lastInfo_.path == path_.toStdString()) { const std::string lg = cc::linuxGroupFor(g); std::string cur; for (auto& e : lastInfo_.entries) if (e.kind == "group" && e.name == lg && !e.isDefault) cur = e.perms;
        const std::string want = std::string(f.r ? "r" : "-") + (f.w ? "w" : "-") + (f.x ? "x" : "-"); if ((cur.empty() ? std::string("---") : cur) == want && (!cur.empty() || want == "---")) { setStatus("Nothing to change: this group already has this access.", false); return; } }
    QString names; for (auto& p : plan) names += (names.isEmpty() ? "" : ", ") + S(p.pcName);
    QString msg = previewText() + "\n\nPCs: " + names + (skipped.empty() ? "" : "\nSkipped: " + S(skipped.front()));
    if (f.r == false && f.w == false && f.x == false) msg += "\n\nThis removes all access for the group on this path.";
    msg += "\n\nThe previous permissions are saved so you can undo this. It is written to the audit log and listed in the session report.";
    if (QMessageBox::question(this, "Apply folder access", msg, QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    stickyError_ = false; applySummary_.clear(); applyLeft_ = (int)plan.size(); for (auto& p : plan) queue_.enqueue({Job::Set, p.userId, S(p.action), path_, S(p.pcName)}); pump();
}
void FolderAccessCard::undo(const QString& pcName, long long userId, const QString& changeId) {
    std::string act, err; if (!cc::aclUndoAction(changeId.toStdString(), act, &err)) { setStatus(S(err), true); return; }
    if (QMessageBox::question(this, "Undo folder access change", QString("Undo change %1 on %2? The saved previous permissions are put back.").arg(changeId, pcName), QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    stickyError_ = false; applySummary_.clear(); applyLeft_ = 1; queue_.enqueue({Job::Undo, userId, S(act), "", pcName}); pump();
}
QString FolderAccessCard::statusText() const { return status_->text(); }

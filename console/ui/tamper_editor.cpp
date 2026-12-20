#include "tamper_editor.h"
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
static QString S(const std::string& s) { return QString::fromStdString(s); }
static const QColor kEditedBg("#4a3a12"), kEditedFg("#ffd97a");
TamperEditorDialog::TamperEditorDialog(const std::vector<cc::AuditEntry>& rows, QWidget* parent) : QDialog(parent), orig_(rows) {
    setWindowTitle("Simulate tampering"); resize(1100, 620); auto* l = new QVBoxLayout(this);
    auto* t = new QLabel("You are acting like an attacker with access to the database file. <b>Every cell can be edited</b>: double-click a cell and type. Edited cells turn yellow. "
                         "<b>Apply changes</b> saves the original rows first and then writes your typed values straight into the log (the hash chain and the protected checkpoint are not touched), so that <b>Verify chain</b> can catch it. <b>Restore log</b> puts everything back.");
    t->setWordWrap(true); t->setTextFormat(Qt::RichText); l->addWidget(t);
    table_ = new QTableWidget((int)rows.size(), 6); table_->setHorizontalHeaderLabels({"#", "Time (UTC)", "Actor", "Action", "Details", "Hash"}); table_->verticalHeader()->hide();
    table_->setSelectionBehavior(QAbstractItemView::SelectItems); table_->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed | QAbstractItemView::AnyKeyPressed); table_->horizontalHeader()->setStretchLastSection(false); table_->setWordWrap(false);
    table_->setStyleSheet("QTableWidget{background:#0a0f15;border:1px solid #141e2a;gridline-color:#141e2a} QTableWidget::item:selected{background:#16263d} QHeaderView::section{background:#0f161f;color:#748599;border:none;padding:4px}");
    for (int r = 0; r < (int)rows.size(); r++) { const auto& e = rows[r]; const QString c[6] = {QString::number(e.id), S(e.ts), S(e.actor), S(e.action), S(e.details), S(e.hash)}; for (int i = 0; i < 6; i++) table_->setItem(r, i, new QTableWidgetItem(c[i])); }
    table_->resizeColumnsToContents(); table_->setColumnWidth(4, std::min(table_->columnWidth(4), 420)); table_->setColumnWidth(5, std::min(table_->columnWidth(5), 300)); l->addWidget(table_, 1);
    msg_ = new QLabel; msg_->setWordWrap(true); l->addWidget(msg_);
    auto* row = new QHBoxLayout; row->addStretch(); cancel_ = new QPushButton("Cancel"); apply_ = new QPushButton("Apply changes"); apply_->setProperty("danger", true); row->addWidget(cancel_); row->addWidget(apply_); l->addLayout(row);
    loading_ = false; connect(table_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* it) { if (!loading_) markChanged(it); });
    connect(apply_, &QPushButton::clicked, this, &TamperEditorDialog::apply); connect(cancel_, &QPushButton::clicked, this, &QDialog::reject);
}
void TamperEditorDialog::markChanged(QTableWidgetItem* it) {
    const auto& o = orig_[it->row()]; const QString orig[6] = {QString::number(o.id), S(o.ts), S(o.actor), S(o.action), S(o.details), S(o.hash)};
    const bool changed = it->text() != orig[it->column()]; it->setBackground(changed ? QBrush(kEditedBg) : QBrush()); it->setForeground(changed ? QBrush(kEditedFg) : QBrush());
    msg_->setText(changedRows() ? QString("%1 row(s) edited.").arg(changedRows()) : QString());
}
int TamperEditorDialog::changedRows() const {
    int n = 0; for (int r = 0; r < table_->rowCount(); r++) { const auto& o = orig_[r]; const QString orig[6] = {QString::number(o.id), S(o.ts), S(o.actor), S(o.action), S(o.details), S(o.hash)}; for (int i = 0; i < 6; i++) if (table_->item(r, i)->text() != orig[i]) { n++; break; } } return n;
}
std::vector<cc::AuditEdit> TamperEditorDialog::edits(QString* error) const {
    std::vector<cc::AuditEdit> out;
    for (int r = 0; r < table_->rowCount(); r++) {
        const auto& o = orig_[r]; cc::AuditEdit e; e.originalId = o.id; e.values = o;
        bool ok = false; const long long id = table_->item(r, 0)->text().trimmed().toLongLong(&ok);
        if (!ok || id < 1) { if (error) *error = QString("Row %1: the number (#) must be a positive whole number.").arg(o.id); return {}; }
        e.values.id = id; e.values.ts = table_->item(r, 1)->text().toStdString(); e.values.actor = table_->item(r, 2)->text().toStdString(); e.values.action = table_->item(r, 3)->text().toStdString();
        e.values.details = table_->item(r, 4)->text().toStdString(); e.values.hash = table_->item(r, 5)->text().toStdString();
        if (e.values.id != o.id || e.values.ts != o.ts || e.values.actor != o.actor || e.values.action != o.action || e.values.details != o.details || e.values.hash != o.hash) out.push_back(e);
    }
    return out;
}
void TamperEditorDialog::apply() {
    QString err; auto e = edits(&err); if (!err.isEmpty()) { msg_->setStyleSheet("color:#ff8a80"); msg_->setText(err); return; }
    if (e.empty()) { msg_->setStyleSheet("color:#e8b84f"); msg_->setText("Nothing was changed yet. Double-click a cell and type, then press Apply changes."); return; }
    accept();
}

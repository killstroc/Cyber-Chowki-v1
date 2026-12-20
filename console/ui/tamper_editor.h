#pragma once
// "Simulate tampering" popup: the audit table with every cell editable, like an attacker with access to the database file.
// The dialog only collects what was typed; the demo core writes it (and saves the originals first).
#include "audit_demo.h"
#include <QDialog>
#include <vector>
class QTableWidget; class QLabel; class QPushButton; class QTableWidgetItem;
class TamperEditorDialog : public QDialog {
    Q_OBJECT
public:
    explicit TamperEditorDialog(const std::vector<cc::AuditEntry>& rows, QWidget* parent = nullptr);
    // Only rows that were changed. If a number (#) is not a positive whole number, returns an empty list and sets *error.
    std::vector<cc::AuditEdit> edits(QString* error = nullptr) const;
    QTableWidget* table() const { return table_; }
    int changedRows() const;
public slots:
    void apply();                      // "Apply changes": accepts only when there is something to apply
private:
    void markChanged(QTableWidgetItem* it);
    std::vector<cc::AuditEntry> orig_; QTableWidget* table_; QLabel* msg_; QPushButton *apply_, *cancel_; bool loading_ = true;
};

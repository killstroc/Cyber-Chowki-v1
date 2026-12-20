#pragma once
// Permissions page: SSH check of a PC, risky settings with one-click fixes, change history with Undo. UI only.
#include "app_context.h"
#include <QWidget>
class FolderAccessCard; class QComboBox; class QLabel; class QPushButton; class QVBoxLayout; class QTableWidget;
class PermissionsPage : public QWidget {
    Q_OBJECT
public:
    explicit PermissionsPage(AppContext& ctx, QWidget* parent = nullptr);
    void selectUser(long long id);
public slots:
    void refresh();
private:
    long long current() const; void check(); void fix(const QString& action, const QString& label); void undo(const QString& changeId);
    void showSetup(); void forget(); void setBusy(bool b);
    AppContext& ctx_; QComboBox* target_; QPushButton *check_, *setup_, *forget_; QLabel *status_, *last_; QTableWidget *find_, *hist_; class TableSlider *findSlider_ = nullptr, *histSlider_ = nullptr, *svcSlider_ = nullptr; QTableWidget* svc_ = nullptr; QLabel *svcSummary_ = nullptr, *svcWhen_ = nullptr; class QCheckBox* showAll_ = nullptr; bool chainServices_ = false; void fillServices(long long id); void stopUnit(const QString& unit); FolderAccessCard* folder_ = nullptr;
};

#pragma once
// "Folder and file access" card of the Permissions page (NEXT_TASK_6B step 5). UI only: names, actions, preview and parsing are in acl_model / acl_reply (tested);
// every SSH action goes through SshController -> PcAdmin (validation, audit, report). Browsing is read-only; only Apply and Undo change anything on a PC.
#include "app_context.h"
#include "acl_reply.h"
#include <QFrame>
#include <QHash>
#include <QQueue>
#include <functional>
class QComboBox; class QCheckBox; class QLabel; class QPushButton; class QTableWidget; class QTreeWidget; class QTreeWidgetItem; class QTimer;
class FolderAccessCard : public QFrame {
    Q_OBJECT
public:
    explicit FolderAccessCard(AppContext& ctx, QWidget* parent = nullptr);
    // for tests: the state the card shows
    QString selectedPath() const { return path_; }
    QString previewText() const;
    bool applyEnabled() const;
    QTreeWidget* tree() const { return tree_; }
    QTableWidget* accessTable() const { return access_; } QString statusText() const;
    QTableWidget* historyTable() const { return hist_; }
    // Tests only: replace the SSH call, and hand in the helper's answer by hand. The real card always uses SshController.
    using Runner = std::function<void(long long userId, const QString& action)>;
    void setRunnerForTests(Runner r) { runner_ = std::move(r); }
    void deliverForTests(long long userId, const QString& action, const QString& rawJson, bool ok, const QString& message) { onReplied(userId, action, rawJson, ok); onFinished(userId, action, ok, message); }
    QPushButton* applyButton() const { return apply_; }
    QCheckBox *readBox() const { return r_; } QCheckBox *writeBox() const { return w_; } QCheckBox *execBox() const { return x_; } QCheckBox *recursiveBox() const { return recursive_; }
    QComboBox *groupBox() const { return group_; } QComboBox *pcBox() const { return pc_; }
public slots:
    void refresh();                       // groups, PCs, roots and history (called when data changed)
private:
    struct Job { enum Kind { List, Get, Set, Undo } kind; long long userId; QString action, path, pcName; };
    long long browsePc() const;           // the PC used for browsing: the selected one, or the first PC of the group
    std::vector<long long> targetPcs() const;
    void fillPcs(); void loadRoots(); void expandItem(QTreeWidgetItem* it); void selectItem();
    void enqueue(const Job& j); void pump(); void onReplied(long long userId, const QString& action, const QString& raw, bool ok); void onFinished(long long userId, const QString& action, bool ok, const QString& msg);
    void fillChildren(const QString& path, const cc::DirListing& d); void fillAccess(const cc::AclInfo& i);
    void updatePreview(); void apply(); void undo(const QString& pcName, long long userId, const QString& changeId); void fillHistory();
    void setStatus(const QString& t, bool bad);
    AppContext& ctx_; QComboBox *group_, *pc_; QTreeWidget* tree_; QCheckBox *r_, *w_, *x_, *recursive_; QLabel *preview_, *status_, *roots_, *pathLabel_; QPushButton* apply_;
    QTableWidget *access_, *hist_; class TableSlider *accessSlider_ = nullptr, *histSlider_ = nullptr; QString path_, pathType_; QHash<QString, QTreeWidgetItem*> items_; QQueue<Job> queue_; Job inflight_{Job::List, 0, "", "", ""}; bool busy_ = false, updating_ = false, stickyError_ = false;     // stickyError_: a failed change keeps its message on screen until the admin does something else
     QString lastRaw_; int retries_ = 0;
    Runner runner_; cc::AclInfo lastInfo_; QTimer* retry_; QStringList applySummary_; int applyLeft_ = 0;
};

#pragma once
// Main shell: sidebar, parallelogram toggle, ten empty pages, bell + slide-in alerts drawer. No business logic.
#include <QWidget>
#include <QString>
#include <QList>
class QStackedWidget; class QVBoxLayout; class QPushButton; class QLabel; class QFrame; class QPropertyAnimation;
class ParallelogramToggle; class BellButton;
class MainWindow : public QWidget {
    Q_OBJECT
public:
    MainWindow(const QString& company, const QString& admin, QWidget* parent = nullptr);
    void setPage(int i);
    void replacePage(int i, QWidget* w);            // swap an empty placeholder for a real page
    int pageCount() const;
    void setSidebarCollapsed(bool c, bool animate = true);
    void rememberGeometry(bool on);                  // the app: restore the last size and position now, save them when the window closes (tests leave it off)
    bool sidebarCollapsed() const { return collapsed_; }
    void setOffline(bool off);                       // the slim "No internet connection" line at the top
    void setAlertCount(int n); void setAdminName(const QString& n);
    struct DrawerItem { QString title, detail; bool serious = true; int page = 5; };
    void setDrawerItems(const QList<DrawerItem>& items);      // real alerts from the Console database; also sets the bell count
signals:
    void signOutRequested();
    void resetOrganizationRequested();
protected:
    void resizeEvent(QResizeEvent*) override;
    bool eventFilter(QObject*, QEvent*) override;
    void closeEvent(QCloseEvent*) override;
private:
    void placeFloating(); void toggleDrawer();
    struct Nav { QPushButton* btn; QString name, glyph; };
    QList<Nav> nav_; QStackedWidget* stack_; QWidget *sidebar_, *content_; ParallelogramToggle* toggle_; BellButton* bell_;
    QFrame* drawer_; bool collapsed_ = false, drawerOpen_ = false; QList<QLabel*> groupLabels_; QPushButton* signOut_; QPushButton* logo_; QPushButton* logoMark_ = nullptr; QLabel *adminName_, *offline_ = nullptr; QVBoxLayout* drawerList_ = nullptr; QWidget* profile_;
    QPropertyAnimation* drawerAnim_; bool remember_ = false;
};

#pragma once
// Overview page: hero banner, four stat cards, risk gauge, simple network map, active alerts, recent activity.
#include "app_context.h"
#include <QWidget>
#include <QString>
#include <vector>
class GaugeWidget; class QLabel; class QVBoxLayout; class QStackedWidget; class QPushButton; class OverviewCover; 
class NetMapWidget : public QWidget {
    Q_OBJECT
public:
    explicit NetMapWidget(QWidget* p = nullptr) : QWidget(p) { setMinimumHeight(260); setMouseTracking(true); }
    struct Pc { long long id; QString name, ip, group, status; bool isolated; int ports = 0; int alerts = 0; };
    void setData(const std::vector<Pc>& pcs, int online) { pcs_ = pcs; online_ = online; bool has = false; for (auto& pc : pcs_) if (pc.group == sel_) has = true; if (!has) sel_ = pcs_.empty() ? QString() : pcs_.front().group; updateGeometry(); update(); }
QSize sizeHint() const override; bool hasHeightForWidth() const override; int heightForWidth(int w) const override; QString footerText() const; QString selectedGroup() const { return sel_; }
    QRectF adminBox() const { return adminBox_; } std::vector<QRectF> groupBoxes() const { std::vector<QRectF> r; for (auto& g : groupBoxes_) r.push_back(g.box); return r; } std::vector<QRectF> pcBoxes() const { std::vector<QRectF> r; for (auto& g : placed_) r.push_back(g.box); return r; }          // as painted (map coordinates), for the tests
signals: void pcClicked(long long id); void groupChanged();
protected: void resizeEvent(QResizeEvent*) override; void paintEvent(QPaintEvent*) override; void mousePressEvent(QMouseEvent*) override; void mouseMoveEvent(QMouseEvent*) override;
private:
    int viewHeight() const; struct Placed { QRectF box; long long id; }; std::vector<Placed> placed_; QRectF adminBox_; struct GBox { QRectF box; QString name; }; std::vector<GBox> groupBoxes_; QString sel_; std::vector<Pc> pcs_; int online_ = 0;
};
class OverviewPage : public QWidget {
    Q_OBJECT
public:
    explicit OverviewPage(AppContext& ctx, QWidget* parent = nullptr);
    OverviewCover* cover() const { return cover_; }
    int tab() const; void setTab(int i);                      // 0 = Network map, 1 = Alerts & activity
    QPushButton* tabButton(int i) const { return tabs_[i]; }
public slots:
    void refresh();
protected:
    void resizeEvent(QResizeEvent*) override; void showEvent(QShowEvent*) override;
private:
    AppContext& ctx_; class StatTile* s_[4]; QLabel *mapStatus_ = nullptr, *mapFoot_ = nullptr, *alertCount_ = nullptr; OverviewCover* cover_ = nullptr; QStackedWidget* pager_ = nullptr; QPushButton* tabs_[2] = {nullptr, nullptr}; QWidget* content_ = nullptr; GaugeWidget* gauge_; NetMapWidget* map_; QVBoxLayout *activity_, *alerts_;
};

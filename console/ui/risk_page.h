#pragma once
// Risk Analysis page (SPEC section 6, 8): activity chart, top factors, breakdown donut, Live Now table.
#include "app_context.h"
#include <QWidget>
class QVBoxLayout; class QPushButton; class QLabel; class QWidget;
#include <set>
class RiskPage : public QWidget {
    Q_OBJECT
public:
    explicit RiskPage(AppContext& ctx, QWidget* parent = nullptr);
public slots:
    void refresh();
private:
    AppContext& ctx_; QWidget *chart_ = nullptr, *ring_ = nullptr; QVBoxLayout *factors_ = nullptr, *rows_ = nullptr, *legend_ = nullptr; QPushButton* sort_ = nullptr; QLabel *scoreBig_ = nullptr, *scoreLbl_ = nullptr, *factSub_ = nullptr; bool byRisk_ = true; std::set<long long> expanded_;
};

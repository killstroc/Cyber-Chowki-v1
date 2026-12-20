#pragma once
// Custom QPainter charts: risk line chart, donut, gauge.
#include <QWidget>
#include <QVector>
#include <QPair>
#include <QString>
#include <QColor>
class LineChart : public QWidget {
    Q_OBJECT
public:
    explicit LineChart(QWidget* p = nullptr) : QWidget(p) { setMinimumHeight(180); }
    void setData(const QVector<double>& v, double safe = 30) { v_ = v; safe_ = safe; update(); }
protected: void paintEvent(QPaintEvent*) override;
private: QVector<double> v_; double safe_ = 30;
};
class DonutChart : public QWidget {
    Q_OBJECT
public:
    explicit DonutChart(QWidget* p = nullptr) : QWidget(p) { setMinimumSize(170, 170); }
    void setData(const QVector<QPair<QString, double>>& d) { d_ = d; update(); }
protected: void paintEvent(QPaintEvent*) override;
private: QVector<QPair<QString, double>> d_;
};
class GaugeWidget : public QWidget {
    Q_OBJECT
public:
    explicit GaugeWidget(QWidget* p = nullptr) : QWidget(p) { setMinimumSize(200, 130); }
    void setValue(double v) { v_ = v; update(); }
protected: void paintEvent(QPaintEvent*) override;
private: double v_ = 0;
};

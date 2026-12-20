#include "developer_page.h"
#include "credits.h"
#include "team_photo.h"
#include "app_font.h"
#include <QFontDatabase>
#include <QFrame>
#include <QHBoxLayout>
#include <QImageReader>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QScrollArea>
#include <QShowEvent>
#include <QVBoxLayout>

// Developer page of the final preview: one card, no animation (the digit rain is gone). Text, order and sizes as in the preview.
namespace {
class PhotoFrame : public QLabel {          // the team photo: cover-scaled colour picture, rounded 16, 1 px blue border, four blue corner marks, caption "TEAM · CY104"
public:
    explicit PhotoFrame(QWidget* p) : QLabel(p) { setFixedSize(250, 267); }
    QPixmap pm;
protected:
    void paintEvent(QPaintEvent* e) override {
        if (pm.isNull()) { QLabel::paintEvent(e); return; }
        QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const QRectF r(0.5, 0.5, width() - 1, height() - 1);
        QPainterPath clip; clip.addRoundedRect(r, 16, 16); p.save(); p.setClipPath(clip);
        QPixmap sc = pm.scaled(size(), Qt::KeepAspectRatioByExpanding, Qt::SmoothTransformation); p.drawPixmap((width() - sc.width()) / 2, (height() - sc.height()) / 2, sc); p.restore();
        p.setPen(QPen(QColor(66, 130, 218, 150), 1)); p.setBrush(Qt::NoBrush); p.drawRoundedRect(r, 16, 16);
        QPen mk(QColor(66, 130, 218), 2); p.setPen(mk); const int m = 10, L = 18, W = width(), H = height();
        p.drawLine(m, m, m + L, m); p.drawLine(m, m, m, m + L); p.drawLine(W - m, m, W - m - L, m); p.drawLine(W - m, m, W - m, m + L);
        p.drawLine(m, H - m, m + L, H - m); p.drawLine(m, H - m, m, H - m - L); p.drawLine(W - m, H - m, W - m - L, H - m); p.drawLine(W - m, H - m, W - m, H - m - L);
        QFont f = appfont::font(10, 600); f.setLetterSpacing(QFont::AbsoluteSpacing, 3); p.setFont(f); p.setPen(QColor(230, 240, 255, 200)); p.drawText(QRect(0, H - 30, W, 18), Qt::AlignCenter, "TEAM · CY104");
    }
};
}

QString DeveloperPage::aboutText() {
    return "Cyber Chowki is a security console for small organisations. An admin Console scans the monitored PCs with Nmap, scores their risk, and receives malware alerts "
           "from a small Agent that runs on each PC.\n\n"
           "From the Console the admin can respond: close or open a port, change a file permission, quarantine or delete a file, or isolate a PC. "
           "Every action is written to a tamper-evident, hash-chained audit log and listed in the report of the login session.\n\n"
           "It is built in C++17 with Qt 6. The database is encrypted, the link between the Console and the Agent uses TLS 1.3 with a pinned certificate, and every command is authenticated. "
           "It was built for the CY104 Introduction to Cyber Security course. It is a course project: its malware detection uses file hashes and simple rules, so it is not a replacement for an antivirus.";
}
DeveloperPage::DeveloperPage(QWidget* parent) : QWidget(parent) {
    auto* outer = new QVBoxLayout(this); outer->setContentsMargins(0, 0, 0, 0);
    scroll_ = new QScrollArea(this); scroll_->setWidgetResizable(true); scroll_->setFrameShape(QFrame::NoFrame); scroll_->setStyleSheet("QScrollArea{background:transparent} QScrollArea>QWidget>QWidget{background:transparent}"); scroll_->viewport()->setAutoFillBackground(false); outer->addWidget(scroll_);
    auto* host = new QWidget; host->setAttribute(Qt::WA_TranslucentBackground); auto* hl = new QVBoxLayout(host); hl->setContentsMargins(20, 78, 20, 20);
    auto* card = new QFrame; card->setObjectName("devCard");
    card->setStyleSheet("#devCard{background:rgba(255,255,255,5);border:1px solid rgba(255,255,255,20);border-radius:24px} #devCard QLabel{background:transparent;color:#d4dde8}");
    auto* cl = new QVBoxLayout(card); cl->setContentsMargins(30, 30, 30, 22); cl->setSpacing(0);
    auto label = [&](const QString& t, int px, const QString& color, int weight, bool wrap = true, double spacing = 0) { auto* l = new QLabel(t); l->setWordWrap(wrap); l->setTextInteractionFlags(Qt::TextSelectableByMouse); l->setStyleSheet(QString("color:%1").arg(color));
        QFont f = appfont::font(px, weight); if (spacing != 0) f.setLetterSpacing(QFont::AbsoluteSpacing, spacing); l->setFont(f); return l; };
    auto* kick = label("DEVELOPER", 11, "#6d9be0", 600, false, 2.2); kick->setObjectName("devTitle"); cl->addWidget(kick); cl->addSpacing(6);
    QStringList nm; for (const auto& m : credits::kTeam) nm << m.name;
    auto* name = label(nm.join("   <span style='color:#5b6b80;font-weight:300'>|</span>   "), 17, "#e6edf5", 600, true); name->setTextFormat(Qt::RichText); name->setObjectName("devName"); cl->addWidget(name); cl->addSpacing(10);
    cl->addWidget(label("1st Year students · BS Cyber Security, BSCYS-1-B, Fall 2026 · Air University", 14, "#9aa8ba", 400, true)); cl->addSpacing(8);
    auto* row = new QHBoxLayout; row->setSpacing(40);
    auto* left = new QVBoxLayout; left->setSpacing(10); left->addSpacing(18);
    auto* ah = label("ABOUT CYBER CHOWKI", 11, "#6d9be0", 600, false, 2.2); ah->setToolTip("It is a course project: its malware detection uses file hashes and simple rules, so it is not a replacement for an antivirus."); left->addWidget(ah);
    static const char* kPara[3] = {
        "Cyber Chowki is a security console for small organisations. An admin Console scans the monitored PCs with Nmap, scores their risk, and receives malware alerts from a small Agent running on each PC.",
        "The admin can respond from one place: close or open a port, change a file permission, quarantine or delete a file, or isolate a PC. Every action is written to a tamper-evident, hash-chained audit log and listed in the report of the login session.",
        "It is built in C++17 with Qt 6. The database is encrypted, the links between Console and Agent use TLS 1.3 with a pinned certificate, and commands are authenticated. It was built for the CY104 Introduction to Cyber Security course."};
    for (const char* t : kPara) { auto* l = label(QString("<p style='line-height:122%;margin:0'>%1</p>").arg(t), 14, "#aab7c6", 400); l->setTextFormat(Qt::RichText); l->setObjectName("devAbout"); l->setMinimumWidth(300); left->addWidget(l); }
    left->addStretch(1); row->addLayout(left, 1);
    auto* ph = new PhotoFrame(card); photo_ = ph; photo_->setObjectName("teamPhotoMissing"); photo_->setAlignment(Qt::AlignCenter); photo_->setWordWrap(true);
    photo_->setText("Team photo not found\n(design/team.jpg)"); photo_->setStyleSheet("color:#748599;font-size:12px;border:1px dashed #1c2a3a;border-radius:16px;background:rgba(8,13,19,0.6)"); row->addWidget(photo_, 0, Qt::AlignTop);
    cl->addLayout(row); cl->addSpacing(22);
    cl->addWidget(label("TEAM", 11, "#6d9be0", 600, false, 2.2)); cl->addSpacing(8);
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont); mono.setPixelSize(13);
    for (const auto& m : credits::kTeam) {
        auto* line = new QFrame; line->setObjectName("teamRow"); line->setFixedHeight(40); line->setStyleSheet("#teamRow{border-bottom:1px solid rgba(255,255,255,18)}"); auto* h = new QHBoxLayout(line); h->setContentsMargins(6, 0, 0, 0);
        auto* n = label(m.name, 14, "#e6edf5", 400, false); n->setObjectName("teamName"); auto* r = new QLabel(m.roll); r->setObjectName("teamRoll"); r->setFont(mono); r->setStyleSheet("color:#7fa8e8;background:transparent");
        h->addWidget(n, 3); h->addWidget(r, 1); cl->addWidget(line);
    }
    cl->addSpacing(14); auto* foot = label("Cyber Chowki v1.0 · Air University", 12, "#9aa8ba", 400, false); foot->setObjectName("devFooter"); cl->addWidget(foot);
    hl->addWidget(card); hl->addStretch(1);
    scroll_->setWidget(host);
}
void DeveloperPage::showEvent(QShowEvent* e) { QWidget::showEvent(e); if (!photoTried_) { photoTried_ = true; loadPhoto(); } }
void DeveloperPage::loadPhoto() {          // done on first show: decoding the photo takes a few milliseconds, and the page may never be opened
    const QString path = teamphoto::locate(); if (path.isEmpty()) return;
    QImageReader rd(path); rd.setAutoTransform(true); QImage img = rd.read(); if (img.isNull() || img.width() < 32 || img.height() < 32) return;       // missing, unreadable or tiny: the placeholder stays
    auto* ph = static_cast<PhotoFrame*>(photo_); ph->pm = QPixmap::fromImage(img); photo_->setStyleSheet("background:transparent;border:none"); photo_->setText(QString()); photo_->setObjectName("teamPhoto"); photoShown_ = true; photo_->update();
}

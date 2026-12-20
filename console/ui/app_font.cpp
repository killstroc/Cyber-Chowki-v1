#include "app_font.h"
#include <QFontDatabase>
#include <QApplication>
#include <QResource>
#include <QEvent>
#include <QTimer>
static void initFontResources() { Q_INIT_RESOURCE(fonts); }
namespace appfont { void applyAppFont(); }
// The platform theme (GNOME portal: Cantarell 11 pt) can announce its fonts after start-up and replace the per-class fonts. This guard puts Sora back, once, whenever that happens.
class FontGuard : public QObject {
public:
    bool eventFilter(QObject* o, QEvent* e) override {
        if (o == qApp && (e->type() == QEvent::ApplicationFontChange || e->type() == QEvent::ThemeChange || e->type() == QEvent::StyleChange) && !pending_ && QApplication::font("QPushButton").family() != "Sora") { pending_ = true; QTimer::singleShot(0, this, [this] { appfont::applyAppFont(); pending_ = false; }); }
        return false;
    }
    bool pending_ = false;
};
namespace appfont {
bool load() {
    static bool done = false, ok = false; if (done) return ok; done = true;
    initFontResources();
    ok = true;
    for (const char* f : {"Regular", "Medium", "SemiBold", "Bold", "ExtraBold"}) if (QFontDatabase::addApplicationFont(QString(":/fonts/Sora-%1.ttf").arg(f)) < 0) ok = false;
    if (ok) { applyAppFont(); qApp->installEventFilter(new FontGuard); }
    return ok;
}
void applyAppFont() { QFont a("Sora"); a.setPixelSize(14); a.setHintingPreference(QFont::PreferNoHinting); QApplication::setFont(a); for (const char* c : {"QWidget", "QPushButton", "QLabel", "QCheckBox", "QRadioButton", "QComboBox", "QLineEdit", "QTextEdit", "QPlainTextEdit", "QTableView", "QTreeView", "QListView", "QHeaderView", "QMenu", "QToolTip", "QToolButton", "QGroupBox", "QSpinBox", "QMessageBox", "QTabBar", "QAbstractItemView", "QDialog"}) QApplication::setFont(a, c); }          // the class calls: Qt keeps a font per widget class from the platform theme (Noto Sans 11 pt), and a style sheet re-polish brings it back; widgets that are polished again by a style sheet start from this font, not from the 10 pt default
QString family(int w) { if (w >= 800) return "Sora ExtraBold"; if (w >= 700) return "Sora"; if (w >= 600) return "Sora SemiBold"; if (w >= 500) return "Sora Medium"; return "Sora"; }
QFont font(int px, int w) { QFont f(family(w)); f.setPixelSize(px); f.setHintingPreference(QFont::PreferNoHinting); if (w == 700) f.setWeight(QFont::Bold); else f.setWeight(QFont::Normal); return f; }
QString cssFamilies() { return "\"Sora\", \"Bahnschrift\", \"Segoe UI Variable Display\", \"Avenir Next\", \"Trebuchet MS\", sans-serif"; }
}

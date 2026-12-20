#pragma once
// The preview's font: Sora, bundled in the program (assets/fonts, SIL OFL). Weights of the preview 400/500/600/700/800 map to the files.
#include <QFont>
#include <QString>
namespace appfont {
bool load();                                   // registers the bundled files; call first in main() and in every test/tool; true when all five loaded
void applyAppFont();                           // set Sora as the application font; call AGAIN after QApplication::setStyleSheet (Qt drops the app font when a style sheet is set)
QString family(int weight = 400);              // the real Qt family name for a CSS weight (400 Sora, 500 Sora Medium, 600 Sora SemiBold, 700 Sora, 800 Sora ExtraBold)
QFont font(int px, int weight = 400);          // pixel-sized Sora font of that CSS weight
QString cssFamilies();                         // the preview stack as a stylesheet value
}

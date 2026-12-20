#pragma once
// NEXT_TASK_8 Block 1: the line icons of the approved preview, drawn from SVG strings (QSvgRenderer, no files, no download).
#include <QIcon>
#include <QString>
#include <QPixmap>
namespace navicons {
QStringList keys();                                              // ov rk us ns pm mw al rp st dv out logo
QString svgFor(const QString& key, const QString& colour);       // the complete <svg> text (stroke = colour)
QPixmap pixmap(const QString& key, const QString& colour, int px);   // one coloured icon
QIcon icon(const QString& key);                                  // Normal/Off = muted blue-grey, Normal/On (checked) = bright accent; crisp at 20 px on any pixel ratio
}

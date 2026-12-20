#pragma once
// The team photo of the Developer page, turned into a themed picture at run time (the file itself is never modified):
// grayscale -> duotone from #040609 (shadows) to #4282da (highlights) with a slight cyan tint -> faint scanlines -> vignette -> soft glow ->
// rounded corners with a thin glowing blue border and corner brackets. Still clearly a photo of the people in it.
#include <QImage>
#include <QSize>
#include <QString>
namespace teamphoto {
// Where the photo is looked for: $CYBERCHOWKI_TEAM_PHOTO, <binary folder>/design/team.jpg (copied there at build time), <project folder>/design/team.jpg. "" if none exists.
QString locate();
// Never fails: a null or tiny source gives a null image (the page then shows a placeholder).
QImage stylize(const QImage& source, QSize size);
QImage load(QSize size);                          // locate + read + stylize; null image when the file is missing or unreadable
}

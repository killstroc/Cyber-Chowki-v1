#pragma once
// Developer page (the final preview): one card with the names, the about text, the team photo with four corner marks and the team table. No animation.
#include <QString>
#include <QWidget>
class QLabel; class QScrollArea;

class DeveloperPage : public QWidget {
    Q_OBJECT
public:
    explicit DeveloperPage(QWidget* parent = nullptr);
    bool photoShown() const { return photoShown_; }          // false = the placeholder frame is shown (photo missing or unreadable)
    static QString aboutText();                // the "About Cyber Chowki" paragraphs (plain text, separated by blank lines)
protected:
    void showEvent(QShowEvent*) override;
private:
    void loadPhoto();
    QScrollArea* scroll_; QLabel* photo_ = nullptr; bool photoShown_ = false, photoTried_ = false;
};

#pragma once
// Settings card "Known-bad file list" (NEXT_TASK_7 step 1). UI only: parsing, limits, the store and the requests are in cc::hashlist / cc::abusech / cc::http_fetch (tested).
// Nothing here runs by itself: every import and download starts from a button.
#include "app_context.h"
#include <QFrame>
class QLabel; class QPushButton; class PasswordLineEdit;
class HashListCard : public QFrame {
    Q_OBJECT
public:
    explicit HashListCard(AppContext& ctx, QWidget* parent = nullptr);
    static QString demoFileCommand();            // the one-line command that writes the harmless demo file
    static std::string demoFileText();           // exactly what that file contains
    static std::string demoFileSha256();         // its SHA-256 (computed here, not typed in)
public slots:
    void refresh();
private:
    void importFile(); void addOne(); void manage(); void resetBuiltin(); void saveKey(); void removeKey(); void downloadThreatFox(); void downloadBazaar(); void pushNow(); void demoHelper();
    void download(bool bazaar);
    void done(const QString& text, bool bad); void pushAfterChange();
    AppContext& ctx_; QLabel *info_, *status_, *keyState_; PasswordLineEdit* key_; QPushButton *tf_, *mb_; bool busy_ = false;
};

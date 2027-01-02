#pragma once

#include <QDialog>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QWidget>

#include <functional>

#include "profile_editor.h"

class QCheckBox;
class QComboBox;
class QCompleter;
class QFormLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QStandardItemModel;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;

// What the windows of the DPI bypass share. The core knows the strategies; the windows only ask it.
namespace DpiUi {
    // Asks off the UI thread; the answer comes back on it, unless the owner is gone.
    void Ask(QWidget *owner, QJsonObject question, int timeoutMs, std::function<void(const QJsonObject &)> done);

    struct Site {
        QString title;
        QString url;
    };
    // Blocked in many countries, so a page from them shows that a strategy works.
    QList<Site> Sites();
    // Answers only when Telegram itself does (core/internal/dpi/telegram_check.go).
    Site TelegramSite();
    // "YouTube", "example.com" or a whole address, as typed.
    Site SiteOf(const QString &text);

    QLabel *Hint(const QString &text, QWidget *parent);

    // Downloads the packet engine when this system can have it and does not yet; done gets the catalog as it is then. A failure is
    // no obstacle: the built-in mode takes over, and EngineState says why.
    void EnsureEngine(QWidget *owner, const QJsonObject &catalog, bool again, std::function<void(const QJsonObject &)> done);
    // How zapret2 is going to work here, in plain words.
    QString EngineState(const QJsonObject &catalog);
    // Lets the core run with the rights the engine needs; true when it has them already. Set by the main window.
    extern std::function<bool()> RequestRights;

    // The profile of a strategy somebody shared as text or a file; null and a reason when it is not one. Blocking.
    std::shared_ptr<Configs::Profile> FromText(const QString &text, const QString &name, QString &error);
    // Cheap: whether a text is worth asking the core about.
    bool LooksLikeStrategy(const QString &text);
}

// The strategy as text. What may stand at the cursor is offered while typing, with a word about what it does.
class DpiStrategyEdit : public QPlainTextEdit {
    Q_OBJECT

public:
    explicit DpiStrategyEdit(QWidget *parent = nullptr);

    QString engine;

protected:
    void keyPressEvent(QKeyEvent *event) override;
    void focusOutEvent(QFocusEvent *event) override;

private:
    void suggest();
    void insert(const QString &text);

    QCompleter *completer;
    QStandardItemModel *model;
    int request = 0;
    int from = 0;
    int to = 0;
};

// Fields made from the core's description of parameters.
class DpiFields : public QWidget {
    Q_OBJECT

public:
    explicit DpiFields(QWidget *parent = nullptr);

    void build(const QJsonArray &parameters, const QHash<QString, QString> &values);
    // Only what is filled in; a switch that is on has an empty value.
    [[nodiscard]] QList<QPair<QString, QString>> values() const;

signals:
    void resized();

private:
    struct Field {
        QString id;
        QWidget *widget;
    };
    QList<Field> fields;
    QWidget *content = nullptr;
};

// The parameters of one trick.
class DpiTrickDialog : public QDialog {
    Q_OBJECT

public:
    // text: the trick as the strategy has it, without "--lua-desync=".
    DpiTrickDialog(const QString &engine, const QJsonArray &tricks, const QString &text, QWidget *parent);

    [[nodiscard]] QString text() const;

private:
    QString engine;
    QString name;
    QStringList unknown;
    DpiFields *fields;
};

class EditDpi : public QWidget, public ProfileEditor {
    Q_OBJECT

public:
    explicit EditDpi(QWidget *parent = nullptr);

    void onStart(std::shared_ptr<Configs::Profile> ent) override;
    bool onEnd() override;

private:
    void setEngine(const QString &engine);
    void loadCatalog();
    void fillPresets();
    void describe();
    void showStrategy(const QJsonObject &answer);
    void change(const QJsonObject &what);
    void fillMenus();
    void addTrick(const QString &text);
    void editSelected();
    void removeSelected();
    void paste(const QString &text);
    void check();
    void updateState();
    void installEngine(bool again);
    void saveTo(const std::shared_ptr<Configs::Profile> &profile) const;
    [[nodiscard]] QString engineNow() const;
    [[nodiscard]] QString partOf(const QTreeWidgetItem *item) const;

    std::shared_ptr<Configs::Profile> ent;
    QJsonObject catalog;
    QJsonObject guide;
    QString guideEngine;
    // Empty for the user's own strategy, whose text is in the editor.
    QString preset;
    QStringList disabled;
    int request = 0;
    bool loading = false;
    bool installing = false;
    bool pending = false;
    QString problem;
    QString checkSession;

    QComboBox *engineBox;
    QLabel *engineHint;
    QLabel *presetLabel;
    QComboBox *presetBox;
    QWidget *driverRow;
    QComboBox *driverBox;
    QPushButton *installButton;
    QPushButton *rightsButton;
    QLabel *driverHint;

    QWidget *strategyPart;
    QTreeWidget *tree;
    QLabel *empty;
    QPushButton *addPart;
    QPushButton *addTrickButton;
    QPushButton *editButton;
    QPushButton *removeButton;
    QLabel *status;
    QToolButton *textToggle;
    QWidget *textBody;
    DpiStrategyEdit *text;
    QToolButton *moreToggle;
    QWidget *moreBody;
    QFormLayout *moreForm;
    QComboBox *ipset;
    QLineEdit *hosts;
    QLineEdit *excludeHosts;
    QCheckBox *games;
    QComboBox *youtube;
    QLineEdit *fakeSni;

    QWidget *telegramPart;
    QCheckBox *cloudflare;
    QLineEdit *cloudflareDomains;

    QComboBox *site;
    QPushButton *checkButton;
    QLabel *checkResult;
};

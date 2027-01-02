#pragma once

#include <QDialog>
#include <QHash>
#include <QJsonObject>
#include <QScrollArea>
#include <QString>
#include <QStringList>

#include <memory>

#include "include/configs/sub/warp.h"
#include "include/ui/profile/edit_dpi.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QRadioButton;
class QTreeWidget;

// The DPI bypass tab of the routing settings: the list of bypasses, adding one, and where the ready strategies come from.
// Everything here applies at once and does not wait for the window's OK button.
class DpiPage : public QScrollArea {
    Q_OBJECT

public:
    explicit DpiPage(QWidget *parent = nullptr);
    ~DpiPage() override;

    void refresh();
    void add();

protected:
    void showEvent(QShowEvent *event) override;

private:
    [[nodiscard]] int selectedId() const;
    void check();
    void edit();
    void remove();
    void openTelegram();
    void update();
    void ensureEngine(bool again);
    void updateButtons();

    QJsonObject catalog;
    bool asked = false;
    bool updating = false;
    bool installing = false;
    int checking = -1;
    QString checkSession;
    QHash<int, QString> results;

    QLabel *empty;
    QTreeWidget *list;
    QPushButton *addButton;
    QPushButton *checkButton;
    QPushButton *editButton;
    QPushButton *removeButton;
    QPushButton *telegramButton;
    QLabel *source;
    QPushButton *updateButton;
    QLabel *engine;
    QPushButton *engineButton;
    QPushButton *rightsButton;
};

// Finds a strategy that opens the chosen sites in this network and adds it as a profile.
class DpiAddDialog : public QDialog {
    Q_OBJECT

public:
    DpiAddDialog(const QJsonObject &catalog, QWidget *parent);
    ~DpiAddDialog() override;

signals:
    void added(int profileId);

private:
    struct Try {
        QString preset;
        int opened = 0;
        int latencyMs = 0;
        QStringList closed;
    };
    struct Search;

    [[nodiscard]] QString engineNow() const;
    [[nodiscard]] QList<DpiUi::Site> sites() const;
    [[nodiscard]] std::shared_ptr<Configs::Profile> make(const QString &preset) const;
    void syncEngine();
    void start();
    void search();
    void searchFinished(const Try &best);
    void setBusy(bool busy, const QString &text = {});
    void save(const QStringList &presets);

    QJsonObject catalog;
    std::shared_ptr<Search> running;
    // What the last search found, added by a second click when not every site opens.
    QString found;
    bool namedByUser = false;

    QWidget *fields;
    QList<QRadioButton *> engines;
    QLabel *strategyLabel;
    QComboBox *strategy;
    QLabel *sitesLabel;
    QWidget *sitesBox;
    QList<QCheckBox *> siteBoxes;
    QLineEdit *ownSite;
    QLineEdit *name;
    QComboBox *group;
    QLabel *status;
    QProgressBar *progress;
    QPushButton *addButton;
};

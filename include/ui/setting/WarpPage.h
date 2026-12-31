#pragma once

#include <QDialog>
#include <QHash>
#include <QScrollArea>
#include <QString>

#include <atomic>
#include <functional>
#include <memory>

#include "include/configs/sub/warp.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QRadioButton;
class QTreeWidget;
class QWidget;

// The WARP tab of the routing settings: the switch for all traffic, the list of WARPs and adding one.
// Everything here applies at once and does not wait for the window's OK button.
class WarpPage : public QScrollArea {
    Q_OBJECT

public:
    struct Host {
        // Turns "all traffic through WARP" on or off and reconnects.
        std::function<void(bool)> setEnabled;
        // The chosen WARP changed: reconnects when it is in use.
        std::function<void()> restart;
        // The server in use or picked in the list, -1 when there is none.
        std::function<int()> currentServer;
    };

    WarpPage(Host host, QWidget *parent = nullptr);
    ~WarpPage() override;

    // Reads the settings and profiles again.
    void refresh();

protected:
    void showEvent(QShowEvent *event) override;

private:
    [[nodiscard]] int selectedRow() const;
    // A server a WARP can be tried through in advance, -1 when the current one cannot.
    [[nodiscard]] int checkServer() const;
    // The built-in identity of older versions becomes an ordinary profile; returns its id, -1 on failure.
    int makeProfileOf(int row);
    void choose(int row);
    void add();
    void check();
    void edit();
    void find();
    void remove();
    void updateButtons();

    Host host;
    bool loading = false;
    int checking = 0;
    QString checkSession;
    // What the last check said, by row id.
    QHash<int, QString> results;

    QCheckBox *enable;
    QLabel *path;
    QComboBox *chosen;
    QLabel *empty;
    QTreeWidget *list;
    QPushButton *addButton;
    QPushButton *checkButton;
    QPushButton *findButton;
    QPushButton *editButton;
    QPushButton *removeButton;
};

// Registers a WARP, connects through it and only then saves it.
class WarpAddDialog : public QDialog {
    Q_OBJECT

public:
    // serverId: the server suggested for the chain, -1 for none.
    WarpAddDialog(int serverId, QWidget *parent);

    ~WarpAddDialog() override;

signals:
    void added(int profileId);

private:
    struct Choice {
        QString mode;
        QString name;
        int groupId = -1;
        int serverId = -1;
        bool chain = false;
        bool handshakeOnly = false;
        QString handshakeRegion;
        QString masqueSni;
        int masquePort = 0;
        int masqueHttpVersion = 0;
    };

    [[nodiscard]] QString selectedMode() const;
    void start();
    void finished(const Configs_network::WarpDraft &draft);
    void setBusy(bool busy);
    void showProblem(const QString &text, const QString &details = {});
    void findEndpoint();
    bool save(std::shared_ptr<Configs::Profile> profile);

    Choice choice;
    Configs_network::WarpDraft draft;
    std::shared_ptr<std::atomic<bool>> cancelled;
    // Names the checks of this window, so closing it ends the one in flight.
    const QString checkSession = Configs_network::NewWarpCheckSession();
    // Registrations made while the dialog is open: another try does not register one more device.
    std::shared_ptr<QHash<QString, std::shared_ptr<Configs_network::WarpIdentity>>> identities;

    QWidget *fields;
    QList<QRadioButton *> modes;
    QComboBox *routeMode;
    QLabel *serverLabel;
    QComboBox *server;
    QLabel *regionLabel;
    QComboBox *region;
    QCheckBox *chain;
    bool userChainChoice = false;
    QCheckBox *usePsiphon;
    QCheckBox *handshakeOnly;
    QLabel *handshakeHint;
    QLabel *masqueSniLabel;
    QLineEdit *masqueSni;
    QLabel *masquePortLabel;
    QLineEdit *masquePort;
    QLabel *masqueHttpLabel;
    QComboBox *masqueHttp;
    QLineEdit *name;
    QComboBox *group;
    QLabel *status;
    QProgressBar *progress;
    QPushButton *findButton;
    QPushButton *addButton;
};

#pragma once
#include <QDialog>
#include <QJsonArray>
#include <QJsonObject>
#include <QProcess>
#include <QQueue>
#include <functional>

class RelayTask : public QObject {
  public:
    using Handler = std::function<void(const QJsonObject &)>;
    explicit RelayTask(QObject *parent = nullptr);
    ~RelayTask() override;
    void start(const QJsonObject &request, Handler handler);
    void approve(bool accepted);
    // One line for a helper that keeps running, as mrtt-monitoring does.
    void send(const QByteArray &line);
    void cancel();
    bool running() const;

  private:
    QProcess process;
    QByteArray pending;
    QByteArray requestBytes;
    Handler handler;
    bool failed = false;
    bool finishing = false;
    quint64 generation = 0;
    QQueue<std::pair<QJsonObject, Handler>> queue;
};

QStringList RelayAccountHashes(int count, QString *error);
// The hashes chosen for this server, or the first [count] created ones when none are chosen.
QStringList RelayAutoHashes(const QString &type, const QString &server, int port, int count, QString *error);
void RelayPickHashes(QWidget *parent, const QString &type, const QString &server, int port, int limit);
QString RelayAccountToken(QString *error);
// The account lab: bound VK and MAX accounts in their slots [{id, provider, name, linked, ready}].
QJsonArray RelayAccounts(QString *error);
// A server's own choice: a slot, "hashes", or empty for the first bound VK account.
QString RelayProfileAccount(const QString &type, const QString &server, int port, const QString &secret = {}, const QString &fallback = {});
// The choice stored for this very profile (server, port and secret), without the older server-wide one; false when none.
bool RelayProfileAccountChosen(const QString &type, const QString &server, int port, const QString &secret, QString *slot);
void RelaySetProfileAccount(const QString &type, const QString &server, int port, const QString &slot, const QString &secret = {});
// The TURN source row of a relay profile editor, shown and saved for the profile's server.
class QComboBox;
class QPushButton;
class QFormLayout;
void RelayHideField(QFormLayout *form, QWidget *field);
QComboBox *RelayAccountPicker(QWidget *parent);
// "Добавить TURN аккаунт": finds the service by its name or link, signs in and chooses the new account in the picker.
QPushButton *RelayAddAccountButton(QComboBox *picker);
// With a secret the choice belongs to that profile alone; an older choice for the whole server is read as its default.
void RelayShowProfileAccount(QComboBox *picker, const QString &type, const QString &server, int port, const QString &secret = {});
void RelaySaveProfileAccount(QComboBox *picker, const QString &type, const QString &server, int port, const QString &secret = {});
// The turn_account of a launch, or empty when the profile works by hashes.
QJsonObject RelayTurnAccount(const QString &type, const QString &server, int port, QString *error, const QString &provider = QStringLiteral("vk"), const QString &secret = {}, QString *call = nullptr);
// The profile's TURN source of any service; {"provider": "teams"} for guest calls, also when nothing is bound or chosen.
QJsonObject RelayTurnSource(const QString &type, const QString &server, int port, const QString &secret, bool preferTeams, QString *error, QString *call = nullptr);
// The bound MAX account: {token, group}; an error when none is bound.
QJsonObject RelayMaxAccount(QString *error);
bool ConfirmMaxRisk(QWidget *parent);
bool ResetQWDTTHashSources();
bool SaveVKRelayPreviews(const QString &directory);

class DialogVKRelay : public QDialog {
  public:
    explicit DialogVKRelay(QWidget *parent = nullptr);
};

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
// The first bound MAX account, whichever it is: the counterpart of an empty choice for VK.
inline constexpr char RelayAnyMax[] = "any-max";
// What a profile with no choice of its own follows: its "prefer" fields as a choice.
inline QString RelayDefaultSource(bool teams, bool max) { return teams ? QStringLiteral("teams") : max ? QString::fromLatin1(RelayAnyMax) : QString(); }
// The source a profile keeps in itself ("turn_source"): "first" for the first bound account, "teams", RelayAnyMax or a slot;
// empty while none was chosen in it. Copies of one server so work through different accounts.
inline constexpr char RelayFirst[] = "first";
inline QString RelayOwnSource(const QString &own, const QString &stored) { return own.isEmpty() ? stored : own == QLatin1String(RelayFirst) ? QString() : own; }
// A server's own choice: a slot, RelayAnyMax, "hashes", or empty for the first bound VK account.
QString RelayProfileAccount(const QString &type, const QString &server, int port, const QString &secret = {}, const QString &fallback = {});
// The choice stored for this very profile (server, port and secret), without the older server-wide one; false when none.
bool RelayProfileAccountChosen(const QString &type, const QString &server, int port, const QString &secret, QString *slot);
void RelaySetProfileAccount(const QString &type, const QString &server, int port, const QString &slot, const QString &secret = {});
// The TURN source row of a relay profile editor, shown and saved for the profile's server.
class QComboBox;
class QFormLayout;
void RelayHideField(QFormLayout *form, QWidget *field);
QComboBox *RelayAccountPicker(QWidget *parent);
// The picker with «Привязать» beside it: signs in to VK or MAX and adds the account to the list, choosing nothing.
QWidget *RelaySourceRow(QComboBox *picker);
void RelayAccountBound(QComboBox *picker, const QJsonObject &account, bool first);
// Chooses a slot; one whose account is gone stays in the list, named as unlinked.
void RelaySelectAccount(QComboBox *picker, const QString &slot);
// The picker's choice as a profile keeps it (turn_source).
QString RelayPickedSource(const QComboBox *picker);
// The turn_account of a launch, or empty when the profile works by hashes.
QJsonObject RelayTurnAccount(const QString &type, const QString &server, int port, QString *error, const QString &provider = QStringLiteral("vk"), const QString &secret = {}, QString *call = nullptr, const QString &own = {});
// The profile's TURN source of any service; {"provider": "teams"} for guest calls, also when nothing is bound or chosen.
// A chosen account that was unlinked or signed out is an error, never the guest calls.
QJsonObject RelayTurnSource(const QString &type, const QString &server, int port, const QString &secret, const QString &fallback, QString *error, QString *call = nullptr, const QString &own = {});
// The bound MAX account: {token, group}; an error when none is bound.
QJsonObject RelayMaxAccount(QString *error);
bool ConfirmMaxRisk(QWidget *parent);
bool ResetQWDTTHashSources();
// The provider's last account is being unlinked: the profiles that ran on "the first one" keep asking for it.
void RelayKeepUnlinkedAccount(const QString &provider);
// The provider's first account is being bound: the profiles that worked through VK Teams for want of one stay there.
void RelayKeepGuestProfiles(const QString &provider);
bool SaveVKRelayPreviews(const QString &directory);

// Opens with its stored data in place: it appears once they are read, at the latest after a fraction of a second.
class RelayDialog : public QDialog {
  public:
    using QDialog::QDialog;
    void setVisible(bool visible) override;

  protected:
    void setLoaded();

  private:
    void appear();
    bool loaded = false;
    bool waiting = false;
};

// The VK and MAX accounts the relay profiles take TURN from.
class DialogAccountLab : public RelayDialog {
  public:
    explicit DialogAccountLab(QWidget *parent = nullptr);
};

// What new and imported relay profiles take where their link names nothing.
class DialogRelayModes : public QDialog {
  public:
    explicit DialogRelayModes(QWidget *parent = nullptr);
};

class DialogVKRelay : public RelayDialog {
  public:
    explicit DialogVKRelay(QWidget *parent = nullptr);
};

#include "include/global/RuText.h"
#include "include/ui/profile/edit_mrtt.h"
#include "include/configs/outbounds/mrtt.h"
#include "include/global/Configs.hpp"
#include "include/ui/setting/dialog_vk_relay.h"
#include <QFormLayout>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QPushButton>

// MRTT 1.3 as the app shows a profile: the service, whose account gives TURN, the workers.
EditMRTT::EditMRTT(QWidget *parent) : QWidget(parent) {
    form = new QFormLayout(this);
    password = new QLineEdit(this);
    form->addRow(tr("Password"), password);
    account = RelayAccountPicker(this);
    form->addRow(RuText("Источник TURN"), account);
    form->addRow(QString(), RelayAddAccountButtons(account));
    modeHint = new QLabel(this);
    modeHint->setWordWrap(true);
    form->addRow(modeHint);
    workers = new QSpinBox(this);
    workers->setRange(1, Configs::mrtt::MaxWorkers);
    form->addRow(tr("Workers"), workers);
    transport = new QComboBox(this);
    transport->addItem("UDP", "udp"); transport->addItem("TCP", "tcp");
    form->addRow(tr("TURN transport"), transport);
    srtp = new QComboBox(this);
    srtp->addItem(RuText("Авто"), "auto"); srtp->addItem("WRAP-SRTP", "wrap"); srtp->addItem("DTLS-SRTP", "dtls");
    form->addRow("SRTP", srtp);
    customTurnIps = new QLineEdit(this);
    form->addRow(RuText("Собственные IP TURN"), customTurnIps);
    connect(account, &QComboBox::activated, this, [this] {
        const auto source = account->currentData().toString();
        if ((source == "server:max" || source.startsWith("max")) && !ConfirmMaxRisk(this)) account->setCurrentIndex(qMax(0, account->findData(QString())));
    });
    connect(account, &QComboBox::currentIndexChanged, this, [this] { updateMode(); });
}

void EditMRTT::updateMode() {
    const auto source = account->currentData().toString();
    if (source.startsWith("server:"))
        modeHint->setText(RuText("Звонок создаёт аккаунт владельца сервера. TURN приходит через MDTT или HTTPS, свой аккаунт не нужен."));
    else if (source == "teams") modeHint->setText(RuText("Гостевые звонки VK Teams, вход не нужен."));
    else if (source.isEmpty()) modeHint->setText(RuText("Без выбранного аккаунта работают гостевые звонки VK Teams или первый добавленный аккаунт."));
    else modeHint->setText(RuText("Звонок создаёт выбранный аккаунт."));
}

void EditMRTT::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent = std::move(profile);
    auto *o = dynamic_cast<Configs::mrtt *>(ent->outbound.get());
    if (!o) return;
    password->setText(o->password);
    // The server's account of each service the profile has a binding for, before the client's own accounts.
    int at = 0;
    for (const auto &service : {QStringLiteral("vk"), QStringLiteral("max")}) {
        QString ignored;
        if (o->HasServerBinding() && !o->ServerBinding(service, &ignored).isEmpty())
            account->insertItem(at++, RuText("Аккаунт сервера") + " (" + service.toUpper() + ")", "server:" + service);
    }
    auto source = o->provider == "teams" ? QStringLiteral("teams")
                  : o->useServer && o->HasServerBinding() ? "server:" + o->provider
                  : RelayProfileAccount("mrtt", o->server, o->server_port, o->password);
    // An account of another service than the profile's counts as none chosen; the first one of its service is taken.
    if (o->provider == "max" && !source.startsWith("max") && !source.startsWith("server:"))
        for (int i = account->count() - 1; i >= 0; --i)
            if (account->itemData(i).toString().startsWith("max")) source = account->itemData(i).toString();
    // An unlinked account of the profile's service stays named; anything else not in the list counts as none chosen.
    if (account->findData(source) < 0 && !source.startsWith(o->provider == "max" ? "max" : "account")) source.clear();
    RelaySelectAccount(account, source);
    workers->setValue(o->workers);
    transport->setCurrentIndex(qMax(0, transport->findData(o->turnTransport)));
    srtp->setCurrentIndex(qMax(0, srtp->findData(o->srtpMode)));
    customTurnIps->setText(o->customTurnIps);
    updateMode();
}

bool EditMRTT::onEnd() {
    auto *o = dynamic_cast<Configs::mrtt *>(ent->outbound.get());
    if (!o) return false;
    const auto invalid = [](const QString &message) { MessageBoxWarning("MRTT", message); return false; };
    if (get_edit_text_serverAddress().trimmed().isEmpty()) return invalid(tr("Server address is required."));
    bool portOK;
    const int p = get_edit_text_serverPort().toInt(&portOK);
    if (!portOK || p < 1 || p > 65535) return invalid(tr("Server port must be between 1 and 65535."));
    if (!Configs::mrtt::ValidPassword(password->text())) return invalid(RuText("Пароль: без «|» и управляющих символов, не длиннее 256 байт."));
    o->password = password->text();
    const auto source = account->currentData().toString();
    const bool server = source.startsWith("server:");
    if (server) o->provider = source.mid(7);
    else if (source == "teams") o->provider = source;
    else if (source.startsWith("max")) o->provider = "max";
    else if (!source.isEmpty() || o->provider == "teams") o->provider = "vk";
    if (server || o->HasServerBinding()) o->useServer = server;
    o->workers = workers->value();
    o->turnTransport = transport->currentData().toString();
    o->srtpMode = srtp->currentData().toString();
    o->customTurnIps = customTurnIps->text().trimmed();
    if (!server && source != "teams") RelaySetProfileAccount("mrtt", get_edit_text_serverAddress().trimmed(), p, source, o->password);
    return true;
}

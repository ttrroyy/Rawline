#include "include/ui/profile/edit_mrtt.h"
#include "include/configs/outbounds/mrtt.h"
#include "include/global/Configs.hpp"
#include "include/ui/setting/dialog_vk_relay.h"
#include <QFormLayout>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QSignalBlocker>

// MRTT 1.3 as the app shows a profile: the service, whose account gives TURN, the workers.
EditMRTT::EditMRTT(QWidget *parent) : QWidget(parent) {
    form = new QFormLayout(this);
    password = new QLineEdit(this);
    form->addRow(tr("Password"), password);
    provider = new QComboBox(this);
    provider->setObjectName("mrttProvider");
    provider->addItem("VK", "vk"); provider->addItem("MAX", "max");
    provider->addItem(QStringLiteral("VK Teams (без аккаунта)"), "teams");
    form->addRow(QStringLiteral("Сервис"), provider);
    source = new QComboBox(this);
    source->setObjectName("mrttSource");
    source->addItem(QStringLiteral("Аккаунт сервера"), true);
    source->addItem(QStringLiteral("Свой аккаунт"), false);
    form->addRow(QStringLiteral("Источник TURN"), source);
    account = new QComboBox(this);
    account->setObjectName("mrttAccount");
    form->addRow(QStringLiteral("Аккаунт"), account);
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
    srtp->addItem(QStringLiteral("Авто"), "auto"); srtp->addItem("WRAP-SRTP", "wrap"); srtp->addItem("DTLS-SRTP", "dtls");
    form->addRow("SRTP", srtp);
    customTurnIps = new QLineEdit(this);
    form->addRow(QStringLiteral("Собственные IP TURN"), customTurnIps);
    connect(provider, &QComboBox::activated, this, [this] {
        if (provider->currentData() == "max" && !ConfirmMaxRisk(this)) provider->setCurrentIndex(0);
    });
    connect(provider, &QComboBox::currentIndexChanged, this, [this] { fillAccounts(); updateMode(); });
    connect(source, &QComboBox::currentIndexChanged, this, [this] { updateMode(); });
}

void EditMRTT::showRow(QWidget *field, bool visible) {
    field->setVisible(visible);
    if (auto *label = form->labelForField(field)) label->setVisible(visible);
}

// The lab's accounts of the chosen service; none chosen is the first one, as in the other relay profiles.
void EditMRTT::fillAccounts() {
    const auto wanted = provider->currentData().toString();
    const auto chosen = account->currentData().toString();
    const QSignalBlocker blocker(account);
    account->clear();
    QString ignored;
    for (const auto &entry : RelayAccounts(&ignored)) {
        const auto item = entry.toObject();
        if (item["provider"] != wanted || !item["linked"].toBool()) continue;
        if (account->count() == 0) account->addItem(QStringLiteral("Первый аккаунт %1 (по умолчанию)").arg(wanted.toUpper()), QString());
        account->addItem(item["name"].toString(), item["id"].toString());
    }
    if (account->count() == 0) account->addItem(QStringLiteral("Нет привязанных аккаунтов %1").arg(wanted.toUpper()), QString());
    account->setCurrentIndex(qMax(0, account->findData(chosen)));
}

void EditMRTT::updateMode() {
    auto *o = ent ? dynamic_cast<Configs::mrtt *>(ent->outbound.get()) : nullptr;
    const bool teams = provider->currentData().toString() == "teams";
    const bool serverAvailable = !teams && o && o->HasServerBinding();
    showRow(source, serverAvailable);
    const bool server = serverAvailable && source->currentData().toBool();
    showRow(account, !server && !teams);
    const auto name = provider->currentData().toString().toUpper();
    if (teams) modeHint->setText(QStringLiteral("Гостевой вход в VK Teams. Аккаунт VK не используется."));
    else if (server) modeHint->setText(QStringLiteral("Звонок создаёт аккаунт %1 владельца сервера. TURN приходит через MDTT или HTTPS, свой аккаунт не нужен.").arg(name));
    else if (account->currentData().toString().isEmpty() && account->count() == 1 && account->itemText(0).startsWith(QStringLiteral("Нет")))
        modeHint->setText(QStringLiteral("Профиль сохранится, но для подключения привяжите аккаунт %1 в лаборатории аккаунтов.").arg(name));
    else modeHint->setText(QStringLiteral("Звонок создаёт ваш аккаунт %1 из лаборатории аккаунтов, без анонимного входа.").arg(name));
}

void EditMRTT::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent = std::move(profile);
    auto *o = dynamic_cast<Configs::mrtt *>(ent->outbound.get());
    if (!o) return;
    password->setText(o->password);
    {
        const QSignalBlocker blocker(provider);
        provider->setCurrentIndex(qMax(0, provider->findData(o->provider)));
    }
    source->setCurrentIndex(o->useServer ? 0 : 1);
    fillAccounts();
    account->setCurrentIndex(qMax(0, account->findData(RelayProfileAccount("mrtt", o->server, o->server_port, o->password))));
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
    if (!Configs::mrtt::ValidPassword(password->text())) return invalid(QStringLiteral("Пароль: без «|» и управляющих символов, не длиннее 256 байт."));
    o->password = password->text();
    o->provider = provider->currentData().toString();
    o->useServer = source->currentData().toBool();
    o->workers = workers->value();
    o->turnTransport = transport->currentData().toString();
    o->srtpMode = srtp->currentData().toString();
    o->customTurnIps = customTurnIps->text().trimmed();
    if (o->provider != "teams" && !(o->useServer && o->HasServerBinding())) RelaySetProfileAccount("mrtt", get_edit_text_serverAddress().trimmed(), p, account->currentData().toString(), o->password);
    return true;
}

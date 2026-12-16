#include "include/ui/profile/edit_freeturn.h"
#include "include/configs/outbounds/freeturn.h"
#include <QFormLayout>
#include <QStandardItemModel>
#include "include/global/Configs.hpp"
#include "include/ui/setting/dialog_vk_relay.h"
namespace {
QComboBox *combo(QWidget *parent, const QList<QPair<QString, QString>> &items) {
    auto *box = new QComboBox(parent);
    for (const auto &[value, label] : items) box->addItem(label, value);
    return box;
}
void pick(QComboBox *box, const QString &value) { if (const int index = box->findData(value); index >= 0) box->setCurrentIndex(index); }
}
EditFreeTurn::EditFreeTurn(QWidget *parent) : QWidget(parent) {
    form = new QFormLayout(this);
    provider = combo(this, {{"vk", QStringLiteral("Через TURN звонка VK")}, {"direct", QStringLiteral("Напрямую к серверу")}});
    tunnelMode = combo(this, {{"udp", QStringLiteral("UDP: встроенный WireGuard")}, {"tcp", QStringLiteral("TCP: первое звено цепочки")}});
    tunnelMode->setToolTip(QStringLiteral("В режиме TCP сервер пересылает потоки своему Xray: поставьте этот профиль первым звеном цепочки перед профилем VLESS и т.п."));
    relayTransport = combo(this, {{"tcp", "TCP/TLS"}, {"udp", "UDP"}});
    obfProfile = combo(this, {{"none", QStringLiteral("Нет")}, {"rtpopus3", "rtpopus3"}, {"rtpopus2", "rtpopus2"}, {"rtpopus", "rtpopus"}});
    dnsMode = combo(this, {{"auto", QStringLiteral("Автоматически")}, {"plain", "UDP/53"}, {"doh", "DNS-over-HTTPS"}});
    wgConfig = new QPlainTextEdit(this); wgConfig->setMinimumHeight(110); wgConfig->setPlaceholderText("[Interface]\nPrivateKey = ...\n\n[Peer]\nPublicKey = ...");
    obfKey = new QLineEdit(this); clientId = new QLineEdit(this); dnsServers = new QLineEdit(this); turnHost = new QLineEdit(this);
    clientId->setPlaceholderText(QStringLiteral("Создаётся автоматически"));
    threads = new QSpinBox(this); threads->setRange(0, 256);
    streamsPerCred = new QSpinBox(this); streamsPerCred->setRange(0, 256);
    obfTiming = new QSpinBox(this); obfTiming->setRange(0, 1000);
    bond = new QCheckBox(QStringLiteral("Объединять сессии (bond)"), this);
    manualCaptcha = new QCheckBox(QStringLiteral("Ручная капча"), this);
    form->addRow(QStringLiteral("Источник потоков"), provider);
    // FreeTurn 5 joins calls from a signed-in account only: there is no hash mode and no captcha.
    auto *account = RelayAccountPicker(this);
    if (const int hashes = account->findData(QStringLiteral("hashes")); hashes >= 0) account->removeItem(hashes);
    if (account->count() == 0) account->addItem(QStringLiteral("Привяжите аккаунт VK в лаборатории аккаунтов"), QString());
    account->addItem(QStringLiteral("VK Teams (без аккаунта)"), QStringLiteral("teams"));
    account->setEnabled(true);
    form->addRow(QStringLiteral("Источник TURN"), account);
    setHashCount(6);
    form->addRow(QStringLiteral("Конфигурация WireGuard или AmneziaWG (пусто: свой VPN-профиль в цепочке)"), wgConfig);
    form->addRow(QStringLiteral("Режим"), tunnelMode);
    form->addRow(bond);
    form->addRow(QStringLiteral("Транспорт до TURN"), relayTransport);
    form->addRow(QStringLiteral("Потоки"), threads);
    form->addRow(QStringLiteral("Потоков на учётку"), streamsPerCred);
    form->addRow(QStringLiteral("Обфускация"), obfProfile);
    form->addRow(QStringLiteral("Ключ обфускации (64 HEX)"), obfKey);
    form->addRow(QStringLiteral("Задержка обфускации, мс"), obfTiming);
    form->addRow("Client ID", clientId);
    form->addRow(QStringLiteral("DNS клиента"), dnsMode);
    form->addRow(QStringLiteral("DNS-серверы клиента"), dnsServers);
    form->addRow(QStringLiteral("TURN-сервер (необязательно)"), turnHost);
    manualCaptcha->hide();
    connect(provider, &QComboBox::currentIndexChanged, this, [this] { updateSource(); });
    updateSource();
}
void EditFreeTurn::setHashCount(int count) {
    while (hashes.size() < count) {
        auto *field = new QLineEdit(this);
        field->setPlaceholderText(QStringLiteral("https://vk.com/call/join/…"));
        // After the last field already there, so a longer list keeps its order.
        int row = 2;
        if (!hashes.isEmpty()) { QFormLayout::ItemRole role; form->getWidgetPosition(hashes.last(), &row, &role); ++row; }
        form->insertRow(row, QStringLiteral("Ссылка на звонок VK %1").arg(hashes.size() + 1), field);
        hashes << field;
    }
}
void EditFreeTurn::updateSource() {
    const bool calls = provider->currentData() != "direct";
    // QFormLayout::setRowVisible needs Qt 6.4; the legacy builds use 6.2.
    const auto show = [this](QWidget *field, bool on) {
        field->setVisible(on);
        if (auto *label = form->labelForField(field)) label->setVisible(on);
    };
    for (auto *field : hashes) show(field, calls);
    // Direct to the server takes no VK account either.
    if (auto *account = findChild<QComboBox *>("relayAccountPicker")) show(account, calls);
}
void EditFreeTurn::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent = std::move(profile); const auto *o = dynamic_cast<Configs::freeturn *>(ent->outbound.get()); if (!o) return;
    pick(provider, o->provider); pick(tunnelMode, o->tunnelMode); pick(relayTransport, o->relayTransport); pick(obfProfile, o->obfProfile); pick(dnsMode, o->dnsMode);
    const auto calls = QString(o->links).replace(',', '\n').split('\n', Qt::SkipEmptyParts);
    setHashCount(std::max<qsizetype>(6, calls.size()));
    for (int i = 0; i < hashes.size(); ++i) hashes[i]->setText(i < calls.size() ? calls[i].trimmed() : QString());
    updateSource();
    wgConfig->setPlainText(o->wgConfig); obfKey->setText(o->obfKey); clientId->setText(o->clientId);
    dnsServers->setText(o->dnsServers); turnHost->setText(o->turnHost); threads->setValue(o->threads); streamsPerCred->setValue(o->streamsPerCred);
    obfTiming->setValue(o->obfTiming); bond->setChecked(o->bond); manualCaptcha->setChecked(o->manualCaptcha);
    if (auto *account = findChild<QComboBox *>("relayAccountPicker"))
        account->setCurrentIndex(qMax(0, account->findData(RelayProfileAccount("freeturn", o->server, o->server_port, {}, o->preferTeams ? "teams" : ""))));
}
bool EditFreeTurn::onEnd() {
    auto *o = dynamic_cast<Configs::freeturn *>(ent->outbound.get()); if (!o) return false;
    o->hashSource = QStringLiteral("manual"); o->provider = provider->currentData().toString(); o->tunnelMode = tunnelMode->currentData().toString();
    o->relayTransport = relayTransport->currentData().toString(); o->obfProfile = obfProfile->currentData().toString(); o->dnsMode = dnsMode->currentData().toString();
    QStringList calls;
    for (auto *field : hashes) if (const auto text = field->text().trimmed(); !text.isEmpty()) calls << text;
    o->links = calls.join('\n'); o->wgConfig = wgConfig->toPlainText().trimmed(); o->obfKey = obfKey->text().trimmed(); o->clientId = clientId->text().trimmed();
    o->dnsServers = dnsServers->text().trimmed(); o->turnHost = turnHost->text().trimmed(); o->threads = threads->value(); o->streamsPerCred = streamsPerCred->value();
    o->obfTiming = obfTiming->value(); o->bond = bond->isChecked(); o->manualCaptcha = manualCaptcha->isChecked();
    if (const auto error = o->Validate(); !error.isEmpty()) { MessageBoxWarning("FreeTurn", error); return false; }
    if (auto *account = findChild<QComboBox *>("relayAccountPicker")) o->preferTeams = account->currentData().toString() == "teams";
    RelaySaveProfileAccount(findChild<QComboBox *>("relayAccountPicker"), "freeturn", get_edit_text_serverAddress().trimmed(), get_edit_text_serverPort().toInt());
    return true;
}

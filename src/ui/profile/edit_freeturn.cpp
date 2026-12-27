#include "include/global/RuText.h"
#include "include/ui/profile/edit_freeturn.h"
#include "include/configs/outbounds/freeturn.h"
#include <QFormLayout>
#include <QPushButton>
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
    provider = combo(this, {{"vk", RuText("Через TURN звонка")}, {"direct", RuText("Напрямую к серверу")}});
    tunnelMode = combo(this, {{"udp", RuText("UDP: встроенный WireGuard")}, {"tcp", RuText("TCP: первое звено цепочки")}});
    tunnelMode->setToolTip(RuText("В режиме TCP сервер пересылает потоки своему Xray: поставьте этот профиль первым звеном цепочки перед профилем VLESS и т.п."));
    relayTransport = combo(this, {{"tcp", "TCP/TLS"}, {"udp", "UDP"}});
    obfProfile = combo(this, {{"none", RuText("Нет")}, {"rtpopus3", "rtpopus3"}, {"rtpopus2", "rtpopus2"}, {"rtpopus", "rtpopus"}});
    dnsMode = combo(this, {{"auto", RuText("Автоматически")}, {"plain", "UDP/53"}, {"doh", "DNS-over-HTTPS"}});
    wgConfig = new QPlainTextEdit(this); wgConfig->setMinimumHeight(110); wgConfig->setPlaceholderText("[Interface]\nPrivateKey = ...\n\n[Peer]\nPublicKey = ...");
    obfKey = new QLineEdit(this); clientId = new QLineEdit(this); dnsServers = new QLineEdit(this); turnHost = new QLineEdit(this);
    clientId->setPlaceholderText(RuText("Создаётся автоматически"));
    threads = new QSpinBox(this); threads->setRange(0, 256);
    streamsPerCred = new QSpinBox(this); streamsPerCred->setRange(0, 256);
    obfTiming = new QSpinBox(this); obfTiming->setRange(0, 1000);
    bond = new QCheckBox(RuText("Объединять сессии (bond)"), this);
    manualCaptcha = new QCheckBox(RuText("Ручная капча"), this);
    form->addRow(RuText("Источник потоков"), provider);
    // FreeTurn 5 has no hash mode and no captcha: its TURN is an account's or that of guest calls.
    auto *account = RelayAccountPicker(this);
    form->addRow(RuText("Источник TURN"), account);
    form->addRow(QString(), RelayAddAccountButtons(account));
    setHashCount(6);
    form->addRow(RuText("Конфигурация WireGuard или AmneziaWG (пусто: свой VPN-профиль в цепочке)"), wgConfig);
    form->addRow(RuText("Режим"), tunnelMode);
    form->addRow(bond);
    form->addRow(RuText("Транспорт до TURN"), relayTransport);
    form->addRow(RuText("Потоки"), threads);
    form->addRow(RuText("Потоков на учётку"), streamsPerCred);
    form->addRow(RuText("Обфускация"), obfProfile);
    form->addRow(RuText("Ключ обфускации (64 HEX)"), obfKey);
    form->addRow(RuText("Задержка обфускации, мс"), obfTiming);
    form->addRow("Client ID", clientId);
    form->addRow(RuText("DNS клиента"), dnsMode);
    form->addRow(RuText("DNS-серверы клиента"), dnsServers);
    form->addRow(RuText("TURN-сервер (необязательно)"), turnHost);
    manualCaptcha->hide();
    connect(provider, &QComboBox::currentIndexChanged, this, [this] { updateSource(); });
    updateSource();
}
void EditFreeTurn::setHashCount(int count) {
    while (hashes.size() < count) {
        auto *field = new QLineEdit(this);
        field->setPlaceholderText(QStringLiteral("https://vk.com/call/join/…"));
        // After the last field already there, so a longer list keeps its order.
        int row = 3;
        if (!hashes.isEmpty()) { QFormLayout::ItemRole role; form->getWidgetPosition(hashes.last(), &row, &role); ++row; }
        form->insertRow(row, RuText("Ссылка на звонок VK %1").arg(hashes.size() + 1), field);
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
    // Direct to the server takes no account either.
    if (auto *account = findChild<QComboBox *>("relayAccountPicker")) show(account, calls);
    if (auto *add = findChild<QWidget *>("relayAddAccount")) show(add, calls);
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
        RelaySelectAccount(account, RelayProfileAccount("freeturn", o->server, o->server_port, {}, RelayDefaultSource(o->preferTeams, o->preferMax)));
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
    if (auto *account = findChild<QComboBox *>("relayAccountPicker")) { o->preferTeams = account->currentData().toString() == "teams"; o->preferMax = account->currentData().toString() == RelayAnyMax; }
    RelaySaveProfileAccount(findChild<QComboBox *>("relayAccountPicker"), "freeturn", get_edit_text_serverAddress().trimmed(), get_edit_text_serverPort().toInt());
    return true;
}

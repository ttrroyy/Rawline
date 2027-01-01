#include "include/ui/profile/edit_sstp.h"
#include "include/configs/outbounds/sstp.h"
#include "include/configs/outbounds/ipsec.h"
#include "include/global/RuText.h"
#include <QFormLayout>
EditSSTP::EditSSTP(QWidget *parent) : QWidget(parent) {
    auto *form = new QFormLayout(this);
    username = new QLineEdit(this); password = new QLineEdit(this); password->setEchoMode(QLineEdit::Password);
    sni = new QLineEdit(this); sni->setPlaceholderText(tr("Same as server address"));
    insecure = new QCheckBox(tr("Allow insecure TLS certificate"), this);
    serverDNS = new QCheckBox(tr("Use VPN server DNS"), this);
    serverDNS->setToolTip(tr("Use DNS received from this VPN server for remote queries. Other routing rules and saved DNS settings stay unchanged."));
    form->addRow(tr("Username"), username); form->addRow(tr("Password"), password);
    form->addRow("SNI", sni); form->addRow(insecure);
    form->addRow(serverDNS);
    psk = new QLineEdit(this); psk->setEchoMode(QLineEdit::Password);
    localID = new QLineEdit(this); remoteID = new QLineEdit(this);
    ca = new QPlainTextEdit(this); ca->setFixedHeight(65);
    encryption = new QCheckBox(RuText("Требовать шифрование MPPE"), this);
    encryption->setToolTip(RuText("PPTP считается слабо защищённым и работает только с правами администратора. Выключайте, только если сервер не умеет шифровать."));
    form->addRow(encryption);
    form->addRow(tr("Pre-shared key"), psk); form->addRow(tr("Local identity"), localID);
    form->addRow(tr("Server identity"), remoteID); form->addRow(tr("CA certificate (PEM)"), ca);
}
void EditSSTP::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent = std::move(profile);
    auto *form = static_cast<QFormLayout *>(layout());
    const auto *vpn = dynamic_cast<Configs::ipsec *>(ent->outbound.get());
    const auto showRow = [&](QWidget *field, bool visible) {
        field->setVisible(visible);
        if (auto *label = form->labelForField(field)) label->setVisible(visible);
    };
    for (auto *field : {static_cast<QWidget *>(sni), static_cast<QWidget *>(insecure), static_cast<QWidget *>(serverDNS)}) showRow(field, !vpn);
    showRow(psk, vpn && !vpn->pptp);
    showRow(encryption, vpn && vpn->pptp);
    for (auto *field : {static_cast<QWidget *>(localID), static_cast<QWidget *>(remoteID), static_cast<QWidget *>(ca)}) showRow(field, vpn && !vpn->l2tp && !vpn->pptp);
    if (vpn) {
        encryption->setChecked(!vpn->noEncryption);
        psk->setPlaceholderText(vpn->l2tp ? RuText("Пусто: обычный L2TP без шифрования") : QString());
        username->setText(vpn->username); password->setText(vpn->password); psk->setText(vpn->psk);
        localID->setText(vpn->localID); remoteID->setText(vpn->remoteID); ca->setPlainText(vpn->ca);
        return;
    }
    const auto *o = dynamic_cast<Configs::sstp *>(ent->outbound.get()); if (!o) return;
    username->setText(o->username); password->setText(o->password); sni->setText(o->sni); insecure->setChecked(o->allowInsecure);
    serverDNS->setChecked(o->useServerDNS);
}
bool EditSSTP::onEnd() {
    if (auto *vpn = dynamic_cast<Configs::ipsec *>(ent->outbound.get())) {
        vpn->username = username->text().trimmed(); vpn->password = password->text(); vpn->psk = psk->text();
        vpn->localID = localID->text().trimmed(); vpn->remoteID = remoteID->text().trimmed(); vpn->ca = ca->toPlainText();
        vpn->noEncryption = vpn->pptp && !encryption->isChecked();
        const auto error = vpn->authenticationError();
        if (!error.isEmpty()) {
            MessageBoxWarning(vpn->DisplayType(), error);
            return false;
        }
        return true;
    }
    auto *o = dynamic_cast<Configs::sstp *>(ent->outbound.get()); if (!o) return false;
    o->username = username->text().trimmed(); o->password = password->text(); o->sni = sni->text().trimmed(); o->allowInsecure = insecure->isChecked();
    o->useServerDNS = serverDNS->isChecked();
    if (o->username.isEmpty() || o->password.isEmpty()) { MessageBoxWarning("SSTP", tr("Username and password are required")); return false; }
    return true;
}

#pragma once

#include "include/configs/common/Outbound.h"
#include <QObject>

namespace Configs {
class ipsec : public outbound {
public:
    explicit ipsec(const QString &type) : l2tp(type == "l2tp"), pptp(type == "pptp") { server_port = defaultPort(); }
    const bool l2tp, pptp;
    QString username, password, psk, localID, remoteID, ca;
    // PPTP only: agree to a server without MPPE.
    bool noEncryption = false;

    // The core takes 1701 and 500 alike for L2TP: the key exchange of IPsec is always on 500, the plain protocol on 1701.
    int defaultPort() const { return pptp ? 1723 : l2tp ? 1701 : 500; }
    QString protocol() const { return pptp ? "pptp" : l2tp ? "l2tp" : "ikev2"; }
    // L2TP without a key is the plain protocol of home routers and providers.
    QString DisplayType() override { return pptp ? "PPTP" : !l2tp ? "IKEv2" : psk.isEmpty() ? "L2TP" : "L2TP/IPsec"; }
    SecurityInfo GetSecurity() override {
        if (pptp) return {DisplayType(), noEncryption ? QString() : QString("MPPE"), noEncryption ? SecurityLevel::None : SecurityLevel::Weak};
        if (l2tp && psk.isEmpty()) return {DisplayType(), {}, SecurityLevel::None};
        return {DisplayType(), "IPsec", SecurityLevel::Secure};
    }
    QString authenticationError() const {
        if ((l2tp || pptp) && (username.isEmpty() || password.isEmpty()))
            return QObject::tr("Username and password are required");
        if (!l2tp && !pptp && (psk.isEmpty() ? (username.isEmpty() || password.isEmpty()) :
            (localID.isEmpty() || !username.isEmpty() || !password.isEmpty())))
            return QObject::tr("IKEv2 requires a username and password, or a pre-shared key with a local identity.");
        return {};
    }
    QString validationError() const {
        if (server.trimmed().isEmpty() || server_port < 1 || server_port > 65535)
            return QObject::tr("Enter a server address and port.");
        return authenticationError();
    }
    bool ParseFromJson(const QJsonObject &o) override {
        if (o["type"] != protocol()) return false;
        outbound::ParseFromJson(o);
        server_port = o["server_port"].toInt(defaultPort());
        noEncryption = o["no_encryption"].toBool();
        username = o["username"].toString();
        password = o["password"].toString();
        psk = o["psk"].toString();
        localID = o["local_id"].toString();
        remoteID = o["remote_id"].toString();
        ca = o["ca"].toString();
        return validationError().isEmpty();
    }
    QJsonObject ExportToJson() override {
        auto o = outbound::ExportToJson();
        o["type"] = protocol();
        o["username"] = username; o["password"] = password;
        if (!pptp) o["psk"] = psk;
        else if (noEncryption) o["no_encryption"] = true;
        if (!l2tp && !pptp) { o["local_id"] = localID; o["remote_id"] = remoteID; o["ca"] = ca; }
        return o;
    }
    BuildResult Build() override {
        auto o = ExportToJson();
        o.remove("tag");
        return {o, validationError()};
    }
    bool SupportsCredentialStrip() const override { return true; }
    void StripCredentials() override { password.clear(); psk.clear(); }
};
}

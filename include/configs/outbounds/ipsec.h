#pragma once

#include "include/configs/common/Outbound.h"
#include <QObject>

namespace Configs {
class ipsec : public outbound {
public:
    explicit ipsec(bool l2tp) : l2tp(l2tp) { server_port = 500; }
    const bool l2tp;
    QString username, password, psk, localID, remoteID, ca;

    QString protocol() const { return l2tp ? "l2tp" : "ikev2"; }
    QString DisplayType() override { return l2tp ? "L2TP/IPsec" : "IKEv2"; }
    SecurityInfo GetSecurity() override { return {DisplayType(), "IPsec", SecurityLevel::Secure}; }
    QString authenticationError() const {
        if (l2tp && (psk.isEmpty() || username.isEmpty() || password.isEmpty()))
            return QObject::tr("L2TP/IPsec requires a pre-shared key, username and password.");
        if (!l2tp && (psk.isEmpty() ? (username.isEmpty() || password.isEmpty()) :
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
        server_port = o["server_port"].toInt(500);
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
        o["username"] = username; o["password"] = password; o["psk"] = psk;
        if (!l2tp) { o["local_id"] = localID; o["remote_id"] = remoteID; o["ca"] = ca; }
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

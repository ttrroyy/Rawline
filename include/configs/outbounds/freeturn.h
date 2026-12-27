#pragma once
#include "include/configs/outbounds/extracore.h"
#include <QJsonObject>
namespace Configs {
class freeturn : public extracore {
public:
    freeturn();
    // "auto": the linked VK account's call, made when connecting; "manual": the links.
    QString hashSource = "manual";
    QString provider = "vk", links, relayTransport = "tcp", tunnelMode = "udp", obfProfile = "none", obfKey, clientId, dnsMode = "auto", dnsServers, turnHost, wgConfig;
    int threads = 12, streamsPerCred = 12, obfTiming = 0;
    bool bond = false, manualCaptcha = false;
    // VK Teams instead of a VK account: TURN from guest VK Teams calls (freeturn/teams.go).
    bool preferTeams = false;
    bool preferMax = false;
    // Where this profile takes its TURN, once chosen in it (RelayOwnSource).
    QString turnSource;
    QJsonObject kcp;
    bool ParseFromJson(const QJsonObject &) override;
    bool ParseFromLink(const QString &) override;
    QJsonObject ExportToJson() override;
    QJsonObject ExportIdentity() override;
    QString ExportToLink() override;
    QString DisplayType() override { return provider == "direct" ? QStringLiteral("FreeTurn (Direct)") : QStringLiteral("FreeTurn (VK)"); }
    /** What makes a profile storable; a call link or WireGuard configuration may still come later. */
    QString Validate() const;
    /** Links from the hash screen and the bare hashes people paste are call links too. */
    static QString CallLink(const QString &hash) { return hash.contains('/') ? hash : "https://vk.com/call/join/" + hash; }
    QString Prepare();
    BuildResult Build() override;
    bool SupportsCredentialStrip() const override { return true; }
    void StripCredentials() override { obfKey.clear(); wgConfig.clear(); clientId.clear(); }
private:
    QStringList linkList() const;
    QString bridgeAuth;
};
}

#pragma once
#include "include/configs/outbounds/extracore.h"
#include <QStringList>
#include <QUuid>

namespace Configs {
// Seals or opens the payload of a csqtt:// link with the qwdtt helper.
QString csqttSharePayload(const QString &value, bool encrypt);

class csqtt : public extracore {
public:
    csqtt();
    QString password;
    // Shared qWDTT account binding; auto_js uses a launch-only token unless the link provides one.
    QString hashSource = "manual";
    QString vkAccessToken;
    int autoHashCount = 1;
    QStringList hashes;
    int workers = 10;
    bool turnTCP = false;
    QString obfs = "unified";
    QString turnTransport = "udp";
    QString srtpMode = "auto";
    QString fingerprint = "firefox";
    QString clientIds = "8202606,6287487";
    QString customTurnIps;
    QString vkAnonPath = "vkcalls";
    QString captchaMode = "auto";
    // Sanity over TCP/TLS: how the first bytes of the stream are written (off, light, medium, heavy).
    QString dpiSplit = "off";
    // The client the server speaks: "2.5.0" (2.5.x), "2.5.3" and "3.0.0" (csqttr), "2.6.0" (Sanity, DTLS keys
    // bound to the password) or "2.1.9", the original device-bound protocol. Empty: the link did not say, ask on connect.
    QString version = "2.5.0";
    QString deviceID;
    // VK Teams instead of a VK account: the bridge takes TURN from a guest VK Teams call (qwdtt/turn_account.go).
    bool preferTeams = false;
    bool preferMax = false;
    // Where this profile takes its TURN, once chosen in it (RelayOwnSource).
    QString turnSource;
    static int MaxWorkers(int count) { return 100; }
    static int NormalizeWorkers(int requested, int count) { return requested <= 5 ? 5 : qMax(5, qMin(requested, 100)/10*10); }
    static QStringList NormalizeHashes(const QStringList &input);
    bool ParseFromLink(const QString &) override;
    bool ParseFromJson(const QJsonObject &) override;
    QJsonObject ExportToJson() override;
    QJsonObject ExportIdentity() override;
    QString ExportToLink() override;
    QString DisplayType() override {
        return VersionName(version) + " (" + turnTransport.toUpper() + ")";
    }
    static const QList<ServerVersion> &Versions();
    // The name on a profile: the protocol, then the version or the engine; "CSQTT ???" while it is unknown.
    static QString VersionName(const QString &version);
    QList<ServerVersion> UnknownVersion() const override { return version.isEmpty() ? Versions() : QList<ServerVersion>{}; }
    void ChooseVersion(const QString &value) override { version = value; }
    SecurityInfo GetSecurity() override { return {"CSQTT " + srtpMode.toUpper(), "TURN " + turnTransport.toUpper(), SecurityLevel::Secure}; }
    QString Prepare();
    BuildResult Build() override;
    bool SupportsCredentialStrip() const override { return true; }
    void StripCredentials() override { password.clear(); hashes.clear(); deviceID.clear(); vkAccessToken.clear(); }
private:
    QString bridgeAuth;
};
}

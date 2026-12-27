#pragma once
#include "include/configs/outbounds/extracore.h"
#include <QJsonObject>
#include <QStringList>

namespace Configs {
// MRTT 1.3: TURN of a bound VK or MAX account, the client's own or the server's (server binding over MDTT).
// Links and modes follow the MRTT app: LegacyMrttLink, TurnBindings and TunnelManager.
class mrtt : public extracore {
public:
    static constexpr int MaxWorkers = 100, DefaultWorkers = 9, BindingPort = 56002;
    mrtt();
    QString password;
    // vk or max: whose call gives TURN.
    QString provider = "vk";
    // The account of that service this profile uses, once chosen in it (RelayOwnSource).
    QString turnSource;
    // The link's server access (sa): pin, bp, prov, dns, dk. With dns+dk the server's account can serve this profile.
    QString serverAccess;
    // A v3 link's server binding (ProfileTurnBindings JSON), as the app stores it.
    QString binding;
    // Server binding when the link has one; otherwise, or when switched off, the client's account.
    bool useServer = true;
    int workers = DefaultWorkers;
    int clientPort = 9000;
    QString diagKey;
    QString turnTransport = "udp";
    QString srtpMode = "auto";
    QString customTurnIps;
    static bool ValidPassword(const QString &password);
    /** The original link's encryption, through the bundled helper: mrtt:// or mrttsub:// for plain text, plain text for a link. */
    static QString SharePayload(const QString &value, bool encrypt);
    static QString WithPeerPort(const QString &link, int port);
    /** bindingKey of the app and bindingSecret of the server: SHA-256 of the provider and the config password. */
    static QString BindingGrant(const QString &provider, const QString &password);
    /** The server binding this profile can use for provider, or an empty object; error says why one is unusable. */
    QJsonObject ServerBinding(const QString &provider, QString *error) const;
    bool HasServerBinding() const;
    bool ParseFromLink(const QString &) override;
    bool ParseFromJson(const QJsonObject &) override;
    QJsonObject ExportToJson() override;
    QJsonObject ExportIdentity() override;
    QString ExportToLink() override;
    QString DisplayType() override;
    SecurityInfo GetSecurity() override { return {"MRTT " + srtpMode.toUpper(), provider.toUpper(), SecurityLevel::Secure}; }
    QString Prepare();
    BuildResult Build() override;
    bool SupportsCredentialStrip() const override { return true; }
    void StripCredentials() override { password.clear(); serverAccess.clear(); binding.clear(); }
private:
    QString bridgeAuth;
};
}

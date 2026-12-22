#pragma once

#include "include/configs/common/Outbound.h"

namespace Configs
{
    namespace Checks {
        // SOCKS4 sends only a user ID, and SOCKS5 sends the password only together with a user name.
        QString SocksAuth(int version, const QString &username, const QString &password);
    }

    class socks : public outbound
    {
        public:
        QString username;
        QString password;
        int version = 5;
        // With version 4: SOCKS4a, the server resolves host names (plain SOCKS4 makes the core resolve them).
        bool socks4a = false;
        bool uot = false;
        // The core dials the current default network's gateway on server_port; the server address goes unused. Not with Phobos.
        bool use_gateway = false;
        [[nodiscard]] bool GatewayActive() const { return use_gateway && phobos_key.isEmpty(); }

        // Phobos SOCKS5 mode: the SOCKS5 server sits behind the obfuscator's client role; empty key is plain SOCKS.
        QString phobos_key;
        // NONE, STUN, MEDIA or TLS.
        QString phobos_masking;
        quint32 phobos_media_ssrc = 0;

        // The [instance] (mode = socks5) and [socks5] sections of a Phobos .conf.
        bool ParsePhobosConf(const QString& conf);

        bool ParseFromLink(const QString& link) override;
        bool ParseFromJson(const QJsonObject& object) override;
        bool ParseFromClash(const clash::Proxies& object) override;
        QString ExportToLink() override;
        QJsonObject ExportToJson() override;
        QJsonObject ExportIdentity() override;
        BuildResult Build() override;

        QString DisplayAddress() override;
        QString DisplayType() override;
        SecurityInfo GetSecurity() override;

        bool ServerAddressOptional() override { return GatewayActive(); }

        void Validate(Validation::Issues &issues) override;
    };
}

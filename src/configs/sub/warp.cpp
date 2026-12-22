#include <include/configs/sub/warp.h>
#include <include/api/RPC.h>
#include <include/configs/generate.h>
#include <include/database/GroupsRepo.h>
#include <include/database/ProfilesRepo.h>
#include <include/database/RoutesRepo.h>
#include <include/global/Configs.hpp>
#include <include/global/HTTPRequestHelper.hpp>
#include <include/global/RunningProfiles.hpp>
#include <include/global/LocalNetwork.hpp>
#include <QMessageBox>
#include <QObject>
#include <QUrl>
#include <algorithm>

namespace Configs_network {
    namespace {
        QString warpProxy(QString *error) {
            if (!RequestUsesMixedInbound(false, error)) return {};
            const auto &settings = Configs::dataManager->settingsRepo;
            QString host = LocalNetwork::InboundConnectHost();
            if (host.contains(':')) host = "[" + host + "]";
            QString credentials;
            if (settings->inbound_auth) {
                credentials = QString::fromLatin1(QUrl::toPercentEncoding(settings->inbound_user)) + ":" +
                              QString::fromLatin1(QUrl::toPercentEncoding(settings->inbound_pass)) + "@";
            }
            return "http://" + credentials + host + ":" + QString::number(settings->inbound_socks_port);
        }
    }

    std::shared_ptr<WarpIdentity> RegisterWarp(const QString &tunnelType, QString *error) {
        const auto proxy = warpProxy(error);
        if (!error->isEmpty()) return nullptr;

        bool rpcOK = false;
        const auto &settings = Configs::dataManager->settingsRepo;
        // The dialog validates the delay only while fragmenting is on.
        const auto fallbackDelay = settings->warp_api_tls_fragment ? settings->warp_api_tls_fragment_fallback_delay.trimmed() : QString();
        const auto reply = API::defaultClient->WarpRegister(&rpcOK, tunnelType, proxy, settings->warp_api_hosts,
                                                            settings->warp_api_tls_fragment, settings->warp_api_tls_record_fragment,
                                                            fallbackDelay);
        if (!rpcOK) {
            *error = QObject::tr("Failed to reach the core.");
            return nullptr;
        }
        if (const auto coreError = reply.error.value_or(""); !coreError.empty()) {
            *error = QString::fromStdString(coreError);
            return nullptr;
        }

        auto identity = std::make_shared<WarpIdentity>();
        identity->deviceId = QString::fromStdString(reply.device_id.value_or(""));
        identity->token = QString::fromStdString(reply.token.value_or(""));
        identity->privateKey = QString::fromStdString(reply.private_key.value_or(""));
        identity->peerPublicKey = QString::fromStdString(reply.peer_public_key.value_or(""));
        identity->endpoint = QString::fromStdString(reply.endpoint.value_or(""));
        identity->ipv4 = QString::fromStdString(reply.ipv4.value_or(""));
        identity->ipv6 = QString::fromStdString(reply.ipv6.value_or(""));
        for (const auto byte : reply.reserved) identity->reserved << byte;
        return identity;
    }

    QStringList GenerateWarpCamouflage(QString &error) {
        error.clear();
        bool rpcOK = false;
        const auto reply = API::defaultClient
            ? API::defaultClient->GenQuicSignature(&rpcOK, QStringLiteral("www.cloudflare.com"))
            : libcore::GenQuicSignatureResponse{};
        error = rpcOK ? QString::fromStdString(reply.error.value_or("")) : QObject::tr("Failed to reach the core.");
        QStringList packets;
        for (const auto &packet : reply.packets) packets << QString::fromStdString(packet);
        if (error.isEmpty() && (packets.isEmpty() || packets.size() > 5 || packets.contains(QString())))
            error = QObject::tr("The core returned an invalid QUIC signature.");
        if (!error.isEmpty()) {
            error = QObject::tr("Failed to generate WARP QUIC signature: %1").arg(error);
            return {};
        }
        return packets;
    }

    void ApplyWarpCamouflage(Configs::wireguard &outbound, const QStringList &packets) {
        outbound.enable_amnezia = true;
        outbound.jc = 4;
        outbound.jmin = 40;
        outbound.jmax = 70;
        // Cloudflare expects the standard WireGuard headers.
        outbound.h1 = "1";
        outbound.h2 = "2";
        outbound.h3 = "3";
        outbound.h4 = "4";
        const QList<QString *> fields = {&outbound.i1, &outbound.i2, &outbound.i3, &outbound.i4, &outbound.i5};
        for (qsizetype i = 0; i < fields.size(); ++i) *fields[i] = packets.value(i);
    }

    std::shared_ptr<Configs::Profile> MakeWarpProfile(const QString &mode, const QString &name, const WarpIdentity &identity,
                                                      const QStringList &packets) {
        const bool isMasque = mode == QLatin1String("masque");
        auto profile = Configs::ProfilesRepo::NewProfile(isMasque ? QStringLiteral("masque") : QStringLiteral("wireguard"));
        if (profile == nullptr || profile->outbound == nullptr) return nullptr;
        profile->outbound->name = name.trimmed();
        QStringList addresses;
        if (!identity.ipv4.isEmpty()) addresses << identity.ipv4.trimmed() + "/32";
        if (!identity.ipv6.isEmpty()) addresses << identity.ipv6.trimmed() + "/128";
        if (auto *outbound = profile->Masque(); isMasque && outbound != nullptr) {
            Configs::SplitWarpEndpoint(identity.endpoint, 443, outbound->server, outbound->server_port);
            outbound->private_key = identity.privateKey.trimmed();
            outbound->peer_public_key = identity.peerPublicKey.trimmed();
            outbound->address = addresses;
            outbound->mtu = 1280;
            return profile;
        }
        auto *outbound = profile->Wireguard();
        if (outbound == nullptr) return nullptr;
        Configs::SplitWarpEndpoint(identity.endpoint, 2408, outbound->server, outbound->server_port);
        outbound->private_key = identity.privateKey.trimmed();
        outbound->address = addresses;
        outbound->mtu = 1280;
        auto peer = std::make_shared<Configs::Peer>();
        peer->public_key = identity.peerPublicKey.trimmed();
        peer->address = outbound->server;
        peer->port = outbound->server_port;
        peer->reserved = identity.reserved;
        peer->persistent_keepalive = "10";
        outbound->peer = peer;
        if (mode == QLatin1String("amnezia")) ApplyWarpCamouflage(*outbound, packets);
        return profile;
    }

    bool IsWarpProfile(const Configs::Profile &profile) {
        if (profile.outbound == nullptr) return false;
        if (profile.Masque() != nullptr) return true;
        const auto *wireguard = profile.Wireguard();
        if (wireguard == nullptr || wireguard->peer == nullptr) return false;
        return wireguard->peer->public_key.trimmed() == QLatin1String("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=") ||
               wireguard->peer->address.trimmed().endsWith(QLatin1String(".cloudflareclient.com"), Qt::CaseInsensitive);
    }

    bool UsesWarp(const Configs::Profile &profile) {
        if (IsWarpProfile(profile)) return true;
        const auto &repo = Configs::dataManager->profilesRepo;
        const auto isWarp = [&repo](int id) {
            const auto hop = id >= 0 ? repo->GetProfile(id) : nullptr;
            return hop != nullptr && IsWarpProfile(*hop);
        };
        if (const auto *chain = profile.Chain(); chain != nullptr && std::any_of(chain->list.cbegin(), chain->list.cend(), isWarp)) return true;
        const auto group = Configs::dataManager->groupsRepo->GetGroup(profile.gid);
        return group != nullptr && (isWarp(group->front_proxy_id) || isWarp(group->landing_proxy_id));
    }

    bool ConnectionUsesWarp() {
        if (Configs::dataManager->settingsRepo->enable_warp) return true;
        const auto route = Configs::dataManager->routesRepo->GetRouteProfile(Configs::ActiveRouteId());
        if (route == nullptr) return false;
        return std::any_of(route->Rules.cbegin(), route->Rules.cend(), [](const auto &rule) {
            const auto target = rule != nullptr && rule->outboundID >= 0 ? Configs::dataManager->profilesRepo->GetProfile(rule->outboundID) : nullptr;
            return target != nullptr && UsesWarp(*target);
        });
    }

    void KeepOnUpdate(int profileId) {
        auto &kept = Configs::dataManager->settingsRepo->warp_kept_profiles;
        const auto id = QString::number(profileId);
        // Ids of deleted profiles leave the list here, so it never outgrows the profiles themselves.
        kept.removeIf([](const QString &old) { return Configs::dataManager->profilesRepo->GetProfile(old.toInt()) == nullptr; });
        if (!kept.contains(id)) kept << id;
        Configs::dataManager->settingsRepo->Save();
    }

    QSet<int> KeptOnUpdate() {
        QSet<int> ids;
        for (const auto &id : Configs::dataManager->settingsRepo->warp_kept_profiles) ids << id.toInt();
        return ids;
    }

    bool ConfirmWarpTerms(QWidget *parent) {
        const auto &settings = Configs::dataManager->settingsRepo;
        if (settings->warp_tos_accepted) return true;
        if (!IsGuiApp()) {
            LogHeadlessDialog(QStringLiteral("ConfirmWarpTerms"), QStringLiteral("Cloudflare WARP"),
                              QStringLiteral("Accept the Cloudflare WARP terms of service?"), QStringLiteral("false"));
            return settings->warp_tos_accepted;
        }

        QMessageBox box(QMessageBox::Question, QObject::tr("Cloudflare WARP"),
                        QObject::tr("Generating a WARP identity registers a new device with Cloudflare.<br><br>"
                                    "Do you accept the <a href=\"%1\">Cloudflare WARP terms of service</a>?")
                            .arg(QStringLiteral("https://www.cloudflare.com/application/terms/")),
                        QMessageBox::Yes | QMessageBox::No, parent);
        box.setTextFormat(Qt::RichText);
        box.setTextInteractionFlags(Qt::TextBrowserInteraction);
        if (box.exec() != QMessageBox::Yes) return false;

        settings->warp_tos_accepted = true;
        settings->Save();
        return true;
    }
}

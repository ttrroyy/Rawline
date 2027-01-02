#include <include/configs/sub/warp.h>
#include <include/api/RPC.h>
#include <include/configs/common/DnsTunnel.h>
#include <include/configs/generate.h>
#include <include/database/GroupsRepo.h>
#include <include/database/ProfilesRepo.h>
#include <include/database/RoutesRepo.h>
#include <include/global/Configs.hpp>
#include <include/global/HTTPRequestHelper.hpp>
#include <include/global/RuText.h>
#include <include/global/RunningProfiles.hpp>
#include <include/global/LocalNetwork.hpp>
#include <QMessageBox>
#include <QObject>
#include <QUrl>
#include <algorithm>
#include <optional>

namespace Configs_network {
    namespace {
        // throughRunning: the request must take the running profile, whatever the app's other requests do.
        QString warpProxy(QString *error, bool throughRunning = false) {
            if (!RequestUsesMixedInbound(throughRunning, error)) {
                if (throughRunning && error->isEmpty()) *error = QObject::tr("Request with proxy but the mixed inbound is disabled and Tun Mode is off.");
                return {};
            }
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

        libcore::TestReq testRequest(const Configs::BuildTestConfigResult &build) {
            libcore::TestReq test;
            for (const auto &tag : build.outboundTags) test.outbound_tags.push_back(tag.toStdString());
            test.config = QJsonObject2QString(build.coreConfig, false).toStdString();
            test.use_default_outbound = false;
            if (build.isXrayNeeded) test.xray_config = QJsonObject2QString(build.xrayConfig, false).toStdString();
            test.need_xray = build.isXrayNeeded;
            for (const auto &xray : build.xrayFullConfigs) test.xray_full_configs.push_back(xray.toStdString());
            test.xray_outbound_dns_strategy = build.xrayDnsStrategy.toStdString();
            return test;
        }

        // The test config that carries the request: the server's own, or for -1 a box with nothing but the direct outbound.
        std::optional<libcore::TestReq> requestCarrier(int serverId, QString *error) {
            const auto server = serverId >= 0 ? Configs::dataManager->profilesRepo->GetProfile(serverId) : nullptr;
            if (serverId >= 0 && (server == nullptr || server->outbound == nullptr)) {
                *error = QObject::tr("The profile no longer exists");
                return std::nullopt;
            }
            const auto build = server != nullptr ? Configs::BuildUrlTestConfig(server) : Configs::BuildTestConfig({});
            if (server == nullptr && build != nullptr) build->outboundTags = {QStringLiteral("direct")};
            if (build == nullptr || !build->error.isEmpty() || build->outboundTags.isEmpty()) {
                *error = build == nullptr ? QString() : build->error.isEmpty() ? build->skipReasons.value(serverId) : build->error;
                if (error->isEmpty()) *error = QObject::tr("the profile settings are invalid");
                return std::nullopt;
            }
            return testRequest(*build);
        }

        std::shared_ptr<WarpIdentity> registerWarp(const QString &tunnelType, const QString &proxy,
                                                   const std::optional<libcore::TestReq> &via, bool fragment, QString *error) {
            bool rpcOK = false;
            const auto &settings = Configs::dataManager->settingsRepo;
            // The dialog validates the delay only while fragmenting is on.
            const auto fallbackDelay = fragment && settings->warp_api_tls_fragment ? settings->warp_api_tls_fragment_fallback_delay.trimmed() : QString();
            const auto reply = API::defaultClient->WarpRegister(&rpcOK, tunnelType, proxy, settings->warp_api_hosts,
                                                                fragment && settings->warp_api_tls_fragment,
                                                                fragment && settings->warp_api_tls_record_fragment,
                                                                fallbackDelay, via);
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
    }

    QString RunningInboundProxy() {
        QString error;
        return Configs::dataManager->settingsRepo->started_id >= 0 ? warpProxy(&error, true) : QString();
    }

    // A server in a program of its own has no test config: only the connection that already runs can carry a request.
    static bool RunsSeparately(int serverId) {
        const auto server = serverId >= 0 ? Configs::dataManager->profilesRepo->GetProfile(serverId) : nullptr;
        return server != nullptr && server->outbound != nullptr && server->outbound->IsExtraCore();
    }

    std::shared_ptr<WarpIdentity> RegisterWarp(const QString &tunnelType, QString *error, int serverId) {
        error->clear();
        if (serverId == WarpAsApp || (RunsSeparately(serverId) && Configs::dataManager->settingsRepo->started_id == serverId)) {
            const auto proxy = warpProxy(error, serverId >= 0);
            return error->isEmpty() ? registerWarp(tunnelType, proxy, std::nullopt, true, error) : nullptr;
        }
        const auto carrier = requestCarrier(serverId, error);
        // Fragmentation is for the user's own network; the tunnel hides the handshake by itself.
        return carrier.has_value() ? registerWarp(tunnelType, {}, carrier, serverId < 0, error) : nullptr;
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

    QString NewWarpCheckSession() {
        return QStringLiteral("warp-check-%1").arg(QUuid::createUuid().toString(QUuid::WithoutBraces));
    }

    void CancelWarpCheck(const QString &sessionId) {
        if (sessionId.isEmpty()) return;
        runOnNewThread([sessionId] {
            bool ok = false;
            if (API::defaultClient != nullptr) API::defaultClient->StopScan(&ok, sessionId);
        });
    }

    WarpCheck CheckWarp(const std::shared_ptr<Configs::Profile> &profile, int serverId, const QString &sessionId, const QString &url) {
        WarpCheck check;
        const auto build = Configs::BuildWarpCheckConfig(profile, serverId);
        if (!build.unsupported.isEmpty()) {
            check.unsupported = true;
            return check;
        }
        if (!build.error.isEmpty() || build.build == nullptr || build.build->outboundTags.isEmpty()) {
            check.error = build.error.isEmpty() ? QObject::tr("The WARP profile could not be built") : build.error;
            return check;
        }

        libcore::ScanURLTestRequest request;
        request.session_id = sessionId.toStdString();
        request.warm_latency = false;
        request.trace_colo = url.isEmpty();
        auto test = testRequest(*build.build);
        for (qsizetype i = 0; i < build.build->outboundTags.size(); ++i) request.target_labels.push_back(std::string("WARP"));
        const auto &settings = Configs::dataManager->settingsRepo;
        const auto *masqueOut = profile != nullptr ? profile->Masque() : nullptr;
        const int minCheckMs = (masqueOut != nullptr && !masqueOut->handshake_region.isEmpty()) ? 30000
            : (masqueOut != nullptr && masqueOut->detour_handshake_only) ? 20000 : 12000;
        const int requestMs = url.isEmpty() ? std::max(settings->url_test_timeout_ms, minCheckMs) : 8000;
        test.url = (url.isEmpty() ? settings->test_latency_url : url).toStdString();
        test.max_concurrency = 1;
        test.test_timeout_ms = requestMs;
        request.test = std::move(test);

        // One handshake, one request, one trace, the start of the box and some slack.
        const auto server = serverId >= 0 ? Configs::dataManager->profilesRepo->GetProfile(serverId) : nullptr;
        const int psiphonAllowance = (profile != nullptr && profile->Masque() != nullptr && !profile->Masque()->handshake_region.isEmpty()) ? 55000 : 0;
        const int timeout = 2 * requestMs + 45000 + psiphonAllowance + (server != nullptr ? Configs::DnsTunnelStartupAllowanceMs(server) : 0);
        bool ok = false;
        QString coreError;
        const auto response = API::defaultClient->ScanURLTest(&ok, request, &coreError, timeout);
        if (!ok || response.results.empty()) {
            check.error = coreError.isEmpty() ? QObject::tr("Failed to reach the core.") : coreError;
            return check;
        }
        const auto &result = response.results.front();
        check.error = QString::fromStdString(result.error.value());
        if (check.error.isEmpty()) check.latencyMs = std::max(0, static_cast<int>(result.latency_ms.value()));
        check.node = QString::fromStdString(result.colo.value());
        return check;
    }

    WarpDraft PrepareWarp(const QString &mode, const QString &name, int serverId, QHash<QString, std::shared_ptr<WarpIdentity>> &identities,
                          const std::function<void(const QString &)> &progress, const std::function<bool()> &cancelled,
                          const QString &sessionId, bool handshakeOnly, const QString &handshakeRegion,
                          const QString &masqueSni, int masquePort, int masqueHttpVersion) {
        const auto server = serverId >= 0 ? Configs::dataManager->profilesRepo->GetProfile(serverId) : nullptr;
        // A server in a program of its own cannot be tried in advance; MASQUE also passes where only TCP does.
        const bool separate = server != nullptr && server->outbound != nullptr && server->outbound->IsExtraCore();
        const QStringList modes = mode != QLatin1String("auto") ? QStringList{mode}
            : separate ? QStringList{QStringLiteral("masque")}
                       : QStringList{QStringLiteral("wireguard"), QStringLiteral("amnezia"), QStringLiteral("masque")};
        const auto serverName = server != nullptr && server->outbound != nullptr ? server->outbound->name : QString();
        WarpDraft draft;
        QStringList details;
        if (separate && identities.isEmpty() && Configs::dataManager->settingsRepo->started_id != serverId) {
            draft.reason = RuText("Сервер «%1» работает через отдельную программу. Сначала подключитесь к нему, затем повторите, или выберите другой.").arg(serverName);
            return draft;
        }
        for (const auto &kind : modes) {
            if (cancelled()) return draft;
            const auto title = kind == QLatin1String("masque") ? QStringLiteral("MASQUE")
                : kind == QLatin1String("amnezia") ? QStringLiteral("AmneziaWG") : QStringLiteral("WireGuard");
            const auto tunnel = kind == QLatin1String("masque") ? QStringLiteral("masque") : QStringLiteral("wireguard");
            QString error;
            if (!identities.contains(tunnel)) {
                progress(RuText("Регистрирую WARP в Cloudflare…"));
                const int regServerId = (!handshakeRegion.trimmed().isEmpty() && serverId < 0) ? WarpAsApp : serverId;
                if (const auto identity = RegisterWarp(tunnel, &error, regServerId); identity != nullptr) identities.insert(tunnel, identity);
            }
            const auto identity = identities.value(tunnel);
            if (identity == nullptr) {
                details << QStringLiteral("%1: %2").arg(title, error);
                // Without one registration the next kind has nothing to go on either.
                if (draft.profile == nullptr) break;
                continue;
            }
            const auto packets = kind == QLatin1String("amnezia") ? GenerateWarpCamouflage(error) : QStringList();
            const auto profile = error.isEmpty() ? MakeWarpProfile(kind, name, *identity, packets) : nullptr;
            if (profile == nullptr) {
                details << QStringLiteral("%1: %2").arg(title, error);
                continue;
            }
            const QString region = handshakeRegion.trimmed().toUpper();
            const QString explicitSni = masqueSni.trimmed();
            const int explicitPort = (masquePort >= 1 && masquePort <= 65535) ? masquePort : 0;
            const int explicitHttp = (masqueHttpVersion == 2 || masqueHttpVersion == 3) ? masqueHttpVersion : 0;
            if (auto *masque = profile->Masque(); masque != nullptr) {
                masque->handshake_region = region;
                // Without a server Psiphon only gives the region: the traffic goes directly.
                masque->detour_handshake_only = handshakeOnly || (!region.isEmpty() && serverId < 0);
                // Direct to Cloudflare or through Psiphon, NO-SNI gets handshake_failure whereas
                // masque.cloudflareclient.com succeeds; plain server detours stay NO-SNI first to avoid TLS sniffing.
                if (!explicitSni.isEmpty() && masque->tls != nullptr) masque->tls->server_name = explicitSni;
                else if ((!region.isEmpty() || serverId < 0) && masque->tls != nullptr) masque->tls->server_name = QStringLiteral("masque.cloudflareclient.com");
                if (explicitPort > 0) masque->server_port = explicitPort;
                if (explicitHttp == 2 && region.isEmpty() && !masque->detour_handshake_only) {
                    masque->http_version = 2;
                    masque->disable_version_fallback = false;
                } else if (explicitHttp == 3) {
                    masque->http_version = 3;
                    masque->disable_version_fallback = true;
                }
            }
            if (cancelled()) return draft;
            progress((!region.isEmpty() && !serverName.isEmpty()) ? RuText("Проверяю подключение через «%1» → Psiphon (%2): %3…").arg(serverName, region, title)
                     : !region.isEmpty() ? RuText("Проверяю подключение через Psiphon (%1): %2…").arg(region, title)
                     : serverName.isEmpty() ? RuText("Проверяю подключение: %1…").arg(title)
                                            : RuText("Проверяю подключение через «%2»: %1…").arg(title, serverName));
            auto check = CheckWarp(profile, serverId, sessionId);
            if (!check.connected() && !check.unsupported && profile->Masque() != nullptr) {
                auto *masque = profile->Masque();
                const int defaultPort = masque->server_port;
                const int defaultHttpVersion = masque->http_version;
                const QString defaultSni = masque->tls != nullptr ? masque->tls->server_name : QString();
                if (masque->tls != nullptr && explicitSni.isEmpty() && !cancelled()) {
                    const QString altSni = defaultSni.isEmpty() ? QStringLiteral("masque.cloudflareclient.com") : QString();
                    masque->tls->server_name = altSni;
                    progress(altSni.isEmpty() ? RuText("Проверяю MASQUE (без SNI)…")
                                              : RuText("Проверяю MASQUE (SNI: %1)…").arg(altSni));
                    const auto sniCheck = CheckWarp(profile, serverId, sessionId);
                    if (sniCheck.connected() || sniCheck.unsupported) {
                        check = sniCheck;
                    } else {
                        details << QStringLiteral("%1 (%2): %3").arg(title, altSni.isEmpty() ? QStringLiteral("NO-SNI") : QStringLiteral("SNI"), sniCheck.error);
                        masque->tls->server_name = defaultSni;
                    }
                }
                if (!check.connected() && !check.unsupported && explicitHttp == 0 && !masque->detour_handshake_only && masque->handshake_region.isEmpty() && !cancelled()) {
                    // When a server blocks outbound UDP (QUIC), MASQUE over HTTP/2 (TCP:443) works over pure TCP.
                    masque->http_version = 2;
                    masque->server_port = explicitPort > 0 ? explicitPort : 443;
                    progress(RuText("Проверяю MASQUE (HTTP/2 TCP)…"));
                    const auto h2Check = CheckWarp(profile, serverId, sessionId);
                    if (h2Check.connected() || h2Check.unsupported) {
                        check = h2Check;
                    } else {
                        details << QStringLiteral("%1 (HTTP/2): %2").arg(title, h2Check.error);
                        masque->http_version = defaultHttpVersion;
                        masque->server_port = defaultPort;
                    }
                }
                if (!check.connected() && !check.unsupported && explicitPort == 0 && defaultPort != 2408 && masque->handshake_region.isEmpty() && !cancelled()) {
                    // Fallback to Cloudflare's alternate MASQUE port 2408 when 443 is blocked.
                    masque->server_port = 2408;
                    progress(RuText("Проверяю MASQUE (порт 2408)…"));
                    const auto altCheck = CheckWarp(profile, serverId, sessionId);
                    if (altCheck.connected() || altCheck.unsupported) {
                        check = altCheck;
                    } else {
                        details << QStringLiteral("%1 (:2408): %2").arg(title, altCheck.error);
                        masque->server_port = defaultPort;
                    }
                }
            }
            // The plain WireGuard draft is the one an address search starts from.
            if (draft.profile == nullptr || check.connected() || check.unsupported) {
                draft.profile = profile;
                draft.check = check;
            }
            if (check.connected() || check.unsupported) return draft;
            details << QStringLiteral("%1: %2").arg(title, check.error);
        }
        draft.details = details.join('\n');
        if (draft.profile == nullptr) {
            draft.reason = identities.isEmpty() && serverId >= 0
                ? RuText("Через сервер «%1» не удалось зарегистрировать WARP: сервер не работает или закрывает Cloudflare. Выберите другой сервер.").arg(serverName)
                : identities.isEmpty()
                ? RuText("Cloudflare не зарегистрировал WARP напрямую: его сервер не ответил или отказал. Если Cloudflare закрыт в вашей сети, "
                         "выберите рабочий сервер в поле «Подключать» или включите «Фрагментация TLS» в дополнительных настройках.")
                : RuText("Не удалось собрать настройки WARP. Повторите ещё раз.");
        } else if (serverId >= 0 && handshakeOnly) {
            draft.reason = RuText("WARP открылся через сервер «%1» не полностью или не перешёл на прямое подключение. Так бывает, если сервер не пропускает UDP, "
                                  "ваша сеть закрывает Cloudflare или сервер выходит на другой узел Cloudflare. Выберите другой сервер "
                                  "или снимите галку «Сменить регион через сервер».").arg(serverName);
        } else if (serverId >= 0) {
            draft.reason = RuText("Через сервер «%1» WARP не подключается: сервер не работает, не пропускает UDP или закрывает Cloudflare. "
                                  "Выберите другой сервер или другой вид WARP.").arg(serverName);
        } else {
            draft.reason = RuText("Напрямую WARP не подключается: в вашей сети этот адрес Cloudflare не отвечает. "
                                  "Найдите рабочий адрес или подключайте WARP через свой сервер.");
        }
        return draft;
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

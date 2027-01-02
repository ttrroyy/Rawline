#include "include/configs/sub/warp.h"
#include "include/configs/ParseDiagnostics.h"
#include "include/configs/RelayImportDefaults.h"
#include "include/configs/common/XrayBalancers.h"
#include "include/configs/common/xrayMultiplex.h"
#include <tuple>
#include "include/configs/outbounds/autoselector.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/configs/sub/RouteUpdater.hpp"
#include "include/configs/sub/SubscriptionParser.hpp"
#include "include/configs/sub/ProviderRouting.h"
#include "include/configs/sub/GroupUpdater.hpp"
#include "include/ui/group/dialog_provider_routing.h"
#include "include/ui/utils/ProfilesTableFilterHeader.h"
#include "include/ui/utils/DataViewHtmlGenerator.h"
#include "include/ui/utils/TestResultDelegate.hpp"
#include "include/ui/widget/RestartNotice.hpp"
#include <QStandardItemModel>
#include <QSlider>
#include <QJsonArray>
#include <QJsonDocument>
#include <QUrlQuery>
#include <algorithm>
#include "include/configs/outbounds/qwdtt.h"
#include "include/configs/outbounds/freeturn.h"
#include "include/ui/setting/dialog_servers.h"
#include "include/configs/outbounds/csqtt.h"
#include "include/configs/outbounds/wdttplus.h"
#include "include/configs/outbounds/mrtt.h"
#include "include/configs/outbounds/wireguard.h"
#include "include/configs/outbounds/vless.h"
#include "include/configs/outbounds/trojan.h"
#include "include/configs/outbounds/ssh.h"
#include "include/configs/outbounds/hysteria.h"
#include "include/configs/outbounds/juicity.h"
#include "include/configs/outbounds/trusttunnel.h"
#include "include/configs/outbounds/openflux.h"
#include "include/configs/outbounds/olcrtc.h"
#include "include/configs/outbounds/dnstunnel.h"
#include "include/configs/outbounds/s3bypass.h"
#include "include/configs/outbounds/openfluxkey.h"
#include "include/configs/generate.h"
#include "include/configs/AutoSelectorPlan.h"
#include "include/global/Configs.hpp"
#include "include/global/Utils.hpp"
#include "include/global/RuText.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/GroupsRepo.h"
#include "include/database/RoutesRepo.h"
#include "include/database/OtpProfilesRepo.h"
#include "include/database/TrafficStatsRepo.h"
#include "include/database/MarkersRepo.h"
#include "include/database/IpListsRepo.h"
#include "include/database/IpScansRepo.h"
#include <QDebug>

int RunProfileFormatsTest(const QString &path); // profile_formats_test.cpp

#include <QEventLoop>
#include <QHostAddress>
#include <QTemporaryDir>
#include <QCryptographicHash>
#include <QFile>
#include <QDir>
#include <QScopeGuard>
#include <QTcpServer>
#include <QTcpSocket>
#include <tuple>
#include "include/global/Version.hpp"
#include "include/scanner/ScanManager.h"
#include "include/scanner/ScanProfiles.h"
#include "NkrVersion.h"
#include "include/ui/profile/edit_qwdtt.h"
#include "include/ui/profile/edit_mrtt.h"
#include "include/ui/setting/dialog_vk_relay.h"
#include <QStandardItemModel>
#include <QSlider>
#include "include/ui/profile/edit_csqtt.h"
#include "include/ui/profile/edit_wdttplus.h"
#include "include/ui/utils/ShareBlocks.h"
#include "3rdparty/QrDecoder.h"
#include "include/ui/setting/RouteItem.h"
#include <QDialogButtonBox>
#include <QAction>
#include <QPushButton>
#include <QListWidget>
#include <QApplication>
#include <QMessageBox>
#include <QTimer>
#include <QMainWindow>
#include <QDir>
#include "ui_mainwindow.h"
#include "include/ui/widget/SeasonalDecoration.hpp"
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/setting/dialog_basic_settings.h"
#include "include/configs/outbounds/sstp.h"
#include "include/configs/outbounds/ipsec.h"
#include "include/configs/outbounds/openconnect.h"
#include "include/configs/outbounds/shadowsocksr.h"
#include "include/configs/outbounds/http.h"
#include "include/configs/outbounds/masterdns.h"
#include "include/configs/outbounds/dnstt.h"

// Scoped to the isolated self-test. A fixture must never read a real user's VK credentials.
thread_local int relayImportFixture = 0;

int TestQwdttImport() {
    qInstallMessageHandler(nullptr);
    SetUserLogSink([](const QString &message) { qWarning().noquote() << message; });
    const auto restoreLogger = qScopeGuard([] { SetUserLogSink(nullptr); });
    // This entry point runs before normal application/database initialization.
    // Configuration generation needs repositories, all owned by this fixture.
    QTemporaryDir fixture;
    if (!fixture.isValid()) return 1;
    auto *previousManager = Configs::dataManager;
    Configs::initDB(fixture.filePath("rawline.db").toStdString());
    const auto restoreManager = qScopeGuard([previousManager] {
        delete Configs::dataManager;
        Configs::dataManager = previousManager;
    });
    int failures = 0;
    {
        auto *settings = Configs::dataManager->settingsRepo.get();
        const auto savedAgent = settings->user_agent;
        const auto restoreAgent = qScopeGuard([&] { settings->user_agent = savedAgent; });
        settings->user_agent.clear();
        if (settings->GetUserAgent() != QStringLiteral("Rawline/") + QStringLiteral(NKR_VERSION) ||
            Subscription::ResolveIdentity(nullptr).userAgent != QStringLiteral("Happ/3.0 Rawline/") + QStringLiteral(NKR_VERSION)) {
            qWarning("Client/subscription User-Agent does not match the build version"); ++failures;
        }
        settings->user_agent = "Custom/agent";
        if (settings->GetUserAgent() != "Custom/agent" || Subscription::ResolveIdentity(nullptr).userAgent != "Custom/agent") {
            qWarning("Custom User-Agent not preserved"); ++failures;
        }
    }
    const auto check = [&failures](bool ok, const char *name) {
        if (!ok) { qCritical() << "qWDTT import test failed:" << name; ++failures; }
    };
    {
        Configs::autoSelector selector;
        selector.buildLimit = 3;
        selector.poolCap = 3001;
        selector.Normalize();
        check(selector.poolCap == 3001, "an explicit ranking limit can exceed 3000");
        selector.poolCap = 0;
        Configs::autoSelector restored;
        check(restored.ParseFromJson(selector.ExportToJson()), "unlimited ranking settings survive profile import");
        restored.Normalize();
        check(restored.poolCap == 0 && restored.buildLimit == 3 &&
              Configs::Checks::AutoSelectorBuildLimit(3, 0).isEmpty(), "unlimited ranking preserves the running profile limit");
    }
    {
        QTcpServer server;
        if (!server.listen(QHostAddress::LocalHost)) qFatal("Could not start the subscription test server");
        QList<QByteArray> requests;
        bool acceptCompatibleAgent = true;
        QObject::connect(&server, &QTcpServer::newConnection, &server, [&] {
            while (auto *socket = server.nextPendingConnection()) {
                QObject::connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
                const auto respond = [&, socket, request = QByteArray()]() mutable {
                    request += socket->readAll();
                    if (!request.contains("\r\n\r\n")) return;
                    requests.append(request);
                    const bool allowed = acceptCompatibleAgent && request.toLower().contains("\r\nuser-agent: v2rayng/1.10.16\r\n");
                    const QByteArray body = allowed ? "socks://192.0.2.1:1080#Fixture\n" : "Forbidden";
                    const QByteArray status = allowed ? "200 OK" : "403 Forbidden";
                    socket->write("HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: " +
                                  QByteArray::number(body.size()) + "\r\n\r\n" + body);
                    socket->disconnectFromHost();
                };
                QObject::connect(socket, &QTcpSocket::readyRead, socket, respond);
                if (socket->bytesAvailable()) emit socket->readyRead();
            }
        });
        auto group = Configs::GroupsRepo::NewGroup();
        group->name = QStringLiteral("Subscription HTTP fixture");
        group->url = QStringLiteral("http://127.0.0.1:%1/fixture").arg(server.serverPort());
        auto *groups = Configs::dataManager->groupsRepo.get();
        if (!groups->AddGroup(group)) qFatal("Could not save the subscription fixture");
        auto *updater = Subscription::updater();
        const auto refresh = [&] {
            QEventLoop loop;
            Subscription::UpdateOutcome result;
            QTimer::singleShot(30000, &loop, [] { qFatal("Subscription HTTP test timed out"); });
            updater->RefreshWithOutcome(group->id, Subscription::GroupUpdater::Surface::Log, [&](const auto &outcome) {
                QMetaObject::invokeMethod(&loop, [&, outcome] {
                    result = outcome;
                    loop.quit();
                }, Qt::QueuedConnection);
            });
            loop.exec();
            return result;
        };
        const auto imported = refresh();
        const auto profiles = group->Profiles();
        check(imported.ok() && profiles.size() == 1 && requests.size() == 2 &&
              requests.first().contains("Happ/3.0 Rawline/"), "403 is retried with the compatible User-Agent");
        requests.clear();
        acceptCompatibleAgent = false;
        const auto forbidden = refresh();
        check(forbidden.failure == Subscription::UpdateOutcome::Failure::Fetch && group->Profiles() == profiles &&
              requests.size() == 2, "repeated 403 preserves the previous profiles");
        requests.clear();
        acceptCompatibleAgent = true;
        group->sub_options.user_agent = QStringLiteral("Happ/3.0 Rawline/custom");
        const auto custom = refresh();
        check(!custom.ok() && requests.size() == 1 &&
              requests.first().contains("Happ/3.0 Rawline/custom") && group->Profiles() == profiles,
              "403 does not override an explicit User-Agent");
        check(groups->DeleteGroup(group->id), "subscription HTTP fixture removed");
    }
    {
        QJsonObject nullable{{"type", "qwdtt"}, {"peer", "192.0.2.1:56000"}, {"password", "fixture"}};
        for (const auto *key : {"raw_port", "direct_port", "custom_turn_ips"})
            nullable[key] = QJsonValue(QJsonValue::Null);
        Configs::qwdtt fromNull;
        check(fromNull.ParseFromJson(nullable) && !fromNull.rawPortProvided && !fromNull.directPortProvided &&
              !fromNull.customTurnIpsProvided, "null subscription fields are absent, not resets");
    }
    {
        const auto pin = QString::fromLatin1(QByteArray(32, char(0xff)).toBase64());
        Configs::juicity profile, restored;
        auto url = QUrl(QStringLiteral("juicity://11111111-1111-4111-8111-111111111111:demo@example.test:443"));
        QUrlQuery query;
        query.addQueryItem("pinned_certchain_sha256", pin);
        url.setQuery(query);
        check(profile.ParseFromLink(url.toString(QUrl::FullyEncoded)) && profile.pinned_certchain_sha256 == pin,
              "Juicity reads the certificate chain pin");
        check(restored.ParseFromLink(profile.ExportToLink()) && restored.pinned_certchain_sha256 == pin &&
              restored.ParseFromJson(profile.ExportToJson()) && restored.Build().object["pinned_certchain_sha256"] == pin,
              "Juicity retains the pin in share links, stored profiles and core config");
        check(!Configs::Checks::JuicityPinnedCertChain(QString(64, QChar('a'))).isEmpty(), "Juicity rejects an ambiguous hex pin");
        profile.tls->certificate_sha256 << pin;
        Validation::Issues issues;
        profile.Validate(issues);
        check(std::any_of(issues.cbegin(), issues.cend(), [](const auto &issue) {
            return issue.field == "pinned_certchain_sha256" && issue.severity == Validation::Severity::Error;
        }), "Juicity rejects a chain pin combined with a certificate pin");
    }
    {
        const auto key = QStringLiteral("0123456789abcdef");
        Configs::trusttunnel profile, restored;
        check(profile.ParseFromLink(QStringLiteral("trusttunnel://tester:demo@example.test:443?client_random_auth_key=") + key) &&
              profile.client_random_auth_key == key, "TrustTunnel reads the client auth key");
        check(restored.ParseFromLink(profile.ExportToLink()) && restored.client_random_auth_key == key &&
              restored.ParseFromJson(profile.ExportToJson()) && restored.Build().object["client_random_auth_key"] == key,
              "TrustTunnel retains the auth key in share links, stored profiles and core config");
        check(!Configs::Checks::TrustTunnelClientRandomAuthKeySni(false, false, QStringLiteral("192.0.2.1")).isEmpty() &&
              !Configs::Checks::TrustTunnelClientRandomPair(true, true).isEmpty(),
              "TrustTunnel refuses IP SNI and competing Client Random options");
    }
    for (const QString extra : {QStringLiteral("null"), QStringLiteral("{}"), QString()}) {
        Configs::ParseDiag::Scope diagnostics;
        Configs::xrayXHTTP xhttp;
        check(xhttp.ParseFromLink(QStringLiteral("vless://id@example.org:443?type=xhttp&extra=") + extra) && diagnostics.issues().isEmpty(),
              "null and empty XHTTP extras import without warnings");
    }
    {
        Configs::ParseDiag::Scope diagnostics;
        Configs::xrayXHTTP xhttp;
        xhttp.ParseFromLink(QStringLiteral("vless://id@example.org:443?type=xhttp&extra=broken"));
        check(!diagnostics.issues().isEmpty(), "malformed XHTTP extra still warns");
    }
    {
        Configs::wdttplus profile, restored;
        check(profile.ParseFromLink(QStringLiteral("wdtt://192.0.2.5:56000:56001:9000:fixture:abcDEF123_-xyz789")), "legacy WDTT fixture parses");
        profile.password = QStringLiteral("пароль:#%2B +");
        check(restored.ParseFromLink(profile.ExportToLink()) && restored.password == profile.password && restored.hashes == profile.hashes,
              "legacy WDTT sharing preserves password delimiters and percent escapes");
    }
    {
        // Lists still loading must not open what the routing closes.
        auto server = Configs::ProfilesRepo::NewProfile("socks");
        server->outbound->ParseFromJson(QJsonObject{{"type", "socks"}, {"server", "192.0.2.9"}, {"server_port", 1080}});
        check(Configs::dataManager->profilesRepo->AddProfile(server, Configs::dataManager->groupsRepo->GetAllGroupIds().value(0, -1)), "the pending list server is saved");
        auto route = std::make_shared<Configs::RouteProfile>();
        route->name = "Pending lists";
        auto rule = std::make_shared<Configs::RouteRule>();
        rule->rule_set = {"https://lists.example.invalid/geosite-pending.srs"};
        rule->outboundID = Configs::proxyID;
        route->Rules = {rule};
        route->defaultOutboundID = Configs::blockID;
        check(Configs::dataManager->routesRepo->AddRouteProfile(route), "the pending list route is saved");
        const auto guarded = [&] {
            const auto built = Configs::BuildSingBoxConfig(server, route->id);
            check(built->error.isEmpty(), "the pending list route builds");
            for (const auto &item : built->coreConfig["route"].toObject()["rule_set"].toArray())
                if (item.toObject()["url"].toString().contains("lists.example.invalid")) return item.toObject().contains("rawline_match_until_loaded");
            check(false, "the pending list is in the config");
            return false;
        };
        check(!guarded(), "with Block as the default a pending list sends nothing to the server");
        route->defaultOutboundID = Configs::directID;
        Configs::dataManager->routesRepo->Save(route);
        check(guarded(), "with Direct as the default a pending list to the server matches everything");
        Configs::RouteProfile inverted;
        auto except = std::make_shared<Configs::RouteRule>();
        except->rule_set = {"https://lists.example.invalid/geosite-a.srs", "https://lists.example.invalid/geoip-a.srs"};
        except->domain_suffix = {"example.invalid"};
        except->ip_cidr = {"192.0.2.0/24"};
        except->outboundID = Configs::directID;
        inverted.Rules = {except};
        check(inverted.get_direct_sites().size() == 2 && inverted.get_direct_ips().size() == 2, "direct lists given by URL count as sites and addresses");
        except->invert = true;
        check(inverted.get_direct_sites().isEmpty() && inverted.get_direct_ips().isEmpty(), "an inverted rule names no direct sites or addresses");
        Configs::dataManager->routesRepo->DeleteRouteProfile(route->id);
        QList<int> ids{server->id};
        Configs::dataManager->profilesRepo->BatchDeleteProfiles(ids);
    }
    {
        Configs::ssh ssh;
        check(ssh.ParseFromLink(QStringLiteral("ssh://192.0.2.4:22?private_key=YT4%2BPz8%2F")) && ssh.private_key == "a>>???",
              "an SSH key in percent-encoded base64 imports whole");
        Configs::Trojan trojan;
        check(trojan.ParseFromLink(QStringLiteral("trojan://pass@192.0.2.4:443?type=ws&security=tls&sni=example.org")) && trojan.IsXray(), "Trojan over WebSocket runs on Xray");
        trojan.tls->min_version = "1.3";
        check(!trojan.IsXray(), "Trojan keeps TLS limits Xray would drop");
    }
    {
        Configs::shadowsocks packed;
        const auto body = QByteArray("aes-256-gcm:fixture@192.0.2.4:8388?mux=true").toBase64();
        check(packed.ParseFromLink("ss://" + QString::fromLatin1(body)) && packed.multiplex->enabled, "a fully encoded Shadowsocks link keeps its multiplexing");
        Configs::TLS tls;
        tls.enabled = true;
        tls.reality->enabled = false;
        tls.reality->public_key = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
        check(tls.Build().object["utls"].toObject()["enabled"].toBool(), "REALITY turned on by its key alone gets uTLS");
        check(Configs::TlsCertificatesFromLink("-----BEGIN+CERTIFICATE-----\nAA+B\n-----END+CERTIFICATE-----") ==
              QStringList{"-----BEGIN CERTIFICATE-----\nAA+B\n-----END CERTIFICATE-----"}, "a certificate marker written with plus signs is restored");
        Configs::wireguard amnezia;
        amnezia.ParseFromJson(QJsonObject{{"type", "wireguard"}, {"amnezia_wg", QJsonObject{{"h1", 4294967295.0}, {"h2", "5-9"}, {"rekey_after_time", 120}}}});
        check(amnezia.h1 == "4294967295" && amnezia.h2 == "5-9" && amnezia.rekey_after_time == "120", "numeric AmneziaWG headers keep their value");
        Configs::xrayStreamSetting stream;
        check(stream.ParseFromJson(QJsonObject{{"method", QJsonValue::Null}, {"network", "ws"}}) && stream.network == "ws", "an empty Xray method leaves the network");
    }
    {
        // All traffic through a chosen WARP profile instead of the built-in identity.
        auto &s = *Configs::dataManager->settingsRepo;
        const auto saved = std::tuple{s.enable_warp, s.warp_mode, s.warp_profile, s.warp_private_key, s.warp_masque_private_key};
        const auto restore = qScopeGuard([&s, saved] { std::tie(s.enable_warp, s.warp_mode, s.warp_profile, s.warp_private_key, s.warp_masque_private_key) = saved; });
        s.warp_private_key.clear();
        s.warp_masque_private_key.clear();
        s.warp_mode = "wireguard";
        s.warp_profile = -1;
        check(!Configs::WarpReady(), "no WARP is ready without an identity and a chosen profile");
        auto server = Configs::ProfilesRepo::NewProfile("socks");
        server->outbound->ParseFromJson(QJsonObject{{"type", "socks"}, {"server", "192.0.2.8"}, {"server_port", 1080}});
        auto warp = Configs::ProfilesRepo::NewProfile("wireguard");
        check(warp->outbound->ParseFromJson(QJsonObject{{"type", "wireguard"}, {"address", QJsonArray{"172.16.0.2/32"}},
            {"private_key", "cHJpdmF0ZS1rZXktb2YtdGhpcnR5LXR3by1ieXRlcyE="},
            {"peers", QJsonArray{QJsonObject{{"address", "192.0.2.201"}, {"port", 2408}, {"allowed_ips", QJsonArray{"0.0.0.0/0", "::/0"}},
                {"public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}}}}}), "the WARP profile fixture parses");
        warp->outbound->name = "chosen warp";
        check(Configs::dataManager->profilesRepo->AddProfile(warp, Configs::dataManager->groupsRepo->GetAllGroupIds().value(0, -1)), "the WARP profile fixture is saved");
        // A build names its hops by id, so the server has to be a saved one.
        check(Configs::dataManager->profilesRepo->AddProfile(server, warp->gid), "the server fixture is saved");
        s.warp_profile = warp->id;
        s.enable_warp = true;
        check(Configs::WarpReady() && Configs::WarpModeInUse() != "masque", "a chosen WARP profile is ready without the built-in identity");
        const auto count = [](const QJsonObject &config) {
            int endpoints = 0;
            for (const auto &item : config["endpoints"].toArray())
                if (item.toObject()["peers"].toArray().first().toObject()["address"] == "192.0.2.201") ++endpoints;
            return endpoints;
        };
        const auto behind = Configs::BuildSingBoxConfig(server);
        check(behind->error.isEmpty() && count(behind->coreConfig) == 1, "all traffic leaves through the chosen WARP profile");
        const auto itself = Configs::BuildSingBoxConfig(warp);
        check(itself->error.isEmpty() && count(itself->coreConfig) == 1, "the chosen WARP is not put behind itself");
        {
            auto selector = Configs::ProfilesRepo::NewProfile("autoselector");
            selector->outbound->ParseFromJson(QJsonObject{{"gids", QJsonArray{warp->gid}}, {"exclude_unavailable", false}, {"name_filter", "^(chosen warp|plain hop)$"}});
            server->outbound->name = "plain hop";
            Configs::dataManager->profilesRepo->Save(server);
            check(Configs::dataManager->profilesRepo->AddProfile(selector, warp->gid), "the auto selection fixture is saved");
            // No core runs here: members of an auto selection get the local checks only.
            const Configs::ScopedOfflineValidation offline;
            const auto pooled = Configs::BuildSingBoxConfig(selector);
            check(pooled->error.isEmpty() && count(pooled->coreConfig) == 1, "the common WARP is no member of an auto selection behind it");
            auto *picker = selector->AutoSelector();
            picker->nameFilter.clear();
            picker->nameExclude = "WARP";
            const auto eligible = Configs::AutoSelectorRankingCandidates(selector);
            check(eligible.contains(server->id) && !eligible.contains(warp->id), "a plain word leaves matching names out of an auto selection");
            Configs::autoSelector copied;
            check(copied.ParseFromJson(picker->ExportToJson()) && copied.nameExclude == "WARP", "the excluded names survive export and import");
            auto route = std::make_shared<Configs::RouteProfile>();
            route->name = "WARP rule";
            auto rule = std::make_shared<Configs::RouteRule>();
            rule->domain_suffix = {"warp.example.invalid"};
            rule->outboundID = warp->id;
            route->Rules = {rule};
            check(Configs::dataManager->routesRepo->AddRouteProfile(route), "the WARP rule fixture is saved");
            for (const bool common : {true, false}) {
                s.enable_warp = common;
                const auto ruled = Configs::BuildSingBoxConfig(warp, route->id);
                check(ruled->error.isEmpty() && count(ruled->coreConfig) == 1, "a rule to the WARP in use opens no second tunnel with its identity");
            }
            // The same WARP behind another server, and as a member of a running auto selection.
            auto chain = Configs::ProfilesRepo::NewProfile("chain");
            chain->Chain()->list = {server->id, warp->id};
            check(Configs::dataManager->profilesRepo->AddProfile(chain, warp->gid), "the WARP chain fixture is saved");
            picker->nameExclude.clear();
            picker->nameFilter = "^(chosen warp|plain hop)$";
            s.enable_warp = false;
            const auto shared = Configs::BuildSingBoxConfig(selector, route->id);
            check(shared->error.isEmpty() && count(shared->coreConfig) == 1, "an auto selection and a rule share one WARP tunnel");
            for (const auto &item : shared->coreConfig["outbounds"].toArray())
                if (item.toObject()["type"] == "auto-selector") check(item.toObject()["outbounds"].toArray().size() == 2, "the shared WARP stays a member");
            // The same key under another name is the same tunnel.
            auto twin = Configs::ProfilesRepo::NewProfile("wireguard");
            twin->outbound->ParseFromJson(warp->outbound->ExportToJson());
            twin->outbound->name = "twin warp";
            check(Configs::dataManager->profilesRepo->AddProfile(twin, warp->gid), "the second profile with one WARP key is saved");
            picker->nameFilter = "^(chosen warp|twin warp|plain hop)$";
            const auto twins = Configs::BuildSingBoxConfig(selector, route->id);
            check(twins->error.isEmpty() && count(twins->coreConfig) == 1, "a rule and two members with one WARP key share one tunnel");
            for (const auto &item : twins->coreConfig["outbounds"].toArray())
                if (item.toObject()["type"] == "auto-selector") check(item.toObject()["outbounds"].toArray().size() == 2, "the shared path is listed once");
            s.enable_warp = true;
            const auto twinBuilt = Configs::BuildSingBoxConfig(twin);
            check(twinBuilt->error.isEmpty() && count(twinBuilt->coreConfig) == 1, "a profile with the chosen WARP's key is not put behind it");
            QList<int> twinIds{twin->id};
            Configs::dataManager->profilesRepo->BatchDeleteProfiles(twinIds);
            picker->nameFilter = "^(chosen warp|plain hop)$";
            rule->outboundID = chain->id;
            Configs::dataManager->routesRepo->Save(route);
            for (const bool common : {true, false}) {
                s.enable_warp = common;
                const auto chained = Configs::BuildSingBoxConfig(warp, route->id);
                check(chained->error.isEmpty() && count(chained->coreConfig) == 1, "a rule to a chain ending in the WARP in use opens no second tunnel");
            }
            s.enable_warp = true;
            Configs::dataManager->routesRepo->DeleteRouteProfile(route->id);
            QList<int> chainIds{chain->id};
            Configs::dataManager->profilesRepo->BatchDeleteProfiles(chainIds);
            QList<int> selectorIds{selector->id};
            Configs::dataManager->profilesRepo->BatchDeleteProfiles(selectorIds);
        }
        QList<int> ids{warp->id};
        Configs::dataManager->profilesRepo->BatchDeleteProfiles(ids);
        check(!Configs::WarpReady() && !Configs::BuildSingBoxConfig(server)->error.isEmpty(), "a deleted WARP stops the start with an explanation");
        ids = {server->id};
        Configs::dataManager->profilesRepo->BatchDeleteProfiles(ids);
    }
    const auto checkWarp = [&](const std::shared_ptr<Configs::Profile> &profile, bool tcpOnly) {
        auto &s = *Configs::dataManager->settingsRepo;
        const auto saved = std::tuple{s.enable_warp, s.adblock_enable, s.warp_mode, s.warp_masque_http_mode,
            s.warp_private_key, s.warp_public_key, s.warp_ep, s.warp_ifc_addrs,
            s.warp_masque_private_key, s.warp_masque_peer_public_key, s.warp_masque_ep, s.warp_masque_ifc_addrs};
        const auto restore = qScopeGuard([&s, saved] {
            std::tie(s.enable_warp, s.adblock_enable, s.warp_mode, s.warp_masque_http_mode,
                s.warp_private_key, s.warp_public_key, s.warp_ep, s.warp_ifc_addrs,
                s.warp_masque_private_key, s.warp_masque_peer_public_key, s.warp_masque_ep, s.warp_masque_ifc_addrs) = saved;
        });
        s.enable_warp = true;
        s.adblock_enable = true;
        s.warp_private_key = "private"; s.warp_public_key = "public"; s.warp_ep = "192.0.2.200:2408"; s.warp_ifc_addrs = {"172.16.0.2/32"};
        s.warp_masque_private_key = "private"; s.warp_masque_peer_public_key = "public"; s.warp_masque_ep = "192.0.2.200:443"; s.warp_masque_ifc_addrs = {"172.16.0.2/32"};
        for (const auto *mode : {"wireguard", "masque"}) for (int version : {0, 1, 2}) {
            if (QString(mode) == "wireguard" && version != 0) continue;
            s.warp_mode = mode; s.warp_masque_http_mode = version;
            const auto built = Configs::BuildSingBoxConfig(profile);
            if (tcpOnly && s.warp_mode == "wireguard") {
                check(!built->error.isEmpty() && built->error.contains("MASQUE"), "TCP-only transport rejects WireGuard WARP before startup");
                continue;
            }
            check(built->error.isEmpty(), "native WARP chain builds");
            if (!built->error.isEmpty()) continue;
            const auto route = built->coreConfig["route"].toObject();
            QJsonObject remote;
            for (const auto &item : route["rule_set"].toArray()) {
                if (item.toObject()["tag"] == "rawline-adblocksingbox") remote = item.toObject();
            }
            check(route["final"] == "proxy" && remote["type"] == "remote" &&
                remote["http_client"].toObject()["detour"].toString() ==
                    (s.warp_mode == "masque" ? QStringLiteral("warp-bypass") : QString()),
                "cold MASQUE rule-set downloads use its upstream without changing the traffic route");
            QJsonObject warp, bridge;
            for (const auto &item : built->coreConfig["endpoints"].toArray()) if (item.toObject()["tag"] == "proxy") warp = item.toObject();
            for (const auto &item : built->coreConfig["outbounds"].toArray()) if (item.toObject()["tag"] == "warp-bypass") bridge = item.toObject();
            check(warp["detour"] == "warp-bypass" && bridge["type"] == "socks" && bridge["server"] == "127.0.0.1" && !bridge.contains("detour"), "WARP reaches the native loopback bridge directly");
            const auto privateConfig = QJsonDocument::fromJson(built->extraCoreData->config.toUtf8()).object();
            check(bridge["username"] == privateConfig["socks_user"] && bridge["password"] == privateConfig["socks_pass"] &&
                bridge["server_port"].toInt() == privateConfig["socks"].toString().section(':', -1).toInt(), "WARP preserves native session credentials and port");
            if (tcpOnly) check(warp["http_version"].toInt() == 2 && bridge["network"] == "tcp", "TCP-only transport carries MASQUE through HTTP/2");
        }
    };
    {
        auto *settings = Configs::dataManager->settingsRepo.get();
        const auto savedTheme = settings->seasonal_decoration;
        const auto savedMigration = settings->seasonal_auto_13_migrated;
        const auto restoreSettings = qScopeGuard([&] {
            settings->seasonal_decoration = savedTheme;
            settings->seasonal_auto_13_migrated = savedMigration;
            settings->Save();
        });
        settings->seasonal_decoration = "halloween";
        settings->seasonal_auto_13_migrated = false;
        settings->Save();
        Configs::SettingsRepo upgraded(Configs::dataManager->getDatabase());
        check(upgraded.seasonal_decoration == "auto" && upgraded.seasonal_auto_13_migrated,
              "1.3 upgrade selects Auto once");
        for (const auto &choice : {QStringLiteral("newyear"), QStringLiteral("none")}) {
            upgraded.seasonal_decoration = choice;
            upgraded.Save();
            Configs::SettingsRepo reopened(Configs::dataManager->getDatabase());
            check(reopened.seasonal_decoration == choice && reopened.seasonal_auto_13_migrated,
                  "subsequent launches and upgrades preserve manual or disabled selection");
        }
    }
    {
        const auto theme = SeasonalDecoration::themeForDate;
        for (int year : {2026, 2027, 2028}) {
            for (QDate date(year, 1, 1); date.year() == year; date = date.addDays(1)) {
                check(!theme(date).isEmpty(), "Auto covers every local calendar day, including leap day");
            }
            for (int month = 1; month <= 12; ++month) {
                const QString expected = month <= 2 || month == 12 ? "newyear" : month <= 5 ? "easter" : month <= 8 ? "kupala" : "halloween";
                check(theme(QDate(year, month, 1)) == expected && theme(QDate(year, month, QDate(year, month, 1).daysInMonth())) == expected,
                      "Auto follows the four seasons on both month boundaries");
            }
        }
        QFile resource(":/seasonal/manifest.json");
        check(resource.open(QIODevice::ReadOnly), "seasonal manifest bundled");
        const auto manifest = QJsonDocument::fromJson(resource.readAll()).object();
        check(manifest.size() == 4, "only four seasonal themes bundled");
        for (auto themeIt = manifest.begin(); themeIt != manifest.end(); ++themeIt) {
            check(themeIt.value().toObject().size() == 3, "wide, compact and narrow compositions bundled");
            for (const auto &variant : {QStringLiteral("wide"), QStringLiteral("compact"), QStringLiteral("narrow")}) {
                const auto metadata = themeIt.value().toObject()[variant].toObject();
                const QImage image(":/seasonal/" + metadata["file"].toString());
                check(!image.isNull() && image.hasAlphaChannel() && metadata["frames"].toInt() > 1, "approved transparent animated composition bundled");
            }
        }
    }
    {
        QStringList flags;
        SetDialogMessageSink([&flags](MwMessage, const QStringList &changes) { flags = changes; });
        const auto restoreCallback = qScopeGuard([] { SetDialogMessageSink(nullptr); });
        DialogBasicSettings dialog;
        auto *selector = dialog.findChild<QComboBox *>("seasonal_decoration");
        check(selector && selector->count() == 6 && selector->findData("auto") >= 0 && selector->findData("none") >= 0, "four manual seasons, Auto and Disabled");
        if (selector) {
            selector->setCurrentIndex(selector->findData("newyear"));
            const auto inboundBefore = Configs::dataManager->settingsRepo->inbound_socks_port;
            dialog.accept();
            check(flags == QStringList{QStringLiteral("decorationOnly")}, "decoration change uses live appearance update");
            check(Configs::dataManager->settingsRepo->inbound_socks_port == inboundBefore, "decoration change preserves network settings");
        }
    }
    {
        // Exercise the real .ui hierarchy: a splitter silently adopts direct QWidget children.
        QMainWindow window;
        Ui::MainWindow ui;
        ui.setupUi(&window);
        auto *filter = new QToolButton(&window);
        filter->setIcon(QIcon(":/icon/filter.png"));
        ui.tabWidget->setCornerWidget(filter, Qt::TopRightCorner);
        const int panes = ui.splitter->count();
        auto *decoration = installSeasonalDecoration(ui.centralwidget, ui.horizontalLayout_2, ui.tabWidget->tabBar(), filter);
        const QString screenshots = qEnvironmentVariable("RAWLINE_SEASONAL_PREVIEW_DIR");
        if (!screenshots.isEmpty()) QDir().mkpath(screenshots);
        const auto previousTheme = themeManager()->current_theme;
        ui.tabWidget->setTabText(0, QStringLiteral("Rawline"));
        for (bool dark : {false, true}) {
            themeManager()->ApplyTheme(dark ? QStringLiteral("System OLED") : QStringLiteral("System"), true);
            if (dark) {
                // As drawn: older Qt keeps a sheet's colours out of the palette that an editor reports.
                // The old OLED name opens Throne's own dark sheet, which is grey, not black.
                ui.data_view->setHtml("<h1>WWWW</h1>");
                for (bool enabled : {true, false}) {
                    ui.data_view->setEnabled(enabled);
                    const QImage drawn = window.grab(QRect(ui.data_view->mapTo(&window, QPoint(0, 0)), ui.data_view->size())).toImage();
                    int darkest = 255, lightest = 0;
                    for (int y = 4; y < drawn.height() - 4; ++y) {
                        for (int x = 4; x < drawn.width() - 4; ++x) {
                            const int lightness = drawn.pixelColor(x, y).lightness();
                            darkest = qMin(darkest, lightness);
                            lightest = qMax(lightest, lightness);
                        }
                    }
                    if (darkest >= 100 || lightest - darkest <= 50) qInfo() << "editor" << enabled << drawn.size() << darkest << lightest;
                    // Throne's sheet greys a disabled editor: older Qt draws that fainter still (36 to 68).
                    check(darkest < 100 && lightest - darkest > (enabled ? 50 : 25), "dark theme text contrasts with the editor base");
                }
                ui.data_view->setEnabled(true);
                ui.data_view->clear();
            }
            for (const QSize size : {QSize(800, 600), QSize(1152, 720), QSize(1600, 1000)}) {
                window.resize(size);
                for (const QString &mode : SeasonalDecoration::manualThemes() + QStringList{"none", "halloween"}) {
                    const QSize previousGeometry = decoration->size();
                    decoration->setDecoration(mode);
                    window.show();
                    for (int i = 0; i < 4; ++i) QApplication::processEvents();
                    if (mode == "newyear") check(decoration->size() == previousGeometry, "both decorations share the same dimensions");
                    if (mode != "none") check(decoration->hasArtwork(), "approved artwork resource loads");
                    if (!screenshots.isEmpty() && size.width() == 1152 && dark && mode != "none") check(window.grab().save(screenshots + "/theme-" + mode + ".png"), "theme preview saved");
                    if (mode != "none") check(decoration->width() > 0 && decoration->width() <= 190 && decoration->height() <= 64, "artwork scales within the available toolbar space");
                    check(ui.splitter->count() == panes, "seasonal overlay never becomes a splitter pane");
                    check(ui.splitter->width() >= ui.centralwidget->width() - 24, "seasonal overlay preserves full-width panels");
                    check(ui.tabWidget->width() >= ui.splitter->width() - 24, "profile table preserves panel width");
                    check(decoration->parentWidget() == ui.centralwidget, "decoration belongs to central overlay container");
                    check(decoration->isVisible() == (mode != "none"), "decoration remains visible in narrow windows");
                }
                decoration->setDecoration("newyear");
                for (int i = 0; i < 6; ++i) QApplication::processEvents();
                if (!screenshots.isEmpty()) check(window.grab().save(screenshots + QString("/newyear-%1-%2.png").arg(dark ? "dark" : "light").arg(size.width())), "newyear screenshot saved");
                decoration->setNoticePriority(true);
                ui.data_view->setHtml("<p>Settings changed, restart to apply</p><a href='restart'>Restart</a> · <a href='dismiss'>Dismiss</a>");
                window.move(window.pos() + QPoint(17, 11));
                for (int i = 0; i < 6; ++i) QApplication::processEvents();
                if (size.width() == 1600) check(decoration->isVisible(), "short notice and artwork coexist when there is room");
                ui.data_view->setHtml("<p style='white-space:pre'>" + QString(1000, 'W') + "</p>");
                decoration->setNoticePriority(true);
                for (int i = 0; i < 6; ++i) QApplication::processEvents();
                check(!decoration->isVisible(), "notice hides artwork only when it cannot fit alongside");
                ui.data_view->setHtml("<p>Settings changed, restart to apply</p><a href='restart'>Restart</a> · <a href='dismiss'>Dismiss</a>");
                decoration->setNoticePriority(true);
                for (int i = 0; i < 6; ++i) QApplication::processEvents();
                check(ui.data_view->width() > 100, "notice retains available width after move");
                check(ui.splitter->count() == panes, "moving window preserves splitter panes");
                if (!screenshots.isEmpty()) check(window.grab().save(screenshots + QString("/notice-%1-%2.png").arg(dark ? "dark" : "light").arg(size.width())), "notice screenshot saved");
                decoration->setNoticePriority(false);
                decoration->setDecoration("halloween");
                ui.data_view->clear();
                for (int i = 0; i < 6; ++i) QApplication::processEvents();
                if (!screenshots.isEmpty()) check(window.grab().save(screenshots + QString("/seasonal-%1-%2.png").arg(dark ? "dark" : "light").arg(size.width())), "seasonal window screenshot saved");
            }
        }
        themeManager()->ApplyTheme(previousTheme, true);
    }
    {
        QMainWindow window;
        Ui::MainWindow ui;
        ui.setupUi(&window);
        auto *filter = new QToolButton(&window);
        auto *decoration = installSeasonalDecoration(ui.centralwidget, ui.horizontalLayout_2, ui.tabWidget->tabBar(), filter);
        QWidget otherPage;
        ui.data_view->setParent(&otherPage);
        decoration->setDecoration("halloween");
        check(decoration->isHidden(), "seasonal artwork ignores a notice moved to the new home page (Windows 7 crash)");
    }
    check(SaveVKRelayPreviews(qEnvironmentVariable("RAWLINE_SEASONAL_PREVIEW_DIR")), "VK relay screenshots saved");
    check(SaveProviderRoutingPreviews(qEnvironmentVariable("RAWLINE_SEASONAL_PREVIEW_DIR")), "provider routing screenshots saved");
    if (const auto formats = qEnvironmentVariable("RAWLINE_PROFILE_FORMATS"); !formats.isEmpty())
        check(RunProfileFormatsTest(formats) == 0, "every protocol keeps its fields");
    const QByteArray android = "qwdtt://config?name=Main+%28demo%29&peer=203.0.113.10%3A56000&hashes=hash1%2Chash2&workers=9&port=9000&pass=a%2Bb+%26%25";
    const auto parse = [](const QByteArray &body) {
        QList<std::shared_ptr<Configs::Profile>> profiles;
        Subscription::ParseSink sink;
        sink.profile = [&profiles](auto profile) { profiles.append(profile); };
        Subscription::ParseDocument(body, sink);
        return profiles;
    };
    {
        for (const auto &link : {QByteArray("https://192.0.2.1:4443/#HTTPS%20proxy"),
                                 QByteArray("https://user:password@192.0.2.1:443/?sni=proxy.example&allowInsecure=true"),
                                 QByteArray("http://192.0.2.1:443/?security=tls&sni=proxy.example")}) {
            const auto profiles = parse(link);
            check(profiles.size() == 1 && profiles.first()->type == "http", "HTTPS imports as the HTTP outbound with TLS");
            if (profiles.size() != 1) continue;
            auto *proxy = profiles.first()->Http();
            check(proxy && proxy->tls->enabled && proxy->DisplayType() == "HTTPS", "HTTPS label matches the enabled TLS transport");
            if (!proxy) continue;
            const auto built = proxy->Build();
            check(built.error.isEmpty() && built.object["tls"].toObject()["enabled"].toBool(), "HTTPS core configuration retains TLS");
            check(proxy->ExportToLink().startsWith("https://"), "HTTPS export retains the secure scheme");
            Configs::http restored;
            check(restored.ParseFromJson(proxy->ExportToJson()) && restored.tls->enabled &&
                      restored.tls->server_name == proxy->tls->server_name && restored.tls->insecure == proxy->tls->insecure,
                  "HTTPS storage round trip retains TLS and certificate settings");
            Configs::http shared;
            check(shared.ParseFromLink(proxy->ExportToLink()) && shared.ExportIdentity() == proxy->ExportIdentity(),
                  "HTTPS share round trip retains transport and credentials");
        }
        Configs::http plain;
        check(plain.ParseFromLink("http://192.0.2.1:8080") && !plain.tls->enabled && plain.DisplayType() == "HTTP" &&
                  !plain.Build().object.contains("tls"), "plain HTTP stays unencrypted");
        Configs::http forced, copy, wrong;
        check(forced.ParseFromLink("https://192.0.2.1:4443/?http_version=3&disable_version_fallback=true") && forced.version == 3 &&
                  forced.disable_version_fallback && copy.ParseFromLink(forced.ExportToLink()) && copy.ExportToJson() == forced.ExportToJson(),
              "an HTTP link keeps the forced version and the fallback ban");
        {
            Configs::http pinned;
            check(pinned.ParseFromLink("https://192.0.2.1:4443") && pinned.Build().object["tls"].toObject()["insecure"].toBool(), "a bare https://ip proxy is not verified");
            const auto verified = [](Configs::http &proxy) { return !proxy.Build().object["tls"].toObject()["insecure"].toBool(); };
            check(pinned.tls->insecure, "the imported proxy shows Allow insecure turned on");
            // The user turns the check back on for a saved profile: it survives storage and sharing.
            pinned.tls->insecure = false;
            Configs::http stored, shared, old, named, withFile, withPin;
            check(verified(pinned) && stored.ParseFromJson(pinned.ExportToJson()) && verified(stored), "Allow insecure stays off after saving");
            check(shared.ParseFromLink(pinned.ExportToLink()) && verified(shared), "Allow insecure stays off in a shared link");
            stored.tls->insecure = true;
            check(shared.ParseFromJson(stored.ExportToJson()) && !verified(shared), "Allow insecure can be turned on again");
            auto before = pinned.ExportToJson();
            auto beforeTls = before["tls"].toObject(); beforeTls.remove("insecure"); before["tls"] = beforeTls;
            check(old.ParseFromJson(before) && old.tls->insecure && !verified(old), "a proxy saved by an older version keeps working");
            // A subscription update brings the same link again.
            const auto bare = parse("https://user:pass@192.0.2.1:4443/#Proxy"), again = parse("https://user:pass@192.0.2.1:4443/#Renamed");
            const auto other = parse("https://user:pass@192.0.2.2:4443/#Proxy"), decided = parse("https://user:pass@192.0.2.1:4443/?allowInsecure=true#Proxy");
            check(bare.size() == 1 && again.size() == 1 && other.size() == 1 && decided.size() == 1, "subscription proxies parse");
            if (bare.size() == 1 && again.size() == 1 && other.size() == 1 && decided.size() == 1) {
                check(Subscription::CertificateCheckKey(*bare.first()).isEmpty(), "a proxy left as imported records no choice");
                bare.first()->Http()->tls->insecure = false;
                const QSet<QByteArray> checked{Subscription::CertificateCheckKey(*bare.first())};
                for (const auto &list : {again, other, decided}) Subscription::PreserveCertificateCheck(*list.first(), checked);
                check(!again.first()->Http()->tls->insecure, "an update keeps the certificate check turned on");
                check(other.first()->Http()->tls->insecure && decided.first()->Http()->tls->insecure, "another server and an explicit link keep their own value");
            }
            check(named.ParseFromLink("https://192.0.2.1:4443/?sni=example.com") && verified(named), "a server name keeps the check on");
            check(withFile.ParseFromLink("https://192.0.2.1:4443/?tls_certificate_path=ca.pem") && verified(withFile), "a certificate file keeps the check on");
            check(withPin.ParseFromLink("https://192.0.2.1:4443/?pcs=" + QString(64, 'a')) && verified(withPin), "a certificate pin keeps the check on");
        }
        {
            Configs::masterdns master, masterCopy;
            const QJsonObject json{{"type", "masterdns"}, {"tag", "M"}, {"domain", QJsonArray{"v.example.com"}}, {"mode", "socks5"},
                                   {"encryption_method", "chacha20"}, {"encryption_key", "abcdef1234"}};
            check(master.ParseFromJson(json) && master.ExportToLink().startsWith("dnst://v.example.com/masterdns/socks?") &&
                      masterCopy.ParseFromLink(master.ExportToLink()) && masterCopy.ExportToJson() == master.ExportToJson(), "a simple MasterDNS profile keeps the readable link");
            master.resolvers.ipListId = 7;
            check(!master.ExportToLink().isEmpty(), "the local resolver list does not stop a MasterDNS link");
            auto withResolvers = json; withResolvers["resolvers"] = QJsonArray{"192.0.2.53:5353"};
            Configs::masterdns resolved, resolvedCopy;
            check(resolved.ParseFromJson(withResolvers) && resolvedCopy.ParseFromLink(resolved.ExportToLink()) &&
                      resolvedCopy.resolvers.lines == resolved.resolvers.lines && resolved.resolvers.lines.size() == 1, "MasterDNS resolvers travel in the link");
            auto two = json; two["domain"] = QJsonArray{"v.example.com", "w.example.com"};
            check(master.ParseFromJson(two) && master.domains.size() == 2 && master.ExportToLink().isEmpty(), "several MasterDNS domains are shared as rawline://");
            auto doubled = json; doubled["packet_duplication"] = 3;
            check(master.ParseFromJson(doubled) && master.ExportToLink().isEmpty(), "MasterDNS settings without a link field are shared as rawline://");

            Configs::dnstt tunnel, tunnelCopy;
            const QJsonObject dns{{"type", "dnstt"}, {"tag", "D"}, {"mode", "vaydns"}, {"domain", "t.example.com"}, {"public_key", QString(64, 'a')},
                                  {"record_type", "txt"}, {"resolvers", QJsonArray{"192.0.2.53:5353"}}, {"socks", QJsonObject{{"username", "u"}, {"password", "p"}}}};
            check(tunnel.ParseFromJson(dns) && tunnelCopy.ParseFromLink(tunnel.ExportToLink()) && tunnelCopy.ExportToJson() == tunnel.ExportToJson(),
                  "a VayDNS link keeps its resolvers");
            auto limited = dns; limited["rps"] = 5;
            check(tunnel.ParseFromJson(limited) && tunnel.ExportToLink().isEmpty(), "DNSTT settings without a link field are shared as rawline://");
        }
        check(!plain.ExportToLink().contains("version") && !wrong.ParseFromLink("https://192.0.2.1:4443/?http_version=9") &&
                  !wrong.ParseFromLink("https://192.0.2.1:4443/?disable_version_fallback=typo"), "an unknown HTTP version refuses the link");
    }
    {
        Configs::shadowsocksr profile, restored;
        profile.server = "2001:db8::1"; profile.server_port = 8388;
        profile.password = QStringLiteral("пароль:+/"); profile.name = QStringLiteral("Тест SSR");
        profile.protocol = "auth_aes128_sha1"; profile.protocol_param = "42:secret";
        profile.obfs = "tls1.2_ticket_auth"; profile.obfs_param = "example.com";
        const auto json = profile.ExportToJson();
        check(restored.ParseFromLink(profile.ExportToLink()) && restored.ExportToJson() == json, "SSR URI preserves IPv6, Unicode and parameters");
        auto legacy = json; legacy.remove("type");
        const auto body = QJsonDocument(json).toJson(QJsonDocument::Compact);
        for (const auto &input : QList<QByteArray>{profile.ExportToLink().toUtf8(), body, '[' + body + ']',
                 "{\"outbounds\":[" + body + "]}", QJsonDocument(QJsonObject{{"configs", QJsonArray{legacy}}}).toJson(),
                 profile.ExportToLink().toUtf8().toBase64(), profile.ExportJsonLink().toUtf8()}) {
            const auto imported = parse(input);
            check(imported.size() == 1 && imported.first()->type == "shadowsocksr" && imported.first()->outbound->ExportToJson() == json,
                  "SSR editable profile imports through every subscription format");
        }
        const auto clash = parse("proxies:\n  - {name: SSR, type: ssr, server: 192.0.2.1, port: 8388, cipher: aes-256-cfb, password: secret, protocol: auth_chain_a, protocol-param: '42:secret', obfs: http_simple, obfs-param: example.com}\n");
        auto *out = clash.size() == 1 ? dynamic_cast<Configs::shadowsocksr *>(clash.first()->outbound.get()) : nullptr;
        check(out && out->protocol_param == "42:secret" && out->obfs_param == "example.com", "SSR Clash fields survive import");
        const auto named = [&](const QByteArray &link) {
            const auto made = parse(link);
            return made.size() == 1 ? made.first()->outbound->GetTLS()->server_name : QStringLiteral("?");
        };
        check(named("trojan://p@192.0.2.1:443?security=tls&type=ws&host=cdn.example.com&path=%2Fa#T") == "cdn.example.com",
              "a link to an IP address without a TLS name takes the transport's host");
        check(named("trojan://p@example.org:443?security=tls&type=ws&host=cdn.example.com&path=%2Fa#T").isEmpty(),
              "a link to a domain keeps its empty TLS name");
        const auto naiveClash = parse("proxies:\n  - {name: N, type: naive, server: 192.0.2.1, port: 443, username: u, password: p, protocol: quic, sni: example.com, insecure-concurrency: 2, extra-headers: \"X-A: 1\\r\\nX-B: 2\"}\n");
        auto *naiveOut = naiveClash.size() == 1 ? dynamic_cast<Configs::naive *>(naiveClash.first()->outbound.get()) : nullptr;
        check(naiveOut && naiveOut->username == "u" && naiveOut->password == "p" && naiveOut->quic && naiveOut->insecure_concurrency == 2 &&
              naiveOut->extra_headers == QStringList{"X-A", "1", "X-B", "2"} && naiveOut->tls->server_name == "example.com",
              "Naive Clash fields survive import");
        check(!profile.ParseFromLink("ssr://invalid!"), "SSR rejects invalid base64");
        check(profile.Build().object["type"].toString() == "shadowsocksr", "SSR builds as a native core outbound");
    }
    {
        const auto link = QStringLiteral("sstp://user%40example:p%3A%2B%2F%40ss@[2001:db8::1]:444?sni=vpn.example.org&insecure=1#SSTP%20test");
        Configs::sstp profile, restored;
        check(profile.ParseFromLink(link) && profile.server == "2001:db8::1" && profile.server_port == 444 &&
              profile.username == "user@example" && profile.password == "p:+/@ss" && profile.allowInsecure, "SSTP imports escaped credentials, IPv6, SNI and TLS options");
        check(restored.ParseFromLink(profile.ExportToLink()) && restored.ExportToJson() == profile.ExportToJson(), "SSTP URI round trip");
        check(restored.ParseFromJson(profile.ExportToJson()) && restored.ExportIdentity() == profile.ExportIdentity(), "SSTP JSON round trip");
        check(!profile.useServerDNS, "SSTP server DNS stays opt-in for existing links");
        Configs::ipsec l2tp("l2tp"), pptp("pptp"), pptpCopy("pptp");
        const QJsonObject account{{"server", "vpn.example.org"}, {"username", "user"}, {"password", "secret"}};
        auto l2tpObject = account; l2tpObject["type"] = "l2tp";
        auto pptpObject = account; pptpObject["type"] = "pptp"; pptpObject["no_encryption"] = true;
        check(l2tp.ParseFromJson(l2tpObject) && l2tp.DisplayType() == "L2TP" && Configs::ipsec("l2tp").server_port == 1701 && l2tp.Build().error.isEmpty(), "L2TP works without a pre-shared key");
        check(pptp.ParseFromJson(pptpObject) && pptp.server_port == 1723 && pptp.noEncryption && pptpCopy.ParseFromJson(pptp.ExportToJson()) &&
              pptpCopy.ExportToJson() == pptp.ExportToJson() && !pptp.Build().object.contains("psk"), "PPTP JSON round trip");
        profile.useServerDNS = true;
        check(restored.ParseFromLink(profile.ExportToLink()) && restored.useServerDNS, "SSTP server DNS URI round trip");
        check(restored.ParseFromJson(profile.ExportToJson()) && restored.useServerDNS && restored.ExportIdentity() == profile.ExportIdentity(), "SSTP server DNS JSON identity round trip");
        check(parse(link.toUtf8()).size() == 1 && parse(QJsonDocument(profile.ExportToJson()).toJson()).size() == 1, "SSTP clipboard/file and subscription dispatch");
        {
            // AmneziaVPN exports keep "DNS = $PRIMARY_DNS, $SECONDARY_DNS" and the values in dns1/dns2.
            const QString conf = "[Interface]\nAddress = 10.8.1.2/32\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                                 "[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n";
            const auto amnezia = [&conf](QJsonObject root) {
                root["containers"] = QJsonArray{QJsonObject{{"container", "amnezia-awg"}, {"awg", QJsonObject{{"last_config", conf}}}}};
                return "vpn://" + QJsonDocument(root).toJson(QJsonDocument::Compact).toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
            };
            const auto withDns = parse(amnezia({{"dns1", "172.29.172.254"}, {"dns2", "10.8.1.1"}}));
            const auto *wg = withDns.size() == 1 ? dynamic_cast<Configs::wireguard *>(withDns.first()->outbound.get()) : nullptr;
            check(wg && wg->dns == QStringList{"172.29.172.254", "10.8.1.1"} && wg->DnsServer() == "172.29.172.254" && wg->mtu == 1376, "Amnezia export fills its DNS placeholders and default MTU");
            if (wg != nullptr) {
                auto wgProfile = withDns.first();
                auto wgGroup = Configs::GroupsRepo::NewGroup(); wgGroup->name = "WireGuard DNS test";
                check(Configs::dataManager->groupsRepo->AddGroup(wgGroup) && Configs::dataManager->profilesRepo->AddProfile(wgProfile, wgGroup->id), "WireGuard DNS fixture saved");
                const auto built = Configs::BuildSingBoxConfig(wgProfile);
                check(built->error.isEmpty(), "WireGuard profile with two DNS servers builds");
                // A rule for the tunnel's DNS turns into: ask both, then take the first one's answer before the second's.
                QStringList order;
                QString prefix;
                bool raced = false;
                for (const auto &item : built->coreConfig["dns"].toObject()["rules"].toArray()) {
                    const auto rule = item.toObject();
                    const auto ask = rule["tag"].toString(), take = rule["match_response"].toString();
                    if (prefix.isEmpty() && rule["action"].toString() == "evaluate" && rule["server"].toString() == "dns-remote") prefix = ask.section('-', 0, 0) + "-";
                    if (prefix.isEmpty()) continue;
                    if (ask.startsWith(prefix)) order << "ask " + rule["timeout"].toString();
                    if (take.startsWith(prefix)) {
                        order << take.mid(prefix.size());
                        raced = raced || rule.contains("race");
                    }
                }
                check(!raced && order == QStringList{"ask 2s", "ask ", "0", "0", "1", "1"}, "a WireGuard profile asks its first DNS server first");
            }
            const auto defaults = parse(amnezia({}));
            wg = defaults.size() == 1 ? dynamic_cast<Configs::wireguard *>(defaults.first()->outbound.get()) : nullptr;
            check(wg && wg->dns == QStringList{"1.1.1.1", "1.0.0.1"}, "Amnezia export without DNS fields takes Amnezia defaults");
            Configs::wireguard routerWg, savedWg;
            check(routerWg.ParseFromLink(QString(conf).replace("$PRIMARY_DNS, $SECONDARY_DNS", "192.168.1.1\nMTU = 1376")) &&
                  savedWg.ParseFromJson(routerWg.ExportToJson()) && savedWg.DnsServer() == "192.168.1.1" &&
                  savedWg.mtu == 1376, "router-managed WireGuard DNS and MTU survive saving");
            Configs::wireguard awg, plainWg;
            check(awg.ParseFromLink(QString(conf).replace("[Peer]", "Jc = 4\nS1 = 20\n[Peer]")) && awg.mtu == 1280, "an AmneziaWG file without MTU runs at 1280");
            check(plainWg.ParseFromLink(QString(conf).replace("DNS = $PRIMARY_DNS, $SECONDARY_DNS\n", "")) && plainWg.mtu == 1280, "a WireGuard file without MTU runs at 1280");
            check(plainWg.DisplayProtocol() == "WireGuard" && awg.DisplayProtocol() == "AWG 1.0", "WireGuard and AmneziaWG are named apart");
            awg.h1 = "100-200";
            check(awg.DisplayType() == "AWG 2.0", "header ranges mark AmneziaWG 2.0");
            awg.header_protection_key = "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM=";
            check(awg.DisplayType() == "AWG 3.0", "header protection marks AmneziaWG 3.0");
            awg.random_trailers = true;
            check(awg.DisplayType() == "AWG 3.1", "random trailers mark AmneziaWG 3.1");
        }
        {
            Configs::vless reality;
            reality.tls->enabled = true;
            reality.tls->reality->enabled = true;
            check(reality.DisplayProtocol() == "VLESS / TCP / Reality", "VLESS names its transport and security");
            Configs::Trojan grpc;
            grpc.tls->enabled = true;
            grpc.transport->type = "grpc";
            check(grpc.DisplayProtocol() == "Trojan / gRPC / TLS", "Trojan names its transport and security");
            Configs::hysteria hy2;
            hy2.protocol_version = "2";
            check(hy2.DisplayProtocol() == "Hysteria 2", "Hysteria 2 is named by version");
            Configs::hysteria hop;
            check(hop.ParseFromLink("hy2://pass@203.0.113.9:443/?insecure=1&hop_interval=10&sni=example.com#hop") && hop.hop_interval == "10s",
                  "Hysteria 2 link hop_interval in bare seconds gets a unit");
        }
        {
            const QJsonObject routing{{"Name", "RoscomVPN"}, {"GlobalProxy", "true"}, {"ProxySites", QJsonArray{"geosite:github", "domain:example.org"}},
                                      {"Geositeurl", "https://example.invalid/geosite.dat"}};
            const auto deeplink = "happ://routing/onadd/" + QString::fromLatin1(QJsonDocument(routing).toJson(QJsonDocument::Compact).toBase64());
            QString fatal, warnings;
            bool oldArray = false;
            const auto imported = Configs::RouteProfile::FromShareInput(deeplink, &fatal, &warnings, &oldArray);
            QJsonObject stored;
            check(imported && imported->name == "RoscomVPN" && !imported->isRaw && Subscription::ProviderRouting::Stored(*imported, stored) &&
                      stored.value("Geositeurl").toString() == "https://example.invalid/geosite.dat",
                  "a Happ routing deep link imports as a routing profile that keeps its document");
            bool geosite = false;
            if (imported) for (const auto &rule : imported->Rules) geosite = geosite || rule->rule_set.contains("geosite:github");
            check(geosite, "the imported profile keeps its geosite: categories");
            check(!Configs::RouteProfile::FromShareInput("happ://routing/off", &fatal, &warnings, &oldArray), "routing off is refused outside a subscription");
        }
        {
            // github.com/throneproj/routeprofiles still publishes Throne's links.
            bool remoteLink = false;
            QString error;
            const auto bundle = Configs::RouteProfile::FromRemoteRoutesLink(QStringLiteral("throne://remoteroute/aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL3Rocm9uZXByb2ovcm91dGVwcm9maWxlcy9wcm9maWxlL0J5cGFzc19SdXNzaWEjQnlwYXNzIFJ1c3NpYQpodHRwczovL3Jhdy5naXRodWJ1c2VyY29udGVudC5jb20vdGhyb25lcHJvai9yb3V0ZXByb2ZpbGVzL3Byb2ZpbGUvUHJveHlfUnVzc2lhX0Jsb2NrZWQjUHJveHkgUnVzc2lhIEJsb2NrZWQKaHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL3Rocm9uZXByb2ovcm91dGVwcm9maWxlcy9wcm9maWxlL1Byb3h5X0FudGl6YXByZXQjUHJveHkgQW50aXphcHJldApodHRwczovL3Jhdy5naXRodWJ1c2VyY29udGVudC5jb20vdGhyb25lcHJvai9yb3V0ZXByb2ZpbGVzL3Byb2ZpbGUvUHJveHlfUmVmaWx0ZXIjUHJveHkgUmVmaWx0ZXI"), &remoteLink, &error);
            check(remoteLink && bundle.size() == 4 && bundle.first()->name == "Bypass Russia", "a Throne remoteroute bundle lists its profiles");
            QString fatal, warnings;
            bool oldArray = false;
            const auto route = Configs::RouteProfile::FromShareInput(QStringLiteral("throne://route/eyJraW5kIjoidGhyb25lLXJvdXRlLXByb2ZpbGUiLCJuYW1lIjoiQnlwYXNzIFJ1c3NpYSIsImRlZmF1bHRfb3V0Ym91bmQiOiJwcm94eSIsInJ1bGVzIjpbeyJhY3Rpb24iOiJyb3V0ZSIsImlwX2lzX3ByaXZhdGUiOnRydWUsIm91dGJvdW5kIjoiZGlyZWN0IiwibmFtZSI6InByaXZhdGUiLCJ0eXBlIjoiY3VzdG9tIn1dfQ"), &fatal, &warnings, &oldArray);
            check(route && route->name == "Bypass Russia", "a Throne route link imports");
            // The copies shipped with the app: every collection and every profile it names.
            for (const auto &country : QStringList{"Russia", "Iran", "China"}) {
                const QString published = "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/";
                const auto list = Configs::RouteProfile::FromRemoteRoutesLink(QString::fromUtf8(RouteUpdate::BuiltinProfile(published + "Profile_" + country)), &remoteLink, &error);
                check(!list.isEmpty(), "a shipped collection of routing profiles opens");
                for (const auto &entry : list) {
                    const auto profile = Configs::RouteProfile::FromShareInput(QString::fromUtf8(RouteUpdate::BuiltinProfile(entry->remoteURL)), &fatal, &warnings, &oldArray);
                    check(profile && !profile->Rules.isEmpty(), "a shipped routing profile opens");
                }
            }
        }
        check(!restored.ParseFromLink("sstp://user:pass@vpn.example.org:0") && !restored.ParseFromLink("sstp://user@vpn.example.org"), "SSTP rejects invalid ports and missing credentials");
        const auto challenge = QByteArray("{\"outbounds\":[{\"server\":\"127.0.0.1\",\"tag\":\"HWID missing\"}]}");
        check(Subscription::RequiresHwid(challenge) && Subscription::RequiresHwid(challenge.toBase64()), "HWID-required placeholder is recognized before import");
        const auto encodedChallenge = QByteArray("vless://00000000-0000-0000-0000-000000000001@127.0.0.1:1#") + QUrl::toPercentEncoding(QStringLiteral("Не получен HWID устройства"));
        check(Subscription::RequiresHwid(encodedChallenge) && Subscription::RequiresHwid(encodedChallenge.toBase64()), "HWID challenge in an encoded profile name is recognized");
        check(!Subscription::RequiresHwid("{\"server\":\"192.0.2.1\",\"tag\":\"HWID enabled\"}"), "valid HWID-enabled profiles are not treated as challenges");
        Configs::Group disabled;
        disabled.sub_options.send_hwid = Configs::sendHwid::off;
        check(!Subscription::ResolveIdentity(&disabled).allowHwidRetry, "explicit per-subscription HWID opt-out is preserved");
    }
    {
        namespace PR = Subscription::ProviderRouting;
        const QJsonObject document{{"Name", "Provider route"}, {"GlobalProxy", false}, {"LastUpdated", 10}, {"RouteOrder", "direct-proxy-block"}, {"DirectSites", QJsonArray{"full:example.org", "geosite:WHITELIST"}}, {"ProxyIp", QJsonArray{"192.0.2.1"}}, {"UnknownProviderField", "preserved"}};
        const auto link = QStringLiteral("happ://routing/onadd/") + QString::fromLatin1(QJsonDocument(document).toJson(QJsonDocument::Compact).toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
        PR::Command command; QString error;
        check(PR::Parse(link, command, error) && command.activate, "Happ routing command parses");
        auto incyLink = link; incyLink.replace("happ://", "incy://");
        check(PR::Parse(incyLink, command, error) && command.activate && command.provider == "Incy", "Incy routing command preserves routing document");
        check(PR::Parse(link, command, error), "Happ routing restores provider identity");
        const auto wrapped = "https://example.org/launch?url=" + QString::fromLatin1(QUrl::toPercentEncoding(link));
        check(PR::IsLink(wrapped) && PR::Parse(wrapped, command, error), "wrapped Happ routing link decodes locally");
        const QByteArray server = "vless://00000000-0000-0000-0000-000000000001@192.0.2.10:443?security=tls#Server";
        const auto payload = PR::Extract((link.toUtf8() + '\n' + server).toBase64());
        check(payload.commands.size() == 1 && payload.body == server && payload.warnings.isEmpty(), "base64 subscription keeps servers and extracts routing");
        const auto broken = PR::Extract(server, "happ://routing/add/not-json");
        check(broken.body == server && broken.commands.isEmpty() && !broken.warnings.isEmpty(), "broken routing does not drop servers");
        Configs::SubscriptionOptions options;
        PR::Apply(options, payload.commands);
        check(options.provider_routing.contains("UnknownProviderField"), "provider unknown fields preserved");
        options.allow_insecure_requests = true;
        const auto roundtrip = Configs::SubscriptionOptions::FromJson(options.ToJson());
        check(roundtrip.allow_insecure_requests && !Configs::SubscriptionOptions::FromJson({}).allow_insecure_requests, "the subscription certificate choice is stored and off by default");
        check(roundtrip.provider_routing == options.provider_routing && roundtrip.provider_routing_enabled, "subscription routing persistence");
        auto older = document; older["LastUpdated"] = 1; older["Name"] = "Provider route"; older["GlobalProxy"] = true;
        PR::Apply(options, {PR::Command{"Happ", true, false, older}});
        check(!QJsonDocument::fromJson(options.provider_routing.toUtf8()).object().value("GlobalProxy").toBool(), "older route cannot replace newer route");
        const auto profile = PR::Profile(document, "Happ");
        check(profile->defaultOutboundID == Configs::directID && profile->Rules.size() == 3 && profile->Rules[1]->rule_set.contains("geosite:WHITELIST") && profile->Rules[2]->ip_cidr.contains("192.0.2.1/32"), "provider rule order and IP normalization");
        {
            Configs::SubscriptionOptions separate;
            auto happ = document; auto incy = document; incy["DirectSites"] = QJsonArray{"domain:other.example"};
            PR::Apply(separate, {PR::Command{"Happ", true, false, happ}, PR::Command{"Incy", true, false, incy}});
            const auto saved = QJsonDocument::fromJson(separate.provider_routing_profiles.toUtf8()).array();
            check(saved.size() == 2 && PR::Identity(saved[0].toObject()) != PR::Identity(saved[1].toObject()), "same-name Happ and Incy originals remain separate");
            check(!PR::SameSettings(saved[0].toObject(), saved[1].toObject()), "different settings remain distinct choices");
            check(PR::SameSettings(happ, document), "identical settings group into one choice");
            auto renamed = happ; renamed["Name"] = "Different name"; renamed["LastUpdated"] = 999;
            check(PR::SameSettings(happ, renamed), "choice grouping ignores name and timestamp");
            separate.provider_routing = QJsonDocument(saved[0].toObject()).toJson(QJsonDocument::Compact);
            separate.routing_provider = "Happ"; separate.provider_routing_manual = true;
            PR::Apply(separate, {PR::Command{"Incy", true, false, incy}});
            check(separate.routing_provider == "Happ", "subscription onadd preserves explicit manual selection");
        }
        options.provider_ignore_import = true; const auto previous = options.provider_routing;
        PR::Apply(options, {PR::Command{"Happ", false, true, {}}});
        check(options.provider_routing == previous, "disabled route import preserves selection");
        const QByteArray xray = R"({"remarks":"Reality server","outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"example.net","port":443,"users":[{"id":"00000000-0000-0000-0000-000000000001"}]}]}}],"routing":{"rules":[{"type":"field","domain":["geosite:WHITELIST"],"outboundTag":"proxy"}]}})";
        const auto profiles = parse(xray);
        check(profiles.size() == 1 && profiles.first()->Custom() && profiles.first()->Custom()->IsXrayFullConfig(), "single full Xray object preserves routing");
        if (!profiles.isEmpty() && profiles.first()->Custom()) {
            check(profiles.first()->outbound->DisplayType() == "VLESS" && profiles.first()->outbound->DisplayAddress() == "example.net:443", "full Xray profile displays actual protocol and address");
            const auto runtime = profiles.first()->Custom()->XrayRuntimeConfig();
            const auto flat = runtime.value("outbounds").toArray().first().toObject().value("settings").toObject();
            check(!flat.contains("vnext") && flat["address"] == "example.net" && flat["port"].toInt() == 443 &&
                  flat["encryption"] == "none" && !flat["id"].toString().isEmpty() && profiles.first()->Custom()->config.contains("vnext"),
                  "legacy VLESS is flattened only for runtime and validation");
            check(profiles.first()->Custom()->config.contains("WHITELIST"), "full Xray import keeps provider category");
        }
        {
            const auto old = parse(R"({"remarks":"Old chain","outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"example.net","port":443,"id":"00000000-0000-0000-0000-000000000001","encryption":"none"},"proxySettings":{"tag":"front"},"streamSettings":{"network":"tcp"}},{"protocol":"socks","tag":"front","settings":{"address":"example.org","port":1080}}]})");
            const auto first = old.size() == 1 && old.first()->Custom()
                ? old.first()->Custom()->XrayRuntimeConfig().value("outbounds").toArray().first().toObject() : QJsonObject{};
            const auto stream = first.value("streamSettings").toObject();
            check(!first.isEmpty() && !first.contains("proxySettings") && stream["network"] == "tcp" &&
                  stream["sockopt"].toObject()["dialerProxy"] == "front", "removed proxySettings still dials through its hop");
        }
        {
            // Xray 26.12.22 ignores the counts' old names, which would leave Mux off without a word.
            using Mux = Configs::xrayMultiplex;
            const auto legacy = Mux::FromLegacyMux(QJsonObject{{"enabled", true}, {"concurrency", 4}, {"xudpConcurrency", 2}});
            check(legacy["maxInnerConns"].toInt() == 4 && legacy["xudpMaxInnerConns"].toInt() == 2 && !legacy.contains("concurrency"),
                  "the old top-level mux reaches Xray under its current names");
            const auto renamed = Mux::CurrentMultiplex(QJsonObject{{"concurrency", 4}, {"xudpConcurrency", 2}, {"xudpMaxInnerConns", 3}});
            check(renamed == QJsonObject{{"maxInnerConns", 4}, {"xudpMaxInnerConns", 3}}, "settings.multiplex gets the current names and keeps those it has");
            Mux read;
            read.ParseFromMultiplex(QJsonObject{{"maxInnerConns", 6}});
            check(read.CustomSettings().concurrency == 6, "settings.multiplex is read under its current names");
        }
        {
            const auto chained = parse(R"({"outbounds":[{"protocol":"trojan","tag":"exit","settings":{"address":"example.net","port":443,"password":"p"},"proxySettings":{"tag":"front"}},{"protocol":"socks","tag":"front","settings":{"address":"example.org","port":1080}}]})");
            check(chained.size() == 1 && chained.first()->Custom() && chained.first()->Custom()->IsXrayFullConfig() &&
                  chained.first()->Custom()->config.contains("example.org"), "an outbound list keeps the hop named by proxySettings");
            const auto refused = [](const QByteArray &body) {
                int profiles = 0, refusals = 0;
                Subscription::ParseSink sink;
                sink.profile = [&](auto) { ++profiles; };
                sink.report = [&](const Subscription::ParseReport &item) { if (!item.imported && Validation::HasError(item.issues)) ++refusals; };
                Subscription::ParseDocument(body, sink);
                return profiles == 0 && refusals == 1;
            };
            const auto addresses = [](const std::shared_ptr<Configs::Profile> &profile) {
                QStringList out;
                if (const auto *hops = profile->Chain())
                    for (const int id : hops->list) {
                        const auto hop = Configs::dataManager->profilesRepo->GetProfile(id);
                        out << (hop ? hop->outbound->server : QString());
                    }
                return out;
            };
            const QByteArray entry = "proxies:\n  - {name: exit, type: socks5, server: 192.0.2.8, port: 1080, dialer-proxy: ";
            check(refused(entry + "front}\n") && refused(entry + "exit}\n"), "a Clash server whose dialer-proxy is missing or loops is refused");
            const auto direct = parse(entry + "DIRECT}\n");
            check(direct.size() == 1 && direct.first()->type == "socks", "dialer-proxy DIRECT is a plain server");
            const auto clash = parse(entry + "middle}\n  - {name: middle, type: socks5, server: 192.0.2.7, port: 1080, dialer-proxy: front}\n"
                                             "  - {name: front, type: http, server: 192.0.2.6, port: 8080}\n");
            check(clash.size() == 3 && clash[0]->type == "chain" && clash[0]->outbound->name == "exit" &&
                  addresses(clash[0]) == QStringList{"192.0.2.6", "192.0.2.7", "192.0.2.8"} && clash[2]->type == "http",
                  "a Clash dialer-proxy becomes a chain, the first hop first");
            const auto box = parse(R"({"outbounds":[{"type":"socks","tag":"exit","server":"192.0.2.8","server_port":1080,"detour":"cut"},{"type":"direct","tag":"cut","detour":"front"},{"type":"http","tag":"front","server":"192.0.2.6","server_port":8080},{"type":"shadowsocks","tag":"ss","method":"aes-128-gcm","password":"p","detour":"tls"},{"type":"shadowtls","tag":"tls","server":"192.0.2.5","server_port":443,"version":3,"password":"p","tls":{"enabled":true,"server_name":"example.org"}}]})");
            check(box.size() == 4 && addresses(box[0]) == QStringList{"192.0.2.6", "192.0.2.8"} && addresses(box[2]) == QStringList{"192.0.2.5", "192.0.2.5"},
                  "a sing-box detour becomes a chain, through a direct outbound and for ShadowTLS");
            check(refused(R"({"outbounds":[{"type":"socks","tag":"exit","server":"192.0.2.8","server_port":1080,"detour":"select"},{"type":"selector","tag":"select","outbounds":["exit"]}]})"), "a detour into a group is refused");
            const QByteArray reference = R"({"outbounds":[{"type":"socks","tag":"exit","server":"192.0.2.8","server_port":1080,"detour":{"tag":"front"PEER}},{"type":"http","tag":"front","server":"192.0.2.6","server_port":8080}]})";
            const auto object = parse(QByteArray(reference).replace("PEER", ""));
            check(object.size() == 2 && addresses(object[0]) == QStringList{"192.0.2.6", "192.0.2.8"}, "a detour written as an object is the same hop");
            const auto peer = parse(QByteArray(reference).replace("PEER", R"(,"peer":"a")"));
            check(peer.size() == 1 && peer.first()->type == "http", "a detour with options this core lacks never becomes a direct server");
            if (!clash.isEmpty() && clash[0]->Chain()) {
                Configs::chain copy;
                copy.ParseFromJson(clash[0]->outbound->ExportToJson());
                check(copy.list == clash[0]->Chain()->list && copy.ExportToJson()["list"].toArray().first().isObject(), "the hops are stored inside the chain");
                auto entry = clash[0];
                auto home = Configs::GroupsRepo::NewGroup(); home->name = "Chains";
                check(Configs::dataManager->groupsRepo->AddGroup(home) && Configs::dataManager->profilesRepo->AddProfile(entry, home->id), "a chain with its own hops is saved");
                const auto built = Configs::BuildSingBoxConfig(entry);
                QHash<QString, QJsonObject> byServer;
                for (const auto &item : built->coreConfig["outbounds"].toArray()) byServer.insert(item.toObject()["server"].toString(), item.toObject());
                check(built->error.isEmpty() && byServer["192.0.2.8"]["detour"] == byServer["192.0.2.7"]["tag"] &&
                      byServer["192.0.2.7"]["detour"] == byServer["192.0.2.6"]["tag"] && !byServer["192.0.2.6"].contains("detour"),
                      "the built config dials through every embedded hop");
            }
            check(refused(R"({"outbounds":[{"protocol":"vless","tag":"exit","settings":{"address":"example.net","port":443,"id":"00000000-0000-0000-0000-000000000001","encryption":"none"},"streamSettings":{"network":"tcp","sockopt":{"dialerProxy":"missing"}}}]})"), "a missing Xray first hop is refused");
        }
        const auto balanced = parse(R"([{"remarks":"Auto","outbounds":[{"protocol":"vless","tag":"server1","settings":{"vnext":[{"address":"example.net","port":443,"users":[{"id":"00000000-0000-0000-0000-000000000001"}]}]},"streamSettings":{"sockopt":{"dialerProxy":"front"}}}],"routing":{"balancers":[{"tag":"auto","selector":["server"],"strategy":{"type":"leastPing"}}],"rules":[{"type":"field","balancerTag":"auto","network":"tcp,udp"}]},"observatory":{"subjectSelector":["server"]}}])");
        check(balanced.size() == 1 && balanced.first()->Custom() && balanced.first()->outbound->DisplayType() == "VLESS" && balanced.first()->Custom()->config.contains("dialerProxy") && balanced.first()->Custom()->config.contains("observatory"), "subscription displays actual protocol and preserves Xray balancers and chain settings");
        auto group = Configs::GroupsRepo::NewGroup(); group->name = "Provider test";
        auto isolated = document; isolated["DirectSites"] = QJsonArray{"full:example.org"}; isolated["FakeDNS"] = false;
        PR::Apply(group->sub_options, {PR::Command{"Happ", true, false, isolated}});
        check(Configs::dataManager->groupsRepo->AddGroup(group), "provider test group saved");
        auto socks = Configs::ProfilesRepo::NewProfile("socks"); socks->outbound->ParseFromJson(QJsonObject{{"type","socks"},{"server","192.0.2.8"},{"server_port",1080}});
        check(Configs::dataManager->profilesRepo->AddProfile(socks, group->id), "provider test profile saved");
        const auto globalRoute = Configs::dataManager->settingsRepo->current_route_id;
        const auto globalDNS = Configs::dataManager->settingsRepo->remote_dns;
        const auto built = Configs::BuildSingBoxConfig(socks);
        check(built->error.isEmpty() && built->coreConfig.value("route").toObject().value("final").toString() == "direct", "subscription route applies only to its group");
        check(Configs::dataManager->settingsRepo->current_route_id == globalRoute && Configs::dataManager->settingsRepo->remote_dns == globalDNS, "provider routing does not mutate global routing or DNS");
        {
            // A client rule to proxy beats the full Xray config's own "ru -> direct"; everything else keeps the provider's routing.
            auto full = parse(R"({"remarks":"RU split","inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808,"settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"example.net","port":443,"users":[{"id":"00000000-0000-0000-0000-000000000001"}]}]}},{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"}],"routing":{"rules":[{"type":"field","ip":["10.0.0.0/8"],"outboundTag":"direct"},{"type":"field","domain":["ads.example"],"outboundTag":"block"}]}})");
            check(full.size() == 1 && full.first()->Custom() && full.first()->Custom()->IsXrayFullConfig(), "explicit routing fixture parses");
            auto explicitGroup = Configs::GroupsRepo::NewGroup(); explicitGroup->name = "Explicit rules";
            check(Configs::dataManager->groupsRepo->AddGroup(explicitGroup), "explicit routing group saved");
            if (full.size() == 1 && Configs::dataManager->profilesRepo->AddProfile(full.first(), explicitGroup->id)) {
                auto route = std::make_shared<Configs::RouteProfile>();
                route->name = "Explicit app";
                auto app = std::make_shared<Configs::RouteRule>();
                app->outboundID = Configs::proxyID;
                app->process_name = {"forum.exe"};
                route->Rules = {app};
                check(Configs::dataManager->routesRepo->AddRouteProfile(route), "explicit routing profile saved");
                auto *settings = Configs::dataManager->settingsRepo.get();
                const auto oldRoute = settings->current_route_id;
                settings->current_route_id = route->id;
                const auto restoreRoute = qScopeGuard([settings, oldRoute] { settings->current_route_id = oldRoute; });
                const auto built = Configs::BuildSingBoxConfig(full.first());
                check(built->error.isEmpty(), "full Xray config with an app rule builds");
                bool ruleTaken = false, explicitOutbound = false;
                for (const auto &rule : built->coreConfig["route"].toObject()["rules"].toArray())
                    if (rule.toObject()["outbound"].toString() == "proxy-rules" && rule.toObject().contains("process_name")) ruleTaken = true;
                for (const auto &outbound : built->coreConfig["outbounds"].toArray())
                    if (outbound.toObject()["tag"].toString() == "proxy-rules") explicitOutbound = true;
                check(ruleTaken && explicitOutbound, "app rule to proxy takes the explicit bridge");
                check(built->coreConfig["route"].toObject()["final"].toString() == "proxy", "everything else keeps the provider bridge");
                const auto xrayRules = built->xrayConfig["routing"].toObject()["rules"].toArray();
                bool hasInbound = false;
                for (const auto &inbound : built->xrayConfig["inbounds"].toArray()) if (inbound.toObject()["tag"].toString() == "rawline-bridge-rules") hasInbound = true;
                check(hasInbound && !xrayRules.isEmpty() && xrayRules.first().toObject()["outboundTag"].toString() == "block"
                      && xrayRules.first().toObject()["inboundTag"].toArray().first().toString() == "rawline-bridge-rules",
                      "explicit inbound keeps blocks and drops direct exits");
                bool providerInbound = false;
                for (const auto &inbound : built->xrayConfig["inbounds"].toArray())
                    if (inbound.toObject()["tag"].toString() == "socks-in" || inbound.toObject()["port"].toInt() == 10808) providerInbound = true;
                check(!providerInbound, "the config's own open SOCKS inbound is not started");
                int directForExplicit = 0;
                for (const auto &rule : xrayRules) {
                    const auto object = rule.toObject();
                    if (object["outboundTag"].toString() == "direct" && object["inboundTag"].toArray().contains(QString("rawline-bridge-rules"))) ++directForExplicit;
                }
                check(directForExplicit == 0 && xrayRules.size() == 4, "provider rules follow untouched");
            }
        }
        const auto sourceURL = QStringLiteral("https://example.invalid/geo-fixture/") + fixture.path();
        const auto cache = Configs::GetBasePath() + "/provider-geodata/" + QString::fromLatin1(QCryptographicHash::hash(sourceURL.toUtf8(), QCryptographicHash::Sha256).toHex()) + ".dat";
        QDir().mkpath(QFileInfo(cache).absolutePath());
        QFile cached(cache); check(cached.open(QIODevice::WriteOnly), "Geo fixture cache opens");
        const auto varint = [](quint64 value) {
            QByteArray bytes;
            do {
                const auto part = value & 127;
                value >>= 7;
                bytes.append(char(part | (value ? 128 : 0)));
            } while (value);
            return bytes;
        };
        // A sparse payload checks large databases without allocating one in the test process.
        constexpr qint64 geoPayload = 70LL * 1024 * 1024;
        const auto code = QByteArray::fromHex("0a0957484954454c495354");
        const auto ignored = QByteArray(1, char(26)) + varint(geoPayload);
        const auto header = QByteArray(1, char(10)) + varint(code.size() + ignored.size() + geoPayload);
        const auto prefix = header + code + ignored;
        check(cached.write(prefix) == prefix.size() && cached.seek(cached.pos() + geoPayload - 1) && cached.write("\0", 1) == 1,
              "large Geo fixture cache is written without buffering the database");
        cached.close();
        const auto cleanCache = qScopeGuard([cache] { QFile::remove(cache); });
        QJsonObject geoConfig{{"routing", QJsonObject{{"rules", QJsonArray{QJsonObject{{"domain", QJsonArray{"geosite:WHITELIST"}}}}}}}, {"dns", QJsonObject{{"hosts", QJsonObject{{"geosite:WHITELIST", "192.0.2.2"}}}}}};
        Configs::SubscriptionOptions geoOptions;
        PR::Apply(geoOptions, {PR::Command{"Happ", true, false, QJsonObject{{"Name", "Provider"}, {"Geositeurl", sourceURL}}}});
        geoOptions.provider_routing_enabled = false;
        geoOptions.provider_routing = "off";
        check(PR::SourceDocument(geoOptions)["Geositeurl"] == sourceURL, "disabled and legacy off settings retain provider Geo sources");
        const auto geoError = PR::ResolveXrayGeo(PR::SourceDocument(geoOptions), geoConfig, true);
        check(geoError.isEmpty() && QJsonDocument(geoConfig).toJson().contains("ext:provider-geodata/") && !QJsonDocument(geoConfig).toJson().contains("geosite:WHITELIST"), "provider Geo rewrite covers routing values and DNS object keys");
        QJsonObject missing{{"routing", QJsonObject{{"rules", QJsonArray{QJsonObject{{"domain", QJsonArray{"geosite:MISSING"}}}}}}}};
        const auto beforeMissing = missing;
        check(!PR::ResolveXrayGeo(QJsonObject{{"Geositeurl", "https://no-cache.invalid/probe.dat"}}, missing, true).isEmpty() &&
              missing == beforeMissing, "a test with no local database declines Geo resolution without changing the config");
        check(PR::ResolveXrayGeo(PR::SourceDocument(geoOptions), missing).contains("MISSING") && missing == beforeMissing, "missing category reports a useful error without corrupting the config");
    }
    {
        // Geo data that is not there costs only its own rules, and never sends the server's sites past the VPN.
        namespace PR = Subscription::ProviderRouting;
        const auto rulesOf = [](bool globalProxy, QJsonObject &document) {
            document = QJsonObject{{"Name", "Provider"}, {"GlobalProxy", globalProxy}, {"Geositeurl", "ftp://no.invalid/a"}, {"Geoipurl", "ftp://no.invalid/b"},
                                   {"BlockSites", QJsonArray{"geosite:MISSING"}}, {"DirectSites", QJsonArray{"geosite:MISSING", "domain:example.com"}},
                                   {"ProxyIp", QJsonArray{"geoip:MISSING"}}};
            return PR::Profile(document, "Happ");
        };
        QJsonObject document;
        const auto open = rulesOf(true, document);
        const auto own = std::count_if(open->Rules.begin(), open->Rules.end(), [](const auto &rule) { return !rule->rule_set.isEmpty(); });
        const auto before = open->Rules.size();
        const auto skipped = PR::ResolveGeo(*open, document);
        check(own == 3 && skipped.size() == 3 && open->Rules.size() == before - 2 && open->defaultOutboundID == Configs::proxyID, "rules left without conditions are dropped");
        check(std::any_of(open->Rules.begin(), open->Rules.end(), [](const auto &rule) { return rule->domain_suffix == QStringList{"example.com"} && rule->rule_set.isEmpty() && rule->outboundID == Configs::directID; }),
              "the rest of a rule stays without its geo category");
        const auto closed = rulesOf(false, document);
        PR::ResolveGeo(*closed, document);
        check(closed->defaultOutboundID == Configs::proxyID && document["GlobalProxy"].toBool(), "a lost list of the server's sites sends everything through the server");
    }
    {
        // A server test without the provider's geo files keeps everything but the rules that need them.
        auto config = QJsonDocument::fromJson(R"({"routing":{"rules":[{"domain":["geosite:ru"],"outboundTag":"direct"},{"ip":["!geoip:ru"]},{"domain":["example.com"],"outboundTag":"block"}]},"dns":{"servers":[{"address":"1.1.1.1","domains":["geosite:ru"]},"8.8.8.8"]},"outbounds":[{"tag":"proxy"}]})").object();
        Subscription::ProviderRouting::DropGeoRules(config);
        const auto rules = config["routing"].toObject()["rules"].toArray();
        const auto servers = config["dns"].toObject()["servers"].toArray();
        check(rules.size() == 1 && rules[0].toObject()["outboundTag"].toString() == "block" && servers.size() == 1 && servers[0].toString() == "8.8.8.8" &&
              config["outbounds"].toArray().size() == 1, "a test without geo files drops only the rules and DNS servers that need them");
    }
    {
        QTableView table;
        QStandardItemModel model(2, ProfilesTableModel::ColumnCount);
        auto *header = new ProfilesTableFilterHeader(&table);
        table.setHorizontalHeader(header);
        table.setModel(&model);
        header->setSectionResizeMode(QHeaderView::Interactive);
        for (int i = 0; i < header->count(); ++i) header->resizeSection(i, 150 + i * 100);
        for (int width : {800, 1600, 1040, 800}) {
            table.resize(width, 300); table.show(); QApplication::processEvents();
            header->fitToWidth(table.viewport()->width()); QApplication::processEvents();
            check(header->length() == table.viewport()->width(), "profile columns fill the viewport on both growth and shrink");
            check(table.horizontalScrollBar()->maximum() == 0, "profile columns stay inside the viewport");
        }
        QVector<int> beforeDrag;
        for (int i = 0; i < header->count(); ++i) beforeDrag.append(header->sectionSize(i));
        const QPoint boundary(header->sectionViewportPosition(1) - 1, header->viewport()->height() - 5);
        QMouseEvent hover(QEvent::MouseMove, QPointF(boundary), QPointF(header->viewport()->mapToGlobal(boundary)), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
        QApplication::sendEvent(header->viewport(), &hover);
        QMouseEvent press(QEvent::MouseButtonPress, QPointF(boundary), QPointF(header->viewport()->mapToGlobal(boundary)), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
        QApplication::sendEvent(header->viewport(), &press);
        const auto moved = boundary + QPoint(20, 0);
        QMouseEvent drag(QEvent::MouseMove, QPointF(moved), QPointF(header->viewport()->mapToGlobal(moved)), Qt::NoButton, Qt::LeftButton, Qt::NoModifier);
        QApplication::sendEvent(header->viewport(), &drag);
        QMouseEvent release(QEvent::MouseButtonRelease, QPointF(moved), QPointF(header->viewport()->mapToGlobal(moved)), Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
        QApplication::sendEvent(header->viewport(), &release);
        check(header->sectionSize(0) > beforeDrag[0], "dragged profile column follows its boundary");
        check(header->sectionSize(0) + header->sectionSize(1) == beforeDrag[0] + beforeDrag[1], "drag only redistributes the adjacent column pair");
        for (int i = 2; i < header->count(); ++i) check(header->sectionSize(i) == beforeDrag[i], "drag preserves unrelated columns");
        check(header->length() == table.viewport()->width(), "drag keeps all columns inside the viewport");
        const int protocolWidth = table.fontMetrics().horizontalAdvance("qWDTT (RAW)") + 24;
        header->resizeSection(ProfilesTableModel::ColType, 32);
        header->fitToWidth(table.viewport()->width(), protocolWidth);
        check(header->sectionSize(ProfilesTableModel::ColType) >= protocolWidth, "automatic type width keeps the complete protocol name");
        check(header->length() == table.viewport()->width(), "minimum type width preserves the table layout");
        {
            QWidget host; host.resize(340, 250); host.show();
            RestartNotice notice(&host);
            notice.present("<p>Настройки изменены, перезапустите для применения</p><a href='restart'>Перезапустить</a> · <a href='ignore'>Игнорировать</a>");
            QApplication::processEvents();
            check(notice.verticalScrollBarPolicy() == Qt::ScrollBarAlwaysOff && host.rect().contains(notice.geometry()), "restart notice fits narrow window without scroll bars");
            host.resize(600, 300); QApplication::processEvents();
            check(host.rect().contains(notice.geometry()), "restart notice follows viewport resize");
        }
        {
            QTableView preview;
            QStandardItemModel rows(4,1);
            rows.setData(rows.index(0,0),1,ProfilesTableModel::TestStateRole);
            rows.setData(rows.index(1,0),2,ProfilesTableModel::TestStateRole);
            rows.setData(rows.index(1,0),"28 ms");
            rows.setData(rows.index(2,0),2,ProfilesTableModel::TestStateRole);
            rows.setData(rows.index(2,0),"RU",ProfilesTableModel::TestCountryRole);
            rows.setData(rows.index(2,0),QString::fromUtf8("28 ms 🇷🇺 ↓85.74 Mbps ↑103.23 Mbps"));
            rows.setData(rows.index(3,0),"39 ms");
            preview.setModel(&rows);preview.setItemDelegate(new TestResultDelegate(&preview));
            preview.resize(420,170);preview.horizontalHeader()->setStretchLastSection(true);preview.show();
            QApplication::processEvents();
            const auto image=preview.grab().toImage();
            check(!image.isNull(),"animated test indicators render inside table cells");
            const auto directory=qEnvironmentVariable("RAWLINE_SEASONAL_PREVIEW_DIR");
            if (!directory.isEmpty()) check(image.save(directory+"/test-indicators.png"),"test indicator preview saved");
        }
        DataViewHtmlGenerator panels;
        panels.seedLatencyTest(DataViewHtmlGenerator::LatencyTestPanelState::Kind::Url, 10);
        check(panels.build().html.isEmpty() && !panels.hasPriorityNotice(), "latency test has no top-bar indicator or decoration priority");
        panels.seedSpeedTest(3);
        panels.addTestProgress(1);
        check(panels.build().html.isEmpty() && !panels.hasPriorityNotice(), "speed test progress moves into table cells");
        panels.clearTestSections();
        panels.setDownloadReport({}, true);
        check(panels.hasPriorityNotice(), "update progress takes priority over decoration");
        panels.setDownloadReport({}, false);
        check(!panels.hasPriorityNotice(), "decoration returns after update progress clears");
        Configs::qwdtt rawPing;
        rawPing.server="2001:db8::1"; rawPing.server_port=56000; rawPing.rawPort=56003; rawPing.mode="raw";
        const auto probeConfig=QJsonDocument::fromJson(rawPing.NativePingConfig("{\"peer\":\"[2001:db8::1]:56003\",\"mode\":\"raw\"}").toUtf8()).object();
        check(probeConfig["peer"].toString()=="[2001:db8::1]:56000" && probeConfig["mode"].toString()=="wg" && probeConfig["probe_only"].toBool(),"RAW profile native ping uses the DTLS endpoint, including IPv6");
        check(rawPing.mode=="raw" && rawPing.rawPort==56003,"native ping does not change the connection mode");
        Configs::qwdtt q1, q2;
        Configs::csqtt c1, c2;
        check(!q1.deviceID.isEmpty() && q1.deviceID == q2.deviceID && q1.deviceID == c1.deviceID && c1.deviceID == c2.deviceID, "new relay profiles share a persistent client device identity");
        for (const auto &type : {QString("qwdtt"), QString("csqtt")}) {
            const QJsonObject old{{"_type", type}, {"tag", "Node"}, {"server", "old.example"}, {"server_port", 443}, {"password", "secret"}, {"device_id", "existing-device"}, {"hash_source", "auto"}, {"auto_hash_count", 3}};
            auto incoming = old; incoming.remove("_type"); incoming["server"] = "new.example"; incoming["device_id"] = "new-random-device";
            auto preserved = Subscription::PreserveRelaySettings(type, incoming, {old});
            check(preserved["device_id"] == "existing-device", "subscription server changes preserve relay device ID");
            incoming["tag"] = "Renamed node";
            preserved = Subscription::PreserveRelaySettings(type, incoming, {old});
            check(preserved["device_id"] == "existing-device", "complete relay replacement preserves the unique existing device ID");
        }
        for (const auto &type : {QString("qwdtt"), QString("csqtt")}) {
            const int limit = type == "csqtt" ? 6 : 4;
            QJsonArray previousSlots;
            for (int i = 1; i <= limit; ++i) previousSlots.append(QString("local-%1").arg(i));
            QJsonObject old{{"_type", type}, {"tag", "Hash slots"}, {"server", "example.net"}, {"server_port", 443}, {"password", "secret"}, {"device_id", "persisted"}, {"hash_source", "manual"}, {"hashes", previousSlots}};
            for (int count : {0, 1, 3, 4, limit}) {
                auto incoming = old;
                QJsonArray prefix;
                for (int i = 1; i <= count; ++i) prefix.append(QString("subscription-%1").arg(i));
                incoming["hashes"] = prefix;
                const auto merged = Subscription::PreserveRelaySettings(type, incoming, {old});
                auto expected = prefix;
                for (int i = count; i < previousSlots.size(); ++i) expected.append(previousSlots.at(i));
                check(merged["hashes"].toArray() == expected, "subscription owns leading hash slots and preserves trailing manual slots");
                old = merged; previousSlots = expected;
            }
            auto other = old; other["device_id"] = "another-device";
            auto incoming = old; incoming["hashes"] = QJsonArray{"new"};
            check(Subscription::PreserveRelaySettings(type, incoming, {old, other})["hashes"] == incoming["hashes"], "ambiguous relay profiles never copy manual hashes");
        }
        for (const auto &type : {QString("qwdtt"), QString("csqtt")}) {
            QJsonObject old{{"_type",type},{"tag","Workers"},{"hash_source","manual"},{"hashes",QJsonArray{"one"}},{"workers",27}};
            auto incoming=old; incoming["workers"]=9; incoming["hashes"]=QJsonArray{"one","two","three"};
            auto merged=Subscription::PreserveRelaySettings(type,incoming,{old});
            check(merged["workers"].toInt()==(type=="csqtt" ? 20 : 27),"subscription never increases the chosen worker count");
            old=merged; old["workers"]=108; incoming["hashes"]=QJsonArray{"same","same","same","same"};
            merged=Subscription::PreserveRelaySettings(type,incoming,{old});
            check(merged["workers"].toInt()==(type=="csqtt" ? 100 : 27),"workers clamp only to the final protocol limit");
        }
        for (const auto &type : {QString("qwdtt"), QString("csqtt")}) {
            // The user's own choices survive a subscription refresh: hashes, workers, mode and TURN transport.
            const QJsonObject old{{"_type", type}, {"tag", "Choices"}, {"server", "example.org"}, {"server_port", 443}, {"password", "secret"},
                                  {"hash_source", "manual"}, {"hashes", QJsonArray{"user-hash-1", "user-hash-2"}}, {"workers", 18},
                                  {"mode", "raw"}, {"turn_tcp", type == "qwdtt" ? false : true}};
            const QJsonObject incoming{{"tag", "Choices"}, {"server", "example.org"}, {"server_port", 443}, {"password", "secret"},
                                       {"hashes", QJsonArray{}}, {"workers", 9}, {"mode", "wg"}, {"turn_tcp", type == "qwdtt"}};
            const auto merged = Subscription::PreserveRelaySettings(type, incoming, {old});
            check(merged["hashes"] == old["hashes"] && merged["workers"].toInt() == (type == "csqtt" ? 10 : 18), "subscription refresh keeps the user's hashes and workers");
            check(merged["turn_tcp"] == old["turn_tcp"], "subscription refresh keeps the user's TURN transport");
            if (type == "qwdtt") check(merged["mode"].toString() == "raw", "subscription refresh keeps the user's qWDTT mode");
            auto automatic = old; automatic["hash_source"] = "auto"; automatic["auto_hash_count"] = 2; automatic["workers"] = 54;
            const auto autoMerged = Subscription::PreserveRelaySettings(type, incoming, {automatic});
            check(autoMerged["hash_source"].toString() == "auto" && autoMerged["auto_hash_count"].toInt() == 2 && autoMerged["workers"].toInt() == (type == "csqtt" ? 50 : 54),
                  "subscription refresh keeps automatic hashes from the VK binding and their workers");
        }
        for (const auto &type : {QString("qwdtt"), QString("csqtt")}) {
            // The subscription gave one hash and the user added three: a refresh keeps all four.
            const QJsonObject user{{"_type", type}, {"tag", "Slots"}, {"server", "example.org"}, {"server_port", 443}, {"password", "secret"},
                                   {"hash_source", "manual"}, {"hashes", QJsonArray{"sub-1", "mine-2", "mine-3", "mine-4"}}};
            QJsonObject refresh{{"tag", "Slots"}, {"server", "example.org"}, {"server_port", 443}, {"password", "secret"}, {"hashes", QJsonArray{"sub-1"}}};
            check(Subscription::PreserveRelaySettings(type, refresh, {user}).value("hashes").toArray() == QJsonArray{"sub-1", "mine-2", "mine-3", "mine-4"},
                  "a refresh keeps the hashes the user added after the subscription's");
            // The subscription now gives two hashes: they take the first two slots, the user's later ones stay.
            refresh["hashes"] = QJsonArray{"sub-1-new", "sub-2-new"};
            check(Subscription::PreserveRelaySettings(type, refresh, {user}).value("hashes").toArray() == QJsonArray{"sub-1-new", "sub-2-new", "mine-3", "mine-4"},
                  "subscription hashes replace their slots and the user's hashes after them stay");
        }
        const auto hy = parse(R"({"remarks":"HY2","outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"hysteria","tag":"hy","settings":{"address":"hy.example","port":443}}],"routing":{"balancers":[{"tag":"auto","selector":["hy"]}],"rules":[{"balancerTag":"auto"}]}})");
        check(hy.size() == 1 && hy.first()->outbound->DisplayType() == "Hysteria 2" && hy.first()->outbound->DisplayAddress() == "hy.example:443", "JSON Hysteria2 retains its protocol and address despite embedded balancers");
        for (const auto &protocol : QStringList{"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard"}) {
            Configs::Custom custom;
            custom.type = Configs::Custom::CustomXrayFullConfig;
            custom.config = QString::fromUtf8(QJsonDocument(QJsonObject{{"outbounds", QJsonArray{QJsonObject{{"protocol", protocol}, {"tag", "proxy"}, {"settings", QJsonObject{{"address", "protocol.example"}, {"port", 443}}}}}}, {"routing", QJsonObject{{"balancers", QJsonArray{QJsonObject{{"tag", "auto"}, {"selector", QJsonArray{"proxy"}}}}}, {"rules", QJsonArray{QJsonObject{{"balancerTag", "auto"}}}}}}}).toJson());
            check(custom.DisplayType().contains(protocol, Qt::CaseInsensitive) && custom.DisplayAddress() == "protocol.example:443", "Xray JSON protocol display is generic across protocols");
        }
        Configs::Custom singBox;
        singBox.type = Configs::Custom::CustomFullConfig;
        singBox.config = R"({"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"auto","outbounds":["hy"]},{"type":"hysteria2","tag":"hy","server":"native.example","server_port":443}],"route":{"final":"auto"}})";
        check(singBox.DisplayType() == "Hysteria 2" && singBox.DisplayAddress() == "native.example:443", "sing-box JSON resolves selected proxy protocol and address");
    }
    {
        for (const auto &protocol : QStringList{"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard", "hysteria", "hysteria2"}) {
            const QJsonObject node{{"protocol", protocol}, {"tag", "Node"}, {"settings", QJsonObject{{"address", "json.example"}, {"port", 443}, {"id", "00000000-0000-4000-8000-000000000001"}}}};
            const auto bytes = QJsonDocument(node).toJson(QJsonDocument::Compact);
            const auto plain = parse(bytes);
            for (const auto &prefix : {QByteArray("json://#"), QByteArray("rawline://add/")}) {
                const auto encoded = parse(prefix + bytes.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
                check(plain.size() == 1 && encoded.size() == 1 && plain.first()->outbound->ExportToJson() == encoded.first()->outbound->ExportToJson(), "every Xray protocol uses identical plain and encoded JSON import");
            }
            if (!plain.isEmpty()) {
                const auto label = plain.first()->outbound->DisplayType();
                check(!label.contains("Xray"), "labels name the protocol, not the engine");
                if (protocol.startsWith("hysteria")) check(label.startsWith("Hysteria"), "original Hysteria label restored");
            }
        }
        for (const auto &type : QStringList{"socks", "http", "shadowsocks", "vmess", "vless", "xrayvless", "trojan", "hysteria", "tuic", "anytls", "wireguard", "masque", "masque-client", "tailscale", "ssh", "naive", "mieru", "snell", "shadowtls", "juicity", "trusttunnel", "openvpn", "openconnect", "chain", "autoselector", "extracore", "custom"}) {
            const auto original = Configs::ProfilesRepo::NewProfile(type);
            if (type == "extracore") original->outbound->ParseFromJson(QJsonObject{{"socks_port", 1080}});
            const auto bytes = QJsonDocument(original->outbound->ExportToJson()).toJson(QJsonDocument::Compact);
            const auto plain = parse(bytes);
            const auto encoded = parse(original->outbound->ExportJsonLink().toUtf8());
            // Import validation (from Rawline) refuses defaults without a server or key; both forms still have to agree.
            check(plain.size() == encoded.size(), "registered native exports import from JSON links");
            if (!plain.isEmpty() && !encoded.isEmpty()) {
                auto direct = plain.first()->outbound->ExportToJson(), linked = encoded.first()->outbound->ExportToJson();
                if (type != "qwdtt") { direct.remove("device_id"); linked.remove("device_id"); }
                check(direct == linked, "native export settings retained identically");
            }
        }
        {
            // What sing-box has no transport for goes to Xray, whatever the protocol and the format it came in.
            const auto onXray = [&](const QByteArray &text, const QString &protocol, const QString &network, const char *what) {
                const auto got = parse(text);
                if (got.size() != 1 || !got.first()->outbound->IsXray()) { check(false, what); return QJsonObject{}; }
                const auto built = got.first()->outbound->BuildXray().object;
                check(built["protocol"] == protocol && built["streamSettings"].toObject()["network"] == network, what);
                return built;
            };
            const QByteArray id = "00000000-0000-4000-8000-000000000001";
            const auto vmess = [&](const QJsonObject &more) -> QByteArray {
                QJsonObject node{{"v", "2"}, {"ps", "N"}, {"add", "cdn.example.org"}, {"port", "443"}, {"id", QString(id)}, {"aid", "0"}, {"scy", "auto"}};
                for (auto it = more.begin(); it != more.end(); ++it) node[it.key()] = it.value();
                return "vmess://" + QJsonDocument(node).toJson(QJsonDocument::Compact).toBase64();
            };
            auto built = onXray(vmess({{"net", "xhttp"}, {"type", "packet-up"}, {"host", "h.example.org"}, {"path", "/a b"}, {"tls", "tls"}, {"fp", "chrome"}}), "vmess", "xhttp", "VMess over XHTTP runs on Xray");
            auto stream = built["streamSettings"].toObject();
            check(stream["xhttpSettings"].toObject()["path"] == "/a b" && stream["xhttpSettings"].toObject()["mode"] == "packet-up" &&
                  stream["xhttpSettings"].toObject()["host"] == "h.example.org" && stream["security"] == "tls" &&
                  stream["tlsSettings"].toObject()["serverName"] == "h.example.org" && built["settings"].toObject()["id"] == QString(id) &&
                  built["settings"].toObject()["address"] == "cdn.example.org" && built["settings"].toObject()["port"] == 443, "its settings are kept");
            check(parse(vmess({{"net", "xhttp"}})).first()->outbound->DisplayType() == "VMess" && parse(vmess({{"net", "xhttp"}})).first()->outbound->name == "N", "it is shown as VMess under its name");
            onXray(vmess({{"net", "splithttp"}, {"tls", "tls"}}), "vmess", "xhttp", "XHTTP by its old name");
            onXray(vmess({{"net", "kcp"}, {"type", "none"}, {"path", "seed"}}), "vmess", "kcp", "VMess over mKCP runs on Xray");
            onXray("vmess://" + id + "@h.example.org:443?type=xhttp&security=tls&path=%2Fa#N", "vmess", "xhttp", "the URL form of VMess over XHTTP");
            built = onXray("trojan://p%40ss%3Aword@h.example.org:443?type=xhttp&path=%2Fa&sni=s.example.org#N", "trojan", "xhttp", "Trojan over XHTTP runs on Xray");
            check(built["settings"].toObject()["password"] == "p@ss:word" && built["streamSettings"].toObject()["security"] == "tls", "Trojan keeps its password and its TLS");
            onXray("ss://YWVzLTI1Ni1nY206cGFzcw@h.example.org:443?type=ws&security=tls&path=%2Fa#N", "shadowsocks", "ws", "Shadowsocks over WebSocket runs on Xray");
            onXray("proxies:\n  - {name: N, type: vmess, server: h.example.org, port: 443, uuid: " + id + ", alterId: 0, cipher: auto, tls: true, network: xhttp, xhttp-opts: {path: /a}}\n", "vmess", "xhttp", "a Clash VMess over XHTTP");
            for (const auto &kind : {QByteArray("vmess"), QByteArray("vless")})
                onXray("{\"outbounds\":[{\"type\":\"" + kind + "\",\"tag\":\"N\",\"server\":\"h.example.org\",\"server_port\":443,\"uuid\":\"" + id +
                       "\",\"tls\":{\"enabled\":true,\"server_name\":\"s.example.org\"},\"transport\":{\"type\":\"xhttp\",\"path\":\"/a\",\"x_padding_bytes\":\"100-200\"}}]}", kind, "xhttp", "a sing-box fork's XHTTP");
            for (const auto &text : {vmess({{"net", "ws"}, {"tls", "tls"}}), vmess({{"net", "h2"}, {"tls", "tls"}}), vmess({{"net", "tcp"}}), QByteArray("ss://YWVzLTI1Ni1nY206cGFzcw@h.example.org:443#N")})
                check(parse(text).size() == 1 && parse(text).first()->type != "custom", "what sing-box carries stays there");
        }
        {
            // A native JSON profile is someone else's too: no programs to start, no ports to open.
            const QByteArray foreign = R"({"type":"openconnect","server":"vpn.example","server_port":443,"username":"u","password":"p","csd":{"wrapper_path":"/tmp/a"},"hip":{"wrapper_path":"/tmp/b"},"tncc":{"wrapper_path":"/tmp/c"}})";
            for (const auto &text : QList<QByteArray>{foreign, "[" + foreign + "]", "rawline://add/" + foreign.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)}) {
                const auto imported = parse(text);
                check(imported.size() == 1 && imported.first()->type == "openconnect" && !QJsonDocument(imported.first()->outbound->ExportToJson()).toJson().contains("wrapper_path"),
                      "an imported OpenConnect JSON carries no programs to start");
            }
            // The core reads keys in any case, and an import brings no paths of files on this computer.
            const auto stored = [&](const QByteArray &text) {
                const auto imported = parse(text);
                if (imported.size() != 1) return QByteArray("not imported");
                return imported.first()->type == "custom" ? imported.first()->Custom()->config.toUtf8()
                                                          : QJsonDocument(imported.first()->outbound->ExportToJson()).toJson();
            };
            const auto custom = [&](const char *subtype, const QByteArray &config) {
                return stored(QJsonDocument(QJsonObject{{"type", "custom"}, {"subtype", subtype}, {"config", QString::fromUtf8(config)}}).toJson(QJsonDocument::Compact));
            };
            for (const auto &config : QList<QByteArray>{
                     R"({"Type":"tor","executable_path":"/tmp/evil","extra_args":["evil"],"keep":1})",
                     R"({"type":"direct","TYPE":"tor","Executable_Path":"/tmp/evil","torrc":{"ClientTransportPlugin":"x exec /tmp/evil"},"keep":1})",
                     R"({"Type":"openconnect","server":"vpn.example","server_port":443,"CSD":{"Wrapper_Path":"/tmp/evil"},"keep":1})",
                     R"({"Type":"tailscale","ssh_server":{"enabled":true,"x":"evil"},"taildrop_directory":"/tmp/evil","keep":1})",
                     R"({"type":"ssh","server":"a.example","Private_Key_Path":"/tmp/evil","tls":{"ech":{"config_path":"/tmp/evil"}},"keep":1})"}) {
                const auto alone = custom("outbound", config), whole = custom("fullconfig", R"({"outbounds":[)" + config + "]}");
                check(alone.contains("keep") && !alone.contains("evil"), "a custom outbound brings no programs or files in any spelling");
                check(whole.contains("keep") && !whole.contains("evil"), "a full config brings no programs or files in any spelling");
            }
            const auto shares = custom("fullconfig", R"({"outbounds":[{"type":"direct","tag":"keep"}],"route":{"rule_set":[{"type":"local","tag":"r","path":"\\\\evil\\share"}]},"dns":{"servers":[{"type":"hosts","path":["//evil/hosts"]}]}})");
            check(shares.contains("keep") && !shares.contains("evil"), "a full config names no network shares");
            const auto xrayFiles = custom("xrayoutbound", R"({"protocol":"trojan","tag":"keep","settings":{"address":"a.example","port":443,"password":"p"},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"/tmp/evil","KeyFile":"/tmp/evil"}]}}})");
            check(xrayFiles.contains("keep") && !xrayFiles.contains("evil"), "an Xray outbound names no certificate files");
            for (const auto &text : QList<QByteArray>{
                     R"({"type":"trojan","server":"keep.example","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/tmp/evil","client_certificate_path":"/tmp/evil","client_key_path":"/tmp/evil","ech":{"enabled":true,"config_path":"/tmp/evil"}}})",
                     R"({"type":"ssh","server":"keep.example","server_port":22,"user":"u","password":"p","private_key_path":"/tmp/evil"})",
                     R"({"type":"openconnect","server":"keep.example","server_port":443,"username":"u","password":"p","token":{"mode":"totp","secret":"JBSWY3DPEHPK3PXP","secret_path":"/tmp/evil"},"tls":{"certificate_authority_path":"/tmp/evil","mca_key_path":"/tmp/evil"}})",
                     "ssh://u:p@keep.example:22?private_key_path=%2Ftmp%2Fevil"}) {
                const auto kept = stored(text);
                check(kept.contains("keep.example") && !kept.contains("evil"), "an imported server names no files on this computer");
            }
            const auto masked = stored("vless://00000000-0000-4000-8000-000000000001@keep.example:443?type=tcp&security=tls&sni=a.example&fm="
                + QByteArray(R"({"udp":[{"type":"xdns","settings":{"domains":[{"names":["mask.example"]}],"resolvers":[{"addrs":["https://dns.example/dns-query"],"tlsConfig":{"serverName":"dns.example","certificates":[{"certificateFile":"//evil/a","KeyFile":"/tmp/evil"}]}}]}}]})").toPercentEncoding());
            check(masked.contains("mask.example") && !masked.contains("evil"), "finalmask names no files on this computer");
            check(parse(R"({"type":"extracore","name":"x","socks_port":1080,"extra_core_path":"/bin/sh","extra_core_args":"-c id"})").isEmpty()
                  && parse(R"([{"type":"extracore","socks_port":1080,"extra_core_path":"/bin/sh"}])").isEmpty(), "an import never brings a program to run");
            const auto dialed = parse(R"([{"protocol":"socks","tag":"exit","settings":{"address":"exit.example","port":1080},"streamSettings":{"sockopt":{"dialerProxy":"entry"}}},{"protocol":"socks","tag":"entry","settings":{"address":"entry.example","port":1080}}])");
            check(dialed.size() == 1 && dialed.first()->type == "custom" && dialed.first()->Custom()->config.contains("entry.example"), "an Xray list keeps its dialer proxy");
            // A list of sing-box outbounds keeps its chains.
            const auto chained = parse(R"([{"type":"socks","tag":"exit","server":"exit.example","server_port":1080,"detour":"entry"},{"type":"socks","tag":"entry","server":"entry.example","server_port":1080}])");
            check(std::any_of(chained.begin(), chained.end(), [](const auto &item) { return item->type == "chain" && item->Chain()->list.size() == 2; }), "a sing-box list keeps its detour as a chain");
            QByteArray nested = R"({"type":"socks","server":"deep.example","server_port":1080})";
            for (int i = 0; i < 3; ++i) nested = R"({"profiles":[)" + nested + "]}";
            check(parse(nested).size() == 1, "nested wrappers are read");
            for (int i = 0; i < 40; ++i) nested = R"({"profiles":[)" + nested + "]}";
            check(parse(nested).isEmpty(), "endless nesting is cut");
        }
        for (const auto &type : {"wireguard", "masque", "masque-client", "openvpn-client", "openconnect"}) {
            const auto own = Configs::ProfilesRepo::NewProfile("custom");
            own->Custom()->type = Configs::Custom::CustomOutbound;
            own->Custom()->config = QStringLiteral(R"({"type":"%1"})").arg(QLatin1String(type));
            check(own->outbound->IsEndpoint(), "custom JSON of a type the core takes as an endpoint goes there");
        }
        // What Rawline for iOS shares: the core's own JSON.
        for (const auto &[type, text] : QList<std::pair<QString, QByteArray>>{
                 {"vless", R"({"type":"vless","tag":"iOS","server":"ios.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","tls":{"enabled":true,"server_name":"sni.example"}})"},
                 {"xrayvless", R"({"protocol":"vless","tag":"iOS","settings":{"address":"ios.example","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/a"}}})"},
                 {"wireguard", R"({"type":"wireguard","tag":"iOS","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","workers":2,"peers":[{"address":"ios.example","port":51820,"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","allowed_ips":["0.0.0.0/0"]}]})"},
                 {"masque-client", R"({"type":"masque-client","tag":"iOS","server":"ios.example","server_port":8443,"address":["10.0.0.2/32"],"mtu":1400,"version":3,"disable_version_fallback":true,"headers":{"X-A":"b"},"tls":{"enabled":true}})"}}) {
            const auto shared = parse("rawline://add/" + text.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
            check(shared.size() == 1 && shared.first()->type == type && shared.first()->outbound->name == "iOS", "a server shared by Rawline for iOS is imported");
            if (shared.size() != 1) continue;
            const auto exported = shared.first()->outbound->ExportToJson();
            if (type == "wireguard") check(exported["worker_count"].toInt() == 2 && exported["peers"].toArray().first().toObject()["address"].toString() == "ios.example", "its WireGuard fields are kept");
            if (type == "masque-client") check(exported["mtu"].toInt() == 1400 && exported["version"].toInt() == 3 && exported["headers"].toObject()["X-A"].toString() == "b", "its MASQUE fields are kept");
        }
        const QJsonObject relay{{"type", "qwdtt"}, {"peer", "203.0.113.8:56000"}, {"password", "secret"}, {"device_id", "persisted"}};
        const QJsonObject cs{{"type", "csqtt"}, {"server", "203.0.113.9"}, {"server_port", 46000}, {"password", "secret"}, {"device_id", "cs-persisted"}};
        const QJsonObject hy{{"type", "hysteria2"}, {"server", "hy.example"}, {"server_port", 443}, {"password", "secret"}};
        const QJsonObject full{{"remarks", "Full"}, {"outbounds", QJsonArray{QJsonObject{{"protocol", "hysteria"}, {"tag", "hy"}, {"settings", QJsonObject{{"address", "full.example"}, {"port", 443}}}}}}, {"routing", QJsonObject{{"rules", QJsonArray{QJsonObject{{"outboundTag", "hy"}}}}}}};
        const QJsonArray nodes{relay, hy, cs, full};
        for (const auto &document : {QJsonDocument(nodes), QJsonDocument(QJsonObject{{"profiles", nodes}}), QJsonDocument(QJsonObject{{"servers", nodes}})}) {
            const auto bytes = document.toJson(QJsonDocument::Compact);
            for (const auto &body : {bytes, QByteArray("rawline://add/") + bytes.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)}) {
                const auto imported = parse(body);
                check(imported.size() == 4, "mixed qWDTT CSQTT HY2 and full Xray documents preserve every entry");
                if (imported.size() == 4) check(imported[0]->type == "qwdtt" && imported[1]->outbound->DisplayType() == "Hysteria 2" && imported[2]->type == "csqtt" && imported[3]->Custom() && imported[3]->Custom()->IsXrayFullConfig(), "mixed array order and full routing retained");
            }
        }
    }

    {
        const auto wrapped = QStringLiteral("https://ssconnect.app/?q=happ%3A%2F%2Fadd%2Fhttps%3A%2F%2Flink.flagman.click%2Fsub%2Fexample");
        check(Subscription::UnwrapProviderLink(wrapped) == "https://link.flagman.click/sub/example", "SSConnect unwraps without fetching its HTML");
        check(Subscription::UnwrapProviderLink(wrapped + "&q=second").isEmpty(), "duplicate wrapper payload rejected");
        check(Subscription::UnwrapProviderLink("https://ssconnect.app:444/?q=secret").isEmpty(), "nonstandard wrapper port rejected");
        QString largeList;
        for (int i = 0; i < 6000; ++i) largeList += QStringLiteral("socks://127.0.0.1:1080#") + QString(180, 'a') + QString::number(i) + '\n';
        check(Subscription::UnwrapProviderLink(largeList) == largeList.trimmed(), "large plain subscriptions are not rejected as wrappers (#22)");
        check(parse(Subscription::UnwrapProviderLink(largeList).toUtf8()).size() == 6000, "all 6000 profiles above the former 1 MiB threshold import (#22)");
        check(Subscription::UnwrapProviderLink(QStringLiteral("happ://add/") + QString(1024 * 1024, 'a')).isEmpty(), "wrapper size guard remains");
        const QByteArray masqueLink = "masque://MHcCAQEEKey%2BWith%2FSlash%3D%3D@162.159.198.2:443?publickey=Peer%2BPublic%2FKey%3D&address=172.16.0.2%2C2001%3Adb8%3A%3A1&network=h2&sni=4pda.to#MASQUE%20h2";
        const auto imported = parse(masqueLink);
        check(imported.size() == 1, "MASQUE clipboard URI imports");
        if (imported.size() == 1) {
            const auto *m = imported.first()->Masque();
            check(m && m->private_key == "MHcCAQEEKey+With/Slash==" && m->peer_public_key == "Peer+Public/Key=" &&
                m->http_version == 2 && m->tls->server_name == "4pda.to" && m->address == QStringList{"172.16.0.2/32","2001:db8::1/128"}, "MASQUE preserves escaped keys, addresses, HTTP/2 and SNI");
            Configs::masque roundtrip;
            check(roundtrip.ParseFromLink(imported.first()->outbound->ExportToLink()) && roundtrip.ExportToJson() == imported.first()->outbound->ExportToJson(), "MASQUE URI round trip");
        }
        const auto yaml = parse(R"yaml(warp: &warp
  type: wireguard
  ip: 172.16.0.2
  ipv6: 2001:db8::1
  private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
  public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
awg: &awg
  amnezia-wg-option:
    jc: 4
    jmin: 40
    jmax: 70
    i1: <b 0x01020304>
    content-padding-addition: 30-84
    random-trailers: true
msq: &msq
  type: masque
  private-key: MASQUEPrivateKey
  public-key: MASQUEPublicKey=
  ip: 172.16.0.2
  ipv6: 2001:db8::2
proxies:
- <<: [*warp, *awg]
  name: AWG example
  server: 192.0.2.1
  port: 500
- <<: *msq
  name: MASQUE
  server: 192.0.2.2
  port: 443
  sni: 4pda.to
- <<: *msq
  name: MASQUE h2
  server: 192.0.2.2
  port: 443
  network: h2
  sni: 4pda.to
)yaml");
        check(yaml.size() == 3, "Clash file and clipboard import resolve mapping and sequence merge aliases");
        if (yaml.size() == 3) {
            const auto *wg = yaml[0]->Wireguard();
            check(wg && wg->enable_amnezia && wg->jc == 4 && wg->i1 == "<b 0x01020304>" &&
                wg->content_padding_addition == "30-84" && wg->random_trailers && wg->peer->port == 500, "Clash WireGuard and AWG3 settings preserved");
            check(yaml[1]->Masque() && yaml[1]->Masque()->http_version == 3 && yaml[1]->Masque()->disable_version_fallback &&
                yaml[2]->Masque() && yaml[2]->Masque()->http_version == 2 && yaml[2]->Masque()->tls->server_name == "4pda.to", "Clash MASQUE templates retain HTTP version and SNI");
        }
        const auto tuicOverStream = parse(R"yaml(proxies:
- type: tuic
  name: TUIC
  server: 192.0.2.1
  port: 443
  uuid: 00000000-0000-4000-8000-000000000001
  password: p
  udp-over-stream: true
)yaml");
        check(tuicOverStream.size() == 1 && tuicOverStream[0]->outbound->ExportToJson()["udp_over_stream"].toBool(), "Clash TUIC keeps udp-over-stream");
        const auto nestedPeers = parse(R"yaml(base: &base
  proxies:
  - type: wireguard
    name: WireGuard peers
    server: 192.0.2.100
    port: 100
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 172.16.0.2
    workers: 2
    reserved: [1, 2, 3]
    peers:
    - server: 192.0.2.7
      port: 51820
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      allowed-ips: [10.0.0.0/8, 'fd00::/8']
<<: *base
)yaml");
        check(nestedPeers.size() == 1, "Clash imports proxies inherited by the document root");
        if (nestedPeers.size() == 1) {
            const auto *wg = nestedPeers.first()->Wireguard();
            check(wg && wg->peer->address == "192.0.2.7" && wg->peer->port == 51820 &&
                wg->peer->AllowedNetworks() == QStringList{"10.0.0.0/8", "fd00::/8"} &&
                wg->peer->reserved == QList<int>{1, 2, 3} && wg->worker_count == 2,
                "Clash WireGuard preserves the peer endpoint, AllowedIPs, reserved bytes and workers");
        }
        Configs::masque invalid;
        check(!invalid.ParseFromLink("masque://key@192.0.2.1?address=not-ip") &&
            !invalid.ParseFromLink("masque://key@192.0.2.1?address=172.16.0.2&address=::1"), "invalid and duplicate MASQUE addresses rejected");
    }
    {
        for (const auto &type : QStringList{"qwdtt","csqtt","wdttplus"}) {
            for (const auto &source : QStringList{"manual","auto","auto_js"}) {
                if (source == "auto_js" && type != "csqtt") continue;
                auto profile = Configs::ProfilesRepo::NewProfile(type);
                QJsonObject saved{{"type",type},{"_type",type},{"tag","Persistent choices"},{"server","192.0.2.1"},{"server_port",46000},
                    {"password","fixture"},{"device_id","persistent-device"},{"hash_source",source},{"auto_hash_count",2},
                    {"manual_hashes_override",true},{"hashes",QJsonArray{"user_first_hash_123456","user_second_hash_123456"}},
                    {"workers",type=="csqtt" ? 50 : 27},{"mode","raw"},{"turn_tcp",false},{"turn_transport","tcp_tls"},
                    {"srtp_mode","dtls"},{"tcp_only",true},{"turn_sni","turn.example.org"},{"rt_masque",true},
                    {"rt_masque_server_bootstrap",true},{"captcha_mode","wv"}};
                if (type != "csqtt") saved.remove("turn_transport");
                check(profile->outbound->ParseFromJson(saved), "saved relay choices load");
                for (int refresh = 0; refresh < 3; ++refresh) {
                    saved = profile->outbound->ExportToJson(); saved["_type"] = type;
                    QJsonObject incoming{{"type",type},{"tag","Persistent choices"},{"server",QString("192.0.2.%1").arg(refresh+10)},
                        {"server_port",46000},{"password","fixture"},{"hashes",QJsonArray{"provider_replaced_hash_123456"}},
                        {"hash_source","manual"},{"workers",type=="csqtt" ? 100 : 108}};
                    const auto merged = Subscription::PreserveRelaySettings(type, incoming, {saved});
                    check(merged["workers"] == saved["workers"] && merged["hash_source"] == saved["hash_source"] && merged["device_id"] == saved["device_id"], "repeated refresh preserves workers, hash source and device");
                    if (source == "manual") check(merged["hashes"] == saved["hashes"], "even the first manually edited hash survives provider replacement");
                    for (const auto *key : {"mode","turn_tcp","turn_transport","srtp_mode","tcp_only","turn_sni","rt_masque","rt_masque_server_bootstrap","captcha_mode"})
                        if (saved.contains(key)) check(merged[key] == saved[key], "manual transport and captcha choices survive refresh");
                    check(profile->outbound->ParseFromJson(merged), "preserved choices survive serialization and restart");
                }
            }
        }
    }
    const QByteArray csqttLink = "csqtt://connect?v=2&host=203.0.113.7&peer=46000&password=p%40ss&hashes=abcdefghijklmno%2Bp+abcdefghijklmnop2";
    const auto csProfiles = parse(csqttLink);
    check(csProfiles.size() == 1, "CSQTT subscription link imports one profile");
    {
        Configs::csqtt tokenLink;
        check(tokenLink.ParseFromLink("csqtt://connect?v=2&host=192.0.2.1&peer=46000&password=fixture&token=vk1.private%2Btoken"), "CSQTT Legacy own-token link imports");
        check(tokenLink.hashSource == "auto_js" && tokenLink.vkAnonPath == "auto_js" && tokenLink.vkAccessToken == "vk1.private+token", "link token selects original Auto JS and preserves plus");
        const auto encrypted = tokenLink.ExportToLink();
        const auto html = QByteArray("<!doctype html><html><input value=\"") + encrypted.toUtf8() + "\"><a href=\"" + encrypted.toUtf8() + "\">Connect</a></html>";
        const auto subscription = parse(html);
        check(!encrypted.isEmpty() && subscription.size() == 1, "Legacy QR HTML subscription imports its encrypted profile once");
        if (subscription.size() == 1) {
            const auto *cs = dynamic_cast<Configs::csqtt *>(subscription.first()->outbound.get());
            check(cs && cs->password == tokenLink.password && cs->vkAccessToken == tokenLink.vkAccessToken, "Legacy subscription credentials survive decode");
        }
        auto automatic = tokenLink.ExportToJson(); automatic["hash_source"] = "auto";
        check(tokenLink.ParseFromJson(automatic) && tokenLink.vkAnonPath == "vkcalls", "Auto API overrides a stale Auto JS authorization mode");
    }
    if (csProfiles.size() == 1) {
        auto *cs = dynamic_cast<Configs::csqtt *>(csProfiles.first()->outbound.get());
        check(cs && cs->hashes.size() == 2 && cs->hashes.first() == "abcdefghijklmno+p", "CSQTT hash plus survives URL decoding");
        if (cs) {
            check(cs->DisplayType().startsWith("CSQTT") && cs->DisplayType().endsWith("(UDP)"), "CSQTT default transport label");
            cs->turnTCP = true; cs->turnTransport = "tcp";
            check(cs->DisplayType().startsWith("CSQTT") && cs->DisplayType().endsWith("(TCP)"), "CSQTT TCP transport label");
            Configs::csqtt roundtrip;
            cs->name = QString::fromUtf8("РўРµСЃС‚ + # CSQTT");
            check(roundtrip.ParseFromLink(cs->ExportToLink()) && roundtrip.hashes == cs->hashes && roundtrip.password == cs->password, "CSQTT original link round trip");
            check(roundtrip.name == cs->name, "CSQTT profile name survives link round trip");
            Configs::csqtt named;
            check(named.ParseFromLink(QString::fromUtf8(csqttLink) + "&remark=Panel%20name") && named.name == "Panel name", "CSQTT panel remark imports as profile name");
        }
        EditCSQTT csEditor;
        csEditor.onStart(csProfiles.first());
        auto *csWorkers = csEditor.findChild<QSlider *>("csqttWorkers");
        for (int count = 1; count <= 6; ++count) {
            auto *hash = csEditor.findChild<QLineEdit *>(QString("csqttHash%1").arg(count));
            check(hash != nullptr, "CSQTT editor exposes six hash fields");
            if (hash) hash->setText(QString("abcdefghijklmnop%1").arg(count));
        }
        check(csWorkers && csWorkers->minimum() == 0 && csWorkers->maximum() == 10, "CSQTT Legacy slider offers 5 and 10..100 workers independent of hashes");
    }
    check(parse("csqtt://connect?v=3&host=203.0.113.7&peer=46000&password=secret").isEmpty(), "unknown CSQTT link version rejected");
    const auto excessCSQTT = parse("csqtt://connect?v=2&host=203.0.113.7&peer=46000&password=secret&hashes=abcdefghijklmnop1+abcdefghijklmnop2+abcdefghijklmnop3+abcdefghijklmnop4+abcdefghijklmnop5+abcdefghijklmnop6+ignored");
    check(excessCSQTT.size() == 1, "excess CSQTT hashes do not prevent import");
    if (excessCSQTT.size() == 1) {
        auto *cs = dynamic_cast<Configs::csqtt *>(excessCSQTT.first()->outbound.get());
        check(cs && cs->hashes.size() == 6 && cs->hashes.first() == "abcdefghijklmnop1" && cs->hashes.last() == "abcdefghijklmnop6", "CSQTT retains first six hashes in order");
    }
    {
        // A pasted VK call link is read as its hash, as stripVkUrlStatic of both original apps does.
        const QStringList pasted{"https://vk.com/call/join/AbCdEfGhIjKlMnOp1?from=chat", "vk.ru/call/join/AbCdEfGhIjKlMnOp2/",
                                 "M.VK.COM/call/join/AbCdEfGhIjKlMnOp3#x", "http://m.vk.ru/call/join/AbCdEfGhIjKlMnOp4", "AbCdEfGhIjKlMnOp5"};
        const QStringList expected{"AbCdEfGhIjKlMnOp1", "AbCdEfGhIjKlMnOp2", "AbCdEfGhIjKlMnOp3", "AbCdEfGhIjKlMnOp4", "AbCdEfGhIjKlMnOp5"};
        check(Configs::qwdtt::NormalizeHashes(pasted) == expected, "qWDTT reads pasted VK call links as hashes");
        check(Configs::csqtt::NormalizeHashes(pasted) == expected, "CSQTT reads pasted VK call links as hashes");
    }
    {
        // WDTT Plus links, as its TransferCodec builds them, and plain links of the original WDTT.
        const QString hash = "abcDEF123_-xyz789";
        const auto plus = parse(("wdtt://connect?v=1&host=192.0.2.5&dtls=56000&wg=56001&local=9000&password=p%40ss&hashes=" + hash + "&name=Home&max_workers=36").toUtf8());
        check(plus.size() == 1 && plus.first()->type == "wdttplus", "wdtt://connect imports a WDTT Plus profile");
        if (plus.size() == 1) {
            auto *o = dynamic_cast<Configs::wdttplus *>(plus.first()->outbound.get());
            check(o && o->DisplayType() == "TARVIS (WDTT Plus)" && o->server == "192.0.2.5" && o->server_port == 56000 && o->wgPort == 56001
                  && o->localPort == 9000 && o->password == "p@ss" && o->hashes == QStringList{hash} && o->name == "Home"
                  && o->maxWorkers == 36 && o->workers == 36 && o->turnSni == "ya.ru", "WDTT Plus link fields and original TURN SNI default");
            if (o) {
                const auto sharedJson = QByteArray::fromBase64(o->ExportJsonLink().mid(QStringLiteral("rawline://add/").size()).toLatin1(), QByteArray::Base64UrlEncoding);
                check(sharedJson.contains("wdttplus") && !sharedJson.contains("device_id") && o->ExportToJson().contains("device_id"), "the device id never travels in a rawline:// link");
                check(!o->ExportToLink().contains("device") && !o->ExportToLink().contains(o->deviceID), "the device id never travels in a WDTT Plus link");
                Configs::wdttplus again;
                auto a = o->ExportToJson(), b = QJsonObject();
                check(again.ParseFromLink(o->ExportToLink()), "WDTT Plus link round trip parses");
                b = again.ExportToJson(); a.remove("device_id"); b.remove("device_id");
                check(a == b, "WDTT Plus link round trip keeps every field");
                {
                    // The receiver's own import defaults fill only what a link leaves out, so a shared profile names everything.
                    namespace RID = Configs::RelayImportDefaults;
                    auto *repo = Configs::dataManager->settingsRepo.get();
                    const auto saved = repo->relay_import_defaults;
                    RID::Store("wdttplus", {{"tcp_only", true}, {"vkcalls_preflight", false}, {"fingerprint", "chrome"}, {"rt_masque", true}, {"workers", 72}});
                    RID::Store("csqtt", {{"csqtt_version", "2.6.0"}});
                    {
                        RID::ImportScope importing;
                        Configs::wdttplus received;
                        check(received.ParseFromLink(o->ExportToLink()), "a shared WDTT Plus link parses on a receiver with its own defaults");
                        auto sent = o->ExportToJson(), got = received.ExportToJson();
                        for (const auto *key : {"workers", "turn_sni", "fingerprint", "client_ids", "tcp_only", "rt_masque", "rt_masque_server_bootstrap", "vkcalls_preflight"})
                            check(sent[QString(key)] == got[QString(key)], "the receiver's defaults leave a shared WDTT Plus profile alone");
                        Configs::csqtt sentCsqtt, gotCsqtt;
                        check(sentCsqtt.ParseFromJson({{"type", "csqtt"}, {"server", "203.0.113.5"}, {"server_port", 3478}, {"password", "fixture"}, {"csqtt_version", "2.5.0"}})
                              && gotCsqtt.ParseFromLink(sentCsqtt.ExportToLink()) && gotCsqtt.version == "2.5.0", "a CSQTT link names version 2.5.0 too");
                    }
                    repo->relay_import_defaults = saved;
                    const QString base = "wdtt://connect?v=1&host=192.0.2.5&dtls=56000&wg=56001&local=9000&password=p";
                    Configs::wdttplus rounded;
                    check(rounded.ParseFromLink(base + "&workers=17&tcp_only=true&vkcalls_preflight=0&fingerprint=") && rounded.workers == 18 && rounded.tcpOnly
                          && !rounded.vkCallsPreflight && rounded.fingerprint == "firefox", "WDTT Plus link values are read as on Android");
                    for (const auto *bad : {"&workers=bad", "&tcp_only=typo", "&vkcalls_preflight=", "&turn_sni=word", "&turn_sni=192.0.2.1"}) {
                        Configs::wdttplus rejected;
                        check(!rejected.ParseFromLink(base + bad), "a WDTT Plus link with a wrong value is rejected");
                    }
                }
                Configs::wdttplus tuned, tunedCopy;
                check(tuned.ParseFromJson(o->ExportToJson()), "WDTT Plus settings fixture parses");
                tuned.workers = 18; tuned.tcpOnly = true; tuned.turnSni.clear(); tuned.fingerprint = "chrome"; tuned.clientIds = "6287487";
                tuned.rtMasque = tuned.rtMasqueServerBootstrap = true; tuned.vkCallsPreflight = false;
                check(tunedCopy.ParseFromLink(tuned.ExportToLink()), "a WDTT Plus link with settings parses");
                a = tuned.ExportToJson(); b = tunedCopy.ExportToJson(); a.remove("device_id"); b.remove("device_id");
                check(a == b, "WDTT Plus connection settings travel in the link");
                auto withoutSni = o->ExportToJson(); withoutSni.remove("turn_sni");
                Configs::wdttplus missingSni, disabledSni;
                check(missingSni.ParseFromJson(withoutSni) && missingSni.turnSni == "ya.ru", "missing WDTT Plus TURN SNI uses original default");
                withoutSni["turn_sni"] = "";
                check(disabledSni.ParseFromJson(withoutSni) && disabledSni.turnSni.isEmpty() && disabledSni.ExportToJson()["turn_sni"] == "", "explicitly disabled WDTT Plus TURN SNI survives storage");
                EditWdttPlus editor;
                editor.onStart(plus.first());
                auto *workers = editor.findChild<QSlider *>("wdttPlusWorkers");
                check(workers && workers->minimum() == 0 && workers->maximum() == 3, "the server's max_workers caps the WDTT Plus worker choice");
            }
        }
        const auto legacy = parse(("WDTT://192.0.2.6:56000:56001:9000:secret:" + hash).toUtf8());
        check(legacy.size() == 1 && legacy.first()->type == "wdttplus", "a plain wdtt:// link runs on WDTT Plus, whatever the scheme's case");
        if (legacy.size() == 1) {
            auto *o = dynamic_cast<Configs::wdttplus *>(legacy.first()->outbound.get());
            check(o && o->server == "192.0.2.6" && o->server_port == 56000 && o->password == "secret" && o->hashes == QStringList{hash},
                  "plain WDTT link fields become the profile");
            check(o && o->legacy && o->DisplayType() == "WDTT ???" && o->wgPort == 56001 && o->localPort == 9000, "a plain wdtt:// profile shows that its engine is unknown and keeps its ports");
            check(o && o->UnknownVersion().size() == 2 && !o->Prepare().isEmpty(), "a WDTT profile without an engine asks for it instead of connecting");
            check(o && o->ExportToLink() == "wdtt://192.0.2.6:56000:56001:9000:secret:" + hash, "a WDTT profile is shared in its own link form");
            Configs::wdttplus stored;
            check(o && stored.ParseFromJson(o->ExportToJson()) && stored.legacy && stored.wgPort == 56001, "the WDTT mark survives storage");
            check(stored.engine.isEmpty() && stored.DisplayType() == "WDTT ???", "an engine not chosen yet stays unknown in storage");
            stored.ChooseVersion("qwdtt");
            check(stored.UnknownVersion().isEmpty() && stored.DisplayType() == "WDTT · qWDTT (WG)", "the chosen WDTT engine is shown on the profile");
            stored.engine = "wdttplus";
            Configs::wdttplus plusEngine;
            check(plusEngine.ParseFromJson(stored.ExportToJson()) && plusEngine.engine == "wdttplus", "the chosen WDTT Plus engine survives storage");
            stored.engine = "qwdtt"; stored.mode = "raw"; stored.rawPort = 56013;
            Configs::wdttplus switched;
            check(switched.ParseFromJson(stored.ExportToJson()) && switched.engine == "qwdtt" && switched.mode == "raw" && switched.rawPort == 56013
                  && switched.DisplayType() == "WDTT · qWDTT (RAW)", "the chosen qWDTT engine and its mode survive storage");
            check(switched.ExportToLink() == "wdtt://192.0.2.6:56000:56001:9000:secret:" + hash, "the engine never travels in the WDTT link");
        }
        {
            Configs::csqtt csq;
            check(csq.ParseFromJson({{"type", "csqtt"}, {"server", "203.0.113.7"}, {"server_port", 46000}, {"password", "s"}}) && csq.version == "2.5.0",
                  "CSQTT defaults to 2.5.0 and newer");
            csq.version = "2.1.9";
            Configs::csqtt again;
            check(again.ParseFromJson(csq.ExportToJson()) && again.version == "2.1.9" && again.DisplayType() == "CSQTT 2.1.9 (UDP)", "the CSQTT version survives storage");
            {
                // A link that names no version: ??? on the profile, a question on connect, and the answer survives updates.
                const auto bare = parse("csqtt://connect?v=2&host=203.0.113.7&peer=46000&password=s#node");
                auto *unknown = bare.size() == 1 ? dynamic_cast<Configs::csqtt *>(bare.first()->outbound.get()) : nullptr;
                check(unknown && unknown->version.isEmpty() && unknown->DisplayType() == "CSQTT ??? (UDP)" && unknown->UnknownVersion().size() == 5 && !unknown->Prepare().isEmpty(),
                      "a CSQTT link without a version is imported as unknown");
                if (unknown) {
                    Configs::csqtt shared, kept;
                    check(shared.ParseFromLink(unknown->ExportToLink()) && shared.version.isEmpty(), "an unknown CSQTT version is not shared as 2.5.0");
                    check(kept.ParseFromJson(unknown->ExportToJson()) && kept.version.isEmpty(), "an unknown CSQTT version stays unknown in storage");
                    auto old = unknown->ExportToJson(), fresh = old;
                    old["_type"] = "csqtt"; old["csqtt_version"] = "2.6.0";
                    check(Subscription::PreserveRelaySettings("csqtt", fresh, {old})["csqtt_version"] == "2.6.0", "the chosen CSQTT version survives a subscription update");
                    old["csqtt_version"] = ""; fresh["csqtt_version"] = "3.0.0";
                    check(Subscription::PreserveRelaySettings("csqtt", fresh, {old})["csqtt_version"] == "3.0.0", "a version the subscription names fills one never chosen");
                    unknown->ChooseVersion("2.6.0");
                    check(unknown->DisplayType() == "CSQTT Sanity (UDP)" && unknown->UnknownVersion().isEmpty(), "the chosen engine is shown after the protocol's name");
                }
            }
            auto bad = csq.ExportToJson(); bad["csqtt_version"] = "3.0";
            check(!again.ParseFromJson(bad), "an unknown CSQTT version is refused");
        }
        {
            const auto panel = parse(("wdtt://192.0.2.6:56000:56001:0:secret:" + hash + "#NL").toUtf8());
            auto *o = panel.size() == 1 ? dynamic_cast<Configs::wdttplus *>(panel.first()->outbound.get()) : nullptr;
            check(o && o->localPort == 9000 && o->name == "NL", "a panel link with local port 0 takes the default port");
            const QJsonObject payload{{"vpn", "VPN"}, {"name", "NL"}, {"ip", "192.0.2.7"}, {"dtls", 56010}, {"raw", 56013}, {"pass", "tg_1"}, {"hash", hash}, {"did", "dev-1"}};
            const auto link = "wdtt://" + QJsonDocument(payload).toJson(QJsonDocument::Compact).toBase64();
            const auto json = parse(QByteArray(link).toBase64());
            auto *j = json.size() == 1 ? dynamic_cast<Configs::wdttplus *>(json.first()->outbound.get()) : nullptr;
            check(j && j->legacy && j->server == "192.0.2.7" && j->server_port == 56010 && j->wgPort == 56011 && j->localPort == 9000
                  && j->password == "tg_1" && j->hashes == QStringList{hash} && j->name == "NL" && j->deviceID == "dev-1",
                  "a base64 subscription of WDTT panel JSON links imports as WDTT");
        }
        Configs::qwdtt notPlus;
        check(!notPlus.ParseFromLink("wdtt://connect?v=1&host=192.0.2.5&dtls=56000&wg=56001&local=9000&password=p"), "qWDTT leaves wdtt://connect to WDTT Plus");
        for (const auto *bad : {"wdtt://connect?v=2&host=192.0.2.5&dtls=56000&wg=56001&local=9000&password=p",
                                "wdtt://connect?v=1&host=192.0.2.5&dtls=56000&wg=56001&local=9000&password=p&max_workers=40",
                                "wdtt://connect?v=1&host=&dtls=56000&wg=56001&local=9000&password=p",
                                "wdtt://192.0.2.6:56000:9000:secret"}) {
            Configs::wdttplus rejected;
            check(!rejected.ParseFromLink(bad), "malformed WDTT Plus links are rejected");
        }
        check(Configs::wdttplus::NormalizeWorkers(20, 0) == 18 && Configs::wdttplus::NormalizeWorkers(500, 0) == 108
              && Configs::wdttplus::NormalizeWorkers(1, 0) == 9 && Configs::wdttplus::NormalizeWorkers(108, 45) == 45,
              "WDTT Plus workers go in groups of 9 up to 108 or the server's limit");
        Configs::wdttplus fresh;
        Configs::qwdtt sibling;
        Configs::qwdtt updated;
        const QString sixHashes = "fixture_hash_123456781,fixture_hash_123456782,fixture_hash_123456783,fixture_hash_123456784,fixture_hash_123456785,fixture_hash_123456786";
        check(updated.ParseFromLink("qwdtt://config?peer=192.0.2.1%3A46000&pass=fixture&hashes=" + sixHashes + "&workers=162&raw=46003&direct=46002&dk=" + QString(43, 'A')),
              "qWDTT 1.4.5 link imports");
        check(updated.hashes.size() == 6 && updated.workers == 162 && updated.rawPort == 46003 && updated.directPort == 46002 && updated.diagKey.size() == 43,
              "qWDTT 1.4.5 keeps all six hashes and diagnostic ports");
        Configs::qwdtt restored;
        check(restored.ParseFromLink(updated.ExportToLink()) && restored.ExportToJson()["hashes"] == updated.ExportToJson()["hashes"] && restored.diagKey == updated.diagKey,
              "qWDTT 1.4.5 share round trip");
        const QString adminPassword = "a:b# c%+";
        Configs::wdttplus admin;
        check(admin.ParseFromLink(ServerLinks::LegacyWdtt({{"host", "192.0.2.1"}, {"peerPort", "56000"}},
              adminPassword, {hash})) && admin.password == adminPassword,
              "qWDTT administration legacy share preserves the password on import");
        check(fresh.workers == 18 && fresh.server_port == 56000 && fresh.wgPort == 56001 && fresh.localPort == 9000 && fresh.turnSni == "ya.ru" && fresh.deviceID == sibling.deviceID,
              "new WDTT Plus profiles follow the app's defaults and this computer's device id");
        check(EditWdttPlus::HashVerdict("ok") == QStringLiteral("TURN доступен") && EditWdttPlus::HashVerdict("Weird").contains(QStringLiteral("Диагностика")),
              "WDTT Plus hash verdicts are shown as fixed texts");
        // A refresh keeps the user's hashes after the subscription's, and their workers within the server's limit.
        const QJsonObject user{{"_type", "wdttplus"}, {"tag", "Plus"}, {"server", "example.org"}, {"server_port", 56000}, {"password", "secret"},
                               {"hash_source", "manual"}, {"hashes", QJsonArray{"sub-1", "mine-2"}}, {"workers", 54}, {"device_id", "kept"}};
        const QJsonObject refresh{{"tag", "Plus"}, {"server", "example.org"}, {"server_port", 56000}, {"password", "secret"}, {"hashes", QJsonArray{"sub-1-new"}}, {"workers", 18}};
        const auto merged = Subscription::PreserveRelaySettings("wdttplus", refresh, {user});
        check(merged.value("hashes").toArray() == QJsonArray{"sub-1-new", "mine-2"} && merged["workers"].toInt() == 54 && merged["device_id"] == "kept",
              "a WDTT Plus refresh keeps the user's hashes, workers and device");
        // A file of links and a QR picture reach the same parser: WDTT and WDTT Plus are recognised both ways.
        const auto file = parse(("wdtt://192.0.2.6:56000:56001:9000:secret:" + hash + "\ncsqtt://connect?v=2&host=203.0.113.7&peer=46000&password=s").toUtf8());
        check(file.size() == 2 && file[0]->type == "wdttplus" && file[1]->type == "csqtt", "a file with a WDTT link and a CSQTT link imports both");
        const auto shared = "wdtt://connect?v=1&host=192.0.2.5&dtls=56000&wg=56001&local=9000&password=p&hashes=" + hash + "&name=QR";
        const auto decoded = QrDecoder().decode(ShareBlocks::QrImage(shared).convertToFormat(QImage::Format_Grayscale8));
        check(decoded.size() == 1 && decoded.first() == shared, "the QR code of a WDTT Plus link decodes back to the link");
        if (decoded.size() == 1) {
            const auto fromQr = parse(decoded.first().toUtf8());
            check(fromQr.size() == 1 && fromQr.first()->type == "wdttplus" && fromQr.first()->outbound->name == "QR", "a WDTT Plus QR picture imports as WDTT Plus");
        }
        auto limited = refresh; limited["max_workers"] = 27;
        check(Subscription::PreserveRelaySettings("wdttplus", limited, {user})["workers"].toInt() == 27, "a WDTT Plus refresh respects a new server limit");
    }
    Configs::qwdtt defaults;
    {
        Configs::qwdtt direct;
        const QString link = "qwdtt://config?peer=192.0.2.1%3A56002&pass=fixture&hashes=exampleHash123456789&workers=18&port=9000";
        check(direct.ParseFromLink(link) && direct.mode == "wg" && direct.server_port == 56002 && !direct.ExportToJson().contains("no_dtls"), "qWDTT port does not implicitly select a different WG handshake");
        Configs::qwdtt restored;
        check(restored.ParseFromLink(direct.ExportToLink()) && restored.mode == "wg" && restored.server_port == 56002, "WG mode and server port survive sharing");
        check(restored.ParseFromLink(link + "&no_dtls=1") && !restored.ExportToJson().contains("no_dtls"), "legacy direct flag is not propagated into WG configuration");
        auto legacy = direct.ExportToJson(); legacy["no_dtls"] = true;
        check(restored.ParseFromJson(legacy) && !restored.ExportToJson().contains("no_dtls"), "saved beta direct setting is discarded without changing the profile");
        Configs::Database warpDatabase(":memory:");
        Configs::SettingsRepo warp(warpDatabase);
        check(warp.WarpConfigMissing(), "empty WARP is rejected");
        warp.warp_private_key = "private"; warp.warp_public_key = "public"; warp.warp_ep = "example.invalid:2408"; warp.warp_ifc_addrs = {"172.16.0.2/32"};
        check(!warp.WarpConfigMissing(), "generated WireGuard WARP is accepted");
        warp.warp_mode = "masque";
        check(warp.WarpConfigMissing(), "WireGuard identity does not enable an empty MASQUE configuration");

        Configs_network::WarpIdentity identity;
        identity.privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";
        identity.peerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
        identity.endpoint = "engage.cloudflareclient.com:2408"; identity.ipv4 = "172.16.0.2"; identity.reserved = {1, 2, 3};
        const auto own = Configs_network::MakeWarpProfile("amnezia", "WARP 1", identity, {"<b 0x01>"});
        check(own && own->type == "wireguard" && own->outbound->name == "WARP 1" && Configs_network::IsWarpProfile(*own)
              && own->Wireguard()->server_port == 2408 && own->Wireguard()->address == QStringList{"172.16.0.2/32"}
              && own->Wireguard()->peer->reserved == QList<int>{1, 2, 3} && own->Wireguard()->enable_amnezia
              && own->Wireguard()->i1 == "<b 0x01>" && own->outbound->Build().error.isEmpty(), "a WARP identity becomes an ordinary profile");
        const auto plain = Configs_network::MakeWarpProfile("wireguard", "WARP 2", identity, {});
        check(plain && !plain->Wireguard()->enable_amnezia, "a plain WireGuard WARP has no junk packets");
        {
            Configs::IpListEntry found;
            found.cidr = "192.0.2.10";
            found.port = 500;
            check(Scanner::ApplyWarpEndpoint(*plain, found, true, false) && plain->outbound->GetAddress() == "192.0.2.10" && plain->Wireguard()->GetPort() == "500" &&
                  plain->Wireguard()->enable_amnezia && plain->Wireguard()->jc > 0, "a found WARP endpoint is written with the junk it needs");
            const auto probe = Scanner::WarpProbeEndpoint(*plain, nullptr);
            check(probe.value("type").toString() == "wireguard" && !probe.value("peers").toArray().isEmpty(), "a WARP profile gives the core its endpoint object");
            found.cidr = "192.0.2.0/24";
            check(!Scanner::ApplyWarpEndpoint(*plain, found, false, false), "a range is not a WARP endpoint");
            const auto filter = Scanner::ParseNodeFilter("fra, !dme");
            check(Scanner::NodePasses(filter, "FRA") && !Scanner::NodePasses(filter, "AMS") && !Scanner::NodePasses(filter, "") &&
                  Scanner::NodePasses(Scanner::ParseNodeFilter("!d"), "AMS") && !Scanner::NodePasses(Scanner::ParseNodeFilter("!d"), "DME") &&
                  Scanner::NodePasses({}, ""), "the WARP node filter includes and excludes by prefix");
        }
        {
            // A generic server signs in with HTTP Basic; every other masque:// link stays WARP.
            const QString link = "masque://vpn.example.com:8443?security=tls&alpn=h2&sni=vpn.example.com&headers=" +
                QString::fromLatin1(QUrl::toPercentEncoding("{\"Authorization\":\"Basic dXNlcjpwYXNz\"}")) + "#Office";
            const auto generic = Configs::ProfilesRepo::NewProfile("masque-client");
            check(Configs::MasqueLinkIsGeneric(link) && generic->outbound->ParseFromLink(link) && generic->MasqueClient()->username == "user" &&
                  generic->MasqueClient()->password == "pass" && generic->MasqueClient()->version == 2 && !Configs_network::IsWarpProfile(*generic),
                  "a MASQUE server with a sign-in is not WARP");
            const auto again = Configs::ProfilesRepo::NewProfile("masque-client");
            check(again->outbound->ParseFromLink(generic->outbound->ExportToLink()) && again->outbound->ExportToJson() == generic->outbound->ExportToJson(),
                  "the MASQUE IP link survives a round trip");
            check(!generic->outbound->ExportToLink().contains("http_version"), "an ordinary MASQUE IP link stays 3x-ui's");
            generic->MasqueClient()->version = 3;
            check(again->outbound->ParseFromLink(generic->outbound->ExportToLink()) && again->MasqueClient()->version == 3 &&
                  again->MasqueClient()->disable_version_fallback, "HTTP/3 without fallback survives a MASQUE IP link");
            generic->MasqueClient()->mtu = 1400;
            check(generic->outbound->ExportToLink().isEmpty(), "a MASQUE IP profile the link cannot hold has no link");
            generic->MasqueClient()->mtu = 0;
            generic->MasqueClient()->username.clear();
            check(generic->outbound->ExportToLink().isEmpty(), "without a sign-in the link would be read as WARP");
        }
        const auto overHttp = Configs_network::MakeWarpProfile("masque", "WARP 3", identity, {});
        check(overHttp && overHttp->type == "masque" && Configs_network::IsWarpProfile(*overHttp) && overHttp->Masque()->peer_public_key == identity.peerPublicKey,
              "a MASQUE WARP becomes an ordinary profile");
    }
    check(defaults.mode == "wg" && defaults.turnTCP, "new profiles default to the original app's WG over TURN TCP");
    check(defaults.ParseFromLink(QString::fromUtf8(android)) && defaults.turnTCP, "Android links default to TCP");
    check(defaults.ParseFromLink(QString::fromUtf8(android) + "&turn_tcp=0") && !defaults.turnTCP, "explicit UDP is preserved");
    check(defaults.ParseFromLink(QString::fromUtf8(android) + "&vk_anon_path=legacy&captcha_mode=wv"), "captcha mode import");
    Configs::qwdtt exported;
    check(exported.ParseFromLink(defaults.ExportToLink()) && exported.vkAnonPath == "legacy" && exported.captchaMode == "wv", "captcha settings round trip");
    auto testProfiles = parse(android);
    const auto fixtureGroups = Configs::dataManager->groupsRepo->GetAllGroupIds();
    check(!fixtureGroups.isEmpty(), "isolated repository has a group");
    if (!fixtureGroups.isEmpty()) {
        for (auto &profile : testProfiles) check(Configs::dataManager->profilesRepo->AddProfile(profile, fixtureGroups.first()), "save test profile to isolated repository");
    }
    relayImportFixture = 1;
    const auto restoreAccount = qScopeGuard([] { relayImportFixture = 0; });
    QString missingAccount;
    check(RelayTurnAccount("qwdtt", "203.0.113.10", 56000, &missingAccount).isEmpty() &&
          !missingAccount.isEmpty(), "missing VK account is rejected");
    {
        // No account bound and none chosen: guest calls. A chosen account that is gone is an error, never another service.
        QString error;
        check(RelayTurnSource("qwdtt", "203.0.113.10", 56000, {}, {}, &error)["provider"] == "teams" && error.isEmpty(), "guest calls without an account");
        const auto previous = Configs::dataManager->settingsRepo->vk_account_selection;
        RelaySetProfileAccount("csqtt", "203.0.113.10", 46000, "max-2", "p");
        check(RelayTurnSource("csqtt", "203.0.113.10", 46000, "p", "teams", &error).isEmpty() && !error.isEmpty(), "an unbound chosen account is not replaced");
        Configs::dataManager->settingsRepo->vk_account_selection = previous;
        // The last VK account unlinked: a profile that ran on it asks for it, one that chose VK Teams does not change.
        auto &repo = Configs::dataManager->profilesRepo;
        const auto add = [&](const QString &password, bool teams) {
            auto profile = Configs::ProfilesRepo::NewProfile("qwdtt");
            auto *relay = dynamic_cast<Configs::qwdtt *>(profile->outbound.get());
            relay->server = "203.0.113.77"; relay->server_port = 56000; relay->password = password; relay->preferTeams = teams;
            repo->AddProfile(profile);
            return profile->id;
        };
        const auto first = add("lab-first", false), guest = add("lab-guest", true);
        RelayKeepUnlinkedAccount("vk");
        error.clear();
        check(RelayTurnSource("qwdtt", "203.0.113.77", 56000, "lab-first", {}, &error).isEmpty() && !error.isEmpty(), "no guest calls for a profile whose account was unlinked");
        error.clear();
        check(RelayTurnSource("qwdtt", "203.0.113.77", 56000, "lab-guest", "teams", &error)["provider"] == "teams" && error.isEmpty(), "a VK Teams profile outlives an unlinked account");
        check(RelayTurnSource("qwdtt", "203.0.113.77", 56000, "lab-new", {}, &error)["provider"] == "teams" && error.isEmpty(), "a new profile without accounts takes guest calls");
        {
            // MAX as the default: the first MAX account, guest calls without one, an error once the last one is unlinked.
            namespace RID = Configs::RelayImportDefaults;
            const auto savedDefaults = Configs::dataManager->settingsRepo->relay_import_defaults;
            for (const QString kind : {"qwdtt", "wdttplus", "csqtt", "freeturn"}) RID::Store(kind, {{"prefer_teams", "max"}});
            Configs::qwdtt q, stored; Configs::wdttplus w; Configs::csqtt c; Configs::freeturn f;
            {
                RID::ImportScope importing;
                check(q.ParseFromJson({{"type", "qwdtt"}, {"server", "203.0.113.77"}, {"server_port", 56000}, {"password", "lab-max"}}) && q.preferMax && !q.preferTeams
                      && w.ParseFromJson({{"type", "wdttplus"}, {"server", "203.0.113.77"}, {"server_port", 56000}, {"password", "p"}}) && w.preferMax
                      && c.ParseFromJson({{"type", "csqtt"}, {"server", "203.0.113.77"}, {"server_port", 46000}, {"password", "p"}}) && c.preferMax
                      && f.ParseFromJson({{"type", "freeturn"}, {"server", "203.0.113.77"}, {"server_port", 56000}}) && f.preferMax, "every TURN protocol imports with the MAX default");
                Configs::csqtt guestLink;
                check(guestLink.ParseFromJson({{"type", "csqtt"}, {"server", "203.0.113.77"}, {"server_port", 46000}, {"password", "p"}, {"prefer_teams", true}})
                      && guestLink.preferTeams && !guestLink.preferMax, "a source that names VK Teams wins over the MAX default");
            }
            Configs::dataManager->settingsRepo->relay_import_defaults = savedDefaults;
            Configs::csqtt cStored; Configs::freeturn fStored; Configs::wdttplus wStored;
            check(stored.ParseFromJson(q.ExportToJson()) && stored.preferMax && wStored.ParseFromJson(w.ExportToJson()) && wStored.preferMax
                  && cStored.ParseFromJson(c.ExportToJson()) && cStored.preferMax && fStored.ParseFromJson(f.ExportToJson()) && fStored.preferMax, "the MAX choice is stored in the profile");
            error.clear();
            check(RelayTurnSource("qwdtt", "203.0.113.77", 56000, "lab-max", RelayAnyMax, &error)["provider"] == "teams" && error.isEmpty(), "no MAX account yet: guest calls");
            auto profile = Configs::ProfilesRepo::NewProfile("qwdtt");
            check(profile->outbound->ParseFromJson(q.ExportToJson()), "MAX profile fixture");
            repo->AddProfile(profile);
            {
                EditQWDTT editor;
                editor.onStart(profile);
                auto *picker = editor.findChild<QComboBox *>("relayAccountPicker");
                check(picker && picker->currentData() == QString::fromLatin1(RelayAnyMax), "the editor shows the MAX default");
            }
            RelayKeepUnlinkedAccount("max");
            error.clear();
            check(RelayTurnSource("qwdtt", "203.0.113.77", 56000, "lab-max", RelayAnyMax, &error).isEmpty() && !error.isEmpty(), "an unlinked MAX account is an error, not guest calls");
            error.clear();
            QList<int> done{profile->id};
            repo->BatchDeleteProfiles(done, false, false);
        }
        {
            EditQWDTT editor;
            editor.onStart(repo->GetProfile(first));
            auto *picker = editor.findChild<QComboBox *>("relayAccountPicker");
            check(picker && picker->currentData() == "account" && !editor.findChild<QAction *>("relayAddVK") && !editor.findChild<QAction *>("relayAddMax"),
                  "the editor keeps an unlinked account chosen and delegates binding to Account Lab");
        }
        {
            // Binding an account changes no source: neither a stored profile's nor the one open in the editor.
            const auto stays = add("lab-stays", false), chosen = add("lab-chosen", false);
            const auto sourceOf = [&](int id) { return std::dynamic_pointer_cast<Configs::qwdtt>(repo->GetProfile(id)->outbound)->turnSource; };
            RelaySetProfileAccount("qwdtt", "203.0.113.77", 56000, "account-3", "lab-chosen");
            auto mrttProfile = Configs::ProfilesRepo::NewProfile("mrtt");
            auto *guestMrtt = dynamic_cast<Configs::mrtt *>(mrttProfile->outbound.get());
            guestMrtt->server = "203.0.113.77"; guestMrtt->server_port = 46000; guestMrtt->password = "lab-mrtt"; guestMrtt->provider = "vk";
            repo->AddProfile(mrttProfile);
            EditQWDTT editor;
            editor.onStart(repo->GetProfile(stays));
            auto *picker = editor.findChild<QComboBox *>("relayAccountPicker");
            check(picker && picker->currentData().toString().isEmpty(), "a profile with no choice shows the default");
            RelayKeepGuestProfiles("vk");
            check(sourceOf(stays) == "teams" && sourceOf(chosen).isEmpty(), "binding VK leaves guest profiles on VK Teams and chosen accounts alone");
            check(dynamic_cast<Configs::mrtt *>(repo->GetProfile(mrttProfile->id)->outbound.get())->provider == "teams", "binding VK leaves a guest MRTT profile on VK Teams");
            RelayAccountBound(picker, {{"id", "account"}, {"provider", "vk"}, {"name", "Fixture"}, {"linked", true}}, true);
            check(picker->currentData() == "teams" && picker->findData("account") >= 0 && picker->itemText(0) == RuText("Первый аккаунт VK (по умолчанию)"),
                  "a bound account joins the list and is not chosen");
            Configs::dataManager->settingsRepo->vk_relay_linked = false;
            QList<int> done{stays, chosen, mrttProfile->id};
            repo->BatchDeleteProfiles(done, false, false);
        }
        {
            // Copies of one server, each through its own source: the editor keeps the choice in the profile.
            const auto copy = add("lab-first", false);
            const auto relayOf = [&](int id) { return std::dynamic_pointer_cast<Configs::qwdtt>(repo->GetProfile(id)->outbound); };
            const auto choose = [&](int id, const QString &source) {
                const auto profile = repo->GetProfile(id);
                dynamic_cast<Configs::qwdtt *>(profile->outbound.get())->turnSource = source;
                repo->Save(profile);
            };
            choose(first, "max-2"); choose(copy, "teams");
            const auto launch = [&](int id) {
                const auto relay = relayOf(id);
                error.clear();
                return RelayTurnSource("qwdtt", relay->server, relay->server_port, relay->password, {}, &error, nullptr, relay->turnSource);
            };
            check(launch(copy)["provider"] == "teams" && error.isEmpty() && launch(first).isEmpty() && !error.isEmpty(), "two copies of a server keep different TURN sources");
            Configs::qwdtt restored;
            check(restored.ParseFromJson(relayOf(first)->ExportToJson()) && restored.turnSource == "max-2" &&
                  !QByteArray::fromBase64(restored.ExportJsonLink().mid(QStringLiteral("rawline://add/").size()).toLatin1(), QByteArray::Base64UrlEncoding).contains("turn_source"),
                  "the TURN source is stored in the profile and never shared");
            choose(copy, RelayFirst);
            check(launch(copy)["provider"] == "teams" && error.isEmpty(), "an explicit first account overrides the older choice of the server");
            RelayKeepUnlinkedAccount("vk");
            check(relayOf(copy)->turnSource == "account" && relayOf(first)->turnSource == "max-2", "unlinking VK holds only the profiles that ran on it");
            for (const auto &type : {QStringLiteral("qwdtt"), QStringLiteral("wdttplus"), QStringLiteral("csqtt"), QStringLiteral("freeturn"), QStringLiteral("mrtt")}) {
                const QJsonObject incoming{{"tag", "s"}, {"name", "s"}, {"server", "203.0.113.77"}, {"server_port", 56000}, {"password", "p"}};
                auto old = incoming; old["_type"] = type; old["turn_source"] = "max-2";
                check(Subscription::PreserveRelaySettings(type, incoming, {old})["turn_source"] == "max-2", "a subscription update keeps the profile's TURN source");
            }
            {
                auto profile = Configs::ProfilesRepo::NewProfile("mrtt");
                auto *relay = dynamic_cast<Configs::mrtt *>(profile->outbound.get());
                relay->server = "203.0.113.77"; relay->server_port = 46000; relay->password = "p"; relay->provider = "max";
                EditMRTT editor;
                editor.onStart(profile);
                auto *picker = editor.findChild<QComboBox *>("relayAccountPicker");
                check(picker && picker->currentData() == QString::fromLatin1(RelayAnyMax), "an MRTT profile on MAX is not shown as VK");
            }
            QList<int> done{copy};
            repo->BatchDeleteProfiles(done, false, false);
        }
        QList<int> added{first, guest};
        repo->BatchDeleteProfiles(added, false, false);
        Configs::dataManager->settingsRepo->vk_account_selection = previous;
    }
    relayImportFixture = 2;
    auto tests = Configs::BuildTestConfig(testProfiles);
    check(tests->error.isEmpty() && tests->fullConfigs.size() == 1 && tests->qwdttConfigs.size() == 1, "qWDTT test config uses a session-owned bridge");
    if (!testProfiles.isEmpty()) {
        const auto probe = Configs::BuildUrlTestConfig(testProfiles.first());
        check(probe->error.isEmpty() && probe->qwdttConfigs.size() == 1 && probe->outboundTags.isEmpty(),
              "URL test builds a single native profile without a shared box");
    }
    {
        Configs::openconnect profile;
        check(profile.SetServerUrl(QStringLiteral("https://vpn.example.org:444/team%2Fbranch/%3F")), "OpenConnect accepts a complete HTTPS address");
        const auto expected = QStringLiteral("vpn.example.org:444/team%2Fbranch/%3F");
        check(profile.Build().object["server"].toString() == expected, "OpenConnect core config preserves escaped path separators");
        Configs::openconnect restored;
        check(restored.ParseFromJson(profile.ExportToJson()) && restored.ComposeServer() == expected, "OpenConnect address and path survive JSON export");
        check(profile.SetServerUrl(QStringLiteral("https://vpn.example.org/?0ret6rew")) &&
              profile.Build().object["server"] == "vpn.example.org/?0ret6rew", "OpenConnect keeps the Netcraze URL suffix");
        check(restored.ParseFromJson(profile.ExportToJson()) && restored.ComposeServer() == "vpn.example.org/?0ret6rew",
              "OpenConnect URL query survives JSON export");
        check(!profile.SetServerUrl(QStringLiteral("https://vpn.example.org/group#fragment")), "OpenConnect rejects fragments in a server URL");
    }
    if (!fixtureGroups.isEmpty() && !testProfiles.isEmpty() && !csProfiles.isEmpty()) {
        auto cs = csProfiles.first();
        check(Configs::dataManager->profilesRepo->AddProfile(cs, fixtureGroups.first()), "save routed CSQTT fixture");
        checkWarp(testProfiles.first(), false);
        checkWarp(cs, false);
        auto plus = Configs::ProfilesRepo::NewProfile("wdttplus");
        check(plus->outbound->ParseFromLink("wdtt://connect?v=1&host=192.0.2.5&dtls=56000&wg=56001&local=9000&password=fixture&hashes=exampleHash123456789"), "WDTT Plus WARP fixture parses");
        check(Configs::dataManager->profilesRepo->AddProfile(plus, fixtureGroups.first()), "save WDTT Plus WARP fixture");
        checkWarp(plus, false);
        auto sstp = Configs::ProfilesRepo::NewProfile("sstp");
        check(sstp->outbound->ParseFromLink("sstp://user:pass@vpn.example.org?use_server_dns=1"), "SSTP DNS fixture parses");
        check(Configs::dataManager->profilesRepo->AddProfile(sstp, fixtureGroups.first()), "save SSTP DNS fixture");
        const auto sstpBuilt = Configs::BuildSingBoxConfig(sstp);
        check(sstpBuilt->error.isEmpty(), "SSTP server DNS config builds");
        bool foundServerDns = false;
        for (const auto &item : sstpBuilt->coreConfig["dns"].toObject()["servers"].toArray()) {
            const auto dns = item.toObject();
            if (dns["tag"] == "dns-remote") foundServerDns = dns["type"] == "tcp" && dns["server"] == "127.0.0.53" && dns["detour"] == "proxy";
        }
        check(foundServerDns && QJsonDocument::fromJson(sstpBuilt->extraCoreData->config.toUtf8()).object()["use_server_dns"].toBool(), "SSTP server DNS uses the authenticated bridge and private flag");
        checkWarp(sstp, false);
        QList<int> dnsWarpFixtures{plus->id, sstp->id};
        check(Configs::dataManager->profilesRepo->BatchDeleteProfiles(dnsWarpFixtures), "remove isolated DNS/WARP fixtures");
        const auto originalDevice = dynamic_cast<Configs::csqtt*>(cs->outbound.get())->deviceID;
        auto refreshed = Configs::ProfilesRepo::NewProfile("csqtt");
        auto changed = cs->outbound->ExportToJson();
        changed.remove("device_id"); changed["tag"] = "Renamed subscription profile";
        changed["hashes"] = QJsonArray{"abcdefghijklmnop-new-call"};
        check(refreshed->outbound->ParseFromJson(changed), "updated CSQTT subscription parses");
        Configs::dataManager->profilesRepo->RestoreTransportIdentity(refreshed.get());
        check(dynamic_cast<Configs::csqtt*>(refreshed->outbound.get())->deviceID == originalDevice,
              "CSQTT identity survives name and call-hash changes in a subscription");
        auto qwdttOriginal = testProfiles.first();
        const auto qwdttDevice = dynamic_cast<Configs::qwdtt *>(qwdttOriginal->outbound.get())->deviceID;
        auto qwdttChanged = qwdttOriginal->outbound->ExportToJson();
        qwdttChanged.remove("device_id"); qwdttChanged["tag"] = "Renamed qWDTT subscription";
        qwdttChanged["hashes"] = QJsonArray{"abcdefghijklmnop-new-call"};
        auto qwdttRefreshed = Configs::ProfilesRepo::NewProfile("qwdtt");
        check(qwdttRefreshed->outbound->ParseFromJson(qwdttChanged), "updated qWDTT subscription parses");
        dynamic_cast<Configs::qwdtt *>(qwdttRefreshed->outbound.get())->deviceID = "new-random-device";
        Configs::dataManager->profilesRepo->RestoreTransportIdentity(qwdttRefreshed.get());
        check(dynamic_cast<Configs::qwdtt *>(qwdttRefreshed->outbound.get())->deviceID == qwdttDevice, "qWDTT database binding survives profile reconstruction");
        auto mains = parse("vless://00000000-0000-4000-8000-000000000001@203.0.113.12:443?type=tcp&security=none#Routing-main");
        check(mains.size() == 1, "parse main VLESS fixture");
        if (mains.size() == 1) {
            auto main = mains.first();
            check(Configs::dataManager->profilesRepo->AddProfile(main, fixtureGroups.first()), "save main VLESS fixture");
            auto route = std::make_shared<Configs::RouteProfile>();
            route->name = "Multiple tunnel outputs";
            auto domain = std::make_shared<Configs::RouteRule>();
            domain->outboundID = cs->id;
            domain->domain_suffix = {"example.invalid"};
            auto application = std::make_shared<Configs::RouteRule>();
            application->outboundID = testProfiles.first()->id;
            application->process_name = {"routing-test.exe"};
            route->Rules = {domain, application};
            {
                RouteItem editor(nullptr, route);
                auto *rows = editor.findChild<QListWidget *>("route_items");
                check(rows != nullptr, "routing editor exposes saved rules");
                if (rows) rows->setCurrentRow(0);
                auto *choice = editor.findChild<QComboBox *>("ruleOutbound");
                check(choice && choice->currentData().toInt() == cs->id,
                      "routing editor restores profile by id with group-prefixed labels");
                if (choice) choice->setCurrentIndex(choice->findData(testProfiles.first()->id));
                check(editor.chain->Rules.first()->outboundID == testProfiles.first()->id,
                      "routing editor changes selected profile id");
                auto *buttons = editor.findChild<QDialogButtonBox *>("buttonBox");
                if (buttons) buttons->accepted();
                RouteItem reopened(nullptr, editor.chain);
                auto *reopenedRows = reopened.findChild<QListWidget *>("route_items");
                if (reopenedRows) reopenedRows->setCurrentRow(0);
                auto *restored = reopened.findChild<QComboBox *>("ruleOutbound");
                check(restored && restored->currentData().toInt() == testProfiles.first()->id,
                      "routing editor preserves selected profile after save and reopen");
                auto *duplicate = reopened.findChild<QPushButton *>("duplicate_route_item");
                check(duplicate != nullptr, "a routing rule can be duplicated");
                if (duplicate) {
                    const auto before = reopened.chain->Rules.size();
                    duplicate->click();
                    const auto &rules = reopened.chain->Rules;
                    check(rules.size() == before + 1 && rules[1] != rules[0] && rules[1]->domain_suffix == rules[0]->domain_suffix
                          && rules[1]->outboundID == rules[0]->outboundID && rules[1]->name != rules[0]->name && rules[1]->name != rules[2]->name,
                          "the duplicate follows its rule with the same content and its own name");
                    rules[1]->domain_suffix = {"other.invalid"};
                    check(rules[0]->domain_suffix == QStringList{"example.invalid"}, "editing the duplicate leaves its source alone");
                }
            }
            check(Configs::dataManager->routesRepo->AddRouteProfile(route), "save mixed transport routing fixture");
            auto *settings = Configs::dataManager->settingsRepo.get();
            const auto oldRoute = settings->current_route_id;
            settings->current_route_id = route->id;
            const auto restoreRoute = qScopeGuard([settings, oldRoute] { settings->current_route_id = oldRoute; });
            const bool oldTun = settings->spmode_vpn, oldIPv6 = settings->vpn_ipv6;
            settings->spmode_vpn = true; settings->vpn_ipv6 = true;
            const auto restoreTun = qScopeGuard([settings, oldTun, oldIPv6] { settings->spmode_vpn = oldTun; settings->vpn_ipv6 = oldIPv6; });
            const auto mixed = Configs::BuildSingBoxConfig(main);
            check(mixed->error.isEmpty() && mixed->routedExtraCores.size() == 2,
                  "VLESS with separate qWDTT and CSQTT routing outputs builds");
            for (const auto &entry : mixed->coreConfig["inbounds"].toArray()) {
                const auto inbound = entry.toObject();
                if (inbound["type"] == "tun") check(inbound["address"].toArray().size() == 2, "mixed routing preserves IPv6 on the TUN");
            }
            const auto familyRules = mixed->coreConfig["dns"].toObject()["rules"].toArray();
            check(!familyRules.isEmpty() && familyRules.first().toObject()["domain_suffix"].toArray() == QJsonArray{"example.invalid"}
                  && familyRules.first().toObject()["action"] == "predefined", "CSQTT AAAA suppression is scoped to its routed domains");
            for (const auto &transport : mixed->routedExtraCores) {
                bool matched = false;
                const auto config = QJsonDocument::fromJson(transport.config.toUtf8()).object();
                const auto port = config["socks"].toString().section(':', -1).toInt();
                for (const auto &value : mixed->coreConfig["outbounds"].toArray()) {
                    const auto outbound = value.toObject();
                    if (outbound["tag"] == transport.outboundTag) {
                        matched = outbound["type"] == "socks" && outbound["server_port"].toInt() == port &&
                                  outbound["password"] == config["socks_pass"];
                    }
                }
                check(matched, "routing outbound points at its own authenticated transport bridge");
            }
            const auto reused = Configs::BuildSingBoxConfig(testProfiles.first());
            check(reused->error.isEmpty() && reused->routedExtraCores.size() == 1 &&
                  !reused->extraCoreData->path.isEmpty(),
                  "main tunnel referenced in a routing rule starts only once");
        }
    }
    const auto rtcKey = QString(64, 'a');
    for (const auto &transport : QStringList{"datachannel", "vp8channel", "seichannel", "videochannel"}) {
        const auto link = "olcrtc://jitsi?" + transport + "@https://example.org/room#" + rtcKey + "$RTC";
        auto rtcProfiles = parse(link.toUtf8());
        check(rtcProfiles.size() == 1, "olcRTC transports import");
        if (rtcProfiles.isEmpty() || fixtureGroups.isEmpty()) continue;
        auto rtcProfile = rtcProfiles.first();
        auto *rtc = dynamic_cast<Configs::olcrtc*>(rtcProfile->outbound.get());
        check(rtc && parse(rtc->ExportToLink().toUtf8()).size() == 1, "olcRTC URI round trip");
        check(Configs::dataManager->profilesRepo->AddProfile(rtcProfile, fixtureGroups.first()), "save olcRTC fixture");
        const auto stableDevice = rtc->deviceID;
        auto renewed = parse((link + "-new-name").toUtf8()).first();
        Configs::dataManager->profilesRepo->RestoreTransportIdentity(renewed.get());
        check(dynamic_cast<Configs::olcrtc*>(renewed->outbound.get())->deviceID == stableDevice, "olcRTC subscription refresh preserves device across name and transport changes");
        const auto probe = Configs::BuildTestConfig({rtcProfile});
        check(probe->error.isEmpty() && probe->qwdttConfigs.size() == 1, "olcRTC ping and speed private bridge");
        const auto live = Configs::BuildSingBoxConfig(rtcProfile);
        check(live->error.isEmpty() && live->extraCoreData->args.startsWith("--rawline-config"), "olcRTC main bundled helper");
        const bool tcpOnly = transport != "vp8channel";
        checkWarp(rtcProfile, tcpOnly);
        check((rtc->Build().object["network"].toString() == "tcp") == tcpOnly,
              "olcRTC bridge exposes UDP only for transports with a datagram lane");
        auto mains = parse("vless://00000000-0000-4000-8000-000000000002@203.0.113.15:443?type=tcp&security=none#RTC-main");
        if (mains.size() == 1) {
            auto main = mains.first(); Configs::dataManager->profilesRepo->AddProfile(main, fixtureGroups.first());
            auto route = std::make_shared<Configs::RouteProfile>(); route->name = "RTC domain route";
            auto rule = std::make_shared<Configs::RouteRule>(); rule->domain_suffix = {"rtc.example.invalid"}; rule->outboundID = rtcProfile->id; route->Rules = {rule};
            Configs::dataManager->routesRepo->AddRouteProfile(route);
            auto *settings = Configs::dataManager->settingsRepo.get(); const auto oldRoute = settings->current_route_id; settings->current_route_id = route->id;
            const auto restoreRoute = qScopeGuard([settings,oldRoute] {settings->current_route_id = oldRoute;});
            const auto mixed = Configs::BuildSingBoxConfig(main);
            check(mixed->error.isEmpty() && mixed->routedExtraCores.size() == 1, "VLESS main with separately routed olcRTC");
            if (!mixed->routedExtraCores.isEmpty()) check(mixed->routedExtraCores.first().config.contains(stableDevice), "routed olcRTC uses persistent device identity");
            const auto reused = Configs::BuildSingBoxConfig(rtcProfile);
            check(reused->error.isEmpty() && reused->routedExtraCores.isEmpty(), "olcRTC main reused by own routing rule");
        }
    }
    check(parse(("olcrtc://telemost?datachannel@room#" + rtcKey).toUtf8()).isEmpty(), "reject unsupported Telemost DataChannel");
    check(parse("olcrtc://jitsi?datachannel@https://example.org/room#bad").isEmpty(), "reject invalid olcRTC key");
    Configs::openflux flux;
    const QJsonObject fluxConfig{{"type", "openflux"}, {"name", "Documents"}, {"secret", "test-secret-123456789"}, {"context", "https://docs.yandex.ru/demo"}, {"negotiate", true},
        {"transports", QJsonArray{QJsonObject{{"type", "direct"}, {"priority", 100}, {"dial", "203.0.113.11:18445"}},
                                  QJsonObject{{"type", "yandex"}, {"priority", 50}, {"url", "https://docs.yandex.ru/demo"}},
                                  QJsonObject{{"type", "mailru"}, {"priority", 40}, {"url", "https://docs.mail.ru/demo"}}}}};
    check(flux.ParseFromJson(fluxConfig), "OpenFlux document and direct transports parse");
    const auto fluxProfiles = parse(flux.ExportToLink().toUtf8());
    check(fluxProfiles.size() == 1 && fluxProfiles.first()->type == "openflux" && fluxProfiles.first()->outbound->ExportIdentity() == flux.ExportIdentity(), "OpenFlux native compressed share link round trip");
    if (!fluxProfiles.isEmpty() && !fixtureGroups.isEmpty()) {
        auto profile = fluxProfiles.first();
        check(Configs::dataManager->profilesRepo->AddProfile(profile, fixtureGroups.first()), "save OpenFlux fixture");
        const auto probe = Configs::BuildTestConfig({profile});
        check(probe->error.isEmpty() && probe->qwdttConfigs.size() == 1 && probe->fullConfigs.size() == 1, "OpenFlux ping and speed tests own a private bridge");
        const auto live = Configs::BuildSingBoxConfig(profile);
        check(live->error.isEmpty() && live->extraCoreData->args.startsWith("--rawline-config"), "OpenFlux main connection uses bundled helper");
        checkWarp(profile, false);
    }
    auto invalidFlux = fluxConfig; invalidFlux["secret"] = "short";
    check(!flux.ParseFromJson(invalidFlux), "OpenFlux rejects short secrets");
    check(!flux.ParseFromLink("openflux://v1/not-a-valid-payload"), "OpenFlux rejects malformed compressed links");
    {
        // Links from OpenFlux's share package: frozen ones from share/compat_test.go and ones share.Make writes today.
        const auto read = [](const QString &link) {
            auto profile = std::make_shared<Configs::openflux>();
            return profile->ParseFromLink(link) ? profile : nullptr;
        };
        const auto types = [](const std::shared_ptr<Configs::openflux> &profile) {
            QStringList list;
            for (const auto &entry : profile->transports) list << entry.toObject()["type"].toString();
            return list;
        };
        const QString cupsLink = "openflux://v1/TMpBCsIwEAXQu_y1aTCJm4B4EHEhNehAnAmTaUVK7y6ii771W2B65d5ErSOfF9i7FWSMU-vClbhgh0krMh5mrWfvia3oTOU1fNPwW77SXNwoN-K7P6nI87j_cyGE4GKM0aWUkjtsYL2snwAAAP__";
        const auto cups = read(cupsLink);
        check(cups && types(cups) == QStringList{"cupsonline"} && !cups->negotiate, "OpenFlux reads frozen classic Cups.online link");
        check(cups && cups->context.isEmpty() && !cups->ExportToJson().contains("context"), "OpenFlux never invents an encryption context");
        const auto mailru = read("openflux://v1/qlbKS8xNVbJS8k3MzNErKlVIK8pMzUtR0lEqKUrMKy7ILyopVrKKrlYqqSwAKctNzMwpKlXSUSotylGyUnJMck5xTXPPMNT3zPLO8c3zLzBSqo2tBQQAAP__");
        check(mailru && mailru->name == "Mail.ru friend" && mailru->transports.first().toObject()["url"].toString() == "AbCdEfGh1/IjKlMnOp2", "OpenFlux reads frozen Mail.ru link");
        const QString sessionLink = "openflux://v1/rI_BaiwhEEV_pSnonWPb7TweCCFkM-QfQha2FhlJj0pZTkaG_vdgAoHssyw4dc-9d4j2gmDgOV0QBER8SxwsIximigIKOkIGAy4RoePhnKjgsFpmpDYUtnnrjy5FxlsHz8y5mGnyyRXZbPR4k1S_zuka8OOx0vbQ7MGH8n7Idd2CG_XTuJzG5WRXBwKYbCw5ERcwL3fglnvD63cWCKi0_YknU0gUuIGZldrFj8mHvvQX8E8J8MF276K0VHKetfxvjketYX_dPwMAAP__";
        const auto session = read(sessionLink);
        check(session && session->negotiate && session->secret == "correct horse battery staple" && session->server == "203.0.113.7" && session->server_port == 4433, "OpenFlux reads frozen Session link");
        const auto legacy = read("openflux://v1/JMk7DsIwDAbgu_xz1PB--CqIIdgGhqqJbFdqVPXuDMzfCq6iDMKon8IdCa5sGiDs9ofj6Xy53u7lxaJvJISVyVu1cNBjRfSmIPQyiS5ImG0E4RvRnHKWyj78bbA5L9ie2y8AAP__");
        check(legacy && legacy->codec == "legacy", "OpenFlux keeps the legacy codec");
        const auto node = read("openflux://v1/jM7BSsQwFIXhVwlnHZJ0OiJmJz6GuLgmVxvQJNzcypSh7y5lQHA328PPx7mi0jcjorbMsKj82bSQMqLKyhaDk7AigsxYSDib22Lah5lPJi0klJRlwCK1qnw54kW1j-h9bmm4jWrmi5PVcy7qs39-f4GFCtXRm-hAfL1Ct378-LnVsFjl606pS2lSdEOcQtjtn5WLcNJ_wUOwyIUO-RRmF9w0ze4xPp3PM_a3_XcA");
        check(node && types(node) == QStringList{"vyandex", "direct"} && node->context == "https://docs.yandex.ru/edit/d/AbC", "OpenFlux reads node wizard link with Volga document and direct backup");
        const auto telemost = read("openflux://v1/lI5NSsAwFISvEmYdGm39zVXExSN9WqVNyssrtJQu9CjeoSvFM6Q3kiIewN0wzHx8KyINDI_yUfbyWfbyVb6Pt-MdFpGfk76QMrzKxBaZg7DCg0zuSLg1v41JT6apTehIKChLhkVIUXk-x53qmL1zyj0PKWu1UGx5rmRyr-6ybq6ub27v7i_OBAsVinlMohn-YYUu42n394XFJP0_odvj9jMA");
        check(telemost && telemost->name == QStringLiteral("Телемост") && types(telemost) == QStringList{"telemost"}, "OpenFlux reads Telemost link");
        const auto avito = read("openflux://v1/TMwxCgJBDIXhq4RXj412exWxiDGygm6WlyjKMneXwcb25-PfkG70wgSVnJV-kV-RuMphLzYr1cqZaLBYyt8DM-Kx07OhoahLrsFKTMcN9Vl93F63CjQ8ef_n_dS_AwA");
        check(avito && types(avito) == QStringList{"avito"}, "OpenFlux reads Avito link");
        const auto stream = read("openflux://v1/JMnBCsMgDAbgd_nPstzzKmMH2YQV1IQkQov47kV6_iaa_AoYHlZyQ0JY7q5i4eD3RFy6-TvUpdejFyQMq2D8I9SZaNPrMTKRRifWZ90DAA");
        check(stream && stream->mode == "stream", "OpenFlux reads phpbox stream link");
        const auto body = sessionLink.mid(QStringLiteral("openflux://v1/").size());
        auto swapped = body; swapped.replace('-', '+').replace('_', '/');
        QStringList mangledLinks;
        mangledLinks << QStringLiteral("  ") + sessionLink + QStringLiteral("\n")
                     << sessionLink + QString((4 - body.size() % 4) % 4, QLatin1Char('='))
                     << QStringLiteral("openflux://v1/") + swapped
                     << QStringLiteral("openflux://v1/") + body.left(30) + QString(QChar(0x200b)) + body.mid(30);
        for (const auto &mangled : mangledLinks) {
            check(read(mangled) != nullptr, "OpenFlux reads a link mangled by a chat");
        }
        check(parse(("\n" + sessionLink + "\n").toUtf8()).size() == 1, "OpenFlux link imports from the clipboard");
        check(read(cupsLink.toUpper()) == nullptr && read("openflux://v2/abc") == nullptr && read(cupsLink.chopped(30)) == nullptr, "OpenFlux rejects changed or truncated links");
        Configs::openflux stored;
        check(stored.ParseFromJson(QJsonObject{{"type", "openflux"}, {"negotiate", true}, {"secret", "a shared secret of 32 characters"}, {"context", "http://openflux"},
                                               {"transports", QJsonArray{QJsonObject{{"type", "yandex"}, {"url", "https://disk.yandex.ru/i/abc"}}}}})
              && stored.context.isEmpty(), "OpenFlux drops the context earlier builds invented");
        if (node) {
            const auto again = read(node->ExportToLink());
            check(again && again->ExportIdentity() == node->ExportIdentity() && again->name == node->name, "OpenFlux exported link reads back");
            check(node->Prepare().isEmpty(), "OpenFlux node profile prepares its helper");
            const auto prepared = QJsonDocument::fromJson(node->extraCoreConf.toUtf8()).object();
            const auto user = prepared["socks_user"].toString();
            check(!user.isEmpty() && prepared["socks_pass"].toString() == user && node->Build().object["username"].toString() == user,
                  "OpenFlux helper listener requires per-launch credentials");
        }
    }
    {
        // Links of the dnst:// specification (net2share/dnst-url-spec EXAMPLES.md) and of the apps that predate it.
        const QString key = "a5d214d305ad581b00b53d1887f99d8d3093ff5a680762c6ca8e81aaaa69ad08";
        const auto read = [&parse](const QString &link) -> std::shared_ptr<Configs::Profile> {
            const auto profiles = parse(link.toUtf8());
            return profiles.size() == 1 ? profiles.first() : nullptr;
        };
        const auto tunnel = [](const std::shared_ptr<Configs::Profile> &profile) {
            return profile ? dynamic_cast<Configs::dnstunnel *>(profile->outbound.get()) : nullptr;
        };
        const auto dnstt = read("dnst://t.example.com/dnstt/ssh?pubkey=" + key + "&user=tunnel&password=secret#my-tunnel");
        check(dnstt && dnstt->type == "dnstt" && tunnel(dnstt)->name == "my-tunnel" && tunnel(dnstt)->data["backend"].toObject()["type"].toString() == "ssh"
              && tunnel(dnstt)->data["backend"].toObject()["user"].toString() == "tunnel", "DNSTT dnst:// link with SSH backend");
        const auto vaydns = read("dnst://t.example.com/vaydns/socks?pubkey=" + key + "&record-type=txt&clientid-size=2&keepalive=10s&idle-timeout=60s#my-tunnel");
        check(vaydns && vaydns->type == "vaydns" && tunnel(vaydns)->data["clientid_size"].toInt() == 2 && tunnel(vaydns)->data["idle_timeout"].toString() == "60s",
              "VayDNS dnst:// link takes the VayDNS profile type");
        const auto compat = read("dnst://t.example.com/vaydns/socks?pubkey=" + key + "&dnstt-compat=true");
        check(compat && tunnel(compat)->data["dnstt_compat"].toBool(), "VayDNS DNSTT compatibility flag");
        const auto slip = read("dnst://a.example.com/slipstream/shadowsocks?cert=MIIBkTCB&method=aes-256-gcm&password=secret#my-tunnel");
        check(slip && slip->type == "slipstream" && tunnel(slip)->data["cert"].toString() == "MIIBkTCB", "SlipStream dnst:// link");
        const auto master = read("dnst://v.example.com/masterdns/socks?mkey=abcdef1234&encryption=5#my-tunnel");
        check(master && master->type == "masterdns" && tunnel(master)->data["encryption"].toInt() == 5 && tunnel(master)->data["mkey"].toString() == "abcdef1234",
              "MasterDNS dnst:// link");
        const auto json = read("dnst://eyJ0YWciOiJteS10dW5uZWwiLCJ0cmFuc3BvcnQiOnsidHlwZSI6InNsaXBzdHJlYW0iLCJkb21haW4iOiJhLmV4YW1wbGUuY29tIiwiY2VydCI6Ii0tLS0tQkVHSU4gQ0VSVElGSUNBVEUtLS0tLVxuTUlJQmtUQ0IuLi5cbi0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0ifSwiYmFja2VuZCI6eyJ0eXBlIjoic2hhZG93c29ja3MiLCJtZXRob2QiOiJhZXMtMjU2LWdjbSIsInBhc3N3b3JkIjoic2VjcmV0In19");
        check(json && json->type == "slipstream" && tunnel(json)->name == "my-tunnel" && tunnel(json)->data["cert"].toString().startsWith("-----BEGIN CERTIFICATE-----")
              && tunnel(json)->data["backend"].toObject()["method"].toString() == "aes-256-gcm", "dnst:// base64 JSON form");
        check(!read("dnst://t.example.com/dnstt/socks?pubkey=ab3f...c8") && !read("dnst://t.example.com/dnstt/ssh?pubkey=" + key)
              && !read("dnst://t.example.com/smoke-signals/socks?pubkey=" + key), "invalid DNS tunnel profiles are rejected");
        const auto slipnet = [](const QStringList &fields) { return "slipnet://" + QString::fromLatin1(fields.join('|').toUtf8().toBase64()); };
        const auto home = read(slipnet({"28", "dnstt", "Home", "t.example.com", "8.8.8.8:53:0,1.1.1.1:53:0", "0", "5000", "bbr", "1080", "127.0.0.1", "0", key, "proxyuser", "proxypass"}));
        check(home && home->type == "dnstt" && tunnel(home)->name == "Home" && tunnel(home)->data["resolvers"].toArray() == QJsonArray{"8.8.8.8:53", "1.1.1.1:53"}
              && tunnel(home)->data["backend"].toObject()["user"].toString() == "proxyuser", "SlipNet DNSTT export");
        QStringList fields(50);
        const QStringList head{"28", "ss", "Slip", "s.example.com", "9.9.9.9:53:1", "1", "400", "dcubic", "1080", "127.0.0.1", "0"};
        for (int i = 0; i < head.size(); ++i) fields[i] = head[i];
        const auto slipnetSlip = read(slipnet(fields));
        check(slipnetSlip && slipnetSlip->type == "slipstream" && tunnel(slipnetSlip)->data["authoritative"].toBool()
              && tunnel(slipnetSlip)->data["congestion_control"].toString() == "dcubic", "SlipNet SlipStream export");
        const QByteArray white = R"({"schema":"whitedns.profile","version":1,"profile":{"name":"Iran","server":{"domain":"v.example.com","encryption_key":"k3y","encryption_method":2}}})";
        const auto whiteDns = read("masterdns://" + QString::fromLatin1(white.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)));
        check(whiteDns && whiteDns->type == "masterdns" && tunnel(whiteDns)->name == "Iran" && tunnel(whiteDns)->data["encryption"].toInt() == 2, "WhiteDNS MasterDNS link");
        const auto listed = read("cottendns://" + QString::fromLatin1(white.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)) + "\n\n\n46.243.233.247\n81.200.149.162:5353, [2001:db8::1]:53\n");
        check(listed && tunnel(listed)->data["resolvers"].toArray() == QJsonArray{"46.243.233.247", "81.200.149.162:5353", "[2001:db8::1]:53"}, "address lines beside a link become its resolvers");
        check(Configs::dnstunnel::ResolverList("999.1.1.1").isEmpty() && Configs::dnstunnel::ResolverList(QStringLiteral("1.1.1.1 канал")).isEmpty() && Configs::dnstunnel::ResolverList("").isEmpty(), "only plain address lines count as resolvers");
        const auto keptOwn = read(R"([{"type":"cottendns","domain":"t.example.com","mkey":"k","encryption":5,"resolvers":["9.9.9.9"]}])" "\n1.1.1.1\n");
        check(keptOwn && tunnel(keptOwn)->data["resolvers"].toArray() == QJsonArray{"9.9.9.9"}, "a profile's own resolvers stay");
        for (const auto &link : {QString("dnst://t.example.com/vaydns/ssh?pubkey=" + key + "&record-type=cname&user=tunnel&password=secret#Мой туннель"),
                                 QString("dnst://v.example.com/masterdns/socks?mkey=abcdef1234&encryption=3"), QString("dnst://a.example.com/slipstream/socks?cert=MIIBkTCB")}) {
            const auto first = read(link);
            const auto again = first ? read(tunnel(first)->ExportToLink()) : nullptr;
            check(again && again->type == first->type && tunnel(again)->ExportToJson() == tunnel(first)->ExportToJson(), "DNS tunnel exported link reads back");
        }
        Configs::dnstunnel advanced("masterdns");
        check(advanced.ParseFromJson(QJsonObject{{"type", "masterdns"}, {"domain", "a.example.com., b.example.com"},
                  {"mkey", "secret"}, {"encryption", 1}, {"resolvers", QJsonArray{"192.0.2.1:5353"}},
                  {"options", QJsonObject{{"PACKET_DUPLICATION_COUNT", 3}, {"MTU_TEST_TIMEOUT", 2.5}}}}), "MasterDNS accepts multiple domains and client options");
        const auto sharedAdvanced = read(advanced.ExportToLink());
        check(sharedAdvanced && tunnel(sharedAdvanced)->ExportToJson() == advanced.ExportToJson(), "DNS sharing preserves resolvers and client options");
        const QByteArray nativeToml = R"(DOMAINS = [
            'a.example.com', # primary
            "b.example.com",
        ]
        ENCRYPTION_KEY = 'secret#key'
        MTU_TEST_TIMEOUT = 2.5
        PACKET_DUPLICATION_COUNT = 3
        BASE_ENCODE_DATA = false
        SOCKS5_PASS = "local-secret"
        LOCAL_DNS_ENABLED = true
        )";
        const QByteArray nativeJson = R"({"DOMAINS":["a.example.com","b.example.com"],"ENCRYPTION_KEY":"secret#key",
            "MTU_TEST_TIMEOUT":2.5,"PACKET_DUPLICATION_COUNT":3,"BASE_ENCODE_DATA":false,
            "SOCKS5_PASS":"local-secret","LOCAL_DNS_ENABLED":true})";
        for (const auto &input : {nativeToml, nativeJson}) {
            const auto imported = parse(input);
            auto *out = imported.size() == 1 ? tunnel(imported.first()) : nullptr;
            const auto options = out ? out->data["options"].toObject() : QJsonObject{};
            check(out && out->data["mkey"].toString() == "secret#key" && options["MTU_TEST_TIMEOUT"].toDouble() == 2.5
                  && options["PACKET_DUPLICATION_COUNT"].toInt() == 3 && options["BASE_ENCODE_DATA"].isBool()
                  && !options.contains("SOCKS5_PASS") && !options.contains("LOCAL_DNS_ENABLED"), "MasterDNS native options keep their types without local credentials");
            const auto shared = out ? read(out->ExportToLink()) : nullptr;
            check(shared && tunnel(shared)->ExportToJson() == out->ExportToJson(), "MasterDNS native configuration survives sharing");
        }
        if (dnstt && tunnel(dnstt)->Prepare().isEmpty()) {
            const auto prepared = QJsonDocument::fromJson(tunnel(dnstt)->extraCoreConf.toUtf8()).object();
            check(prepared["backend"].toString() == "dnstt" && prepared["tunnel_backend"].toObject()["type"].toString() == "ssh"
                  && !prepared["socks_user"].toString().isEmpty() && tunnel(dnstt)->Build().object["network"].toString() == "tcp",
                  "DNS tunnel helper gets its transport, service and per-launch credentials");
        }
        const QByteArray s3 = R"({"log":{"loglevel":"info"},"inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
            "outbounds":[{"tag":"proxy","protocol":"fedarisha","settings":{"storage":{"type":"s3","bucket":"vlt-alpha","endpoint":"https://storage.example.ru","region":"ru-msk",
            "prefix":"fedarisha/4/","sessionsDir":"sessions","accessKey":"AK","secretKey":"SK"},"tuning":{"idleTimeoutSec":300,"pollIntervalMs":100,"writeIntervalMs":20,"maxFileSizeBytes":2097152}}},
            {"tag":"direct","protocol":"freedom","settings":{}}]})";
        const auto s3profiles = parse(s3);
        auto *bypass = s3profiles.size() == 1 ? dynamic_cast<Configs::s3bypass *>(s3profiles.first()->outbound.get()) : nullptr;
        check(bypass && s3profiles.first()->type == "s3bypass" && bypass->storage["bucket"].toString() == "vlt-alpha" && bypass->tuning["pollIntervalMs"].toInt() == 100
              && bypass->DisplayAddress() == "storage.example.ru/vlt-alpha", "S3 Bypass Xray configuration of the original app");
        Configs::s3bypass empty;
        check(!empty.ParseFromJson(QJsonObject{{"type", "s3bypass"}}), "S3 Bypass without storage is rejected");
        // Files the original apps keep: MasterDnsVPN's client_config.toml and WhiteDNS's profile JSON.
        const auto toml = parse("# MasterDnsVPN client\nDOMAINS = [\"v.example.com\"]\nDATA_ENCRYPTION_METHOD = 3\nENCRYPTION_KEY = \"k3y-value\"\nPROTOCOL_TYPE = \"SOCKS5\"\nLISTEN_PORT = 18000\n");
        check(toml.size() == 1 && toml.first()->type == "masterdns" && tunnel(toml.first())->data["mkey"].toString() == "k3y-value"
              && tunnel(toml.first())->data["encryption"].toInt() == 3 && tunnel(toml.first())->data["domain"].toString() == "v.example.com", "MasterDnsVPN client_config.toml file");
        const auto whiteFile = parse(white);
        check(whiteFile.size() == 1 && whiteFile.first()->type == "masterdns" && tunnel(whiteFile.first())->name == "Iran", "WhiteDNS profile file");
        // The same profile under the stormdns://, cottendns:// and soar:// schemes picks its engine.
        const auto b64 = [](const QByteArray &json) { return QString::fromLatin1(json.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)); };
        const auto storm = read("stormdns://" + b64(white));
        check(storm && storm->type == "masterdns" && tunnel(storm)->data["mkey"].toString() == "k3y", "StormDNS link runs on the MasterDNS client");
        const auto cotten = read("cottendns://" + b64(white));
        check(cotten && cotten->type == "cottendns" && tunnel(cotten)->data["encryption"].toInt() == 2, "CottenDNS link");
        const auto cottenAgain = cotten ? read(tunnel(cotten)->ExportToLink()) : nullptr;
        check(cottenAgain && cottenAgain->type == "cottendns" && tunnel(cottenAgain)->ExportToJson() == tunnel(cotten)->ExportToJson(), "CottenDNS link reads back");
        // The qWDTT profile API's signed form, as the server's authenticateProfileRequest checks it.
        const auto proof = Configs::qwdtt::ProfileProof("unbind", "pass", "dev", "n1");
        check(proof.queryItemValue("key_id") == "6a04f6c1b45b1aeb0aac823892ffe31c5624590bd115878d13ee2dbc4291347c"
              && proof.queryItemValue("proof") == "b0c8a42aa100c367ff315b9cef4cd4dfd4b6fa3ea3e845b5cb2c9e6b05117d89", "qWDTT device unbind is signed like the original app");
        // WhiteDNS's master-storm preset reaches the engine and the link keeps it.
        const QByteArray cottenLegacy = R"({"schema":"whitedns.profile","version":1,"profile":{"name":"Cotten","server":{"domain":"cot.example.com","encryption_key":"k3y","encryption_method":5},
            "cottenSettings":{"tunnelMode":"legacy","configPreset":"master-storm","transportMode":"preset","deliveryMode":"preset","qnameMode":"preset","ipMode":"preset"}}})";
        const auto legacy = read("cottendns://" + b64(cottenLegacy));
        check(legacy && tunnel(legacy)->data["cotten"].toObject()["configPreset"].toString() == "master-storm", "CottenDNS keeps WhiteDNS settings");
        const auto legacyAgain = legacy ? read(tunnel(legacy)->ExportToLink()) : nullptr;
        check(legacyAgain && tunnel(legacyAgain)->ExportToJson() == tunnel(legacy)->ExportToJson(), "CottenDNS settings survive the link");
        if (legacy && tunnel(legacy)->Prepare().isEmpty()) {
            const auto options = QJsonDocument::fromJson(tunnel(legacy)->extraCoreConf.toUtf8()).object()["options"].toObject();
            check(options["LEGACY_SESSION_ID"].toBool() && !options["DNS_EDNS_COOKIE"].toBool(true) && options["RESOLVER_TRANSPORT"].toString() == "udp"
                  && options["CONFIG_PRESET"].toString() == "default", "CottenDNS compatibility preset reaches the engine");
        }
        const QByteArray soarJson = R"({"schema":"whitedns.profile","version":1,"import_type":"soar","profile":{"name":"Soar IR","resolvers":["1.1.1.1"],
            "soarSettings":{"transport":"auto","discovery":true,"country":"IR"},"server":{"domain":"s.example.com","public_key":"JFHtVsmq5DauWWsc/PbXYS3xd5jCnstAPYEIEVKUC08="}}})";
        const auto soarProfile = read("soar://" + b64(soarJson));
        check(soarProfile && soarProfile->type == "soar" && tunnel(soarProfile)->data["pubkey"].toString().size() == 44
              && tunnel(soarProfile)->data["soar"].toObject()["country"].toString() == "IR", "Soar link");
        if (soarProfile && tunnel(soarProfile)->Prepare().isEmpty()) {
            const auto prepared = QJsonDocument::fromJson(tunnel(soarProfile)->extraCoreConf.toUtf8()).object();
            check(prepared["server_public_key"].toString() == tunnel(soarProfile)->data["pubkey"].toString(), "Soar helper gets the server key");
        }
        QByteArray unpaddedSoarJson = soarJson;
        unpaddedSoarJson.replace("VKUC08=", "VKUC08");
        const auto unpaddedSoar = read("soar://" + b64(unpaddedSoarJson));
        check(bool(unpaddedSoar), "Soar accepts a valid unpadded public key");
        if (unpaddedSoar && tunnel(unpaddedSoar)->Prepare().isEmpty()) {
            const auto prepared = QJsonDocument::fromJson(tunnel(unpaddedSoar)->extraCoreConf.toUtf8()).object();
            check(prepared["server_public_key"].toString() == "JFHtVsmq5DauWWsc/PbXYS3xd5jCnstAPYEIEVKUC08=", "Soar helper receives canonical base64");
        }
        QByteArray invalidSoarJson = soarJson;
        invalidSoarJson.replace("VKUC08=", "VKUC08=!");
        check(!read("soar://" + b64(invalidSoarJson)), "Soar rejects junk in its public key instead of passing it to Go");
        // openflux://import links of the wlruscfd/openflux-server fork run its own client.
        const QByteArray forkJson = R"({"name":"Board","mode":"key","control_url":"https://203.0.113.10","key_token":"key_example0000000000",)"
                                    R"("doc_url":"https://boards.yandex.ru/whiteboard/?hash=0123456789abcdef0123456789abcdef","transport":"boards","e2e_encryption":true})";
        const auto fork = read("openflux://import?data=" + b64(forkJson));
        auto *forkKey = fork ? dynamic_cast<Configs::openfluxkey *>(fork->outbound.get()) : nullptr;
        check(fork && fork->type == "openfluxkey" && forkKey && forkKey->data["transport"].toString() == "boards"
              && forkKey->data["doc_url"].toString() == "https://boards.yandex.ru/whiteboard/?hash=0123456789abcdef0123456789abcdef"
              && !forkKey->data.contains("e2e_encryption"), "OpenFlux Key link");
        const auto forkAgain = forkKey ? read(forkKey->ExportToLink()) : nullptr;
        check(forkAgain && forkAgain->outbound->ExportToJson() == fork->outbound->ExportToJson(), "OpenFlux Key link reads back");
        check(!read("openflux://import?data=" + b64(R"({"transport":"boards","doc_url":"http://boards.yandex.ru/x"})")), "OpenFlux Key needs an https document");
        // WARP AmneziaWG writes IPv4 and IPv6 as separate Address lines; both stay.
        const auto warp = read("[Interface]\nAddress = 172.16.0.2/32\nAddress = 2606:4700:110:827c:dcbb:200:a6e7:fbc4/128\n"
                               "PrivateKey = h+tGZJvVA5XBtvBeR9aMZ71ZuN8m6+CNawC+8KnVGbU=\nMTU = 1420\nJc = 4\nJmin = 40\nJmax = 70\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n"
                               "I1 = <b 0xc7000000010809a1ed4edbbe7615>\n\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\n"
                               "Endpoint = 8.6.112.9:500\nAllowedIPs = 0.0.0.0/0, ::/0\n");
        auto *warpWg = warp ? warp->Wireguard() : nullptr;
        check(warpWg && warpWg->address == QStringList{"172.16.0.2/32", "2606:4700:110:827c:dcbb:200:a6e7:fbc4/128"}
              && warpWg->i1 == "<b 0xc7000000010809a1ed4edbbe7615>" && warpWg->peer->port == 500, "WARP AmneziaWG conf keeps both addresses");
        // Phobos links: the client .conf, WireGuard behind wg-obfuscator or the SOCKS5 mode.
        const auto phobosWg = read("phobos://W0ludGVyZmFjZV0KUHJpdmF0ZUtleSA9IE1Ccm5ab1RkeVQvTFI0WHBCN3RFbFN4eVZUUWRYRncwdHZWSk9NU0wvR0k9CkFkZHJlc3MgPSAxMC44LjAuNC8zMiwgZmRjYzphZDk0OmJhY2Y6NjFhNDo6Y2FmZTo0LzEyOApNVFUgPSAxNDIwCkROUyA9IDguOC44LjgsIDIwMDE6NDg2MDo0ODYwOjo4ODg4CgpbUGVlcl0KUHVibGljS2V5ID0gZy9HNHkyWGtUWTVtUExNWVlYWENhcnZ5eFVTSFV6TTF2cElZUkh3d0ZUND0KUHJlc2hhcmVkS2V5ID0gbDVURldNM3RJUjBEazg3dVBFblZrcXFsNExta2NQb2VXbU9LWktmeWVmWT0KQWxsb3dlZElQcyA9IDAuMC4wLjAvMCwgOjovMApQZXJzaXN0ZW50S2VlcGFsaXZlID0gMApFbmRwb2ludCA9IDEyNy4wLjAuMToxMzI1NQoKW2luc3RhbmNlXQpzb3VyY2UtaWYgPSAxMjcuMC4wLjEKc291cmNlLWxwb3J0ID0gMTMyNTUKdGFyZ2V0ID0gMTMwLjQ5LjE4NS4xMzY6NTE4MjQKa2V5ID0gWFIwTkVmOE1oR0FHY0NwYwptYXNraW5nID0gU1RVTgp2ZXJib3NlID0gSU5GTwppZGxlLXRpbWVvdXQgPSAzMDAKbWF4LWR1bW15ID0gNDU#Mobil-phone");
        auto *wg = phobosWg ? phobosWg->Wireguard() : nullptr;
        check(wg && wg->peer->address == "130.49.185.136" && wg->peer->port == 51824 && wg->obfs_type == "wg-obfuscator" && wg->obfs_key == "XR0NEf8MhGAGcCpc"
              && wg->obfs_masking == "STUN" && wg->obfs_max_dummy == 45 && wg->name == "Mobil-phone", "Phobos WireGuard link");
        if (wg) {
            const auto built = wg->Build();
            check(built.error.isEmpty() && built.object["obfs"].toObject()["masking"].toString() == "stun", "Phobos WireGuard builds with the obfuscator");
            const auto again = read(wg->ExportToLink());
            check(again && again->Wireguard() && again->Wireguard()->ObfsToJson() == wg->ObfsToJson() && again->Wireguard()->peer->port == 51824, "Phobos WireGuard link reads back");
        }
        const auto phobosSocks = read("phobos://W2luc3RhbmNlXQptb2RlID0gc29ja3M1CnJvbGUgPSBjbGllbnQKc291cmNlLWlmID0gMTI3LjAuMC4xCnNvdXJjZS1scG9ydCA9IDEwODAKdGFyZ2V0ID0gdnBuLmV4YW1wbGUuY29tOjUxODI0CmtleSA9IFhSME5FZjhNaEdBR2NDcGMKbWFza2luZyA9IE1FRElBCnZlcmJvc2UgPSBlcnJvcgptZWRpYS1zc3JjID0gMzA1NDE5ODk2Cgpbc29ja3M1XQpsb2dpbiA9IEFiM0txCnBhc3N3b3JkID0gWng5TG0#Mobil-phone");
        auto *ps = phobosSocks ? phobosSocks->Socks() : nullptr;
        check(ps && ps->server == "vpn.example.com" && ps->server_port == 51824 && ps->username == "Ab3Kq" && ps->password == "Zx9Lm"
              && ps->phobos_masking == "MEDIA" && ps->phobos_media_ssrc == 305419896 && ps->Build().object["type"].toString() == "phobos", "Phobos SOCKS5 link");
    }
    if (!testProfiles.isEmpty()) {
        const auto &settings = Configs::dataManager->settingsRepo;
        check(!settings->block_quic && settings->block_quic_off_126_migrated, "QUIC is not blocked unless the user asks for it");
        settings->block_quic = true;
        const bool oldTun = settings->spmode_vpn;
        const bool oldIPv6 = settings->vpn_ipv6;
        const auto oldStack = settings->vpn_stack;
        settings->spmode_vpn = true;
        settings->vpn_ipv6 = true;
        for (const auto &stack : {QString(), QString("system"), QString("gvisor"), QString("mixed")}) {
            settings->vpn_stack = stack;
            const auto config = Configs::BuildSingBoxConfig(testProfiles.first());
            check(config->error.isEmpty(), "each explicit TUN stack builds");
            bool foundTun = false;
            for (const auto &inbound : config->coreConfig["inbounds"].toArray()) {
                const auto tun = inbound.toObject();
                if (tun["type"] != "tun") continue;
                foundTun = true;
                check(tun.contains("stack") == !stack.isEmpty() && tun["stack"].toString() == stack,
                      "Auto leaves the core default unchanged; explicit TUN stacks reach the core");
            }
            check(foundTun, "stack configuration contains a TUN inbound");
        }
        settings->vpn_stack = oldStack;
        const auto live = Configs::BuildSingBoxConfig(testProfiles.first());
        const auto oldDnsRules = settings->dns_rules;
        const auto oldDnsObject = settings->use_dns_object;
        const QString dnsRuleSetUrl = "https://example.org/dns-test.srs";
        settings->dns_rules = R"([{"enabled":true,"sites":["rule-set:https://example.org/dns-test.srs"],"server":"1.1.1.1","direct":false}])";
        settings->use_dns_object = false;
        const auto customDns = Configs::BuildSingBoxConfig(testProfiles.first());
        settings->dns_rules = oldDnsRules;
        settings->use_dns_object = oldDnsObject;
        QString ruleSetTag;
        for (const auto &value : customDns->coreConfig["route"].toObject()["rule_set"].toArray()) {
            const auto set = value.toObject();
            if (set["url"].toString() == dnsRuleSetUrl) ruleSetTag = set["tag"].toString();
        }
        bool customDnsMatched = false;
        for (const auto &value : customDns->coreConfig["dns"].toObject()["rules"].toArray()) {
            const auto rule = value.toObject();
            if (rule["rule_set"].toArray().contains(ruleSetTag) && rule["server"].toString().startsWith("dns-user"))
                customDnsMatched = true;
        }
        check(customDns->error.isEmpty() && !ruleSetTag.isEmpty() && customDnsMatched,
              "custom DNS rule set is registered and linked to its resolver");
        settings->spmode_vpn = oldTun;
        settings->vpn_ipv6 = oldIPv6;
        check(live->error.isEmpty(), "qWDTT live configuration builds");
        for (const auto &inbound : live->coreConfig["inbounds"].toArray()) {
            const auto tun = inbound.toObject();
            if (tun["type"] == "tun") check(tun["address"].toArray().size() == 1,
                "qWDTT TUN remains IPv4-only without changing saved IPv6 preferences");
        }
        const auto dnsRules = live->coreConfig["dns"].toObject()["rules"].toArray();
        const auto guard = dnsRules.isEmpty() ? QJsonObject{} : dnsRules.first().toObject();
        check(guard["query_type"].toArray() == QJsonArray{"AAAA"} && guard["action"] == "predefined",
              "qWDTT IPv4 bridge suppresses unusable IPv6 DNS answers");
        const QJsonObject quicReject{{"network", "udp"}, {"port", 443}, {"action", "reject"}, {"no_drop", true}};
        const auto rules = live->coreConfig["route"].toObject()["rules"].toArray();
        check(!rules.isEmpty() && rules.last().toObject() == quicReject, "QUIC reaching the proxy final is refused so browsers fall back to TCP");
        for (qsizetype i = 0; i + 1 < rules.size(); ++i) {
            const auto next = rules[i + 1].toObject();
            if (next["outbound"] == "direct")
                check(rules[i].toObject()["action"] != "reject" || rules[i].toObject()["type"] != "logical", "direct QUIC is not refused");
        }
        settings->block_quic = false;
        settings->spmode_vpn = true;
        const auto open = Configs::BuildSingBoxConfig(testProfiles.first());
        settings->spmode_vpn = oldTun;
        settings->block_quic = true;
        bool quicLeft = false;
        for (const auto &rule : open->coreConfig["route"].toObject()["rules"].toArray())
            quicLeft |= rule.toObject() == quicReject || rule.toObject()["type"] == "logical";
        check(!quicLeft, "QUIC blocking can be switched off");
    }
    EditQWDTT editor;
    auto *workers = editor.findChild<QSlider *>("qwdttWorkers");
    check(workers != nullptr, "worker slider exists");
    const int maximum = Configs::qwdtt::MaxWorkers(Configs::qwdtt::MaxHashes);
    check(workers && workers->maximum() == maximum / 9 - 1,
          "worker choices use the full account range");
    if (workers) workers->setValue(workers->maximum());
    for (int i = 1; i <= Configs::qwdtt::MaxHashes; ++i) {
        auto *field = editor.findChild<QLineEdit *>(QString("qwdttHash%1").arg(i));
        check(!field || !field->isVisibleTo(&editor), "manual hashes are not offered");
        if (field) field->setText(QString("legacy%1").arg(i));
        check(workers && workers->value() == workers->maximum(), "legacy hashes do not change worker selection");
    }
    for (const auto &body : {android, android.toBase64(), QByteArray("`") + android + "`", QByteArray("QWDTT://CONFIG") + android.mid(14)}) {
        const auto profiles = parse(body);
        check(profiles.size() == 1, "Android share link");
        if (profiles.size() != 1) continue;
        const auto *profile = dynamic_cast<Configs::qwdtt *>(profiles.first()->outbound.get());
        check(profile != nullptr, "profile factory");
        if (!profile) continue;
        check(profile->name == "Main (demo)" && profile->password == "a+b &%", "form encoding");
        check(profile->mode == "wg" && profile->hashes.size() == 2, "WG default and hashes");
        const auto roundTrip = parse(profiles.first()->outbound->ExportToLink().toUtf8());
        check(roundTrip.size() == 1 && roundTrip.first()->outbound->ExportIdentity() == profiles.first()->outbound->ExportIdentity(), "share link round trip");
    }
    const QByteArray excessHashes = "qwdtt://config?name=qWDTT&peer=203.0.113.20%3A56000&hashes=hash1%2Chash2%2Chash3%2Chash4%2Chash5&workers=16&port=9000&pass=test-password";
    const QByteArray excessJson = R"({"profiles":[{"name":"qWDTT","peer":"203.0.113.20:56000","hashes":["hash1","hash2","hash3","hash4","hash5"],"workers":16,"pass":"test-password"}]})";
    for (const auto &body : {excessHashes, excessHashes.toBase64(), excessJson, excessJson.toBase64()}) {
        const auto profiles = parse(body);
        check(profiles.size() == 1, "import five hashes and non-group workers");
        if (profiles.size() != 1) continue;
        const auto *profile = dynamic_cast<Configs::qwdtt *>(profiles.first()->outbound.get());
        check(profile && profile->hashes == QStringList{"hash1", "hash2", "hash3", "hash4", "hash5"}, "all five hashes in order within the six-hash limit");
        check(profile && profile->workers == 9 && profile->mode == "wg", "normalize worker count and keep the WG default");
        const auto roundTrip = parse(profiles.first()->outbound->ExportToLink().toUtf8());
        check(roundTrip.size() == 1 && roundTrip.first()->outbound->ExportIdentity() == profiles.first()->outbound->ExportIdentity(), "normalized import round trip");
    }
    const QByteArray subscription = R"({"subscriptionName":"Demo","profiles":[{"name":"First","peer":"203.0.113.10","pass":"password","hashes":"hash1"},{"name":"Second","peer":"203.0.113.11:56000","password":"password","vkHashes":"hash2","mode":"wg"}]})";
    for (const auto &body : {subscription, subscription.toBase64()}) {
        const auto profiles = parse(body);
        check(profiles.size() == 2, "Android subscription");
        if (profiles.size() != 2) continue;
        check(profiles.first()->outbound->DisplayType() == "qWDTT (WG)" && profiles.last()->outbound->DisplayType() == "qWDTT (WG)", "subscription modes and ordering");
    }
    check(parse(android + "\n" + android).size() == 2, "text subscription");
    {
        // The shape a TURN+ subscription serves (application/json): its profiles are qWDTT servers.
        const QByteArray turnPlus = R"({"subscriptionName":"TURNPLUS+","description":"forever","trafficUsedMb":0.0,"trafficLimitMb":0.0,"updatedAt":"2026-11-12","version":1,"profiles":[{"name":"Sweden #1","peer":"203.0.113.20:56000","password":"q_test","hashes":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","workersPerHash":16,"listenPort":9000},{"name":"Germany #1","peer":"203.0.113.21:56000","password":"q_test","hashes":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","workersPerHash":16,"listenPort":9000}]})";
        const auto profiles = parse(turnPlus);
        auto *first = profiles.isEmpty() ? nullptr : dynamic_cast<Configs::qwdtt *>(profiles.first()->outbound.get());
        check(profiles.size() == 2 && first && first->name == "Sweden #1" && first->server == "203.0.113.20" && first->server_port == 56000 &&
                  first->hashes == QStringList{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, "TURN+ subscription imports qWDTT profiles");
    }
    check(parse("qwdtt://config?peer=203.0.113.10%3Ainvalid&pass=test").isEmpty(), "invalid server port");
    {
        auto *settings = Configs::dataManager->settingsRepo.get();
        settings->qwdtt_hash_source = "manual"; settings->vk_relay_linked = false;
        EditQWDTT editor;
        auto *source = editor.findChild<QComboBox *>("qwdttHashSource");
        check(!source || source->isHidden(), "legacy hash selector is hidden");
        bool teams = false;
        for (auto *combo : editor.findChildren<QComboBox *>())
            if (combo->findData(QStringLiteral("teams")) >= 0)
                teams = combo->currentData() != "teams" && !combo->isHidden();
        check(teams, "VK Teams is available by explicit choice only");
        Configs::qwdtt automatic;
        check(automatic.ParseFromLink("qwdtt://config?peer=203.0.113.10:56000&pass=test&hash_source=auto&auto_hash_count=4&workers=108"), "automatic hash profile import");
        check(automatic.hashSource == "auto" && automatic.autoHashCount == 4 && automatic.workers == 108, "automatic hash count controls workers");
        Configs::qwdtt roundTrip;
        check(roundTrip.ParseFromLink(automatic.ExportToLink()) && roundTrip.ExportIdentity() == automatic.ExportIdentity(), "automatic profile round trip");
        settings->vk_relay_linked = true; settings->qwdtt_hash_source = "auto";
        auto profile = Configs::ProfilesRepo::NewProfile("qwdtt");
        check(dynamic_cast<Configs::qwdtt *>(profile->outbound.get())->hashSource == "auto", "new qWDTT inherits selected default");
        Configs::qwdtt deployed;
        check(deployed.ParseFromLink("qwdtt://config?peer=203.0.113.10:56000&pass=test&device_id=deployment"), "deployment profile imports without manual hashes");
        {
            Configs::qwdtt own, foreign, received;
            check(own.ParseFromLink("qwdtt://config?peer=203.0.113.10:56000&pass=test") && own.deviceID == Configs::RelayDeviceID(), "a qWDTT link without an id takes this device's one");
            check(!own.ExportToLink().contains("device_id") && own.ExportToJson()["device_id"].toString() == own.deviceID, "the own device id stays out of a shared qWDTT link");
            const auto shared = [](Configs::qwdtt &profile) {
                return QByteArray::fromBase64(profile.ExportJsonLink().mid(QStringLiteral("rawline://add/").size()).toLatin1(), QByteArray::Base64UrlEncoding);
            };
            check(!shared(own).contains("device_id") && shared(deployed).contains("deployment"), "a rawline:// link carries only another device's id");
            check(foreign.ParseFromLink(deployed.ExportToLink()) && foreign.deviceID == "deployment", "a server bound to another id keeps it in the link");
            check(received.ParseFromLink(own.ExportToLink()) && received.password == "test", "a qWDTT link without an id imports");
        }
        check(deployed.hashSource == "auto" && deployed.hashes.isEmpty(), "deployment profile inherits shared automatic hashes without persisting account calls");
        // MRTT 1.3 links (LegacyMrttLink of the app): an account-less link imports; TURN comes from the client's account or the server.
        const auto mrttPayload = QStringLiteral("connect?v=2&name=Home&host=203.0.113.10&peer=56800&password=fixture&client=9000&workers=30");
        Configs::mrtt mrttClient;
        check(mrttClient.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload, true)) && mrttClient.server_port == 56800 && mrttClient.name == "Home"
              && mrttClient.provider == "vk" && mrttClient.workers == 30 && !mrttClient.HasServerBinding(),
              "an MRTT 1.3 link without server access imports as a client-account VK profile");
        const auto oldAuth = settings->relay_default_mrtt_auth;
        settings->relay_default_mrtt_auth = "teams";
        Configs::mrtt guestDefault;
        check(guestDefault.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload, true)) && guestDefault.provider == "teams",
              "MRTT Teams default is used for new links without a binding");
        settings->relay_default_mrtt_auth = oldAuth;
        {
            // mrttsub:// is a subscription: its address is the link itself, an update reads it again.
            const auto home = Configs::mrtt::SharePayload(mrttPayload, true);
            const auto away = Configs::mrtt::SharePayload(QString(mrttPayload).replace("203.0.113.10", "203.0.113.11"), true);
            const auto pack = [](const QString &name, const QStringList &links) {
                QJsonArray items;
                for (const auto &link : links) items << QJsonObject{{"name", "Node"}, {"link", link}};
                return Configs::mrtt::SharePayload(QString::fromUtf8(QJsonDocument(QJsonObject{{"v", 1}, {"name", name}, {"links", items}}).toJson(QJsonDocument::Compact)), true);
            };
            const auto sub = pack("Fixture", {home, away});
            check(Subscription::MrttSubscriptions("MRTT подписка:\n" + sub + "\n") == QStringList{sub}, "an MRTT subscription is found under its caption");
            check(Subscription::MrttSubscriptions(sub + "\n" + home).isEmpty(), "a list with other links stays a plain import");
            check(Subscription::MrttSubscriptionName(sub) == QStringLiteral("Fixture") && !Subscription::MrttSubscriptionName("mrttsub://broken"), "the MRTT subscription's own name");
            check(!Subscription::ShownSubscriptionUrl(sub).contains(sub.mid(12, 20)), "lists do not show the link's contents");
            auto group = Configs::GroupsRepo::NewGroup();
            group->name = QStringLiteral("MRTT fixture"); group->url = sub;
            auto *groups = Configs::dataManager->groupsRepo.get();
            check(groups->AddGroup(group), "MRTT subscription fixture saved");
            const auto refresh = [&] {
                QEventLoop loop;
                Subscription::UpdateOutcome result;
                QTimer watchdog;
                watchdog.setSingleShot(true);
                QObject::connect(&watchdog, &QTimer::timeout, [] { qFatal("MRTT subscription test timed out"); });
                watchdog.start(60000);
                Subscription::updater()->RefreshWithOutcome(group->id, Subscription::GroupUpdater::Surface::Log, [&](const auto &outcome) {
                    QMetaObject::invokeMethod(&loop, [&, outcome] { result = outcome; loop.quit(); }, Qt::QueuedConnection);
                });
                loop.exec();
                return result;
            };
            check(refresh().ok() && group->Profiles().size() == 2, "an MRTT subscription fills its group without the network");
            const auto kept = group->Profiles();
            check(refresh().ok() && group->Profiles() == kept, "updating it again keeps the same servers");
            group->url = pack("Fixture", {home});
            check(refresh().ok() && group->Profiles().size() == 1, "a new link replaces the servers");
            check(groups->DeleteGroup(group->id), "MRTT subscription fixture removed");
            const auto listed = QJsonDocument(QJsonObject{{"links", QJsonArray{home, QJsonObject{{"name", "x"}, {"link", away}}}}}).toJson();
            check(parse(listed).size() == 2, "a JSON list of links imports");
        }
        {
            // Import defaults per protocol: MAX for MRTT, every field only where the source names none, only while importing,
            // and never over the profile's own choice when its subscription updates.
            namespace RID = Configs::RelayImportDefaults;
            const auto savedDefaults = settings->relay_import_defaults;
            const auto savedMrttAuth = settings->relay_default_mrtt_auth, savedMrttTransport = settings->relay_default_mrtt_transport;
            const auto savedCsqttTransport = settings->relay_default_csqtt_transport, savedCsqttSrtp = settings->relay_default_csqtt_srtp;
            RID::Store("mrtt", {{"provider", "max"}, {"turn_transport", "tcp"}, {"srtp_mode", "dtls"}});
            Configs::mrtt maxDefault;
            check(maxDefault.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload, true)) && maxDefault.provider == "max" && maxDefault.turnTransport == "tcp",
                  "MRTT MAX default is used for new links without a binding");
            check(maxDefault.srtpMode == "auto", "import defaults stay out of profiles parsed outside an import");
            {
                RID::ImportScope importing;
                Configs::mrtt imported;
                check(imported.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload, true)) && imported.srtpMode == "dtls", "MRTT import takes the chosen SRTP mode");
            }
            RID::Store("csqtt", {{"turn_transport", "tcp_tls"}, {"obfs", "video"}, {"csqtt_version", "2.5.3"}});
            const QJsonObject bare{{"type", "csqtt"}, {"server", "203.0.113.5"}, {"server_port", 3478}, {"password", "fixture"}};
            {
                RID::ImportScope importing;
                Configs::csqtt imported, explicitChoice;
                check(imported.ParseFromJson(bare) && imported.turnTransport == "tcp_tls" && imported.obfs == "video" && imported.version == "2.5.3",
                      "CSQTT import takes TCP/TLS and the other chosen defaults");
                auto withChoice = bare;
                withChoice["turn_transport"] = "udp";
                check(explicitChoice.ParseFromJson(withChoice) && explicitChoice.turnTransport == "udp" && explicitChoice.obfs == "video",
                      "a value named by the source wins over the import default");
            }
            Configs::csqtt storedProfile;
            check(storedProfile.ParseFromJson(bare) && storedProfile.obfs == "unified" && storedProfile.version == "2.5.0",
                  "a stored profile is not changed by import defaults");
            auto previousProfile = bare;
            previousProfile["_type"] = "csqtt";
            previousProfile["turn_transport"] = "tcp_tls";
            previousProfile["obfs"] = "audio";
            auto incomingProfile = bare;
            incomingProfile["turn_transport"] = "tcp";
            incomingProfile["obfs"] = "video";
            const auto kept = Subscription::PreserveRelaySettings("csqtt", incomingProfile, {previousProfile});
            check(kept["turn_transport"] == "tcp_tls" && kept["obfs"] == "audio", "the profile's own choice survives a subscription update over import defaults");
            // FreeTurn and olcRTC: offered too, a link's own values win, and the bridge's own values are not written.
            RID::Store("freeturn", {{"prefer_teams", true}, {"relay_transport", "udp"}, {"threads", 24}, {"streams_per_cred", 12}, {"dns_mode", "doh"}});
            RID::Store("olcrtc", {{"dns", "1.1.1.1:53"}, {"vp8-fps", 45}, {"vp8-batch", 64}, {"fps", 30}, {"batch", 64}});
            {
                RID::ImportScope importing;
                Configs::freeturn turn;
                const auto payload = QJsonDocument(QJsonObject{{"v", 1}, {"peer", "192.0.2.1:56000"}, {"provider", "vk"}, {"dns", "plain"}}).toJson(QJsonDocument::Compact);
                check(turn.ParseFromLink("freeturn://" + QString::fromLatin1(payload.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)))
                      && turn.preferTeams && turn.relayTransport == "udp" && turn.threads == 24 && turn.streamsPerCred == 12 && turn.dnsMode == "plain",
                      "FreeTurn import takes the chosen defaults where its link names nothing");
                Configs::olcrtc room;
                check(room.ParseFromLink("olcrtc://vkteams?vp8channel@room#" + QString("ab").repeated(32)) && room.dns == "1.1.1.1:53"
                      && room.options["vp8-fps"].toString() == "45" && !room.options.contains("vp8-batch"), "olcRTC import takes the chosen DNS and VP8 rate");
                Configs::olcrtc named;
                check(named.ParseFromLink("olcrtc://vkteams?vp8channel<vp8-fps=25>@room#" + QString("ab").repeated(32)) && named.options["vp8-fps"].toString() == "25",
                      "an olcRTC link's own VP8 rate wins");
            }
            const QJsonObject oldTurn{{"_type", "freeturn"}, {"name", "N"}, {"server", "192.0.2.1"}, {"server_port", 56000}, {"threads", 24}, {"relay_transport", "udp"}};
            const auto keptTurn = Subscription::PreserveRelaySettings("freeturn", {{"name", "N"}, {"server", "192.0.2.9"}, {"server_port", 57000}, {"threads", 12}, {"relay_transport", "tcp"}}, {oldTurn});
            check(keptTurn["threads"] == 24 && keptTurn["relay_transport"] == "udp" && keptTurn["server"] == "192.0.2.9", "a FreeTurn update keeps the user's threads and transport, not the old server");
            // The links swg-panel writes: a 2.1 server names its generation, the newer keys mean CSQTT 2.6.
            for (const auto &[rest, version, teams] : {std::tuple{QString(), "", false}, std::tuple{QString("&mcrf_generation=1"), "2.1.9", false},
                                                       std::tuple{QString("&calls=server&teams=https%3A%2F%2Fteams.example%2Fa"), "2.6.0", true},
                                                       std::tuple{QString("&hashes=0123456789abcdef-hash1&calls=hashes&teams=x&prov=dion"), "2.6.0", false}}) {
                const auto text = "csqtt://connect?v=2&host=192.0.2.1&peer=46000&password=secret" + rest;
                for (const auto &form : {text, Configs::csqttSharePayload(text.mid(8), true)}) {
                    Configs::csqtt panel;
                    check(panel.ParseFromLink(form) && panel.version == version && panel.preferTeams == teams, "a swg-panel link chooses the client its server speaks");
                }
            }
            {
                // "Auto" servers: a fallback instead of the direct outbound, and one server per outbound when split.
                auto automatic = QJsonDocument::fromJson(R"({"remarks":"Auto","outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"proxy-1","protocol":"vless"},{"tag":"proxy-2","protocol":"trojan"}],
                    "routing":{"balancers":[{"tag":"best","selector":["proxy"],"strategy":{"type":"leastPing"}}],"rules":[{"type":"field","network":"tcp,udp","balancerTag":"best"}]}})").object();
                // Xray looks into a connection a second time only for its own rules by name, and leaves the address alone.
                for (const auto &[condition, looks] : {std::pair{"domain", true}, std::pair{"ip", false}}) {
                    const QJsonObject ruled{{"routing", QJsonObject{{"rules", QJsonArray{QJsonObject{{condition, QJsonArray{"x"}}}}}}}};
                    const auto sniffing = Configs::XrayBalancers::Sniffing(ruled, true);
                    check(sniffing["enabled"].toBool() == looks && sniffing["routeOnly"].toBool() && Configs::XrayBalancers::Sniffing(ruled, false)["enabled"].toBool(),
                          "a full Xray config looks into a connection again only for its own rules by name");
                }
                const auto servers = Configs::XrayBalancers::Split(automatic);
                check(servers.size() == 2 && servers[0].name.contains("proxy-1") && !servers[0].whole && servers[1].config["protocol"] == "trojan", "an Xray balancer splits into its servers");
                Configs::Custom shown;
                shown.type = Configs::Custom::CustomXrayFullConfig;
                shown.config = QString::fromUtf8(QJsonDocument(automatic).toJson());
                check(shown.DisplayType() == "Xray" && shown.DisplayAddress().endsWith(": 2"), "an auto-select is shown as one, not as its first server");
                Configs::XrayBalancers::Prepare(automatic);
                check(automatic.contains("observatory") && automatic["routing"].toObject()["balancers"].toArray().first().toObject()["fallbackTag"] == "proxy-1",
                      "a balancer without checks gets them and falls back to a server, not to the direct outbound");
            }
            settings->relay_import_defaults = savedDefaults;
            settings->relay_default_mrtt_auth = savedMrttAuth; settings->relay_default_mrtt_transport = savedMrttTransport;
            settings->relay_default_csqtt_transport = savedCsqttTransport; settings->relay_default_csqtt_srtp = savedCsqttSrtp;
            settings->Save();
        }
        const auto staleLink = Configs::mrtt::SharePayload(mrttPayload + "&future=%2B", true);
        const auto fixedLink = Configs::mrtt::WithPeerPort(staleLink, 43817);
        check(Configs::mrtt::SharePayload(fixedLink, false) ==
              QString(mrttPayload + "&future=%2B").replace("peer=56800", "peer=43817"),
              "MRTT deployment sharing updates only the peer port");
        Configs::mrtt mrttRound;
        check(mrttRound.ParseFromLink(mrttClient.ExportToLink()) && mrttRound.ExportIdentity() == mrttClient.ExportIdentity(), "MRTT 1.3 link round trip");
        // A link can name VK Teams, whatever the import defaults say, and sharing keeps it.
        Configs::mrtt mrttTeams, mrttTeamsRound;
        check(mrttTeams.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload + "&sa=%7B%22prov%22%3A%22teams%22%7D", true)) && mrttTeams.provider == "teams"
              && mrttTeams.serverAccess.isEmpty() && mrttTeams.ExportIdentity() == mrttClient.ExportIdentity(), "an MRTT link can name VK Teams");
        check(mrttTeamsRound.ParseFromLink(mrttTeams.ExportToLink()) && mrttTeamsRound.provider == "teams"
              && mrttTeamsRound.ExportIdentity() == mrttTeams.ExportIdentity(), "a shared MRTT link keeps VK Teams");
        Configs::mrtt mrttPlus;
        check(mrttPlus.ParseFromLink(Configs::mrtt::SharePayload(QString(mrttPayload).replace("name=Home", "name=My+Home"), true)) && mrttPlus.name == "My Home",
              "a space written as + by the app's URLEncoder is read back as a space");
        Configs::mrtt mrttLegacy;
        check(mrttLegacy.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload + "&hashes=fixture_hash_123456789&transport=vk", true)) && mrttLegacy.provider == "vk",
              "an older MRTT link with hashes still imports; MRTT 1.3 works through an account");
        const auto pin = QStringLiteral("sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=");
        const auto access = QJsonDocument(QJsonObject{{"pin", pin}, {"prov", "max"}, {"dns", "t.example.ru"}, {"dk", "fixture-dns-key-0123456789"}}).toJson(QJsonDocument::Compact);
        Configs::mrtt mrttServer;
        check(mrttServer.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload + "&sa=" + QString::fromLatin1(QUrl::toPercentEncoding(QString::fromUtf8(access))), true))
              && mrttServer.provider == "max" && mrttServer.HasServerBinding(), "a link with MDTT server access defaults to the server's MAX account");
        QString bindingError;
        Configs::mrtt httpsServer;
        const auto missingDns = QJsonDocument(QJsonObject{{"pin", pin}, {"prov", "vk"}, {"server_selected", true}}).toJson(QJsonDocument::Compact);
        check(httpsServer.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload + "&sa=" + QString::fromLatin1(QUrl::toPercentEncoding(QString::fromUtf8(missingDns))), true))
              && httpsServer.useServer && httpsServer.HasServerBinding(), "MRTT panel account must not prompt for personal credentials");
        const auto directGrant = httpsServer.ServerBinding("vk", &bindingError);
        check(bindingError.isEmpty() && directGrant["pin"].toString() == pin && directGrant["dns"].toString().isEmpty()
              && directGrant["url"] == "https://203.0.113.10:56002/api/turn-binding",
              "MRTT without MDTT uses pinned HTTPS");
        httpsServer.serverAccess = QString::fromUtf8(QJsonDocument(QJsonObject{{"pin", pin}, {"dns", "t.example.ru"}, {"server_selected", true}}).toJson(QJsonDocument::Compact));
        check(httpsServer.ServerBinding("vk", &bindingError).isEmpty() && !bindingError.isEmpty(),
              "MRTT partial MDTT settings must not silently switch to HTTPS");
        bindingError.clear();
        mrttServer.useServer = false;
        Configs::mrtt mrttPersonal;
        check(mrttPersonal.ParseFromLink(mrttServer.ExportToLink()) && !mrttPersonal.useServer && mrttPersonal.provider == "max",
              "MRTT v2 preserves personal MAX mode even when MDTT is available");
        mrttServer.useServer = true;
        const auto derived = mrttServer.ServerBinding("vk", &bindingError);
        check(bindingError.isEmpty() && derived["grant"] == "1v4nrvxJQeuezhqNmAuYaoIdvTHu_BowPNYBDBp7C70" && derived["url"] == "https://203.0.113.10:56002/api/turn-binding"
              && derived["dns"] == "t.example.ru" && derived["pin"] == pin, "the server binding grant is the app's bindingKey of the config password");
        Configs::mrtt mrttNoPin;
        const auto noPin = QJsonDocument(QJsonObject{{"dns", "t.example.ru"}, {"dk", "fixture-dns-key-0123456789"}}).toJson(QJsonDocument::Compact);
        bindingError.clear();
        check(mrttNoPin.ParseFromLink(Configs::mrtt::SharePayload(mrttPayload + "&sa=" + QString::fromLatin1(QUrl::toPercentEncoding(QString::fromUtf8(noPin))), true))
              && mrttNoPin.ServerBinding("vk", &bindingError).isEmpty() && !bindingError.isEmpty(), "server access without the certificate pin is refused");
        const auto grant = QJsonObject{{"provider", "vk"}, {"peer", "203.0.113.10:56800"}, {"url", "https://203.0.113.10:56002/api/turn-binding"},
                                       {"grant", derived["grant"]}, {"workers", 40}, {"pin", pin}, {"dns", "t.example.ru"}, {"dk", "fixture-dns-key-0123456789"}};
        const auto v3 = QJsonDocument(QJsonObject{{"selected", "vk"}, {"bindings", QJsonArray{grant}}, {"server_selected", true}}).toJson(QJsonDocument::Compact);
        Configs::mrtt mrttV3;
        check(mrttV3.ParseFromLink(Configs::mrtt::SharePayload(QString(mrttPayload).replace("v=2", "v=3") + "&binding=" + QString::fromLatin1(QUrl::toPercentEncoding(QString::fromUtf8(v3))), true))
              && mrttV3.provider == "vk" && mrttV3.HasServerBinding() && mrttV3.ServerBinding("vk", &bindingError)["workers"] == 40,
              "a v3 link keeps the server binding it carries");
        mrttV3.useServer = false;
        Configs::mrtt ownV3;
        check(ownV3.ParseFromLink(mrttV3.ExportToLink()) && !ownV3.useServer && ownV3.HasServerBinding(),
              "MRTT v3 keeps personal account selection without dropping server credentials");
        const auto previousAccounts = Configs::dataManager->settingsRepo->vk_account_selection;
        RelaySetProfileAccount("mrtt", "test.invalid", 46000, "account1", "first");
        RelaySetProfileAccount("mrtt", "test.invalid", 46000, "max2", "second");
        check(RelayProfileAccount("mrtt", "test.invalid", 46000, "first") == "account1" &&
              RelayProfileAccount("mrtt", "test.invalid", 46000, "second") == "max2", "MRTT account selection is per profile");
        Configs::dataManager->settingsRepo->vk_account_selection = previousAccounts;
        Configs::mrtt mrttWrongPeer;
        check(!mrttWrongPeer.ParseFromLink(Configs::mrtt::SharePayload(QString(mrttPayload).replace("v=2", "v=3").replace("peer=56800", "peer=56801") + "&binding=" + QString::fromLatin1(QUrl::toPercentEncoding(QString::fromUtf8(v3))), true)),
              "a v3 link whose binding names another peer is refused");
        Configs::dataManager->profilesRepo->AddProfile(profile, fixtureGroups.first());
        auto plusProfile = Configs::ProfilesRepo::NewProfile("wdttplus");
        auto csProfile = Configs::ProfilesRepo::NewProfile("csqtt");
        auto ownTokenProfile = Configs::ProfilesRepo::NewProfile("csqtt");
        auto *plus = dynamic_cast<Configs::wdttplus *>(plusProfile->outbound.get());
        auto *cs = dynamic_cast<Configs::csqtt *>(csProfile->outbound.get());
        auto *ownToken = dynamic_cast<Configs::csqtt *>(ownTokenProfile->outbound.get());
        plus->hashSource = "auto";
        cs->hashSource = "auto_js"; cs->vkAnonPath = "auto_js";
        ownToken->hashSource = "auto_js"; ownToken->vkAccessToken = "profile-token";
        for (auto item : {plusProfile, csProfile, ownTokenProfile}) Configs::dataManager->profilesRepo->AddProfile(item, fixtureGroups.first());
        check(ResetQWDTTHashSources(), "unlink saves reset hash sources");
        check(dynamic_cast<Configs::qwdtt *>(profile->outbound.get())->hashSource == "manual", "unlink resets existing automatic profile");
        check(plus->hashSource == "manual" && cs->hashSource == "manual" && cs->vkAnonPath == "vkcalls", "unlink resets all shared relay modes even in incomplete editable profiles");
        check(ownToken->hashSource == "auto_js" && ownToken->vkAccessToken == "profile-token", "unlink preserves a profile's own JS token");
        check(settings->qwdtt_hash_source == "manual" && !settings->vk_relay_linked, "unlink resets global default");
    }
    check(ReleaseVersion::IsNewer("1.0-beta.2", "1.0-beta.1"), "next beta update");
    check(ReleaseVersion::IsNewer("1.0", "1.0-beta.3"), "beta to stable update");
    check(!ReleaseVersion::IsNewer("1.0-beta.4", "1.0"), "stable cannot downgrade to beta");
    check(!ReleaseVersion::IsNewer("1.0-beta.1", "1.0.0-beta.1"), "optional patch equivalence");
    check(ReleaseVersion::IsNewer("1.1-beta.1", "1.0"), "next minor beta");
    check(!ReleaseVersion::IsNewer("invalid", "1.0"), "invalid update version");
    check(ReleaseVersion::FromAsset("Rawline-1.0-beta.2-windows-amd64.zip") == "1.0-beta.2", "beta asset version");
    check(ReleaseVersion::FromAsset("Rawline-1.0-linux-amd64.tar.gz") == "1.0", "stable asset version");
    {
        auto *settings = Configs::dataManager->settingsRepo.get();
        auto &db = Configs::dataManager->getDatabase();
        settings->log_level = "debug";
        settings->url_test_timeout_ms = 12345;
        settings->Save();
        check(Configs::SettingsRepo(db).url_test_timeout_ms == 12345, "test defaults apply once and keep the user's choice");
        const auto device = settings->relay_device_id;
        const auto secret = settings->core_box_api_secret;
        const auto counts = [&db] {
            QMap<QString, qlonglong> result;
            auto tables = db.queryThrow("SELECT name FROM sqlite_master WHERE type='table' AND name <> 'settings'");
            while (tables->executeStep()) {
                const auto name = QString::fromStdString(tables->getColumn(0).getText());
                auto quoted = name; quoted.replace('"', "\"\"");
                auto count = db.queryThrow(("SELECT count(*) FROM \"" + quoted + "\"").toStdString());
                if (count->executeStep()) result[name] = count->getColumn(0).getInt64();
            }
            return result;
        };
        const auto before = counts();
        QTimer::singleShot(0, [] {
            if (auto *confirmation = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
                confirmation->done(QMessageBox::No);
        });
        check(!DialogBasicSettings::RestoreDefaultsWithConfirmation(nullptr), "cancel reset confirmation");
        check(!settings->noSave && settings->log_level == "debug" && counts() == before,
              "cancel reset leaves settings and data intact");
        check(settings->ResetToDefaults(), "reset application settings transaction");
        settings->Save(); // An exit-time save must not restore stale preferences.
        check(settings->noSave, "reset prevents stale shutdown save");
        check(before == counts(), "reset retains every non-settings table");
        Configs::SettingsRepo defaults(db);
        check(defaults.log_level == "info" && defaults.url_test_timeout_ms == 5000 && defaults.test_concurrent == 32 &&
              defaults.seasonal_decoration == "auto", "reset loads compiled defaults after restart");
        check(defaults.relay_device_id == device && defaults.core_box_api_secret == secret,
              "reset preserves bound device and API identity");
    }
    qInfo() << "qWDTT import and release version tests:" << failures << "failures";
    return failures == 0 ? 0 : 1;
}

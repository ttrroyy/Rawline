#include "include/global/RuText.h"
#include "include/configs/outbounds/freeturn.h"
#include "include/configs/RelayImportDefaults.h"
#include "include/global/Utils.hpp"
#include "include/ui/setting/dialog_vk_relay.h"
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QUrl>
#include <QUuid>
namespace Configs {
namespace {
constexpr auto scheme = "freeturn://";
// WireGuard goes over TURN: the original's constant, its server keeps the same value.
constexpr int wireGuardMtu = 1280;
QString hostPort(const QString &host, int port) { return (host.contains(':') ? "[" + host + "]" : host) + ":" + QString::number(port); }
}

QStringList freeturn::linkList() const {
    QStringList result;
    for (const auto &line : QString(links).replace(',', '\n').split('\n', Qt::SkipEmptyParts))
        if (!line.trimmed().isEmpty()) result << CallLink(line.trimmed());
    return result;
}

QString freeturn::Validate() const {
    const QUrl endpoint("udp://" + hostPort(server, server_port));
    if (server.isEmpty() || !endpoint.isValid() || endpoint.host().isEmpty() || server_port < 1 || server_port > 65535)
        return RuText("FreeTurn: укажите корректный адрес и порт сервера");
    if (provider != "vk" && provider != "direct") return RuText("FreeTurn: неизвестный источник потоков");
    if (relayTransport != "tcp" && relayTransport != "udp") return RuText("FreeTurn: неизвестный транспорт");
    if (tunnelMode != "udp" && tunnelMode != "tcp") return RuText("FreeTurn: неизвестный режим");
    if (!QStringList{"none", "rtpopus", "rtpopus2", "rtpopus3"}.contains(obfProfile)) return RuText("FreeTurn: неизвестный профиль обфускации");
    if (obfProfile != "none" && !QRegularExpression("^[0-9a-fA-F]{64}$").match(obfKey).hasMatch()) return RuText("FreeTurn: ключ обфускации — 64 HEX-символа");
    if (!QStringList{"auto", "plain", "doh"}.contains(dnsMode)) return RuText("FreeTurn: неизвестный режим DNS");
    if (threads < 0 || threads > 256 || streamsPerCred < 0 || streamsPerCred > 256 || obfTiming < 0) return RuText("FreeTurn: проверьте число потоков");
    return {};
}

freeturn::freeturn() {
    server_port = 56000; socksPort = 0;
    // A profile created by hand takes the chosen sign-in, as the other relay protocols do.
    preferTeams = dataManager && RelayImportDefaults::Flag("freeturn", "prefer_teams");
    preferMax = dataManager && RelayImportDefaults::Max("freeturn");
}

bool freeturn::ParseFromJson(const QJsonObject &source) {
    if (source["type"] != "freeturn") return false;
    const auto o = RelayImportDefaults::Apply("freeturn", source);
    outbound::ParseFromJson(o);
    name = o["name"].toString(o["tag"].toString());
    server = o["server"].toString().trimmed();
    server_port = o["server_port"].toInt(56000);
    provider = o["provider"].toString("vk");
    links = o["links"].toString().trimmed();
    // Manual unless chosen otherwise, as for the other relay protocols.
    hashSource = o["hash_source"].toString("manual");
    preferTeams = o["prefer_teams"].toBool();
    preferMax = RelayImportDefaults::WantsMax(o);
    turnSource = o["turn_source"].toString();
    threads = o["threads"].toInt(12);
    streamsPerCred = o["streams_per_cred"].toInt(12);
    relayTransport = o["relay_transport"].toString("tcp");
    tunnelMode = o["tunnel_mode"].toString("udp");
    bond = o["bond"].toBool();
    obfProfile = o["obf_profile"].toString("none");
    obfKey = o["obf_key"].toString().trimmed();
    obfTiming = o["obf_timing"].toInt();
    clientId = o["client_id"].toString().trimmed();
    dnsMode = o["dns_mode"].toString("auto");
    dnsServers = o["dns_servers"].toString().trimmed();
    manualCaptcha = o["manual_captcha"].toBool();
    turnHost = o["turn_host"].toString().trimmed();
    wgConfig = o["wg_config"].toString().trimmed();
    kcp = o["kcp"].toObject();
    return Validate().isEmpty();
}

// The original app's share link; the call link may be missing, it belongs to each client.
bool freeturn::ParseFromLink(const QString &link) {
    const auto text = link.trimmed();
    if (!text.startsWith(scheme, Qt::CaseInsensitive)) return false;
    const auto decoded = QByteArray::fromBase64Encoding(text.mid(QString(scheme).size()).toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    if (!decoded) return false;
    const auto payload = QJsonDocument::fromJson(*decoded).object();
    if (payload["v"].toInt() != 1) return false;
    const QUrl peer("udp://" + payload["peer"].toString());
    if (!peer.isValid() || peer.host().isEmpty()) return false;
    QJsonObject o{{"type", "freeturn"}, {"name", payload["name"]}, {"server", peer.host()}, {"server_port", peer.port(56000)},
        {"provider", payload["provider"].toString("vk")}, {"tunnel_mode", payload["mode"].toString("udp")},
        {"bond", payload["bond"]}, {"obf_profile", payload["obf"].toString("none")}, {"obf_key", payload["key"]}, {"obf_timing", payload["timing"]},
        {"client_id", payload["cid"]}, {"dns_servers", payload["dnss"]},
        {"manual_captcha", payload["mcap"]}, {"links", payload["vk"]}, {"wg_config", payload["wg"]}};
    // Left out rather than filled in: a default chosen in «Режимы по умолчанию» then applies.
    if (!payload["transport"].toString().isEmpty()) o["relay_transport"] = payload["transport"];
    if (!payload["dns"].toString().isEmpty()) o["dns_mode"] = payload["dns"];
    if (payload["n"].toInt()) o["threads"] = payload["n"];
    if (payload["spc"].toInt()) o["streams_per_cred"] = payload["spc"];
    if (payload.contains("kcp")) o["kcp"] = payload["kcp"];
    return ParseFromJson(o);
}

QJsonObject freeturn::ExportToJson() {
    QJsonObject o{{"type", "freeturn"}, {"name", name}, {"server", server}, {"server_port", server_port}, {"provider", provider}, {"hash_source", hashSource}, {"prefer_teams", preferTeams}, {"prefer_max", preferMax}, {"links", links},
        {"threads", threads}, {"streams_per_cred", streamsPerCred}, {"relay_transport", relayTransport}, {"tunnel_mode", tunnelMode}, {"bond", bond},
        {"obf_profile", obfProfile}, {"obf_key", obfKey}, {"obf_timing", obfTiming}, {"client_id", clientId}, {"dns_mode", dnsMode}, {"dns_servers", dnsServers},
        {"manual_captcha", manualCaptcha}, {"turn_host", turnHost}, {"wg_config", wgConfig}};
    if (!kcp.isEmpty()) o["kcp"] = kcp;
    if (!turnSource.isEmpty()) o["turn_source"] = turnSource;
    return o;
}

QJsonObject freeturn::ExportIdentity() { auto o = ExportToJson(); o.remove("name"); o.remove("client_id"); o.remove("prefer_teams"); o.remove("prefer_max"); o.remove("turn_source"); return o; }

QString freeturn::ExportToLink() {
    QJsonObject o{{"v", 1}, {"provider", provider}, {"peer", hostPort(server, server_port)}, {"transport", relayTransport}, {"mode", tunnelMode}};
    if (bond) o["bond"] = true;
    if (obfProfile != "none") { o["obf"] = obfProfile; o["key"] = obfKey; if (obfTiming) o["timing"] = obfTiming; }
    if (threads) o["n"] = threads;
    if (streamsPerCred) o["spc"] = streamsPerCred;
    if (!clientId.isEmpty()) o["cid"] = clientId;
    if (dnsMode != "auto") o["dns"] = dnsMode;
    if (!dnsServers.isEmpty()) o["dnss"] = dnsServers;
    if (manualCaptcha) o["mcap"] = true;
    if (!kcp.isEmpty()) o["kcp"] = kcp;
    if (!name.isEmpty()) o["name"] = name;
    if (!links.isEmpty()) o["vk"] = links;
    if (!wgConfig.isEmpty()) o["wg"] = wgConfig;
    return scheme + QString::fromLatin1(QJsonDocument(o).toJson(QJsonDocument::Compact).toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QString freeturn::Prepare() {
    if (const auto error = Validate(); !error.isEmpty()) return error;
    QStringList calls = linkList();
    // FreeTurn 5 joins VK calls only from a signed-in account; TURN of any other service comes from Rawline's helper.
    QString vkToken;
    QJsonObject source;
    if (provider != "direct") {
        QString error, accountCall;
        source = RelayTurnSource("freeturn", server, server_port, {}, RelayDefaultSource(preferTeams, preferMax), &error, calls.isEmpty() ? &accountCall : nullptr, turnSource);
        if (source["provider"] == "vk") vkToken = source["token"].toString();
        if (!accountCall.isEmpty()) calls << CallLink(accountCall);
        if (!error.isEmpty()) return "FreeTurn: " + error;
        if (source.isEmpty() || (source["provider"] == "vk" && vkToken.isEmpty())) return RuText("FreeTurn: войдите в аккаунт VK заново в лаборатории аккаунтов");
    }
    const bool teams = source["provider"] == "teams";
    const bool helper = !source.isEmpty() && source["provider"] != "vk";
    const bool tcp = tunnelMode == "tcp";
    // Without a built-in tunnel the relay is a plain forward for a VPN profile in the chain, as for the original's external client.
    const bool tunnel = !tcp && !wgConfig.isEmpty();
    if (tunnel && !wgConfig.contains("[Interface]", Qt::CaseInsensitive)) return RuText("FreeTurn: проверьте конфигурацию WireGuard или AmneziaWG");
    QString executable = "freeturn-client";
#ifdef Q_OS_WIN
    executable += ".exe";
#endif
    extraCorePath = QDir(QCoreApplication::applicationDirPath()).absoluteFilePath(executable);
    if (!QFileInfo(extraCorePath).isExecutable()) return RuText("FreeTurn: клиент не входит в эту сборку");
    if (socksPort == 0) {
        const auto ports = MkManyPorts(1);
        if (ports.isEmpty()) return RuText("FreeTurn: не удалось выбрать локальный порт");
        socksPort = ports.first();
    }
    const auto forward = MkManyPorts(1);
    if (forward.isEmpty()) return RuText("FreeTurn: не удалось выбрать локальный порт");
    bridgeAuth = QUuid::createUuid().toString(QUuid::WithoutBraces);
    QJsonArray linksArray, dnsArray;
    for (const auto &item : calls) linksArray.append(item);
    // The helper makes its own calls: the link only satisfies the relay's config check.
    if (linksArray.isEmpty()) linksArray.append(helper ? QStringLiteral("vkteams") : QString());
    for (const auto &item : dnsServers.split(',', Qt::SkipEmptyParts)) dnsArray.append(item.trimmed());
    const bool obf = obfProfile != "none";
    // config.ClientJSON of the core: its decoder refuses unknown fields.
    QJsonObject proxy{{"mode", tunnelMode}, {"listen", "127.0.0.1:" + QString::number(forward.first())}};
    if (tcp && bond) proxy["bond"] = true;
    QJsonObject core{{"peer", hostPort(server, server_port)}, {"clientId", clientId}, {"subUrl", ""}, {"provider", provider}, {"routes", false},
        {"turn", QJsonObject{{"n", provider == "direct" ? 1 : (threads > 0 ? threads : 12)}, {"transport", relayTransport}, {"host", turnHost}, {"port", ""}}},
        {"proxy", proxy},
        {"vk", QJsonObject{{"links", linksArray}, {"streamsPerCred", streamsPerCred > 0 ? streamsPerCred : 12}, {"platform", "desktop"}}},
        {"obf", QJsonObject{{"profile", obfProfile}, {"key", obf ? obfKey : QString()}, {"timingMs", obf ? obfTiming : 0}}},
        {"dns", QJsonObject{{"mode", dnsMode}, {"servers", dnsArray}}},
        {"log", QJsonObject{{"debug", false}}},
        {"tunnel", QJsonObject{{"mode", tunnel ? "awg" : "none"}, {"config", tunnel ? wgConfig : QString()}, {"mtu", wireGuardMtu}}}};
    if (tcp && !kcp.isEmpty()) core["kcp"] = kcp;
    const auto state = QDir(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation)).absoluteFilePath("freeturn");
    QDir().mkpath(state);
    QJsonObject config{{"core", core}, {"state_dir", state}, {"backend", "freeturn"}, {"peer", hostPort(server, server_port)},
        {"device_id", QString::fromLatin1(QCryptographicHash::hash((server + QChar(0) + clientId + QChar(0) + links).toUtf8(), QCryptographicHash::Sha256).toHex())},
        {"socks", "127.0.0.1:" + QString::number(socksPort)}, {"socks_user", bridgeAuth}, {"socks_pass", bridgeAuth}, {"vk_token", vkToken}, {"teams", teams}};
    if (helper && !teams) config["turn_account"] = source;
    extraCoreConf = QString::fromUtf8(QJsonDocument(config).toJson(QJsonDocument::Compact));
    extraCoreArgs = "--rawline-config %s"; noLogs = true;
    return {};
}

BuildResult freeturn::Build() {
    if (!socksPort || bridgeAuth.isEmpty()) return {{}, "FreeTurn bridge has not been prepared"};
    QJsonObject object{{"type", "socks"}, {"server", socksAddress}, {"server_port", socksPort}, {"version", "5"}, {"username", bridgeAuth}, {"password", bridgeAuth}};
    // TCP mode forwards streams to the server's backend: nothing else passes this hop.
    if (tunnelMode == "tcp") object["network"] = "tcp";
    return {object, ""};
}
}

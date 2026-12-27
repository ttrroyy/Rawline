#include "include/global/RuText.h"
#include "include/configs/outbounds/mrtt.h"
#include "include/configs/RelayImportDefaults.h"
#include "include/global/Configs.hpp"
#include "include/ui/setting/dialog_vk_relay.h"
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QProcess>
#include <QRegularExpression>
#include <QSysInfo>
#include <QTcpServer>
#include <QUdpSocket>
#include <QUrl>
#include <QUuid>

namespace Configs {
namespace {
const QString mrttScheme = "mrtt://";
QString endpoint(const QString &host, int port) { return (host.contains(':') ? "[" + host + "]" : host) + ":" + QString::number(port); }
QString helperPath(const QString &name) {
    QString file = name;
#ifdef Q_OS_WIN
    file += ".exe";
#endif
    return QDir(QCoreApplication::applicationDirPath()).absoluteFilePath(file);
}
// URLDecoder of the app: "+" is a space, as URLEncoder writes it.
QString queryDecode(const QString &value) { return QUrl::fromPercentEncoding(QString(value).replace('+', ' ').toUtf8()); }
// parseRawQuery of the original: a repeated key is refused, concatenated parameters of older panels are still read.
bool queryValues(QString query, QMap<QString, QString> &values) {
    query.replace("&amp;", "&");
    for (const auto &part : query.split(QRegularExpression("[&;]"), Qt::SkipEmptyParts)) {
        const int separator = part.indexOf('=');
        if (separator <= 0) continue;
        const auto key = queryDecode(part.left(separator));
        if (values.contains(key)) return false;
        values[key] = part.mid(separator + 1);
    }
    if (values.contains("v") && values.contains("host") && values.contains("peer")) return true;
    values.clear();
    static const QRegularExpression keys("(v|name|host|peer|password|client|workers|dk|sa|binding|hashes|token|max|jitsi|seats|transport)=", QRegularExpression::CaseInsensitiveOption);
    QList<QRegularExpressionMatch> found;
    for (auto matches = keys.globalMatch(query); matches.hasNext();) found.append(matches.next());
    for (int i = 0; i < found.size(); ++i) {
        const auto key = found[i].captured(1).toLower();
        if (values.contains(key)) return false;
        const int end = i + 1 < found.size() ? found[i + 1].capturedStart() : query.size();
        values[key] = query.mid(found[i].capturedEnd(), end - found[i].capturedEnd());
    }
    return values.contains("v") && values.contains("host") && values.contains("peer");
}
}

mrtt::mrtt() {
    server_port = 46000; socksPort = 0;
    if (dataManager) provider = RelayImportDefaults::Text("mrtt", "provider");
    if (dataManager) turnTransport = RelayImportDefaults::Text("mrtt", "turn_transport");
}
bool mrtt::ValidPassword(const QString &value) {
    return !value.trimmed().isEmpty() && value.toUtf8().size() <= 256 && !value.contains(QRegularExpression("[|\\x00-\\x1f\\x7f]"));
}
QString mrtt::SharePayload(const QString &value, bool encrypt) {
    if (value.isEmpty() || value.size() > 1 << 20) return {};
    QProcess process;
    process.start(helperPath("qwdtt"), {encrypt ? "-mrtt-share-encode" : "-mrtt-share-decode"});
    if (!process.waitForStarted(5000)) return {};
    process.write(value.toUtf8()); process.closeWriteChannel();
    if (!process.waitForFinished(5000) || process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) return {};
    return QString::fromUtf8(process.readAllStandardOutput());
}
QString mrtt::WithPeerPort(const QString &link, int port) {
    if (port < 1 || port > 65535 || !link.startsWith(mrttScheme, Qt::CaseInsensitive)) return link;
    auto payload = SharePayload(link, false);
    if (!payload.startsWith("connect?", Qt::CaseInsensitive)) return link;
    static const QRegularExpression peer("(?:^|&)peer=([0-9]+)(?=&|$)");
    auto matches = peer.globalMatch(payload.mid(8));
    if (!matches.hasNext()) return link;
    const auto match = matches.next();
    if (matches.hasNext() || match.captured(1).toInt() == port) return link;
    payload.replace(8 + match.capturedStart(1), match.capturedLength(1), QString::number(port));
    const auto corrected = SharePayload(payload, true);
    return corrected.isEmpty() ? link : corrected;
}
QString mrtt::BindingGrant(const QString &provider, const QString &password) {
    const auto digest = QCryptographicHash::hash("mrtt-turn-binding" + QByteArray(1, '\0') + provider.toUtf8() + QByteArray(1, '\0') + password.toUtf8(), QCryptographicHash::Sha256);
    return QString::fromLatin1(digest.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}
namespace {
QJsonObject jsonObject(const QString &text) { return text.size() > 8192 ? QJsonObject() : QJsonDocument::fromJson(text.toUtf8()).object(); }
const QRegularExpression dnsDomain("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$");
// TurnBindingConfig.parse of the app.
bool validGrant(const QJsonObject &b, const QString &peer) {
    const QUrl url(b["url"].toString());
    const auto pin = b["pin"].toString();
    const auto dns = b["dns"].toString();
    return (b["provider"] == "vk" || b["provider"] == "max") && b["peer"].toString() == peer && url.scheme() == "https" && !url.host().isEmpty()
        && url.userInfo().isEmpty() && url.path() == "/api/turn-binding" && !url.hasQuery() && !url.hasFragment()
        && QRegularExpression("^[A-Za-z0-9_-]{43}$").match(b["grant"].toString()).hasMatch()
        && (pin.isEmpty() || (pin.startsWith("sha256/") && QByteArray::fromBase64(pin.mid(7).toLatin1()).size() == 32))
        && (dns.isEmpty() || (dns.size() <= 120 && dnsDomain.match(dns).hasMatch() && QRegularExpression("^[A-Za-z0-9+/=_-]{16,128}$").match(b["dk"].toString()).hasMatch()))
        && b["workers"].toInt(20) >= 1 && b["workers"].toInt(20) <= 100;
}
// The grants of a v3 binding: {selected, bindings:[...]} or one grant.
QJsonArray bindingGrants(const QJsonObject &binding) {
    return binding.contains("bindings") ? binding["bindings"].toArray() : QJsonArray{binding};
}
}
bool mrtt::HasServerBinding() const {
    if (!binding.isEmpty()) return true;
    const auto access = jsonObject(serverAccess);
    return access["server_selected"].toBool() || (!access["dk"].toString().isEmpty() && !access["dns"].toString().isEmpty());
}
// TurnBindings.forProfile / derivedOptions of the app: the link's binding, else one derived from the config password.
QJsonObject mrtt::ServerBinding(const QString &wanted, QString *error) const {
    const auto peer = endpoint(server, server_port);
    QJsonObject grant;
    if (!binding.isEmpty()) {
        for (const auto &entry : bindingGrants(jsonObject(binding)))
            if (entry.toObject()["provider"] == wanted) grant = entry.toObject();
        if (grant.isEmpty()) { *error = RuText("В этом профиле нет серверного доступа %1.").arg(wanted.toUpper()); return {}; }
    } else {
        const auto access = jsonObject(serverAccess);
        const int apiPort = access["bp"].toInt(BindingPort);
        if (!access["pin"].toString().startsWith("sha256/")) { *error = RuText("В ссылке нет отпечатка сертификата сервера. Попросите у владельца сервера новую ссылку на конфиг."); return {}; }
        grant = {{"provider", wanted}, {"peer", peer}, {"url", QStringLiteral("https://%1/api/turn-binding").arg(endpoint(server, apiPort > 0 && apiPort <= 65535 ? apiPort : BindingPort))},
                 {"grant", BindingGrant(wanted, password)}, {"workers", MaxWorkers}, {"pin", access["pin"]}, {"dns", access["dns"]}, {"dk", access["dk"]}};
    }
    // Each check names its own cause, as on Android (Mrtt.kt): a broken pin or MDTT field is not another address.
    if (grant["peer"].toString() != peer) { *error = RuText("У привязки другой адрес или порт подключения."); return {}; }
    if (grant["dns"].toString().isEmpty() != grant["dk"].toString().isEmpty()) { *error = RuText("Неполные параметры MDTT. Обновите ссылку профиля."); return {}; }
    if (grant["pin"].toString().isEmpty()) { *error = RuText("В ссылке нет отпечатка сертификата сервера. Обновите ссылку профиля."); return {}; }
    if (!validGrant(grant, peer)) { *error = RuText("Некорректные данные серверной привязки. Обновите ссылку профиля."); return {}; }
    return grant;
}
QString mrtt::DisplayType() {
    return QStringLiteral("MRTT (%1)").arg(provider == "max" ? "MAX" : provider == "teams" ? "VK Teams" : "VK");
}
bool mrtt::ParseFromJson(const QJsonObject &source) {
    const auto object = RelayImportDefaults::Apply("mrtt", source);
    if (object["type"].toString() != "mrtt") return false;
    outbound::ParseFromJson(object);
    password = object["password"].toString();
    // Profiles of earlier versions name the provider "transport"; Jitsi is not MRTT 1.3's.
    provider = object["provider"].toString(object["transport"].toString() == "max" ? "max" : "vk");
    turnSource = object["turn_source"].toString();
    serverAccess = object["server_access"].toString();
    binding = object["binding"].toString();
    useServer = object["use_server"].toBool(jsonObject(binding.isEmpty() ? serverAccess : binding)["server_selected"].toBool(true));
    workers = qBound(1, object["workers"].toInt(DefaultWorkers), int(MaxWorkers));
    clientPort = object["client_port"].toInt(9000);
    diagKey = object["diag_key"].toString();
    turnTransport = object["turn_transport"].toString(turnTransport) == "udp" ? "udp" : "tcp";
    srtpMode = object["srtp_mode"].toString("auto");
    customTurnIps = object["custom_turn_ips"].toString();
    const auto access = jsonObject(serverAccess);
    if (!serverAccess.isEmpty() && access.isEmpty()) serverAccess.clear();
    return !server.isEmpty() && server_port > 0 && server_port <= 65535 && (provider == "vk" || provider == "max" || provider == "teams")
        && password.size() <= 256 && !password.contains(QRegularExpression("[|\\x00-\\x1f\\x7f]"))
        && (srtpMode == "auto" || srtpMode == "wrap" || srtpMode == "dtls") && clientPort >= 1 && clientPort <= 65535
        && diagKey.size() <= 512 && serverAccess.size() <= 2048 && binding.size() <= 8192;
}
// LegacyMrttLink.importProfile of the app; older links' hashes, tokens and rooms are not MRTT 1.3's and are left out.
bool mrtt::ParseFromLink(const QString &link) {
    const auto trimmed = link.trimmed();
    if (!trimmed.startsWith(mrttScheme, Qt::CaseInsensitive) || trimmed.size() > 1 << 16) return false;
    const auto plain = SharePayload(trimmed, false);
    if (plain.isEmpty() || plain.contains("://") || (!plain.contains("host=") && !plain.contains("connect?"))) return false;
    QMap<QString, QString> values;
    if (!queryValues(plain.startsWith("connect?", Qt::CaseInsensitive) ? plain.mid(8) : plain, values)) return false;
    const auto value = [&values](const QString &key) { return queryDecode(values.value(key)); };
    const auto version = value("v");
    if (version != "2" && version != "3") return false;
    auto host = value("host");
    if (host.startsWith('[') && host.endsWith(']')) host = host.mid(1, host.size() - 2);
    bool ok = false;
    const int port = value("peer").toInt(&ok);
    if (host.isEmpty() || host == "0.0.0.0" || host == "127.0.0.1" || host == "::1" || host.compare("localhost", Qt::CaseInsensitive) == 0 || host.contains(QRegularExpression("[\\s/@?#]"))) return false;
    if (!ok || port < 1 || port > 65535) return false;
    const auto secret = value("password");
    if (secret.size() > 256 || secret.contains(QRegularExpression("[|\\x00-\\x1f\\x7f]"))) return false;
    QJsonObject object{{"type", "mrtt"}, {"tag", value("name").trimmed().left(100).isEmpty() ? "MRTT " + host : value("name").trimmed().left(100)},
                       {"server", host}, {"server_port", port}, {"password", secret}};
    auto access = value("sa").left(2048);
    // "prov":"teams" is Rawline's own: the profile works through VK Teams. MRTT's app skips it, and it is not kept in the
    // server access, where only the server's own accounts are named.
    const bool teams = jsonObject(access)["prov"].toString() == "teams";
    if (teams) {
        auto rest = jsonObject(access);
        rest.remove("prov");
        access = rest.isEmpty() ? QString() : QString::fromUtf8(QJsonDocument(rest).toJson(QJsonDocument::Compact));
    }
    if (!jsonObject(access).isEmpty()) object["server_access"] = access;
    if (version == "3") {
        const auto text = value("binding");
        const auto parsed = jsonObject(text);
        const auto selected = parsed.contains("bindings") ? parsed["selected"].toString() : parsed["provider"].toString();
        bool active = false;
        for (const auto &entry : bindingGrants(parsed))
            if (entry.toObject()["provider"] == selected) active = validGrant(entry.toObject(), endpoint(host, port));
        if (secret.trimmed().isEmpty() || !active) return false;
        object["binding"] = text;
        object["provider"] = selected;
    } else {
        const auto prov = jsonObject(access)["prov"].toString();
        if (jsonObject(access)["server_selected"].isBool()) object["use_server"] = jsonObject(access)["server_selected"];
        object["provider"] = prov == "max" || prov == "vk" ? prov : values.contains("max") || value("transport") == "max" ? "max" : "vk";
    }
    // A link that names no service and carries no binding takes the chosen one (VK, MAX or VK Teams).
    if (dataManager && object["provider"] == "vk" && !values.contains("max") &&
        !object.contains("binding") && !object.contains("use_server") && !jsonObject(access).contains("prov") &&
        !jsonObject(access).contains("dk") && !values.contains("transport")) object["provider"] = RelayImportDefaults::Text("mrtt", "provider");
    if (teams) object["provider"] = "teams";
    if (values.contains("workers")) object["workers"] = qBound(1, value("workers").toInt(), int(MaxWorkers));
    if (const int client = value("client").toInt(); client >= 1 && client <= 65535) object["client_port"] = client;
    object["diag_key"] = value("dk").left(512);
    return ParseFromJson(object);
}
QJsonObject mrtt::ExportToJson() {
    QJsonObject object{{"type", "mrtt"}, {"tag", name}, {"server", server}, {"server_port", server_port}, {"password", password}, {"provider", provider},
            {"server_access", serverAccess}, {"binding", binding}, {"use_server", useServer}, {"workers", workers}, {"client_port", clientPort},
            {"diag_key", diagKey}, {"turn_transport", turnTransport}, {"srtp_mode", srtpMode}, {"custom_turn_ips", customTurnIps}};
    if (!turnSource.isEmpty()) object["turn_source"] = turnSource;
    return object;
}
QJsonObject mrtt::ExportIdentity() { auto object = ExportToJson(); object.remove("tag"); object.remove("workers"); object.remove("use_server"); object.remove("provider"); object.remove("turn_source"); return object; }
// LegacyMrttLink.shareProfile of the app.
QString mrtt::ExportToLink() {
    const auto encode = [](const QString &value) { return QString::fromLatin1(QUrl::toPercentEncoding(value)); };
    QStringList query{binding.isEmpty() ? "v=2" : "v=3", "name=" + encode(name.left(100)), "host=" + encode(server), "peer=" + QString::number(server_port),
                      "password=" + encode(password), "client=" + QString::number(clientPort), "workers=" + QString::number(workers)};
    if (!diagKey.isEmpty()) query << "dk=" + encode(diagKey);
    if (provider == "teams") {
        auto sa = jsonObject(serverAccess);
        sa["prov"] = "teams";
        query << "sa=" + encode(QString::fromUtf8(QJsonDocument(sa).toJson(QJsonDocument::Compact)));
    } else if (!serverAccess.isEmpty()) {
        auto sa = jsonObject(serverAccess);
        if (binding.isEmpty() && !sa.isEmpty()) {
            if (provider == "max" || sa.contains("prov")) sa["prov"] = provider;
            if (!useServer || sa.contains("server_selected")) sa["server_selected"] = useServer;
            query << "sa=" + encode(QString::fromUtf8(QJsonDocument(sa).toJson(QJsonDocument::Compact)));
        } else query << "sa=" + encode(serverAccess);
    }
    if (!binding.isEmpty()) {
        auto saved = jsonObject(binding);
        if (saved.contains("bindings") && provider != "teams") {
            for (const auto &entry : bindingGrants(saved))
                if (entry.toObject()["provider"] == provider) saved["selected"] = provider;
        }
        saved["server_selected"] = useServer && provider != "teams";
        query << "binding=" + encode(QString::fromUtf8(QJsonDocument(saved).toJson(QJsonDocument::Compact)));
    }
    return SharePayload("connect?" + query.join('&'), true);
}
QString mrtt::Prepare() {
    if (server.isEmpty() || server_port < 1 || server_port > 65535) return QObject::tr("MRTT: invalid server address or port");
    if (!ValidPassword(password)) return RuText("MRTT: пароль без «|» и управляющих символов, не длиннее 256 байт");
    if (!QFileInfo(helperPath("mrtt-transport")).isExecutable()) return RuText("MRTT: клиент не входит в эту сборку");
    QJsonObject config{{"backend", "mrtt"}, {"peer", endpoint(server, server_port)}, {"password", password}, {"device_id", RelayDeviceID()},
        {"turn_transport", turnTransport}, {"native_srtp", srtpMode}, {"custom_turn_ips", customTurnIps}, {"diag_key", diagKey}};
    int limit = MaxWorkers;
    // Nothing bound and nothing chosen: guest calls, as in the other relay profiles.
    const auto noAccount = [this] {
        if (RelayOwnSource(turnSource, RelayProfileAccount("mrtt", server, server_port, password)).startsWith(provider == "max" ? "max" : "account")) return false;
        QString unread;
        for (const auto &entry : RelayAccounts(&unread))
            if (entry.toObject()["provider"] == provider) return false;
        return unread.isEmpty();
    };
    if (provider == "teams" || (!(useServer && HasServerBinding()) && noAccount())) {
        config["teams"] = true;
    } else if (useServer && HasServerBinding()) {
        QString error;
        const auto grant = ServerBinding(provider, &error);
        if (!error.isEmpty() || grant.isEmpty()) return "MRTT: " + (error.isEmpty() ? RuText("серверная привязка недоступна") : error);
        limit = grant["workers"].toInt(MaxWorkers);
        config["binding"] = QJsonObject{{"provider", grant["provider"]}, {"url", grant["url"]}, {"grant", grant["grant"]}, {"pin", grant["pin"]}, {"dns", grant["dns"]}, {"dk", grant["dk"]}};
    } else {
        QString error;
        const auto account = RelayTurnAccount("mrtt", server, server_port, &error, provider, password, nullptr, turnSource);
        if (!error.isEmpty()) return "MRTT: " + error;
        if (account.isEmpty()) return RuText("MRTT: привяжите аккаунт %1 в лаборатории аккаунтов").arg(provider.toUpper());
        config["turn_account"] = account;
    }
    config["workers"] = qBound(1, workers, limit);
    QTcpServer tcp; QUdpSocket udp;
    if (!tcp.listen(QHostAddress::LocalHost, 0) || !udp.bind(QHostAddress::LocalHost, 0)) return RuText("MRTT: не удалось выбрать локальные порты");
    socksAddress = "127.0.0.1"; socksPort = tcp.serverPort(); bridgeAuth = QUuid::createUuid().toString(QUuid::WithoutBraces);
    config["listen"] = endpoint("127.0.0.1", udp.localPort());
    config["socks"] = endpoint(socksAddress, socksPort);
    config["socks_user"] = bridgeAuth;
    config["socks_pass"] = bridgeAuth;
    extraCorePath = helperPath("mrtt-transport");
    extraCoreConf = QString::fromUtf8(QJsonDocument(config).toJson(QJsonDocument::Compact)); extraCoreArgs = "-config %s";
    return {};
}
BuildResult mrtt::Build() {
    if (socksPort == 0 || bridgeAuth.isEmpty()) return {{}, "MRTT bridge has not been prepared"};
    return {QJsonObject{{"type", "socks"}, {"server", socksAddress}, {"server_port", socksPort}, {"version", "5"}, {"username", bridgeAuth}, {"password", bridgeAuth}}, {}};
}
}

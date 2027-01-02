#include "include/global/RuText.h"
#include "include/configs/outbounds/openfluxkey.h"
#include "include/configs/outbounds/dnstunnel.h"
#include "include/global/Utils.hpp"
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QUrl>
#include <QUrlQuery>
#include <QUuid>

namespace Configs {
namespace {
const QString prefix = QStringLiteral("openflux://import");
// openflux-app turns end-to-end encryption off for these: their carriers cannot hold it.
const QStringList noE2E{"mailru", "boards", "telemost", "cupsonline", "avito", "dion", "ktalk", "ok"};
const QStringList keys{"transport", "doc_url", "doc_urls", "key_token", "control_url", "e2e_encryption", "max_token", "max_uid", "mtu",
                       "dion_guests", "ok_auth_token", "ok_cookies"};
}

// The bridge's transports (bridge/mobile.go buildTransport), "script" aside: it needs the fork's script packages.
const QStringList &openfluxkey::Transports() {
    static const QStringList list{"yandex", "volga", "max", "boards", "mailru", "mts", "telemost", "cupsonline", "avito", "yandex_multistream",
                                  "dion", "ktalk", "ok"};
    return list;
}

// The links the engine reads (bridge/mobile.go buildTransport): Multistream takes doc_urls only, every other carrier
// doc_url only, MAX none.
QStringList openfluxkey::documents() const {
    const auto transport = data["transport"].toString();
    QStringList list;
    if (transport == "max") return list;
    if (transport == "yandex_multistream") { for (const auto &value : data["doc_urls"].toArray()) list << value.toString().trimmed(); }
    else list << data["doc_url"].toString().trimmed();
    list.removeAll(QString());
    return list;
}

bool openfluxkey::E2ESupported(const QString &transport) { return !noE2E.contains(transport); }

bool openfluxkey::ParseFromJson(const QJsonObject &o) {
    if (o["type"].toString() != "openfluxkey") return false;
    data = {};
    for (const auto &key : keys)
        if (o.contains(key)) data[key] = o[key];
    name = o["name"].toString(o["tag"].toString());
    // "mtu":"1400" from another exporter: the bridge decodes numbers and switches typed.
    NormalizeTypedFields(data, {"mtu", "max_uid", "dion_guests"}, {"e2e_encryption"});
    data["transport"] = data["transport"].toString().toLower().isEmpty() ? QStringLiteral("yandex") : data["transport"].toString().toLower();
    const auto transport = data["transport"].toString();
    if (noE2E.contains(transport)) data.remove("e2e_encryption");
    // One link in the list of a single-document carrier is its document, as the engine reads doc_url only.
    if (transport != "yandex_multistream" && transport != "max" && data["doc_url"].toString().trimmed().isEmpty()
        && data["doc_urls"].toArray().size() == 1)
        data["doc_url"] = data["doc_urls"].toArray().first().toString().trimmed();
    // Only the fields of this transport stay, on import, save and export alike: a link never carries a MAX token,
    // or a document of a transport the profile no longer uses.
    if (transport == "max") { data.remove("doc_url"); data.remove("doc_urls"); }
    else {
        data.remove("max_token"); data.remove("max_uid");
        data.remove(transport == "yandex_multistream" ? "doc_url" : "doc_urls");
    }
    if (transport != "dion") data.remove("dion_guests");
    if (transport != "ok") { data.remove("ok_auth_token"); data.remove("ok_cookies"); }
    // The MAX user id is a 64-bit number; links may write it as a string.
    if (data.contains("max_uid") && data["max_uid"].isString()) {
        bool ok = false;
        const auto uid = data["max_uid"].toString().trimmed().toLongLong(&ok);
        data["max_uid"] = ok ? QJsonValue(static_cast<qint64>(uid)) : QJsonValue(0);
    }
    server = DisplayAddress();
    server_port = 443;
    return Validate().isEmpty();
}

QString openfluxkey::Validate() const {
    const auto transport = data["transport"].toString();
    if (!Transports().contains(transport)) return RuText("OpenFlux Key: неизвестный транспорт");
    if (const auto field = InvalidTypedField(data, {"mtu", "max_uid", "dion_guests"}, {"e2e_encryption"}); !field.isEmpty())
        return field == "mtu" ? RuText("OpenFlux Key: MTU должен быть целым числом")
                              : RuText("OpenFlux Key: неверное значение поля %1").arg(field);
    // The engine wraps the carrier in E2E only with the key's token: a switch that does nothing must not look on.
    if (data["e2e_encryption"].toBool() && data["key_token"].toString().trimmed().isEmpty())
        return RuText("OpenFlux Key: сквозному шифрованию нужен токен ключа (key_token). Выключите его или импортируйте ключ заново");
    if (transport == "max") {
        if (data["max_token"].toString().trimmed().isEmpty() || data["max_uid"].toInteger() == 0)
            return RuText("OpenFlux Key: для MAX нужны токен и ID");
        return {};
    }
    const auto docs = documents();
    if (transport == "yandex_multistream" && docs.size() < 2)
        return RuText("OpenFlux Key: для нескольких Яндекс Документов нужны минимум две ссылки");
    if (docs.isEmpty()) return RuText("OpenFlux Key: укажите ссылку на документ или доску");
    for (const auto &address : docs) {
        const QUrl url(address);
        if (!url.isValid() || url.scheme() != "https" || url.host().isEmpty()) return RuText("OpenFlux Key: ссылка на документ вида https://…");
    }
    if (data.contains("dion_guests") && (data["dion_guests"].toInt() < 1 || data["dion_guests"].toInt() > 4))
        return RuText("OpenFlux Key: гостей DION может быть от 1 до 4");
    if (transport == "ok") {
        const auto relay = docs.first().section("#relay=", 1).section('&', 0, 0).trimmed();
        if (relay.isEmpty()) return RuText("OpenFlux Key: в ссылке Одноклассников нужен адрес сервера: …#relay=адрес:порт");
        if (data["key_token"].toString().trimmed().isEmpty()) return RuText("OpenFlux Key: для Одноклассников нужен ключ доступа");
    }
    return {};
}

QString openfluxkey::DisplayAddress() {
    const auto docs = documents();
    return docs.isEmpty() ? QString() : QUrl(docs.first()).host();
}

bool openfluxkey::ParseFromLink(const QString &link) {
    const auto text = link.trimmed();
    if (!text.startsWith(prefix, Qt::CaseInsensitive) || text.size() > 65536) return false;
    const QUrlQuery query(QUrl(text).query());
    auto body = query.queryItemValue("data", QUrl::FullyDecoded);
    // Chats change the alphabet, wrap lines or drop the padding.
    body.remove(QRegularExpression("[\\s\\x{200b}=]"));
    body.replace('+', '-').replace('/', '_');
    const auto json = QByteArray::fromBase64Encoding(body.toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals | QByteArray::AbortOnBase64DecodingErrors);
    if (!json) return false;
    QJsonParseError error{};
    auto object = QJsonDocument::fromJson(*json, &error).object();
    if (error.error != QJsonParseError::NoError) return false;
    object["type"] = "openfluxkey";
    return ParseFromJson(object);
}

QJsonObject openfluxkey::ExportToJson() {
    auto o = data;
    o["type"] = "openfluxkey";
    if (!name.isEmpty()) o["name"] = name;
    return o;
}

QJsonObject openfluxkey::ExportIdentity() { auto o = ExportToJson(); o.remove("name"); return o; }

// The link the fork's control plane and app write: the same fields, base64url without padding.
QString openfluxkey::ExportToLink() {
    if (!Validate().isEmpty()) return {};
    QJsonObject payload{{"name", name}, {"mode", "key"}};
    for (const auto *key : {"control_url", "key_token", "doc_url", "doc_urls", "transport", "e2e_encryption", "max_token", "max_uid", "mtu", "dion_guests", "ok_auth_token", "ok_cookies"})
        if (data.contains(QString::fromLatin1(key))) payload[QString::fromLatin1(key)] = data[QString::fromLatin1(key)];
    return prefix + "?data=" + QString::fromLatin1(QJsonDocument(payload).toJson(QJsonDocument::Compact)
                                                     .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QString openfluxkey::Prepare() {
    if (const auto error = Validate(); !error.isEmpty()) return error;
    QString executable = "openfluxkey";
#ifdef Q_OS_WIN
    executable += ".exe";
#endif
    extraCorePath = QDir(QCoreApplication::applicationDirPath()).absoluteFilePath(executable);
    if (!QFileInfo(extraCorePath).isExecutable()) return RuText("OpenFlux Key: клиент не входит в эту сборку");
    if (socksPort == 0) { const auto ports = MkManyPorts(1); if (ports.isEmpty()) return RuText("OpenFlux Key: не удалось открыть локальный порт"); socksPort = ports.first(); }
    bridgeAuth = QUuid::createUuid().toString(QUuid::WithoutBraces);
    auto config = data;
    config["backend"] = "openfluxkey";
    config["socks"] = "127.0.0.1:" + QString::number(socksPort);
    config["socks_user"] = bridgeAuth;
    config["socks_pass"] = bridgeAuth;
    // One board or document carries one client of the fork's exit: profiles on the same one share its session.
    // MAX has no document and no key token: its account (uid) is the session, or every MAX profile would share one.
    QString peer, identity;
    if (data["transport"].toString() == "max") {
        const auto uid = QString::number(data["max_uid"].toInteger());
        peer = "openfluxkey:max:" + uid;
        identity = "max:" + uid + ":" + data["max_token"].toString();
    } else {
        auto docs = documents();
        docs.sort();
        peer = "openfluxkey:" + docs.join(',');
        identity = data["key_token"].toString();
    }
    config["peer"] = peer;
    config["device_id"] = QString::fromLatin1(QCryptographicHash::hash(identity.toUtf8(), QCryptographicHash::Sha256).toHex());
    extraCoreConf = QString::fromUtf8(QJsonDocument(config).toJson(QJsonDocument::Compact));
    extraCoreArgs = "--rawline-config %s";
    noLogs = true;
    return {};
}

BuildResult openfluxkey::Build() {
    if (socksPort == 0 || bridgeAuth.isEmpty()) return {{}, "OpenFlux Key bridge has not been prepared"};
    return {QJsonObject{{"type", "socks"}, {"server", socksAddress}, {"server_port", socksPort},
                        {"version", "5"}, {"username", bridgeAuth}, {"password", bridgeAuth}}, {}};
}
}

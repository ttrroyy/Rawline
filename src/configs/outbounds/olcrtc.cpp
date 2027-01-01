#include "include/global/RuText.h"
#include "include/configs/outbounds/olcrtc.h"
#include "include/configs/RelayImportDefaults.h"
#include "include/global/Utils.hpp"
#include <algorithm>
#include <limits>
#include <optional>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QUrl>
#include <QUrlQuery>
#include <QHash>
namespace Configs {
namespace {
const QString kDefaultDns = QStringLiteral("8.8.8.8:53");
bool isUrl(const QString &room) { return room.startsWith("https://", Qt::CaseInsensitive); }
bool isHex(QChar c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
// The '#' that opens the key: the first one after the room followed by exactly 64 hex digits and then the end,
// '%' or '$'. A room URL may carry its own '#', and a later key-like '#' sits in the label. Without such a '#'
// it is the first one, as upstream reads it, and validation refuses the key.
qsizetype keyStart(const QString &text, qsizetype at) {
    const auto first = text.indexOf('#', at + 1);
    for (auto i = first; i >= 0; i = text.indexOf('#', i + 1)) {
        const auto end = i + 65;
        if (end > text.size()) break;
        bool hex = true;
        for (auto j = i + 1; j < end && hex; ++j) hex = isHex(text[j]);
        if (!hex) continue;
        const auto rest = text.mid(end).trimmed();
        if (rest.isEmpty() || rest.startsWith('%') || rest.startsWith('$')) return i;
    }
    return first;
}
// A whole number of a VP8 option that fits in 32 bits, as the pinned olcRTC link package reads it:
// anything else, an overflow included, is no value and leaves the choice to the other name.
std::optional<qint64> vp8Number(const QJsonValue &raw) {
    if (raw.isUndefined() || raw.isNull()) return std::nullopt;
    const auto text = raw.toVariant().toString().trimmed();
    static const QRegularExpression whole("^[+-]?\\d+$");
    if (!whole.match(text).hasMatch()) return std::nullopt;
    bool ok; const int n = text.toInt(&ok);
    if (!ok) return std::nullopt;
    return n;
}
// VP8 reads vp8-fps and vp8-batch. Links and older profiles also write fps and batch. As upstream
// link.parseTransport reads them: numbers first, then the full name wins, then the range is clamped
// (vp8-fps=x&fps=25 is 25); with no number on either the bridge's default applies.
QJsonObject vp8Options(QJsonObject options) {
    const struct { const char *full, *shortName; qint64 max; } keys[] = {{"vp8-fps", "fps", 120}, {"vp8-batch", "batch", 64}};
    for (const auto &k : keys) {
        auto n = vp8Number(options.value(k.full));
        if (!n) n = vp8Number(options.value(k.shortName));
        options.remove(k.full); options.remove(k.shortName);
        if (n) options[k.full] = QString::number(std::clamp<qint64>(*n, 1, k.max));
    }
    return options;
}
}
bool olcrtc::ParseFromJson(const QJsonObject &source) {
    const auto o = RelayImportDefaults::Apply("olcrtc", source);
    name = o["name"].toString(); provider = o["provider"].toString("jitsi"); transport = o["transport"].toString("datachannel");
    room = o["room"].toString(); key = o["key"].toString(); token = o["token"].toString(); channel = o["channel"].toString();
    dns = o["dns"].toString(kDefaultDns); options = o["options"].toObject();
    if (transport == "vp8channel") options = vp8Options(options);
    // The channel's own options live in "options": the chosen defaults fill what the link leaves out there.
    if (RelayImportDefaults::Importing())
        for (const auto *key : {"vp8-fps", "vp8-batch", "fps", "batch"})
            // The bridge's own value stays unwritten: a link imported before keeps its identity.
            if (transport == (QString(key).startsWith("vp8") ? "vp8channel" : "seichannel") && !options.contains(key) && !RelayImportDefaults::IsBuiltin("olcrtc", key))
                options[key] = QString::number(RelayImportDefaults::Value("olcrtc", key).toInt());
    if (!o["device_id"].toString().isEmpty()) deviceID = o["device_id"].toString();
    const QUrl url(isUrl(room) ? room : "https://" + room);
    server = url.host().isEmpty() ? provider : url.host(); server_port = 443;
    return Validate().isEmpty();
}
// olcrtc://PROVIDER?TRANSPORT[<k=v&...>]@ROOM#KEY[%DEVICE][$LABEL], the grammar of the upstream link package.
bool olcrtc::ParseFromLink(const QString &link) {
    auto trimmed = link.trimmed();
    if (trimmed.startsWith(QChar(0xFEFF))) trimmed = trimmed.mid(1).trimmed();
    if (!trimmed.startsWith("olcrtc://", Qt::CaseInsensitive) || trimmed.size() > 16384 || trimmed.contains('\n') || trimmed.contains('\r')) return false;
    const auto text = trimmed.mid(9); const auto question = text.indexOf('?'), at = text.indexOf('@', question + 1);
    if (question < 1 || at <= question) return false;
    const auto hash = keyStart(text, at);
    if (hash <= at) return false;
    const auto tail = text.mid(hash + 1); const auto dollar = tail.indexOf('$'); const auto keyEnd = dollar < 0 ? tail.size() : dollar;
    // The device after '%' is the issuing app's client id: this install keeps its own.
    const auto percent = tail.left(keyEnd).indexOf('%');
    const auto room = text.mid(at + 1, hash - at - 1).trimmed();
    QJsonObject o{{"provider", text.left(question).trimmed().toLower()}, {"room", isUrl(room) ? room : QUrl::fromPercentEncoding(room.toUtf8())},
        {"key", tail.left(percent < 0 ? keyEnd : percent).trimmed()}, {"name", dollar < 0 ? QString() : QUrl::fromPercentEncoding(tail.mid(dollar + 1).trimmed().toUtf8())}};
    auto spec = text.mid(question + 1, at - question - 1).trimmed(); const auto bracket = spec.indexOf('<');
    if (bracket >= 0) {
        if (!spec.endsWith('>')) return false;
        QJsonObject params; const QUrlQuery query(spec.mid(bracket + 1, spec.size() - bracket - 2));
        for (const auto &pair : query.queryItems(QUrl::FullyDecoded)) {
            const auto key = pair.first.trimmed().toLower();
            if (params.contains(key)) return false;
            if (key == "video-bitrate" || key == "video-hw") continue;
            params[key] = pair.second.trimmed();
        }
        o["options"] = params; spec = spec.left(bracket).trimmed();
    }
    // The key a server proves itself with may also stand behind the room's key.
    if (percent >= 0) {
        static const QRegularExpression behind("%server-key=([0-9a-fA-F]{64})(?:%|$)", QRegularExpression::CaseInsensitiveOption);
        if (const auto m = behind.match(tail.left(keyEnd).trimmed()); m.hasMatch()) { auto params = o["options"].toObject(); params["server-key"] = m.captured(1); o["options"] = params; }
    }
    // Short names some subscriptions use in place of the transport ids of the URI convention.
    static const QHash<QString, QString> aliases{{"dc", "datachannel"}, {"data", "datachannel"}, {"vp8", "vp8channel"}, {"sei", "seichannel"}, {"video", "videochannel"}};
    spec = spec.toLower();
    o["transport"] = aliases.value(spec, spec); return ParseFromJson(o);
}
QString olcrtc::Validate() const {
    if (!QStringList{"jitsi", "telemost", "wbstream", "vkcalls", "vkteams", "mtslink", "dion", "salutejazz", "max", "ktalk", "bitrix24"}.contains(provider)) return RuText("olcRTC: неизвестный сервис");
    if ((provider == "vkcalls" || provider == "vkteams" || provider == "mtslink" || provider == "dion") && transport != "vp8channel") return RuText("VK Calls / VK Teams / MTS Link / DION: требуется VP8");
    if ((provider == "salutejazz" || provider == "max" || provider == "ktalk" || provider == "bitrix24") && transport != "datachannel") return RuText("SaluteJazz / MAX / Kontur Talk / Bitrix24: требуется DataChannel");
    if (provider == "max" && token.trimmed().isEmpty()) return RuText("MAX: требуется токен звонков");
    if (!QStringList{"datachannel", "vp8channel", "seichannel", "videochannel"}.contains(transport)) return RuText("olcRTC: неизвестный транспорт");
    if (provider == "telemost" && (transport == "datachannel" || transport == "seichannel")) return RuText("Телемост не поддерживает этот транспорт");
    if (provider == "wbstream" && transport == "datachannel" && token.isEmpty()) return RuText("WB Stream DataChannel требует токен с правами публикации");
    if (room.trimmed().isEmpty() || room.contains('\n') || room.contains('\r')) return RuText("Укажите комнату olcRTC");
    if (provider == "jitsi") { const QUrl u(isUrl(room) ? room : "https://" + room); if (!u.isValid() || u.scheme() != "https" || u.host().isEmpty() || u.path().size() < 2 || !u.userInfo().isEmpty()) return RuText("Укажите ссылку Jitsi вида https://сервер/комната"); }
    // As upstream auth/bitrix24 ParseRoom reads it: <portal>/<conference> or the whole conference link.
    if (provider == "bitrix24" && !QRegularExpression(QStringLiteral("^(https://)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.bitrix24\\.(ru|by|kz|com|de|eu|es|fr|it|pl|uk|in|com\\.br|com\\.tr)/(video/)?[A-Za-z0-9]{4,32}/?([?#].*)?$"), QRegularExpression::CaseInsensitiveOption).match(room.trimmed()).hasMatch()) return RuText("Укажите ссылку на видеоконференцию Bitrix24");
    if (!QRegularExpression("^[0-9a-fA-F]{64}$").match(key).hasMatch()) return RuText("Ключ olcRTC должен содержать 64 шестнадцатеричных символа");
    const QUrl resolver("tcp://" + dns); if (resolver.host().isEmpty() || resolver.port() < 1 || resolver.port() > 65535 || !resolver.userInfo().isEmpty() || !resolver.path().isEmpty()) return RuText("DNS: укажите адрес и порт");
    const QMap<QString, QPair<int,int>> limits{{"vp8-fps", {1,120}}, {"vp8-batch", {1,64}}, {"fps", {1,120}}, {"batch", {1,64}}, {"frag", {1,65535}}, {"ack-ms", {1,60000}}, {"video-w", {1,4096}}, {"video-h", {1,4096}}, {"video-fps", {1,120}}, {"video-qr-size", {0,65535}}, {"video-tile-module", {1,270}}, {"video-tile-rs", {0,200}}};
    for (auto it = options.begin(); it != options.end(); ++it) {
        if (it.key() == "video-codec") { if (!QStringList{"qrcode", "tile"}.contains(it.value().toString())) return RuText("Неверный видеокодек"); }
        else if (it.key() == "server-key") { if (!QRegularExpression("^[0-9a-fA-F]{64}$").match(it.value().toString()).hasMatch()) return RuText("Ключ сервера olcRTC должен содержать 64 шестнадцатеричных символа"); }
        else if (it.key() == "video-qr-recovery") { if (!QStringList{"low", "medium", "high", "highest"}.contains(it.value().toString())) return RuText("Неверное восстановление QR"); }
        else { bool ok; const int n = it.value().toVariant().toString().toInt(&ok); if (!ok || !limits.contains(it.key()) || n < limits[it.key()].first || n > limits[it.key()].second) return RuText("Неверный параметр olcRTC: ") + it.key(); }
    }
    // The bridge sizes a tile stream 1080 x 1080 when the profile leaves the size out.
    if (options["video-codec"].toString() == "tile" && ((options.contains("video-w") && options["video-w"].toVariant().toInt() != 1080) || (options.contains("video-h") && options["video-h"].toVariant().toInt() != 1080))) return RuText("Для Tile нужны размеры 1080 × 1080");
    return {};
}
QJsonObject olcrtc::ExportToJson() { return {{"type","olcrtc"},{"name",name},{"provider",provider},{"transport",transport},{"room",room},{"key",key},{"token",token},{"channel",channel},{"dns",dns},{"options",options},{"device_id",deviceID}}; }
QJsonObject olcrtc::ExportIdentity() { auto o = ExportToJson(); o.remove("name"); o.remove("device_id"); return o; }
QString olcrtc::ExportToLink() {
    // The URI has no field for an account token, a channel or a resolver: such a profile travels as JSON.
    if (!Validate().isEmpty() || !token.isEmpty() || !channel.isEmpty() || dns != kDefaultDns) return {};
    QString spec = transport; QStringList params;
    for (auto it = options.begin(); it != options.end(); ++it) params << it.key() + "=" + QString::fromLatin1(QUrl::toPercentEncoding(it.value().toVariant().toString()));
    if (!params.isEmpty()) spec += "<" + params.join('&') + ">";
    const auto linkRoom = isUrl(room) ? room : QString::fromLatin1(QUrl::toPercentEncoding(room));
    return "olcrtc://" + provider + "?" + spec + "@" + linkRoom + "#" + key + (name.isEmpty() ? "" : "$" + QString::fromLatin1(QUrl::toPercentEncoding(name)));
}
QString olcrtc::Prepare() {
    if (const auto error = Validate(); !error.isEmpty()) return error;
    QString executable = "olcrtc";
#ifdef Q_OS_WIN
    executable += ".exe";
#endif
    extraCorePath = QDir(QCoreApplication::applicationDirPath()).absoluteFilePath(executable);
    // Like the other bridges: a missing client is named here, not left to a failed process start.
    if (!QFileInfo(extraCorePath).isExecutable()) return RuText("olcRTC: клиент не найден рядом с программой. Переустановите Rawline.");
    if (!socksPort) { const auto ports = MkManyPorts(1); if (ports.isEmpty()) return RuText("Не удалось открыть локальный порт olcRTC"); socksPort = ports.first(); }
    if (deviceID.isEmpty()) deviceID = QUuid::createUuid().toString(QUuid::WithoutBraces);
    bridgeAuth = QUuid::createUuid().toString(QUuid::WithoutBraces);
    auto config = ExportToJson(); config["backend"] = "olcrtc"; config["peer"] = provider + ":" + room; config["socks"] = "127.0.0.1:" + QString::number(socksPort);
    config["socks_user"] = bridgeAuth; config["socks_pass"] = bridgeAuth;
    extraCoreConf = QString::fromUtf8(QJsonDocument(config).toJson(QJsonDocument::Compact)); extraCoreArgs = "--rawline-config %s"; noLogs = true;
    return {};
}
}

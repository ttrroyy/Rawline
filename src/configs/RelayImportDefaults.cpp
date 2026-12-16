#include "include/configs/RelayImportDefaults.h"
#include "include/global/Configs.hpp"

#include <QJsonDocument>

namespace Configs::RelayImportDefaults {
namespace {
thread_local int importDepth = 0;

QList<Option> captchaOptions() {
    return {{"auto", QStringLiteral("Автоматически, с окном браузера при неудаче")}, {"wv", QStringLiteral("Окно браузера")}, {"rjs", QStringLiteral("Автоматически")}};
}
QList<Option> fingerprintOptions() {
    return {{"firefox", "Firefox"}, {"chrome", "Chrome"}, {"safari", "Safari"}, {"ios", "iOS"}, {"android", "Android"}, {"random", QStringLiteral("Случайный")}};
}
// CSQTT's own TLS profiles (rust-client/profiles.rs, as its Android app lists them); others fall back to Chrome.
QList<Option> csqttFingerprintOptions() {
    return {{"firefox", "Firefox"}, {"chrome", "Chrome"}, {"safari", "Safari"}, {"edge", "Edge"}, {"opera", "Opera"}};
}
QList<Option> srtpOptions() {
    return {{"auto", QStringLiteral("Автоматически")}, {"wrap", "WRAP-SRTP"}, {"dtls", "DTLS-SRTP"}};
}
QList<Option> teamsOptions() {
    return {{false, QStringLiteral("Аккаунт VK")}, {true, QStringLiteral("VK Teams (без аккаунта)")}};
}

QJsonObject stored() {
    if (!dataManager) return {};
    return QJsonDocument::fromJson(dataManager->settingsRepo->relay_import_defaults.toUtf8()).object();
}

// The single choices of earlier versions, until the protocol's window stores a set.
QJsonValue legacy(const QString &kind, const QString &key) {
    if (!dataManager) return {};
    const auto *s = dataManager->settingsRepo.get();
    if (kind == "qwdtt" && key == "prefer_teams") return s->relay_default_qwdtt_auth == "teams";
    if (kind == "qwdtt" && key == "mode") return s->relay_default_qwdtt_mode;
    if (kind == "wdttplus" && key == "prefer_teams") return s->relay_default_wdttplus_auth == "teams";
    if (kind == "wdttplus" && key == "mode") return s->relay_default_wdttplus_mode;
    if (kind == "mrtt" && key == "provider") return s->relay_default_mrtt_auth == "teams" ? "teams" : "vk";
    if (kind == "mrtt" && key == "turn_transport") return s->relay_default_mrtt_transport == "tcp_tls" ? "tcp" : "udp";
    if (kind == "csqtt" && key == "turn_transport") return s->relay_default_csqtt_transport;
    if (kind == "csqtt" && key == "srtp_mode") return s->relay_default_csqtt_srtp;
    return {};
}

void storeLegacy(const QString &kind, const QString &key, const QJsonValue &value) {
    auto *s = dataManager->settingsRepo.get();
    if (kind == "qwdtt" && key == "prefer_teams") s->relay_default_qwdtt_auth = value.toBool() ? "teams" : "vk";
    if (kind == "qwdtt" && key == "mode") s->relay_default_qwdtt_mode = value.toString();
    if (kind == "wdttplus" && key == "prefer_teams") s->relay_default_wdttplus_auth = value.toBool() ? "teams" : "vk";
    if (kind == "wdttplus" && key == "mode") s->relay_default_wdttplus_mode = value.toString();
    // MAX has no earlier setting: the earlier one says VK, which a downgrade then uses.
    if (kind == "mrtt" && key == "provider") s->relay_default_mrtt_auth = value.toString() == "teams" ? "teams" : "vk";
    if (kind == "mrtt" && key == "turn_transport") s->relay_default_mrtt_transport = value.toString() == "tcp" ? "tcp_tls" : "udp";
    if (kind == "csqtt" && key == "turn_transport" && value.toString() != "tcp") s->relay_default_csqtt_transport = value.toString();
    if (kind == "csqtt" && key == "srtp_mode") s->relay_default_csqtt_srtp = value.toString();
}

bool offered(const Field &field, const QJsonValue &value) {
    for (const auto &option : field.options)
        if (option.value == value) return true;
    return false;
}

const Field *field(const QString &kind, const QString &key) {
    if (const auto *protocol = Find(kind))
        for (const auto &f : protocol->fields)
            if (f.key == key) return &f;
    return nullptr;
}
}

const QList<Protocol> &Protocols() {
    static const QList<Protocol> protocols{
        {"qwdtt", "qWDTT", {
            {"prefer_teams", QStringLiteral("Вход"), teamsOptions(), false, {}, {}},
            {"mode", QStringLiteral("Режим туннеля"), {{"wg", "WG"}, {"raw", "RAW"}}, "wg", {}, {}},
            {"turn_tcp", QStringLiteral("Транспорт TURN"), {{false, "UDP"}, {true, "TCP"}}, true, {"turn_transport"}, {}},
            {"captcha_mode", QStringLiteral("Обработка капчи"), captchaOptions(), "auto", {}, {}},
            {"obfs", QStringLiteral("Обфускация"), {{"audio", QStringLiteral("Аудио")}, {"video", QStringLiteral("Видео")}}, "audio", {}, {}},
            {"go_dns", QStringLiteral("DNS для VK"), {{"yandex", QStringLiteral("Яндекс")}, {"cloudflare", "Cloudflare"}, {"google", "Google"},
                {"doh-yandex", QStringLiteral("DoH Яндекс")}, {"doh-cloudflare", "DoH Cloudflare"}, {"doh-google", "DoH Google"}, {"operator", QStringLiteral("DNS оператора")}}, "yandex", {}, {}},
        }},
        {"wdttplus", QStringLiteral("TARVIS (WDTT Plus)"), {
            {"prefer_teams", QStringLiteral("Вход"), teamsOptions(), false, {}, {}},
            {"engine", QStringLiteral("Движок"), {{"qwdtt", "qWDTT"}, {"wdttplus", QStringLiteral("TARVIS (WDTT Plus)")}}, "qwdtt", {},
                QStringLiteral("Для ссылок wdtt:// старого формата")},
            {"mode", QStringLiteral("Режим qWDTT"), {{"wg", "WG"}, {"raw", "RAW"}}, "wg", {}, QStringLiteral("Когда профиль работает на движке qWDTT")},
            {"captcha_mode", QStringLiteral("Обработка капчи"), captchaOptions(), "auto", {}, {}},
            {"tcp_only", QStringLiteral("Транспорт"), {{false, QStringLiteral("UDP и TCP")}, {true, QStringLiteral("Только TURN/TLS, TCP и MASQUE HTTP/2")}}, false, {}, {}},
            {"vkcalls_preflight", QStringLiteral("Проверка VK Calls"), {{true, QStringLiteral("Перед подключением")}, {false, QStringLiteral("Не проверять")}}, true, {}, {}},
            {"fingerprint", QStringLiteral("Отпечаток TLS"), fingerprintOptions(), "firefox", {}, {}},
            {"rt_masque", QStringLiteral("Резерв WARP MASQUE"), {{false, QStringLiteral("Выключен")}, {true, QStringLiteral("Включён (принимаю условия Cloudflare)")}}, false, {}, {}},
        }},
        {"mrtt", "MRTT", {
            {"provider", QStringLiteral("Вход"), {{"vk", QStringLiteral("Аккаунт VK")}, {"max", QStringLiteral("Аккаунт MAX")}, {"teams", QStringLiteral("VK Teams (без аккаунта)")}}, "vk",
                {"transport", "binding"}, QStringLiteral("Если ссылка не называет сервис и не несёт привязку")},
            {"turn_transport", QStringLiteral("Транспорт TURN"), {{"udp", "UDP"}, {"tcp", "TCP"}}, "udp", {}, {}},
            {"srtp_mode", QStringLiteral("Режим SRTP"), srtpOptions(), "auto", {}, {}},
        }},
        {"csqtt", "CSQTT", {
            {"prefer_teams", QStringLiteral("Вход"), teamsOptions(), false, {}, {}},
            // CSQTT reads "tcp" as TCP/TLS (rust-client/turn_endpoint.rs): one choice, as in its app.
            {"turn_transport", QStringLiteral("Транспорт TURN"), {{"udp", "UDP"}, {"tcp_tls", "TCP/TLS"}}, "udp", {"turn_tcp"}, {}},
            {"srtp_mode", QStringLiteral("Режим SRTP"), srtpOptions(), "auto", {}, {}},
            {"obfs", QStringLiteral("Обфускация"), {{"unified", QStringLiteral("Унифицированная")}, {"audio", QStringLiteral("Аудио")}, {"video", QStringLiteral("Видео")}}, "unified", {}, {}},
            {"captcha_mode", QStringLiteral("Обработка капчи"), captchaOptions(), "auto", {}, {}},
            {"fingerprint", QStringLiteral("Отпечаток TLS"), csqttFingerprintOptions(), "firefox", {}, {}},
            {"csqtt_version", QStringLiteral("Версия"), {{"2.5.0", "CSQTT 2.5.0"}, {"2.5.3", "CSQTTR 2.5.3"}, {"2.1.9", "2.1.9"}}, "2.5.0", {},
                QStringLiteral("Если ссылка не называет версию")},
        }},
    };
    return protocols;
}

const Protocol *Find(const QString &kind) {
    for (const auto &protocol : Protocols())
        if (protocol.kind == kind) return &protocol;
    return nullptr;
}

QJsonValue Value(const QString &kind, const QString &key) {
    const auto *f = field(kind, key);
    if (!f) return {};
    const QJsonValue chosen = stored().value(kind).toObject().value(key);
    if (offered(*f, chosen)) return chosen;
    if (const auto earlier = legacy(kind, key); offered(*f, earlier)) return earlier;
    return f->builtin;
}

QString Text(const QString &kind, const QString &key) { return Value(kind, key).toString(); }
bool Flag(const QString &kind, const QString &key) { return Value(kind, key).toBool(); }

void Store(const QString &kind, const QJsonObject &values) {
    const auto *protocol = Find(kind);
    if (!protocol || !dataManager) return;
    auto all = stored();
    QJsonObject set;
    for (const auto &f : protocol->fields) {
        const auto value = values.value(f.key);
        if (!offered(f, value)) continue;
        set[f.key] = value;
        storeLegacy(kind, f.key, value);
    }
    all[kind] = set;
    dataManager->settingsRepo->relay_import_defaults = QString::fromUtf8(QJsonDocument(all).toJson(QJsonDocument::Compact));
    dataManager->settingsRepo->Save();
}

QString Summary(const QString &kind) {
    const auto *protocol = Find(kind);
    if (!protocol) return {};
    QStringList parts;
    for (const auto &f : protocol->fields) {
        const auto value = Value(kind, f.key);
        if (value == f.builtin) continue;
        for (const auto &option : f.options)
            if (option.value == value) parts.append(f.title + ": " + option.label);
    }
    return parts.isEmpty() ? QStringLiteral("Стандартные параметры") : parts.join(QStringLiteral(" · "));
}

QJsonObject Apply(const QString &kind, QJsonObject object) {
    if (!Importing()) return object;
    const auto *protocol = Find(kind);
    if (!protocol) return object;
    for (const auto &f : protocol->fields) {
        bool given = object.contains(f.key);
        for (const auto &alias : f.aliases) given = given || object.contains(alias);
        if (!given) object[f.key] = Value(kind, f.key);
    }
    return object;
}

bool Importing() { return importDepth > 0; }
ImportScope::ImportScope() { ++importDepth; }
ImportScope::~ImportScope() { --importDepth; }
}

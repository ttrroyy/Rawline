#include "include/global/RuText.h"
#include "include/configs/RelayImportDefaults.h"
#include "include/global/Configs.hpp"

#include <QJsonDocument>

namespace Configs::RelayImportDefaults {
namespace {
thread_local int importDepth = 0;

QList<Option> captchaOptions() {
    return {{"auto", RuText("Автоматически, с окном браузера при неудаче")}, {"wv", RuText("Окно браузера")}, {"rjs", RuText("Автоматически")}};
}
QList<Option> fingerprintOptions() {
    return {{"firefox", "Firefox"}, {"chrome", "Chrome"}, {"safari", "Safari"}, {"ios", "iOS"}, {"android", "Android"}, {"random", RuText("Случайный")}};
}
// CSQTT's own TLS profiles (rust-client/profiles.rs, as its Android app lists them); others fall back to Chrome.
QList<Option> csqttFingerprintOptions() {
    return {{"firefox", "Firefox"}, {"chrome", "Chrome"}, {"safari", "Safari"}, {"edge", "Edge"}, {"opera", "Opera"}};
}
QList<Option> srtpOptions() {
    return {{"auto", RuText("Автоматически")}, {"wrap", "WRAP-SRTP"}, {"dtls", "DTLS-SRTP"}};
}
// A link of these protocols does not say which engine its server runs: the profile shows ??? and asks once.
QString askOnConnect() { return RuText("Спрашивать при подключении (???)"); }
QList<Option> numberOptions(std::initializer_list<int> values) {
    QList<Option> options;
    for (const int value : values) options.append({value, QString::number(value)});
    return options;
}
// "max" is written to a profile as prefer_max (WantsMax): the first MAX account.
QList<Option> teamsOptions() {
    return {{false, RuText("Аккаунт VK")}, {"max", RuText("Аккаунт MAX")}, {true, RuText("VK Teams (без аккаунта)")}};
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
            {"prefer_teams", RuText("Вход"), teamsOptions(), false, {"prefer_max"}, {}},
            {"mode", RuText("Режим туннеля"), {{"wg", "WG"}, {"raw", "RAW"}}, "wg", {}, {}},
            {"turn_tcp", RuText("Транспорт TURN"), {{false, "UDP"}, {true, "TCP"}}, true, {"turn_transport"}, {}},
            {"captcha_mode", RuText("Обработка капчи"), captchaOptions(), "auto", {}, {}},
            {"obfs", RuText("Обфускация"), {{"audio", RuText("Аудио")}, {"video", RuText("Видео")}, {"unified", RuText("Аудио + видео")}}, "audio", {}, {}},
            {"workers", RuText("Потоки"), numberOptions({9, 18, 27, 36, 45, 54}), 9, {"workersPerHash"}, RuText("С одним хешем или VK Teams — не больше 27")},
            {"go_dns", RuText("DNS для VK"), {{"yandex", RuText("Яндекс")}, {"cloudflare", "Cloudflare"}, {"google", "Google"},
                {"doh-yandex", RuText("DoH Яндекс")}, {"doh-cloudflare", "DoH Cloudflare"}, {"doh-google", "DoH Google"}, {"operator", RuText("DNS оператора")}}, "yandex", {}, {}},
        }},
        {"wdttplus", QStringLiteral("TARVIS (WDTT Plus)"), {
            {"prefer_teams", RuText("Вход"), teamsOptions(), false, {"prefer_max"}, {}},
            {"engine", RuText("Движок"), {{"", askOnConnect()}, {"qwdtt", "qWDTT"}, {"wdttplus", QStringLiteral("TARVIS (WDTT Plus)")}}, "", {},
                RuText("Для ссылок wdtt:// старого формата")},
            {"mode", RuText("Режим qWDTT"), {{"wg", "WG"}, {"raw", "RAW"}}, "wg", {}, RuText("Когда профиль работает на движке qWDTT")},
            {"captcha_mode", RuText("Обработка капчи"), captchaOptions(), "auto", {}, {}},
            {"tcp_only", RuText("Транспорт"), {{false, RuText("UDP и TCP")}, {true, RuText("Только TURN/TLS, TCP и MASQUE HTTP/2")}}, false, {}, {}},
            {"vkcalls_preflight", RuText("Проверка VK Calls"), {{true, RuText("Перед подключением")}, {false, RuText("Не проверять")}}, true, {}, {}},
            {"fingerprint", RuText("Отпечаток TLS"), fingerprintOptions(), "firefox", {}, {}},
            {"rt_masque", RuText("Резерв WARP MASQUE"), {{false, RuText("Выключен")}, {true, RuText("Включён (принимаю условия Cloudflare)")}}, false, {}, {}},
            {"workers", RuText("Потоки"), numberOptions({9, 18, 27, 36, 54, 72, 108}), 18, {}, RuText("Предел сервера действует всегда")},
        }},
        {"mrtt", "MRTT", {
            {"provider", RuText("Вход"), {{"vk", RuText("Аккаунт VK")}, {"max", RuText("Аккаунт MAX")}, {"teams", RuText("VK Teams (без аккаунта)")}}, "vk",
                {"transport", "binding"}, RuText("Если ссылка не называет сервис и не несёт привязку")},
            {"turn_transport", RuText("Транспорт TURN"), {{"udp", "UDP"}, {"tcp", "TCP"}}, "udp", {}, {}},
            {"srtp_mode", RuText("Режим SRTP"), srtpOptions(), "auto", {}, {}},
            {"workers", RuText("Потоки"), numberOptions({3, 6, 9, 12, 18, 24, 36, 50, 100}), 9, {}, {}},
        }},
        {"csqtt", "CSQTT", {
            {"prefer_teams", RuText("Вход"), teamsOptions(), false, {"prefer_max"}, {}},
            // CSQTT reads "tcp" as TCP/TLS (rust-client/turn_endpoint.rs): one choice, as in its app.
            {"turn_transport", RuText("Транспорт TURN"), {{"udp", "UDP"}, {"tcp_tls", "TCP/TLS"}}, "udp", {"turn_tcp"}, {}},
            {"srtp_mode", RuText("Режим SRTP"), srtpOptions(), "auto", {}, {}},
            {"obfs", RuText("Обфускация"), {{"unified", RuText("Аудио + видео")}, {"audio", RuText("Аудио")}, {"video", RuText("Видео")}}, "unified", {}, {}},
            {"captcha_mode", RuText("Обработка капчи"), captchaOptions(), "auto", {}, {}},
            {"fingerprint", RuText("Отпечаток TLS"), csqttFingerprintOptions(), "firefox", {}, {}},
            {"csqtt_version", RuText("Движок"), {{"", askOnConnect()}, {"2.5.0", "CSQTT 2.5.0"}, {"2.1.9", "CSQTT 2.1.9"}, {"3.0.0", "csqttr 3.1"}, {"2.5.3", "csqttr 2.5.3"}, {"2.6.0", "Sanity"}}, "", {},
                RuText("Если ссылка не называет движок")},
            {"workers", RuText("Потоки"), numberOptions({5, 10, 20, 30, 40, 50, 100}), 10, {}, {}},
            {"dpi_split", RuText("Дробление TCP/TLS"), {{"off", RuText("Выключено")}, {"light", RuText("Лёгкое")},
                {"medium", RuText("Среднее")}, {"heavy", RuText("Сильное")}}, "off", {}, RuText("Для движка Sanity с транспортом TCP/TLS")},
        }},
        // The mode, the bond and the obfuscation must match the server: its link names them, so they are not offered here.
        {"freeturn", "FreeTurn", {
            {"prefer_teams", RuText("Вход"), teamsOptions(), false, {"prefer_max"}, {}},
            {"relay_transport", RuText("Транспорт TURN"), {{"tcp", "TCP/TLS"}, {"udp", "UDP"}}, "tcp", {}, {}},
            {"threads", RuText("Потоки"), numberOptions({4, 8, 12, 16, 24, 32, 48, 64}), 12, {}, {}},
            {"streams_per_cred", RuText("Потоков на учётку"), numberOptions({4, 6, 8, 10, 12, 16, 24}), 12, {}, {}},
            {"dns_mode", RuText("DNS клиента"), {{"auto", RuText("Автоматически")}, {"plain", "UDP/53"}, {"doh", "DNS-over-HTTPS"}}, "auto", {}, {}},
        }},
        // The service and the channel come from the room itself; these are what a link may leave out.
        {"olcrtc", "olcRTC", {
            {"dns", QStringLiteral("DNS"), {{"8.8.8.8:53", "Google (8.8.8.8)"}, {"1.1.1.1:53", "Cloudflare (1.1.1.1)"}, {"77.88.8.8:53", RuText("Яндекс (77.88.8.8)")},
                {"9.9.9.9:53", "Quad9 (9.9.9.9)"}}, "8.8.8.8:53", {}, {}},
            {"vp8-fps", RuText("VP8: кадров/с"), numberOptions({15, 24, 30, 45, 60, 90, 120}), 60, {}, RuText("Комнаты VK Teams, VK Calls, MTS Link и DION")},
            {"vp8-batch", RuText("VP8: кадров в пакете"), numberOptions({8, 16, 32, 48, 64}), 64, {}, {}},
            {"fps", RuText("SEI: кадров/с"), numberOptions({15, 24, 30, 45, 60, 90, 120}), 30, {}, {}},
            {"batch", RuText("SEI: кадров в пакете"), numberOptions({8, 16, 32, 48, 64}), 64, {}, {}},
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
    const auto set = stored().value(kind).toObject();
    const QJsonValue chosen = set.value(key);
    // Before the client could ask, every saved set carried the then built-in version, chosen or not.
    const bool neverAsked = !set.value("version_asks").toBool() &&
        ((kind == "csqtt" && key == "csqtt_version" && chosen == QJsonValue("2.5.0")) || (kind == "wdttplus" && key == "engine" && chosen == QJsonValue("qwdtt")));
    if (neverAsked) return f->builtin;
    if (offered(*f, chosen)) return chosen;
    if (const auto earlier = legacy(kind, key); offered(*f, earlier)) return earlier;
    return f->builtin;
}

QString Text(const QString &kind, const QString &key) { return Value(kind, key).toString(); }
bool Max(const QString &kind) { return Value(kind, "prefer_teams") == QJsonValue("max"); }
bool WantsMax(const QJsonObject &object) { return object["prefer_max"].toBool() || object["prefer_teams"] == QJsonValue("max"); }
bool Flag(const QString &kind, const QString &key) { return Value(kind, key).toBool(); }
bool IsBuiltin(const QString &kind, const QString &key) {
    const auto *f = field(kind, key);
    return !f || Value(kind, key) == f->builtin;
}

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
    if (kind == "csqtt" || kind == "wdttplus") set["version_asks"] = true;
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
    return parts.isEmpty() ? RuText("Стандартные параметры") : parts.join(QStringLiteral(" · "));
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

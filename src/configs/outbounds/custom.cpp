#include "include/configs/outbounds/custom.h"

#include "include/configs/common/OutboundFactory.h"
#include "include/configs/common/utils.h"
#include "include/configs/common/XrayBalancers.h"
#include "include/configs/common/xrayMultiplex.h"
#include "include/configs/common/xrayStreamSetting.h"
#include "include/configs/outbounds/shadowsocks.h"
#include "include/configs/outbounds/xrayVless.h"
#include "include/global/RuText.h"
#include <QSet>
#include "include/global/Utils.hpp"

#include <QCoreApplication>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QUrlQuery>
#include <algorithm>
#include <functional>
#include <memory>
#include <optional>

namespace Configs
{
    // Keep provider JSON intact. Never silently discard a second peer or user.
    QJsonObject Custom::XrayRuntimeConfig() const {
        auto result = QString2QJsonObject(config);
        const auto flatten = [](QJsonObject out) {
            const auto protocol = out.value("protocol").toString().toLower();
            const bool vnext = protocol == "vless" || protocol == "vmess";
            if (!vnext && protocol != "http" && protocol != "socks" && protocol != "trojan" && protocol != "shadowsocks") return out;
            auto settings = out.value("settings").toObject();
            const auto key = vnext ? QStringLiteral("vnext") : QStringLiteral("servers");
            const auto peers = settings.value(key).toArray();
            if (peers.size() != 1 || !peers.first().isObject()) return out;
            auto peer = peers.first().toObject();
            const auto users = peer.take("users");
            const auto list = users.toArray();
            if ((!users.isUndefined() && !users.isArray()) || list.size() > 1 ||
                (vnext && list.isEmpty()) || (!list.isEmpty() && !list.first().isObject())) return out;
            settings.remove(key);
            for (const auto &part : {peer, list.isEmpty() ? QJsonObject{} : list.first().toObject()}) {
                for (auto it = part.constBegin(); it != part.constEnd(); ++it) {
                    if (settings.contains(it.key()) && settings.value(it.key()) != it.value()) return out;
                    settings.insert(it.key(), it.value());
                }
            }
            if (protocol == "vless" && !settings.contains("encryption")) settings["encryption"] = "none";
            out["settings"] = settings;
            return out;
        };
        // Xray ignores the top-level mux now and reads the same counts from settings.multiplex of VLESS and VMess.
        const auto mux = [](QJsonObject out) {
            const auto protocol = out.value("protocol").toString().toLower();
            if (protocol != "vless" && protocol != "vmess") return out;
            auto settings = out.value("settings").toObject();
            if (settings.value("multiplex").isObject()) {
                settings["multiplex"] = xrayMultiplex::CurrentMultiplex(settings.value("multiplex").toObject());
                out["settings"] = settings;
            }
            if (!out.contains("mux")) return out;
            const auto multiplex = xrayMultiplex::FromLegacyMux(out.take("mux").toObject());
            if (multiplex.isEmpty() || settings.contains("multiplex")) return out;
            settings["multiplex"] = multiplex;
            out["settings"] = settings;
            return out;
        };
        // Xray removed the outbound's proxySettings; sockopt.dialerProxy is its replacement. Dropping it would skip the hop.
        const auto dial = [](QJsonObject out) {
            const auto tag = out.value("proxySettings").toObject().value("tag").toString();
            if (!out.contains("proxySettings")) return out;
            out.remove("proxySettings");
            auto stream = out.value("streamSettings").toObject();
            auto sockopt = stream.value("sockopt").toObject();
            if (tag.isEmpty() || !sockopt.value("dialerProxy").toString().isEmpty()) return out;
            sockopt["dialerProxy"] = tag;
            stream["sockopt"] = sockopt;
            out["streamSettings"] = stream;
            return out;
        };
        if (type == CustomXrayOutbound) return mux(flatten(result));
        if (!result.value("outbounds").isArray()) return result;
        auto outbounds = result.value("outbounds").toArray();
        for (int i = 0; i < outbounds.size(); ++i)
            if (outbounds.at(i).isObject()) outbounds[i] = mux(flatten(dial(outbounds.at(i).toObject())));
        result["outbounds"] = outbounds;
        XrayBalancers::Prepare(result);
        return result;
    }

    namespace
    {
        bool isSingBoxInfra(const QString& t)
        {
            return t == "direct" || t == "block" || t == "dns";
        }

        SecurityInfo analyzeSingBoxOutbound(const QJsonObject& o)
        {
            const auto type = o["type"].toString();
            if (type.isEmpty() || type == "custom" || type == "selector" || type == "urltest"
                || isSingBoxInfra(type))
                return {};
            std::shared_ptr<outbound> ob(NewOutboundByType(type));
            if (!ob || ob->invalid) return {};
            ob->ParseFromJson(o);
            return WithPrivateServer(ob->GetSecurity(), ob->GetAddress());
        }

        QJsonObject singBoxOutboundIdentity(const QJsonObject& o)
        {
            const auto type = o["type"].toString();
            if (type.isEmpty() || type == "custom" || type == "selector" || type == "urltest"
                || isSingBoxInfra(type))
                return {};
            std::shared_ptr<outbound> ob(NewOutboundByType(type));
            if (!ob || ob->invalid) return {};
            ob->ParseFromJson(o);
            return ob->ExportIdentity();
        }

        QJsonObject resolveSingBoxEgress(const QJsonArray& outbounds, const QString& tag, int depth)
        {
            if (depth <= 0 || outbounds.isEmpty()) return {};
            // The named tag, or the first outbound (sing-box's default egress).
            QJsonObject target;
            if (tag.isEmpty()) {
                target = outbounds.first().toObject();
            } else {
                for (const auto& v : outbounds) {
                    if (auto obj = v.toObject(); obj["tag"].toString() == tag) {
                        target = obj;
                        break;
                    }
                }
            }
            if (target.isEmpty()) return {};
            const auto type = target["type"].toString();
            if (type == "selector" || type == "urltest") {
                auto subs = target["outbounds"].toArray();
                QString next = target["default"].toString();
                if (next.isEmpty() && !subs.isEmpty()) next = subs.first().toString();
                return resolveSingBoxEgress(outbounds, next, depth - 1);
            }
            if (type.isEmpty() || isSingBoxInfra(type)) return {};
            return target;
        }

        // The core matches object keys case-insensitively, so every spelling of a key sets the same option.
        QStringList keysNamed(const QJsonObject& o, const QString& name)
        {
            QStringList keys;
            for (const auto& key : o.keys()) {
                if (key.compare(name, Qt::CaseInsensitive) == 0) keys << key;
            }
            return keys;
        }

        QJsonValue customValueNamed(const QJsonObject& o, const QString& name)
        {
            const auto keys = keysNamed(o, name);
            return keys.isEmpty() ? QJsonValue() : o.value(keys.first());
        }

        bool isXrayInfra(const QString& p)
        {
            // direct and block are Xray's aliases of freedom and blackhole.
            return p == "freedom" || p == "direct" || p == "blackhole" || p == "block" || p == "dns" || p == "loopback";
        }

        // Xray keeps one spelling of a key, so a label trusts only a value every spelling agrees on: undefined when they differ.
        QJsonValue xrayAgreed(const QJsonObject& o, const QString& name)
        {
            const auto keys = keysNamed(o, name);
            for (const auto& key : keys) {
                if (o.value(key) != o.value(keys.first())) return QJsonValue(QJsonValue::Undefined);
            }
            return keys.isEmpty() ? QJsonValue(QJsonValue::Undefined) : o.value(keys.first());
        }

        // For names Xray lower-cases; empty when there are none, nullopt when they differ.
        std::optional<QString> xrayAgreedName(const QStringList& lowerCased)
        {
            if (lowerCased.isEmpty()) return QString();
            if (lowerCased.count(lowerCased.first()) != lowerCased.size()) return std::nullopt;
            return lowerCased.first();
        }

        std::optional<QString> xrayAgreedProtocol(const QJsonObject& o)
        {
            QStringList protocols;
            for (const auto& key : keysNamed(o, "protocol")) protocols << o.value(key).toString().toLower();
            return xrayAgreedName(protocols);
        }

        // Xray lets a non-null top-level address replace vnext/servers, taking the inline user with it; nullopt when the spellings disagree.
        std::optional<bool> xrayInlinePeer(const QJsonObject& settings)
        {
            bool set = false;
            bool unset = false;
            for (const auto& key : keysNamed(settings, "address")) (settings.value(key).isNull() ? unset : set) = true;
            if (set && unset) return std::nullopt;
            return set;
        }

        // Only VMess and VLESS read vnext; the other protocols read servers and ignore a vnext list.
        QJsonObject xrayPeer(const QJsonObject& settings, const QString& protocol)
        {
            const auto inlinePeer = xrayInlinePeer(settings);
            if (!inlinePeer) return {};
            if (*inlinePeer) return settings;
            const auto list = protocol == "vmess" || protocol == "vless" ? QStringLiteral("vnext") : QStringLiteral("servers");
            return xrayAgreed(settings, list).toArray().at(0).toObject();
        }

        // Empty when the protocol is missing or its spellings disagree, which leaves the list Xray reads unknown.
        QJsonObject xrayOutboundPeer(const QJsonObject& o)
        {
            const auto protocol = xrayAgreedProtocol(o);
            if (!protocol || protocol->isEmpty()) return {};
            return xrayPeer(xrayAgreed(o, "settings").toObject(), *protocol);
        }

        QString xrayVlessEncryption(const QJsonObject& settings)
        {
            const auto inlinePeer = xrayInlinePeer(settings);
            if (!inlinePeer) return {};
            const auto user = *inlinePeer ? settings : xrayAgreed(xrayPeer(settings, "vless"), "users").toArray().at(0).toObject();
            return xrayAgreed(user, "encryption").toString();
        }

        QString xrayOutboundAddress(const QJsonObject& o)
        {
            return xrayAgreed(xrayOutboundPeer(o), "address").toString();
        }

        SecurityInfo xrayOutboundSecurity(const QJsonObject& o)
        {
            const auto agreedProtocol = xrayAgreedProtocol(o);
            if (agreedProtocol && (agreedProtocol->isEmpty() || isXrayInfra(*agreedProtocol))) return {};
            // Disagreeing spellings leave the protocol unknown, so only TLS or REALITY lift the label above Raw.
            const auto protocol = agreedProtocol.value_or(QString());

            // Go's decoder fills one stream from every spelling of streamSettings; a null one discards those decoded before it.
            QList<QJsonObject> streams;
            bool streamsKnown = true;
            for (const auto& key : keysNamed(o, "streamSettings")) {
                streamsKnown = streamsKnown && o.value(key).isObject();
                streams << o.value(key).toObject();
            }
            SecurityInfo info;
            const auto network = customValueNamed(streams.value(0), "network").toString().toLower();
            info.transport = NormalizeXrayNetwork(network) == "kcp" && XrayFinalmaskHasXdns(customValueNamed(streams.value(0), "finalmask").toObject())
                                 ? QStringLiteral("XDNS")
                                 : DisplayTransportName(network);

            QStringList securities;
            for (const auto& stream : streams) {
                for (const auto& key : keysNamed(stream, "security")) securities << stream.value(key).toString().toLower();
            }
            const auto security = streamsKnown ? xrayAgreedName(securities).value_or(QString()) : QString();
            if (security == "reality") {
                info.label = QObject::tr("Reality");
                info.level = SecurityLevel::Secure;
            } else if (security == "tls") {
                bool insecure = false;
                for (const auto& stream : streams) {
                    for (const auto& tlsKey : keysNamed(stream, "tlsSettings")) {
                        const auto tls = stream.value(tlsKey).toObject();
                        for (const auto& key : keysNamed(tls, "allowInsecure")) insecure = insecure || tls.value(key).toBool();
                    }
                }
                info.label = insecure ? QObject::tr("Insecure TLS") : QObject::tr("TLS");
                info.level = insecure ? SecurityLevel::Weak : SecurityLevel::Secure;
            } else {
                info.label = QObject::tr("Raw");
                info.level = SecurityLevel::None;
            }
            // Shadowsocks, WireGuard and VLESS Encryption wrap the whole connection, both XHTTP legs included; Xray's none and plain ciphers do not encrypt.
            const auto ssMethod = XrayLower(xrayAgreed(xrayOutboundPeer(o), "method").toString());
            const bool encrypts = (protocol == "shadowsocks" && !ssMethod.isEmpty() && ssMethod != "none" && ssMethod != "plain")
                                  || protocol == "wireguard"
                                  || (protocol == "vless" && IsVlessEncrypted(xrayVlessEncryption(xrayAgreed(o, "settings").toObject())));
            if (!encrypts) info = WithXrayDownloadLeg(info, xrayOutboundAddress(o), XrayDownloadLeg(o));
            if (info.level != SecurityLevel::None) return info;
            // Without transport security those still encrypt; VMess counts as insecure.
            if (encrypts) {
                info.label = QObject::tr("Encrypted");
                info.level = SecurityLevel::Secure;
                return info;
            }
            if (protocol == "vmess") {
                info.label = QObject::tr("Insecure");
                info.level = SecurityLevel::Weak;
            }
            return info;
        }

        SecurityInfo analyzeXrayOutbound(const QJsonObject& o)
        {
            return WithPrivateServer(xrayOutboundSecurity(o), xrayOutboundAddress(o));
        }

        QJsonObject xrayOutboundIdentity(const QJsonObject& o)
        {
            const auto protocol = o["protocol"].toString();
            if (protocol.isEmpty() || isXrayInfra(protocol)) return {};
            QJsonObject id;
            id["protocol"] = protocol;
            const auto settings = o["settings"].toObject();
            QJsonObject peer;
            if (settings.contains("vnext")) peer = settings["vnext"].toArray().first().toObject();
            else if (settings.contains("servers")) peer = settings["servers"].toArray().first().toObject();
            if (!peer.isEmpty()) {
                id["server"] = peer["address"];
                id["server_port"] = peer["port"];
            }
            const auto stream = o["streamSettings"].toObject();
            QJsonObject sid;
            if (const auto network = stream["network"].toString(); !network.isEmpty()) sid["network"] = network;
            const auto security = stream["security"].toString();
            if (!security.isEmpty()) sid["security"] = security;
            if (security == "reality") {
                const auto r = stream["realitySettings"].toObject();
                if (r.contains("serverName")) sid["sni"] = r["serverName"];
                if (r.contains("fingerprint")) sid["fingerprint"] = r["fingerprint"];
            } else if (security == "tls") {
                const auto t = stream["tlsSettings"].toObject();
                if (t.contains("serverName")) sid["sni"] = t["serverName"];
                if (t.contains("fingerprint")) sid["fingerprint"] = t["fingerprint"];
            }
            if (!sid.isEmpty()) id["stream"] = sid;
            return id;
        }

        // Xray routes to the first outbound by default; pick the first real proxy.
        QJsonObject firstXrayEgress(const QJsonArray& outbounds)
        {
            for (const auto& v : outbounds) {
                if (auto obj = v.toObject(); !isXrayInfra(obj["protocol"].toString())) return obj;
            }
            return {};
        }

        bool isBlank(const QJsonValue& value)
        {
            return value.isNull() || value.isUndefined() || (value.isString() && value.toString().isEmpty()) ||
                   (value.isArray() && value.toArray().isEmpty()) || (value.isObject() && value.toObject().isEmpty());
        }

        // torrc keys reach Tor's SETCONF unescaped.
        bool isTorOptionName(const QString& key)
        {
            if (key.isEmpty()) return false;
            for (const auto c : key) {
                if (!(c >= u'A' && c <= u'Z') && !(c >= u'a' && c <= u'z') && !(c >= u'0' && c <= u'9') && c != u'_') return false;
            }
            return true;
        }

        // A pluggable-transport line ("obfs4 exec /path/to/program") makes Tor spawn that program; Tor also takes abbreviated option names.
        bool isTorPluginOption(const QString& key)
        {
            return key.size() >= 4 && (QStringLiteral("ClientTransportPlugin").startsWith(key, Qt::CaseInsensitive) ||
                                       QStringLiteral("ServerTransportPlugin").startsWith(key, Qt::CaseInsensitive));
        }

        // Removes what would make the core start a program or let tailnet peers reach this computer; true when anything went.
        bool stripLaunchers(QJsonObject& o, const QString& at, Validation::Issues& issues)
        {
            bool removed = false;
            const auto report = [&](const QString& key, const QString& message, const QString& value = {}) {
                issues << Validation::Issue{Validation::Severity::Warning, at + key, message, value};
                removed = true;
            };
            const auto strip = [&](const QString& name, const QString& message, bool showValue) {
                for (const auto& key : keysNamed(o, name)) {
                    if (isBlank(o.value(key))) continue;
                    report(key, message, showValue ? o.value(key).toString() : QString());
                    o.remove(key);
                }
            };
            // The core matches keys in any case and may read any of the spellings.
            QStringList types;
            for (const auto& key : keysNamed(o, "type")) types << o.value(key).toString();
            if (types.contains("tor")) {
                strip("executable_path",
                      QCoreApplication::translate("Validation", "Removed the Tor executable path from the imported configuration; add it back only if you trust that program."),
                      true);
                strip("extra_args",
                      QCoreApplication::translate("Validation", "Removed the Tor command-line arguments from the imported configuration: they can make Tor start other programs."),
                      false);
                strip("data_directory",
                      QCoreApplication::translate("Validation", "Removed the Tor data directory from the imported configuration: Tor reads its torrc file from there, which can make it start other programs."),
                      true);
                for (const auto& torrcKey : keysNamed(o, "torrc")) {
                    auto torrc = o.value(torrcKey).toObject();
                    bool torrcChanged = false;
                    for (const auto& key : torrc.keys()) {
                        if (!isTorOptionName(key)) {
                            report(torrcKey,
                                   QCoreApplication::translate("Validation", "Removed a Tor option with an invalid name from the imported configuration: option names use only letters, digits and underscores, like UseBridges."),
                                   key);
                        } else if (isTorPluginOption(key)) {
                            report(torrcKey + "." + key,
                                   QCoreApplication::translate("Validation", "Removed the Tor option %1 from the imported configuration: it makes Tor start a program on this computer.").arg(key),
                                   torrc.value(key).toString());
                        } else {
                            continue;
                        }
                        torrc.remove(key);
                        torrcChanged = true;
                    }
                    if (torrcChanged) o[torrcKey] = torrc;
                }
            }
            if (types.contains("openconnect")) {
                for (const auto& section : {QStringLiteral("csd"), QStringLiteral("hip"), QStringLiteral("tncc")}) {
                    for (const auto& sectionKey : keysNamed(o, section)) {
                        auto wrapper = o.value(sectionKey).toObject();
                        bool wrapperChanged = false;
                        for (const auto& key : keysNamed(wrapper, "wrapper_path")) {
                            if (isBlank(wrapper.value(key))) continue;
                            report(sectionKey + "." + key,
                                   QCoreApplication::translate("Validation", "Removed the %1 wrapper path from the imported configuration; add it back only if you trust that program.").arg(section.toUpper()),
                                   wrapper.value(key).toString());
                            wrapper.remove(key);
                            wrapperChanged = true;
                        }
                        if (wrapperChanged) o[sectionKey] = wrapper;
                    }
                }
            }
            if (types.contains("tailscale")) {
                for (const auto& key : keysNamed(o, "ssh_server")) {
                    const auto ssh = o.value(key);
                    const auto sshObject = ssh.toObject();
                    bool enabled = ssh.toBool();
                    for (const auto& enabledKey : keysNamed(sshObject, "enabled")) enabled = enabled || sshObject.value(enabledKey).toBool();
                    if (!enabled) continue;
                    report(key,
                           QCoreApplication::translate("Validation", "Removed the Tailscale SSH server from the imported configuration: it would let devices on that tailnet open a shell on this computer."));
                    o.remove(key);
                }
                strip("taildrop_directory",
                      QCoreApplication::translate("Validation", "Removed the Taildrop folder from the imported configuration: devices on that tailnet could place files there. Received files now go to the default folder."),
                      true);
            }
            return removed;
        }

        bool stripNamed(QJsonObject& o, const QString& name, const QString& at, const QString& message, bool showValue,
                        Validation::Issues& issues)
        {
            bool removed = false;
            for (const auto& key : keysNamed(o, name)) {
                if (isBlank(o.value(key))) continue;
                issues << Validation::Issue{Validation::Severity::Warning, at + key, message, showValue ? o.value(key).toString() : QString()};
                o.remove(key);
                removed = true;
            }
            return removed;
        }

        template <typename Edit>
        bool editObjectNamed(QJsonObject& o, const QString& name, const QString& at, Edit&& edit)
        {
            bool changed = false;
            for (const auto& key : keysNamed(o, name)) {
                auto inner = o.value(key).toObject();
                if (!edit(inner, at + key + QLatin1Char('.'))) continue;
                o[key] = inner;
                changed = true;
            }
            return changed;
        }

        template <typename Edit>
        bool editListNamed(QJsonObject& o, const QString& name, const QString& at, Edit&& edit)
        {
            bool changed = false;
            for (const auto& key : keysNamed(o, name)) {
                auto items = o.value(key).toArray();
                bool listChanged = false;
                for (qsizetype i = 0; i < items.size(); ++i) {
                    auto item = items.at(i).toObject();
                    if (!edit(item, QStringLiteral("%1%2[%3].").arg(at, key).arg(i))) continue;
                    items.replace(i, item);
                    listChanged = true;
                }
                if (!listChanged) continue;
                o[key] = items;
                changed = true;
            }
            return changed;
        }

        QString opensPortMessage()
        {
            return QCoreApplication::translate("Validation", "Removed from the imported configuration: it would open a port on this computer that other devices could reach.");
        }

        QString writesFileMessage()
        {
            return QCoreApplication::translate("Validation", "Removed from the imported configuration: it would write a file on this computer at a path the sender chose.");
        }

        QString xrayReverseMessage()
        {
            return QCoreApplication::translate("Validation", "Removed the reverse proxy from the imported configuration: it would let the server reach this computer and its network.");
        }

        // Every spelling must agree: the core may read any of them.
        bool isLocalSingBoxInbound(const QJsonObject& inbound)
        {
            static const QStringList localTypes{"mixed", "socks", "http", "direct", "redirect", "tproxy"};
            const auto typeKeys = keysNamed(inbound, "type");
            if (typeKeys.isEmpty()) return false;
            bool tun = true;
            bool local = true;
            for (const auto& key : typeKeys) {
                const auto t = inbound.value(key).toString();
                tun = tun && t == "tun";
                local = local && localTypes.contains(t);
            }
            if (tun) return true;
            if (!local) return false;
            // TLS can carry ACME, which answers challenges on public ports.
            for (const auto& key : keysNamed(inbound, "tls")) {
                if (!isBlank(inbound.value(key))) return false;
            }
            // The core listens on 127.0.0.1 when no address is given.
            for (const auto& key : keysNamed(inbound, "listen")) {
                const auto listen = inbound.value(key);
                if (!isBlank(listen) && !QHostAddress(listen.toString()).isLoopback()) return false;
            }
            return true;
        }

        QJsonValue withoutFilePaths(const QJsonValue& value, const QString& at, bool& removed, Validation::Issues& issues)
        {
            if (value.isArray()) {
                auto items = value.toArray();
                for (qsizetype i = 0; i < items.size(); ++i) {
                    if (items.at(i).isObject() || items.at(i).isArray()) items.replace(i, withoutFilePaths(items.at(i), QStringLiteral("%1[%2]").arg(at).arg(i), removed, issues));
                }
                return items;
            }
            if (!value.isObject()) return value;
            // Every file sing-box and Xray outbounds read a certificate, key or secret from.
            static const QStringList names{"certificate_path", "client_certificate_path", "client_key_path", "key_path", "config_path", "private_key_path",
                                           "static_key_path", "crl_path", "secret_path", "certificate_authority_path", "mca_certificate_path", "mca_key_path",
                                           "certificate_directory_path", "certificateFile", "keyFile"};
            auto o = value.toObject();
            for (const auto& key : o.keys()) {
                const auto field = at.isEmpty() ? key : at + QLatin1Char('.') + key;
                const auto inner = o.value(key);
                if (names.contains(key, Qt::CaseInsensitive)) {
                    if (isBlank(inner)) continue;
                    issues << Validation::Issue{Validation::Severity::Warning, field,
                                                QCoreApplication::translate("Validation", "File paths are not imported; paste the certificate or key into the profile instead."), inner.toString()};
                    o.remove(key);
                    removed = true;
                } else if (inner.isObject() || inner.isArray()) {
                    o[key] = withoutFilePaths(inner, field, removed, issues);
                }
            }
            return o;
        }

        // Windows signs in to the server of a network path (\\server\share) with the user's own account.
        bool isNetworkPath(const QJsonValue& value)
        {
            if (value.isArray()) {
                const auto items = value.toArray();
                return std::any_of(items.begin(), items.end(), [](const QJsonValue& item) { return isNetworkPath(item); });
            }
            const auto path = value.toString().trimmed().replace(u'\\', u'/');
            return path.startsWith(QLatin1String("//"));
        }

        bool stripNetworkPath(QJsonObject& o, const QString& at, Validation::Issues& issues)
        {
            bool removed = false;
            for (const auto& key : keysNamed(o, "path")) {
                if (!isNetworkPath(o.value(key))) continue;
                issues << Validation::Issue{Validation::Severity::Warning, at + key,
                                            QCoreApplication::translate("Validation", "File paths are not imported; paste the certificate or key into the profile instead."), o.value(key).toString()};
                o.remove(key);
                removed = true;
            }
            return removed;
        }

        // Removes what would open a port on this computer or write a file; Rawline runs a full config as it is.
        bool stripSingBoxExposure(QJsonObject& root, Validation::Issues& issues)
        {
            bool removed = false;
            for (const auto& key : keysNamed(root, "inbounds")) {
                const auto items = root.value(key).toArray();
                QJsonArray kept;
                for (qsizetype i = 0; i < items.size(); ++i) {
                    const auto inbound = items.at(i).toObject();
                    if (isLocalSingBoxInbound(inbound)) {
                        kept << items.at(i);
                        continue;
                    }
                    issues << Validation::Issue{Validation::Severity::Warning, QStringLiteral("%1[%2]").arg(key).arg(i),
                                                QCoreApplication::translate("Validation", "Removed this inbound from the imported configuration: it could let other devices connect through this computer. Only tun inbounds and local proxies that listen on 127.0.0.1 or ::1 are kept."),
                                                customValueNamed(inbound, "type").toString()};
                }
                if (kept.size() == items.size()) continue;
                root[key] = kept;
                removed = true;
            }
            removed |= stripNamed(root, "services", {}, opensPortMessage(), false, issues);
            removed |= stripNamed(root, "certificate_providers", {}, opensPortMessage(), false, issues);
            removed |= editObjectNamed(root, "log", {}, [&](QJsonObject& log, const QString& at) {
                return stripNamed(log, "output", at, writesFileMessage(), true, issues);
            });
            removed |= editObjectNamed(root, "experimental", {}, [&](QJsonObject& experimental, const QString& at) {
                bool changed = stripNamed(experimental, "clash_api", at,
                                          QCoreApplication::translate("Validation", "Removed the Clash API from the imported configuration: web pages and programs on this computer could use it to control the core, and its external_ui setting downloads files."),
                                          false, issues);
                // The core builds the V2Ray API only when it listens.
                for (const auto& key : keysNamed(experimental, "v2ray_api")) {
                    const auto api = experimental.value(key).toObject();
                    bool listens = false;
                    for (const auto& listenKey : keysNamed(api, "listen")) listens = listens || !isBlank(api.value(listenKey));
                    if (!listens) continue;
                    issues << Validation::Issue{Validation::Severity::Warning, at + key,
                                                QCoreApplication::translate("Validation", "Removed the V2Ray API from the imported configuration: Rawline's core is built without it and would not start, and it would open a statistics port on this computer."),
                                                {}};
                    experimental.remove(key);
                    changed = true;
                }
                changed |= editObjectNamed(experimental, "debug", at, [&](QJsonObject& debug, const QString& debugAt) {
                    return stripNamed(debug, "listen", debugAt, opensPortMessage(), true, issues);
                });
                changed |= editObjectNamed(experimental, "cache_file", at, [&](QJsonObject& cache, const QString& cacheAt) {
                    return stripNamed(cache, "path", cacheAt, writesFileMessage(), true, issues);
                });
                return changed;
            });
            const auto networkPaths = [&](QJsonObject& item, const QString& at) { return stripNetworkPath(item, at, issues); };
            removed |= editObjectNamed(root, "route", {}, [&](QJsonObject& route, const QString& at) { return editListNamed(route, "rule_set", at, networkPaths); });
            removed |= editObjectNamed(root, "dns", {}, [&](QJsonObject& dns, const QString& at) { return editListNamed(dns, "servers", at, networkPaths); });
            removed |= editListNamed(root, "network_namespaces", {}, [&](QJsonObject& ns, const QString& at) {
                return stripNamed(ns, "pid_file", at, writesFileMessage(), true, issues);
            });
            return removed;
        }

        // Xray reads "none" as no file.
        bool stripXrayFilePath(QJsonObject& o, const QString& name, const QString& at, Validation::Issues& issues)
        {
            bool removed = false;
            for (const auto& key : keysNamed(o, name)) {
                const auto value = o.value(key);
                if (isBlank(value) || value.toString() == "none") continue;
                issues << Validation::Issue{Validation::Severity::Warning, at + key, writesFileMessage(), value.toString()};
                o.remove(key);
                removed = true;
            }
            return removed;
        }

        // XHTTP's download leg is a stream of its own, also reachable through "extra".
        bool stripXrayKeyLog(QJsonObject& stream, const QString& at, Validation::Issues& issues)
        {
            bool removed = false;
            for (const auto& name : {QStringLiteral("tlsSettings"), QStringLiteral("realitySettings")}) {
                removed |= editObjectNamed(stream, name, at, [&](QJsonObject& security, const QString& securityAt) {
                    return stripXrayFilePath(security, "masterKeyLog", securityAt, issues);
                });
            }
            const auto stripDownload = [&](QJsonObject& o, const QString& oAt) {
                return editObjectNamed(o, "downloadSettings", oAt, [&](QJsonObject& download, const QString& downloadAt) {
                    return stripXrayKeyLog(download, downloadAt, issues);
                });
            };
            for (const auto& name : {QStringLiteral("xhttpSettings"), QStringLiteral("splithttpSettings")}) {
                removed |= editObjectNamed(stream, name, at, [&](QJsonObject& xhttp, const QString& xhttpAt) {
                    bool changed = stripDownload(xhttp, xhttpAt);
                    changed |= editObjectNamed(xhttp, "extra", xhttpAt, stripDownload);
                    return changed;
                });
            }
            removed |= editObjectNamed(stream, "finalmask", at, [&](QJsonObject& finalmask, const QString& finalmaskAt) {
                return StripXrayFinalmaskKeyLog(finalmask, finalmaskAt, issues);
            });
            return removed;
        }

        bool stripXrayOutbound(QJsonObject& outbound, const QString& at, Validation::Issues& issues)
        {
            bool removed = editObjectNamed(outbound, "settings", at, [&](QJsonObject& settings, const QString& settingsAt) {
                return stripNamed(settings, "reverse", settingsAt, xrayReverseMessage(), false, issues);
            });
            removed |= editObjectNamed(outbound, "streamSettings", at, [&](QJsonObject& stream, const QString& streamAt) {
                return stripXrayKeyLog(stream, streamAt, issues);
            });
            return removed;
        }

        bool stripXrayExposure(QJsonObject& root, Validation::Issues& issues)
        {
            bool removed = stripNamed(root, "inbounds", {},
                                      QCoreApplication::translate("Validation", "Removed the inbounds from the imported configuration: Rawline adds its own local inbound, and these could let other devices connect through this computer."),
                                      false, issues);
            removed |= stripNamed(root, "api", {}, opensPortMessage(), false, issues);
            removed |= stripNamed(root, "metrics", {}, opensPortMessage(), false, issues);
            removed |= stripNamed(root, "reverse", {}, xrayReverseMessage(), false, issues);
            // Xray runs inside the core process and applies "env" with os.Setenv.
            removed |= stripNamed(root, "env", {},
                                  QCoreApplication::translate("Validation", "Removed the environment variables from the imported configuration: they would apply to Rawline's core and to the programs it starts."),
                                  false, issues);
            // The geodata updater swaps files in the asset folder, which is Rawline's own folder.
            removed |= stripNamed(root, "geodata", {},
                                  QCoreApplication::translate("Validation", "Removed the geodata updater from the imported configuration: it would download files from addresses the sender chose and replace files in Rawline's folder."),
                                  false, issues);
            removed |= editObjectNamed(root, "routing", {}, [&](QJsonObject& routing, const QString& at) {
                return editListNamed(routing, "rules", at, [&](QJsonObject& rule, const QString& ruleAt) {
                    return stripNamed(rule, "webhook", ruleAt,
                                      QCoreApplication::translate("Validation", "Removed the webhook from this routing rule: it would send the details of every matching connection to an address the sender chose."),
                                      false, issues);
                });
            });
            removed |= editObjectNamed(root, "log", {}, [&](QJsonObject& log, const QString& at) {
                bool changed = stripXrayFilePath(log, "access", at, issues);
                changed |= stripXrayFilePath(log, "error", at, issues);
                return changed;
            });
            removed |= editListNamed(root, "outbounds", {}, [&](QJsonObject& outbound, const QString& at) {
                return stripXrayOutbound(outbound, at, issues);
            });
            return removed;
        }

        // A // or /* outside a string; one inside (an https:// URL) is no comment.
        bool hasJsonComment(const QString& text)
        {
            bool inString = false;
            for (qsizetype i = 0; i < text.size(); ++i) {
                const auto c = text.at(i);
                if (inString) {
                    if (c == u'\\') ++i;
                    else if (c == u'"') inString = false;
                } else if (c == u'"') {
                    inString = true;
                } else if (c == u'/' && i + 1 < text.size() && (text.at(i + 1) == u'/' || text.at(i + 1) == u'*')) {
                    return true;
                }
            }
            return false;
        }
    } // namespace

    QJsonObject Custom::DisplaySingBoxOutbound() const {
        const auto object = QString2QJsonObject(config);
        if (type != CustomFullConfig) return object;
        return resolveSingBoxEgress(object["outbounds"].toArray(), object["route"].toObject()["final"].toString(), 16);
    }

    QString Custom::DisplaySingBoxType() const {
        const auto object = DisplaySingBoxOutbound();
        auto protocol = object["type"].toString();
        if (protocol.isEmpty()) return type == CustomFullConfig ? "Custom Config" : "Custom Outbound";
        if (protocol != "custom") {
            std::shared_ptr<outbound> parsed(NewOutboundByType(protocol));
            if (parsed && !parsed->invalid) {
                parsed->ParseFromJson(object);
                const auto label = parsed->DisplayType();
                if (!label.isEmpty()) return label;
            }
        }
        protocol[0] = protocol[0].toUpper();
        return protocol;
    }

    bool Custom::StreamProtocol() {
        QString protocol;
        if (type == CustomOutbound || type == CustomFullConfig) protocol = DisplaySingBoxOutbound()["type"].toString();
        else if (type == CustomXrayOutbound || type == CustomXrayFullConfig) protocol = DisplayXrayOutbound()["protocol"].toString();
        protocol = protocol.toLower();
        return protocol == "vless" || protocol == "vmess" || protocol == "trojan";
    }

    QString Custom::DisplayXrayType() const {
        if (type == CustomXrayFullConfig) {
            QSet<QString> protocols;
            for (const auto &server : XrayBalancers::Pool(QString2QJsonObject(config))) protocols << server["protocol"].toString();
            // An auto-select over servers of different protocols has no single one to name.
            if (protocols.size() > 1) return "Xray";
        }
        auto protocol = DisplayXrayOutbound()["protocol"].toString();
        if (protocol.isEmpty()) return "Custom Xray Config";
        if (protocol == "vless") return "VLESS";
        // Xray's hysteria is always version 2.
        if (protocol == "hysteria" || protocol == "hysteria2" || protocol == "hy2") return "Hysteria 2";
        if (protocol != "custom") {
            std::shared_ptr<outbound> native(NewOutboundByType(protocol));
            if (native && !native->invalid) {
                const auto label = native->DisplayType();
                if (!label.isEmpty()) return label;
            }
        }
        protocol[0] = protocol[0].toUpper();
        return protocol;
    }

    QJsonObject Custom::DisplayXrayOutbound() const {
        const auto object = QString2QJsonObject(config);
        if (type != CustomXrayFullConfig) return object;
        const auto outbounds = object["outbounds"].toArray();
        const auto routing = object["routing"].toObject();
        for (const auto &value : routing["rules"].toArray()) {
            const auto rule = value.toObject();
            const auto tag = rule["outboundTag"].toString();
            for (const auto &outbound : outbounds) {
                const auto candidate = outbound.toObject();
                if (!tag.isEmpty() && candidate["tag"].toString() == tag && !isXrayInfra(candidate["protocol"].toString())) return candidate;
            }
            for (const auto &entry : routing["balancers"].toArray()) {
                const auto balancer = entry.toObject();
                if (rule["balancerTag"].toString().isEmpty() || rule["balancerTag"] != balancer["tag"]) continue;
                for (const auto &selector : balancer["selector"].toArray())
                    for (const auto &outbound : outbounds) {
                        const auto candidate = outbound.toObject();
                        if (candidate["tag"].toString().startsWith(selector.toString()) && !isXrayInfra(candidate["protocol"].toString())) return candidate;
                    }
            }
        }
        return firstXrayEgress(outbounds);
    }

    bool StripForeignFilePaths(QJsonObject& object, const QString& at, Validation::Issues& issues)
    {
        bool removed = false;
        const auto cleaned = withoutFilePaths(object, at.endsWith(QLatin1Char('.')) ? at.chopped(1) : at, removed, issues).toObject();
        if (removed) object = cleaned;
        return removed;
    }

    bool StripXrayStreamKeyLog(QJsonObject& stream, const QString& at, Validation::Issues& issues)
    {
        return stripXrayKeyLog(stream, at, issues);
    }

    namespace Checks {
        QString CustomConfig(const QString& subtype, const QString& text)
        {
            if (auto message = Validation::JsonObject(text, Validation::Empty::Required); !message.isEmpty()) {
                if (!hasJsonComment(text)) return message;
                return message + QLatin1Char(' ') + QCoreApplication::translate("Validation", "Comments are not allowed in the JSON.");
            }
            const auto root = QJsonDocument::fromJson(text.toUtf8()).object();
            if (subtype == Custom::CustomOutbound && customValueNamed(root, "type").toString().trimmed().isEmpty()) {
                return QCoreApplication::translate("Validation", "Add the outbound type, for example \"type\": \"socks\".");
            }
            if (subtype == Custom::CustomXrayOutbound && customValueNamed(root, "protocol").toString().trimmed().isEmpty()) {
                return QCoreApplication::translate("Validation", "Add the protocol, for example \"protocol\": \"vless\".");
            }
            if (subtype == Custom::CustomFullConfig || subtype == Custom::CustomXrayFullConfig) {
                if (const auto outbounds = customValueNamed(root, "outbounds"); !outbounds.isUndefined() && !outbounds.isArray()) {
                    return QCoreApplication::translate("Validation", "\"outbounds\" must be a list, for example \"outbounds\": [].");
                }
            }
            return {};
        }
    }

    void Custom::Validate(Validation::Issues& issues)
    {
        outbound::Validate(issues);
        const QStringList subtypes{CustomOutbound, CustomFullConfig, CustomXrayOutbound, CustomXrayFullConfig};
        if (!subtypes.contains(type)) {
            // OneOf trims, but Build() and the strip compare exactly.
            auto subtypeMessage = Validation::OneOf(type, subtypes, Validation::Empty::Required);
            if (subtypeMessage.isEmpty()) subtypeMessage = QCoreApplication::translate("Validation", "Must not contain spaces.");
            issues << Validation::Issue{Validation::Severity::Error, "subtype", subtypeMessage, type};
            return;
        }
        if (const auto message = Checks::CustomConfig(type, config); !message.isEmpty()) {
            issues << Validation::Issue{Validation::Severity::Error, "config", message, {}};
        }
        const auto root = QString2QJsonObject(config);
        if (type == CustomXrayOutbound) {
            Checks::XrayXHTTPDownloadLeg(issues, {}, root);
        } else if (type == CustomXrayFullConfig) {
            for (const auto& key : keysNamed(root, "outbounds")) {
                const auto items = root.value(key).toArray();
                for (qsizetype i = 0; i < items.size(); ++i) {
                    Checks::XrayXHTTPDownloadLeg(issues, QStringLiteral("%1[%2].").arg(key).arg(i), items.at(i).toObject());
                }
            }
        }
    }

    namespace
    {
        // A share link taken apart: who to connect to, and the stream in the words of a VLESS link, which Xray's formats share.
        struct SharedServer
        {
            QString protocol;
            QUrlQuery stream;
        };

        void addText(QUrlQuery& query, const QString& key, const QString& value)
        {
            if (value.trimmed().isEmpty()) return;
            query.removeAllQueryItems(key);
            query.addQueryItem(key, queryLiteral(value));
        }

        QString streamLink(const QUrlQuery& query)
        {
            return QStringLiteral("vless://x@127.0.0.1:1?") + query.toString(QUrl::FullyEncoded).replace('+', QLatin1String("%2B"));
        }

        QJsonObject v2rayNObject(const QString& link)
        {
            const QString payload = SubStrBefore(SubStrAfter(link, "://"), "#");
            QString text = DecodeB64IfValid(payload);
            if (text.isEmpty()) text = DecodeB64IfValid(payload, QByteArray::Base64UrlEncoding);
            return text.isEmpty() ? QJsonObject{} : QString2QJsonObject(text);
        }

        // v2rayN's VMess object: "type" is the mode of XHTTP and gRPC and the disguise of TCP and mKCP, whose seed is in "path".
        QUrlQuery v2rayNStream(const QJsonObject& object)
        {
            const auto extra = object.contains("rawlineExtra") ? object["rawlineExtra"].toString() : object["throneExtra"].toString();
            QUrlQuery query(extra);
            const auto text = [&](const char* key) { return object[QLatin1String(key)].toVariant().toString().trimmed(); };
            const auto network = NormalizeXrayNetwork(text("net"));
            const auto kind = text("type");
            query.removeAllQueryItems("type");
            addText(query, "type", network);
            if (network == "kcp") addText(query, "seed", text("path"));
            else addText(query, network == "grpc" ? "serviceName" : "path", text("path"));
            addText(query, "host", text("host"));
            if (network == "xhttp" || network == "grpc") {
                if (kind != "none") addText(query, "mode", kind);
            } else {
                addText(query, "headerType", kind);
            }
            if (const auto value = object["extra"]; value.isObject()) addText(query, "extra", QJsonObject2QString(value.toObject(), true));
            else addText(query, "extra", value.toString());

            query.removeAllQueryItems("security");
            const auto security = text("tls").toLower();
            if (security != "tls" && security != "reality") return query;
            addText(query, "security", security);
            for (const auto* key : {"sni", "alpn", "fp", "pcs", "vcn", "ech", "cs", "fm", "pbk", "sid", "spx", "pqv"}) addText(query, key, text(key));
            // v2rayN itself sends the Host as the name when the link gives none.
            const auto host = text("host").section(u',', 0, 0).section(u':', 0, 0).trimmed();
            if (!query.hasQueryItem("sni") && !host.isEmpty() && !IsIpAddress(host) && Validation::Host(host).isEmpty()) addText(query, "sni", host);
            return query;
        }

        bool streamNeedsXray(const QString& protocol, const QUrlQuery& query)
        {
            const auto network = NormalizeXrayNetwork(query.queryItemValue("type").trimmed());
            if (network == "xhttp" || network == "kcp" || network == "xdrive") return true;
            // HTTP/2 and QUIC are only in sing-box now.
            if (!network.isEmpty() && !XrayNetworks.contains(network)) return false;
            const auto has = [&](const char* key) { return !query.queryItemValue(key).trimmed().isEmpty(); };
            if (has("fm") || has("finalmask") || has("vcn")) return true;
            const auto security = query.queryItemValue("security").trimmed().toLower();
            if (security == "reality" && (has("pqv") || protocol == "vmess")) return Checks::XrayRealityNetwork(security, network).isEmpty();
            const bool raw = network.isEmpty() || network == "raw";
            // sing-box speaks the HTTP disguise of TCP only without TLS.
            const bool disguised = raw && query.queryItemValue("headerType") == "http";
            if (disguised && security == "tls") return true;
            // sing-box gives Shadowsocks no transport or TLS of its own.
            return protocol == "shadowsocks" && !has("plugin") && (!raw || disguised || security == "tls" || security == "reality");
        }

        std::optional<SharedServer> sharedStream(const QString& link)
        {
            SharedServer server;
            const auto scheme = link.section(QStringLiteral("://"), 0, 0).toLower();
            if (scheme == "vmess") server.protocol = "vmess";
            else if (scheme == "trojan") server.protocol = "trojan";
            else if (scheme == "ss") server.protocol = "shadowsocks";
            else return std::nullopt;
            if (scheme == "vmess") {
                if (const auto object = v2rayNObject(link); !object.isEmpty()) {
                    server.stream = v2rayNStream(object);
                    return server;
                }
            }
            const QUrl url(link);
            if (!url.isValid()) return std::nullopt;
            server.stream = QUrlQuery(url.query());
            // Trojan is TLS unless the link says otherwise.
            if (scheme == "trojan" && server.stream.queryItemValue("security").trimmed().isEmpty()) addText(server.stream, "security", "tls");
            return server;
        }

        QJsonObject xrayServer(const QString& protocol, const QString& address, int port, const QString& secret, const QString& method)
        {
            QJsonObject settings{{"address", toAceHost(address)}, {"port", port}};
            if (protocol == "vmess") {
                settings["id"] = secret;
                settings["security"] = method.trimmed().isEmpty() ? QStringLiteral("auto") : method.trimmed().toLower();
            } else {
                settings["password"] = secret;
                if (protocol == "shadowsocks") settings["method"] = method;
            }
            return settings;
        }
    }

    bool Custom::LinkNeedsXray(const QString& link)
    {
        const auto server = sharedStream(link);
        return server && streamNeedsXray(server->protocol, server->stream);
    }

    bool Custom::ParseFromLink(const QString& link)
    {
        auto shared = sharedStream(link);
        if (!shared) return false;
        const auto& protocol = shared->protocol;
        QString address, secret, method;
        int port = 0;
        if (const auto object = protocol == "vmess" ? v2rayNObject(link) : QJsonObject{}; !object.isEmpty()) {
            address = object["add"].toString();
            port = object["port"].toVariant().toInt();
            secret = object["id"].toString();
            method = object["scy"].toString();
            name = object["ps"].toString();
        } else if (protocol == "shadowsocks") {
            shadowsocks server;
            if (!server.ParseFromLink(link)) return false;
            address = server.server;
            port = server.server_port;
            secret = server.password;
            method = server.method;
            name = server.name;
        } else {
            const QUrl url(link);
            address = url.host();
            port = url.port(443);
            secret = protocol == "vmess" ? url.userName(QUrl::FullyDecoded) : QUrl::fromPercentEncoding(url.userInfo(QUrl::FullyEncoded).toUtf8());
            method = shared->stream.queryItemValue("encryption");
            name = url.fragment(QUrl::FullyDecoded);
        }
        if (address.isEmpty() || port <= 0 || secret.isEmpty()) return false;
        xrayStreamSetting stream;
        if (!stream.ParseFromLink(streamLink(shared->stream))) return false;
        type = CustomXrayOutbound;
        config = QJsonObject2QString(QJsonObject{{"protocol", protocol}, {"settings", xrayServer(protocol, address, port, secret, method)},
                                                 {"streamSettings", stream.ExportToJson()}}, false);
        return true;
    }

    bool Custom::ClashNeedsXray(const clash::Proxies& object)
    {
        return (object.type == "vmess" || object.type == "trojan") && NormalizeXrayNetwork(QString::fromStdString(object.network)) == "xhttp";
    }

    bool Custom::ParseFromClash(const clash::Proxies& object)
    {
        if (!ClashNeedsXray(object) || !outbound::ParseFromClash(object)) return false;
        const auto protocol = QString::fromStdString(object.type);
        const auto secret = QString::fromStdString(protocol == "vmess" ? object.uuid : object.password);
        if (server.isEmpty() || server_port <= 0 || secret.isEmpty()) return false;
        xrayStreamSetting stream;
        auto entry = object;
        if (protocol == "trojan") entry.tls.value = true;
        if (!stream.ParseFromClash(entry)) return false;
        type = CustomXrayOutbound;
        config = QJsonObject2QString(QJsonObject{{"protocol", protocol},
                                                 {"settings", xrayServer(protocol, server, server_port, secret, QString::fromStdString(object.cipher))},
                                                 {"streamSettings", stream.ExportToJson()}}, false);
        return true;
    }

    QString Custom::SingBoxXrayLink(const QJsonObject& outbound)
    {
        static const QHash<QString, QString> schemes{{"vless", "vless"}, {"vmess", "vmess"}, {"trojan", "trojan"}, {"shadowsocks", "ss"}};
        const auto transport = outbound["transport"].toObject();
        const auto network = NormalizeXrayNetwork(transport["type"].toString().trimmed());
        const auto scheme = schemes.value(outbound["type"].toString());
        if (scheme.isEmpty() || (network != "xhttp" && network != "kcp")) return {};
        QUrlQuery query;
        addText(query, "type", network);
        const auto first = [](const QJsonValue& value) { return value.isArray() ? value.toArray().first().toString() : value.toString(); };
        addText(query, "host", first(transport["host"]));
        addText(query, "path", transport["path"].toString());
        addText(query, "mode", transport["mode"].toString());
        addText(query, "seed", transport["seed"].toString());
        addText(query, "headerType", transport["header_type"].toString());
        // The forks write Xray's own options in sing-box's spelling: x_padding_bytes is xPaddingBytes.
        const std::function<QJsonObject(const QJsonObject&, bool)> camel = [&camel](const QJsonObject& from, bool top) {
            static const QStringList known{"type", "host", "path", "mode", "seed", "header_type"};
            QJsonObject to;
            for (auto it = from.begin(); it != from.end(); ++it) {
                if (top && known.contains(it.key())) continue;
                auto parts = it.key().split('_', Qt::SkipEmptyParts);
                for (qsizetype i = 1; i < parts.size(); ++i) parts[i][0] = parts[i][0].toUpper();
                const bool names = it.key() == "headers";
                const QJsonValue value = it.value();
                to[parts.join(QString())] = value.isObject() && !names ? QJsonValue(camel(value.toObject(), false)) : value;
            }
            return to;
        };
        if (network == "xhttp") {
            if (const auto extra = camel(transport, true); !extra.isEmpty()) addText(query, "extra", QJsonObject2QString(extra, true));
        }
        const auto tls = outbound["tls"].toObject();
        const auto reality = tls["reality"].toObject();
        if (reality["enabled"].toBool()) {
            addText(query, "security", "reality");
            addText(query, "pbk", reality["public_key"].toString());
            addText(query, "sid", first(reality["short_id"]));
        } else {
            addText(query, "security", tls["enabled"].toBool() ? "tls" : "none");
        }
        addText(query, "sni", tls["server_name"].toString());
        addText(query, "alpn", QJsonArray2QListString(tls["alpn"].isArray() ? tls["alpn"].toArray() : QJsonArray{tls["alpn"]}).join(','));
        addText(query, "fp", tls["utls"].toObject()["fingerprint"].toString());
        addText(query, "encryption", outbound["type"] == "vmess" ? outbound["security"].toString() : outbound["encryption"].toString());
        addText(query, "flow", outbound["flow"].toString());

        QUrl url;
        url.setScheme(scheme);
        const auto secret = outbound[outbound.contains("uuid") ? "uuid" : "password"].toString();
        url.setUserName(scheme == "ss" ? outbound["method"].toString() : secret, QUrl::DecodedMode);
        if (scheme == "ss") url.setPassword(secret, QUrl::DecodedMode);
        url.setHost(outbound["server"].toString());
        url.setPort(outbound["server_port"].toInt());
        url.setFragment(outbound["tag"].toString(), QUrl::DecodedMode);
        url.setQuery(query.toString(QUrl::FullyEncoded).replace('+', QLatin1String("%2B")), QUrl::TolerantMode);
        return url.toString(QUrl::FullyEncoded);
    }

    QString Custom::GetAddress()
    {
        if (type == CustomOutbound) return QString2QJsonObject(config)["server"].toString();
        // EffectiveSecurity's private-server check reads this, so it must be the destination Xray dials.
        if (type == CustomXrayOutbound) return xrayOutboundAddress(QString2QJsonObject(config));
        // A full config's address is that of the egress it routes to, as the list shows it.
        if (type == CustomFullConfig) return DisplaySingBoxOutbound()["server"].toString();
        if (type == CustomXrayFullConfig) return xrayOutboundAddress(DisplayXrayOutbound());
        return {};
    }

    QString Custom::DisplayAddress()
    {
        if (type == CustomOutbound) {
            const auto obj = QString2QJsonObject(config);
            return ::DisplayAddress(obj["server"].toString(), obj["server_port"].toInt());
        }
        if (type == CustomFullConfig) {
            const auto obj = DisplaySingBoxOutbound();
            return ::DisplayAddress(obj["server"].toString(), obj["server_port"].toInt());
        }
        if (type == CustomXrayFullConfig) {
            // One server's address would pass an auto-select off as that server.
            if (const auto pool = XrayBalancers::Pool(QString2QJsonObject(config)); pool.size() > 1)
                return RuText("Автовыбор · серверов: %1").arg(pool.size());
        }
        if (type == CustomXrayOutbound || type == CustomXrayFullConfig) {
            const auto outbound = type == CustomXrayOutbound ? QString2QJsonObject(config) : DisplayXrayOutbound();
            if (const auto peer = xrayOutboundPeer(outbound); !peer.isEmpty()) {
                return ::DisplayAddress(xrayAgreed(peer, "address").toString(), xrayAgreed(peer, "port").toInt());
            }
        }
        return {};
    }

    SecurityInfo Custom::GetSecurity()
    {
        if (type == CustomOutbound) {
            return analyzeSingBoxOutbound(QString2QJsonObject(config));
        }
        if (type == CustomFullConfig) {
            const auto obj = QString2QJsonObject(config);
            const auto egress = resolveSingBoxEgress(obj["outbounds"].toArray(),
                                                     obj["route"].toObject()["final"].toString(), 5);
            return egress.isEmpty() ? SecurityInfo{} : analyzeSingBoxOutbound(egress);
        }
        if (type == CustomXrayOutbound) {
            return analyzeXrayOutbound(QString2QJsonObject(config));
        }
        if (type == CustomXrayFullConfig) {
            const auto obj = QString2QJsonObject(config);
            const auto egress = firstXrayEgress(obj["outbounds"].toArray());
            return egress.isEmpty() ? SecurityInfo{} : analyzeXrayOutbound(egress);
        }
        return {};
    }

    QString Custom::RouteOutboundConfig() const {
        if (type != CustomXrayFullConfig) return {};
        static const QStringList local{"", "freedom", "blackhole", "dns", "loopback"};
        QJsonObject chosen;
        const auto outbounds = QString2QJsonObject(config)["outbounds"].toArray();
        for (const auto &item : outbounds)
            if (item.toObject()["tag"].toString() == "proxy") { chosen = item.toObject(); break; }
        if (chosen.isEmpty())
            for (const auto &item : outbounds)
                if (!local.contains(item.toObject()["protocol"].toString())) { chosen = item.toObject(); break; }
        if (chosen.isEmpty() || local.contains(chosen["protocol"].toString())) return {};
        if (!chosen["proxySettings"].toObject()["tag"].toString().isEmpty() ||
            !chosen["streamSettings"].toObject()["sockopt"].toObject()["dialerProxy"].toString().isEmpty()) return {};
        chosen.remove("tag");
        return QString::fromUtf8(QJsonDocument(chosen).toJson(QJsonDocument::Compact));
    }

    QJsonObject Custom::ExportIdentity()
    {
        QJsonObject ob;
        if (type == CustomOutbound) {
            ob = singBoxOutboundIdentity(QString2QJsonObject(config));
        } else if (type == CustomFullConfig) {
            const auto obj = QString2QJsonObject(config);
            const auto egress = resolveSingBoxEgress(obj["outbounds"].toArray(),
                                                     obj["route"].toObject()["final"].toString(), 5);
            if (!egress.isEmpty()) ob = singBoxOutboundIdentity(egress);
        } else if (type == CustomXrayOutbound) {
            ob = xrayOutboundIdentity(QString2QJsonObject(config));
        } else if (type == CustomXrayFullConfig) {
            const auto obj = QString2QJsonObject(config);
            const auto egress = firstXrayEgress(obj["outbounds"].toArray());
            if (!egress.isEmpty()) ob = xrayOutboundIdentity(egress);
        }
        if (ob.isEmpty()) return ExportToJson();
        return QJsonObject{{"subtype", type}, {"ob", ob}};
    }

    void Custom::StripForeignState(Validation::Issues& issues)
    {
        auto root = QString2QJsonObject(config);
        bool removed = false;
        if (type == CustomXrayOutbound) {
            removed = stripXrayOutbound(root, {}, issues);
        } else if (type == CustomXrayFullConfig) {
            removed = stripXrayExposure(root, issues);
        } else if (type == CustomFullConfig) {
            removed = stripSingBoxExposure(root, issues);
            for (const auto& list : {QStringLiteral("outbounds"), QStringLiteral("endpoints")}) {
                removed |= editListNamed(root, list, {}, [&](QJsonObject& item, const QString& at) { return stripLaunchers(item, at, issues); });
            }
        } else {
            // Build() hands every other subtype to the core as a sing-box outbound.
            removed = stripLaunchers(root, {}, issues);
        }
        removed |= StripForeignFilePaths(root, {}, issues);
        if (removed) config = QJsonObject2QString(root, false);
    }
}

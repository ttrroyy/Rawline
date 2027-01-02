#include "include/global/RuText.h"
#include "include/configs/DnsRules.h"
#include "include/configs/generate.h"
#include "include/configs/common/XrayBalancers.h"
#include "include/configs/outbounds/qwdtt.h"
#include "include/configs/outbounds/sstp.h"
#include "include/configs/outbounds/csqtt.h"
#include "include/configs/outbounds/openflux.h"
#include "include/configs/outbounds/olcrtc.h"
#include "include/configs/outbounds/native.h"
#include "include/configs/common/OutboundFactory.h"
#include "include/api/RPC.h"
#include "include/configs/AutoSelectorPlan.h"
#include "include/configs/sub/ProviderRouting.h"
#include "include/configs/sub/warp.h"
#include "include/configs/common/ResolverSource.h"
#include "include/configs/common/utils.h"
#include "include/configs/outbounds/tor.h"
#include "include/global/Configs.hpp"

#include <utility>
#include <atomic>
#include <QApplication>
#include <QFileInfo>
#include <QHostAddress>
#include <QNetworkInterface>
#include "include/global/LocalNetwork.hpp"
#include <QMutex>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QThreadPool>


#include "include/database/GroupsRepo.h"
#include "include/database/IpListsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/RoutesRepo.h"


#include "include/database/entities/Profile.h"
#include "include/global/OtpPlaceholder.hpp"
#include "include/global/RunningProfiles.hpp"
#include "include/global/VpnCredentialOverride.hpp"
#ifdef Q_OS_LINUX
#include "include/sys/linux/systemChecks.h"
#endif

#include <algorithm>
#include <optional>
#include <string_view>
#include <srslist.h>

namespace {
    std::string_view ruleSetUrl(std::string_view key) {
        auto it = std::lower_bound(ruleSetList.begin(), ruleSetList.end(), key,
            [](const auto& e, std::string_view k) { return e.first < k; });
        return (it != ruleSetList.end() && it->first == key) ? it->second : std::string_view{};
    }

}

namespace Configs {
    namespace {

        // ------------------------------------------------------------- tags
        namespace tags {
            constexpr auto proxy = "proxy";
            constexpr auto direct = "direct";
            constexpr auto warpBypass = "warp-bypass";
            // Not bridgePrefix below, which names the unrelated sing-box <-> Xray socks bridges.
            constexpr auto l3Direct = "l3-direct";

            constexpr auto dnsRemote = "dns-remote";
            constexpr auto dnsDirect = "dns-direct";
            constexpr auto dnsLocal = "dns-local";
            constexpr auto dnsFake = "dns-fake";
            constexpr auto dnsTailscale = "dns-tailscale";
            constexpr auto dnsHosts = "dns-hosts";
            constexpr auto dnsVpnPrefix = "dns-vpn";
            constexpr auto dnsEchPrefix = "dns-ech";

            constexpr auto dnsIn = "dns-in";
            constexpr auto dnsSystem = "dns-system";
            constexpr auto mixedIn = "mixed-in";
            constexpr auto tunIn = "tun-in";
            constexpr auto xrayFullConfigIn = XrayBalancers::kBridgeTag;
            // The full Xray config's inbound for traffic a client rule sends to proxy, and the outbound that reaches it.
            constexpr auto xrayExplicitIn = "rawline-bridge-rules";
            constexpr auto proxyExplicit = "proxy-rules";

            constexpr auto adblockRuleSet = "rawline-adblocksingbox";
            constexpr auto privateRangesRuleSet = "rawline-private-ranges";

            constexpr auto mainChainPrefix = "config";
            constexpr auto routeChainPrefix = "route";
            constexpr auto auxEndpointPrefix = "aux";
            constexpr auto poolChainPrefix = "pool";
            constexpr auto selectorUpstreamPrefix = "upstream";
            constexpr auto chainSelector = "auto-selector";
            constexpr auto testChainPrefix = "proxy";
            constexpr auto testXrayFullPrefix = "xrayfull";
            constexpr auto bridgePrefix = "bridge";
        }

        QString hopTag(const QString &prefix, int index) { return prefix + "-" + Int2String(index); }

        // Pool members bridging into one shared upstream repeat its ingress tag.
        QString bridgeTagFor(const QList<QString> &singIngressTags, qsizetype idx) {
            const auto &ingress = singIngressTags[idx];
            const auto repeats = std::count(singIngressTags.cbegin(), singIngressTags.cbegin() + idx, ingress);
            const auto tag = QString(tags::bridgePrefix) + "-" + ingress;
            return repeats == 0 ? tag : tag + "-" + Int2String(static_cast<int>(repeats));
        }

        // -------------------------------------------------- prefixed selectors

        struct DomainSelectors {
            QJsonArray ruleSets;
            QJsonArray domains;
            QJsonArray suffixes;
            QJsonArray keywords;
            QJsonArray regexes;

            [[nodiscard]] bool hasInlineConditions() const {
                return !domains.isEmpty() || !suffixes.isEmpty() || !keywords.isEmpty() || !regexes.isEmpty();
            }
        };

        struct SelectorSink {
            QJsonArray *ruleSets = nullptr;
            QJsonArray *domains = nullptr;
            QJsonArray *suffixes = nullptr;
            QJsonArray *keywords = nullptr;
            QJsonArray *regexes = nullptr;
            QJsonArray *ipCIDRs = nullptr;
        };

        SelectorSink sinkFor(DomainSelectors &selectors) {
            return {
                .ruleSets = &selectors.ruleSets,
                .domains = &selectors.domains,
                .suffixes = &selectors.suffixes,
                .keywords = &selectors.keywords,
                .regexes = &selectors.regexes,
            };
        }

        void parseSelectorList(const QStringList &items, const SelectorSink &sink) {
            const std::pair<QLatin1String, QJsonArray *> kinds[] = {
                {QLatin1String("ruleset:"), sink.ruleSets},
                {QLatin1String("domain:"), sink.domains},
                {QLatin1String("suffix:"), sink.suffixes},
                {QLatin1String("keyword:"), sink.keywords},
                {QLatin1String("regex:"), sink.regexes},
                {QLatin1String("ip:"), sink.ipCIDRs},
            };
            for (const auto &rawItem : items) {
                const QString item = rawItem.trimmed();
                for (const auto &[prefix, target] : kinds) {
                    if (!item.startsWith(prefix)) continue;
                    const QString value = item.mid(prefix.size()).trimmed();
                    if (target != nullptr && !value.isEmpty()) *target << value;
                    break;
                }
            }
        }

        // ---------------------------------------------------------- build state

        struct DNSDeps {
            bool needDirectDnsRules = false;
            DomainSelectors direct;
            bool needProxyDnsRules = false;
            DomainSelectors proxy;
            // The user's DNS rules that can be used, with their sites; the catalog lists are in neededRuleSets.
            QList<std::pair<DnsRule, DomainSelectors>> user;
        };

        struct TunDeps {
            QJsonArray directIPSets;
            QJsonArray directIPCIDRs;
            QStringList bypassedPrivateRanges;
            bool privateRangesAsRuleSet = false;
        };

        struct RoutingDeps {
            QStringList neededRuleSets;
            std::map<int, QString> outboundMap;
            struct RouteOutboundGroup {
                QList<int> hopIDs;
                std::shared_ptr<Profile> chainWrapper;
                std::shared_ptr<Profile> profile;
            };
            QList<RouteOutboundGroup> routeOutboundGroups;
            struct AuxEndpointGroup {
                QList<int> hopIDs;
                QList<int> innerHopIndexes;
                std::shared_ptr<Profile> endpoint;
            };
            QList<AuxEndpointGroup> auxEndpointGroups;
            QList<QString> endpointRuleTags;
        };

        struct BuildPrerequisites {
            DNSDeps dns;
            TunDeps tun;
            RoutingDeps routing;
        };

        struct coreBridgeConfig {
            bool needed = false;
            int port = -1;
            QString auth;
            QString host = "127.0.0.1";
        };

        // "192.168.1.0/24" for every IPv4 address of an active, non-loopback interface.
        QStringList localIPv4Networks(const QString &onlyAddress = {}) {
            QStringList networks;
            for (const auto &iface : QNetworkInterface::allInterfaces()) {
                if (!(iface.flags() & QNetworkInterface::IsUp) || (iface.flags() & QNetworkInterface::IsLoopBack)) continue;
                for (const auto &entry : iface.addressEntries()) {
                    const auto ip = entry.ip();
                    const int length = entry.prefixLength();
                    if (!onlyAddress.isEmpty() && (ip.toString() != onlyAddress ||
                        !((length >= 8 && ip.isInSubnet(QHostAddress("10.0.0.0"), 8)) ||
                          (length >= 12 && ip.isInSubnet(QHostAddress("172.16.0.0"), 12)) ||
                          (length >= 16 && ip.isInSubnet(QHostAddress("192.168.0.0"), 16))))) continue;
                    if (ip.protocol() != QAbstractSocket::IPv4Protocol || length < 8 || length > 32) continue;
                    const quint32 mask = length == 32 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> length);
                    const auto network = QHostAddress(ip.toIPv4Address() & mask).toString() + "/" + QString::number(length);
                    if (!networks.contains(network)) networks << network;
                }
            }
            return networks;
        }

        struct BuildContext {
            std::shared_ptr<RouteProfile> route;
            QJsonObject providerRouting;
            // proxyExplicit when the main server is a full Xray config whose routing would send proxied traffic out directly.
            QString explicitProxyTag;
            bool forTest = false;
            bool tunEnabled = false;
            bool l3Bridge = false;
            bool isResolvedUsed = false;
            bool singToXrayTransitioned = false;
            bool xrayToSingTransitioned = false;
            bool proxyUsesXray = false;
            bool qwdttIPv4Only = false;
            // The started profile is a VPN whose server LAN is reachable: private ranges stay in the Tun.
            bool remoteLan = false;
            bool sstpRemoteLan = false;
            QSet<QString> ipv4TransportTags;
            // Chains with a hop that carries TCP only (olcRTC data channels, DNS tunnels, FreeTurn TCP...), by ingress tag:
            // a resolver behind them must be stream-based.
            QSet<QString> tcpOnlyTags;
            QList<std::shared_ptr<Profile>> preparedTransports;
            std::shared_ptr<Profile> ent = std::make_shared<Profile>(nullptr, nullptr);
            // The routing profile this build uses (BuildSingBoxConfig only).
            int routeId = -1;
            // That routing profile's DNS; routeOwnsDns also overrides the global DNS object.
            RouteDns dns;
            bool routeOwnsDns = false;
            BuildPrerequisites prerequisites;
            osType os = getOS();

            QString error;
            QJsonArray outbounds;
            QJsonArray endpoints;
            QJsonArray xrayOutbounds;
            // The full Xray config that is a hop of the main chain, and the tag its servers dial through ("" = directly).
            QJsonObject chainedFullConfig;
            QString chainedFullConfigNext;
            bool chainHasFullConfig = false;
            // tag -> "openvpn" | "openconnect".
            QMap<QString, QString> vpnEndpointTags;
            QList<QString> vpnGateTags;
            QList<QString> vpnAuxTags;
            // Names whose HTTPS record a hop's ECH needs to fetch; they must not resolve over the proxy they unlock.
            QStringList echQueryNames;
            // DNS tunnel domains; a loopback stub resolver forwarding them back through the Tun must not reach dns-remote.
            QStringList dnsTunnelDomains;
            // The main-profile tunnel set to Strict tunnel DNS; its resolvers take every remote query.
            QString vpnStrictTag;
            QString sstpDnsTag;
            // The main WireGuard profile's own DNS line, used as the remote resolver.
            QString wireguardDns;
            // The main (exit) WireGuard or WARP MASQUE profile's MTU: the TUN interface takes it when lower (see the inbounds below).
            int wireguardMtu = 0;
            bool warpTcpOnly = false;
            QList<QString> xrayIngressTags;
            QList<QString> singIngressTags;
            QList<coreBridgeConfig> singToXrayBridges;
            QList<coreBridgeConfig> xrayToSingBridges;
            QMap<QString, QString> echResolvers;
            std::shared_ptr<BuildConfigResult> result = std::make_shared<BuildConfigResult>();
        };

        QString bridgeIngressMismatch(const BuildContext &ctx) {
            if (ctx.xrayToSingBridges.size() != ctx.singIngressTags.size())
                return "xray to sing-box bridges count does not match ingress tags count";
            return {};
        }

        // The core has no bridge backend for Windows on ARM, and a failed one aborts the config.
        bool l3BridgeEnabled(const BuildContext &ctx) {
#if defined(Q_OS_WIN) && defined(Q_PROCESSOR_ARM)
            return false;
#else
            return ctx.tunEnabled && !ctx.forTest && dataManager->settingsRepo->vpn_l3_bridge;
#endif
        }

        // The core points macOS's system resolver at this lo0 alias and moves the inbound behind a pf redirect from :53 (#2061).
        bool systemDnsInbound(const BuildContext &ctx) {
            return ctx.os == Darwin && ctx.tunEnabled && !ctx.forTest;
        }

        // preferred_by matches only during pre-match, leaving the copy inert at L4.
        QJsonObject l3BridgeTwin(const QJsonObject &rule) {
            auto twin = rule;
            twin["preferred_by"] = QJsonArray{tags::l3Direct};
            twin["action"] = "route";
            twin["outbound"] = tags::l3Direct;
            return twin;
        }

        // Twins must stay below the sniff rule, or UDP would reach them before it has a domain.
        QJsonArray withL3BridgeTwins(const QJsonArray &rules, QList<RouteRuleOrigin> &origins) {
            QJsonArray res;
            QList<RouteRuleOrigin> resOrigins;
            const bool tracked = origins.size() == rules.size();
            for (qsizetype i = 0; i < rules.size(); i++) {
                const auto rule = rules[i].toObject();
                const auto action = rule.value("action").toString();
                if ((action.isEmpty() || action == "route") && !rule.contains("preferred_by") &&
                    rule.value("outbound").toString() == tags::direct) {
                    res.append(l3BridgeTwin(rule));
                    if (tracked) resOrigins.append({RouteRuleOriginKind::L3Bridge, origins[i].profileRule, origins[i].name});
                }
                res.append(rule);
                if (tracked) resOrigins.append(origins[i]);
            }
            origins = tracked ? resOrigins : QList<RouteRuleOrigin>{};
            return res;
        }

        bool isCanonicalDecimal(const QString &text, int maxDigits) {
            if (text.isEmpty() || text.size() > maxDigits) return false;
            if (text.size() > 1 && text.startsWith(u'0')) return false;
            return std::all_of(text.cbegin(), text.cend(), [](QChar c) { return c.unicode() >= '0' && c.unicode() <= '9'; });
        }

        // Go netip: QHostAddress also takes "10.1" or "010.0.0.1", which the core refuses.
        bool isCanonicalIPv4(const QString &text) {
            const auto octets = text.split(u'.');
            return octets.size() == 4 && std::all_of(octets.cbegin(), octets.cend(),
                [](const QString &octet) { return isCanonicalDecimal(octet, 3) && octet.toInt() <= 255; });
        }

        bool isIPv6Literal(const QString &text, bool allowZone) {
            if (!text.contains(u':') || (!allowZone && text.contains(u'%'))) return false;
            return QHostAddress(text).protocol() == QAbstractSocket::IPv6Protocol;
        }

        // The core decodes route_exclude_address as netip.Prefix, so a bare address gets its full length; empty when unparsable.
        QString routeExcludePrefix(const QString &range) {
            const auto text = range.trimmed();
            const auto slash = text.indexOf(u'/');
            const auto addr = slash < 0 ? text : text.left(slash);
            const int maxBits = isCanonicalIPv4(addr) ? 32 : isIPv6Literal(addr, false) ? 128 : -1;
            if (maxBits < 0) return {};
            if (slash < 0) return addr + "/" + QString::number(maxBits);
            const auto bits = text.mid(slash + 1);
            if (!isCanonicalDecimal(bits, 3) || bits.toInt() > maxBits) return {};
            return text;
        }

        bool prefixesOverlap(const QString &lhs, const QString &rhs) {
            const auto a = QHostAddress::parseSubnet(lhs);
            const auto b = QHostAddress::parseSubnet(rhs);
            if (a.second < 0 || b.second < 0) return false;
            if (a.first.protocol() != b.first.protocol()) return false;
            return a.second <= b.second ? b.first.isInSubnet(a.first, a.second)
                                        : a.first.isInSubnet(b.first, b.second);
        }

        struct RawPrefix {
            QByteArray addr;
            int bits = -1;
        };

        RawPrefix parsePrefix(const QString &cidr) {
            const auto parsed = QHostAddress::parseSubnet(cidr);
            if (parsed.second < 0) return {};
            RawPrefix prefix;
            prefix.bits = parsed.second;
            if (parsed.first.protocol() == QAbstractSocket::IPv4Protocol) {
                const auto v4 = parsed.first.toIPv4Address();
                prefix.addr.resize(4);
                for (int i = 0; i < 4; ++i) prefix.addr[i] = char((v4 >> (24 - 8 * i)) & 0xFF);
            } else if (parsed.first.protocol() == QAbstractSocket::IPv6Protocol) {
                const auto v6 = parsed.first.toIPv6Address();
                prefix.addr = QByteArray(reinterpret_cast<const char *>(v6.c), 16);
            } else {
                return {};
            }
            return prefix;
        }

        QString prefixToString(const RawPrefix &prefix) {
            QHostAddress addr;
            if (prefix.addr.size() == 4) {
                quint32 v4 = 0;
                for (int i = 0; i < 4; ++i) v4 = (v4 << 8) | quint8(prefix.addr[i]);
                addr = QHostAddress(v4);
            } else {
                Q_IPV6ADDR v6;
                for (int i = 0; i < 16; ++i) v6[i] = quint8(prefix.addr[i]);
                addr = QHostAddress(v6);
            }
            return addr.toString() + "/" + QString::number(prefix.bits);
        }

        bool prefixContains(const RawPrefix &outer, const RawPrefix &inner) {
            if (outer.bits < 0 || inner.bits < 0) return false;
            if (outer.addr.size() != inner.addr.size() || outer.bits > inner.bits) return false;
            const int wholeBytes = outer.bits / 8;
            if (outer.addr.left(wholeBytes) != inner.addr.left(wholeBytes)) return false;
            const int restBits = outer.bits % 8;
            if (restBits == 0) return true;
            const auto mask = quint8(0xFF << (8 - restBits));
            return (quint8(outer.addr[wholeBytes]) & mask) == (quint8(inner.addr[wholeBytes]) & mask);
        }

        // sing-tun offers no way to re-add a subtracted route_exclude_address, so partly-routed ranges are pre-split.
        QStringList subtractPrefix(const QStringList &ranges, const QString &hole) {
            const auto cut = parsePrefix(hole);
            if (cut.bits < 0) return ranges;
            QStringList out;
            for (const auto &entry : ranges) {
                const auto range = parsePrefix(entry);
                if (prefixContains(cut, range)) continue;
                if (!prefixContains(range, cut)) {
                    out << entry;
                    continue;
                }
                for (int bits = range.bits + 1; bits <= cut.bits; ++bits) {
                    RawPrefix sibling{cut.addr, bits};
                    const int flipped = bits - 1;
                    sibling.addr[flipped / 8] = char(quint8(sibling.addr[flipped / 8]) ^ quint8(0x80 >> (flipped % 8)));
                    for (int i = bits; i < int(sibling.addr.size()) * 8; ++i)
                        sibling.addr[i / 8] = char(quint8(sibling.addr[i / 8]) & ~quint8(0x80 >> (i % 8)));
                    out << prefixToString(sibling);
                }
            }
            return out;
        }

        // ------------------------------------------------------- json fragments

        // sing-box matches process_path against the OS-native form.
        QJsonArray extraCoreProcessPaths(const QString &corePath) {
            QJsonArray paths;
            auto add = [&paths](QString path) {
                if (path.isEmpty()) return;
#ifdef Q_OS_WIN
                path.replace("/", "\\");
#endif
                if (!paths.contains(path)) paths.append(path);
            };
            add(corePath);
            // Tests can start the bundled qWDTT while another profile owns the TUN.
            // Only this application's helper gets the existing extra-core exemption.
            QString name = "qwdtt";
#ifdef Q_OS_WIN
            name += ".exe";
#endif
            add(QFileInfo(QCoreApplication::applicationDirPath() + "/" + name).canonicalFilePath());
            name = "olcrtc";
#ifdef Q_OS_WIN
            name += ".exe";
#endif
            add(QFileInfo(QCoreApplication::applicationDirPath() + "/" + name).canonicalFilePath());
            name = "openflux";
#ifdef Q_OS_WIN
            name += ".exe";
#endif
            add(QFileInfo(QCoreApplication::applicationDirPath() + "/" + name).canonicalFilePath());
            name = "csqtt-transport";
#ifdef Q_OS_WIN
            name += ".exe";
#endif
            add(QFileInfo(QCoreApplication::applicationDirPath() + "/" + name).canonicalFilePath());
            for (const auto *helper : {"mrtt-transport", "mdtt-client", "csqttr-transport", "csqttr3-transport", "csqtt26-transport", "csqtt-compat", "dnstun", "masterdns", "cottendns", "soar", "s3bypass", "aivpn-client", "openfluxkey", "slipstream-client", "wdttplus-client", "freeturn-client", "sstp-client"}) {
                name = QString::fromLatin1(helper);
#ifdef Q_OS_WIN
                name += ".exe";
#endif
                add(QFileInfo(QCoreApplication::applicationDirPath() + "/" + name).canonicalFilePath());
            }
            return paths;
        }

        QJsonObject socksBridgeInbound(const QString &tag, const coreBridgeConfig &bridge) {
            return QJsonObject{
                {"type", "socks"},
                {"tag", tag},
                {"listen", bridge.host},
                {"listen_port", bridge.port},
                {"users", QJsonArray{QJsonObject{
                    {"username", bridge.auth},
                    {"password", bridge.auth},
                }}},
            };
        }

        // A full Xray config keeps its own routing, which may send what the client routed to proxy straight out again
        // (a provider's "ru -> direct"). Traffic a client rule sends to proxy on purpose enters through its own inbound,
        // whose rules are the provider's without the direct exits: balancers, server choice and blocks stay.
        namespace XrayExplicitRouting {
            QList<QJsonObject> rules(const QJsonObject &config) {
                QList<QJsonObject> out;
                for (const auto &rule : config["routing"].toObject()["rules"].toArray()) if (rule.isObject()) out << rule.toObject();
                return out;
            }
            QList<QJsonObject> outbounds(const QJsonObject &config) {
                QList<QJsonObject> out;
                for (const auto &outbound : config["outbounds"].toArray()) if (outbound.isObject()) out << outbound.toObject();
                return out;
            }
            QSet<QString> directTags(const QJsonObject &config) {
                QSet<QString> out;
                for (const auto &outbound : outbounds(config)) {
                    const auto proto = outbound["protocol"].toString().toLower();
                    if (proto == "freedom" || proto == "direct") out << outbound["tag"].toString();
                }
                return out;
            }
            bool isProxyProtocol(const QString &protocol) {
                const auto p = protocol.toLower();
                return p != "freedom" && p != "direct" && p != "blackhole" && p != "block" && p != "dns" && p != "loopback";
            }
            // A rule without inbounds, or one naming the bridge, applies to what the client sends in.
            bool seesBridge(const QJsonObject &rule) {
                return !rule.contains("inboundTag") || rule["inboundTag"].toArray().contains(QString(tags::xrayFullConfigIn));
            }
            bool needed(const QJsonObject &config) {
                const auto direct = directTags(config);
                if (direct.isEmpty()) return false;
                for (const auto &rule : rules(config)) if (direct.contains(rule["outboundTag"].toString()) && seesBridge(rule)) return true;
                return false;
            }
            bool apply(QJsonObject &config, const QString &inboundTag) {
                const auto direct = directTags(config);
                const auto original = rules(config);
                // The catch-all rule's balancer or proxy, else the first proxy outbound.
                QString key, target;
                const QSet<QString> catchAllKeys{"type", "outboundTag", "balancerTag", "ruleTag", "network"};
                for (auto it = original.crbegin(); it != original.crend(); ++it) {
                    bool catchAll = true;
                    for (const auto &k : it->keys()) if (!catchAllKeys.contains(k)) catchAll = false;
                    if (!catchAll) continue;
                    if (!(*it)["balancerTag"].toString().isEmpty()) { key = "balancerTag"; target = (*it)["balancerTag"].toString(); }
                    else if (const auto tag = (*it)["outboundTag"].toString(); !tag.isEmpty() && !direct.contains(tag)) {
                        for (const auto &outbound : outbounds(config))
                            if (outbound["tag"].toString() == tag && isProxyProtocol(outbound["protocol"].toString())) { key = "outboundTag"; target = tag; }
                    }
                    break;
                }
                if (target.isEmpty()) {
                    for (const auto &outbound : outbounds(config)) {
                        if (isProxyProtocol(outbound["protocol"].toString()) && !outbound["tag"].toString().isEmpty()) {
                            key = "outboundTag"; target = outbound["tag"].toString(); break;
                        }
                    }
                }
                if (target.isEmpty()) return false;
                QJsonArray out;
                for (auto rule : original) {
                    if (!seesBridge(rule) || direct.contains(rule["outboundTag"].toString())) continue;
                    rule.remove("ruleTag");
                    rule["inboundTag"] = QJsonArray{inboundTag};
                    out.append(rule);
                }
                out.append(QJsonObject{{"type", "field"}, {"inboundTag", QJsonArray{inboundTag}}, {key, target}});
                for (const auto &rule : original) out.append(rule);
                auto routing = config["routing"].toObject();
                routing["rules"] = out;
                config["routing"] = routing;
                return true;
            }
        }

        QJsonObject xraySocksInbound(const QString &tag, const coreBridgeConfig &bridge) {
            return QJsonObject{
                {"tag", tag},
                {"listen", bridge.host},
                {"port", bridge.port},
                {"protocol", "socks"},
                {"settings", QJsonObject{
                    {"auth", "password"},
                    {"udp", true},
                    {"accounts", QJsonArray{QJsonObject{
                        {"user", bridge.auth},
                        {"pass", bridge.auth},
                    }}},
                }},
            };
        }

        // The guard answers empty instead of falling through, which would hand the query to another server.
        // A role tag (dns-remote, dns-direct) -> its servers, lead first; the lead keeps the plain tag that resolvers pin.
        struct DnsRace {
            QHash<QString, QStringList> members;
            // Roles whose servers are a preference, not equals: the next one answers only when the one before it is silent.
            QSet<QString> ordered;
            int groups = 0;
        };

        QStringList dnsRoleTags(const QString &lead, qsizetype count) {
            QStringList res{lead};
            for (int i = 1; i < count; ++i) res << hopTag(lead, i);
            return res;
        }

        void appendDnsRoute(QJsonArray &rules, const QJsonObject &conditions, const QString &server,
                            bool disableIPv6, DnsRace &race) {
            if (disableIPv6) {
                auto guard = conditions;
                guard["query_type"] = QJsonArray{"AAAA"};
                guard["action"] = "predefined";
                rules += guard;
            }
            const auto members = race.members.value(server);
            if (members.size() < 2) {
                auto route = conditions;
                route["action"] = "route";
                route["server"] = server;
                rules += route;
                return;
            }
            // Evaluates precede the race rules: an armed race rule would hold back each later non-speculative evaluate.
            const auto prefix = QString("race%1-").arg(race.groups++);
            const bool ordered = race.ordered.contains(server);
            for (qsizetype i = 0; i < members.size(); ++i) {
                auto evaluate = conditions;
                evaluate["action"] = "evaluate";
                evaluate["server"] = members[i];
                evaluate["tag"] = prefix + QString::number(i);
                if (ordered && i + 1 < members.size()) evaluate["timeout"] = "2s";
                rules += evaluate;
            }
            // Without "race" a rule waits for its own response, so the order of the servers holds.
            for (qsizetype i = 0; ordered && i < members.size(); ++i) {
                for (const auto *rcode : {"NOERROR", "NXDOMAIN"}) {
                    rules += QJsonObject{{"match_response", prefix + QString::number(i)}, {"response_rcode", rcode}, {"action", "respond"}};
                }
            }
            if (!ordered) for (const auto *rcode : {"NOERROR", "NXDOMAIN"}) {
                for (qsizetype i = 0; i < members.size(); ++i) {
                    rules += QJsonObject{
                        {"match_response", prefix + QString::number(i)},
                        {"response_rcode", rcode},
                        {"action", "respond"},
                        {"race", true},
                    };
                }
            }
            // Held until every race rule missed; without it the query would fall through to a later rule's server.
            auto fail = conditions;
            fail["action"] = "predefined";
            fail["rcode"] = "SERVFAIL";
            rules += fail;
        }

        void appendDnsRoutingRules(QJsonArray &rules, const DomainSelectors &selectors,
                                   const QString &server, bool disableIPv6, DnsRace &race) {
            if (!selectors.ruleSets.isEmpty()) {
                // sing-box 1.14+ rejects IP/geoip rule-sets inside dns.rules ("Legacy Address Filter Fields").
                QJsonArray domainRuleSets;
                for (const auto &item : selectors.ruleSets) {
                    const QString tag = item.toString();
                    if (!tag.startsWith(QLatin1String("geoip-"), Qt::CaseInsensitive) &&
                        !tag.startsWith(QLatin1String("geoip:"), Qt::CaseInsensitive)) {
                        domainRuleSets += item;
                    }
                }
                if (!domainRuleSets.isEmpty()) {
                    appendDnsRoute(rules, QJsonObject{{"rule_set", domainRuleSets}}, server, disableIPv6, race);
                }
            }
            if (selectors.hasInlineConditions()) {
                appendDnsRoute(rules, QJsonObject{
                    {"domain", selectors.domains},
                    {"domain_suffix", selectors.suffixes},
                    {"domain_keyword", selectors.keywords},
                    {"domain_regex", selectors.regexes},
                }, server, disableIPv6, race);
            }
        }

        QString genTunName() {
            auto tun_name = "rawline-tun";
#ifdef Q_OS_MACOS
            tun_name = "";
#endif
            return tun_name;
        }

        // ------------------------------------------------------ profile queries

        // Build-scoped, so a concurrent test build on a worker thread cannot pollute the started profile's set.
        thread_local QSet<int> *buildProfileSink = nullptr;

        // Build-scoped like buildProfileSink: scan clones shadow ids without ever reaching the repo.
        thread_local const QHash<int, std::shared_ptr<Profile>> *buildProfileOverrides = nullptr;

        // A route rule's Xray full config, built as its proxy outbound for the rest of one BuildSingBoxConfig.
        thread_local QHash<int, std::shared_ptr<Profile>> routeXrayProfiles;

        thread_local int offlineValidationDepth = 0;

        struct GenerateEndpointEntry {
            std::shared_ptr<Profile> live;
            // nullptr: the live profile is built as it is.
            std::shared_ptr<Profile> clone;
        };

        struct GenerateEndpointCache {
            QHash<int, EndpointResolution> lists;
            QHash<int, GenerateEndpointEntry> profiles;
            QSet<int> loggedLists;
        };

        // Build-scoped like buildProfileSink; without one every lookup resolves afresh and logs nothing.
        thread_local GenerateEndpointCache *generateEndpointCache = nullptr;

        // Nested builds on one thread share the outermost cache.
        class GenerateEndpointScope {
        public:
            GenerateEndpointScope() : previous_(generateEndpointCache) {
                if (previous_ == nullptr) generateEndpointCache = &cache_;
            }

            ~GenerateEndpointScope() { generateEndpointCache = previous_; }

            GenerateEndpointScope(const GenerateEndpointScope &) = delete;
            GenerateEndpointScope &operator=(const GenerateEndpointScope &) = delete;

        private:
            GenerateEndpointCache cache_;
            GenerateEndpointCache *previous_;
            const ResolverSourceScope resolvers_;
        };

        enum class GenerateServerless { None, Missing, NoServer, Realm, Gateway };

        GenerateServerless generateServerlessReason(const std::shared_ptr<Profile> &profile) {
            if (profile == nullptr || profile->outbound == nullptr) return GenerateServerless::Missing;
            const auto &type = profile->type;
            if (type == "chain" || type == "custom" || type == "extracore" || type == "tailscale" ||
                type == "autoselector" || type == "direct" || type == "dpi" || type == "dnstt" || type == "masterdns" || profile->outbound->IsExtraCore() ||
                profile->outbound->IsXrayFullConfig())
                return GenerateServerless::NoServer;
            if (const auto *hy = profile->Hysteria(); hy != nullptr && hy->RealmActive())
                return GenerateServerless::Realm;
            if (const auto *so = profile->Socks(); so != nullptr && so->GatewayActive())
                return GenerateServerless::Gateway;
            return GenerateServerless::None;
        }

        std::shared_ptr<Profile> generateEndpointApply(const std::shared_ptr<Profile> &ent) {
            auto *cache = generateEndpointCache;
            if (cache != nullptr) {
                if (const auto it = cache->profiles.constFind(ent->id); it != cache->profiles.constEnd() && it->live == ent)
                    return it->clone != nullptr ? it->clone : ent;
            }
            std::shared_ptr<Profile> clone;
            if (generateServerlessReason(ent) == GenerateServerless::None) {
                const auto source = EffectiveEndpointSource(*ent);
                const auto resolution = ResolveEndpointSource(source);
                if (!resolution.address.isEmpty()) {
                    clone = CloneProfileWithServer(ent, resolution.address, 0);
                    if (clone != nullptr) clone->id = ent->id;
                } else if (!resolution.problem.isEmpty() && cache != nullptr && !cache->loggedLists.contains(source.ipListId)) {
                    cache->loggedLists.insert(source.ipListId);
                    MW_show_log(QObject::tr("%1 dials its own address: %2").arg(ent->outbound->DisplayTypeAndName(), resolution.problem));
                }
            }
            if (cache != nullptr) cache->profiles.insert(ent->id, {ent, clone});
            return clone != nullptr ? clone : ent;
        }

        // Profiles a build hands out (traffic credit, selector members) must be the live ones, not their clones.
        std::shared_ptr<Profile> generateEndpointLive(const std::shared_ptr<Profile> &ent) {
            const auto *cache = generateEndpointCache;
            if (cache == nullptr || ent == nullptr) return ent;
            const auto it = cache->profiles.constFind(ent->id);
            return it != cache->profiles.constEnd() && it->clone == ent ? it->live : ent;
        }

        QString profileDisplayName(const std::shared_ptr<Profile> &ent) {
            return ent->outbound != nullptr ? ent->outbound->DisplayName() : ent->name;
        }

        std::shared_ptr<Profile> getProfile(int id) {
            if (buildProfileOverrides != nullptr) {
                if (const auto it = buildProfileOverrides->constFind(id); it != buildProfileOverrides->constEnd())
                    return it.value();
            }
            if (const auto it = routeXrayProfiles.constFind(id); it != routeXrayProfiles.constEnd()) return it.value();
            auto ent = dataManager->profilesRepo->GetProfile(id);
            if (ent == nullptr) return nullptr;
            if (buildProfileSink != nullptr) buildProfileSink->insert(id);
            return generateEndpointApply(ent);
        }

        bool isCustomFullConfig(const std::shared_ptr<Profile> &profile) {
            return profile->type == "custom" && profile->Custom() != nullptr &&
                   profile->Custom()->type == Custom::CustomFullConfig;
        }

        bool isXrayFullConfig(const std::shared_ptr<Profile> &profile) {
            return profile->outbound != nullptr && profile->outbound->IsXrayFullConfig();
        }

        bool usesXrayCore(const std::shared_ptr<Profile> &profile) {
            return profile->outbound != nullptr &&
                   (profile->outbound->IsXray() || profile->outbound->IsXrayFullConfig());
        }

        QList<int> groupProxyIDs(int gid)
        {
            const auto group = dataManager->groupsRepo->GetGroup(gid);
            if (group == nullptr) return {};
            QList<int> ids;
            if (group->front_proxy_id >= 0) ids << group->front_proxy_id;
            if (group->landing_proxy_id >= 0) ids << group->landing_proxy_id;
            return ids;
        }

        // A selector member is wrapped in its own group's front/landing, never the selector group's.
        QList<int> memberGroupProxyIDs(const QList<int> &memberIDs)
        {
            QSet<int> groups;
            QList<int> ids;
            for (int pid : memberIDs) {
                const auto member = getProfile(pid);
                if (member == nullptr || groups.contains(member->gid)) continue;
                groups.insert(member->gid);
                for (int id : groupProxyIDs(member->gid)) {
                    if (!ids.contains(id)) ids << id;
                }
            }
            return ids;
        }

        bool chainUsesSegmentedBuild(const std::shared_ptr<Profile> &ent) {
            const auto *chain = ent != nullptr ? ent->Chain() : nullptr;
            if (chain == nullptr) return false;
            int selectors = 0, xrayFull = 0;
            for (int id : chain->list) {
                const auto hop = getProfile(id);
                if (hop == nullptr) continue;
                if (hop->type == "autoselector") selectors++;
                if (hop->outbound != nullptr && hop->outbound->IsXrayFullConfig()) xrayFull++;
            }
            return selectors > 0 || xrayFull > 1;
        }

        QList<std::shared_ptr<Profile>> chainSelectorHops(const std::shared_ptr<Profile> &ent) {
            QList<std::shared_ptr<Profile>> out;
            const auto *chain = ent != nullptr ? ent->Chain() : nullptr;
            if (chain == nullptr) return out;
            for (int id : chain->list) {
                if (auto hop = getProfile(id); hop != nullptr && hop->type == "autoselector") out.append(hop);
            }
            return out;
        }

        // Decided up front: the sidecar's DNS carve-outs must be in place before the first connection.
        bool proxyPathUsesXray(const std::shared_ptr<Profile> &ent)
        {
            if (ent->type == "chain") {
                if (auto chain = ent->Chain(); chain != nullptr) {
                    for (int pid : chain->list) {
                        auto hop = getProfile(pid);
                        if (hop == nullptr) continue;
                        if (hop->type == "autoselector" ? proxyPathUsesXray(hop) : usesXrayCore(hop)) return true;
                    }
                }
                return false;
            }
            if (ent->type == "autoselector") {
                const auto plan = PlanAutoSelector(ent);
                for (int pid : plan.build) {
                    auto member = getProfile(pid);
                    if (member != nullptr && usesXrayCore(member)) return true;
                }
                for (int id : memberGroupProxyIDs(plan.build)) {
                    if (auto proxy = getProfile(id); proxy != nullptr && usesXrayCore(proxy)) return true;
                }
                return false;
            }
            return usesXrayCore(ent);
        }

        // Accepts host, host:port, [v6] and [v6]:port; a bare IPv6 address has no port.
        void splitWarpEndpoint(const QString &endpoint, int defaultPort, QString &host, int &port) {
            const auto ep = endpoint.trimmed();
            host = ep;
            port = defaultPort;
            QString portText;
            if (ep.startsWith('[')) {
                const auto close = ep.indexOf(']');
                if (close < 0) return;
                host = ep.mid(1, close - 1);
                if (ep.mid(close + 1).startsWith(':')) portText = ep.mid(close + 2);
            } else if (ep.count(':') == 1) {
                const auto sep = ep.lastIndexOf(':');
                host = ep.left(sep);
                portText = ep.mid(sep + 1);
            }
            if (const auto parsed = portText.toInt(); parsed > 0 && parsed <= 65535) port = parsed;
        }

        // Tor outranks WARP; either one wraps the selected server and takes the "proxy" tag.
        bool torExit() { return dataManager->settingsRepo->enable_tor; }

        QList<int> unwrapChain(int entID);
        bool sameTunnel(int first, int second);

        // A server that already leaves through the chosen WARP is not wrapped in it again: one identity cannot carry itself.
        bool exitWrapperOn(const std::shared_ptr<Profile> &ent) {
            const auto &settings = *dataManager->settingsRepo;
            if (torExit() || !settings.enable_warp) return torExit();
            if (settings.warp_profile < 0 || ent == nullptr) return true;
            const auto group = dataManager->groupsRepo->GetGroup(ent->gid);
            auto hops = unwrapChain(ent->id);
            if (group != nullptr) hops << group->landing_proxy_id << group->front_proxy_id;
            return std::none_of(hops.cbegin(), hops.cend(), [&](int hop) { return sameTunnel(hop, settings.warp_profile); });
        }

        // The WireGuard or MASQUE server the traffic of ent already leaves through, -1 when it is another kind.
        int tunnelExitOf(const std::shared_ptr<Profile> &ent) {
            if (ent == nullptr) return -1;
            const auto group = dataManager->groupsRepo->GetGroup(ent->gid);
            const int exit = group != nullptr && group->landing_proxy_id >= 0 ? group->landing_proxy_id : unwrapChain(ent->id).value(0, -1);
            const auto hop = exit >= 0 ? getProfile(exit) : nullptr;
            return hop != nullptr && (hop->Wireguard() != nullptr || hop->Masque() != nullptr) ? exit : -1;
        }

        // One tunnel under two ids: Cloudflare keeps a single session for a WARP key, whatever profile holds it.
        bool sameTunnel(int first, int second) {
            if (first < 0 || second < 0) return false;
            if (first == second) return true;
            const auto warpKey = [](int id) {
                const auto ent = getProfile(id);
                if (ent == nullptr || !Configs_network::IsWarpProfile(*ent)) return QString();
                return ent->Masque() != nullptr ? ent->Masque()->private_key : ent->Wireguard()->private_key;
            };
            const auto key = warpKey(first);
            return !key.isEmpty() && key == warpKey(second);
        }

        std::shared_ptr<Profile> scanDeepClone(const std::shared_ptr<Profile> &base);

        std::shared_ptr<Profile> builtinWarpProfile(const QString &mode) {
            const auto &settings = *dataManager->settingsRepo;
            auto warpProfile = std::make_shared<Profile>();
            warpProfile->name = "warp";
            warpProfile->id = warpProfileID;

            if (mode == "masque") {
                warpProfile->type = "masque";
                auto outbound = std::make_shared<masque>();
                outbound->name = "warp";
                splitWarpEndpoint(settings.warp_masque_ep, 443, outbound->server, outbound->server_port);
                outbound->private_key = settings.warp_masque_private_key;
                outbound->peer_public_key = settings.warp_masque_peer_public_key;
                outbound->address = settings.warp_masque_ifc_addrs;
                outbound->mtu = 1280;
                if (!settings.warp_masque_sni.isEmpty()) outbound->tls->server_name = settings.warp_masque_sni;
                switch (settings.warp_masque_http_mode) {
                    case 1:
                        outbound->http_version = 3;
                        outbound->disable_version_fallback = true;
                        break;
                    case 2:
                        outbound->http_version = 2;
                        break;
                    default:
                        break;
                }
                warpProfile->outbound = outbound;
                return warpProfile;
            }

            warpProfile->type = "wireguard";
            auto outbound = std::make_shared<wireguard>();
            outbound->name = "warp";
            splitWarpEndpoint(settings.warp_ep, 2408, outbound->server, outbound->server_port);
            outbound->private_key = settings.warp_private_key;
            outbound->address = settings.warp_ifc_addrs;
            auto peer = std::make_shared<Peer>();
            peer->public_key = settings.warp_public_key;
            peer->address = outbound->server;
            peer->port = outbound->server_port;
            peer->reserved = QStringList2QListInt(settings.warp_reserved);
            peer->persistent_keepalive = "10";
            outbound->peer = peer;
            outbound->mtu = 1280;

            if (mode == "amnezia") {
                Configs_network::ApplyWarpCamouflage(*outbound, settings.warp_amnezia_packets);
            }

            warpProfile->outbound = outbound;
            return warpProfile;
        }

        std::shared_ptr<Profile> getWarpProfile() {
            const auto &settings = *dataManager->settingsRepo;
            if (torExit()) {
                auto torProfile = std::make_shared<Profile>();
                torProfile->type = "tor";
                torProfile->name = "Tor";
                torProfile->id = warpProfileID;
                torProfile->outbound = std::make_shared<tor>();
                torProfile->outbound->name = "Tor";
                return torProfile;
            }

            // The chosen profile, its own address override included; a deleted one is refused before the build.
            if (settings.warp_profile >= 0) {
                if (const auto chosen = scanDeepClone(getProfile(settings.warp_profile)); chosen != nullptr) {
                    chosen->id = warpProfileID;
                    chosen->name = "warp";
                    chosen->outbound->name = "warp";
                    return chosen;
                }
            }
            return builtinWarpProfile(settings.warp_mode);
        }

        // ------------------------------------------------------- prerequisites

        std::shared_ptr<Profile> resolveExtraCoreProfile(const std::shared_ptr<Profile> &ent)
        {
            if (ent->outbound != nullptr && ent->outbound->IsExtraCore()) return ent;
            if (ent->type != "chain") return nullptr;
            auto chain = ent->Chain();
            if (chain == nullptr || chain->list.isEmpty()) return nullptr;
            auto firstEnt = getProfile(chain->list[0]);
            if (firstEnt != nullptr && firstEnt->outbound != nullptr && firstEnt->outbound->IsExtraCore())
                return firstEnt;
            return nullptr;
        }

        QJsonArray transportProcessPaths(const BuildConfigResult &result) {
            auto paths = extraCoreProcessPaths(result.extraCoreData->path);
            for (const auto &transport : result.routedExtraCores) {
                for (const auto &path : extraCoreProcessPaths(transport.path)) {
                    if (!paths.contains(path)) paths.append(path);
                }
            }
            return paths;
        }

        void calculatePrerequisites(BuildContext &ctx) {
            const auto &settings = *dataManager->settingsRepo;
            ctx.tunEnabled = settings.spmode_vpn;
            ctx.os = getOS();
#ifdef Q_OS_LINUX
            ctx.isResolvedUsed = isSystemdResolvedDefaultResolver();
#endif
            ctx.dns = RouteDns::OfRoute(ctx.routeId, &ctx.routeOwnsDns);
            if (!ctx.providerRouting.isEmpty()) {
                // A provider's routing brings its own DNS, which replaces the routing profile's and the global DNS object.
                const bool xrayFull = ctx.ent->outbound->IsXrayFullConfig();
                ctx.routeOwnsDns = true;
                ctx.dns.enable_dns_routing = true;
                ctx.dns.fake_dns = !xrayFull && Subscription::ProviderRouting::Truth(ctx.providerRouting, "FakeDNS", false);
                ctx.dns.remote_dns = Subscription::ProviderRouting::Dns(ctx.providerRouting, "Remote", "https://cloudflare-dns.com/dns-query");
                if (!xrayFull) ctx.dns.direct_dns = Subscription::ProviderRouting::Dns(ctx.providerRouting, "Domestic", "8.8.8.8");
                ctx.dns.dns_final_out = !xrayFull && !Subscription::ProviderRouting::Truth(ctx.providerRouting, "GlobalProxy", true)
                    ? QString(tags::direct) : QStringLiteral("remote");
            }
            auto &preReqs = ctx.prerequisites;

            auto routeChain = ctx.route ? ctx.route : dataManager->routesRepo->GetRouteProfile(ctx.routeId);
            if (routeChain == nullptr) {
                ctx.error = "Routing profile does not exist, try resetting the route profile in Routing Settings";
                return;
            }
            // A verbatim raw profile takes no twins, and an unreachable bridge still starts a tun.
            ctx.l3Bridge = l3BridgeEnabled(ctx) && !(routeChain->isRaw && routeChain->preventModifications);

            if (torExit()) {
                if (!tor::IsInstalled()) {
                    ctx.error = QObject::tr("Tor is enabled but not downloaded yet. Open Routing Settings > Tor and press OK to download it.");
                    return;
                }
            } else if (settings.enable_warp && !WarpReady()) {
                ctx.error = RuText("Включён «Весь трафик через WARP», но сам WARP не выбран или удалён. Откройте «Маршрутизация › WARP» и добавьте или выберите его.");
                return;
            }

            auto neededOutbounds = routeChain->get_used_outbounds();
            auto neededRuleSets = routeChain->get_used_rule_sets();
            preReqs.routing.outboundMap[-1] = tags::proxy;
            preReqs.routing.outboundMap[-2] = tags::direct;
            preReqs.routing.outboundMap[warpBypassID] = exitWrapperOn(ctx.ent) ? tags::warpBypass : tags::proxy;
            int suffix = 0;
            if (proxyPathUsesXray(ctx.ent)) ctx.proxyUsesXray = true;
            const int tunnelExit = !exitWrapperOn(ctx.ent) ? tunnelExitOf(ctx.ent) : torExit() ? -1 : settings.warp_profile;
            for (const auto &item: *neededOutbounds) {
                if (item < 0) continue;
                // One identity cannot run twice: a rule to the WARP that already carries everything takes that path.
                // So does a rule to a chain that ends in it.
                if (item == tunnelExit || sameTunnel(tunnelExitOf(getProfile(item)), tunnelExit)) {
                    preReqs.routing.outboundMap[item] = tags::proxy;
                    continue;
                }
                auto neededEnt = getProfile(item);
                if (neededEnt == nullptr) {
                    ctx.error = "The routing profile is referencing outbounds that no longer exist, consider revising your settings";
                    return;
                }
                // A rule's Xray full config runs as its proxy outbound (the main profile keeps the whole config).
                if (isXrayFullConfig(neededEnt) && item != ctx.ent->id && neededEnt->Custom() != nullptr) {
                    if (const auto config = neededEnt->Custom()->RouteOutboundConfig(); !config.isEmpty()) {
                        auto converted = ProfilesRepo::NewProfile("custom");
                        converted->id = neededEnt->id;
                        converted->gid = neededEnt->gid;
                        converted->Custom()->type = Custom::CustomXrayOutbound;
                        converted->Custom()->config = config;
                        converted->outbound->name = neededEnt->outbound->name;
                        routeXrayProfiles[item] = converted;
                        neededEnt = converted;
                    }
                }
                const bool routedTransport = IsNativeTransport(neededEnt->type);
                if ((neededEnt->outbound != nullptr && neededEnt->outbound->IsExtraCore() && !routedTransport) || isCustomFullConfig(neededEnt) || isXrayFullConfig(neededEnt)) {
                    ctx.error = QObject::tr("The profile \"%1\" cannot be used in routing rules: it is a full config or runs in an extra core, so it only works as the main profile. Pick a regular profile.").arg(neededEnt->outbound ? neededEnt->outbound->name : QString());
                    return;
                }
                QList<int> hopIDs;
                if (neededEnt->type == "chain") {
                    auto chain = neededEnt->Chain();
                    if (chain == nullptr || chain->list.isEmpty()) {
                        ctx.error = "Chain outbound in routing profile is empty or corrupted";
                        return;
                    }
                    for (int hopID : chain->list) {
                        auto hopEnt = getProfile(hopID);
                        if (hopEnt == nullptr) {
                            ctx.error = "Chain outbound in routing profile contains a missing profile";
                            return;
                        }
                        if ((hopEnt->outbound != nullptr && hopEnt->outbound->IsExtraCore()) || isCustomFullConfig(hopEnt) || isXrayFullConfig(hopEnt) || hopEnt->type == "chain") {
                            ctx.error = "Chain hops in routing profile cannot use an extra core, a custom full config, or be of type chain";
                            return;
                        }
                        if (hopEnt->type == "autoselector") {
                            ctx.error = QObject::tr("The routing profile sends traffic to %1, which holds an auto selector; such a chain can only be started, not used in routing rules")
                                            .arg(neededEnt->outbound->DisplayTypeAndName());
                            return;
                        }
                        if (usesXrayCore(hopEnt)) ctx.proxyUsesXray = true;
                    }
                    // Reversed to match the main-chain build order: outer hop first.
                    hopIDs = {chain->list.rbegin(), chain->list.rend()};
                } else {
                    if (usesXrayCore(neededEnt)) ctx.proxyUsesXray = true;
                    hopIDs = {item};
                }
                // Wrapped in its own group's landing/front, as when the profile is started on its own.
                if (const auto group = dataManager->groupsRepo->GetGroup(neededEnt->gid); group != nullptr) {
                    for (const int proxyID : {group->landing_proxy_id, group->front_proxy_id}) {
                        const auto proxyEnt = proxyID >= 0 ? getProfile(proxyID) : nullptr;
                        if (proxyEnt == nullptr) continue;
                        // No extra core starts for a route chain, and a full config would take over the shared Xray config.
                        if ((proxyEnt->outbound != nullptr && proxyEnt->outbound->IsExtraCore()) || isCustomFullConfig(proxyEnt) || isXrayFullConfig(proxyEnt)) {
                            ctx.error = QObject::tr("Group \"%1\" has a front or landing proxy that uses an extra core or is a full config, so its profiles cannot be routing rule outbounds").arg(group->name);
                            return;
                        }
                        if (usesXrayCore(proxyEnt)) ctx.proxyUsesXray = true;
                    }
                    if (group->landing_proxy_id >= 0) hopIDs.prepend(group->landing_proxy_id);
                    if (group->front_proxy_id >= 0) hopIDs.append(group->front_proxy_id);
                }
                preReqs.routing.outboundMap[item] = hopTag(tags::routeChainPrefix, suffix);
                preReqs.routing.routeOutboundGroups << RoutingDeps::RouteOutboundGroup{hopIDs, neededEnt->type == "chain" ? neededEnt : nullptr, neededEnt};
                suffix += static_cast<int>(hopIDs.size());
            }

            if (!routeChain->endpointProfileIDs.isEmpty()) {
                QSet<int> usedProfileIDs;
                for (const auto &routeGroup : preReqs.routing.routeOutboundGroups) {
                    for (int hopID : routeGroup.hopIDs) usedProfileIDs << hopID;
                }
                const auto entHopIDs = unwrapChain(ctx.ent->id);
                for (int hopID : entHopIDs) usedProfileIDs << hopID;
                auto entGroupProxyIDs = ctx.ent->type == "autoselector"
                                            ? memberGroupProxyIDs(PlanAutoSelector(ctx.ent).build)
                                            : groupProxyIDs(ctx.ent->gid);
                for (const auto &selectorHop : chainSelectorHops(ctx.ent))
                    entGroupProxyIDs << memberGroupProxyIDs(PlanAutoSelector(selectorHop).build);
                for (int proxyID : entGroupProxyIDs) usedProfileIDs << proxyID;
                int auxSuffix = 0;
                for (int endpointID : routeChain->endpointProfileIDs) {
                    auto endpointEnt = getProfile(endpointID);
                    if (endpointEnt == nullptr || endpointEnt->outbound == nullptr) {
                        ctx.error = QObject::tr("The routing profile lists an endpoint profile (id %1) that no longer exists").arg(endpointID);
                        return;
                    }
                    const auto endpointName = endpointEnt->outbound->DisplayTypeAndName();
                    // unwrapChain reverses the stored list, so hop 0 is the exit that carries the tag.
                    const auto hopIDs = unwrapChain(endpointID);
                    if (hopIDs.isEmpty()) {
                        ctx.error = QObject::tr("%1 is listed as a routing profile endpoint but is empty or corrupted").arg(endpointName);
                        return;
                    }
                    auto exitEnt = getProfile(hopIDs.first());
                    if (exitEnt == nullptr || exitEnt->outbound == nullptr) {
                        ctx.error = QObject::tr("%1 is listed as a routing profile endpoint but a hop of it no longer exists").arg(endpointName);
                        return;
                    }
                    if (exitEnt->type != "openvpn" && exitEnt->type != "openconnect") {
                        ctx.error = QObject::tr("%1 is listed as a routing profile endpoint, so its last hop must be an OpenVPN or OpenConnect profile").arg(endpointName);
                        return;
                    }
                    for (int hopID : hopIDs) {
                        auto hopEnt = getProfile(hopID);
                        if (hopEnt == nullptr || hopEnt->outbound == nullptr) {
                            ctx.error = QObject::tr("%1 is listed as a routing profile endpoint but a hop of it no longer exists").arg(endpointName);
                            return;
                        }
                        if (hopEnt->outbound->IsExtraCore() || isCustomFullConfig(hopEnt) || isXrayFullConfig(hopEnt)
                            || hopEnt->type == "chain") {
                            ctx.error = QObject::tr("Hops of the routing profile endpoint %1 cannot use an extra core, a full config, or be a chain").arg(endpointName);
                            return;
                        }
                        // An auxiliary endpoint is reached only through preferred_by, so there is no ingress to bridge.
                        if (usesXrayCore(hopEnt)) {
                            ctx.error = QObject::tr("Hops of the routing profile endpoint %1 cannot run on the Xray core").arg(endpointName);
                            return;
                        }
                        if (usedProfileIDs.contains(hopID)) {
                            ctx.error = QObject::tr("%1 is used as an endpoint of the routing profile and by the started profile at the same time, remove it from one of them").arg(hopEnt->outbound->DisplayTypeAndName());
                            return;
                        }
                    }
                    if (usedProfileIDs.contains(endpointID)) {
                        ctx.error = QObject::tr("%1 is listed twice in the endpoints of the routing profile").arg(endpointName);
                        return;
                    }
                    usedProfileIDs << endpointID;
                    for (int hopID : hopIDs) usedProfileIDs << hopID;
                    RoutingDeps::AuxEndpointGroup auxGroup{hopIDs, {}, endpointEnt};
                    if (routeChain->innerHopEndpointIDs.contains(endpointID)) {
                        // preferred_by needs an outbound that advertises routes; naming any other hop fails core start.
                        for (qsizetype i = 1; i < hopIDs.size(); i++) {
                            const auto hopEnt = getProfile(hopIDs[i]);
                            if (hopEnt == nullptr || (hopEnt->type != "openvpn" && hopEnt->type != "openconnect")) continue;
                            auxGroup.innerHopIndexes << static_cast<int>(i);
                            preReqs.routing.outboundMap[hopIDs[i]] = hopTag(tags::auxEndpointPrefix, auxSuffix + static_cast<int>(i));
                        }
                    }
                    preReqs.routing.auxEndpointGroups << auxGroup;
                    preReqs.routing.outboundMap[endpointID] = hopTag(tags::auxEndpointPrefix, auxSuffix);
                    auxSuffix += static_cast<int>(hopIDs.size());
                }
                if (!routeChain->isRaw) {
                    for (const auto &rule : routeChain->Rules) {
                        if (rule->disabled || rule->type != endpointPreferredBy) continue;
                        if (const auto it = preReqs.routing.outboundMap.find(rule->outboundID); it != preReqs.routing.outboundMap.end())
                            preReqs.routing.endpointRuleTags << it->second;
                    }
                }
            }

            for (const auto &item: *neededRuleSets) {
                if (!preReqs.routing.neededRuleSets.contains(item)) preReqs.routing.neededRuleSets << item;
            }

            // The user's DNS rules. One the editor would refuse, or a catalog list it does not know, is left out
            // rather than stopping the connection.
            if (!ctx.forTest && !dataManager->settingsRepo->use_dns_object) {
                for (const auto &rule : DecodeDnsRules(dataManager->settingsRepo->dns_rules)) {
                    if (!rule.enabled || !rule.Problem().isEmpty()) continue;
                    const auto match = ParseDnsRuleSites(rule.sites);
                    DomainSelectors selectors;
                    selectors.domains = match.domains;
                    selectors.suffixes = match.suffixes;
                    selectors.keywords = match.keywords;
                    selectors.regexes = match.regexes;
                    for (const auto &entry : match.ruleSets) {
                        const QUrl url(entry);
                        const bool remoteRuleSet = url.isValid() && !url.host().isEmpty() &&
                            (url.scheme() == "https" || url.scheme() == "http") && url.fileName().contains(".srs");
                        if (!remoteRuleSet && ruleSetUrl(entry.toStdString()).empty()) continue;
                        if (!preReqs.routing.neededRuleSets.contains(entry)) preReqs.routing.neededRuleSets << entry;
                        const auto tag = remoteRuleSet ? get_rule_set_name(entry) : entry;
                        if (!selectors.ruleSets.contains(tag)) selectors.ruleSets << tag;
                    }
                    if (selectors.hasInlineConditions() || !selectors.ruleSets.isEmpty()) preReqs.dns.user << std::make_pair(rule, selectors);
                }
            }

            if (ctx.dns.enable_dns_routing) {
                auto sets = routeChain->get_direct_sites();
                parseSelectorList(sets, sinkFor(preReqs.dns.direct));
                if (!sets.isEmpty()) preReqs.dns.needDirectDnsRules = true;

                // With a direct final DNS these need an explicit remote-DNS carve-out.
                auto proxySets = routeChain->get_proxy_sites();
                parseSelectorList(proxySets, sinkFor(preReqs.dns.proxy));
                if (!proxySets.isEmpty()) preReqs.dns.needProxyDnsRules = true;
            }
            // proxyPathUsesXray already weighed a selector's member groups; its own group wraps nothing.
            if (ctx.ent->type != "autoselector")
            {
                for (const auto &id : groupProxyIDs(ctx.ent->gid))
                {
                    if (auto pe = getProfile(id); pe != nullptr && usesXrayCore(pe)) ctx.proxyUsesXray = true;
                }
            }

            parseSelectorList(routeChain->get_direct_ips(), {
                .ruleSets = &preReqs.tun.directIPSets,
                .ipCIDRs = &preReqs.tun.directIPCIDRs,
            });

            // As on Android: OpenConnect/OpenVPN route what the server advertises, SSTP (no routes) every private range.
            ctx.remoteLan = ctx.tunEnabled && !ctx.forTest &&
                (ctx.ent->type == "openconnect" || ctx.ent->type == "openvpn" ||
                 ctx.ent->type == "sstp" || ctx.ent->type == "l2tp" || ctx.ent->type == "pptp" || ctx.ent->type == "ikev2");
            ctx.sstpRemoteLan = ctx.remoteLan && (ctx.ent->type == "sstp" || ctx.ent->type == "l2tp" || ctx.ent->type == "pptp" || ctx.ent->type == "ikev2");
            if (!settings.disable_private_range_bypass && !ctx.remoteLan) {
                const auto hijackedIPs = routeChain->get_hijacked_ips();
                // sing-tun keeps an excluded range out of the Tun entirely, so a rule aimed at one never fires (#1741).
                for (const auto &saved : settings.vpn_private_ranges) {
                    if (saved.trimmed().isEmpty()) continue;
                    const auto range = routeExcludePrefix(saved);
                    if (range.isEmpty()) {
                        if (ctx.tunEnabled) MW_show_log(QObject::tr("Skipped the Tun private range \"%1\": it is not a valid IP address or CIDR.").arg(saved.trimmed()));
                        continue;
                    }
                    const bool hijacked = std::any_of(hijackedIPs.cbegin(), hijackedIPs.cend(),
                        [&range](const QString &cidr) { return prefixesOverlap(range, cidr); });
                    if (!hijacked) preReqs.tun.bypassedPrivateRanges << range;
                }
                // auto_redirect hijacks DNS after static excludes but before address-set ones (#1895); a verbatim raw route cannot host the set.
                preReqs.tun.privateRangesAsRuleSet = ctx.tunEnabled && ctx.os == Linux && settings.vpn_auto_redirect &&
                    !preReqs.tun.bypassedPrivateRanges.isEmpty() && !(routeChain->isRaw && routeChain->preventModifications);
            }

            auto mainExtraCore = resolveExtraCoreProfile(ctx.ent);
            QList<std::shared_ptr<Profile>> extraCoreProfiles;
            if (mainExtraCore != nullptr) extraCoreProfiles.append(mainExtraCore);
            for (const auto &group : preReqs.routing.routeOutboundGroups) {
                // A routed transport stands alone or inside its group's landing / front proxies; chain hops never are one.
                if (group.chainWrapper != nullptr && group.chainWrapper->type == "chain") continue;
                for (int hopID : group.hopIDs) {
                    auto routed = getProfile(hopID);
                    if (routed == nullptr || !IsNativeTransport(routed->type)) continue;
                    if (std::any_of(extraCoreProfiles.cbegin(), extraCoreProfiles.cend(), [&routed](const auto &known) { return known->id == routed->id; })) continue;
                    extraCoreProfiles.append(routed);
                }
            }
            ctx.preparedTransports = extraCoreProfiles;
            for (const auto &extraCoreEnt : extraCoreProfiles) {
                auto outbound = extraCoreEnt->ExtraCore();
                if (outbound == nullptr)
                {
                    MW_show_log("INVALID ENT TYPE, NEEDED EXTRACORE GOT NULLPTR");
                    ctx.error = "failed to cast to extracore, type is: " + extraCoreEnt->type;
                    return;
                }
                if (auto error = PrepareNativeTransport(outbound); !error.isEmpty()) { ctx.error = error; return; }
                ExtraCoreData extraCoreData;
                extraCoreData.path = QFileInfo(outbound->extraCorePath).canonicalFilePath();
                extraCoreData.args = outbound->extraCoreArgs;
                extraCoreData.config = outbound->extraCoreConf;
                extraCoreData.noLog = outbound->noLogs;
                if (extraCoreEnt == mainExtraCore) {
                    extraCoreData.outboundTag = tags::proxy;
                    *ctx.result->extraCoreData = extraCoreData;
                } else {
                    extraCoreData.outboundTag = preReqs.routing.outboundMap.at(extraCoreEnt->id);
                    ctx.result->routedExtraCores.append(extraCoreData);
                }
                if (IsNativeTransport(extraCoreEnt->type)) ctx.ipv4TransportTags.insert(extraCoreData.outboundTag);
            }
            // A transport's address family must not disable IPv6 for other exits.
            ctx.qwdttIPv4Only = ctx.ipv4TransportTags.contains(tags::proxy) && preReqs.routing.routeOutboundGroups.isEmpty();
        }

        // ------------------------------------------------------- small sections

        void buildLogSection(BuildContext &ctx) {
            ctx.result->coreConfig.insert("log", QJsonObject{{"level", dataManager->settingsRepo->log_level}});
        }

        void buildNTPSection(BuildContext &ctx) {
            const auto &settings = *dataManager->settingsRepo;
            if (!settings.enable_ntp) return;
            ctx.result->coreConfig["ntp"] = QJsonObject{
                {"enabled", true},
                {"server", settings.ntp_server_address},
                {"server_port", settings.ntp_server_port},
                {"interval", settings.ntp_interval},
                {"detour", (settings.ntp_outbound == tags::proxy && !ctx.forTest) ? tags::proxy : tags::direct},
            };
        }

        void buildCertificateSection(BuildContext &ctx) {
            ctx.result->coreConfig.insert("certificate",
                QJsonObject{{"store", dataManager->settingsRepo->use_mozilla_certs ? "mozilla" : "system"}});
        }

        // ---------------------------------------------------------------- dns

        QJsonObject directDomainResolver() {
            return {{"server", tags::dnsDirect}, {"strategy", getDirectDomainStrategy()}};
        }

        // The pre-ParseDnsAddress split, kept for refused addresses so a saved value builds as it always did.
        QJsonObject legacyDnsObj(QString address) {
            if (address.startsWith("dhcp://")) {
                auto ifcName = address.replace("dhcp://", "");
                if (ifcName == "auto") ifcName = "";
                return {
                    {"type", "dhcp"},
                    {"interface", ifcName},
                };
            }
            QString addr = address;
            int port = -1;
            QString type = "udp";
            QString path = "";
            if (address.startsWith("udp://")) addr = addr.mid(6);
            if (address.startsWith("tcp://")) {
                type = "tcp";
                addr = addr.replace("tcp://", "");
            }
            if (address.startsWith("tls://")) {
                type = "tls";
                addr = addr.replace("tls://", "");
            }
            if (address.startsWith("quic://")) {
                type = "quic";
                addr = addr.replace("quic://", "");
            }
            if (address.startsWith("https://")) {
                type = "https";
                addr = addr.replace("https://", "");
                auto slashIndex = addr.indexOf("/");
                if (slashIndex != -1) {
                    path = addr.mid(slashIndex);
                    addr = addr.left(slashIndex);
                }
            }
            if (address.startsWith("h3://")) {
                type = "h3";
                addr = addr.replace("h3://", "");
                auto slashIndex = addr.indexOf("/");
                if (slashIndex != -1) {
                    path = addr.mid(slashIndex);
                    addr = addr.left(slashIndex);
                }
            }
            if (addr.contains(":")) {
                const auto endpoint = QUrl("tcp://" + (addr.count(':') > 1 && !addr.startsWith('[') ? '[' + addr + ']' : addr));
                addr = endpoint.host();
                port = endpoint.port(-1);
            }
            QJsonObject res = {
                {"type", type},
                {"server", addr},
            };
            if (port != -1) res["server_port"] = port;
            if (!path.isEmpty()) res["path"] = path;
            return res;
        }

        QJsonObject buildDnsObj(BuildContext &ctx, const QString &address) {
            DnsAddress parsed;
            QString why;
            if (!ParseDnsAddress(address, &parsed, &why)) {
                // Reported by real builds only: test builds repeat for every probe batch.
                if (!ctx.forTest) MW_show_log(QObject::tr("DNS address \"%1\" is invalid: %2").arg(address, why));
                return legacyDnsObj(address);
            }
            if (parsed.type == "local") {
                // The kill switch drops resolved's own upstream queries; a probe box outlives Tun toggles, and its `local` would follow resolved's `~.` into a running tun (#1975).
                if (ctx.isResolvedUsed && (ctx.tunEnabled || ctx.forTest || dataManager->settingsRepo->kill_switch)) {
                    return {{"type", "underlying"}};
                }
                // A macOS Tun points the system resolver at its dns-system inbound, which `local` would query and loop through (#2045).
                if (ctx.os == Darwin && (ctx.tunEnabled || ctx.forTest)) {
                    return {{"type", "underlying"}};
                }
                return {{"type", "local"}};
            }
            if (parsed.type == "dhcp") {
                return {
                    {"type", "dhcp"},
                    {"interface", parsed.iface},
                };
            }
            QJsonObject res = {
                {"type", parsed.type},
                {"server", parsed.server},
            };
            if (parsed.port > 0) res["server_port"] = parsed.port;
            if (!parsed.path.isEmpty()) res["path"] = parsed.path;
            return res;
        }

        QString upgradeUdpDnsToDoH(const QString &server) {
            static const QMap<QString, QString> known = {
                // Google
                {"8.8.8.8", "https://8.8.8.8/dns-query"},
                {"8.8.4.4", "https://8.8.4.4/dns-query"},
                // Cloudflare
                {"1.1.1.1", "https://1.1.1.1/dns-query"},
                {"1.0.0.1", "https://1.0.0.1/dns-query"},
                {"1.1.1.2", "https://1.1.1.2/dns-query"},
                {"1.0.0.2", "https://1.0.0.2/dns-query"},
                {"1.1.1.3", "https://1.1.1.3/dns-query"},
                {"1.0.0.3", "https://1.0.0.3/dns-query"},
                // Quad9
                {"9.9.9.9", "https://9.9.9.9/dns-query"},
                {"149.112.112.112", "https://149.112.112.112/dns-query"},
                // AdGuard
                {"94.140.14.14", "https://94.140.14.14/dns-query"},
                {"94.140.15.15", "https://94.140.15.15/dns-query"},
            };
            return known.value(server);
        }

        // Xray and Tor need a stream resolver. A known public server goes to its own DoH; any other keeps its address
        // (udp over TCP, DoQ over DoT, h3 over HTTPS), so the user's server is never swapped for another provider's.
        QJsonObject streamDnsObj(BuildContext &ctx, const QJsonObject &server) {
            const auto type = server.value("type").toString();
            if (type != "udp" && type != "quic" && type != "h3") return server;
            if (type == "h3") {
                auto https = server;
                https["type"] = "https";
                return https;
            }
            if (const auto doh = upgradeUdpDnsToDoH(server.value("server").toString()); !doh.isEmpty()) return buildDnsObj(ctx, doh);
            auto res = server;
            res["type"] = type == "udp" ? "tcp" : "tls";
            return res;
        }

        // A resolver whose path carries TCP only: udp keeps its server over TCP and h3 its server over HTTPS. DoQ has no
        // stream form, so a known public server goes to its own DoH and any other is refused: another provider could
        // answer an internal zone differently.
        void adaptDnsToStreamPath(BuildContext &ctx, QJsonObject &server) {
            const auto type = server.value("type").toString();
            if (type == "udp") server["type"] = "tcp";
            else if (type == "h3") server["type"] = "https";
            else if (type == "quic") {
                const auto address = server.value("server").toString();
                const auto doh = upgradeUdpDnsToDoH(address);
                if (doh.isEmpty()) {
                    ctx.error = RuText("DNS quic://%1 не проходит через транспорт, который передаёт только TCP. "
                                               "Укажите адрес tls:// или https:// того же DNS-сервера.").arg(address);
                    return;
                }
                // The new object keeps what the server carried besides its address: tag, resolver and detour.
                const auto old = server;
                server = buildDnsObj(ctx, doh);
                for (const auto *key : {"tag", "domain_resolver", "detour"})
                    if (old.contains(key)) server[key] = old.value(key);
            }
        }

        void buildDNSSection(BuildContext &ctx, bool useDnsObj = true) {
            const auto &settings = *dataManager->settingsRepo;
            if (!ctx.routeOwnsDns && settings.use_dns_object && useDnsObj) {
                ctx.result->coreConfig["dns"] = QString2QJsonObject(settings.dns_object);
                return;
            }

            const auto &dns = ctx.prerequisites.dns;
            bool isTailscale = ctx.ent->type == "tailscale";
            QJsonArray servers;
            QJsonArray rules;
            // Merged in front of `rules` at the end.
            QJsonArray headRules;
            // The emitted remote resolver, cloned per route chain for the application rules below.
            QJsonObject remoteBase;
            DnsRace race;
            // An empty setting still reaches buildDnsObj, which reports it.
            const auto roleAddresses = [](const QString &text) {
                auto res = SplitDnsAddresses(text);
                return res.isEmpty() ? QStringList{text} : res;
            };
            const bool proxyStreamOnly = ctx.tcpOnlyTags.contains(tags::proxy) || IsTcpOnlyTransport(ctx.ent->type, ctx.ent->outbound.get());
            const auto directAddresses = roleAddresses(ctx.dns.direct_dns);
            race.members[tags::dnsDirect] = dnsRoleTags(tags::dnsDirect, directAddresses.size());
            if (!ctx.forTest) {
                // The authenticated SSTP bridge resolves this alias using only negotiated VPN resolvers; a WireGuard exit
                // resolves through its own DNS line, as the official clients do.
                const auto remoteAddresses = !ctx.sstpDnsTag.isEmpty() ? QStringList{QString()}
                    : roleAddresses(!ctx.wireguardDns.isEmpty() ? ctx.wireguardDns : ctx.dns.remote_dns);
                const auto remoteTags = dnsRoleTags(tags::dnsRemote, remoteAddresses.size());
                race.members[tags::dnsRemote] = remoteTags;
                // A router that routes by domain (Keenetic) must resolve the name itself, so a public resolver on the same
                // DNS line may not outrun it.
                if (!ctx.wireguardDns.isEmpty()) race.ordered.insert(tags::dnsRemote);
                for (qsizetype i = 0; i < remoteAddresses.size(); ++i) {
                    auto remoteDnsObj = ctx.sstpDnsTag.isEmpty() ? buildDnsObj(ctx, remoteAddresses[i])
                        : QJsonObject{{"type", "tcp"}, {"server", "127.0.0.53"}, {"server_port", 53}};
                    // Tor and Xray require the stream-based DNS path here.
                    if (ctx.proxyUsesXray || torExit()) remoteDnsObj = streamDnsObj(ctx, remoteDnsObj);
                    // A TCP-only bridge, alone or as a hop of the chain, cannot carry a udp, h3 or quic resolver.
                    if (proxyStreamOnly) adaptDnsToStreamPath(ctx, remoteDnsObj);
                    remoteDnsObj["tag"] = remoteTags[i];
                    remoteDnsObj["domain_resolver"] = tags::dnsLocal;
                    remoteDnsObj["detour"] = ctx.sstpDnsTag.isEmpty() ? QString(tags::proxy) : ctx.sstpDnsTag;
                    servers += remoteDnsObj;
                    if (ctx.sstpDnsTag.isEmpty() && remoteBase.isEmpty()) remoteBase = remoteDnsObj;
                }

                if (isTailscale)
                {
                    appendDnsRoute(rules, QJsonObject{
                        {"domain", QJsonArray{
                            "controlplane.tailscale.com",
                            "login.tailscale.com",
                            "log.tailscale.io"
                        }},
                        {"domain_suffix", QJsonArray{
                            "tailscale.com",
                            "tailscale.net",
                            "tailscale.io"
                        }},
                    }, tags::dnsDirect, false, race);

                    auto tailscale = ctx.ent->Tailscale();
                    if (tailscale != nullptr)
                    {
                        servers += QJsonObject{
                            {"type", "tailscale"},
                            {"tag", tags::dnsTailscale},
                            {"endpoint", tags::proxy},
                            {"accept_default_resolvers", tailscale->globalDNS},
                        };

                        rules += QJsonObject{
                            {"domain_suffix", QJsonArray{"ts.net", "tailscale.net"}},
                            {"action", "route"},
                            {"server", tags::dnsTailscale},
                        };
                    }
                }
            }

            const auto directTags = race.members.value(tags::dnsDirect);
            for (qsizetype i = 0; i < directAddresses.size(); ++i) {
                auto directDnsObj = buildDnsObj(ctx, directAddresses[i]);
                directDnsObj["tag"] = directTags[i];
                directDnsObj["domain_resolver"] = tags::dnsLocal;
                servers.append(directDnsObj);
            }

            if (!ctx.forTest && (settings.dns_predefined_enable || !ctx.providerRouting.isEmpty())) {
                QList<PredefinedDNSEntry> predefined;
                if (!ParsePredefinedDNS(settings.dns_predefined_rules + Subscription::ProviderRouting::Hosts(ctx.providerRouting), predefined)) predefined.clear();

                // "*." is rewritten to the queried name by the core; a literal owner would have to parse as a zone name.
                auto emitFamily = [&](const QString &domain, const QStringList &addrs, const QString &type) {
                    // Refused rather than passed through, else the other family defeats the override.
                    if (addrs.isEmpty()) {
                        headRules += QJsonObject{
                            {"domain", domain},
                            {"action", "predefined"},
                            {"query_type", type},
                            {"rcode", "NXDOMAIN"},
                        };
                        return;
                    }
                    QJsonArray answers;
                    for (const auto &addr : addrs) answers += QString("*. IN %1 %2").arg(type, addr);
                    headRules += QJsonObject{
                        {"domain", domain},
                        {"action", "predefined"},
                        {"query_type", type},
                        {"rcode", "NOERROR"},
                        {"answer", answers},
                    };
                };

                for (const auto &entry : predefined) {
                    emitFamily(entry.domain, entry.v4, "A");
                    emitFamily(entry.domain, entry.v6, "AAAA");
                }
            }

            if (!ctx.forTest && settings.dns_use_hosts) {
                servers += QJsonObject{{"tag", tags::dnsHosts}, {"type", "hosts"}};
                // The transport NXDOMAINs whatever it cannot answer, hence the preferred_by gate and query_type limit.
                headRules += QJsonObject{
                    {"preferred_by", QJsonArray{tags::dnsHosts}},
                    {"query_type", QJsonArray{"A", "AAAA"}},
                    {"action", "route"},
                    {"server", tags::dnsHosts},
                    {"disable_cache", true},
                };
            }

            if (!ctx.forTest && !ctx.echQueryNames.isEmpty()) {
                appendDnsRoute(headRules, QJsonObject{
                    {"domain", QJsonArray::fromStringList(ctx.echQueryNames)},
                    {"query_type", QJsonArray{"HTTPS"}},
                }, tags::dnsDirect, false, race);
            }

            if (!ctx.forTest && !ctx.dnsTunnelDomains.isEmpty()) {
                appendDnsRoute(headRules, QJsonObject{
                    {"domain_suffix", QJsonArray::fromStringList(ctx.dnsTunnelDomains)},
                }, tags::dnsDirect, false, race);
            }

            // Strict tunnel DNS takes every query that would otherwise go to dns-remote.
            QString remoteDnsTag = tags::dnsRemote;
            if (!ctx.forTest) {
                // Auxiliary tunnels in routing-rule order; a tag-keyed walk would put aux-10 before aux-2.
                QList<QString> vpnDnsOrder;
                for (const auto &tag : ctx.vpnAuxTags) {
                    if (ctx.vpnEndpointTags.contains(tag)) vpnDnsOrder << tag;
                }
                for (auto it = ctx.vpnEndpointTags.cbegin(); it != ctx.vpnEndpointTags.cend(); ++it) {
                    if (!vpnDnsOrder.contains(it.key())) vpnDnsOrder << it.key();
                }
                for (const auto &endpointTag : vpnDnsOrder) {
                    const auto dnsTag = QString(tags::dnsVpnPrefix) + "-" + endpointTag;
                    QJsonObject server{
                        {"tag", dnsTag},
                        {"type", ctx.vpnEndpointTags.value(endpointTag)},
                        {"endpoint", endpointTag},
                    };
                    if (endpointTag == ctx.vpnStrictTag) {
                        server["accept_default_resolvers"] = true;
                        server["accept_search_domain"] = true;
                        remoteDnsTag = dnsTag;
                    }
                    servers += server;
                    headRules += QJsonObject{
                        {"preferred_by", QJsonArray{dnsTag}},
                        {"action", "route"},
                        {"server", dnsTag},
                    };
                }
            }

            // No dns-in carve-out: Xray resolves against dns-direct in-process now, so a query on that port is an ordinary local one.

            if (!ctx.forTest && !transportProcessPaths(*ctx.result).isEmpty())
            {
                appendDnsRoute(rules, QJsonObject{{"process_path", transportProcessPaths(*ctx.result)}},
                               tags::dnsDirect, ctx.dns.direct_dns_disable_ipv6, race);
            }

            const bool torOnion = !ctx.forTest && torExit();
            if (ctx.dns.fake_dns || torOnion) {
                QJsonObject fakeServer{
                        {"tag", tags::dnsFake},
                        {"type", "fakeip"},
                        {"inet4_range", "198.18.0.0/15"},
                    };
                // No inet6_range makes the transport answer AAAA empty itself; the rule stays on both types.
                // Not fc00::/18: the Tun's fc00::/7 private-range bypass would route fake addresses outside it.
                if (!ctx.dns.fakeip_disable_ipv6) fakeServer["inet6_range"] = "2001:db8::/32";
                servers += fakeServer;
            }
            if (ctx.dns.fake_dns) {
                rules += QJsonObject{
                        {"query_type", QJsonArray{
                            "A",
                            "AAAA"
                        }},
                     {"action", "route"},
                     {"server", tags::dnsFake}
                };
            }

            // The user's DNS rules first: a site named there resolves through its server whatever the profile's lists say.
            if (!ctx.forTest) {
                int userIndex = 0;
                for (const auto &[rule, selectors] : dns.user) {
                    const QString tag = hopTag("dns-user", userIndex++);
                    auto server = buildDnsObj(ctx, rule.server);
                    const QString type = server.value("type").toString();
                    const bool viaProxy = !rule.direct && type != "local" && type != "dhcp";
                    // Through Xray or Tor a resolver cannot use udp or quic, as for dns-remote; a TCP-only bridge takes
                    // the same care as for dns-remote.
                    if (viaProxy && (ctx.proxyUsesXray || torExit())) server = streamDnsObj(ctx, server);
                    if (viaProxy && ctx.sstpDnsTag.isEmpty() && proxyStreamOnly) adaptDnsToStreamPath(ctx, server);
                    server["tag"] = tag;
                    if (type != "local" && type != "dhcp") server["domain_resolver"] = tags::dnsLocal;
                    if (viaProxy) server["detour"] = ctx.sstpDnsTag.isEmpty() ? QString(tags::proxy) : ctx.sstpDnsTag;
                    servers += server;
                    appendDnsRoutingRules(rules, selectors, tag, rule.direct ? ctx.dns.direct_dns_disable_ipv6 : ctx.dns.remote_dns_disable_ipv6, race);
                }
            }

            // An application's rule routes its connections through another chain: the destination is resolved through
            // that chain too, or it gets the address the main exit sees. Behind fakeip, which the core skips for a
            // connection's own lookup, so applications keep their fake answers; ahead of the site lists, as the route wins.
            if (!ctx.forTest && !remoteBase.isEmpty()) {
                const auto route = ctx.route ? ctx.route : dataManager->routesRepo->GetRouteProfile(ctx.routeId);
                const auto &outboundMap = ctx.prerequisites.routing.outboundMap;
                const auto routingRules = route == nullptr ? QJsonArray()
                    : route->isRaw ? RouteProfile::TranslateRawOutbounds(QString2QJsonObject(route->rawRoute), outboundMap).value("rules").toArray()
                                   : route->get_route_rules(false, outboundMap);
                static const QStringList appKeys{"process_name", "process_path", "process_path_regex", "package_name"};
                QSet<QString> serverTags;
                for (const auto &entry : routingRules) {
                    const auto rule = entry.toObject();
                    const QString action = rule.value("action").toString("route");
                    const QString outbound = rule.value("outbound").toString();
                    if (action != "route" || outbound.isEmpty() || outbound == tags::proxy || rule.value("invert").toBool()) continue;
                    // Only a rule made of applications alone: other conditions do not describe a DNS query.
                    QJsonObject match;
                    bool appsOnly = true;
                    for (auto it = rule.constBegin(); it != rule.constEnd(); ++it) {
                        if (appKeys.contains(it.key())) match[it.key()] = it.value();
                        else if (it.key() != "action" && it.key() != "outbound" && it.key() != "name") appsOnly = false;
                    }
                    if (match.isEmpty() || !appsOnly) continue;
                    QString server = tags::dnsDirect;
                    if (outbound != tags::direct) {
                        server = QStringLiteral("dns-remote-") + outbound;
                        if (!serverTags.contains(server)) {
                            auto clone = remoteBase;
                            // The application's own chain may carry TCP only where the main one does not.
                            if (ctx.tcpOnlyTags.contains(outbound)) adaptDnsToStreamPath(ctx, clone);
                            clone["tag"] = server;
                            clone["detour"] = outbound;
                            servers += clone;
                            serverTags << server;
                        }
                    }
                    match["action"] = "route";
                    match["server"] = server;
                    rules += match;
                }
            }

            if (dns.needDirectDnsRules) {
                appendDnsRoutingRules(rules, dns.direct, tags::dnsDirect, ctx.dns.direct_dns_disable_ipv6, race);
            }

            // A test box builds no dns-remote server at all, so its fall-through goes out direct.
            const bool useDirectFinalDNS = ctx.forTest || ctx.dns.dns_final_out == tags::direct;

            if (!ctx.forTest && dns.needProxyDnsRules && useDirectFinalDNS) {
                appendDnsRoutingRules(rules, dns.proxy, remoteDnsTag, ctx.dns.remote_dns_disable_ipv6, race);
            }

            // Only the router itself knows these names: any other resolver gives a stranger's address or none.
            if (!ctx.forTest && !settings.disable_private_range_bypass) {
                QJsonArray routerNames{"my.keenetic.net", "tplinkwifi.net", "tplinklogin.net", "tplinkmodem.net", "router.asus.com", "asusrouter.com", "miwifi.com", "routerlogin.net", "routerlogin.com", "tendawifi.com", "netis.cc", "mwlogin.net", "fritz.box"};
                // Inside a VPN to another network, or behind WireGuard with a DNS of its own, they may just as well be its own.
                if (!ctx.remoteLan && ctx.wireguardDns.isEmpty()) for (const auto *suffix : {"lan", "local", "home.arpa"}) routerNames << suffix;
                rules += QJsonObject{{"domain_suffix", routerNames}, {"action", "route"}, {"server", tags::dnsLocal}};
            }

            appendDnsRoute(rules, QJsonObject{}, useDirectFinalDNS ? QString(tags::dnsDirect) : remoteDnsTag,
                           useDirectFinalDNS ? ctx.dns.direct_dns_disable_ipv6 : ctx.dns.remote_dns_disable_ipv6, race);

            auto dnsLocalAddress = settings.core_box_underlying_dns.isEmpty() ? "local" : settings.core_box_underlying_dns;
            auto dnsLocalObj = buildDnsObj(ctx, dnsLocalAddress);
            dnsLocalObj["tag"] = tags::dnsLocal;
            servers += dnsLocalObj;

            int echDnsIdx = 0;
            for (auto it = ctx.echResolvers.cbegin(); it != ctx.echResolvers.cend(); ++it) {
                const QString tag = hopTag(tags::dnsEchPrefix, echDnsIdx++);

                auto echDnsObj = buildDnsObj(ctx, it.value());
                echDnsObj["tag"] = tag;
                echDnsObj["domain_resolver"] = tags::dnsLocal;
                servers.append(echDnsObj);

                headRules.prepend(QJsonObject{
                    {"domain", QJsonArray{it.key()}},
                    {"query_type", QJsonArray{"HTTPS"}},
                    {"action", "route"},
                    {"server", tag},
                });
            }

            if (!headRules.isEmpty()) {
                for (const auto &rule : rules) headRules.append(rule);
                rules = headRules;
            }

            // Both qWDTT RAW and WG bridges use the original IPv4-only dialer, and a Tun without IPv6 cannot carry it:
            // empty AAAA answers keep browsers off IPv6 that would leak past the tunnel or stall before IPv4.
            if (ctx.qwdttIPv4Only || (!ctx.forTest && settings.spmode_vpn && !settings.vpn_ipv6)) {
                rules.prepend(QJsonObject{{"query_type", QJsonArray{"AAAA"}}, {"action", "predefined"}});
            } else if (!ctx.ipv4TransportTags.isEmpty()) {
                const auto route = ctx.route ? ctx.route : dataManager->routesRepo->GetRouteProfile(ctx.routeId);
                const auto routingRules = route == nullptr ? QJsonArray() : route->isRaw
                    ? RouteProfile::TranslateRawOutbounds(QString2QJsonObject(route->rawRoute), ctx.prerequisites.routing.outboundMap).value("rules").toArray()
                    : route->get_route_rules(false, ctx.prerequisites.routing.outboundMap);
                QJsonArray familyRules;
                const QSet<QString> dnsKeys{"domain", "domain_suffix", "domain_keyword", "domain_regex", "rule_set", "process_name", "process_path", "process_path_regex", "package_name", "user", "user_id", "invert"};
                for (const auto &entry : routingRules) {
                    const auto source = entry.toObject();
                    if (source.value("action").toString("route") != "route" || !source.contains("outbound")) continue;
                    QJsonObject match;
                    bool unsupported = false;
                    for (auto it = source.begin(); it != source.end(); ++it) {
                        if (dnsKeys.contains(it.key())) match[it.key()] = it.value();
                        else if (it.key() != "action" && it.key() != "outbound") unsupported = true;
                    }
                    // Port and destination-IP matches cannot be projected onto DNS.
                    if (unsupported || match.isEmpty()) continue;
                    match["query_type"] = QJsonArray{"AAAA"};
                    if (ctx.ipv4TransportTags.contains(source.value("outbound").toString())) match["action"] = "predefined";
                    else {
                        const bool direct = source.value("outbound").toString() == tags::direct;
                        if (direct ? ctx.dns.direct_dns_disable_ipv6 : ctx.dns.remote_dns_disable_ipv6) match["action"] = "predefined";
                        else { match["action"] = "route"; match["server"] = direct ? tags::dnsDirect : (ctx.dns.fake_dns ? tags::dnsFake : remoteDnsTag); }
                    }
                    familyRules.append(match);
                }
                const auto finalTag = route->isRaw ? RouteProfile::TranslateRawOutbounds(QString2QJsonObject(route->rawRoute), ctx.prerequisites.routing.outboundMap).value("final").toString(tags::proxy) : outboundIDToString(route->defaultOutboundID);
                if (ctx.ipv4TransportTags.contains(finalTag)) familyRules.append(QJsonObject{{"query_type", QJsonArray{"AAAA"}}, {"action", "predefined"}});
                for (const auto &rule : rules) familyRules.append(rule);
                rules = familyRules;
            }

            if (torOnion) {
                // Tun apps resolve first and real resolvers NXDOMAIN .onion, so a fake address carries the name to Tor.
                rules.insert(0, QJsonObject{
                    {"domain_suffix", QJsonArray{"onion"}},
                    {"query_type", ctx.qwdttIPv4Only || (settings.spmode_vpn && !settings.vpn_ipv6)
                        ? QJsonArray{"A"} : QJsonArray{"A", "AAAA"}},
                    {"action", "route"},
                    {"server", tags::dnsFake},
                });
                // The fakeip transport answers only A/AAAA; any other type would leak the name to a resolver.
                rules.insert(1, QJsonObject{
                    {"domain_suffix", QJsonArray{"onion"}},
                    {"action", "predefined"},
                    {"rcode", "NOERROR"},
                });
            }

            auto dnsObj = QJsonObject{
                {"servers", servers},
                {"rules", rules},
                {"cache_capacity", settings.dns_cache_capacity},
            };
            if (settings.dns_disable_cache) dnsObj["disable_cache"] = true;
            if (settings.dns_disable_expire) dnsObj["disable_expire"] = true;
            if (settings.dns_reverse_mapping) dnsObj["reverse_mapping"] = true;
            if (!settings.dns_query_timeout.isEmpty()) dnsObj["timeout"] = settings.dns_query_timeout;
            // The core refuses the config outright when optimistic meets either cache switch.
            if (settings.dns_optimistic && ctx.wireguardDns.isEmpty() && !settings.dns_disable_cache && !settings.dns_disable_expire) {
                if (settings.dns_optimistic_timeout.isEmpty()) dnsObj["optimistic"] = true;
                else dnsObj["optimistic"] = QJsonObject{
                    {"enabled", true},
                    {"timeout", settings.dns_optimistic_timeout},
                };
            }
            ctx.result->coreConfig["dns"] = dnsObj;
        }

        // ------------------------------------------------------------ inbounds

        void buildInboundSection(BuildContext &ctx) {
            if (ctx.forTest) return;
            const auto &settings = *dataManager->settingsRepo;
            const auto &tun = ctx.prerequisites.tun;
            QJsonArray inbounds;

            if (!settings.disable_mixed_inbound) {
                QJsonObject inboundObj;
                inboundObj["tag"] = tags::mixedIn;
                inboundObj["type"] = "mixed";
                inboundObj["listen"] = settings.inbound_address;
                inboundObj["listen_port"] = settings.inbound_socks_port;
                if (settings.inbound_auth) {
                    inboundObj["users"] = QJsonArray{
                        QJsonObject{
                                                {"username", settings.inbound_user},
                                                {"password", settings.inbound_pass}
                        }
                    };
                }
                inbounds += inboundObj;
            }

            if (settings.spmode_vpn) {
                QJsonObject inboundObj;
                inboundObj["tag"] = tags::tunIn;
                inboundObj["type"] = "tun";
                inboundObj["interface_name"] = genTunName();
                inboundObj["auto_route"] = true;
                inboundObj["mtu"] = settings.vpn_mtu;
                if (!settings.vpn_stack.isEmpty()) {
                    if (!QStringList{"system", "gvisor", "mixed"}.contains(settings.vpn_stack)) {
                        ctx.error = QObject::tr("Unknown TUN stack");
                        return;
                    }
                    inboundObj["stack"] = settings.vpn_stack;
                }
                inboundObj["strict_route"] = settings.vpn_strict_route;
                if (ctx.os == Linux && settings.vpn_auto_redirect) inboundObj["auto_redirect"] = true;
                const auto tunIPv4CIDR = settings.vpn_tun_ipv4_cidr;
                const auto tunIPv6CIDR = settings.vpn_tun_ipv6_cidr;
                ctx.result->tunIPv4CIDR = tunIPv4CIDR;
                auto tunAddress = QJsonArray{tunIPv4CIDR};
                if (settings.vpn_ipv6 && !ctx.qwdttIPv4Only) tunAddress += tunIPv6CIDR;
                inboundObj["address"] = tunAddress;

                QJsonArray routeExcludeAddrs;
                QStringList excludedRanges;
                if (!settings.disable_private_range_bypass) {
                    routeExcludeAddrs = {"127.0.0.0/8", "255.255.255.255/32"};
                    if (!tun.privateRangesAsRuleSet) excludedRanges = tun.bypassedPrivateRanges;
                }
                QJsonArray routeExcludeSets;
                if (tun.privateRangesAsRuleSet) routeExcludeSets << tags::privateRangesRuleSet;
                // The kill switch drops what leaves outside the Tun and the core, so direct IPs must reach the direct outbound (Throne #2100).
                if (settings.enable_tun_routing && !settings.kill_switch)
                {
                    // The route rule drops a bare IPv6's zone (Prefixable), so the exclusion must too; anything unparsable fails that rule anyway.
                    for (const auto &item: tun.directIPCIDRs) {
                        auto text = item.toString().trimmed();
                        if (const auto zone = text.indexOf(u'%'); zone > 0 && text.left(zone).contains(u':') && !text.contains(u'/')) text.truncate(zone);
                        if (const auto prefix = routeExcludePrefix(text); !prefix.isEmpty()) excludedRanges << prefix;
                    }
                    for (auto item: tun.directIPSets) routeExcludeSets << item;
                }

                // On macOS a bypass covering the Tun subnet black-holes the system DNS (#1738).
                if (ctx.os == Darwin) {
                    excludedRanges = subtractPrefix(excludedRanges, tunIPv4CIDR);
                    if (settings.vpn_ipv6 && !ctx.qwdttIPv4Only) excludedRanges = subtractPrefix(excludedRanges, tunIPv6CIDR);
                }
                // The computer's own networks stay direct while SSTP carries the server's LAN.
                if (ctx.sstpRemoteLan && !settings.disable_private_range_bypass) {
                    for (const auto &network : localIPv4Networks())
                        if (!prefixesOverlap(network, tunIPv4CIDR)) excludedRanges << network;
                }
                for (const auto &range : excludedRanges) routeExcludeAddrs << range;
                // An IPv4-only Tun's strict route rejects every IPv6 flow, [::1] included; the static exclusion is checked first.
                if (ctx.os == Linux && settings.vpn_strict_route && (!settings.vpn_ipv6 || ctx.qwdttIPv4Only)) routeExcludeAddrs << "::1/128";
                inboundObj["route_exclude_address"] = routeExcludeAddrs;
                if (!routeExcludeSets.isEmpty()) inboundObj["route_exclude_address_set"] = routeExcludeSets;
                inbounds += inboundObj;
            }

            inbounds.prepend(QJsonObject{
                {"tag", tags::dnsIn},
                {"type", "direct"},
                {"listen", settings.core_dns_in_lan ? "::" : "127.0.0.1"},
                {"listen_port", settings.core_dns_in_port}
            });
            if (systemDnsInbound(ctx)) {
                inbounds.prepend(QJsonObject{
                    {"tag", tags::dnsSystem},
                    {"type", "direct"},
                    {"listen", "127.0.0.53"},
                    {"listen_port", 53},
                    {"reuse_addr", true},
                });
            }

            QJSONARRAY_ADD(inbounds, QString2QJsonObject(settings.custom_inbound)["inbounds"].toArray())
            ctx.result->coreConfig["inbounds"] = inbounds;
        }

        // ----------------------------------------------------------- outbounds

        struct chainScan {
            int hopCount = 0;
            int extraCoreCount = 0;
            int extraCoreIdx = -1;
            int xrayFullConfigCount = 0;
            int xrayFullConfigIdx = -1;
            int xrayHopCount = 0;
            bool hasCustomFullConfig = false;
            int coreTransitions = 0;
        };

        QString chainScanError(const chainScan &scan, bool embed) {
            if (scan.hasCustomFullConfig)
                return "Custom full config profiles cannot be used in a chain; only custom outbound profiles are chainable";
            if (scan.extraCoreCount > 1)
                return "Only one extra-core profile is allowed in a chain";
            if (scan.xrayFullConfigCount > 1)
                return "Only one custom Xray full config profile is allowed in a chain";
            if (!embed && scan.extraCoreCount > 0 && scan.xrayFullConfigCount > 0)
                return "Extra-core and custom Xray full config profiles cannot be combined in a chain";
            if (!embed && scan.xrayFullConfigCount > 0 && scan.xrayHopCount > 0)
                return "Custom Xray full config cannot be combined with other Xray hops in a chain (only one Xray instance is supported at a time)";
            // An extra core must be the last hop so its local socks server is dialed directly; sing-box does no hops after it.
            if (scan.extraCoreCount == 1 && scan.hopCount > 1 && scan.extraCoreIdx != scan.hopCount - 1)
                return "Extra-core profiles can only be the final hop in a chain (top of the chain editor)";
            // Same for a custom Xray full config: traffic exits through its socks bridge into the user's Xray.
            if (!embed && scan.xrayFullConfigCount == 1 && scan.hopCount > 1 && scan.xrayFullConfigIdx != scan.hopCount - 1)
                return "Custom Xray full config can only be the final hop in a chain (top of the chain editor)";
            if (scan.coreTransitions > 2)
                return "Too many core transitions, the valid sequence is: (optional sing-box chain)->(optional xray chain)->(optional sing-box chain)";
            return {};
        }

        // Names the setting that still points at a deleted profile, so the user knows what to amend.
        QString missingHopError(const BuildContext &ctx, int id)
        {
            const auto idText = QString::number(id);
            if (ctx.ent != nullptr && ctx.ent->type == "chain")
            {
                const auto chain = ctx.ent->Chain();
                if (chain != nullptr && chain->list.contains(id))
                    return QObject::tr("Chain \"%1\" has a hop (profile id %2) that no longer exists, edit the chain to remove it").arg(ctx.ent->name, idText);
            }
            auto groupIDs = dataManager->groupsRepo->GetAllGroupIds();
            if (ctx.ent != nullptr) groupIDs.prepend(ctx.ent->gid);
            for (const int gid : groupIDs)
            {
                const auto group = dataManager->groupsRepo->GetGroup(gid);
                if (group == nullptr) continue;
                if (group->front_proxy_id == id)
                    return QObject::tr("Group \"%1\" has a front proxy that has been deleted.").arg(group->name, idText);
                if (group->landing_proxy_id == id)
                    return QObject::tr("Group \"%1\" has a landing proxy that has been deleted.").arg(group->name, idText);
            }
            return QObject::tr("A proxy in the chain can no longer be found.").arg(idText);
        }

        // A full Xray config (a balancer) that is not the only hop on the entry side runs inside the chain's own Xray
        // instance, as one of its Xray hops (XrayBalancers::Chain).
        bool embedsFullConfig(const QList<int> &entIDs)
        {
            bool full = false, xray = false, last = false;
            for (const int id : entIDs)
            {
                const auto ent = id == warpProfileID ? nullptr : getProfile(id);
                const bool usable = ent != nullptr && ent->outbound != nullptr;
                last = usable && ent->outbound->IsXrayFullConfig();
                full = full || last;
                xray = xray || (usable && ent->outbound->IsXray());
            }
            return full && (xray || !last);
        }

        QString dpiHopError(const std::shared_ptr<Profile> &hop) {
            return RuText("Обход DPI «%1» может быть только первым в цепочке: он меняет то, что видит ваш провайдер.").arg(hop->outbound->name);
        }

        void entIDListtoEntList(BuildContext &ctx, const QList<int> &entIDs, QList<std::shared_ptr<Profile>> &ents, QString &error, bool embed = false)
        {
            chainScan scan;
            bool inXray = false;
            for (auto id : entIDs)
            {
                if (id == warpProfileID) {
                    if (inXray) {
                        ctx.xrayToSingTransitioned = true;
                        scan.coreTransitions++;
                    }
                    inXray = false;
                    ents.append(getWarpProfile());
                    continue;
                }
                auto ent = getProfile(id);
                if (ent == nullptr)
                {
                    error = missingHopError(ctx, id);
                    return;
                }
                const bool xray = ent->outbound->IsXray() || (embed && ent->outbound->IsXrayFullConfig());
                if (!inXray && xray) {
                    ctx.singToXrayTransitioned = true;
                    scan.coreTransitions++;
                }
                if (inXray && !xray) {
                    ctx.xrayToSingTransitioned = true;
                    scan.coreTransitions++;
                }
                inXray = xray;
                if (ent->type == "chain")
                {
                    error = "Chain in Chain is not allowed";
                    return;
                }
                // A selector resolves to a different member over time; a chain hop has to stay put.
                if (ent->type == "autoselector")
                {
                    error = "An auto selector cannot be used as a hop; it is not a fixed server";
                    return;
                }
                if (ent->outbound != nullptr && ent->outbound->IsExtraCore()) {
                    scan.extraCoreCount++;
                    scan.extraCoreIdx = static_cast<int>(ents.size());
                }
                if (ent->outbound != nullptr && ent->outbound->IsXrayFullConfig()) {
                    scan.xrayFullConfigCount++;
                    scan.xrayFullConfigIdx = static_cast<int>(ents.size());
                }
                if (ent->outbound != nullptr && ent->outbound->IsXray()) {
                    scan.xrayHopCount++;
                }
                if (isCustomFullConfig(ent)) scan.hasCustomFullConfig = true;
                // Exit first: only the last one dials from this computer, where the filter is.
                if (ent->type == "dpi" && ents.size() != entIDs.size() - 1)
                {
                    error = dpiHopError(ent);
                    return;
                }
                ents.append(ent);
            }
            scan.hopCount = static_cast<int>(ents.size());
            if (auto scanError = chainScanError(scan, embed); !scanError.isEmpty()) error = scanError;
        }

        QList<int> unwrapChain(int entID) {
            auto ent = getProfile(entID);
            if (ent == nullptr)
            {
                return {};
            }
            if (ent->type == "chain") {
                auto chain = ent->Chain();
                if (chain == nullptr) return {};
                return {chain->list.rbegin(), chain->list.rend()};
            }
            return {entID};
        }

        struct hopChainOptions {
            QString prefix;
            bool includeProxy = false;
            bool link = true;
            int startSuffix = 0;
            bool markIngress = false;
            bool warpWrap = false;
            bool auxiliary = false;
            QSet<QString> addressableTags;
            // The last hop's detour, an outbound built outside this chain.
            QString tailDetour;
            bool tailResolvesViaDns = false;
            // Vision refuses UDP to port 443, where the QUIC of the hop above usually goes, unless told otherwise.
            bool carriesQuic = false;
        };

        bool resolvesHostnamesViaDnsRules(const Profile &hop) {
            if (hop.outbound->IsEndpoint()) return true;
            const auto *socksOutbound = hop.Socks();
            return socksOutbound != nullptr && socksOutbound->version == 4 && !socksOutbound->socks4a;
        }

        // A resolver ParseDnsAddress refuses, or a dhcp one, falls back to dns-direct like an unset one.
        bool usableEchResolver(const QString &resolver) {
            DnsAddress parsed;
            return ParseDnsAddress(resolver, &parsed) && parsed.type != "dhcp";
        }

        // Without a static config the core fetches the ECH list over DNS first; via dns-remote that dials the same hop.
        void collectEchQueryName(BuildContext &ctx, const Profile &hop) {
            if (!hop.outbound->HasTLS()) return;
            const auto tls = hop.outbound->GetTLS();
            if (!tls->enabled || !tls->ech->enabled) return;
            if (!tls->ech->config.isEmpty() || !tls->ech->config_path.isEmpty()) return;
            // The core queries query_server_name when set, else the TLS server name, else the dial host.
            QString name = tls->ech->serverName;
            if (name.isEmpty()) name = tls->server_name;
            if (name.isEmpty()) name = hop.outbound->server;
            name = toAceHost(name.trimmed());
            if (name.isEmpty() || QHostAddress(name).protocol() != QAbstractSocket::UnknownNetworkLayerProtocol) return;
            if (usableEchResolver(tls->ech->resolver)) {
                if (!ctx.echResolvers.contains(name)) ctx.echResolvers.insert(name, tls->ech->resolver);
            } else if (!ctx.echQueryNames.contains(name)) {
                ctx.echQueryNames << name;
            }
        }

        // Whether a server of a stream protocol is set to a transport over UDP: QUIC, mKCP or Mieru's own.
        bool runsOverUdp(const QJsonObject &server) {
            if (server["quic"].toBool() || server["transport"].toString().toUpper() == "UDP" || server["transport"].toObject()["type"].toString() == "quic") return true;
            // MASQUE IP kept to HTTP/3; with a fallback it can go over TCP.
            if (server["type"] == "masque-client" && server["version"].toInt() == 3 && server["disable_version_fallback"].toBool()) return true;
            const auto overUdp = [](const QJsonObject &stream) {
                const auto network = Configs::NormalizeXrayNetwork(stream["network"].toString());
                if (network == "kcp" || network == "quic" || network == "hysteria") return true;
                // Xray takes HTTP/3 only for exactly this list, letter case included.
                return network == "xhttp" && stream["tlsSettings"].toObject()["alpn"].toArray() == QJsonArray{"h3"};
            };
            const auto stream = server["streamSettings"].toObject();
            const auto xhttp = stream["xhttpSettings"].toObject();
            return overUdp(stream) || overUdp(xhttp["downloadSettings"].toObject()) || overUdp(xhttp["extra"].toObject()["downloadSettings"].toObject());
        }

        // Whether a hop puts UDP inside its own TCP connection, so a stream-only hop below it is enough.
        bool wrapsUdpInStream(const Profile &hop) {
            static const QSet<QString> datagram{"http", "ssh", "shadowtls", "socks", "wireguard", "masque", "hysteria", "hysteria2", "tuic", "juicity"};
            if (hop.outbound == nullptr) return true;
            const auto object = hop.outbound->ExportToJson();
            if (runsOverUdp(object)) return false;
            if (hop.outbound->IsXray() || (!datagram.contains(hop.type) && hop.type != "shadowsocks")) return true;
            const auto uot = object.value("udp_over_tcp");
            return uot.toBool() || uot.toObject().value("enabled").toBool() || object.value("multiplex").toObject().value("enabled").toBool();
        }

        // Whether the hops from `first` on carry no UDP for what runs above them. ents[0] is the exit; each hop dials through the next one.
        bool chainIsTcpOnly(const QList<std::shared_ptr<Profile>> &ents, qsizetype first = 0) {
            static const QSet<QString> streams{"http", "ssh", "shadowtls"};
            for (qsizetype i = first; i < ents.size(); ++i) {
                const bool tcpOnly = streams.contains(ents[i]->type) || IsTcpOnlyTransport(ents[i]->type, ents[i]->outbound.get());
                if (tcpOnly && (i == first || !wrapsUdpInStream(*ents[i - 1]))) return true;
            }
            return false;
        }

        bool adaptWarpToTransport(BuildContext &ctx, const std::shared_ptr<Profile> &warp, bool tcpOnly) {
            if (!tcpOnly) return true;
            if (auto *masque = dynamic_cast<Configs::masque *>(warp->outbound.get())) {
                // Psiphon needs only TCP from the server, and plain HTTP/2 would go past it and lose the region.
                if (!masque->handshake_region.isEmpty()) return true;
                // Through the server goes only the handshake, which the core puts inside TCP where UDP does not pass.
                if (masque->detour_handshake_only) return true;
                masque->http_version = 2;
                masque->disable_version_fallback = true;
                return true;
            }
            ctx.error = QObject::tr("WireGuard WARP requires UDP, but this transport supports TCP only. Select MASQUE in WARP settings and generate its config.");
            return false;
}

        void collectDnsTunnelDomains(BuildContext &ctx, const Profile &hop) {
            QStringList domains;
            if (const auto *dnstt = hop.Dnstt()) domains << dnstt->domain;
            if (const auto *masterDns = hop.MasterDns()) domains << masterDns->domains;
            for (const auto &domain : domains) {
                // sing-box lower-cases the query name but matches domain_suffix entries verbatim.
                auto name = toAceHost(domain.trimmed()).toLower();
                if (name.endsWith(u'.')) name.chop(1);
                if (!name.isEmpty() && !ctx.dnsTunnelDomains.contains(name)) ctx.dnsTunnelDomains << name;
            }
        }

        void buildSingboxChain(BuildContext &ctx, const QList<std::shared_ptr<Profile>> &ents, const hopChainOptions &opts) {
            for (int idx = 0; idx < ents.size(); idx++)
            {
                auto tag = hopTag(opts.prefix, opts.startSuffix + idx);
                QString nextTag;
                if (idx < ents.size() - 1) nextTag = hopTag(opts.prefix, opts.startSuffix + idx + 1);
                if (opts.includeProxy && idx == 0) tag = tags::proxy;
                // idx 0 is warp under the tag "proxy", so idx 1 takes "warp-bypass" for rules to name.
                if (opts.warpWrap && idx == 1) tag = tags::warpBypass;
                if (opts.markIngress && idx == 0) ctx.singIngressTags << tag;
                const auto& ent = ents[idx];
                if (ctx.ent->type == "autoselector" && opts.prefix.startsWith(QString(tags::poolChainPrefix) + "-") && IsTcpOnlyTransport(ent->type, ent->outbound.get()))
                    ctx.warpTcpOnly = true;
                // Only the head hop (and warp's wrapped outbound) gets a tag rules can name.
                const bool addressableHop = idx == 0 || (opts.warpWrap && idx == 1) || opts.addressableTags.contains(tag);
                if (tag == tags::proxy || tag == tags::warpBypass) {
                    const auto *sstp = dynamic_cast<Configs::sstp *>(ent->outbound.get());
                    if (sstp != nullptr && sstp->useServerDNS) ctx.sstpDnsTag = tag;
                }
                if (tag == tags::proxy) {
                    if (const auto *wg = dynamic_cast<Configs::wireguard *>(ent->outbound.get())) {
                        QStringList resolvers;
                        for (const auto &item : wg->dns) {
                            const auto address = item.trimmed();
                            if (address.count('.') == 3 && QHostAddress(address).protocol() == QAbstractSocket::IPv4Protocol &&
                                !resolvers.contains(address)) resolvers.append(address);
                        }
                        ctx.wireguardDns = resolvers.join(',');
                        if (wg->mtu >= 576 && wg->mtu <= 9000) ctx.wireguardMtu = wg->mtu;
                    } else if (const auto *warp = dynamic_cast<Configs::masque *>(ent->outbound.get())) {
                        const int mtu = warp->mtu > 0 ? warp->mtu : 1280;
                        if (mtu >= 576 && mtu <= 9000) ctx.wireguardMtu = mtu;
                    }
                }
                if (addressableHop && (ent->type == "openvpn" || ent->type == "openconnect")) {
                    ctx.result->vpnEndpointProfiles.insert(tag, ent->id);
                    const auto *ovpn = ent->OpenVPN();
                    const auto *ocon = ent->OpenConnect();
                    const bool gated = !opts.auxiliary &&
                                       ((ovpn != nullptr && ovpn->only_advertised_routes) ||
                                        (ocon != nullptr && ocon->only_advertised_routes));
                    const QString tunnelDns = ovpn != nullptr ? ovpn->tunnel_dns
                                            : ocon != nullptr ? ocon->tunnel_dns : QString();
                    if (tunnelDns != kTunnelDnsNone) ctx.vpnEndpointTags.insert(tag, ent->type);
                    // Only the main profile owns the remote queries; an auxiliary tunnel keeps to the names it claims.
                    if (tunnelDns == kTunnelDnsStrict && (tag == tags::proxy || tag == tags::warpBypass))
                        ctx.vpnStrictTag = tag;
                    if (gated) ctx.vpnGateTags << tag;
                }
                auto [object, error] = ent->outbound->Build();
                if (!error.isEmpty())
                {
                    ctx.error += error;
                    return;
                }
                // In front of a server everything that passes is that server's, whatever its name or address.
                if (ent->type == "dpi" && (idx > 0 || opts.prefix == QLatin1String(tags::selectorUpstreamPrefix) || opts.prefix.startsWith("seg")))
                    object["ipset"] = "any";
                object["tag"] = tag;
                collectEchQueryName(ctx, *ent);
                collectDnsTunnelDomains(ctx, *ent);
                // Realm reads its STUN resolver off this key only; without it the hosts go through DNS rules.
                if (auto hy = ent->Hysteria(); hy != nullptr && hy->RealmActive())
                    object["domain_resolver"] = QJsonObject{{"server", tags::dnsDirect}};
                const bool tail = nextTag.isEmpty() && !opts.tailDetour.isEmpty();
                if (!nextTag.isEmpty() && opts.link) object["detour"] = nextTag;
                if (tail) object["detour"] = opts.tailDetour;
                if (opts.warpWrap && idx == 0) object["detour"] = tags::warpBypass;
                // A detour gets the server hostname unresolved; endpoints look it up via DNS rules, which end at dns-remote over the proxy.
                const bool detourResolvesViaDns = tail ? opts.tailResolvesViaDns
                                                       : !nextTag.isEmpty() && opts.link && resolvesHostnamesViaDnsRules(*ents[idx + 1]);
                if (detourResolvesViaDns && !ent->outbound->IsEndpoint() && !object.contains("domain_resolver"))
                    object["domain_resolver"] = directDomainResolver();
                if (ent->outbound->IsEndpoint())
                {
                    ctx.endpoints.append(object);
                } else
                {
                    ctx.outbounds.append(object);
                }
            }
        }

        void buildXrayChain(BuildContext &ctx, const QList<std::shared_ptr<Profile>> &ents, const hopChainOptions &opts,
                            const coreBridgeConfig &bridgeConfig) {
            for (int idx = 0; idx < ents.size(); idx++)
            {
                auto tag = hopTag(opts.prefix, opts.startSuffix + idx);
                QString nextTag;
                if (idx < ents.size() - 1 || bridgeConfig.needed) nextTag = hopTag(opts.prefix, opts.startSuffix + idx + 1);
                if (opts.includeProxy && idx == 0) tag = tags::proxy;
                if (idx == 0) ctx.xrayIngressTags << tag;
                const auto& ent = ents[idx];
                if (ent->outbound->IsXrayFullConfig()) {
                    if (std::exchange(ctx.chainHasFullConfig, true)) {
                        ctx.error = RuText("В цепочке может быть только один полный конфиг Xray. Оставьте один такой сервер.");
                        return;
                    }
                    ctx.chainedFullConfigNext = nextTag;
                    auto hop = XrayBalancers::Hop(dataManager->settingsRepo->sniff_route_only);
                    hop["tag"] = tag;
                    ctx.xrayOutbounds.append(hop);
                    continue;
                }
                auto [object, error] = ent->outbound->BuildXray();
                if (!error.isEmpty())
                {
                    ctx.error += error;
                    return;
                }
                if (opts.carriesQuic) {
                    if (auto settings = object["settings"].toObject(); settings["flow"].toString() == "xtls-rprx-vision") {
                        settings["flow"] = "xtls-rprx-vision-udp443";
                        object["settings"] = settings;
                    }
                }
                object["tag"] = tag;
                // Xray removed outbound-level proxySettings; sockopt.dialerProxy is its 1:1 replacement.
                if (!nextTag.isEmpty() && (opts.link || bridgeConfig.needed)) SetXrayDialerProxy(object, nextTag);
                if (dataManager->settingsRepo->xray_use_system_ca) UseXraySystemCA(object);
                ctx.xrayOutbounds.append(object);
            }
            if (bridgeConfig.needed) {
                ctx.xrayOutbounds.append(QJsonObject{
                    {"tag", hopTag(opts.prefix, opts.startSuffix + static_cast<int>(ents.size()))},
                    {"protocol", "socks"},
                    {"settings", QJsonObject{
                        {"address", bridgeConfig.host},
                        {"port", bridgeConfig.port},
                        {"user", bridgeConfig.auth},
                        {"pass", bridgeConfig.auth},
                    }},
                });
            }
        }

        struct ChainBuildRequest {
            QList<int> hopIDs;
            QString prefix;
            bool includeProxy = false;
            bool link = true;
            int startSuffix = 0;
            // Pre-probed bridge ports; -1 lets the chain probe its own.
            int singToXrayPort = -1;
            int xrayToSingPort = -1;
            int xrayFullConfigPort = -1;
            bool warpWrap = false;
            bool auxiliary = false;
            QSet<QString> addressableTags;
            // The directly dialed hop detours here instead; an Xray one is bridged back into sing-box for it.
            QString tailDetour;
            bool tailResolvesViaDns = false;
            // False when building a segment of a multi-selector / multi-full-config chain.
            bool allowEmbed = true;
        };

        void injectXrayUpstream(QJsonObject &userXrayConfig, const coreBridgeConfig &upstreamBridge) {
            auto outbounds = userXrayConfig["outbounds"].toArray();
            QSet<QString> existingTags;
            QSet<QString> dialed;
            auto isInfraProto = [](const QString &proto) {
                const auto p = proto.toLower();
                return p == "freedom" || p == "direct" || p == "blackhole" || p == "block" || p == "dns" || p == "loopback";
            };
            auto dialerOf = [](const QJsonObject &o) {
                const auto d = o["streamSettings"].toObject()["sockopt"].toObject()["dialerProxy"].toString();
                return d.isEmpty() ? o["proxySettings"].toObject()["tag"].toString() : d;
            };
            for (const auto &item : outbounds) {
                const auto o = item.toObject();
                if (const auto t = o["tag"].toString(); !t.isEmpty()) existingTags.insert(t);
                if (const auto d = dialerOf(o); !d.isEmpty()) dialed.insert(d);
            }
            QString upstreamTag = QStringLiteral("rawline-upstream");
            for (int n = 1; existingTags.contains(upstreamTag); ++n)
                upstreamTag = QStringLiteral("rawline-upstream-%1").arg(n);

            // Narrow prefix selectors so they never accidentally grab the synthetic upstream SOCKS outbound.
            auto narrow = [&](QJsonObject &owner, const QString &key) {
                const auto val = owner[key];
                QStringList selectors;
                if (val.isString()) selectors << val.toString();
                else for (const auto &v : val.toArray()) selectors << v.toString();
                if (std::none_of(selectors.begin(), selectors.end(), [&](const QString &s) { return upstreamTag.startsWith(s); })) return;
                QJsonArray exact;
                for (const auto &item : outbounds) {
                    const auto o = item.toObject();
                    const auto t = o["tag"].toString();
                    if (t.isEmpty() || isInfraProto(o["protocol"].toString())) continue;
                    if (std::any_of(selectors.begin(), selectors.end(), [&](const QString &s) { return t.startsWith(s); })) exact.append(t);
                }
                owner[key] = exact;
            };
            auto routing = userXrayConfig["routing"].toObject();
            if (routing.contains("balancers")) {
                auto list = routing["balancers"].toArray();
                for (qsizetype i = 0; i < list.size(); ++i) {
                    auto b = list[i].toObject();
                    narrow(b, "selector");
                    list[i] = b;
                }
                routing["balancers"] = list;
                userXrayConfig["routing"] = routing;
            }
            for (const QString key : {"observatory", "burstObservatory"}) {
                if (!userXrayConfig.contains(key)) continue;
                auto obs = userXrayConfig[key].toObject();
                narrow(obs, "subjectSelector");
                userXrayConfig[key] = obs;
            }

            for (qsizetype i = 0; i < outbounds.size(); ++i) {
                if (!outbounds[i].isObject()) continue;
                auto o = outbounds[i].toObject();
                const auto t = o["tag"].toString();
                if (dialerOf(o).isEmpty() && (!isInfraProto(o["protocol"].toString()) || dialed.contains(t))) {
                    SetXrayDialerProxy(o, upstreamTag);
                    outbounds[i] = o;
                }
            }
            outbounds.append(QJsonObject{
                {"tag", upstreamTag},
                {"protocol", "socks"},
                {"settings", QJsonObject{
                    {"address", upstreamBridge.host},
                    {"port", upstreamBridge.port},
                    {"user", upstreamBridge.auth},
                    {"pass", upstreamBridge.auth},
                }},
            });
            userXrayConfig["outbounds"] = outbounds;
        }

        QString buildIsolatedXrayFullConfig(BuildContext &ctx, const std::shared_ptr<Profile> &fullEnt, const QString &tag,
                                            int prePort, int preUpstreamPort, const QString &tailDetour, bool allowExplicit) {
            auto custom = fullEnt->Custom();
            if (custom == nullptr) {
                ctx.error = "Failed to cast to Custom for Xray full config hop";
                return tag;
            }
            auto userXrayConfig = custom->XrayRuntimeConfig();
            if (userXrayConfig.isEmpty()) {
                ctx.error = "Custom Xray full config is not valid JSON";
                return tag;
            }
            QJsonObject geoDocument;
            if (const auto sourceGroup = dataManager->groupsRepo->GetGroup(fullEnt->gid); sourceGroup && !sourceGroup->sub_options.routing_provider.isEmpty()) {
                geoDocument = Subscription::ProviderRouting::SourceDocument(sourceGroup->sub_options);
            }
            if (geoDocument.isEmpty()) geoDocument = ctx.providerRouting;
            ctx.error = Subscription::ProviderRouting::ResolveXrayGeo(geoDocument, userXrayConfig, ctx.forTest);
            if (!ctx.error.isEmpty() && ctx.forTest) {
                Subscription::ProviderRouting::DropGeoRules(userXrayConfig);
                ctx.error.clear();
            }
            if (!ctx.error.isEmpty()) return tag;

            int port = prePort > 0 ? prePort : MkManyPorts(1, custom->bridgeHost)[0];
            if (port <= 0) {
                ctx.error = "Could not reserve a local port for the custom Xray full config bridge";
                return tag;
            }
            custom->bridgePort = port;
            custom->bridgeAuth = GetRandomString(32);

            auto bridgeInbound = xraySocksInbound(tags::xrayFullConfigIn,
                {true, custom->bridgePort, custom->bridgeAuth, custom->bridgeHost});
            bridgeInbound["sniffing"] = XrayBalancers::Sniffing(userXrayConfig, dataManager->settingsRepo->sniff_route_only);
            QJsonArray inbounds{bridgeInbound};
            if (allowExplicit && !ctx.forTest && XrayExplicitRouting::needed(userXrayConfig)) {
                const int explicitPort = MkManyPorts(1, custom->bridgeHost)[0];
                if (explicitPort > 0 && XrayExplicitRouting::apply(userXrayConfig, tags::xrayExplicitIn)) {
                    const coreBridgeConfig explicitBridge{true, explicitPort, GetRandomString(32), custom->bridgeHost};
                    auto explicitInbound = xraySocksInbound(tags::xrayExplicitIn, explicitBridge);
                    explicitInbound["sniffing"] = bridgeInbound["sniffing"];
                    inbounds.append(explicitInbound);
                    ctx.outbounds.append(QJsonObject{
                        {"type", "socks"}, {"tag", tags::proxyExplicit}, {"server", explicitBridge.host},
                        {"server_port", explicitBridge.port}, {"username", explicitBridge.auth}, {"password", explicitBridge.auth},
                    });
                    ctx.explicitProxyTag = tags::proxyExplicit;
                }
            }
            userXrayConfig["inbounds"] = inbounds;
            if (dataManager->settingsRepo->xray_use_system_ca) {
                auto outbounds = userXrayConfig["outbounds"].toArray();
                for (qsizetype i = 0; i < outbounds.size(); ++i) {
                    if (!outbounds[i].isObject()) continue;
                    auto outbound = outbounds[i].toObject();
                    UseXraySystemCA(outbound);
                    outbounds[i] = outbound;
                }
                userXrayConfig["outbounds"] = outbounds;
            }
            auto routing = userXrayConfig["routing"].toObject();
            auto rules = routing["rules"].toArray();
            for (qsizetype i = 0; i < rules.size(); ++i) {
                auto rule = rules[i].toObject();
                auto inboundTags = rule["inboundTag"].toArray();
                bool migrated = false;
                for (qsizetype j = 0; j < inboundTags.size(); ++j) {
                    if (inboundTags[j].toString() == "rawline-bridge") {
                        inboundTags[j] = tags::xrayFullConfigIn;
                        migrated = true;
                    }
                }
                if (migrated) {
                    rule["inboundTag"] = inboundTags;
                    rules[i] = rule;
                }
            }
            if (routing.contains("rules")) {
                routing["rules"] = rules;
                userXrayConfig["routing"] = routing;
            }
            if (!tailDetour.isEmpty()) {
                const int upPort = preUpstreamPort > 0 ? preUpstreamPort : MkManyPorts(1)[0];
                if (upPort <= 0) {
                    ctx.error = "Could not reserve a local port for the Xray full config upstream bridge";
                    return tag;
                }
                const coreBridgeConfig upBridge{true, upPort, GetRandomString(32)};
                ctx.xrayToSingBridges << upBridge;
                ctx.singIngressTags << tailDetour;
                injectXrayUpstream(userXrayConfig, upBridge);
            }
            ctx.result->xrayFullConfigs << QJsonObject2QString(userXrayConfig, false);
            auto [object, err] = fullEnt->outbound->Build();
            if (!err.isEmpty()) {
                ctx.error += err;
                return tag;
            }
            // Never detour the loopback bridge socket through tailDetour: Xray itself dials through rawline-upstream.
            object["tag"] = tag;
            ctx.outbounds.append(object);
            return tag;
        }

        QString buildOutboundChain(BuildContext &ctx, const ChainBuildRequest &req)
        {
            const auto ingressTag = req.includeProxy ? QString(tags::proxy) : hopTag(req.prefix, req.startSuffix);

            ctx.singToXrayTransitioned = false;
            ctx.xrayToSingTransitioned = false;
            QList<std::shared_ptr<Profile>> ents;
            // Only the main chain: selector members, segmented chains and tests share one generated Xray config between many chains.
            const bool embed = req.allowEmbed && req.includeProxy && !ctx.forTest && req.tailDetour.isEmpty() && embedsFullConfig(req.hopIDs);
            entIDListtoEntList(ctx, req.hopIDs, ents, ctx.error, embed);
            if (!ctx.error.isEmpty()) return ingressTag;

            if (!embed && ents.size() == 1 && ents.first()->outbound != nullptr && ents.first()->outbound->IsXrayFullConfig() && !req.tailDetour.isEmpty()) {
                const auto tag = buildIsolatedXrayFullConfig(ctx, ents.first(), ingressTag, req.xrayFullConfigPort, req.xrayToSingPort, req.tailDetour, false);
                if (!ctx.error.isEmpty()) return ingressTag;
                TrafficChainGroup group;
                group.profiles << generateEndpointLive(ents.first());
                group.watchTag = tag;
                ctx.result->chainGroups.append(group);
                return tag;
            }

            const bool tcpOnly = chainIsTcpOnly(ents)
                || (!req.tailDetour.isEmpty() && ctx.tcpOnlyTags.contains(req.tailDetour) && (ents.isEmpty() || !wrapsUdpInStream(*ents.last())));
            if (tcpOnly) ctx.tcpOnlyTags.insert(ingressTag);
            for (const auto &ent : ents) if (ent->id == warpProfileID && !adaptWarpToTransport(ctx, ent, tcpOnly)) return ingressTag;
            // A WARP of the user's own keeps its settings: MASQUE falls back to HTTP/2 by itself, WireGuard cannot work there.
            for (qsizetype i = 0; i + 1 < ents.size(); ++i) {
                if (ents[i]->id == warpProfileID || ents[i]->Wireguard() == nullptr || !Configs_network::IsWarpProfile(*ents[i])) continue;
                if (!chainIsTcpOnly(ents, i + 1)) continue;
                ctx.error = RuText("%1 работает по UDP, а следующий сервер цепочки передаёт только TCP. Создайте для этой цепочки WARP вида MASQUE.").arg(ents[i]->outbound->DisplayTypeAndName());
                return ingressTag;
            }

            const auto fullConfig = std::find_if(ents.begin(), ents.end(), [](const auto &ent) { return ent->outbound != nullptr && ent->outbound->IsXrayFullConfig(); });
            if (fullConfig != ents.end()) {
                const auto &fullEnt = *fullConfig;
                auto custom = fullEnt->Custom();
                if (custom == nullptr) {
                    ctx.error = "Failed to cast to Custom for Xray full config hop";
                    return ingressTag;
                }
                auto userXrayConfig = custom->XrayRuntimeConfig();
                if (userXrayConfig.isEmpty()) {
                    ctx.error = "Custom Xray full config is not valid JSON";
                    return ingressTag;
                }
                QJsonObject geoDocument;
                if (const auto sourceGroup = dataManager->groupsRepo->GetGroup(fullEnt->gid); sourceGroup && !sourceGroup->sub_options.routing_provider.isEmpty()) {
                    geoDocument = Subscription::ProviderRouting::SourceDocument(sourceGroup->sub_options);
                    // Provider routing may be disabled, but full Xray JSON still
                    // needs the provider's original Geo categories. Recover the
                    // saved source for older settings with the synthetic off item.
                }
                // An imported Happ / Incy routing profile supplies them otherwise.
                if (geoDocument.isEmpty()) geoDocument = ctx.providerRouting;
                ctx.error = Subscription::ProviderRouting::ResolveXrayGeo(geoDocument, userXrayConfig, ctx.forTest);
                // A ping goes through the proxy: without the provider's geo files the test drops the rules that need them.
                if (!ctx.error.isEmpty() && ctx.forTest) {
                    Subscription::ProviderRouting::DropGeoRules(userXrayConfig);
                    ctx.error.clear();
                }
                if (!ctx.error.isEmpty()) return ingressTag;
                // A pre-probed 0 means the caller's probe failed; re-probe rather than bake in a dead port.
                int port = embed ? 1 : req.xrayFullConfigPort;
                if (port <= 0) port = MkManyPorts(1, custom->bridgeHost)[0];
                if (port <= 0) {
                    ctx.error = "Could not reserve a local port for the custom Xray full config bridge";
                    return ingressTag;
                }
                custom->bridgePort = port;
                custom->bridgeAuth = GetRandomString(32);

                auto bridgeInbound = xraySocksInbound(tags::xrayFullConfigIn,
                    {true, custom->bridgePort, custom->bridgeAuth, custom->bridgeHost});
                bridgeInbound["sniffing"] = XrayBalancers::Sniffing(userXrayConfig, dataManager->settingsRepo->sniff_route_only);
                // The config's own inbounds are never started: a provider's SOCKS on 127.0.0.1:10808 without a password
                // would carry any local program, one the routing sends direct too, through the server. Rawline reaches
                // the config only through its own bridges, each with a random password.
                QJsonArray inbounds{bridgeInbound};
                userXrayConfig["inbounds"] = inbounds;
                if (dataManager->settingsRepo->xray_use_system_ca) {
                    auto outbounds = userXrayConfig["outbounds"].toArray();
                    for (qsizetype i = 0; i < outbounds.size(); ++i) {
                        if (!outbounds[i].isObject()) continue;
                        auto outbound = outbounds[i].toObject();
                        UseXraySystemCA(outbound);
                        outbounds[i] = outbound;
                    }
                    userXrayConfig["outbounds"] = outbounds;
                }

                // Preserve rules saved with the bridge tag used by earlier desktop versions.
                auto routing = userXrayConfig["routing"].toObject();
                auto rules = routing["rules"].toArray();
                for (qsizetype i = 0; i < rules.size(); ++i) {
                    auto rule = rules[i].toObject();
                    auto inboundTags = rule["inboundTag"].toArray();
                    bool migrated = false;
                    for (qsizetype j = 0; j < inboundTags.size(); ++j) {
                        if (inboundTags[j].toString() == "rawline-bridge") {
                            inboundTags[j] = tags::xrayFullConfigIn;
                            migrated = true;
                        }
                    }
                    if (migrated) {
                        rule["inboundTag"] = inboundTags;
                        rules[i] = rule;
                    }
                }
                if (routing.contains("rules")) {
                    routing["rules"] = rules;
                    userXrayConfig["routing"] = routing;
                }

                // Only the main server alone: behind WARP or other hops the config sees their servers, not the sites.
                if (req.includeProxy && !req.warpWrap && ents.size() == 1 && req.tailDetour.isEmpty() && !ctx.forTest
                    && XrayExplicitRouting::needed(userXrayConfig)) {
                    const int explicitPort = MkManyPorts(1, custom->bridgeHost)[0];
                    if (explicitPort > 0 && XrayExplicitRouting::apply(userXrayConfig, tags::xrayExplicitIn)) {
                        const coreBridgeConfig explicitBridge{true, explicitPort, GetRandomString(32), custom->bridgeHost};
                        auto explicitInbound = xraySocksInbound(tags::xrayExplicitIn, explicitBridge);
                        explicitInbound["sniffing"] = bridgeInbound["sniffing"];
                        auto withExplicit = userXrayConfig["inbounds"].toArray();
                        withExplicit.append(explicitInbound);
                        userXrayConfig["inbounds"] = withExplicit;
                        ctx.outbounds.append(QJsonObject{
                            {"type", "socks"}, {"tag", tags::proxyExplicit}, {"server", explicitBridge.host},
                            {"server_port", explicitBridge.port}, {"username", explicitBridge.auth}, {"password", explicitBridge.auth},
                        });
                        ctx.explicitProxyTag = tags::proxyExplicit;
                    }
                }

                if (embed) ctx.chainedFullConfig = userXrayConfig;
                else {
                    ctx.result->xrayConfig = userXrayConfig;
                    ctx.result->isXrayNeeded = true;
                }
            }

            QList<std::shared_ptr<Profile>> initialSingEnts;
            QList<std::shared_ptr<Profile>> xrayEnts;
            QList<std::shared_ptr<Profile>> tailingSingEnts;
            for (const auto& ent : ents) {
                if (ent->outbound->IsXray() || (embed && ent->outbound->IsXrayFullConfig())) xrayEnts.append(ent);
                else {
                    if (xrayEnts.isEmpty()) initialSingEnts.append(ent);
                    else tailingSingEnts.append(ent);
                }
            }
            const bool xrayTail = !req.tailDetour.isEmpty() && !xrayEnts.isEmpty() && tailingSingEnts.isEmpty();
            if (xrayTail) ctx.xrayToSingTransitioned = true;
            QList<int> ports;
            // A pre-probed 0 means the caller's probe failed; re-probe rather than bake in a dead port.
            auto bridgePort = [&ports](int given) {
                if (given > 0) return given;
                if (ports.isEmpty()) ports = MkManyPorts(2);
                return ports.takeFirst();
            };
            if (ctx.singToXrayTransitioned) {
                const int port = bridgePort(req.singToXrayPort);
                if (port <= 0) {
                    ctx.error = "Could not reserve a local port for the sing-box -> Xray bridge";
                    return ingressTag;
                }
                coreBridgeConfig singToXrayBridgeConf = {true, port, GetRandomString(32)};
                ctx.singToXrayBridges << singToXrayBridgeConf;
                auto bridgeEnt = ProfilesRepo::NewProfile("socks");
                auto socksOutbound = bridgeEnt->Socks();
                socksOutbound->username = singToXrayBridgeConf.auth;
                socksOutbound->password = singToXrayBridgeConf.auth;
                socksOutbound->server = singToXrayBridgeConf.host;
                socksOutbound->server_port = singToXrayBridgeConf.port;
                initialSingEnts << bridgeEnt;
            }
            coreBridgeConfig xrayToSingBridgeConf;
            if (ctx.xrayToSingTransitioned) {
                const int port = bridgePort(req.xrayToSingPort);
                if (port <= 0) {
                    ctx.error = "Could not reserve a local port for the Xray -> sing-box bridge";
                    return ingressTag;
                }
                xrayToSingBridgeConf = {true, port, GetRandomString(32)};
                ctx.xrayToSingBridges << xrayToSingBridgeConf;
            }

            const hopChainOptions leadingOpts{
                .prefix = req.prefix,
                .includeProxy = req.includeProxy,
                .link = req.link,
                .startSuffix = req.startSuffix,
                .markIngress = false,
                .warpWrap = req.warpWrap,
                .auxiliary = req.auxiliary,
                .addressableTags = req.addressableTags,
                .tailDetour = xrayEnts.isEmpty() ? req.tailDetour : QString(),
                .tailResolvesViaDns = req.tailResolvesViaDns,
                .carriesQuic = std::any_of(initialSingEnts.begin(), initialSingEnts.end(), [](const auto &ent) {
                    static const QSet<QString> quic{"masque", "masque-client", "hysteria", "hysteria2", "tuic", "juicity"};
                    return quic.contains(ent->type) || (ent->outbound != nullptr && runsOverUdp(ent->outbound->ExportToJson()));
                }),
            };
            const int tailingStartSuffix = req.startSuffix + static_cast<int>(initialSingEnts.size());
            if (!initialSingEnts.isEmpty()) {
                buildSingboxChain(ctx, initialSingEnts, leadingOpts);
            }
            if (!xrayEnts.isEmpty()) {
                buildXrayChain(ctx, xrayEnts, leadingOpts, xrayToSingBridgeConf);
                if (xrayTail) ctx.singIngressTags << req.tailDetour;
            }
            if (!tailingSingEnts.isEmpty()) {
                buildSingboxChain(ctx, tailingSingEnts, {
                    .prefix = req.prefix,
                    .includeProxy = false,
                    .link = req.link,
                    .startSuffix = tailingStartSuffix,
                    .markIngress = true,
                    .warpWrap = false,
                    .tailDetour = req.tailDetour,
                    .tailResolvesViaDns = req.tailResolvesViaDns,
                });
            }

            if (!ents.isEmpty()) {
                TrafficChainGroup group;
                for (const auto &ent : ents) group.profiles << generateEndpointLive(ent);
                if (!tailingSingEnts.isEmpty()) {
                    group.watchTag = hopTag(req.prefix, tailingStartSuffix);
                } else {
                    group.watchTag = ingressTag;
                }
                ctx.result->chainGroups.append(group);
                if (!ctx.explicitProxyTag.isEmpty() && ingressTag == tags::proxy) {
                    TrafficChainGroup explicitGroup = group;
                    explicitGroup.watchTag = ctx.explicitProxyTag;
                    ctx.result->chainGroups.append(explicitGroup);
                }
            }
            return ingressTag;
        }

        // Counted the same way entIDListtoEntList counts, so the ports line up with the bridges buildOutboundChain creates.
        struct memberBridges
        {
            bool singToXray = false;
            bool xrayToSing = false;
            bool xrayFullConfig = false;

            [[nodiscard]] int count() const
            {
                return (singToXray ? 1 : 0) + (xrayToSing ? 1 : 0) + (xrayFullConfig ? 1 : 0);
            }
        };

        memberBridges bridgesFor(const QList<int> &hopIDs, bool tailIntoSing)
        {
            memberBridges needed;
            bool inXray = false;
            for (int id : hopIDs)
            {
                auto hop = getProfile(id);
                if (hop == nullptr || hop->outbound == nullptr) continue;
                if (hop->outbound->IsXrayFullConfig()) needed.xrayFullConfig = true;
                const bool xray = hop->outbound->IsXray();
                if (xray && !inXray) needed.singToXray = true;
                if (!xray && inXray) needed.xrayToSing = true;
                inXray = xray;
            }
            if (tailIntoSing && (inXray || needed.xrayFullConfig)) needed.xrayToSing = true;
            return needed;
        }

        // entIDListtoEntList's budget with the shared upstream counted as one more sing-box hop.
        bool fitsBeforeUpstream(const QList<int> &hopIDs)
        {
            if (hopIDs.size() == 1) {
                const auto only = getProfile(hopIDs.first());
                if (only != nullptr && only->outbound != nullptr && only->outbound->IsXrayFullConfig()) return true;
            }
            int transitions = 0;
            bool inXray = false;
            for (int id : hopIDs)
            {
                auto hop = getProfile(id);
                if (hop == nullptr || hop->outbound == nullptr) return false;
                if (hop->outbound->IsXrayFullConfig() || hop->outbound->IsExtraCore()) return false;
                const bool xray = hop->outbound->IsXray();
                if (xray != inXray) transitions++;
                inXray = xray;
            }
            if (inXray) transitions++;
            return transitions <= 2;
        }

        // Concurrent because the RPC channel multiplexes by request id and the core answers each in its own goroutine.
        QSet<int> invalidProfileIDs(const QList<int> &ids)
        {
            QSet<int> invalid;
            if (ids.isEmpty()) return invalid;
            QMutex mu;
            QThreadPool pool;
            pool.setMaxThreadCount(10);
            // The offline scope is thread-local; carry it into the pool threads.
            const bool offline = offlineValidationDepth > 0;
            for (int id : ids)
            {
                pool.start([&, id] {
                    std::optional<ScopedOfflineValidation> offlineScope;
                    if (offline) offlineScope.emplace();
                    const auto ent = getProfile(id);
                    if (ent == nullptr || IsValid(ent)) return;
                    QMutexLocker lock(&mu);
                    invalid.insert(id);
                });
            }
            pool.waitForDone();
            return invalid;
        }

        struct SelectorGroupRequest
        {
            QString groupTag;
            QString poolPrefix;
            // Every member dials through this outbound; empty when they are dialed directly.
            QString upstreamTag;
            bool upstreamResolvesViaDns = false;
            // Bytes land on warp rather than on a member, so the member groups collapse into one.
            bool warpWrap = false;
            // Credited with every member's traffic alongside the selector.
            QList<std::shared_ptr<Profile>> credited;
            // Set when a member's outermost hop looks hostnames up via DNS rules.
            bool *headsResolveViaDns = nullptr;
            // The hops of the chain's other segments, this selector's added once it is built; null outside a chain.
            QList<int> *takenHops = nullptr;
        };

        QString buildAutoSelectorGroup(BuildContext &ctx, const std::shared_ptr<Profile> &selectorEnt, const SelectorGroupRequest &req)
        {
            const auto &settings = *dataManager->settingsRepo;
            auto selector = selectorEnt->AutoSelector();
            if (selector == nullptr)
            {
                ctx.error = "Ent is nullptr after cast to auto selector, data is corrupted";
                return {};
            }
            selector->Normalize();
            const auto plan = PlanAutoSelector(selectorEnt);
            if (!plan.error.isEmpty())
            {
                ctx.error = plan.error;
                return {};
            }

            const QString groupTag = req.groupTag;
            const bool viaUpstream = !req.upstreamTag.isEmpty();
            const int chainGroupsBefore = static_cast<int>(ctx.result->chainGroups.size());

            AutoSelectorBuildInfo info;
            info.groupTag = groupTag;
            info.profile = selectorEnt;
            info.upstream = viaUpstream;

            // One MkManyPorts call for every member: probing per member can deal the same port twice.
            struct plannedMember
            {
                std::shared_ptr<Profile> ent;
                QList<int> hopIDs;
                memberBridges bridges;
                QString runningTag;
            };
            QList<plannedMember> planned;
            int bridgeCount = 0;
            // One member the core rejects fails the whole group's start, so drop it instead.
            const auto invalid = invalidProfileIDs(plan.build);
            // A member runs as if started on its own: wrapped in its own group's landing/front.
            QHash<int, std::shared_ptr<Group>> memberGroups;
            int unfitForUpstream = 0;
            // The WARP all traffic leaves through cannot also be a member: one identity cannot carry itself.
            const int commonWarp = !torExit() && exitWrapperOn(ctx.ent) ? settings.warp_profile : -1;
            for (int id : plan.build)
            {
                if (invalid.contains(id)) continue;
                auto member = generateEndpointLive(getProfile(id));
                if (member == nullptr) continue;
                if (!memberGroups.contains(member->gid))
                    memberGroups.insert(member->gid, dataManager->groupsRepo->GetGroup(member->gid));
                const auto group = memberGroups.value(member->gid);
                QList<int> hopIDs;
                if (group != nullptr && group->landing_proxy_id >= 0) hopIDs.append(group->landing_proxy_id);
                hopIDs.append(id);
                if (group != nullptr && group->front_proxy_id >= 0) hopIDs.append(group->front_proxy_id);
                if (commonWarp >= 0 && std::any_of(hopIDs.begin(), hopIDs.end(), [commonWarp](int hop) { return sameTunnel(hop, commonWarp); })) continue;
                // A rule already runs this WireGuard or MASQUE server, and one identity cannot run twice: the group takes that path.
                if (const auto exit = getProfile(hopIDs.first()); exit != nullptr && (exit->Wireguard() != nullptr || exit->Masque() != nullptr)) {
                    QString runningTag;
                    const auto &routing = ctx.prerequisites.routing;
                    for (const auto &rule : routing.routeOutboundGroups) {
                        if (rule.profile == nullptr || !sameTunnel(rule.hopIDs.first(), hopIDs.first())) continue;
                        if (const auto it = routing.outboundMap.find(rule.profile->id); it != routing.outboundMap.end()) runningTag = it->second;
                    }
                    if (!runningTag.isEmpty()) {
                        // Members with one WARP key share that path, and a group lists a path once.
                        const bool listed = std::any_of(planned.cbegin(), planned.cend(), [&](const plannedMember &other) { return other.runningTag == runningTag; });
                        if (!viaUpstream && !listed) planned.append({member, hopIDs, {}, runningTag});
                        continue;
                    }
                }
                if (req.takenHops != nullptr && std::any_of(hopIDs.begin(), hopIDs.end(), [&](int hop) {
                        const auto ent = getProfile(hop);
                        if (ent == nullptr || (ent->Wireguard() == nullptr && ent->Masque() == nullptr)) return false;
                        return std::any_of(req.takenHops->cbegin(), req.takenHops->cend(), [hop](int taken) { return sameTunnel(hop, taken); });
                    })) continue;
                if (viaUpstream && !fitsBeforeUpstream(hopIDs))
                {
                    unfitForUpstream++;
                    continue;
                }
                if (req.headsResolveViaDns != nullptr)
                {
                    if (const auto head = getProfile(hopIDs.first()); head != nullptr && resolvesHostnamesViaDnsRules(*head))
                        *req.headsResolveViaDns = true;
                }
                const auto bridges = bridgesFor(hopIDs, viaUpstream);
                bridgeCount += bridges.count();
                planned.append({member, hopIDs, bridges, {}});
            }
            if (req.takenHops != nullptr) for (const auto &member : std::as_const(planned)) *req.takenHops << member.hopIDs;
            if (unfitForUpstream > 0)
                MW_show_log(QObject::tr("[Auto selector] Left out %n profile(s) that cannot be reached through the hops in front of the selector "
                                        "(custom Xray configs, or too many switches between %1 and Xray).", nullptr, unfitForUpstream)
                                .arg(software_core_name));
            auto bridgePorts = MkManyPorts(bridgeCount);
            int portIdx = 0;
            
            const auto builtAt = QDateTime::currentSecsSinceEpoch();
            QJsonArray warm;
            QString pinnedTag;

            QJsonArray memberTags;
            QList<QJsonArray> tierTags(selector->Prioritized() ? selector->tiers.size() : 0);
            int idx = 0;
            const QString poolPrefix = req.poolPrefix.isEmpty() ? QString(tags::poolChainPrefix) : req.poolPrefix;
            for (const auto &[member, hopIDs, bridges, runningTag] : planned)
            {
                const int singToXrayPort = bridges.singToXray ? bridgePorts[portIdx++] : -1;
                const int xrayToSingPort = bridges.xrayToSing ? bridgePorts[portIdx++] : -1;
                const int xrayFullConfigPort = bridges.xrayFullConfig ? bridgePorts[portIdx++] : -1;

                const auto tag = !runningTag.isEmpty() ? runningTag : buildOutboundChain(ctx, {
                    .hopIDs = hopIDs,
                    .prefix = hopTag(poolPrefix, idx),
                    .singToXrayPort = singToXrayPort,
                    .xrayToSingPort = xrayToSingPort,
                    .xrayFullConfigPort = xrayFullConfigPort,
                    .tailDetour = req.upstreamTag,
                    .tailResolvesViaDns = req.upstreamResolvesViaDns,
                });
                if (!ctx.error.isEmpty()) return {};
                // buildOutboundChain has one xrayConfig slot; drain it per member (isolated upstream builds push directly).
                if (bridges.xrayFullConfig && !viaUpstream)
                {
                    if (ctx.result->xrayConfig.isEmpty())
                    {
                        ctx.error = "Custom Xray full config member produced no Xray config";
                        return {};
                    }
                    ctx.result->xrayFullConfigs << QJsonObject2QString(ctx.result->xrayConfig, false);
                    ctx.result->xrayConfig = QJsonObject();
                    ctx.result->isXrayNeeded = false;
                }
                memberTags.append(tag);
                // Members matching no tier stay unlisted: the core ranks them after the last tier.
                if (const int tier = plan.tierOf.value(member->id, -1); tier >= 0 && tier < tierTags.size()) tierTags[tier].append(tag);
                info.members.append({tag, member});
                // Connections carry the member the selector picked, never the group's own tag.
                ctx.result->outboundNames.insert(tag, profileDisplayName(member));
                if (member->id == selector->pinnedID) pinnedTag = tag;
                // A direct result does not describe a member reached through the upstream.
                if (!viaUpstream && member->latency != 0 && member->latency_at > 0 && selector->resultValidityMins > 0)
                {
                    if (const auto age = builtAt - member->latency_at;
                        age >= 0 && age <= static_cast<qint64>(selector->resultValidityMins) * 60)
                    {
                        warm.append(QJsonObject{
                            {"tag", tag},
                            // rtt 0 is how the core reads "known bad" rather than "never measured".
                            {"rtt", member->latency > 0 ? member->latency : 0},
                            {"age", static_cast<double>(age)},
                        });
                    }
                }
                // A rule's own path counts its traffic itself.
                if (runningTag.isEmpty() && !ctx.result->chainGroups.isEmpty())
                    ctx.result->chainGroups.last().profiles << selectorEnt << req.credited;
                idx++;
            }
            if (memberTags.isEmpty())
            {
                ctx.error = "Auto selector produced no usable members";
                return {};
            }
            // DNS through the group goes through whichever member it picks: one TCP-only path (a native front proxy
            // of a member's group) makes the group's resolvers stream-based, or names stop resolving on that member.
            if (std::any_of(memberTags.begin(), memberTags.end(), [&ctx](const QJsonValue &tag) { return ctx.tcpOnlyTags.contains(tag.toString()); }))
                ctx.tcpOnlyTags.insert(groupTag);

            if (req.warpWrap)
            {
                // Bytes land on the warp outbound now, so the per-member watch tags would all read zero.
                QList<std::shared_ptr<Profile>> credited;
                while (ctx.result->chainGroups.size() > chainGroupsBefore)
                    credited << ctx.result->chainGroups.takeLast().profiles;
                TrafficChainGroup warpGroup;
                warpGroup.watchTag = tags::proxy;
                warpGroup.profiles = credited;
                ctx.result->chainGroups.append(warpGroup);
            }

            QJsonObject groupObject{
                {"type", "auto-selector"},
                {"tag", groupTag},
                {"outbounds", memberTags},
                {"url", selector->testURL.isEmpty() ? settings.test_latency_url : selector->testURL},
                {"interval", Int2String(selector->intervalSec) + "s"},
                {"bench_interval", Int2String(selector->benchIntervalSec) + "s"},
                {"watch_interval", Int2String(selector->watchIntervalSec) + "s"},
                {"active_size", selector->activeSize},
                {"sampling", selector->sampling},
                {"tolerance", !selector->Prioritized() && !selector->balance ? 0 : selector->toleranceMs},
                {"expected", selector->expected},
                {"dial_retries", selector->dialRetries},
                {"interrupt_exist_connections", selector->interruptOnSwitch},
            };
            if (!warm.isEmpty()) groupObject["warm"] = warm;
            if (!pinnedTag.isEmpty()) groupObject["pinned"] = pinnedTag;
            if (selector->maxRTTms > 0) groupObject["max_rtt"] = Int2String(selector->maxRTTms) + "ms";
            // Never the latency test URL: that one is fetched through the proxy, and is routinely
            // blocked directly. Omitted when unset, so the core uses the OS network state.
            const auto connectivityURL = selector->connectivityURL.isEmpty() ? settings.direct_test_url
                                                                             : selector->connectivityURL;
            if (!connectivityURL.isEmpty()) groupObject["connectivity_url"] = connectivityURL;
            if (viaUpstream) groupObject["upstream"] = req.upstreamTag;
            if (selector->balance)
            {
                groupObject["balance"] = true;
                groupObject["balance_mode"] = selector->balanceMode;
                groupObject["balance_interval"] = Int2String(selector->balanceIntervalSec) + "s";
            }
            if (selector->Prioritized())
            {
                QJsonArray tiers;
                for (const auto &tags : std::as_const(tierTags)) tiers.append(tags);
                groupObject["strategy"] = "priority";
                groupObject["tiers"] = tiers;
                groupObject["failback_checks"] = selector->failbackChecks;
                groupObject["failback_delay"] = Int2String(selector->failbackDelaySec) + "s";
                if (selector->failbackInterrupt) groupObject["failback_interrupt"] = true;
            }
            if (selector->stallCheck) groupObject["stall_check"] = true;
            if (selector->passive)
                groupObject["passive"] = QJsonObject{{"enabled", true}, {"site_memory", Int2String(selector->siteMemoryMins) + "m"}};
            ctx.outbounds.append(groupObject);
            ctx.result->autoSelectors.append(info);
            return groupTag;
        }

        // The group already holds warp-bypass, so warp itself is emitted here as "proxy" and points at it.
        void buildWarpInFrontOfSelector(BuildContext &ctx)
        {
            auto warpEnt = getWarpProfile();
            if (!adaptWarpToTransport(ctx, warpEnt, ctx.warpTcpOnly)) return;
            auto [warpObject, warpError] = warpEnt->outbound->Build();
            if (!warpError.isEmpty())
            {
                ctx.error += warpError;
                return;
            }
            warpObject["tag"] = tags::proxy;
            warpObject["detour"] = tags::warpBypass;
            if (warpEnt->outbound->IsEndpoint()) ctx.endpoints.append(warpObject);
            else ctx.outbounds.append(warpObject);
        }

        // Split chains containing one or more auto selectors and/or multiple full Xray configs into sequential segments.
        void buildSegmentedChain(BuildContext &ctx, const Group &group, bool warpWrap)
        {
            const auto list = ctx.ent->Chain()->list;
            QList<int> entryToExit;
            if (group.front_proxy_id >= 0) entryToExit << group.front_proxy_id;
            for (const int id : list) entryToExit << id;
            if (group.landing_proxy_id >= 0) entryToExit << group.landing_proxy_id;
            if (warpWrap) entryToExit << warpProfileID;

            enum class SegKind { Regular, Selector, XrayFull };
            struct Segment {
                SegKind kind;
                QList<int> ids; // entry -> exit order
                std::shared_ptr<Profile> ent;
            };
            QList<Segment> segments;
            QList<std::shared_ptr<Profile>> selectorEnts;
            int totalSelectors = 0;

            auto flushRegular = [&](QList<int> &buf) {
                if (!buf.isEmpty()) {
                    segments.append({SegKind::Regular, buf, nullptr});
                    buf.clear();
                }
            };
            QList<int> regularBuf;
            for (const int id : entryToExit) {
                if (id == warpProfileID) {
                    regularBuf << id;
                    continue;
                }
                const auto hop = getProfile(id);
                if (hop == nullptr) {
                    ctx.error = missingHopError(ctx, id);
                    return;
                }
                if (hop->type == "chain") {
                    ctx.error = QObject::tr("Chain in Chain is not allowed");
                    return;
                }
                if (isCustomFullConfig(hop)) {
                    ctx.error = QObject::tr("Custom full config profiles cannot be used in a chain");
                    return;
                }
                if (hop->outbound != nullptr && hop->outbound->IsExtraCore()) {
                    ctx.error = QObject::tr("An Extra Core profile cannot share a chain with an auto selector or multiple custom Xray configs");
                    return;
                }
                if (hop->type == "dpi" && (!regularBuf.isEmpty() || !segments.isEmpty())) {
                    ctx.error = dpiHopError(hop);
                    return;
                }
                if (hop->type == "autoselector") {
                    flushRegular(regularBuf);
                    segments.append({SegKind::Selector, {id}, hop});
                    selectorEnts.append(hop);
                    totalSelectors++;
                } else if (hop->outbound != nullptr && hop->outbound->IsXrayFullConfig()) {
                    flushRegular(regularBuf);
                    segments.append({SegKind::XrayFull, {id}, hop});
                } else {
                    regularBuf << id;
                }
            }
            flushRegular(regularBuf);
            if (segments.isEmpty()) {
                ctx.error = "The chain has no hops";
                return;
            }

            QList<std::shared_ptr<Profile>> credited{ctx.ent};
            // The hops of every selector built so far: one WireGuard or MASQUE identity cannot run in two of them.
            QList<int> takenHops;
            for (const auto &seg : std::as_const(segments)) if (seg.kind == SegKind::Regular) takenHops << seg.ids;
            QString prevTag;
            bool prevResolvesViaDns = false;
            int selectorIdx = 0;
            for (qsizetype s = 0; s < segments.size(); ++s) {
                const auto &seg = segments[s];
                const bool isLast = (s == segments.size() - 1);
                const bool onlyWarpLeft = (s == segments.size() - 2 && warpWrap && segments.last().kind == SegKind::Regular && segments.last().ids == QList<int>{warpProfileID});
                if (seg.kind == SegKind::Selector) {
                    const QString groupTag = isLast ? QString(tags::proxy)
                        : onlyWarpLeft ? QString(tags::warpBypass)
                        : (totalSelectors == 1 ? QString(tags::chainSelector) : hopTag(tags::chainSelector, selectorIdx));
                    const QString poolPrefix = totalSelectors == 1 ? QString(tags::poolChainPrefix)
                        : QString(tags::poolChainPrefix) + Int2String(selectorIdx);
                    const auto memberGroupsBefore = ctx.result->chainGroups.size();
                    bool headsResolveViaDns = false;
                    buildAutoSelectorGroup(ctx, seg.ent, {
                        .groupTag = groupTag,
                        .poolPrefix = poolPrefix,
                        .upstreamTag = prevTag,
                        .upstreamResolvesViaDns = prevResolvesViaDns,
                        .credited = credited,
                        .headsResolveViaDns = &headsResolveViaDns,
                        .takenHops = &takenHops,
                    });
                    if (!ctx.error.isEmpty()) return;
                    if (!isLast) ctx.result->chainGroups.resize(memberGroupsBefore);
                    prevTag = groupTag;
                    prevResolvesViaDns = headsResolveViaDns;
                    selectorIdx++;
                } else if (seg.kind == SegKind::XrayFull) {
                    const QString segTag = isLast ? QString(tags::proxy)
                        : onlyWarpLeft ? QString(tags::warpBypass)
                        : hopTag("seg", static_cast<int>(s));
                    buildIsolatedXrayFullConfig(ctx, seg.ent, segTag, -1, -1, prevTag, false);
                    if (!ctx.error.isEmpty()) return;
                    if (isLast) {
                        TrafficChainGroup cg;
                        cg.watchTag = segTag;
                        cg.profiles << seg.ent << selectorEnts << credited;
                        ctx.result->chainGroups.append(cg);
                    } else {
                        credited << seg.ent;
                    }
                    prevTag = segTag;
                    prevResolvesViaDns = false;
                } else {
                    QList<int> exitFirst;
                    exitFirst.reserve(seg.ids.size());
                    for (auto i = seg.ids.size() - 1; i >= 0; --i) exitFirst << seg.ids[i];
                    const QString segPrefix = isLast ? QString(tags::mainChainPrefix)
                        : (s == 0 && totalSelectors > 0 ? QString(tags::selectorUpstreamPrefix) : hopTag("seg", static_cast<int>(s)));
                    const auto groupsBefore = ctx.result->chainGroups.size();
                    const auto outTag = buildOutboundChain(ctx, {
                        .hopIDs = exitFirst,
                        .prefix = segPrefix,
                        .includeProxy = isLast,
                        .warpWrap = isLast && warpWrap,
                        .tailDetour = prevTag,
                        .tailResolvesViaDns = prevResolvesViaDns,
                        .allowEmbed = false,
                    });
                    if (!ctx.error.isEmpty()) return;
                    if (isLast) {
                        if (ctx.result->chainGroups.size() > groupsBefore)
                            ctx.result->chainGroups.last().profiles << selectorEnts << credited;
                    } else {
                        while (ctx.result->chainGroups.size() > groupsBefore)
                            credited << ctx.result->chainGroups.takeLast().profiles;
                    }
                    prevTag = outTag;
                    const auto nearest = getProfile(exitFirst.first());
                    prevResolvesViaDns = nearest != nullptr && resolvesHostnamesViaDnsRules(*nearest);
                }
            }
        }

        void buildOutboundsSection(BuildContext &ctx) {
            auto group = dataManager->groupsRepo->GetGroup(ctx.ent->gid);
            if (group == nullptr)
            {
                ctx.error = "No group found for ent, data is corrupted";
                return;
            }
            const bool warpWrap = exitWrapperOn(ctx.ent);
            if (ctx.ent->type == "autoselector")
            {
                // With warp in front every member sits behind the single "proxy"-tagged warp outbound, so the group takes warp-bypass.
                buildAutoSelectorGroup(ctx, ctx.ent, {.groupTag = warpWrap ? tags::warpBypass : tags::proxy, .warpWrap = warpWrap});
                if (!ctx.error.isEmpty()) return;
                if (warpWrap)
                {
                    buildWarpInFrontOfSelector(ctx);
                    if (!ctx.error.isEmpty()) return;
                }
            }
            else if (chainUsesSegmentedBuild(ctx.ent))
            {
                buildSegmentedChain(ctx, *group, warpWrap);
                if (!ctx.error.isEmpty()) return;
            }
            else
            {
                QList<int> entIDs;
                if (group->landing_proxy_id >= 0) entIDs.prepend(group->landing_proxy_id);
                if (ctx.ent->type == "chain")
                {
                    auto chain = ctx.ent->Chain();
                    if (chain == nullptr)
                    {
                        ctx.error = "Ent is nullptr after cast to chain, data is corrupted";
                        return;
                    }
                    entIDs.reserve(entIDs.size() + chain->list.size());
                    std::copy(chain->list.crbegin(), chain->list.crend(),
                             std::back_inserter(entIDs));
                } else
                {
                    entIDs.append(ctx.ent->id);
                }
                if (group->front_proxy_id >= 0) entIDs.append(group->front_proxy_id);
                if (warpWrap) {
                    entIDs.prepend(warpProfileID);
                }
                buildOutboundChain(ctx, {
                    .hopIDs = entIDs,
                    .prefix = tags::mainChainPrefix,
                    .includeProxy = true,
                    .warpWrap = warpWrap,
                });

                if (ctx.ent->type == "chain" && !ctx.result->chainGroups.isEmpty()) {
                    ctx.result->chainGroups.last().profiles.append(ctx.ent);
                }
            }
            ctx.result->outboundNames.insert(warpWrap ? tags::warpBypass : tags::proxy, profileDisplayName(ctx.ent));
            if (warpWrap) ctx.result->outboundNames.insert(tags::proxy, torExit() ? QStringLiteral("Tor") : QStringLiteral("WARP"));

            int routeSuffix = 0;
            for (const auto& routeGroup : ctx.prerequisites.routing.routeOutboundGroups) {
                const auto groupsBefore = ctx.result->chainGroups.size();
                const auto tag = buildOutboundChain(ctx, {
                    .hopIDs = routeGroup.hopIDs,
                    .prefix = tags::routeChainPrefix,
                    .link = routeGroup.hopIDs.size() > 1,
                    .startSuffix = routeSuffix,
                });
                const bool grew = ctx.result->chainGroups.size() > groupsBefore;
                if (routeGroup.chainWrapper != nullptr && grew) {
                    ctx.result->chainGroups.last().profiles.append(routeGroup.chainWrapper);
                }
                const auto named = routeGroup.profile != nullptr ? routeGroup.profile : getProfile(routeGroup.hopIDs.first());
                if (named != nullptr) ctx.result->outboundNames.insert(tag, profileDisplayName(named));
                if (named != nullptr && grew) {
                    auto &chainGroup = ctx.result->chainGroups.last();
                    chainGroup.kind = TrafficChainKind::Route;
                    chainGroup.profileId = named->id;
                    chainGroup.name = profileDisplayName(named);
                }
                routeSuffix += static_cast<int>(routeGroup.hopIDs.size());
            }

            // preferred_by resolves an endpoint out of the endpoint manager, so nothing detours into these.
            if (!ctx.forTest) {
                int auxSuffix = 0;
                for (const auto &group : ctx.prerequisites.routing.auxEndpointGroups) {
                    QList<QString> innerTags;
                    for (const int idx : group.innerHopIndexes) {
                        innerTags << hopTag(tags::auxEndpointPrefix, auxSuffix + idx);
                        if (const auto hop = getProfile(group.hopIDs[idx]); hop != nullptr)
                            ctx.result->outboundNames.insert(innerTags.last(), profileDisplayName(hop));
                    }
                    const auto groupsBefore = ctx.result->chainGroups.size();
                    const auto tag = buildOutboundChain(ctx, {
                        .hopIDs = group.hopIDs,
                        .prefix = tags::auxEndpointPrefix,
                        .includeProxy = false,
                        .link = group.hopIDs.size() > 1,
                        .startSuffix = auxSuffix,
                        .auxiliary = true,
                        .addressableTags = QSet<QString>(innerTags.cbegin(), innerTags.cend()),
                    });
                    if (!ctx.error.isEmpty()) return;
                    if (group.endpoint != nullptr) ctx.result->outboundNames.insert(tag, profileDisplayName(group.endpoint));
                    if (group.endpoint != nullptr && ctx.result->chainGroups.size() > groupsBefore) {
                        auto &chainGroup = ctx.result->chainGroups.last();
                        chainGroup.kind = TrafficChainKind::Aux;
                        chainGroup.profileId = group.endpoint->id;
                        chainGroup.name = profileDisplayName(group.endpoint);
                    }
                    ctx.vpnAuxTags << tag;
                    ctx.vpnAuxTags << innerTags;
                    auxSuffix += static_cast<int>(group.hopIDs.size());
                }
                // The rules list decides which tunnel wins a route or name two of them claim, so DNS must follow it too.
                QList<QString> ordered;
                for (const auto &tag : ctx.prerequisites.routing.endpointRuleTags) {
                    if (ctx.vpnAuxTags.contains(tag) && !ordered.contains(tag)) ordered << tag;
                }
                for (const auto &tag : std::as_const(ctx.vpnAuxTags)) {
                    if (!ordered.contains(tag)) ordered << tag;
                }
                ctx.vpnAuxTags = ordered;
            }

            if (auto mismatch = bridgeIngressMismatch(ctx); !mismatch.isEmpty()) {
                ctx.error = mismatch;
                return;
            }
            QJsonArray inboundArr;
            if (ctx.result->coreConfig.contains("inbounds")) {
                inboundArr = ctx.result->coreConfig["inbounds"].toArray();
            }
            for (qsizetype idx = 0; idx < ctx.xrayToSingBridges.size(); idx++) {
                inboundArr.append(socksBridgeInbound(bridgeTagFor(ctx.singIngressTags, idx), ctx.xrayToSingBridges[idx]));
            }
            // A WireGuard/AmneziaWG/WARP MASQUE main profile: the TUN interface takes the config's MTU when it is lower, as the
            // WireGuard apps and the Android client do. UDP (QUIC, calls) and unsniffed TCP reach WireGuard as
            // packets (sing-tun's flow path), where anything above the WireGuard MTU is dropped with an ICMP
            // "packet too big" that many apps never act on: with 1500 on the TUN and 1376 from a Keenetic config,
            // such traffic stalled.
            if (ctx.wireguardMtu > 0) {
                for (qsizetype idx = 0; idx < inboundArr.size(); idx++) {
                    auto inbound = inboundArr[idx].toObject();
                    if (inbound["type"].toString() != "tun" || inbound["mtu"].toInt() <= ctx.wireguardMtu) continue;
                    inbound["mtu"] = ctx.wireguardMtu;
                    inboundArr[idx] = inbound;
                }
            }
            ctx.result->coreConfig["inbounds"] = inboundArr;

            ctx.outbounds.append(QJsonObject{
            {"type", "direct"},
            {"tag", tags::direct}
            });

            if (ctx.l3Bridge) {
                // The Linux kill switch recognises the bridge tun by this name prefix.
                ctx.outbounds.append(QJsonObject{
                {"type", "bridge"},
                {"tag", tags::l3Direct},
                {"bridge_name", "rawline-br"}
                });
            }

            ctx.result->coreConfig["endpoints"] = ctx.endpoints;
            ctx.result->coreConfig["outbounds"] = ctx.outbounds;
        }

        // --------------------------------------------------------------- route

        // Release packages ship the presets' rule-sets (script/fetch_rulesets.sh); the core loads one only while it has no cached copy.
        QString bundledRuleSet(const QString &tag) {
#ifdef Q_OS_MACOS
            const QFileInfo file(QCoreApplication::applicationDirPath() + "/../Resources/rule-sets/" + tag + ".srs");
#else
            const QFileInfo file(QCoreApplication::applicationDirPath() + "/rule-sets/" + tag + ".srs");
#endif
            return file.isFile() ? file.absoluteFilePath() : QString();
        }

        // A list that is not downloaded yet matches nothing. Where that would send traffic meant for the server past it, the
        // core lets the list match everything until it has it (script/reality_overlay.py): a rule to a server while the rest
        // goes direct, or "everything but this list goes direct".
        void protectPendingRuleSets(QJsonArray &ruleSets, const QJsonArray &rules, const QString &finalTag) {
            QSet<QString> guarded, plain;
            const std::function<void(const QJsonObject &, bool, bool)> visit = [&](const QJsonObject &rule, bool direct, bool inverted) {
                inverted = inverted != rule.value("invert").toBool();
                for (const auto &nested : rule.value("rules").toArray()) visit(nested.toObject(), direct, inverted);
                const auto names = rule.value("rule_set");
                const auto list = names.isArray() ? names.toArray() : names.isString() ? QJsonArray{names} : QJsonArray();
                for (const auto &name : list) {
                    if (direct ? inverted : !inverted && finalTag == tags::direct) guarded << name.toString();
                    else plain << name.toString();
                }
            };
            for (const auto &entry : rules) {
                const auto rule = entry.toObject();
                const auto outbound = rule.value("outbound").toString();
                if (rule.value("action").toString("route") != "route" || outbound.isEmpty()) {
                    // A reject that matched everything would cut the connection.
                    visit(rule, true, false);
                    continue;
                }
                visit(rule, outbound == tags::direct || outbound == tags::l3Direct, false);
            }
            for (qsizetype i = 0; i < ruleSets.size(); ++i) {
                auto ruleSet = ruleSets.at(i).toObject();
                const auto tag = ruleSet["tag"].toString();
                if (ruleSet["type"] != "remote" || !guarded.contains(tag) || plain.contains(tag)) continue;
                ruleSet["rawline_match_until_loaded"] = true;
                ruleSets[i] = ruleSet;
            }
        }

        QJsonArray buildRuleSetArray(const BuildContext &ctx) {
            QJsonArray ruleSetArray;
            for (const auto &item: ctx.prerequisites.routing.neededRuleSets) {
                if (auto url = QUrl(item); url.isLocalFile() && url.fileName().endsWith(".srs")) {
                    ruleSetArray += QJsonObject{{"type", "local"}, {"tag", get_rule_set_name(item)}, {"format", "binary"}, {"path", url.toLocalFile()}};
                } else if (url.isValid() && url.fileName().contains(".srs")) {
                    ruleSetArray += QJsonObject{
                                {"type", "remote"},
                                {"tag", get_rule_set_name(item)},
                                {"format", "binary"},
                                {"url", item},
                            };
                }
                else
                    if (auto url = ruleSetUrl(item.toStdString()); !url.empty()) {
                        QJsonObject ruleSet{
                                    {"type", "remote"},
                                    {"tag", item},
                                    {"format", "binary"},
                                    {"url", get_jsdelivr_link(QString::fromUtf8(url.data(), url.size()))},
                                };
                        if (const auto snapshot = bundledRuleSet(item); !snapshot.isEmpty()) ruleSet["initial_path"] = snapshot;
                        ruleSetArray += ruleSet;
                    }
            }

            // Upstream publishes to the dist branch; main/rules/ stopped updating on 2026-10-29.
            if (dataManager->settingsRepo->adblock_enable) {
                ruleSetArray += QJsonObject{
                            {"type", "remote"},
                            {"tag", tags::adblockRuleSet},
                            {"format", "binary"},
                            {"url", get_jsdelivr_link("https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs")},
                        };
            }

            if (const auto &tun = ctx.prerequisites.tun; tun.privateRangesAsRuleSet) {
                ruleSetArray += QJsonObject{
                            {"type", "inline"},
                            {"tag", tags::privateRangesRuleSet},
                            {"rules", QJsonArray{QJsonObject{{"ip_cidr", QJsonArray::fromStringList(tun.bypassedPrivateRanges)}}}},
                        };
            }
            return ruleSetArray;
        }

        // Since sing-box 1.15 a rule names one TLS fragment method and the core refuses both old switches together, which
        // stored and raw rules can carry: segment wins.
        QJsonArray withFragmentMethods(QJsonArray rules) {
            for (qsizetype i = 0; i < rules.size(); ++i) {
                auto rule = rules[i].toObject();
                if (!rule.contains("tls_fragment") && !rule.contains("tls_record_fragment")) continue;
                const bool record = rule.take("tls_record_fragment").toBool();
                if (const auto fragment = rule.value("tls_fragment"); fragment.isBool()) {
                    if (fragment.toBool()) rule["tls_fragment"] = "segment";
                    else rule.remove("tls_fragment");
                }
                if (record && rule.value("tls_fragment").toString().isEmpty()) rule["tls_fragment"] = "record";
                rules[i] = rule;
            }
            return rules;
        }

        void resolveDpiRemotely(BuildContext &ctx);

        void buildRouteSection(BuildContext &ctx) {
            const auto &settings = *dataManager->settingsRepo;
            const auto resolveStrategy = ctx.providerRouting.isEmpty() ? settings.resolve_domain_strategy : (ctx.providerRouting.value("DomainStrategy").toString() == "IPOnDemand" ? QStringLiteral("prefer_ipv4") : QString());
            auto routeChain = ctx.route ? ctx.route : dataManager->routesRepo->GetRouteProfile(ctx.routeId);
            if (routeChain == nullptr) {
                ctx.error = "Routing profile does not exist, try resetting the route profile in Routing Settings";
                return;
            }
            routeChain = std::make_shared<RouteProfile>(*routeChain);
            const auto &routeDeps = ctx.prerequisites.routing;

            QJsonObject rawRouteObj;
            if (routeChain->isRaw) {
                rawRouteObj = QString2QJsonObject(routeChain->rawRoute);
                if (rawRouteObj.isEmpty()) {
                    ctx.error = "Raw routing profile is not a valid JSON object";
                    return;
                }
                rawRouteObj = RouteProfile::TranslateRawOutbounds(rawRouteObj, routeDeps.outboundMap);
                if (routeChain->preventModifications) {
                    auto rawRules = rawRouteObj.value("rules").toArray();
                    QList<RouteRuleOrigin> origins;
                    for (qsizetype i = 0; i < rawRules.size(); i++) origins.append({RouteRuleOriginKind::RawRule, static_cast<int>(i), {}});
                    // The raw JSON is verbatim, but endpoint tags are internal so the user cannot name them.
                    if (!ctx.vpnAuxTags.isEmpty()) {
                        for (const auto &auxTag : ctx.vpnAuxTags) {
                            rawRules.append(QJsonObject{
                                {"preferred_by", QJsonArray{auxTag}},
                                {"action", "route"},
                                {"outbound", auxTag},
                            });
                            origins.append({RouteRuleOriginKind::EndpointGate, -1, auxTag});
                        }
                        rawRouteObj["rules"] = rawRules;
                    }
                    ctx.result->routeRuleOrigins = origins;
                    if (rawRouteObj.contains("rules")) rawRouteObj["rules"] = withFragmentMethods(rawRouteObj.value("rules").toArray());
                    ctx.result->coreConfig["route"] = rawRouteObj;
                    return;
                }
            }

            struct InjectedRules {
                QJsonObject sniff;
                QJsonObject sniffTcpDns;
                QJsonObject torOnion;
                QJsonObject resolve;
                QJsonObject dnsHijack;
                QJsonObject dnsInReject;
                QJsonObject dnsSystem;
            } injected;

            if (systemDnsInbound(ctx)) {
                injected.dnsSystem = QJsonObject{
                    {"inbound", tags::dnsSystem},
                    {"action", "hijack-dns"},
                };
            }

            if (!routeChain->isRaw) {
                injected.sniff = QJsonObject{{"action", "sniff"}};
                // Off, the server gets the sniffed domain instead of the IP, as an Xray client without routeOnly sends it.
                if (!settings.sniff_route_only) injected.sniff["override_destination"] = true;
                if (!resolveStrategy.isEmpty()) {
                    injected.resolve = QJsonObject{
                        {"inbound", QJsonArray{tags::mixedIn, tags::tunIn}},
                        {"action", "resolve"},
                        {"strategy", resolveStrategy},
                    };
                }
                injected.dnsHijack = QJsonObject{
                    {"protocol", "dns"},
                    {"action", "hijack-dns"},
                };
            }
            if (!ctx.forTest) {
                injected.dnsInReject = QJsonObject{
                    {"inbound", tags::dnsIn},
                    {"action", "reject"},
                };
            }
            // Ahead of resolve, which would swap the name for a fake address Tor cannot dial.
            if (!ctx.forTest && torExit()) {
                injected.torOnion = QJsonObject{
                    {"domain_suffix", QJsonArray{"onion"}},
                    {"action", "route"},
                    {"outbound", tags::proxy},
                };
            }

            QList<int> sourceIndexes;
            auto profileRules = routeChain->isRaw ? rawRouteObj.value("rules").toArray()
                                                  : routeChain->get_route_rules(false, routeDeps.outboundMap, &sourceIndexes);
            QList<RouteRuleOrigin> profileOrigins;
            if (routeChain->isRaw) {
                for (qsizetype i = 0; i < profileRules.size(); i++) profileOrigins.append({RouteRuleOriginKind::RawRule, static_cast<int>(i), {}});
            } else if (sourceIndexes.size() == profileRules.size()) {
                for (const int index : sourceIndexes) {
                    if (index < 0) profileOrigins.append({RouteRuleOriginKind::AdBlock, -1, {}});
                    else profileOrigins.append({RouteRuleOriginKind::ProfileRule, index, routeChain->Rules.at(index)->name});
                }
            }
            // A rule that names proxy beats the full Xray config's own direct exits (XrayExplicitRouting).
            if (!ctx.explicitProxyTag.isEmpty() && !routeChain->isRaw) {
                for (qsizetype i = 0; i < profileRules.size(); ++i) {
                    auto rule = profileRules[i].toObject();
                    if (rule["outbound"].toString() != tags::proxy) continue;
                    rule["outbound"] = ctx.explicitProxyTag;
                    profileRules[i] = rule;
                }
            }
            if (ctx.l3Bridge) profileRules = withL3BridgeTwins(profileRules, profileOrigins);

            QJsonObject extraCoreDirect;
            if (!transportProcessPaths(*ctx.result).isEmpty())
            {
                extraCoreDirect = QJsonObject{
                    {"action", "route"},
                    {"process_path", transportProcessPaths(*ctx.result)},
                    {"outbound", tags::direct},
                };
            }

            auto ruleSetArray = buildRuleSetArray(ctx);

            if (auto mismatch = bridgeIngressMismatch(ctx); !mismatch.isEmpty()) {
                ctx.error = mismatch;
                return;
            }
            QJsonArray bridgeRules;
            for (qsizetype idx = 0; idx < ctx.xrayToSingBridges.size(); idx++) {
                bridgeRules.append(QJsonObject{
                    {"inbound", bridgeTagFor(ctx.singIngressTags, idx)},
                    {"action", "route"},
                    {"outbound", ctx.singIngressTags[idx]},
                });
            }

            const int defOut = routeChain->defaultOutboundID;
            const QString finalTag = routeChain->isRaw
                ? (rawRouteObj.contains("final") ? rawRouteObj.value("final").toString() : QString(tags::proxy))
                : defOut == blockID       ? QString(tags::direct)
                : defOut == warpBypassID  ? QString(exitWrapperOn(ctx.ent) ? tags::warpBypass : tags::proxy)
                                          : outboundIDToString(defOut);

            // The router loads uncached sets before the MASQUE endpoint starts.
            if (!torExit() && exitWrapperOn(ctx.ent) && WarpModeInUse() == "masque" && finalTag == tags::proxy &&
                !rawRouteObj.contains("default_http_client")) {
                for (qsizetype i = 0; i < ruleSetArray.size(); ++i) {
                    auto ruleSet = ruleSetArray.at(i).toObject();
                    if (ruleSet["type"] != "remote") continue;
                    ruleSet["http_client"] = QJsonObject{{"detour", tags::warpBypass}};
                    ruleSetArray[i] = ruleSet;
                }
            }
            // Only the built-in public rule sources may use the direct path before the configured client.
            if (!settings.net_use_proxy && !routeChain->isRaw && finalTag != tags::direct) {
                for (qsizetype i = 0; i < ruleSetArray.size(); ++i) {
                    auto ruleSet = ruleSetArray.at(i).toObject();
                    const QUrl url(ruleSet["url"].toString());
                    if (ruleSet["type"] != "remote" || url.scheme() != "https" || url.hasQuery() ||
                        !url.userInfo().isEmpty() || url.port(443) != 443 || !url.path().endsWith(".srs")) continue;
                    if (url.hasFragment() || (url.host() != "raw.githubusercontent.com" && url.host() != "cdn.jsdelivr.net" &&
                        url.host() != "testingcf.jsdelivr.net" && url.host() != "gcore.jsdelivr.net" &&
                        url.host() != "quantil.jsdelivr.net" && url.host() != "fastly.jsdelivr.net")) continue;
                    ruleSet["rawline_direct_first"] = true;
                    ruleSetArray[i] = ruleSet;
                }
            }
            // Raw profiles bring their own rule set definitions; preserve their HTTP clients.
            if (routeChain->isRaw) {
                for (const auto& rs : rawRouteObj.value("rule_set").toArray()) ruleSetArray.append(rs);
            }

            // An endpoint rule the user positioned already emitted this tag's gate.
            auto carriesGate = [](const QJsonArray &rules, const QString &tag) {
                for (const auto &r : rules) {
                    for (const auto &p : r.toObject().value("preferred_by").toArray())
                        if (p.toString() == tag) return true;
                }
                return false;
            };
            // With Block as the default nothing leaks past a list that is still loading: the rest is rejected anyway.
            protectPendingRuleSets(ruleSetArray, routeChain->isRaw ? rawRouteObj.value("rules").toArray() : profileRules,
                                   !routeChain->isRaw && defOut == blockID ? QString() : finalTag);

            QJsonArray vpnAuxRules;
            for (const auto &auxTag : ctx.vpnAuxTags) {
                if (!routeChain->isRaw && carriesGate(profileRules, auxTag)) continue;
                vpnAuxRules.append(QJsonObject{
                    {"preferred_by", QJsonArray{auxTag}},
                    {"action", "route"},
                    {"outbound", auxTag},
                });
            }

            // defOut == blockID also yields finalTag "direct", but rejects before reaching it.
            QJsonArray l3BridgeFinalRules;
            if (ctx.l3Bridge && finalTag == tags::direct && (routeChain->isRaw || defOut == directID)) {
                l3BridgeFinalRules.append(QJsonObject{
                    {"preferred_by", QJsonArray{tags::l3Direct}},
                    {"action", "route"},
                    {"outbound", tags::l3Direct},
                });
            }

            QJsonArray vpnFallthroughRules;
            if (!ctx.forTest && ctx.vpnGateTags.contains(finalTag)) {
                // A hostname destination has no address for preferred_by to match until it is resolved.
                QJsonObject gateResolve{{"action", "resolve"}};
                if (!resolveStrategy.isEmpty()) gateResolve["strategy"] = resolveStrategy;
                vpnFallthroughRules.append(gateResolve);
                vpnFallthroughRules.append(QJsonObject{
                    {"preferred_by", QJsonArray{finalTag}},
                    {"action", "route"},
                    {"outbound", finalTag},
                });
                vpnFallthroughRules.append(QJsonObject{{"action", "reject"}});
            }

            using Kind = RouteRuleOriginKind;
            QJsonArray routeRules;
            QList<RouteRuleOrigin> origins;
            auto append = [&routeRules, &origins](const QJsonValue &r, Kind kind, const QString &name = {}) {
                routeRules.append(r);
                origins.append({kind, -1, name});
            };
            for (const auto& r : bridgeRules) append(r, Kind::XrayBridge);
            auto appendIfSet = [&append](const QJsonObject& r, Kind kind) { if (!r.isEmpty()) append(r, kind); };
            // Ahead of the helpers' own direct rule: macOS sends their lookups to this inbound too, and routed direct
            // they would go back to 127.0.0.53 unanswered. The DNS rules still resolve them through dns-direct.
            appendIfSet(injected.dnsSystem, Kind::SystemDns);
            if (!extraCoreDirect.isEmpty()) append(extraCoreDirect, Kind::ExtraCore);
            auto rulesNeedTcpSniff = [](const QJsonArray &rules) {
                auto check = [](auto &self, const QJsonArray &arr) -> bool {
                    for (const auto &v : arr) {
                        const auto obj = v.toObject();
                        if (obj.value("type").toString() == "logical") {
                            if (self(self, obj.value("rules").toArray())) return true;
                            continue;
                        }
                        if (obj.contains("network")) {
                            const auto nv = obj.value("network");
                            bool allowsTcp = false;
                            if (nv.isString()) allowsTcp = (nv.toString().compare("tcp", Qt::CaseInsensitive) == 0);
                            else if (nv.isArray()) {
                                for (const auto &item : nv.toArray())
                                    if (item.toString().compare("tcp", Qt::CaseInsensitive) == 0) { allowsTcp = true; break; }
                            } else {
                                allowsTcp = true;
                            }
                            if (!allowsTcp) continue;
                        }
                        if (obj.contains("domain") || obj.contains("domain_suffix") || obj.contains("domain_keyword") ||
                            obj.contains("domain_regex") || obj.contains("geosite") || obj.contains("client")) return true;
                        // A geoip set holds addresses alone.
                        const auto sets = obj.value("rule_set");
                        for (const auto &set : sets.isString() ? QJsonArray{sets} : sets.toArray()) {
                            const auto tag = set.toString();
                            if (!tag.startsWith(QLatin1String("geoip-"), Qt::CaseInsensitive) && !tag.startsWith(QLatin1String("geoip:"), Qt::CaseInsensitive)) return true;
                        }
                        if (obj.contains("protocol")) {
                            const auto pv = obj.value("protocol");
                            if (pv.isString()) {
                                if (pv.toString().compare("dns", Qt::CaseInsensitive) != 0) return true;
                            } else if (pv.isArray()) {
                                for (const auto &item : pv.toArray())
                                    if (item.toString().compare("dns", Qt::CaseInsensitive) != 0) return true;
                            } else {
                                return true;
                            }
                        }
                    }
                    return false;
                };
                return check(check, rules);
            };
            if (!routeChain->isRaw && settings.sniff_route_only && !torExit() && !rulesNeedTcpSniff(profileRules)) {
                // Keep UDP (DNS/QUIC) and TCP/53 DNS sniffing, while letting non-DNS TCP flows bypass extra TCP
                // sniffing/termination across all protocols (WireGuard, qWDTT, relays, etc.) when no domain/protocol rules follow.
                injected.sniff = QJsonObject{{"network", "udp"}, {"action", "sniff"}};
                injected.sniffTcpDns = QJsonObject{{"network", "tcp"}, {"port", 53}, {"action", "sniff"}};
            }
            // A device the proxy is shared with reaches the network, never this computer's own services.
            if (!routeChain->isRaw && !ctx.forTest && LocalNetwork::LanInboundEnabled()) {
                append(QJsonObject{{"type", "logical"}, {"mode", "and"}, {"action", "reject"}, {"rules", QJsonArray{
                    QJsonObject{{"inbound", QJsonArray{tags::mixedIn}}},
                    QJsonObject{{"source_ip_cidr", QJsonArray{"127.0.0.0/8", "::1/128"}}, {"invert", true}},
                    QJsonObject{{"domain_suffix", QJsonArray{"localhost"}}, {"ip_cidr", QJsonArray{"127.0.0.0/8", "::1/128", "0.0.0.0/32", "::/128"}}},
                }}}, Kind::DnsInboundReject);
            }
            appendIfSet(injected.sniff, Kind::Sniff);
            appendIfSet(injected.sniffTcpDns, Kind::Sniff);
            appendIfSet(injected.torOnion, Kind::TorOnion);
            appendIfSet(injected.resolve, Kind::Resolve);
            appendIfSet(injected.dnsHijack, Kind::DnsHijack);
            appendIfSet(injected.dnsInReject, Kind::DnsInboundReject);
            const qsizetype quicGuardFrom = routeRules.size();
            const bool originsKnown = profileOrigins.size() == profileRules.size();
            for (qsizetype i = 0; i < profileRules.size(); ++i) {
                const auto& r = profileRules[i];
                // The sniff and resolve twins of an IPv4-only transport rule belong to the rule they precede.
                const auto origin = originsKnown ? profileOrigins[i] : RouteRuleOrigin{};
                const auto rule = r.toObject();
                if (ctx.ipv4TransportTags.contains(rule.value("outbound").toString()) && rule.value("action").toString("route") == "route") {
                    if (!rule.contains("ip_cidr") && !rule.contains("ip_is_private") && !rule.contains("rule_set")) {
                        auto sniff = rule; sniff.remove("outbound"); sniff["action"] = "sniff"; sniff["override_destination"] = true;
                        routeRules.append(sniff);
                        origins.append(origin);
                    }
                    auto resolve = rule;
                    resolve.remove("outbound"); resolve["action"] = "resolve"; resolve["strategy"] = "ipv4_only";
                    routeRules.append(resolve);
                    origins.append(origin);
                }
                routeRules.append(r);
                origins.append(origin);
            }
            for (const auto& r : vpnAuxRules) append(r, Kind::EndpointGate, r.toObject().value("outbound").toString());
            // my.keenetic.net: the router answers for this public address itself.
            if (!routeChain->isRaw && !ctx.forTest && !settings.disable_private_range_bypass)
                append(QJsonObject{{"ip_cidr", QJsonArray{"78.47.125.180/32"}}, {"action", "route"}, {"outbound", tags::direct}}, Kind::TunnelGate, tags::direct);
            if (ctx.remoteLan && !routeChain->isRaw) {
                // The router's page stays open for programs that come through the local proxy, past the Tun's exclusions.
                if (ctx.sstpRemoteLan && !settings.disable_private_range_bypass) {
                    QJsonArray lan;
                    for (const auto &network : localIPv4Networks())
                        if (!prefixesOverlap(network, settings.vpn_tun_ipv4_cidr)) lan.append(network);
                    if (!lan.isEmpty()) append(QJsonObject{{"ip_cidr", lan}, {"action", "route"}, {"outbound", tags::direct}}, Kind::TunnelGate, tags::direct);
                }
                if (ctx.sstpRemoteLan) {
                    append(QJsonObject{{"ip_is_private", true}, {"action", "route"}, {"outbound", tags::proxy}}, Kind::EndpointGate, tags::proxy);
                } else if (ctx.vpnEndpointTags.contains(tags::proxy)) {
                    // A broad server include (e.g. 192.168/16) should not take the current
                    // router away. Explicit user rules above still have priority.
                    if (!settings.disable_private_range_bypass) {
                        const auto address = LocalNetwork::LanAddress();
                        QJsonArray lan;
                        if (!address.isEmpty()) for (const auto &network : localIPv4Networks(address))
                            if (!prefixesOverlap(network, settings.vpn_tun_ipv4_cidr)) lan.append(network);
                        if (!lan.isEmpty()) append(QJsonObject{{"ip_cidr", lan}, {"action", "route"}, {"outbound", tags::direct}},
                                                    Kind::TunnelGate, tags::direct);
                    }
                    append(QJsonObject{{"ip_is_private", true}, {"preferred_by", QJsonArray{tags::proxy}},
                        {"action", "route"}, {"outbound", tags::proxy}}, Kind::EndpointGate, tags::proxy);
                }
                // The rest of the local ranges keep the usual bypass, now as a rule instead of a Tun exclusion.
                if (!settings.disable_private_range_bypass)
                    append(QJsonObject{{"ip_is_private", true}, {"action", "route"}, {"outbound", tags::direct}}, Kind::TunnelGate, tags::direct);
            }
            for (const auto& r : l3BridgeFinalRules) append(r, Kind::L3Bridge);
            // final still names the tunnel, but nothing may reach it unmatched.
            for (const auto& r : vpnFallthroughRules) append(r, Kind::TunnelGate, finalTag);
            if (ctx.ipv4TransportTags.contains(finalTag)) {
                append(QJsonObject{{"action", "sniff"}, {"override_destination", true}}, Kind::Sniff);
                append(QJsonObject{{"action", "resolve"}, {"strategy", "ipv4_only"}}, Kind::Resolve);
            }
            if (!routeChain->isRaw && defOut == blockID) {
                append(QJsonObject{{"action", "reject"}}, Kind::BlockFinal);
            }
            if (originsKnown && origins.size() == routeRules.size()) ctx.result->routeRuleOrigins = origins;

            // QUIC that a proxy carries badly stalls the browser without an error; refused, it falls back to TCP at once.
            // Only traffic headed for a proxy is refused, so direct QUIC keeps working.
            // One switch for every proxy, WireGuard and AmneziaWG included.
            if (settings.block_quic && !routeChain->isRaw && !ctx.forTest) {
                const QJsonObject quic{{"network", "udp"}, {"port", 443}};
                // no_drop: after 50 refusals in 30 s the core would drop QUIC silently instead, and apps that keep
                // trying it then wait for a timeout rather than switching to TCP at once.
                QJsonArray guarded;
                for (qsizetype i = 0; i < routeRules.size(); ++i) {
                    const auto rule = routeRules[i].toObject();
                    const auto outbound = rule.value("outbound").toString();
                    if (i >= quicGuardFrom && rule.value("action").toString("route") == "route" && !outbound.isEmpty()
                        && outbound != tags::direct && outbound != tags::l3Direct) {
                        auto condition = rule;
                        // Only the action and its options go: network_type is a match condition (Wi-Fi, cellular)
                        // and stays, or a Wi-Fi-only proxy rule would refuse QUIC on every network.
                        for (const auto *key : {"action", "outbound", "override_address", "override_port", "network_strategy",
                                                "fallback_network_type", "fallback_delay", "udp_disable_domain_unmapping",
                                                "udp_connect", "udp_timeout", "tls_fragment", "tls_fragment_fallback_delay", "tls_record_fragment",
                                                "tls_spoof", "tls_spoof_method"})
                            condition.remove(key);
                        guarded.append(condition.isEmpty() ? QJsonObject{{"network", "udp"}, {"port", 443}, {"action", "reject"}, {"no_drop", true}}
                            : QJsonObject{{"type", "logical"}, {"mode", "and"}, {"rules", QJsonArray{condition, quic}}, {"action", "reject"}, {"no_drop", true}});
                    }
                    guarded.append(rule);
                }
                if (finalTag != tags::direct && defOut != blockID)
                    guarded.append(QJsonObject{{"network", "udp"}, {"port", 443}, {"action", "reject"}, {"no_drop", true}});
                routeRules = guarded;
            }

            QJsonObject route = routeChain->isRaw ? rawRouteObj : QJsonObject{};
            route["rules"] = withFragmentMethods(routeRules);
            route["rule_set"] = ruleSetArray;
            if (routeChain->isRaw) {
                if (!route.contains("final")) route["final"] = tags::proxy;
            } else {
                route["final"] = finalTag;
            }
#ifdef Q_OS_WIN
            // Only for the process column of the connections list; sing-box turns it on by itself for process rules.
            // On Linux and macOS each lookup scans every process's sockets, which kept the core at full CPU.
            if (settings.enable_stats && !route.contains("find_process"))  route["find_process"] = true;
#endif
            if (!route.contains("default_domain_resolver"))
                route["default_domain_resolver"] = directDomainResolver();
            // auto_redirect's output mark already keeps the core off the Tun, so there the NIC bind may be turned off to reach
            // networks behind other interfaces.
            const bool bindDefaultInterface = ctx.os != Linux || !settings.vpn_auto_redirect || settings.vpn_force_auto_detect_interface;
            if (settings.spmode_vpn && bindDefaultInterface && !route.contains("auto_detect_interface")) route["auto_detect_interface"] = true;

            ctx.result->coreConfig["route"] = route;
            resolveDpiRemotely(ctx);
        }

        // A bypass gets names from the system proxy, and the provider's resolver lies about blocked ones. The remote resolver goes
        // through the bypass itself, which is a loop only when it is given by a name.
        void resolveDpiRemotely(BuildContext &ctx) {
            if (ctx.forTest || ctx.ent->type != "dpi") return;
            bool found = false;
            for (const auto &item : ctx.result->coreConfig["dns"].toObject()["servers"].toArray()) {
                const auto server = item.toObject();
                if (server["detour"].toString() != tags::proxy) continue;
                if (QHostAddress(server["server"].toString()).isNull()) return;
                found = true;
            }
            if (!found) return;
            for (auto i = 0; i < ctx.outbounds.size(); ++i) {
                auto object = ctx.outbounds[i].toObject();
                if (object["tag"].toString() != tags::proxy || object["type"].toString() != "dpi" || object.contains("domain_resolver")) continue;
                object["domain_resolver"] = QJsonObject{{"server", tags::dnsRemote}};
                ctx.outbounds[i] = object;
            }
            ctx.result->coreConfig["outbounds"] = ctx.outbounds;
        }

        // -------------------------------------------------------- experimental

        void buildExperimentalSection(BuildContext &ctx) {
            if (ctx.forTest) return;
            const auto &settings = *dataManager->settingsRepo;

            QJsonObject experimentalObj;
            // Only the yacd listener now; the stats tracker comes from buildServicesSection.
            if (settings.core_box_clash_api > 0) {
                // An empty host would listen on every interface.
                QString listenHost = settings.core_box_clash_listen_addr.trimmed();
                if (listenHost.isEmpty()) listenHost = "127.0.0.1";
                else if (isIPv6Literal(listenHost, true)) listenHost = "[" + listenHost + "]";
                experimentalObj["clash_api"] = QJsonObject{
                    {"external_controller", listenHost + ":" + Int2String(settings.core_box_clash_api)},
                    {"secret", settings.core_box_clash_api_secret},
                    {"external_ui", "dashboard"},
                };
            }

            // enabled is unconditional: the same file backs the remote rule-set cache and the auto-selector's last pick.
            experimentalObj["cache_file"] = QJsonObject{
                {"enabled", true},
                // Fake addresses outlive a core restart in the apps' DNS caches, so their mapping must too.
                {"store_fakeip", settings.dns_persist_cache || ctx.dns.fake_dns},
                {"store_dns", settings.dns_persist_cache}
            };

            ctx.result->coreConfig["experimental"] = experimentalObj;
        }

        // ------------------------------------------------------------- services

        // The core builds the traffic tracker from the mere presence of an api service.
        void buildServicesSection(BuildContext &ctx) {
            if (ctx.forTest) return;
            const auto &settings = *dataManager->settingsRepo;

            const bool dashboard = settings.core_box_api_port > 0;
            if (!dashboard && !settings.enable_stats) return;

            QJsonObject api = {
                {"type", "api"},
                {"listen", "127.0.0.1"},
                {"listen_port", dashboard ? settings.core_box_api_port : 0},
                {"secret", settings.core_box_api_secret},
            };
            if (dashboard) {
                // Defaults to "*", i.e. any page the user visits could reach loopback.
                api["access_control_allow_origin"] = QJsonArray{
                    "http://127.0.0.1:" + Int2String(settings.core_box_api_port)
                };
                api["dashboard"] = QJsonObject{
                    {"enabled", true},
                    {"path", apiDashboardDir},
                };
            }

            ctx.result->coreConfig["services"] = QJsonArray{api};
        }

        // ----------------------------------------------------------------- xray

        void buildXrayConfig(BuildContext &ctx) {
            if (ctx.xrayOutbounds.isEmpty()) return;
            ctx.result->isXrayNeeded = true;
            QJsonArray inbounds;
            QJsonArray routeRules;

            if (ctx.xrayIngressTags.size() != ctx.singToXrayBridges.size()) {
                ctx.error = "xray ingress tags size does not match bridge count!";
                return;
            }

            for (qsizetype i = 0; i < ctx.xrayIngressTags.size(); i++) {
                const auto outboundTag = ctx.xrayIngressTags[i];
                const auto inboundTag = outboundTag + "-" + "inbound";
                inbounds << xraySocksInbound(inboundTag, ctx.singToXrayBridges[i]);
                routeRules << QJsonObject{
                    {"type", "field"},
                    {"inboundTag", QJsonArray{inboundTag}},
                    {"outboundTag", outboundTag}
                };
            }

            // The started profile's own full config is there when a rule leads to a server on Xray: each gets its instance.
            if (!ctx.result->xrayConfig.isEmpty()) {
                ctx.result->xrayFullConfigs << QJsonObject2QString(ctx.result->xrayConfig, false);
                ctx.result->xrayConfig = QJsonObject();
            }
            ctx.result->xrayConfig["log"] = QJsonObject{
            {"loglevel", dataManager->settingsRepo->xray_log_level},
            {"access", dataManager->settingsRepo->xray_log_level == "info" ? "" : "none"}
            };
            ctx.result->xrayConfig["inbounds"] = inbounds;
            ctx.result->xrayConfig["outbounds"] = ctx.xrayOutbounds;
            ctx.result->xrayConfig["routing"] = QJsonObject{
                {"domainStrategy", "AsIs"},
                {"rules", routeRules},
            };
            if (!ctx.chainedFullConfig.isEmpty())
                ctx.result->xrayConfig = XrayBalancers::Chain(ctx.result->xrayConfig, ctx.chainedFullConfig, ctx.chainedFullConfigNext);
        }

        // ------------------------------------------------------- test candidates

        enum class testCandidate {
            Build,           // ordinary profile or chain, built into the shared test box
            XrayFullConfig,  // opaque user Xray config, gets its own Xray instance
            Skip,
        };

        struct testCandidateKind {
            testCandidate kind = testCandidate::Build;
            const char *skipReason = nullptr;
        };

        testCandidateKind classifyTestCandidate(const std::shared_ptr<Profile> &profile)
        {
            if (profile->outbound != nullptr && profile->outbound->IsExtraCore())
                return {testCandidate::Skip, "Skipping extra-core conf"};
            if (profile->outbound != nullptr && profile->outbound->IsXrayFullConfig())
                return {testCandidate::XrayFullConfig, nullptr};
            if (profile->type == "chain")
            {
                if (auto chain = profile->Chain(); chain != nullptr) {
                    for (int hopID : chain->list) {
                        auto hopEnt = getProfile(hopID);
                        if (hopEnt != nullptr && hopEnt->outbound != nullptr &&
                            (hopEnt->outbound->IsExtraCore() || hopEnt->outbound->IsXrayFullConfig()))
                            return {testCandidate::Skip, "Skipping chain with terminal (extra-core or Xray full config) hop (cannot test)"};
                        if (hopEnt != nullptr && hopEnt->type == "autoselector")
                            return {testCandidate::Skip, "Skipping chain with an auto selector hop (test its members instead)"};
                    }
                }
                return {testCandidate::Build, nullptr};
            }
            if (profile->type == "tailscale")
                return {testCandidate::Skip, "Skipping Tailscale conf"};
            if (profile->type == "autoselector")
                return {testCandidate::Skip, "Skipping auto selector conf (test its members instead)"};
            return {testCandidate::Build, nullptr};
        }

        // ---------------------------------------------------------- scan clones

        // Far below every sentinel id (-1, warpProfileID), so a clone never resolves to one.
        constexpr int kScanSyntheticIdBase = -1000000;
        constexpr int kChainStepSyntheticIdBase = -2000000;
        constexpr int kWarpCheckSyntheticIdBase = -3000000;

        bool isVpnEndpointType(const QString &type) {
            return type == "openvpn" || type == "openconnect";
        }

        std::shared_ptr<Profile> scanChainHop(int id) {
            return id == warpProfileID ? getWarpProfile() : getProfile(id);
        }

        QString scanCloneBlocker(const std::shared_ptr<Profile> &profile) {
            switch (generateServerlessReason(profile)) {
                case GenerateServerless::Missing:
                    return QObject::tr("The profile no longer exists");
                case GenerateServerless::NoServer:
                    return QObject::tr("%1 profiles have no single server to scan").arg(profile->type);
                case GenerateServerless::Realm:
                    return QObject::tr("Hysteria2 realm profiles have no fixed server to scan");
                case GenerateServerless::Gateway:
                    return QObject::tr("SOCKS profiles that use the network gateway have no fixed server to scan");
                case GenerateServerless::None:
                    break;
            }
            return {};
        }

        // A chain is scanned through the hop it dials directly, the first of its in-to-out list.
        QString scanBaseBlocker(const std::shared_ptr<Profile> &base) {
            if (base == nullptr || base->outbound == nullptr) return QObject::tr("The profile no longer exists");
            if (base->type != "chain") return scanCloneBlocker(base);
            const auto *chain = base->Chain();
            if (chain == nullptr || chain->list.isEmpty()) return QObject::tr("The chain has no hops");
            for (const int hopId : chain->list) {
                const auto hop = scanChainHop(hopId);
                if (hop == nullptr || hop->outbound == nullptr) return QObject::tr("A hop of the chain no longer exists");
                if (hop->outbound->IsExtraCore() || hop->outbound->IsXrayFullConfig())
                    return QObject::tr("Chains with an extra-core or Xray full config hop cannot be tested");
                if (hop->type == "autoselector")
                    return QObject::tr("Chains with an auto selector cannot be scanned");
            }
            return scanCloneBlocker(scanChainHop(chain->list.first()));
        }

        std::shared_ptr<Profile> scanDeepClone(const std::shared_ptr<Profile> &base) {
            if (base == nullptr || base->outbound == nullptr) return nullptr;
            auto clone = ProfilesRepo::NewProfile(base->type);
            if (clone->outbound == nullptr || clone->outbound->invalid) return nullptr;
            if (!clone->outbound->ParseFromJson(base->outbound->ExportToJson())) return nullptr;
            clone->name = base->name;
            clone->gid = base->gid;
            // ResolveVpnCredentials finds the in-memory credential override by the original profile's id.
            clone->outbound->profile_id = base->id >= 0 ? base->id : base->outbound->profile_id;
            return clone;
        }

        struct TestBuildOptions {
            QString chainPrefix = tags::testChainPrefix;
            bool validate = true;
            bool groupHops = true;
        };

        class ScopedProfileOverrides {
        public:
            explicit ScopedProfileOverrides(const QHash<int, std::shared_ptr<Profile>> *overrides)
                : previous_(buildProfileOverrides) {
                buildProfileOverrides = overrides;
            }

            ~ScopedProfileOverrides() { buildProfileOverrides = previous_; }

            ScopedProfileOverrides(const ScopedProfileOverrides &) = delete;
            ScopedProfileOverrides &operator=(const ScopedProfileOverrides &) = delete;

        private:
            const QHash<int, std::shared_ptr<Profile>> *previous_;
        };

    } // namespace

    bool ParsePredefinedDNS(const QStringList& lines, QList<PredefinedDNSEntry>& out, QString* error) {
        QMap<QString, int> indexOf;
        for (const auto& rawLine : lines) {
            auto line = rawLine;
            if (const auto hash = line.indexOf('#'); hash != -1) line = line.left(hash);
            const auto fields = line.simplified().split(' ', Qt::SkipEmptyParts);
            if (fields.isEmpty()) continue;

            QHostAddress addr;
            if (fields.size() < 2 || !addr.setAddress(fields[0])) {
                if (error != nullptr) *error = rawLine.trimmed();
                return false;
            }
            addr.setScopeId({});
            const bool isV6 = addr.protocol() == QAbstractSocket::IPv6Protocol;

            for (qsizetype i = 1; i < fields.size(); i++) {
                auto domain = fields[i].toLower();
                while (domain.endsWith('.')) domain.chop(1);
                if (domain.isEmpty()) {
                    if (error != nullptr) *error = rawLine.trimmed();
                    return false;
                }
                if (!indexOf.contains(domain)) {
                    indexOf[domain] = static_cast<int>(out.size());
                    out.append(PredefinedDNSEntry{domain, {}, {}});
                }
                auto& bucket = isV6 ? out[indexOf[domain]].v6 : out[indexOf[domain]].v4;
                if (const auto text = addr.toString(); !bucket.contains(text)) bucket.append(text);
            }
        }
        return true;
    }

    bool IsValidDuration(const QString& text) {
        return Validation::Duration(text, {Validation::Empty::Required}).isEmpty();
    }

    bool ParseDnsAddress(const QString &text, DnsAddress *out, QString *why) {
        const auto fail = [why](const QString &reason) {
            if (why != nullptr) *why = reason;
            return false;
        };
        const QString address = text.trimmed();
        if (address.isEmpty()) return fail(QCoreApplication::translate("Validation", "The DNS address is empty."));

        DnsAddress res;
        if (address.startsWith("local", Qt::CaseInsensitive)) {
            res.type = "local";
            if (out != nullptr) *out = res;
            return true;
        }

        const auto schemeEnd = address.indexOf("://");
        const QString scheme = schemeEnd < 0 ? QString("udp") : address.left(schemeEnd).toLower();
        QString rest = schemeEnd < 0 ? address : address.mid(schemeEnd + 3);

        if (scheme == "dhcp") {
            static const QRegularExpression ifaceRe(R"(^[^\s/]+$)");
            if (rest.isEmpty())
                return fail(QCoreApplication::translate("Validation", "Name an interface after dhcp://, or use dhcp://auto."));
            if (!ifaceRe.match(rest).hasMatch())
                return fail(QCoreApplication::translate("Validation", "\"%1\" is not a valid interface name.").arg(rest));
            res.type = "dhcp";
            if (rest.compare("auto", Qt::CaseInsensitive) != 0) res.iface = rest;
            if (out != nullptr) *out = res;
            return true;
        }

        static const QStringList plainSchemes = {"udp", "tcp", "tls", "quic"};
        static const QStringList pathSchemes = {"https", "h3"};
        if (!plainSchemes.contains(scheme) && !pathSchemes.contains(scheme))
            return fail(QCoreApplication::translate("Validation", "\"%1\" is not a supported DNS scheme; use udp, tcp, tls, quic, https, h3, dhcp or local.").arg(scheme));
        res.type = scheme;

        if (const auto slash = rest.indexOf(u'/'); slash >= 0) {
            if (!pathSchemes.contains(scheme))
                return fail(QCoreApplication::translate("Validation", "Only https:// and h3:// DNS addresses take a path."));
            res.path = rest.mid(slash);
            rest.truncate(slash);
        }

        QString host = rest;
        QString portText;
        bool hasPort = false;
        if (rest.startsWith(u'[')) {
            const auto close = rest.indexOf(u']');
            if (close < 0) return fail(QCoreApplication::translate("Validation", "The IPv6 address is missing its closing bracket."));
            host = rest.mid(1, close - 1);
            const auto tail = rest.mid(close + 1);
            if (!tail.isEmpty()) {
                if (!tail.startsWith(u':'))
                    return fail(QCoreApplication::translate("Validation", "Only a port may follow a bracketed IPv6 address."));
                portText = tail.mid(1);
                hasPort = true;
            }
            if (!isIPv6Literal(host, true))
                return fail(QCoreApplication::translate("Validation", "\"%1\" is not a valid IPv6 address.").arg(host));
        } else if (rest.count(u':') > 1) {
            // A bare IPv6 cannot carry a port: its last group would read as one.
            if (!isIPv6Literal(rest, true))
                return fail(QCoreApplication::translate("Validation", "\"%1\" is not a valid IPv6 address; put it in brackets to add a port.").arg(rest));
        } else {
            if (const auto colon = rest.indexOf(u':'); colon >= 0) {
                host = rest.left(colon);
                portText = rest.mid(colon + 1);
                hasPort = true;
            }
            if (host.isEmpty()) return fail(QCoreApplication::translate("Validation", "The DNS server address is missing."));
            static const QRegularExpression ipv4LikeRe(R"(^[0-9.]+$)");
            static const QRegularExpression hostnameRe(
                R"(^(?=.{1,253}\.?$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$)");
            if (ipv4LikeRe.match(host).hasMatch()) {
                if (!isCanonicalIPv4(host))
                    return fail(QCoreApplication::translate("Validation", "\"%1\" is not a valid IPv4 address.").arg(host));
            } else if (!hostnameRe.match(toAceHost(host)).hasMatch()) {
                return fail(QCoreApplication::translate("Validation", "\"%1\" is not a valid IP address or host name.").arg(host));
            }
        }

        if (hasPort) {
            if (portText.isEmpty()) return fail(QCoreApplication::translate("Validation", "The port is missing after the colon."));
            static const QRegularExpression portRe(R"(^[0-9]{1,5}$)");
            const int port = portRe.match(portText).hasMatch() ? portText.toInt() : 0;
            if (port < 1 || port > 65535)
                return fail(QCoreApplication::translate("Validation", "\"%1\" is not a valid port; use a number from 1 to 65535.").arg(portText));
            res.port = port;
        }
        res.server = toAceHost(host);
        if (out != nullptr) *out = res;
        return true;
    }

    QStringList SplitDnsAddresses(const QString &text) {
        auto res = Validation::Items(text, Validation::Split::Comma);
        res.removeDuplicates();
        return res;
    }

    QString DnsAddressListProblem(const QString &text) {
        const auto addresses = SplitDnsAddresses(text);
        if (addresses.isEmpty()) return QCoreApplication::translate("Validation", "The DNS address is empty.");
        for (qsizetype i = 0; i < addresses.size(); ++i) {
            QString why;
            if (ParseDnsAddress(addresses[i], nullptr, &why)) continue;
            if (addresses.size() == 1) return why;
            return QCoreApplication::translate("Validation", "Server %1 (\"%2\"): %3").arg(QString::number(i + 1), addresses[i], why);
        }
        return {};
    }

    QString NormalizeDnsAddressList(const QString &text) {
        return SplitDnsAddresses(text).join(", ");
    }

    std::shared_ptr<BuildConfigResult> BuildSingBoxConfig(const std::shared_ptr<Profile>& ent, std::optional<int> routeId) {
        routeXrayProfiles.clear();
        struct ClearRouteXray { ~ClearRouteXray() { routeXrayProfiles.clear(); } } clearRouteXray;
        if (ent->type == "custom")
        {
            auto res = std::make_shared<BuildConfigResult>();
            res->involvedProfiles = {ent->id};
            auto custom = ent->Custom();
            if (custom == nullptr)
            {
                res->error = "Corrupted data, needed custom ent, got nullptr";
                return res;
            }
            if (custom->type == Custom::CustomFullConfig)
            {
                res->coreConfig = custom->Build().object;
                // A custom config brings its own tun inbound: read the address from there, so the app knows that Tun is on.
                for (const auto item : res->coreConfig["inbounds"].toArray()) {
                    const auto inbound = item.toObject();
                    if (inbound["type"].toString() != "tun") continue;
                    const auto address = inbound["address"];
                    QStringList addresses;
                    if (address.isString()) addresses << address.toString();
                    else for (const auto entry : address.toArray()) addresses << entry.toString();
                    for (const auto &cidr : addresses) {
                        if (cidr.contains(':')) continue;
                        res->tunIPv4CIDR = cidr;
                        break;
                    }
                    if (!res->tunIPv4CIDR.isEmpty()) break;
                }
                return res;
            }
        }

        const GenerateEndpointScope endpointScope;
        BuildContext ctx;
        ctx.ent = ent;
        ctx.routeId = routeId ? *routeId : RouteIdFor(ent->gid);
        ctx.result->routeId = ctx.routeId;
        const ScopedBuildRoute routeScope(ctx.routeId);
        const auto resolveGeo = [&ctx](const QString &name) {
            const auto skipped = Subscription::ProviderRouting::ResolveGeo(*ctx.route, ctx.providerRouting);
            if (!skipped.isEmpty())
                MW_show_log(QObject::tr("Routing \"%1\": rules without geo data are skipped: %2").arg(name, skipped.join("; ")));
        };
        if (const auto group = dataManager->groupsRepo->GetGroup(ent->gid); group && group->sub_options.provider_routing_enabled && !group->sub_options.routing_provider.isEmpty()) {
            const auto &options = group->sub_options;
            if (options.provider_routing == "off") ctx.route = RouteProfile::GetDefaultChain();
            else if (!options.provider_routing.isEmpty()) {
                ctx.providerRouting = QString2QJsonObject(options.provider_routing);
                ctx.route = Subscription::ProviderRouting::Profile(ctx.providerRouting, options.routing_provider);
                if (ent->outbound->IsXrayFullConfig()) {
                    ctx.route = RouteProfile::GetDefaultChain();
                } else if (ctx.route) resolveGeo(ctx.route->name);
                if (!ctx.route) {
                    // A provider profile that cannot be used must not cost the connection: the subscription's own
                    // routing goes off and the client's routing takes over, as when it was never enabled.
                    MW_show_log(QObject::tr("The Happ / Incy routing of \"%1\" is unavailable (%2) and was turned off; the client's routing is used.")
                                    .arg(group->name, QStringLiteral("no profile")));
                    group->sub_options.provider_routing_enabled = false;
                    dataManager->groupsRepo->Save(group);
                    ctx.providerRouting = {};
                }
            }
        }
        if (!ctx.route) {
            const auto current = dataManager->routesRepo->GetRouteProfile(ctx.routeId);
            if (QJsonObject document; current && Subscription::ProviderRouting::Stored(*current, document)) {
                ctx.providerRouting = document;
                // A copy: resolving the Geo categories rewrites the rule-sets.
                ctx.route = ent->outbound->IsXrayFullConfig() ? RouteProfile::GetDefaultChain() : std::make_shared<RouteProfile>(*current);
                if (!ent->outbound->IsXrayFullConfig()) resolveGeo(current->name);
            }
        }
        ctx.result->involvedProfiles = {ent->id};
        buildProfileSink = &ctx.result->involvedProfiles;
        const auto clearProfileSink = qScopeGuard([] { buildProfileSink = nullptr; });

        auto failed = [&ctx] {
            if (ctx.error.isEmpty()) return false;
            MW_show_log("Config build error:" + ctx.error);
            ctx.result->error = ctx.error;
            return true;
        };

        calculatePrerequisites(ctx);
        if (failed()) return ctx.result;

        buildLogSection(ctx);
        buildNTPSection(ctx);
        buildCertificateSection(ctx);
        buildInboundSection(ctx);
        if (failed()) return ctx.result;

        buildOutboundsSection(ctx);
        if (failed()) return ctx.result;

        // Ordered after the outbounds: it needs the tags the VPN endpoint hops landed on.
        buildDNSSection(ctx);
        if (failed()) return ctx.result;

        buildRouteSection(ctx);
        if (failed()) return ctx.result;

        buildExperimentalSection(ctx);
        if (failed()) return ctx.result;

        buildServicesSection(ctx);
        if (failed()) return ctx.result;

        buildXrayConfig(ctx);
        if (failed()) return ctx.result;

        if (!ctx.result->xrayConfig.isEmpty() || !ctx.result->xrayFullConfigs.isEmpty())
            ctx.result->xrayDnsStrategy = getXrayOutboundDomainStrategy();

        return ctx.result;
    }

    RuleTestBuild BuildRuleTestConfig(int routeId, int preferredProfileId) {
        RuleTestBuild res;
        if (!dataManager->routesRepo->HasRouteProfile(routeId)) {
            res.error = QObject::tr("The routing profile no longer exists.");
            return res;
        }
        auto canBuildRoutes = [](const std::shared_ptr<Profile> &ent) {
            if (ent == nullptr || ent->outbound == nullptr || ent->type == "autoselector") return false;
            if (ent->type != "custom") return true;
            const auto custom = ent->Custom();
            return custom != nullptr && custom->type != Custom::CustomFullConfig;
        };

        QList<int> candidates{preferredProfileId, dataManager->settingsRepo->remember_id};
        auto ids = dataManager->profilesRepo->GetAllProfileIds();
        std::sort(ids.begin(), ids.end());
        candidates.append(ids);

        const ScopedOfflineValidation offlineValidation;
        const ScopedOtpSuppression otpSuppression;
        constexpr int maxAttempts = 4;
        int attempts = 0;
        QSet<int> tried;
        for (const int id : candidates) {
            if (id < 0 || tried.contains(id)) continue;
            tried.insert(id);
            const auto ent = dataManager->profilesRepo->GetProfile(id);
            if (!canBuildRoutes(ent)) continue;
            auto build = BuildSingBoxConfig(ent, routeId);
            if (build->error.isEmpty()) return {{}, build, id};
            if (res.error.isEmpty()) res.error = build->error;
            if (++attempts >= maxAttempts) break;
        }
        if (res.error.isEmpty()) res.error = QObject::tr("No profile can be used to build the routing configuration: add a proxy profile first.");
        return res;
    }

    bool CanBeAuxEndpoint(const std::shared_ptr<Profile>& ent)
    {
        if (ent == nullptr || ent->outbound == nullptr) return false;
        if (ent->type == "openvpn" || ent->type == "openconnect") return true;
        if (ent->type != "chain") return false;
        // unwrapChain reverses the stored list, so hop 0 is the exit.
        const auto hopIDs = unwrapChain(ent->id);
        if (hopIDs.isEmpty()) return false;
        const auto exitEnt = getProfile(hopIDs.first());
        if (exitEnt == nullptr) return false;
        return exitEnt->type == "openvpn" || exitEnt->type == "openconnect";
    }

    QList<int> AuxEndpointInnerHops(int endpointProfileID)
    {
        const auto ent = getProfile(endpointProfileID);
        if (ent == nullptr || ent->type != "chain" || !CanBeAuxEndpoint(ent)) return {};
        QList<int> inner;
        const auto hopIDs = unwrapChain(endpointProfileID);
        for (qsizetype i = 1; i < hopIDs.size(); i++)
        {
            const auto hopEnt = getProfile(hopIDs[i]);
            if (hopEnt == nullptr || hopEnt->outbound == nullptr) continue;
            if (hopEnt->type == "openvpn" || hopEnt->type == "openconnect") inner << hopIDs[i];
        }
        return inner;
    }

    ScopedOfflineValidation::ScopedOfflineValidation() { offlineValidationDepth++; }

    ScopedOfflineValidation::~ScopedOfflineValidation() { offlineValidationDepth--; }

    bool IsValid(const std::shared_ptr<Profile>& ent, bool *coreUnreachable)
    {
        const bool offline = offlineValidationDepth > 0;
        const auto coreCallFailed = [coreUnreachable](const QString &resp) {
            MW_show_log("Failed to Call the Core: " + resp);
            if (coreUnreachable != nullptr) *coreUnreachable = true;
            return false;
        };
        if (ent->type == "autoselector")
        {
            const auto plan = PlanAutoSelector(ent);
            if (!plan.error.isEmpty())
            {
                MW_show_log("Invalid auto selector: " + plan.error);
                return false;
            }
            return !plan.build.isEmpty();
        }
        if (ent->type == "chain")
        {
            auto chain = ent->Chain();
            if (chain == nullptr)
            {
                MW_show_log("Corrupted data, needed chain ent, got nullptr");
                return false;
            }
            for (int eId : chain->list)
            {
                auto e = getProfile(eId);
                if (e == nullptr)
                {
                    MW_show_log("Null ent in validator");
                    return false;
                }
                if (!IsValid(e, coreUnreachable))
                {
                    MW_show_log("Invalid ent in chain: ID=" + QString::number(eId));
                    return false;
                }
            }
            return true;
        }
        QJsonObject conf;
        bool fullConf = false;
        if (ent->type == "custom")
        {
            auto custom = ent->Custom();
            if (custom == nullptr)
            {
                MW_show_log("Corrupted data in isValid, needed custom ent, got nullptr");
                return false;
            }
            if (custom->type == Custom::CustomFullConfig)
            {
                conf = QString2QJsonObject(custom->config);
                fullConf = true;
            }
            if (custom->type == Custom::CustomXrayFullConfig)
            {
                auto xrayConf = custom->XrayRuntimeConfig();
                if (xrayConf.isEmpty()) {
                    MW_show_log("Custom Xray full config is not valid JSON");
                    return false;
                }
                // Rawline never runs these; it prepends its own bridge inbound instead.
                xrayConf.remove("inbounds");
                if (offline) return true;
                bool ok;
                auto resp = API::defaultClient->CheckConfig(&ok, QJsonObject2QString(xrayConf, true), true);
                if (!ok) return coreCallFailed(resp);
                if (resp.isEmpty()) return true;
                // Left to fail at test time so handleXrayGeoAssetError() can name the missing category.
                if (resp.contains("geoip.dat") || resp.contains("geosite.dat")) return true;
                MW_show_log("Invalid Xray ent " + ent->outbound->name + ": " + resp);
                return false;
            }
        }
        // Xray outbounds carry only a dummy sing-box Build(); validate the real one via the Xray core.
        if (!fullConf && ent->outbound->IsXray())
        {
            auto [out, err] = ent->outbound->BuildXray();
            if (!err.isEmpty())
            {
                MW_show_log("Invalid Xray ent " + ent->outbound->name + ": " + err);
                return false;
            }
            if (offline) return true;
            QJsonObject xrayConf{
                {"outbounds", QJsonArray{out}},
            };
            bool ok;
            auto resp = API::defaultClient->CheckConfig(&ok, QJsonObject2QString(xrayConf, true), true);
            if (!ok) return coreCallFailed(resp);
            if (resp.isEmpty()) return true;
            MW_show_log("Invalid Xray ent " + ent->outbound->name + ": " + resp);
            return false;
        }
        if (!fullConf)
        {
            auto out = ent->outbound->Build();
            if (!out.error.isEmpty())
            {
                // A bad global fragment setting fails every fragmenting profile alike; "invalid" here would delete them all.
                if (const auto fragmentError = FragmentSettingsError(); !fragmentError.isEmpty() && out.error == fragmentError)
                {
                    MW_show_log("Could not check ent " + ent->outbound->name + ": " + out.error);
                    return true;
                }
                MW_show_log("Invalid ent " + ent->outbound->name + ": " + out.error);
                return false;
            }
            auto outArr = QJsonArray{out.object};
            auto key = ent->outbound->IsEndpoint() ? "endpoints" : "outbounds";
            conf = {
                {key, outArr},
                };
        }
        if (offline) return true;
        bool ok;
        conf.insert("log", QJsonObject{{"level", dataManager->settingsRepo->log_level}});
        auto resp = API::defaultClient->CheckConfig(&ok, QJsonObject2QString(conf, true));
        if (!ok) return coreCallFailed(resp);
        if (resp.isEmpty()) return true;
        MW_show_log("Invalid ent " + ent->outbound->name + ": " + resp);
        return false;
    }

    namespace {
    bool testBatchValid(const BuildTestConfigResult &batch)
    {
        bool ok = false;
        if (!batch.outboundTags.isEmpty()) {
            if (!API::defaultClient->CheckConfig(&ok, QJsonObject2QString(batch.coreConfig, true)).isEmpty() || !ok) return false;
        }
        QStringList xray = batch.xrayFullConfigs;
        if (batch.isXrayNeeded) xray << QJsonObject2QString(batch.xrayConfig, true);
        for (const auto &config : xray) {
            const auto resp = API::defaultClient->CheckConfig(&ok, config, true);
            // Missing geo files fail at test time, where handleXrayGeoAssetError() names them.
            if (!ok || (!resp.isEmpty() && !resp.contains("geoip.dat") && !resp.contains("geosite.dat"))) return false;
        }
        return true;
    }

    // What buildOutboundChain leaves behind, so a test batch can drop a profile whose chain failed halfway.
    struct ChainBuildMark {
        qsizetype outbounds, endpoints, xrayOutbounds, xrayIngressTags, singIngressTags, singToXrayBridges, xrayToSingBridges,
                  chainGroups;
        QJsonObject xrayConfig;
        bool isXrayNeeded;

        explicit ChainBuildMark(const BuildContext &ctx)
            : outbounds(ctx.outbounds.size()), endpoints(ctx.endpoints.size()), xrayOutbounds(ctx.xrayOutbounds.size()),
              xrayIngressTags(ctx.xrayIngressTags.size()), singIngressTags(ctx.singIngressTags.size()),
              singToXrayBridges(ctx.singToXrayBridges.size()), xrayToSingBridges(ctx.xrayToSingBridges.size()),
              chainGroups(ctx.result->chainGroups.size()), xrayConfig(ctx.result->xrayConfig),
              isXrayNeeded(ctx.result->isXrayNeeded) {}

        void rollback(BuildContext &ctx) const {
            while (ctx.outbounds.size() > outbounds) ctx.outbounds.removeLast();
            while (ctx.endpoints.size() > endpoints) ctx.endpoints.removeLast();
            while (ctx.xrayOutbounds.size() > xrayOutbounds) ctx.xrayOutbounds.removeLast();
            ctx.xrayIngressTags.resize(xrayIngressTags);
            ctx.singIngressTags.resize(singIngressTags);
            ctx.singToXrayBridges.resize(singToXrayBridges);
            ctx.xrayToSingBridges.resize(xrayToSingBridges);
            ctx.result->chainGroups.resize(chainGroups);
            ctx.result->xrayConfig = xrayConfig;
            ctx.result->isXrayNeeded = isXrayNeeded;
            ctx.error.clear();
        }
    };

    std::shared_ptr<BuildTestConfigResult> buildTestConfigImpl(const QList<std::shared_ptr<Profile> > &profiles,
                                                               const TestBuildOptions &options)
    {
        auto res = std::make_shared<BuildTestConfigResult>();
        const GenerateEndpointScope endpointScope;
        // outbound::Build() cannot see BuildContext::forTest.
        SetBuildingTestConfig(true);
        const auto clearTestBuildFlag = qScopeGuard([] { SetBuildingTestConfig(false); });
        BuildContext ctx;
        ctx.forTest = true;
#ifdef Q_OS_LINUX
        ctx.isResolvedUsed = isSystemdResolvedDefaultResolver();
#endif
        // Tests mix groups, so they keep the global routing profile's DNS.
        const ScopedBuildRoute routeScope(dataManager->settingsRepo->current_route_id);
        ctx.dns = RouteDns::Current(&ctx.routeOwnsDns);

        for (const auto &item : profiles) {
            if (item == nullptr) continue;
            for (int hopId : unwrapChain(item->id)) {
                if (const auto hop = getProfile(hopId); hop != nullptr) collectEchQueryName(ctx, *hop);
            }
        }

        buildDNSSection(ctx, false);
        if (!ctx.error.isEmpty())
        {
            res->error = ctx.error;
            return res;
        }
        buildLogSection(ctx);
        buildCertificateSection(ctx);
        buildNTPSection(ctx);
        // Concurrent sweeps share the core's streamed results by tag, so tags never repeat across builds.
        static std::atomic<int> testTagSerial{1};
        int suffix = testTagSerial.fetch_add(static_cast<int>(profiles.size()) + 1);

        int xrayPortIdx=0;
        int xrayCount=0;
        int chainCount=0;
        for (const auto& proxy : profiles) {
            if (proxy->outbound->IsXray()) xrayCount++;
            if (proxy->type == "chain") chainCount++;
        }
        // assume all chains transition twice and allocate port for them.
        auto xrayPorts = MkManyPorts(xrayCount + 2*chainCount);

        // A validated batch marks a profile that fails to build as failed and tests the rest; a scan stops at the first.
        const auto skipFailedBuild = [&](const std::shared_ptr<Profile> &item, const ChainBuildMark &mark) {
            if (!options.validate) return false;
            MW_show_log(QObject::tr("Skipped testing %1: %2").arg(item->outbound->DisplayTypeAndName(), ctx.error));
            item->SetLatency(-1); res->untested.insert(item->id); res->skipReasons.insert(item->id, ctx.error);
            mark.rollback(ctx);
            return true;
        };

        for (const auto& item : profiles)
        {
            if (IsNativeTransport(item->type)) {
                // Clone runtime fields so probing cannot replace live SOCKS credentials.
                std::unique_ptr<extracore> holder(dynamic_cast<extracore *>(NewOutboundByType(item->type)));
                const auto skipNative = [&](const QString &reason) {
                    MW_show_log(QObject::tr("Skipped testing %1: %2").arg(item->outbound->DisplayTypeAndName(), reason));
                    item->SetLatency(-1); res->untested.insert(item->id); res->skipReasons.insert(item->id, reason);
                };
                if (!holder) { skipNative(QObject::tr("unknown transport type")); continue; }
                auto &outbound = *holder;
                if (!outbound.ParseFromJson(item->outbound->ExportToJson())) { skipNative(QObject::tr("the profile settings are invalid")); continue; }
                const auto prepareError = PrepareNativeTransport(&outbound);
                if (!prepareError.isEmpty()) { skipNative(prepareError); continue; }
                auto built = outbound.Build();
                if (!built.error.isEmpty()) { skipNative(built.error); continue; }
                built.object["tag"] = "proxy";
                auto config = ctx.result->coreConfig;
                config["inbounds"] = QJsonArray{};
                config["outbounds"] = QJsonArray{built.object, QJsonObject{{"type", "direct"}, {"tag", tags::direct}}};
                auto resolver = directDomainResolver();
                // The original CSQTT IP channel assigns only an IPv4 address.
                // Match its TUN behavior when testing through the SOCKS bridge.
                resolver["strategy"] = "ipv4_only";
                config["route"] = QJsonObject{{"final", "proxy"}, {"auto_detect_interface", true}, {"default_domain_resolver", resolver}};
                res->fullConfigs[item->id] = QJsonObject2QString(config, false);
                res->qwdttConfigs[item->id] = outbound.extraCoreConf;
                continue;
            }
            const auto candidate = classifyTestCandidate(item);
            if (candidate.kind == testCandidate::Skip)
            {
                MW_show_log(candidate.skipReason);
                res->untested.insert(item->id);
                res->skipReasons.insert(item->id, candidate.skipReason);
                continue;
            }
            if (candidate.kind == testCandidate::XrayFullConfig)
            {
                if (options.validate && !IsValid(item)) {
                    MW_show_log("Skipping invalid custom Xray full config: " + item->outbound->name);
                    item->SetLatency(-1); res->untested.insert(item->id);
                    continue;
                }
                // Clear the single xrayConfig slot per full config so they all share one sing-box.
                const ChainBuildMark mark(ctx);
                auto tag = buildOutboundChain(ctx, {
                    .hopIDs = {item->id},
                    .prefix = hopTag(tags::testXrayFullPrefix, item->id),
                });
                if (!ctx.error.isEmpty()) {
                    if (skipFailedBuild(item, mark)) continue;
                    res->error = ctx.error;
                    return res;
                }
                if (!ctx.result->isXrayNeeded || ctx.result->xrayConfig.isEmpty()) {
                    MW_show_log("Custom Xray full config produced no Xray config: " + item->outbound->name);
                    item->SetLatency(-1); res->untested.insert(item->id);
                    continue;
                }
                res->xrayFullConfigs << QJsonObject2QString(ctx.result->xrayConfig, false);
                ctx.result->xrayConfig = QJsonObject();
                ctx.result->isXrayNeeded = false;
                res->outboundTags << tag;
                res->tag2entID.insert(tag, item->id);
                continue;
            }
            if (options.validate && !IsValid(item)) {
                MW_show_log("Skipping invalid config: " + item->outbound->name);
                item->SetLatency(-1); res->untested.insert(item->id);
                continue;
            }
            if (item->type == "custom")
            {
                auto custom = item->Custom();
                if (custom == nullptr)
                {
                    MW_show_log("Corrupted data in build test config");
                    res->error = "Corrupted data in build test config";
                    return res;
                }
                if (custom->type == Custom::CustomFullConfig)
                {
                    auto obj = QString2QJsonObject(custom->config);
                    obj["inbounds"] = QJsonArray();
                    res->fullConfigs[item->id] = QJsonObject2QString(obj, true);
                    continue;
                }
            }
            auto IDs = unwrapChain(item->id);
            if (options.groupHops) {
                auto group = dataManager->groupsRepo->GetGroup(item->gid);
                if (group == nullptr) {
                    res->error = "Null group on profile, data is corrupted";
                    return res;
                }
                if (group->landing_proxy_id >= 0) IDs.prepend(group->landing_proxy_id);
                if (group->front_proxy_id >= 0) IDs.append(group->front_proxy_id);
            }
            int singToXrayPort = -1;
            int xrayToSingPort = -1;
            if (item->outbound->IsXray()) singToXrayPort = xrayPorts[xrayPortIdx++];
            if (item->type == "chain") {
                singToXrayPort = xrayPorts[xrayPortIdx++];
                xrayToSingPort = xrayPorts[xrayPortIdx++];
            }
            const ChainBuildMark mark(ctx);
            auto tag = buildOutboundChain(ctx, {
                .hopIDs = IDs,
                .prefix = hopTag(options.chainPrefix, suffix),
                .singToXrayPort = singToXrayPort,
                .xrayToSingPort = xrayToSingPort,
            });
            if (!ctx.error.isEmpty()) {
                if (!skipFailedBuild(item, mark)) {
                    res->error = ctx.error;
                    return res;
                }
                suffix++;
                continue;
            }
            res->outboundTags << tag;
            res->tag2entID.insert(tag, item->id);
            suffix++;
        }
        buildXrayConfig(ctx);
        if (!ctx.error.isEmpty()) {
            res->error = ctx.error;
            return res;
        }
        ctx.outbounds << QJsonObject{{"type", "direct"}, {"tag", tags::direct}};
        ctx.result->coreConfig["outbounds"] = ctx.outbounds;
        ctx.result->coreConfig["endpoints"] = ctx.endpoints;
        if (auto mismatch = bridgeIngressMismatch(ctx); !mismatch.isEmpty()) {
            res->error = mismatch;
            return res;
        }
        QJsonArray inboundArr;
        QJsonArray routeRules;
        // There is no route.final here, so an unrouted bridge would exit through the batch's first outbound.
        for (qsizetype idx = 0; idx < ctx.xrayToSingBridges.size(); idx++) {
            const auto &bridgeConf = ctx.xrayToSingBridges[idx];
            const auto inboundTag = QString(tags::bridgePrefix) + "-" + Int2String(bridgeConf.port);
            inboundArr.append(socksBridgeInbound(inboundTag, bridgeConf));
            routeRules.append(QJsonObject{
                {"inbound", inboundTag},
                {"action", "route"},
                {"outbound", ctx.singIngressTags[idx]},
            });
        }
        // A running Tun owns the OS resolver, so the sidecar resolves against the probe box's dns-direct instead.
        if (ctx.result->isXrayNeeded || !res->xrayFullConfigs.isEmpty()) {
            res->xrayDnsStrategy = getXrayOutboundDomainStrategy();
        }
        QJsonObject routeObj{
                {"auto_detect_interface", true},
                {"default_domain_resolver", directDomainResolver()},
        };
        if (!routeRules.isEmpty()) routeObj["rules"] = routeRules;
        ctx.result->coreConfig["route"] = routeObj;
        ctx.result->coreConfig["inbounds"] = inboundArr;
        res->coreConfig = ctx.result->coreConfig;
        res->xrayConfig = ctx.result->xrayConfig;
        res->isXrayNeeded = ctx.result->isXrayNeeded;

        return res;
    }
    } // namespace

    std::shared_ptr<BuildTestConfigResult> BuildTestConfig(const QList<std::shared_ptr<Profile> > &profiles)
    {
        // One core check of the whole batch; the per-profile checks run only to find the profile that broke it.
        if (profiles.size() > 1) {
            auto fast = buildTestConfigImpl(profiles, {.validate = false});
            if (fast->error.isEmpty() && testBatchValid(*fast)) return fast;
        }
        return buildTestConfigImpl(profiles, {});
    }

    std::shared_ptr<BuildTestConfigResult> BuildUrlTestConfig(const std::shared_ptr<Profile> &profile)
    {
        // The probe starts its own core, which validates the exact config it will use.
        return buildTestConfigImpl({profile}, {.validate = false});
    }

    std::shared_ptr<Profile> CloneProfileWithServer(const std::shared_ptr<Profile> &base, const QString &address, int port)
    {
        if (!scanCloneBlocker(base).isEmpty()) return nullptr;
        auto clone = scanDeepClone(base);
        if (clone == nullptr) return nullptr;
        auto *out = clone->outbound.get();

        QString original = base->outbound->GetAddress().trimmed();
        if (auto *ovpn = clone->OpenVPN(); ovpn != nullptr) {
            // server/server_port and servers are mutually exclusive; the first remote supplies what the scan keeps.
            if (!ovpn->servers.isEmpty()) {
                const auto &first = ovpn->servers.first();
                if (original.isEmpty()) original = first->server.trimmed();
                if (first->server_port > 0) ovpn->server_port = first->server_port;
                if (!first->network.isEmpty()) ovpn->network = first->network;
            }
            ovpn->servers.clear();
            ovpn->remote_random = false;
        }
        UnwrapIPV6Host(original);

        if (!original.isEmpty() && !IsIpAddress(original)) {
            if (out->HasTLS()) {
                if (auto tls = out->GetTLS(); tls != nullptr && tls->server_name.isEmpty()) tls->server_name = original;
            }
            if (out->HasTransport()) {
                auto transport = out->GetTransport();
                if (transport != nullptr && transport->host.isEmpty() &&
                    (transport->type == "ws" || transport->type == "httpupgrade" || transport->type == "http"))
                    transport->host = original;
            }
            if (out->HasXrayStream()) {
                if (auto stream = out->GetXrayStream(); stream != nullptr) {
                    if (stream->security == "tls" && stream->TLS->serverName.isEmpty()) stream->TLS->serverName = original;
                    if (stream->security == "reality" && stream->reality->serverName.isEmpty())
                        stream->reality->serverName = original;
                    if (stream->network == "ws" && stream->ws->host.isEmpty()) stream->ws->host = original;
                    if (stream->network == "httpupgrade" && stream->httpupgrade->host.isEmpty())
                        stream->httpupgrade->host = original;
                    if (stream->network == "xhttp" && stream->xhttp->host.isEmpty()) stream->xhttp->host = original;
                }
            }
            if (auto *ocon = clone->OpenConnect(); ocon != nullptr && ocon->tls->server_name.isEmpty())
                ocon->tls->server_name = original;
            // The core sends the dialed address as :authority unless a Host header names another.
            if (auto *mc = clone->MasqueClient(); mc != nullptr) {
                bool host = false;
                for (qsizetype i = 0; i + 1 < mc->headers.size(); i += 2)
                    host = host || mc->headers[i].compare(QLatin1String("host"), Qt::CaseInsensitive) == 0;
                const int originalPort = base->outbound->server_port;
                if (!host) mc->headers << QStringLiteral("Host") << (originalPort > 0 && originalPort != 443 ? QStringLiteral("%1:%2").arg(original).arg(originalPort) : original);
            }
        }

        if (port > 0) {
            if (auto *hy = clone->Hysteria(); hy != nullptr) {
                hy->server_ports.clear();
                hy->hop_interval.clear();
                hy->hop_interval_max.clear();
            }
            if (auto *mi = clone->Mieru(); mi != nullptr) mi->server_ports.clear();
        }

        QString host = address.trimmed();
        UnwrapIPV6Host(host);
        out->SetAddress(host);
        if (port > 0) out->SetPort(port);
        clone->id = -1;
        return clone;
    }

    EndpointResolution ResolveEndpointSource(const EndpointSource &source)
    {
        if (source.mode == EndpointSource::Mode::Address)
            return {source.address.trimmed(), QObject::tr("the group's fixed address"), {}};
        if (source.mode != EndpointSource::Mode::IpList) return {};

        auto *cache = generateEndpointCache;
        if (cache != nullptr) {
            if (const auto it = cache->lists.constFind(source.ipListId); it != cache->lists.constEnd()) return it.value();
        }
        EndpointResolution res;
        if (const auto list = dataManager->ipListsRepo->GetIpListHeader(source.ipListId); list == nullptr || list->IsHidden()) {
            res.problem = QObject::tr("The IP list no longer exists");
        } else {
            res.origin = QObject::tr("IP list \"%1\"").arg(list->name);
            if (const auto first = dataManager->ipListsRepo->GetEntries(source.ipListId, 0, 1); !first.isEmpty())
                res.address = first.first().cidr.section('/', 0, 0);
            else
                res.problem = QObject::tr("The IP list \"%1\" is empty").arg(list->name);
        }
        if (cache != nullptr) cache->lists.insert(source.ipListId, res);
        return res;
    }

    EndpointSource EffectiveEndpointSource(const Profile &profile)
    {
        if (profile.endpoint.mode != EndpointSource::Mode::Inherit) return profile.endpoint;
        const auto group = dataManager->groupsRepo->GetGroup(profile.gid);
        return group != nullptr ? group->endpoint : EndpointSource{};
    }

    QString EndpointOverrideBlocker(const std::shared_ptr<Profile> &profile)
    {
        switch (generateServerlessReason(profile)) {
            case GenerateServerless::Missing:
                return QObject::tr("The profile no longer exists");
            case GenerateServerless::NoServer:
                return QObject::tr("%1 profiles have no single server address to replace").arg(profile->type);
            case GenerateServerless::Realm:
                return QObject::tr("Hysteria2 realm profiles have no fixed server address to replace");
            case GenerateServerless::Gateway:
                return QObject::tr("SOCKS profiles that use the network gateway have no fixed server address to replace");
            case GenerateServerless::None:
                break;
        }
        return {};
    }

    namespace {
        QMutex generateDisplayListsMutex;
        QHash<int, QString> generateDisplayListHosts;
    } // namespace

    QString EffectiveEndpointHost(const std::shared_ptr<Profile> &profile)
    {
        if (generateServerlessReason(profile) != GenerateServerless::None) return {};
        const auto source = EffectiveEndpointSource(*profile);
        if (source.mode == EndpointSource::Mode::Address) return source.address.trimmed();
        if (source.mode != EndpointSource::Mode::IpList) return {};
        {
            QMutexLocker locker(&generateDisplayListsMutex);
            if (const auto it = generateDisplayListHosts.constFind(source.ipListId); it != generateDisplayListHosts.constEnd())
                return it.value();
        }
        const QString host = ResolveEndpointSource(source).address;
        QMutexLocker locker(&generateDisplayListsMutex);
        generateDisplayListHosts.insert(source.ipListId, host);
        return host;
    }

    QString DisplayEffectiveAddress(const std::shared_ptr<Profile> &profile)
    {
        if (profile == nullptr || profile->outbound == nullptr) return {};
        if (const auto host = EffectiveEndpointHost(profile); !host.isEmpty()) {
            if (const auto clone = CloneProfileWithServer(profile, host, 0); clone != nullptr) return clone->outbound->DisplayAddress();
        }
        return profile->outbound->DisplayAddress();
    }

    void InvalidateEndpointDisplayCache()
    {
        QMutexLocker locker(&generateDisplayListsMutex);
        generateDisplayListHosts.clear();
    }

    QString ValidateScanBase(const std::shared_ptr<Profile> &base)
    {
        if (auto blocker = scanBaseBlocker(base); !blocker.isEmpty()) return blocker;
        auto clone = scanDeepClone(base);
        if (clone == nullptr) return QObject::tr("The profile could not be copied for the scan");
        clone->id = kScanSyntheticIdBase;
        const QHash<int, std::shared_ptr<Profile>> overrides{{clone->id, clone}};
        const ScopedProfileOverrides scoped(&overrides);
        SetBuildingTestConfig(true);
        const auto clearTestBuildFlag = qScopeGuard([] { SetBuildingTestConfig(false); });
        bool coreUnreachable = false;
        if (IsValid(clone, &coreUnreachable)) return {};
        if (coreUnreachable) return QObject::tr("The profile could not be checked: core unreachable");
        return QObject::tr("The profile is not valid; the log has the details");
    }

    ScanTestBuild BuildScanTestConfig(const std::shared_ptr<Profile> &base, const QList<ScanTestTarget> &targets)
    {
        const GenerateEndpointScope endpointScope;
        ScanTestBuild out;
        if (auto blocker = scanBaseBlocker(base); !blocker.isEmpty()) {
            out.error = blocker;
            return out;
        }
        const auto *chain = base->Chain();
        std::shared_ptr<Profile> dialedHop;
        QString exitType = base->type;
        if (chain != nullptr) {
            dialedHop = scanChainHop(chain->list.first());
            const auto exitHop = chain->list.size() == 1 ? dialedHop : scanChainHop(chain->list.last());
            exitType = exitHop != nullptr ? exitHop->type : QString();
        }

        QHash<int, std::shared_ptr<Profile>> overrides;
        QHash<int, int> synth2target;
        QList<std::shared_ptr<Profile>> items;
        int nextId = kScanSyntheticIdBase;
        for (int i = 0; i < targets.size(); ++i) {
            const auto &target = targets[i];
            std::shared_ptr<Profile> item;
            if (chain != nullptr) {
                if (auto hop = CloneProfileWithServer(dialedHop, target.address, target.port); hop != nullptr) {
                    item = scanDeepClone(base);
                    if (item != nullptr && item->Chain() != nullptr) {
                        hop->id = nextId--;
                        overrides.insert(hop->id, hop);
                        item->Chain()->list[0] = hop->id;
                    } else {
                        item = nullptr;
                    }
                }
            } else {
                item = CloneProfileWithServer(base, target.address, target.port);
            }
            if (item == nullptr) {
                out.unsupported << i;
                continue;
            }
            item->id = nextId--;
            overrides.insert(item->id, item);
            synth2target.insert(item->id, i);
            items << item;
        }
        if (items.isEmpty()) {
            if (!targets.isEmpty()) out.error = QObject::tr("The profile cannot be pointed at the scanned addresses");
            return out;
        }

        {
            const ScopedProfileOverrides scoped(&overrides);
            out.build = buildTestConfigImpl(items, {.chainPrefix = QStringLiteral("scan"), .validate = false, .groupHops = false});
        }
        if (!out.build->error.isEmpty()) {
            out.error = out.build->error;
            return out;
        }
        for (auto it = out.build->tag2entID.cbegin(); it != out.build->tag2entID.cend(); ++it)
            out.tag2target.insert(it.key(), synth2target.value(it.value(), -1));
        if (isVpnEndpointType(exitType)) out.vpnEndpointTags = out.build->outboundTags;
        return out;
    }

    ScanTestBuild BuildWarpCheckConfig(const std::shared_ptr<Profile> &warp, int serverId)
    {
        const GenerateEndpointScope endpointScope;
        ScanTestBuild out;
        auto hop = scanDeepClone(warp);
        if (hop == nullptr) {
            out.error = QObject::tr("The WARP profile could not be built");
            return out;
        }
        hop->id = kWarpCheckSyntheticIdBase;
        auto item = hop;
        QHash<int, std::shared_ptr<Profile>> overrides{{hop->id, hop}};
        if (serverId >= 0) {
            const auto server = getProfile(serverId);
            if (server == nullptr || server->outbound == nullptr) {
                out.error = QObject::tr("The profile no longer exists");
                return out;
            }
            item = ProfilesRepo::NewProfile("chain");
            if (item == nullptr || item->Chain() == nullptr) {
                out.error = QObject::tr("The WARP profile could not be built");
                return out;
            }
            item->id = kWarpCheckSyntheticIdBase - 1;
            item->gid = server->gid;
            item->Chain()->list = {serverId, hop->id};
            overrides.insert(item->id, item);
        }

        const ScopedProfileOverrides scoped(&overrides);
        if (classifyTestCandidate(item).kind == testCandidate::Skip) {
            out.unsupported << 0;
            return out;
        }
        out.build = buildTestConfigImpl({item}, {.chainPrefix = QStringLiteral("warpcheck"), .validate = false, .groupHops = false});
        out.error = out.build->error;
        for (const auto &tag : out.build->outboundTags) out.tag2target.insert(tag, 0);
        return out;
    }

    ChainStepTestBuild BuildChainStepTestConfig(const QList<int> &hops, int gid)
    {
        const GenerateEndpointScope endpointScope;
        ChainStepTestBuild out;
        if (hops.isEmpty()) {
            out.error = QObject::tr("The chain has no hops");
            return out;
        }
        int front = -1;
        int landing = -1;
        if (const auto group = dataManager->groupsRepo->GetGroup(gid); group != nullptr) {
            front = group->front_proxy_id;
            landing = group->landing_proxy_id;
        }
        QList<int> involved = hops;
        if (front >= 0) involved << front;
        if (landing >= 0) involved << landing;
        for (const int id : involved) {
            const auto hop = getProfile(id);
            if (hop == nullptr || hop->outbound == nullptr) {
                out.error = id == front || id == landing ? QObject::tr("The group's front or landing proxy no longer exists")
                                                         : QObject::tr("A hop of the chain no longer exists");
                return out;
            }
            if (hop->outbound->IsExtraCore() || hop->outbound->IsXrayFullConfig()) {
                out.error = QObject::tr("Chains with an extra-core or Xray full config hop cannot be tested");
                return out;
            }
            if (hop->type == "autoselector") {
                out.error = QObject::tr("Chains with an auto selector cannot be tested hop by hop; test its members instead");
                return out;
            }
        }

        const auto invalid = invalidProfileIDs(QSet<int>(involved.cbegin(), involved.cend()).values());
        if (invalid.contains(front) || invalid.contains(landing)) {
            out.error = QObject::tr("The group's front or landing proxy is not valid; the log has the details");
            return out;
        }
        for (int i = 0; i < hops.size(); ++i) {
            if (invalid.contains(hops[i])) out.invalidHops << i;
        }

        QHash<int, std::shared_ptr<Profile>> overrides;
        QHash<int, ChainStepProbe> synth2probe;
        QHash<int, QString> synthExitType;
        QList<std::shared_ptr<Profile>> items;
        int nextId = kChainStepSyntheticIdBase;
        const auto addProbe = [&](QList<int> list, const ChainStepProbe &probe) {
            const auto exit = getProfile(list.last());
            if (front >= 0) list.prepend(front);
            auto item = ProfilesRepo::NewProfile("chain");
            if (item == nullptr || item->Chain() == nullptr) return;
            item->Chain()->list = list;
            item->gid = gid;
            item->id = nextId--;
            overrides.insert(item->id, item);
            synth2probe.insert(item->id, probe);
            synthExitType.insert(item->id, exit != nullptr ? exit->type : QString());
            items << item;
        };
        bool pathValid = true;
        for (int i = 0; i < hops.size(); ++i) {
            if (out.invalidHops.contains(i)) {
                pathValid = false;
                continue;
            }
            if (i > 0) addProbe({hops[i]}, {i, true});
            if (pathValid) addProbe(hops.mid(0, i + 1), {i, false});
        }
        if (landing >= 0) {
            out.hasLanding = true;
            addProbe({landing}, {static_cast<int>(hops.size()), true});
            if (pathValid) addProbe(QList<int>(hops) << landing, {static_cast<int>(hops.size()), false});
        }
        if (items.isEmpty()) return out;

        {
            const ScopedProfileOverrides scoped(&overrides);
            out.build = buildTestConfigImpl(items, {.chainPrefix = QStringLiteral("step"), .validate = false, .groupHops = false});
        }
        if (!out.build->error.isEmpty()) {
            out.error = out.build->error;
            return out;
        }
        for (auto it = out.build->tag2entID.cbegin(); it != out.build->tag2entID.cend(); ++it) {
            out.tag2probe.insert(it.key(), synth2probe.value(it.value()));
            if (isVpnEndpointType(synthExitType.value(it.value()))) out.vpnEndpointTags << it.key();
        }
        return out;
    }

    void SplitWarpEndpoint(const QString &endpoint, int defaultPort, QString &host, int &port)
    {
        splitWarpEndpoint(endpoint, defaultPort, host, port);
    }

    bool WarpConfigured(const QString &mode)
    {
        const auto &settings = *dataManager->settingsRepo;
        if (mode == "masque") {
            return !settings.warp_masque_private_key.isEmpty() &&
                   !settings.warp_masque_peer_public_key.isEmpty() &&
                   !settings.warp_masque_ep.isEmpty() &&
                   !settings.warp_masque_ifc_addrs.isEmpty();
        }
        return !settings.warp_private_key.isEmpty() &&
               !settings.warp_public_key.isEmpty() &&
               !settings.warp_ep.isEmpty() &&
               !settings.warp_ifc_addrs.isEmpty() &&
               !(mode == "amnezia" && settings.warp_amnezia_packets.isEmpty());
    }

    QString WarpModeInUse()
    {
        const auto &settings = *dataManager->settingsRepo;
        if (settings.warp_profile < 0) return settings.warp_mode;
        const auto profile = dataManager->profilesRepo->GetProfile(settings.warp_profile);
        if (profile == nullptr || !Configs_network::IsWarpProfile(*profile)) return {};
        const auto *wireguard = profile->Wireguard();
        return wireguard == nullptr ? QStringLiteral("masque")
             : wireguard->enable_amnezia ? QStringLiteral("amnezia") : QStringLiteral("wireguard");
    }

    bool WarpReady()
    {
        const auto &settings = *dataManager->settingsRepo;
        return settings.warp_profile >= 0 ? !WarpModeInUse().isEmpty() : WarpConfigured(settings.warp_mode);
    }

    std::shared_ptr<Profile> BuiltinWarpProfile(const QString &mode)
    {
        auto profile = builtinWarpProfile(mode);
        profile->id = -1;
        return profile;
    }
}

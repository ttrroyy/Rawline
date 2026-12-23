#include "include/configs/outbounds/http.h"

#include <QCoreApplication>
#include <QUrlQuery>
#include <include/global/Utils.hpp>

#include "include/configs/ParseDiagnostics.h"
#include "include/configs/common/utils.h"

namespace Configs {
    namespace Checks {
        QString HttpAuth(const QString &username, const QString &password)
        {
            if (password.isEmpty() || !username.isEmpty()) return {};
            return QCoreApplication::translate("Validation", "Enter a user name too; without one the password is not sent.");
        }

        QString HttpVersion(int version, bool disableFallback, bool tls, bool pathOrHost)
        {
            if (version == 3 && !tls) return QCoreApplication::translate("Validation", "HTTP/3 needs TLS.");
            if (version == 2 && disableFallback && !tls) return QCoreApplication::translate("Validation", "HTTP/2 without fallback needs TLS.");
            if (version >= 2 && pathOrHost) return QCoreApplication::translate("Validation", "A path or Host header works only with HTTP/1.1.");
            return {};
        }

        QString Http3Utls(bool utls)
        {
            return utls ? QCoreApplication::translate("Validation", "uTLS is not used with HTTP/3.") : QString();
        }
    }

    namespace {
        const QStringList kHttpVersions = {"0", "1", "2", "3"};
    }

    bool http::HasHostHeader() const
    {
        for (qsizetype i = 0; i + 1 < headers.size(); i += 2) {
            if (headers[i].compare(QLatin1String("host"), Qt::CaseInsensitive) == 0) return true;
        }
        return false;
    }

    bool http::StoresInsecure() const
    {
        return tls->enabled && IsIpAddress(server) && tls->server_name.isEmpty() && tls->certificate.isEmpty() && tls->certificate_path.isEmpty() &&
               tls->certificate_sha256.isEmpty() && tls->certificate_public_key_sha256.isEmpty();
    }

    bool http::ParseFromLink(const QString& link)
    {
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        auto query = QUrlQuery(url.query());
        // A web page is not a proxy: subscriptions (Raw VPN on Linux) also list their site or support links, which
        // turned into HTTP profiles. A proxy link has no page path (its HTTP path goes in ?path=), and names a port,
        // credentials or a profile name.
        if (const auto page = url.path(); !page.isEmpty() && page != "/") return false;
        if (url.port() == -1 && url.userInfo().isEmpty() && url.fragment().isEmpty()) return false;

        outbound::ParseFromLink(link);
        username = url.userName();
        password = url.password();

        // v2rayN base64s "user:pass" into the username; a plain name like "user" is valid base64 too.
        if (password.isEmpty() && !username.isEmpty()) {
            QString decoded = DecodeB64IfValid(username);
            if (decoded.contains(':')) {
                username = SubStrBefore(decoded, ":");
                password = SubStrAfter(decoded, ":");
            }
        }

        // Some providers set only the password (http://:token@host); username must equal it.
        if (username.isEmpty() && !password.isEmpty()) {
            username = password;
        }

        // The same names as in a MASQUE link. A wrong value refuses the link: "HTTP/3 only" must not turn into any version.
        if (query.hasQueryItem("http_version")) {
            const auto value = query.queryItemValue("http_version");
            if (!kHttpVersions.contains(value)) return false;
            version = value.toInt();
        }
        if (query.hasQueryItem("disable_version_fallback")) {
            const auto flag = query.queryItemValue("disable_version_fallback");
            if (flag != "true" && flag != "false" && flag != "1" && flag != "0") return false;
            disable_version_fallback = flag == "true" || flag == "1";
        }
        if (query.hasQueryItem("path")) path = query.queryItemValue("path");
        if (const auto raw = query.queryItemValue("headers"); !raw.isEmpty()) {
            // A comma inside a name or value stays escaped in the PrettyDecoded value, so items decode after the split.
            headers.clear();
            for (const auto& item : raw.split(',')) headers << QUrl::fromPercentEncoding(item.toUtf8());
            if (headers.size() % 2 != 0) {
                ParseDiag::Warn("headers", QCoreApplication::translate("Validation", "The headers must alternate names and values separated by commas, for example User-Agent,curl, so they were ignored."));
                headers.clear();
            }
        }
        if (url.scheme() == "https" || query.queryItemValue("security") == "tls")
        {
            tls->ParseFromLink(link);
            tls->enabled = true; // force enable in case scheme is https and no security queryValue is set
            if (StoresInsecure() && !query.hasQueryItem("allowInsecure") && !query.hasQueryItem("allow_insecure") && !query.hasQueryItem("insecure")) tls->insecure = insecureAssumed = true;
        }
        if (server_port == 0) server_port = tls->enabled ? 443 : 80;
        return true;
    }
    bool http::ParseFromJson(const QJsonObject& object)
    {
        if (object.empty() || object["type"] != "http") return false;
        outbound::ParseFromJson(object);
        if (object.contains("username")) username = object["username"].toString();
        if (object.contains("password")) password = object["password"].toString();
        if (object.contains("path")) path = object["path"].toString();
        if (object.contains("headers") && object["headers"].isObject()) headers = jsonObjectToQStringList(object["headers"].toObject());
        if (object.contains("version")) {
            const auto value = QString::number(object["version"].toInt());
            if (!ParseDiag::Active() || AcceptOptional("version", Validation::OneOf(value, kHttpVersions), value)) version = value.toInt();
        }
        if (object.contains("disable_version_fallback")) disable_version_fallback = object["disable_version_fallback"].toBool();
        if (object.contains("tls")) {
            const auto tlsObject = object["tls"].toObject();
            tls->ParseFromJson(tlsObject);
            if (StoresInsecure() && !tlsObject.contains("insecure")) tls->insecure = insecureAssumed = true;
        }
        return true;
    }
    bool http::ParseFromClash(const clash::Proxies& object)
    {
        if (object.type != "http") return false;
        outbound::ParseFromClash(object);
        username = QString::fromStdString(object.username);
        password = QString::fromStdString(object.password);

        tls->ParseFromClash(object, object.tls);
        return true;
    }
    QString http::ExportToLink()
    {
        QUrl url;
        QUrlQuery query;
        url.setScheme(tls->enabled ? "https" : "http");
        url.setHost(server);
        url.setPort(server_port);
        if (!name.isEmpty()) url.setFragment(name);
        if (!username.isEmpty()) url.setUserName(username);
        if (!password.isEmpty()) url.setPassword(password);
        if (!path.isEmpty()) query.addQueryItem("path", path);
        // Bare commas separate the items, so a comma inside one goes out as %2C.
        if (!headers.empty()) {
            QStringList items;
            for (auto item : headers) items << item.replace('%', "%25").replace(',', "%2C");
            query.addQueryItem("headers", items.join(','));
        }
        if (version != 0) query.addQueryItem("http_version", QString::number(version));
        if (disable_version_fallback) query.addQueryItem("disable_version_fallback", "true");
        mergeUrlQuery(query, tls->ExportToLink());
        if (StoresInsecure() && !tls->insecure) query.addQueryItem("allowInsecure", "false");
        mergeUrlQuery(query, outbound::ExportToLink());
        if (!query.isEmpty()) url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }
    QJsonObject http::ExportToJson()
    {
        QJsonObject object;
        object["type"] = "http";
        mergeJsonObjects(object, outbound::ExportToJson());
        if (!username.isEmpty()) object["username"] = username;
        if (!password.isEmpty()) object["password"] = password;
        if (!path.isEmpty()) object["path"] = path;
        if (auto headerObj = qStringListToJsonObject(headers); !headerObj.isEmpty()) object["headers"] = headerObj;
        if (version != 0) object["version"] = version;
        if (disable_version_fallback) object["disable_version_fallback"] = true;
        if (auto tlsObj = tls->ExportToJson(); !tlsObj.isEmpty()) {
            if (StoresInsecure()) tlsObj["insecure"] = tls->insecure;
            object["tls"] = tlsObj;
        }
        return object;
    }
    BuildResult http::Build()
    {
        QJsonObject object;
        object["type"] = "http";
        const auto base = outbound::Build();
        if (!base.error.isEmpty()) return {{}, base.error};
        mergeJsonObjects(object, base.object);
        if (!username.isEmpty()) object["username"] = username;
        if (!password.isEmpty()) object["password"] = password;
        if (!path.isEmpty()) object["path"] = path;
        if (auto headerObj = qStringListToJsonObject(headers); !headerObj.isEmpty()) object["headers"] = headerObj;
        if (version != 0) object["version"] = version;
        if (disable_version_fallback) object["disable_version_fallback"] = true;
        const auto tlsResult = tls->Build();
        if (!tlsResult.error.isEmpty()) return {{}, tlsResult.error};
        auto tlsObject = tlsResult.object;
        // HTTP/3 dials through qtls, which refuses a uTLS or REALITY config on every connection.
        if (version == 3) {
            tlsObject.remove("utls");
            tlsObject.remove("reality");
        }
        if (!tlsObject.isEmpty()) object["tls"] = tlsObject;
        return {object, ""};
    }

    QString http::DisplayType()
    {
        return tls->enabled ? "HTTPS" : "HTTP";
    }

    void http::Validate(Validation::Issues &issues)
    {
        outbound::Validate(issues);
        if (auto message = Checks::HttpAuth(username, password); !message.isEmpty())
            issues.append({Validation::Severity::Warning, "password", message});
        const auto versionText = QString::number(version);
        if (auto message = Validation::OneOf(versionText, kHttpVersions); !message.isEmpty())
            issues.append({Validation::Severity::Error, "version", message, versionText});
        if (auto message = Checks::HttpVersion(version, disable_version_fallback, tls->enabled, !path.isEmpty() || HasHostHeader()); !message.isEmpty())
            issues.append({Validation::Severity::Error, "version", message, versionText});
        if (auto message = Checks::Http3Utls(version == 3 && tls->utls->enabled && !tls->utls->fingerPrint.isEmpty()); !message.isEmpty())
            issues.append({Validation::Severity::Warning, "tls.utls.fingerprint", message, tls->utls->fingerPrint});
    }
}



#pragma once

#include "include/database/entities/Profile.h"
#include "include/global/Validation.hpp"

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <functional>
#include <memory>
#include <optional>

namespace Subscription {
    QString UnwrapProviderLink(const QString &text);
    // A link that carries its servers in itself (mrttsub://, rawline://add/) can be a subscription's address: an update
    // reads the link again, without the network.
    bool IsInlineSubscription(const QString &url);
    // The mrttsub:// links of a pasted text, with or without words around them; empty when it also holds other links.
    QStringList MrttSubscriptions(const QString &text);
    // The name written in an mrttsub:// link ("MRTT" when it has none), nothing when the link is damaged. Runs the helper.
    std::optional<QString> MrttSubscriptionName(const QString &link);
    // The address as lists show it: an inline link is long and holds passwords, so only its kind.
    QString ShownSubscriptionUrl(const QString &url);
    // Happ's encrypted response: replaces [body] with its text, false when it does not open.
    bool DecryptProviderResponse(QByteArray &body, const QString &tag, const QString &finalUrl, const QString &originalUrl);
    // SlipNet's password-encrypted bundles in text, replaced by what they hold; askPassword gives up with an empty string.
    QString ExpandSlipnetBundles(const QString &text, const std::function<QString()> &askPassword);
    QStringList CsqttSubscriptionLinks(const QByteArray &body);
    // One per parsed item that was refused or carries issues. `source` must never be the raw link (it holds secrets).
    struct ParseReport {
        QString source;
        bool imported = false;
        Validation::Issues issues;
        // About the whole document (no proxies list, broken JSON), not one profile: counted neither as failed nor as warned.
        bool document = false;
    };

    struct ParseSink {
        std::function<void(std::shared_ptr<Configs::Profile>)> profile;
        std::function<void(const ParseReport &)> report;
    };

    // Profiles are handed to the sink in document order; the body is consumed in place.
    void ParseDocument(QByteArray body, const ParseSink &sink);

    void ParseText(const QString &text, const ParseSink &sink);

    // The first "<scheme>://routing/..." line of a subscription body (base64 or plain), or empty.
    QString ShippedRoutingLink(QByteArray body);
}

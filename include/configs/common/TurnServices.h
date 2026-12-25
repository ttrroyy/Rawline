#pragma once
#include <QList>
#include <QString>
#include <QStringList>
#include <QUrl>

// The services a relay profile can take TURN from. The same list, by id, names and domains, is in every Rawline client
// (TurnServices.kt on Android). A service is here only if its TURN was checked with the relays.
namespace Configs::TurnServices {
struct Service {
    QString id;
    QString name;
    QStringList words;
    QStringList domains;
    bool login;
};

inline const QList<Service> &All() {
    static const QList<Service> services = {
        {"teams", "VK Teams", {"vk teams", "vkteams", "teams", QStringLiteral("вк тимс"), QStringLiteral("тимс")}, {"teams.vk.com", "myteam.mail.ru"}, false},
        {"vk", "VK", {"vk", "vkontakte", QStringLiteral("вк"), QStringLiteral("вконтакте")}, {"vk.com", "vk.ru", "vk.me"}, true},
        {"max", "MAX", {"max", QStringLiteral("макс")}, {"max.ru", "oneme.ru"}, true},
    };
    return services;
}

// What is typed is a service's name or a link to it. Nothing typed finds nothing: the list is not shown in advance.
inline QList<Service> Find(const QString &typed) {
    const auto query = typed.simplified().toLower();
    if (query.isEmpty()) return {};
    if (query.contains('.') && !query.contains(' ')) {
        const auto host = QUrl(query.contains("://") ? query : "https://" + query).host();
        QList<Service> best;
        qsizetype length = 0;
        // The closest domain wins: teams.vk.com is not vk.com.
        for (const auto &service : All())
            for (const auto &domain : service.domains)
                if ((host == domain || host.endsWith('.' + domain)) && domain.size() > length) {
                    best = {service};
                    length = domain.size();
                }
        return best;
    }
    QList<Service> found;
    for (const auto &service : All())
        for (const auto &word : service.words)
            if (word.startsWith(query)) { found << service; break; }
    return found;
}
}

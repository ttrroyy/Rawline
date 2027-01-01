#pragma once

#include <QList>
#include <QString>

#include "include/ui/utils/ServiceIcons.h"

class QWidget;

namespace Configs {
    class Profile;
}

// Rich text for a profile's stored service check, colored with the theme's tokens.
namespace ServiceCheckHtml {
    // Each checked service as a logo with its outcome; empty without a check, or when it failed as a whole.
    [[nodiscard]] QList<ServiceIcons::Item> items(const Configs::Profile &profile);

    // Each category's name colored by its services' status, then the exit IP's kind; empty without a service check.
    [[nodiscard]] QString summary(const Configs::Profile &profile);

    // Every service's status, for a tooltip; empty without a service check.
    [[nodiscard]] QString details(const Configs::Profile &profile);
    void showReport(QWidget *parent, const QList<int> &ids, qint64 startedAt);
}

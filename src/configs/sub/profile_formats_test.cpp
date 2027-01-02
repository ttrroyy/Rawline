#include "include/configs/ParseDiagnostics.h"
#include "include/configs/sub/SubscriptionParser.hpp"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/global/Configs.hpp"
#include "include/ui/profile/dialog_edit_profile.h"

#include <QApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMap>
#include <QMessageBox>
#include <QTimer>

namespace {
    QList<std::shared_ptr<Configs::Profile>> parse(const QByteArray &body) {
        QList<std::shared_ptr<Configs::Profile>> profiles;
        Subscription::ParseSink sink;
        sink.profile = [&profiles](auto profile) { profiles.append(profile); };
        Subscription::ParseDocument(body, sink);
        return profiles;
    }

    void leaves(const QString &path, const QJsonValue &value, QMap<QString, QString> &out) {
        if (value.isObject()) {
            const auto object = value.toObject();
            for (auto it = object.begin(); it != object.end(); ++it) leaves(path + "." + it.key(), it.value(), out);
            return;
        }
        auto text = QString::fromUtf8(QJsonDocument(QJsonArray{value}).toJson(QJsonDocument::Compact));
        out[path] = text.mid(1, text.size() - 2);
    }

    QMap<QString, QString> leaves(const QJsonObject &object) {
        QMap<QString, QString> out;
        leaves({}, object, out);
        return out;
    }

    // What `before` holds and `after` lost or changed.
    QStringList lost(const QJsonObject &before, const QJsonObject &after, bool both) {
        const auto a = leaves(before), b = leaves(after);
        QStringList out;
        for (auto it = a.begin(); it != a.end(); ++it)
            // An empty or switched off field may be left out.
            if (b.value(it.key()) != it.value() && !((it.value() == "\"\"" || it.value() == "false") && !b.contains(it.key()))) out << it.key() + "=" + it.value() + " -> " + b.value(it.key());
        if (both) for (auto it = b.begin(); it != b.end(); ++it)
            if (!a.contains(it.key())) out << "+" + it.key() + "=" + it.value();
        return out;
    }
} // namespace

// Every protocol with its fields filled: read, built for the core, saved by the editor untouched, shared and read again.
// RawlineMobile and RawlineIOS run the same file of profiles.
int RunProfileFormatsTest(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) { qCritical() << "profile formats: cannot open" << path; return 1; }
    const auto list = QJsonDocument::fromJson(file.readAll()).array();
    int failures = list.isEmpty() ? 1 : 0;
    QString name;
    const auto fail = [&](const QString &what) { ++failures; qCritical().noquote() << "FORMAT" << name + ":" << what; };
    const int group = Configs::dataManager->groupsRepo->GetAllGroupIds().value(0, -1);
    for (const auto &item : list) {
        const auto entry = item.toObject();
        const auto source = entry["profile"].toObject();
        name = entry["name"].toString();
        const auto text = QJsonDocument(source).toJson(QJsonDocument::Compact);
        const auto read = parse("rawline://add/" + text.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
        if (read.size() != 1) { fail(QString("import gave %1 profiles").arg(read.size())); continue; }
        auto profile = read.first();
        const auto stored = profile->outbound->ExportToJson();
        if (profile->outbound->name != QStringLiteral("Дом 1")) fail("name " + profile->outbound->name);
        for (const auto &line : lost(source, stored, false)) if (!line.startsWith(".tag=")) fail("import " + line); // the name, compared above
        // This check runs without the helpers of the package next to it.
        if (const auto built = profile->outbound->Build(); !built.error.isEmpty() && !built.error.endsWith("has not been prepared")) fail("build " + built.error);

        for (const auto &link : {profile->outbound->ExportToLink(), profile->outbound->ExportJsonLink()}) {
            if (link.isEmpty()) continue;
            const auto kind = link.section("://", 0, 0);
            const auto again = parse(link.toUtf8());
            if (again.size() != 1) { fail("share " + kind + QString(" gave %1 profiles").arg(again.size())); continue; }
            // The VLESS settings of this device decide which core runs a link.
            if (kind == "vless" && again.first()->type == "xrayvless") continue;
            auto sent = stored;
            // A link names the ports to hop over in place of the single one, which is not used then.
            if (sent.contains("server_ports") && kind != "rawline") sent.remove("server_port");
            // MRTT's own link has no place for these two settings of this device.
            if (kind == "mrtt") for (const auto *key : {"custom_turn_ips", "turn_transport"}) sent.remove(key);
            for (const auto &line : lost(sent, again.first()->outbound->ExportToJson(), kind == "rawline")) fail("share " + kind + " " + line);
        }

        if (!Configs::dataManager->profilesRepo->AddProfile(profile, group)) { fail("not stored"); continue; }
        {
            DialogEditProfile editor("", profile->id);
            QString shown;
            QTimer closer;
            // A refusal in a message box would wait for a click.
            QObject::connect(&closer, &QTimer::timeout, [&] {
                if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) { shown = box->text(); box->done(QMessageBox::Cancel); }
            });
            closer.start(50);
            editor.show();
            QApplication::processEvents();
            editor.accept();
            if (editor.result() != QDialog::Accepted) fail("the editor does not save it " + shown);
        }
        const auto saved = Configs::dataManager->profilesRepo->GetProfile(profile->id);
        if (!saved) { fail("lost after saving"); continue; }
        for (const auto &line : lost(stored, saved->outbound->ExportToJson(), true)) if (!line.startsWith("+.turn_source=")) fail("editor " + line); // the editor names the default source
    }
    qInfo() << "profile formats:" << list.size() << "profiles," << failures << "failures";
    return failures == 0 ? 0 : 1;
}

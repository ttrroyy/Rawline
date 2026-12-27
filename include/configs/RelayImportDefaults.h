#pragma once

#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QString>
#include <QStringList>

// The settings a relay profile takes when its link or subscription names none: one set per protocol, chosen in
// «Режимы по умолчанию». They apply only while a document is being imported (ImportScope) and to profiles created by
// hand; a stored profile is never touched, and a subscription update keeps the profile's own choice
// (Subscription::PreserveRelaySettings), so the user's choice in a profile always wins.
namespace Configs::RelayImportDefaults {
    struct Option {
        QJsonValue value;
        QString label;
    };
    struct Field {
        QString key;
        QString title;
        QList<Option> options;
        QJsonValue builtin;
        // Keys that name the same setting: one of them in the source is the source's own choice.
        QStringList aliases;
        QString hint;
    };
    struct Protocol {
        QString kind;
        QString title;
        QList<Field> fields;
    };

    const QList<Protocol> &Protocols();
    const Protocol *Find(const QString &kind);

    // The chosen value, or the built-in one when nothing (valid) is chosen.
    QJsonValue Value(const QString &kind, const QString &key);
    QString Text(const QString &kind, const QString &key);
    bool Flag(const QString &kind, const QString &key);
    // The default sign-in is the first MAX account.
    bool Max(const QString &kind);
    // The same choice in a profile's JSON: its own prefer_max, or the default Apply has filled in.
    bool WantsMax(const QJsonObject &object);
    bool IsBuiltin(const QString &kind, const QString &key);
    // Stores a protocol's whole set at once (one Save); values outside a field's options are dropped.
    void Store(const QString &kind, const QJsonObject &values);
    // A short line of the protocol's current choices, for the list of protocols.
    QString Summary(const QString &kind);

    // Fills what the source leaves out, during an import only.
    QJsonObject Apply(const QString &kind, QJsonObject object);

    bool Importing();
    class ImportScope {
    public:
        ImportScope();
        ~ImportScope();
        ImportScope(const ImportScope &) = delete;
        ImportScope &operator=(const ImportScope &) = delete;
    };
}

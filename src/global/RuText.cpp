#include "include/global/RuText.h"

#include <QCoreApplication>
#include <QFile>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QRegularExpression>
#include <QTranslator>

namespace {
    struct Pattern {
        QRegularExpression expression;
        QString value;
        // Which capture fills each placeholder of the value, in the value's order.
        QList<int> captures;
    };

    bool ruTextEnglish = false;
    QString ruTextLanguage = QStringLiteral("ru");
    QHash<QString, QString> ruTextExact;
    QList<Pattern> ruTextPatterns;

    const QRegularExpression &placeholder() {
        static const QRegularExpression expression(QStringLiteral("%\\d|\\{\\}"));
        return expression;
    }

    bool hasCyrillic(const QString &text) {
        for (const QChar c : text)
            if (c.unicode() >= 0x0400 && c.unicode() <= 0x04FF) return true;
        return false;
    }

    void addPattern(const QString &key, const QString &value) {
        Pattern pattern;
        QStringList names;
        QString source = QStringLiteral("\\A");
        qsizetype at = 0;
        auto it = placeholder().globalMatch(key);
        while (it.hasNext()) {
            const auto match = it.next();
            source += QRegularExpression::escape(key.mid(at, match.capturedStart() - at)) + QStringLiteral("(.*?)");
            names.append(match.captured());
            at = match.capturedEnd();
        }
        source += QRegularExpression::escape(key.mid(at)) + QStringLiteral("\\z");
        int position = 0;
        auto values = placeholder().globalMatch(value);
        while (values.hasNext()) {
            const auto name = values.next().captured();
            pattern.captures.append(name == QStringLiteral("{}") ? ++position : int(names.indexOf(name)) + 1);
        }
        pattern.expression = QRegularExpression(source, QRegularExpression::DotMatchesEverythingOption);
        pattern.value = value;
        ruTextPatterns.append(pattern);
    }

    class RuTextTranslator : public QTranslator {
    public:
        using QTranslator::QTranslator;

        QString translate(const char *, const char *source, const char *, int) const override {
            // Most sources are English: only a source with bytes above ASCII can be in the dictionary.
            for (const char *c = source; c && *c; ++c)
                if (static_cast<unsigned char>(*c) >= 0x80) return ruTextExact.value(QString::fromUtf8(source));
            return {};
        }

        bool isEmpty() const override { return false; }
    };
}

QString RuText(const char *russian) {
    const QString text = QString::fromUtf8(russian);
    return ruTextEnglish ? ruTextExact.value(text, text) : text;
}

QString RuText(const QString &russian) {
    if (!ruTextEnglish || !hasCyrillic(russian)) return russian;
    if (const auto it = ruTextExact.constFind(russian); it != ruTextExact.constEnd()) return *it;
    for (const auto &pattern : ruTextPatterns) {
        const auto match = pattern.expression.match(russian);
        if (!match.hasMatch()) continue;
        QString out;
        qsizetype at = 0, index = 0;
        auto it = placeholder().globalMatch(pattern.value);
        while (it.hasNext()) {
            const auto place = it.next();
            out += pattern.value.mid(at, place.capturedStart() - at) + RuText(match.captured(pattern.captures.value(index++)));
            at = place.capturedEnd();
        }
        return out + pattern.value.mid(at);
    }
    return russian;
}

QString RuTextLanguage() { return ruTextLanguage; }

void InstallRuText(const QString &locale) {
    ruTextEnglish = !locale.startsWith(QStringLiteral("ru")) && !locale.startsWith(QStringLiteral("be"));
    if (!ruTextEnglish || !ruTextExact.isEmpty()) return;
    ruTextLanguage = locale.isEmpty() ? QStringLiteral("en") : locale.section(u'_', 0, 0);
    QFile file(QStringLiteral(":/rutext/ru_en.json"));
    if (!file.open(QIODevice::ReadOnly)) return;
    auto entries = QJsonDocument::fromJson(file.readAll()).object();
    // What the language's own dictionary lacks stays in English.
    if (QFile own(QStringLiteral(":/rutext/ru_%1.json").arg(ruTextLanguage)); own.open(QIODevice::ReadOnly)) {
        const auto lines = QJsonDocument::fromJson(own.readAll()).object();
        for (auto it = lines.begin(); it != lines.end(); ++it) entries.insert(it.key(), it.value());
    }
    for (auto it = entries.begin(); it != entries.end(); ++it) {
        ruTextExact.insert(it.key(), it.value().toString());
        if (it.key().contains(placeholder()) && hasCyrillic(it.key())) addPattern(it.key(), it.value().toString());
    }
    QCoreApplication::installTranslator(new RuTextTranslator(QCoreApplication::instance()));
}

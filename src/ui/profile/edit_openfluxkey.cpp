#include "include/global/RuText.h"
#include "include/ui/profile/edit_openfluxkey.h"
#include "include/configs/outbounds/openfluxkey.h"
#include <QJsonArray>
#include <QRegularExpressionValidator>

namespace {
// openflux-app's transport names, in the bridge's order.
// Built on first use: the interface language is not known at static initialisation.
const QStringList &captions() {
    static const QStringList list{RuText("Яндекс Документы"), RuText("Яндекс Волга"), "MAX", RuText("Яндекс Доски"), "Mail.ru",
                            RuText("МТС Линк"), RuText("Телемост"), "Cups.online", RuText("Авито"),
                            RuText("Яндекс Документы, несколько"), "DION", RuText("Контур.Толк"), RuText("Одноклассники")};
    return list;
}
}

EditOpenFluxKey::EditOpenFluxKey(QWidget *parent) : QWidget(parent) {
    form = new QFormLayout(this);
    transport = new QComboBox(this);
    const auto &names = Configs::openfluxkey::Transports();
    for (int i = 0; i < names.size(); ++i) transport->addItem(captions().value(i, names[i]), names[i]);
    form->addRow(RuText("Транспорт"), transport);
    document = new QLineEdit(this);
    document->setPlaceholderText("https://boards.yandex.ru/whiteboard/?hash=…");
    form->addRow(RuText("Ссылка на документ или доску"), document);
    // Multistream reads its own list: each line one document, in the order the key was issued.
    documents = new QPlainTextEdit(this);
    documents->setPlaceholderText(QStringLiteral("https://disk.yandex.ru/…\nhttps://disk.yandex.ru/…"));
    documents->setTabChangesFocus(true);
    documents->setMaximumHeight(96);
    form->addRow(RuText("Ссылки на документы (по одной в строке, минимум две)"), documents);
    maxUid = new QLineEdit(this);
    maxUid->setValidator(new QRegularExpressionValidator(QRegularExpression("^[0-9]{1,19}$"), maxUid));
    form->addRow(RuText("ID собеседника MAX"), maxUid);
    maxToken = new QLineEdit(this);
    maxToken->setEchoMode(QLineEdit::Password);
    form->addRow(RuText("Токен аккаунта MAX"), maxToken);
    // Each guest is one more participant of the room carrying the tunnel.
    dionGuests = new QComboBox(this);
    for (int i = 1; i <= 4; ++i) dionGuests->addItem(QString::number(i), i);
    form->addRow(RuText("Гостей в комнате DION"), dionGuests);
    okToken = new QLineEdit(this);
    okToken->setEchoMode(QLineEdit::Password);
    form->addRow(RuText("Токен или cookies Одноклассников (необязательно)"), okToken);
    key = new QLineEdit(this);
    form->addRow(RuText("Ключ доступа"), key);
    e2e = new QCheckBox(RuText("Сквозное шифрование ключом"), this);
    form->addRow(e2e);
    e2eNote = new QLabel(this);
    e2eNote->setWordWrap(true);
    form->addRow(e2eNote);
    auto *note = new QLabel(RuText("Профили форка OpenFlux с панелью ключей (ссылки openflux://import). Если Яндекс попросит проверку, она откроется в отдельном окне браузера."), this);
    note->setWordWrap(true);
    form->addRow(note);
    connect(transport, &QComboBox::currentIndexChanged, this, [this] { updateFields(); });
    connect(key, &QLineEdit::textChanged, this, [this] { updateFields(); });
    connect(e2e, &QCheckBox::toggled, this, [this] { updateFields(); });
}

void EditOpenFluxKey::setRowShown(QWidget *field, bool shown) {
    field->setVisible(shown);
    if (auto *label = form->labelForField(field)) label->setVisible(shown);
}

// Only the fields the engine reads for this carrier, and E2E only where it is applied.
void EditOpenFluxKey::updateFields() {
    const auto current = transport->currentData().toString();
    setRowShown(document, current != "max" && current != "yandex_multistream");
    setRowShown(documents, current == "yandex_multistream");
    setRowShown(maxUid, current == "max");
    setRowShown(maxToken, current == "max");
    setRowShown(dionGuests, current == "dion");
    setRowShown(okToken, current == "ok");
    document->setPlaceholderText(current == "dion" ? "https://dion.vc/event/…" : current == "ktalk" ? "https://….ktalk.ru/…"
                                 : current == "ok" ? QStringLiteral("https://ok.ru/…#relay=192.0.2.1:3478") : QStringLiteral("https://boards.yandex.ru/whiteboard/?hash=…"));
    const bool supported = Configs::openfluxkey::E2ESupported(current);
    const bool hasKey = !key->text().trimmed().isEmpty();
    // Without a key, an E2E switch that is on can still be turned off (never on again): protection is not
    // lowered silently, and the form is not left with a locked switch that the check refuses.
    if (!supported) e2e->setChecked(false);
    e2e->setEnabled(supported && (hasKey || e2e->isChecked()));
    e2eNote->setText(!supported ? RuText("Этот транспорт не поддерживает сквозное шифрование.")
                     : !hasKey ? RuText("Сквозное шифрование работает только с ключом доступа.") : QString());
    e2eNote->setVisible(!e2eNote->text().isEmpty());
}

void EditOpenFluxKey::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent = std::move(profile);
    auto *o = dynamic_cast<Configs::openfluxkey *>(ent->outbound.get());
    if (!o) return;
    const auto current = o->data.value("transport").toString("boards");
    transport->setCurrentIndex(qMax(0, transport->findData(current)));
    document->setText(o->data.value("doc_url").toString());
    QStringList list;
    for (const auto &value : o->data.value("doc_urls").toArray()) list << value.toString();
    documents->setPlainText(list.join('\n'));
    const auto uid = o->data.value("max_uid").toInteger();
    maxUid->setText(uid == 0 ? QString() : QString::number(uid));
    maxToken->setText(o->data.value("max_token").toString());
    dionGuests->setCurrentIndex(qBound(0, o->data.value("dion_guests").toInt(1) - 1, 3));
    const auto cookies = o->data.value("ok_cookies").toString();
    okToken->setText(cookies.isEmpty() ? o->data.value("ok_auth_token").toString() : cookies);
    key->setText(o->data.value("key_token").toString());
    e2e->setChecked(o->data.value("e2e_encryption").toBool());
    updateFields();
}

bool EditOpenFluxKey::onEnd() {
    auto *o = dynamic_cast<Configs::openfluxkey *>(ent->outbound.get());
    if (!o) return false;
    // Fields this editor has no control for (from a link) are kept.
    auto updated = o->ExportToJson();
    const auto current = transport->currentData().toString();
    updated["transport"] = current;
    const auto set = [&updated](const char *name, const QString &value) {
        if (value.isEmpty()) updated.remove(name); else updated[name] = value;
    };
    set("doc_url", document->text().trimmed());
    QJsonArray list;
    for (const auto &line : documents->toPlainText().split('\n')) if (!line.trimmed().isEmpty()) list.append(line.trimmed());
    if (list.isEmpty()) updated.remove("doc_urls"); else updated["doc_urls"] = list;
    const auto uid = maxUid->text().trimmed();
    if (uid.isEmpty()) updated.remove("max_uid"); else updated["max_uid"] = static_cast<qint64>(uid.toLongLong());
    set("max_token", maxToken->text().trimmed());
    if (dionGuests->currentData().toInt() > 1 || updated.contains("dion_guests")) updated["dion_guests"] = dionGuests->currentData().toInt();
    // The helper tells cookies from a token by itself; a pair that came by a link and was not touched stays.
    const auto ok = okToken->text().trimmed();
    if (const auto cookies = updated["ok_cookies"].toString(); cookies.isEmpty() || cookies != ok) {
        updated.remove("ok_cookies");
        set("ok_auth_token", ok);
    }
    set("key_token", key->text().trimmed());
    if (e2e->isChecked()) updated["e2e_encryption"] = true; else updated.remove("e2e_encryption");
    Configs::openfluxkey check;
    if (!check.ParseFromJson(updated)) {
        MessageBoxWarning("OpenFlux Key", check.Validate().isEmpty() ? RuText("Проверьте параметры профиля") : check.Validate());
        return false;
    }
    return o->ParseFromJson(updated);
}

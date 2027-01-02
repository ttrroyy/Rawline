#include "include/ui/profile/edit_dpi.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QCompleter>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QStandardItemModel>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>

#include "include/api/RPC.h"
#include "include/configs/outbounds/dpi.h"
#include "include/configs/sub/warp.h"
#include "include/database/ProfilesRepo.h"
#include "include/global/Configs.hpp"
#include "include/global/RuText.h"
#include "include/global/Utils.hpp"
#include "include/ui/utils/Disclosure.hpp"

namespace {
    constexpr int kEditDpiId = Qt::UserRole;
    constexpr int kEditDpiText = Qt::UserRole + 1;
    constexpr auto kEditDpiTrick = "--lua-desync=";

    bool editDpiIsZapret(const QString &engine) { return engine == QLatin1String(Configs::dpiBypass::kZapret); }

    QStringList editDpiList(const QString &text) {
        return text.toLower().split(QRegularExpression(QStringLiteral("[\\s,;]+")), Qt::SkipEmptyParts);
    }

    // A choice of its own takes the place of the text; one of a list goes in or out of it.
    QComboBox *editDpiChoice(const QJsonArray &values, const QString &kind, QWidget *parent) {
        auto *box = new QComboBox(parent);
        box->setEditable(true);
        box->setInsertPolicy(QComboBox::NoInsert);
        box->setCompleter(nullptr);
        box->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        box->setMinimumContentsLength(18);
        for (const auto &item : values) {
            const auto value = item.toObject();
            const auto id = value["id"].toString(), title = value["title"].toString();
            box->addItem(title.isEmpty() ? id : QStringLiteral("%1 – %2").arg(id, title), id);
        }
        box->setCurrentIndex(-1);
        const bool several = kind == QLatin1String("list") || kind == QLatin1String("places");
        auto *typed = new QString;
        QObject::connect(box, &QObject::destroyed, [typed] { delete typed; });
        QObject::connect(box, &QComboBox::editTextChanged, box, [box, typed](const QString &text) {
            if (box->findText(text) < 0) *typed = text;
        });
        QObject::connect(box, &QComboBox::activated, box, [box, typed, several](int index) {
            const auto id = box->itemData(index).toString();
            auto list = typed->split(u',', Qt::SkipEmptyParts);
            if (several) {
                if (!list.removeAll(id)) list << id;
            } else list = {id};
            box->setCurrentIndex(-1);
            box->setEditText(list.join(u','));
        });
        return box;
    }
}

namespace DpiUi {
    void Ask(QWidget *owner, QJsonObject question, int timeoutMs, std::function<void(const QJsonObject &)> done) {
        question["lang"] = RuTextLanguage();
        // The sources are blocked in some networks where a server of the user still opens them.
        if (const auto op = question["op"].toString(); op == QLatin1String("update") || op == QLatin1String("install"))
            question["proxy"] = Configs_network::RunningInboundProxy();
        runOnNewThread([owner = QPointer<QWidget>(owner), question = std::move(question), timeoutMs, done = std::move(done)] {
            const auto answer = API::defaultClient->Dpi(question, timeoutMs);
            runOnUiThread([owner, answer, done] { if (owner != nullptr) done(answer); });
        });
    }

    QList<Site> Sites() {
        return {
            {QStringLiteral("YouTube"), QStringLiteral("https://www.youtube.com/generate_204")},
            {QStringLiteral("Discord"), QStringLiteral("https://discord.com/robots.txt")},
            {QStringLiteral("Instagram"), QStringLiteral("https://www.instagram.com/robots.txt")},
            {QStringLiteral("Facebook"), QStringLiteral("https://www.facebook.com/robots.txt")},
            {QStringLiteral("X"), QStringLiteral("https://x.com/robots.txt")},
        };
    }

    Site TelegramSite() { return {QStringLiteral("Telegram"), QStringLiteral("http://check.telegram.invalid/")}; }

    Site SiteOf(const QString &text) {
        const auto typed = text.trimmed();
        for (const auto &site : Sites()) if (site.title.compare(typed, Qt::CaseInsensitive) == 0) return site;
        const QUrl url(typed.contains(QStringLiteral("://")) ? typed : QStringLiteral("https://") + typed);
        if (!url.isValid() || url.host().isEmpty()) return {};
        return {url.host(), url.toString(QUrl::FullyEncoded)};
    }

    QLabel *Hint(const QString &text, QWidget *parent) {
        auto *label = new QLabel(text, parent);
        label->setWordWrap(true);
        label->setTextFormat(Qt::PlainText);
        label->setProperty("newRole", QStringLiteral("muted"));
        return label;
    }

    std::function<bool()> RequestRights;

    void EnsureEngine(QWidget *owner, const QJsonObject &catalog, bool again, std::function<void(const QJsonObject &)> done) {
        // One try a run is enough: where an antivirus removes the files, downloading them over and over helps nobody.
        static bool tried = false;
        const auto tool = catalog["tool"].toObject();
        if (!tool["supported"].toBool() || tool["installed"].toBool() || tried && !again) {
            done(catalog);
            return;
        }
        tried = true;
        Ask(owner, {{"op", "install"}}, 360000, [catalog, done = std::move(done)](const QJsonObject &answer) {
            auto now = answer.contains(QStringLiteral("tool")) ? answer : catalog;
            if (const auto error = answer["error"].toString(); !error.isEmpty()) {
                MW_show_log(QStringLiteral("[DPI] ") + error);
                auto tool = now["tool"].toObject();
                tool["reason"] = error;
                now["tool"] = tool;
            }
            done(now);
        });
    }

    QString EngineState(const QJsonObject &catalog) {
        const auto tool = catalog["tool"].toObject();
        if (tool.isEmpty()) return {};
        if (!tool["supported"].toBool()) return RuText("В этой системе zapret2 работает во встроенном режиме: часть приёмов выполняется приблизительно.");
        if (!tool["installed"].toBool())
            return RuText("Сейчас встроенный режим: движка zapret2 нет (%1). Если его удалил антивирус, разрешать ли эти файлы, решаете вы.")
                .arg(tool["reason"].toString());
        if (!tool["rights"].toBool()) return RuText("Сейчас встроенный режим: движку zapret2 нужны права администратора.");
        return RuText("Движок zapret2 %1 готов: всё работает точно как в zapret2.").arg(tool["version"].toString());
    }

    bool LooksLikeStrategy(const QString &text) {
        static const QRegularExpression sign(QStringLiteral("--lua-desync=|--dpi-desync=|\\b(?:winws2?|nfqws2?|ciadpi|byedpi)(?:\\.exe)?\\b[^\\n]*\\s-"), QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression byedpi(QStringLiteral("^(?:-{1,2}[A-Za-z][\\w-]*(?:[= ]?[^\\s-][^\\s]*)?\\s*)+$"));
        const auto trimmed = text.trimmed();
        return trimmed.contains(sign) || !trimmed.contains(u'\n') && trimmed.startsWith(u'-') && trimmed.contains(byedpi);
    }

    std::shared_ptr<Configs::Profile> FromText(const QString &text, const QString &name, QString &error) {
        const auto answer = API::defaultClient->Dpi({{"op", "parse"}, {"strategy", text}, {"lang", RuTextLanguage()}}, 15000);
        error = answer["error"].toString();
        if (!error.isEmpty()) return nullptr;
        auto profile = Configs::ProfilesRepo::NewProfile(QStringLiteral("dpi"));
        auto *o = profile != nullptr ? dynamic_cast<Configs::dpiBypass *>(profile->outbound.get()) : nullptr;
        if (o == nullptr) return nullptr;
        o->engine = answer["engine"].toString();
        o->strategy = answer["strategy"].toString();
        o->name = name.isEmpty() ? answer["name"].toString() : name;
        return profile;
    }
}

// ---------------------------------------------------------------- text

DpiStrategyEdit::DpiStrategyEdit(QWidget *parent) : QPlainTextEdit(parent) {
    setObjectName(QStringLiteral("dpiStrategy"));
    setMinimumHeight(110);
    setTabChangesFocus(true);
    setToolTip(RuText("Подсказки появляются при вводе. Вызвать их самому: Ctrl+Пробел."));
    model = new QStandardItemModel(this);
    model->setColumnCount(2);
    completer = new QCompleter(model, this);
    completer->setWidget(this);
    completer->setCompletionMode(QCompleter::UnfilteredPopupCompletion);
    auto *popup = new QTreeView;
    popup->setRootIsDecorated(false);
    popup->setHeaderHidden(true);
    popup->setUniformRowHeights(true);
    popup->setSelectionBehavior(QAbstractItemView::SelectRows);
    completer->setPopup(popup);
    completer->setCompletionColumn(0);
    connect(completer, qOverload<const QString &>(&QCompleter::activated), this, &DpiStrategyEdit::insert);
}

void DpiStrategyEdit::insert(const QString &word) {
    auto cursor = textCursor();
    cursor.setPosition(from);
    cursor.setPosition(to, QTextCursor::KeepAnchor);
    cursor.insertText(word);
    setTextCursor(cursor);
    // A parameter with a value has more to offer.
    if (word.endsWith(u'=')) suggest();
}

void DpiStrategyEdit::suggest() {
    const int number = ++request;
    DpiUi::Ask(this, {{"op", "complete"}, {"engine", engine}, {"strategy", toPlainText()}, {"cursor", textCursor().position()}}, 5000,
               [this, number](const QJsonObject &answer) {
        if (number != request || !hasFocus()) return;
        const auto found = answer["complete"].toObject();
        model->removeRows(0, model->rowCount());
        for (const auto &entry : found["items"].toArray()) {
            const auto item = entry.toObject();
            auto *id = new QStandardItem(item["id"].toString());
            auto *title = new QStandardItem(item["title"].toString());
            const auto about = item["detail"].toString();
            id->setToolTip(about);
            title->setToolTip(about);
            model->appendRow({id, title});
        }
        from = found["from"].toInt();
        to = found["to"].toInt();
        auto *popup = qobject_cast<QTreeView *>(completer->popup());
        if (model->rowCount() == 0) {
            popup->hide();
            return;
        }
        for (const int column : {0, 1}) popup->resizeColumnToContents(column);
        auto place = cursorRect();
        place.setWidth(qMin(viewport()->width(), popup->columnWidth(0) + popup->columnWidth(1) + popup->verticalScrollBar()->sizeHint().width() + 8));
        completer->complete(place);
        popup->setCurrentIndex(completer->completionModel()->index(0, 0));
    });
}

void DpiStrategyEdit::keyPressEvent(QKeyEvent *event) {
    if (completer->popup()->isVisible()) {
        switch (event->key()) {
            case Qt::Key_Enter:
            case Qt::Key_Return:
            case Qt::Key_Escape:
            case Qt::Key_Tab:
            case Qt::Key_Backtab:
                event->ignore();
                return;
            default:
                break;
        }
    }
    if (event->key() == Qt::Key_Space && event->modifiers().testFlag(Qt::ControlModifier)) {
        suggest();
        return;
    }
    QPlainTextEdit::keyPressEvent(event);
    if (event->modifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier)) return;
    const bool typed = !event->text().isEmpty() && event->text().at(0).isPrint();
    if (typed || event->key() == Qt::Key_Backspace) suggest();
    else if (!event->text().isEmpty()) completer->popup()->hide();
}

void DpiStrategyEdit::focusOutEvent(QFocusEvent *event) {
    if (event->reason() != Qt::PopupFocusReason) ++request;
    QPlainTextEdit::focusOutEvent(event);
}

// ---------------------------------------------------------------- fields

DpiFields::DpiFields(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
}

void DpiFields::build(const QJsonArray &parameters, const QHash<QString, QString> &values) {
    delete content;
    fields.clear();
    content = new QWidget(this);
    layout()->addWidget(content);
    auto *column = new QVBoxLayout(content);
    column->setContentsMargins(0, 0, 0, 0);
    auto *form = new QFormLayout;
    column->addLayout(form);
    auto *toggle = new QToolButton(content);
    toggle->setText(RuText("Дополнительно"));
    auto *body = new QWidget(content);
    auto *extra = new QFormLayout(body);
    extra->setContentsMargins(0, 0, 0, 0);
    bool open = false;
    for (const auto &entry : parameters) {
        const auto parameter = entry.toObject();
        const auto id = parameter["id"].toString(), kind = parameter["kind"].toString(), title = parameter["title"].toString();
        const bool more = parameter["more"].toBool(), given = values.contains(id);
        open = open || more && given;
        auto *owner = more ? body : content;
        auto *to = more ? extra : form;
        QWidget *widget;
        if (kind == QLatin1String("flag")) {
            auto *box = new QCheckBox(title, owner);
            box->setChecked(given);
            to->addRow(box);
            widget = box;
        } else {
            const auto example = parameter["example"].toString();
            const auto placeholder = example.isEmpty() ? QString() : RuText("например, %1").arg(example);
            if (const auto choices = parameter["values"].toArray(); !choices.isEmpty()) {
                auto *box = editDpiChoice(choices, kind, owner);
                box->lineEdit()->setPlaceholderText(placeholder);
                box->setEditText(values.value(id));
                widget = box;
            } else {
                auto *line = new QLineEdit(values.value(id), owner);
                line->setPlaceholderText(placeholder);
                widget = line;
            }
            to->addRow(title, widget);
        }
        widget->setToolTip(id);
        fields << Field{id, widget};
    }
    column->addWidget(toggle);
    column->addWidget(body);
    Disclosure::Setup(toggle, body, [this] { emit resized(); });
    toggle->setVisible(extra->rowCount() > 0);
    if (open) toggle->setChecked(true);
}

QList<QPair<QString, QString>> DpiFields::values() const {
    QList<QPair<QString, QString>> out;
    for (const auto &field : fields) {
        if (const auto *box = qobject_cast<QCheckBox *>(field.widget)) {
            if (box->isChecked()) out.append({field.id, {}});
            continue;
        }
        const auto *choice = qobject_cast<QComboBox *>(field.widget);
        const auto text = (choice != nullptr ? choice->currentText() : static_cast<QLineEdit *>(field.widget)->text()).trimmed();
        if (!text.isEmpty()) out.append({field.id, text});
    }
    return out;
}

DpiTrickDialog::DpiTrickDialog(const QString &engine_, const QJsonArray &tricks, const QString &text, QWidget *parent)
    : QDialog(parent), engine(engine_) {
    setObjectName(QStringLiteral("dpiTrick"));
    QHash<QString, QString> values;
    if (editDpiIsZapret(engine)) {
        const auto parts = text.split(u':');
        name = parts.first();
        for (const auto &part : parts.mid(1)) values.insert(part.section(u'=', 0, 0), part.section(u'=', 1));
    } else {
        name = text.left(2);
        values.insert(QStringLiteral("value"), text.mid(2).trimmed());
    }
    QJsonObject trick;
    for (const auto &entry : tricks) if (entry.toObject()["id"].toString() == name) trick = entry.toObject();
    setWindowTitle(trick.isEmpty() ? name : trick["title"].toString());
    setMinimumWidth(460);
    const auto parameters = trick["params"].toArray();
    if (editDpiIsZapret(engine)) {
        QSet<QString> described;
        for (const auto &entry : parameters) described.insert(entry.toObject()["id"].toString());
        for (const auto &part : text.split(u':').mid(1)) if (!described.contains(part.section(u'=', 0, 0))) unknown << part;
    }

    auto *layout = new QVBoxLayout(this);
    if (const auto about = trick["about"].toString(); !about.isEmpty()) layout->addWidget(DpiUi::Hint(about, this));
    auto *scroll = new QScrollArea(this);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidgetResizable(true);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    fields = new DpiFields(scroll);
    fields->build(parameters, values);
    scroll->setWidget(fields);
    layout->addWidget(scroll, 1);
    if (parameters.isEmpty()) layout->addWidget(DpiUi::Hint(RuText("У этого приёма нет настроек."), this));
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    const auto fit = [this, scroll] {
        scroll->setMinimumHeight(qMin(fields->sizeHint().height(), 380));
        QTimer::singleShot(0, this, [this] { adjustSize(); });
    };
    connect(fields, &DpiFields::resized, this, fit);
    fit();
}

QString DpiTrickDialog::text() const {
    const auto values = fields->values();
    if (!editDpiIsZapret(engine)) {
        const auto value = values.isEmpty() ? QString() : values.first().second;
        return value.contains(u' ') ? QStringLiteral("%1 \"%2\"").arg(name, value) : name + value;
    }
    QStringList parts{name};
    for (const auto &[id, value] : values) parts << (value.isEmpty() ? id : id + u'=' + value);
    return (parts + unknown).join(u':');
}

// ---------------------------------------------------------------- profile

EditDpi::EditDpi(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);

    auto *form = new QFormLayout;
    engineBox = new QComboBox(this);
    engineBox->setObjectName(QStringLiteral("dpiEngine"));
    engineBox->addItem(QStringLiteral("zapret2"), QString::fromLatin1(Configs::dpiBypass::kZapret));
    engineBox->addItem(QStringLiteral("ByeDPI"), QString::fromLatin1(Configs::dpiBypass::kByeDPI));
    engineBox->addItem(RuText("Telegram через WebSocket"), QString::fromLatin1(Configs::dpiBypass::kTelegram));
    form->addRow(RuText("Способ"), engineBox);
    engineHint = DpiUi::Hint({}, this);
    form->addRow(QString(), engineHint);
    driverRow = new QWidget(this);
    auto *driverLayout = new QHBoxLayout(driverRow);
    driverLayout->setContentsMargins(0, 0, 0, 0);
    driverBox = new QComboBox(driverRow);
    driverBox->setObjectName(QStringLiteral("dpiDriver"));
    driverBox->addItem(RuText("Автоматически (рекомендуется)"), true);
    driverBox->addItem(RuText("Только встроенный, без прав администратора"), false);
    driverLayout->addWidget(driverBox, 1);
    driverBox->setToolTip(RuText("Автоматически: работает сам zapret2, а если его не удалось запустить – встроенный режим Rawline."));
    installButton = new QPushButton(RuText("Скачать снова"), driverRow);
    driverLayout->addWidget(installButton);
    rightsButton = new QPushButton(RuText("Дать права"), driverRow);
    driverLayout->addWidget(rightsButton);
    form->addRow(RuText("Режим"), driverRow);
    driverHint = DpiUi::Hint({}, this);
    form->addRow(QString(), driverHint);
    presetLabel = new QLabel(RuText("Стратегия"), this);
    presetBox = new QComboBox(this);
    presetBox->setObjectName(QStringLiteral("dpiPreset"));
    presetBox->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    presetBox->setMinimumContentsLength(28);
    form->addRow(presetLabel, presetBox);
    layout->addLayout(form);

    strategyPart = new QWidget(this);
    auto *strategyLayout = new QVBoxLayout(strategyPart);
    strategyLayout->setContentsMargins(0, 0, 0, 0);
    auto *buttons = new QHBoxLayout;
    addPart = new QPushButton(RuText("Добавить часть"), strategyPart);
    addPart->setObjectName(QStringLiteral("dpiAddPart"));
    addPart->setToolTip(RuText("Часть отвечает за один вид соединений: сайты, YouTube, голос Discord, игры."));
    addPart->setMenu(new QMenu(addPart));
    addTrickButton = new QPushButton(RuText("Добавить приём"), strategyPart);
    addTrickButton->setObjectName(QStringLiteral("dpiAddTrick"));
    addTrickButton->setToolTip(RuText("Приём меняет то, как уходят пакеты выбранной части."));
    addTrickButton->setMenu(new QMenu(addTrickButton));
    editButton = new QPushButton(RuText("Изменить"), strategyPart);
    removeButton = new QPushButton(RuText("Удалить"), strategyPart);
    for (auto *button : {addPart, addTrickButton, editButton, removeButton}) buttons->addWidget(button);
    buttons->addStretch();
    tree = new QTreeWidget(strategyPart);
    tree->setObjectName(QStringLiteral("dpiParts"));
    tree->setColumnCount(2);
    tree->setHeaderLabels({RuText("Часть стратегии"), RuText("Подробности")});
    tree->setMinimumHeight(190);
    tree->setAllColumnsShowFocus(true);
    tree->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    tree->header()->setStretchLastSection(true);
    tree->setToolTip(RuText("Снимите галочку, чтобы выключить часть или приём. Двойной щелчок открывает настройки."));
    strategyLayout->addWidget(tree, 1);
    empty = new QLabel(RuText("Стратегия пока пустая. Нажмите «Добавить часть» и выберите, что нужно открыть: сайты, YouTube, голос Discord или игры. "
                              "Каждая часть сразу готова к работе."), strategyPart);
    empty->setWordWrap(true);
    strategyLayout->addWidget(empty);
    strategyLayout->addLayout(buttons);
    status = new QLabel(strategyPart);
    status->setWordWrap(true);
    status->setTextFormat(Qt::PlainText);
    status->setTextInteractionFlags(Qt::TextSelectableByMouse);
    strategyLayout->addWidget(status);

    textToggle = new QToolButton(strategyPart);
    textToggle->setObjectName(QStringLiteral("dpiTextToggle"));
    textToggle->setText(RuText("Текст стратегии: вставить, скопировать, написать"));
    textBody = new QWidget(strategyPart);
    auto *textLayout = new QVBoxLayout(textBody);
    textLayout->setContentsMargins(0, 0, 0, 0);
    text = new DpiStrategyEdit(textBody);
    textLayout->addWidget(text);
    auto *textButtons = new QHBoxLayout;
    auto *pasteButton = new QPushButton(RuText("Вставить"), textBody);
    auto *fileButton = new QPushButton(RuText("Из файла"), textBody);
    auto *copyButton = new QPushButton(RuText("Скопировать"), textBody);
    pasteButton->setToolTip(RuText("Подойдёт строка ByeDPI, параметры zapret2 или весь текст файла .bat."));
    for (auto *button : {pasteButton, fileButton, copyButton}) textButtons->addWidget(button);
    textButtons->addStretch();
    textLayout->addLayout(textButtons);
    strategyLayout->addWidget(textToggle);
    strategyLayout->addWidget(textBody);

    moreToggle = new QToolButton(strategyPart);
    moreToggle->setObjectName(QStringLiteral("dpiMoreToggle"));
    moreToggle->setText(RuText("Для каких сайтов и игр"));
    moreBody = new QWidget(strategyPart);
    moreForm = new QFormLayout(moreBody);
    moreForm->setContentsMargins(0, 0, 0, 0);
    ipset = new QComboBox(moreBody);
    ipset->addItem(RuText("Только из списков стратегии"), QString());
    ipset->addItem(RuText("И для известных заблокированных адресов"), QStringLiteral("loaded"));
    ipset->addItem(RuText("Для всех сайтов"), QStringLiteral("any"));
    ipset->setToolTip(RuText("Если какой-то сайт перестал открываться, выберите первый пункт или добавьте сайт в исключения."));
    moreForm->addRow(RuText("Работает"), ipset);
    hosts = new QLineEdit(moreBody);
    hosts->setPlaceholderText(RuText("например, %1").arg(QStringLiteral("example.com, example.org")));
    moreForm->addRow(RuText("Добавить сайты"), hosts);
    excludeHosts = new QLineEdit(moreBody);
    moreForm->addRow(RuText("Не трогать сайты"), excludeHosts);
    games = new QCheckBox(RuText("Применять и к играм (порты 1024–65535)"), moreBody);
    moreForm->addRow(games);
    youtube = new QComboBox(moreBody);
    youtube->addItem(RuText("Обычный"), QString());
    youtube->addItem(RuText("Через WebSocket: ложный пакет"), QStringLiteral("ws-fake"));
    youtube->addItem(RuText("Через WebSocket: другой порядок"), QStringLiteral("ws-disorder"));
    youtube->addItem(RuText("Через WebSocket: другой порядок, 2"), QStringLiteral("ws-disorder2"));
    youtube->setToolTip(RuText("Попробуйте другие варианты, если сам YouTube открывается, а видео не идёт."));
    moreForm->addRow(RuText("Видео YouTube"), youtube);
    fakeSni = new QLineEdit(moreBody);
    fakeSni->setPlaceholderText(QStringLiteral("www.google.com"));
    fakeSni->setToolTip(RuText("Это имя увидит фильтр вместо настоящего. Должно быть именем сайта, который у вас открывается."));
    moreForm->addRow(RuText("Имя в ложных пакетах"), fakeSni);
    strategyLayout->addWidget(moreToggle);
    strategyLayout->addWidget(moreBody);
    layout->addWidget(strategyPart, 1);

    telegramPart = new QWidget(this);
    auto *telegramForm = new QFormLayout(telegramPart);
    telegramForm->setContentsMargins(0, 0, 0, 0);
    cloudflare = new QCheckBox(RuText("Если Telegram не отвечает, идти через Cloudflare"), telegramPart);
    telegramForm->addRow(cloudflare);
    cloudflareDomains = new QLineEdit(telegramPart);
    cloudflareDomains->setPlaceholderText(RuText("Пусто – готовый список"));
    telegramForm->addRow(RuText("Свои домены Cloudflare"), cloudflareDomains);
    layout->addWidget(telegramPart);

    auto *checkRow = new QHBoxLayout;
    site = new QComboBox(this);
    site->setEditable(true);
    site->setInsertPolicy(QComboBox::NoInsert);
    site->setToolTip(RuText("Можно вписать свой сайт."));
    for (const auto &item : DpiUi::Sites()) site->addItem(item.title);
    checkButton = new QPushButton(RuText("Проверить"), this);
    checkButton->setObjectName(QStringLiteral("dpiCheck"));
    checkButton->setToolTip(RuText("Открывает сайт с этими настройками, ничего не сохраняя."));
    checkResult = new QLabel(this);
    checkResult->setWordWrap(true);
    checkResult->setTextFormat(Qt::PlainText);
    checkRow->addWidget(site);
    checkRow->addWidget(checkButton);
    checkRow->addWidget(checkResult, 1);
    layout->addLayout(checkRow);

    const auto relayout = [this] { if (editor_state_changed) editor_state_changed(); };
    Disclosure::Setup(textToggle, textBody, relayout);
    Disclosure::Setup(moreToggle, moreBody, relayout);

    connect(engineBox, &QComboBox::activated, this, [this, relayout] {
        preset.clear();
        disabled.clear();
        {
            const QSignalBlocker quiet(text);
            text->clear();
        }
        setEngine(engineNow());
        // A beginner starts from something that works.
        for (const auto &entry : catalog["presets"].toArray()) {
            if (entry.toObject()["engine"].toString() != engineNow()) continue;
            preset = entry.toObject()["id"].toString();
            break;
        }
        fillPresets();
        describe();
        installEngine(false);
        relayout();
    });
    connect(driverBox, &QComboBox::activated, this, [this] { installEngine(false); describe(); });
    connect(installButton, &QPushButton::clicked, this, [this] { installEngine(true); });
    connect(rightsButton, &QPushButton::clicked, this, [this] {
        if (!DpiUi::RequestRights) return;
        DpiUi::RequestRights();
        // The core starts anew with them; ask it when it is back.
        QTimer::singleShot(3000, this, [this] {
            DpiUi::Ask(this, {{"op", "catalog"}}, 15000, [this](const QJsonObject &answer) {
                if (answer.contains(QStringLiteral("tool"))) catalog = answer;
                updateState();
            });
        });
    });
    connect(presetBox, &QComboBox::activated, this, [this] {
        const auto chosen = presetBox->currentData().toString();
        if (chosen == preset) return;
        // The own strategy begins with what was on the screen: it is easier to change than to write.
        preset = chosen;
        disabled.clear();
        if (!preset.isEmpty()) describe();
        else updateState();
    });
    auto *typing = new QTimer(this);
    typing->setSingleShot(true);
    typing->setInterval(400);
    connect(typing, &QTimer::timeout, this, &EditDpi::describe);
    connect(text, &QPlainTextEdit::textChanged, this, [this, typing] {
        if (loading) return;
        preset.clear();
        fillPresets();
        pending = true;
        typing->start();
    });
    connect(tree, &QTreeWidget::itemSelectionChanged, this, &EditDpi::updateState);
    connect(tree, &QTreeWidget::itemDoubleClicked, this, [this] { editSelected(); });
    connect(tree, &QTreeWidget::itemChanged, this, [this](const QTreeWidgetItem *item, int column) {
        if (loading || column != 0) return;
        const auto id = item->data(0, kEditDpiId).toString();
        disabled.removeAll(id);
        if (item->checkState(0) != Qt::Checked) disabled << id;
    });
    connect(editButton, &QPushButton::clicked, this, &EditDpi::editSelected);
    connect(removeButton, &QPushButton::clicked, this, &EditDpi::removeSelected);
    connect(addTrickButton->menu(), &QMenu::aboutToShow, this, &EditDpi::fillMenus);
    connect(pasteButton, &QPushButton::clicked, this, [this] { paste(QApplication::clipboard()->text()); });
    connect(fileButton, &QPushButton::clicked, this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, RuText("Стратегия из файла"), {}, QStringLiteral("*.bat *.cmd *.txt *.conf *.sh;;*"));
        if (path.isEmpty()) return;
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly) || file.size() > 1024 * 1024) {
            MessageBoxWarning(RuText("Стратегия из файла"), RuText("Не удалось прочитать файл."));
            return;
        }
        paste(QString::fromUtf8(file.readAll()));
    });
    connect(copyButton, &QPushButton::clicked, this, [this] { QApplication::clipboard()->setText(text->toPlainText()); });
    connect(checkButton, &QPushButton::clicked, this, &EditDpi::check);
    connect(this, &QObject::destroyed, [this] { if (!checkSession.isEmpty()) Configs_network::CancelWarpCheck(checkSession); });
    for (auto *button : findChildren<QPushButton *>()) button->setAutoDefault(false);
}

QString EditDpi::engineNow() const { return engineBox->currentData().toString(); }

void EditDpi::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent = std::move(profile);
    const auto *o = dynamic_cast<Configs::dpiBypass *>(ent->outbound.get());
    if (o == nullptr) return;
    const bool fresh = ent->id < 0 && o->preset.isEmpty() && o->strategy.isEmpty();
    preset = o->preset;
    disabled = o->disabled;
    engineBox->setCurrentIndex(qMax(0, engineBox->findData(o->engine)));
    loading = true;
    text->setPlainText(o->strategy);
    loading = false;
    driverBox->setCurrentIndex(driverBox->findData(o->driver));
    ipset->setCurrentIndex(qMax(0, ipset->findData(o->ipset == QLatin1String("none") ? QString() : o->ipset)));
    youtube->setCurrentIndex(qMax(0, youtube->findData(o->youtube)));
    games->setChecked(o->gameFilter);
    hosts->setText(o->hosts.join(QStringLiteral(", ")));
    excludeHosts->setText(o->excludeHosts.join(QStringLiteral(", ")));
    fakeSni->setText(o->fakeSni);
    cloudflare->setChecked(o->cloudflare);
    cloudflareDomains->setText(o->cloudflareDomains.join(QStringLiteral(", ")));
    setEngine(engineNow());
    DpiUi::Ask(this, {{"op", "catalog"}}, 15000, [this, fresh](const QJsonObject &answer) {
        catalog = answer;
        if (fresh && preset.isEmpty() && text->toPlainText().trimmed().isEmpty() && engineNow() != QLatin1String(Configs::dpiBypass::kTelegram)) {
            for (const auto &entry : catalog["presets"].toArray()) {
                if (entry.toObject()["engine"].toString() != engineNow()) continue;
                preset = entry.toObject()["id"].toString();
                break;
            }
        }
        fillPresets();
        if (const auto error = answer["error"].toString(); !error.isEmpty()) problem = error;
        describe();
        installEngine(false);
    });
}

void EditDpi::setEngine(const QString &engine) {
    const bool telegram = engine == QLatin1String(Configs::dpiBypass::kTelegram), zapret = editDpiIsZapret(engine);
    engineHint->setText(telegram ? RuText("Только для Telegram: его соединения уходят как обычный сайт. Звонки идут напрямую.")
                        : zapret ? RuText("Меняет сами пакеты, в том числе QUIC, голос и игры. Самый сильный способ.")
                                 : RuText("Меняет только соединения самого Rawline. Права администратора не нужны."));
    strategyPart->setVisible(!telegram);
    presetLabel->setVisible(!telegram);
    presetBox->setVisible(!telegram);
    telegramPart->setVisible(telegram);
    site->setVisible(!telegram);
    auto *form = moreForm;
    for (QWidget *field : {static_cast<QWidget *>(ipset), static_cast<QWidget *>(hosts), static_cast<QWidget *>(excludeHosts), static_cast<QWidget *>(youtube)}) {
        field->setVisible(zapret);
        if (auto *label = form->labelForField(field)) label->setVisible(zapret);
    }
    games->setVisible(zapret);
    moreToggle->setText(zapret ? RuText("Для каких сайтов и игр") : RuText("Дополнительно"));
    text->engine = engine;
    checkResult->clear();
    if (!telegram && guideEngine != engine) {
        guideEngine = engine;
        guide = {};
        DpiUi::Ask(this, {{"op", "guide"}, {"engine", engine}}, 15000, [this, engine](const QJsonObject &answer) {
            if (guideEngine != engine) return;
            guide = answer["guide"].toObject();
            auto *menu = addPart->menu();
            menu->clear();
            menu->setToolTipsVisible(true);
            for (const auto &entry : guide["parts"].toArray()) {
                const auto part = entry.toObject();
                auto *action = menu->addAction(part["title"].toString());
                action->setToolTip(part["detail"].toString());
                connect(action, &QAction::triggered, this, [this, added = part["id"].toString()] { change({{"action", "add"}, {"text", added}}); });
            }
            updateState();
        });
    }
    updateState();
}

void EditDpi::fillPresets() {
    const QSignalBlocker quiet(presetBox);
    presetBox->clear();
    presetBox->addItem(RuText("Своя стратегия"), QString());
    for (const auto &entry : catalog["presets"].toArray()) {
        const auto item = entry.toObject();
        if (item["engine"].toString() != engineNow() || !item["error"].toString().isEmpty()) continue;
        presetBox->addItem(item["name"].toString(), item["id"].toString());
    }
    // A preset of another version of the sources works by its saved text.
    if (!preset.isEmpty() && presetBox->findData(preset) < 0) presetBox->addItem(Configs::dpiBypass::PresetTitle(preset), preset);
    presetBox->setCurrentIndex(qMax(0, presetBox->findData(preset)));
}

void EditDpi::describe() {
    if (engineNow() == QLatin1String(Configs::dpiBypass::kTelegram)) return;
    pending = true;
    const int number = ++request;
    if (preset.isEmpty() && text->toPlainText().trimmed().isEmpty()) {
        showStrategy({});
        return;
    }
    DpiUi::Ask(this, {{"op", "describe"}, {"engine", engineNow()}, {"preset", preset}, {"strategy", text->toPlainText()}, {"driver", driverBox->currentData().toBool()}},
               15000, [this, number](const QJsonObject &answer) { if (number == request) showStrategy(answer); });
}

void EditDpi::showStrategy(const QJsonObject &answer) {
    pending = false;
    problem = answer["error"].toString();
    if (problem.isEmpty()) {
        loading = true;
        const auto selected = tree->currentItem() != nullptr ? tree->currentItem()->data(0, kEditDpiId).toString() : QString();
        if (!preset.isEmpty() || !text->hasFocus()) text->setPlainText(answer["strategy"].toString());
        tree->clear();
        QStringList known;
        QTreeWidgetItem *current = nullptr;
        const auto add = [&](auto *parent, const QJsonObject &from) {
            auto *item = new QTreeWidgetItem(parent, {from["title"].toString(), from["detail"].toString()});
            const auto id = from["id"].toString();
            item->setData(0, kEditDpiId, id);
            item->setData(0, kEditDpiText, from["detail"].toString());
            item->setToolTip(1, from["detail"].toString());
            item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
            item->setCheckState(0, disabled.contains(id) ? Qt::Unchecked : Qt::Checked);
            known << id;
            if (id == selected) current = item;
            return item;
        };
        for (const auto &entry : answer["blocks"].toArray()) {
            const auto block = entry.toObject();
            auto *item = add(tree, block);
            item->setData(1, kEditDpiId, block["fields"].toObject());
            for (const auto &trick : block["items"].toArray()) add(item, trick.toObject());
        }
        tree->expandAll();
        if (current != nullptr) tree->setCurrentItem(current);
        disabled.removeIf([&known](const QString &id) { return !known.contains(id); });
        loading = false;
    }
    QStringList lines;
    if (!problem.isEmpty()) lines << problem;
    QStringList missing;
    for (const auto &warning : answer["warnings"].toArray()) missing << warning.toString();
    if (!missing.isEmpty()) lines << RuText("Во встроенном режиме не сработает: %1").arg(missing.join(QStringLiteral("; ")));
    QStringList rough;
    for (const auto &trick : answer["rough"].toArray()) rough << trick.toString();
    if (!rough.isEmpty()) lines << RuText("Во встроенном режиме сработает приблизительно, без параметров в скобках: %1").arg(rough.join(QStringLiteral("; ")));
    status->setText(lines.join(u'\n'));
    status->setVisible(!lines.isEmpty());
    updateState();
    if (editor_state_changed) editor_state_changed();
}

void EditDpi::change(const QJsonObject &what) {
    const int number = ++request;
    DpiUi::Ask(this, {{"op", "change"}, {"engine", engineNow()}, {"preset", preset}, {"strategy", text->toPlainText()},
                      {"driver", driverBox->currentData().toBool()}, {"change", what}}, 15000, [this, number](const QJsonObject &answer) {
        if (number != request) return;
        if (const auto error = answer["error"].toString(); !error.isEmpty()) {
            MessageBoxWarning(RuText("Стратегия"), error);
            return;
        }
        preset.clear();
        fillPresets();
        loading = true;
        text->setPlainText(answer["strategy"].toString());
        loading = false;
        showStrategy(answer);
    });
}

QString EditDpi::partOf(const QTreeWidgetItem *item) const {
    if (item == nullptr) item = tree->topLevelItem(tree->topLevelItemCount() - 1);
    if (item == nullptr) return {};
    if (item->parent() != nullptr) item = item->parent();
    return item->data(0, kEditDpiId).toString();
}

void EditDpi::fillMenus() {
    auto *menu = addTrickButton->menu();
    menu->clear();
    menu->setToolTipsVisible(true);
    const auto *item = tree->currentItem() != nullptr ? tree->currentItem() : tree->topLevelItem(tree->topLevelItemCount() - 1);
    if (item != nullptr && item->parent() != nullptr) item = item->parent();
    const auto filters = item != nullptr ? item->data(1, kEditDpiId).toJsonObject() : QJsonObject();
    const bool udp = filters.contains(QStringLiteral("filter-udp")), tcp = filters.contains(QStringLiteral("filter-tcp"));
    QMenu *more = nullptr;
    for (const auto &entry : guide["tricks"].toArray()) {
        const auto trick = entry.toObject();
        // Only what can work on the traffic of this part.
        if (udp && !tcp && !trick["udp"].toBool() || tcp && !udp && !trick["tcp"].toBool()) continue;
        if (trick["more"].toBool() && more == nullptr) {
            more = new QMenu(RuText("Для опытных"), menu);
            more->setToolTipsVisible(true);
        }
        auto example = trick["example"].toString();
        if (udp && !tcp && trick.contains(QStringLiteral("example_udp"))) example = trick["example_udp"].toString();
        auto *action = (trick["more"].toBool() ? more : menu)->addAction(trick["title"].toString());
        action->setToolTip(trick["about"].toString());
        connect(action, &QAction::triggered, this, [this, example] { addTrick(example); });
    }
    if (more != nullptr) menu->addMenu(more);
}

void EditDpi::addTrick(const QString &trick) {
    change({{"action", "add"}, {"id", partOf(tree->currentItem())}, {"text", editDpiIsZapret(engineNow()) ? kEditDpiTrick + trick : trick}});
}

void EditDpi::editSelected() {
    const auto *item = tree->currentItem();
    if (item == nullptr) return;
    const auto id = item->data(0, kEditDpiId).toString();
    const bool zapret = editDpiIsZapret(engineNow());
    if (item->parent() != nullptr) {
        DpiTrickDialog dialog(engineNow(), guide["tricks"].toArray(), item->data(0, kEditDpiText).toString(), this);
        if (dialog.exec() == QDialog::Accepted) change({{"action", "replace"}, {"id", id}, {"text", zapret ? kEditDpiTrick + dialog.text() : dialog.text()}});
        return;
    }
    if (!zapret) return;
    QDialog dialog(this);
    dialog.setObjectName(QStringLiteral("dpiPart"));
    dialog.setWindowTitle(RuText("Часть стратегии"));
    dialog.setMinimumWidth(460);
    auto *layout = new QVBoxLayout(&dialog);
    layout->addWidget(DpiUi::Hint(RuText("Здесь выбирается, к каким соединениям относятся приёмы этой части. Пустое поле – без ограничения."), &dialog));
    auto *fields = new DpiFields(&dialog);
    QHash<QString, QString> values;
    const auto now = item->data(1, kEditDpiId).toJsonObject();
    for (auto it = now.begin(); it != now.end(); ++it) values.insert(it.key(), it.value().toString());
    const auto parameters = guide["fields"].toArray();
    fields->build(parameters, values);
    layout->addWidget(fields);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted) return;
    QJsonObject filled;
    for (const auto &entry : parameters) filled[entry.toObject()["id"].toString()] = QString();
    for (const auto &[name, value] : fields->values()) filled[name] = value;
    change({{"action", "part"}, {"id", id}, {"fields", filled}});
}

void EditDpi::removeSelected() {
    if (const auto *item = tree->currentItem()) change({{"action", "remove"}, {"id", item->data(0, kEditDpiId).toString()}});
}

void EditDpi::paste(const QString &pasted) {
    if (pasted.trimmed().isEmpty()) return;
    DpiUi::Ask(this, {{"op", "parse"}, {"strategy", pasted}}, 15000, [this](const QJsonObject &answer) {
        if (const auto error = answer["error"].toString(); !error.isEmpty()) {
            MessageBoxWarning(RuText("Стратегия"), error);
            return;
        }
        // The text itself says whose strategy it is.
        engineBox->setCurrentIndex(qMax(0, engineBox->findData(answer["engine"].toString())));
        setEngine(engineNow());
        preset.clear();
        disabled.clear();
        fillPresets();
        loading = true;
        text->setPlainText(answer["strategy"].toString());
        loading = false;
        describe();
    });
}

void EditDpi::saveTo(const std::shared_ptr<Configs::Profile> &profile) const {
    auto *o = dynamic_cast<Configs::dpiBypass *>(profile->outbound.get());
    if (o == nullptr) return;
    o->engine = engineNow();
    const bool telegram = o->engine == QLatin1String(Configs::dpiBypass::kTelegram), zapret = editDpiIsZapret(o->engine);
    o->preset = telegram ? QString() : preset;
    o->strategy = telegram ? QString() : text->toPlainText().trimmed();
    o->disabled = telegram ? QStringList() : disabled;
    o->fakeSni = telegram ? QString() : fakeSni->text().trimmed().toLower();
    o->driver = zapret && driverBox->currentData().toBool();
    o->gameFilter = zapret && games->isChecked();
    o->ipset = zapret ? ipset->currentData().toString() : QString();
    o->youtube = zapret ? youtube->currentData().toString() : QString();
    o->hosts = zapret ? editDpiList(hosts->text()) : QStringList();
    o->excludeHosts = zapret ? editDpiList(excludeHosts->text()) : QStringList();
    o->cloudflare = cloudflare->isChecked();
    o->cloudflareDomains = telegram ? editDpiList(cloudflareDomains->text()) : QStringList();
}

bool EditDpi::onEnd() {
    const auto refuse = [this](const QString &why) {
        MessageBoxWarning(RuText("Обход DPI"), why);
        return false;
    };
    if (engineNow() != QLatin1String(Configs::dpiBypass::kTelegram)) {
        if (preset.isEmpty() && text->toPlainText().trimmed().isEmpty()) return refuse(RuText("Выберите готовую стратегию или добавьте хотя бы одну часть."));
        if (pending) {
            // Typed just now: the answer about it has not come yet.
            const auto answer = API::defaultClient->Dpi({{"op", "describe"}, {"engine", engineNow()}, {"preset", preset}, {"strategy", text->toPlainText()},
                                                         {"lang", RuTextLanguage()}}, 5000);
            problem = answer["error"].toString();
        }
        if (!problem.isEmpty()) return refuse(problem);
    }
    saveTo(ent);
    Validation::Issues issues;
    ent->outbound->Validate(issues);
    for (const auto &issue : issues) if (issue.severity == Validation::Severity::Error) return refuse(issue.message);
    return true;
}

void EditDpi::updateState() {
    const bool zapret = editDpiIsZapret(engineNow());
    const auto tool = catalog["tool"].toObject();
    const bool driver = driverBox->currentData().toBool(), offered = zapret && tool["supported"].toBool();
    driverRow->setVisible(offered);
    installButton->setVisible(offered && driver && !installing && !tool["installed"].toBool());
    rightsButton->setVisible(offered && driver && tool["installed"].toBool() && !tool["rights"].toBool() && DpiUi::RequestRights != nullptr);
    const auto state = installing ? RuText("Скачиваю движок zapret2 со страницы автора…")
                       : offered && !driver ? RuText("Часть приёмов выполняется приблизительно или пропускается.") : DpiUi::EngineState(catalog);
    driverHint->setVisible(zapret && !state.isEmpty());
    driverHint->setText(state);
    if (auto *form = qobject_cast<QFormLayout *>(static_cast<QVBoxLayout *>(layout())->itemAt(0)->layout()))
        if (auto *label = form->labelForField(driverRow)) label->setVisible(offered);
    const bool any = tree->topLevelItemCount() > 0;
    tree->setVisible(any);
    empty->setVisible(!any && problem.isEmpty());
    const auto *item = tree->currentItem();
    addPart->setEnabled(!guide.isEmpty());
    addTrickButton->setEnabled(!guide.isEmpty());
    editButton->setEnabled(item != nullptr && !guide.isEmpty() && (zapret || item->parent() != nullptr));
    removeButton->setEnabled(item != nullptr);
}

void EditDpi::installEngine(bool again) {
    if (installing || !editDpiIsZapret(engineNow()) || !driverBox->currentData().toBool()) {
        updateState();
        return;
    }
    installing = true;
    updateState();
    DpiUi::EnsureEngine(this, catalog, again, [this](const QJsonObject &answer) {
        installing = false;
        catalog = answer;
        updateState();
    });
}

void EditDpi::check() {
    const bool telegram = engineNow() == QLatin1String(Configs::dpiBypass::kTelegram);
    const auto target = telegram ? DpiUi::TelegramSite() : DpiUi::SiteOf(site->currentText());
    if (target.url.isEmpty()) {
        checkResult->setText(RuText("Это не сайт."));
        return;
    }
    auto trial = Configs::ProfilesRepo::NewProfile(QStringLiteral("dpi"));
    if (trial == nullptr) return;
    saveTo(trial);
    trial->outbound->name = QStringLiteral("check");
    checkButton->setEnabled(false);
    checkResult->setText(RuText("Проверяю…"));
    checkSession = Configs_network::NewWarpCheckSession();
    runOnNewThread([self = QPointer<EditDpi>(this), trial, target, session = checkSession] {
        const auto check = Configs_network::CheckWarp(trial, -1, session, target.url);
        if (!check.error.isEmpty()) MW_show_log(QStringLiteral("[DPI] %1: %2").arg(target.title, check.error));
        runOnUiThread([self, check, target] {
            if (self == nullptr) return;
            self->checkSession.clear();
            self->checkButton->setEnabled(true);
            self->checkResult->setText(check.connected() ? RuText("%1 открывается, %2 мс").arg(target.title).arg(check.latencyMs)
                                                         : RuText("%1 не открывается").arg(target.title));
            self->checkResult->setToolTip(check.error);
        });
    });
}

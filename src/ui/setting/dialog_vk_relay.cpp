#include "include/global/RuText.h"
#include <QCryptographicHash>
#include <QScopeGuard>
#include "include/ui/setting/dialog_vk_relay.h"
#include "include/configs/outbounds/qwdtt.h"
#include "include/configs/outbounds/csqtt.h"
#include "include/configs/outbounds/wdttplus.h"
#include "include/database/ProfilesRepo.h"
#include "include/configs/outbounds/freeturn.h"
#include "include/configs/outbounds/mrtt.h"
#include "include/configs/RelayImportDefaults.h"
#include "include/global/Configs.hpp"
#include "include/global/Utils.hpp"
#include "include/ui/profile/edit_qwdtt.h"
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/utils/ShareBlocks.h"
#include "include/ui/setting/dialog_servers.h"
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDesktopServices>
#include <QElapsedTimer>
#include <QDialogButtonBox>
#include <QDir>
#include "include/ui/utils/NativeFileDialog.h"
#include <QFileInfo>
#include <QFontDatabase>
#include <QTabBar>
#include <QToolButton>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QMouseEvent>
#include <QMutex>
#include <QGroupBox>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QMap>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QStackedWidget>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QScrollArea>
#include <QSet>
#include <QSpinBox>
#include <QStandardItemModel>
#include <QTabWidget>
#include <QThread>
#include <QTimer>
#include <QAbstractButton>
#include <QPainter>
#include <QShowEvent>
#include <QHideEvent>
#include <QUuid>
#include <QVBoxLayout>

namespace {
// Like the original app, a deployment's qWDTT link names no tunnel mode: the client's
// default (WG) applies. Links stored by earlier versions said RAW; they read the same now.
QString kindTitle(const QString &kind) {
    if (kind == "olcrtc") return QStringLiteral("olcRTC");
    return kind == "qwdtt" ? QStringLiteral("qWDTT") : kind == "csqtt" ? QStringLiteral("CSQTT") : kind == "mrtt" ? QStringLiteral("MRTT") : kind == "freeturn" ? QStringLiteral("FreeTurn") : QStringLiteral("TARVIS (WDTT Plus)");
}
QString normalizedRelayLink(QString link, const QJsonObject &server) {
    if (server["kind"] == "mrtt") return Configs::mrtt::WithPeerPort(link, server["peerPort"].toString().toInt());
    if (link.startsWith("csqtt://connect?", Qt::CaseInsensitive)) {
        Configs::csqtt profile;
        if (profile.ParseFromLink(link)) {
            // What the installer sets up (v2.5.0-legacy); its own link does not say so.
            if (profile.version.isEmpty()) profile.version = "2.5.0";
            const auto encrypted = profile.ExportToLink();
            if (!encrypted.isEmpty()) return encrypted;
        }
        return link;
    }
    if (!link.startsWith("qwdtt://config", Qt::CaseInsensitive)) return link;
    static const QRegularExpression mode(R"(([?&])mode=[^&#]*&?)");
    static const QRegularExpression dangling(R"([?&](#|$))");
    link.replace(mode, "\\1");
    link.replace(dangling, "\\1");
    return link;
}
}

RelayTask::RelayTask(QObject *parent) : QObject(parent) {
    connect(&process, &QProcess::started, this, [this] { process.write(requestBytes); });
    connect(&process, &QProcess::readyReadStandardOutput, this, [this] {
        pending += process.readAllStandardOutput();
        while (pending.contains('\n')) {
            const int end = pending.indexOf('\n');
            const auto line = pending.left(end);
            pending.remove(0, end + 1);
            const auto event = QJsonDocument::fromJson(line).object();
            if (event["type"] == "vk-confirm") {
                approve(QMessageBox::question(qobject_cast<QWidget *>(this->parent()), RuText("Подтверждение VK"),
                                               RuText(event["text"].toString()), QMessageBox::Yes | QMessageBox::No,
                                               QMessageBox::No) == QMessageBox::Yes);
                continue;
            }
            if (event["type"] == "error")
                failed = true;
            if (!event.isEmpty() && handler)
                handler(event);
        }
    });
    connect(&process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        failed = true;
        if (handler)
            handler({{"type", "error"}, {"text", RuText("Не удалось запустить помощник VK-релея")}});
        if (error == QProcess::FailedToStart) {
            queue.clear();
            if (handler)
                handler({{"type", "finished"}});
        }
    });
    connect(&process, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
        finishing = true;
        if (!failed && (code != 0 || status != QProcess::NormalExit) && handler)
            handler({{"type", "error"}, {"text", RuText("Операция прервана")}});
        if (handler)
            handler({{"type", "finished"}});
        finishing = false;
        if (!queue.isEmpty()) {
            const auto next = queue.dequeue();
            QTimer::singleShot(0, this, [this, next] { start(next.first, next.second); });
        }
    });
}
void RelayTask::start(const QJsonObject &request, Handler callback) {
    if (running() || finishing) {
        queue.enqueue({request, std::move(callback)});
        return;
    }
    handler = std::move(callback);
    ++generation;
    pending.clear();
    failed = false;
    process.setProgram(Configs::FindCoreRealPath());
    process.setArguments({"--relay"});
    requestBytes = QJsonDocument(request).toJson(QJsonDocument::Compact) + '\n';
    process.start();
}
void RelayTask::approve(bool accepted) { process.write(accepted ? "approve\n" : "reject\n"); }
void RelayTask::send(const QByteArray &line) { if (running()) process.write(line + '\n'); }
void RelayTask::cancel() {
    queue.clear();
    if (running()) {
        process.write("cancel\n");
        const auto cancelledGeneration = generation;
        QTimer::singleShot(6000, &process, [this, cancelledGeneration] {
            if (generation == cancelledGeneration && running())
                process.kill();
        });
    }
}
RelayTask::~RelayTask() {
    process.disconnect(this);
    if (running()) {
        process.write("cancel\n");
        if (!process.waitForFinished(1500)) {
            process.kill();
            process.waitForFinished(1000);
        }
    }
}
bool RelayTask::running() const { return process.state() != QProcess::NotRunning; }
static QJsonValue relayAccountValue(const QString &operation, int count, QString *error, const QString &account = {}) {
    QProcess process;
    process.start(Configs::FindCoreRealPath(), {"--relay"});
    if (!process.waitForStarted(5000)) {
        *error = RuText("Не удалось запустить помощник VK-релея");
        return {};
    }
    process.write(
        QJsonDocument(QJsonObject{{"operation", operation}, {"count", count}, {"account", account}}).toJson(QJsonDocument::Compact) + '\n');
    QJsonValue result;
    QByteArray pending;
    QElapsedTimer elapsed;
    elapsed.start();
    while (true) {
        process.waitForReadyRead(100);
        pending += process.readAllStandardOutput();
        while (pending.contains('\n')) {
            const auto end = pending.indexOf('\n');
            const auto event = QJsonDocument::fromJson(pending.left(end)).object();
            pending.remove(0, end + 1);
            if (event["type"] == "vk-confirm") {
                bool accepted = false;
                const auto confirm = [&] {
                    accepted = QMessageBox::question(GetMessageBoxParent(), RuText("Подтверждение VK"),
                                                      RuText(event["text"].toString()), QMessageBox::Yes | QMessageBox::No,
                                                      QMessageBox::No) == QMessageBox::Yes;
                };
                auto *app = QCoreApplication::instance();
                if (app && app->thread() == QThread::currentThread())
                    confirm();
                else if (app)
                    QMetaObject::invokeMethod(app, confirm, Qt::BlockingQueuedConnection);
                process.write(accepted ? "approve\n" : "reject\n");
                // The browser OAuth flow has its own five-minute timeout.
                elapsed.restart();
            }
            if (event["type"] == "result") {
                result = event["value"];
            }
            if (event["type"] == "error")
                *error = RuText(event["text"].toString());
        }
        if (process.state() == QProcess::NotRunning)
            break;
        if (elapsed.elapsed() > 360000) {
            process.kill();
            process.waitForFinished(5000);
            *error = RuText("VK: превышено время ожидания");
            return {};
        }
    }
    if ((result.isNull() || result.isUndefined()) && error->isEmpty())
        *error = RuText("VK не вернул хеши");
    return result;
}
// MaxTransportRiskDialog of the original app.
bool ConfirmMaxRisk(QWidget *parent) {
    auto *settings = Configs::dataManager->settingsRepo.get();
    if (settings->mrtt_max_risk_acknowledged) return true;
    QDialog dialog(parent);
    dialog.setWindowTitle(RuText("Внимание!"));
    dialog.setMinimumWidth(460);
    auto *layout = new QVBoxLayout(&dialog);
    auto *never = new QCheckBox(RuText("Больше не предупреждать"), &dialog);
    layout->addWidget(never);
    for (const auto &paragraph : {RuText("Транспорт MAX работает через ваш личный аккаунт MAX: туннель создаёт звонок в группе и держит его открытым, используя неофициальные методы веб-клиента."),
                                  RuText("Такое использование нарушает правила сервиса и заметно повышает риск ограничения или блокировки аккаунта MAX, вплоть до потери привязанного номера. Оценить вероятность бана заранее невозможно."),
                                  RuText("Используйте отдельный, второстепенный аккаунт и не привязывайте основной. Продолжая, вы принимаете эти риски на себя.")}) {
        auto *text = new QLabel(paragraph, &dialog);
        text->setWordWrap(true);
        layout->addWidget(text);
    }
    auto *cancel = new QPushButton(RuText("Отмена"), &dialog);
    auto *accept = new QPushButton(&dialog);
    layout->addWidget(cancel);
    layout->addWidget(accept);
    QObject::connect(cancel, &QPushButton::clicked, &dialog, &QDialog::reject);
    QObject::connect(accept, &QPushButton::clicked, &dialog, &QDialog::accept);
    auto left = std::make_shared<int>(5);
    const auto show = [accept, left] {
        accept->setEnabled(*left <= 0);
        accept->setText(*left > 0 ? RuText("Всё равно продолжить (%1)").arg(*left) : RuText("Всё равно продолжить"));
    };
    show();
    auto *timer = new QTimer(&dialog);
    QObject::connect(timer, &QTimer::timeout, &dialog, [left, show, timer] { --*left; show(); if (*left <= 0) timer->stop(); });
    timer->start(1000);
    if (dialog.exec() != QDialog::Accepted) return false;
    if (never->isChecked()) { settings->mrtt_max_risk_acknowledged = true; settings->Save(); }
    return true;
}
QJsonObject RelayMaxAccount(QString *error) {
    return relayAccountValue("max-token", 0, error).toObject();
}
QStringList RelayAccountHashes(int count, QString *error) {
    const auto value = relayAccountValue("vk-hashes", count, error);
    const auto hashes = value.isObject() ? value.toObject()["hashes"].toArray() : value.toArray();
    QStringList result;
    for (const auto &hash : hashes) result << hash.toString();
    if (error->isEmpty() && (result.size() != count || QSet<QString>(result.begin(), result.end()).size() != count))
        *error = RuText("VK не вернул необходимые хеши звонков");
    return result;
}
// Which created hashes a server's profiles use, kept outside the profiles so they stay out of exports and share links.
static QString relayHashKey(const QString &type, const QString &server, int port) { return QString("%1|%2:%3").arg(type, server.trimmed()).arg(port); }
static QStringList relayCreatedHashes(QString *error) {
    QStringList created;
    for (const auto &hash : relayAccountValue("vk-info", 0, error).toObject()["hashes"].toArray()) created << hash.toString();
    return created;
}
static QStringList relaySelected(const QString &key, const QStringList &created) {
    QStringList selected;
    const auto all = QJsonDocument::fromJson(Configs::dataManager->settingsRepo->vk_hash_selection.toUtf8()).object();
    for (const auto &hash : all[key].toArray()) if (created.contains(hash.toString())) selected << hash.toString();
    return selected;
}
QStringList RelayAutoHashes(const QString &type, const QString &server, int port, int count, QString *error) {
    QString ignored;
    const auto selected = relaySelected(relayHashKey(type, server, port), relayCreatedHashes(&ignored));
    return selected.isEmpty() ? RelayAccountHashes(count, error) : selected;
}
void RelayPickHashes(QWidget *parent, const QString &type, const QString &server, int port, int limit) {
    if (server.trimmed().isEmpty()) {
        QMessageBox::information(parent, RuText("Хеши профиля"), RuText("Сначала сохраните профиль с адресом сервера: выбор хешей привязан к серверу."));
        return;
    }
    QString error;
    const auto created = relayCreatedHashes(&error);
    if (!error.isEmpty()) { QMessageBox::warning(parent, RuText("Хеши профиля"), error); return; }
    if (created.isEmpty()) {
        QMessageBox::information(parent, RuText("Хеши профиля"), RuText("Созданных хешей пока нет. Создайте их в окне «Лаборатория аккаунтов», кнопка #."));
        return;
    }
    const auto key = relayHashKey(type, server, port);
    const auto current = relaySelected(key, created);
    QDialog dialog(parent);
    dialog.setWindowTitle(RuText("Хеши профиля"));
    auto *layout = new QVBoxLayout(&dialog);
    auto *hint = new QLabel(RuText("Отметьте до %1 хешей для этого сервера. Если ничего не отмечено, берутся первые созданные, а недостающие создаются при подключении.").arg(limit));
    hint->setWordWrap(true);
    layout->addWidget(hint);
    auto *list = new QListWidget(&dialog);
    list->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    for (const auto &hash : created) {
        auto *item = new QListWidgetItem(hash, list);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(current.contains(hash) ? Qt::Checked : Qt::Unchecked);
    }
    layout->addWidget(list);
    auto *count = new QLabel(&dialog);
    layout->addWidget(count);
    const auto checkedHashes = [list] {
        QStringList hashes;
        for (int i = 0; i < list->count(); ++i) if (list->item(i)->checkState() == Qt::Checked) hashes << list->item(i)->text();
        return hashes;
    };
    const auto refreshCount = [=] { count->setText(RuText("Выбрано: %1 из %2").arg(checkedHashes().size()).arg(limit)); };
    refreshCount();
    QObject::connect(list, &QListWidget::itemChanged, &dialog, [=](QListWidgetItem *item) {
        if (item->checkState() == Qt::Checked && checkedHashes().size() > limit) item->setCheckState(Qt::Unchecked);
        refreshCount();
    });
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.resize(560, 420);
    if (dialog.exec() != QDialog::Accepted) return;
    auto all = QJsonDocument::fromJson(Configs::dataManager->settingsRepo->vk_hash_selection.toUtf8()).object();
    all[key] = QJsonArray::fromStringList(checkedHashes());
    Configs::dataManager->settingsRepo->vk_hash_selection = QString::fromUtf8(QJsonDocument(all).toJson(QJsonDocument::Compact));
    Configs::dataManager->settingsRepo->Save();
}
extern thread_local int relayImportFixture;
// The last account list read, without any secret: windows open with it at once and read the store again behind it.
static QMutex relayAccountsLock;
static QJsonObject relayAccountsSeen;
static void relayRememberAccounts(const QJsonObject &value) {
    const QMutexLocker lock(&relayAccountsLock);
    relayAccountsSeen = value;
}
static QJsonObject relaySeenAccounts() {
    const QMutexLocker lock(&relayAccountsLock);
    return relayAccountsSeen;
}
QJsonArray RelayAccounts(QString *error) {
    if (relayImportFixture == 1) return {};
    if (relayImportFixture == 2)
        return QJsonArray{QJsonObject{{"id", "fixture"}, {"provider", "vk"}, {"linked", true}}};
    QString failure;
    const auto value = relayAccountValue("accounts-list", 0, &failure).toObject();
    if (failure.isEmpty()) relayRememberAccounts(value);
    else *error = failure;
    return value["accounts"].toArray();
}
static QString relayAccountKey(const QString &type, const QString &server, int port, const QString &secret = {}) {
    const auto key = relayHashKey(type, server, port);
    if (secret.isEmpty()) return key;
    return key + "|" + QString::fromLatin1(QCryptographicHash::hash(key.toUtf8() + '\0' + secret.toUtf8(), QCryptographicHash::Sha256).toHex());
}
QString RelayProfileAccount(const QString &type, const QString &server, int port, const QString &secret, const QString &fallback) {
    const auto all = QJsonDocument::fromJson(Configs::dataManager->settingsRepo->vk_account_selection.toUtf8()).object();
    return all.value(relayAccountKey(type, server, port, secret)).toString(all.value(relayAccountKey(type, server, port)).toString(fallback));
}
bool RelayProfileAccountChosen(const QString &type, const QString &server, int port, const QString &secret, QString *slot) {
    if (secret.isEmpty()) return false;
    const auto all = QJsonDocument::fromJson(Configs::dataManager->settingsRepo->vk_account_selection.toUtf8()).object();
    const auto key = relayAccountKey(type, server, port, secret);
    if (!all.contains(key)) return false;
    if (slot) *slot = all.value(key).toString();
    return true;
}
void RelaySetProfileAccount(const QString &type, const QString &server, int port, const QString &slot, const QString &secret) {
    auto *settings = Configs::dataManager->settingsRepo.get();
    auto all = QJsonDocument::fromJson(settings->vk_account_selection.toUtf8()).object();
    if (slot.isEmpty() && secret.isEmpty()) all.remove(relayAccountKey(type, server, port));
    else all[relayAccountKey(type, server, port, secret)] = slot;
    settings->vk_account_selection = QString::fromUtf8(QJsonDocument(all).toJson(QJsonDocument::Compact));
    if (!relayImportFixture) settings->Save();
}
QJsonObject RelayTurnAccount(const QString &type, const QString &server, int port, QString *error, const QString &provider, const QString &secret, QString *call, const QString &own) {
    auto slot = RelayOwnSource(own, RelayProfileAccount(type, server, port, secret));
    // An account of the other service (MRTT switched from VK to MAX) counts as none chosen.
    if (slot == "hashes" || slot == RelayAnyMax || slot.startsWith("max") != (provider == "max")) slot.clear();
    QString ignored;
    const auto accounts = RelayAccounts(slot.isEmpty() ? &ignored : error);
    bool found = false, signedOut = false;
    for (const auto &entry : accounts) {
        const auto account = entry.toObject();
        if (account["provider"] != provider) continue;
        if (!account["linked"].toBool()) {
            signedOut = signedOut || slot.isEmpty() || account["id"] == slot;
            continue;
        }
        // None chosen: the first bound account of the provider, as every relay profile works after the update.
        if (slot.isEmpty()) slot = account["id"].toString();
        if (account["id"] == slot) found = true;
        if (found) break;
    }
    if (!found) {
        if (signedOut && error->isEmpty())
            *error = RuText("Вход в аккаунт %1 больше не действует. Войдите заново в лаборатории аккаунтов или выберите в профиле другой источник TURN").arg(provider.toUpper());
        else if (!slot.isEmpty() && error->isEmpty())
            *error = RuText("Аккаунт %1, через который работал профиль, отвязан. Привяжите его снова в лаборатории аккаунтов или выберите в профиле другой источник TURN").arg(provider.toUpper());
        else if (error->isEmpty())
            *error = RuText("Привяжите аккаунт %1 в лаборатории аккаунтов").arg(provider.toUpper());
        return {};
    }
    if (relayImportFixture == 2 && slot == "fixture")
        return QJsonObject{{"token", "offline-fixture"}, {"provider", "vk"}};
    if (call) {
        // Use the same signed-in VK slot as the launch token. Never export the account's call.
        if (type != "freeturn" || provider != "vk") return {};
        const auto values = relayAccountValue("vk-hashes", 1, error, slot).toObject()["hashes"].toArray();
        if (!error->isEmpty()) return {};
        if (values.isEmpty() || values.first().toString().trimmed().isEmpty()) {
            *error = RuText("Не удалось получить ссылку на звонок VK");
            return {};
        }
        *call = values.first().toString();
    }
    return relayAccountValue("account-turn", 0, error, slot).toObject();
}
// Where a profile takes its TURN: the account it chose, whatever its service; none chosen is the first VK account, or the
// first MAX one for RelayAnyMax, and guest VK Teams calls when there is none. {"provider": "teams"} for the guest calls, a turn_account otherwise.
QJsonObject RelayTurnSource(const QString &type, const QString &server, int port, const QString &secret, const QString &fallback, QString *error, QString *call, const QString &own) {
    const QJsonObject guest{{"provider", "teams"}};
    auto slot = RelayOwnSource(own, RelayProfileAccount(type, server, port, secret, fallback));
    if (slot == "teams") return guest;
    const auto provider = slot == RelayAnyMax || slot.startsWith("max") ? QStringLiteral("max") : QStringLiteral("vk");
    if (slot == "hashes" || slot == RelayAnyMax) slot.clear();
    QString unread;
    const auto accounts = RelayAccounts(&unread);
    if (slot.isEmpty()) {
        bool any = false;
        // An account that needs a new sign-in counts too: its profiles get an error, not another service.
        for (const auto &entry : accounts) any = any || entry.toObject()["provider"] == provider;
        // A store that could not be read is not an empty one: its error is shown instead of a silent change of service.
        if (!any && !unread.isEmpty()) { *error = unread; return {}; }
        if (!any) return guest;
    }
    return RelayTurnAccount(type, server, port, error, provider, secret, provider == "vk" ? call : nullptr, own);
}
void RelayHideField(QFormLayout *form, QWidget *field) {
    // Qt 6.2 builds lack QFormLayout::setRowVisible.
    field->hide();
    if (auto *label = form->labelForField(field)) label->hide();
}

// One protocol's import defaults in a window of its own; true when stored.
static bool RelayImportDefaultsDialog(QWidget *parent, const QString &kind) {
    const auto *protocol = Configs::RelayImportDefaults::Find(kind);
    if (!protocol) return false;
    QDialog dialog(parent);
    dialog.setObjectName("relayImportDefaults");
    dialog.setWindowTitle(RuText("Параметры импорта — ") + protocol->title);
    auto *layout = new QVBoxLayout(&dialog);
    auto *note = new QLabel(RuText("Новые и импортированные профили %1 получают эти параметры, если ссылка их не задаёт. "
                                           "Уже добавленные профили и выбор в самом профиле не меняются.").arg(protocol->title), &dialog);
    note->setWordWrap(true);
    layout->addWidget(note);
    auto *form = new QFormLayout;
    layout->addLayout(form);
    QList<QPair<QString, QComboBox *>> boxes;
    for (const auto &field : protocol->fields) {
        auto *box = new QComboBox(&dialog);
        box->setObjectName("relayDefault_" + kind + "_" + field.key);
        for (int i = 0; i < field.options.size(); ++i) {
            const auto &option = field.options[i];
            box->addItem(option.value == field.builtin ? option.label + RuText(" (по умолчанию)") : option.label, i);
        }
        const auto current = Configs::RelayImportDefaults::Value(kind, field.key);
        for (int i = 0; i < field.options.size(); ++i)
            if (field.options[i].value == current) box->setCurrentIndex(i);
        if (!field.hint.isEmpty()) box->setToolTip(field.hint);
        form->addRow(field.title, box);
        if (!field.hint.isEmpty()) {
            auto *hint = new QLabel(field.hint, &dialog);
            hint->setWordWrap(true);
            hint->setEnabled(false);
            form->addRow(QString(), hint);
        }
        boxes.append({field.key, box});
    }
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel | QDialogButtonBox::RestoreDefaults, &dialog);
    // Plain text rather than a plate, and only while something differs from the built-in values.
    auto *reset = buttons->button(QDialogButtonBox::RestoreDefaults);
    reset->setObjectName("relayDefaultsReset");
    reset->setProperty("textButton", true);
    const auto updateReset = [protocol, &boxes, reset] {
        bool changed = false;
        for (int f = 0; f < protocol->fields.size(); ++f)
            changed = changed || protocol->fields[f].options[boxes[f].second->currentData().toInt()].value != protocol->fields[f].builtin;
        reset->setEnabled(changed);
    };
    for (const auto &entry : boxes) QObject::connect(entry.second, &QComboBox::currentIndexChanged, &dialog, updateReset);
    updateReset();
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    reset->setText(RuText("Сбросить"));
    QObject::connect(reset, &QPushButton::clicked, &dialog, [protocol, &boxes] {
        for (int f = 0; f < protocol->fields.size(); ++f)
            for (int i = 0; i < protocol->fields[f].options.size(); ++i)
                if (protocol->fields[f].options[i].value == protocol->fields[f].builtin) boxes[f].second->setCurrentIndex(i);
    });
    layout->addWidget(buttons);
    // Laid out and sized before it appears: it opens at its final size.
    dialog.setMinimumWidth(520);
    layout->activate();
    dialog.adjustSize();
    if (dialog.exec() != QDialog::Accepted) return false;
    QJsonObject values;
    for (int f = 0; f < protocol->fields.size(); ++f)
        values[boxes[f].first] = protocol->fields[f].options[boxes[f].second->currentData().toInt()].value;
    Configs::RelayImportDefaults::Store(kind, values);
    return true;
}
// The name of an account in a list: its service, then the account itself.
static QString relayAccountTitle(const QJsonObject &account) {
    return account["provider"] == "max" ? "MAX: " + RuText("Группа ") + account["group"].toString() : "VK: " + account["name"].toString();
}
QComboBox *RelayAccountPicker(QWidget *parent) {
    auto *picker = new QComboBox(parent);
    picker->setObjectName("relayAccountPicker");
    picker->setToolTip(RuText("Выбор сохраняется для сервера при обновлении подписки."));
    QString ignored;
    bool firstVK = false;
    const auto seen = relaySeenAccounts();
    for (const auto &entry : seen.isEmpty() || relayImportFixture ? RelayAccounts(&ignored) : seen["accounts"].toArray()) {
        const auto account = entry.toObject();
        if (!account["linked"].toBool()) continue;
        firstVK = firstVK || account["provider"] == "vk";
        picker->addItem(relayAccountTitle(account), account["id"].toString());
    }
    // None chosen: the first VK account as before, or guest VK Teams calls when there is none (RelayTurnSource).
    picker->insertItem(0, firstVK ? RuText("Первый аккаунт VK (по умолчанию)") : RuText("VK Teams без аккаунта (по умолчанию)"), QString());
    picker->addItem(RuText("VK Teams (без аккаунта)"), QStringLiteral("teams"));
    return picker;
}
void RelaySelectAccount(QComboBox *picker, const QString &slot) {
    if (!picker) return;
    int index = picker->findData(slot == "hashes" ? QString() : slot);
    if (index < 0 && slot == RelayAnyMax) {
        bool bound = false;
        for (int i = 0; i < picker->count(); ++i) bound = bound || picker->itemData(i).toString().startsWith("max");
        index = qMin(1, picker->count());
        picker->insertItem(index, bound ? RuText("Первый аккаунт MAX") : RuText("Первый аккаунт MAX (пока нет: VK Teams)"), slot);
    }
    // Shown as it is: taking the default here would move the profile to another service on the next save.
    if (index < 0) {
        index = qMax(0, picker->findData(QStringLiteral("teams")));
        picker->insertItem(index, (slot.startsWith("max") ? QStringLiteral("MAX: ") : QStringLiteral("VK: ")) + RuText("аккаунт отвязан"), slot);
    }
    picker->setCurrentIndex(index);
}
// Signs a new account in to the service's first free slot. The events are the sign-in's own; "slot" names the account.
static void relayAccountLogin(RelayTask *task, const QString &provider, const QString &theme, const RelayTask::Handler &handler) {
    auto started = std::make_shared<bool>(false);
    task->start({{"operation", "accounts-list"}}, [=](const QJsonObject &event) {
        if (event["type"] == "error" || (event["type"] == "finished" && !*started)) handler(event);
        if (event["type"] != "result") return;
        const auto slot = event["value"].toObject()["free_" + provider].toString();
        bool first = true;
        for (const auto &entry : event["value"].toObject()["accounts"].toArray()) first = first && entry.toObject()["provider"] != provider;
        if (slot.isEmpty()) {
            handler({{"type", "error"}, {"text", RuText("Все места для аккаунтов этого сервиса заняты. Отвяжите ненужный в лаборатории аккаунтов.")}});
            return;
        }
        *started = true;
        QJsonObject request{{"operation", provider + "-login"}, {"account", slot}};
        if (provider == "max") request["value"] = theme;
        auto held = std::make_shared<bool>(!first);
        task->start(request, [=](QJsonObject event) {
            // Binding an account changes no profile's source: whoever worked through VK Teams stays there.
            if ((event["type"] == "result" || event["type"] == "done") && !*held) {
                *held = true;
                RelayKeepGuestProfiles(provider);
            }
            event["slot"] = slot;
            event["first"] = first;
            handler(event);
        });
    });
}
static QString relayLoginTheme(const QWidget *widget) { return widget->palette().window().color().lightness() < 128 ? QStringLiteral("dark") : QStringLiteral("light"); }
QWidget *RelaySourceRow(QComboBox *picker) {
    auto *row = new QWidget(picker->parentWidget());
    row->setObjectName("relaySourceRow");
    auto *layout = new QHBoxLayout(row);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(picker, 1);
    return row;
}
// Puts a newly bound account in the picker's list. The chosen source stays what it was: with no account of the service
// before, "the default" and "the first MAX account" worked through VK Teams, so that is what they are named now.
void RelayAccountBound(QComboBox *picker, const QJsonObject &account, bool first) {
    const auto id = account["id"].toString();
    const auto any = QString::fromLatin1(RelayAnyMax);
    const auto teams = [picker] { return picker->findData(QStringLiteral("teams")); };
    if (account["provider"] == "vk") {
        Configs::dataManager->settingsRepo->vk_relay_linked = true;
        if (!relayImportFixture) Configs::dataManager->settingsRepo->Save();
        // The editor of a CSQTT profile with its own access names the first entry itself.
        if (const int none = picker->findData(QString()); none >= 0 && picker->itemText(none) == RuText("VK Teams без аккаунта (по умолчанию)")) {
            if (first && picker->currentIndex() == none) picker->setCurrentIndex(teams());
            picker->setItemText(none, RuText("Первый аккаунт VK (по умолчанию)"));
        }
    } else if (const int at = picker->findData(any); at >= 0) {
        if (first && picker->currentIndex() == at) picker->setCurrentIndex(teams());
        picker->setItemText(at, RuText("Первый аккаунт MAX"));
    }
    if (const int at = picker->findData(id); at >= 0) picker->setItemText(at, relayAccountTitle(account));
    else picker->insertItem(qMax(0, teams()), relayAccountTitle(account), id);
}
QString RelayPickedSource(const QComboBox *picker) {
    const auto source = picker->isEnabled() ? picker->currentData().toString() : QString();
    return source.isEmpty() ? QString::fromLatin1(RelayFirst) : source;
}
QString RelayAccountToken(QString *error) {
    return relayAccountValue("vk-calls-token", 0, error).toString();
}
static void relayHoldFirst(const QString &provider, bool guests) {
    const auto slot = provider == "max" ? QStringLiteral("max") : QStringLiteral("account");
    auto *settings = Configs::dataManager->settingsRepo.get();
    auto all = QJsonDocument::fromJson(settings->vk_account_selection.toUtf8()).object();
    bool changed = false;
    const auto keep = [&](const QString &type, const QString &server, int port, const QString &secret, const QString &fallback, QString &own) {
        const auto choice = RelayOwnSource(own, RelayProfileAccount(type, server, port, secret, fallback));
        if (type == "mrtt" ? choice.startsWith(slot) : provider == "max" ? choice != RelayAnyMax : !choice.isEmpty() && choice != "hashes") return;
        if (guests) { own = QStringLiteral("teams"); return; }
        // A choice kept in the profile stays there; one kept for the server stays with the server.
        if (!own.isEmpty()) { own = slot; return; }
        all[relayAccountKey(type, server, port, secret)] = slot;
        changed = true;
    };
    for (const auto *type : {"qwdtt", "csqtt", "mrtt", "wdttplus", "freeturn"}) for (int id : Configs::dataManager->profilesRepo->GetProfileIdsByType(type)) {
        const auto profile = Configs::dataManager->profilesRepo->GetProfile(id);
        if (!profile) continue;
        auto *outbound = profile->outbound.get();
        const auto saveMoved = qScopeGuard([&, before = outbound->ExportToJson()] {
            if (outbound->ExportToJson() != before) Configs::dataManager->profilesRepo->Save(profile);
        });
        if (auto *relay = dynamic_cast<Configs::mrtt *>(outbound)) {
            if (relay->provider != provider || (relay->useServer && relay->HasServerBinding())) continue;
            if (guests) {
                // MRTT names its service in a field of its own.
                if (!RelayOwnSource(relay->turnSource, RelayProfileAccount(type, relay->server, relay->server_port, relay->password)).startsWith(slot)) relay->provider = QStringLiteral("teams");
            } else keep(type, relay->server, relay->server_port, relay->password, {}, relay->turnSource);
            continue;
        }
        if (auto *relay = dynamic_cast<Configs::qwdtt *>(outbound)) keep(type, relay->server, relay->server_port, relay->password, RelayDefaultSource(relay->preferTeams, relay->preferMax), relay->turnSource);
        if (auto *relay = dynamic_cast<Configs::wdttplus *>(outbound)) keep(type, relay->server, relay->server_port, relay->password, RelayDefaultSource(relay->preferTeams, relay->preferMax), relay->turnSource);
        if (auto *relay = dynamic_cast<Configs::freeturn *>(outbound); relay && relay->provider != "direct") keep(type, relay->server, relay->server_port, {}, RelayDefaultSource(relay->preferTeams, relay->preferMax), relay->turnSource);
        if (auto *relay = dynamic_cast<Configs::csqtt *>(outbound)) {
            // A profile with its own token or call hashes never used the account (csqtt::Prepare).
            const bool own = (relay->hashSource == "auto_js" && !relay->vkAccessToken.trimmed().isEmpty()) ||
                             (relay->hashSource != "auto_js" && relay->hashSource != "auto" && !relay->hashes.isEmpty());
            if (!own) keep(type, relay->server, relay->server_port, relay->password, RelayDefaultSource(relay->preferTeams, relay->preferMax), relay->turnSource);
        }
    }
    if (!changed) return;
    settings->vk_account_selection = QString::fromUtf8(QJsonDocument(all).toJson(QJsonDocument::Compact));
    if (!relayImportFixture) settings->Save();
}
void RelayKeepUnlinkedAccount(const QString &provider) { relayHoldFirst(provider, false); }
void RelayKeepGuestProfiles(const QString &provider) { relayHoldFirst(provider, true); }
bool ResetQWDTTHashSources() {
    auto *settings = Configs::dataManager->settingsRepo.get();
    settings->vk_relay_linked = false;
    settings->qwdtt_hash_source = "manual";
    bool saved = settings->Save();
    for (const auto *type : {"qwdtt", "csqtt", "mrtt", "wdttplus", "freeturn"}) for (int id : Configs::dataManager->profilesRepo->GetProfileIdsByType(type)) {
        const auto profile = Configs::dataManager->profilesRepo->GetProfile(id);
        if (!profile) continue;
        auto config = profile->outbound->ExportToJson();
        if (config["hash_source"] == "auto" || (config["hash_source"] == "auto_js" && config["vk_access_token"].toString().isEmpty())) {
            if (auto *relay = dynamic_cast<Configs::qwdtt *>(profile->outbound.get())) relay->hashSource = "manual";
            if (auto *relay = dynamic_cast<Configs::wdttplus *>(profile->outbound.get())) relay->hashSource = "manual";
            if (auto *relay = dynamic_cast<Configs::freeturn *>(profile->outbound.get())) relay->hashSource = "manual";
            if (auto *relay = dynamic_cast<Configs::csqtt *>(profile->outbound.get())) {
                relay->hashSource = "manual";
                if (relay->vkAnonPath == "auto_js") relay->vkAnonPath = "vkcalls";
            }
            saved = Configs::dataManager->profilesRepo->Save(profile) && saved;
        }
    }
    return saved;
}

namespace {
void autoEnabled(QComboBox *combo, bool enabled) {
    if (auto *model = qobject_cast<QStandardItemModel *>(combo->model()))
        model->item(1)->setEnabled(enabled);
}
QJsonObject freshServer(const QString &kind) {
    return {{"id", QUuid::createUuid().toString(QUuid::WithoutBraces)},
            {"kind", kind},
            {"name", RuText("Новый сервер")},
            {"user", "root"},
            {"auth", "password"},
            {"sshPort", "22"},
            {"peerPort", kind == "csqtt" ? "46000" : "56000"},
            {"wgPort", kind == "freeturn" ? "51820" : "56001"},
            {"ftMethod", "docker"},
            {"ftBackend", "new"},
            {"ftMode", "udp"},
            {"ftObf", "rtpopus3"},
            {"localPort", "9000"},
            {"dns", ""},
            {"directPort", "56002"},
            {"rawPort", "56003"},
            {"mrttRawPort", "46003"},
            {"adminPort", "56002"},
            {"webPort", "46002"},
            {"dns1", "1.1.1.1"},
            {"dns2", "1.0.0.1"},
            // The server is bound to this computer, like the original apps bind it to the phone:
            // the deployment link names no device and new profiles take this ID.
            {"deviceId", Configs::RelayDeviceID()},
            {"password", QString()},
            {"adminToken", QUuid::createUuid().toString(QUuid::WithoutBraces).remove('-') +
                               QUuid::createUuid().toString(QUuid::WithoutBraces).remove('-')}};
}
// The saved VPS list of the open deploy window: automatic ports avoid the other services on the same host.
std::weak_ptr<QJsonArray> savedRelayServers;
// The ports a deployed service holds on its VPS, as the installers use them.
QSet<int> relayServicePorts(const QJsonObject &s) {
    const auto kind = s["kind"].toString();
    QStringList keys{"peerPort"};
    if (kind == "qwdtt") keys << "wgPort" << "rawPort" << "adminPort" << "directPort";
    else if (kind == "wdttplus") keys << "wgPort" << "localPort";
    else if (kind == "mrtt") {
        keys << "adminPort";
        if (s["manualPorts"].toString() == "true") keys << "mrttRawPort";
    } else if (kind == "olcrtc") return {};
    else if (kind == "freeturn") keys << "wgPort";
    else keys << "webPort"; // CSQTT: the tunnel and its panel; its wgPort is only an unused form default.
    QSet<int> ports;
    for (const auto &key : keys)
        if (const int port = s[key].toString().toInt(); port > 0) ports.insert(port);
    return ports;
}
// Automatic ports: the installer's defaults, moved up in steps of 10 until no other service saved for this
// host holds one of them. qWDTT, MRTT and TARVIS all start at 56000, so a second one on a VPS used to clash.
void chooseAutoPorts(QJsonObject &server) {
    // olcRTC listens on nothing of its own: it meets its clients in a call.
    if (server["kind"].toString() == "olcrtc") return;
    const auto defaults = freshServer(server["kind"].toString());
    const QStringList keys{"peerPort", "wgPort", "rawPort", "directPort", "adminPort", "webPort", "localPort"};
    QSet<int> taken;
    if (const auto all = savedRelayServers.lock()) {
        const auto host = server["host"].toString().trimmed().toLower();
        for (const auto &value : *all) {
            const auto other = value.toObject();
            if (other["id"] == server["id"] || other["host"].toString().trimmed().toLower() != host) continue;
            taken.unite(relayServicePorts(other));
        }
    }
    // A reinstall keeps the ports the service already has, unless another service took one of them since.
    const bool deployed = !server["config"].toString().isEmpty() || server["installed"].toString() == "true";
    if (const auto current = relayServicePorts(server); deployed && !current.isEmpty() &&
        !current.intersects(taken) && *std::max_element(current.begin(), current.end()) <= 65535)
        return;
    for (int step = 0; step < 100; ++step) {
        auto candidate = server;
        for (const auto &key : keys) candidate[key] = QString::number(defaults[key].toString().toInt() + step * 10);
        const auto ports = relayServicePorts(candidate);
        if (!ports.isEmpty() && !ports.intersects(taken) && *std::max_element(ports.begin(), ports.end()) <= 65535) {
            server = candidate;
            return;
        }
    }
    for (const auto &key : keys) server[key] = defaults[key];
}
// The MRTT installs going on now, as its app shows them: several run side by side, each with its own step.
namespace MrttJobs {
struct Job {
    QString id, title, step;
    int percent = 0;
    RelayTask *task = nullptr;
};
static QList<Job> jobs;
// The status circle: an arc that turns while it is shown.
class Spinner : public QAbstractButton {
public:
    explicit Spinner(QWidget *parent) : QAbstractButton(parent) {
        setFixedSize(26, 26);
        setCursor(Qt::PointingHandCursor);
        timer.setInterval(30);
        QObject::connect(&timer, &QTimer::timeout, this, [this] { angle = (angle + 12) % 360; update(); });
    }
protected:
    void showEvent(QShowEvent *) override { timer.start(); }
    void hideEvent(QHideEvent *) override { timer.stop(); }
    void paintEvent(QPaintEvent *) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        QPen pen(palette().color(QPalette::WindowText), 2.5, Qt::SolidLine, Qt::RoundCap);
        painter.setPen(pen);
        painter.drawArc(rect().adjusted(4, 4, -4, -4), -angle * 16, 270 * 16);
    }
private:
    QTimer timer;
    int angle = 0;
};
static QMap<int, std::function<void()>> watchers;
static int nextWatcher = 0;
static void changed() {
    for (const auto &watcher : QMap<int, std::function<void()>>(watchers)) watcher();
}
static bool running(const QString &id) {
    for (const auto &job : jobs) if (job.id == id) return true;
    return false;
}
static void add(const Job &job) { jobs.append(job); changed(); }
static void update(const QString &id, const QString &step, int percent) {
    for (auto &job : jobs) if (job.id == id) {
        job.step = step;
        if (percent >= 0) job.percent = percent;
    }
    changed();
}
static void remove(const QString &id) {
    jobs.removeIf([&id](const Job &job) { return job.id == id; });
    changed();
}
// The window of the button: each server's step with a cross, «Отменить все» from two on; it goes away when the work ends.
static void show(QWidget *parent) {
    auto *dialog = new QDialog(parent);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(RuText("Установка серверов"));
    dialog->setMinimumWidth(460);
    auto *layout = new QVBoxLayout(dialog);
    auto *list = new QWidget(dialog);
    auto *rows = new QVBoxLayout(list);
    rows->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(list);
    auto *all = new QPushButton(RuText("Отменить все"), dialog);
    layout->addWidget(all);
    QObject::connect(all, &QPushButton::clicked, dialog, [] { for (const auto &job : QList<Job>(jobs)) if (job.task) job.task->cancel(); });
    const auto refresh = [=] {
        if (jobs.isEmpty()) { dialog->close(); return; }
        while (auto *item = rows->takeAt(0)) { delete item->widget(); delete item; }
        for (const auto &job : jobs) {
            auto *row = new QWidget(list);
            auto *line = new QHBoxLayout(row);
            line->setContentsMargins(0, 0, 0, 0);
            auto *text = new QVBoxLayout;
            auto *title = new QLabel(QStringLiteral("<b>%1</b><br>%2").arg(job.title.toHtmlEscaped(), job.step.toHtmlEscaped()), row);
            text->addWidget(title);
            auto *bar = new QProgressBar(row);
            bar->setRange(0, 100);
            bar->setValue(job.percent);
            text->addWidget(bar);
            line->addLayout(text, 1);
            auto *cross = new QPushButton(QStringLiteral("✕"), row);
            cross->setToolTip(RuText("Отменить установку"));
            auto *task = job.task;
            QObject::connect(cross, &QPushButton::clicked, row, [task] { if (task) task->cancel(); });
            line->addWidget(cross);
            rows->addWidget(row);
        }
        all->setVisible(jobs.size() >= 2);
    };
    const int token = nextWatcher++;
    watchers[token] = refresh;
    QObject::connect(dialog, &QObject::destroyed, [token] { watchers.remove(token); });
    refresh();
    dialog->show();
}
}

class ServerEditor : public QDialog {
    friend bool ::SaveVKRelayPreviews(const QString &directory);
    QJsonObject server;
    QJsonObject savedState;
    QMap<QString, QLineEdit *> fields;
    QComboBox *auth;
    QMap<QString, QComboBox *> choices;
    QCheckBox *manual;
    QCheckBox *docker = nullptr;
    QPlainTextEdit *console;
    QPlainTextEdit *configuration;
    QGroupBox *configGroup = nullptr;
    QProgressBar *progress;
    QLabel *step;
    RelayTask *task;
    QPushButton *stopButton;
    QPushButton *saveButton;
    QPushButton *copyButton;
    QWidget *shareArea;
    bool busy = false;
    // The QR code of the deploy link and, for qWDTT, its legacy wdtt:// form, from the server's fields.
    void refreshShare() {
        for (auto *child : shareArea->findChildren<QWidget *>(QString(), Qt::FindDirectChildrenOnly))
            delete child;
        const auto link = configuration->toPlainText();
        if (link.isEmpty())
            return;
        shareArea->layout()->addWidget(ShareBlocks::Qr(shareArea, RuText("QR-код ссылки"), link));
        if (server["kind"] == "qwdtt")
            shareArea->layout()->addWidget(ShareBlocks::Text(shareArea, RuText("Ссылка WDTT (легаси)"),
                ServerLinks::LegacyWdtt(server, server["password"].toString(), {})));
    }
    void setBusy(bool active) {
        busy = active;
        for (auto *widget : controls)
            widget->setEnabled(!active);
        stopButton->setEnabled(active);
        updateDirty();
    }
    QJsonObject editableState() const {
        auto state = server;
        for (const auto &key : {"console", "status", "progress", "config", "installed", "hostKey", "adminPin", "mdttKey"})
            state.remove(key);
        return state;
    }
    void updateDirty() {
        capture();
        saveButton->setEnabled(!busy && editableState() != savedState);
    }
    void applyConfiguration(const QJsonValue &value) {
        server["config"] = normalizedRelayLink(value.toString(), server);
        configuration->setPlainText(server["config"].toString());
        // MRTT 2.1+ gives no link: the box shows only a link kept from an older install.
        if (configGroup) configGroup->setVisible(server["kind"] != "mrtt" || !server["config"].toString().isEmpty());
        refreshShare();
        rememberConsole();
    }
    QList<QWidget *> controls;
    std::function<void(QJsonObject)> save;
    std::function<void(QJsonObject)> checkpoint;
    void rememberConsole(bool persist = true) {
        server["console"] = console->toPlainText().right(200000);
        server["status"] = step->text();
        server["progress"] = QString::number(progress->value());
        if (persist && checkpoint)
            checkpoint(server);
    }
    void capture() {
        const auto oldHost = server["host"].toString();
        const auto oldPort = server["sshPort"].toString();
        for (auto it = fields.begin(); it != fields.end(); ++it)
            if (it.key() != "key")
                server[it.key()] = it.value()->text();
        server["auth"] = auth->currentData().toString();
        if (server["auth"] == "password")
            server["sudoPassword"] = "";
        else
            server["sshPassword"] = "";
        for (const auto &key : {"host", "user", "sshPort"})
            server[key] = server[key].toString().trimmed();
        if (server.contains("mdttDomain")) server["mdttDomain"] = server["mdttDomain"].toString().trimmed().toLower();
        if (server["host"].toString() != oldHost || server["sshPort"].toString() != oldPort) {
            server["hostKey"] = "";
            server["adminPin"] = "";
            server["mdttKey"] = "";
            server["installed"] = "";
        }
        server["manualPorts"] = manual->isChecked() ? "true" : "false";
        if (docker)
            server["docker"] = docker->isChecked() ? "true" : "false";
        for (auto it = choices.cbegin(); it != choices.cend(); ++it) server[it.key()] = it.value()->currentData().toString();
        if (choices.contains("profileLogin")) {
            const auto kind = server["kind"].toString(), host = server["host"].toString();
            const int port = server["peerPort"].toString().toInt();
            const auto login = RelayDefaultSource(server["profileLogin"] == "teams", server["profileLogin"] == "max");
            const auto current = RelayProfileAccount(kind, host, port);
            // A port another saved server of this kind has on this VPS is that server's: a new server still on the
            // default port (its install moves it) must not change that server's choice.
            bool othersPort = false;
            if (const auto all = savedRelayServers.lock())
                for (const auto &value : *all) {
                    const auto other = value.toObject();
                    othersPort = othersPort || (other["id"] != server["id"] && other["kind"] == server["kind"] &&
                        other["host"].toString().trimmed().compare(host.trimmed(), Qt::CaseInsensitive) == 0 &&
                        other["peerPort"].toString().toInt() == port);
                }
            if (!othersPort && !login.isEmpty()) RelaySetProfileAccount(kind, host, port, login, {});
            else if (!othersPort && (current == "teams" || current == RelayAnyMax)) RelaySetProfileAccount(kind, host, port, {}, {});
        }
    }
    void secrets() {
        QDialog dialog(this);
        dialog.setWindowTitle(server["kind"] == "mrtt" ? RuText("Пароль владельца") : server["kind"] == "qwdtt" ? RuText("Секреты (бот, пароли)") : server["kind"] == "wdttplus" ? RuText("Главный пароль") : RuText("Авторизация"));
        dialog.resize(640, 240);
        dialog.setMinimumSize(560, 210);
        auto *layout = new QVBoxLayout(&dialog);
        auto *form = new QFormLayout;
        form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        layout->addLayout(form);
        QMap<QString, QLineEdit *> edits;
        QList<QPair<QString, QString>> keys{{"password", server["kind"] == "wdttplus" ? RuText("Главный пароль (8–256 символов)") : RuText("Пароль туннеля")}};
        if (server["kind"] == "wdttplus")
            keys += {{"dns", RuText("DNS сервера (необязательно, через запятую)")}};
        else if (server["kind"] == "qwdtt")
            keys += {{"botToken", RuText("Токен Telegram-бота (необязательно)")},
                     {"adminId", RuText("Telegram ID администратора (необязательно)")}};
        else if (server["kind"] == "mrtt")
            keys[0].second = RuText("Пароль владельца");
        else
            keys += {{"webUser", RuText("Логин веб-панели")}, {"webPassword", RuText("Пароль веб-панели")}};
        for (const auto &[key, label] : keys) {
            auto *edit = new QLineEdit(server[key].toString(), &dialog);
            edit->setObjectName("relaySecret_" + key);
            if (key.contains("Token") || key.contains("assword"))
                edit->setEchoMode(QLineEdit::Password);
            if (key == "adminId")
                edit->setValidator(new QRegularExpressionValidator(QRegularExpression("[0-9]*"), edit));
            edits[key] = edit;
            form->addRow(label, edit);
        }
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() == QDialog::Accepted) {
            for (auto it = edits.begin(); it != edits.end(); ++it)
                server[it.key()] = it.value()->text();
            capture();
            updateDirty();
        }
    }
    void run(bool uninstall) {
        if (task->running())
            return;
        // One operation per server: the same server may be open in another window.
        if (server["kind"] == "mrtt" && MrttJobs::running(server["id"].toString())) {
            step->setText(RuText("На этом сервере уже идёт операция"));
            return;
        }
        capture();
        if (uninstall &&
            QMessageBox::question(this, RuText("Удалить сервис с VPS"),
                                  RuText("Удалить установленный сервис и его серверную конфигурацию с этого VPS?")) !=
                QMessageBox::Yes)
            return;
        // Removal works on the ports the service was installed with.
        if (!uninstall && !manual->isChecked()) {
            const int formerPeer = server["peerPort"].toString().toInt();
            chooseAutoPorts(server);
            // "Вход в профилях" is kept per endpoint: it follows the tunnel port the server got.
            const auto kind = server["kind"].toString(), host = server["host"].toString();
            const int peer = server["peerPort"].toString().toInt();
            const auto login = RelayDefaultSource(server["profileLogin"] == "teams", server["profileLogin"] == "max");
            if (!login.isEmpty() && peer != formerPeer) {
                // The old port goes back to the server of this kind that has it on this VPS, if any: capture()
                // wrote this server's choice there before the port moved.
                QJsonObject owner;
                if (const auto all = savedRelayServers.lock())
                    for (const auto &value : *all) {
                        const auto other = value.toObject();
                        if (other["id"] != server["id"] && other["kind"] == server["kind"] &&
                            other["host"].toString().trimmed().compare(host.trimmed(), Qt::CaseInsensitive) == 0 &&
                            other["peerPort"].toString().toInt() == formerPeer) owner = other;
                    }
                const auto ownerLogin = RelayDefaultSource(owner["profileLogin"] == "teams", owner["profileLogin"] == "max");
                if (ownerLogin != login && RelayProfileAccount(kind, host, formerPeer) == login)
                    RelaySetProfileAccount(kind, host, formerPeer, ownerLogin, {});
                RelaySetProfileAccount(kind, host, peer, login, {});
            }
            // The list keeps the ports this install uses even if the editor is closed unsaved:
            // the next service on this VPS and a later removal go by them.
            if (checkpoint) {
                auto ports = server;
                ports["deployedPorts"] = true;
                checkpoint(ports);
            }
        }
        console->clear();
        progress->setValue(0);
        setBusy(true);
        const bool mrttJob = server["kind"] == "mrtt";
        const auto jobId = server["id"].toString();
        if (mrttJob) MrttJobs::add({jobId, server["name"].toString().isEmpty() ? server["host"].toString() : server["name"].toString(), RuText("Подключение"), 0, task});
        auto requestServer = server;
        for (const auto &key : {"console", "status", "progress"})
            requestServer.remove(key);
        task->start({{"operation", uninstall ? "uninstall" : "deploy"}, {"server", requestServer}},
                    [this, mrttJob, jobId, uninstall](const QJsonObject &event) {
                        const auto type = event["type"].toString();
                        const auto text = RuText(event["text"].toString());
                        if (mrttJob && type == "progress") MrttJobs::update(jobId, text, event["value"].isDouble() ? event["value"].toInt() : -1);
                        if (mrttJob && type == "finished") MrttJobs::remove(jobId);
                        if (type == "trust")
                            task->approve(QMessageBox::question(this, RuText("SSH-ключ VPS"),
                                                                RuText("Первое подключение к ") + server["host"].toString() +
                                                                    ".\n\n" + text + RuText("\n\nДоверять этому ключу?")) ==
                                          QMessageBox::Yes);
                        if (type == "host-key") {
                            server["hostKey"] = text;
                        }
                        if (type == "admin-pin") {
                            server["adminPin"] = text;
                        }
                        if (type == "mdtt-key") {
                            server["mdttKey"] = text;
                        }
                        if (type == "log") {
                            console->moveCursor(QTextCursor::End);
                            console->insertPlainText(text);
                        }
                        if (type == "progress") {
                            step->setText(text);
                            if (event["value"].isDouble())
                                progress->setValue(event["value"].toInt());
                        }
                        if (type == "config") {
                            // The deploy's end: MRTT 2.1+ sends an empty link, so the install is marked here.
                            server["installed"] = uninstall ? "" : "true";
                            applyConfiguration(event["value"]);
                        }
                        if (type == "error") {
                            step->setText(text);
                            console->appendPlainText(RuText("Ошибка: ") + text);
                        }
                        if (type == "finished") {
                            setBusy(false);
                            rememberConsole();
                            updateDirty();
                        }
                    });
    }

  protected:
    void closeEvent(QCloseEvent *event) override {
        if (task->running()) {
            if (QMessageBox::question(this, RuText("Установка выполняется"),
                                      RuText("Остановить SSH-операцию? Уже выполненные изменения на VPS сохранятся.")) !=
                QMessageBox::Yes) {
                event->ignore();
                return;
            }
            task->cancel();
        }
        rememberConsole();
        QDialog::closeEvent(event);
    }

  public:
    ServerEditor(QJsonObject value, std::function<void(QJsonObject)> callback, QWidget *parent,
                 std::function<void(QJsonObject)> consoleCallback = {})
        : QDialog(parent), server(std::move(value)), save(std::move(callback)), checkpoint(std::move(consoleCallback)) {
        setWindowTitle(RuText("Управление сервером — ") + kindTitle(server["kind"].toString()));
        resize(760, 760);
        task = new RelayTask(this);
        auto *outer = new QVBoxLayout(this);
        auto *scroll = new QScrollArea(this);
        scroll->setWidgetResizable(true);
        outer->addWidget(scroll);
        auto *body = new QWidget(scroll);
        scroll->setWidget(body);
        auto *layout = new QVBoxLayout(body);
        auto *secretsButton =
            new QPushButton(server["kind"] == "mrtt" ? RuText("Пароль владельца") : server["kind"] == "qwdtt" ? RuText("Секреты (бот, пароли)") : server["kind"] == "wdttplus" ? RuText("Главный пароль") : RuText("Авторизация"), body);
        secretsButton->setObjectName("relaySecrets");
        // FreeTurn's installer generates its own keys: there is nothing to enter.
        // MRTT 2.1+ has no owner password: configs are made on the server.
        secretsButton->setVisible(server["kind"] != "freeturn" && server["kind"] != "olcrtc" && server["kind"] != "mrtt");
        layout->addWidget(secretsButton);
        controls.append(secretsButton);
        connect(secretsButton, &QPushButton::clicked, this, [this] { secrets(); });
        auto *actions = new QHBoxLayout;
        layout->addLayout(actions);
        auto *install = new QPushButton(RuText("Установить"), body);
        auto *remove = new QPushButton(RuText("Удалить сервис с VPS"), body);
        actions->addWidget(install);
        actions->addWidget(remove);
        controls += {install, remove};
        connect(install, &QPushButton::clicked, this, [this] { run(false); });
        connect(remove, &QPushButton::clicked, this, [this] { run(true); });
        auto *group = new QGroupBox(RuText("Подключение к VPS"), body);
        layout->addWidget(group);
        controls.append(group);
        auto *form = new QFormLayout(group);
        const auto add = [&](const QString &key, const QString &label, bool secret = false) {
            auto *edit = new QLineEdit(server[key].toString(), group);
            edit->setObjectName("relayField_" + key);
            if (secret)
                edit->setEchoMode(QLineEdit::Password);
            fields[key] = edit;
            form->addRow(label, edit);
            return edit;
        };
        add("name", RuText("Название сервера"));
        add("host", RuText("IP / домен"));
        add("user", RuText("Логин SSH"));
        add("sshPort", RuText("Порт SSH"));
        if (server["kind"] == "olcrtc") {
            // Jitsi: a room the user gives. VK Teams: the server makes its own guest call, or joins a given invite.
            auto *service = new QComboBox(group);
            service->setObjectName("relayOlcService");
            service->addItem(QStringLiteral("Jitsi"), QStringLiteral("jitsi"));
            service->addItem(RuText("VK Teams (без аккаунта)"), QStringLiteral("vkteams"));
            service->setCurrentIndex(server["olcService"].toString() == "vkteams" ? 1 : 0);
            choices["olcService"] = service;
            form->addRow(RuText("Сервис звонков"), service);
            controls.append(service);
            auto *room = add("olcRoom", RuText("Ссылка на комнату Jitsi"));
            const auto serviceLabels = [=] {
                const bool teams = service->currentData() == "vkteams";
                if (auto *label = qobject_cast<QLabel *>(form->labelForField(room))) label->setText(teams ? RuText("Приглашение VK Teams (необязательно)") : RuText("Ссылка на комнату Jitsi"));
                room->setPlaceholderText(teams ? RuText("Пусто: сервер создаст звонок сам") : QStringLiteral("https://meet.example.org/room"));
            };
            connect(service, &QComboBox::currentIndexChanged, this, serviceLabels);
            serviceLabels();
        }
        auth = new QComboBox(group);
        auth->setObjectName("relayAuth");
        auth->addItem(RuText("Пароль"), "password");
        auth->addItem(RuText("SSH-ключ"), "key");
        auth->setCurrentIndex(server["auth"] == "key" ? 1 : 0);
        form->addRow(RuText("Вход на сервер"), auth);
        auto *password = add("sshPassword", RuText("Пароль SSH"), true);
        auto *key = add("key", RuText("SSH-ключ"));
        key->setReadOnly(true);
        key->setText(server["key"].toString().isEmpty() ? RuText("Не привязан") : RuText("Привязан"));
        key->setToolTip(server["keyName"].toString());
        auto *loadKey = new QPushButton(RuText("Загрузить SSH-ключ…"), group);
        form->addRow("", loadKey);
        auto *keyPassword = add("keyPassword", RuText("Пароль SSH-ключа"), true);
        auto *sudoPassword = add("sudoPassword", RuText("Пароль sudo (если требуется)"), true);
        connect(loadKey, &QPushButton::clicked, this, [this, key] {
            const auto path = NativeFileDialog::getOpenFileName(this, RuText("SSH-ключ"));
            if (!path.isEmpty()) {
                const auto bytes = ReadFileText(path);
                if (bytes.isEmpty()) {
                    QMessageBox::warning(this, RuText("SSH-ключ"), RuText("Не удалось прочитать файл"));
                    return;
                }
                server["key"] = bytes;
                server["keyName"] = QFileInfo(path).fileName();
                key->setText(RuText("Привязан"));
                key->setToolTip(server["keyName"].toString());
            }
        });
        const auto authVisibility = [this, password, sudoPassword, key, keyPassword, loadKey, form] {
            const bool useKey = auth->currentData() == "key";
            for (auto *edit : {key, keyPassword, sudoPassword}) {
                edit->setVisible(useKey);
                form->labelForField(edit)->setVisible(useKey);
            }
            loadKey->setVisible(useKey);
            password->setVisible(!useKey);
            form->labelForField(password)->setVisible(!useKey);
        };
        connect(auth, &QComboBox::currentIndexChanged, this, authVisibility);
        authVisibility();
        if (server["kind"] == "qwdtt" || server["kind"] == "mrtt") {
            add("dns1", "DNS 1");
            add("dns2", "DNS 2");
        }
        // MRTT 1.5 gives TURN through MDTT when the direct address is blocked; empty: no MDTT.
        if (server["kind"] == "mrtt") add("mdttDomain", RuText("Домен MDTT (необязательно)"))->setPlaceholderText(RuText("t.example.com, NS-запись на этот VPS"));
        if (server["kind"] == "freeturn") {
            const auto choice = [&](const QString &key, const QString &label, const QList<QPair<QString, QString>> &items) {
                auto *box = new QComboBox(group);
                for (const auto &[value, title] : items) box->addItem(title, value);
                box->setCurrentIndex(qMax(0, box->findData(server[key].toString())));
                choices[key] = box;
                form->addRow(label, box);
                controls.append(box);
                return box;
            };
            auto *backend = choice("ftBackend", RuText("VPN на сервере"), {{"new", RuText("Новый WireGuard")}, {"external", RuText("Уже установлен")}});
            auto *connectAddress = add("ftConnect", RuText("Адрес VPN на сервере (хост:порт)"));
            auto *mode = choice("ftMode", RuText("Протокол VPN"), {{"udp", "UDP: WireGuard"}, {"tcp", "TCP: Xray"}});
            const auto externalVisibility = [=] {
                const bool external = backend->currentData() == "external";
                for (QWidget *widget : {static_cast<QWidget *>(connectAddress), static_cast<QWidget *>(mode)}) {
                    widget->setVisible(external);
                    form->labelForField(widget)->setVisible(external);
                }
            };
            connect(backend, &QComboBox::currentIndexChanged, this, externalVisibility);
            externalVisibility();
            choice("ftMethod", RuText("Запуск"), {{"docker", "Docker"}, {"systemd", "systemd"}});
            choice("ftObf", RuText("Обфускация"), {{"rtpopus3", "rtpopus3"}, {"rtpopus2", "rtpopus2"}, {"none", RuText("Нет")}});
        }
        // How the profiles of this server get TURN: a VK or MAX account from the lab or VK Teams, which needs none.
        if (const auto kind = server["kind"].toString(); kind == "qwdtt" || kind == "csqtt" || kind == "wdttplus" || kind == "freeturn") {
            auto *login = new QComboBox(group);
            login->setObjectName("relayProfileLogin");
            login->addItem(RuText("Аккаунт VK"), QStringLiteral("vk"));
            login->addItem(RuText("Аккаунт MAX"), QStringLiteral("max"));
            login->addItem(RuText("VK Teams (без аккаунта)"), QStringLiteral("teams"));
            auto chosen = server["profileLogin"].toString();
            if (chosen.isEmpty()) {
                const auto source = RelayProfileAccount(kind, server["host"].toString(), server["peerPort"].toString().toInt());
                chosen = source == RelayAnyMax ? QStringLiteral("max") : source;
            }
            login->setCurrentIndex(qMax(0, login->findData(chosen)));
            login->setToolTip(RuText("Источник TURN для профилей этого сервера. Его можно сменить в профиле."));
            choices["profileLogin"] = login;
            form->addRow(RuText("Вход в профилях"), login);
            controls.append(login);
        }
        manual = new QCheckBox(RuText("Ручное управление портами"), group);
        manual->setObjectName("relayManualPorts");
        manual->setChecked(server["manualPorts"] == "true");
        form->addRow(manual);
        if (server["kind"] == "olcrtc") manual->hide();
        QStringList ports{"peerPort"};
        QStringList labels{server["kind"] == "csqtt" || server["kind"] == "mrtt" || server["kind"] == "freeturn" ? RuText("Порт туннеля") : RuText("Порт DTLS")};
        if (server["kind"] == "olcrtc") {
            ports.clear();
            labels.clear();
        } else if (server["kind"] == "qwdtt") {
            ports += {"wgPort", "directPort", "rawPort"};
            labels += {RuText("Порт WireGuard"), RuText("Прямой порт"), RuText("Порт RAW")};
        } else if (server["kind"] == "freeturn") {
            ports.append("wgPort");
            labels.append(RuText("Порт WireGuard"));
        } else if (server["kind"] == "wdttplus") {
            ports += {"wgPort", "localPort"};
            labels += {RuText("Порт WG"), RuText("Локальный порт")};
        } else if (server["kind"] == "mrtt") {
            ports.append("adminPort");
            labels.append(RuText("Порт API (TCP)"));
            ports.append("mrttRawPort");
            labels.append(RuText("UDP-порт RAW (необязательно)"));
        } else {
            ports.append("webPort");
            labels.append(RuText("Порт веб-панели"));
        }
        for (int i = 0; i < ports.size(); ++i) {
            auto *edit = add(ports[i], labels[i]);
            const auto visible = [edit, form](bool checked) {
                edit->setVisible(checked);
                form->labelForField(edit)->setVisible(checked);
            };
            visible(manual->isChecked());
            connect(manual, &QCheckBox::toggled, edit, visible);
        }
        if (server["kind"] == "csqtt" || server["kind"] == "mrtt") {
            docker = new QCheckBox(RuText("Установить в Docker"), group);
            docker->setChecked(server["docker"] == "true");
            form->addRow(docker);
        }
        auto *consoleGroup = new QGroupBox(RuText("Консоль"), body);
        layout->addWidget(consoleGroup);
        auto *consoleLayout = new QVBoxLayout(consoleGroup);
        step = new QLabel(server["status"].toString(RuText("Готово к подключению")), consoleGroup);
        consoleLayout->addWidget(step);
        progress = new QProgressBar(consoleGroup);
        progress->setValue(qBound(0, server["progress"].toString().toInt(), 100));
        consoleLayout->addWidget(progress);
        console = new QPlainTextEdit(consoleGroup);
        console->setObjectName("relayConsole");
        console->setReadOnly(true);
        console->setMaximumBlockCount(4000);
        console->setMinimumHeight(180);
        console->setPlainText(server["console"].toString());
        consoleLayout->addWidget(console);
        stopButton = new QPushButton(RuText("Остановить"), consoleGroup);
        stopButton->setObjectName("relayStop");
        stopButton->setEnabled(false);
        consoleLayout->addWidget(stopButton);
        connect(stopButton, &QPushButton::clicked, task, &RelayTask::cancel);
        configGroup = new QGroupBox(RuText("Ссылка ") + kindTitle(server["kind"].toString()), body);
        layout->addWidget(configGroup);
        // MRTT 2.1+ gives no link on deploy (configs are made on the server); a link kept from an older install stays shown.
        configGroup->setVisible(server["kind"] != "mrtt" || !server["config"].toString().isEmpty());
        auto *configLayout = new QVBoxLayout(configGroup);
        configuration = new QPlainTextEdit(normalizedRelayLink(server["config"].toString(), server), configGroup);
        configuration->setReadOnly(true);
        configuration->setPlaceholderText(RuText("Ссылка появится после успешной установки"));
        configuration->setMaximumHeight(90);
        configLayout->addWidget(configuration);
        copyButton = new QPushButton(RuText("Копировать"), configGroup);
        copyButton->setEnabled(!configuration->toPlainText().isEmpty());
        configLayout->addWidget(copyButton);
        connect(configuration, &QPlainTextEdit::textChanged, this,
                [this] { copyButton->setEnabled(!configuration->toPlainText().isEmpty()); });
        connect(copyButton, &QPushButton::clicked, this,
                [this] { QApplication::clipboard()->setText(configuration->toPlainText()); });
        shareArea = new QWidget(configGroup);
        new QVBoxLayout(shareArea);
        shareArea->layout()->setContentsMargins(0, 0, 0, 0);
        configLayout->addWidget(shareArea);
        refreshShare();
        auto *buttons = new QHBoxLayout;
        buttons->addStretch();
        saveButton = new QPushButton(RuText("Сохранить"), this);
        saveButton->setObjectName("relaySave");
        buttons->addWidget(saveButton);
        outer->addLayout(buttons);
        controls.append(saveButton);
        connect(saveButton, &QPushButton::clicked, this, [this] {
            capture();
            rememberConsole(false);
            if (!QRegularExpression("^[A-Za-z0-9.:_-]+$").match(server["host"].toString()).hasMatch() ||
                !QRegularExpression("^[A-Za-z0-9_.-]+$").match(server["user"].toString()).hasMatch()) {
                QMessageBox::warning(this, "VPS", RuText("Укажите IP или домен без схемы и порта, а также логин SSH"));
                return;
            }
            save(server);
            savedState = editableState();
            updateDirty();
        });
        capture();
        savedState = editableState();
        saveButton->setEnabled(false);
        for (auto *edit : fields)
            connect(edit, &QLineEdit::textChanged, this, [this] { updateDirty(); });
        connect(auth, &QComboBox::currentIndexChanged, this, [this] { updateDirty(); });
        connect(manual, &QCheckBox::toggled, this, [this] { updateDirty(); });
        if (docker)
            connect(docker, &QCheckBox::toggled, this, [this] { updateDirty(); });
    }
};

// A press held on a row starts selection, as a long tap does on the phone.
class LongPress : public QObject {
  public:
    LongPress(QWidget *target, std::function<void()> onLong, std::function<void()> onClick)
        : QObject(target), onLong(std::move(onLong)), onClick(std::move(onClick)) {
        timer.setSingleShot(true);
        timer.setInterval(450);
        connect(&timer, &QTimer::timeout, this, [this] { this->onLong(); });
        target->installEventFilter(this);
    }
    bool eventFilter(QObject *, QEvent *event) override {
        if (event->type() == QEvent::MouseButtonPress && static_cast<QMouseEvent *>(event)->button() == Qt::LeftButton)
            timer.start();
        if (event->type() == QEvent::MouseButtonRelease && timer.isActive()) {
            timer.stop();
            onClick();
        }
        return false;
    }

  private:
    QTimer timer;
    std::function<void()> onLong, onClick;
};

// Puts [hashes] into the chosen qWDTT, CSQTT and WDTT Plus profiles as their own (manual) hashes.
void ApplyHashesToProfiles(QWidget *parent, const QStringList &hashes, QLabel *status) {
    QList<std::shared_ptr<Configs::Profile>> profiles;
    for (const auto *type : {"qwdtt", "csqtt", "mrtt", "wdttplus", "freeturn"}) for (int id : Configs::dataManager->profilesRepo->GetProfileIdsByType(type))
        if (auto profile = Configs::dataManager->profilesRepo->GetProfile(id)) profiles << profile;
    if (profiles.isEmpty()) { status->setText(RuText("Нет профилей qWDTT, CSQTT, MRTT, WDTT Plus или FreeTurn")); return; }
    QDialog dialog(parent);
    dialog.setWindowTitle(RuText("Применить к профилям"));
    auto *layout = new QVBoxLayout(&dialog);
    auto *list = new QListWidget(&dialog);
    for (const auto &profile : profiles) {
        auto *item = new QListWidgetItem(profile->outbound->DisplayTypeAndName(), list);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(Qt::Unchecked);
    }
    layout->addWidget(list, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    buttons->button(QDialogButtonBox::Ok)->setText(RuText("Применить"));
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.resize(460, 380);
    if (dialog.exec() != QDialog::Accepted) return;
    int applied = 0;
    for (int i = 0; i < profiles.size(); i++) {
        if (list->item(i)->checkState() != Qt::Checked) continue;
        const auto &profile = profiles[i];
        // The profile editors' slots: CSQTT has six, the others four.
        if (auto *relay = dynamic_cast<Configs::qwdtt *>(profile->outbound.get())) { relay->hashes = hashes.mid(0, Configs::qwdtt::MaxHashes); relay->hashSource = "manual"; }
        if (auto *relay = dynamic_cast<Configs::wdttplus *>(profile->outbound.get())) { relay->hashes = hashes.mid(0, 4); relay->hashSource = "manual"; }
        if (auto *relay = dynamic_cast<Configs::csqtt *>(profile->outbound.get())) { relay->hashes = hashes.mid(0, 6); relay->hashSource = "manual"; }
        if (auto *relay = dynamic_cast<Configs::freeturn *>(profile->outbound.get())) { relay->links = hashes.join('\n'); relay->hashSource = "manual"; }
        if (Configs::dataManager->profilesRepo->Save(profile)) applied++;
    }
    if (applied) status->setText(RuText("Хеши применены к профилям: %1").arg(applied));
}

void ShowHashGenerator(QWidget *parent) {
    constexpr int maxHashes = 30;
    QDialog dialog(parent);
    dialog.setWindowTitle(RuText("Генерация хешей"));
    dialog.resize(560, 440);
    auto *layout = new QVBoxLayout(&dialog);
    // Which bound VK account makes the calls; each account keeps its own hashes.
    auto *accountPicker = new QComboBox(&dialog);
    accountPicker->setObjectName("hashAccount");
    {
        QString ignored;
        for (const auto &entry : RelayAccounts(&ignored)) {
            const auto account = entry.toObject();
            if (account["provider"] == "vk" && account["linked"].toBool()) accountPicker->addItem("VK: " + account["name"].toString(), account["id"].toString());
        }
    }
    auto *accountRow = new QFormLayout;
    accountRow->addRow(RuText("Аккаунт VK"), accountPicker);
    layout->addLayout(accountRow);
    const auto slot = [accountPicker] { return accountPicker->currentData().toString(); };
    auto *top = new QHBoxLayout;
    layout->addLayout(top);
    auto *hint = new QLabel(&dialog);
    hint->setWordWrap(true);
    top->addWidget(hint, 1);
    auto *add = new QPushButton("+", &dialog);
    add->setToolTip(RuText("Создать хеши"));
    add->setFixedWidth(40);
    auto *selectAll = new QPushButton(RuText("Выбрать все"), &dialog);
    auto *removeSelected = new QPushButton(RuText("Удалить"), &dialog);
    auto *applySelected = new QPushButton(RuText("Применить к профилям"), &dialog);
    top->addWidget(add);
    top->addWidget(applySelected);
    top->addWidget(selectAll);
    top->addWidget(removeSelected);
    auto *list = new QListWidget(&dialog);
    list->setSelectionMode(QAbstractItemView::NoSelection);
    layout->addWidget(list, 1);
    auto *status = new QLabel(&dialog);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);

    auto *task = new RelayTask(&dialog);
    struct State {
        QStringList hashes;
        QSet<QString> checked;
        bool selecting = false;
        bool busy = false;
    };
    auto state = std::make_shared<State>();
    auto rebuild = std::make_shared<std::function<void()>>();
    // Every change ends by reading the account again, so a half-finished request still shows what VK created.
    const auto reload = [=] {
        task->start({{"operation", "vk-info"}, {"account", slot()}}, [=](const QJsonObject &event) {
            if (event["type"] == "result") {
                state->hashes.clear();
                for (const auto &hash : event["value"].toObject()["hashes"].toArray()) state->hashes << hash.toString();
                for (const auto &hash : QSet<QString>(state->checked)) if (!state->hashes.contains(hash)) state->checked.remove(hash);
                if (state->checked.isEmpty()) state->selecting = false;
            }
            if (event["type"] == "error") status->setText(RuText(event["text"].toString()));
            if (event["type"] == "finished") { state->busy = false; (*rebuild)(); }
        });
    };
    const auto remove = [=, &dialog](const QStringList &hashes) {
        const auto text = hashes.size() == 1 ? RuText("Удалить хеш и завершить его звонок в VK?")
                                             : RuText("Удалить выбранные хеши (%1) и завершить их звонки в VK?").arg(hashes.size());
        if (QMessageBox::question(&dialog, RuText("Удаление хешей"), text) != QMessageBox::Yes) return;
        state->busy = true;
        (*rebuild)();
        status->setText(RuText("Удаление…"));
        task->start({{"operation", "vk-hashes-delete"}, {"account", slot()}, {"hashes", QJsonArray::fromStringList(hashes)}}, [=](const QJsonObject &event) {
            if (event["type"] == "result") {
                state->checked.clear();
                const int unfinished = event["value"].toObject()["unfinished"].toInt();
                status->setText(unfinished ? RuText("Хеши удалены. Звонков, которые не удалось завершить в VK: %1").arg(unfinished) : RuText("Хеши удалены"));
            }
            if (event["type"] == "error") status->setText(RuText(event["text"].toString()));
            if (event["type"] == "finished") reload();
        });
    };
    *rebuild = [=] {
        list->clear();
        for (const auto &hash : state->hashes) {
            auto *item = new QListWidgetItem(list);
            auto *row = new QWidget(list);
            auto *rowLayout = new QHBoxLayout(row);
            rowLayout->setContentsMargins(6, 2, 6, 2);
            auto *check = new QCheckBox(row);
            check->setVisible(state->selecting);
            check->setChecked(state->checked.contains(hash));
            check->setAttribute(Qt::WA_TransparentForMouseEvents);
            rowLayout->addWidget(check);
            auto *label = new QLabel(hash, row);
            label->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
            rowLayout->addWidget(label, 1);
            auto *copy = new QPushButton(RuText("Копировать"), row);
            QObject::connect(copy, &QPushButton::clicked, row, [hash, status] {
                QApplication::clipboard()->setText(hash);
                status->setText(RuText("Хеш скопирован"));
            });
            rowLayout->addWidget(copy);
            auto *drop = new QPushButton("✕", row);
            drop->setToolTip(RuText("Удалить хеш и завершить звонок в VK"));
            drop->setFixedWidth(32);
            drop->setVisible(!state->selecting);
            drop->setEnabled(!state->busy);
            QObject::connect(drop, &QPushButton::clicked, row, [=] { remove({hash}); });
            rowLayout->addWidget(drop);
            new LongPress(row, [=] {
                if (state->busy || state->selecting) return;
                state->selecting = true;
                state->checked = {hash};
                QTimer::singleShot(0, list, [=] { (*rebuild)(); });
            }, [=] {
                if (!state->selecting) return;
                if (!state->checked.remove(hash)) state->checked.insert(hash);
                if (state->checked.isEmpty()) state->selecting = false;
                QTimer::singleShot(0, list, [=] { (*rebuild)(); });
            });
            item->setSizeHint(row->sizeHint());
            list->setItemWidget(item, row);
        }
        hint->setText(state->hashes.isEmpty() ? RuText("Хешей пока нет. Нажмите +, чтобы создать.")
                      : state->selecting ? RuText("Выбрано: %1").arg(state->checked.size())
                                         : RuText("Хешей: %1. Удерживайте хеш, чтобы выделить несколько.").arg(state->hashes.size()));
        add->setVisible(!state->selecting);
        add->setEnabled(!state->busy && state->hashes.size() < maxHashes);
        selectAll->setVisible(state->selecting);
        removeSelected->setVisible(state->selecting);
        removeSelected->setEnabled(!state->busy && !state->checked.isEmpty());
        applySelected->setVisible(state->selecting);
        applySelected->setEnabled(!state->busy && !state->checked.isEmpty());
    };
    QObject::connect(applySelected, &QPushButton::clicked, &dialog, [=, &dialog] {
        QStringList chosen;
        for (const auto &hash : state->hashes) if (state->checked.contains(hash)) chosen << hash;
        ApplyHashesToProfiles(&dialog, chosen, status);
    });
    QObject::connect(selectAll, &QPushButton::clicked, &dialog, [=] {
        state->checked = QSet<QString>(state->hashes.begin(), state->hashes.end());
        (*rebuild)();
    });
    QObject::connect(removeSelected, &QPushButton::clicked, &dialog, [=] {
        QStringList chosen;
        for (const auto &hash : state->hashes) if (state->checked.contains(hash)) chosen << hash;
        remove(chosen);
    });
    QObject::connect(add, &QPushButton::clicked, &dialog, [=, &dialog] {
        bool ok = false;
        const int count = QInputDialog::getInt(&dialog, RuText("Создать хеши"), RuText("Сколько хешей создать:"), 1, 1,
                                               qMin(6, maxHashes - static_cast<int>(state->hashes.size())), 1, &ok);
        if (!ok) return;
        state->busy = true;
        (*rebuild)();
        status->setText(RuText("Создание хешей…"));
        task->start({{"operation", "vk-hashes"}, {"account", slot()}, {"count", static_cast<int>(state->hashes.size()) + count}}, [=](const QJsonObject &event) {
            if (event["type"] == "progress" || event["type"] == "error") status->setText(RuText(event["text"].toString()));
            if (event["type"] == "progress" && event["value"].toObject().contains("hashes")) {
                state->hashes.clear();
                for (const auto &hash : event["value"].toObject()["hashes"].toArray()) state->hashes << hash.toString();
                (*rebuild)();
            }
            if (event["type"] == "result") status->setText(RuText("Хеши созданы"));
            if (event["type"] == "finished") reload();
        });
    });
    QObject::connect(accountPicker, &QComboBox::currentIndexChanged, &dialog, [=] {
        state->checked.clear();
        state->selecting = false;
        state->busy = true;
        (*rebuild)();
        reload();
    });
    state->busy = true;
    (*rebuild)();
    reload();
    dialog.exec();
    *rebuild = nullptr; // the row lambdas hold it
}
} // namespace

bool SaveVKRelayPreviews(const QString &directory) {
    if (directory.isEmpty()) return true;
    QDir().mkpath(directory);
    const auto previousTheme = themeManager()->current_theme;
    bool saved = true;
    for (const QString theme : {QStringLiteral("flatgray"), QStringLiteral("qdarkstyle")}) {
        themeManager()->ApplyTheme(theme, true);
        const auto snapshot = [&](QWidget &widget, const QString &name) {
            widget.show();
            // The window appears once its stored data is read, or without it a moment later.
            QElapsedTimer waited;
            waited.start();
            while (!widget.isVisible() && waited.elapsed() < 2000) QApplication::processEvents(QEventLoop::AllEvents, 20);
            for (int i = 0; i < 6; ++i) QApplication::processEvents();
            saved = widget.grab().save(directory + "/vk-" + name + "-" + theme + ".png") && saved;
        };
        {
            DialogAccountLab dialog;
            snapshot(dialog, "account");
        }
        {
            DialogRelayModes dialog;
            snapshot(dialog, "modes");
        }
        {
            DialogVKRelay dialog;
            snapshot(dialog, "deploy-list");
        }
        {
            // The TURN source of a profile with «Привязать» beside it, and what that button opens.
            QDialog dialog;
            auto *form = new QFormLayout(&dialog);
            auto *row = RelaySourceRow(RelayAccountPicker(&dialog));
            form->addRow(RuText("Источник TURN"), row);
            dialog.setMinimumWidth(460);
            snapshot(dialog, "turn-source");
            if (auto *menu = row->findChild<QMenu *>()) {
                menu->ensurePolished();
                menu->adjustSize();
                saved = menu->grab().save(directory + "/vk-turn-source-menu-" + theme + ".png") && saved;
            }
        }
    }
    themeManager()->ApplyTheme(previousTheme, true);
    return saved;
}

void RelayDialog::setVisible(bool visible) {
    if (!visible || loaded) {
        waiting = false;
        QDialog::setVisible(visible);
        return;
    }
    if (waiting) return;
    waiting = true;
    QTimer::singleShot(400, this, [this] { appear(); });
}
void RelayDialog::appear() {
    if (!waiting) return;
    waiting = false;
    QDialog::setVisible(true);
}
void RelayDialog::setLoaded() {
    loaded = true;
    appear();
}

DialogAccountLab::DialogAccountLab(QWidget *parent) : RelayDialog(parent) {
    setWindowTitle(RuText("Лаборатория аккаунтов"));
    setObjectName("accountLab");
    resize(720, 480);
    auto *accountLayout = new QVBoxLayout(this);
    auto *labHint = new QLabel(RuText("Привязка не меняет источник TURN в профилях: выберите аккаунт в самом профиле. Что берут новые профили, задаётся в «Режимах TURN протоколов»."), this);
    labHint->setWordWrap(true);
    accountLayout->addWidget(labHint);
    // One tab per service, each with its own list and its own "add" button.
    auto *providerTabs = new QTabWidget(this);
    providerTabs->setObjectName("accountLabTabs");
    providerTabs->setDocumentMode(true);
    // Document mode draws a line beside the tabs; the window has none anywhere else.
    providerTabs->tabBar()->setDrawBase(false);
    accountLayout->addWidget(providerTabs, 1);
    QListWidget *providerLists[2];
    QPushButton *addButtons[2];
    for (int i = 0; i < 2; ++i) {
        auto *page = new QWidget(providerTabs);
        auto *pageLayout = new QVBoxLayout(page);
        pageLayout->setContentsMargins(0, 6, 0, 0);
        pageLayout->setSpacing(6);
        providerLists[i] = new QListWidget(page);
        providerLists[i]->setObjectName(i == 0 ? "accountLabList" : "accountLabMaxList");
        pageLayout->addWidget(providerLists[i], 1);
        addButtons[i] = new QPushButton(i == 0 ? RuText("Добавить аккаунт VK") : RuText("Добавить аккаунт MAX"), page);
        addButtons[i]->setObjectName(i == 0 ? "accountLabAddVK" : "accountLabAddMax");
        auto *row = new QHBoxLayout;
        row->addWidget(addButtons[i]);
        row->addStretch();
        pageLayout->addLayout(row);
        providerTabs->addTab(page, i == 0 ? "VK" : "MAX");
    }
    auto *accountList = providerLists[0];
    auto *maxList = providerLists[1];
    auto *addVK = addButtons[0];
    auto *addMax = addButtons[1];
    auto *accountButtons = new QHBoxLayout;
    accountLayout->addLayout(accountButtons);
    auto *relink = new QPushButton(RuText("Войти заново"), this);
    auto *unlink = new QPushButton(RuText("Отвязать"), this);
    auto *exportBtn = new QPushButton(RuText("Экспорт"), this);
    exportBtn->setObjectName("accountLabExport");
    auto *importBtn = new QPushButton(RuText("Импорт"), this);
    importBtn->setObjectName("accountLabImport");
    for (auto *button : {relink, unlink, exportBtn, importBtn}) accountButtons->addWidget(button);
    accountButtons->addStretch();
    relink->setEnabled(false);
    unlink->setEnabled(false);
    auto *status = new QLabel(this);
    status->setWordWrap(true);
    accountLayout->addWidget(status);
    auto *settings = Configs::dataManager->settingsRepo.get();
    auto *accountTask = new RelayTask(this);
    auto shown = std::make_shared<QJsonObject>();
    auto reloadAccounts = std::make_shared<std::function<void()>>();
    // A sign-in or a removal under way: the background reading of the list does not turn the buttons off.
    auto busy = std::make_shared<bool>(false);
    const auto selectedAccount = [accountList, maxList, providerTabs] {
        auto *item = (providerTabs->currentIndex() == 0 ? accountList : maxList)->currentItem();
        return item ? item->data(Qt::UserRole).toJsonObject() : QJsonObject{};
    };
    const auto updateButtons = [=] {
        const bool chosen = !*busy && !selectedAccount().isEmpty();
        relink->setEnabled(chosen);
        unlink->setEnabled(chosen);
        exportBtn->setEnabled(!*busy && !(*shown)["accounts"].toArray().isEmpty());
        importBtn->setEnabled(!*busy);
        // Before the first reading the free places are not known: the sign-in checks them itself.
        addVK->setEnabled(!*busy && (shown->isEmpty() || !(*shown)["free_vk"].toString().isEmpty()));
        addMax->setEnabled(!*busy && (shown->isEmpty() || !(*shown)["free_max"].toString().isEmpty()));
    };
    connect(accountList, &QListWidget::currentItemChanged, this, updateButtons);
    connect(maxList, &QListWidget::currentItemChanged, this, updateButtons);
    connect(providerTabs, &QTabWidget::currentChanged, this, updateButtons);
    const auto showAccounts = [=](const QJsonObject &value) {
        if (value == *shown) return;
        *shown = value;
        const auto previous = selectedAccount()["id"].toString();
        accountList->clear();
        maxList->clear();
        bool vkLinked = false;
        int vkCount = 0, maxCount = 0;
        for (const auto &entry : value["accounts"].toArray()) {
            const auto account = entry.toObject();
            const bool vk = account["provider"] == "vk";
            (vk ? vkCount : maxCount)++;
            QString text = vk ? account["name"].toString() : RuText("Группа ") + account["group"].toString();
            if (vk && !account["user"].toString().isEmpty() && !account["name"].toString().contains(account["user"].toString()))
                text += "  ·  ID " + account["user"].toString();
            if (!account["linked"].toBool()) text += RuText("  ·  войдите заново");
            else if (!account["ready"].toBool()) text += RuText("  ·  привяжите заново для TURN");
            else if (vk && !vkLinked) text += RuText("  ·  по умолчанию");
            if (vk && account["linked"].toBool()) vkLinked = true;
            auto *list = vk ? accountList : maxList;
            auto *item = new QListWidgetItem(text, list);
            item->setData(Qt::UserRole, account);
            if (account["id"] == previous) list->setCurrentItem(item);
        }
        if (vkCount == 0)
            (new QListWidgetItem(RuText("Аккаунтов VK пока нет. Новые профили работают через VK Teams без входа."), accountList))->setFlags(Qt::NoItemFlags);
        if (maxCount == 0)
            (new QListWidgetItem(RuText("Аккаунтов MAX пока нет."), maxList))->setFlags(Qt::NoItemFlags);
        providerTabs->setTabText(0, vkCount ? QStringLiteral("VK · %1").arg(vkCount) : QStringLiteral("VK"));
        providerTabs->setTabText(1, maxCount ? QStringLiteral("MAX · %1").arg(maxCount) : QStringLiteral("MAX"));
        if (settings->vk_relay_linked != vkLinked) {
            settings->vk_relay_linked = vkLinked;
            settings->Save();
        }
    };
    *reloadAccounts = [=, this] {
        accountTask->start({{"operation", "accounts-list"}}, [=, this](const QJsonObject &event) {
            if (event["type"] == "error") status->setText(RuText(event["text"].toString()));
            if (event["type"] == "result") {
                const auto value = event["value"].toObject();
                relayRememberAccounts(value);
                showAccounts(value);
            }
            if (event["type"] == "finished") {
                *busy = false;
                updateButtons();
                setLoaded();
            }
        });
    };
    // What the last reading gave is there from the first frame; a change since then replaces it.
    if (const auto seen = relaySeenAccounts(); !seen.isEmpty()) {
        showAccounts(seen);
        setLoaded();
    }
    updateButtons();
    (*reloadAccounts)();
    const auto loginHandler = [=](const QJsonObject &event) {
        if (event["type"] == "progress" || event["type"] == "error") status->setText(RuText(event["text"].toString()));
        if (event["type"] == "cancelled") status->clear();
        if (event["type"] == "result") status->setText(RuText("Аккаунт привязан"));
        if (event["type"] == "finished") (*reloadAccounts)();
    };
    for (int i = 0; i < 2; ++i) connect(addButtons[i], &QPushButton::clicked, this, [=, this] {
        // The warning of the original app, with its five seconds and the choice not to see it again.
        if (*busy || (i == 1 && !ConfirmMaxRisk(this))) return;
        *busy = true;
        updateButtons();
        status->clear();
        relayAccountLogin(accountTask, i == 0 ? QStringLiteral("vk") : QStringLiteral("max"), relayLoginTheme(this), loginHandler);
    });
    connect(relink, &QPushButton::clicked, this, [=, this] {
        const auto account = selectedAccount();
        if (*busy || account.isEmpty()) return;
        const bool vk = account["provider"] == "vk";
        if (!vk && !ConfirmMaxRisk(this)) return;
        *busy = true;
        updateButtons();
        QJsonObject request{{"operation", vk ? "vk-login" : "max-login"}, {"account", account["id"]}};
        if (!vk) request["value"] = relayLoginTheme(this);
        accountTask->start(request, loginHandler);
    });
    connect(unlink, &QPushButton::clicked, this, [=, this] {
        const auto account = selectedAccount();
        if (*busy || account.isEmpty()) return;
        const auto id = account["id"].toString();
        const auto provider = account["provider"].toString();
        const auto text = provider == "vk"
                              ? (id == "account" ? RuText("Профили, которые работают через этот аккаунт, потребуют повторной привязки. "
                                                                  "Профили с хешами «Созданные в клиенте» перейдут в ручной режим. Отвязать аккаунт?")
                                                 : RuText("Профили, которые работают через этот аккаунт, потребуют повторной привязки. Отвязать аккаунт?"))
                              : RuText("Токен и группа MAX будут удалены из этого приложения. Профили с этим аккаунтом перестанут подключаться. Отвязать?");
        if (QMessageBox::question(this, RuText("Отвязать аккаунт"), text) != QMessageBox::Yes) return;
        bool last = true;
        for (const auto &entry : (*shown)["accounts"].toArray()) {
            const auto other = entry.toObject();
            if (other["provider"] == provider && other["id"] != id && other["linked"].toBool()) last = false;
        }
        *busy = true;
        updateButtons();
        accountTask->start({{"operation", "secret-delete"}, {"id", id}}, [=](const QJsonObject &event) {
            if (event["type"] == "done") {
                // The profiles that ran on it say so from now on: guest calls are for those that never had an account.
                if (last) RelayKeepUnlinkedAccount(provider);
                if (id == "account" && !ResetQWDTTHashSources())
                    status->setText(RuText("Аккаунт отвязан, но не удалось сохранить часть профилей. Проверьте доступ к базе."));
            }
            if (event["type"] == "error") status->setText(RuText(event["text"].toString()));
            if (event["type"] == "finished") (*reloadAccounts)();
        });
    });
    const auto runExport = [=, this](bool qrMode, bool allAccounts) {
        if (*busy) return;
        const auto acc = selectedAccount();
        const QString slot = allAccounts ? QString() : acc["id"].toString();
        if (!allAccounts && slot.isEmpty()) {
            QMessageBox::information(this, RuText("Экспорт привязки"), RuText("Выберите аккаунт в списке."));
            return;
        }
        bool ok = false;
        const QString pass = QInputDialog::getText(this, RuText("Пароль для шифрования"),
            RuText("Задайте пароль (не менее 4 символов). Он понадобится при импорте на другом устройстве:"),
            QLineEdit::Password, QString(), &ok);
        if (!ok || pass.isEmpty()) return;
        if (pass.size() < 4) {
            QMessageBox::warning(this, RuText("Экспорт привязки"), RuText("Пароль должен содержать не менее 4 символов."));
            return;
        }
        *busy = true;
        updateButtons();
        status->clear();
        QJsonObject req{{"operation", "accounts-export"}, {"value", pass}};
        if (!slot.isEmpty()) req["account"] = slot;
        accountTask->start(req, [=, this](const QJsonObject &event) {
            if (event["type"] == "error") status->setText(RuText(event["text"].toString()));
            if (event["type"] == "result") {
                const QString payload = event["value"].toObject()["payload"].toString();
                if (qrMode) {
                    QDialog dlg(this);
                    dlg.setWindowTitle(RuText("QR-код привязки"));
                    auto *lay = new QVBoxLayout(&dlg);
                    lay->addWidget(ShareBlocks::Qr(&dlg, RuText("Отсканируйте в Rawline на другом устройстве"), payload));
                    lay->addWidget(ShareBlocks::Text(&dlg, RuText("Зашифрованный код"), payload, true));
                    auto *closeBtn = new QDialogButtonBox(QDialogButtonBox::Close, &dlg);
                    connect(closeBtn, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
                    lay->addWidget(closeBtn);
                    dlg.exec();
                } else {
                    const QString path = NativeFileDialog::getSaveFileName(this, RuText("Сохранить привязку"),
                        QDir::homePath() + "/rawline-accounts.rawacc", RuText("Привязка Rawline (*.rawacc);;Все файлы (*)"));
                    if (!path.isEmpty()) {
                        QFile f(path);
                        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                            f.write(payload.toUtf8());
                            f.close();
                            status->setText(RuText("Привязка сохранена в зашифрованный файл."));
                        } else {
                            QMessageBox::warning(this, RuText("Экспорт привязки"), RuText("Не удалось записать файл."));
                        }
                    }
                }
            }
            if (event["type"] == "finished") {
                *busy = false;
                updateButtons();
            }
        });
    };
    auto *exportMenu = new QMenu(exportBtn);
    exportMenu->addAction(RuText("Выбранный аккаунт → QR-код"), this, [=] { runExport(true, false); });
    exportMenu->addAction(RuText("Выбранный аккаунт → файл (.rawacc)"), this, [=] { runExport(false, false); });
    exportMenu->addAction(RuText("Все аккаунты → файл (.rawacc)"), this, [=] { runExport(false, true); });
    exportBtn->setMenu(exportMenu);

    const auto runImportPayload = [=, this](const QString &payload) {
        if (*busy || payload.trimmed().isEmpty()) return;
        bool ok = false;
        const QString pass = QInputDialog::getText(this, RuText("Импорт привязки"),
            RuText("Введите пароль, заданный при экспорте:"), QLineEdit::Password, QString(), &ok);
        if (!ok || pass.isEmpty()) return;
        *busy = true;
        updateButtons();
        status->clear();
        accountTask->start({{"operation", "accounts-import"}, {"id", payload.trimmed()}, {"value", pass}}, [=, this](const QJsonObject &event) {
            if (event["type"] == "error") status->setText(RuText(event["text"].toString()));
            if (event["type"] == "result") {
                const int n = event["value"].toObject()["imported"].toInt();
                status->setText(RuText("Импортировано аккаунтов: %1").arg(n));
            }
            if (event["type"] == "finished") (*reloadAccounts)();
        });
    };
    auto *importMenu = new QMenu(importBtn);
    importMenu->addAction(RuText("Из файла (.rawacc)"), this, [=, this] {
        const QString path = NativeFileDialog::getOpenFileName(this, RuText("Открыть файл привязки"),
            QDir::homePath(), RuText("Привязка Rawline (*.rawacc);;Все файлы (*)"));
        if (path.isEmpty()) return;
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) {
            QMessageBox::warning(this, RuText("Импорт привязки"), RuText("Не удалось открыть файл."));
            return;
        }
        runImportPayload(QString::fromUtf8(f.read(512 * 1024)));
    });
    importMenu->addAction(RuText("Вставить код (из QR / буфера)"), this, [=, this] {
        bool ok = false;
        const QString code = QInputDialog::getText(this, RuText("Импорт привязки"),
            RuText("Вставьте код rawline-acc://v1/...:"), QLineEdit::Normal, QString(), &ok);
        if (ok && !code.trimmed().isEmpty()) runImportPayload(code);
    });
    importBtn->setMenu(importMenu);

    connect(this, &QDialog::finished, accountTask, &RelayTask::cancel);
}

// What each relay protocol's new and imported profiles take where their link names nothing: one window per protocol.
DialogRelayModes::DialogRelayModes(QWidget *parent) : QDialog(parent) {
    setWindowTitle(RuText("Режимы TURN протоколов"));
    setObjectName("relayModes");
    auto *layout = new QVBoxLayout(this);
    auto *note = new QLabel(RuText("Параметры, с которыми импортируются профили, если ссылка или подписка их не задаёт. "
                            "Выбор, сделанный в самом профиле, остаётся и после обновления подписки."), this);
    note->setWordWrap(true);
    layout->addWidget(note);
    for (const auto &protocol : Configs::RelayImportDefaults::Protocols()) {
        auto *group = new QGroupBox(protocol.title, this);
        group->setObjectName("relayDefaults_" + protocol.kind);
        auto *row = new QHBoxLayout(group);
        auto *summary = new QLabel(Configs::RelayImportDefaults::Summary(protocol.kind), group);
        summary->setWordWrap(true);
        row->addWidget(summary, 1);
        auto *configure = new QPushButton(RuText("Настроить"), group);
        configure->setObjectName("relayDefaultsOpen_" + protocol.kind);
        row->addWidget(configure);
        const auto kind = protocol.kind;
        connect(configure, &QPushButton::clicked, this, [this, kind, summary] {
            if (RelayImportDefaultsDialog(this, kind)) summary->setText(Configs::RelayImportDefaults::Summary(kind));
        });
        layout->addWidget(group);
    }
    layout->addStretch();
    resize(860, 600);
}

DialogVKRelay::DialogVKRelay(QWidget *parent) : RelayDialog(parent) {
    setWindowTitle(RuText("Деплой протоколов"));
    resize(860, 600);
    auto *layout = new QVBoxLayout(this);
    auto *tabs = new QTabWidget(this);
    layout->addWidget(tabs);
    auto *status = new QLabel(this);
    status->setWordWrap(true);
    auto *storeTask = new RelayTask(this);
    auto servers = std::make_shared<QJsonArray>();
    savedRelayServers = servers;
    auto lists = std::make_shared<QMap<QString, QListWidget *>>();
    auto pages = std::make_shared<QList<QWidget *>>();
    const auto refresh = [servers, lists] {
        for (auto it = lists->begin(); it != lists->end(); ++it) {
            it.value()->clear();
            for (const auto &entry : *servers) {
                const auto server = entry.toObject();
                if (server["kind"] != it.key())
                    continue;
                const auto name = server["name"].toString();
                auto *item = new QListWidgetItem(name.isEmpty() ? server["host"].toString() : name + " — " + server["host"].toString(), it.value());
                item->setData(Qt::UserRole, server["id"]);
            }
        }
    };
    const auto persist = [=](QJsonObject server) {
        bool found = false;
        for (int i = 0; i < servers->size(); ++i)
            if ((*servers)[i].toObject()["id"] == server["id"]) {
                (*servers)[i] = server;
                found = true;
                break;
            }
        if (!found)
            servers->append(server);
        refresh();
        storeTask->start({{"operation", "secret-set"},
                          {"id", "servers"},
                          {"value", QString::fromUtf8(QJsonDocument(*servers).toJson(QJsonDocument::Compact))}},
                         [=](const QJsonObject &event) {
                             if (event["type"] == "error")
                                 status->setText(RuText(event["text"].toString()));
                         });
    };
    const auto checkpoint = [=](const QJsonObject &state) {
        for (const auto &entry : *servers) {
            auto stored = entry.toObject();
            if (stored["id"] != state["id"])
                continue;
            for (const auto &key : {"console", "status", "progress"})
                stored[key] = state[key];
            const bool sameEndpoint = stored["host"] == state["host"] && stored["sshPort"] == state["sshPort"];
            if (sameEndpoint || state["config"].toString().isEmpty()) {
                stored["config"] = state["config"];
                stored["installed"] = state["installed"];
            }
            if (sameEndpoint)
                for (const auto &key : {"hostKey", "adminPin", "mdttKey"})
                    stored[key] = state[key];
            if (sameEndpoint && state["deployedPorts"].toBool())
                for (const auto &key : {"manualPorts", "peerPort", "wgPort", "rawPort", "directPort", "adminPort", "webPort", "localPort"})
                    stored[key] = state[key];
            persist(stored);
            return;
        }
    };
    for (const auto &kind : {QString("mrtt"), QString("qwdtt"), QString("csqtt"), QString("wdttplus"), QString("freeturn"), QString("olcrtc")}) {
        auto *page = new QWidget(tabs);
        page->setEnabled(false);
        pages->append(page);
        tabs->addTab(page, RuText("Деплой ") + kindTitle(kind));
        auto *pageLayout = new QVBoxLayout(page);
        if (kind == "mrtt") {
            // A turning circle at the top right, only while installs run; a click opens their window.
            auto *jobsButton = new MrttJobs::Spinner(page);
            jobsButton->hide();
            auto *top = new QHBoxLayout;
            top->addStretch();
            top->addWidget(jobsButton);
            pageLayout->addLayout(top);
            connect(jobsButton, &MrttJobs::Spinner::clicked, this, [this] { MrttJobs::show(this); });
            const int token = MrttJobs::nextWatcher++;
            MrttJobs::watchers[token] = [jobsButton] {
                jobsButton->setToolTip(RuText("Установка серверов: %1").arg(MrttJobs::jobs.size()));
                jobsButton->setVisible(!MrttJobs::jobs.isEmpty());
            };
            MrttJobs::watchers[token]();
            connect(this, &QObject::destroyed, [token] { MrttJobs::watchers.remove(token); });
        }
        auto *group = new QGroupBox(RuText("VPS для деплоя"), page);
        pageLayout->addWidget(group);
        auto *groupLayout = new QVBoxLayout(group);
        auto *list = new QListWidget(group);
        groupLayout->addWidget(list);
        (*lists)[kind] = list;
        const auto open = [=, this](QJsonObject server) {
            auto *editor = new ServerEditor(server, persist, this, checkpoint);
            editor->setAttribute(Qt::WA_DeleteOnClose);
            // MRTT installs run side by side: its windows do not block each other or the status button.
            if (server["kind"] != "mrtt") editor->setWindowModality(Qt::WindowModal);
            editor->show();
        };
        // A saved server opens its menu; "Управление сервером" there is this deploy editor.
        connect(list, &QListWidget::itemDoubleClicked, this, [=, this](QListWidgetItem *item) {
            const auto id = item->data(Qt::UserRole).toJsonValue();
            const auto current = [servers, id] {
                for (const auto &entry : *servers)
                    if (entry.toObject()["id"] == id) return entry.toObject();
                return QJsonObject();
            };
            if (current().isEmpty()) return;
            OpenServerMenu(this, current, [=] { if (const auto s = current(); !s.isEmpty()) open(s); });
        });
        auto *buttons = new QHBoxLayout;
        pageLayout->addLayout(buttons);
        auto *add = new QPushButton(RuText("Добавить VPS для деплоя"), page);
        auto *remove = new QPushButton(RuText("Удалить из списка"), page);
        buttons->addWidget(add);
        buttons->addWidget(remove);
        connect(add, &QPushButton::clicked, this, [=] {
            const auto server = freshServer(kind);
            open(server);
        });
        connect(remove, &QPushButton::clicked, this, [=, this] {
            auto *item = list->currentItem();
            if (!item)
                return;
            if (QMessageBox::question(this, RuText("Удалить из списка"),
                                      RuText("Удалить запись VPS? Установленный сервис на сервере останется.")) !=
                QMessageBox::Yes)
                return;
            const auto id = item->data(Qt::UserRole).toJsonValue();
            for (int i = 0; i < servers->size(); ++i)
                if ((*servers)[i].toObject()["id"] == id) {
                    servers->removeAt(i);
                    break;
                }
            refresh();
            storeTask->start({{"operation", "secret-set"},
                              {"id", "servers"},
                              {"value", QString::fromUtf8(QJsonDocument(*servers).toJson(QJsonDocument::Compact))}},
                             [=](const QJsonObject &event) {
                                 if (event["type"] == "error")
                                     status->setText(RuText(event["text"].toString()));
                             });
        });
    }
    storeTask->start({{"operation", "secret-get"}, {"id", "servers"}}, [=, this](const QJsonObject &event) {
        if (event["type"] == "finished") setLoaded();
        if (event["type"] == "result") {
            const auto raw = event["value"].toString().toUtf8();
            const auto doc = QJsonDocument::fromJson(raw);
            if (!raw.isEmpty() && !doc.isArray()) {
                status->setText(RuText("Не удалось прочитать список серверов"));
                return;
            }
            *servers = doc.array();
            refresh();
            for (auto *page : *pages)
                page->setEnabled(true);
        }
        if (event["type"] == "error")
            status->setText(RuText(event["text"].toString()));
    });
    layout->addWidget(status);
}

#include <algorithm>
#include "include/ui/setting/dialog_servers.h"
#include "include/configs/outbounds/mrtt.h"
#include "include/configs/outbounds/qwdtt.h"
#include "include/configs/outbounds/wdttplus.h"
#include "include/global/Utils.hpp"
#include "include/ui/setting/dialog_vk_relay.h"
#include "include/ui/setting/dialog_wdttplus_exit.h"
#include "include/ui/utils/ShareBlocks.h"
#include <QCheckBox>
#include <QComboBox>
#include <QFontDatabase>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QRandomGenerator>
#include <QSignalBlocker>
#include <QTabWidget>
#include <QTextCursor>
#include <QTimer>
#include <QUuid>
#include <QCommandLinkButton>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QApplication>
#include <QClipboard>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QMenu>
#include <QMessageBox>
#include "include/ui/device_row.h"
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSpinBox>
#include <QTableWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <optional>

namespace ServerLinks {
QString QueryEscape(const QString &value) {
    QString out;
    for (const auto c : value.toUtf8()) {
        const auto u = static_cast<unsigned char>(c);
        if ((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '-' || u == '_' || u == '.' || u == '~')
            out += QChar(u);
        else if (u == ' ')
            out += '+';
        else
            out += QString("%%1").arg(u, 2, 16, QChar('0')).toUpper();
    }
    return out;
}

QString Qwdtt(const QJsonObject &server, const QString &name, const QString &password, const QStringList &hashes, const QJsonObject &access = {}) {
    auto host = server["host"].toString().trimmed();
    if (host.contains(':') && !host.startsWith('[')) host = "[" + host + "]";
    QString extras;
    for (const auto &[parameter, key] : {std::pair{"raw", "raw_port"}, std::pair{"direct", "direct_port"}}) {
        const int port = access[key].toInt(server[parameter == QLatin1String("raw") ? "rawPort" : "directPort"].toString().toInt());
        if (port > 0 && port <= 65535) extras += QString("&%1=%2").arg(parameter).arg(port);
    }
    if (!access["diag_key"].toString().isEmpty()) extras += "&dk=" + QueryEscape(access["diag_key"].toString());
    return "qwdtt://config?name=" + QueryEscape(name.isEmpty() ? password : name) + "&peer=" + QueryEscape(host + ":" + server["peerPort"].toString()) + extras +
           "&hashes=" + QueryEscape(hashes.join(',')) + "&workers=18&port=9000&pass=" + QueryEscape(password);
}

QString LegacyWdtt(const QJsonObject &server, const QString &password, const QStringList &hashes) {
    const auto wg = server["wgPort"].toString().isEmpty() ? QStringLiteral("56001") : server["wgPort"].toString();
    return "wdtt://" + server["host"].toString().trimmed() + ":" + server["peerPort"].toString() + ":" + wg + ":9000:" + QString::fromLatin1(QUrl::toPercentEncoding(password)) + ":" + hashes.join(',');
}

bool IsOwnerAccess(const QJsonObject &server, const QString &password) {
    return !password.isEmpty() && password == server["password"].toString();
}
}

namespace {
// A text field, or the fallback when the server left it empty or out.
QString textOr(const QJsonValue &value, const QString &fallback) {
    const auto text = value.toString();
    return text.isEmpty() ? fallback : text;
}

QString bytesText(double bytes) {
    const char *units[] = {"Б", "КБ", "МБ", "ГБ", "ТБ"};
    int unit = 0;
    while (bytes >= 1024 && unit < 4) { bytes /= 1024; ++unit; }
    return QString::number(bytes, 'f', unit == 0 ? 0 : 1) + " " + QString::fromUtf8(units[unit]);
}

QString dateText(qint64 seconds, const QString &none = QStringLiteral("бессрочно")) {
    return seconds > 0 ? QDateTime::fromSecsSinceEpoch(seconds).toString("dd.MM.yyyy") : none;
}

QString timeText(qint64 seconds) {
    return seconds > 0 ? QDateTime::fromSecsSinceEpoch(seconds).toString("dd.MM.yyyy HH:mm") : QStringLiteral("—");
}

QStringList hashList(const QString &value) {
    QStringList out;
    for (auto item : value.split(QRegularExpression("[,;\\n]"), Qt::SkipEmptyParts))
        if (!(item = item.trimmed()).isEmpty()) out.append(item);
    return out;
}

QTableWidgetItem *cell(const QString &text, const QVariant &key = {}) {
    auto *item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    if (key.isValid()) item->setData(Qt::UserRole, key);
    return item;
}

// A click on the empty part of a table drops its selection and current row.
class ClearOnEmptyClick : public QObject {
public:
    using QObject::QObject;
    bool eventFilter(QObject *, QEvent *event) override {
        if (event->type() == QEvent::MouseButtonPress) {
            auto *view = static_cast<QTableWidget *>(parent());
            if (!view->indexAt(static_cast<QMouseEvent *>(event)->position().toPoint()).isValid()) {
                view->clearSelection();
                view->setCurrentIndex({});
            }
        }
        return false;
    }
};

QTableWidget *table(QWidget *parent, const QStringList &headers) {
    auto *view = new QTableWidget(0, int(headers.size()), parent);
    view->setHorizontalHeaderLabels(headers);
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->setSelectionMode(QAbstractItemView::SingleSelection);
    view->verticalHeader()->setVisible(false);
    view->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    view->setAlternatingRowColors(true);
    view->viewport()->installEventFilter(new ClearOnEmptyClick(view));
    return view;
}

// Up to four hash fields; a pasted VK call link is read as its hash.
// One server screen: calls go through the core's relay helper; failures land in the status line.
class ServerScreen : public QDialog {
protected:
    QJsonObject server;
    RelayTask *task;
    QProgressBar *busy;
    QLabel *status;
    QList<QWidget *> actions;
    int running = 0;

    ServerScreen(QWidget *parent, QJsonObject value, const QString &title) : QDialog(parent), server(std::move(value)) {
        setWindowTitle(title + " — " + textOr(server["name"], server["host"].toString()));
        setAttribute(Qt::WA_DeleteOnClose);
        task = new RelayTask(this);
        busy = new QProgressBar(this);
        busy->setRange(0, 0);
        busy->setMaximumHeight(6);
        busy->setTextVisible(false);
        // The first load starts as the screen opens: a bar that took its row only while loading moved the table
        // down and back up again, and the status line growing after it moved it once more.
        auto keep = busy->sizePolicy();
        keep.setRetainSizeWhenHidden(true);
        busy->setSizePolicy(keep);
        busy->hide();
        status = new QLabel(this);
        status->setWordWrap(true);
        status->setTextInteractionFlags(Qt::TextSelectableByMouse);
        status->setMinimumHeight(status->fontMetrics().lineSpacing());
    }

    void call(const QString &operation, const QJsonObject &value, const std::function<void(const QJsonValue &)> &done) {
        if (++running == 1) {
            busy->show();
            for (auto *widget : actions) widget->setEnabled(false);
        }
        status->clear();
        auto result = std::make_shared<std::optional<QJsonValue>>();
        task->start({{"operation", operation}, {"server", server}, {"value", QString::fromUtf8(QJsonDocument(value).toJson(QJsonDocument::Compact))}},
                    [this, result, done](const QJsonObject &event) {
                        const auto type = event["type"].toString();
                        if (type == "result") *result = event["value"];
                        if (type == "error") status->setText(event["text"].toString());
                        if (type != "finished") return;
                        if (--running == 0) {
                            busy->hide();
                            for (auto *widget : actions) widget->setEnabled(true);
                        }
                        if (result->has_value()) done(**result);
                    });
    }

    void wdttPlus(const QStringList &args, const std::function<void(const QJsonObject &)> &done, int timeout = 45) {
        call("wdttplus-admin", {{"args", QJsonArray::fromStringList(args)}, {"timeout", timeout}}, [done](const QJsonValue &value) { done(value.toObject()); });
    }

    QPushButton *button(const QString &text, QLayout *layout, const std::function<void()> &clicked) {
        auto *b = new QPushButton(text, this);
        if (clicked) connect(b, &QPushButton::clicked, this, clicked);
        layout->addWidget(b);
        actions.append(b);
        return b;
    }

    bool confirm(const QString &title, const QString &text) {
        return QMessageBox::question(this, title, text) == QMessageBox::Yes;
    }
};

// A modal form with OK/Cancel around a QFormLayout.
struct FormDialog {
    QDialog dialog;
    QFormLayout *form;
    QVBoxLayout *layout;
    FormDialog(QWidget *parent, const QString &title) : dialog(parent) {
        dialog.setWindowTitle(title);
        dialog.setMinimumWidth(520);
        layout = new QVBoxLayout(&dialog);
        form = new QFormLayout;
        form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        layout->addLayout(form);
    }
    bool exec(const std::function<bool()> &valid = {}) {
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        layout->addWidget(buttons);
        QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, [this, valid] { if (!valid || valid()) dialog.accept(); });
        QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        return dialog.exec() == QDialog::Accepted;
    }
};

QSpinBox *spin(QWidget *parent, int minimum, int maximum, int value) {
    auto *box = new QSpinBox(parent);
    box->setRange(minimum, maximum);
    box->setValue(value);
    return box;
}

// «Пользователи и подписки» of a qWDTT server: the original app's access list over its admin API.
// An MRTT 2.6 server has the same admin API; its configs get their TURN accounts from the server (ProviderSharing.kt).
class QwdttAccess : public ServerScreen {
    QLineEdit *search;
    QTableWidget *view;
    QJsonArray items;
    bool mrtt;
    QJsonObject serverAccounts;  // id → provider

    QJsonObject selected() const {
        const auto row = view->currentRow();
        if (row < 0) return {};
        const auto password = view->item(row, 0)->data(Qt::UserRole).toString();
        for (const auto &entry : items)
            if (entry.toObject()["password"].toString() == password) return entry.toObject();
        return {};
    }

    void admin(const QString &path, const QJsonObject &form, const std::function<void(const QJsonObject &)> &done) {
        QJsonObject call{{"path", path}};
        if (!form.isEmpty() || path != "/admin/passwords") call["form"] = form;
        ServerScreen::call("qwdtt-admin", call, [done](const QJsonValue &value) { done(value.toObject()); });
    }

    void mrttCall(const QJsonObject &value, const std::function<void(const QJsonValue &)> &done) { call("mrtt-admin", value, done); }
    static int remainingDays(const QJsonObject &access) {
        if (access["expires_at"].toDouble() == 0) return 365;
        const qint64 left = qint64(access["expires_at"].toDouble()) - QDateTime::currentSecsSinceEpoch();
        return int(std::clamp<qint64>((left + 86399) / 86400, 1, 365));
    }
    void loadAccounts(const std::function<void()> &done = {}) {
        mrttCall({{"action", "accounts"}}, [this, done](const QJsonValue &value) {
            serverAccounts = value.toObject();
            if (done) done();
        });
    }
    // The server accounts this config gets its TURN from: provider → account ID.
    void withBinding(const QString &password, const std::function<void(const QJsonObject &)> &done) {
        if (password.isEmpty()) { done({}); return; }
        mrttCall({{"action", "binding-list"}, {"passwords", QJsonArray{password}}}, [done](const QJsonValue &value) { const auto list = value.toArray(); done(list.isEmpty() ? QJsonObject{} : list[0].toObject()); });
    }
    void bind(const QString &password, const QStringList &accounts, int days) {
        mrttCall({{"action", "binding-issue"}, {"password", password}, {"accounts", QJsonArray::fromStringList(accounts)}, {"days", days}},
                 [this, accounts](const QJsonValue &) { refresh(); status->setText(accounts.isEmpty() ? QStringLiteral("Конфиг отвязан от аккаунтов сервера") : QStringLiteral("Аккаунты сервера привязаны")); });
    }
    void accountsDialog() {
        QDialog dialog(this);
        dialog.setWindowTitle(QStringLiteral("Аккаунты сервера"));
        dialog.resize(480, 380);
        auto *layout = new QVBoxLayout(&dialog);
        auto *hint = new QLabel(QStringLiteral("Аккаунты VK и MAX, через которые сервер выдаёт TURN конфигам с серверной привязкой. Загружаются из лаборатории аккаунтов этого компьютера."), &dialog);
        hint->setWordWrap(true);
        layout->addWidget(hint);
        auto *list = new QListWidget(&dialog);
        layout->addWidget(list, 1);
        const auto fill = [this, list] {
            list->clear();
            for (auto it = serverAccounts.begin(); it != serverAccounts.end(); ++it) {
                auto *item = new QListWidgetItem(it.value().toString().toUpper() + " · " + it.key(), list);
                item->setData(Qt::UserRole, it.key());
            }
            if (serverAccounts.isEmpty()) list->addItem(QStringLiteral("На сервере нет аккаунтов"));
        };
        fill();
        auto *row = new QHBoxLayout;
        layout->addLayout(row);
        auto *upload = new QPushButton(QStringLiteral("Загрузить из лаборатории"), &dialog);
        auto *remove = new QPushButton(QStringLiteral("Удалить"), &dialog);
        auto *close = new QPushButton(QStringLiteral("Закрыть"), &dialog);
        row->addWidget(upload);
        row->addWidget(remove);
        row->addStretch();
        row->addWidget(close);
        connect(close, &QPushButton::clicked, &dialog, &QDialog::accept);
        connect(upload, &QPushButton::clicked, &dialog, [this, &dialog, fill] {
            call("accounts-list", {}, [this, &dialog, fill](const QJsonValue &value) {
                QStringList titles, slotIds;
                for (const auto &entry : value.toObject()["accounts"].toArray()) {
                    const auto account = entry.toObject();
                    if (!account["ready"].toBool()) continue;
                    titles << account["provider"].toString().toUpper() + " · " + textOr(account["name"], account["id"].toString());
                    slotIds << account["id"].toString();
                }
                if (slotIds.isEmpty()) { QMessageBox::information(&dialog, dialog.windowTitle(), QStringLiteral("В лаборатории аккаунтов нет привязанных VK или MAX.")); return; }
                bool ok = false;
                const auto chosen = QInputDialog::getItem(&dialog, dialog.windowTitle(), QStringLiteral("Аккаунт лаборатории"), titles, 0, false, &ok);
                if (!ok) return;
                mrttCall({{"action", "account-import"}, {"slot", slotIds[titles.indexOf(chosen)]}}, [this, fill](const QJsonValue &id) {
                    status->setText(QStringLiteral("Аккаунт %1 сохранён на сервере").arg(id.toString()));
                    loadAccounts(fill);
                });
            });
        });
        connect(remove, &QPushButton::clicked, &dialog, [this, list, fill] {
            const auto id = list->currentItem() ? list->currentItem()->data(Qt::UserRole).toString() : QString();
            if (id.isEmpty() || !confirm(QStringLiteral("Удалить аккаунт?"), QStringLiteral("%1 будет удалён с сервера. Выданные для него привязки перестанут работать.").arg(id))) return;
            mrttCall({{"action", "account-remove"}, {"id", id}}, [this, fill](const QJsonValue &) { loadAccounts(fill); });
        });
        dialog.exec();
    }

    void refresh() {
        if (mrtt) loadAccounts();
        admin("/admin/passwords", {}, [this](const QJsonObject &value) {
            items = {};
            for (const auto &entry : value["passwords"].toArray())
                if (!ServerLinks::IsOwnerAccess(server, entry.toObject()["password"].toString())) items.append(entry);
            render();
            if (items.isEmpty()) status->setText(mrtt ? QStringLiteral("Конфигов пока нет. Создайте первый кнопкой «Новый конфиг».") : QStringLiteral("Доступов пока нет. Создайте первый кнопкой «Новый доступ»."));
        });
    }

    void render() {
        const auto query = search->text().trimmed();
        view->setRowCount(0);
        for (const auto &entry : items) {
            const auto o = entry.toObject();
            const auto label = o["label"].toString(), password = o["password"].toString();
            if (!query.isEmpty() && !label.contains(query, Qt::CaseInsensitive) && !password.contains(query, Qt::CaseInsensitive) &&
                !o["vk_hash"].toString().contains(query, Qt::CaseInsensitive))
                continue;
            const int row = view->rowCount();
            view->insertRow(row);
            const auto devices = o["device_ids"].toArray().size();
            const QString state = o["is_deactivated"].toBool() ? QStringLiteral("выключен") : o["active_devices"].toInt() > 0 ? QStringLiteral("активен") : QString();
            view->setItem(row, 0, cell(label.isEmpty() ? password : label, password));
            view->setItem(row, 1, cell(password));
            view->setItem(row, 2, cell(dateText(qint64(o["expires_at"].toDouble()))));
            view->setItem(row, 3, cell(QString("%1/%2").arg(devices).arg(o["max_devices"].toInt(1))));
            view->setItem(row, 4, cell(bytesText(o["up_bytes"].toDouble() + o["down_bytes"].toDouble())));
            view->setItem(row, 5, cell(state));
        }
    }

    // Create or edit: name, days and devices.
    void form(const QJsonObject &existing) {
        if (mrtt) withBinding(existing["password"].toString(), [this, existing](const QJsonObject &bound) { form(existing, bound); });
        else form(existing, {});
    }
    void form(const QJsonObject &existing, const QJsonObject &bound) {
        const bool fresh = existing.isEmpty();
        const int dayLimit = mrtt ? 365 : 3650;
        FormDialog dialog(this, fresh ? (mrtt ? QStringLiteral("Новый конфиг") : QStringLiteral("Новый пароль доступа")) : (mrtt ? QStringLiteral("Изменить конфиг") : QStringLiteral("Изменить доступ")));
        auto *label = new QLineEdit(existing["label"].toString(), &dialog.dialog);
        dialog.form->addRow(QStringLiteral("Имя (кому выдан)"), label);
        QMap<QString, QComboBox *> accounts;
        if (mrtt) {
            for (const auto &provider : {QStringLiteral("vk"), QStringLiteral("max")}) {
                auto *box = new QComboBox(&dialog.dialog);
                box->addItem(QStringLiteral("Нет"), QString());
                for (auto it = serverAccounts.begin(); it != serverAccounts.end(); ++it)
                    if (it.value().toString() == provider) box->addItem(it.key(), it.key());
                box->setCurrentIndex(qMax(0, box->findData(bound[provider].toString())));
                accounts[provider] = box;
                dialog.form->addRow(QStringLiteral("Аккаунт сервера %1").arg(provider.toUpper()), box);
            }
            auto *hint = new QLabel(serverAccounts.isEmpty() ? QStringLiteral("На сервере нет аккаунтов: конфиг работает через аккаунт VK или MAX того, кто его импортирует. Аккаунты сервера добавляются кнопкой «Аккаунты сервера».")
                                                             : QStringLiteral("С аккаунтом сервера клиент получает TURN через MDTT или HTTPS. Для личного режима выберите свой аккаунт VK или MAX."), &dialog.dialog);
            hint->setWordWrap(true);
            dialog.form->addRow(hint);
        }
        auto *days = new QLineEdit(fresh ? QStringLiteral("30") : QString(), &dialog.dialog);
        days->setPlaceholderText(fresh ? QString() : QStringLiteral("пусто — без изменений"));
        dialog.form->addRow(mrtt ? QStringLiteral("Дней (0 — бессрочно)") : (fresh ? QStringLiteral("Дней") : QStringLiteral("Продлить на дней")), days);
        auto *devices = spin(&dialog.dialog, 1, 100, existing["max_devices"].toInt(1));
        dialog.form->addRow(QStringLiteral("Устройств"), devices);
        bool daysOK = false;
        int dayCount = 0;
        if (!dialog.exec([&] {
                dayCount = days->text().trimmed().toInt(&daysOK);
                if ((fresh || !days->text().trimmed().isEmpty()) && (!daysOK || dayCount < (mrtt ? 0 : 1) || dayCount > dayLimit)) {
                    QMessageBox::warning(&dialog.dialog, windowTitle(), QStringLiteral("Дней: от %1 до %2").arg(mrtt ? 0 : 1).arg(dayLimit));
                    return false;
                }
                return true;
            }))
            return;
        QJsonObject values{{"max_devices", QString::number(devices->value())}, {"label", label->text().trimmed()}};
        if (daysOK) values["days"] = QString::number(dayCount);
        QStringList chosen;
        bool rebind = false;
        for (auto it = accounts.cbegin(); it != accounts.cend(); ++it) {
            if (!it.value()->currentData().toString().isEmpty()) chosen << it.value()->currentData().toString();
            rebind |= it.value()->currentData().toString() != bound[it.key()].toString();
        }
        const auto bindAfter = [this, chosen, rebind](const QJsonObject &saved) {
            if (rebind && !saved["password"].toString().isEmpty()) bind(saved["password"].toString(), chosen, remainingDays(saved));
        };
        if (fresh) {
            if (values["label"].toString().isEmpty()) values.remove("label");
            admin("/admin/passwords", values, [this, bindAfter](const QJsonObject &created) { refresh(); bindAfter(created); });
        } else {
            values["password"] = existing["password"];
            admin("/admin/passwords/update", values, [this, bindAfter](const QJsonObject &updated) { refresh(); bindAfter(updated); details(updated); });
        }
    }

    // The access with its QR code, both share links, password and bound devices.
    void newSubscription() {
        mrttCall({{"action", "subscription-nodes"}}, [this](const QJsonValue &value) {
            FormDialog form(this, QStringLiteral("Серверы подписки"));
            auto *list = new QListWidget(&form.dialog);
            form.layout->addWidget(list);
            for (const auto &node : value.toArray()) {
                auto *item = new QListWidgetItem(node.toString(), list);
                const bool primary = list->count() == 1;
                item->setCheckState(primary ? Qt::Checked : Qt::Unchecked);
                if (primary) item->setFlags(item->flags() & ~Qt::ItemIsUserCheckable);
            }
            form.form->addRow(new QLabel(QStringLiteral("Устройства и срок действия учитываются на первом сервере."), &form.dialog));
            if (!form.exec()) return;
            QJsonArray nodes;
            for (int i = 0; i < list->count(); ++i)
                if (list->item(i)->checkState() == Qt::Checked) nodes.append(list->item(i)->text());
            mrttCall({{"action", "subscription-sources"}, {"nodes", nodes}}, [this, nodes](const QJsonValue &reply) {
                FormDialog editor(this, QStringLiteral("Новая подписка MRTT"));
                auto *title = new QLineEdit(&editor.dialog);
                auto *days = spin(&editor.dialog, 0, 365, 30);
                auto *limit = spin(&editor.dialog, 0, 10000, 1);
                auto *provider = new QComboBox(&editor.dialog);
                provider->addItem("VK", "vk");
                provider->addItem("MAX", "max");
                editor.form->addRow(QStringLiteral("Название"), title);
                editor.form->addRow(QStringLiteral("Дней (0 — бессрочно)"), days);
                editor.form->addRow(QStringLiteral("Устройств (0 — без ограничения)"), limit);
                editor.form->addRow(QStringLiteral("Аккаунт"), provider);
                auto *configs = new QListWidget(&editor.dialog);
                editor.layout->addWidget(configs);
                for (const auto &node : nodes) {
                    const auto address = node.toString();
                    int index = 0;
                    for (const auto &item : reply.toObject()[address].toArray()) {
                        const auto source = item.toObject();
                        const auto name = textOr(source["label"], QStringLiteral("Конфиг #%1").arg(++index));
                        auto *row = new QListWidgetItem(address + " · " + name, configs);
                        row->setCheckState(Qt::Unchecked);
                        row->setData(Qt::UserRole, address);
                        row->setData(Qt::UserRole + 1, source["password"].toString());
                    }
                }
                QJsonObject sources;
                auto *hint = new QLabel(QStringLiteral("Выберите хотя бы один конфиг каждого сервера."), &editor.dialog);
                editor.layout->addWidget(hint);
                if (!editor.exec([&] {
                    if (title->text().trimmed().isEmpty()) { title->setFocus(); return false; }
                    sources = QJsonObject();
                    for (int i = 0; i < configs->count(); ++i) {
                        auto *row = configs->item(i);
                        if (row->checkState() != Qt::Checked) continue;
                        const auto address = row->data(Qt::UserRole).toString();
                        auto passwords = sources[address].toArray();
                        passwords.append(row->data(Qt::UserRole + 1).toString());
                        sources[address] = passwords;
                    }
                    if (sources.size() == nodes.size()) return true;
                    hint->setText(QStringLiteral("У одного или нескольких серверов нет выбранного конфига."));
                    return false;
                })) return;
                mrttCall({{"action", "subscription-new"}, {"name", title->text().trimmed()}, {"days", days->value()},
                          {"limit", limit->value()}, {"provider", provider->currentData().toString()}, {"nodes", nodes},
                          {"sources", sources}}, [this](const QJsonValue &) { subscriptions(); });
            });
        });
    }

    void localProxy(const QString &suffix = {}, const QJsonObject &data = {}) {
        QJsonObject request{{"path", QStringLiteral("/admin/local-proxy") + suffix}};
        if (!data.isEmpty()) request["data"] = data;
        call("qwdtt-admin", request, [this](const QJsonValue &value) {
            const auto state = value.toObject();
            QDialog dialog(this);
            dialog.setWindowTitle(QStringLiteral("Управление трафиком MRTT"));
            dialog.setMinimumWidth(520);
            auto *layout = new QVBoxLayout(&dialog);
            auto *info = new QLabel(QStringLiteral("Локальный SOCKS5 на сервере для всех клиентов. Частные адреса идут напрямую."), &dialog);
            info->setWordWrap(true);
            layout->addWidget(info);
            auto *list = new QComboBox(&dialog);
            const auto active = state["active_profile_id"].toString();
            for (const auto &row : state["profiles"].toArray()) {
                const auto item = row.toObject();
                list->addItem(item["name"].toString() + QStringLiteral(" · 127.0.0.1:") + QString::number(item["port"].toInt()), item);
                if (item["id"].toString() == active) list->setCurrentIndex(list->count()-1);
            }
            layout->addWidget(new QLabel(active.isEmpty() ? QStringLiteral("Прокси выключен") :
                QStringLiteral("Активен · ") + list->currentText() + (state["port_listening"].toBool(true) ? QString() : QStringLiteral(" · порт недоступен")), &dialog));
            layout->addWidget(list);
            auto *actions = new QHBoxLayout;
            layout->addLayout(actions);
            auto selectedProxy = [list] { return list->currentData().toJsonObject(); };
            auto edit = [&](QJsonObject item) {
                FormDialog form(&dialog, QStringLiteral("Локальный SOCKS5"));
                auto *name = new QLineEdit(item["name"].toString(), &form.dialog);
                auto *port = spin(&form.dialog, 1, 65535, item["port"].toInt(1080));
                auto *user = new QLineEdit(item["username"].toString(), &form.dialog);
                auto *pass = new QLineEdit(item["password"].toString(), &form.dialog);
                pass->setEchoMode(QLineEdit::Password);
                form.form->addRow(QStringLiteral("Название"), name);
                form.form->addRow(QStringLiteral("Порт"), port);
                form.form->addRow(QStringLiteral("Логин"), user);
                form.form->addRow(QStringLiteral("Пароль"), pass);
                if (!form.exec([&] {
                    if (!name->text().trimmed().isEmpty() && user->text().isEmpty() == pass->text().isEmpty()) return true;
                    QMessageBox::warning(&form.dialog, QStringLiteral("SOCKS5"), QStringLiteral("Укажите название. Логин и пароль задаются вместе."));
                    return false;
                })) return;
                dialog.accept();
                localProxy({}, {{"id", item["id"].toString()}, {"name", name->text().trimmed()}, {"port", port->value()},
                                {"username", user->text()}, {"password", pass->text()}});
            };
            auto add = [&](const QString &title, const std::function<void()> &handler) {
                auto *b = new QPushButton(title, &dialog);
                actions->addWidget(b);
                connect(b, &QPushButton::clicked, &dialog, handler);
            };
            add(QStringLiteral("Добавить"), [&] { edit({}); });
            if (list->count()) {
                add(QStringLiteral("Изменить"), [&] { edit(selectedProxy()); });
                add(QStringLiteral("Направить в прокси"), [&] {
                    dialog.accept();
                    localProxy("/activate", {{"id", selectedProxy()["id"].toString()}});
                });
                add(QStringLiteral("Удалить"), [&] {
                    const auto id = selectedProxy()["id"].toString();
                    if (id == active) { QMessageBox::information(&dialog, "SOCKS5", QStringLiteral("Сначала выключите прокси.")); return; }
                    if (QMessageBox::question(&dialog, "SOCKS5", QStringLiteral("Удалить выбранный профиль?")) == QMessageBox::Yes) {
                        dialog.accept();
                        localProxy("/delete", {{"id", id}});
                    }
                });
            }
            if (!active.isEmpty()) add(QStringLiteral("Выключить"), [&] { dialog.accept(); localProxy("/activate", {{"id", ""}}); });
            dialog.exec();
        });
    }

    void subscriptions() {
        call("qwdtt-admin", {{"path", "/admin/subscriptions"}}, [this](const QJsonValue &value) {
            const auto rows = value.toObject()["subscriptions"].toArray();

            QDialog dialog(this);
            dialog.setWindowTitle(QStringLiteral("Подписки MRTT"));
            auto *outer = new QVBoxLayout(&dialog);
            auto *create = new QPushButton(QStringLiteral("Создать подписку"), &dialog);
            connect(create, &QPushButton::clicked, &dialog, [this, &dialog] { dialog.reject(); newSubscription(); });
            outer->addWidget(create);
            if (rows.isEmpty()) outer->addWidget(new QLabel(QStringLiteral("На сервере нет подписок"), &dialog));
            auto *scroll = new QScrollArea(&dialog);
            auto *body = new QWidget;
            auto *list = new QVBoxLayout(body);
            for (const auto &row : rows) {
                const auto sub = row.toObject();
                auto *name = new QLabel(textOr(sub["name"], sub["id"].toString()), body);
                name->setTextFormat(Qt::PlainText);
                auto font = name->font(); font.setBold(true); name->setFont(font);
                list->addWidget(name);
                QStringList nodes;
                for (const auto &node : sub["nodes"].toArray()) nodes << node.toString();
                if (!nodes.isEmpty()) {
                    auto *peers = new QLabel(nodes.join(", "), body);
                    peers->setTextFormat(Qt::PlainText);
                    peers->setWordWrap(true);
                    list->addWidget(peers);
                }
                const auto limit = sub["max_devices"].toInt();
                list->addWidget(new QLabel(QStringLiteral("%1 · Устройств %2 / %3 · %4")
                    .arg(sub["enabled"].toBool() ? QStringLiteral("Включена") : QStringLiteral("Отключена"))
                    .arg(sub["devices"].toArray().size()).arg(limit > 0 ? QString::number(limit) : QStringLiteral("∞"))
                    .arg(dateText(qint64(sub["expires_at"].toDouble()))), body));
                for (const auto &entry : sub["members"].toArray()) {
                    const auto member = entry.toObject();
                    const auto password = member["password"].toString();
                    if (password.isEmpty()) continue;
                    auto *add = new QPushButton(QStringLiteral("Добавить в профили · ") + textOr(member["label"], server["host"].toString()), body);
                    connect(add, &QPushButton::clicked, &dialog, [this, &dialog, password, member] {
                        dialog.accept();
                        mrttCall({{"action", "link"}, {"password", password}, {"name", textOr(member["label"], server["host"].toString())}},
                                 [this](const QJsonValue &url) {
                            if (MW_handle_deeplink && !url.toString().isEmpty()) {
                                MW_handle_deeplink(url.toString());
                                status->setText(QStringLiteral("Ссылка передана на импорт"));
                            }
                        });
                    });
                    list->addWidget(add);
                }
                list->addSpacing(12);
            }
            list->addStretch();
            scroll->setWidget(body);
            scroll->setWidgetResizable(true);
            outer->addWidget(scroll);
            dialog.resize(520, 450);
            dialog.exec();
        });
    }

    void createExit(const QString &password) {
        FormDialog editor(this, QStringLiteral("Новое исходящее MRTT"));
        auto *name = new QLineEdit(&editor.dialog);
        auto *host = new QLineEdit(&editor.dialog);
        auto *port = spin(&editor.dialog, 1, 65535, 46000);
        auto *kind = new QComboBox(&editor.dialog);
        kind->addItem(QStringLiteral("Каскад MRTT"), "mrtt");
        kind->addItem(QStringLiteral("Xray · VLESS, Hysteria 2, WARP MASQUE"), "xray");
        auto *secret = new QLineEdit(&editor.dialog);
        secret->setEchoMode(QLineEdit::Password);
        auto *outbound = new QPlainTextEdit(&editor.dialog);
        editor.form->addRow(QStringLiteral("Тип"), kind);
        editor.form->addRow(QStringLiteral("Название"), name);
        editor.form->addRow(QStringLiteral("Адрес выхода"), host);
        editor.form->addRow(QStringLiteral("Порт"), port);
        editor.form->addRow(QStringLiteral("Пароль конфига"), secret);
        editor.form->addRow(QStringLiteral("Исходящее Xray (JSON)"), outbound);
        auto show = [=, layout = editor.form](int index) {
            for (QWidget *field : QList<QWidget *>{port, secret, outbound}) {
                const bool visible = (field == outbound) == (index == 1);
                field->setVisible(visible);
                if (auto *label = layout->labelForField(field)) label->setVisible(visible);
            }
        };
        connect(kind, &QComboBox::currentIndexChanged, &editor.dialog, show);
        show(0);
        if (!editor.exec([=] {
            return !name->text().trimmed().isEmpty() && !host->text().trimmed().isEmpty() &&
                   (kind->currentIndex() == 0 ? !secret->text().isEmpty() : QJsonDocument::fromJson(outbound->toPlainText().toUtf8()).isObject());
        })) return;
        mrttCall({{"action", "create-exit"}, {"kind", kind->currentData().toString()}, {"name", name->text().trimmed()},
                  {"host", host->text().trimmed()}, {"port", port->value()},
                  {"password", kind->currentIndex() == 0 ? secret->text() : outbound->toPlainText()}},
                 [this, password](const QJsonValue &) { chooseRoute(password, false); });
    }

    void createRouting(const QString &password, const QJsonArray &exits) {
        FormDialog editor(this, QStringLiteral("Новый профиль правил"));
        auto *name = new QLineEdit(&editor.dialog);
        editor.form->addRow(QStringLiteral("Название"), name);
        editor.form->addRow(new QLabel(QStringLiteral("Правила проверяются сверху вниз. Разделяйте адреса запятой."), &editor.dialog));
        auto *scroll = new QScrollArea(&editor.dialog);
        scroll->setWidgetResizable(true);
        scroll->setMinimumHeight(200);
        auto *body = new QWidget(scroll);
        auto *rows = new QVBoxLayout(body);
        rows->setAlignment(Qt::AlignTop);
        scroll->setWidget(body);
        editor.layout->addWidget(scroll);
        auto *add = new QPushButton(QStringLiteral("Добавить правило"), &editor.dialog);
        editor.layout->addWidget(add);
        connect(add, &QPushButton::clicked, &editor.dialog, [rows, body, exits] {
            if (rows->count() >= 64) return;
            auto *row = new QWidget(body);
            auto *line = new QHBoxLayout(row);
            auto *input = new QLineEdit(row);
            input->setPlaceholderText(QStringLiteral("Домены, IPv4 или CIDR"));
            line->addWidget(input, 1);
            auto *target = new QComboBox(row);
            target->addItem(QStringLiteral("Входная нода"), "entry");
            target->addItem(QStringLiteral("Выход подключения"), "direct");
            target->addItem(QStringLiteral("Блокировать"), "block");
            for (const auto &value : exits) {
                const auto item = value.toObject();
                const auto id = item["id"].toString();
                if (!id.isEmpty()) target->addItem(textOr(item["name"], id), id);
            }
            line->addWidget(target);
            auto *remove = new QPushButton(QStringLiteral("×"), row);
            remove->setToolTip(QStringLiteral("Удалить правило"));
            remove->setAutoDefault(false);
            line->addWidget(remove);
            connect(remove, &QPushButton::clicked, row, [rows, row] {
                rows->removeWidget(row);
                row->deleteLater();
            });
            rows->addWidget(row);
        });
        add->click();
        QJsonArray rules;
        if (!editor.exec([&] {
            if (name->text().trimmed().isEmpty()) { name->setFocus(); return false; }
            rules = QJsonArray();
            for (int i = 0; i < rows->count(); ++i) {
                auto *row = rows->itemAt(i)->widget();
                auto *input = row->findChild<QLineEdit *>();
                QJsonArray selectors;
                for (auto part : input->text().toLower().split(','))
                    if (!part.trimmed().isEmpty()) selectors.append(part.trimmed());
                if (selectors.isEmpty() || selectors.size() > 64) { input->setFocus(); return false; }
                rules.append(QJsonObject{{"selectors", selectors}, {"exit", row->findChild<QComboBox *>()->currentData().toString()}});
            }
            return true;
        })) return;
        const auto id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(8);
        mrttCall({{"action", "routing-save"}, {"id", id}, {"name", name->text().trimmed()}, {"rules", rules}},
                 [this, password](const QJsonValue &) { chooseRoute(password, true); });
    }

    void chooseRoute(const QString &password, bool routing) {
        mrttCall({{"action", "routes"}, {"password", password}}, [this, password, routing](const QJsonValue &value) {
            const auto response = value.toObject();
            if (response["outbound_version"].toInt() < 1) {
                status->setText(QStringLiteral("Обновите сервер MRTT до версии 2.4"));
                return;
            }
            FormDialog form(this, routing ? QStringLiteral("Серверная маршрутизация") : QStringLiteral("Выход подключения"));
            auto *choices = new QComboBox(&form.dialog);
            choices->addItem(routing ? QStringLiteral("Без правил") : QStringLiteral("По умолчанию на сервере"), QString());
            if (!routing) choices->addItem(QStringLiteral("Входная нода"), QStringLiteral("direct"));
            for (const auto &item : response[routing ? "routing_profiles" : "exits"].toArray()) {
                const auto row = item.toObject();
                const auto id = row["id"].toString();
                if (id.isEmpty()) continue;
                const auto kind = row["kind"].toString();
                choices->addItem(textOr(row["name"], id) + (kind.isEmpty() ? QString() : " · " + kind), id);
            }
            const auto selected = response[routing ? "routing_configs" : "configs"].toArray().at(0).toString();
            choices->setCurrentIndex(choices->findData(selected));
            form.form->addRow(routing ? QStringLiteral("Профиль правил") : QStringLiteral("Нода или исходящее"), choices);
            if (routing) {
                auto *add = new QPushButton(QStringLiteral("Создать профиль правил"), &form.dialog);
                connect(add, &QPushButton::clicked, &form.dialog, [this, &form, password, response] {
                    form.dialog.reject();
                    createRouting(password, response["exits"].toArray());
                });
                form.form->addRow(add);
            }
            if (!routing) {
                auto *create = new QPushButton(QStringLiteral("Добавить исходящее"), &form.dialog);
                connect(create, &QPushButton::clicked, &form.dialog, [this, &form, password] {
                    form.dialog.reject();
                    createExit(password);
                });
                form.form->addRow(create);
            }
            if (!routing && choices->count() > 2) {
                auto *target = new QLineEdit(QStringLiteral("https://www.google.com/generate_204"), &form.dialog);
                form.form->addRow(QStringLiteral("Адрес проверки"), target);
                auto *ping = new QPushButton(QStringLiteral("Проверить выбранный выход"), &form.dialog);
                ping->setEnabled(choices->currentIndex() >= 2);
                connect(choices, &QComboBox::currentIndexChanged, ping, [ping](int index) { ping->setEnabled(index >= 2); });
                connect(ping, &QPushButton::clicked, &form.dialog, [this, &form, choices, target] {
                    const auto id = choices->currentData().toString();
                    const auto url = target->text().trimmed();
                    form.dialog.reject();
                    mrttCall({{"action", "ping-exit"}, {"id", id}, {"name", url}}, [this](const QJsonValue &ms) {
                        status->setText(QStringLiteral("Задержка выхода · %1 мс").arg(ms.toInt()));
                    });
                });
                form.form->addRow(ping);
            }
            if (!form.exec([choices] { return choices->currentIndex() >= 0; })) return;
            const auto id = choices->currentData().toString();
            if (id == selected) return;
            mrttCall({{"action", routing ? "routing-config" : "config"}, {"password", password}, {"id", id}},
                     [this](const QJsonValue &) { status->setText(QStringLiteral("Маршрут сохранён на сервере")); });
        });
    }

    void details(const QJsonObject &access, const QString &mrttLink = {}) {
        if (access.isEmpty()) return;
        const auto password = access["password"].toString();
        if (mrtt && mrttLink.isEmpty()) {
            mrttCall({{"action", "link"}, {"password", password}, {"name", textOr(access["label"], password)}, {"diag_key", access["diag_key"]}},
                     [this, access](const QJsonValue &link) { if (!link.toString().isEmpty()) details(access, link.toString()); });
            return;
        }
        const auto hashes = hashList(access["vk_hash"].toString());
        const auto title = access["label"].toString().isEmpty() ? password : access["label"].toString();
        QDialog dialog(this);
        dialog.setWindowTitle(title);
        dialog.resize(640, 760);
        auto *outer = new QVBoxLayout(&dialog);
        auto *scroll = new QScrollArea(&dialog);
        scroll->setWidgetResizable(true);
        outer->addWidget(scroll);
        auto *body = new QWidget(scroll);
        scroll->setWidget(body);
        auto *layout = new QVBoxLayout(body);
        const auto link = mrtt ? mrttLink : ServerLinks::Qwdtt(server, title, password, hashes, access);
        if (mrtt) {
            for (bool routing : {false, true}) {
                auto *button = new QPushButton(routing ? QStringLiteral("Серверная маршрутизация") : QStringLiteral("Выход подключения"), body);
                connect(button, &QPushButton::clicked, &dialog, [this, &dialog, password, routing] {
                    dialog.accept();
                    chooseRoute(password, routing);
                });
                layout->addWidget(button);
            }
        }
        layout->addWidget(ShareBlocks::Text(body, mrtt ? QStringLiteral("Ссылка MRTT") : QStringLiteral("Ссылка qWDTT"), link));
        layout->addWidget(ShareBlocks::Qr(body, QStringLiteral("QR-код"), link));
        if (!mrtt) layout->addWidget(ShareBlocks::Text(body, QStringLiteral("Ссылка WDTT (легаси)"), ServerLinks::LegacyWdtt(server, password, hashes)));
        layout->addWidget(ShareBlocks::Text(body, QStringLiteral("Пароль"), password, true));
        auto *stats = new QLabel(QStringLiteral("Истекает: %1    Устройства: %2/%3    Трафик: %4")
                                     .arg(dateText(qint64(access["expires_at"].toDouble())))
                                     .arg(access["device_ids"].toArray().size()).arg(access["max_devices"].toInt(1))
                                     .arg(bytesText(access["up_bytes"].toDouble() + access["down_bytes"].toDouble())), body);
        layout->addWidget(stats);
        if (!access["device_ids"].toArray().isEmpty()) {
            auto *group = new QGroupBox(QStringLiteral("Привязанные устройства"), body);
            auto *rows = new QVBoxLayout(group);
            for (const auto &device : access["device_ids"].toArray()) {
                auto *unbind = addDeviceRow(rows, device.toString());
                connect(unbind, &QToolButton::clicked, &dialog, [this, &dialog, password, device] {
                    if (!confirmDeviceUnlink(&dialog, device.toString())) return;
                    dialog.accept();
                    admin("/admin/passwords/unbind-device", {{"password", password}, {"device_id", device.toString()}},
                          [this](const QJsonObject &updated) { refresh(); details(updated); });
                });

            }
            layout->addWidget(group);
        }
        layout->addStretch();
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        auto *edit = buttons->addButton(QStringLiteral("Изменить"), QDialogButtonBox::ActionRole);
        connect(edit, &QPushButton::clicked, &dialog, [this, &dialog, access] { dialog.accept(); form(access); });
        if (mrtt) {
            auto *add = buttons->addButton(QStringLiteral("В мои профили"), QDialogButtonBox::ActionRole);
            connect(add, &QPushButton::clicked, &dialog, [this, link] { if (MW_handle_deeplink) MW_handle_deeplink(link); status->setText(QStringLiteral("Добавлено в профили")); });
        }
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        outer->addWidget(buttons);
        dialog.exec();
    }

public:
    QwdttAccess(QWidget *parent, const QJsonObject &value, bool isMrtt = false)
        : ServerScreen(parent, value, isMrtt ? QStringLiteral("Конфиги MRTT") : QStringLiteral("Пользователи и подписки")), mrtt(isMrtt) {
        resize(860, 560);
        auto *layout = new QVBoxLayout(this);
        auto *top = new QHBoxLayout;
        search = new QLineEdit(this);
        search->setPlaceholderText(mrtt ? QStringLiteral("Поиск по имени или паролю") : QStringLiteral("Поиск по имени, паролю или хешу"));
        top->addWidget(search, 1);
        button(QStringLiteral("Обновить"), top, [this] { refresh(); });
        if (mrtt) button(QStringLiteral("Трафик"), top, [this] { localProxy(); });
        if (mrtt) button(QStringLiteral("Подписки"), top, [this] { subscriptions(); });
        if (mrtt) button(QStringLiteral("Аккаунты сервера"), top, [this] { accountsDialog(); });
        button(mrtt ? QStringLiteral("Новый конфиг") : QStringLiteral("Новый доступ"), top, [this] { form(QJsonObject{}); });
        layout->addLayout(top);
        layout->addWidget(busy);
        view = table(this, {QStringLiteral("Имя"), QStringLiteral("Пароль"), QStringLiteral("Истекает"), QStringLiteral("Устройства"), QStringLiteral("Трафик"), QStringLiteral("Состояние")});
        layout->addWidget(view, 1);
        auto *bottom = new QHBoxLayout;
        button(QStringLiteral("Подробнее"), bottom, [this] { details(selected()); });
        button(QStringLiteral("Изменить"), bottom, [this] { if (const auto o = selected(); !o.isEmpty()) form(o); });
        button(QStringLiteral("Включить / выключить"), bottom, [this] {
            const auto o = selected();
            if (o.isEmpty()) return;
            admin(o["is_deactivated"].toBool() ? "/admin/passwords/activate" : "/admin/passwords/deactivate", {{"password", o["password"]}}, [this](const QJsonObject &) { refresh(); });
        });
        bottom->addStretch();
        button(QStringLiteral("Удалить"), bottom, [this] {
            const auto o = selected();
            if (o.isEmpty() || !confirm(QStringLiteral("Удалить пароль?"), QStringLiteral("Пароль «%1» и все привязанные устройства будут удалены безвозвратно.")
                                                                             .arg(textOr(o["label"], o["password"].toString()))))
                return;
            admin("/admin/passwords/delete", {{"password", o["password"]}}, [this](const QJsonObject &) { refresh(); });
        });
        layout->addLayout(bottom);
        layout->addWidget(status);
        connect(search, &QLineEdit::textChanged, this, [this] { render(); });
        connect(view, &QTableWidget::cellDoubleClicked, this, [this] { details(selected()); });
        refresh();
    }
};

// «Клиенты и сервер» of a WDTT Plus server: its admin interface over SSH, as its app's ServerAdminClient.
class WdttPlusClients : public ServerScreen {
    QLineEdit *search;
    QTableWidget *view;
    QGroupBox *card;
    QLabel *version, *address, *summary;
    QJsonObject info;
    QJsonArray items;

    QJsonObject selected() const {
        const auto row = view->currentRow();
        if (row < 0) return {};
        const auto password = view->item(row, 0)->data(Qt::UserRole).toString();
        for (const auto &entry : items)
            if (entry.toObject()["password"].toString() == password) return entry.toObject();
        return {};
    }

    void refresh() {
        wdttPlus({"list"}, [this](const QJsonObject &value) {
            info = value["server"].toObject();
            items = value["passwords"].toArray();
            render();
        });
    }

    static qint64 traffic(const QJsonObject &o, const QString &period) {
        const auto t = o["traffic"].toObject()[period].toObject();
        if (!t.isEmpty()) return qint64(t["down"].toDouble() + t["up"].toDouble());
        return qint64(o["down_bytes"].toDouble() + o["up_bytes"].toDouble());
    }

    void render() {
        version->setText("WDTT Plus " + textOr(info["wdtt_plus_version"], "—"));
        address->setText(info["effective_public_ip"].toString().isEmpty() ? info["public_ip"].toString() : info["effective_public_ip"].toString());
        summary->setText(QStringLiteral("Клиенты: %1/%2    Устройства: %3    Подключения: %4\nCPU: %5%    Память: %6%    Сеть: ↓%7 ↑%8 Мбит/с")
                             .arg(info["active_password_count"].toInt()).arg(info["max_passwords"].toInt())
                             .arg(info["device_count"].toInt()).arg(info["active_connections"].toInt())
                             .arg(info["cpu_percent"].toDouble(), 0, 'f', 0).arg(info["memory_percent"].toDouble(), 0, 'f', 0)
                             .arg(info["network_rx_mbps"].toDouble(), 0, 'f', 1).arg(info["network_tx_mbps"].toDouble(), 0, 'f', 1));
        const auto query = search->text().trimmed();
        view->setRowCount(0);
        for (const auto &entry : items) {
            const auto o = entry.toObject();
            const auto label = o["label"].toString(), password = o["password"].toString(), state = o["status"].toString();
            if (!query.isEmpty() && !label.contains(query, Qt::CaseInsensitive) && !password.contains(query, Qt::CaseInsensitive) &&
                !o["vk_hash"].toString().contains(query, Qt::CaseInsensitive))
                continue;
            const int row = view->rowCount();
            view->insertRow(row);
            const auto device = textOr(o["device_name"], o["device"].toObject()["name"].toString());
            view->setItem(row, 0, cell(label.isEmpty() ? password : label, password));
            view->setItem(row, 1, cell(password));
            view->setItem(row, 2, cell(dateText(qint64(o["expires_at"].toDouble()))));
            view->setItem(row, 3, cell(!device.isEmpty() ? device : o["device_id"].toString().isEmpty() ? QStringLiteral("нет") : QStringLiteral("привязано")));
            view->setItem(row, 4, cell(bytesText(double(traffic(o, "all")))));
            view->setItem(row, 5, cell(state == "deactivated" ? QStringLiteral("выключен") : state.startsWith("expired") ? QStringLiteral("истёк")
                                       : !o["device_id"].toString().isEmpty() ? QStringLiteral("привязан") : QString()));
        }
        if (items.isEmpty()) status->setText(QStringLiteral("Клиентов пока нет. Создайте первого кнопкой «Новый клиент»."));
    }

    // The client's wdtt://connect link, as its app's buildServerConnectionLink; none without valid ports.
    QString link(const QJsonObject &access) const {
        auto ports = access["ports"].toString();
        if (ports.isEmpty()) ports = textOr(info["default_ports"], "56000,56001,9000");
        const auto parts = ports.split(',');
        QList<int> numbers;
        for (const auto &part : parts) {
            bool ok;
            const int n = part.trimmed().toInt(&ok);
            if (!ok || n < 1 || n > 65535) return {};
            numbers.append(n);
        }
        if (numbers.size() != 3) return {};
        Configs::wdttplus profile;
        for (const auto &candidate : {info["effective_public_ip"].toString(), info["public_ip"].toString(), server["host"].toString()})
            if (profile.server.isEmpty() && !candidate.trimmed().isEmpty()) profile.server = candidate.trimmed();
        profile.server_port = numbers[0];
        profile.wgPort = numbers[1];
        profile.localPort = numbers[2];
        profile.password = access["password"].toString();
        profile.hashes = hashList(access["vk_hash"].toString());
        profile.name = textOr(access["label"], profile.password);
        return profile.ExportToLink();
    }

    void createForm() {
        FormDialog dialog(this, QStringLiteral("Новый клиент"));
        auto *label = new QLineEdit(&dialog.dialog);
        dialog.form->addRow(QStringLiteral("Имя (кому выдан)"), label);
        auto *days = spin(&dialog.dialog, 0, 365, 30);
        days->setSpecialValueText(QStringLiteral("бессрочно"));
        dialog.form->addRow(QStringLiteral("Дней"), days);
        auto *password = new QLineEdit(&dialog.dialog);
        password->setPlaceholderText(QStringLiteral("пусто — сгенерировать"));
        dialog.form->addRow(QStringLiteral("Пароль"), password);
        if (!dialog.exec([&] {
                const auto own = password->text().trimmed();
                if (!own.isEmpty() && (own.size() < 8 || own.size() > 64)) {
                    QMessageBox::warning(&dialog.dialog, windowTitle(), QStringLiteral("Пароль: от 8 до 64 символов"));
                    return false;
                }
                return true;
            }))
            return;
        QStringList args{"create", "--days", QString::number(days->value())};
        if (!label->text().trimmed().isEmpty()) args += {"--label", label->text().trimmed()};
        if (!password->text().trimmed().isEmpty()) args += {"--client-password", password->text().trimmed()};
        wdttPlus(args, [this](const QJsonObject &) { refresh(); });
    }

    // The client with its link, QR code, password, traffic, device and every edit WDTT Plus offers.
    void details(const QJsonObject &access) {
        if (access.isEmpty()) return;
        const auto password = access["password"].toString();
        QDialog dialog(this);
        dialog.setWindowTitle(textOr(access["label"], password));
        dialog.resize(660, 820);
        auto *outer = new QVBoxLayout(&dialog);
        auto *scroll = new QScrollArea(&dialog);
        scroll->setWidgetResizable(true);
        outer->addWidget(scroll);
        auto *body = new QWidget(scroll);
        scroll->setWidget(body);
        auto *layout = new QVBoxLayout(body);
        const auto share = link(access);
        if (share.isEmpty()) layout->addWidget(new QLabel(QStringLiteral("У клиента некорректные порты: ссылку не собрать"), body));
        else {
            layout->addWidget(ShareBlocks::Text(body, QStringLiteral("Ссылка WDTT Plus"), share));
            layout->addWidget(ShareBlocks::Qr(body, QStringLiteral("QR-код"), share));
        }
        layout->addWidget(ShareBlocks::Text(body, QStringLiteral("Пароль"), password, true));
        layout->addWidget(new QLabel(QStringLiteral("Истекает: %1    Сегодня: %2    Месяц: %3")
                                         .arg(dateText(qint64(access["expires_at"].toDouble())))
                                         .arg(bytesText(double(traffic(access, "today")))).arg(bytesText(double(traffic(access, "month")))), body));
        if (!access["device_id"].toString().isEmpty()) {
            auto *group = new QGroupBox(QStringLiteral("Устройство"), body);
            auto *rows = new QVBoxLayout(group);
            QStringList parts;
            for (const auto &key : {"device_name", "device_ip"})
                if (!access[key].toString().isEmpty()) parts.append(access[key].toString());
            const auto id = access["device_id"].toString();
            auto *unbind = addDeviceRow(rows, parts.isEmpty() ? id : parts.join(" · "), id);
            connect(unbind, &QToolButton::clicked, &dialog, [this, &dialog, password, id] {
                if (!confirmDeviceUnlink(&dialog, id)) return;
                dialog.accept();
                wdttPlus({"unbind", "--password", password}, [this](const QJsonObject &) { refresh(); });
            });
            layout->addWidget(group);
        }
        auto *editGroup = new QGroupBox(QStringLiteral("Изменить"), body);
        auto *form = new QFormLayout(editGroup);
        auto *label = new QLineEdit(access["label"].toString(), editGroup);
        form->addRow(QStringLiteral("Имя"), label);
        auto *days = new QLineEdit(editGroup);
        days->setPlaceholderText(QStringLiteral("пусто — без изменений, 0 — бессрочно"));
        form->addRow(QStringLiteral("Новый срок, дней"), days);
        auto *newPassword = new QLineEdit(editGroup);
        newPassword->setPlaceholderText(QStringLiteral("пусто — без изменений"));
        form->addRow(QStringLiteral("Новый пароль"), newPassword);
        auto *save = new QPushButton(QStringLiteral("Сохранить"), editGroup);
        form->addRow(save);
        layout->addWidget(editGroup);
        layout->addStretch();
        connect(save, &QPushButton::clicked, &dialog, [&, this] {
            bool daysOK = true;
            const int dayCount = days->text().trimmed().isEmpty() ? -1 : days->text().trimmed().toInt(&daysOK);
            if (!daysOK || dayCount > 365) { QMessageBox::warning(&dialog, windowTitle(), QStringLiteral("Дней: от 0 до 365")); return; }
            const auto own = newPassword->text().trimmed();
            if (!own.isEmpty() && (own.size() < 8 || own.size() > 64)) { QMessageBox::warning(&dialog, windowTitle(), QStringLiteral("Пароль: от 8 до 64 символов")); return; }
            // Each change is its own admin command, applied one after another; the new password last.
            if (label->text().trimmed() != access["label"].toString()) wdttPlus({"set-label", "--password", password, "--label", label->text().trimmed()}, [](const QJsonObject &) {});
            if (dayCount >= 0) wdttPlus({"set-expiry", "--password", password, "--days", QString::number(dayCount)}, [](const QJsonObject &) {});
            if (!own.isEmpty()) wdttPlus({"set-password", "--password", password, "--new-password", own}, [](const QJsonObject &) {});
            dialog.accept();
            refresh();
        });
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        outer->addWidget(buttons);
        dialog.exec();
    }

    void settingsForm() {
        FormDialog dialog(this, QStringLiteral("Настройки сервера"));
        auto *dns = new QLineEdit(info["dns"].toString(), &dialog.dialog);
        dialog.form->addRow(QStringLiteral("DNS для клиентов"), dns);
        auto *limit = spin(&dialog.dialog, 1, 500, info["max_passwords"].toInt(50));
        dialog.form->addRow(QStringLiteral("Лимит доступов"), limit);
        auto *ports = new QLineEdit(info["default_ports"].toString(), &dialog.dialog);
        dialog.form->addRow(QStringLiteral("Порты по умолчанию (DTLS,WG,локальный)"), ports);
        auto *host = new QLineEdit(info["public_ip"].toString(), &dialog.dialog);
        host->setPlaceholderText(QStringLiteral("пусто — авто"));
        dialog.form->addRow(QStringLiteral("Публичный адрес"), host);
        if (!dialog.exec()) return;
        wdttPlus({"update-settings", "--dns", dns->text().trimmed(), "--limit", QString::number(limit->value()), "--ports", ports->text().trimmed(),
                  "--public-ip", host->text().trimmed().isEmpty() ? QStringLiteral("auto") : host->text().trimmed()},
                 [this](const QJsonObject &) { refresh(); });
    }

    void maintenance(QPushButton *anchor) {
        QMenu menu(this);
        for (const auto &[command, label] : QList<QPair<QString, QString>>{
                 {"refresh-public-ip", "Определить публичный адрес заново"}, {"cleanup-expired", "Удалить истёкших клиентов"},
                 {"cleanup-orphans", "Отвязать сиротские устройства"}, {"reset-traffic", "Сбросить статистику трафика"}, {"restart", "Перезапустить сервер"}}) {
            menu.addAction(label, this, [this, command, label] {
                if (confirm(QStringLiteral("Обслуживание"), label + "?")) wdttPlus({command}, [this](const QJsonObject &) { refresh(); });
            });
        }
        menu.exec(anchor->mapToGlobal(QPoint(0, anchor->height())));
    }

public:
    WdttPlusClients(QWidget *parent, const QJsonObject &value) : ServerScreen(parent, value, QStringLiteral("Клиенты и сервер")) {
        resize(900, 660);
        auto *layout = new QVBoxLayout(this);
        card = new QGroupBox(QStringLiteral("Сервер"), this);
        auto *cardLayout = new QGridLayout(card);
        version = new QLabel(card);
        version->setStyleSheet("font-weight: bold");
        address = new QLabel(card);
        address->setTextInteractionFlags(Qt::TextSelectableByMouse);
        summary = new QLabel(card);
        cardLayout->addWidget(version, 0, 0);
        cardLayout->addWidget(address, 0, 1);
        cardLayout->addWidget(summary, 1, 0, 1, 2);
        auto *cardButtons = new QHBoxLayout;
        button(QStringLiteral("Настройки"), cardButtons, [this] { settingsForm(); });
        auto *service = button(QStringLiteral("Обслуживание"), cardButtons, {});
        connect(service, &QPushButton::clicked, this, [this, service] { maintenance(service); });
        cardButtons->addStretch();
        cardLayout->addLayout(cardButtons, 2, 0, 1, 2);
        layout->addWidget(card);
        auto *top = new QHBoxLayout;
        search = new QLineEdit(this);
        search->setPlaceholderText(QStringLiteral("Поиск по имени, паролю или хешу"));
        top->addWidget(search, 1);
        button(QStringLiteral("Обновить"), top, [this] { refresh(); });
        button(QStringLiteral("Новый клиент"), top, [this] { createForm(); });
        layout->addLayout(top);
        layout->addWidget(busy);
        view = table(this, {QStringLiteral("Имя"), QStringLiteral("Пароль"), QStringLiteral("Истекает"), QStringLiteral("Устройство"), QStringLiteral("Трафик"), QStringLiteral("Состояние")});
        layout->addWidget(view, 1);
        auto *bottom = new QHBoxLayout;
        button(QStringLiteral("Подробнее и изменение"), bottom, [this] { details(selected()); });
        button(QStringLiteral("Включить / выключить"), bottom, [this] {
            const auto o = selected();
            if (o.isEmpty()) return;
            wdttPlus({o["status"].toString() == "deactivated" ? "activate" : "deactivate", "--password", o["password"].toString()}, [this](const QJsonObject &) { refresh(); });
        });
        bottom->addStretch();
        button(QStringLiteral("Удалить"), bottom, [this] {
            const auto o = selected();
            if (o.isEmpty() || !confirm(QStringLiteral("Удалить клиента?"), QStringLiteral("Доступ «%1» и привязка устройства будут удалены.").arg(textOr(o["label"], o["password"].toString()))))
                return;
            wdttPlus({"delete", "--password", o["password"].toString()}, [this](const QJsonObject &) { refresh(); });
        });
        layout->addLayout(bottom);
        layout->addWidget(status);
        connect(search, &QLineEdit::textChanged, this, [this] { render(); });
        connect(view, &QTableWidget::cellDoubleClicked, this, [this] { details(selected()); });
        refresh();
    }
};

// «Резервные копии и перенос»: the server's own backups, its schedule and a portable encrypted copy.
class WdttPlusBackups : public ServerScreen {
    QLabel *policy, *stats, *lastError;
    QTableWidget *view;
    QJsonObject info;

    void apply(const QJsonObject &value) {
        info = value;
        const auto p = info["policy"].toObject(), runtime = info["state"].toObject();
        policy->setText(p["enabled"].toBool() ? QStringLiteral("Автоматически каждые %1 ч, хранится %2").arg(p["interval_hours"].toInt(24)).arg(p["retention_count"].toInt(14))
                                              : QStringLiteral("Создаются только вручную и перед опасными операциями"));
        stats->setText(QStringLiteral("Последняя: %1    Следующая: %2    Объём: %3")
                           .arg(timeText(qint64(runtime["last_success_at"].toDouble()))).arg(timeText(qint64(info["next_run_at"].toDouble())))
                           .arg(bytesText(info["total_bytes"].toDouble())));
        lastError->setText(runtime["last_error"].toString().isEmpty() ? QString() : QStringLiteral("Ошибка: ") + runtime["last_error"].toString());
        view->setRowCount(0);
        for (const auto &entry : info["backups"].toArray()) {
            const auto b = entry.toObject();
            const int row = view->rowCount();
            view->insertRow(row);
            view->setItem(row, 0, cell(timeText(qint64(b["created_at"].toDouble())), b["id"].toString()));
            view->setItem(row, 1, cell(b["reason"].toString()));
            view->setItem(row, 2, cell(b["server_version"].toString()));
            view->setItem(row, 3, cell(bytesText(b["size_bytes"].toDouble())));
            view->setItem(row, 4, cell(b["valid"].toBool() ? QStringLiteral("в порядке") : QStringLiteral("повреждена: ") + b["error"].toString()));
        }
        if (info["backups"].toArray().isEmpty()) status->setText(QStringLiteral("Копий пока нет"));
    }

    QString selectedID() const {
        const auto row = view->currentRow();
        return row < 0 ? QString() : view->item(row, 0)->data(Qt::UserRole).toString();
    }

    void refresh() { wdttPlus({"backup-status"}, [this](const QJsonObject &v) { apply(v["backup_status"].toObject()); }, 120); }

    void schedule() {
        const auto p = info["policy"].toObject();
        FormDialog dialog(this, QStringLiteral("Автоматические копии"));
        auto *enabled = new QCheckBox(QStringLiteral("Включены"), &dialog.dialog);
        enabled->setChecked(p["enabled"].toBool());
        dialog.form->addRow(enabled);
        auto *interval = spin(&dialog.dialog, 6, 168, p["interval_hours"].toInt(24));
        dialog.form->addRow(QStringLiteral("Интервал, ч"), interval);
        auto *retention = spin(&dialog.dialog, 2, 90, p["retention_count"].toInt(14));
        dialog.form->addRow(QStringLiteral("Количество копий"), retention);
        if (!dialog.exec()) return;
        wdttPlus({"backup-configure", "--enabled", enabled->isChecked() ? "true" : "false", "--interval-hours", QString::number(interval->value()),
                  "--retention", QString::number(retention->value())},
                 [this](const QJsonObject &v) { apply(v["backup_status"].toObject()); }, 120);
    }

    // As WDTT Plus downloads a copy: its portable backup, encrypted with a file password of 8+ characters.
    void exportBackup(const QString &id) {
        if (id.isEmpty()) return;
        bool ok = false;
        const auto password = QInputDialog::getText(this, QStringLiteral("Скачать копию"), QStringLiteral("Пароль файла (не меньше 8 символов)"), QLineEdit::Password, {}, &ok);
        if (!ok) return;
        if (password.size() < 8) { QMessageBox::warning(this, windowTitle(), QStringLiteral("Пароль должен содержать не меньше 8 символов")); return; }
        call("wdttplus-backup-export", {{"id", id}, {"password", password}}, [this, id](const QJsonValue &value) {
            const auto path = QFileDialog::getSaveFileName(this, QStringLiteral("Сохранить копию"),
                                                           QString("wdtt-plus-backup-%1-%2.json").arg(server["host"].toString(), id), "JSON (*.json)");
            if (path.isEmpty()) return;
            QFile file(path);
            const auto data = value.toString().toUtf8();
            if (!file.open(QIODevice::WriteOnly) || file.write(data) != data.size()) status->setText(QStringLiteral("Не удалось сохранить файл"));
            else status->setText(QStringLiteral("Копия сохранена: ") + path);
        });
    }

public:
    WdttPlusBackups(QWidget *parent, const QJsonObject &value) : ServerScreen(parent, value, QStringLiteral("Резервные копии и перенос")) {
        resize(820, 560);
        auto *layout = new QVBoxLayout(this);
        layout->addWidget(new QLabel(QStringLiteral("Копии хранятся на VPS, расписание работает независимо от программы."), this));
        auto *group = new QGroupBox(QStringLiteral("Автоматические копии"), this);
        auto *groupLayout = new QVBoxLayout(group);
        policy = new QLabel(group);
        stats = new QLabel(group);
        lastError = new QLabel(group);
        lastError->setStyleSheet("color: #e87870");
        groupLayout->addWidget(policy);
        groupLayout->addWidget(stats);
        groupLayout->addWidget(lastError);
        auto *row = new QHBoxLayout;
        button(QStringLiteral("Расписание"), row, [this] { schedule(); });
        button(QStringLiteral("Создать копию"), row, [this] { wdttPlus({"backup-create", "--reason", "manual"}, [this](const QJsonObject &v) { apply(v["backup_status"].toObject()); }, 180); });
        button(QStringLiteral("Обновить"), row, [this] { refresh(); });
        row->addStretch();
        groupLayout->addLayout(row);
        layout->addWidget(group);
        layout->addWidget(busy);
        view = table(this, {QStringLiteral("Создана"), QStringLiteral("Причина"), QStringLiteral("Версия сервера"), QStringLiteral("Размер"), QStringLiteral("Проверка")});
        layout->addWidget(view, 1);
        auto *bottom = new QHBoxLayout;
        button(QStringLiteral("Проверить"), bottom, [this] {
            if (const auto id = selectedID(); !id.isEmpty()) wdttPlus({"backup-verify", "--id", id}, [this](const QJsonObject &) { refresh(); }, 120);
        });
        button(QStringLiteral("Скачать…"), bottom, [this] { exportBackup(selectedID()); });
        bottom->addStretch();
        button(QStringLiteral("Удалить"), bottom, [this] {
            const auto id = selectedID();
            if (id.isEmpty() || !confirm(QStringLiteral("Удалить копию"), QStringLiteral("Удалить копию %1?").arg(view->item(view->currentRow(), 0)->text()))) return;
            wdttPlus({"backup-delete", "--id", id, "--confirm", QStringLiteral("УДАЛИТЬ")}, [this](const QJsonObject &v) { apply(v["backup_status"].toObject()); }, 120);
        });
        layout->addLayout(bottom);
        layout->addWidget(status);
        refresh();
    }
};

// MRTT 2.1+ deploys give no link: its editor marks the install itself, as Android's DeployServer does.
bool installed(const QJsonObject &server) { return !server["config"].toString().isEmpty() || server["installed"].toString() == "true"; }
}

// The clients of a deployed FreeTurn server, as its app lists them: each has its own link and WireGuard peer.
class FreeturnClients : public ServerScreen {
    QListWidget *list;

    void request(const QString &action, const QString &name, const std::function<void(const QJsonObject &)> &done) {
        call("freeturn-admin", {{"action", action}, {"name", name}}, [done](const QJsonValue &value) { done(value.toObject()); });
    }
    void reload() {
        request("list", {}, [this](const QJsonObject &value) {
            list->clear();
            for (const auto &entry : value["clients"].toArray()) {
                const auto client = entry.toObject();
                auto *item = new QListWidgetItem(client["name"].toString() + (client["ip"].toString().isEmpty() ? QString() : " · " + client["ip"].toString()), list);
                item->setData(Qt::UserRole, client["name"].toString());
                item->setData(Qt::UserRole + 1, client["self"].toBool());
            }
        });
    }
    void open(const QString &name, bool owner) {
        request("show", name, [this, name, owner](const QJsonObject &value) {
            QMessageBox box(this);
            box.setWindowTitle(name);
            box.setText(value["link"].toString());
            box.setTextInteractionFlags(Qt::TextSelectableByMouse);
            auto *copy = box.addButton(QStringLiteral("Копировать ссылку"), QMessageBox::ActionRole);
            auto *remove = owner ? nullptr : box.addButton(QStringLiteral("Удалить"), QMessageBox::DestructiveRole);
            box.addButton(QMessageBox::Close);
            box.exec();
            if (box.clickedButton() == copy) QApplication::clipboard()->setText(value["link"].toString());
            if (remove && box.clickedButton() == remove) request("remove", name, [this](const QJsonObject &) { reload(); });
        });
    }
public:
    FreeturnClients(QWidget *parent, const QJsonObject &value) : ServerScreen(parent, value, QStringLiteral("Клиенты FreeTurn")) {
        resize(460, 420);
        auto *body = new QVBoxLayout(this);
        list = new QListWidget(this);
        auto *add = new QPushButton(QStringLiteral("Добавить клиента"), this);
        actions.append(add);
        body->addWidget(add);
        body->addWidget(busy);
        body->addWidget(status);
        body->addWidget(list);
        connect(list, &QListWidget::itemActivated, this, [this](QListWidgetItem *item) { open(item->data(Qt::UserRole).toString(), item->data(Qt::UserRole + 1).toBool()); });
        connect(add, &QPushButton::clicked, this, [this] {
            const auto name = QInputDialog::getText(this, windowTitle(), QStringLiteral("Имя клиента")).trimmed();
            if (!name.isEmpty()) request("add", name, [this](const QJsonObject &) { reload(); });
        });
        reload();
    }
};

void OpenServerMenu(QWidget *parent, const std::function<QJsonObject()> &current, const std::function<void()> &editor) {
    const auto server = current();
    const auto kind = server["kind"].toString();
    auto *menu = new QDialog(parent);
    menu->setAttribute(Qt::WA_DeleteOnClose);
    menu->setWindowTitle(textOr(server["name"], server["host"].toString()));
    menu->setMinimumWidth(560);
    auto *layout = new QVBoxLayout(menu);
    auto *header = new QLabel(QStringLiteral("<b>%1</b><br>%2 · SSH %3 · %4")
                                  .arg(server["name"].toString().toHtmlEscaped(), server["host"].toString().toHtmlEscaped(), server["sshPort"].toString(),
                                       installed(server) ? QStringLiteral("установлен") : QStringLiteral("не установлен")),
                              menu);
    layout->addWidget(header);
    const auto entry = [&](const QString &title, const QString &description, const std::function<void()> &open) {
        auto *item = new QCommandLinkButton(title, description, menu);
        QObject::connect(item, &QCommandLinkButton::clicked, menu, open);
        layout->addWidget(item);
    };
    const auto needsInstall = [menu](bool available, const std::function<void()> &open) {
        if (available) open();
        else QMessageBox::information(menu, menu->windowTitle(), QStringLiteral("Доступно после установки сервера из программы."));
    };
    if (kind == "qwdtt") {
        entry(QStringLiteral("Пользователи и подписки"), QStringLiteral("Доступы, лимиты устройств и сроки действия"), [=] {
            const auto s = current();
            needsInstall(installed(s) && s["adminPin"].toString().startsWith("sha256/") && !s["adminToken"].toString().isEmpty(),
                         [=] { (new QwdttAccess(parent, s))->show(); });
        });
    } else if (kind == "csqtt") {
        entry(QStringLiteral("Панель сервера"), QStringLiteral("Пароли, устройства и звонки в веб-панели CSQTT"), [=] {
            const auto s = current();
            QUrl url;
            url.setScheme("https");
            url.setHost(s["host"].toString());
            url.setPort(s["webPort"].toString().toInt());
            QDesktopServices::openUrl(url);
        });
    } else if (kind == "mrtt") {
        entry(QStringLiteral("Конфиги и аккаунты"), QStringLiteral("Конфиги, устройства, сроки и аккаунты VK и MAX на сервере"), [=] {
            const auto s = current();
            needsInstall(installed(s) && !s["hostKey"].toString().isEmpty() && s["adminPin"].toString().startsWith("sha256/") && !s["adminToken"].toString().isEmpty(),
                         [=] { (new QwdttAccess(parent, s, true))->show(); });
        });
    } else if (kind == "freeturn") {
        entry(QStringLiteral("Клиенты"), QStringLiteral("Ссылки и WireGuard для каждого устройства"), [=] {
            const auto s = current();
            needsInstall(installed(s) && !s["hostKey"].toString().isEmpty(), [=] { (new FreeturnClients(parent, s))->show(); });
        });
    } else if (kind == "wdttplus") {
        const auto available = [](const QJsonObject &s) { return installed(s) && !s["hostKey"].toString().isEmpty() && !s["password"].toString().isEmpty(); };
        entry(QStringLiteral("Клиенты и сервер"), QStringLiteral("Пароли, хеши, устройства, сроки и настройки сервера"), [=] {
            const auto s = current();
            needsInstall(available(s), [=] { (new WdttPlusClients(parent, s))->show(); });
        });
        entry(QStringLiteral("Выходной IP и прокси"), QStringLiteral("Прокси, WARP, WireGuard или второй сервер для выхода"), [=] {
            const auto s = current();
            needsInstall(available(s), [=] { OpenWdttPlusExit(parent, s); });
        });
        entry(QStringLiteral("Резервные копии и перенос"), QStringLiteral("Расписание, проверка и выгрузка копий"), [=] {
            const auto s = current();
            needsInstall(available(s), [=] { (new WdttPlusBackups(parent, s))->show(); });
        });
    }
    entry(QStringLiteral("Управление сервером"), QStringLiteral("SSH, порты, обновление, переустановка, удаление и консоль деплоя"), [menu, editor] {
        menu->accept();
        editor();
    });
    // Sized with its wrapped descriptions before it appears, not grown from zero height after.
    layout->activate();
    menu->adjustSize();
    menu->show();
}

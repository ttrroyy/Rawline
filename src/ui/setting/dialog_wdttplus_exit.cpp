#include "include/global/RuText.h"
#include "include/ui/setting/dialog_wdttplus_exit.h"
#include "include/ui/setting/dialog_vk_relay.h"
#include <QComboBox>
#include <QDialog>
#include <QFile>
#include "include/ui/utils/NativeFileDialog.h"
#include <QFontDatabase>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QVBoxLayout>

namespace {
class WdttPlusExit : public QDialog {
    QJsonObject server;
    RelayTask *task;
    QJsonObject snapshot;
    bool busy = false;
    QList<QWidget *> actions;
    QLabel *mode, *conflict, *running, *step;
    QProgressBar *progress;
    QPlainTextEdit *result;
    // Local proxy, external proxy, TUN, second VPS, WARP and WireGuard file fields.
    QSpinBox *localPort, *externalPort, *vpsSshPort, *vpsWgPort, *warpMtu;
    QLineEdit *localLogin, *localPassword, *externalHost, *externalLogin, *externalPassword, *tunName, *vpsHost, *vpsUser, *vpsPassword;
    QComboBox *externalKind;
    QListWidget *tunFound;
    QPlainTextEdit *wgConfig;

    // WDTT Plus's runOutboundAction: the core checks route conflicts first and re-reads the server after.
    void run(const QString &label, QJsonObject request, const std::function<void(const QJsonObject &)> &extra = {}) {
        if (busy) return;
        busy = true;
        for (auto *widget : actions) widget->setEnabled(false);
        running->setText(label);
        step->clear();
        result->clear();
        progress->show();
        request["label"] = label;
        auto answered = std::make_shared<bool>(false);
        task->start({{"operation", "wdttplus-exit"}, {"server", server}, {"value", QString::fromUtf8(QJsonDocument(request).toJson(QJsonDocument::Compact))}},
                    [this, answered, extra, label](const QJsonObject &event) {
                        const auto type = event["type"].toString();
                        if (type == "progress") step->setText(RuText(event["text"].toString()));
                        if (type == "trust")
                            task->approve(QMessageBox::question(this, RuText("SSH-ключ второго VPS"),
                                                                RuText("Первое подключение ко второму VPS.\n\n%1\n\nДоверять этому ключу?").arg(RuText(event["text"].toString()))) ==
                                          QMessageBox::Yes);
                        if (type == "result") {
                            *answered = true;
                            const auto value = event["value"].toObject();
                            showResult(value["text"].toString(), value["failed"].toBool());
                            if (value.contains("snapshot")) apply(value["snapshot"].toObject());
                            if (extra) extra(value);
                        }
                        if (type == "error") {
                            *answered = true;
                            showResult(RuText(event["text"].toString()), true);
                        }
                        if (type == "finished") {
                            busy = false;
                            progress->hide();
                            for (auto *widget : actions) widget->setEnabled(true);
                            if (!*answered) showResult(label + RuText(": операция прервана"), true);
                        }
                    });
    }

    void showResult(const QString &text, bool failed) {
        result->setPlainText(text);
        result->setStyleSheet(failed ? "color: #e86e64" : QString());
    }

    void apply(const QJsonObject &value) {
        snapshot = value;
        mode->setText(value["modeLabel"].toString(RuText("не загружен")));
        conflict->setText(value["routeConflict"].toString());
        conflict->setVisible(!conflict->text().isEmpty());
        const auto port = [](QSpinBox *box, const QJsonValue &v, int fallback) { bool ok; const int n = v.toString().toInt(&ok); box->setValue(ok ? n : fallback); };
        port(localPort, value["localProxyPort"], 1080);
        localLogin->setText(value["localProxyLogin"].toString());
        localPassword->setText(value["localProxyPassword"].toString());
        externalKind->setCurrentIndex(qMax(0, externalKind->findData(value["externalProxyKindName"].toString())));
        externalHost->setText(value["externalProxyHost"].toString());
        port(externalPort, value["externalProxyPort"], 1080);
        externalLogin->setText(value["externalProxyLogin"].toString());
        externalPassword->setText(value["externalProxyPassword"].toString());
        tunName->setText(value["tunInterface"].toString());
        vpsHost->setText(value["wireGuardExitHost"].toString());
        port(vpsSshPort, value["wireGuardExitSshPort"], 22);
        vpsUser->setText(value["wireGuardExitUser"].toString().isEmpty() ? QStringLiteral("root") : value["wireGuardExitUser"].toString());
        port(vpsWgPort, value["wireGuardExitPort"], 51820);
        port(warpMtu, value["warpMtu"], 1280);
        wgConfig->setPlainText(value["importedWireGuardConfig"].toString());
    }

    bool confirm(const QString &question) {
        return QMessageBox::question(this, windowTitle(), question) == QMessageBox::Yes;
    }

    QPushButton *button(const QString &text, QBoxLayout *row, const std::function<void()> &clicked) {
        auto *b = new QPushButton(text, this);
        connect(b, &QPushButton::clicked, this, clicked);
        row->addWidget(b);
        actions.append(b);
        return b;
    }

    QWidget *page(QTabWidget *tabs, const QString &title, const QString &hint, QFormLayout *&form, QHBoxLayout *&buttons) {
        auto *widget = new QWidget(tabs);
        auto *layout = new QVBoxLayout(widget);
        auto *description = new QLabel(hint, widget);
        description->setWordWrap(true);
        layout->addWidget(description);
        form = new QFormLayout;
        form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        layout->addLayout(form);
        buttons = new QHBoxLayout;
        layout->addLayout(buttons);
        layout->addStretch();
        tabs->addTab(widget, title);
        return widget;
    }

    QSpinBox *spin(int minimum, int maximum, int value) {
        auto *box = new QSpinBox(this);
        box->setRange(minimum, maximum);
        box->setValue(value);
        return box;
    }

    QLineEdit *edit(bool secret = false) {
        auto *line = new QLineEdit(this);
        if (secret) line->setEchoMode(QLineEdit::Password);
        return line;
    }

public:
    WdttPlusExit(QWidget *parent, QJsonObject value) : QDialog(parent), server(std::move(value)) {
        setAttribute(Qt::WA_DeleteOnClose);
        setWindowTitle(RuText("Выходной IP и прокси — ") + (server["name"].toString().isEmpty() ? server["host"].toString() : server["name"].toString()));
        resize(900, 760);
        task = new RelayTask(this);
        auto *layout = new QVBoxLayout(this);

        auto *current = new QGroupBox(RuText("Текущий выход"), this);
        auto *currentLayout = new QVBoxLayout(current);
        mode = new QLabel(RuText("не загружен"), current);
        mode->setStyleSheet("font-weight: bold; font-size: 15px");
        conflict = new QLabel(current);
        conflict->setWordWrap(true);
        conflict->setStyleSheet("color: #e8aa50");
        conflict->hide();
        currentLayout->addWidget(mode);
        currentLayout->addWidget(conflict);
        auto *common = new QHBoxLayout;
        button(RuText("Загрузить настройки"), common, [this] { run(RuText("Читаю настройки выходного IP"), {{"action", "load"}}); });
        button(RuText("Статус"), common, [this] { run(RuText("Проверяю текущий выход WDTT"), {{"action", "status"}}); });
        button(RuText("Диагностика"), common, [this] { run(RuText("Собираю диагностику выхода WDTT"), {{"action", "diagnostics"}}); });
        common->addStretch();
        button(RuText("Вернуть прямой выход"), common, [this] { run(RuText("Возвращаю прямой выход WDTT"), {{"action", "direct"}}); });
        currentLayout->addLayout(common);
        layout->addWidget(current);

        auto *tabs = new QTabWidget(this);
        QFormLayout *form;
        QHBoxLayout *row;
        page(tabs, RuText("Прокси на этом VPS"), RuText("Устанавливает SOCKS5 (3proxy) на этом сервере. Клиенты WDTT выходят как обычно, а прокси можно использовать отдельно."), form, row);
        localPort = spin(1, 65533, 1080);
        localLogin = edit();
        localPassword = edit(true);
        form->addRow(RuText("Порт SOCKS5"), localPort);
        form->addRow(RuText("Логин"), localLogin);
        form->addRow(RuText("Пароль"), localPassword);
        const auto local = [this](const QString &action) {
            return QJsonObject{{"action", action}, {"port", localPort->value()}, {"login", localLogin->text()}, {"password", localPassword->text()}};
        };
        button(RuText("Установить"), row, [this, local] { run(RuText("Устанавливаю прокси на этом сервере"), local("local-install")); });
        button(RuText("Проверить"), row, [this, local] { run(RuText("Проверяю прокси на этом сервере"), local("local-check")); });
        button(RuText("Остановить"), row, [this] { run(RuText("Останавливаю прокси на этом сервере"), {{"action", "local-stop"}}); });
        button(RuText("Удалить"), row, [this] {
            if (confirm(RuText("Удалить прокси с этого сервера?"))) run(RuText("Удаляю прокси с этого сервера"), {{"action", "local-remove"}});
        });

        page(tabs, RuText("Внешний TCP-прокси"), RuText("TCP-трафик клиентов WDTT пойдёт через указанный прокси (redsocks), остальной трафик сервера не меняется."), form, row);
        externalKind = new QComboBox(this);
        externalKind->addItem("SOCKS5", "Socks5");
        externalKind->addItem("HTTP", "Http");
        externalHost = edit();
        externalPort = spin(1, 65535, 1080);
        externalLogin = edit();
        externalPassword = edit(true);
        form->addRow(RuText("Тип"), externalKind);
        form->addRow(RuText("Адрес прокси"), externalHost);
        form->addRow(RuText("Порт"), externalPort);
        form->addRow(RuText("Логин (необязательно)"), externalLogin);
        form->addRow(RuText("Пароль"), externalPassword);
        const auto external = [this](const QString &action) {
            return QJsonObject{{"action", action}, {"kind", externalKind->currentData().toString()}, {"host", externalHost->text().trimmed()},
                               {"port", externalPort->value()}, {"login", externalLogin->text()}, {"password", externalPassword->text()}};
        };
        button(RuText("Включить"), row, [this, external] { run(RuText("Проверяю и включаю внешний TCP-прокси"), external("external-enable")); });
        button(RuText("Проверить"), row, [this, external] { run(RuText("Проверяю доступность внешнего TCP-прокси"), external("external-check")); });
        button(RuText("Удалить"), row, [this] {
            if (confirm(RuText("Удалить настройки внешнего TCP-прокси?"))) run(RuText("Удаляю настройки внешнего TCP-прокси"), {{"action", "external-delete"}});
        });

        auto *tunPage = page(tabs, RuText("Существующий TUN-интерфейс"),
                             RuText("Клиенты WDTT выйдут через интерфейс VPN, который уже работает на сервере. Если он упадёт, трафик клиентов блокируется, а не уходит напрямую."), form, row);
        tunName = edit();
        form->addRow(RuText("Имя интерфейса"), tunName);
        tunFound = new QListWidget(tunPage);
        tunFound->setMaximumHeight(120);
        form->addRow(RuText("Найденные"), tunFound);
        connect(tunFound, &QListWidget::itemClicked, this, [this](QListWidgetItem *item) { tunName->setText(item->data(Qt::UserRole).toString()); });
        button(RuText("Найти интерфейсы"), row, [this] {
            run(RuText("Ищу интерфейсы на сервере"), {{"action", "tun-candidates"}}, [this](const QJsonObject &value) {
                tunFound->clear();
                for (const auto &entry : value["candidates"].toArray()) {
                    const auto o = entry.toObject();
                    auto *item = new QListWidgetItem(o["name"].toString() + (o["up"].toBool() ? RuText(" · работает") : RuText(" · остановлен")), tunFound);
                    item->setData(Qt::UserRole, o["name"].toString());
                }
                showResult(tunFound->count() ? RuText("Выберите интерфейс в списке.") : RuText("Подходящих интерфейсов не найдено."), false);
            });
        });
        button(RuText("Включить"), row, [this] { run(RuText("Включаю выход через TUN-интерфейс"), {{"action", "tun-enable"}, {"name", tunName->text().trimmed()}}); });
        button(RuText("Проверить"), row, [this] { run(RuText("Проверяю выход через TUN-интерфейс"), {{"action", "tun-check"}}); });
        button(RuText("Удалить"), row, [this] {
            if (confirm(RuText("Удалить настройку TUN-выхода?"))) run(RuText("Удаляю настройку TUN-выхода"), {{"action", "tun-delete"}});
        });

        page(tabs, RuText("Другой сервер"),
             RuText("На втором VPS ставится WireGuard, и клиенты WDTT выходят в интернет с его IP. Пароль второго сервера нужен только на время настройки и нигде не сохраняется."), form, row);
        vpsHost = edit();
        vpsSshPort = spin(1, 65535, 22);
        vpsUser = edit();
        vpsUser->setText("root");
        vpsPassword = edit(true);
        vpsWgPort = spin(1, 65535, 51820);
        form->addRow(RuText("Адрес второго VPS"), vpsHost);
        form->addRow(RuText("SSH-порт"), vpsSshPort);
        form->addRow(RuText("SSH-логин"), vpsUser);
        form->addRow(RuText("SSH-пароль"), vpsPassword);
        form->addRow(RuText("Порт WireGuard"), vpsWgPort);
        const auto foreign = [this] {
            return QJsonObject{{"host", vpsHost->text().trimmed()}, {"sshPort", vpsSshPort->value()}, {"user", vpsUser->text().trimmed()}, {"password", vpsPassword->text()}};
        };
        button(RuText("Настроить"), row, [this, foreign] {
            run(RuText("Настраиваю WireGuard-выход через другой сервер"), {{"action", "vps-install"}, {"foreign", foreign()}, {"wgPort", vpsWgPort->value()}});
            vpsPassword->clear();
        });
        button(RuText("Проверить"), row, [this] { run(RuText("Проверяю выход через другой сервер"), {{"action", "vps-check"}}); });
        button(RuText("Удалить"), row, [this, foreign] {
            if (!confirm(RuText("Удалить выход через другой сервер?"))) return;
            run(RuText("Удаляю выход через другой сервер"), {{"action", "vps-delete"}, {"foreign", foreign()}});
            vpsPassword->clear();
        });

        page(tabs, RuText("Бесплатный WARP"), RuText("Клиенты WDTT выходят через Cloudflare WARP (wgcf). Сервер сам следит за соединением и перезапускает его при сбое."), form, row);
        warpMtu = spin(1280, 1500, 1280);
        form->addRow(QStringLiteral("MTU"), warpMtu);
        button(RuText("Установить / восстановить"), row, [this] { run(RuText("Устанавливаю и проверяю бесплатный WARP"), {{"action", "warp-install"}, {"mtu", warpMtu->value()}}); });
        button(RuText("Проверить"), row, [this] { run(RuText("Проверяю бесплатный WARP"), {{"action", "warp-check"}}); });
        button(RuText("Перезапустить"), row, [this] { run(RuText("Перезапускаю и проверяю бесплатный WARP"), {{"action", "warp-restart"}}); });
        button(RuText("Обновить wgcf"), row, [this] { run(RuText("Проверяю обновление wgcf"), {{"action", "warp-update"}}); });
        button(RuText("Сбросить регистрацию"), row, [this] {
            if (confirm(RuText("Сбросить регистрацию WARP?"))) run(RuText("Сбрасываю регистрацию WARP"), {{"action", "warp-reset"}});
        });
        button(RuText("Удалить"), row, [this] {
            if (confirm(RuText("Удалить бесплатный WARP?"))) run(RuText("Удаляю бесплатный WARP и возвращаю прямой выход"), {{"action", "warp-delete"}});
        });

        page(tabs, RuText("VPN/WireGuard-файл"), RuText("Конфиг WireGuard применяется только к клиентам WDTT. Опасные команды и DNS из файла убираются перед загрузкой."), form, row);
        wgConfig = new QPlainTextEdit(this);
        wgConfig->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        wgConfig->setMinimumHeight(160);
        form->addRow(RuText("Конфиг"), wgConfig);
        button(RuText("Выбрать файл…"), row, [this] {
            const auto path = NativeFileDialog::getOpenFileName(this, RuText("Конфиг WireGuard"), {}, RuText("WireGuard (*.conf);;Все файлы (*)"));
            QFile file(path);
            if (!path.isEmpty() && file.open(QIODevice::ReadOnly)) wgConfig->setPlainText(QString::fromUtf8(file.read(64 * 1024)));
        });
        button(RuText("Проверить файл"), row, [this] { run(RuText("Проверяю VPN/WireGuard-файл"), {{"action", "wg-validate"}, {"config", wgConfig->toPlainText()}}); });
        button(RuText("Включить"), row, [this] { run(RuText("Включаю VPN/WireGuard-выход из файла"), {{"action", "wg-enable"}, {"config", wgConfig->toPlainText()}}); });
        button(RuText("Проверить сервер"), row, [this] { run(RuText("Проверяю установленный VPN/WireGuard-выход"), {{"action", "wg-check"}}); });
        button(RuText("Удалить"), row, [this] {
            if (confirm(RuText("Удалить VPN/WireGuard-файл с сервера?"))) run(RuText("Удаляю VPN/WireGuard-файл"), {{"action", "wg-delete"}});
        });
        layout->addWidget(tabs);

        auto *output = new QGroupBox(RuText("Результат"), this);
        auto *outputLayout = new QVBoxLayout(output);
        running = new QLabel(output);
        running->setStyleSheet("font-weight: bold");
        step = new QLabel(output);
        step->setWordWrap(true);
        progress = new QProgressBar(output);
        progress->setRange(0, 0);
        progress->setMaximumHeight(6);
        progress->setTextVisible(false);
        progress->hide();
        result = new QPlainTextEdit(output);
        result->setReadOnly(true);
        result->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        result->setMinimumHeight(160);
        outputLayout->addWidget(running);
        outputLayout->addWidget(progress);
        outputLayout->addWidget(step);
        outputLayout->addWidget(result);
        layout->addWidget(output, 1);
        run(RuText("Читаю настройки выходного IP"), {{"action", "load"}});
    }
};
}

void OpenWdttPlusExit(QWidget *parent, const QJsonObject &server) {
    (new WdttPlusExit(parent, server))->show();
}

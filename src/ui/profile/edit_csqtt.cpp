#include "include/global/RuText.h"
#include "include/ui/profile/edit_csqtt.h"
#include "include/configs/outbounds/csqtt.h"
#include "include/global/Configs.hpp"
#include "include/ui/setting/dialog_vk_relay.h"
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QRegularExpression>
#include <QSet>
#include <QSignalBlocker>
#include <QStandardItemModel>
#include <QTemporaryDir>
#include <QTimer>

EditCSQTT::EditCSQTT(QWidget *parent) : QWidget(parent) {
    form = new QFormLayout(this);
    password = new QLineEdit(this);
    password->setEchoMode(QLineEdit::Normal);
    form->addRow(tr("Password"), password);
    version = new QComboBox(this);
    version->addItem(QStringLiteral("CSQTT 2.5.0"), "2.5.0"); version->addItem(QStringLiteral("CSQTT 2.1.9"), "2.1.9"); version->addItem(QStringLiteral("csqttr 3.1"), "3.0.0"); version->addItem(QStringLiteral("csqttr 2.5.3"), "2.5.3"); version->addItem(QStringLiteral("Sanity"), "2.6.0");
    version->setToolTip(RuText("Движок, с которым работает сервер: по ссылке его не отличить. Sanity — серверы SanityProtocol и swg-panel, csqttr — серверы Afteroid. CSQTT 2.1.9 привязывает сессию к устройству."));
    form->addRow(RuText("Движок"), version);
    // Every account mode uses the shared qWDTT binding; a link may supply its own Auto JS token.
    hashSource = new QComboBox(this);
    hashSource->setObjectName("csqttHashSource");
    hashSource->addItem(RuText("Вручную"), "manual");
    hashSource->addItem(RuText("Созданные в клиенте"), "auto");
    hashSource->addItem(RuText("Авто JS"), "auto_js");
    qobject_cast<QStandardItemModel *>(hashSource->model())->item(1)->setEnabled(Configs::dataManager->settingsRepo->vk_relay_linked);
    hashSource->setToolTip(RuText("«Созданные в клиенте» берёт хеши, созданные в этом клиенте через привязку VK, и при нехватке создаёт новые. «Авто JS» использует токен этой же привязки или токен из ссылки."));
    auto *accountPicker = RelayAccountPicker(this);
    form->addRow(RuText("Источник TURN"), RelaySourceRow(accountPicker));
    form->addRow(RuText("Источник хешей"), hashSource);
    autoHashCount = new QSpinBox(this);
    autoHashCount->setRange(1, 6);
    form->addRow(RuText("Количество хешей"), autoHashCount);
    auto *pickHashes = new QPushButton(RuText("Выбрать хеши из созданных"), this);
    pickHashes->setObjectName("relayPickHashes");
    pickHashes->setToolTip(RuText("Какие из созданных хешей использовать для этого сервера. Если ничего не выбрано, работает количество выше."));
    form->addRow(pickHashes);
    connect(pickHashes, &QPushButton::clicked, this, [this] {
        RelayPickHashes(this, "csqtt", ent && ent->outbound ? ent->outbound->server : QString(), ent && ent->outbound ? ent->outbound->server_port : 0, 6);
    });
    token = new QLineEdit(this);
    token->setEchoMode(QLineEdit::Password);
    token->setPlaceholderText(RuText("Пусто — токен привязанного аккаунта VK"));
    form->addRow(RuText("Токен VK для Auto JS"), token);
    for (int i = 0; i < 6; ++i) {
        hashes[i] = new QLineEdit(this);
        hashes[i]->setObjectName(QString("csqttHash%1").arg(i + 1));
        hashes[i]->setPlaceholderText(tr("Call hash or VK call link"));
        hashRows[i] = new QWidget(this);
        auto *row = new QHBoxLayout(hashRows[i]);
        row->setContentsMargins(0, 0, 0, 0);
        row->addWidget(hashes[i]);
        hashStatus[i] = new QLabel(hashRows[i]);
        row->addWidget(hashStatus[i]);
        connect(hashes[i], &QLineEdit::textChanged, this, [this, i] { hashStatus[i]->clear(); stopHashCheck(); updateWorkers(); });
        form->addRow(tr("VK hash %1").arg(i + 1), hashRows[i]);
    }
    checkHashes = new QPushButton(RuText("Проверить хеши"), this);
    checkHashes->setObjectName("csqttCheckHashes");
    form->addRow(checkHashes);
    hashProcess = new QProcess(this);
    hashTimeout = new QTimer(this);
    hashTimeout->setSingleShot(true);
    connect(hashTimeout, &QTimer::timeout, this, [this] { stopHashCheck(); });
    connect(hashProcess, &QProcess::readyReadStandardOutput, this, &EditCSQTT::consumeHashCheckOutput);
    // VK's messages can echo the call link: only the verdicts reach the window.
    connect(hashProcess, &QProcess::readyReadStandardError, this, [this] { hashProcess->readAllStandardError(); });
    connect(hashProcess, &QProcess::finished, this, [this] { finishHashCheck(); });
    connect(hashProcess, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) finishHashCheck();
    });
    connect(checkHashes, &QPushButton::clicked, this, [this] {
        if (hashProcess->state() != QProcess::NotRunning) stopHashCheck();
        else startHashCheck();
    });
    auto *workersRow = new QWidget(this);
    auto *workersLayout = new QHBoxLayout(workersRow);
    workersLayout->setContentsMargins(0, 0, 0, 0);
    workers = new QSlider(Qt::Horizontal, workersRow);
    workers->setObjectName("csqttWorkers");
    workersValue = new QLabel(workersRow);
    workersValue->setMinimumWidth(32);
    workersValue->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    connect(workers, &QSlider::valueChanged, this, [this](int index) {
        if (index >= 0 && index < workerSteps.size()) workersValue->setText(QString::number(workerSteps[index]));
    });
    workersLayout->addWidget(workers, 1);
    workersLayout->addWidget(workersValue);
    connect(hashSource, &QComboBox::currentIndexChanged, this, [this] { updateSource(); });
    connect(autoHashCount, &QSpinBox::valueChanged, this, [this] { updateWorkers(); });
    updateWorkers(10);
    form->addRow(tr("Workers"), workersRow);
    transport = new QComboBox(this);
    transport->addItem("UDP", "udp");
    transport->addItem("TCP/TLS", "tcp_tls");
    transport->setCurrentIndex(0);
    form->addRow(tr("TURN transport"), transport);
    authorization = new QComboBox(this);
    authorization->setObjectName("csqttAuthorization");
    authorization->addItem(tr("VK call"), "vkcalls");
    authorization->addItem(tr("Captcha"), "legacy");
    form->addRow(tr("VK authorization"), authorization);
    captcha = new QComboBox(this);
    captcha->setObjectName("csqttCaptcha");
    captcha->addItem(tr("Automatic, with browser fallback"), "auto");
    captcha->addItem(tr("Browser window"), "wv");
    captcha->addItem(tr("Automatic"), "rjs");
    form->addRow(tr("Captcha handling"), captcha);
    obfs = new QComboBox(this);
    obfs->addItem(tr("Audio + video"), "unified");
    obfs->addItem(tr("Audio"), "audio");
    obfs->addItem(tr("Video"), "video");
    form->addRow(tr("Obfuscation"), obfs);
    srtp = new QComboBox(this);
    srtp->addItem(RuText("Авто"), "auto"); srtp->addItem("WRAP-SRTP", "wrap"); srtp->addItem("DTLS-SRTP", "dtls");
    form->addRow("SRTP", srtp);
    dpiSplit = new QComboBox(this);
    dpiSplit->addItem(RuText("Выключено"), "off"); dpiSplit->addItem(RuText("Лёгкое"), "light");
    dpiSplit->addItem(RuText("Среднее"), "medium"); dpiSplit->addItem(RuText("Сильное"), "heavy");
    dpiSplit->setToolTip(RuText("Дробит начало TURN-соединения TCP/TLS. Работает в движке Sanity."));
    form->addRow(RuText("Дробление TCP/TLS"), dpiSplit);
    const auto updateVersionOptions = [this] {
        const auto ver = version->currentData().toString();
        dpiSplit->setEnabled(ver == "2.6.0" && transport->currentData() == "tcp_tls");
        const bool supportsUnified = ver != "2.1.9";
        if (auto *model = qobject_cast<QStandardItemModel *>(obfs->model())) {
            if (auto *item = model->item(0)) item->setEnabled(supportsUnified);
        }
        if (!supportsUnified && obfs->currentData() == "unified") {
            obfs->setCurrentIndex(qMax(0, obfs->findData("audio")));
        }
    };
    connect(version, &QComboBox::currentIndexChanged, this, updateVersionOptions);
    connect(transport, &QComboBox::currentIndexChanged, this, updateVersionOptions);
    updateVersionOptions();
    fingerprint = new QComboBox(this);
    // CSQTT's own TLS profiles (rust-client/profiles.rs); any other name falls back to Chrome there.
    fingerprint->addItems({"firefox", "chrome", "safari", "edge", "opera"});
    form->addRow(RuText("TLS-отпечаток"), fingerprint);
    clientIds = new QLineEdit(this); form->addRow(RuText("ID клиентов VK"), clientIds);
    customTurnIps = new QLineEdit(this); form->addRow(RuText("Собственные IP TURN"), customTurnIps);
    device = new QLineEdit(this);
    form->addRow(tr("Device ID"), device);
    device->setToolTip(RuText("Локальный идентификатор профиля. В CSQTT 2.5.0 Legacy серверная сессия определяется паролем."));
    updateSource();
    auto *accountTask = new RelayTask(this);
    accountTask->start({{"operation", "vk-info"}}, [this](const QJsonObject &event) {
        if (event["type"] == "result") {
            const bool linked = event["value"].toObject()["linked"].toBool();
            qobject_cast<QStandardItemModel *>(hashSource->model())->item(1)->setEnabled(linked);
            if (!linked && hashSource->currentData() == "auto") hashSource->setCurrentIndex(0);
        }
    });
}

EditCSQTT::~EditCSQTT() {
    hashProcess->disconnect(this);
    if (hashProcess->state() != QProcess::NotRunning) {
        hashProcess->kill();
        hashProcess->waitForFinished(1000);
    }
}

void EditCSQTT::updateSource() {
    stopHashCheck();
    RelayHideField(form, hashSource);
    RelayHideField(form, autoHashCount);
    if (auto *pick = findChild<QPushButton *>("relayPickHashes")) pick->hide();
    checkHashes->hide();
    for (int i = 0; i < 6; ++i) RelayHideField(form, hashRows[i]);
    RelayHideField(form, token);
    RelayHideField(form, authorization);
    updateWorkers();
}

// CSQTT's own check, as its original app runs it: --validate-vk-hashes asks VK for an anonymous
// token of each call, one after another, without TURN credentials or a captcha.
void EditCSQTT::startHashCheck() {
    checking.clear();
    for (int i = 0; i < 6; ++i) {
        hashStatus[i]->clear();
        const auto normalized = Configs::csqtt::NormalizeHashes({hashes[i]->text()});
        if (!normalized.isEmpty() && QRegularExpression("^[A-Za-z0-9_-]{16,512}$").match(normalized.first()).hasMatch())
            checking.append({i, normalized.first()});
        else if (!normalized.isEmpty()) hashStatus[i]->setText(RuText("Некорректный хеш"));
    }
    if (checking.isEmpty()) { MessageBoxWarning("CSQTT", RuText("Укажите хеши для проверки.")); return; }
    QString executable = "csqtt-transport";
#ifdef Q_OS_WIN
    executable += ".exe";
#endif
    executable = QDir(QCoreApplication::applicationDirPath()).absoluteFilePath(executable);
    if (!QFileInfo(executable).isExecutable()) { MessageBoxWarning("CSQTT", RuText("Клиент CSQTT не найден.")); return; }
    // The hashes travel in a private file, not on the command line other users can read.
    hashCheckDirectory = std::make_unique<QTemporaryDir>(QDir::tempPath() + "/rawline-csqtt-check-XXXXXX");
    QFile config(hashCheckDirectory->filePath("check.json"));
    if (!hashCheckDirectory->isValid() || !config.open(QIODevice::WriteOnly)) {
        MessageBoxWarning("CSQTT", RuText("Не удалось создать файл проверки.")); hashCheckDirectory.reset(); return;
    }
    config.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
    QJsonArray values;
    for (const auto &[slot, hash] : checking) values.append(hash);
    const auto data = QJsonDocument(QJsonObject{{"hashes", values}}).toJson(QJsonDocument::Compact);
    const bool written = config.write(data) == data.size();
    config.close();
    if (!written) { hashCheckDirectory.reset(); return; }
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert("CSQTT_CONFIG_FILE", config.fileName());
    hashProcess->setProcessEnvironment(environment);
    hashProcess->setWorkingDirectory(hashCheckDirectory->path());
    hashCheckStopped = false;
    hashCheckOutput.clear();
    for (const auto &[slot, hash] : checking) hashStatus[slot]->setText(RuText("Проверяется…"));
    checkHashes->setText(RuText("СТОП"));
    hashProcess->start(executable, {"--validate-vk-hashes", "--client-ids", "8202606,6287487"});
    // The original allows 75 s for the whole list.
    hashTimeout->start(75000);
}

void EditCSQTT::consumeHashCheckOutput() {
    hashCheckOutput += hashProcess->readAllStandardOutput();
    while (hashCheckOutput.contains('\n')) {
        const auto end = hashCheckOutput.indexOf('\n');
        const auto line = QString::fromUtf8(hashCheckOutput.left(end)).trimmed();
        hashCheckOutput.remove(0, end + 1);
        const auto at = line.indexOf("HASH_CHECK:");
        if (hashCheckStopped || at < 0) continue;
        const auto result = QJsonDocument::fromJson(line.mid(at + 11).toUtf8()).object();
        const auto status = result["status"].toString();
        const QString text = status == "valid" ? RuText("Звонок доступен")
                           : status == "invalid" ? RuText("Звонок закрыт или хеш недействителен")
                           : RuText("Не удалось проверить");
        for (const auto &[slot, hash] : checking)
            if (hash == result["hash"].toString()) hashStatus[slot]->setText(text);
    }
}

void EditCSQTT::stopHashCheck() {
    if (!hashProcess || hashProcess->state() == QProcess::NotRunning || hashCheckStopped) return;
    hashCheckStopped = true;
    hashProcess->kill();
}

void EditCSQTT::finishHashCheck() {
    consumeHashCheckOutput();
    hashTimeout->stop();
    checkHashes->setText(RuText("Проверить хеши"));
    for (const auto &[slot, hash] : checking) {
        if (hashStatus[slot]->text() == RuText("Проверяется…"))
            hashStatus[slot]->setText(hashCheckStopped ? RuText("Остановлено") : RuText("Нет ответа проверки"));
    }
    hashCheckDirectory.reset();
}

void EditCSQTT::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent = std::move(profile);
    auto *o = dynamic_cast<Configs::csqtt *>(ent->outbound.get());
    if (!o) return;
    auto *accountPicker = findChild<QComboBox *>("relayAccountPicker");
    RelaySelectAccount(accountPicker, RelayOwnSource(o->turnSource, RelayProfileAccount("csqtt", o->server, o->server_port, o->password, RelayDefaultSource(o->preferTeams, o->preferMax))));
    // A profile with its own VK token or call hashes uses them unless an account is chosen here.
    const bool ownAccess = (o->hashSource == "auto_js" && !o->vkAccessToken.trimmed().isEmpty()) || (o->hashSource == "manual" && !o->hashes.isEmpty());
    if (accountPicker && ownAccess && accountPicker->itemData(0).toString().isEmpty()) {
        // As the launch reads it (csqtt::Prepare): an older choice for the whole server does not override own access.
        if (o->turnSource.isEmpty() && !RelayProfileAccountChosen("csqtt", o->server, o->server_port, o->password, nullptr)) accountPicker->setCurrentIndex(0);
        accountPicker->setItemText(0, accountPicker->isEnabled() ? RuText("Собственный доступ профиля (по умолчанию)")
                                                                 : RuText("Собственный доступ профиля"));
    }
    password->setText(o->password);
    autoHashCount->setValue(o->autoHashCount);
    hashSource->setCurrentIndex(hashSource->findData(o->hashSource));
    token->setText(o->vkAccessToken);
    for (int i = 0; i < 6; ++i) hashes[i]->setText(i < o->hashes.size() ? o->hashes[i] : QString());
    updateSource();
    updateWorkers(o->workers);
    const auto effectiveTransport = o->turnTransport == "tcp" ? QStringLiteral("tcp_tls") : o->turnTransport;
    transport->setCurrentIndex(qMax(0, transport->findData(effectiveTransport)));
    authorization->setCurrentIndex(qMax(0, authorization->findData(o->vkAnonPath)));
    captcha->setCurrentIndex(captcha->findData(o->captchaMode));
    version->setCurrentIndex(qMax(0, version->findData(o->version)));
    obfs->setCurrentIndex(qMax(0, obfs->findData(o->version == "2.1.9" && o->obfs == "unified" ? QStringLiteral("audio") : o->obfs)));
    srtp->setCurrentIndex(srtp->findData(o->srtpMode));
    dpiSplit->setCurrentIndex(qMax(0, dpiSplit->findData(o->dpiSplit)));
    // A profile saved with a name CSQTT does not know keeps it until changed.
    if (fingerprint->findText(o->fingerprint) < 0 && !o->fingerprint.isEmpty()) fingerprint->addItem(o->fingerprint);
    fingerprint->setCurrentText(o->fingerprint);
    clientIds->setText(o->clientIds); customTurnIps->setText(o->customTurnIps);
    device->setText(o->deviceID);
}

bool EditCSQTT::onEnd() {
    auto *o = dynamic_cast<Configs::csqtt *>(ent->outbound.get());
    if (!o) return false;
    QStringList values;
    for (auto *field : hashes) values.append(field->text());
    values = Configs::csqtt::NormalizeHashes(values);
    const bool automatic = hashSource->currentData() != "manual";
    const auto invalid = [this](const QString &message){ MessageBoxWarning("CSQTT", message); return false; };
    if (get_edit_text_serverAddress().trimmed().isEmpty()) return invalid(tr("Server address is required."));
    bool portOK;
    const int p = get_edit_text_serverPort().toInt(&portOK);
    if (!portOK || p < 1 || p > 65535) return invalid(tr("Server port must be between 1 and 65535."));
    if (password->text().isEmpty() || password->text().contains('|') || password->text().contains('\n') || password->text().contains('\r')) return invalid(tr("Enter a valid connection password."));
    if (!automatic && values.size() > 6) return invalid(RuText("Укажите не больше шести хешей звонков VK."));
    QSet<QString> seen;
    for (const auto &hash : values) {
        if (hash.size() < 16 || hash.contains(QRegularExpression("[,|\\s]")) || seen.contains(hash)) return invalid(tr("Enter valid, distinct VK call hashes."));
        seen.insert(hash);
    }
    if (device->text().trimmed().isEmpty() || device->text().contains('|')) return invalid(tr("Enter a valid device ID."));
    if (token->text().size() > 4096 || token->text().contains(QRegularExpression("[\\s\\x00-\\x1f\\x7f]")))
        return invalid(RuText("Некорректный токен VK."));
    if (!QRegularExpression("^[0-9]+(?:,[0-9]+){0,15}$").match(clientIds->text()).hasMatch())
        return invalid(RuText("ID клиентов VK — числа через запятую."));
    o->password = password->text();
    const auto previousHashSource = o->hashSource;
    o->hashSource = hashSource->currentData().toString();
    o->vkAccessToken = token->text();
    o->autoHashCount = autoHashCount->value();
    if (!automatic && (values != o->hashes || previousHashSource != "manual")) o->manualRelayHashes = true;
    o->hashes = values;
    o->workers = selectedWorkers();
    o->turnTransport = transport->currentData().toString();
    o->turnTCP = o->turnTransport != "udp";
    o->vkAnonPath = o->hashSource == "auto_js" ? "auto_js" : authorization->currentData().toString();
    o->captchaMode = captcha->currentData().toString();
    o->obfs = obfs->currentData().toString();
    o->srtpMode = srtp->currentData().toString();
    o->dpiSplit = dpiSplit->currentData().toString();
    o->version = version->currentData().toString();
    o->fingerprint = fingerprint->currentText();
    o->clientIds = clientIds->text(); o->customTurnIps = customTurnIps->text();
    o->deviceID = device->text().trimmed();
    if (auto *picker = findChild<QComboBox *>("relayAccountPicker")) { o->turnSource = RelayPickedSource(picker); o->preferTeams = o->turnSource == "teams"; o->preferMax = o->turnSource == RelayAnyMax || o->turnSource.startsWith("max"); }
    return true;
}

int EditCSQTT::selectedWorkers() const {
    const int idx = workers->value();
    return (idx >= 0 && idx < workerSteps.size()) ? workerSteps[idx] : 10;
}

void EditCSQTT::updateWorkers(int requested) {
    QStringList values;
    for (auto *field : hashes) values.append(field->text());
    const int hashCount = hashSource->currentData() == "auto" ? autoHashCount->value() : Configs::csqtt::NormalizeHashes(values).size();
    if (requested < 0) requested = selectedWorkers();
    const int selected = Configs::csqtt::NormalizeWorkers(requested, hashCount);
    const QSignalBlocker blocker(workers);
    workerSteps.clear();
    workerSteps.append(5);
    for (int count = 10; count <= 100; count += 10)
        workerSteps.append(count);
    workers->setRange(0, workerSteps.size() - 1);
    const int idx = qMax(0, workerSteps.indexOf(selected));
    workers->setValue(idx);
    workersValue->setText(QString::number(workerSteps[idx]));
}

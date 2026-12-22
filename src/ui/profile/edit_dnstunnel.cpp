#include "include/global/RuText.h"
#include "include/ui/profile/edit_dnstunnel.h"
#include "include/configs/outbounds/dnstunnel.h"
#include <QFormLayout>
#include <QIntValidator>
#include <tuple>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>

EditDnsTunnel::EditDnsTunnel(QWidget *parent) : QWidget(parent) {
    form = new QFormLayout(this);
    const auto multiline = [this](int lines) {
        auto *edit = new QPlainTextEdit(this);
        edit->setTabChangesFocus(true);
        edit->setFixedHeight(edit->fontMetrics().lineSpacing() * lines + 14);
        return edit;
    };
    domain = new QLineEdit(this); domain->setPlaceholderText("t.example.com");
    pubkey = new QLineEdit(this); pubkey->setPlaceholderText(RuText("64 шестнадцатеричных символа"));
    cert = multiline(3); cert->setPlaceholderText(RuText("-----BEGIN CERTIFICATE----- … (необязательно)"));
    mkey = new QLineEdit(this);
    encryption = new QComboBox(this);
    const QStringList methods{RuText("Нет"), "XOR", "ChaCha20", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM"};
    for (int i = 0; i < methods.size(); ++i) encryption->addItem(methods[i], i);
    cottenPreset = new QComboBox(this);
    cottenPreset->addItem("Default", "default"); cottenPreset->addItem("Speed", "speed"); cottenPreset->addItem("Survival", "survival");
    cottenPreset->addItem("TCP Survival", "tcp-survival"); cottenPreset->addItem("Master/Storm", "master-storm");
    resolvers = multiline(3);
    masterOptions = multiline(5);
    masterOptions->setPlaceholderText("{\n  \"PACKET_DUPLICATION_COUNT\": 3,\n  \"MTU_TEST_TIMEOUT\": 2.0\n}");
    recordType = new QComboBox(this);
    for (const auto &type : Configs::dnstunnel::RecordTypes()) recordType->addItem(type.toUpper(), type);
    dnsttCompat = new QCheckBox(RuText("Совместимость с DNSTT"), this);
    clientIdSize = new QSpinBox(this); clientIdSize->setRange(1, 64); clientIdSize->setValue(2);
    idleTimeout = new QLineEdit(this); idleTimeout->setPlaceholderText(RuText("по умолчанию, например 60s"));
    keepalive = new QLineEdit(this); keepalive->setPlaceholderText(RuText("по умолчанию, например 10s"));
    authoritative = new QCheckBox(RuText("Резолвер — авторитетный сервер"), this);
    congestion = new QComboBox(this); congestion->addItem("BBR", "bbr"); congestion->addItem("DCUBIC", "dcubic");
    keepAliveInterval = new QSpinBox(this); keepAliveInterval->setRange(1, 65535); keepAliveInterval->setValue(400);
    backend = new QComboBox(this);
    backend->addItem("SOCKS5", "socks"); backend->addItem("SSH", "ssh"); backend->addItem("Shadowsocks", "shadowsocks");
    user = new QLineEdit(this);
    password = new QLineEdit(this);
    privateKey = multiline(3); privateKey->setPlaceholderText(RuText("-----BEGIN OPENSSH PRIVATE KEY----- … (необязательно)"));
    method = new QComboBox(this);
    for (const auto *m : {"chacha20-ietf-poly1305", "aes-256-gcm", "aes-128-gcm"}) method->addItem(m, m);
    soarDiscovery = new QCheckBox(RuText("Искать рабочие резолверы страны"), this);
    soarCountry = new QLineEdit(this); soarCountry->setPlaceholderText("IR"); soarCountry->setMaxLength(2);
    soarTransport = new QComboBox(this);
    soarTransport->addItem(RuText("Авто"), "auto"); soarTransport->addItem(RuText("UDP и TCP"), "on");
    soarTransport->addItem(RuText("Только TCP"), "only"); soarTransport->addItem(RuText("Только UDP"), "off");
    note = new QLabel(this); note->setWordWrap(true);

    form->addRow(RuText("Домен туннеля"), domain);
    form->addRow(RuText("Публичный ключ сервера"), pubkey);
    form->addRow(RuText("Сертификат сервера (PEM)"), cert);
    form->addRow(RuText("Ключ шифрования"), mkey);
    form->addRow(RuText("Шифрование"), encryption);
    form->addRow(RuText("Пресет CottenDNS"), cottenPreset);
    form->addRow(RuText("DNS-резолверы"), resolvers);
    using Choices = QList<QPair<QString, QString>>;
    const Choices compression{{RuText("По умолчанию"), ""}, {RuText("Нет"), "0"}, {"ZSTD", "1"}, {"LZ4", "2"}, {"ZLIB", "3"}};
    const QList<std::tuple<QString, QString, Choices>> masterKeys{
        {"RESOLVER_BALANCING_STRATEGY", RuText("Выбор резолверов"),
         {{RuText("По умолчанию"), ""}, {RuText("Случайно"), "1"}, {RuText("По кругу"), "2"}, {RuText("Меньше потерь"), "3"},
          {RuText("Меньше задержка"), "4"}, {RuText("Гибридная оценка"), "5"}, {RuText("Потери, затем задержка"), "6"},
          {RuText("Лучшие по потерям, случайно"), "7"}, {RuText("Лучшие по потерям, по кругу"), "8"}}},
        {"PACKET_DUPLICATION_COUNT", RuText("Дублирование пакетов (1–10)"), {}},
        {"SETUP_PACKET_DUPLICATION_COUNT", RuText("Дублирование пакетов установки потока"), {}},
        {"UPLOAD_COMPRESSION_TYPE", RuText("Сжатие отправки"), compression},
        {"DOWNLOAD_COMPRESSION_TYPE", RuText("Сжатие приёма"), compression},
        {"BASE_ENCODE_DATA", RuText("Base-кодирование данных"),
         {{RuText("По умолчанию"), ""}, {RuText("Включено"), "true"}, {RuText("Выключено"), "false"}}},
        {"MIN_UPLOAD_MTU", RuText("MTU отправки: минимум"), {}}, {"MAX_UPLOAD_MTU", RuText("MTU отправки: максимум"), {}},
        {"MIN_DOWNLOAD_MTU", RuText("MTU приёма: минимум"), {}}, {"MAX_DOWNLOAD_MTU", RuText("MTU приёма: максимум"), {}}};
    for (const auto &[key, label, choices] : masterKeys) {
        QWidget *field;
        if (choices.isEmpty()) {
            auto *edit = new QLineEdit(this);
            edit->setValidator(new QIntValidator(0, 65535, edit));
            edit->setPlaceholderText(RuText("по умолчанию"));
            field = edit;
        } else {
            auto *combo = new QComboBox(this);
            for (const auto &[text, value] : choices) combo->addItem(text, value);
            field = combo;
        }
        masterFields[key] = field;
        form->addRow(label, field);
    }
    form->addRow(RuText("Другие параметры MasterDNS (JSON)"), masterOptions);
    form->addRow(RuText("Тип DNS-записи"), recordType);
    form->addRow(QString(), dnsttCompat);
    form->addRow(RuText("Размер ClientID, байт"), clientIdSize);
    form->addRow(RuText("Тайм-аут простоя"), idleTimeout);
    form->addRow(RuText("Интервал keepalive"), keepalive);
    form->addRow(QString(), authoritative);
    form->addRow(RuText("Управление перегрузкой"), congestion);
    form->addRow(RuText("Keepalive QUIC, мс"), keepAliveInterval);
    form->addRow(RuText("Сервис на сервере"), backend);
    form->addRow(RuText("Логин"), user);
    form->addRow(RuText("Пароль"), password);
    form->addRow(RuText("Приватный ключ SSH"), privateKey);
    form->addRow(RuText("Метод шифрования"), method);
    form->addRow(QString(), soarDiscovery);
    form->addRow(RuText("Страна сети"), soarCountry);
    form->addRow(RuText("DNS через TCP/53"), soarTransport);
    form->addRow(note);
    connect(backend, &QComboBox::currentIndexChanged, this, [this] { updateFields(); });
}

void EditDnsTunnel::setRowVisible(QWidget *field, bool visible) {
    field->setVisible(visible);
    if (auto *label = form->labelForField(field)) label->setVisible(visible);
}

void EditDnsTunnel::updateFields() {
    const bool dnstt = kind == "dnstt", vaydns = kind == "vaydns", slip = kind == "slipstream", soar = kind == "soar";
    // MasterDNS and CottenDNS take a key and method; Soar a public key; none of the three a server-side service.
    const bool keyed = kind == "masterdns" || kind == "cottendns", master = keyed || soar;
    setRowVisible(masterOptions, kind == "masterdns");
    for (auto *field : masterFields) setRowVisible(field, kind == "masterdns");
    masterOptions->setToolTip(RuText("Остальные ключи клиента MasterDnsVPN, например тайм-ауты. Пусто: настройки движка."));
    setRowVisible(pubkey, dnstt || vaydns || soar);
    pubkey->setPlaceholderText(soar ? RuText("Ed25519 в base64, 44 символа") : RuText("64 шестнадцатеричных символа"));
    for (QWidget *field : std::initializer_list<QWidget *>{soarDiscovery, soarCountry, soarTransport}) setRowVisible(field, soar);
    setRowVisible(cert, slip);
    setRowVisible(mkey, keyed);
    setRowVisible(encryption, keyed);
    setRowVisible(cottenPreset, kind == "cottendns");
    for (QWidget *field : std::initializer_list<QWidget *>{recordType, dnsttCompat, clientIdSize, idleTimeout, keepalive}) setRowVisible(field, vaydns);
    for (QWidget *field : std::initializer_list<QWidget *>{authoritative, congestion, keepAliveInterval}) setRowVisible(field, slip);
    const auto service = backend->currentData().toString();
    setRowVisible(backend, !master);
    setRowVisible(user, !master && service != "shadowsocks");
    setRowVisible(password, !master);
    setRowVisible(privateKey, !master && service == "ssh");
    setRowVisible(method, !master && service == "shadowsocks");
    resolvers->setPlaceholderText(slip || master ? RuText("По одному в строке: IP или IP:порт (UDP)")
                                                 : RuText("По одному в строке: IP или IP:порт (UDP), https://… (DoH), tls://… (DoT)"));
    note->setText(RuText("Без резолверов используются DNS-серверы текущей сети.") +
                  (master ? QString() : RuText(" Через туннель передаётся только TCP, DNS-запросы идут по TCP.")));
}

void EditDnsTunnel::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent = std::move(profile);
    auto *o = dynamic_cast<Configs::dnstunnel *>(ent->outbound.get());
    if (!o) return;
    kind = ent->type;
    const auto &d = o->data;
    domain->setText(d["domain"].toString());
    pubkey->setText(d["pubkey"].toString());
    cert->setPlainText(d["cert"].toString());
    mkey->setText(d["mkey"].toString());
    encryption->setCurrentIndex(qBound(0, d["encryption"].toInt(1), 5));
    cottenPreset->setCurrentIndex(qMax(0, cottenPreset->findData(d["cotten"].toObject()["configPreset"].toString().trimmed().toLower())));
    QStringList list;
    for (const auto &value : d["resolvers"].toArray()) list << value.toString();
    resolvers->setPlainText(list.join('\n'));
    // The carrier upper-cases every key, so a key of any case is the same setting.
    auto options = d["options"].toObject();
    for (auto it = masterFields.begin(); it != masterFields.end(); ++it) {
        QString text;
        for (const auto &name : options.keys())
            if (name.toUpper() == it.key()) {
                const auto value = options.take(name);
                text = value.isBool() ? (value.toBool() ? "true" : "false") : value.isDouble() ? QString::number(value.toInteger()) : value.toString();
            }
        if (auto *edit = qobject_cast<QLineEdit *>(it.value())) edit->setText(text);
        else if (auto *combo = qobject_cast<QComboBox *>(it.value())) combo->setCurrentIndex(qMax(0, combo->findData(text)));
    }
    masterOptions->setPlainText(options.isEmpty() ? QString() : QString::fromUtf8(QJsonDocument(options).toJson()));
    recordType->setCurrentIndex(qMax(0, recordType->findData(d["record_type"].toString("txt"))));
    dnsttCompat->setChecked(d["dnstt_compat"].toBool());
    clientIdSize->setValue(d["clientid_size"].toInt(2));
    idleTimeout->setText(d["idle_timeout"].toString());
    keepalive->setText(d["keepalive"].toString());
    authoritative->setChecked(d["authoritative"].toBool());
    congestion->setCurrentIndex(qMax(0, congestion->findData(d["congestion_control"].toString("bbr"))));
    keepAliveInterval->setValue(d["keep_alive_interval"].toInt(400));
    const auto service = d["backend"].toObject();
    backend->setCurrentIndex(qMax(0, backend->findData(service["type"].toString("socks"))));
    user->setText(service["user"].toString());
    password->setText(service["password"].toString());
    privateKey->setPlainText(service["pk"].toString());
    method->setCurrentIndex(qMax(0, method->findData(service["method"].toString("chacha20-ietf-poly1305"))));
    const auto soar = d["soar"].toObject();
    soarDiscovery->setChecked(soar["discovery"].toBool(true));
    soarCountry->setText(soar["country"].toString("IR"));
    soarTransport->setCurrentIndex(qMax(0, soarTransport->findData(soar["transport"].toString("auto"))));
    updateFields();
}

bool EditDnsTunnel::onEnd() {
    auto *o = dynamic_cast<Configs::dnstunnel *>(ent->outbound.get());
    if (!o) return false;
    // Fields this editor has no control for (from a link or JSON) are kept.
    auto d = o->data;
    if (kind == "masterdns") {
        const auto text = masterOptions->toPlainText().trimmed();
        if (text.isEmpty()) d.remove("options");
        else {
            const auto options = QJsonDocument::fromJson(text.toUtf8());
            if (!options.isObject()) {
                MessageBoxWarning(Configs::dnstunnel::Title(kind), RuText("Дополнительные параметры должны быть объектом JSON"));
                return false;
            }
            d["options"] = options.object();
        }
        auto options = d["options"].toObject();
        for (auto it = masterFields.begin(); it != masterFields.end(); ++it) {
            for (const auto &name : options.keys())
                if (name.toUpper() == it.key()) options.remove(name);
            auto *edit = qobject_cast<QLineEdit *>(it.value());
            const auto text = edit ? edit->text().trimmed() : qobject_cast<QComboBox *>(it.value())->currentData().toString();
            if (text.isEmpty()) continue;
            if (text == "true" || text == "false") options[it.key()] = text == "true";
            else options[it.key()] = text.toInt();
        }
        if (options.isEmpty()) d.remove("options");
        else d["options"] = options;
    }
    for (const auto *key : {"domain", "pubkey", "cert", "mkey", "encryption", "resolvers", "record_type", "dnstt_compat",
                            "clientid_size", "idle_timeout", "keepalive", "authoritative", "congestion_control", "keep_alive_interval", "backend"})
        d.remove(QString::fromLatin1(key));
    d["domain"] = domain->text().trimmed();
    QJsonArray list;
    for (const auto &line : resolvers->toPlainText().split(QRegularExpression("[,\\s]+"), Qt::SkipEmptyParts)) list.append(line);
    if (!list.isEmpty()) d["resolvers"] = list;
    if (kind == "dnstt" || kind == "vaydns" || kind == "soar") d["pubkey"] = pubkey->text().trimmed();
    if (kind == "soar") {
        // The advanced Soar settings of an imported profile stay as they came.
        auto soar = d["soar"].toObject();
        soar["discovery"] = soarDiscovery->isChecked();
        soar["country"] = soarCountry->text().trimmed().toUpper();
        soar["transport"] = soarTransport->currentData().toString();
        d["soar"] = soar;
    }
    if (kind == "slipstream") {
        if (!cert->toPlainText().trimmed().isEmpty()) d["cert"] = cert->toPlainText().trimmed();
        d["authoritative"] = authoritative->isChecked();
        d["congestion_control"] = congestion->currentData().toString();
        d["keep_alive_interval"] = keepAliveInterval->value();
    }
    if (kind == "vaydns") {
        d["record_type"] = recordType->currentData().toString();
        d["dnstt_compat"] = dnsttCompat->isChecked();
        d["clientid_size"] = clientIdSize->value();
        if (!idleTimeout->text().trimmed().isEmpty()) d["idle_timeout"] = idleTimeout->text().trimmed();
        if (!keepalive->text().trimmed().isEmpty()) d["keepalive"] = keepalive->text().trimmed();
    }
    if (kind == "masterdns" || kind == "cottendns") {
        d["mkey"] = mkey->text().trimmed();
        d["encryption"] = encryption->currentData().toInt();
        if (kind == "cottendns") {
            // The other WhiteDNS settings of an imported profile stay as they came.
            auto cotten = d["cotten"].toObject();
            cotten["configPreset"] = cottenPreset->currentData().toString();
            d["cotten"] = cotten;
        }
    } else if (kind != "soar") {
        // Keep only what the chosen service uses, so a link shares no stale password or key.
        const auto service = backend->currentData().toString();
        QJsonObject b{{"type", service}};
        if (service != "shadowsocks" && !user->text().isEmpty()) b["user"] = user->text();
        if (!password->text().isEmpty()) b["password"] = password->text();
        if (service == "ssh" && !privateKey->toPlainText().trimmed().isEmpty()) b["pk"] = privateKey->toPlainText().trimmed();
        if (service == "shadowsocks") b["method"] = method->currentData().toString();
        d["backend"] = b;
    }
    Configs::dnstunnel updated(kind);
    updated.name = o->name;
    updated.data = d;
    QJsonObject json = updated.ExportToJson();
    if (!updated.ParseFromJson(json)) {
        MessageBoxWarning(Configs::dnstunnel::Title(kind), updated.Validate());
        return false;
    }
    return o->ParseFromJson(updated.ExportToJson());
}

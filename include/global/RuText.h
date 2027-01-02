#pragma once

#include <QString>

// Relay, deploy and account windows keep their texts in Russian in the code. With another interface language they are
// shown in English from res/translations/ru_en.json (the Android client has the same file).
QString RuText(const char *russian);

// The same for a finished text, such as a message of the core: placeholders of the dictionary match its filled-in parts.
QString RuText(const QString &russian);

// "ru", "en", "zh" or "fa": what the texts above are shown in, for texts that come from the core.
QString RuTextLanguage();

// Called once at start-up with the interface locale. tr() with a Russian source goes through the dictionary too.
void InstallRuText(const QString &locale);

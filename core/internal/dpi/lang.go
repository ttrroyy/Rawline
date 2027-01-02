package dpi

import (
	"embed"
	"encoding/json"
	"strings"
	"sync"
)

// The texts of this package are written in Russian and English side by side. Other languages are files of
// assets/lang, where the English text is the key; what a file lacks stays in English.

//go:embed assets/lang
var languages embed.FS

type language string

var (
	dictionaries     = map[language]map[string]string{}
	dictionariesLock sync.Mutex
)

// languageOf takes what the apps know of their language: "pt-BR", "zh_Hant_TW", "ru".
func languageOf(text string) language {
	parts := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return r == '-' || r == '_' })
	if len(parts) == 0 {
		return "ru"
	}
	switch parts[0] {
	case "be":
		return "ru"
	case "id":
		return "in"
	case "no", "nn":
		return "nb"
	case "zh":
		for _, part := range parts[1:] {
			if part == "tw" || part == "hk" || part == "mo" || part == "hant" {
				return "zh-tw"
			}
		}
	}
	return language(parts[0])
}

func (l language) dictionary() map[string]string {
	dictionariesLock.Lock()
	defer dictionariesLock.Unlock()
	known, had := dictionaries[l]
	if !had {
		if content, err := languages.ReadFile("assets/lang/" + string(l) + ".json"); err == nil {
			_ = json.Unmarshal(content, &known)
		}
		dictionaries[l] = known
	}
	return known
}

func pick(l language, russian, english string) string {
	switch l {
	case "ru":
		return russian
	case "en":
		return english
	}
	if text := l.dictionary()[english]; text != "" {
		return text
	}
	return english
}

// What can go wrong, as the code says it. The part after a colon is what it is about and stays as it is.
var problems = map[string]string{
	"the zapret2 engine needs administrator rights": "Движку zapret2 нужны права администратора",
	"the zapret2 engine needs root on Android":      "Движку zapret2 на Android нужен root",
	"the strategy is empty":                         "Стратегия пустая",
	"this is not a strategy of ByeDPI or zapret2":   "Это не стратегия ByeDPI или zapret2",
	"the strategy is too long":                      "Стратегия слишком длинная",
	"a quote is not closed":                         "Не закрыта кавычка",
	"unknown option":                                "Неизвестный параметр",
	"unexpected option":                             "Лишний параметр",
	"unexpected word":                               "Лишнее слово",
	"bad position":                                  "Неверное место разреза",
	"too many groups":                               "Слишком много групп",
	"bad value":                                     "Неверное значение",
	"bad name":                                      "Неверное название",
	"bad blob":                                      "Неверные данные",
	"bad list":                                      "Неверный список",
	"bad port":                                      "Неверный порт",
	"no ports":                                      "Не указаны порты",
	"bad address":                                   "Неверный адрес",
	"this option is not supported":                  "Этот параметр не поддерживается",
	"this function is not supported":                "Этот приём не поддерживается",
	"this argument is not allowed":                  "Этот параметр приёма не разрешён",
	"scripts of a strategy are not run":             "Скрипты из чужих стратегий не запускаются",
	"connect-to is not supported":                   "connect-to не поддерживается",
	"this is a strategy for the first zapret":       "Это стратегия для первого zapret",
	"zapret2 needs its own":                         "для zapret2 нужна своя",
	"the strategy has no profiles":                  "В стратегии нет ни одной части",
	"the strategy has no such part":                 "В стратегии нет такой части",
	"no such template":                              "Нет такого шаблона",
	"every part of the strategy is switched off":    "Все части стратегии выключены",
	"there is no such ready strategy":               "Нет такой готовой стратегии",
	"there is no such file among the strategies":    "Среди стратегий нет такого файла",
	"no such fake":                                  "Нет таких данных",
	"the server answered":                           "Сервер ответил",
	"the file is too large":                         "Файл слишком большой",
	"the archive is too large":                      "Архив слишком большой",
	"this version of the app reads none of the new strategies":                       "Эта версия приложения не понимает новые стратегии",
	"the files of zapret2 are gone or changed; antivirus programs often remove them": "Файлы zapret2 пропали или изменились. Часто их удаляет антивирус",
	"zapret2 does not work on this system; choose ByeDPI":                            "zapret2 не работает в этой системе. Выберите ByeDPI",
	"this system cannot send fake packets (-f)":                                      "Эта система не даёт отправлять ложные пакеты (-f)",
	"this trick works only on Android and Linux":                                     "Этот приём работает только на Android и Linux",
	"the zapret2 engine was not downloaded":                                          "Движок zapret2 не скачался",
	"the zapret2 engine is not downloaded yet":                                       "Движок zapret2 ещё не скачан",
	"the downloaded archive is not the one the author published":                     "Скачанный архив отличается от опубликованного автором",
	"the archive holds other files than expected":                                    "В архиве не те файлы",
}

func (l language) problem(text string) string {
	for english, russian := range problems {
		if rest, found := strings.CutPrefix(text, english); found {
			switch {
			case rest == "":
				return pick(l, russian, english)
			case strings.HasPrefix(rest, ": "):
				return pick(l, russian, english) + ": " + l.problem(rest[2:])
			case strings.HasPrefix(rest, "; "):
				return pick(l, russian, english) + "; " + l.problem(rest[2:])
			case strings.HasPrefix(rest, " "):
				return pick(l, russian, english) + rest
			}
		}
	}
	if head, rest, split := strings.Cut(text, ": "); split && !strings.ContainsAny(head, " ") {
		return head + ": " + l.problem(rest)
	}
	return text
}

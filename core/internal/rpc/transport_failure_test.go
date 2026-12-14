package rpc

import (
	"strings"
	"testing"
)

func TestTransportFailureReasonNamesTheHelpersOwnCause(t *testing.T) {
	cases := map[string]string{
		"2026/12/13 [ВОРКЕР #1] Фатальная ошибка: FATAL_AUTH: secret привязан к другому устройству": "привязан к другому устройству",
		"FATAL_AUTH: неверный пароль подключения":                                                   "неверный пароль",
		"[ГРУППА #1] Ошибка кредов: VK: VPS не получил токен звонка (messages.getCallToken)":        "messages.getCallToken",
		"FATAL_PROTOCOL: other version": "other version",
	}
	for line, want := range cases {
		if got := transportFailureReason(line); !strings.Contains(got, want) {
			t.Fatalf("%q: got %q, want it to mention %q", line, got, want)
		}
	}
	for _, line := range []string{"[КЛИЕНТ] Все воркеры завершены", "FATAL_AUTH:   ", "[READY]"} {
		if got := transportFailureReason(line); got != "" {
			t.Fatalf("%q: unexpected reason %q", line, got)
		}
	}
	h := newTransportHealth(true, nil)
	h.accept("[ГРУППА #1] Ошибка кредов: сервер не выдал TURN")
	h.accept("[КЛИЕНТ] Все воркеры завершены")
	if !strings.Contains(h.lastFailure(), "сервер не выдал TURN") {
		t.Fatalf("last failure lost: %q", h.lastFailure())
	}
}

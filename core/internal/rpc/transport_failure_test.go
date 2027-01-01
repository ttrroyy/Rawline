package rpc

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestTransportFailureReasonNamesTheHelpersOwnCause(t *testing.T) {
	cases := []struct {
		line, want string
		final      bool
	}{
		{"2026/12/13 [ВОРКЕР #1] Фатальная ошибка: FATAL_AUTH: secret привязан к другому устройству", deviceBoundElsewhere, true},
		{"[CSQTT] Пароль CSQTT привязан к другому устройству. Создайте отдельный пароль для этого ПК.", deviceBoundElsewhere, true},
		{"2026/12/14 10:00:00.000000 SERVER_REJECTED_V1|device_mismatch", deviceBoundElsewhere, true},
		{"[WDTT Plus] SERVER_REJECTED_V1|expired", rejectionMessage("expired"), true},
		{"SERVER_REJECTED_V1|whatever", rejectionMessage("denied"), true},
		{"DENIED:deactivated", rejectionMessage("deactivated"), true},
		{"FATAL_AUTH: неверный пароль подключения", rejectionMessage("wrong_password"), true},
		{"FATAL_AUTH: устройство не привязано", "Сервер отклонил авторизацию: проверьте пароль, срок доступа и привязку устройства", true},
		{"[CSQTT] Клиент и сервер CSQTT несовместимы по версии протокола или числу потоков.", rejectionMessage("protocol"), true},
		{"FATAL_PROTOCOL: other version", rejectionMessage("protocol"), true},
		{"FATAL_FREETURN: Cannot initialize FreeTurn relay session", "Ошибка FreeTurn: Cannot initialize FreeTurn relay session", true},
		{"FATAL_FREETURN: dial 192.0.2.1: secret", "Ошибка FreeTurn. Подробности в журнале", true},
		{"ERROR Handshake rejected by server: access revoked — not retrying", aivpnRefusal("access revoked"), true},
		{"Handshake rejected by server: client disabled (reason=3)", "", false},
		{"FATAL_OLCRTC: key", olcRTCFailures["key"], true},
		{"OLCRTC_FAILED: silent", olcRTCFailures["silent"], false},
		{"OLCRTC_FAILED: secret", "", false},
		{"SSTP_AUTH_FAILED: bad user", "Сервер SSTP отклонил авторизацию: проверьте имя пользователя и пароль", true},
		{"SSTP_TLS_FAILED: x509", "Ошибка TLS SSTP: проверьте сертификат сервера и SNI", true},
		{"FATAL_SSTP: secret host", "Ошибка SSTP. Подробности в журнале", true},
		{"[ГРУППА #1] Ошибка кредов: VK: VPS не получил токен звонка (messages.getCallToken)", "Не удалось получить TURN-доступ: VPS не получил токен звонка VK", false},
	}
	for _, c := range cases {
		got, final := transportFailureReason(c.line)
		if got != c.want || final != c.final {
			t.Fatalf("%q: got %q/%v, want %q/%v", c.line, got, final, c.want, c.final)
		}
		if strings.Contains(got, "secret") || strings.Contains(got, "192.0.2.1") {
			t.Fatalf("%q: the reason echoes the helper's raw text: %q", c.line, got)
		}
	}
	for _, line := range []string{"[КЛИЕНТ] Все воркеры завершены", "FATAL_AUTH:   ", "[READY]", "Ошибка кредов:  "} {
		if got, _ := transportFailureReason(line); got != "" {
			t.Fatalf("%q: unexpected reason %q", line, got)
		}
	}
}

func TestTemporaryFailureIsDroppedOnProgress(t *testing.T) {
	f := newTransportFailure()
	f.accept("[ГРУППА #1] Ошибка кредов: сервер не выдал TURN")
	if f.reason() == "" {
		t.Fatal("temporary failure lost")
	}
	f.accept("[СТАТИСТИКА] active=1")
	if f.reason() != "" {
		t.Fatalf("temporary failure outlived progress: %q", f.reason())
	}
	select {
	case <-f.refused():
		t.Fatal("a temporary failure ended the wait")
	default:
	}
	f.accept("FATAL_AUTH: пароль привязан к другому устройству")
	f.accept("[READY]")
	select {
	case <-f.refused():
	default:
		t.Fatal("a refusal did not end the wait")
	}
	if f.reason() != deviceBoundElsewhere {
		t.Fatalf("final reason lost: %q", f.reason())
	}
}

func TestStartupErrorKeepsCancellationAndLocalSOCKSErrors(t *testing.T) {
	f := newTransportFailure()
	f.accept("FATAL_AUTH: неверный пароль подключения")
	ctx := context.Background()
	exited := errors.New("transport exited before its SOCKS bridge was ready")
	if got := startupError(ctx, exited, f); got.Error() != rejectionMessage("wrong_password") {
		t.Fatalf("exit not explained: %v", got)
	}
	if got := startupError(ctx, errSOCKSRejected, f); !errors.Is(got, errSOCKSRejected) {
		t.Fatalf("local SOCKS error replaced: %v", got)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got := startupError(cancelled, context.Canceled, f); !errors.Is(got, context.Canceled) {
		t.Fatalf("cancellation replaced: %v", got)
	}
	if got := startupError(ctx, exited, newTransportFailure()); got != exited {
		t.Fatalf("fallback lost: %v", got)
	}
	if got := startupError(ctx, nil, f); got != nil {
		t.Fatalf("success turned into %v", got)
	}
}

func TestOnlyTheServersVerdictStopsReconnecting(t *testing.T) {
	for line, permanent := range map[string]bool{
		"[WDTT Plus] SERVER_REJECTED_V1|device_mismatch":            true,
		"[WDTT Plus] SERVER_REJECTED_V1|expired":                    true,
		"DENIED:deactivated":                                        true,
		"FATAL_AUTH: неверный пароль":                               true,
		"[CSQTT] Сервер отказал в авторизации CSQTT":                true,
		"SERVER_REJECTED_V1|server_storage":                         false,
		"FATAL_FREETURN: Cannot open FreeTurn local SOCKS listener": false,
		"SSTP_TLS_FAILED": false,
	} {
		f := newTransportFailure()
		f.accept(line)
		refusal := f.refusal()
		if refusal == nil || refusal.permanent != permanent {
			t.Fatalf("%q: refusal %+v, want permanent=%v", line, refusal, permanent)
		}
	}
	if newTransportFailure().refusal() != nil {
		t.Fatal("a helper with no refusal reported one")
	}
	var none *transportFailure
	if none.refusal() != nil {
		t.Fatal("a nil tracker reported a refusal")
	}
}

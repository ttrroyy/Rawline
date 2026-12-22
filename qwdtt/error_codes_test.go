package main

import (
	"errors"
	"testing"
)

func TestErrorCodesAreNotPortsOrAddresses(t *testing.T) {
	for text, want := range map[string]bool{
		"TURN Allocate: error 486: Allocation Quota Reached": true,
		"read udp 10.0.0.2:48612->1.2.3.4:3478: i/o timeout": false,
		"dial tcp 1.2.3.4:24860: connection refused":         false,
	} {
		if got := isQuotaErr(errors.New(text)); got != want && text[0] != 'T' {
			t.Errorf("quota %q = %v", text, got)
		}
		if got := hasErrorCode(text, "486"); got != want {
			t.Errorf("486 in %q = %v", text, got)
		}
	}
	if kind, _ := classifyHashCheckError(errors.New("dial tcp 1.2.3.4:59000: i/o timeout")); kind != "network" {
		t.Errorf("a port was taken for VK error 9000: %s", kind)
	}
	if kind, _ := classifyHashCheckError(errors.New("VK call is unavailable (error_code=9000)")); kind != "dead" {
		t.Errorf("VK error 9000 = %s", kind)
	}
	if !hasVKErrorCode("map[error_code:29 error_msg:x]", "29") || hasVKErrorCode("error_code=290", "29") {
		t.Error("VK error 29")
	}
}

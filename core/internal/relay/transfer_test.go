package relay

import (
	"strings"
	"testing"
)

func TestTransferEncryptDecrypt(t *testing.T) {
	bundle := transferBundle{
		Version: 1,
		Accounts: []transferAccount{
			{
				Provider: "vk",
				Token:    "tok_vk_123",
				User:     "42",
				Name:     "Test User",
				DeviceID: "dev-1",
				Cookies:  []transferCookie{{Name: "remixsid", Value: "abc", Domain: ".vk.com", Path: "/", Secure: true, HTTPOnly: true}},
			},
			{
				Provider: "max",
				Token:    "tok_max_456",
				Group:    "-100200",
				DeviceID: "dev-2",
				MaxUA:    map[string]string{"deviceType": "WEB"},
			},
		},
	}
	payload, err := encryptTransferBundle(bundle, "testpass")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if !strings.HasPrefix(payload, transferPrefix) {
		t.Fatalf("unexpected prefix: %s", payload)
	}
	if _, err := decryptTransferBundle(payload, "wrongpass"); err == nil {
		t.Fatalf("expected error on wrong password")
	}
	got, err := decryptTransferBundle(payload, "testpass")
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if len(got.Accounts) != 2 || got.Accounts[0].Token != "tok_vk_123" || got.Accounts[1].Group != "-100200" {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
}

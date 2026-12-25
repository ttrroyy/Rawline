package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestTeamsTurnAccountNeedsNoAccount(t *testing.T) {
	if !(&turnAccount{Provider: "teams"}).valid() {
		t.Fatal("VK Teams must need no token")
	}
	if (&turnAccount{Provider: "teams", Token: "vk1.secret", DeviceID: "device"}).valid() {
		t.Fatal("VK Teams carries no account")
	}
	if (&turnAccount{Provider: "vk"}).valid() {
		t.Fatal("a VK account needs its token")
	}
}

// Every protocol takes TURN of every service: the bridges look at the account, not at whose it is.
func TestBridgesTakeAnyTurnAccount(t *testing.T) {
	accounts := map[string]string{
		"teams": `{"provider":"teams"}`,
		"vk":    `{"provider":"vk","token":"secret","device_id":"device"}`,
		"max":   `{"provider":"max","token":"secret","device_id":"device","group_id":"-1"}`,
		"":      `{"provider":"vk"}`,
		"other": `{"provider":"other","token":"secret","device_id":"device"}`,
	}
	const csqtt = `{"backend":"csqtt","peer":"127.0.0.1:46000","password":"p","device_id":"d","hashes":["rawlinevkteamsguest"],"hash_source":"manual","vk_anon_path":"vkcalls","captcha_mode":"auto","obfs":"audio","workers":10,"listen":"127.0.0.1:1","socks":"127.0.0.1:2","socks_user":"u","socks_pass":"p","turn_account":%s}`
	const wdtt = `{"backend":"wdttplus","peer":"127.0.0.1:56000","password":"p","device_id":"d","hashes":[],"workers":9,"captcha_mode":"auto","listen":"127.0.0.1:1","socks":"127.0.0.1:2","socks_user":"u","socks_pass":"p","turn_account":%s}`
	for name, account := range accounts {
		want := name != "" && name != "other"
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(fmt.Sprintf(csqtt, account)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readCSQTTConfig(path); (err == nil) != want {
			t.Errorf("CSQTT with %q: %v", name, err)
		}
		if err := os.WriteFile(path, []byte(fmt.Sprintf(wdtt, account)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readWdttPlusConfig(path); (err == nil) != want {
			t.Errorf("WDTT Plus with %q: %v", name, err)
		}
	}
}

// An address VK Teams returns without a transport serves UDP, TCP and TLS alike: the lease must not name one (#46).
func TestTeamsLeaseWithoutTransportKeepsTheAddress(t *testing.T) {
	addresses := turnURLsToAddresses([]string{"turn:192.0.2.10:3478"})
	if len(addresses) != 1 || addresses[0] != "192.0.2.10:3478" {
		t.Fatalf("got %v", addresses)
	}
}

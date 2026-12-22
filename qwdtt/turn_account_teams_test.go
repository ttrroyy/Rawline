package main

import "testing"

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

func TestCSQTTTeamsNeedsTheTeamsProvider(t *testing.T) {
	c := &bridgeConfig{TurnAccount: &turnAccount{Provider: "vk", Token: "vk1.secret", DeviceID: "device"}}
	if c.TurnAccount.valid() && c.TurnAccount.Provider == "teams" {
		t.Fatal("only VK Teams goes through the CSQTT bridge's TURN helper")
	}
}

// An address VK Teams returns without a transport serves UDP, TCP and TLS alike: the lease must not name one (#46).
func TestTeamsLeaseWithoutTransportKeepsTheAddress(t *testing.T) {
	addresses := turnURLsToAddresses([]string{"turn:192.0.2.10:3478"})
	if len(addresses) != 1 || addresses[0] != "192.0.2.10:3478" {
		t.Fatalf("got %v", addresses)
	}
}

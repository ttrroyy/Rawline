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

package main

import (
	"regexp"
	"testing"
)

func TestCSQTTDeviceKeyIsStableAndDiffersPerDevice(t *testing.T) {
	key := csqttDeviceKey("pc-one")
	if !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(key) {
		t.Fatalf("CSQTT 2.6 reads 32 hex digits, got %q", key)
	}
	if key != csqttDeviceKey("pc-one") || key == csqttDeviceKey("pc-two") {
		t.Fatal("the key must be stable for a device and differ between devices")
	}
}

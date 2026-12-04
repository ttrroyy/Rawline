package xray

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
)

const plainConfig = `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"blackhole","tag":"block"}]}`

// The probe URL never answers through blackhole, so the balancer never gets a live outbound.
const deadBalancerConfig = `{"log":{"loglevel":"none"},
 "outbounds":[{"protocol":"blackhole","tag":"block"}],
 "burstObservatory":{"subjectSelector":["block"],"pingConfig":{"destination":"http://127.0.0.1:9/","interval":"1m","timeout":"1s","sampling":1}},
 "routing":{"balancers":[{"tag":"auto","selector":["block"],"strategy":{"type":"leastPing"}}]}}`

func started(t *testing.T, config string) *core.Instance {
	t.Helper()
	instance, err := CreateXrayInstance(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance
}

func TestAwaitObservationsSkipsInstancesWithoutObservatory(t *testing.T) {
	begin := time.Now()
	AwaitObservations(context.Background(), []*core.Instance{started(t, plainConfig)}, time.Second)
	if time.Since(begin) > 200*time.Millisecond {
		t.Fatal("waited on an instance without an observatory")
	}
}

func TestAwaitObservationsIsBounded(t *testing.T) {
	begin := time.Now()
	AwaitObservations(context.Background(), []*core.Instance{started(t, deadBalancerConfig)}, 300*time.Millisecond)
	if elapsed := time.Since(begin); elapsed < 250*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("expected to wait about the timeout, waited %v", elapsed)
	}
}

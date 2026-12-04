package xray

import (
	"context"
	"time"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
)

// ObservationTimeout bounds the wait for a balancer's first health check in a probe.
const ObservationTimeout = 5 * time.Second

// AwaitObservations waits, at most timeout, until every instance with an observatory reports a live outbound.
// A balancer picks nothing before its first health check lands, so a probe sent at once read EOF.
func AwaitObservations(ctx context.Context, instances []*core.Instance, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for _, instance := range instances {
		observer, ok := instance.GetFeature(extension.ObservatoryType()).(extension.Observatory)
		if !ok {
			continue
		}
		for !hasLiveOutbound(ctx, observer) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
}

func hasLiveOutbound(ctx context.Context, observer extension.Observatory) bool {
	message, err := observer.GetObservation(ctx)
	if err != nil {
		return false
	}
	result, ok := message.(*observatory.ObservationResult)
	if !ok {
		// An unknown observation cannot be waited on.
		return true
	}
	for _, status := range result.GetStatus() {
		if status.GetAlive() {
			return true
		}
	}
	return false
}

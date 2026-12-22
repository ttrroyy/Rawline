package wireguard

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func TestTimersRunWhileTheDeviceIdles(t *testing.T) {
	ctx := pause.WithDefaultManager(service.ContextWithDefaultRegistry(context.Background()))
	manager := service.FromContext[pause.Manager](ctx)
	timers := service.FromContext[pause.Manager](timersContext(ctx))
	manager.DevicePause()
	defer manager.DeviceWake()
	done := make(chan struct{})
	go func() {
		timers.WaitActive()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a WireGuard timer waits for the device to wake")
	}
	if !timers.IsDevicePaused() || service.FromContext[pause.Manager](ctx) != manager {
		t.Fatal("the pause manager of the core changed")
	}
	if timersContext(context.Background()) != context.Background() {
		t.Fatal("a context without a pause manager must stay as it is")
	}
}

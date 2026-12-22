package wireguard

import (
	"context"

	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// timersContext keeps the handshake and keepalive timers of WireGuard running while the device idles. On Android the
// core is paused in Doze, yet apps playing or syncing in the background still send: with frozen timers a lost
// handshake was never retried and no keepalive went out, so a tunnel (a chain above all, a handshake per hop) stayed
// silent until the screen came on. The timers hold no wake lock, so a sleeping CPU is not woken by them. A paused
// network needs no wait here either: Endpoint takes the WireGuard device down for it.
func timersContext(ctx context.Context) context.Context {
	manager := service.FromContext[pause.Manager](ctx)
	if manager == nil {
		return ctx
	}
	return service.ContextWith[pause.Manager](service.ExtendContext(ctx), timersPause{manager})
}

type timersPause struct{ pause.Manager }

func (timersPause) WaitActive() {}

func (timersPause) WaitActiveContext(context.Context) {}

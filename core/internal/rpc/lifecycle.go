package rpc

import (
	"context"
	"fmt"
	"log"
	"runtime"
	"strings"
	"time"

	"RawlineCore/gen"
	"RawlineCore/internal/boxmain"
	"RawlineCore/internal/probe"
	"RawlineCore/internal/sysdns"
	"RawlineCore/internal/xray"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func (s *server) Start(ctx context.Context, in *gen.LoadConfigReq) (out *gen.ErrorResp, _ error) {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	var err error
	if currentBox() != nil {
		return &gen.ErrorResp{Error: To("instance already started")}, nil
	}
	ctx, cancelStart := context.WithCancel(ctx)
	stateMu.Lock()
	pendingStartCancel = cancelStart
	stateMu.Unlock()
	defer func() {
		stateMu.Lock()
		pendingStartCancel = nil
		stateMu.Unlock()
		cancelStart()
	}()

	defer func() {
		out = &gen.ErrorResp{}
		if err != nil {
			out.Error = To(err.Error())
			setBoxInstance(nil, nil, nil)
			autoRedirectMark.Store(0)
		}
	}()

	if debugLog {
		log.Println("Start:", *in.CoreConfig)
		if in.XrayConfig != nil {
			log.Println("Start Xray:", *in.XrayConfig)
		}
	}

	if err = startExtraSessions(ctx, in); err != nil {
		return
	}
	defer func() {
		if err != nil {
			stopExtraSessions(false)
			closeXray()
		}
	}()
	if err = ctx.Err(); err != nil {
		return
	}

	autoRedirectMark.Store(autoRedirectMarkFor([]byte(in.GetCoreConfig())))

	// Filled in below, once boxmain.Create has built the box these sidecars resolve through.
	var boxCtx boxContextHolder
	prepareXray := xrayPreparer(in.GetXrayOutboundDnsStrategy(), boxCtx.get)

	if *in.NeedXray {
		if in.GetXrayLazyStart() {
			gate, e := xray.StartGate(*in.XrayConfig,
				time.Duration(in.GetXrayIdleSeconds())*time.Second, prepareXray)
			if e != nil {
				err = e
				return
			}
			setXray(nil, gate)
		} else {
			instance, e := xray.CreateXrayInstance(*in.XrayConfig)
			if e != nil {
				err = e
				return
			}
			if e = prepareXray(instance); e != nil {
				instance.Close()
				err = e
				return
			}
			if e = instance.Start(); e != nil {
				instance.Close()
				err = e
				return
			}
			setXray(instance, nil)
		}
	}

	if fullConfigs := in.GetXrayFullConfigs(); len(fullConfigs) > 0 {
		gates, e := startXrayFullGates(fullConfigs,
			time.Duration(in.GetXrayFullIdleSeconds())*time.Second, prepareXray)
		if e != nil {
			closeXray()
			err = e
			return
		}
		setXrayFullGates(gates)
	}

	stopSidecars := func() {
		sysdns.Release()
		stopExtraSessions(false)
		closeXray()
	}

	// A macOS Tun whose system resolver cannot be pointed at it would start with every lookup scoped past it.
	// A custom full config without the dns-system inbound has nothing listening there and keeps the system DNS as it is.
	systemDNS := runtime.GOOS == "darwin" && in.GetTunIpv4Cidr() != "" && strings.Contains(in.GetCoreConfig(), `"`+sysdns.InboundTag+`"`)
	if systemDNS {
		if e := sysdns.Prepare(); e != nil {
			stopSidecars()
			err = E.Cause(e, "set up the system DNS")
			return
		}
	}

	var routeRules []option.Rule
	var probeRoutes probe.XrayProbeRoutes
	box, cancel, err := boxmain.Create([]byte(*in.CoreConfig), boxCtx.publish, func(options *option.Options) {
		if options.Route != nil {
			routeRules = options.Route.Rules
		}
		if systemDNS {
			sysdns.AdjustInbound(options)
		}
		probeRoutes = probe.CollectXrayProbeRoutes(options, in.GetXrayConfig(), in.GetXrayFullConfigs())
	})
	if err != nil {
		stopSidecars()
		return
	}
	if err = ctx.Err(); err != nil {
		box.CloseWithTimeout(cancel, time.Second*2, log.Println, true)
		stopSidecars()
		return
	}
	probeRoutes.Register(box.Context())
	setBoxInstance(box, cancel, routeRules)

	if systemDNS {
		if e := sysdns.Apply(box.Network().InterfaceMonitor()); e != nil {
			sysdns.Release()
			box.CloseWithTimeout(cancel, time.Second*2, log.Println, true)
			stopSidecars()
			err = E.Cause(e, "set the system DNS")
			return
		}
	}

	if in.GetTunIpv4Cidr() != "" {
		stopEgressForwardingWatch = watchEgressForwarding(box.Network())
	}

	return
}

func (s *server) Stop(ctx context.Context, in *gen.EmptyReq) (out *gen.ErrorResp, _ error) {
	stateMu.RLock()
	cancelStart := pendingStartCancel
	stateMu.RUnlock()
	if cancelStart != nil {
		cancelStart()
	}
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	var err error

	defer func() {
		out = &gen.ErrorResp{}
		if err != nil {
			out.Error = To(err.Error())
		}
	}()

	// Before the box closes, so the system resolver never points at a listener that is already gone; also without a box,
	// so no lost instance can keep the system DNS.
	sysdns.Release()

	box, cancel := currentInstance()
	if box == nil {
		stopExtraSessions(false)
		return
	}

	if stopEgressForwardingWatch != nil {
		stopEgressForwardingWatch()
		stopEgressForwardingWatch = nil
	}

	// Unpublished first, so a poll mid-teardown sees no instance rather than a dying one.
	setBoxInstance(nil, nil, nil)
	// Disconnect tunnel transports before removing their TUN routes.
	stopExtraSessions(true)
	box.CloseWithTimeout(cancel, time.Second*2, log.Println, true)

	stopExtraSessions(false)

	closeXray()
	// The Tun and its nftables rules went down with the box, so later test instances must not carry the exemption mark.
	autoRedirectMark.Store(0)

	return
}

func (s *server) CheckConfig(ctx context.Context, in *gen.LoadConfigReq) (out *gen.ErrorResp, _ error) {
	out = &gen.ErrorResp{}
	// boxmain.Check can panic on malformed configs; unrecovered it reaches main()'s os.Exit(0) and kills the core.
	defer func() {
		if r := recover(); r != nil {
			buf := make([]byte, 4096)
			n := runtime.Stack(buf, false)
			log.Printf("CheckConfig panic: %v\n%s", r, buf[:n])
			out.Error = To(fmt.Sprintf("CheckConfig panic: %v", r))
		}
	}()
	if in.GetNeedXray() {
		if err := xray.CheckXrayConfig(in.GetXrayConfig()); err != nil {
			out.Error = To(err.Error())
		}
		return
	}
	err := boxmain.Check([]byte(*in.CoreConfig))
	if err != nil {
		out.Error = To(err.Error())
	}
	return
}

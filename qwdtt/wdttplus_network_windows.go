package main

import (
	"errors"
	"net"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

type tarvisNetwork struct {
	v4, v6 uint32
	dns    net.IP
	metric uint64
}

func (n tarvisNetwork) args(args []string) ([]string, error) {
	if n.v4 == 0 || n.v4 > 0xffffff || n.v6 > 0xffffff || n.dns.To4() == nil || n.dns.IsLoopback() || n.dns.IsUnspecified() {
		return nil, errors.New("TARVIS: no active physical IPv4 default route with IPv4 DNS")
	}
	return append(args, "-underlay-v4", strconv.Itoa(int(n.v4)), "-underlay-v6", strconv.Itoa(int(n.v6)), "-underlay-dns", n.dns.String()), nil
}

// Use the physical default route even when Rawline TUN is already active.
func wdttPlusPlatformArgs(args []string) ([]string, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	size := uint32(15000)
	var adapters *windows.IpAdapterAddresses
	for {
		buf := make([]byte, size)
		adapters = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0, adapters, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && size > uint32(len(buf)) {
			continue
		}
		if err != nil {
			return nil, err
		}
		break
	}
	var best tarvisNetwork
	for _, route := range table.Rows() {
		if route.DestinationPrefix.PrefixLength != 0 || route.NextHop.Data[0] == 0 {
			continue
		}
		for a := adapters; a != nil; a = a.Next {
			if a.IfIndex != route.InterfaceIndex || a.OperStatus != windows.IfOperStatusUp || (a.IfType != windows.IF_TYPE_ETHERNET_CSMACD && a.IfType != windows.IF_TYPE_IEEE80211) {
				continue
			}
			info := windows.MibIfRow2{InterfaceIndex: a.IfIndex}
			if windows.GetIfEntry2Ex(0, &info) != nil || info.InterfaceAndOperStatusFlags&1 == 0 {
				continue
			}
			metric := uint64(route.Metric) + uint64(a.Ipv4Metric)
			if best.v4 != 0 && (metric > best.metric || (metric == best.metric && a.IfIndex >= best.v4)) {
				continue
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				ip := d.Address.IP().To4()
				if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
					best = tarvisNetwork{a.IfIndex, a.Ipv6IfIndex, ip, metric}
					break
				}
			}
		}
	}
	return best.args(args)
}

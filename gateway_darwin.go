package main

import (
	"fmt"
	"syscall"

	"golang.org/x/net/route"
)

func gateways() []string {
	raw, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return nil
	}
	var out []string
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok || len(m.Addrs) <= syscall.RTAX_GATEWAY || m.Flags&syscall.RTF_UP == 0 {
			continue
		}
		dst, ok := m.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !ok || dst.IP != [4]byte{} {
			continue
		}
		if gw, ok := m.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr); ok {
			out = append(out, fmt.Sprint(m.Index, gw.IP))
		}
	}
	return out
}

package main

// --in: whom the proxy serves (whose WebRTC checks are answered, and who may
// connect to pages' listeners). CIDRs and two keywords, comma-separated and
// mixed freely:
//   - lan: private, link-local, carrier-grade NAT and tailnet, loopback
//     (config.IsLocalAddress). The default.
//   - self: this host itself (isSelf).

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/server"
)

// rtcFrom is a parsed --in.
type rtcFrom struct {
	local, self bool
	cidrs       []netip.Prefix
}

// parseRTCFrom parses --in's comma-separated CIDRs and keywords.
func parseRTCFrom(text string) (rtcFrom, error) {
	var r rtcFrom
	items := splitList(text)
	if len(items) == 0 {
		return r, fmt.Errorf("%q: give self, lan or CIDRs", text)
	}
	for _, item := range items {
		switch item {
		case "lan":
			r.local = true
		case "self":
			r.self = true
		default:
			cidr, err := config.ParseCidr(item)
			if err != nil {
				return r, fmt.Errorf("`%s` isn't self, lan, or an address or CIDR like 192.0.2.0/24", item)
			}
			r.cidrs = append(r.cidrs, cidr.Prefix())
		}
	}
	return r, nil
}

// selfOnly: only this host itself may check in.
func (r rtcFrom) selfOnly() bool {
	return r.self && !r.local && len(r.cidrs) == 0
}

// allows reports whether checks from a are answered; isSelf decides self.
func (r rtcFrom) allows(a netip.Addr, isSelf func(netip.Addr) bool) bool {
	a = a.Unmap().WithZone("")
	if r.local && config.IsLocalAddress(a) || r.self && isSelf(a) {
		return true
	}
	for _, p := range r.cidrs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// label is STATUS's inbound: self, lan or custom.
func (r rtcFrom) label() string {
	switch {
	case r.selfOnly():
		return server.InboundSelf
	case r.local && !r.self && len(r.cidrs) == 0:
		return server.InboundLAN
	}
	return server.InboundCustom
}

func (r rtcFrom) String() string {
	var parts []string
	if r.self {
		parts = append(parts, "this host itself")
	}
	if r.local {
		parts = append(parts, "local addresses")
	}
	for _, p := range r.cidrs {
		parts = append(parts, p.String())
	}
	return strings.Join(parts, ", ")
}

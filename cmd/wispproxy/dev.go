package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/sideinstall/WISPProxy/config"
)

// devPorts are the ports the --dev preset allows on this host's private
// subnets: where iOS puts its pairing and tunnel listeners, and where a
// separate LAN pairing helper would listen.
const devPorts = "49152-65535"

// devPreset builds the --dev config: the sideinstall template (if built
// in, with the listener and mDNS rules pairing needs), this host's private
// IPv4 subnets on devPorts, and the Vite dev server's origins on localhost
// and on this host's own addresses.
func devPreset() (*config.Config, string, error) {
	var b strings.Builder
	b.WriteString("# wispproxy --dev\n")
	if _, ok := config.Lookup("sideinstall"); ok {
		b.WriteString("templates = [\"sideinstall\"]\n")
	}
	origins := []string{"http://localhost:5173", "http://127.0.0.1:5173", "http://[::1]:5173"}
	subnets := ownPrivateSubnets()
	for _, p := range subnets {
		origins = append(origins, fmt.Sprintf("http://%s:5173", p.Addr()))
	}
	b.WriteString("[access]\nallowed_origins = [")
	for i, o := range origins {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", o)
	}
	b.WriteString("]\n")
	seen := map[netip.Prefix]bool{}
	for _, p := range subnets {
		if seen[p.Masked()] {
			continue
		}
		seen[p.Masked()] = true
		fmt.Fprintf(&b, "[[allow.tailnet]]\ncidr = %q\nports = [%q]\n", p.Masked(), devPorts)
	}
	text := b.String()
	cfg, err := config.Parse(text)
	return cfg, text, err
}

// ownPrivateSubnets lists this host's private IPv4 addresses with their
// prefix lengths (not masked, so Addr() is the host's own address).
func ownPrivateSubnets() []netip.Prefix {
	var out []netip.Prefix
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || !addr.IsPrivate() {
				continue
			}
			ones, _ := ipnet.Mask.Size()
			out = append(out, netip.PrefixFrom(addr, ones))
		}
	}
	return out
}

// ownIPv4s lists this host's non-loopback IPv4 addresses.
func ownIPv4s() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				out = append(out, ipnet.IP.String())
			}
		}
	}
	return out
}

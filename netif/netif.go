// Package netif lists this host's network interfaces and decides which of
// them are its LAN: the rule the mDNS browse of PEERS, the socket
// extension's INTERFACES and `*`, and the WebRTC entry's link all use. It
// also lists the addresses the WebRTC entry binds a socket to each, and
// finds the default route's IPv4 address, which works where interfaces
// can't be listed.
package netif

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
)

// Interface is one of the host's up, non-loopback network interfaces.
type Interface struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	// LAN says it could be the LAN a phone is on (see List).
	LAN bool `json:"lan"`
	// Addrs are its addresses with their prefix lengths, without zones.
	Addrs []netip.Prefix `json:"addrs"`
	// Arrived marks the interface holding the local address a Wisp session
	// came in on (INTERFACES); set by the session, never by List.
	Arrived bool `json:"arrived,omitempty"`
}

// IPv4 lists the interface's IPv4 addresses that aren't link-local: the ones
// a host on its LAN could reach it at.
func (i Interface) IPv4() []netip.Addr {
	var out []netip.Addr
	for _, p := range i.Addrs {
		a := p.Addr().Unmap()
		if a.Is4() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !a.IsLoopback() {
			out = append(out, a)
		}
	}
	return out
}

// Has reports whether addr is one of the interface's addresses.
func (i Interface) Has(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	for _, p := range i.Addrs {
		if p.Addr() == addr {
			return true
		}
	}
	return false
}

func (i Interface) String() string {
	addrs := make([]string, 0, len(i.Addrs))
	for _, a := range i.IPv4() {
		addrs = append(addrs, a.String())
	}
	return i.Name + " (" + strings.Join(addrs, ", ") + ")"
}

// List lists the host's up, non-loopback interfaces. An interface is marked
// LAN when it could be the LAN a phone is on: up, multicast-capable, not
// loopback, not point-to-point, not a tunnel or a virtual bridge by its name
// (Tailscale, Docker, VPNs and the like), and with a private IPv4 address.
// These are the pairing helper's rules (sideinstall/PairingHelper src/net.rs),
// IPv4 only.
func List() ([]Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	windows := runtime.GOOS == "windows"
	out := []Interface{}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		var prefixes []netip.Prefix
		var ips []netip.Addr
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			ones, _ := ipnet.Mask.Size()
			prefixes = append(prefixes, netip.PrefixFrom(ip, ones))
			ips = append(ips, ip)
		}
		if prefixes == nil {
			prefixes = []netip.Prefix{}
		}
		out = append(out, Interface{
			Name:  ifi.Name,
			Index: ifi.Index,
			LAN:   isLAN(ifi.Name, ifi.Flags, ips, windows),
			Addrs: prefixes,
		})
	}
	return out, nil
}

// LAN lists the host's LAN interfaces (see List).
func LAN() ([]Interface, error) {
	all, err := List()
	if err != nil {
		return nil, err
	}
	return OnlyLAN(all), nil
}

// OnlyLAN keeps the interfaces marked LAN.
func OnlyLAN(list []Interface) []Interface {
	var out []Interface
	for _, i := range list {
		if i.LAN {
			out = append(out, i)
		}
	}
	return out
}

// isLAN applies List's LAN rule to one interface. Windows names interfaces
// differently ("Wi-Fi", "vEthernet (WSL)"), so it has its own list of
// virtual ones.
func isLAN(name string, flags net.Flags, addrs []netip.Addr, windows bool) bool {
	if flags&net.FlagUp == 0 || flags&net.FlagMulticast == 0 ||
		flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
		return false
	}
	if windows && windowsVirtual(name) || !windows && looksVirtual(name) {
		return false
	}
	for _, a := range addrs {
		a = a.Unmap()
		if a.Is4() && a.IsPrivate() {
			return true
		}
	}
	return false
}

// looksVirtual reports interface names that aren't a phone's LAN on Linux
// and macOS.
func looksVirtual(name string) bool {
	notLAN := []string{
		"lo", "utun", "tun", "tap", "tailscale", "wg", "zt", "docker", "br-",
		"veth", "virbr", "awdl", "llw", "anpi", "bridge", "gif", "stf", "ipsec", "ppp",
	}
	lower := strings.ToLower(name)
	for _, p := range notLAN {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// windowsVirtual reports the host side of Hyper-V and WSL (vEthernet),
// VirtualBox, VMware, VPNs and the like by their Windows names. Not
// "Hyper-V" alone: a Windows VM's own adapter is its LAN.
func windowsVirtual(name string) bool {
	marks := []string{
		"vethernet", "virtual", "vmware", "tailscale", "wireguard", "zerotier", "wintun",
		"tap-windows", "openvpn", "bluetooth", "loopback", "teredo", "isatap",
	}
	lower := strings.ToLower(name)
	for _, m := range marks {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// DefaultRouteIPv4 is the IPv4 address this host sends from by default:
// the local address of a UDP socket "connected" to 192.0.2.1:9, which
// sends nothing. It works where listing interfaces doesn't (iSH). An error
// when there is no route, or only a loopback one.
func DefaultRouteIPv4() (netip.Addr, error) {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	ua, _ := c.LocalAddr().(*net.UDPAddr)
	if ua == nil {
		return netip.Addr{}, errors.New("no default route")
	}
	a := ua.AddrPort().Addr().Unmap()
	if !a.Is4() || a.IsUnspecified() || a.IsLoopback() {
		return netip.Addr{}, errors.New("no default route")
	}
	return a, nil
}

// Addrs lists every address of the host's up interfaces, loopback
// included: the addresses the WebRTC entry binds a socket each to, so it
// answers a page from the address the page used. Link-local IPv6 addresses
// carry their interface's name as the zone, which a socket needs to bind
// them.
func Addrs() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsUnspecified() || ip.IsMulticast() {
				continue
			}
			if ip.Is6() && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
				ip = ip.WithZone(ifi.Name)
			}
			out = append(out, ip)
		}
	}
	return out, nil
}

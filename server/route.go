package server

import "net/netip"

// Path is how the relay dials a destination.
type Path int

const (
	// PathLocal dials from the host itself: the local exit.
	PathLocal Path = iota
	// PathTailnet dials through the relay's own tailnet node, to a
	// destination the tailnet owns.
	PathTailnet
	// PathExitNode dials through the relay's own tailnet node, which sends
	// the connection out of a Tailscale exit node (--exit-node).
	PathExitNode
)

func (p Path) String() string {
	switch p {
	case PathTailnet:
		return "tailnet"
	case PathExitNode:
		return "exit node"
	}
	return "local"
}

// tailnetRanges are Tailscale's own addresses.
var tailnetRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// routing decides how destinations are dialed. It has three independent
// inputs: whether the relay is a tailnet node, the subnet routes other
// tailnet nodes advertise, and the exit.
type routing struct {
	// tailnet: the relay is a tailnet node of its own (--tailnet).
	tailnet bool
	// subnets are the subnet routes other tailnet nodes advertise. Default
	// routes (0.0.0.0/0, ::/0) never count: those are exit nodes.
	subnets []netip.Prefix
	// exitNode: the exit is a Tailscale exit node (--exit-node), not the
	// host itself. Only with tailnet.
	exitNode bool
}

// owns reports whether the tailnet owns addr: a tailnet address, or an
// address in a subnet route another node advertises.
func (r routing) owns(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range tailnetRanges {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range r.subnets {
		if p.Bits() > 0 && p.Contains(addr) {
			return true
		}
	}
	return false
}

// path decides how addr is dialed. byName says addr is a host name's
// resolved address (an allow.internet destination): those always go to the
// exit. Without a tailnet node everything is dialed from the host; with one,
// what the tailnet owns goes through the node and the rest to the exit.
func (r routing) path(addr netip.Addr, byName bool) Path {
	switch {
	case !r.tailnet:
		return PathLocal
	case !byName && r.owns(addr):
		return PathTailnet
	case r.exitNode:
		return PathExitNode
	}
	return PathLocal
}

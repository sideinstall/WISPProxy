package rtc

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
)

// Sockets are the UDP sockets a Server answers on: one per local address,
// all on one port. A socket bound to one address answers from that
// address, whichever interface the system would pick for the page, and a
// page's session knows which address it reached (Channel.LocalAddr).
type Sockets struct {
	srv *Server
	// wrap, in tests, sits between each socket and the network (a host
	// firewall).
	wrap func(net.PacketConn) net.PacketConn

	mu     sync.Mutex
	port   int
	socks  map[netip.Addr]net.PacketConn
	closed bool
}

// BindError is an address Sockets.Update couldn't bind.
type BindError struct {
	Addr netip.Addr
	Port int
	Err  error
}

func (e *BindError) Error() string {
	return fmt.Sprintf("udp %s: %v", netip.AddrPortFrom(e.Addr, uint16(e.Port)), e.Err)
}

func (e *BindError) Unwrap() error { return e.Err }

// Sockets makes an empty set of sockets on port; 0 lets the system pick
// the port for the first socket, and the rest take the same one. Update
// binds them.
func (s *Server) Sockets(port int) *Sockets {
	return &Sockets{srv: s, port: port, socks: map[netip.Addr]net.PacketConn{}}
}

// Update binds a socket to each address in addrs that has none yet and
// serves it, and closes the sockets of addresses no longer in addrs (pages
// on them stop hearing back and are dropped once silent). It returns the
// addresses it couldn't bind; their sockets are tried again on the next
// Update.
func (ss *Sockets) Update(addrs []netip.Addr) []*BindError {
	want := map[netip.Addr]bool{}
	for _, a := range addrs {
		want[a.Unmap()] = true
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.closed {
		return nil
	}
	for a, pc := range ss.socks {
		if !want[a] {
			delete(ss.socks, a)
			pc.Close()
			ss.srv.vlogf("WebRTC: %s is gone; closed its socket", a)
		}
	}
	var failed []*BindError
	// In a stable order, so with port 0 the same address picks the port.
	for _, a := range sortedAddrs(want) {
		if ss.socks[a] != nil {
			continue
		}
		// udp4 and udp6, so 0.0.0.0 and :: (where the host's addresses
		// can't be listed) share the port.
		network := "udp4"
		if a.Is6() {
			network = "udp6"
		}
		conn, err := net.ListenUDP(network, &net.UDPAddr{IP: a.AsSlice(), Port: ss.port, Zone: a.Zone()})
		if err != nil {
			failed = append(failed, &BindError{Addr: a, Port: ss.port, Err: err})
			continue
		}
		// A page's DTLS and SCTP come through its address's socket.
		_ = conn.SetReadBuffer(4 << 20)
		_ = conn.SetWriteBuffer(4 << 20)
		if ss.port == 0 {
			ss.port = conn.LocalAddr().(*net.UDPAddr).Port
		}
		var pc net.PacketConn = conn
		if ss.wrap != nil {
			pc = ss.wrap(conn)
		}
		ss.socks[a] = pc
		go ss.serve(a, pc)
	}
	return failed
}

// serve runs the server on one socket. A socket that fails is closed and
// forgotten, so the next Update binds it again.
func (ss *Sockets) serve(a netip.Addr, pc net.PacketConn) {
	err := ss.srv.Serve(pc)
	if err == nil {
		return // closed
	}
	ss.mu.Lock()
	if ss.socks[a] == pc {
		delete(ss.socks, a)
	}
	ss.mu.Unlock()
	pc.Close()
	ss.srv.logf("WebRTC: udp %s: %v", pc.LocalAddr(), err)
}

func sortedAddrs(set map[netip.Addr]bool) []netip.Addr {
	out := make([]netip.Addr, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// Port is the port every socket is bound to: the one Sockets was made
// with, or the one the system picked for the first socket. 0 before any
// socket was bound.
func (ss *Sockets) Port() int {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.port
}

// Addrs lists the addresses that have a socket, sorted.
func (ss *Sockets) Addrs() []netip.Addr {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	set := make(map[netip.Addr]bool, len(ss.socks))
	for a := range ss.socks {
		set[a] = true
	}
	return sortedAddrs(set)
}

// Has reports whether a has a socket.
func (ss *Sockets) Has(a netip.Addr) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.socks[a.Unmap()] != nil
}

// Close closes every socket; Update does nothing afterwards.
func (ss *Sockets) Close() {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.closed = true
	for a, pc := range ss.socks {
		pc.Close()
		delete(ss.socks, a)
	}
}

// AddrInUse reports whether a bind failed because another socket has the
// port.
func AddrInUse(err error) bool { return errors.Is(err, errAddrInUse) }

package server

// The socket extension (docs/sockets.md): TCP listeners whose connections
// become streams, unconnected UDP sockets with multicast options, and the
// host's interface list. What a page may bind, who may connect in, and
// where datagrams may go are the config's allow.listen and allow.udp rules.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/netif"
	"github.com/sideinstall/WISPProxy/wisp"
)

// Multicast is the multicast side of one UDP socket of one address family:
// what SOCKOPT and multicast datagrams act on. SocketHooks.Multicast
// replaces it in tests, so they send no real multicast.
type Multicast interface {
	// SetInterface picks the interface multicast datagrams go out of.
	SetInterface(ifi netif.Interface) error
	// SetTTL sets the multicast TTL (IPv4) or hop limit (IPv6).
	SetTTL(ttl int) error
	SetLoopback(on bool) error
	JoinGroup(ifi netif.Interface, group netip.Addr) error
	// WriteTo sends one multicast datagram, out of ifi if it isn't nil,
	// otherwise out of the interface the socket has.
	WriteTo(b []byte, dst netip.AddrPort, ifi *netif.Interface) error
}

// SocketHooks replace the parts of the socket extension (and of STATUS's
// session) that touch the host's interfaces and multicast, for tests. The
// zero value uses the host's own.
type SocketHooks struct {
	// Interfaces lists the host's up, non-loopback interfaces, LAN ones
	// marked (INTERFACES, BOUND, and "*" in SOCKOPT). Nil: netif.List.
	Interfaces func() ([]netif.Interface, error)
	// Multicast wraps a UDP socket (an IPv6 one if v6). Nil: the socket's
	// own options.
	Multicast func(conn *net.UDPConn, v6 bool) Multicast
	// DefaultRoute is the host's default-route IPv4 address, STATUS's
	// relay_ip for a session that came in on an unspecified or loopback
	// address. Nil: netif.DefaultRouteIPv4.
	DefaultRoute func() (netip.Addr, error)
}

func (s *Server) interfaces() ([]netif.Interface, error) {
	if s.opts.Sockets.Interfaces != nil {
		return s.opts.Sockets.Interfaces()
	}
	return netif.List()
}

func (s *Server) defaultRoute() (netip.Addr, error) {
	if s.opts.Sockets.DefaultRoute != nil {
		return s.opts.Sockets.DefaultRoute()
	}
	return netif.DefaultRouteIPv4()
}

func (s *Server) multicast(conn *net.UDPConn, v6 bool) Multicast {
	if s.opts.Sockets.Multicast != nil {
		return s.opts.Sockets.Multicast(conn, v6)
	}
	return newHostMulticast(conn, v6)
}

// errRefused ends a stream whose refusal was already logged.
var errRefused = errors.New("refused")

// refuse logs why a socket extension stream is refused or closed, and
// returns the reason for the stream's CLOSE.
func (st *stream) refuse(reason byte, format string, args ...any) (byte, error) {
	if !st.clientClosed.Load() {
		what := "refused"
		if reason == wisp.ReasonBlocked {
			what = "blocked"
		}
		st.sess.srv.logf("%s %s (stream %d) from %s: %s", what, st.target, st.id, st.sess.remote, fmt.Sprintf(format, args...))
	}
	return reason, errRefused
}

// handleInterfaces answers an INTERFACES request with the host's
// interfaces as JSON, the one holding the address the session came in on
// marked "arrived". A host that can't list them (iSH) answers [], and the
// failure is logged once.
func (s *session) handleInterfaces(p wisp.Packet) {
	if !s.sockets || p.Stream != 0 {
		return
	}
	go func() {
		list, err := s.srv.interfaces()
		if err != nil {
			if !s.srv.interfacesFailed.Swap(true) {
				s.srv.logf("INTERFACES: can't list this host's interfaces, so the answer is []: %v", err)
			}
			list = nil
		}
		list = markArrived(list, s.conn.Local())
		b, err := json.Marshal(list)
		if err != nil {
			b = []byte("[]")
		}
		_ = s.write(wisp.MarshalInterfaces(b))
	}()
}

// markArrived copies list with the first interface holding local marked
// Arrived: the one the session came in through. None when local is
// unknown, unspecified, or on no listed interface (a tailnet node's own
// network stack, a reverse proxy on loopback).
func markArrived(list []netif.Interface, local netip.Addr) []netif.Interface {
	out := make([]netif.Interface, len(list))
	copy(out, list)
	if !local.IsValid() || local.IsUnspecified() {
		return out
	}
	for i := range out {
		if out[i].Has(local) {
			out[i].Arrived = true
			break
		}
	}
	return out
}

// bindPlan is what a listener or socket binds: the address, and per address
// family the allow.listen rules that let it.
type bindPlan struct {
	// addr is the address to bind; invalid for the unspecified address.
	addr netip.Addr
	// rules[0] for IPv4, rules[1] for IPv6; nil: that family isn't bound.
	rules [2][]config.ListenRule
}

func family(a netip.Addr) int {
	if a.Unmap().Is4() {
		return 0
	}
	return 1
}

// lets reports whether one of the rules lets remote in.
func lets(rules []config.ListenRule, remote netip.Addr) bool {
	for _, r := range rules {
		if r.Lets(remote) {
			return true
		}
	}
	return false
}

// parseIP parses an address as a page writes it: IPv6 maybe in brackets or
// with a zone, IPv4-mapped IPv6 taken as IPv4.
func parseIP(text string) (netip.Addr, bool) {
	if len(text) > 2 && text[0] == '[' && text[len(text)-1] == ']' {
		text = text[1 : len(text)-1]
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, false
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	return a, true
}

// planBind applies the allow.listen rules to a CONNECT's host and port.
// "" is the unspecified address of both families: each one the rules cover
// is bound.
func (s *Server) planBind(proto, host string, port uint16) (bindPlan, byte, string) {
	var plan bindPlan
	if host == "" {
		plan.rules[0] = s.cfg.ListenRules(proto, netip.IPv4Unspecified(), port)
		plan.rules[1] = s.cfg.ListenRules(proto, netip.IPv6Unspecified(), port)
		if plan.rules[0] == nil && plan.rules[1] == nil {
			return plan, wisp.ReasonBlocked, fmt.Sprintf("no allow.listen rule covers %s on 0.0.0.0/0 or ::/0, port %d", proto, port)
		}
		return plan, 0, ""
	}
	addr, ok := parseIP(host)
	if !ok {
		return plan, wisp.ReasonInvalid, fmt.Sprintf("%q isn't an IP address", host)
	}
	fam := family(addr)
	plan.rules[fam] = s.cfg.ListenRules(proto, addr, port)
	if plan.rules[fam] == nil {
		return plan, wisp.ReasonBlocked, fmt.Sprintf("no allow.listen rule covers %s on %s, port %d", proto, addr, port)
	}
	if !addr.IsUnspecified() {
		plan.addr = addr
	}
	return plan, 0, ""
}

// boundAddrs lists where a listener or socket can be reached: its address,
// or for the unspecified address every address of the host's interfaces in
// the families bound.
func (s *Server) boundAddrs(plan bindPlan, bound [2]bool) []string {
	if plan.addr.IsValid() {
		return []string{plan.addr.String()}
	}
	list, err := s.interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifc := range list {
		for _, p := range ifc.Addrs {
			if a := p.Addr(); a.IsValid() && !a.IsLoopback() && bound[family(a)] {
				out = append(out, a.String())
			}
		}
	}
	return out
}

// addrPort turns a socket address into a netip.AddrPort, IPv4-mapped IPv6
// as IPv4.
func addrPort(a net.Addr) netip.AddrPort {
	var ap netip.AddrPort
	switch a := a.(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case *net.UDPAddr:
		ap = a.AddrPort()
	default:
		ap, _ = netip.ParseAddrPort(a.String())
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// --- TCP listeners -----------------------------------------------------------

// openListener binds a TCP listener, sends BOUND, then accepts connections
// until the stream ends.
func (st *stream) openListener(c wisp.Connect) {
	srv := st.sess.srv
	plan, reason, detail := srv.planBind(config.ProtoTCP, c.Host, c.Port)
	if reason != 0 {
		reason, _ = st.refuse(reason, "%s", detail)
		st.end(reason, true)
		return
	}
	network, address := "tcp", fmt.Sprintf(":%d", c.Port)
	switch {
	case plan.addr.IsValid():
		network = []string{"tcp4", "tcp6"}[family(plan.addr)]
		address = netip.AddrPortFrom(plan.addr, c.Port).String()
	case plan.rules[1] == nil:
		network, address = "tcp4", fmt.Sprintf("0.0.0.0:%d", c.Port)
	case plan.rules[0] == nil:
		network, address = "tcp6", fmt.Sprintf("[::]:%d", c.Port)
	}
	ln, err := net.Listen(network, address)
	if err != nil {
		reason, _ = st.refuse(wisp.ReasonNetworkError, "%v", err)
		st.end(reason, true)
		return
	}
	ln = WrapListener(ln, srv.logf) // iSH: no accept4
	st.mu.Lock()
	select {
	case <-st.done:
		st.mu.Unlock()
		ln.Close()
		return
	default:
	}
	st.ln = ln
	st.mu.Unlock()

	port := uint16(addrPort(ln.Addr()).Port())
	addrs := srv.boundAddrs(plan, [2]bool{plan.rules[0] != nil, plan.rules[1] != nil})
	srv.vlogf("stream %d %s: listening on %s", st.id, st.target, ln.Addr())
	if st.sess.write(wisp.MarshalBound(st.id, port, addrs)) != nil {
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if st.isDone() || st.clientClosed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			st.refuse(wisp.ReasonNetworkError, "accept: %v", err)
			st.end(wisp.ReasonNetworkError, true)
			return
		}
		st.sess.accept(st, conn, plan)
	}
}

// accept makes a connection a listener accepted into a new stream with a
// server-picked ID, announced with ACCEPT on the listener's stream, or
// closes it if the listener's rules don't let its address in.
func (s *session) accept(ln *stream, conn net.Conn, plan bindPlan) {
	remote := addrPort(conn.RemoteAddr())
	if !lets(plan.rules[family(remote.Addr())], remote.Addr()) {
		s.srv.logf("refused connection from %s to %s (stream %d) of %s: the allow.listen rule's `from` doesn't cover it",
			remote, ln.target, ln.id, s.remote)
		conn.Close()
		return
	}
	if from := s.srv.opts.ListenFrom; from != nil && !from(remote.Addr().Unmap()) {
		s.srv.logf("refused connection from %s to %s (stream %d) of %s: this relay doesn't serve that address (--in)",
			remote, ln.target, ln.id, s.remote)
		conn.Close()
		return
	}
	s.mu.Lock()
	if s.ctx.Err() != nil || ln.isDone() || ln.clientClosed.Load() {
		s.mu.Unlock()
		conn.Close()
		return
	}
	if limit := s.srv.cfg.Limits.MaxStreams; limit > 0 && len(s.streams) >= int(limit) {
		s.mu.Unlock()
		s.srv.logf("throttled connection from %s to %s (stream %d) of %s: %d streams open (max_streams)",
			remote, ln.target, ln.id, s.remote, limit)
		conn.Close()
		return
	}
	id := s.serverID()
	st := newStream(s, id, fmt.Sprintf("tcp from %s (listener %d)", remote, ln.id), kindTCP)
	st.conn = conn
	s.streams[id] = st
	s.opened++
	s.mu.Unlock()
	s.srv.streams.Add(1)
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	s.srv.vlogf("stream %d %s: accepted", st.id, st.target)
	accept := wisp.Accept{Stream: id, Port: remote.Port(), Addr: remote.Addr().String()}
	if s.write(wisp.MarshalAccept(ln.id, accept)) != nil {
		return
	}
	// The new stream starts like one the client opened: a CONTINUE with
	// its buffer.
	if s.write(wisp.MarshalContinue(id, st.credit())) != nil {
		return
	}
	go st.pump(conn)
}

// serverID picks an unused stream ID with ServerStreamBit set. s.mu held.
func (s *session) serverID() uint32 {
	for {
		id := s.nextServer
		s.nextServer++
		if s.nextServer == 0 {
			s.nextServer = wisp.ServerStreamBit
		}
		if _, used := s.streams[id]; !used {
			return id
		}
	}
}

// --- UDP sockets -------------------------------------------------------------

// udpSocket is a UDP socket stream's sockets: one per address family bound.
type udpSocket struct {
	st    *stream
	conns [2]*net.UDPConn // [0] IPv4, [1] IPv6; nil if not bound
	rules [2][]config.ListenRule
	mc    [2]Multicast

	// fanOut: multicast interface "*", each multicast datagram goes out of
	// every LAN interface. Writer only.
	fanOut bool

	mu      sync.Mutex
	dropped map[netip.Addr]bool // sources whose dropped datagrams were logged
}

// maxDroppedLogged caps the sources a socket remembers having logged.
const maxDroppedLogged = 64

// openSocket binds a UDP socket, sends BOUND and the CONTINUE for its
// buffer, then carries datagrams both ways.
func (st *stream) openSocket(c wisp.Connect) {
	srv := st.sess.srv
	plan, reason, detail := srv.planBind(config.ProtoUDP, c.Host, c.Port)
	if reason != 0 {
		reason, _ = st.refuse(reason, "%s", detail)
		st.end(reason, true)
		return
	}
	sock, err := bindUDP(plan, c.Port)
	if err != nil {
		reason, _ = st.refuse(wisp.ReasonNetworkError, "%v", err)
		st.end(reason, true)
		return
	}
	sock.st = st
	sock.rules = plan.rules
	for i, conn := range sock.conns {
		if conn != nil {
			sock.mc[i] = srv.multicast(conn, i == 1)
		}
	}
	st.mu.Lock()
	select {
	case <-st.done:
		st.mu.Unlock()
		sock.close()
		return
	default:
	}
	st.sock = sock
	st.mu.Unlock()

	bound := [2]bool{sock.conns[0] != nil, sock.conns[1] != nil}
	var port uint16
	for _, conn := range sock.conns {
		if conn != nil {
			port = addrPort(conn.LocalAddr()).Port()
		}
	}
	srv.vlogf("stream %d %s: bound port %d (IPv4 %v, IPv6 %v)", st.id, st.target, port, bound[0], bound[1])
	if st.sess.write(wisp.MarshalBound(st.id, port, srv.boundAddrs(plan, bound))) != nil {
		return
	}
	if st.sess.write(wisp.MarshalContinue(st.id, st.credit())) != nil {
		return
	}
	for i, conn := range sock.conns {
		if conn != nil {
			go sock.readLoop(i)
		}
	}
	st.pumpToDestination(sock.deliver)
}

// bindUDP binds the plan's sockets. For both families' unspecified address
// it binds IPv4 and IPv6 on the same port; port 0 then picks one free in
// both. A host without IPv6 gets the IPv4 socket alone.
func bindUDP(plan bindPlan, port uint16) (*udpSocket, error) {
	sock := &udpSocket{dropped: map[netip.Addr]bool{}}
	if plan.addr.IsValid() {
		fam := family(plan.addr)
		conn, err := net.ListenUDP([]string{"udp4", "udp6"}[fam], net.UDPAddrFromAddrPort(netip.AddrPortFrom(plan.addr, port)))
		if err != nil {
			return nil, err
		}
		sock.conns[fam] = conn
		return sock, nil
	}
	v4 := &net.UDPAddr{IP: net.IPv4zero, Port: int(port)}
	v6 := &net.UDPAddr{IP: net.IPv6unspecified, Port: int(port)}
	switch {
	case plan.rules[1] == nil:
		conn, err := net.ListenUDP("udp4", v4)
		sock.conns[0] = conn
		return sock, err
	case plan.rules[0] == nil:
		conn, err := net.ListenUDP("udp6", v6)
		sock.conns[1] = conn
		return sock, err
	}
	for attempt := 0; ; attempt++ {
		c4, err := net.ListenUDP("udp4", v4)
		if err != nil {
			return nil, err
		}
		v6.Port = addrPortInt(c4.LocalAddr())
		c6, err := net.ListenUDP("udp6", v6)
		switch {
		case err == nil:
			sock.conns = [2]*net.UDPConn{c4, c6}
			return sock, nil
		case errors.Is(err, syscall.EADDRINUSE):
			c4.Close()
			if port != 0 || attempt == 4 {
				return nil, err
			}
			// The system's IPv4 pick is taken for IPv6: pick again.
		default:
			// No IPv6 on this host.
			sock.conns[0] = c4
			return sock, nil
		}
	}
}

func addrPortInt(a net.Addr) int { return int(addrPort(a).Port()) }

func (u *udpSocket) close() {
	for _, conn := range u.conns {
		if conn != nil {
			conn.Close()
		}
	}
}

// readLoop sends the datagrams one socket receives to the client, with
// their source, dropping those from sources the rules don't let in.
func (u *udpSocket) readLoop(fam int) {
	st := u.st
	conn := u.conns[fam]
	buf := make([]byte, 65536)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if st.isDone() || st.clientClosed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			// An ICMP error for an earlier datagram, on some systems.
			if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
				continue
			}
			st.refuse(wisp.ReasonNetworkError, "read: %v", err)
			st.end(wisp.ReasonNetworkError, true)
			return
		}
		from := src.Addr().Unmap()
		if !lets(u.rules[fam], from) || (u.st.sess.srv.opts.ListenFrom != nil && !u.st.sess.srv.opts.ListenFrom(from)) {
			u.logDropped(from)
			continue
		}
		if st.isDone() || st.clientClosed.Load() {
			return
		}
		msg := wisp.MarshalDatagram(st.id, wisp.Datagram{Port: src.Port(), Addr: from.String(), Data: buf[:n]})
		if st.sess.write(msg) != nil {
			return
		}
	}
}

// logDropped logs the first datagram dropped from each source.
func (u *udpSocket) logDropped(from netip.Addr) {
	u.mu.Lock()
	seen := u.dropped[from]
	if !seen && len(u.dropped) < maxDroppedLogged {
		u.dropped[from] = true
	}
	u.mu.Unlock()
	if !seen {
		st := u.st
		st.sess.srv.logf("dropped datagrams from %s to %s (stream %d) of %s: the allow.listen rule's `from` doesn't cover it",
			from, st.target, st.id, st.sess.remote)
	}
}

// deliver handles one packet from the client, in order: a datagram to
// send, or a SOCKOPT.
func (u *udpSocket) deliver(in inbound) (byte, error) {
	st := u.st
	srv := st.sess.srv
	if in.opt {
		return u.sockopt(in.b)
	}
	d, err := wisp.ParseDatagram(in.b)
	if err != nil {
		return st.refuse(wisp.ReasonInvalid, "malformed datagram: %v", err)
	}
	addr, ok := parseIP(d.Addr)
	if !ok || d.Port == 0 {
		return st.refuse(wisp.ReasonInvalid, "datagram to %q port %d: not an IP address and port", d.Addr, d.Port)
	}
	dst := netip.AddrPortFrom(addr, d.Port)
	if !srv.cfg.UDPAllowed(addr, d.Port) {
		return st.refuse(wisp.ReasonBlocked, "datagram to %s: no allow.udp rule covers this address and port", dst)
	}
	fam := family(addr)
	conn := u.conns[fam]
	if conn == nil {
		srv.vlogf("stream %d %s: datagram to %s dropped: no %s socket", st.id, st.target, dst, []string{"IPv4", "IPv6"}[fam])
		return 0, nil
	}
	switch {
	case addr.IsMulticast() && u.fanOut:
		lans := netif.OnlyLAN(u.interfaces())
		if len(lans) == 0 {
			srv.vlogf("stream %d %s: datagram to %s dropped: no LAN interface", st.id, st.target, dst)
		}
		for _, lan := range lans {
			if err := u.mc[fam].WriteTo(d.Data, dst, &lan); err != nil {
				srv.vlogf("stream %d %s: send to %s on %s: %v", st.id, st.target, dst, lan.Name, err)
			}
		}
	case addr.IsMulticast():
		if err := u.mc[fam].WriteTo(d.Data, dst, nil); err != nil {
			srv.vlogf("stream %d %s: send to %s: %v", st.id, st.target, dst, err)
		}
	default:
		if _, err := conn.WriteToUDPAddrPort(d.Data, dst); err != nil {
			srv.vlogf("stream %d %s: send to %s: %v", st.id, st.target, dst, err)
		}
	}
	return 0, nil
}

func (u *udpSocket) interfaces() []netif.Interface {
	list, err := u.st.sess.srv.interfaces()
	if err != nil {
		u.st.sess.srv.vlogf("listing interfaces: %v", err)
	}
	return list
}

// findInterface finds an interface by name, or by one of its IPv4
// addresses.
func (u *udpSocket) findInterface(v string) (netif.Interface, bool) {
	list := u.interfaces()
	for _, ifc := range list {
		if ifc.Name == v {
			return ifc, true
		}
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Unmap().Is4() {
		for _, ifc := range list {
			if ifc.Has(a) {
				return ifc, true
			}
		}
	}
	return netif.Interface{}, false
}

// sockopt applies one SOCKOPT to the socket's families.
func (u *udpSocket) sockopt(b []byte) (byte, error) {
	st := u.st
	o, err := wisp.ParseSockopt(b)
	if err != nil {
		return st.refuse(wisp.ReasonInvalid, "SOCKOPT: %v", err)
	}
	value := string(o.Value)
	failed := func(what string, err error) (byte, error) {
		return st.refuse(wisp.ReasonNetworkError, "SOCKOPT %s: %v", what, err)
	}
	switch o.Option {
	case wisp.OptMulticastInterface:
		if value == "*" {
			u.fanOut = true
			return 0, nil
		}
		ifc, ok := u.findInterface(value)
		if !ok {
			return st.refuse(wisp.ReasonInvalid, "SOCKOPT multicast interface: no interface %q", value)
		}
		u.fanOut = false
		for fam, mc := range u.mc {
			if mc == nil || fam == 0 && len(ifc.IPv4()) == 0 {
				continue
			}
			if err := mc.SetInterface(ifc); err != nil {
				return failed("multicast interface "+ifc.Name, err)
			}
		}
	case wisp.OptMulticastTTL:
		if len(o.Value) != 1 {
			return st.refuse(wisp.ReasonInvalid, "SOCKOPT multicast TTL: want one byte, got %d", len(o.Value))
		}
		for _, mc := range u.mc {
			if mc != nil {
				if err := mc.SetTTL(int(o.Value[0])); err != nil {
					return failed("multicast TTL", err)
				}
			}
		}
	case wisp.OptJoinGroup:
		groupText, ifName, named := strings.Cut(value, "%")
		group, ok := parseIP(groupText)
		if !ok || !group.IsMulticast() {
			return st.refuse(wisp.ReasonInvalid, "SOCKOPT join group: %q isn't a multicast address", groupText)
		}
		if !st.sess.srv.cfg.UDPGroupAllowed(group) {
			return st.refuse(wisp.ReasonBlocked, "SOCKOPT join group %s: no allow.udp rule covers it", group)
		}
		fam := family(group)
		if u.mc[fam] == nil {
			return st.refuse(wisp.ReasonInvalid, "SOCKOPT join group %s: the socket isn't bound for %s", group, []string{"IPv4", "IPv6"}[fam])
		}
		var targets []netif.Interface
		if !named || ifName == "*" || ifName == "" {
			targets = netif.OnlyLAN(u.interfaces())
			if len(targets) == 0 {
				return failed("join group "+group.String(), errors.New("no LAN interface"))
			}
		} else {
			ifc, ok := u.findInterface(ifName)
			if !ok {
				return st.refuse(wisp.ReasonInvalid, "SOCKOPT join group: no interface %q", ifName)
			}
			targets = []netif.Interface{ifc}
		}
		joined := 0
		var lastErr error
		for _, ifc := range targets {
			if err := u.mc[fam].JoinGroup(ifc, group); err != nil {
				lastErr = err
				st.sess.srv.vlogf("stream %d %s: join %s on %s: %v", st.id, st.target, group, ifc.Name, err)
				continue
			}
			joined++
		}
		if joined == 0 {
			return failed("join group "+group.String(), lastErr)
		}
	case wisp.OptMulticastLoopback:
		if len(o.Value) != 1 || o.Value[0] > 1 {
			return st.refuse(wisp.ReasonInvalid, "SOCKOPT multicast loopback: want one byte, 0 or 1")
		}
		for _, mc := range u.mc {
			if mc != nil {
				if err := mc.SetLoopback(o.Value[0] == 1); err != nil {
					return failed("multicast loopback", err)
				}
			}
		}
	default:
		return st.refuse(wisp.ReasonInvalid, "unknown SOCKOPT option 0x%02x", o.Option)
	}
	return 0, nil
}

// hostMulticast is Multicast on a real socket.
type hostMulticast struct {
	conn *net.UDPConn
	p4   *ipv4.PacketConn
	p6   *ipv6.PacketConn
}

func newHostMulticast(conn *net.UDPConn, v6 bool) Multicast {
	m := &hostMulticast{conn: conn}
	if v6 {
		m.p6 = ipv6.NewPacketConn(conn)
	} else {
		m.p4 = ipv4.NewPacketConn(conn)
	}
	return m
}

func (m *hostMulticast) SetInterface(ifc netif.Interface) error {
	ifi, err := net.InterfaceByIndex(ifc.Index)
	if err != nil {
		return err
	}
	if m.p6 != nil {
		return m.p6.SetMulticastInterface(ifi)
	}
	return m.p4.SetMulticastInterface(ifi)
}

func (m *hostMulticast) SetTTL(ttl int) error {
	if m.p6 != nil {
		return m.p6.SetMulticastHopLimit(ttl)
	}
	return m.p4.SetMulticastTTL(ttl)
}

func (m *hostMulticast) SetLoopback(on bool) error {
	if m.p6 != nil {
		return m.p6.SetMulticastLoopback(on)
	}
	return m.p4.SetMulticastLoopback(on)
}

func (m *hostMulticast) JoinGroup(ifc netif.Interface, group netip.Addr) error {
	ifi, err := net.InterfaceByIndex(ifc.Index)
	if err != nil {
		return err
	}
	addr := &net.UDPAddr{IP: group.AsSlice()}
	if m.p6 != nil {
		return m.p6.JoinGroup(ifi, addr)
	}
	return m.p4.JoinGroup(ifi, addr)
}

func (m *hostMulticast) WriteTo(b []byte, dst netip.AddrPort, ifc *netif.Interface) error {
	if ifc != nil {
		if err := m.SetInterface(*ifc); err != nil {
			return err
		}
	}
	_, err := m.conn.WriteToUDPAddrPort(b, dst)
	return err
}

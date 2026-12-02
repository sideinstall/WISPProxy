// Package rtc is the WebRTC entry (--rtc): Wisp sessions over WebRTC data
// channels, so a page served over https can reach a proxy on its LAN that
// has no certificate the browser trusts. The DTLS certificate's fingerprint
// travels in a link instead of through a CA.
//
// The proxy is an ICE-lite peer, as the pairing helper is
// (sideinstall/PairingHelper src/rtc): the page builds the proxy's offer
// from the link (address, port, ICE ufrag and password, fingerprint),
// answers it and checks in. The answer never comes back and isn't needed:
// an ICE-lite peer only answers checks, which are signed with its password;
// DTLS runs with the proxy as the server; the data channel is pre-negotiated
// (id 0). A Server reads any number of UDP sockets (Serve), usually one per
// local address (Sockets), and tells pages apart by address (RFC 7983 for
// STUN and DTLS) and by the page's ufrag.
//
// When the proxy's host lets nothing in, the page shows its answer after
// all, as a line to paste (ParseAnswer): the proxy then knocks first
// (Sockets.Knock), and checks the page's certificate against it.
//
// DTLS, SCTP and the data channel are pion's (github.com/pion).
package rtc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/datachannel"
	"github.com/pion/dtls/v3"
	"github.com/pion/logging"
	"github.com/pion/sctp"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/deadline"

	"github.com/sideinstall/WISPProxy/config"
)

const (
	// maxPeers caps the pages connected or connecting at once.
	maxPeers = 32
	// openTimeout is how long a page that checked in has to open its
	// channel.
	openTimeout = 30 * time.Second
	// silenceTimeout ends a page that stopped checking in. Browsers check
	// every few seconds (ICE consent freshness, RFC 7675).
	silenceTimeout = 60 * time.Second
	// endedMemory is how long the checks of a page whose session ended stay
	// unanswered, so its browser sees the connection fail.
	endedMemory = 2 * time.Minute
	// logEvery limits how often the same refusal is logged.
	logEvery = 10 * time.Minute
	tick     = 5 * time.Second

	// MaxMessageSize is the largest message the page may send, the offer's
	// a=max-message-size, and the largest the proxy sends.
	MaxMessageSize = 262144
	// highWater and lowWater bound what a channel queues to the page.
	highWater = 1 << 20
	lowWater  = 256 << 10
	// readBuffer holds one message from the page.
	readBuffer = MaxMessageSize + 64
)

// Options configure a Server.
type Options struct {
	// State is the entry's ufrag, password and certificate.
	State *State
	// From lists the addresses whose checks are answered (--rtc-from).
	// Nil: local addresses (config.IsLocalAddress).
	From []netip.Prefix
	// Serve runs a Wisp session over a channel that opened, and returns
	// when it ends. remote names the page in logs.
	Serve func(ch *Channel, remote string)
	// Logf logs pages, refusals and errors. Nil logs nothing.
	Logf func(format string, args ...any)
	// Verbose also logs failed handshakes and pion's warnings.
	Verbose bool
}

// Server answers pages' checks and runs their channels, on any number of
// UDP sockets (Serve).
type Server struct {
	opts   Options
	lf     logging.LoggerFactory
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	peers  map[string]*peer // by the page's ufrag
	paths  map[path]*peer   // addresses that passed a check
	ended  map[string]time.Time
	logged map[string]time.Time // refusals logged lately
	pins   map[string]pin       // answers' fingerprints, by the page's ufrag
	knocks map[[stun.TransactionIDSize]byte]knock
}

// socket is one UDP socket the server reads from.
type socket struct {
	pc net.PacketConn
}

// path is a page's address on one of the sockets.
type path struct {
	sock *socket
	addr netip.AddrPort
}

// NewServer makes a Server; Serve hands it sockets.
func NewServer(opts Options) *Server {
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	lf := &logging.DefaultLoggerFactory{
		Writer:          logWriter{opts.Logf},
		DefaultLogLevel: logging.LogLevelDisabled,
		ScopeLevels:     map[string]logging.LogLevel{},
	}
	if opts.Verbose {
		lf.DefaultLogLevel = logging.LogLevelWarn
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		opts:   opts,
		lf:     lf,
		ctx:    ctx,
		cancel: cancel,
		peers:  map[string]*peer{},
		paths:  map[path]*peer{},
		ended:  map[string]time.Time{},
		logged: map[string]time.Time{},
		pins:   map[string]pin{},
		knocks: map[[stun.TransactionIDSize]byte]knock{},
	}
	go s.watch()
	return s
}

// logWriter takes pion's log lines.
type logWriter struct{ logf func(string, ...any) }

func (w logWriter) Write(b []byte) (int, error) {
	w.logf("WebRTC (pion): %s", strings.TrimRight(string(b), "\n"))
	return len(b), nil
}

func (s *Server) logf(format string, args ...any) { s.opts.Logf(format, args...) }

func (s *Server) vlogf(format string, args ...any) {
	if s.opts.Verbose {
		s.opts.Logf(format, args...)
	}
}

// Close ends every page's channel and stops the server. The sockets given
// to Serve are the caller's to close.
func (s *Server) Close() {
	s.cancel()
	s.mu.Lock()
	peers := make([]*peer, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, p)
	}
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Go(p.close)
	}
	wg.Wait()
}

// Serve reads pc until it is closed, answering checks and running
// channels. It may be called for several sockets at once.
func (s *Server) Serve(pc net.PacketConn) error {
	sock := &socket{pc: pc}
	buf := make([]byte, 65536)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.ctx.Err() != nil {
				return nil
			}
			// An ICMP error for an earlier datagram, on some systems.
			if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
				continue
			}
			return err
		}
		if ap := addrPort(from); ap.IsValid() && n > 0 {
			s.handle(sock, ap, buf[:n])
		}
	}
}

func addrPort(a net.Addr) netip.AddrPort {
	var ap netip.AddrPort
	switch a := a.(type) {
	case *net.UDPAddr:
		ap = a.AddrPort()
	default:
		ap, _ = netip.ParseAddrPort(a.String())
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// allowed applies --rtc-from.
func (s *Server) allowed(a netip.Addr) bool {
	if s.opts.From == nil {
		return config.IsLocalAddress(a)
	}
	a = a.WithZone("")
	for _, p := range s.opts.From {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// refused logs a refusal, at most once every logEvery for each kind and
// address.
func (s *Server) refused(from netip.Addr, why string) {
	key := why + " " + from.String()
	now := time.Now()
	s.mu.Lock()
	last, seen := s.logged[key]
	if !seen || now.Sub(last) > logEvery {
		s.logged[key] = now
	}
	s.mu.Unlock()
	if !seen || now.Sub(last) > logEvery {
		s.logf("WebRTC: refused a check from %s: %s", from, why)
	}
}

// handle sorts one datagram by its first byte (RFC 7983): STUN (0-3) or
// DTLS (20-63). Anything else is dropped.
func (s *Server) handle(sock *socket, from netip.AddrPort, b []byte) {
	switch {
	case b[0] < 4:
		if !s.allowed(from.Addr()) {
			s.refused(from.Addr(), "not an address --rtc-from allows")
			return
		}
		s.handleSTUN(sock, from, b)
	case b[0] >= 20 && b[0] <= 63:
		// Only from an address that passed a check.
		at := path{sock, from}
		s.mu.Lock()
		p := s.paths[at]
		if p != nil {
			p.seen = time.Now()
		}
		s.mu.Unlock()
		if p != nil {
			p.conn.setPath(at)
			p.conn.deliver(bytes.Clone(b))
		}
	}
}

// handleSTUN answers a binding request whose USERNAME starts with our ufrag
// and a colon and whose MESSAGE-INTEGRITY checks out with our password,
// with XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY and FINGERPRINT. The page's
// ufrag, after the colon, tells pages apart. Responses to knocks are
// logged.
func (s *Server) handleSTUN(sock *socket, from netip.AddrPort, b []byte) {
	st := s.opts.State
	m := &stun.Message{Raw: bytes.Clone(b)}
	if err := m.Decode(); err != nil {
		return
	}
	if m.Type == stun.BindingSuccess || m.Type == stun.BindingError {
		s.knockAnswered(from, m)
		return
	}
	if m.Type != stun.BindingRequest {
		return
	}
	var user stun.Username
	if err := user.GetFrom(m); err != nil {
		return
	}
	ours, theirs, ok := strings.Cut(string(user), ":")
	if !ok || ours != st.Ufrag || theirs == "" {
		s.refused(from.Addr(), "another ufrag (an old link?)")
		return
	}
	integrity := stun.NewShortTermIntegrity(st.Pwd)
	if err := integrity.Check(m); err != nil {
		s.refused(from.Addr(), "wrong password (an old link?)")
		return
	}
	if m.Contains(stun.AttrFingerprint) && stun.Fingerprint.Check(m) != nil {
		return
	}
	at := path{sock, from}
	now := time.Now()
	s.mu.Lock()
	if _, gone := s.ended[theirs]; gone || s.ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	p := s.peers[theirs]
	if p == nil {
		if p = s.newPeerLocked(theirs, at, now); p == nil {
			s.mu.Unlock()
			s.refused(from.Addr(), fmt.Sprintf("%d pages are connected or connecting already", maxPeers))
			return
		}
	}
	p.seen = now
	s.paths[at] = p
	s.mu.Unlock()
	if m.Contains(stun.AttrUseCandidate) || !p.conn.hasPath() {
		p.conn.setPath(at)
	}
	resp, err := stun.Build(m, stun.BindingSuccess,
		&stun.XORMappedAddress{IP: from.Addr().AsSlice(), Port: int(from.Port())},
		integrity, stun.Fingerprint)
	if err != nil {
		return
	}
	_, _ = sock.pc.WriteTo(resp.Raw, net.UDPAddrFromAddrPort(from))
}

// newPeerLocked starts a page's connection; nil if there are too many and
// none can go. s.mu held.
func (s *Server) newPeerLocked(ufrag string, at path, now time.Time) *peer {
	if len(s.peers) >= maxPeers {
		// Make room by dropping the oldest page that never opened its channel.
		var oldest *peer
		for _, p := range s.peers {
			if !p.open && (oldest == nil || p.seen.Before(oldest.seen)) {
				oldest = p
			}
		}
		if oldest == nil {
			return nil
		}
		s.dropLocked(oldest)
		go oldest.close()
	}
	p := &peer{
		srv:    s,
		ufrag:  ufrag,
		remote: at.addr,
		seen:   now,
		conn:   newPeerConn(at.sock.pc.LocalAddr(), net.UDPAddrFromAddrPort(at.addr)),
	}
	s.peers[ufrag] = p
	go p.run()
	return p
}

// dropLocked forgets a page, and ignores its checks for a while. s.mu held.
func (s *Server) dropLocked(p *peer) {
	if s.peers[p.ufrag] == p {
		delete(s.peers, p.ufrag)
		s.ended[p.ufrag] = time.Now()
	}
	for at, q := range s.paths {
		if q == p {
			delete(s.paths, at)
		}
	}
}

// watch ends pages that went silent and forgets old refusals.
func (s *Server) watch() {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		var silent []*peer
		s.mu.Lock()
		for _, p := range s.peers {
			if now.Sub(p.seen) > silenceTimeout {
				silent = append(silent, p)
			}
		}
		for u, at := range s.ended {
			if now.Sub(at) > endedMemory {
				delete(s.ended, u)
			}
		}
		for k, at := range s.logged {
			if now.Sub(at) > logEvery {
				delete(s.logged, k)
			}
		}
		for u, p := range s.pins {
			if now.After(p.until) {
				delete(s.pins, u)
			}
		}
		for id, k := range s.knocks {
			if now.After(k.until) {
				delete(s.knocks, id)
			}
		}
		s.mu.Unlock()
		for _, p := range silent {
			s.logf("WebRTC: %s went silent, closing", p.remote)
			p.close()
		}
	}
}

// peer is one page: its ICE checks, DTLS, SCTP and channel.
type peer struct {
	srv    *Server
	ufrag  string
	remote netip.AddrPort // the first address it checked in from
	conn   *peerConn

	// Under srv.mu.
	seen time.Time
	open bool
	ch   *Channel
}

func (p *peer) dtlsOptions() []dtls.ServerOption {
	st := p.srv.opts.State
	return []dtls.ServerOption{
		dtls.WithCertificates(st.Cert),
		// As WebRTC does: the page must show a certificate. It is checked
		// only against a page's answer that was pasted (Sockets.Knock);
		// otherwise the answer, with its fingerprint, never comes back, and
		// the link's password, checked with every STUN request, is the
		// credential.
		dtls.WithClientAuth(dtls.RequireAnyClientCert),
		dtls.WithVerifyPeerCertificate(p.verifyCertificate),
		dtls.WithExtendedMasterSecret(dtls.RequireExtendedMasterSecret),
		// Browsers may offer SRTP even for data channels alone; agreeing on
		// a profile costs nothing.
		dtls.WithSRTPProtectionProfiles(dtls.SRTP_AEAD_AES_128_GCM, dtls.SRTP_AEAD_AES_256_GCM, dtls.SRTP_AES128_CM_HMAC_SHA1_80),
		dtls.WithLoggerFactory(p.srv.lf),
	}
}

// run brings the page's channel up, serves it, and forgets the page when it
// ends.
func (p *peer) run() {
	s := p.srv
	defer func() {
		s.mu.Lock()
		s.dropLocked(p)
		s.mu.Unlock()
		p.conn.Close()
	}()
	start := time.Now()
	// A page that checks in but never opens its channel.
	timer := time.AfterFunc(openTimeout, func() { p.conn.Close() })
	fail := func(what string, err error) {
		timer.Stop()
		if s.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			s.vlogf("WebRTC: %s: %s: %v", p.remote, what, err)
		}
	}
	dconn, err := dtls.ServerWithOptions(p.conn, p.conn.raddr, p.dtlsOptions()...)
	if err != nil {
		fail("DTLS", err)
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, openTimeout)
	err = dconn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		fail("DTLS handshake", err)
		dconn.Close()
		return
	}
	assoc, err := sctp.ServerWithOptions(
		sctp.WithNetConn(dconn),
		sctp.WithLoggerFactory(s.lf),
		sctp.WithMaxMessageSize(MaxMessageSize),
	)
	if err != nil {
		fail("SCTP", err)
		dconn.Close()
		return
	}
	dc, err := datachannel.Dial(assoc, 0, &datachannel.Config{
		ChannelType:   datachannel.ChannelTypeReliable,
		Negotiated:    true,
		Label:         "wisp",
		LoggerFactory: s.lf,
	})
	if err != nil {
		fail("data channel", err)
		assoc.Abort("no data channel")
		dconn.Close()
		return
	}
	ch := newChannel(dc, assoc, dconn, p.conn)
	if !timer.Stop() {
		ch.Close() // the open timeout won
		return
	}
	s.mu.Lock()
	if s.peers[p.ufrag] != p || s.ctx.Err() != nil {
		s.mu.Unlock()
		ch.Close()
		return
	}
	p.open, p.ch = true, ch
	s.mu.Unlock()
	s.vlogf("WebRTC: %s connected in %v", p.remote, time.Since(start).Round(time.Millisecond))
	s.opts.Serve(ch, p.remote.String()+" via WebRTC")
	ch.Close()
}

// close ends the page's connection, whatever stage it is at.
func (p *peer) close() {
	p.srv.mu.Lock()
	ch := p.ch
	p.srv.mu.Unlock()
	if ch != nil {
		ch.Close()
	}
	p.conn.Close()
}

// peerConn is a page's side of the shared sockets, as the net.PacketConn
// DTLS runs on: datagrams from the page's addresses come in through
// deliver; writes go to the address it used last (or nominated).
type peerConn struct {
	local net.Addr
	// raddr is what ReadFrom reports, whichever address the page uses.
	raddr *net.UDPAddr
	path  atomic.Pointer[path]

	in        chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	readDL    *deadline.Deadline
}

func newPeerConn(local net.Addr, raddr *net.UDPAddr) *peerConn {
	return &peerConn{
		local:  local,
		raddr:  raddr,
		in:     make(chan []byte, 1024),
		closed: make(chan struct{}),
		readDL: deadline.New(),
	}
}

func (c *peerConn) setPath(at path) { c.path.Store(&at) }
func (c *peerConn) hasPath() bool   { return c.path.Load() != nil }

// deliver queues a datagram from the page; dropped if the queue is full,
// as the network would.
func (c *peerConn) deliver(b []byte) {
	select {
	case <-c.closed:
		return
	default:
	}
	select {
	case c.in <- b:
	default:
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func (c *peerConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	default:
	}
	select {
	case d := <-c.in:
		return copy(b, d), c.raddr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-c.readDL.Done():
		return 0, nil, timeoutError{}
	}
}

func (c *peerConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	at := c.path.Load()
	if at == nil {
		return 0, errors.New("no path to the page yet")
	}
	return at.sock.pc.WriteTo(b, net.UDPAddrFromAddrPort(at.addr))
}

func (c *peerConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *peerConn) LocalAddr() net.Addr { return c.local }

func (c *peerConn) SetDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

func (c *peerConn) SetReadDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

// SetWriteDeadline does nothing: writes go straight to a UDP socket.
func (c *peerConn) SetWriteDeadline(time.Time) error { return nil }

// Channel is an open data channel to a page, one Wisp packet per message.
// It is a server.Channel.
type Channel struct {
	dc    *datachannel.DataChannel
	assoc *sctp.Association
	dtls  *dtls.Conn
	pconn *peerConn

	msgs chan []byte
	err  error // why msgs closed; set before it is
	low  chan struct{}

	closed    chan struct{}
	closeOnce sync.Once
}

func newChannel(dc *datachannel.DataChannel, assoc *sctp.Association, d *dtls.Conn, pconn *peerConn) *Channel {
	c := &Channel{
		dc:     dc,
		assoc:  assoc,
		dtls:   d,
		pconn:  pconn,
		msgs:   make(chan []byte, 16),
		low:    make(chan struct{}, 1),
		closed: make(chan struct{}),
	}
	dc.SetBufferedAmountLowThreshold(lowWater)
	dc.OnBufferedAmountLow(func() {
		select {
		case c.low <- struct{}{}:
		default:
		}
	})
	go c.readLoop()
	return c
}

// readLoop reads the page's messages, binary or string alike. It stops
// reading while the session is busy, so SCTP's window pushes back.
func (c *Channel) readLoop() {
	defer close(c.msgs)
	buf := make([]byte, readBuffer)
	for {
		n, _, err := c.dc.ReadDataChannel(buf)
		if err != nil {
			c.err = err
			return
		}
		select {
		case c.msgs <- bytes.Clone(buf[:n]):
		case <-c.closed:
			c.err = net.ErrClosed
			return
		}
	}
}

// ReadMessage returns the page's next message.
func (c *Channel) ReadMessage(ctx context.Context) ([]byte, error) {
	select {
	case msg, ok := <-c.msgs:
		if !ok {
			return nil, c.err
		}
		return msg, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// WriteMessage sends one binary message, first waiting while more than
// highWater bytes are queued for the page.
func (c *Channel) WriteMessage(ctx context.Context, msg []byte) error {
	for c.dc.BufferedAmount() > highWater {
		select {
		case <-c.low:
		case <-ctx.Done():
			return ctx.Err()
		case <-c.closed:
			return net.ErrClosed
		}
	}
	_, err := c.dc.WriteDataChannel(msg, false)
	return err
}

// LocalAddr is the local address the page reaches the proxy at: the
// address of the socket its checks are answered on, the one it nominated
// or used last. A socket bound to the unspecified address gives that.
func (c *Channel) LocalAddr() net.Addr {
	if at := c.pconn.path.Load(); at != nil {
		return at.sock.pc.LocalAddr()
	}
	return c.pconn.local
}

// RemoteAddr is the page's address: where its checks come from, on the
// path it nominated or used last.
func (c *Channel) RemoteAddr() net.Addr {
	if at := c.pconn.path.Load(); at != nil {
		return net.UDPAddrFromAddrPort(at.addr)
	}
	return c.pconn.raddr
}

// Close ends the channel: an SCTP ABORT and a DTLS close_notify tell the
// browser at once.
func (c *Channel) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.assoc.Abort("the Wisp session ended")
		_ = c.dtls.Close()
		_ = c.pconn.Close()
	})
	return nil
}

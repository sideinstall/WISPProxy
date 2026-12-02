package rtc

// Knocking (docs/sockets.md, "Answer"): when the proxy's host lets nothing
// in, the page's checks never arrive. Host firewalls let in replies to what
// went out, so with the page's answer the proxy sends the page checks
// first, from each of its sockets; the page's own checks get through from
// then on and are answered as usual (handleSTUN).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pion/stun/v4"
)

const (
	// knocks is how many checks each of the page's addresses gets from each
	// socket, knockEvery apart.
	knocks     = 5
	knockEvery = 400 * time.Millisecond
	// knockMemory is how long the responses to a knock are recognised.
	knockMemory = 30 * time.Second
	// pinTime is how long an answer's fingerprint is required of the
	// page's DTLS certificate.
	pinTime = 2 * time.Minute
	// knockPriority is a knock's PRIORITY: a peer-reflexive candidate's
	// (RFC 8445 section 5.1.2.1: type preference 110, local preference
	// 65535, component 1), as a full agent's check would carry.
	knockPriority = 110<<24 | 65535<<8 | (256 - 1)
)

// Resolver finds the addresses of mDNS names (a browser's <uuid>.local
// candidates), keyed by the names as given; names nothing was found for
// are left out.
type Resolver func(ctx context.Context, names []string) (map[string][]netip.Addr, error)

// knock is a check sent to a page, kept to recognise its responses.
type knock struct {
	ufrag, pwd string
	answered   bool
	until      time.Time
}

// pin is an answer's fingerprint, required of the page's certificate until
// until.
type pin struct {
	fingerprint [32]byte
	until       time.Time
}

// Knock takes a page's answer (ParseAnswer): it requires the answer's
// fingerprint of the page's DTLS certificate for pinTime, resolves the
// answer's mDNS names with resolve (nil resolves none), leaves out
// addresses --rtc-from doesn't allow, and sends each address left a STUN
// Binding request from each socket of its family (and scope: loopback,
// link-local, or neither), knocks times, knockEvery apart. Each carries
// USERNAME <page ufrag>:<proxy ufrag>, PRIORITY, ICE-CONTROLLED with a
// random tie-breaker, MESSAGE-INTEGRITY with the page's password and
// FINGERPRINT. Responses are logged (Serve). It returns the addresses it
// knocked on, once the last knocks are sent or ctx ends.
func (ss *Sockets) Knock(ctx context.Context, a *Answer, resolve Resolver) []netip.AddrPort {
	s := ss.srv
	s.mu.Lock()
	s.pins[a.Ufrag] = pin{fingerprint: a.Fingerprint, until: time.Now().Add(pinTime)}
	s.mu.Unlock()
	s.logf("WebRTC: an answer from page %s, with candidates %s; its certificate must match the answer for %v", a.Ufrag, a.candidateList(), pinTime)

	targets := s.resolveCandidates(ctx, a, resolve)
	if len(targets) == 0 {
		s.logf("WebRTC: no address of page %s left to knock on", a.Ufrag)
		return nil
	}
	ss.mu.Lock()
	socks := make(map[netip.Addr]net.PacketConn, len(ss.socks))
	set := make(map[netip.Addr]bool, len(ss.socks))
	for local, pc := range ss.socks {
		socks[local], set[local] = pc, true
	}
	ss.mu.Unlock()
	locals := sortedAddrs(set)

	var tie [8]byte
	_, _ = rand.Read(tie[:])
	type route struct {
		pc  net.PacketConn
		to  *net.UDPAddr
		msg []byte
	}
	var routes []route
	var knocked, from []string
	var unreachable []netip.AddrPort
	until := time.Now().Add(knocks*knockEvery + knockMemory)
	for _, to := range targets {
		n := 0
		for _, local := range locals {
			dst, ok := knockFrom(local, to)
			if !ok {
				continue
			}
			m, err := stun.Build(stun.TransactionID, stun.BindingRequest,
				stun.NewUsername(a.Ufrag+":"+s.opts.State.Ufrag),
				stun.RawAttribute{Type: stun.AttrPriority, Value: binary.BigEndian.AppendUint32(nil, knockPriority)},
				stun.RawAttribute{Type: stun.AttrICEControlled, Value: tie[:]},
				stun.NewShortTermIntegrity(a.Pwd), stun.Fingerprint)
			if err != nil {
				continue
			}
			s.mu.Lock()
			s.knocks[m.TransactionID] = knock{ufrag: a.Ufrag, pwd: a.Pwd, until: until}
			s.mu.Unlock()
			routes = append(routes, route{socks[local], net.UDPAddrFromAddrPort(dst), m.Raw})
			if !slices.Contains(from, local.String()) {
				from = append(from, local.String())
			}
			n++
		}
		if n == 0 {
			unreachable = append(unreachable, to)
		} else {
			knocked = append(knocked, to.String())
		}
	}
	for _, to := range unreachable {
		s.logf("WebRTC: %s: no socket of its family (and scope) to knock from", to)
	}
	if len(routes) == 0 {
		return nil
	}
	s.logf("WebRTC: knocking on %s from %s: %d checks each, %v apart",
		strings.Join(knocked, ", "), strings.Join(from, ", "), knocks, knockEvery)

	sent, failed := 0, 0
	var lastErr error
	t := time.NewTimer(0)
	defer t.Stop()
send:
	for i := range knocks {
		if i > 0 {
			t.Reset(knockEvery)
		}
		select {
		case <-ctx.Done():
			break send
		case <-t.C:
		}
		for _, r := range routes {
			if _, err := r.pc.WriteTo(r.msg, r.to); err != nil {
				failed++
				lastErr = err
			} else {
				sent++
			}
		}
	}
	if failed > 0 {
		s.logf("WebRTC: done knocking on page %s (%d sent, %d failed: %v)", a.Ufrag, sent, failed, lastErr)
	} else {
		s.logf("WebRTC: done knocking on page %s (%d sent)", a.Ufrag, sent)
	}
	out := make([]netip.AddrPort, 0, len(targets))
	for _, to := range targets {
		if !slices.Contains(unreachable, to) {
			out = append(out, to)
		}
	}
	return out
}

// resolveCandidates turns the answer's candidates into addresses: mDNS
// names through resolve, and only addresses --rtc-from allows.
func (s *Server) resolveCandidates(ctx context.Context, a *Answer, resolve Resolver) []netip.AddrPort {
	var names []string
	for _, c := range a.Candidates {
		if c.Name != "" && !slices.Contains(names, c.Name) {
			names = append(names, c.Name)
		}
	}
	var found map[string][]netip.Addr
	if len(names) > 0 {
		if resolve == nil {
			s.logf("WebRTC: can't resolve %s here", strings.Join(names, ", "))
		} else {
			var err error
			if found, err = resolve(ctx, names); err != nil {
				s.logf("WebRTC: resolving %s with mDNS: %v", strings.Join(names, ", "), err)
			}
		}
	}
	var out []netip.AddrPort
	add := func(addr netip.Addr, port uint16) {
		addr = addr.Unmap()
		if !s.allowed(addr) {
			s.logf("WebRTC: %s: not an address --rtc-from allows; not knocking on it", addr)
			return
		}
		if ap := netip.AddrPortFrom(addr, port); !slices.Contains(out, ap) {
			out = append(out, ap)
		}
	}
	for _, c := range a.Candidates {
		if c.Name == "" {
			add(c.Addr, c.Port)
			continue
		}
		addrs := found[c.Name]
		if len(addrs) == 0 {
			s.logf("WebRTC: %s: no mDNS answer; skipped", c.Name)
			continue
		}
		list := make([]string, len(addrs))
		for i, addr := range addrs {
			list[i] = addr.String()
		}
		s.logf("WebRTC: %s is %s", c.Name, strings.Join(list, ", "))
		for _, addr := range addrs {
			add(addr, c.Port)
		}
	}
	return out
}

// knockFrom reports whether the socket on local may knock on to, and the
// address to send to: same family, and both loopback, both link-local or
// neither (a link-local address without a zone takes the socket's).
func knockFrom(local netip.Addr, to netip.AddrPort) (netip.AddrPort, bool) {
	dst := to.Addr()
	if local.Is4() != dst.Is4() || local.IsLoopback() != dst.IsLoopback() ||
		local.IsLinkLocalUnicast() != dst.IsLinkLocalUnicast() {
		return netip.AddrPort{}, false
	}
	if dst.Is6() && dst.IsLinkLocalUnicast() {
		switch {
		case dst.Zone() == "":
			dst = dst.WithZone(local.Zone())
		case dst.Zone() != local.Zone():
			return netip.AddrPort{}, false
		}
	}
	return netip.AddrPortFrom(dst, to.Port()), true
}

// knockAnswered logs the first response to a knock, signed with the page's
// password; other responses are dropped.
func (s *Server) knockAnswered(from netip.AddrPort, m *stun.Message) {
	s.mu.Lock()
	k, ok := s.knocks[m.TransactionID]
	s.mu.Unlock()
	if !ok || stun.NewShortTermIntegrity(k.pwd).Check(m) != nil {
		return
	}
	s.mu.Lock()
	k, ok = s.knocks[m.TransactionID]
	first := ok && !k.answered
	if first {
		k.answered = true
		s.knocks[m.TransactionID] = k
	}
	s.mu.Unlock()
	if !first {
		return
	}
	if m.Type == stun.BindingSuccess {
		s.logf("WebRTC: page %s answered a knock from %s", k.ufrag, from)
		return
	}
	var code stun.ErrorCodeAttribute
	_ = code.GetFrom(m)
	s.logf("WebRTC: page %s refused a knock from %s: %d %s", k.ufrag, from, code.Code, code.Reason)
}

// errCertificate is a page's certificate that isn't its answer's.
var errCertificate = errors.New("the page's certificate isn't the one in its answer")

// verifyCertificate checks the page's certificate against its answer's
// fingerprint, if its answer was taken lately. Without one, any
// certificate goes: the link's password is the credential.
func (p *peer) verifyCertificate(raw [][]byte, _ [][]*x509.Certificate) error {
	s := p.srv
	s.mu.Lock()
	want, ok := s.pins[p.ufrag]
	s.mu.Unlock()
	if !ok || time.Now().After(want.until) {
		return nil
	}
	if len(raw) > 0 && sha256.Sum256(raw[0]) == want.fingerprint {
		s.vlogf("WebRTC: %s: the page's certificate is its answer's", p.remote)
		return nil
	}
	s.logf("WebRTC: %s: %v (page %s); dropped", p.remote, errCertificate, p.ufrag)
	return errCertificate
}

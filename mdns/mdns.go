// Package mdns finds Apple devices on the LAN with a one-shot mDNS browse,
// for GET /api/peers when the relay dials the LAN directly.
//
// It sends legacy unicast queries (RFC 6762 section 6.7): from an ephemeral
// port, so responders answer straight back to it and nothing has to listen
// on port 5353, which the host's own mDNS responder usually holds.
package mdns

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

// The DNS-SD services browsed for.
const (
	// iOS 17+ devices reachable for RemotePairing over the network.
	remotePairing = "_remotepairing._tcp.local."
	// Apple TV and Vision Pro waiting to be paired.
	manualPairing = "_remotepairing-manual-pairing._tcp.local."
	// Wi-Fi sync.
	mobdev2 = "_apple-mobdev2._tcp.local."
)

var services = []string{remotePairing, manualPairing, mobdev2}

const (
	// DefaultWait is how long a Browser collects answers.
	DefaultWait = 1500 * time.Millisecond
	// DefaultTTL is how long a Browser reuses a result.
	DefaultTTL = 10 * time.Second
)

var (
	group = netip.MustParseAddrPort("224.0.0.251:5353")
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
)

// Device is a host found on the LAN.
type Device struct {
	IP   netip.Addr
	Name string
	// OS is "iOS", "tvOS", "visionOS" or "macOS", or "" when unknown.
	OS string
}

// Browser runs one browse at a time and reuses its result for a while, so
// repeated page loads don't flood the LAN with queries.
type Browser struct {
	wait, ttl time.Duration
	browse    func(context.Context, time.Duration) ([]Device, error)
	lock      chan struct{}
	at        time.Time
	devices   []Device
	err       error
}

// NewBrowser makes a Browser that collects answers for DefaultWait and
// reuses them for DefaultTTL.
func NewBrowser() *Browser {
	return &Browser{wait: DefaultWait, ttl: DefaultTTL, browse: Browse, lock: make(chan struct{}, 1)}
}

// Devices returns the last result if it is recent enough, otherwise browses.
func (b *Browser) Devices(ctx context.Context) ([]Device, error) {
	select {
	case b.lock <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-b.lock }()
	if b.at.IsZero() || time.Since(b.at) >= b.ttl {
		// Detached from ctx: callers waiting on the lock share the result.
		b.devices, b.err = b.browse(context.WithoutCancel(ctx), b.wait)
		b.at = time.Now()
	}
	return slices.Clone(b.devices), b.err
}

// Browse asks for the services out of every up, multicast-capable interface
// with a private IPv4 address and collects answers for wait; it gives up
// with ctx's error if ctx ends first. It returns devices with private or
// carrier-grade NAT IPv4 addresses, one per address.
func Browse(ctx context.Context, wait time.Duration) ([]Device, error) {
	lans := lanInterfaces()
	if len(lans) == 0 {
		return nil, errors.New("no up, multicast-capable network interface with a private IPv4 address")
	}
	id := uint16(rand.Uint32())
	end := time.Now().Add(wait)
	var queriers []*querier
	var firstErr error
	for _, lan := range lans {
		q, err := newQuerier(lan, end)
		if err == nil {
			if err = q.ask(id, ptrQuestions()); err != nil {
				q.conn.Close()
			}
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		queriers = append(queriers, q)
	}
	if len(queriers) == 0 {
		return nil, firstErr
	}

	type packet struct {
		from *querier
		data []byte
	}
	packets := make(chan packet)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for _, q := range queriers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 9000)
			for {
				n, err := q.conn.Read(buf)
				if err != nil {
					return
				}
				select {
				case packets <- packet{q, bytes.Clone(buf[:n])}:
				case <-done:
					return
				}
			}
		}()
	}

	rec := newRecords()
	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()
	var err error
collect:
	for {
		select {
		case p := <-packets:
			if rec.add(p.data, id) {
				_ = p.from.ask(id, rec.missing())
			}
		case <-timer.C:
			break collect
		case <-ctx.Done():
			err = ctx.Err()
			break collect
		}
	}
	close(done)
	for _, q := range queriers {
		q.conn.Close()
	}
	wg.Wait()
	if err != nil {
		return nil, err
	}
	return rec.devices(), nil
}

type lanInterface struct {
	ifi  net.Interface
	addr netip.Addr
}

func lanInterfaces() []lanInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []lanInterface
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 || ifi.Flags&net.FlagLoopback != 0 {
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
			if ip, ok := netip.AddrFromSlice(ipnet.IP); ok && ip.Unmap().Is4() && ip.Unmap().IsPrivate() {
				out = append(out, lanInterface{ifi: ifi, addr: ip.Unmap()})
				break
			}
		}
	}
	return out
}

// querier sends queries out of one interface and reads the answers.
type querier struct {
	conn  *net.UDPConn
	asked map[dnsmessage.Question]bool
}

func newQuerier(lan lanInterface, deadline time.Time) (*querier, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(lan.addr, 0)))
	if err != nil {
		return nil, err
	}
	p := ipv4.NewPacketConn(conn)
	if err := p.SetMulticastInterface(&lan.ifi); err != nil {
		conn.Close()
		return nil, err
	}
	// mDNS packets carry IP TTL 255 (RFC 6762 section 11); some stacks check.
	_ = p.SetMulticastTTL(255)
	_ = conn.SetReadDeadline(deadline)
	return &querier{conn: conn, asked: map[dnsmessage.Question]bool{}}, nil
}

// ask sends each question not asked on this interface yet, one per packet
// as a plain DNS client would. It fails only if nothing could be sent.
func (q *querier) ask(id uint16, questions []dnsmessage.Question) error {
	var lastErr error
	sent := 0
	for _, question := range questions {
		if q.asked[question] {
			continue
		}
		q.asked[question] = true
		msg, err := queryPacket(id, question)
		if err == nil {
			_, err = q.conn.WriteToUDPAddrPort(msg, group)
		}
		if err != nil {
			lastErr = err
			continue
		}
		sent++
	}
	if sent == 0 {
		return lastErr
	}
	return nil
}

func ptrQuestions() []dnsmessage.Question {
	var qs []dnsmessage.Question
	for _, svc := range services {
		if q, ok := question(svc, dnsmessage.TypePTR); ok {
			qs = append(qs, q)
		}
	}
	return qs
}

func question(name string, t dnsmessage.Type) (dnsmessage.Question, bool) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return dnsmessage.Question{}, false
	}
	return dnsmessage.Question{Name: n, Type: t, Class: dnsmessage.ClassINET}, true
}

// queryPacket is a standard query with one question and no unicast-response
// bit: legacy unicast queries get unicast answers anyway.
func queryPacket(id uint16, q dnsmessage.Question) ([]byte, error) {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{q}}
	return m.Pack()
}

// records gathers the PTR, SRV, TXT and A records of every answer. Keys are
// lower case (DNS names compare without case); values keep the case sent.
type records struct {
	ptr map[string][]string     // service -> instance names
	srv map[string]string       // instance -> target host
	txt map[string][]string     // instance -> TXT strings
	a   map[string][]netip.Addr // host -> IPv4 addresses
}

func newRecords() *records {
	return &records{ptr: map[string][]string{}, srv: map[string]string{}, txt: map[string][]string{}, a: map[string][]netip.Addr{}}
}

// add takes the records of a response to query id, from every section:
// responders put the SRV, TXT and A records for a PTR answer among the
// additional records. It reports whether msg was such a response.
func (r *records) add(msg []byte, id uint16) bool {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response || h.ID != id {
		return false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return true
	}
	sections := []struct {
		header func() (dnsmessage.ResourceHeader, error)
		skip   func() error
	}{
		{p.AnswerHeader, p.SkipAnswer},
		{p.AuthorityHeader, p.SkipAuthority},
		{p.AdditionalHeader, p.SkipAdditional},
	}
	for _, sec := range sections {
		for {
			hdr, err := sec.header()
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			// Skip what can't be used, including names with a dot inside a
			// label, which dnsmessage refuses, and keep the rest.
			if err != nil || !r.record(&p, hdr) {
				if sec.skip() != nil {
					return true
				}
			}
		}
	}
	return true
}

// record reads one resource if it is of use, and reports whether it did.
func (r *records) record(p *dnsmessage.Parser, h dnsmessage.ResourceHeader) bool {
	if h.TTL == 0 { // a goodbye: the record is going away
		return false
	}
	name := strings.ToLower(h.Name.String())
	switch h.Type {
	case dnsmessage.TypePTR:
		rr, err := p.PTRResource()
		if err != nil {
			return false
		}
		if slices.Contains(services, name) && !slices.ContainsFunc(r.ptr[name], func(s string) bool { return strings.EqualFold(s, rr.PTR.String()) }) {
			r.ptr[name] = append(r.ptr[name], rr.PTR.String())
		}
	case dnsmessage.TypeSRV:
		rr, err := p.SRVResource()
		if err != nil {
			return false
		}
		r.srv[name] = rr.Target.String()
	case dnsmessage.TypeTXT:
		rr, err := p.TXTResource()
		if err != nil {
			return false
		}
		r.txt[name] = rr.TXT
	case dnsmessage.TypeA:
		rr, err := p.AResource()
		if err != nil {
			return false
		}
		if ip := netip.AddrFrom4(rr.A); !slices.Contains(r.a[name], ip) {
			r.a[name] = append(r.a[name], ip)
		}
	default:
		return false
	}
	return true
}

// missing lists questions for what the answers so far leave out: a
// responder may drop additional records that don't fit in its packet.
func (r *records) missing() []dnsmessage.Question {
	var qs []dnsmessage.Question
	add := func(name string, t dnsmessage.Type) {
		if q, ok := question(name, t); ok {
			qs = append(qs, q)
		}
	}
	for _, svc := range services {
		for _, inst := range r.ptr[svc] {
			key := strings.ToLower(inst)
			target, ok := r.srv[key]
			if !ok {
				add(inst, dnsmessage.TypeSRV)
			} else if _, ok := r.a[strings.ToLower(target)]; !ok {
				add(target, dnsmessage.TypeA)
			}
			if _, ok := r.txt[key]; !ok {
				add(inst, dnsmessage.TypeTXT)
			}
		}
	}
	return qs
}

// devices joins the records: service -> instance -> target host -> address.
func (r *records) devices() []Device {
	var out []Device
	at := map[netip.Addr]int{}
	for _, svc := range services {
		for _, inst := range r.ptr[svc] {
			key := strings.ToLower(inst)
			target, ok := r.srv[key]
			if !ok {
				continue
			}
			txt := txtValues(r.txt[key])
			name := txt["name"]
			if name == "" {
				name = firstLabel(target)
			}
			if name == "" {
				name = instanceLabel(inst, svc)
			}
			os := osFor(svc, txt["model"])
			for _, ip := range r.a[strings.ToLower(target)] {
				if !ip.IsPrivate() && !cgnat.Contains(ip) {
					continue
				}
				if i, ok := at[ip]; ok {
					if out[i].OS == "" {
						out[i].OS = os
					}
					continue
				}
				at[ip] = len(out)
				out = append(out, Device{IP: ip, Name: name, OS: os})
			}
		}
	}
	return out
}

// txtValues reads key=value strings. Keys compare without case, and the
// first of a repeated key counts (RFC 6763 section 6.4).
func txtValues(txt []string) map[string]string {
	out := map[string]string{}
	for _, s := range txt {
		k, v, ok := strings.Cut(s, "=")
		k = strings.ToLower(k)
		if _, seen := out[k]; ok && !seen {
			out[k] = v
		}
	}
	return out
}

// osFor names the OS of a device found under svc. Only a TXT model= tells an
// Apple TV or a Vision Pro from an iPhone.
func osFor(svc, model string) string {
	switch {
	case strings.HasPrefix(model, "AppleTV"):
		return "tvOS"
	case strings.HasPrefix(model, "RealityDevice"):
		return "visionOS"
	case strings.HasPrefix(model, "iPhone"), strings.HasPrefix(model, "iPad"), strings.HasPrefix(model, "iPod"):
		return "iOS"
	case strings.Contains(model, "Mac"):
		return "macOS"
	case svc == manualPairing:
		return ""
	}
	return "iOS"
}

// firstLabel turns a host like "Jos-iPhone.local." into "Jos-iPhone".
func firstLabel(host string) string {
	label, _, _ := strings.Cut(host, ".")
	return label
}

// instanceLabel is the instance part of "Living Room._service._tcp.local.".
func instanceLabel(inst, svc string) string {
	if len(inst) > len(svc)+1 && strings.EqualFold(inst[len(inst)-len(svc)-1:], "."+svc) {
		return inst[:len(inst)-len(svc)-1]
	}
	return firstLabel(inst)
}

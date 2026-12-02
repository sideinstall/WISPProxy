package rtc_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/webrtc/v4"

	"github.com/sideinstall/WISPProxy/rtc"
	"github.com/sideinstall/WISPProxy/server"
	"github.com/sideinstall/WISPProxy/wisp"
)

// fakeResolver answers for the names in addrs, and records what it was
// asked.
type fakeResolver struct {
	addrs map[string][]netip.Addr
	mu    sync.Mutex
	asked []string
}

func (r *fakeResolver) resolve(_ context.Context, names []string) (map[string][]netip.Addr, error) {
	r.mu.Lock()
	r.asked = append(r.asked, names...)
	r.mu.Unlock()
	out := map[string][]netip.Addr{}
	for _, n := range names {
		if a, ok := r.addrs[n]; ok {
			out[n] = a
		}
	}
	return out, nil
}

// The knocks: five signed binding requests from the entry's socket, 400 ms
// apart, to each candidate the answer leaves after mDNS and --rtc-from;
// the page's response is recognised.
func TestKnockPackets(t *testing.T) {
	e := startEntry(t, nil)
	pageConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pageConn.Close()
	pagePort := pageConn.LocalAddr().(*net.UDPAddr).Port
	const gone = "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d.local"
	line := fmt.Sprintf("siw-answer:1.%s.%s.%s.%s:%d,%s:9,192.0.2.23:9,[::1]:9", pageUfrag, pagePwd, testFP, pageName, pagePort, gone)
	a, err := rtc.ParseAnswer(line)
	if err != nil {
		t.Fatal(err)
	}
	res := &fakeResolver{addrs: map[string][]netip.Addr{pageName: {netip.MustParseAddr("127.0.0.1")}}}

	knocked := make(chan []netip.AddrPort, 1)
	go func() { knocked <- e.socks.Knock(context.Background(), a, res.resolve) }()

	var times []time.Time
	var first *stun.Message
	var from *net.UDPAddr
	buf := make([]byte, 1500)
	for len(times) < 5 {
		_ = pageConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, src, err := pageConn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("after %d knocks: %v", len(times), err)
		}
		times = append(times, time.Now())
		m := &stun.Message{Raw: bytes.Clone(buf[:n])}
		if err := m.Decode(); err != nil {
			t.Fatal(err)
		}
		checkKnock(t, m, e.state)
		if first == nil {
			first, from = m, src
		} else if m.TransactionID != first.TransactionID {
			t.Error("a knock with another transaction: retransmissions keep theirs")
		}
	}
	if from.Port != int(e.addr.Port()) || !from.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("knocks from %v, want the entry's socket %v", from, e.addr)
	}
	if spread := times[4].Sub(times[0]); spread < 1400*time.Millisecond || spread > 3*time.Second {
		t.Errorf("five knocks over %v, want about 1.6 s", spread)
	}

	// The page answers, as a browser does: logged, not an error.
	resp, err := stun.Build(first, stun.BindingSuccess,
		&stun.XORMappedAddress{IP: from.IP, Port: from.Port},
		stun.NewShortTermIntegrity(pagePwd), stun.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pageConn.WriteToUDP(resp.Raw, from); err != nil {
		t.Fatal(err)
	}
	if !e.logs.wait("page "+pageUfrag+" answered a knock", 3*time.Second) {
		t.Errorf("the response wasn't logged:\n%s", e.logs.all())
	}

	select {
	case got := <-knocked:
		want := []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(pagePort))}
		if !slices.Equal(got, want) {
			t.Errorf("knocked on %v, want %v", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Knock didn't return")
	}
	_ = pageConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, src, err := pageConn.ReadFromUDP(buf); err == nil {
		t.Errorf("a sixth packet (%d bytes from %v)", n, src)
	}
	if !slices.Equal(res.asked, []string{pageName, gone}) {
		t.Errorf("resolved %v", res.asked)
	}
	for _, want := range []string{
		pageName + " is 127.0.0.1",
		gone + ": no mDNS answer; skipped",
		"192.0.2.23: not an address --rtc-from allows",
		"[::1]:9: no socket of its family (and scope)",
		"done knocking on page " + pageUfrag + " (5 sent)",
	} {
		if !e.logs.has(want) {
			t.Errorf("no log line with %q in:\n%s", want, e.logs.all())
		}
	}
	if strings.Contains(e.logs.all(), pagePwd) {
		t.Error("the page's password was logged")
	}
}

// checkKnock checks a knock with pion/stun and pion/ice's attributes.
func checkKnock(t *testing.T, m *stun.Message, st *rtc.State) {
	t.Helper()
	if m.Type != stun.BindingRequest {
		t.Fatalf("type %v", m.Type)
	}
	var user stun.Username
	if err := user.GetFrom(m); err != nil || user.String() != pageUfrag+":"+st.Ufrag {
		t.Errorf("USERNAME %q %v", user, err)
	}
	if err := stun.NewShortTermIntegrity(pagePwd).Check(m); err != nil {
		t.Errorf("MESSAGE-INTEGRITY with the page's password: %v", err)
	}
	if err := stun.NewShortTermIntegrity(st.Pwd).Check(m); err == nil {
		t.Error("MESSAGE-INTEGRITY checks out with the proxy's own password")
	}
	if err := stun.Fingerprint.Check(m); err != nil {
		t.Errorf("FINGERPRINT: %v", err)
	}
	var prio ice.PriorityAttr
	if err := prio.GetFrom(m); err != nil || prio != 110<<24|65535<<8|255 {
		t.Errorf("PRIORITY %d %v", prio, err)
	}
	var role ice.AttrControlled
	if err := role.GetFrom(m); err != nil {
		t.Errorf("ICE-CONTROLLED: %v", err)
	}
	if m.Contains(stun.AttrICEControlling) || m.Contains(stun.AttrUseCandidate) {
		t.Error("ICE-CONTROLLING or USE-CANDIDATE")
	}
}

// firewall is a host firewall that lets in only replies: a datagram from an
// address the socket hasn't sent to is dropped.
type firewall struct {
	net.PacketConn
	mu      sync.Mutex
	sent    map[netip.AddrPort]bool
	dropped *atomic.Int32
}

func (f *firewall) WriteTo(b []byte, to net.Addr) (int, error) {
	if ap, err := netip.ParseAddrPort(to.String()); err == nil {
		f.mu.Lock()
		f.sent[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())] = true
		f.mu.Unlock()
	}
	return f.PacketConn.WriteTo(b, to)
}

func (f *firewall) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := f.PacketConn.ReadFrom(b)
		if err != nil {
			return n, from, err
		}
		ap := from.(*net.UDPAddr).AddrPort()
		f.mu.Lock()
		ok := f.sent[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())]
		f.mu.Unlock()
		if ok {
			return n, from, err
		}
		f.dropped.Add(1)
	}
}

// startFirewalledEntry runs an entry on 127.0.0.1 behind a firewall; the
// count is what it dropped.
func startFirewalledEntry(t *testing.T) (*entry, *atomic.Int32) {
	dropped := new(atomic.Int32)
	e := startEntryWith(t, nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, server.SocketHooks{},
		func(pc net.PacketConn) net.PacketConn {
			return &firewall{PacketConn: pc, sent: map[netip.AddrPort]bool{}, dropped: dropped}
		})
	return e, dropped
}

// The SDP lines answerText reads (web/src/lib/relay-rtc.ts).
var (
	sdpUfrag       = regexp.MustCompile(`(?m)^a=ice-ufrag:(\S+)`)
	sdpPwd         = regexp.MustCompile(`(?m)^a=ice-pwd:(\S+)`)
	sdpFingerprint = regexp.MustCompile(`(?m)^a=fingerprint:sha-256 ([0-9A-Fa-f:]+)`)
	sdpCandidate   = regexp.MustCompile(`(?im)^a=candidate:\S+ \d+ udp \d+ (\S+) (\d+) typ host`)
)

// answerText builds the page's answer from its local description exactly
// as the web app's answerText does.
func answerText(t *testing.T, sdp string) string {
	t.Helper()
	ufrag, pwd, fp := sdpUfrag.FindStringSubmatch(sdp), sdpPwd.FindStringSubmatch(sdp), sdpFingerprint.FindStringSubmatch(sdp)
	if ufrag == nil || pwd == nil || fp == nil {
		t.Fatalf("no ufrag, password or fingerprint in\n%s", sdp)
	}
	var cands []string
	for _, m := range sdpCandidate.FindAllStringSubmatch(sdp, -1) {
		host := m[1]
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if c := host + ":" + m[2]; !slices.Contains(cands, c) {
			cands = append(cands, c)
		}
	}
	if len(cands) == 0 || strings.ContainsAny(ufrag[1]+pwd[1], ". \t") {
		t.Fatalf("no candidates, or a dot in the credentials, in\n%s", sdp)
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(fp[1], ":", ""))
	if err != nil {
		t.Fatal(err)
	}
	return "siw-answer:1." + ufrag[1] + "." + pwd[1] + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + strings.Join(cands, ",")
}

// startBlockedPage starts a page whose checks the firewall drops, and
// returns its answer once it has tried for a while.
func startBlockedPage(t *testing.T, e *entry, dropped *atomic.Int32) (*page, string) {
	t.Helper()
	link := rtc.Link(rtc.DefaultSite, rtc.PageSettings, []netip.AddrPort{e.addr}, e.state)
	gathered := make(chan struct{})
	p := startPage(t, link, func(se *webrtc.SettingEngine) {
		// As a browser keeps checking: pion gives a pair up after 7.
		se.SetICEMaxBindingRequests(1000)
	})
	p.pc.OnICEGatheringStateChange(func(s webrtc.ICEGatheringState) {
		if s == webrtc.ICEGatheringStateComplete {
			close(gathered)
		}
	})
	if p.pc.ICEGatheringState() != webrtc.ICEGatheringStateComplete {
		select {
		case <-gathered:
		case <-time.After(10 * time.Second):
			t.Fatal("the page gathered no candidates in 10 s")
		}
	}
	// The page checks, and gets nowhere.
	deadline := time.Now().Add(10 * time.Second)
	for dropped.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("the page's checks didn't come (ICE %s)", p.pc.ICEConnectionState())
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case <-p.opened:
		t.Fatal("the channel opened through the firewall")
	case <-time.After(1500 * time.Millisecond):
	}
	if n := e.srv.Status().Connections; n != 0 {
		t.Fatalf("%d connections through the firewall", n)
	}
	return p, answerText(t, p.pc.LocalDescription().SDP)
}

// A page that can't reach the proxy first: its answer makes the proxy
// knock, the firewall lets the page's checks in from then on, and the
// channel opens and runs Wisp v2. The page's 127.0.0.1 candidate is given
// as an mDNS name, as Safari shows it.
func TestKnockOpensFirewall(t *testing.T) {
	e, dropped := startFirewalledEntry(t)
	p, text := startBlockedPage(t, e, dropped)
	t.Logf("the page's answer: %s", text)
	ipv4 := regexp.MustCompile(`127\.0\.0\.1:\d+`)
	if !ipv4.MatchString(text) {
		t.Fatalf("no 127.0.0.1 candidate in %s", text)
	}
	text = ipv4.ReplaceAllStringFunc(text, func(c string) string { return pageName + c[len("127.0.0.1"):] })
	a, err := rtc.ParseAnswer(text)
	if err != nil {
		t.Fatal(err)
	}
	res := &fakeResolver{addrs: map[string][]netip.Addr{pageName: {netip.MustParseAddr("127.0.0.1")}}}
	go e.socks.Knock(context.Background(), a, res.resolve)

	select {
	case <-p.opened:
	case <-time.After(20 * time.Second):
		t.Fatalf("no channel in 20 s after the knock (ICE %s, connection %s)", p.pc.ICEConnectionState(), p.pc.ConnectionState())
	}
	if !e.logs.wait("answered a knock", 3*time.Second) {
		t.Errorf("the page's answer to the knock wasn't logged:\n%s", e.logs.all())
	}

	info, err := wisp.ParseInfo(p.expect(wisp.TypeInfo, 0).Payload)
	if err != nil || info.Major != 2 {
		t.Fatalf("INFO %+v %v", info, err)
	}
	p.send(wisp.MarshalInfo(wisp.Info{Major: 2}))
	p.expect(wisp.TypeContinue, 0)
	p.send(wisp.MarshalConnect(1, wisp.Connect{StreamType: wisp.StreamTCP, Port: uint16(e.echo), Host: "127.0.0.1"}))
	p.expect(wisp.TypeContinue, 1)
	p.send(wisp.MarshalData(1, []byte("through the firewall")))
	if got := p.expect(wisp.TypeData, 1); string(got.Payload) != "through the firewall" {
		t.Fatalf("echo %q", got.Payload)
	}
	if n := e.srv.Status().Connections; n != 1 {
		t.Errorf("%d connections", n)
	}
}

// A page whose certificate isn't its answer's is dropped after the DTLS
// handshake's certificate, with a log line; a page that pasted no answer
// isn't checked (the other tests).
func TestKnockWrongCertificate(t *testing.T) {
	e, dropped := startFirewalledEntry(t)
	p, text := startBlockedPage(t, e, dropped)
	other := sha256.Sum256([]byte("another certificate"))
	a, err := rtc.ParseAnswer(text)
	if err != nil {
		t.Fatal(err)
	}
	a.Fingerprint = other
	go e.socks.Knock(context.Background(), a, nil)

	if !e.logs.wait("the page's certificate isn't the one in its answer (page "+a.Ufrag+"); dropped", 20*time.Second) {
		t.Fatalf("no refusal logged (ICE %s, connection %s):\n%s", p.pc.ICEConnectionState(), p.pc.ConnectionState(), e.logs.all())
	}
	select {
	case <-p.opened:
		t.Fatal("the channel opened with the wrong certificate")
	case <-time.After(time.Second):
	}
	if n := e.srv.Status().Connections; n != 0 {
		t.Errorf("%d connections", n)
	}
}

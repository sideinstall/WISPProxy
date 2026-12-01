package rtc_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/webrtc/v4"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/rtc"
	"github.com/sideinstall/WISPProxy/server"
	"github.com/sideinstall/WISPProxy/wisp"
)

// testLogf logs through t until the test ends.
func testLogf(t *testing.T) func(string, ...any) {
	var mu sync.Mutex
	done := false
	t.Cleanup(func() {
		mu.Lock()
		done = true
		mu.Unlock()
	})
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if !done {
			t.Logf(format, args...)
		}
	}
}

func echoServer(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

type entry struct {
	state *rtc.State
	addr  netip.AddrPort
	srv   *server.Server
	echo  int
}

// startEntry runs a relay whose config allows a local TCP echo server, and
// its WebRTC entry on a loopback UDP socket.
func startEntry(t *testing.T, from []netip.Prefix) *entry {
	t.Helper()
	e := &entry{echo: echoServer(t)}
	cfg, err := config.Parse(fmt.Sprintf("[[allow.tailnet]]\ncidr = \"127.0.0.1\"\nports = [\"%d\"]", e.echo))
	if err != nil {
		t.Fatal(err)
	}
	logf := testLogf(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	e.srv = server.New(server.Options{Config: cfg, Logf: logf, RTC: &server.RTCInfo{Port: int(e.addr.Port())}})
	if e.state, err = rtc.NewState(); err != nil {
		t.Fatal(err)
	}
	r := rtc.NewServer(rtc.Options{
		State:   e.state,
		From:    from,
		Serve:   func(ch *rtc.Channel, remote string) { e.srv.ServeChannel(ch, remote) },
		Logf:    logf,
		Verbose: true,
	})
	go r.Serve(pc)
	t.Cleanup(func() {
		r.Close()
		pc.Close()
	})
	return e
}

// offer is what the page takes from the link (web/src/lib/helper-link.ts).
type offer struct {
	ufrag, pwd, fingerprint string
	candidates              []netip.AddrPort
}

var rtcParam = regexp.MustCompile(`^([A-Za-z0-9]{4,32})\.([A-Za-z0-9]{22,64})\.([A-Za-z0-9_-]{43})$`)

func parseLink(t *testing.T, link string) offer {
	t.Helper()
	_, hash, _ := strings.Cut(link, "#")
	_, query, ok := strings.Cut(hash, "?")
	if !ok || !strings.HasPrefix(hash, "/settings?") {
		t.Fatalf("link %s", link)
	}
	params, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	m := rtcParam.FindStringSubmatch(params.Get("rtc"))
	if m == nil {
		t.Fatalf("rtc=%q", params.Get("rtc"))
	}
	bin, err := base64.RawURLEncoding.DecodeString(m[3])
	if err != nil {
		t.Fatal(err)
	}
	hex := make([]string, len(bin))
	for i, b := range bin {
		hex[i] = fmt.Sprintf("%02X", b)
	}
	o := offer{ufrag: m[1], pwd: m[2], fingerprint: strings.Join(hex, ":")}
	for _, s := range strings.Split(params.Get("relay"), ",") {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			t.Fatalf("relay=%q: %v", s, err)
		}
		o.candidates = append(o.candidates, ap)
	}
	return o
}

// offerSDP builds the proxy's offer exactly as the page's offerSdp does
// (web/src/lib/helper-rtc.ts).
func offerSDP(o offer, session int64) string {
	lines := []string{
		"v=0",
		fmt.Sprintf("o=- %d 2 IN IP4 127.0.0.1", session),
		"s=-",
		"t=0 0",
		"a=group:BUNDLE 0",
		"a=ice-lite",
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
		"c=IN IP4 0.0.0.0",
		"a=ice-ufrag:" + o.ufrag,
		"a=ice-pwd:" + o.pwd,
		"a=fingerprint:sha-256 " + o.fingerprint,
		"a=setup:passive",
		"a=mid:0",
		"a=sctp-port:5000",
		"a=max-message-size:262144",
	}
	for i, c := range o.candidates {
		lines = append(lines, fmt.Sprintf("a=candidate:%d 1 udp %d %s %d typ host", i+1, 2130706431-i, c.Addr(), c.Port()))
	}
	lines = append(lines, "a=end-of-candidates")
	return strings.Join(lines, "\r\n") + "\r\n"
}

// page is a browser's side, played by pion/webrtc: it answers the offer
// and opens the negotiated channel, as openHelperChannel does.
type page struct {
	t    *testing.T
	pc   *webrtc.PeerConnection
	dc   *webrtc.DataChannel
	msgs chan []byte
}

func openPage(t *testing.T, link string) *page {
	t.Helper()
	o := parseLink(t, link)
	var se webrtc.SettingEngine
	se.SetIncludeLoopbackCandidate(true)
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	se.SetInterfaceFilter(func(name string) bool { return strings.HasPrefix(name, "lo") })
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	negotiated, id, ordered := true, uint16(0), true
	dc, err := pc.CreateDataChannel("siw", &webrtc.DataChannelInit{Negotiated: &negotiated, ID: &id, Ordered: &ordered})
	if err != nil {
		t.Fatal(err)
	}
	p := &page{t: t, pc: pc, dc: dc, msgs: make(chan []byte, 1024)}
	opened := make(chan struct{})
	dc.OnOpen(func() { close(opened) })
	dc.OnMessage(func(m webrtc.DataChannelMessage) { p.msgs <- m.Data })
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offerSDP(o, time.Now().UnixMilli())}); err != nil {
		t.Fatal(err)
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.SetLocalDescription(answer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opened:
	case <-time.After(20 * time.Second):
		t.Fatalf("no channel in 20 s (ICE %s, connection %s)", pc.ICEConnectionState(), pc.ConnectionState())
	}
	return p
}

func (p *page) send(msg []byte) {
	p.t.Helper()
	if err := p.dc.Send(msg); err != nil {
		p.t.Fatal(err)
	}
}

func (p *page) recv() wisp.Packet {
	p.t.Helper()
	select {
	case msg := <-p.msgs:
		pkt, err := wisp.Parse(msg)
		if err != nil {
			p.t.Fatal(err)
		}
		return pkt
	case <-time.After(10 * time.Second):
		p.t.Fatal("no message in 10 s")
	}
	return wisp.Packet{}
}

func (p *page) expect(typ byte, stream uint32) wisp.Packet {
	p.t.Helper()
	pkt := p.recv()
	if pkt.Type != typ || pkt.Stream != stream {
		p.t.Fatalf("got %+v, want type 0x%02x on stream %d", pkt, typ, stream)
	}
	return pkt
}

func TestWispOverWebRTC(t *testing.T) {
	e := startEntry(t, nil)
	link := rtc.Link(rtc.DefaultSite, []netip.AddrPort{e.addr}, e.state)
	p := openPage(t, link)

	// Wisp v2, the server's INFO first.
	info, err := wisp.ParseInfo(p.expect(wisp.TypeInfo, 0).Payload)
	if err != nil || info.Major != 2 || !info.HasSockets() || !info.Has(wisp.ExtStreamOpenConfirm) {
		t.Fatalf("INFO %+v %v", info, err)
	}
	p.send(wisp.MarshalInfo(wisp.Info{Major: 2, Extensions: []wisp.Extension{wisp.SocketsInfo()}}))
	credit, _ := wisp.ParseContinue(p.expect(wisp.TypeContinue, 0).Payload)
	if credit != server.DefaultBufferPackets {
		t.Errorf("credit %d", credit)
	}
	if st := e.srv.Status(); st.Connections != 1 || st.RTC == nil || st.RTC.Port != int(e.addr.Port()) {
		t.Errorf("status %+v", st)
	}

	// The same rules as a WebSocket's.
	p.send(wisp.MarshalConnect(9, wisp.Connect{StreamType: wisp.StreamTCP, Port: 22, Host: "127.0.0.1"}))
	if reason, _ := wisp.ParseClose(p.expect(wisp.TypeClose, 9).Payload); reason != wisp.ReasonBlocked {
		t.Errorf("closed with %s", wisp.ReasonString(reason))
	}

	// A TCP stream to the echo server, data both ways.
	p.send(wisp.MarshalConnect(1, wisp.Connect{StreamType: wisp.StreamTCP, Port: uint16(e.echo), Host: "127.0.0.1"}))
	credit, _ = wisp.ParseContinue(p.expect(wisp.TypeContinue, 1).Payload)
	p.send(wisp.MarshalData(1, []byte("hello over WebRTC")))
	if got := p.expect(wisp.TypeData, 1); string(got.Payload) != "hello over WebRTC" {
		t.Fatalf("echo %q", got.Payload)
	}
	// More than one SCTP packet per message, and more than a buffer's worth.
	var sent, got bytes.Buffer
	for i := range 400 {
		for credit == 0 {
			pkt := p.recv()
			switch pkt.Type {
			case wisp.TypeContinue:
				credit, _ = wisp.ParseContinue(pkt.Payload)
			case wisp.TypeData:
				got.Write(pkt.Payload)
			default:
				t.Fatalf("got %+v", pkt)
			}
		}
		chunk := bytes.Repeat([]byte{byte(i)}, 3000)
		sent.Write(chunk)
		p.send(wisp.MarshalData(1, chunk))
		credit--
	}
	for got.Len() < sent.Len() {
		pkt := p.recv()
		if pkt.Type == wisp.TypeData {
			got.Write(pkt.Payload)
		}
	}
	if !bytes.Equal(got.Bytes(), sent.Bytes()) {
		t.Fatal("echoed data differs")
	}

	// The page leaving ends the session.
	p.pc.Close()
	deadline := time.Now().Add(10 * time.Second)
	for e.srv.Status().Connections != 0 {
		if time.Now().After(deadline) {
			t.Fatal("session still open after the page left")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSeveralPages(t *testing.T) {
	e := startEntry(t, nil)
	link := rtc.Link(rtc.DefaultSite, []netip.AddrPort{e.addr}, e.state)
	a, b := openPage(t, link), openPage(t, link)
	for _, p := range []*page{a, b} {
		p.expect(wisp.TypeInfo, 0)
		p.send(wisp.MarshalInfo(wisp.Info{Major: 2}))
		p.expect(wisp.TypeContinue, 0)
	}
	if n := e.srv.Status().Connections; n != 2 {
		t.Errorf("%d connections", n)
	}
}

// check sends a STUN binding request to the entry and returns the answer,
// or nil if none comes.
func check(t *testing.T, to netip.AddrPort, username, pwd string) *stun.Message {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.NewUsername(username),
		stun.NewShortTermIntegrity(pwd), stun.Fingerprint)
	if _, err := conn.Write(req.Raw); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	resp := &stun.Message{Raw: buf[:n]}
	if err := resp.Decode(); err != nil {
		t.Fatal(err)
	}
	if resp.TransactionID != req.TransactionID {
		t.Fatal("another transaction")
	}
	var mapped stun.XORMappedAddress
	if err := mapped.GetFrom(resp); err != nil {
		t.Fatal(err)
	}
	local := conn.LocalAddr().(*net.UDPAddr)
	if !mapped.IP.Equal(local.IP) || mapped.Port != local.Port {
		t.Errorf("XOR-MAPPED-ADDRESS %v, want %v", mapped, local)
	}
	if err := stun.NewShortTermIntegrity(pwd).Check(resp); err != nil {
		t.Errorf("MESSAGE-INTEGRITY: %v", err)
	}
	if err := stun.Fingerprint.Check(resp); err != nil {
		t.Errorf("FINGERPRINT: %v", err)
	}
	return resp
}

func TestSTUN(t *testing.T) {
	e := startEntry(t, nil)
	st := e.state
	if resp := check(t, e.addr, st.Ufrag+":page1", st.Pwd); resp == nil || resp.Type != stun.BindingSuccess {
		t.Fatalf("no answer to a good check: %v", resp)
	}
	if resp := check(t, e.addr, st.Ufrag+":page2", "a-wrong-password-of-24ch"); resp != nil {
		t.Error("answered a check with the wrong password")
	}
	if resp := check(t, e.addr, "otherufrg:page3", st.Pwd); resp != nil {
		t.Error("answered a check for another ufrag")
	}
	if resp := check(t, e.addr, st.Ufrag+":", st.Pwd); resp != nil {
		t.Error("answered a check without the page's ufrag")
	}

	// From an address --rtc-from doesn't allow: no answer either.
	f := startEntry(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if resp := check(t, f.addr, f.state.Ufrag+":page1", f.state.Pwd); resp != nil {
		t.Error("answered a check from outside --rtc-from")
	}
}

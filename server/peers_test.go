package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/wisp"
)

type fakePeers struct {
	source string
	peers  []Peer
	err    error
	delay  time.Duration // each listing takes this long

	mu    sync.Mutex
	calls int
}

func (f *fakePeers) Source() string { return f.source }

func (f *fakePeers) Peers(context.Context) ([]Peer, error) {
	f.mu.Lock()
	f.calls++
	peers, err := f.peers, f.err
	f.mu.Unlock()
	time.Sleep(f.delay)
	return peers, err
}

// set changes what the next listing returns.
func (f *fakePeers) set(peers []Peer, err error) {
	f.mu.Lock()
	f.peers, f.err = peers, err
	f.mu.Unlock()
}

func (f *fakePeers) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func peer(ip, name, os string, online bool) Peer {
	return Peer{IP: netip.MustParseAddr(ip), Name: name, OS: os, Online: online}
}

type peersFixture struct {
	srv  *Server
	url  string
	echo int
}

// newPeersServer allows 100.64.0.0/10, 192.168.1.0/24 and a local echo
// server, and has 192.168.1.2 and 100.100.100.100 as its own addresses.
func newPeersServer(t *testing.T, src PeerSource) *peersFixture {
	t.Helper()
	f := &peersFixture{echo: echoServer(t)}
	cfg, err := config.Parse(fmt.Sprintf(`
		[access]
		allowed_origins = ["%s"]
		[[allow.tailnet]]
		cidr = "100.64.0.0/10"
		ports = ["49152-65535"]
		[[allow.tailnet]]
		cidr = "192.168.1.0/24"
		ports = ["62078"]
		[[allow.tailnet]]
		cidr = "127.0.0.1"
		ports = ["%d"]
	`, testOrigin, f.echo))
	if err != nil {
		t.Fatal(err)
	}
	f.srv = New(Options{Config: cfg, Logf: testLogf(t), Peers: src})
	f.srv.ownAddrs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr("100.100.100.100")}
	}
	hs := httptest.NewServer(f.srv)
	t.Cleanup(hs.Close)
	f.url = "ws" + strings.TrimPrefix(hs.URL, "http") + "/wisp/"
	return f
}

// infoClient connects with Wisp v2 and the relay information extension.
func (f *peersFixture) infoClient(t *testing.T) *client {
	t.Helper()
	c, info := newV2Client(t, f.url, wisp.RelayInfo())
	if !info.HasRelayInfo() {
		t.Fatalf("server INFO %+v lacks the relay information extension", info)
	}
	return c
}

// expectInfo reads the next packet: an answer of type typ on stream 0.
func (c *client) expectInfo(typ byte) []byte {
	c.t.Helper()
	p := c.recv()
	if p.Type != typ || p.Stream != 0 {
		c.t.Fatalf("got %+v, want type 0x%02x on stream 0", p, typ)
	}
	return p.Payload
}

// listPeers sends PEERS and decodes the answer.
func (c *client) listPeers() (PeerList, []byte) {
	c.t.Helper()
	c.send(wisp.MarshalPeers(nil))
	body := c.expectInfo(wisp.TypePeers)
	var list PeerList
	if err := json.Unmarshal(body, &list); err != nil {
		c.t.Fatalf("PEERS %s: %v", body, err)
	}
	return list, body
}

func TestPeersOnlyInTheSession(t *testing.T) {
	src := &fakePeers{source: "tailnet", peers: []Peer{peer("100.101.102.103", "iphone171", "iOS", true)}}
	f := newPeersServer(t, src)

	// /api/peers is gone: the list maps out the network behind the relay,
	// and a page asks for it in its Wisp session instead.
	for _, method := range []string{"GET", "OPTIONS"} {
		req := httptest.NewRequest(method, "/api/peers", nil)
		req.Header.Set("Origin", testOrigin)
		w := httptest.NewRecorder()
		f.srv.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s /api/peers: %d", method, w.Code)
		}
	}

	// Without the extension, PEERS and STATUS are ignored.
	plain, info := newV2Client(t, f.url, wisp.SocketsInfo())
	if !info.HasRelayInfo() {
		t.Errorf("server INFO %+v lacks the relay information extension", info)
	}
	plain.send(wisp.MarshalPeers(nil))
	plain.send(wisp.MarshalStatus(nil))
	plain.expectNothingElse(1, f.echo)
	// And so are they on a stream other than 0.
	c := f.infoClient(t)
	c.send(wisp.Packet{Type: wisp.TypePeers, Stream: 7}.Marshal())
	c.expectNothingElse(1, f.echo)
	if n := src.count(); n != 0 {
		t.Errorf("ignored requests listed peers %d times", n)
	}

	if list, _ := c.listPeers(); list.Source != "tailnet" || len(list.Peers) != 1 {
		t.Errorf("list %+v", list)
	}
}

func TestPeersFilterSortDedup(t *testing.T) {
	f := newPeersServer(t, &fakePeers{source: "mdns", peers: []Peer{
		peer("100.101.102.103", "iphone171", "iOS", true),
		peer("192.168.1.30", "Jos-iPhone", "iOS", true),
		peer("192.168.1.31", "", "", false),
		peer("192.168.1.31", "Living-Room", "tvOS", true), // fills in the entry above
		peer("192.168.1.30", "Other-Name", "", false),     // a duplicate adds nothing
		peer("::ffff:100.64.0.9", "alpha", "", false),
		peer("10.0.0.5", "not-allowed", "iOS", true),
		peer("fd7a:115c:a1e0::1", "ipv6", "iOS", true),
		peer("192.168.1.2", "the-relay", "macOS", true),
		peer("100.100.100.100", "the-relay-tailnet", "linux", true),
	}})
	list, body := f.infoClient(t).listPeers()
	want := []Peer{
		peer("100.64.0.9", "alpha", "", false),
		peer("100.101.102.103", "iphone171", "iOS", true),
		peer("192.168.1.30", "Jos-iPhone", "iOS", true),
		peer("192.168.1.31", "Living-Room", "tvOS", true),
	}
	if list.Source != "mdns" || list.Error != "" || !reflect.DeepEqual(list.Peers, want) {
		t.Errorf("got %+v\nwant %+v", list, want)
	}

	// The exact shape the page reads.
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 || raw["source"] != "mdns" {
		t.Errorf("keys %v", raw)
	}
	first := raw["peers"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(first, map[string]any{"ip": "100.64.0.9", "name": "alpha", "os": "", "online": false}) {
		t.Errorf("peer %v", first)
	}
}

func TestPeersDiscoveryError(t *testing.T) {
	f := newPeersServer(t, &fakePeers{source: "mdns", err: errors.New("no up, multicast-capable network interface")})
	list, body := f.infoClient(t).listPeers()
	if list.Source != "mdns" || list.Error == "" || len(list.Peers) != 0 {
		t.Errorf("list %+v", list)
	}
	if !strings.Contains(string(body), `"peers":[]`) {
		t.Errorf("peers isn't an empty array: %s", body)
	}
}

func TestPeersNoSource(t *testing.T) {
	if _, body := newPeersServer(t, nil).infoClient(t).listPeers(); string(body) != `{"source":"none","peers":[]}` {
		t.Errorf("body %s", body)
	}
}

func TestPeersSelfKeepsOwnAddress(t *testing.T) {
	f := newPeersServer(t, &fakePeers{source: "self", peers: []Peer{peer("192.168.1.2", "this-iphone", "iOS", true)}})
	if list, _ := f.infoClient(t).listPeers(); len(list.Peers) != 1 || list.Peers[0].Name != "this-iphone" {
		t.Errorf("list %+v", list)
	}
}

func TestPeersMerged(t *testing.T) {
	tailnet := &fakePeers{source: "tailnet", peers: []Peer{
		peer("100.101.102.103", "iphone171", "iOS", true),
		peer("192.168.1.40", "seen-twice", "iOS", false),
	}}
	lan := &fakePeers{source: "mdns", peers: []Peer{
		peer("192.168.1.30", "Jos-iPhone", "iOS", true),
		peer("192.168.1.40", "", "", true), // the same address: one entry, the tailnet's first
	}}
	f := newPeersServer(t, MergePeers(ViaSource{"tailnet", tailnet}, ViaSource{"lan", lan}))
	c := f.infoClient(t)
	list, body := c.listPeers()
	want := []Peer{
		{IP: netip.MustParseAddr("100.101.102.103"), Name: "iphone171", OS: "iOS", Online: true, Via: "tailnet"},
		{IP: netip.MustParseAddr("192.168.1.30"), Name: "Jos-iPhone", OS: "iOS", Online: true, Via: "lan"},
		{IP: netip.MustParseAddr("192.168.1.40"), Name: "seen-twice", OS: "iOS", Online: true, Via: "tailnet"},
	}
	if list.Source != "tailnet+mdns" || list.Error != "" || !reflect.DeepEqual(list.Peers, want) {
		t.Errorf("got %+v\nwant %+v", list, want)
	}
	if !strings.Contains(string(body), `{"ip":"192.168.1.30","name":"Jos-iPhone","os":"iOS","online":true,"via":"lan"}`) {
		t.Errorf("body %s", body)
	}

	// One source failing still lists the other's.
	lan.set(nil, errors.New("no up, multicast-capable network interface"))
	if list, _ = c.listPeers(); list.Error != "mdns: no up, multicast-capable network interface" || len(list.Peers) != 2 {
		t.Errorf("list %+v", list)
	}
}

func TestStatusPacket(t *testing.T) {
	f := newPeersServer(t, &fakePeers{source: "tailnet"})
	c := f.infoClient(t)
	c.send(wisp.MarshalStatus(nil))
	body := c.expectInfo(wisp.TypeStatus)
	var st Status
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	if st.Name != "wispproxy" || st.Version != Version || st.Outbound != OutboundCustom || st.Inbound != InboundCustom || st.Mode != "direct" ||
		st.Connections != 1 || st.Limits.MaxStreams != 256 || st.RTC != nil {
		t.Errorf("status %s", body)
	}
	if !strings.HasPrefix(string(body), `{"name":"wispproxy","version":"0.3.0","outbound":"custom","inbound":"custom",`) {
		t.Errorf("status %s", body)
	}

	// A pairing relay says so.
	b, _ := json.Marshal(New(Options{Outbound: OutboundPair, Inbound: InboundSelf, RTC: &RTCInfo{Port: 50891}}).Status())
	if !strings.Contains(string(b), `"outbound":"pair","inbound":"self"`) || !strings.Contains(string(b), `"rtc":{"port":50891}`) {
		t.Errorf("status %s", b)
	}
}

// STATUS carries the session's addresses: the WebSocket came in on
// 127.0.0.1, loopback, so relay_ip is the default route's address.
func TestStatusSession(t *testing.T) {
	route := func() (netip.Addr, error) { return netip.MustParseAddr("192.0.2.10"), nil }
	url, _, _ := socketServer(t, "", SocketHooks{DefaultRoute: route})
	c, _ := newV2Client(t, url, wisp.RelayInfo())
	c.send(wisp.MarshalStatus(nil))
	body := c.expectInfo(wisp.TypeStatus)
	if !strings.HasSuffix(string(body), `,"session":{"relay_ip":"192.0.2.10","peer_ip":"127.0.0.1"}}`) {
		t.Errorf("status %s", body)
	}

	// No default route: relay_ip is left out.
	url, _, _ = socketServer(t, "", SocketHooks{DefaultRoute: func() (netip.Addr, error) { return netip.Addr{}, errors.New("no route") }})
	c, _ = newV2Client(t, url, wisp.RelayInfo())
	c.send(wisp.MarshalStatus(nil))
	if body := c.expectInfo(wisp.TypeStatus); !strings.HasSuffix(string(body), `,"session":{"peer_ip":"127.0.0.1"}}`) {
		t.Errorf("status %s", body)
	}

	// Status alone, not a session's: none.
	if b, _ := json.Marshal(New(Options{}).Status()); strings.Contains(string(b), "session") {
		t.Errorf("status %s", b)
	}
}

func TestSessionInfo(t *testing.T) {
	route := netip.MustParseAddr("192.0.2.10")
	var routeErr error
	srv := New(Options{
		Sockets:   SocketHooks{DefaultRoute: func() (netip.Addr, error) { return route, routeErr }},
		Loopbacks: []netip.Addr{netip.MustParseAddr("10.7.0.1")},
	})
	a := func(s string) netip.Addr {
		addr, _ := netip.ParseAddr(s) // "": invalid, unknown
		return addr
	}
	for _, tc := range []struct {
		local, peer   string
		relay, peerIP string
	}{
		{"192.0.2.20", "192.0.2.30", "192.0.2.20", "192.0.2.30"},
		{"::ffff:192.0.2.20", "::ffff:192.0.2.30", "192.0.2.20", "192.0.2.30"},
		{"fe80::1%en0", "fe80::2%en0", "fe80::1", "fe80::2"},
		{"2001:db8::1", "2001:db8::2", "2001:db8::1", "2001:db8::2"},
		{"100.64.0.1", "100.64.0.2", "100.64.0.1", "100.64.0.2"},
		// Unspecified or loopback: the default route's.
		{"0.0.0.0", "192.0.2.30", "192.0.2.10", "192.0.2.30"},
		{"::", "192.0.2.30", "192.0.2.10", "192.0.2.30"},
		{"127.0.0.1", "127.0.0.1", "192.0.2.10", "127.0.0.1"},
		{"::1", "::1", "192.0.2.10", "::1"},
		// Through LocalDevVPN's loop: never relay_ip.
		{"10.7.0.1", "10.7.0.1", "192.0.2.10", "10.7.0.1"},
		{"::ffff:10.7.0.1", "10.7.0.1", "192.0.2.10", "10.7.0.1"},
		{"10.7.0.2", "10.7.0.1", "10.7.0.2", "10.7.0.1"},
		// Unknown: left out.
		{"", "192.0.2.30", "", "192.0.2.30"},
		{"192.0.2.20", "", "192.0.2.20", ""},
	} {
		info := srv.sessionInfo(a(tc.local), a(tc.peer))
		if info == nil || info.RelayIP != tc.relay || info.PeerIP != tc.peerIP {
			t.Errorf("%q from %q: %+v", tc.local, tc.peer, info)
		}
	}
	if info := srv.sessionInfo(netip.Addr{}, netip.Addr{}); info != nil {
		t.Errorf("nothing known: %+v", info)
	}
	// No default route, or a loopback one: relay_ip is left out.
	for _, r := range []struct {
		addr netip.Addr
		err  error
	}{{netip.Addr{}, errors.New("no route")}, {netip.MustParseAddr("127.0.0.1"), nil}, {netip.MustParseAddr("10.7.0.1"), nil}} {
		route, routeErr = r.addr, r.err
		if info := srv.sessionInfo(a("0.0.0.0"), netip.Addr{}); info != nil {
			t.Errorf("route %v %v: %+v", r.addr, r.err, info)
		}
		if info := srv.sessionInfo(a("127.0.0.1"), a("127.0.0.1")); info == nil || info.RelayIP != "" || info.PeerIP != "127.0.0.1" {
			t.Errorf("route %v %v: %+v", r.addr, r.err, info)
		}
	}
}

// Answers come in the order of the requests, even when a PEERS browse
// takes a while and the STATUS after it is at hand.
func TestRelayInfoOrder(t *testing.T) {
	src := &fakePeers{source: "mdns", delay: 300 * time.Millisecond, peers: []Peer{peer("192.168.1.30", "Jos-iPhone", "iOS", true)}}
	f := newPeersServer(t, src)
	c := f.infoClient(t)
	order := []byte{wisp.TypePeers, wisp.TypeStatus, wisp.TypeStatus, wisp.TypePeers, wisp.TypeStatus}
	for _, typ := range order {
		c.send(wisp.Packet{Type: typ}.Marshal())
	}
	// Other packets aren't held back by them.
	c.connect(1, "127.0.0.1", f.echo)
	c.expectOpen(1)
	for i, typ := range order {
		body := c.expectInfo(typ)
		if typ == wisp.TypePeers && !strings.Contains(string(body), "Jos-iPhone") {
			t.Errorf("answer %d: %s", i, body)
		}
	}
}

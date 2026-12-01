package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/config"
)

type fakePeers struct {
	source string
	peers  []Peer
	err    error
	calls  int
}

func (f *fakePeers) Source() string { return f.source }

func (f *fakePeers) Peers(context.Context) ([]Peer, error) {
	f.calls++
	return f.peers, f.err
}

func peer(ip, name, os string, online bool) Peer {
	return Peer{IP: netip.MustParseAddr(ip), Name: name, OS: os, Online: online}
}

// newPeersServer allows 100.64.0.0/10 and 192.168.1.0/24, and has
// 192.168.1.2 and 100.100.100.100 as its own addresses.
func newPeersServer(t *testing.T, src PeerSource) *Server {
	t.Helper()
	cfg, err := config.Parse(`
		[access]
		allowed_origins = ["` + testOrigin + `"]
		[[allow.tailnet]]
		cidr = "100.64.0.0/10"
		ports = ["49152-65535"]
		[[allow.tailnet]]
		cidr = "192.168.1.0/24"
		ports = ["62078"]
	`)
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{Config: cfg, Logf: testLogf(t), Peers: src})
	s.ownAddrs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr("100.100.100.100")}
	}
	return s
}

func getPeers(s *Server, method, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/peers", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func decodePeers(t *testing.T, w *httptest.ResponseRecorder) PeerList {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type %q", ct)
	}
	var list PeerList
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	return list
}

func TestPeersOriginAndCORS(t *testing.T) {
	src := &fakePeers{source: "tailnet", peers: []Peer{peer("100.101.102.103", "iphone171", "iOS", true)}}
	s := newPeersServer(t, src)

	for _, origin := range []string{"", "https://evil.example", "null"} {
		w := getPeers(s, "GET", origin)
		if w.Code != http.StatusForbidden {
			t.Errorf("origin %q: status %d", origin, w.Code)
		}
		if h := w.Header().Get("Access-Control-Allow-Origin"); h != "" {
			t.Errorf("origin %q: CORS header %q", origin, h)
		}
	}
	if src.calls != 0 {
		t.Errorf("refused requests listed peers %d times", src.calls)
	}

	w := getPeers(s, "GET", testOrigin)
	if h := w.Header().Get("Access-Control-Allow-Origin"); h != testOrigin {
		t.Errorf("CORS header %q", h)
	}
	if v := w.Header().Get("Vary"); v != "Origin" {
		t.Errorf("Vary %q", v)
	}
	if list := decodePeers(t, w); list.Source != "tailnet" || len(list.Peers) != 1 {
		t.Errorf("list %+v", list)
	}

	pre := getPeers(s, "OPTIONS", testOrigin)
	if pre.Code != http.StatusNoContent || pre.Header().Get("Access-Control-Allow-Methods") != "GET" ||
		pre.Header().Get("Access-Control-Allow-Origin") != testOrigin {
		t.Errorf("preflight: %d %v", pre.Code, pre.Header())
	}
	if w := getPeers(s, "POST", testOrigin); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}

func TestPeersFilterSortDedup(t *testing.T) {
	s := newPeersServer(t, &fakePeers{source: "mdns", peers: []Peer{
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
	w := getPeers(s, "GET", testOrigin)
	list := decodePeers(t, w)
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
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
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
	s := newPeersServer(t, &fakePeers{source: "mdns", err: errors.New("no up, multicast-capable network interface")})
	w := getPeers(s, "GET", testOrigin)
	list := decodePeers(t, w)
	if list.Source != "mdns" || list.Error == "" || len(list.Peers) != 0 {
		t.Errorf("list %+v", list)
	}
	if !strings.Contains(w.Body.String(), `"peers":[]`) {
		t.Errorf("peers isn't an empty array: %s", w.Body)
	}
}

func TestPeersNoSource(t *testing.T) {
	w := getPeers(newPeersServer(t, nil), "GET", testOrigin)
	if body := strings.TrimSpace(w.Body.String()); body != `{"source":"none","peers":[]}` {
		t.Errorf("body %s", body)
	}
}

func TestPeersSelfKeepsOwnAddress(t *testing.T) {
	s := newPeersServer(t, &fakePeers{source: "self", peers: []Peer{peer("192.168.1.2", "this-iphone", "iOS", true)}})
	list := decodePeers(t, getPeers(s, "GET", testOrigin))
	if len(list.Peers) != 1 || list.Peers[0].Name != "this-iphone" {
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
	s := newPeersServer(t, MergePeers(ViaSource{"tailnet", tailnet}, ViaSource{"lan", lan}))
	w := getPeers(s, "GET", testOrigin)
	list := decodePeers(t, w)
	want := []Peer{
		{IP: netip.MustParseAddr("100.101.102.103"), Name: "iphone171", OS: "iOS", Online: true, Via: "tailnet"},
		{IP: netip.MustParseAddr("192.168.1.30"), Name: "Jos-iPhone", OS: "iOS", Online: true, Via: "lan"},
		{IP: netip.MustParseAddr("192.168.1.40"), Name: "seen-twice", OS: "iOS", Online: true, Via: "tailnet"},
	}
	if list.Source != "tailnet+mdns" || list.Error != "" || !reflect.DeepEqual(list.Peers, want) {
		t.Errorf("got %+v\nwant %+v", list, want)
	}
	if !strings.Contains(w.Body.String(), `{"ip":"192.168.1.30","name":"Jos-iPhone","os":"iOS","online":true,"via":"lan"}`) {
		t.Errorf("body %s", w.Body)
	}

	// One source failing still lists the other's.
	lan.err, lan.peers = errors.New("no up, multicast-capable network interface"), nil
	list = decodePeers(t, getPeers(s, "GET", testOrigin))
	if list.Error != "mdns: no up, multicast-capable network interface" || len(list.Peers) != 2 {
		t.Errorf("list %+v", list)
	}
}

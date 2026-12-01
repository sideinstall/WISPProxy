package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/wisp"
)

func TestRoutingPath(t *testing.T) {
	subnets := []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"), // another node's subnet route
		netip.MustParsePrefix("0.0.0.0/0"),       // an exit node's: never counts
		netip.MustParsePrefix("::/0"),
	}
	type dest struct {
		addr   string
		byName bool
	}
	var (
		tailnetV4 = dest{"100.101.102.103", false}
		tailnetV6 = dest{"fd7a:115c:a1e0::1", false}
		mapped    = dest{"::ffff:100.64.0.9", false}
		subnet    = dest{"198.51.100.7", false}
		lan       = dest{"192.0.2.30", false}  // say, an iPhone on the host's LAN
		public    = dest{"203.0.113.10", true} // a resolved allow.internet host
		// A host name's address in a subnet route still leaves by the exit.
		publicInSubnet = dest{"198.51.100.8", true}
	)
	cases := []struct {
		name string
		r    routing
		want map[dest]Path
	}{
		{"no tailnet", routing{subnets: subnets}, map[dest]Path{
			tailnetV4: PathLocal, tailnetV6: PathLocal, subnet: PathLocal, lan: PathLocal, public: PathLocal,
		}},
		{"no tailnet, exit node ignored", routing{exitNode: true}, map[dest]Path{
			tailnetV4: PathLocal, lan: PathLocal, public: PathLocal,
		}},
		{"tailnet, local exit", routing{tailnet: true, subnets: subnets}, map[dest]Path{
			tailnetV4: PathTailnet, tailnetV6: PathTailnet, mapped: PathTailnet, subnet: PathTailnet,
			lan: PathLocal, public: PathLocal, publicInSubnet: PathLocal,
		}},
		{"tailnet without subnet routes", routing{tailnet: true}, map[dest]Path{
			tailnetV4: PathTailnet, subnet: PathLocal, lan: PathLocal,
		}},
		{"tailnet, exit node", routing{tailnet: true, subnets: subnets, exitNode: true}, map[dest]Path{
			tailnetV4: PathTailnet, tailnetV6: PathTailnet, subnet: PathTailnet,
			lan: PathExitNode, public: PathExitNode, publicInSubnet: PathExitNode,
		}},
	}
	for _, tc := range cases {
		for d, want := range tc.want {
			if got := tc.r.path(netip.MustParseAddr(d.addr), d.byName); got != want {
				t.Errorf("%s: %s (by name %v): %s, want %s", tc.name, d.addr, d.byName, got, want)
			}
		}
	}
}

// routeFixture is a relay with fake tailnet and local dialers that record
// where each destination went; both connect to the echo server.
type routeFixture struct {
	url  string
	srv  *Server
	echo int

	mu    sync.Mutex
	paths map[string]string // destination -> "tailnet" or "local"
	logs  []string

	exitErr error // what the fake exit node reports
}

func newRouteFixture(t *testing.T, tailnet, exitNode bool) *routeFixture {
	t.Helper()
	f := &routeFixture{echo: echoServer(t), paths: map[string]string{}}
	cfg, err := config.Parse(fmt.Sprintf(`
		[access]
		allowed_origins = [%q]
		[[allow.tailnet]]
		cidr = "100.64.0.0/10"
		ports = ["443"]
		[[allow.tailnet]]
		cidr = "198.51.100.0/24"
		ports = ["443"]
		[[allow.tailnet]]
		cidr = "192.0.2.0/24"
		ports = ["443"]
		[[allow.internet]]
		hosts = ["public.example.com"]
		ports = ["443"]
	`, testOrigin))
	if err != nil {
		t.Fatal(err)
	}
	direct := (&net.Dialer{}).DialContext
	recorder := func(path string) DialFunc {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			f.mu.Lock()
			f.paths[addr] = path
			f.mu.Unlock()
			return direct(ctx, network, fmt.Sprintf("127.0.0.1:%d", f.echo))
		}
	}
	logf := testLogf(t)
	opts := Options{
		Config:       cfg,
		DialInternet: recorder("local"),
		Lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("17.253.144.10")}, nil
		},
		Logf: func(format string, args ...any) {
			f.mu.Lock()
			f.logs = append(f.logs, fmt.Sprintf(format, args...))
			f.mu.Unlock()
			logf(format, args...)
		},
	}
	if tailnet {
		opts.DialTailnet = recorder("tailnet")
		opts.TailnetRoutes = func() []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("0.0.0.0/0")}
		}
	}
	if exitNode {
		opts.ExitNode = func(context.Context) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return "exit-1", f.exitErr
		}
	}
	f.srv = New(opts)
	hs := httptest.NewServer(f.srv)
	t.Cleanup(hs.Close)
	f.url = "ws" + strings.TrimPrefix(hs.URL, "http") + "/wisp/"
	return f
}

func (f *routeFixture) path(addr string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.paths[addr]
}

func (f *routeFixture) exitJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(f.srv.Status().Exit)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDialRouting(t *testing.T) {
	dests := []string{"100.101.102.103", "198.51.100.7", "192.0.2.30", "public.example.com"}
	cases := []struct {
		name             string
		tailnet, exit    bool
		want             []string // per destination
		mode, exitStatus string
	}{
		{"no tailnet", false, false, []string{"local", "local", "local", "local"}, "direct", `{"kind":"local"}`},
		{"tailnet, local exit", true, false, []string{"tailnet", "tailnet", "local", "local"}, "tailnet", `{"kind":"local"}`},
		{"tailnet, exit node", true, true, []string{"tailnet", "tailnet", "tailnet", "tailnet"}, "tailnet", `{"kind":"tailscale","node":"exit-1","online":true}`},
	}
	for _, tc := range cases {
		f := newRouteFixture(t, tc.tailnet, tc.exit)
		c := newClient(t, f.url)
		for i, host := range dests {
			id := uint32(i + 1)
			c.connect(id, host, 443)
			c.expectOpen(id)
		}
		for i, addr := range []string{"100.101.102.103:443", "198.51.100.7:443", "192.0.2.30:443", "17.253.144.10:443"} {
			if got := f.path(addr); got != tc.want[i] {
				t.Errorf("%s: %s dialed %q, want %q", tc.name, dests[i], got, tc.want[i])
			}
		}
		if st := f.srv.Status(); st.Mode != tc.mode {
			t.Errorf("%s: mode %q", tc.name, st.Mode)
		}
		if got := f.exitJSON(t); got != tc.exitStatus {
			t.Errorf("%s: exit %s, want %s", tc.name, got, tc.exitStatus)
		}
	}
}

func TestExitNodeDownRefuses(t *testing.T) {
	f := newRouteFixture(t, true, true)
	f.mu.Lock()
	f.exitErr = errors.New("exit node exit-1 is offline")
	f.mu.Unlock()
	c := newClient(t, f.url)
	// What leaves by the exit is refused, never dialed from the host.
	c.connect(1, "192.0.2.30", 443)
	c.expectClose(1, wisp.ReasonUnreachable)
	c.connect(2, "public.example.com", 443)
	c.expectClose(2, wisp.ReasonUnreachable)
	if f.path("192.0.2.30:443") != "" || f.path("17.253.144.10:443") != "" {
		t.Error("dialed anyway")
	}
	// What the tailnet owns doesn't need the exit node.
	c.connect(3, "100.101.102.103", 443)
	c.expectOpen(3)
	c.connect(4, "198.51.100.7", 443)
	c.expectOpen(4)

	f.mu.Lock()
	logged := strings.Join(f.logs, "\n")
	f.mu.Unlock()
	if !strings.Contains(logged, "refused tcp 192.0.2.30:443 from") || !strings.Contains(logged, "exit node exit-1 is offline") {
		t.Errorf("log:\n%s", logged)
	}
	if got := f.exitJSON(t); got != `{"kind":"tailscale","node":"exit-1","online":false}` {
		t.Errorf("exit %s", got)
	}

	// An exit node needs a tailnet node; without one it is ignored.
	g := New(Options{ExitNode: func(context.Context) (string, error) { return "x", nil }})
	if g.Status().Exit.Kind != "local" {
		t.Error("an exit node without a tailnet node")
	}
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/wisp"
)

const testOrigin = "http://localhost:5173"

// testLogf logs through t until the test ends. Sessions outlive a test
// (httptest.Server.Close doesn't wait for hijacked WebSockets), and t.Logf
// after the end is a race.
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

// tcpServer runs handle for every connection until the test ends.
func tcpServer(t *testing.T, handle func(net.Conn)) (port int, conns *sync.WaitGroup) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conns = &sync.WaitGroup{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conns.Done()
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, conns
}

func echoServer(t *testing.T) int {
	port, _ := tcpServer(t, func(c net.Conn) { io.Copy(c, c) })
	return port
}

// closedPort is a port nothing listens on.
func closedPort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

type fixture struct {
	url     string
	echo    int
	closed  int
	bye     int
	byeDone *sync.WaitGroup
	srv     *Server
}

// newFixture starts a relay whose config allows the local echo server, a
// closed port, a server that says "bye" and hangs up, and a few fake
// internet names (resolved by a fake resolver).
func newFixture(t *testing.T, limits string) *fixture {
	t.Helper()
	f := &fixture{echo: echoServer(t), closed: closedPort(t)}
	f.bye, f.byeDone = tcpServer(t, func(c net.Conn) { c.Write([]byte("bye")) })
	text := fmt.Sprintf(`
		[access]
		allowed_origins = [%q]
		%s
		[[allow.tailnet]]
		cidr = "127.0.0.1"
		ports = ["%d", "%d", "%d"]
		[[allow.tailnet]]
		cidr = "192.0.2.1"
		ports = ["9"]
		[[allow.internet]]
		hosts = ["public.example.com", "rebind.example.com", "nx.example.com"]
		ports = ["443"]
	`, testOrigin, limits, f.echo, f.closed, f.bye)
	cfg, err := config.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	direct := (&net.Dialer{}).DialContext
	f.srv = New(Options{
		Config: cfg,
		Logf:   testLogf(t),
		Lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			switch host {
			case "public.example.com":
				return []netip.Addr{netip.MustParseAddr("17.253.144.10")}, nil
			case "rebind.example.com":
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		},
		DialInternet: func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch addr {
			case "17.253.144.10:443": // the "public" host is the echo server
				return direct(ctx, network, fmt.Sprintf("127.0.0.1:%d", f.echo))
			case "192.0.2.1:9": // never answers
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return direct(ctx, network, addr)
		},
	})
	hs := httptest.NewServer(f.srv)
	t.Cleanup(hs.Close)
	f.url = "ws" + strings.TrimPrefix(hs.URL, "http") + "/wisp/"
	return f
}

type client struct {
	t   *testing.T
	ws  *websocket.Conn
	buf uint32 // from the initial CONTINUE
}

func dialRaw(url, origin string, protocols ...string) (*websocket.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	return websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h, Subprotocols: protocols})
}

func newClient(t *testing.T, url string) *client {
	t.Helper()
	ws, _, err := dialRaw(url, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(1 << 20)
	t.Cleanup(func() { ws.CloseNow() })
	c := &client{t: t, ws: ws}
	p := c.recv()
	if p.Type != wisp.TypeContinue || p.Stream != 0 {
		t.Fatalf("first packet %+v, want CONTINUE on stream 0", p)
	}
	c.buf, _ = wisp.ParseContinue(p.Payload)
	return c
}

func (c *client) send(msg []byte) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageBinary, msg); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) recv() wisp.Packet {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, msg, err := c.ws.Read(ctx)
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	p, err := wisp.Parse(msg)
	if err != nil {
		c.t.Fatal(err)
	}
	return p
}

func (c *client) connect(id uint32, host string, port int) {
	c.send(wisp.MarshalConnect(id, wisp.Connect{StreamType: wisp.StreamTCP, Port: uint16(port), Host: host}))
}

// expectClose reads one packet and checks it's CLOSE with reason.
func (c *client) expectClose(id uint32, reason byte) {
	c.t.Helper()
	p := c.recv()
	if p.Type != wisp.TypeClose || p.Stream != id {
		c.t.Fatalf("got %+v, want CLOSE on stream %d", p, id)
	}
	if r, _ := wisp.ParseClose(p.Payload); r != reason {
		c.t.Fatalf("stream %d closed with %s, want %s", id, wisp.ReasonString(r), wisp.ReasonString(reason))
	}
}

// expectOpen reads the CONTINUE the relay sends once the stream is up.
func (c *client) expectOpen(id uint32) uint32 {
	c.t.Helper()
	p := c.recv()
	if p.Type != wisp.TypeContinue || p.Stream != id {
		c.t.Fatalf("got %+v, want CONTINUE on stream %d", p, id)
	}
	n, _ := wisp.ParseContinue(p.Payload)
	return n
}

func TestOriginCheck(t *testing.T) {
	f := newFixture(t, "")
	for _, origin := range []string{"", "https://evil.example", "null"} {
		_, resp, err := dialRaw(f.url, origin)
		if err == nil {
			t.Fatalf("origin %q accepted", origin)
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Errorf("origin %q: %v", origin, err)
		}
	}
	// A plain GET is told to use a WebSocket.
	resp, err := http.Get("http" + strings.TrimPrefix(f.url, "ws"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Errorf("plain GET: %d", resp.StatusCode)
	}
}

func TestEcho(t *testing.T) {
	f := newFixture(t, "")
	c := newClient(t, f.url)
	if c.buf != DefaultBufferPackets {
		t.Errorf("initial buffer %d", c.buf)
	}
	c.connect(1, "127.0.0.1", f.echo)
	if n := c.expectOpen(1); n != DefaultBufferPackets {
		t.Errorf("open credit %d", n)
	}
	c.send(wisp.MarshalData(1, []byte("hello")))
	p := c.recv()
	if p.Type != wisp.TypeData || string(p.Payload) != "hello" {
		t.Fatalf("got %+v", p)
	}
	st := f.srv.Status()
	if st.Connections != 1 || st.Streams != 1 || st.Mode != "direct" {
		t.Errorf("status %+v", st)
	}
	// Closing the stream frees it.
	c.send(wisp.MarshalClose(1, wisp.ReasonVoluntary))
	deadline := time.Now().Add(2 * time.Second)
	for f.srv.Status().Streams != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := f.srv.Status().Streams; n != 0 {
		t.Errorf("%d streams after CLOSE", n)
	}
}

// TestFlowControl sends far more than one buffer's worth, never exceeding
// the credit the relay hands out, and checks every byte comes back.
func TestFlowControl(t *testing.T) {
	f := newFixture(t, "")
	c := newClient(t, f.url)
	c.connect(7, "127.0.0.1", f.echo)
	credit := c.expectOpen(7)

	const packets, size = 2000, 1500
	var sent bytes.Buffer
	var got bytes.Buffer
	continues := 0
	for i := 0; i < packets; i++ {
		for credit == 0 {
			p := c.recv()
			switch p.Type {
			case wisp.TypeContinue:
				credit, _ = wisp.ParseContinue(p.Payload)
				continues++
			case wisp.TypeData:
				got.Write(p.Payload)
			default:
				t.Fatalf("unexpected %+v", p)
			}
		}
		chunk := bytes.Repeat([]byte{byte(i)}, size)
		sent.Write(chunk)
		c.send(wisp.MarshalData(7, chunk))
		credit--
	}
	for got.Len() < sent.Len() {
		p := c.recv()
		switch p.Type {
		case wisp.TypeData:
			got.Write(p.Payload)
		case wisp.TypeContinue:
			continues++
		default:
			t.Fatalf("unexpected %+v", p)
		}
	}
	if !bytes.Equal(got.Bytes(), sent.Bytes()) {
		t.Fatal("echoed data differs")
	}
	if continues == 0 {
		t.Error("never got a CONTINUE")
	}
}

func TestCloseReasons(t *testing.T) {
	f := newFixture(t, "[limits]\nconnect_timeout_ms = 200")
	c := newClient(t, f.url)
	cases := []struct {
		host   string
		port   int
		reason byte
	}{
		{"127.0.0.1", f.closed, wisp.ReasonRefused},
		{"127.0.0.1", 22, wisp.ReasonBlocked},           // address allowed, port not
		{"127.0.0.2", f.echo, wisp.ReasonBlocked},       // address not allowed
		{"localhost", f.echo, wisp.ReasonBlocked},       // host names need an internet rule
		{"rebind.example.com", 443, wisp.ReasonBlocked}, // allowed name, private address
		{"public.example.com", 80, wisp.ReasonBlocked},
		{"evil.example.com", 443, wisp.ReasonBlocked},
		{"nx.example.com", 443, wisp.ReasonUnreachable},
		{"192.0.2.1", 9, wisp.ReasonConnectTimeout},
		{"", 443, wisp.ReasonInvalid},
		{"127.0.0.1", 0, wisp.ReasonInvalid},
	}
	for i, tc := range cases {
		id := uint32(100 + i)
		c.connect(id, tc.host, tc.port)
		c.expectClose(id, tc.reason)
	}
	// UDP is off.
	c.send(wisp.MarshalConnect(200, wisp.Connect{StreamType: wisp.StreamUDP, Port: uint16(f.echo), Host: "127.0.0.1"}))
	c.expectClose(200, wisp.ReasonBlocked)
	// A malformed CONNECT.
	c.send(wisp.Packet{Type: wisp.TypeConnect, Stream: 201, Payload: []byte{1}}.Marshal())
	c.expectClose(201, wisp.ReasonInvalid)
}

func TestInternetHost(t *testing.T) {
	f := newFixture(t, "")
	c := newClient(t, f.url)
	c.connect(3, "Public.Example.com.", 443)
	c.expectOpen(3)
	c.send(wisp.MarshalData(3, []byte("via dns")))
	if p := c.recv(); p.Type != wisp.TypeData || string(p.Payload) != "via dns" {
		t.Fatalf("got %+v", p)
	}
}

func TestDestinationCloses(t *testing.T) {
	f := newFixture(t, "")
	c := newClient(t, f.url)
	c.connect(5, "127.0.0.1", f.bye)
	c.expectOpen(5)
	if p := c.recv(); p.Type != wisp.TypeData || string(p.Payload) != "bye" {
		t.Fatalf("got %+v", p)
	}
	c.expectClose(5, wisp.ReasonVoluntary)
}

func TestClientCloseFlushesAndHangsUp(t *testing.T) {
	received := make(chan string, 1)
	port, _ := tcpServer(t, func(c net.Conn) {
		b, _ := io.ReadAll(c) // until the relay hangs up
		received <- string(b)
	})
	cfg, err := config.Parse(fmt.Sprintf("[access]\nallowed_origins = [%q]\n[[allow.tailnet]]\ncidr = \"127.0.0.1\"\nports = [\"%d\"]", testOrigin, port))
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(New(Options{Config: cfg, Logf: testLogf(t)}))
	t.Cleanup(hs.Close)
	c := newClient(t, "ws"+strings.TrimPrefix(hs.URL, "http")+"/wisp")
	c.connect(9, "127.0.0.1", port)
	c.expectOpen(9)
	c.send(wisp.MarshalData(9, []byte("last ")))
	c.send(wisp.MarshalData(9, []byte("words")))
	c.send(wisp.MarshalClose(9, wisp.ReasonVoluntary))
	select {
	case got := <-received:
		if got != "last words" {
			t.Fatalf("destination got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("destination never saw the hang-up")
	}
}

func TestStreamLimits(t *testing.T) {
	f := newFixture(t, "[limits]\nmax_streams = 1\nmax_new_streams_per_second = 1000")
	c := newClient(t, f.url)
	c.connect(1, "127.0.0.1", f.echo)
	c.expectOpen(1)
	c.connect(2, "127.0.0.1", f.echo)
	c.expectClose(2, wisp.ReasonThrottled)

	g := newFixture(t, "[limits]\nmax_new_streams_per_second = 2")
	d := newClient(t, g.url)
	d.connect(1, "127.0.0.1", g.closed)
	d.expectClose(1, wisp.ReasonRefused)
	d.connect(2, "127.0.0.1", g.closed)
	d.expectClose(2, wisp.ReasonRefused)
	d.connect(3, "127.0.0.1", g.closed)
	d.expectClose(3, wisp.ReasonThrottled)
}

func TestManyStreams(t *testing.T) {
	f := newFixture(t, "")
	c := newClient(t, f.url)
	const n = 50
	for id := uint32(1); id <= n; id++ {
		c.connect(id, "127.0.0.1", f.echo)
	}
	opened := map[uint32]bool{}
	for len(opened) < n {
		p := c.recv()
		if p.Type != wisp.TypeContinue {
			t.Fatalf("got %+v", p)
		}
		opened[p.Stream] = true
	}
	for id := uint32(1); id <= n; id++ {
		c.send(wisp.MarshalData(id, []byte(fmt.Sprintf("stream %d", id))))
	}
	for seen := 0; seen < n; seen++ {
		p := c.recv()
		if p.Type != wisp.TypeData || string(p.Payload) != fmt.Sprintf("stream %d", p.Stream) {
			t.Fatalf("got %+v %q", p, p.Payload)
		}
	}
}

func TestWispV2Handshake(t *testing.T) {
	f := newFixture(t, "")
	ws, resp, err := dialRaw(f.url, testOrigin, "wisp-v2")
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if resp.Header.Get("Sec-WebSocket-Protocol") != "wisp-v2" {
		t.Errorf("subprotocol %q", resp.Header.Get("Sec-WebSocket-Protocol"))
	}
	c := &client{t: t, ws: ws}
	p := c.recv()
	if p.Type != wisp.TypeInfo || p.Stream != 0 {
		t.Fatalf("got %+v, want INFO", p)
	}
	info, err := wisp.ParseInfo(p.Payload)
	if err != nil || info.Major != 2 || !info.Has(wisp.ExtStreamOpenConfirm) {
		t.Fatalf("info %+v %v", info, err)
	}
	c.send(wisp.MarshalInfo(wisp.Info{Major: 2, Minor: 0, Extensions: []wisp.Extension{{ID: wisp.ExtStreamOpenConfirm}}}))
	if p := c.recv(); p.Type != wisp.TypeContinue || p.Stream != 0 {
		t.Fatalf("got %+v, want CONTINUE on stream 0", p)
	}
	c.connect(1, "127.0.0.1", f.echo)
	c.expectOpen(1)

	// A v1-only client that sends something else first is turned away.
	ws2, _, err := dialRaw(f.url, testOrigin, "wisp-v2")
	if err != nil {
		t.Fatal(err)
	}
	defer ws2.CloseNow()
	c2 := &client{t: t, ws: ws2}
	c2.recv() // INFO
	c2.connect(1, "127.0.0.1", f.echo)
	c2.expectClose(0, wisp.ReasonInvalid)
}

func TestStatusAPI(t *testing.T) {
	f := newFixture(t, "")
	base := "http" + strings.TrimPrefix(strings.TrimSuffix(f.url, "/wisp/"), "ws")
	req, _ := http.NewRequest("GET", base+"/api/status", nil)
	req.Header.Set("Origin", testOrigin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Access-Control-Allow-Origin") != testOrigin {
		t.Errorf("CORS header %q", resp.Header.Get("Access-Control-Allow-Origin"))
	}
	var st Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.Name != "wispproxy" || st.Mode != "direct" || st.Limits.MaxStreams != 256 || st.Limits.MaxListeners != 8 || st.RTC != nil {
		t.Errorf("status %+v", st)
	}
	// The HTTP connection's own addresses (relay_ip: this host's default
	// route, if it has one).
	if st.Session == nil || st.Session.PeerIP != "127.0.0.1" {
		t.Errorf("session %+v", st.Session)
	}
	// "rtc" only with the WebRTC entry, and only its port.
	b, _ := json.Marshal(st)
	if strings.Contains(string(b), `"rtc"`) || strings.Contains(string(b), "pairing") {
		t.Errorf("status %s", b)
	}
	b, _ = json.Marshal(New(Options{RTC: &RTCInfo{Port: 8791}}).Status())
	if !strings.Contains(string(b), `"rtc":{"port":8791}`) {
		t.Errorf("status %s", b)
	}

	req.Header.Set("Origin", "https://evil.example")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if h := resp2.Header.Get("Access-Control-Allow-Origin"); h != "" {
		t.Errorf("CORS header for a foreign origin: %q", h)
	}
}

func TestReasonFor(t *testing.T) {
	cases := map[string]byte{
		"connect: connection was refused": wisp.ReasonRefused,
		"connect: connection timed out":   wisp.ReasonConnectTimeout,
		"connect: no route to host":       wisp.ReasonUnreachable,
		"connect: network is unreachable": wisp.ReasonUnreachable,
		"something else entirely":         wisp.ReasonNetworkError,
	}
	for msg, want := range cases {
		if got := reasonFor(fmt.Errorf("%s", msg)); got != want {
			t.Errorf("%q: %s, want %s", msg, wisp.ReasonString(got), wisp.ReasonString(want))
		}
	}
	if got := reasonFor(context.DeadlineExceeded); got != wisp.ReasonConnectTimeout {
		t.Errorf("deadline: %s", wisp.ReasonString(got))
	}
}

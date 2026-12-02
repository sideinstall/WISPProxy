package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/netif"
	"github.com/sideinstall/WISPProxy/wisp"
)

// socketServer starts a relay with these rules and hooks, and a local TCP
// echo server it may dial.
func socketServer(t *testing.T, rules string, hooks SocketHooks) (url string, echo int, srv *Server) {
	t.Helper()
	echo = echoServer(t)
	text := fmt.Sprintf("[access]\nallowed_origins = [%q]\n[[allow.tailnet]]\ncidr = \"127.0.0.1\"\nports = [\"%d\"]\n%s", testOrigin, echo, rules)
	cfg, err := config.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	srv = New(Options{Config: cfg, Logf: testLogf(t), Sockets: hooks})
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	return "ws" + strings.TrimPrefix(hs.URL, "http") + "/wisp/", echo, srv
}

// newV2Client connects with Wisp v2, listing exts in its INFO, and returns
// the server's INFO.
func newV2Client(t *testing.T, url string, exts ...wisp.Extension) (*client, wisp.Info) {
	t.Helper()
	ws, _, err := dialRaw(url, testOrigin, "wisp-v2")
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(1 << 20)
	t.Cleanup(func() { ws.CloseNow() })
	c := &client{t: t, ws: ws}
	p := c.recv()
	if p.Type != wisp.TypeInfo {
		t.Fatalf("got %+v, want INFO", p)
	}
	info, err := wisp.ParseInfo(p.Payload)
	if err != nil {
		t.Fatal(err)
	}
	c.send(wisp.MarshalInfo(wisp.Info{Major: 2, Extensions: append([]wisp.Extension{{ID: wisp.ExtStreamOpenConfirm}}, exts...)}))
	p = c.recv()
	if p.Type != wisp.TypeContinue || p.Stream != 0 {
		t.Fatalf("got %+v, want CONTINUE on stream 0", p)
	}
	c.buf, _ = wisp.ParseContinue(p.Payload)
	return c, info
}

func socketsClient(t *testing.T, url string) *client {
	t.Helper()
	c, _ := newV2Client(t, url, wisp.SocketsInfo())
	return c
}

func (c *client) listen(id uint32, host string, port int) {
	c.send(wisp.MarshalConnect(id, wisp.Connect{StreamType: wisp.StreamTCPListener, Port: uint16(port), Host: host}))
}

func (c *client) socket(id uint32, host string, port int) {
	c.send(wisp.MarshalConnect(id, wisp.Connect{StreamType: wisp.StreamUDPSocket, Port: uint16(port), Host: host}))
}

func (c *client) sockopt(id uint32, opt byte, value string) {
	c.send(wisp.MarshalSockopt(id, wisp.Sockopt{Option: opt, Value: []byte(value)}))
}

func (c *client) datagram(id uint32, addr string, port int, data string) {
	c.send(wisp.MarshalDatagram(id, wisp.Datagram{Port: uint16(port), Addr: addr, Data: []byte(data)}))
}

func (c *client) expectBound(id uint32) (uint16, []string) {
	c.t.Helper()
	p := c.recv()
	if p.Type != wisp.TypeBound || p.Stream != id {
		c.t.Fatalf("got %+v, want BOUND on stream %d", p, id)
	}
	port, addrs, err := wisp.ParseBound(p.Payload)
	if err != nil || port == 0 {
		c.t.Fatalf("BOUND %d %v %v", port, addrs, err)
	}
	return port, addrs
}

func (c *client) expectAccept(listener uint32) wisp.Accept {
	c.t.Helper()
	p := c.recv()
	if p.Type != wisp.TypeAccept || p.Stream != listener {
		c.t.Fatalf("got %+v, want ACCEPT on stream %d", p, listener)
	}
	a, err := wisp.ParseAccept(p.Payload)
	if err != nil {
		c.t.Fatal(err)
	}
	if a.Stream&wisp.ServerStreamBit == 0 {
		c.t.Fatalf("accepted stream %#x without the server bit", a.Stream)
	}
	return a
}

func (c *client) expectData(id uint32, want string) {
	c.t.Helper()
	p := c.recv()
	if p.Type != wisp.TypeData || p.Stream != id || string(p.Payload) != want {
		c.t.Fatalf("got %+v %q, want DATA %q on stream %d", p, p.Payload, want, id)
	}
}

func (c *client) expectDatagram(id uint32) wisp.Datagram {
	c.t.Helper()
	p := c.recv()
	if p.Type != wisp.TypeData || p.Stream != id {
		c.t.Fatalf("got %+v, want DATA on stream %d", p, id)
	}
	d, err := wisp.ParseDatagram(p.Payload)
	if err != nil {
		c.t.Fatal(err)
	}
	return d
}

// expectNothingElse opens a TCP stream to the echo server and checks the
// next packet is its CONTINUE: nothing else came in between.
func (c *client) expectNothingElse(id uint32, echo int) {
	c.t.Helper()
	c.connect(id, "127.0.0.1", echo)
	c.expectOpen(id)
}

func readAll(t *testing.T, conn net.Conn, n int) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func TestSocketsNegotiation(t *testing.T) {
	url, echo, _ := socketServer(t, "[[allow.listen]]\naddress = \"127.0.0.1\"\nports = [\"0\"]", SocketHooks{})

	// The server lists the extension, version 1.
	c, info := newV2Client(t, url)
	if !info.HasSockets() {
		t.Fatalf("server INFO %+v lacks the socket extension", info)
	}
	for _, ext := range info.Extensions {
		if ext.ID == wisp.ExtSockets && !bytes.Equal(ext.Data, []byte{1}) {
			t.Errorf("extension payload %x", ext.Data)
		}
	}
	// A client that doesn't list it gets the new stream types refused as
	// invalid, and INTERFACES ignored.
	c.listen(1, "127.0.0.1", 0)
	c.expectClose(1, wisp.ReasonInvalid)
	c.socket(2, "127.0.0.1", 0)
	c.expectClose(2, wisp.ReasonInvalid)
	c.send(wisp.MarshalInterfaces(nil))
	c.expectNothingElse(3, echo)

	// Another version is the same as none.
	d, _ := newV2Client(t, url, wisp.Extension{ID: wisp.ExtSockets, Data: []byte{2}})
	d.listen(1, "127.0.0.1", 0)
	d.expectClose(1, wisp.ReasonInvalid)

	// Wisp v1 has no INFO, so no extensions.
	v1 := newClient(t, url)
	v1.listen(1, "127.0.0.1", 0)
	v1.expectClose(1, wisp.ReasonInvalid)

	// With it, the listener opens.
	e := socketsClient(t, url)
	e.listen(1, "127.0.0.1", 0)
	if _, addrs := e.expectBound(1); !reflect.DeepEqual(addrs, []string{"127.0.0.1"}) {
		t.Errorf("BOUND addresses %v", addrs)
	}
}

func TestListener(t *testing.T) {
	// No `from`: local addresses, loopback included.
	url, echo, srv := socketServer(t, "[[allow.listen]]\nprotocols = [\"tcp\"]\naddress = \"127.0.0.1\"\nports = [\"0\"]", SocketHooks{})
	c := socketsClient(t, url)
	c.listen(1, "127.0.0.1", 0)
	port, _ := c.expectBound(1)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	var conns []net.Conn
	var accepted []wisp.Accept
	for i := range 2 {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		a := c.expectAccept(1)
		local := conn.LocalAddr().(*net.TCPAddr)
		if a.Addr != "127.0.0.1" || int(a.Port) != local.Port {
			t.Errorf("connection %d: ACCEPT %+v, want 127.0.0.1:%d", i, a, local.Port)
		}
		if credit := c.expectOpen(a.Stream); credit != DefaultBufferPackets {
			t.Errorf("accepted stream's credit %d", credit)
		}
		conns = append(conns, conn)
		accepted = append(accepted, a)
	}
	if accepted[0].Stream == accepted[1].Stream {
		t.Fatal("two connections, one stream ID")
	}
	// Data both ways on each.
	for i, a := range accepted {
		msg := fmt.Sprintf("to page %d", i)
		if _, err := conns[i].Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		c.expectData(a.Stream, msg)
		c.send(wisp.MarshalData(a.Stream, []byte(fmt.Sprintf("to peer %d", i))))
		if got := readAll(t, conns[i], 9); got != fmt.Sprintf("to peer %d", i) {
			t.Errorf("peer %d got %q", i, got)
		}
	}
	if st := srv.Status(); st.Streams != 3 {
		t.Errorf("%d streams, want a listener and two connections", st.Streams)
	}

	// CLOSE on the listener stops listening; the accepted streams go on.
	// Wait for the stream count to drop (the socket is closed before it
	// does) rather than dialing until refused: a dial racing the CLOSE may
	// be accepted, and its ACCEPT would come before what's expected below.
	c.send(wisp.MarshalClose(1, wisp.ReasonVoluntary))
	deadline := time.Now().Add(5 * time.Second)
	for srv.Status().Streams != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("%d streams after CLOSE on the listener, want 2", srv.Status().Streams)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		conn.Close()
		t.Fatal("still listening after CLOSE")
	}
	c.send(wisp.MarshalData(accepted[1].Stream, []byte("still here")))
	if got := readAll(t, conns[1], 10); got != "still here" {
		t.Errorf("after the listener closed, peer got %q", got)
	}
	// The peer hanging up closes its stream.
	conns[0].Close()
	c.expectClose(accepted[0].Stream, wisp.ReasonVoluntary)
	c.expectNothingElse(5, echo)
}

func TestListenerFrom(t *testing.T) {
	url, echo, _ := socketServer(t, "[[allow.listen]]\naddress = \"127.0.0.1\"\nports = [\"0\"]\nfrom = [\"192.0.2.0/24\"]", SocketHooks{})
	c := socketsClient(t, url)
	c.listen(1, "127.0.0.1", 0)
	port, _ := c.expectBound(1)
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Closed at once, and the page never hears of it.
	expectHungUp(t, conn)
	c.expectNothingElse(2, echo)
}

// expectHungUp checks the other side closed conn.
func expectHungUp(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(make([]byte, 1))
	var ne net.Error
	if n != 0 || err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("read %d %v, want the connection closed", n, err)
	}
}

func TestListenerUnspecified(t *testing.T) {
	ifaces := fakeInterfaces()
	hooks := SocketHooks{Interfaces: func() ([]netif.Interface, error) { return ifaces, nil }}

	// IPv4 only: the IPv6 rule is for another port.
	url, _, _ := socketServer(t, `
		[[allow.listen]]
		protocols = ["tcp"]
		address = "0.0.0.0/0"
		ports = ["0"]
		[[allow.listen]]
		protocols = ["tcp"]
		address = "::/0"
		ports = ["50890"]
	`, hooks)
	c := socketsClient(t, url)
	c.listen(1, "", 0)
	port, addrs := c.expectBound(1)
	if want := []string{"192.0.2.10", "198.51.100.10", "100.64.0.5"}; !reflect.DeepEqual(addrs, want) {
		t.Errorf("BOUND addresses %v, want %v", addrs, want)
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c.expectAccept(1)

	// Both families.
	url2, _, _ := socketServer(t, `
		[[allow.listen]]
		address = "0.0.0.0/0"
		ports = ["0"]
		[[allow.listen]]
		address = "::/0"
		ports = ["0"]
	`, hooks)
	d := socketsClient(t, url2)
	d.listen(1, "", 0)
	port, addrs = d.expectBound(1)
	if want := []string{"192.0.2.10", "2001:db8::10", "fe80::1", "198.51.100.10", "100.64.0.5"}; !reflect.DeepEqual(addrs, want) {
		t.Errorf("BOUND addresses %v, want %v", addrs, want)
	}
	conn4, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn4.Close()
	a := d.expectAccept(1)
	if a.Addr != "127.0.0.1" {
		t.Errorf("IPv4 peer as %q", a.Addr)
	}
	d.expectOpen(a.Stream)
	if conn6, err := net.Dial("tcp", fmt.Sprintf("[::1]:%d", port)); err == nil {
		defer conn6.Close()
		if a := d.expectAccept(1); a.Addr != "::1" {
			t.Errorf("IPv6 peer as %q", a.Addr)
		}
	} else {
		t.Logf("no IPv6 loopback here: %v", err)
	}
}

func TestListenerRefusals(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port
	url, _, _ := socketServer(t, fmt.Sprintf("[[allow.listen]]\nprotocols = [\"tcp\"]\naddress = \"127.0.0.1\"\nports = [\"0\", \"%d\"]", busyPort), SocketHooks{})
	c := socketsClient(t, url)
	cases := []struct {
		host   string
		port   int
		reason byte
	}{
		{"127.0.0.1", 5, wisp.ReasonBlocked},             // port not covered
		{"127.0.0.2", 0, wisp.ReasonBlocked},             // address not covered
		{"", 0, wisp.ReasonBlocked},                      // the unspecified address needs 0.0.0.0/0 or ::/0
		{"0.0.0.0", 0, wisp.ReasonBlocked},               //
		{"localhost", 0, wisp.ReasonInvalid},             // addresses only
		{"127.0.0.1", busyPort, wisp.ReasonNetworkError}, // taken
	}
	for i, tc := range cases {
		id := uint32(10 + i)
		c.listen(id, tc.host, tc.port)
		c.expectClose(id, tc.reason)
	}
	// UDP isn't covered by a TCP-only rule.
	c.socket(20, "127.0.0.1", 0)
	c.expectClose(20, wisp.ReasonBlocked)
	// IDs with the server's bit are the server's.
	c.listen(wisp.ServerStreamBit|1, "127.0.0.1", 0)
	c.expectClose(wisp.ServerStreamBit|1, wisp.ReasonInvalid)
	// DATA on a listener closes it.
	c.listen(21, "127.0.0.1", 0)
	c.expectBound(21)
	c.send(wisp.MarshalData(21, []byte("no")))
	c.expectClose(21, wisp.ReasonInvalid)
	// SOCKOPT on a TCP listener too.
	c.listen(22, "127.0.0.1", 0)
	c.expectBound(22)
	c.sockopt(22, wisp.OptMulticastTTL, "\x01")
	c.expectClose(22, wisp.ReasonInvalid)
}

func TestUDPSocket(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(append([]byte("echo "), buf[:n]...), from)
		}
	}()
	echoPort := echo.LocalAddr().(*net.UDPAddr).Port
	url, tcpEcho, srv := socketServer(t, fmt.Sprintf(`
		[[allow.listen]]
		protocols = ["udp"]
		address = "127.0.0.1"
		ports = ["0"]
		[[allow.udp]]
		cidr = "127.0.0.1"
		ports = ["%d"]
	`, echoPort), SocketHooks{})
	c := socketsClient(t, url)
	c.socket(1, "127.0.0.1", 0)
	port, addrs := c.expectBound(1)
	if !reflect.DeepEqual(addrs, []string{"127.0.0.1"}) {
		t.Errorf("BOUND addresses %v", addrs)
	}
	if credit := c.expectOpen(1); credit != DefaultBufferPackets {
		t.Errorf("credit %d", credit)
	}

	// Page → echo → page, with the source on each datagram.
	c.datagram(1, "127.0.0.1", echoPort, "ping")
	d := c.expectDatagram(1)
	if d.Addr != "127.0.0.1" || int(d.Port) != echoPort || string(d.Data) != "echo ping" {
		t.Errorf("got %+v %q", d, d.Data)
	}
	// Anyone local may send to it; the page sees where from.
	peer, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err := peer.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	d = c.expectDatagram(1)
	if d.Addr != "127.0.0.1" || int(d.Port) != peer.LocalAddr().(*net.UDPAddr).Port || string(d.Data) != "hello" {
		t.Errorf("got %+v %q", d, d.Data)
	}
	// Many datagrams, within the credit CONTINUE hands out.
	credit, echoed, continues := c.buf, 0, 0
	handle := func(p wisp.Packet) {
		switch p.Type {
		case wisp.TypeData:
			echoed++
		case wisp.TypeContinue:
			credit, _ = wisp.ParseContinue(p.Payload)
			continues++
		default:
			t.Fatalf("got %+v", p)
		}
	}
	const many = 400
	for i := range many {
		for credit == 0 {
			handle(c.recv())
		}
		c.datagram(1, "127.0.0.1", echoPort, fmt.Sprint(i))
		credit--
	}
	for echoed < many*9/10 { // UDP may drop a few
		handle(c.recv())
	}
	if continues == 0 {
		t.Error("no CONTINUE")
	}
	if srv.Status().Streams != 1 {
		t.Errorf("%d streams", srv.Status().Streams)
	}

	// A destination no rule covers closes the socket.
	e := socketsClient(t, url)
	e.socket(1, "127.0.0.1", 0)
	e.expectBound(1)
	e.expectOpen(1)
	e.datagram(1, "127.0.0.1", echoPort+1, "nope")
	e.expectClose(1, wisp.ReasonBlocked)
	// So does a host name, and a malformed header.
	e.socket(2, "127.0.0.1", 0)
	e.expectBound(2)
	e.expectOpen(2)
	e.datagram(2, "localhost", echoPort, "nope")
	e.expectClose(2, wisp.ReasonInvalid)
	e.socket(3, "127.0.0.1", 0)
	e.expectBound(3)
	e.expectOpen(3)
	e.send(wisp.MarshalData(3, []byte{1, 0, 9}))
	e.expectClose(3, wisp.ReasonInvalid)
	e.expectNothingElse(4, tcpEcho)
}

func TestUDPSourceRefused(t *testing.T) {
	url, echo, _ := socketServer(t, `
		[[allow.listen]]
		protocols = ["udp"]
		address = "127.0.0.1"
		ports = ["0"]
		from = ["192.0.2.0/24"]
	`, SocketHooks{})
	c := socketsClient(t, url)
	c.socket(1, "127.0.0.1", 0)
	port, _ := c.expectBound(1)
	c.expectOpen(1)
	peer, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	for range 3 {
		_, _ = peer.Write([]byte("dropped"))
	}
	time.Sleep(200 * time.Millisecond)
	c.expectNothingElse(2, echo)
}

// fakeInterfaces: two LAN interfaces and a tunnel.
func fakeInterfaces() []netif.Interface {
	p := netip.MustParsePrefix
	return []netif.Interface{
		{Name: "lan0", Index: 101, LAN: true, Addrs: []netip.Prefix{p("192.0.2.10/24"), p("2001:db8::10/64"), p("fe80::1/64")}},
		{Name: "lan1", Index: 102, LAN: true, Addrs: []netip.Prefix{p("198.51.100.10/24")}},
		{Name: "tun0", Index: 103, LAN: false, Addrs: []netip.Prefix{p("100.64.0.5/32")}},
	}
}

// fakeMulticast records what the socket extension asks of a socket.
type fakeMulticast struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeMulticast) add(format string, args ...any) {
	f.mu.Lock()
	f.calls = append(f.calls, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

func (f *fakeMulticast) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

type fakeSocket struct {
	f  *fakeMulticast
	v6 bool
}

func (s fakeSocket) SetInterface(ifi netif.Interface) error {
	s.f.add("interface %s", ifi.Name)
	return nil
}

func (s fakeSocket) SetTTL(ttl int) error {
	if ttl == 0 {
		return errors.New("the system says no")
	}
	s.f.add("ttl %d", ttl)
	return nil
}

func (s fakeSocket) SetLoopback(on bool) error {
	s.f.add("loopback %v", on)
	return nil
}

func (s fakeSocket) JoinGroup(ifi netif.Interface, group netip.Addr) error {
	s.f.add("join %s on %s", group, ifi.Name)
	return nil
}

func (s fakeSocket) WriteTo(b []byte, dst netip.AddrPort, ifi *netif.Interface) error {
	via := "default"
	if ifi != nil {
		via = ifi.Name
	}
	s.f.add("send %q to %s via %s", b, dst, via)
	return nil
}

func TestSockopt(t *testing.T) {
	fake := &fakeMulticast{}
	hooks := SocketHooks{
		Interfaces: func() ([]netif.Interface, error) { return fakeInterfaces(), nil },
		Multicast:  func(conn *net.UDPConn, v6 bool) Multicast { return fakeSocket{fake, v6} },
	}
	url, echo, _ := socketServer(t, `
		[[allow.listen]]
		protocols = ["udp"]
		address = "127.0.0.1"
		ports = ["0"]
		[[allow.udp]]
		cidr = "224.0.0.251"
		ports = ["5353"]
		[[allow.udp]]
		cidr = "ff02::fb"
		ports = ["5353"]
	`, hooks)
	c := socketsClient(t, url)
	// Options sent before BOUND apply after the bind, in order with the
	// datagrams around them.
	c.socket(1, "127.0.0.1", 0)
	c.sockopt(1, wisp.OptMulticastInterface, "lan1")
	c.sockopt(1, wisp.OptMulticastInterface, "192.0.2.10")
	c.sockopt(1, wisp.OptMulticastTTL, "\xff")
	c.sockopt(1, wisp.OptMulticastLoopback, "\x01")
	c.sockopt(1, wisp.OptJoinGroup, "224.0.0.251")
	c.sockopt(1, wisp.OptJoinGroup, "224.0.0.251%tun0")
	c.datagram(1, "224.0.0.251", 5353, "one")
	c.sockopt(1, wisp.OptMulticastInterface, "*")
	c.datagram(1, "224.0.0.251", 5353, "each")
	c.sockopt(1, wisp.OptJoinGroup, "224.0.0.251%*")
	c.expectBound(1)
	c.expectOpen(1)
	want := []string{
		"interface lan1",
		"interface lan0",
		"ttl 255",
		"loopback true",
		"join 224.0.0.251 on lan0",
		"join 224.0.0.251 on lan1",
		"join 224.0.0.251 on tun0",
		`send "one" to 224.0.0.251:5353 via default`,
		`send "each" to 224.0.0.251:5353 via lan0`,
		`send "each" to 224.0.0.251:5353 via lan1`,
		"join 224.0.0.251 on lan0",
		"join 224.0.0.251 on lan1",
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(fake.list()) < len(want) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := fake.list(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls\n got %q\nwant %q", got, want)
	}

	// Each refused or failed option closes its socket.
	cases := []struct {
		opt    byte
		value  string
		reason byte
	}{
		{wisp.OptJoinGroup, "239.255.255.250", wisp.ReasonBlocked}, // no allow.udp rule
		{wisp.OptJoinGroup, "192.0.2.1", wisp.ReasonInvalid},       // not multicast
		{wisp.OptJoinGroup, "ff02::fb", wisp.ReasonInvalid},        // an IPv4 socket
		{wisp.OptJoinGroup, "224.0.0.251%nope0", wisp.ReasonInvalid},
		{wisp.OptMulticastInterface, "nope0", wisp.ReasonInvalid},
		{wisp.OptMulticastInterface, "203.0.113.1", wisp.ReasonInvalid},
		{wisp.OptMulticastTTL, "\x01\x02", wisp.ReasonInvalid},
		{wisp.OptMulticastTTL, "\x00", wisp.ReasonNetworkError}, // the fake system refuses
		{wisp.OptMulticastLoopback, "\x02", wisp.ReasonInvalid},
		{0x09, "", wisp.ReasonInvalid},
	}
	for i, tc := range cases {
		id := uint32(10 + i)
		c.socket(id, "127.0.0.1", 0)
		c.expectBound(id)
		c.expectOpen(id)
		c.sockopt(id, tc.opt, tc.value)
		c.expectClose(id, tc.reason)
	}
	c.expectNothingElse(2, echo)
}

func TestInterfacesPacket(t *testing.T) {
	ifaces := fakeInterfaces()
	url, _, _ := socketServer(t, "", SocketHooks{Interfaces: func() ([]netif.Interface, error) { return ifaces, nil }})
	c := socketsClient(t, url)
	c.send(wisp.MarshalInterfaces(nil))
	p := c.recv()
	if p.Type != wisp.TypeInterfaces || p.Stream != 0 {
		t.Fatalf("got %+v", p)
	}
	const want = `[{"name":"lan0","index":101,"lan":true,"addrs":["192.0.2.10/24","2001:db8::10/64","fe80::1/64"]},` +
		`{"name":"lan1","index":102,"lan":true,"addrs":["198.51.100.10/24"]},` +
		`{"name":"tun0","index":103,"lan":false,"addrs":["100.64.0.5/32"]}]`
	if string(p.Payload) != want {
		t.Errorf("INTERFACES\n got %s\nwant %s", p.Payload, want)
	}
	var back []netif.Interface
	if err := json.Unmarshal(p.Payload, &back); err != nil || !reflect.DeepEqual(back, ifaces) {
		t.Errorf("round trip %+v %v", back, err)
	}

	// The host's own list is valid JSON too.
	url2, _, _ := socketServer(t, "", SocketHooks{})
	d := socketsClient(t, url2)
	d.send(wisp.MarshalInterfaces(nil))
	p = d.recv()
	var host []netif.Interface
	if p.Type != wisp.TypeInterfaces || json.Unmarshal(p.Payload, &host) != nil {
		t.Fatalf("got %+v %s", p, p.Payload)
	}
}

// A host that can't list its interfaces (iSH) answers [], logs that once,
// and keeps the session.
func TestInterfacesUnlisted(t *testing.T) {
	unlisted := func() ([]netif.Interface, error) {
		return nil, errors.New("route ip+net: netlinkrib: invalid argument")
	}
	var mu sync.Mutex
	failures := 0
	logf := testLogf(t)
	echo := echoServer(t)
	cfg, err := config.Parse(fmt.Sprintf("[access]\nallowed_origins = [%q]\n[[allow.tailnet]]\ncidr = \"127.0.0.1\"\nports = [\"%d\"]", testOrigin, echo))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Options{Config: cfg, Sockets: SocketHooks{Interfaces: unlisted}, Logf: func(format string, args ...any) {
		if strings.Contains(format, "can't list") {
			mu.Lock()
			failures++
			mu.Unlock()
		}
		logf(format, args...)
	}})
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	url := "ws" + strings.TrimPrefix(hs.URL, "http") + "/wisp/"
	for range 2 {
		c := socketsClient(t, url)
		for range 2 {
			c.send(wisp.MarshalInterfaces(nil))
			if body := c.expectInfo(wisp.TypeInterfaces); string(body) != "[]" {
				t.Errorf("INTERFACES %s", body)
			}
		}
		c.connect(1, "127.0.0.1", echo)
		c.expectOpen(1)
	}
	mu.Lock()
	defer mu.Unlock()
	if failures != 1 {
		t.Errorf("logged %d times", failures)
	}
}

// INTERFACES marks the interface holding the address the WebSocket came
// in on: here 127.0.0.1, the test server's.
func TestInterfacesArrived(t *testing.T) {
	p := netip.MustParsePrefix
	ifaces := append(fakeInterfaces(), netif.Interface{Name: "lan2", Index: 104, LAN: true, Addrs: []netip.Prefix{p("127.0.0.1/8")}})
	url, _, _ := socketServer(t, "", SocketHooks{Interfaces: func() ([]netif.Interface, error) { return ifaces, nil }})
	c := socketsClient(t, url)
	for range 2 {
		c.send(wisp.MarshalInterfaces(nil))
		var got []netif.Interface
		if err := json.Unmarshal(c.expectInfo(wisp.TypeInterfaces), &got); err != nil {
			t.Fatal(err)
		}
		var arrived []string
		for _, ifc := range got {
			if ifc.Arrived {
				arrived = append(arrived, ifc.Name)
			}
		}
		if !reflect.DeepEqual(arrived, []string{"lan2"}) {
			t.Errorf("arrived on %v", arrived)
		}
	}
	// The hook's list isn't changed.
	for _, ifc := range ifaces {
		if ifc.Arrived {
			t.Errorf("%s marked in the hook's list", ifc.Name)
		}
	}
}

func TestMarkArrived(t *testing.T) {
	list := fakeInterfaces()
	for local, want := range map[string]string{
		"192.0.2.10":        "lan0",
		"::ffff:192.0.2.10": "lan0",
		"fe80::1%lan0":      "lan0",
		"198.51.100.10":     "lan1",
		"100.64.0.5":        "tun0",
		"100.64.0.6":        "", // a tailnet node's own address: on no interface
		"127.0.0.1":         "", // a reverse proxy on loopback
		"0.0.0.0":           "",
		"":                  "",
	} {
		addr, _ := netip.ParseAddr(local) // "": invalid, unknown
		got := ""
		for _, ifc := range markArrived(list, addr) {
			if ifc.Arrived {
				if got != "" {
					t.Errorf("%s: two interfaces marked", local)
				}
				got = ifc.Name
			}
		}
		if got != want {
			t.Errorf("%s: arrived on %q, want %q", local, got, want)
		}
	}
}

func TestSocketLimits(t *testing.T) {
	rules := `
		[limits]
		max_streams = 3
		max_listeners = 1
		max_udp_sockets = 1
		[[allow.listen]]
		address = "127.0.0.1"
		ports = ["0"]
	`
	url, echo, _ := socketServer(t, rules, SocketHooks{})
	c := socketsClient(t, url)
	c.listen(1, "127.0.0.1", 0)
	port, _ := c.expectBound(1)
	c.listen(2, "127.0.0.1", 0)
	c.expectClose(2, wisp.ReasonThrottled)
	c.socket(3, "127.0.0.1", 0)
	c.expectBound(3)
	c.expectOpen(3)
	c.socket(4, "127.0.0.1", 0)
	c.expectClose(4, wisp.ReasonThrottled)
	// The third stream: a TCP connection. Then max_streams is reached, and
	// an incoming connection is turned away.
	c.connect(5, "127.0.0.1", echo)
	c.expectOpen(5)
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	expectHungUp(t, conn)
	// Closing the listener frees its place.
	c.send(wisp.MarshalClose(1, wisp.ReasonVoluntary))
	c.listen(6, "127.0.0.1", 0)
	c.expectBound(6)
}

func TestSessionEndClosesSockets(t *testing.T) {
	url, _, srv := socketServer(t, "[[allow.listen]]\naddress = \"127.0.0.1\"\nports = [\"0\"]", SocketHooks{})
	c := socketsClient(t, url)
	c.listen(1, "127.0.0.1", 0)
	tcpPort, _ := c.expectBound(1)
	c.socket(2, "127.0.0.1", 0)
	udpPort, _ := c.expectBound(2)
	c.expectOpen(2)
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c.expectAccept(1)
	c.ws.CloseNow()

	deadline := time.Now().Add(5 * time.Second)
	for srv.Status().Streams != 0 || srv.Status().Connections != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("status %+v after the session ended", srv.Status())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if again, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort)); err == nil {
		again.Close()
		t.Error("still listening")
	}
	expectHungUp(t, conn) // the accepted connection
	// The UDP port is free again.
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(udpPort)})
	if err != nil {
		t.Errorf("UDP port still taken: %v", err)
	} else {
		u.Close()
	}
}

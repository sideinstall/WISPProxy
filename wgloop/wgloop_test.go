package wgloop

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

// startLoop runs a loop on a loopback port and returns its address.
func startLoop(t *testing.T, cfg Config) (*Loop, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := New(pc, cfg)
	done := make(chan error, 1)
	go func() { done <- l.Serve() }()
	t.Cleanup(func() {
		pc.Close()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return l, pc.LocalAddr().String()
}

// startClient runs wireguard-go (the engine of the WireGuard apps) with a
// tunnel to the loop at endpoint.
func startClient(t *testing.T, key, server Key, endpoint string) *tuntest.ChannelTUN {
	t.Helper()
	tun := tuntest.NewChannelTUN()
	dev := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "client: "))
	t.Cleanup(dev.Close)
	cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.7.0.1/32\nallowed_ip=fd07::1/128\n",
		hex.EncodeToString(key[:]), hex.EncodeToString(server[:]), endpoint)
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return tun
}

func mustKey(t *testing.T) Key {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// udp6 is an IPv6 UDP packet (checksum left zero: nothing checks it here).
func udp6(src, dst netip.Addr, payload string) []byte {
	p := make([]byte, 48+len(payload))
	p[0] = 6 << 4
	p[5] = byte(8 + len(payload))
	p[6] = 17
	p[7] = 64
	s, d := src.As16(), dst.As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	p[40], p[41], p[42], p[43] = 0x30, 0x39, 0xd4, 0x31
	p[45] = byte(8 + len(payload))
	copy(p[48:], payload)
	return p
}

func swapped(p []byte) []byte {
	q := bytes.Clone(p)
	swap(q)
	return q
}

func roundTrip(t *testing.T, tun *tuntest.ChannelTUN, packet []byte, wait time.Duration) ([]byte, bool) {
	t.Helper()
	select {
	case tun.Outbound <- packet:
	case <-time.After(wait):
		t.Fatal("the client didn't take the packet")
	}
	select {
	case got := <-tun.Inbound:
		return got, true
	case <-time.After(wait):
		return nil, false
	}
}

func TestLoopReflects(t *testing.T) {
	server, client := mustKey(t), mustKey(t)
	l, addr := startLoop(t, Config{PrivateKey: server})
	tun := startClient(t, client, l.PublicKey(), addr)

	ping := tuntest.Ping(netip.MustParseAddr("10.7.0.1"), netip.MustParseAddr("10.7.0.2"))
	got, ok := roundTrip(t, tun, ping, 5*time.Second)
	if !ok {
		t.Fatal("no reply to an IPv4 packet")
	}
	if want := swapped(ping); !bytes.Equal(got, want) {
		t.Fatalf("got\n%x\nwant\n%x", got, want)
	}
	if !bytes.Equal(got[12:16], []byte{10, 7, 0, 1}) {
		t.Fatalf("source is %v, not 10.7.0.1", net.IP(got[12:16]))
	}

	v6 := udp6(netip.MustParseAddr("fd07::2"), netip.MustParseAddr("fd07::1"), "hello")
	got, ok = roundTrip(t, tun, v6, 5*time.Second)
	if !ok {
		t.Fatal("no reply to an IPv6 packet")
	}
	if want := swapped(v6); !bytes.Equal(got, want) {
		t.Fatalf("got\n%x\nwant\n%x", got, want)
	}

	// Many packets on one session: the counters keep step.
	for i := range 200 {
		p := tuntest.Ping(netip.MustParseAddr("10.7.0.1"), netip.MustParseAddr("10.7.0.2"))
		p[len(p)-1] = byte(i)
		got, ok := roundTrip(t, tun, p, 5*time.Second)
		if !ok || !bytes.Equal(got, swapped(p)) {
			t.Fatalf("packet %d: ok %v, got %x", i, ok, got)
		}
	}
}

func TestLoopPeerKey(t *testing.T) {
	server, client, other := mustKey(t), mustKey(t), mustKey(t)
	ping := tuntest.Ping(netip.MustParseAddr("10.7.0.1"), netip.MustParseAddr("10.7.0.2"))

	t.Run("allowed", func(t *testing.T) {
		pub := client.Public()
		l, addr := startLoop(t, Config{PrivateKey: server, Peer: &pub})
		tun := startClient(t, client, l.PublicKey(), addr)
		if _, ok := roundTrip(t, tun, ping, 5*time.Second); !ok {
			t.Fatal("the allowed peer got no reply")
		}
	})

	t.Run("refused", func(t *testing.T) {
		pub := other.Public()
		var mu sync.Mutex
		var logs []string
		logf := func(format string, args ...any) {
			mu.Lock()
			defer mu.Unlock()
			logs = append(logs, fmt.Sprintf(format, args...))
		}
		l, addr := startLoop(t, Config{PrivateKey: server, Peer: &pub, Logf: logf})
		tun := startClient(t, client, l.PublicKey(), addr)
		if got, ok := roundTrip(t, tun, ping, 2*time.Second); ok {
			t.Fatalf("a peer with another key got a reply: %x", got)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(logs) != 1 || !strings.Contains(logs[0], client.Public().String()) {
			t.Fatalf("logs: %q", logs)
		}
	})

	t.Run("wrong server key", func(t *testing.T) {
		_, addr := startLoop(t, Config{PrivateKey: server})
		tun := startClient(t, client, other.Public(), addr)
		if got, ok := roundTrip(t, tun, ping, 2*time.Second); ok {
			t.Fatalf("a client with the wrong server key got a reply: %x", got)
		}
	})
}

func TestParseKey(t *testing.T) {
	k := mustKey(t)
	got, err := ParseKey(k.String())
	if err != nil || got != k {
		t.Fatalf("ParseKey(%q) = %v, %v", k, got, err)
	}
	for _, bad := range []string{"", "abc", hex.EncodeToString(k[:])} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("ParseKey(%q) took it", bad)
		}
	}
	// A pair from WireGuard's documentation.
	priv, _ := ParseKey("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")
	if got := priv.Public().String(); got != "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" {
		t.Errorf("public key %s", got)
	}
}

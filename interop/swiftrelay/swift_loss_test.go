package swiftrelay_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// The relay over a lossy path, as between an iPad and an iPhone on Wi-Fi:
// a proxy between the page and the relay drops some of the relay's packets
// once the channel is up. Without congestion control and fast
// retransmission each loss held the ordered channel back for the
// retransmission timeout (a second), and a device's answers came too late.

// lossyProxy forwards UDP between one page and the relay, dropping the
// relay's packets at random while lossy is set.
type lossyProxy struct {
	addr             netip.AddrPort
	lossy            atomic.Bool
	dropped, through atomic.Int64
}

func startLossyProxy(t *testing.T, relay netip.AddrPort, loss float64) *lossyProxy {
	t.Helper()
	front, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(relay.Addr(), 0)))
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(relay))
	if err != nil {
		front.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		front.Close()
		back.Close()
	})
	px := &lossyProxy{addr: front.LocalAddr().(*net.UDPAddr).AddrPort()}
	var page atomic.Pointer[net.UDPAddr]
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			page.Store(from)
			back.Write(buf[:n])
		}
	}()
	go func() {
		rng := rand.New(rand.NewPCG(1, 2))
		buf := make([]byte, 65536)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			to := page.Load()
			if to == nil {
				continue
			}
			if px.lossy.Load() && rng.Float64() < loss {
				px.dropped.Add(1)
				continue
			}
			px.through.Add(1)
			front.WriteToUDP(buf[:n], to)
		}
	}()
	return px
}

func TestSwiftRelayLossy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	r := startRelay(t, "--out", "full", "--no-store")
	o := parseLink(t, r.link)
	px := startLossyProxy(t, o.candidates[0], 0.05)
	o.candidates = []netip.AddrPort{px.addr}
	p := openPage(t, o)
	p.handshake()
	px.lossy.Store(true)

	id := uint32(1)
	p.send(tConnect, id, connectPayload(sTCP, port, "127.0.0.1"))
	credit := binary.LittleEndian.Uint32(p.expect(tContinue, id))
	send := func(b []byte) {
		for credit == 0 {
			pk := p.next("CONTINUE", func(pk packet) bool { return pk.id == id && pk.typ == tContinue })
			credit = binary.LittleEndian.Uint32(pk.payload)
		}
		p.send(tData, id, b)
		credit--
	}
	receive := func(want []byte) {
		var got []byte
		for len(got) < len(want) {
			pk := p.next("the echo", func(pk packet) bool { return pk.id == id && pk.typ != tContinue })
			if pk.typ != tData {
				t.Fatalf("packet 0x%02x on the stream", pk.typ)
			}
			got = append(got, pk.payload...)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("echoed %d bytes, not the %d sent", len(got), len(want))
		}
	}

	// Turns of a request and its answer, as a device's protocols take them.
	start := time.Now()
	for i := range 150 {
		msg := bytes.Repeat([]byte{byte(i)}, 600+i*20)
		send(msg)
		receive(msg)
	}
	turns := time.Since(start)

	// A megabyte both ways, the page within its credit.
	start = time.Now()
	total := 1 << 20
	chunk := bytes.Repeat([]byte("z"), 16000)
	sent, got := 0, 0
	for got < total {
		for sent < total && credit > 0 {
			p.send(tData, id, chunk)
			sent += len(chunk)
			credit--
		}
		pk := p.next("the bulk echo", func(pk packet) bool { return pk.id == id })
		switch pk.typ {
		case tData:
			got += len(pk.payload)
		case tContinue:
			credit = binary.LittleEndian.Uint32(pk.payload)
		default:
			t.Fatalf("packet 0x%02x on the stream", pk.typ)
		}
	}
	bulk := time.Since(start)

	t.Logf("%d of the relay's packets dropped, %d through; 150 turns in %v, 1 MiB echoed in %v",
		px.dropped.Load(), px.through.Load(), turns.Round(time.Millisecond), bulk.Round(time.Millisecond))
	if px.dropped.Load() < 20 {
		t.Fatalf("only %d packets dropped: the test lost nothing to recover from", px.dropped.Load())
	}
	// A second's stall per loss took about 15 s and 3 s here.
	if turns > 8*time.Second || bulk > 2*time.Second {
		t.Fatalf("too slow over a lossy path: turns %v, bulk %v", turns, bulk)
	}
}

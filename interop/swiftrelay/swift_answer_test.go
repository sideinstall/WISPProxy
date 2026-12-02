package swiftrelay_test

// The page's answer (docs/sockets.md, "Answer"): when the relay's host lets
// nothing in, the page shows a siw-answer line, the relay takes it on its
// standard input and knocks, and the page's own checks get through.

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

// answerText is the page's answer line, as relay-rtc.ts's answerText
// builds it from the page's local description.
func answerText(sdp string) string {
	ufrag := regexp.MustCompile(`(?m)^a=ice-ufrag:(\S+)`).FindStringSubmatch(sdp)
	pwd := regexp.MustCompile(`(?m)^a=ice-pwd:(\S+)`).FindStringSubmatch(sdp)
	hex := regexp.MustCompile(`(?m)^a=fingerprint:sha-256 ([0-9A-Fa-f:]+)`).FindStringSubmatch(sdp)
	var candidates []string
	for _, m := range regexp.MustCompile(`(?mi)^a=candidate:\S+ \d+ udp \d+ (\S+) (\d+) typ host`).FindAllStringSubmatch(sdp, -1) {
		host := m[1]
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		c := host + ":" + m[2]
		if !contains(candidates, c) {
			candidates = append(candidates, c)
		}
	}
	if ufrag == nil || pwd == nil || hex == nil || len(candidates) == 0 || strings.ContainsAny(ufrag[1]+pwd[1], ". \t") {
		return ""
	}
	var fp []byte
	for _, h := range strings.Split(hex[1], ":") {
		var b byte
		fmt.Sscanf(h, "%02x", &b)
		fp = append(fp, b)
	}
	return fmt.Sprintf("siw-answer:1.%s.%s.%s.%s", ufrag[1], pwd[1], base64.RawURLEncoding.EncodeToString(fp), strings.Join(candidates, ","))
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// withCandidates swaps an answer line's candidates.
func withCandidates(line string, candidates ...string) string {
	parts := strings.SplitN(strings.TrimPrefix(line, "siw-answer:1."), ".", 4)
	return "siw-answer:1." + strings.Join(parts[:3], ".") + "." + strings.Join(candidates, ",")
}

// forwarder stands between the page and the relay, as the relay's host
// firewall would: the page sends to its page side (the relay's address in
// the page's offer), and it passes that on from its relay side only once
// the relay has sent something to the relay side. What the relay sends
// goes back to the page.
type forwarder struct {
	pageSide, relaySide *net.UDPConn
	relay               *net.UDPAddr

	mu                 sync.Mutex
	open               bool
	page               *net.UDPAddr
	dropped, forwarded int
}

func newForwarder(t *testing.T, at netip.Addr, relay netip.AddrPort) *forwarder {
	t.Helper()
	f := &forwarder{relay: net.UDPAddrFromAddrPort(relay)}
	var err error
	if f.pageSide, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(at, 0))); err != nil {
		t.Fatal(err)
	}
	if f.relaySide, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(at, 0))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.pageSide.Close()
		f.relaySide.Close()
	})
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := f.pageSide.ReadFromUDP(buf)
			if err != nil {
				return
			}
			f.mu.Lock()
			f.page = from
			open := f.open
			if open {
				f.forwarded++
			} else {
				f.dropped++
			}
			f.mu.Unlock()
			if open {
				_, _ = f.relaySide.WriteToUDP(buf[:n], f.relay)
			}
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := f.relaySide.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if from.Port != f.relay.Port {
				continue
			}
			f.mu.Lock()
			f.open = true
			page := f.page
			f.mu.Unlock()
			if page != nil {
				_, _ = f.pageSide.WriteToUDP(buf[:n], page)
			}
		}
	}()
	return f
}

func (f *forwarder) addr(side *net.UDPConn) netip.AddrPort {
	return side.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (f *forwarder) counts() (open bool, dropped, forwarded int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open, f.dropped, f.forwarded
}

// blockedPage starts a page whose checks the forwarder drops, and returns
// it with its answer line (from its local description).
func blockedPage(t *testing.T, r *relay) (*page, *forwarder, string) {
	t.Helper()
	o := parseLink(t, r.link)
	at := o.candidates[0].Addr()
	f := newForwarder(t, at, o.candidates[0])
	via := o
	via.candidates = []netip.AddrPort{f.addr(f.pageSide)}
	p := startPage(t, via)
	select {
	case <-webrtc.GatheringCompletePromise(p.pc):
	case <-time.After(5 * time.Second):
		t.Fatal("the page gathered no candidates in 5 s")
	}
	line := answerText(p.pc.LocalDescription().SDP)
	if line == "" {
		t.Fatal("no answer line from the page's local description")
	}
	// The page can't reach the relay.
	time.Sleep(1500 * time.Millisecond)
	if open, dropped, _ := f.counts(); open || dropped == 0 {
		t.Fatalf("before the answer: open %v, %d checks dropped", open, dropped)
	}
	select {
	case <-p.opened:
		t.Fatal("the channel opened through a closed firewall")
	default:
	}
	return p, f, line
}

// localName registers <uuid>.local for addr on this Mac only (dns-sd -lo),
// as a browser names its host candidates.
func localName(t *testing.T, addr netip.Addr) string {
	t.Helper()
	name := fmt.Sprintf("%08x-1c55-4d35-a1af-%012x.local", rand.Uint32(), rand.Uint64()&0xffffffffffff)
	cmd := exec.Command("dns-sd", "-lo", "-P", "SIW Swift Test Answer "+name[:8], testService, "local", "9", name, addr.String())
	if err := cmd.Start(); err != nil {
		t.Skipf("dns-sd: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	time.Sleep(time.Second)
	return name
}

func TestSwiftRelayAnswer(t *testing.T) {
	r := startRelay(t, "--out", "pair")
	p, f, line := blockedPage(t, r)
	from := r.mark()

	// Junk is noted and ignored.
	for _, junk := range []string{
		"hello",
		"siw-answer:2.abcd.0123456789abcdefghijklmn.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.192.0.2.1:9",
		"siw-answer:1.abcd.short.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.192.0.2.1:9",
		"siw-answer:1.abcd.0123456789abcdefghijklmn.not-a-fingerprint.192.0.2.1:9",
		"siw-answer:1.abcd.0123456789abcdefghijklmn.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.nothing",
		withCandidates(line, "192.0.2.1:9", "no-such-host.example:9"),
	} {
		fmt.Fprintln(r.stdin, junk)
	}
	for _, want := range []string{"Ignored a line from the terminal", "a version of the answer this relay doesn't know",
		"its ICE credentials aren't well-formed", "its fingerprint isn't", "it has no candidate",
		"192.0.2.1:9: not an address this relay serves, left out", "not an address or a .local name, left out", "Nothing in the answer to knock at"} {
		if _, ok := r.waitLine(from, 5*time.Second, func(l string) bool { return strings.Contains(l, want) }); !ok {
			t.Errorf("no %q in the relay's log", want)
		}
	}
	if open, _, _ := f.counts(); open {
		t.Fatal("junk answers knocked")
	}

	// The page's answer: its address (the forwarder's relay side, under a
	// .local name as browsers write them), and a name that doesn't resolve.
	name := localName(t, f.addr(f.relaySide).Addr())
	answer := withCandidates(line, fmt.Sprintf("%s:%d", name, f.addr(f.relaySide).Port()), "0d7e8c8b-0000-4000-8000-000000000000.local:9")
	from = r.mark()
	fmt.Fprintln(r.stdin, "  "+answer+"  ")
	select {
	case <-p.opened:
	case <-time.After(20 * time.Second):
		t.Fatalf("no channel in 20 s after the answer (ICE %s)", p.pc.ICEConnectionState())
	}
	for _, want := range []string{"Took the page's answer from the terminal: 2 candidates", "didn't resolve, left out",
		"Knocking at the page", "The page answered the knock", "the page's certificate: its signature checked"} {
		if _, ok := r.waitLine(from, 5*time.Second, func(l string) bool { return strings.Contains(l, want) }); !ok {
			t.Errorf("no %q in the relay's log", want)
		}
	}
	pwd := strings.SplitN(strings.TrimPrefix(answer, "siw-answer:1."), ".", 4)[1]
	if r.count(0, func(l string) bool { return strings.Contains(l, pwd) }) != 0 {
		t.Error("the relay logged the page's password")
	}
	open, dropped, forwarded := f.counts()
	if !open || forwarded == 0 {
		t.Errorf("forwarder: open %v, %d dropped, %d forwarded", open, dropped, forwarded)
	}
	p.handshake()
	if st := p.status(); st["outbound"] != "pair" {
		t.Errorf("STATUS %v", st)
	}
	p.leave()
}

func TestSwiftRelayAnswerWrongCertificate(t *testing.T) {
	r := startRelay(t, "--out", "pair")
	p, f, line := blockedPage(t, r)
	// The page's answer with another certificate's fingerprint.
	parts := strings.SplitN(line, ".", 5)
	parts[3] = strings.Repeat("A", 43)
	wrong := withCandidates(strings.Join(parts, "."), f.addr(f.relaySide).String())
	from := r.mark()
	fmt.Fprintln(r.stdin, wrong)
	if _, ok := r.waitLine(from, 15*time.Second, func(l string) bool {
		return strings.Contains(l, "Refused page") && strings.Contains(l, "isn't the one its answer named")
	}); !ok {
		t.Error("the relay didn't refuse a certificate its answer didn't name")
	}
	if open, _, _ := f.counts(); !open {
		t.Error("the relay didn't knock")
	}
	select {
	case <-p.opened:
		t.Error("the channel opened with the wrong certificate")
	case <-time.After(3 * time.Second):
	}
}

package swiftrelay_test

// The Swift relay as a page sees it: built with swiftc, started as a
// process, reached over WebRTC (pion playing the browser, with the offer
// the web app builds) on this Mac's LAN address, and driven with Wisp v2.
// Needs SWIFT_RELAY=1 and macOS; SWIFT_RELAY_BIN=<path> reuses a build.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/webrtc/v4"
)

// --- building and running the relay ------------------------------------------

var (
	buildOnce sync.Once
	buildDir  string
	binPath   string
	buildErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if buildDir != "" {
		os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

func relayBinary(t *testing.T) string {
	t.Helper()
	if os.Getenv("SWIFT_RELAY") != "1" {
		t.Skip("set SWIFT_RELAY=1 to build and run the Swift relay (macOS; real Bonjour on the LAN)")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the Swift relay runs on macOS here")
	}
	buildOnce.Do(func() {
		if p := os.Getenv("SWIFT_RELAY_BIN"); p != "" {
			binPath = p
			return
		}
		if buildDir, buildErr = os.MkdirTemp("", "swiftrelay"); buildErr != nil {
			return
		}
		binPath = filepath.Join(buildDir, "wisp-relay")
		out, err := exec.Command("swiftc", "-O", "-o", binPath, swiftSource).CombinedOutput()
		if err != nil {
			buildErr = fmt.Errorf("swiftc: %v\n%s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return binPath
}

// ipv4Text matches IPv4 addresses, masked in logs (they are this Mac's).
var ipv4Text = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

func mask(s string) string {
	s = regexp.MustCompile(`rtc=[A-Za-z0-9._-]+`).ReplaceAllString(s, "rtc=<secret>")
	return ipv4Text.ReplaceAllStringFunc(s, func(a string) string {
		if a == "127.0.0.1" || a == "224.0.0.251" || strings.HasPrefix(a, "192.0.2.") {
			return a
		}
		return "<lan>"
	})
}

type relay struct {
	t     *testing.T
	cmd   *exec.Cmd
	stdin io.WriteCloser
	port  int
	link  string

	mu    sync.Mutex
	lines []string
	done  chan struct{}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// startRelay runs the relay with args (and a free --port, -v) and waits for
// its link.
func startRelay(t *testing.T, args ...string) *relay {
	t.Helper()
	bin := relayBinary(t)
	r := &relay{t: t, port: freeUDPPort(t), done: make(chan struct{})}
	args = append(args, "--port", strconv.Itoa(r.port), "-v")
	r.cmd = exec.Command(bin, args...)
	out, err := r.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	r.cmd.Stderr = r.cmd.Stdout
	if r.stdin, err = r.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := r.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	logging := true
	var logMu sync.Mutex
	t.Cleanup(func() {
		_ = r.stdin.Close()
		_ = r.cmd.Process.Signal(os.Interrupt)
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			_ = r.cmd.Process.Kill()
			<-r.done
		}
		logMu.Lock()
		logging = false
		logMu.Unlock()
	})
	go func() {
		defer close(r.done)
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			if strings.Trim(line, " ▀▄█") == "" && line != "" {
				continue // the QR code
			}
			logMu.Lock()
			if logging {
				t.Logf("relay: %s", mask(line))
			}
			logMu.Unlock()
			r.mu.Lock()
			r.lines = append(r.lines, line)
			r.mu.Unlock()
		}
		_ = r.cmd.Wait()
	}()
	_, ok := r.waitLine(0, 20*time.Second, func(l string) bool { return strings.Contains(l, "&rtc=") })
	if !ok {
		t.Fatal("the relay printed no link in 20 s")
	}
	r.mu.Lock()
	for _, l := range r.lines {
		if strings.Contains(l, "&rtc=") {
			r.link = strings.TrimSpace(l)
		}
	}
	r.mu.Unlock()
	return r
}

// waitLine waits for an output line from index from on that matches, and
// returns the index after it.
func (r *relay) waitLine(from int, timeout time.Duration, match func(string) bool) (int, bool) {
	deadline := time.Now().Add(timeout)
	for {
		r.mu.Lock()
		for i := from; i < len(r.lines); i++ {
			if match(r.lines[i]) {
				r.mu.Unlock()
				return i + 1, true
			}
		}
		n := len(r.lines)
		r.mu.Unlock()
		select {
		case <-r.done:
			return n, false
		default:
		}
		if time.Now().After(deadline) {
			return n, false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *relay) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lines)
}

func (r *relay) count(from int, match func(string) bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, l := range r.lines[from:] {
		if match(l) {
			n++
		}
	}
	return n
}

// --- the link, the offer and the page ------------------------------------------

type offer struct {
	pairing                 bool
	param                   string
	ufrag, pwd, fingerprint string
	candidates              []netip.AddrPort
}

var rtcParam = regexp.MustCompile(`^([A-Za-z0-9]{4,32})\.([A-Za-z0-9]{22,64})\.([A-Za-z0-9_-]{43})$`)

// parseLink reads a link as the web app's parseRelayLink does.
func parseLink(t *testing.T, link string) offer {
	t.Helper()
	_, hash, _ := strings.Cut(link, "#")
	route, query, ok := strings.Cut(hash, "?")
	if !ok || (route != "/settings" && route != "/devices") {
		t.Fatalf("link %s", mask(link))
	}
	params, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	m := rtcParam.FindStringSubmatch(params.Get("rtc"))
	if m == nil {
		t.Fatal("no well-formed rtc= in the link")
	}
	bin, err := base64.RawURLEncoding.DecodeString(m[3])
	if err != nil || len(bin) != 32 {
		t.Fatalf("fingerprint: %v", err)
	}
	hex := make([]string, len(bin))
	for i, b := range bin {
		hex[i] = fmt.Sprintf("%02X", b)
	}
	o := offer{pairing: params.Has("pair"), param: params.Get("rtc"), ufrag: m[1], pwd: m[2], fingerprint: strings.Join(hex, ":")}
	if o.pairing != (route == "/devices") {
		t.Fatalf("link route %s with pair=%v", route, o.pairing)
	}
	for _, s := range strings.Split(params.Get("relay"), ",") {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			t.Fatalf("relay=%q: %v", mask(s), err)
		}
		o.candidates = append(o.candidates, ap)
	}
	return o
}

// offerSDP builds the relay's offer exactly as the web app's offerSdp does
// (web/src/lib/relay-rtc.ts).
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

// interfaceOf names the interface holding addr.
func interfaceOf(addr netip.Addr) (net.Interface, bool) {
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipnet.IP); ok && ip.Unmap() == addr {
					return ifi, true
				}
			}
		}
	}
	return net.Interface{}, false
}

type packet struct {
	typ     byte
	id      uint32
	payload []byte
}

// page is the browser's side, played by pion/webrtc: it answers the offer
// and opens the negotiated channel, as openRelayChannel does.
type page struct {
	t       *testing.T
	pc      *webrtc.PeerConnection
	msgs    chan []byte
	dc      *webrtc.DataChannel
	opened  chan struct{}
	backlog []packet
}

func openPage(t *testing.T, o offer) *page {
	t.Helper()
	p := startPage(t, o)
	select {
	case <-p.opened:
	case <-time.After(20 * time.Second):
		t.Fatalf("no channel in 20 s (ICE %s, connection %s)", p.pc.ICEConnectionState(), p.pc.ConnectionState())
	}
	return p
}

// startPage answers the offer and starts checking, without waiting for the
// channel. Like a browser, it keeps checking the relay's addresses until
// the connection fails, instead of giving a pair up after a few checks.
func startPage(t *testing.T, o offer) *page {
	t.Helper()
	ifi, ok := interfaceOf(o.candidates[0].Addr())
	if !ok {
		t.Fatal("the link's first address is on no interface of this host")
	}
	var se webrtc.SettingEngine
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	se.SetInterfaceFilter(func(name string) bool { return name == ifi.Name })
	se.SetICEMaxBindingRequests(1000)
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	negotiated, id, ordered := true, uint16(0), true
	dc, err := pc.CreateDataChannel("wisp", &webrtc.DataChannelInit{Negotiated: &negotiated, ID: &id, Ordered: &ordered})
	if err != nil {
		t.Fatal(err)
	}
	p := &page{t: t, pc: pc, dc: dc, msgs: make(chan []byte, 4096), opened: make(chan struct{})}
	dc.OnOpen(func() { close(p.opened) })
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
	return p
}

// --- Wisp ------------------------------------------------------------------------

const (
	tConnect    = 0x01
	tData       = 0x02
	tContinue   = 0x03
	tClose      = 0x04
	tInfo       = 0x05
	tBound      = 0xF1
	tAccept     = 0xF2
	tSockopt    = 0xF3
	tInterfaces = 0xF4
	tPeers      = 0xF5
	tStatus     = 0xF6

	sTCP    = 0x01
	sUDP    = 0x02
	sListen = 0xF1
	sSocket = 0xF2

	rVoluntary = 0x02
	rInvalid   = 0x41
	rRefused   = 0x44
	rBlocked   = 0x48
)

// leave closes the page's side as the web app does: the channel (an SCTP
// stream reset), then the connection. pion's Close alone doesn't always get
// its ABORT out; the relay would then drop the page after a minute of
// silence.
func (p *page) leave() {
	_ = p.dc.Close()
	time.Sleep(200 * time.Millisecond)
	_ = p.pc.Close()
}

func (p *page) send(typ byte, id uint32, payload []byte) {
	p.t.Helper()
	msg := make([]byte, 5+len(payload))
	msg[0] = typ
	binary.LittleEndian.PutUint32(msg[1:5], id)
	copy(msg[5:], payload)
	if err := p.dc.Send(msg); err != nil {
		p.t.Fatal(err)
	}
}

func (p *page) read(timeout time.Duration) (packet, bool) {
	select {
	case msg := <-p.msgs:
		if len(msg) < 5 {
			p.t.Fatalf("a %d-byte message", len(msg))
		}
		return packet{msg[0], binary.LittleEndian.Uint32(msg[1:5]), msg[5:]}, true
	case <-time.After(timeout):
		return packet{}, false
	}
}

// next returns the next packet that matches, keeping the others for later.
func (p *page) next(what string, match func(packet) bool) packet {
	p.t.Helper()
	for i, pk := range p.backlog {
		if match(pk) {
			p.backlog = append(p.backlog[:i], p.backlog[i+1:]...)
			return pk
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		pk, ok := p.read(time.Until(deadline))
		if !ok {
			p.t.Fatalf("no %s in 10 s (unclaimed: %s)", what, p.describeBacklog())
		}
		if match(pk) {
			return pk
		}
		p.backlog = append(p.backlog, pk)
	}
}

func (p *page) describeBacklog() string {
	var parts []string
	for _, pk := range p.backlog {
		parts = append(parts, fmt.Sprintf("0x%02x on %#x (%d bytes)", pk.typ, pk.id, len(pk.payload)))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func (p *page) expect(typ byte, id uint32) []byte {
	p.t.Helper()
	return p.next(fmt.Sprintf("packet 0x%02x on stream %#x", typ, id), func(pk packet) bool { return pk.typ == typ && pk.id == id }).payload
}

// expectClosed waits for the stream's CLOSE and checks its reason.
func (p *page) expectClosed(id uint32, want byte, what string) {
	p.t.Helper()
	pk := p.next(fmt.Sprintf("CLOSE on stream %d (%s)", id, what), func(pk packet) bool {
		return pk.id == id && (pk.typ == tClose || pk.typ == tBound || pk.typ == tContinue)
	})
	if pk.typ != tClose {
		p.t.Fatalf("%s: got packet 0x%02x, want CLOSE 0x%02x", what, pk.typ, want)
	}
	if len(pk.payload) < 1 || pk.payload[0] != want {
		p.t.Fatalf("%s: CLOSE %x, want 0x%02x", what, pk.payload, want)
	}
}

func connectPayload(typ byte, port uint16, host string) []byte {
	b := []byte{typ, byte(port), byte(port >> 8)}
	return append(b, host...)
}

func datagram(port uint16, addr string, data []byte) []byte {
	b := []byte{byte(port), byte(port >> 8), byte(len(addr))}
	b = append(b, addr...)
	return append(b, data...)
}

// handshake runs Wisp v2 with both extensions and returns the buffer size.
func (p *page) handshake() uint32 {
	p.t.Helper()
	info := p.expect(tInfo, 0)
	if len(info) < 2 || info[0] != 2 {
		p.t.Fatalf("INFO %x", info)
	}
	exts := map[byte][]byte{}
	for rest := info[2:]; len(rest) > 0; {
		if len(rest) < 5 {
			p.t.Fatalf("INFO %x", info)
		}
		n := int(binary.LittleEndian.Uint32(rest[1:5]))
		exts[rest[0]] = rest[5 : 5+n]
		rest = rest[5+n:]
	}
	if d, ok := exts[0x05]; !ok || len(d) != 0 {
		p.t.Errorf("INFO without the stream-open confirmation: %x", info)
	}
	if !bytes.Equal(exts[0xF0], []byte{1}) || !bytes.Equal(exts[0xF1], []byte{1}) {
		p.t.Errorf("INFO without 0xF0 [1] and 0xF1 [1]: %x", info)
	}
	p.send(tInfo, 0, []byte{2, 0, 0x05, 0, 0, 0, 0, 0xF0, 1, 0, 0, 0, 1, 0xF1, 1, 0, 0, 0, 1})
	credit := binary.LittleEndian.Uint32(p.expect(tContinue, 0))
	if credit != 128 {
		p.t.Errorf("initial CONTINUE %d, want 128", credit)
	}
	return credit
}

type ifaceJSON struct {
	Name    string   `json:"name"`
	Index   int      `json:"index"`
	LAN     bool     `json:"lan"`
	Addrs   []string `json:"addrs"`
	Arrived *bool    `json:"arrived"`
}

// arrived checks INTERFACES and returns the interface marked "arrived".
func (p *page) arrived(o offer) ifaceJSON {
	p.t.Helper()
	p.send(tInterfaces, 0, nil)
	var list []ifaceJSON
	if err := json.Unmarshal(p.expect(tInterfaces, 0), &list); err != nil {
		p.t.Fatal(err)
	}
	var marked []ifaceJSON
	for _, i := range list {
		if i.Arrived != nil {
			if !*i.Arrived {
				p.t.Errorf("%s has \"arrived\": false; it should be left out", i.Name)
			}
			marked = append(marked, i)
		}
		for _, a := range i.Addrs {
			if strings.Contains(a, "%") || !strings.Contains(a, "/") {
				p.t.Errorf("INTERFACES address %q: want address/prefix without a zone", mask(a))
			}
		}
	}
	if len(marked) != 1 {
		p.t.Fatalf("%d interfaces marked arrived, want 1", len(marked))
	}
	a := marked[0]
	if !a.LAN {
		p.t.Errorf("the arrived interface %s isn't marked lan", a.Name)
	}
	holds := false
	for _, c := range o.candidates {
		for _, s := range a.Addrs {
			if strings.HasPrefix(s, c.Addr().String()+"/") {
				holds = true
			}
		}
	}
	if !holds {
		p.t.Errorf("the arrived interface %s holds none of the link's addresses", a.Name)
	}
	return a
}

func (p *page) status() map[string]any {
	p.t.Helper()
	p.send(tStatus, 0, nil)
	var st map[string]any
	if err := json.Unmarshal(p.expect(tStatus, 0), &st); err != nil {
		p.t.Fatal(err)
	}
	return st
}

// --- mDNS, as the web engine builds it (crates/siw-engine/src/mdns.rs) -----------

const testService = "_siw-swift-test._tcp"

func dnsName(n string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func dnsRecord(owner string, typ uint16, rdata []byte, ttl uint32, unique bool) []byte {
	out := dnsName(owner)
	class := uint16(1)
	if unique {
		class |= 0x8000
	}
	out = binary.BigEndian.AppendUint16(out, typ)
	out = binary.BigEndian.AppendUint16(out, class)
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

// announcement is one mDNS response with PTR, SRV, TXT and A, as the
// engine's Announcement::packet builds it; TTL 0 is the goodbye.
func announcement(instance, service, hostLabel string, addr netip.Addr, port uint16, txt [][2]string, ttl uint32) []byte {
	svc := service + ".local"
	full := instance + "." + svc
	host := hostLabel + ".local"
	srv := []byte{0, 0, 0, 0, byte(port >> 8), byte(port)}
	srv = append(srv, dnsName(host)...)
	var txtData []byte
	for _, kv := range txt {
		e := kv[0] + "=" + kv[1]
		txtData = append(txtData, byte(len(e)))
		txtData = append(txtData, e...)
	}
	a := addr.As4()
	records := [][]byte{
		dnsRecord(svc, 12, dnsName(full), ttl, false),
		dnsRecord(full, 33, srv, ttl, true),
		dnsRecord(full, 16, txtData, ttl, true),
		dnsRecord(host, 1, a[:], ttl, true),
	}
	out := []byte{0, 0, 0x84, 0, 0, 0, 0, byte(len(records)), 0, 0, 0, 0}
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}

// query is an mDNS question for the service's PTR: not an announcement.
func query(service string) []byte {
	out := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	out = append(out, dnsName(service+".local")...)
	return append(out, 0, 12, 0, 1)
}

// browse is `dns-sd -B` running for a service type.
type browse struct {
	mu    sync.Mutex
	lines []string
}

func startBrowse(t *testing.T, service string) *browse {
	t.Helper()
	b := &browse{}
	cmd := exec.Command("dns-sd", "-B", service, "local.")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("dns-sd: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			b.mu.Lock()
			b.lines = append(b.lines, sc.Text())
			b.mu.Unlock()
		}
	}()
	time.Sleep(500 * time.Millisecond)
	return b
}

func (b *browse) mark() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.lines)
}

// events lists the browse's Add/Rmv lines for the instance since from, as
// "Add 13".
func (b *browse) events(from int, instance string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, l := range b.lines[from:] {
		f := strings.Fields(l)
		if len(f) >= 7 && (f[1] == "Add" || f[1] == "Rmv") && strings.Join(f[6:], " ") == instance {
			out = append(out, f[1]+" "+f[3])
		}
	}
	return out
}

// wait waits for an event ("Add 13") for the instance since from.
func (b *browse) wait(t *testing.T, from int, instance, event string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range b.events(from, instance) {
			if e == event {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("dns-sd -B: no %q for the test instance in 10 s (saw %v)", event, b.events(from, instance))
}

// lookup runs `dns-sd -L` for a few seconds: the port and TXT strings it
// resolves the instance to.
func lookup(t *testing.T, instance, service string) (port int, txt string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "dns-sd", "-L", instance, service, "local.").Output()
	reached := regexp.MustCompile(`can be reached at \S+:(\d+) `)
	lines := strings.Split(string(out), "\n")
	for i, l := range lines {
		if m := reached.FindStringSubmatch(l); m != nil {
			port, _ = strconv.Atoi(m[1])
			if i+1 < len(lines) {
				txt = strings.TrimSpace(lines[i+1])
			}
		}
	}
	return port, txt
}

// --- the tests ---------------------------------------------------------------------

func listen(p *page, id uint32, port uint16) (uint16, []string) {
	p.t.Helper()
	return listenOn(p, id, "", port)
}

func listenOn(p *page, id uint32, host string, port uint16) (uint16, []string) {
	p.t.Helper()
	p.send(tConnect, id, connectPayload(sListen, port, host))
	b := p.expect(tBound, id)
	if len(b) < 2 {
		p.t.Fatalf("BOUND %x", b)
	}
	var addrs []string
	if len(b) > 2 {
		addrs = strings.Split(string(b[2:]), ",")
	}
	return binary.LittleEndian.Uint16(b), addrs
}

// acceptAndTalk connects to a listener from the LAN address, as the iPhone
// does, and passes data both ways through the accepted stream.
func acceptAndTalk(t *testing.T, p *page, listener uint32, at netip.Addr, port uint16) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", netip.AddrPortFrom(at, port).String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	acc := p.expect(tAccept, listener)
	if len(acc) < 6 {
		t.Fatalf("ACCEPT %x", acc)
	}
	id := binary.LittleEndian.Uint32(acc)
	local := conn.LocalAddr().(*net.TCPAddr)
	if id&0x80000000 == 0 {
		t.Errorf("accepted stream %#x: want the top bit set", id)
	}
	if int(binary.LittleEndian.Uint16(acc[4:])) != local.Port || string(acc[6:]) != local.IP.String() {
		t.Errorf("ACCEPT names %s port %d, want this end's address", mask(string(acc[6:])), binary.LittleEndian.Uint16(acc[4:]))
	}
	if c := binary.LittleEndian.Uint32(p.expect(tContinue, id)); c != 128 {
		t.Errorf("accepted stream's CONTINUE %d", c)
	}
	if _, err := conn.Write([]byte("hello from the iPhone")); err != nil {
		t.Fatal(err)
	}
	if got := p.expect(tData, id); string(got) != "hello from the iPhone" {
		t.Fatalf("page got %q", got)
	}
	p.send(tData, id, []byte("hello from the page"))
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "hello from the page" {
		t.Fatalf("iPhone side got %q, %v", buf[:n], err)
	}
	conn.Close()
	p.expectClosed(id, rVoluntary, "the iPhone side closing")
}

func TestSwiftRelayPairing(t *testing.T) {
	r := startRelay(t, "--out", "pair")
	o := parseLink(t, r.link)
	if !o.pairing {
		t.Fatal("a pairing relay's link must open #/devices?pair")
	}
	for _, c := range o.candidates {
		if int(c.Port()) != r.port || !c.Addr().Is4() || !(c.Addr().IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(c.Addr())) {
			t.Errorf("link address %s:%d", mask(c.Addr().String()), c.Port())
		}
	}
	p := openPage(t, o)
	p.handshake()

	st := p.status()
	// The Python relay (python/wisp-relay.py, through SWIFT_RELAY_BIN) runs these tests too.
	if (st["name"] != "wisp-relay-swift" && st["name"] != "wisp-relay-python") || st["outbound"] != "pair" || st["connections"] != 1.0 {
		t.Errorf("STATUS %v", st)
	}
	if rtc, _ := st["rtc"].(map[string]any); rtc == nil || rtc["port"] != float64(r.port) {
		t.Errorf("STATUS rtc %v", st["rtc"])
	}
	if lim, _ := st["limits"].(map[string]any); lim == nil || lim["max_streams"] != 256.0 || lim["max_listeners"] != 8.0 || lim["max_udp_sockets"] != 8.0 {
		t.Errorf("STATUS limits %v", st["limits"])
	}
	p.send(tPeers, 0, nil)
	if got := string(p.expect(tPeers, 0)); got != `{"source":"none","peers":[]}` {
		t.Errorf("PEERS %s", got)
	}
	arrived := p.arrived(o)

	// A TCP listener and a connection from the LAN, as the iPhone's.
	lport, addrs := listen(p, 1, 0)
	if lport == 0 || len(addrs) == 0 {
		t.Fatalf("BOUND port %d, addresses %d", lport, len(addrs))
	}
	at := o.candidates[0].Addr()
	found := false
	for _, a := range addrs {
		found = found || a == at.String()
	}
	if !found {
		t.Errorf("BOUND doesn't list the link's address")
	}
	acceptAndTalk(t, p, 1, at, lport)

	// A listener on one address; the page's last data comes out before its
	// CLOSE takes the connection down.
	lport2, addrs2 := listenOn(p, 41, at.String(), 0)
	if len(addrs2) != 1 || addrs2[0] != at.String() {
		t.Errorf("BOUND of a listener on one address lists %d addresses", len(addrs2))
	}
	conn, err := net.DialTimeout("tcp", netip.AddrPortFrom(at, lport2).String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	accepted := binary.LittleEndian.Uint32(p.expect(tAccept, 41))
	p.expect(tContinue, accepted)
	p.send(tData, accepted, []byte("last words"))
	p.send(tClose, accepted, []byte{rVoluntary})
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if rest, err := io.ReadAll(conn); err != nil || string(rest) != "last words" {
		t.Errorf("after the page's CLOSE the iPhone side read %q, %s", rest, mask(fmt.Sprint(err)))
	}
	p.send(tClose, 41, []byte{rVoluntary})
	// "0.0.0.0": IPv4 only.
	_, addrs3 := listenOn(p, 43, "0.0.0.0", 0)
	for _, a := range addrs3 {
		if ip, err := netip.ParseAddr(a); err != nil || !ip.Is4() {
			t.Errorf("BOUND of a 0.0.0.0 listener lists %q", mask(a))
		}
	}
	p.send(tClose, 43, []byte{rVoluntary})

	// Refusals.
	p.send(tConnect, 3, connectPayload(sListen, 12345, ""))
	p.expectClosed(3, rBlocked, "a listener on port 12345")
	p.send(tConnect, 5, connectPayload(sTCP, uint16(lport), "127.0.0.1"))
	p.expectClosed(5, rBlocked, "CONNECT in pairing mode")
	p.send(tConnect, 7, connectPayload(sUDP, 5353, "224.0.0.251"))
	p.expectClosed(7, rBlocked, "a UDP stream")
	p.send(tConnect, 0x80000009, connectPayload(sTCP, 443, "192.0.2.1"))
	p.expectClosed(0x80000009, rInvalid, "a stream ID the relay picks")
	p.send(tConnect, 11, connectPayload(0x7E, 443, "192.0.2.1"))
	p.expectClosed(11, rInvalid, "an unknown stream type")
	p.send(tConnect, 13, connectPayload(sSocket, 0, "::"))
	p.expectClosed(13, rBlocked, "an IPv6 UDP socket")
	p.send(tConnect, 15, connectPayload(sSocket, 5353, ""))
	p.expectClosed(15, rBlocked, "a UDP socket on port 5353")
	udp := func(id uint32) {
		p.send(tConnect, id, connectPayload(sSocket, 0, ""))
		if b := p.expect(tBound, id); len(b) < 2 {
			t.Fatalf("BOUND %x", b)
		}
		if c := binary.LittleEndian.Uint32(p.expect(tContinue, id)); c != 128 {
			t.Errorf("UDP socket's CONTINUE %d", c)
		}
	}
	udp(17)
	p.send(tData, 17, datagram(9, "192.0.2.1", []byte("x")))
	p.expectClosed(17, rBlocked, "a datagram to another destination")
	udp(19)
	p.send(tData, 19, datagram(5353, "224.0.0.251", query(testService)))
	p.expectClosed(19, rBlocked, "an mDNS query")
	udp(21)
	p.send(tSockopt, 21, append([]byte{0x03}, "224.0.0.251"...))
	p.expectClosed(21, rBlocked, "joining a group")
	udp(23)
	p.send(tData, 23, datagram(0, "224.0.0.251", []byte("x")))
	p.expectClosed(23, rInvalid, "a datagram to port 0")
	udp(25)
	p.send(tData, 25, datagram(5353, "mdns.example", []byte("x")))
	p.expectClosed(25, rInvalid, "a datagram to a host name")
	udp(27)
	p.send(tSockopt, 27, append([]byte{0x01}, "no-such-if0"...))
	p.expectClosed(27, rInvalid, "an unknown interface")
	p.send(tSockopt, 1, []byte{0x02, 255})
	p.expectClosed(1, rInvalid, "a SOCKOPT on a listener")

	// Announcements become Bonjour registrations.
	b := startBrowse(t, testService)
	instance := fmt.Sprintf("0D7E8C8B-1C55-4D35-A1AF-%012X", rand.Uint64()&0xffffffffffff)
	txt := [][2]string{{"name", "Sideinstall Web"}, {"flags", "1"}}
	announce := announcement(instance, testService, "siw-0123456789abcdef", at, lport, txt, 120)
	udp(31)
	p.send(tSockopt, 31, append([]byte{0x01}, arrived.Name...))
	p.send(tSockopt, 31, []byte{0x02, 255})
	p.send(tSockopt, 31, []byte{0x04, 1})
	from, logFrom := b.mark(), r.mark()
	for range 3 { // the page repeats it every 2 s
		p.send(tData, 31, datagram(5353, "224.0.0.251", announce))
		time.Sleep(300 * time.Millisecond)
	}
	b.wait(t, from, instance, fmt.Sprintf("Add %d", arrived.Index))
	time.Sleep(500 * time.Millisecond)
	// One registration: one Add per interface it is seen on, no Rmv.
	// (Bonjour may also see it on another interface on the same LAN.)
	seen := map[string]int{}
	for _, e := range b.events(from, instance) {
		seen[e]++
		if strings.HasPrefix(e, "Rmv") || seen[e] > 1 {
			t.Errorf("three announcements: browse saw %v, want one Add per interface", b.events(from, instance))
			break
		}
	}
	if n := r.count(logFrom, func(l string) bool { return strings.Contains(l, "Announcing \"Sideinstall Web\"") }); n != 1 {
		t.Errorf("the relay logged %d announcements, want 1", n)
	}
	if port, got := lookup(t, instance, testService); port != int(lport) || !strings.Contains(got, `name=Sideinstall\ Web`) || !strings.Contains(got, "flags=1") {
		t.Errorf("dns-sd -L: port %d (want %d), TXT %q", port, lport, got)
	}
	// A new TXT is an update, not a new registration.
	p.send(tData, 31, datagram(5353, "224.0.0.251", announcement(instance, testService, "siw-0123456789abcdef", at, lport, [][2]string{{"name", "Sideinstall Web"}, {"flags", "2"}}, 120)))
	time.Sleep(500 * time.Millisecond)
	if _, got := lookup(t, instance, testService); !strings.Contains(got, "flags=2") {
		t.Errorf("dns-sd -L after a TXT change: %q", got)
	}
	// The goodbye withdraws it.
	from = b.mark()
	p.send(tData, 31, datagram(5353, "224.0.0.251", announcement(instance, testService, "siw-0123456789abcdef", at, lport, txt, 0)))
	b.wait(t, from, instance, fmt.Sprintf("Rmv %d", arrived.Index))
	// Announced again, then the socket closes: withdrawn too.
	from = b.mark()
	p.send(tData, 31, datagram(5353, "224.0.0.251", announce))
	b.wait(t, from, instance, fmt.Sprintf("Add %d", arrived.Index))
	from = b.mark()
	p.send(tClose, 31, []byte{rVoluntary})
	b.wait(t, from, instance, fmt.Sprintf("Rmv %d", arrived.Index))

	// The page's fallback with no "arrived" interface: one socket per LAN
	// interface, the same instance on each.
	p.send(tInterfaces, 0, nil)
	var all []ifaceJSON
	if err := json.Unmarshal(p.expect(tInterfaces, 0), &all); err != nil {
		t.Fatal(err)
	}
	var lans []ifaceJSON
	for _, i := range all {
		if i.LAN {
			lans = append(lans, i)
		}
	}
	if len(lans) >= 2 {
		from = b.mark()
		for n, i := range lans[:2] {
			id := uint32(51 + 2*n)
			udp(id)
			p.send(tSockopt, id, append([]byte{0x01}, i.Name...))
			p.send(tData, id, datagram(5353, "224.0.0.251", announce))
		}
		for _, i := range lans[:2] {
			b.wait(t, from, instance, fmt.Sprintf("Add %d", i.Index))
		}
		time.Sleep(time.Second)
		for _, pk := range p.backlog {
			if pk.typ == tClose && (pk.id == 51 || pk.id == 53) {
				t.Errorf("announcing on two interfaces closed socket %d: %x", pk.id, pk.payload)
			}
		}
		from = b.mark()
		p.send(tClose, 51, []byte{rVoluntary})
		p.send(tClose, 53, []byte{rVoluntary})
		for _, i := range lans[:2] {
			b.wait(t, from, instance, fmt.Sprintf("Rmv %d", i.Index))
		}
	} else {
		t.Log("one LAN interface: announcing on two isn't tried")
	}

	// "*": every interface; the session ending withdraws it.
	udp(33)
	p.send(tSockopt, 33, []byte{0x01, '*'})
	from = b.mark()
	p.send(tData, 33, datagram(5353, "224.0.0.251", announce))
	b.wait(t, from, instance, fmt.Sprintf("Add %d", arrived.Index))
	// Flow control: more datagrams than the buffer, CONTINUE comes back.
	for range 70 {
		p.send(tData, 33, datagram(5353, "224.0.0.251", announce))
	}
	if c := binary.LittleEndian.Uint32(p.expect(tContinue, 33)); c != 128 {
		t.Errorf("UDP socket's CONTINUE after 64 datagrams: %d", c)
	}
	from, logFrom = b.mark(), r.mark()
	p.leave()
	b.wait(t, from, instance, fmt.Sprintf("Rmv %d", arrived.Index))
	if _, ok := r.waitLine(logFrom, 10*time.Second, func(l string) bool { return strings.Contains(l, "disconnected") }); !ok {
		t.Error("the relay didn't log the session's end")
	}

	// A new run of a pairing relay has a new link.
	r2 := startRelay(t, "--out", "pair")
	if parseLink(t, r2.link).param == o.param {
		t.Error("two pairing runs printed the same link")
	}
}

func TestSwiftRelayFull(t *testing.T) {
	state := filepath.Join(t.TempDir(), "rtc.json")
	r := startRelay(t, "--out", "sign", "--rtc-state", state)
	o := parseLink(t, r.link)
	if o.pairing {
		t.Fatal("a full relay's link must open #/settings")
	}
	at := o.candidates[0].Addr()
	p := openPage(t, o)
	p.handshake()
	st := p.status()
	if st["outbound"] != "sign" || st["mode"] != "direct" || st["lan"] != true {
		t.Errorf("STATUS %v", st)
	}
	p.arrived(o)

	// An echo server on this host's LAN address, on a port the rules allow.
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(at, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	echo := uint16(ln.Addr().(*net.TCPAddr).Port)
	if echo < 49152 || echo == 62078 {
		t.Skipf("the system picked port %d, outside the rules", echo)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	p.send(tConnect, 1, connectPayload(sTCP, echo, at.String()))
	credit := binary.LittleEndian.Uint32(p.expect(tContinue, 1)) // the stream-open confirmation
	if credit != 128 {
		t.Errorf("open confirmation credit %d", credit)
	}
	// More than a buffer's worth, each packet over several SCTP chunks.
	var sent, got bytes.Buffer
	for i := range 400 {
		for credit == 0 {
			pk := p.next("DATA or CONTINUE on stream 1", func(pk packet) bool { return pk.id == 1 })
			switch pk.typ {
			case tContinue:
				credit = binary.LittleEndian.Uint32(pk.payload)
			case tData:
				got.Write(pk.payload)
			default:
				t.Fatalf("packet 0x%02x on stream 1", pk.typ)
			}
		}
		chunk := bytes.Repeat([]byte{byte(i)}, 3000)
		sent.Write(chunk)
		p.send(tData, 1, chunk)
		credit--
	}
	for got.Len() < sent.Len() {
		pk := p.next("echoed DATA", func(pk packet) bool { return pk.id == 1 && pk.typ != tContinue })
		if pk.typ != tData {
			t.Fatalf("packet 0x%02x on stream 1", pk.typ)
		}
		got.Write(pk.payload)
	}
	if !bytes.Equal(got.Bytes(), sent.Bytes()) {
		t.Fatal("echoed data differs")
	}
	p.send(tClose, 1, []byte{rVoluntary})

	// Refused: a closed port the rules allow.
	closed, err := net.Listen("tcp4", netip.AddrPortFrom(at, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(closed.Addr().(*net.TCPAddr).Port)
	closed.Close()
	p.send(tConnect, 3, connectPayload(sTCP, closedPort, at.String()))
	p.expectClosed(3, rRefused, "a closed port")

	// Blocked by the rules.
	for i, c := range []struct {
		typ  byte
		host string
		port uint16
	}{
		{sTCP, at.String(), 22},
		{sTCP, at.String(), 62078},
		{sTCP, "127.0.0.1", echo},
		{sTCP, "192.0.2.1", 50000},
		{sTCP, "example.com", 443},
		{sTCP, "gsa.apple.com", 80},
		{sUDP, at.String(), 50000},
	} {
		id := uint32(101 + 2*i)
		p.send(tConnect, id, connectPayload(c.typ, c.port, c.host))
		p.expectClosed(id, rBlocked, fmt.Sprintf("%s:%d (type %d)", mask(c.host), c.port, c.typ))
	}

	// A host the rules allow, dialed if this Mac is online: not blocked.
	p.send(tConnect, 5, connectPayload(sTCP, 443, "gsa.apple.com"))
	pk := p.next("an answer for gsa.apple.com:443", func(pk packet) bool { return pk.id == 5 })
	switch {
	case pk.typ == tContinue:
		t.Log("gsa.apple.com:443: connected")
		p.send(tClose, 5, []byte{rVoluntary})
	case pk.typ == tClose && len(pk.payload) == 1 && pk.payload[0] != rBlocked && pk.payload[0] != rInvalid:
		t.Logf("gsa.apple.com:443: closed with 0x%02x (offline?)", pk.payload[0])
	default:
		t.Errorf("gsa.apple.com:443: packet 0x%02x %x", pk.typ, pk.payload)
	}

	// PEERS: a Bonjour browse. A made-up iPhone, registered on this Mac
	// only (dns-sd -lo), so nothing reaches the LAN.
	fake := exec.Command("dns-sd", "-lo", "-P", "SIW Swift Test Peer", "_apple-mobdev2._tcp", "local", "32498",
		"siw-swift-test-peer.local", "100.127.255.254", "model=iPhone15,2")
	if err := fake.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = fake.Process.Kill()
		_ = fake.Wait()
	}()
	time.Sleep(time.Second)
	p.send(tPeers, 0, nil)
	var peers struct {
		Source string `json:"source"`
		Peers  []struct {
			IP     string `json:"ip"`
			Name   string `json:"name"`
			OS     string `json:"os"`
			Online bool   `json:"online"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(p.expect(tPeers, 0), &peers); err != nil {
		t.Fatal(err)
	}
	if peers.Source != "mdns" || peers.Peers == nil {
		t.Errorf("PEERS source %q, peers %v", peers.Source, peers.Peers != nil)
	}
	faked := false
	for _, peer := range peers.Peers {
		ip, err := netip.ParseAddr(peer.IP)
		if err != nil || !ip.Is4() || peer.Name == "" || !peer.Online {
			t.Errorf("a peer %q named %q", mask(peer.IP), peer.Name)
		}
		if peer.IP == "100.127.255.254" {
			faked = true
			if peer.Name != "siw-swift-test-peer" || peer.OS != "iOS" {
				t.Errorf("the made-up iPhone: %+v", peer)
			}
		}
	}
	if !faked {
		t.Errorf("PEERS didn't list the made-up iPhone (%d peers)", len(peers.Peers))
	}
	t.Logf("PEERS: %d device(s)", len(peers.Peers))
	p.leave()

	// The state file keeps the link across runs.
	info, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("state file mode %v", info.Mode().Perm())
	}
	var saved map[string]string
	raw, _ := os.ReadFile(state)
	if err := json.Unmarshal(raw, &saved); err != nil || saved["ufrag"] == "" || !strings.Contains(saved["key"], "PRIVATE KEY") || !strings.Contains(saved["cert"], "CERTIFICATE") {
		t.Errorf("state file: %v", err)
	}
	r2 := startRelay(t, "--out", "sign", "--rtc-state", state)
	if parseLink(t, r2.link).param != o.param {
		t.Error("the full relay's link changed across runs with the same --rtc-state")
	}
	// And the kept certificate still works.
	o2 := parseLink(t, r2.link)
	p2 := openPage(t, o2)
	p2.handshake()

	// A page that skips the handshake is closed.
	p3 := openPage(t, o2)
	channelClosed := make(chan struct{})
	p3.dc.OnClose(func() { close(channelClosed) })
	p3.expect(tInfo, 0)
	p3.send(tConnect, 1, connectPayload(sTCP, echo, at.String()))
	if r := p3.expect(tClose, 0); len(r) != 1 || r[0] != rInvalid {
		t.Errorf("CONNECT before INFO: CLOSE %x on stream 0", r)
	}
	select {
	case <-channelClosed:
	case <-time.After(10 * time.Second):
		t.Error("the channel stayed open after a failed handshake")
	}

	// Without the extensions: no listeners, and STATUS goes unanswered.
	p4 := openPage(t, o2)
	p4.expect(tInfo, 0)
	p4.send(tInfo, 0, []byte{2, 0})
	p4.expect(tContinue, 0)
	p4.send(tConnect, 1, connectPayload(sListen, 0, ""))
	p4.expectClosed(1, rInvalid, "a listener without the socket extension")
	p4.send(tStatus, 0, nil)
	p4.send(tInterfaces, 0, nil)
	p4.send(tConnect, 3, connectPayload(sTCP, 50000, "192.0.2.1"))
	if pk := p4.next("the CLOSE on stream 3", func(packet) bool { return true }); pk.typ != tClose || pk.id != 3 {
		t.Errorf("without the extensions, got packet 0x%02x on stream %d first", pk.typ, pk.id)
	}
}

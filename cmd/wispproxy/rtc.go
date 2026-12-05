package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sideinstall/WISPProxy/mdns"
	"github.com/sideinstall/WISPProxy/netif"
	"github.com/sideinstall/WISPProxy/rtc"
	"github.com/sideinstall/WISPProxy/server"
)

// rescanEvery is how often the WebRTC entry looks at this host's addresses
// again, to bind a socket to new ones and close those of gone ones.
const rescanEvery = 30 * time.Second

// hostAddrs lists this host's addresses and defaultRoute finds its
// default-route IPv4; tests replace them.
var (
	hostAddrs    = netif.Addrs
	defaultRoute = netif.DefaultRouteIPv4
)

// rtcEntry is the WebRTC entry (--rtc): its sockets, one per local
// address, its state and the server answering on them.
type rtcEntry struct {
	port  int
	host  netip.Addr // --rtc's address; invalid: every address of this host
	state *rtc.State
	// ephemeral: the state is this run's only (--pairing without
	// --rtc-state).
	ephemeral bool
	from      rtcFrom // --rtc-from, or its default
	site      string
	page      rtc.Page
	// steps: the proxy serves only this entry, so it prints for people:
	// steps, the QR code and the link, on stdout.
	steps bool
	// pairing prints for people (--out pair): steps, the QR code and the
	// link on stdout.
	pairing bool
	// onDevice: the page is on this device (--on-device), so no QR code.
	onDevice bool
	// store: the proxy keeps IPAs (--store): the settings link says so.
	store bool
	verbose  bool
	// answers: pages' answers are read from standard input.
	answers bool
	// resolve looks up the mDNS names in pages' answers.
	resolve rtc.Resolver
	srv     *rtc.Server
	socks   *rtc.Sockets
	wisp    atomic.Pointer[server.Server]

	mu        sync.Mutex
	tailnetPC net.PacketConn
	tailnetIP netip.Addr
	failed    map[netip.Addr]bool // binds that failed and were logged
	printed   []netip.AddrPort    // the addresses of the link printed last
	shown     bool                // printed (a link, or that there is none)
	linked    bool                // a link was printed

	// unlisted: this host's addresses can't be listed (iSH), so the
	// sockets are on 0.0.0.0 and ::.
	unlisted bool
	// selfAddrs are this host's addresses for --rtc-from self: as listed,
	// or where they can't be, the default route's.
	selfAddrs []netip.Addr
}

// loopAddr is where LocalDevVPN loops this device's own traffic back
// from: a page on the device reaches the proxy there on any network.
var loopAddr = netip.MustParseAddr(onDeviceAddr)

func newRTCEntry(f *flags) (*rtcEntry, error) {
	if err := rtc.CheckSite(f.site); err != nil {
		return nil, fmt.Errorf("--site %q: %w", f.site, err)
	}
	e := &rtcEntry{site: f.site, page: f.linkPage, steps: f.rtcOnly && !f.onDevice, pairing: f.pairing, onDevice: f.onDevice, store: f.store != "",
		from: f.inbound, verbose: f.verbose, failed: map[netip.Addr]bool{}}
	e.resolve = func(ctx context.Context, names []string) (map[string][]netip.Addr, error) {
		return mdns.Resolve(ctx, names, mdns.ResolveWait)
	}
	host, portText, err := net.SplitHostPort(f.rtcAddr)
	if err == nil {
		e.port, err = strconv.Atoi(portText)
	}
	if err != nil || e.port < 0 || e.port > 65535 {
		return nil, fmt.Errorf("%q: an address like :8791 or 192.0.2.10:8791", f.rtcAddr)
	}
	if host != "" {
		if e.host, err = netip.ParseAddr(host); err != nil {
			return nil, fmt.Errorf("%q: an address like :8791 or 192.0.2.10:8791", f.rtcAddr)
		}
		if e.host = e.host.Unmap(); e.host.IsUnspecified() {
			e.host = netip.Addr{}
		}
	}
	if err := e.loadState(f); err != nil {
		return nil, err
	}
	e.srv = rtc.NewServer(rtc.Options{
		State: e.state,
		Allow: func(a netip.Addr) bool { return e.from.allows(a, e.isSelf) },
		Serve: func(ch *rtc.Channel, remote string) {
			if s := e.wisp.Load(); s != nil {
				s.ServeChannel(ch, remote)
			}
		},
		Logf:    log.Printf,
		Verbose: f.verbose,
	})
	e.socks = e.srv.Sockets(e.port)
	failed := e.socks.Update(e.localAddrs())
	for _, b := range failed {
		// [::] is bound only if it can be, beside 0.0.0.0.
		if rtc.AddrInUse(b) && b.Addr != netip.IPv6Unspecified() {
			e.close()
			return nil, fmt.Errorf("UDP port %d is in use on %s: is wispproxy (or the pairing helper) running already? --rtc :<port> picks another port", b.Port, b.Addr)
		}
	}
	if len(e.socks.Addrs()) == 0 {
		e.close()
		if len(failed) > 0 {
			return nil, failed[0]
		}
		return nil, fmt.Errorf("this host has no address to listen on")
	}
	e.logFailed(failed)
	e.port = e.socks.Port()
	return e, nil
}

// loadState reads or makes the entry's ufrag, password and certificate:
// --rtc-state's (--ice fixed), or new ones for this run (--ice random).
func (e *rtcEntry) loadState(f *flags) error {
	if !f.fixedICE {
		st, err := rtc.NewState()
		if err != nil {
			return err
		}
		e.state, e.ephemeral = st, true
		return nil
	}
	path := f.rtcState
	if path == "" {
		var err error
		if path, err = rtc.DefaultStatePath(); err != nil {
			// No $HOME (a bare shell in an app, say): a link for this run
			// only beats not starting.
			st, nerr := rtc.NewState()
			if nerr != nil {
				return nerr
			}
			log.Printf("warning: no user config dir (%v): the link is new on every start; set $HOME or --rtc-state to keep it", err)
			e.state, e.ephemeral = st, true
			return nil
		}
	}
	st, created, err := rtc.LoadState(path, f.rtcRotate)
	if err != nil {
		return err
	}
	e.state = st
	if created {
		log.Printf("WebRTC: new username, password and certificate in %s; links printed before no longer work", path)
	} else {
		log.Printf("WebRTC: username, password and certificate from %s (--rtc-rotate makes new ones)", path)
	}
	return nil
}

// localAddrs are the addresses to have a socket on: --rtc's, or every
// address of this host's up interfaces. Where those can't be listed (iSH:
// no netlink), or there are none, 0.0.0.0 and ::, which the link names by
// the default route's address. For --rtc-from self it also notes this
// host's addresses, each time.
func (e *rtcEntry) localAddrs() []netip.Addr {
	if e.host.IsValid() {
		if e.from.self {
			e.noteSelf(listHostAddrs())
		}
		return []netip.Addr{e.host}
	}
	addrs, err := listHostAddrs()
	e.noteSelf(addrs, err)
	e.mu.Lock()
	was := e.unlisted
	e.unlisted = err != nil
	e.mu.Unlock()
	if err == nil {
		if was {
			log.Printf("--rtc: this host's addresses can be listed now: a socket on each")
		}
		return addrs
	}
	if !was {
		log.Printf("warning: --rtc: can't list this host's addresses (%v): listening on 0.0.0.0 (and [::]) instead, with the default route's address in the link", err)
	}
	return []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
}

// listHostAddrs lists this host's addresses; none is an error too.
func listHostAddrs() ([]netip.Addr, error) {
	addrs, err := hostAddrs()
	if err == nil && len(addrs) == 0 {
		err = errors.New("none found")
	}
	return addrs, err
}

// noteSelf keeps this host's addresses for --rtc-from self: addrs, or if
// they couldn't be listed, the default route's.
func (e *rtcEntry) noteSelf(addrs []netip.Addr, err error) {
	if !e.from.self {
		return
	}
	var self []netip.Addr
	if err == nil {
		for _, a := range addrs {
			self = append(self, a.Unmap().WithZone(""))
		}
	} else if a, err := defaultRoute(); err == nil {
		self = []netip.Addr{a}
	}
	e.mu.Lock()
	e.selfAddrs = self
	e.mu.Unlock()
}

// isSelf reports whether a is this host itself (--rtc-from self):
// loopback, one of its addresses, or loopAddr, which LocalDevVPN loops
// this device's own packets back from. A LAN host may forge a check from
// 10.7.0.1 (it needs the link's password too), but it can't finish ICE and
// DTLS: while LocalDevVPN is connected, the answers to 10.7.0.1 go into
// its tunnel, back to this device.
func (e *rtcEntry) isSelf(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() || a == loopAddr {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Contains(e.selfAddrs, a)
}

// isSelfNow reports whether a is this host itself, as isSelf does, with
// this host's addresses read now: for pages' listeners (--in self), where a
// connection is rare.
func isSelfNow(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() || a == loopAddr {
		return true
	}
	if addrs, err := listHostAddrs(); err == nil {
		for _, h := range addrs {
			if h.Unmap().WithZone("") == a {
				return true
			}
		}
		return false
	}
	d, err := defaultRoute()
	return err == nil && d == a
}

// logFailed logs the addresses that couldn't be bound, each once until it
// binds or goes away: IPv4 ones, which a link may carry, and with -v the
// rest too (an IPv6 address still being checked for duplicates, say).
func (e *rtcEntry) logFailed(failed []*rtc.BindError) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := map[netip.Addr]bool{}
	for _, b := range failed {
		now[b.Addr] = true
		if !e.failed[b.Addr] && (b.Addr.Is4() || e.verbose) {
			log.Printf("warning: --rtc: %v (trying again every %v)", b, rescanEvery)
		}
	}
	e.failed = now
}

// describe names the entry's sockets for STATUS's listeners.
func (e *rtcEntry) describe() string {
	if e.host.IsValid() {
		return netip.AddrPortFrom(e.host, uint16(e.port)).String()
	}
	return fmt.Sprintf(":%d (each address of this host)", e.port)
}

// start answers pages through srv, prints the link, follows this host's
// addresses and reads pages' answers from standard input (when it is a
// terminal or a pipe) until ctx ends.
func (e *rtcEntry) start(ctx context.Context, srv *server.Server) {
	e.wisp.Store(srv)
	e.answers = answersFrom(os.Stdin)
	from := e.from.String()
	if runtime.GOOS == "windows" && !e.pairing {
		log.Print(firewallHint)
	}
	if e.pairing {
		log.Printf("waiting for the page on udp %s", e.describe())
	} else {
		log.Printf("serving Wisp over WebRTC on udp %s, for pages from %s", e.describe(), from)
	}
	e.printLink()
	go e.follow(ctx)
	if e.answers {
		if !e.pairing && isTerminal(os.Stdin) {
			log.Printf("WebRTC: if this host's firewall keeps a page out, the page shows a line starting with siw-answer: paste it here and press Enter")
		}
		go e.readAnswers(ctx, os.Stdin)
	}
}

// readAnswers reads pages' answers from r (docs/sockets.md, "Answer") and
// knocks on each page's addresses, until r ends.
func (e *rtcEntry) readAnswers(ctx context.Context, r io.Reader) {
	readFromBackground()
	readAnswers(r, func(a *rtc.Answer) { e.takeAnswer(ctx, a) }, log.Printf)
}

// takeAnswer knocks on the page's addresses with its answer, in the
// background: the page's own checks get through this host's firewall
// afterwards, and its certificate must be the answer's.
func (e *rtcEntry) takeAnswer(ctx context.Context, a *rtc.Answer) {
	go e.socks.Knock(ctx, a, e.resolve)
}

// follow binds a socket to each new address of this host and closes those
// of gone ones, every rescanEvery, and prints the link again when its
// addresses change. With an address in --rtc, it binds that one again if
// its socket failed.
func (e *rtcEntry) follow(ctx context.Context) {
	t := time.NewTicker(rescanEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		e.logFailed(e.socks.Update(e.localAddrs()))
		e.printLink()
	}
}

// addTailnet answers pages on the tailnet node's IPv4 too, and prints the
// link with it: tsnet's own network stack, not the host's, carries the
// tailnet's UDP.
func (e *rtcEntry) addTailnet(node *tailnetNode) {
	if e.host.IsValid() {
		return
	}
	var ip netip.Addr
	if info := node.info(); info != nil {
		for _, text := range info.IPs {
			if a, err := netip.ParseAddr(text); err == nil && a.Is4() {
				ip = a
				break
			}
		}
	}
	if !ip.IsValid() {
		return
	}
	pc, err := node.listenPacket("udp4", netip.AddrPortFrom(ip, uint16(e.port)).String())
	if err != nil {
		log.Printf("warning: --rtc on the tailnet: %v", err)
		return
	}
	e.mu.Lock()
	e.tailnetPC, e.tailnetIP = pc, ip
	e.mu.Unlock()
	go func() {
		if err := e.srv.Serve(pc); err != nil {
			log.Printf("--rtc on the tailnet: %v", err)
		}
	}()
	log.Printf("serving Wisp over WebRTC on the tailnet too (udp %s)", pc.LocalAddr())
	e.printLink()
}

// linkAddrs are the link's addresses: --rtc's own, or the IPv4 addresses
// of the LAN interfaces that have a socket (with a socket on 0.0.0.0, the
// default route's), and the tailnet's. On-device, loopAddr comes first:
// the same on every network.
func (e *rtcEntry) linkAddrs() []netip.AddrPort {
	port := uint16(e.port)
	if e.host.IsValid() {
		return []netip.AddrPort{netip.AddrPortFrom(e.host, port)}
	}
	var out []netip.AddrPort
	if e.onDevice {
		out = append(out, netip.AddrPortFrom(loopAddr, port))
	}
	if e.socks.Has(netip.IPv4Unspecified()) {
		if a, err := defaultRoute(); err == nil && a != loopAddr {
			out = append(out, netip.AddrPortFrom(a, port))
		}
	} else {
		lans, err := netif.LAN()
		if err != nil {
			log.Printf("warning: --rtc: listing network interfaces: %v", err)
		}
		for _, lan := range lans {
			for _, a := range lan.IPv4() {
				if e.socks.Has(a) && !(e.onDevice && a == loopAddr) {
					out = append(out, netip.AddrPortFrom(a, port))
				}
			}
		}
	}
	e.mu.Lock()
	tailnet := e.tailnetIP
	e.mu.Unlock()
	if tailnet.IsValid() {
		out = append(out, netip.AddrPortFrom(tailnet, port))
	}
	return out
}

// printLink prints the link and its QR code, unless its addresses are the
// ones printed last: serving only this entry, with the steps, on stdout;
// otherwise in the log, the QR code on stderr (none on-device, where there
// is nothing to scan it with). Without an address it says so, and the link
// comes once there is one.
func (e *rtcEntry) printLink() {
	addrs := e.linkAddrs()
	e.mu.Lock()
	same := e.shown && slices.Equal(addrs, e.printed)
	again := e.linked
	if !same {
		e.printed, e.shown = addrs, true
		e.linked = e.linked || len(addrs) > 0
	}
	e.mu.Unlock()
	if same {
		return
	}
	if len(addrs) == 0 {
		if e.steps {
			printNoAddress(os.Stdout)
		} else {
			log.Printf("warning: --rtc: no LAN interface (up, multicast, not a tunnel, with a private IPv4 address) yet, so no link: it is printed once one comes up")
		}
		return
	}
	link := rtc.Link(e.site, e.page, addrs, e.state)
	if e.store && e.page == rtc.PageSettings {
		// The page keeps IPAs here (server.StorageHost).
		link += "&store=relay"
	}
	if e.steps {
		printLinkSteps(os.Stdout, link, e.pairing, again, e.ephemeral, e.answers)
		return
	}
	what := "WebRTC link"
	if again {
		what = "WebRTC link, with the addresses this host has now"
	}
	if e.onDevice {
		note := "It works from this device: at " + onDeviceAddr + " while LocalDevVPN (or a WireGuard tunnel to --wg-key) is connected, otherwise at its Wi-Fi address."
		if e.from.selfOnly() {
			note += " Other devices can't use it (--in self); --in lan lets the LAN in."
		}
		log.Printf("%s: open it in Safari on this device. It holds the entry's password, so share it only like one:\n  %s\n%s", what, link, note)
		return
	}
	log.Printf("%s; it holds the entry's password, so share it only like one:\n  %s", what, link)
	if qr, err := rtc.QR(link, colors(os.Stderr)); err == nil {
		fmt.Fprint(os.Stderr, qr)
	}
}

func (e *rtcEntry) close() {
	e.srv.Close()
	e.socks.Close()
	e.mu.Lock()
	if e.tailnetPC != nil {
		e.tailnetPC.Close()
	}
	e.mu.Unlock()
}

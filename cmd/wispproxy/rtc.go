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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sideinstall/WISPProxy/config"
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
	from      []netip.Prefix // --rtc-from; nil: local addresses
	site      string
	page      rtc.Page
	// pairing prints for people (--pairing): steps, the QR code and the
	// link on stdout.
	pairing bool
	verbose bool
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
}

func newRTCEntry(f *flags) (*rtcEntry, error) {
	if err := rtc.CheckSite(f.site); err != nil {
		return nil, fmt.Errorf("--site %q: %w", f.site, err)
	}
	e := &rtcEntry{site: f.site, page: f.linkPage, pairing: f.pairing, verbose: f.verbose, failed: map[netip.Addr]bool{}}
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
	if f.rtcFrom != "" {
		for _, c := range splitList(f.rtcFrom) {
			cidr, err := config.ParseCidr(c)
			if err != nil {
				return nil, fmt.Errorf("--rtc-from: %w", err)
			}
			e.from = append(e.from, cidr.Prefix())
		}
	}
	if err := e.loadState(f); err != nil {
		return nil, err
	}
	e.srv = rtc.NewServer(rtc.Options{
		State: e.state,
		From:  e.from,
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
// --rtc-state's, or with --pairing and no --rtc-state new ones for this run.
func (e *rtcEntry) loadState(f *flags) error {
	if f.pairing && f.rtcState == "" {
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
			return fmt.Errorf("no --rtc-state and no user config dir: %w", err)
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
// the default route's address.
func (e *rtcEntry) localAddrs() []netip.Addr {
	if e.host.IsValid() {
		return []netip.Addr{e.host}
	}
	addrs, err := hostAddrs()
	if err == nil && len(addrs) == 0 {
		err = errors.New("none found")
	}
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
	from := "local addresses"
	if e.from != nil {
		list := make([]string, len(e.from))
		for i, p := range e.from {
			list[i] = p.String()
		}
		from = strings.Join(list, ", ")
	}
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
// default route's), and the tailnet's.
func (e *rtcEntry) linkAddrs() []netip.AddrPort {
	port := uint16(e.port)
	if e.host.IsValid() {
		return []netip.AddrPort{netip.AddrPortFrom(e.host, port)}
	}
	var out []netip.AddrPort
	if e.socks.Has(netip.IPv4Unspecified()) {
		if a, err := defaultRoute(); err == nil {
			out = append(out, netip.AddrPortFrom(a, port))
		}
	} else {
		lans, err := netif.LAN()
		if err != nil {
			log.Printf("warning: --rtc: listing network interfaces: %v", err)
		}
		for _, lan := range lans {
			for _, a := range lan.IPv4() {
				if e.socks.Has(a) {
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
// ones printed last: in pairing mode with the steps to pair, on stdout;
// otherwise in the log, the QR code on stderr. Without an address it says
// so, and the link comes once there is one.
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
		if e.pairing {
			printNoAddress(os.Stdout)
		} else {
			log.Printf("warning: --rtc: no LAN interface (up, multicast, not a tunnel, with a private IPv4 address) yet, so no link: it is printed once one comes up")
		}
		return
	}
	link := rtc.Link(e.site, e.page, addrs, e.state)
	if e.pairing {
		printPairingLink(os.Stdout, link, again, e.ephemeral, e.answers)
		return
	}
	what := "WebRTC link"
	if again {
		what = "WebRTC link, with the addresses this host has now"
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

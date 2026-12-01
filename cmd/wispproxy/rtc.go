package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/netif"
	"github.com/sideinstall/WISPProxy/rtc"
	"github.com/sideinstall/WISPProxy/server"
)

// rtcEntry is the WebRTC entry (--rtc): its sockets, its state and the
// server answering on them.
type rtcEntry struct {
	pc    net.PacketConn
	port  int
	host  netip.Addr // --rtc's address; invalid or unspecified: every LAN address
	state *rtc.State
	from  []netip.Prefix // --rtc-from; nil: local addresses
	site  string
	srv   *rtc.Server

	mu        sync.Mutex
	tailnetPC net.PacketConn
}

func newRTCEntry(f *flags) (*rtcEntry, error) {
	if err := rtc.CheckSite(f.site); err != nil {
		return nil, fmt.Errorf("--site %q: %w", f.site, err)
	}
	e := &rtcEntry{site: f.site}
	host, _, err := net.SplitHostPort(f.rtcAddr)
	if err != nil {
		return nil, err
	}
	if host != "" {
		if e.host, err = netip.ParseAddr(host); err != nil {
			return nil, fmt.Errorf("%q: an address like :8791 or 192.0.2.10:8791", f.rtcAddr)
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
	path := f.rtcState
	if path == "" {
		if path, err = rtc.DefaultStatePath(); err != nil {
			return nil, fmt.Errorf("no --rtc-state and no user config dir: %w", err)
		}
	}
	var created bool
	if e.state, created, err = rtc.LoadState(path, f.rtcRotate); err != nil {
		return nil, err
	}
	if created {
		log.Printf("WebRTC: new username, password and certificate in %s; links printed before no longer work", path)
	} else {
		log.Printf("WebRTC: username, password and certificate from %s (--rtc-rotate makes new ones)", path)
	}
	if e.pc, err = net.ListenPacket("udp", f.rtcAddr); err != nil {
		return nil, err
	}
	if uc, ok := e.pc.(*net.UDPConn); ok {
		// Every page's DTLS and SCTP come through this one socket.
		_ = uc.SetReadBuffer(4 << 20)
		_ = uc.SetWriteBuffer(4 << 20)
	}
	e.port = e.pc.LocalAddr().(*net.UDPAddr).Port
	return e, nil
}

// start answers pages on the socket and prints the link.
func (e *rtcEntry) start(srv *server.Server, f *flags, errc chan<- error) {
	e.srv = rtc.NewServer(rtc.Options{
		State:   e.state,
		From:    e.from,
		Serve:   func(ch *rtc.Channel, remote string) { srv.ServeChannel(ch, remote) },
		Logf:    log.Printf,
		Verbose: f.verbose,
	})
	go func() {
		if err := e.srv.Serve(e.pc); err != nil {
			errc <- fmt.Errorf("--rtc: %w", err)
		}
	}()
	from := "local addresses"
	if e.from != nil {
		list := make([]string, len(e.from))
		for i, p := range e.from {
			list[i] = p.String()
		}
		from = strings.Join(list, ", ")
	}
	log.Printf("serving Wisp over WebRTC on udp %s, for pages from %s", e.pc.LocalAddr(), from)
	e.printLink(netip.Addr{})
}

// addTailnet answers pages on the tailnet node's IPv4 too, and prints the
// link with it: tsnet's own network stack, not the host's, carries the
// tailnet's UDP.
func (e *rtcEntry) addTailnet(node *tailnetNode) {
	if e.host.IsValid() && !e.host.IsUnspecified() {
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
	pc, err := node.ts.ListenPacket("udp4", netip.AddrPortFrom(ip, uint16(e.port)).String())
	if err != nil {
		log.Printf("warning: --rtc on the tailnet: %v", err)
		return
	}
	e.mu.Lock()
	e.tailnetPC = pc
	e.mu.Unlock()
	go func() {
		if err := e.srv.Serve(pc); err != nil {
			log.Printf("--rtc on the tailnet: %v", err)
		}
	}()
	log.Printf("serving Wisp over WebRTC on the tailnet too (udp %s)", pc.LocalAddr())
	e.printLink(ip)
}

// addrs are the link's addresses: --rtc's own, or the LAN interfaces'
// IPv4 addresses, and the tailnet's.
func (e *rtcEntry) addrs(tailnet netip.Addr) []netip.AddrPort {
	port := uint16(e.port)
	if e.host.IsValid() && !e.host.IsUnspecified() {
		return []netip.AddrPort{netip.AddrPortFrom(e.host.Unmap(), port)}
	}
	var out []netip.AddrPort
	lans, err := netif.LAN()
	if err != nil {
		log.Printf("warning: --rtc: listing network interfaces: %v", err)
	}
	for _, lan := range lans {
		for _, a := range lan.IPv4() {
			out = append(out, netip.AddrPortFrom(a, port))
		}
	}
	if tailnet.IsValid() {
		out = append(out, netip.AddrPortFrom(tailnet, port))
	}
	return out
}

// printLink logs the link and draws its QR code on stderr.
func (e *rtcEntry) printLink(tailnet netip.Addr) {
	addrs := e.addrs(tailnet)
	if len(addrs) == 0 {
		log.Printf("warning: --rtc: no LAN interface (up, multicast, not a tunnel, with a private IPv4 address), so the link has no address yet")
	}
	link := rtc.Link(e.site, addrs, e.state)
	log.Printf("WebRTC link; it holds the entry's password, so share it only like one:\n  %s", link)
	if qr, err := rtc.QR(link); err == nil {
		fmt.Fprint(os.Stderr, qr)
	}
}

func (e *rtcEntry) close() {
	if e.srv != nil {
		e.srv.Close()
	}
	e.pc.Close()
	e.mu.Lock()
	if e.tailnetPC != nil {
		e.tailnetPC.Close()
	}
	e.mu.Unlock()
}

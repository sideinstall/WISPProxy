//go:build !no_tailnet

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/sideinstall/WISPProxy/server"
)

// tailnetBuilt: this build has the tailnet (it wasn't built with
// -tags no_tailnet).
const tailnetBuilt = true

// refreshInterval is how often the node's subnet routes and exit node are
// looked at again.
const refreshInterval = 2 * time.Second

// tailnetNode is the proxy's own tailnet node (--tailnet).
type tailnetNode struct {
	ts   *tsnet.Server
	self atomic.Pointer[server.TailnetInfo]

	// exitArg is --exit-node, a node name or Tailscale IP; "" for the local
	// exit.
	exitArg string
	// routes are the subnet routes other nodes advertise.
	routes atomic.Pointer[[]netip.Prefix]
	// exitName is the exit node's name once found; exitProblem says why it
	// couldn't be set as the exit node, if it couldn't.
	exitName    atomic.Pointer[string]
	exitProblem atomic.Pointer[string]
	exitIP      netip.Addr // the exit node pref set; refresh only
}

func newTailnetNode(f *flags) (*tailnetNode, error) {
	dir := f.stateDir
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, fmt.Errorf("no --state-dir and no user config dir: %w", err)
		}
		dir = filepath.Join(base, "wispproxy", "tsnet-"+f.hostname)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ts := &tsnet.Server{
		Hostname:   f.hostname,
		Dir:        dir,
		ControlURL: f.controlURL,
		Ephemeral:  f.ephemeral,
		// The login URL and status lines.
		UserLogf: func(format string, args ...any) { log.Printf("tailnet: "+format, args...) },
		// Auth key: TS_AUTHKEY (or TS_AUTH_KEY) in the environment, read by tsnet.
	}
	if f.verbose {
		ts.Logf = func(format string, args ...any) { log.Printf("tsnet: "+format, args...) }
	}
	log.Printf("tailnet: node %q, state in %s", f.hostname, dir)
	return &tailnetNode{ts: ts, exitArg: f.exitNode}, nil
}

// listen brings the node up (waiting for login if needed) and listens for
// HTTPS on :443: with the node's ts.net certificate from Tailscale, or with
// certs if given (for coordination servers without ts.net certificates, such
// as Headscale).
func (n *tailnetNode) listen(ctx context.Context, certs *certFiles) (net.Listener, error) {
	st, err := n.ts.Up(ctx)
	if err != nil {
		return nil, err
	}
	info := &server.TailnetInfo{Name: strings.TrimSuffix(st.Self.DNSName, ".")}
	for _, ip := range st.TailscaleIPs {
		info.IPs = append(info.IPs, ip.String())
	}
	n.self.Store(info)
	if err := n.configure(ctx); err != nil {
		return nil, err
	}
	go n.watch(ctx)
	if certs != nil {
		ln, err := n.ts.Listen("tcp", ":443")
		if err != nil {
			return nil, err
		}
		host := info.Name
		if names := certs.names(); len(names) > 0 {
			host = names[0]
		}
		log.Printf("serving wss://%s/wisp/ on the tailnet (%s) with %s", host, strings.Join(info.IPs, ", "), certs.certPath)
		return tls.NewListener(ln, &tls.Config{GetCertificate: certs.get, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}), nil
	}
	// HTTP/1.1 only: tsnet's TLS config offers no ALPN protocols.
	ln, err := n.ts.ListenTLS("tcp", ":443")
	if err != nil {
		return nil, fmt.Errorf("%w (a coordination server without ts.net certificates, such as Headscale, needs --tls-cert/--tls-key)", err)
	}
	log.Printf("serving wss://%s/wisp/ on the tailnet (%s)", info.Name, strings.Join(info.IPs, ", "))
	return ln, nil
}

func (n *tailnetNode) info() *server.TailnetInfo {
	return n.self.Load()
}

// dial connects through the node: a server.DialFunc.
func (n *tailnetNode) dial(ctx context.Context, network, address string) (net.Conn, error) {
	return n.ts.Dial(ctx, network, address)
}

// listenPacket listens for UDP on the node's own network stack.
func (n *tailnetNode) listenPacket(network, address string) (net.PacketConn, error) {
	return n.ts.ListenPacket(network, address)
}

func (n *tailnetNode) close() { n.ts.Close() }

// configure accepts the subnet routes other nodes advertise, so dials to
// them go through the node (tsnet doesn't by default), and sets or clears
// the exit node.
func (n *tailnetNode) configure(ctx context.Context) error {
	lc, err := n.ts.LocalClient()
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}
	if n.exitArg == "" {
		// Clear an exit node a run with --exit-node left in the state.
		mp.ExitNodeIDSet, mp.ExitNodeIPSet, mp.AutoExitNodeSet = true, true, true
	}
	if _, err := lc.EditPrefs(ctx, mp); err != nil {
		return fmt.Errorf("accepting subnet routes: %w", err)
	}
	n.refresh(ctx, lc)
	return nil
}

// watch refreshes the routes and the exit node until ctx ends, and logs
// when the exit node's state changes.
func (n *tailnetNode) watch(ctx context.Context) {
	lc, err := n.ts.LocalClient()
	if err != nil {
		return
	}
	last := ""
	t := time.NewTicker(refreshInterval)
	defer t.Stop()
	for {
		if n.exitArg != "" {
			var state string
			if name, err := n.exitNode(ctx); err != nil {
				state = err.Error()
			} else {
				state = "exit node " + name + " is online"
			}
			if state != last && ctx.Err() == nil {
				log.Printf("tailnet: %s", state)
				last = state
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n.refresh(ctx, lc)
	}
}

// refresh collects the peers' subnet routes and, with --exit-node, finds the
// exit node and sets it.
func (n *tailnetNode) refresh(ctx context.Context, lc *local.Client) {
	st, err := lc.Status(ctx)
	if err != nil {
		return
	}
	var routes []netip.Prefix
	for _, p := range st.Peer {
		if p.PrimaryRoutes == nil {
			continue
		}
		for _, r := range p.PrimaryRoutes.All() {
			if r.Bits() > 0 { // never a default route: that's an exit node
				routes = append(routes, r)
			}
		}
	}
	n.routes.Store(&routes)
	if n.exitArg != "" {
		n.setExitNode(ctx, lc, st)
	}
}

// setExitNode finds --exit-node among the peers (by name or Tailscale IP;
// it must offer to be an exit node) and makes it the node's exit node.
func (n *tailnetNode) setExitNode(ctx context.Context, lc *local.Client, st *ipnstate.Status) {
	var p ipn.Prefs
	if err := p.SetExitNodeIP(n.exitArg, st); err != nil {
		problem := fmt.Sprintf("exit node %s: %v", n.exitArg, err)
		n.exitProblem.Store(&problem)
		return
	}
	for _, peer := range st.Peer {
		for _, ip := range peer.TailscaleIPs {
			if ip == p.ExitNodeIP {
				name := peerName(peer, ip.String())
				n.exitName.Store(&name)
			}
		}
	}
	if p.ExitNodeIP != n.exitIP {
		mp := &ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeIP: p.ExitNodeIP}, ExitNodeIPSet: true, ExitNodeIDSet: true, AutoExitNodeSet: true}
		if _, err := lc.EditPrefs(ctx, mp); err != nil {
			problem := fmt.Sprintf("exit node %s: setting it: %v", n.exitArg, err)
			n.exitProblem.Store(&problem)
			return
		}
		n.exitIP = p.ExitNodeIP
		log.Printf("tailnet: exit node %s (%s) set", n.exitArg, p.ExitNodeIP)
	}
	n.exitProblem.Store(nil)
}

// subnetRoutes lists the subnet routes other nodes advertise.
func (n *tailnetNode) subnetRoutes() []netip.Prefix {
	if r := n.routes.Load(); r != nil {
		return *r
	}
	return nil
}

// exitNode reports whether the exit node can carry connections now, from
// the node's own view of it: set, in the tailnet, online. It is a
// server.ExitNodeFunc.
func (n *tailnetNode) exitNode(ctx context.Context) (string, error) {
	name := n.exitArg
	if v := n.exitName.Load(); v != nil {
		name = *v
	}
	if n.self.Load() == nil {
		return name, fmt.Errorf("exit node %s: the tailnet node isn't up yet", name)
	}
	lc, err := n.ts.LocalClient()
	if err != nil {
		return name, fmt.Errorf("exit node %s: %w", name, err)
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return name, fmt.Errorf("exit node %s: %w", name, err)
	}
	switch {
	case st.BackendState != ipn.Running.String():
		return name, fmt.Errorf("exit node %s: the tailnet node is %s", name, st.BackendState)
	case st.ExitNodeStatus == nil:
		if p := n.exitProblem.Load(); p != nil {
			return name, errors.New(*p)
		}
		return name, fmt.Errorf("exit node %s isn't in the tailnet", name)
	case !st.ExitNodeStatus.Online:
		return name, fmt.Errorf("exit node %s is offline", name)
	}
	return name, nil
}

// Source and Peers make the node the server's PeerSource.
func (n *tailnetNode) Source() string { return "tailnet" }

// Peers lists the node's tailnet peers by their first IPv4 address.
func (n *tailnetNode) Peers(ctx context.Context) ([]server.Peer, error) {
	if n.self.Load() == nil {
		return nil, errors.New("the tailnet node isn't up yet")
	}
	lc, err := n.ts.LocalClient()
	if err != nil {
		return nil, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	var peers []server.Peer
	for _, p := range st.Peer {
		// Other users' nodes shared in; `tailscale status` hides them too.
		if p.ShareeNode {
			continue
		}
		for _, ip := range p.TailscaleIPs {
			if ip.Is4() {
				peers = append(peers, server.Peer{IP: ip, Name: peerName(p, ip.String()), OS: p.OS, Online: p.Online})
				break
			}
		}
	}
	return peers, nil
}

// peerName is the first label of the peer's MagicDNS name, the machine name
// the admin console shows. HostName, what the node calls itself, is only a
// fallback.
func peerName(p *ipnstate.PeerStatus, ip string) string {
	if name, _, _ := strings.Cut(p.DNSName, "."); name != "" {
		return name
	}
	if p.HostName != "" {
		return p.HostName
	}
	return ip
}

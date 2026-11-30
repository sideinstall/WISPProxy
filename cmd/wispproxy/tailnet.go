package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/sideinstall/WISPProxy/server"
)

// tailnetNode is the proxy's own tailnet node (--tailnet).
type tailnetNode struct {
	ts   *tsnet.Server
	self atomic.Pointer[server.TailnetInfo]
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
	return &tailnetNode{ts: ts}, nil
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

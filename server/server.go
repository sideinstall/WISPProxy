// Package server is the relay's HTTP side and its Wisp sessions: the Wisp
// WebSocket endpoint (/wisp/), which opens TCP connections the config allows
// and, with the socket extension (docs/sockets.md), TCP listeners and UDP
// sockets; with the relay information extension, PEERS and STATUS; and
// GET /api/status, for people. ServeChannel runs the same sessions over
// other transports, such as the WebRTC entry's data channels.
package server

import (
	"cmp"
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/sideinstall/WISPProxy/config"
)

// Version is reported by STATUS and /api/status.
const Version = "0.3.0"

const (
	// DefaultBufferPackets is the per-stream buffer advertised in the initial
	// CONTINUE: how many DATA packets a client may send before it must wait
	// for another CONTINUE.
	DefaultBufferPackets = 128
	// maxMessage is the largest WebSocket message accepted from a client.
	maxMessage = 1<<20 + 64
	// readChunk is the largest DATA payload sent to a client.
	readChunk = 64 << 10
)

// DialFunc opens a TCP connection, like net.Dialer.DialContext.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// LookupFunc resolves a host name, like net.Resolver.LookupNetIP.
type LookupFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// ExitNodeFunc reports on a Tailscale exit node (--exit-node): its name,
// and an error saying why it can't carry connections right now (unknown to
// the tailnet, offline, the relay's node not up yet), nil when it can.
type ExitNodeFunc func(ctx context.Context) (name string, err error)

// TailnetInfo describes the relay's own tailnet node, for STATUS.
type TailnetInfo struct {
	Name string   `json:"name"`
	IPs  []string `json:"ips"`
}

// Options configure a Server.
type Options struct {
	Config *config.Config
	// DialTailnet dials through the relay's own tailnet node (--tailnet).
	// Destinations the tailnet owns go through it: tailnet addresses
	// (100.64.0.0/10, fd7a:115c:a1e0::/48) and TailnetRoutes; with ExitNode,
	// everything else too. Nil: the relay isn't a tailnet node, and
	// everything is dialed from the host.
	DialTailnet DialFunc
	// TailnetRoutes lists the subnet routes other tailnet nodes advertise,
	// which go through DialTailnet too. Nil: none.
	TailnetRoutes func() []netip.Prefix
	// ExitNode, with DialTailnet, makes a Tailscale exit node the exit
	// (--exit-node): destinations the tailnet doesn't own (other addresses,
	// resolved host names) are dialed through DialTailnet, which sends them
	// out of the exit node, and refused while ExitNode reports an error.
	// Nil: the exit is the host itself (DialInternet).
	ExitNode ExitNodeFunc
	// DialInternet dials from the host itself: the local exit. Nil uses
	// net.Dialer.
	DialInternet DialFunc
	// Lookup resolves internet host names. Nil uses net.DefaultResolver.
	Lookup LookupFunc
	// Tailnet, if set, reports the relay's tailnet name and addresses.
	Tailnet func() *TailnetInfo
	// Peers lists hosts for PEERS. Nil reports source "none".
	Peers PeerSource
	// Outbound and Inbound are reported by STATUS: what the relay does for
	// pages (OutboundPair, OutboundSign, OutboundFull, OutboundCustom) and
	// whom it serves (InboundSelf, InboundLAN, InboundCustom). "" reports
	// custom.
	Outbound, Inbound string
	// ListenFrom, if set, must also let a connection in to a page's TCP
	// listener (or a datagram to its UDP socket), besides the allow.listen
	// rule's `from`: whom the relay serves (wispproxy --in).
	ListenFrom func(netip.Addr) bool
	// Listeners are reported by STATUS, e.g. "http 0.0.0.0:8790".
	Listeners []string
	// Dev is reported by STATUS: the --dev preset is in use.
	Dev bool
	// LAN is reported by STATUS: the host's own LAN is in use (--lan), for
	// PEERS' mDNS browse. It doesn't change how anything is dialed.
	LAN bool
	// RTC, if set, is reported by STATUS: the WebRTC entry is on.
	RTC *RTCInfo
	// Loopbacks are addresses that lead back to this host, like loopback
	// (LocalDevVPN's 10.7.0.1): STATUS's relay_ip is never one of them.
	Loopbacks []netip.Addr
	// Sockets replaces the socket extension's interface list and multicast
	// options, for tests. The zero value uses the host's.
	Sockets SocketHooks
	// TrustProxy takes the client address and scheme from X-Forwarded-For
	// and X-Forwarded-Proto, for a relay behind a reverse proxy.
	TrustProxy bool
	// BufferPackets overrides DefaultBufferPackets.
	BufferPackets uint32
	// Logf logs connections, refusals and errors. Nil uses log.Printf.
	Logf func(format string, args ...any)
	// Verbose also logs every stream.
	Verbose bool
	// Storage, if set, serves the IPA storage (StorageHandler, wispproxy
	// --store) to CONNECTs to StorageHost:StoragePort. STATUS reports it.
	Storage http.Handler
}

// Server serves the Wisp endpoint and the HTTP API.
type Server struct {
	opts        Options
	cfg         *config.Config
	mux         *http.ServeMux
	tailnetDial bool
	ownAddrs    func() []netip.Addr
	sessions    atomic.Int64
	streams     atomic.Int64
	started     time.Time
	// interfacesFailed: listing the host's interfaces failed and was
	// logged, once.
	interfacesFailed atomic.Bool
	// The storage's HTTP server, started with its first stream.
	storageOnce sync.Once
	storageLn   *storageListener
}

// New makes a Server.
func New(opts Options) *Server {
	if opts.Config == nil {
		opts.Config = &config.Config{Limits: config.DefaultLimits()}
	}
	if opts.BufferPackets == 0 {
		opts.BufferPackets = DefaultBufferPackets
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	if opts.DialInternet == nil {
		opts.DialInternet = (&net.Dialer{}).DialContext
	}
	if opts.Lookup == nil {
		opts.Lookup = net.DefaultResolver.LookupNetIP
	}
	s := &Server{opts: opts, cfg: opts.Config, mux: http.NewServeMux(), started: time.Now()}
	s.ownAddrs = s.hostAddrs
	if opts.DialTailnet == nil {
		s.opts.DialTailnet = opts.DialInternet
		s.opts.ExitNode = nil // an exit node needs a tailnet node
	} else {
		s.tailnetDial = true
	}
	s.mux.HandleFunc("/wisp/{$}", s.handleWisp)
	s.mux.HandleFunc("/wisp", s.handleWisp)
	s.mux.HandleFunc("/api/status", s.handleStatus)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) logf(format string, args ...any) { s.opts.Logf(format, args...) }

func (s *Server) vlogf(format string, args ...any) {
	if s.opts.Verbose {
		s.opts.Logf(format, args...)
	}
}

// What a relay does for pages, and whom it serves, in STATUS.
const (
	// OutboundPair lets a page pair, and connects nowhere for it.
	OutboundPair = "pair"
	// OutboundSign lets a page pair and install: the device's ports and
	// Apple's hosts.
	OutboundSign = "sign"
	// OutboundFull lets a page dial anything (for debugging).
	OutboundFull = "full"
	// OutboundCustom is a config file's rules.
	OutboundCustom = "custom"

	// InboundSelf serves only this host itself.
	InboundSelf = "self"
	// InboundLAN serves local addresses (the LAN, the tailnet, loopback).
	InboundLAN = "lan"
	// InboundCustom serves the addresses given.
	InboundCustom = "custom"
)

// Status is the body of STATUS and GET /api/status.
type Status struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Outbound is what the relay does for pages: pair, sign, full or custom.
	Outbound string `json:"outbound"`
	// Inbound is whom it serves: self, lan or custom.
	Inbound string `json:"inbound"`
	// Mode is "tailnet" when the relay is a tailnet node and dials what the
	// tailnet owns through it, "direct" when it dials everything from the
	// host.
	Mode string `json:"mode"`
	Dev  bool   `json:"dev"`
	// LAN: the host's own LAN is in use (--lan).
	LAN bool `json:"lan"`
	// RTC is the WebRTC entry, when it is on.
	RTC *RTCInfo `json:"rtc,omitempty"`
	// Storage: the relay keeps IPAs for pages (--store), at StorageHost.
	Storage bool `json:"storage,omitempty"`
	// Exit is where destinations the tailnet doesn't own leave from.
	Exit        ExitInfo      `json:"exit"`
	Listeners   []string      `json:"listeners"`
	Tailnet     *TailnetInfo  `json:"tailnet,omitempty"`
	Connections int64         `json:"connections"`
	Streams     int64         `json:"streams"`
	Templates   []string      `json:"templates"`
	Limits      config.Limits `json:"limits"`
	UptimeSecs  int64         `json:"uptime_secs"`
	// Session is the asking session's addresses: STATUS's, or
	// /api/status's HTTP connection's.
	Session *SessionInfo `json:"session,omitempty"`
}

// SessionInfo is STATUS's session: plain IP addresses, without port or
// zone, each left out when unknown.
type SessionInfo struct {
	// RelayIP is the local address the session came in on; when that is
	// unspecified or loopback, the default route's IPv4.
	RelayIP string `json:"relay_ip,omitempty"`
	// PeerIP is the client's address as the transport sees it: the TCP
	// peer (never X-Forwarded-For), or where the WebRTC page's checks
	// came from. Loopback as it is.
	PeerIP string `json:"peer_ip,omitempty"`
}

// ExitInfo is the exit in STATUS: {"kind":"local"}, or
// {"kind":"tailscale","node":"<name>","online":true|false}.
type ExitInfo struct {
	// Kind is "local" (the host itself) or "tailscale" (an exit node).
	Kind string `json:"kind"`
	Node string `json:"node,omitempty"`
	// Online says whether the exit node can carry connections now.
	Online *bool `json:"online,omitempty"`
}

// RTCInfo describes the WebRTC entry in STATUS: its UDP port. The link's
// credentials are never reported.
type RTCInfo struct {
	Port int `json:"port"`
}

// Status reports the relay's state.
func (s *Server) Status() Status {
	mode := "direct"
	if s.tailnetDial {
		mode = "tailnet"
	}
	st := Status{
		Name:        "wispproxy",
		Version:     Version,
		Outbound:    cmp.Or(s.opts.Outbound, OutboundCustom),
		Inbound:     cmp.Or(s.opts.Inbound, InboundCustom),
		Mode:        mode,
		Dev:         s.opts.Dev,
		LAN:         s.opts.LAN,
		Listeners:   s.opts.Listeners,
		Connections: s.sessions.Load(),
		Streams:     s.streams.Load(),
		Templates:   s.cfg.Templates,
		Limits:      s.cfg.Limits,
		UptimeSecs:  int64(time.Since(s.started).Seconds()),
	}
	if st.Templates == nil {
		st.Templates = []string{}
	}
	if st.Listeners == nil {
		st.Listeners = []string{}
	}
	if s.opts.Tailnet != nil {
		st.Tailnet = s.opts.Tailnet()
	}
	st.RTC = s.opts.RTC
	st.Storage = s.opts.Storage != nil
	st.Exit = ExitInfo{Kind: "local"}
	if s.opts.ExitNode != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		name, err := s.opts.ExitNode(ctx)
		cancel()
		online := err == nil
		st.Exit = ExitInfo{Kind: "tailscale", Node: name, Online: &online}
	}
	return st
}

// sessionInfo is STATUS's session for a session that came in on local from
// peer; nil when both are unknown. A local address that is unspecified or
// leads back to this host (loopback, Loopbacks) gives the default route's.
func (s *Server) sessionInfo(local, peer netip.Addr) *SessionInfo {
	var info SessionInfo
	local = local.Unmap().WithZone("")
	if local.IsValid() && (local.IsUnspecified() || s.loops(local)) {
		local = netip.Addr{}
		if a, err := s.defaultRoute(); err == nil && !a.IsUnspecified() && !s.loops(a.Unmap()) {
			local = a.Unmap().WithZone("")
		}
	}
	if local.IsValid() {
		info.RelayIP = local.String()
	}
	if peer = peer.Unmap().WithZone(""); peer.IsValid() {
		info.PeerIP = peer.String()
	}
	if info == (SessionInfo{}) {
		return nil
	}
	return &info
}

// loops reports whether a leads back to this host: loopback, or one of
// Loopbacks.
func (s *Server) loops(a netip.Addr) bool {
	return a.IsLoopback() || slices.Contains(s.opts.Loopbacks, a)
}

// cors lets allowed origins read /api/status; nobody else gets CORS headers.
func (s *Server) cors(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Origin")
	if origin := r.Header.Get("Origin"); origin != "" && s.cfg.OriginAllowed(origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.cors(w, r)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodOptions:
		w.Header().Set("Access-Control-Allow-Methods", "GET")
		w.WriteHeader(http.StatusNoContent)
		return
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	st := s.Status()
	st.Session = s.sessionInfo(localAddr(r), remoteAddr(r))
	_ = json.NewEncoder(w).Encode(st)
}

func (s *Server) handleWisp(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "this is a Wisp endpoint; connect with a WebSocket", http.StatusUpgradeRequired)
		return
	}
	remote := s.clientAddr(r)
	// WebSockets have no CORS: without this check any site could use the relay.
	origin := r.Header.Get("Origin")
	if !s.cfg.OriginAllowed(origin) {
		s.logf("refused WebSocket from origin %q (%s); add it to [access] allowed_origins", origin, remote)
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	// Wisp v2 is used only when the client asks for a subprotocol (any one).
	offered := subprotocols(r)
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:       offered,
		InsecureSkipVerify: true, // the origin was checked above
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		s.logf("websocket accept from %s: %v", remote, err)
		return
	}
	ws.SetReadLimit(maxMessage)
	// The addresses of the page's connection, for INTERFACES' "arrived"
	// and STATUS's session.
	sess := newSession(s, wsConn{ws: ws, local: localAddr(r), remote: remoteAddr(r)}, remote, len(offered) > 0)
	sess.run()
}

// localAddr is the local address of r's connection; invalid if unknown.
func localAddr(r *http.Request) netip.Addr {
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		return addrPort(a).Addr()
	}
	return netip.Addr{}
}

// remoteAddr is the peer address of r's connection, never X-Forwarded-For;
// invalid if unknown.
func remoteAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// ServeChannel runs a Wisp v2 session over ch until it ends, then closes
// ch: the server's INFO first, then the same session a WebSocket gets, with
// the same rules and limits. There is no Origin to check; whoever opened ch
// was let in already. remote names the client in logs.
func (s *Server) ServeChannel(ch Channel, remote string) {
	sess := newSession(s, channelConn{ch}, remote, true)
	sess.run()
}

// clientAddr names the client for logs: its address, or with TrustProxy the
// address the proxy saw (the last X-Forwarded-For entry, the one the proxy
// itself added) and the scheme it was reached over.
func (s *Server) clientAddr(r *http.Request) string {
	if !s.opts.TrustProxy {
		return r.RemoteAddr
	}
	addr := r.RemoteAddr
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		parts := strings.Split(xff[len(xff)-1], ",")
		if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
			addr = last
		}
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		addr += " via " + proto
	}
	return addr
}

func subprotocols(r *http.Request) []string {
	var out []string
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

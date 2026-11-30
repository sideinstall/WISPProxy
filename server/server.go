// Package server is the relay's HTTP side: the Wisp WebSocket endpoint
// (/wisp/), which opens TCP connections the config allows, GET /api/status
// and GET /api/peers.
package server

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/sideinstall/WISPProxy/config"
)

// Version is reported by /api/status.
const Version = "0.1.0"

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

// TailnetInfo describes the relay's own tailnet node, for /api/status.
type TailnetInfo struct {
	Name string   `json:"name"`
	IPs  []string `json:"ips"`
}

// Options configure a Server.
type Options struct {
	Config *config.Config
	// DialTailnet dials destinations allowed by allow.tailnet rules: through
	// the relay's own tailnet node in --tailnet mode. Nil dials them
	// directly, for destinations the host itself can reach (its LAN, or the
	// host's own Tailscale).
	DialTailnet DialFunc
	// DialInternet dials resolved internet destinations. Nil uses net.Dialer.
	DialInternet DialFunc
	// Lookup resolves internet host names. Nil uses net.DefaultResolver.
	Lookup LookupFunc
	// Tailnet, if set, reports the relay's tailnet name and addresses.
	Tailnet func() *TailnetInfo
	// Peers lists hosts for GET /api/peers. Nil reports source "none".
	Peers PeerSource
	// Listeners are reported by /api/status, e.g. "http 0.0.0.0:8790".
	Listeners []string
	// Dev is reported by /api/status: the --dev preset is in use.
	Dev bool
	// TrustProxy takes the client address and scheme from X-Forwarded-For
	// and X-Forwarded-Proto, for a relay behind a reverse proxy.
	TrustProxy bool
	// BufferPackets overrides DefaultBufferPackets.
	BufferPackets uint32
	// Logf logs connections, refusals and errors. Nil uses log.Printf.
	Logf func(format string, args ...any)
	// Verbose also logs every stream.
	Verbose bool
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
	} else {
		s.tailnetDial = true
	}
	s.mux.HandleFunc("/wisp/{$}", s.handleWisp)
	s.mux.HandleFunc("/wisp", s.handleWisp)
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/peers", s.handlePeers)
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

// Status is the body of GET /api/status.
type Status struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Mode is "tailnet" when allow.tailnet destinations are dialed through
	// the relay's own tailnet node, "direct" otherwise.
	Mode        string        `json:"mode"`
	Dev         bool          `json:"dev"`
	Listeners   []string      `json:"listeners"`
	Tailnet     *TailnetInfo  `json:"tailnet,omitempty"`
	Connections int64         `json:"connections"`
	Streams     int64         `json:"streams"`
	Templates   []string      `json:"templates"`
	Limits      config.Limits `json:"limits"`
	UptimeSecs  int64         `json:"uptime_secs"`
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
		Mode:        mode,
		Dev:         s.opts.Dev,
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
	return st
}

// cors lets allowed origins read API responses; nobody else gets CORS headers.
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
	_ = json.NewEncoder(w).Encode(s.Status())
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
	sess := newSession(s, ws, remote, len(offered) > 0)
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

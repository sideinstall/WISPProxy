package server

import (
	"cmp"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// peersTimeout bounds one listing; an mDNS browse takes about 1.5 s.
const peersTimeout = 5 * time.Second

// Peer is one host in GET /api/peers.
type Peer struct {
	// IP is the host's IPv4 address.
	IP netip.Addr `json:"ip"`
	// Name is a short human name, such as "Jos-iPhone".
	Name string `json:"name"`
	// OS is "iOS", "tvOS", "macOS" and so on, or "" when unknown.
	OS     string `json:"os"`
	Online bool   `json:"online"`
}

// PeerSource lists hosts the relay can see, for GET /api/peers.
type PeerSource interface {
	// Source names where the list comes from: "tailnet" (the relay's own
	// tailnet node), "mdns" (a browse of the LAN) or "self" (a relay that
	// reports only its own address, such as one inside a VPN app).
	Source() string
	Peers(ctx context.Context) ([]Peer, error)
}

// PeerList is the body of GET /api/peers.
type PeerList struct {
	// Source is the PeerSource's, or "none" without one.
	Source string `json:"source"`
	Peers  []Peer `json:"peers"`
	// Error says why discovery failed; Peers is then empty.
	Error string `json:"error,omitempty"`
}

// Peers lists the source's hosts that a page could dial: IPv4 only, covered
// by an allow.tailnet rule, not the relay itself, one per address, sorted by
// name.
func (s *Server) Peers(ctx context.Context) PeerList {
	src := s.opts.Peers
	if src == nil {
		return PeerList{Source: "none", Peers: []Peer{}}
	}
	out := PeerList{Source: src.Source(), Peers: []Peer{}}
	found, err := src.Peers(ctx)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	own := map[netip.Addr]bool{}
	// A "self" source lists the relay's own address on purpose.
	if out.Source != "self" {
		for _, a := range s.ownAddrs() {
			own[a.Unmap()] = true
		}
	}
	at := map[netip.Addr]int{}
	for _, p := range found {
		p.IP = p.IP.Unmap()
		if !p.IP.Is4() || own[p.IP] || !s.cfg.AddressAllowed(p.IP) {
			continue
		}
		if i, ok := at[p.IP]; ok {
			// The same host seen twice (say, under two mDNS services).
			q := &out.Peers[i]
			q.Name = cmp.Or(q.Name, p.Name)
			q.OS = cmp.Or(q.OS, p.OS)
			q.Online = q.Online || p.Online
			continue
		}
		at[p.IP] = len(out.Peers)
		out.Peers = append(out.Peers, p)
	}
	slices.SortFunc(out.Peers, func(a, b Peer) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), a.IP.Compare(b.IP))
	})
	return out
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	s.cors(w, r)
	// Stricter than /api/status: the list maps out the network behind the relay.
	if origin := r.Header.Get("Origin"); !s.cfg.OriginAllowed(origin) {
		s.logf("refused /api/peers from origin %q (%s); add it to [access] allowed_origins", origin, s.clientAddr(r))
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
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
	ctx, cancel := context.WithTimeout(r.Context(), peersTimeout)
	defer cancel()
	list := s.Peers(ctx)
	if list.Error != "" {
		s.vlogf("peers from %s: %s", list.Source, list.Error)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(list)
}

// hostAddrs lists the relay's own addresses: the host's interfaces and its
// tailnet node.
func (s *Server) hostAddrs() []netip.Addr {
	var out []netip.Addr
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipnet.IP); ok {
					out = append(out, ip.Unmap())
				}
			}
		}
	}
	if s.opts.Tailnet != nil {
		if info := s.opts.Tailnet(); info != nil {
			for _, text := range info.IPs {
				if ip, err := netip.ParseAddr(text); err == nil {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

package server

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// peersTimeout bounds one listing; an mDNS browse takes about 1.5 s.
const peersTimeout = 5 * time.Second

// Peer is one host in PEERS.
type Peer struct {
	// IP is the host's IPv4 address.
	IP netip.Addr `json:"ip"`
	// Name is a short human name, such as "Jos-iPhone".
	Name string `json:"name"`
	// OS is "iOS", "tvOS", "macOS" and so on, or "" when unknown.
	OS     string `json:"os"`
	Online bool   `json:"online"`
	// Via says how the relay reaches the host when the list merges several
	// sources (MergePeers): "tailnet" or "lan". Empty otherwise.
	Via string `json:"via,omitempty"`
}

// PeerSource lists hosts the relay can see, for PEERS.
type PeerSource interface {
	// Source names where the list comes from: "tailnet" (the relay's own
	// tailnet node), "mdns" (a browse of the LAN), "self" (a relay that
	// reports only its own address, such as one inside a VPN app), or
	// several joined with "+" (MergePeers).
	Source() string
	// Peers lists the hosts. With an error it may still return what it
	// found (MergePeers does, when only some of its sources fail).
	Peers(ctx context.Context) ([]Peer, error)
}

// ViaSource is one of MergePeers' sources, with the Via its peers get.
type ViaSource struct {
	Via    string // "tailnet" or "lan"
	Source PeerSource
}

// MergePeers lists the peers of several sources as one source, named after
// them all ("tailnet+mdns"). It asks them all at once, marks each peer with
// its source's Via, and lists the sources' peers in order, so where two
// list the same address the first one's entry comes first. A source that
// fails is named in the error; the others' peers are still listed.
func MergePeers(sources ...ViaSource) PeerSource { return merged(sources) }

type merged []ViaSource

func (m merged) Source() string {
	names := make([]string, len(m))
	for i, src := range m {
		names[i] = src.Source.Source()
	}
	return strings.Join(names, "+")
}

func (m merged) Peers(ctx context.Context) ([]Peer, error) {
	type result struct {
		peers []Peer
		err   error
	}
	results := make([]result, len(m))
	var wg sync.WaitGroup
	for i, src := range m {
		wg.Go(func() {
			results[i].peers, results[i].err = src.Source.Peers(ctx)
		})
	}
	wg.Wait()
	var all []Peer
	var failures []string
	for i, r := range results {
		if r.err != nil {
			failures = append(failures, m[i].Source.Source()+": "+r.err.Error())
		}
		for _, p := range r.peers {
			p.Via = m[i].Via
			all = append(all, p)
		}
	}
	if len(failures) > 0 {
		return all, errors.New(strings.Join(failures, "; "))
	}
	return all, nil
}

// PeerList is the body of PEERS.
type PeerList struct {
	// Source is the PeerSource's, or "none" without one.
	Source string `json:"source"`
	Peers  []Peer `json:"peers"`
	// Error says why discovery failed. Peers is then empty, or with merged
	// sources holds what the others found.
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

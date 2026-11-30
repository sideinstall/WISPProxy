package main

import (
	"context"

	"github.com/sideinstall/WISPProxy/mdns"
	"github.com/sideinstall/WISPProxy/server"
)

// lanPeers lists Apple devices found on the LAN by mDNS, for GET /api/peers
// in direct mode.
type lanPeers struct {
	browser *mdns.Browser
}

func (lanPeers) Source() string { return "mdns" }

func (l lanPeers) Peers(ctx context.Context) ([]server.Peer, error) {
	devices, err := l.browser.Devices(ctx)
	if err != nil {
		return nil, err
	}
	peers := make([]server.Peer, len(devices))
	for i, d := range devices {
		// Found means it just answered.
		peers[i] = server.Peer{IP: d.IP, Name: d.Name, OS: d.OS, Online: true}
	}
	return peers, nil
}

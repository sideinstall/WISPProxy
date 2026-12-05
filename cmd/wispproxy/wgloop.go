package main

import (
	"errors"
	"fmt"
	"log"
	"net"

	"github.com/sideinstall/WISPProxy/wgloop"
)

// defaultWGListen is where --wg-key answers unless --wg-listen says
// otherwise: the WireGuard app on the same device sends there.
const defaultWGListen = "127.0.0.1:51820"

// checkWGFlags reads --wg-key and --wg-peer.
func checkWGFlags(f *flags) error {
	if f.wgKey == "" {
		if f.wgPeer != "" || f.set["wg-listen"] {
			return errors.New("--wg-peer and --wg-listen go with --wg-key")
		}
		return nil
	}
	key, err := wgloop.ParseKey(f.wgKey)
	if err != nil {
		return fmt.Errorf("--wg-key: %w", err)
	}
	f.wgPrivate = key
	if f.wgPeer != "" {
		peer, err := wgloop.ParseKey(f.wgPeer)
		if err != nil {
			return fmt.Errorf("--wg-peer: %w", err)
		}
		if peer == key.Public() {
			return errors.New("--wg-peer is the public key of --wg-key itself: give the WireGuard app's public key")
		}
		f.wgPeerKey = &peer
	}
	return nil
}

// startWGLoop answers WireGuard on --wg-listen until the socket it returns
// is closed.
func startWGLoop(f *flags, errc chan<- error) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", f.wgListen)
	if err != nil {
		return nil, err
	}
	loop := wgloop.New(pc, wgloop.Config{PrivateKey: f.wgPrivate, Peer: f.wgPeerKey, Logf: log.Printf})
	go func() {
		if err := loop.Serve(); err != nil {
			errc <- fmt.Errorf("--wg-key: %w", err)
		}
	}()
	who := "any peer key"
	if f.wgPeerKey != nil {
		who = "only " + f.wgPeerKey.String()
	}
	log.Printf("WireGuard loop on udp %s (%s): every packet goes back with its source and destination swapped", pc.LocalAddr(), who)
	log.Printf("  in the WireGuard app's tunnel: [Peer] PublicKey = %s, Endpoint = %s, AllowedIPs = %s/32", loop.PublicKey(), endpointHint(pc.LocalAddr()), onDeviceAddr)
	return pc, nil
}

// endpointHint is the Endpoint a client on this host gives for addr.
func endpointHint(addr net.Addr) string {
	u, ok := addr.(*net.UDPAddr)
	if !ok || !u.IP.IsUnspecified() {
		return addr.String()
	}
	return fmt.Sprintf("127.0.0.1:%d", u.Port)
}

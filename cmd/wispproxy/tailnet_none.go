//go:build no_tailnet

package main

// A build without the tailnet (-tags no_tailnet) leaves tsnet out: a much
// smaller binary, for the Sideinstall Web relay. --tailnet and --exit-node then fail.

import (
	"context"
	"net"
	"net/netip"

	"github.com/sideinstall/WISPProxy/server"
)

const tailnetBuilt = false

type tailnetNode struct{}

func newTailnetNode(*flags) (*tailnetNode, error) { return nil, errNoTailnet }

func (*tailnetNode) listen(context.Context, *certFiles) (net.Listener, error) {
	return nil, errNoTailnet
}
func (*tailnetNode) dial(context.Context, string, string) (net.Conn, error) { return nil, errNoTailnet }
func (*tailnetNode) listenPacket(string, string) (net.PacketConn, error)    { return nil, errNoTailnet }
func (*tailnetNode) info() *server.TailnetInfo                              { return nil }
func (*tailnetNode) subnetRoutes() []netip.Prefix                           { return nil }
func (*tailnetNode) exitNode(context.Context) (string, error)               { return "", errNoTailnet }
func (*tailnetNode) close()                                                 {}
func (*tailnetNode) Source() string                                         { return "tailnet" }
func (*tailnetNode) Peers(context.Context) ([]server.Peer, error)           { return nil, errNoTailnet }

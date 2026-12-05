package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/wisp"
)

// dial applies the config to a CONNECT and opens the TCP connection. On
// failure it returns a nil conn, the Wisp close reason and a detail for logs.
// remote names the client in logs.
//
//   - An IP address must match an allow.tailnet rule (CIDR and port).
//   - A host name must match an allow.internet rule. It is resolved here and
//     only public addresses are dialed (config.IsPublicAddress), so a name
//     can't lead back into a private network (DNS rebinding).
//   - IP addresses are never matched against internet rules.
//
// Where an allowed destination is dialed is routing.path's decision: through
// the relay's tailnet node if the tailnet owns it, otherwise out of the exit
// (the host itself, or a Tailscale exit node).
func (s *Server) dial(ctx context.Context, c wisp.Connect, remote string) (net.Conn, byte, string) {
	switch c.StreamType {
	case wisp.StreamTCP:
	case wisp.StreamUDP:
		return nil, wisp.ReasonBlocked, "UDP streams are disabled"
	default:
		return nil, wisp.ReasonInvalid, fmt.Sprintf("unknown stream type %d", c.StreamType)
	}
	if c.Port == 0 || c.Host == "" {
		return nil, wisp.ReasonInvalid, "no host or port"
	}
	if ms := s.cfg.Limits.ConnectTimeoutMs; ms > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(ms)*time.Millisecond)
		defer cancel()
	}

	host := c.Host
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	if isStorage(host) {
		if s.opts.Storage == nil || c.Port != StoragePort {
			return nil, wisp.ReasonBlocked, "this relay keeps no IPAs (--store)"
		}
		conn, err := s.openStorage(ctx)
		if err != nil {
			return nil, reasonFor(err), err.Error()
		}
		return conn, 0, ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || !s.cfg.TailnetAllowed(addr, c.Port) {
			return nil, wisp.ReasonBlocked, "no allow.tailnet rule covers this address and port"
		}
		addr = addr.Unmap()
		path := s.routing().path(addr, false)
		if path == PathExitNode {
			if detail := s.exitNodeProblem(ctx, c, remote); detail != "" {
				return nil, wisp.ReasonUnreachable, detail
			}
		}
		conn, err := s.dialPath(ctx, path, netip.AddrPortFrom(addr, c.Port).String())
		if err != nil {
			return nil, reasonFor(err), err.Error()
		}
		return conn, 0, ""
	}

	if !s.cfg.InternetAllowed(c.Host, c.Port) {
		return nil, wisp.ReasonBlocked, "no allow.internet rule covers this host and port"
	}
	name, _ := config.NormalizeHost(c.Host)
	addrs, err := s.opts.Lookup(ctx, "ip", name)
	if err != nil {
		return nil, reasonFor(err), "resolve: " + err.Error()
	}
	var public []netip.Addr
	for _, a := range addrs {
		if config.IsPublicAddress(a) || s.cfg.AllowAll {
			public = append(public, a.Unmap())
		}
	}
	if len(public) == 0 {
		return nil, wisp.ReasonBlocked, fmt.Sprintf("%s resolves only to non-public addresses %v", name, addrs)
	}
	// Host names always go out of the exit.
	path := s.routing().path(public[0], true)
	if path == PathExitNode {
		if detail := s.exitNodeProblem(ctx, c, remote); detail != "" {
			return nil, wisp.ReasonUnreachable, detail
		}
	}
	// Tried in the resolver's order; the connect timeout covers them all.
	var lastErr error
	for _, a := range public {
		conn, err := s.dialPath(ctx, path, netip.AddrPortFrom(a, c.Port).String())
		if err == nil {
			return conn, 0, ""
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, reasonFor(lastErr), lastErr.Error()
}

// routing is the current routing decision's input.
func (s *Server) routing() routing {
	r := routing{tailnet: s.tailnetDial, exitNode: s.tailnetDial && s.opts.ExitNode != nil}
	if r.tailnet && s.opts.TailnetRoutes != nil {
		r.subnets = s.opts.TailnetRoutes()
	}
	return r
}

func (s *Server) dialPath(ctx context.Context, path Path, target string) (net.Conn, error) {
	switch path {
	case PathTailnet, PathExitNode:
		return s.opts.DialTailnet(ctx, "tcp", target)
	}
	return s.opts.DialInternet(ctx, "tcp", target)
}

// exitNodeProblem checks the Tailscale exit node before dialing through it:
// if it can't carry the connection, it logs why and returns it. Dialing
// anyway could leave from the host itself (tsnet dials what it has no route
// for directly), which an exit node must never do silently.
func (s *Server) exitNodeProblem(ctx context.Context, c wisp.Connect, remote string) string {
	if _, err := s.opts.ExitNode(ctx); err != nil {
		s.logf("refused %s from %s: %v", targetString(c), remote, err)
		return err.Error()
	}
	return ""
}

// reasonFor maps a dial or resolve error to a Wisp close reason.
func reasonFor(err error) byte {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return wisp.ReasonConnectTimeout
		}
		return wisp.ReasonUnreachable
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return wisp.ReasonConnectTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return wisp.ReasonConnectTimeout
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return wisp.ReasonRefused
	case errors.Is(err, syscall.ETIMEDOUT):
		return wisp.ReasonConnectTimeout
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EADDRNOTAVAIL):
		return wisp.ReasonUnreachable
	}
	// tsnet's userspace stack and other platforms report these as text.
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return wisp.ReasonRefused
	case strings.Contains(msg, "timed out"), strings.Contains(msg, "timeout"):
		return wisp.ReasonConnectTimeout
	case strings.Contains(msg, "unreachable"), strings.Contains(msg, "no route"), strings.Contains(msg, "host is down"):
		return wisp.ReasonUnreachable
	}
	return wisp.ReasonNetworkError
}

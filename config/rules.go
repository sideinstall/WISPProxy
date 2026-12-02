package config

// The pieces of an allow rule: port ranges, CIDRs and host name patterns.
// A port of rust/relay-config/src/rules.rs; keep the two in step.

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
)

// PortRange is an inclusive port range; a single port is a range of one.
type PortRange struct {
	First, Last uint16
}

// ParsePortRange parses "443" or "49152-65535". Port 0 is never valid.
func ParsePortRange(text string) (PortRange, error) {
	bad := &Error{Kind: ErrPorts, Value: text}
	port := func(s string) (uint16, bool) {
		p, ok := parseRustUint(strings.TrimSpace(s), 16)
		return uint16(p), ok && p != 0
	}
	var first, last uint16
	if a, b, found := strings.Cut(text, "-"); found {
		var ok1, ok2 bool
		first, ok1 = port(a)
		last, ok2 = port(b)
		if !ok1 || !ok2 {
			return PortRange{}, bad
		}
	} else {
		p, ok := port(text)
		if !ok {
			return PortRange{}, bad
		}
		first, last = p, p
	}
	if first > last {
		return PortRange{}, bad
	}
	return PortRange{First: first, Last: last}, nil
}

// Contains reports whether port is in the range.
func (r PortRange) Contains(port uint16) bool {
	return r.First <= port && port <= r.Last
}

func (r PortRange) String() string {
	if r.First == r.Last {
		return strconv.Itoa(int(r.First))
	}
	return fmt.Sprintf("%d-%d", r.First, r.Last)
}

// Cidr is an IPv4 or IPv6 network. A bare address means just that address.
type Cidr struct {
	prefix netip.Prefix
}

// ParseCidr parses "100.64.0.0/10", "fd7a:115c:a1e0::/48" or a bare address.
func ParseCidr(text string) (Cidr, error) {
	bad := &Error{Kind: ErrCidr, Value: text}
	trimmed := strings.TrimSpace(text)
	addrText, bitsText, hasBits := strings.Cut(trimmed, "/")
	addr, ok := parseIP(addrText)
	if !ok {
		return Cidr{}, bad
	}
	max := addr.BitLen()
	bits := max
	if hasBits {
		b, ok := parseRustUint(bitsText, 8)
		if !ok {
			return Cidr{}, bad
		}
		bits = int(b)
	}
	if bits > max {
		return Cidr{}, bad
	}
	return Cidr{prefix: netip.PrefixFrom(addr, bits).Masked()}, nil
}

// Contains reports whether ip is in the network. An IPv4-mapped IPv6 address
// counts as the IPv4 address inside it.
func (c Cidr) Contains(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return ip.Is4() == c.prefix.Addr().Is4() && c.prefix.Contains(ip)
}

func (c Cidr) String() string {
	return c.prefix.String()
}

// Prefix returns the network.
func (c Cidr) Prefix() netip.Prefix {
	return c.prefix
}

// HostPattern is a host name, or a pattern with one `*` in its leftmost label:
//   - `gsa.apple.com` matches only itself.
//   - `*.example.com` matches any name under example.com, but not example.com.
//   - `p*-buy.itunes.apple.com` matches `p25-buy.itunes.apple.com`; the `*`
//     never crosses a dot.
type HostPattern struct {
	first, rest string
}

// ParseHostPattern checks and parses a host pattern from an internet rule.
func ParseHostPattern(text string) (HostPattern, error) {
	bad := func(reason string) error { return &Error{Kind: ErrHost, Value: text, Reason: reason} }
	name := asciiLower(strings.TrimSpace(text))
	name = strings.TrimSuffix(name, ".")
	if isIPLiteral(name) {
		return HostPattern{}, bad("an IP address; internet rules take host names (use allow.tailnet for addresses)")
	}
	if len(name) > 253 {
		return HostPattern{}, bad("longer than 253 characters")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return HostPattern{}, bad("needs at least two labels, like example.com")
	}
	for i, label := range labels {
		if label == "" || len(label) > 63 {
			return HostPattern{}, bad("has an empty or over-long label")
		}
		for j := 0; j < len(label); j++ {
			if b := label[j]; !isASCIIAlnum(b) && b != '-' && b != '*' {
				return HostPattern{}, bad("may hold only letters, digits, `-` and `*`")
			}
		}
		if strings.Contains(label, "*") && (i > 0 || strings.Count(label, "*") > 1) {
			return HostPattern{}, bad("may have one `*`, in the leftmost label only")
		}
	}
	first, rest, _ := strings.Cut(name, ".")
	if strings.Contains(first, "*") && !strings.Contains(rest, ".") {
		return HostPattern{}, bad("a wildcard must sit under a name like example.com, not a bare top-level domain")
	}
	return HostPattern{first: first, rest: rest}, nil
}

// Matches reports whether host matches. host must already be normalized
// (see NormalizeHost).
func (p HostPattern) Matches(host string) bool {
	if p.first == "*" {
		return len(host) > len(p.rest)+1 &&
			strings.HasSuffix(host, p.rest) &&
			host[len(host)-len(p.rest)-1] == '.'
	}
	head, tail, found := strings.Cut(host, ".")
	if !found || tail != p.rest {
		return false
	}
	pre, post, wild := strings.Cut(p.first, "*")
	if !wild {
		return head == p.first
	}
	return len(head) >= len(pre)+len(post) && strings.HasPrefix(head, pre) && strings.HasSuffix(head, post)
}

func (p HostPattern) String() string {
	return p.first + "." + p.rest
}

// NormalizeHost returns host in lower case without a trailing dot, or false
// for IP literals and anything that isn't a plain host name.
func NormalizeHost(host string) (string, bool) {
	host = asciiLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if host == "" || isIPLiteral(host) {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return "", false
		}
	}
	for i := 0; i < len(host); i++ {
		if b := host[i]; !isASCIIAlnum(b) && b != '-' && b != '.' {
			return "", false
		}
	}
	return host, true
}

// IsPublicAddress reports whether a resolved address is on the public
// internet. Internet rules dial only these, so a name that resolves to
// loopback, a private network or the tailnet is refused.
func IsPublicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is4() {
		return publicV4(ip.As4())
	}
	return publicV6(ip.As16())
}

func publicV4(o [4]byte) bool {
	return !(o[0] == 0 ||
		o[0] == 10 || // private
		(o[0] == 172 && o[1]&0xf0 == 16) || // private
		(o[0] == 192 && o[1] == 168) || // private
		o[0] == 127 || // loopback
		(o[0] == 169 && o[1] == 254) || // link local
		o == [4]byte{255, 255, 255, 255} || // broadcast
		o[0]&0xf0 == 224 || // multicast
		(o[0] == 192 && o[1] == 0 && o[2] == 2) || // documentation
		(o[0] == 198 && o[1] == 51 && o[2] == 100) || // documentation
		(o[0] == 203 && o[1] == 0 && o[2] == 113) || // documentation
		(o[0] == 100 && o[1]&0xc0 == 64) || // 100.64.0.0/10: carrier NAT and the tailnet
		(o[0] == 192 && o[1] == 0 && o[2] == 0) || // 192.0.0.0/24
		(o[0] == 198 && o[1]&0xfe == 18) || // 198.18.0.0/15
		o[0] >= 240)
}

func publicV6(b [16]byte) bool {
	seg := func(i int) uint16 { return uint16(b[2*i])<<8 | uint16(b[2*i+1]) }
	// NAT64 (64:ff9b::/96), common on iPhone cellular: judge the IPv4 address inside.
	if seg(0) == 0x64 && seg(1) == 0xff9b && seg(2) == 0 && seg(3) == 0 && seg(4) == 0 && seg(5) == 0 {
		return publicV4([4]byte{b[12], b[13], b[14], b[15]})
	}
	// Global unicast (2000::/3) only, minus documentation (2001:db8::/32).
	return seg(0)&0xe000 == 0x2000 && !(seg(0) == 0x2001 && seg(1) == 0x0db8)
}

// hostSubnets are the networks this host's own interfaces are on, set by
// the command (SetHostSubnets) and kept current as they change.
var hostSubnets atomic.Pointer[[]netip.Prefix]

// SetHostSubnets sets the networks this host's own interfaces are on: their
// addresses count as local too, so a LAN that hands out public addresses (a
// campus Wi-Fi, say) works like a private one. Networks wider than /8 (IPv4)
// or /32 (IPv6), and loopback, are left out. Nil: none (a host that can't
// list its interfaces, such as iSH).
func SetHostSubnets(nets []netip.Prefix) {
	var keep []netip.Prefix
	for _, p := range nets {
		p = netip.PrefixFrom(p.Addr().Unmap().WithZone(""), p.Bits()).Masked()
		wide := p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 32
		if !p.IsValid() || wide || p.Addr().IsLoopback() {
			continue
		}
		keep = append(keep, p)
	}
	hostSubnets.Store(&keep)
}

// InHostSubnet reports whether ip is on one of this host's own networks
// (SetHostSubnets).
func InHostSubnet(ip netip.Addr) bool {
	nets := hostSubnets.Load()
	if nets == nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	for _, p := range *nets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// IsLocalAddress reports whether ip is a "local" address: private (RFC 1918,
// ULA fc00::/7, which holds the tailnet's IPv6 range), link-local,
// carrier-grade NAT (100.64.0.0/10, also the tailnet's IPv4 range),
// loopback, or on one of this host's own networks (SetHostSubnets). It is
// the default `from` of allow.listen rules.
func IsLocalAddress(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback() || InHostSubnet(ip) {
		return true
	}
	if ip.Is4() {
		o := ip.As4()
		return o[0] == 100 && o[1]&0xc0 == 64
	}
	return false
}

// parseIP parses an address the way Rust's IpAddr::from_str does: no zones,
// no brackets.
func parseIP(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

func isIPLiteral(name string) bool {
	if strings.HasPrefix(name, "[") {
		return true
	}
	_, ok := parseIP(name)
	return ok
}

// parseRustUint parses an unsigned integer the way Rust's str::parse does:
// decimal digits with an optional leading `+`, nothing else.
func parseRustUint(s string, bits int) (uint64, bool) {
	s = strings.TrimPrefix(s, "+")
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, bits)
	return v, err == nil
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func isASCIIAlnum(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9')
}

//! The pieces of an allow rule: port ranges, CIDRs and host name patterns.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ConfigError;

/// An inclusive port range; a single port is a range of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    /// `"443"` or `"49152-65535"`. Port 0 is never valid.
    pub fn parse(text: &str) -> Result<PortRange, ConfigError> {
        let bad = || ConfigError::Ports(text.to_string());
        let port = |s: &str| s.trim().parse::<u16>().ok().filter(|&p| p != 0).ok_or_else(bad);
        let (first, last) = match text.split_once('-') {
            Some((a, b)) => (port(a)?, port(b)?),
            None => {
                let p = port(text)?;
                (p, p)
            }
        };
        if first > last {
            return Err(bad());
        }
        Ok(PortRange { first, last })
    }

    /// Like [`PortRange::parse`], and also `"0"`: the system picks the port
    /// (allow.listen rules). No other range includes 0.
    pub fn parse_listen(text: &str) -> Result<PortRange, ConfigError> {
        if text.trim().parse::<u16>() == Ok(0) {
            return Ok(PortRange { first: 0, last: 0 });
        }
        PortRange::parse(text)
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

/// An IPv4 or IPv6 network. A bare address means just that address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(text: &str) -> Result<Cidr, ConfigError> {
        let bad = || ConfigError::Cidr(text.to_string());
        let (addr, prefix) = match text.trim().split_once('/') {
            Some((a, p)) => (a, Some(p.parse::<u8>().map_err(|_| bad())?)),
            None => (text.trim(), None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(bad());
        }
        Ok(Cidr { network: mask(addr, prefix), prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.network.is_ipv4() && mask(ip, self.prefix) == self.network
    }

    /// The prefix length.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_ipv4(&self) -> bool {
        self.network.is_ipv4()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4) & u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(bits))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6) & u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(bits))
        }
    }
}

/// A host name, or a pattern with one `*` in its leftmost label:
/// - `gsa.apple.com` matches only itself.
/// - `*.example.com` matches any name under example.com, but not example.com.
/// - `p*-buy.itunes.apple.com` matches `p25-buy.itunes.apple.com`; the `*`
///   never crosses a dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern {
    first: String,
    rest: String,
}

impl HostPattern {
    pub fn parse(text: &str) -> Result<HostPattern, ConfigError> {
        let bad = |reason| ConfigError::Host { pattern: text.to_string(), reason };
        let name = text.trim().to_ascii_lowercase();
        let name = name.strip_suffix('.').unwrap_or(&name);
        if is_ip_literal(name) {
            return Err(bad("an IP address; internet rules take host names (use allow.tailnet for addresses)"));
        }
        if name.len() > 253 {
            return Err(bad("longer than 253 characters"));
        }
        let labels: Vec<&str> = name.split('.').collect();
        if labels.len() < 2 {
            return Err(bad("needs at least two labels, like example.com"));
        }
        for (i, label) in labels.iter().enumerate() {
            if label.is_empty() || label.len() > 63 {
                return Err(bad("has an empty or over-long label"));
            }
            if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'*') {
                return Err(bad("may hold only letters, digits, `-` and `*`"));
            }
            if label.contains('*') && (i > 0 || label.matches('*').count() > 1) {
                return Err(bad("may have one `*`, in the leftmost label only"));
            }
        }
        let (first, rest) = name.split_once('.').expect("checked two labels");
        if first.contains('*') && !rest.contains('.') {
            return Err(bad("a wildcard must sit under a name like example.com, not a bare top-level domain"));
        }
        Ok(HostPattern { first: first.to_string(), rest: rest.to_string() })
    }

    /// `host` must already be normalized (see [`normalize_host`]).
    pub fn matches(&self, host: &str) -> bool {
        if self.first == "*" {
            return host.len() > self.rest.len() + 1
                && host.ends_with(&self.rest)
                && host.as_bytes()[host.len() - self.rest.len() - 1] == b'.';
        }
        let Some((head, tail)) = host.split_once('.') else {
            return false;
        };
        if tail != self.rest {
            return false;
        }
        match self.first.split_once('*') {
            None => head == self.first,
            Some((pre, post)) => {
                head.len() >= pre.len() + post.len() && head.starts_with(pre) && head.ends_with(post)
            }
        }
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.first, self.rest)
    }
}

fn is_ip_literal(name: &str) -> bool {
    name.starts_with('[') || name.parse::<IpAddr>().is_ok()
}

/// Lower case, no trailing dot; `None` for IP literals and anything that
/// isn't a plain host name.
pub(crate) fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim().to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    let plain = !host.is_empty()
        && !is_ip_literal(host)
        && host.split('.').all(|l| !l.is_empty())
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    plain.then(|| host.to_string())
}

/// Whether a resolved address is on the public internet. Internet rules dial
/// only these, so a name that resolves to loopback, a private network or the
/// tailnet is refused.
pub fn is_public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

/// Whether an address is "local": private (RFC 1918, ULA fc00::/7, which
/// holds the tailnet's IPv6 range), link-local, carrier-grade NAT
/// (100.64.0.0/10, also the tailnet's IPv4 range) or loopback. The default
/// `from` of allow.listen rules.
pub fn is_local_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || v4.is_link_local() || v4.is_loopback() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || v6.is_loopback()
        }
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10: carrier NAT and the tailnet
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        || o[0] >= 240)
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // NAT64 (64:ff9b::/96), common on iPhone cellular: judge the IPv4 address inside.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        let [a, b] = s[6].to_be_bytes();
        let [c, d] = s[7].to_be_bytes();
        return public_v4(Ipv4Addr::new(a, b, c, d));
    }
    // Global unicast (2000::/3) only, minus documentation (2001:db8::/32).
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(PortRange::parse("443").unwrap(), PortRange { first: 443, last: 443 });
        assert_eq!(PortRange::parse(" 49152 - 65535 ").unwrap().to_string(), "49152-65535");
        for bad in ["", "0", "65536", "10-", "-10", "b", "9-1"] {
            assert!(PortRange::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn listen_ports() {
        assert_eq!(PortRange::parse_listen("0").unwrap(), PortRange { first: 0, last: 0 });
        assert_eq!(PortRange::parse_listen("0").unwrap().to_string(), "0");
        assert_eq!(PortRange::parse_listen("50890").unwrap(), PortRange { first: 50890, last: 50890 });
        for bad in ["", "0-10", "65536", "x"] {
            assert!(PortRange::parse_listen(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn local_addresses() {
        for a in ["10.0.0.1", "172.31.255.255", "192.168.0.1", "100.64.0.1", "169.254.1.1", "127.0.0.1", "::1", "fc00::1", "fd7a:115c:a1e0::1", "fe80::1", "::ffff:192.168.0.1"] {
            assert!(is_local_address(a.parse().unwrap()), "{a}");
        }
        for a in ["100.128.0.1", "172.32.0.1", "192.0.2.1", "8.8.8.8", "2001:db8::1", "224.0.0.251", "ff02::fb", "0.0.0.0"] {
            assert!(!is_local_address(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn cidrs() {
        let net = Cidr::parse("100.64.0.0/10").unwrap();
        assert!(net.contains("100.127.255.255".parse().unwrap()));
        assert!(!net.contains("100.128.0.0".parse().unwrap()));
        assert!(!net.contains("fd7a:115c:a1e0::1".parse().unwrap()));
        // Host bits are dropped.
        assert_eq!(Cidr::parse("10.1.2.3/8").unwrap().to_string(), "10.0.0.0/8");
        let v6 = Cidr::parse("fd7a:115c:a1e0::/48").unwrap();
        assert!(v6.contains("fd7a:115c:a1e0:ab12::1".parse().unwrap()));
        assert!(!v6.contains("fd7a:115c:a1e1::1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        for bad in ["", "100.64.0.0/33", "::/129", "example.com/8", "1.2.3.4/x"] {
            assert!(Cidr::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn host_patterns() {
        let p = HostPattern::parse("p*-buy.itunes.apple.com").unwrap();
        assert!(p.matches("p25-buy.itunes.apple.com"));
        assert!(p.matches("p-buy.itunes.apple.com"));
        assert!(!p.matches("p25.x-buy.itunes.apple.com"));
        let any = HostPattern::parse("*.Example.com.").unwrap();
        assert_eq!(any.to_string(), "*.example.com");
        assert!(any.matches("a.example.com"));
        assert!(any.matches("a.b.example.com"));
        assert!(!any.matches("example.com"));
        assert!(!any.matches("badexample.com"));
        for bad in ["com", "*.com", "a.*.com", "**.example.com", "a_b.example.com", "1.2.3.4", "[::1]"] {
            assert!(HostPattern::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn public_addresses() {
        for public in ["17.253.144.10", "8.8.8.8", "2620:149:a44::1", "64:ff9b::808:808"] {
            assert!(is_public_address(public.parse().unwrap()), "{public}");
        }
        for private in [
            "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.100.100.100",
            "0.0.0.0", "255.255.255.255", "224.0.0.1", "198.18.0.1", "::1", "::", "fe80::1",
            "fd7a:115c:a1e0::1", "ff02::1", "2001:db8::1", "::ffff:127.0.0.1", "64:ff9b::a00:1",
        ] {
            assert!(!is_public_address(private.parse().unwrap()), "{private}");
        }
    }
}

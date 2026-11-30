//! Config file, allowlist policy and built-in templates for the Wisp relay.
//!
//! The relay is a generic tool: nothing in this crate knows about Apple,
//! pairing or any one project. Project-specific allow rules come from
//! templates, which are plain TOML compiled in behind cargo features, so a
//! build (the iOS App Store one) can leave them out.
//!
//! Everything is denied unless a rule allows it.

mod rules;
mod templates;

use std::fmt;
use std::net::IpAddr;

use serde::Deserialize;

pub use rules::{Cidr, HostPattern, PortRange, is_public_address};
pub use templates::{Template, template, templates};

/// A loaded and checked config, with its templates expanded.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    /// Page origins allowed to open the Wisp WebSocket, compared with `Origin`.
    pub allowed_origins: Vec<String>,
    pub limits: Limits,
    /// Destinations inside the tailnet, dialed through the relay's own TCP stack.
    pub tailnet: Vec<TailnetRule>,
    /// Destinations on the internet, dialed with the platform's own TCP.
    pub internet: Vec<InternetRule>,
    /// Templates this config pulled in, in order.
    pub templates: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_streams: u32,
    pub max_new_streams_per_second: u32,
    pub connect_timeout_ms: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_streams: 256, max_new_streams_per_second: 500, connect_timeout_ms: 2000 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetRule {
    pub cidr: Cidr,
    pub ports: Vec<PortRange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternetRule {
    pub hosts: Vec<HostPattern>,
    pub ports: Vec<PortRange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// Not valid TOML, or an unknown or mistyped key.
    Syntax(String),
    UnknownTemplate { name: String, available: Vec<&'static str> },
    /// A built-in template failed to load; a bug in this crate.
    BrokenTemplate { name: String, error: Box<ConfigError> },
    Origin(String),
    Cidr(String),
    Ports(String),
    Host { pattern: String, reason: &'static str },
    EmptyRule { section: &'static str, field: &'static str },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Syntax(msg) => write!(f, "config syntax: {msg}"),
            ConfigError::UnknownTemplate { name, available } if available.is_empty() => {
                write!(f, "template `{name}` isn't built into this relay (it has no templates)")
            }
            ConfigError::UnknownTemplate { name, available } => write!(
                f,
                "template `{name}` isn't built into this relay (available: {})",
                available.join(", ")
            ),
            ConfigError::BrokenTemplate { name, error } => {
                write!(f, "built-in template `{name}` is broken: {error}")
            }
            ConfigError::Origin(s) => write!(f, "`{s}` isn't an origin like https://example.com"),
            ConfigError::Cidr(s) => write!(f, "`{s}` isn't an address or CIDR like 100.64.0.0/10"),
            ConfigError::Ports(s) => write!(f, "`{s}` isn't a port or range like 443 or 49152-65535"),
            ConfigError::Host { pattern, reason } => write!(f, "host `{pattern}`: {reason}"),
            ConfigError::EmptyRule { section, field } => {
                write!(f, "an allow.{section} rule has an empty `{field}` list")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

// --- The file as written ----------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    templates: Vec<String>,
    #[serde(default)]
    access: RawAccess,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    allow: RawAllow,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawAccess {
    #[serde(default)]
    allowed_origins: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawAllow {
    #[serde(default)]
    tailnet: Vec<RawTailnetRule>,
    #[serde(default)]
    internet: Vec<RawInternetRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTailnetRule {
    cidr: String,
    ports: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInternetRule {
    hosts: Vec<String>,
    ports: Vec<String>,
}

/// A template file: a description and allow rules, nothing else. Templates
/// can't set origins or limits, so pulling one in never opens the relay to
/// another site.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTemplate {
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) allow: RawAllow,
}

impl Config {
    /// Parses and checks a config file, expanding its `templates`.
    pub fn from_toml(text: &str) -> Result<Config, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| ConfigError::Syntax(e.to_string()))?;
        let mut config = Config { limits: raw.limits, ..Config::default() };

        for name in raw.templates {
            if config.templates.contains(&name) {
                continue;
            }
            let Some(found) = template(&name) else {
                return Err(ConfigError::UnknownTemplate {
                    name,
                    available: templates().iter().map(|t| t.name).collect(),
                });
            };
            let broken = |error| ConfigError::BrokenTemplate { name: name.clone(), error: Box::new(error) };
            let allow = found.parse().map_err(broken)?.allow;
            config.add_rules(allow).map_err(broken)?;
            config.templates.push(name);
        }

        for origin in &raw.access.allowed_origins {
            let origin = normalize_origin(origin).ok_or_else(|| ConfigError::Origin(origin.clone()))?;
            if !config.allowed_origins.contains(&origin) {
                config.allowed_origins.push(origin);
            }
        }
        config.add_rules(raw.allow)?;
        Ok(config)
    }

    fn add_rules(&mut self, allow: RawAllow) -> Result<(), ConfigError> {
        for rule in allow.tailnet {
            self.tailnet.push(TailnetRule {
                cidr: Cidr::parse(&rule.cidr)?,
                ports: parse_ports(&rule.ports, "tailnet")?,
            });
        }
        for rule in allow.internet {
            if rule.hosts.is_empty() {
                return Err(ConfigError::EmptyRule { section: "internet", field: "hosts" });
            }
            self.internet.push(InternetRule {
                hosts: rule.hosts.iter().map(|h| HostPattern::parse(h)).collect::<Result<_, _>>()?,
                ports: parse_ports(&rule.ports, "internet")?,
            });
        }
        Ok(())
    }

    /// Whether a page with this `Origin` header may open the WebSocket.
    pub fn origin_allowed(&self, origin: &str) -> bool {
        normalize_origin(origin).is_some_and(|o| self.allowed_origins.contains(&o))
    }

    /// Whether the relay may dial this tailnet address.
    pub fn tailnet_allowed(&self, ip: IpAddr, port: u16) -> bool {
        self.tailnet
            .iter()
            .any(|r| r.cidr.contains(ip) && r.ports.iter().any(|p| p.contains(port)))
    }

    /// Whether some tailnet rule covers this address on any port, so a page
    /// could dial it at all. The relay's GET /api/peers lists only these.
    pub fn address_allowed(&self, ip: IpAddr) -> bool {
        self.tailnet.iter().any(|r| r.cidr.contains(ip) && !r.ports.is_empty())
    }

    /// Whether the relay may dial this internet host name. IP literals are
    /// never allowed here. After resolving the name, check every address with
    /// [`is_public_address`] too, so a name can't point back into a private
    /// network (DNS rebinding).
    pub fn internet_allowed(&self, host: &str, port: u16) -> bool {
        let Some(host) = rules::normalize_host(host) else {
            return false;
        };
        self.internet.iter().any(|r| {
            r.ports.iter().any(|p| p.contains(port)) && r.hosts.iter().any(|h| h.matches(&host))
        })
    }
}

fn parse_ports(list: &[String], section: &'static str) -> Result<Vec<PortRange>, ConfigError> {
    if list.is_empty() {
        return Err(ConfigError::EmptyRule { section, field: "ports" });
    }
    list.iter().map(|p| PortRange::parse(p)).collect()
}

/// `scheme://host[:port]` in lower case, default port dropped; `None` if it isn't one.
fn normalize_origin(origin: &str) -> Option<String> {
    let origin = origin.trim().to_ascii_lowercase();
    let origin = origin.strip_suffix('/').unwrap_or(&origin);
    let (scheme, authority) = origin.split_once("://")?;
    let default_port = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', ' ']) {
        return None;
    }
    let authority = authority.strip_suffix(default_port).unwrap_or(authority);
    Some(format!("{scheme}://{authority}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const EXAMPLE: &str = r#"
        [access]
        allowed_origins = ["https://Example.org/", "http://localhost:5173"]

        [limits]
        max_streams = 64

        [[allow.tailnet]]
        cidr = "100.101.102.103"
        ports = ["49152-65535"]

        [[allow.internet]]
        hosts = ["gsa.apple.com", "p*-buy.itunes.apple.com", "*.example.net"]
        ports = ["443"]
    "#;

    #[test]
    fn empty_config_denies_everything() {
        let config = Config::from_toml("").unwrap();
        assert_eq!(config, Config::default());
        assert!(!config.origin_allowed("https://example.org"));
        assert!(!config.tailnet_allowed(ip("100.64.0.1"), 49152));
        assert!(!config.address_allowed(ip("100.64.0.1")));
        assert!(!config.internet_allowed("gsa.apple.com", 443));
    }

    #[test]
    fn example_config() {
        let config = Config::from_toml(EXAMPLE).unwrap();
        assert_eq!(config.limits.max_streams, 64);
        assert_eq!(config.limits.connect_timeout_ms, 2000);

        assert!(config.origin_allowed("https://example.org"));
        assert!(config.origin_allowed("https://example.org:443"));
        assert!(config.origin_allowed("http://localhost:5173"));
        assert!(!config.origin_allowed("https://evil.example"));
        assert!(!config.origin_allowed("null"));

        assert!(config.tailnet_allowed(ip("100.101.102.103"), 49152));
        assert!(config.tailnet_allowed(ip("::ffff:100.101.102.103"), 50000));
        assert!(!config.tailnet_allowed(ip("100.101.102.104"), 49152));
        assert!(!config.tailnet_allowed(ip("100.101.102.103"), 22));
        assert!(config.address_allowed(ip("100.101.102.103")));
        assert!(config.address_allowed(ip("::ffff:100.101.102.103")));
        assert!(!config.address_allowed(ip("100.101.102.104")));

        assert!(config.internet_allowed("gsa.apple.com", 443));
        assert!(config.internet_allowed("GSA.Apple.com.", 443));
        assert!(config.internet_allowed("p25-buy.itunes.apple.com", 443));
        assert!(config.internet_allowed("a.b.example.net", 443));
        assert!(!config.internet_allowed("example.net", 443));
        assert!(!config.internet_allowed("gsa.apple.com", 80));
        assert!(!config.internet_allowed("gsa.apple.com.evil.example", 443));
        assert!(!config.internet_allowed("17.0.0.1", 443));
        assert!(!config.internet_allowed("[::1]", 443));
    }

    #[test]
    fn rejects_bad_input() {
        let cases = [
            ("unknown = 1", "syntax"),
            ("[access]\nallowed_origins = [\"example.org\"]", "origin"),
            ("[access]\nallowed_origins = [\"https://example.org/path\"]", "origin"),
            ("[[allow.tailnet]]\ncidr = \"100.64.0.0/33\"\nports = [\"1\"]", "cidr"),
            ("[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = []", "empty"),
            ("[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = [\"0\"]", "ports"),
            ("[[allow.tailnet]]\ncidr = \"100.64.0.0/10\"\nports = [\"9-1\"]", "ports"),
            ("[[allow.internet]]\nhosts = [\"*.com\"]\nports = [\"443\"]", "host"),
            ("[[allow.internet]]\nhosts = [\"a.*.com\"]\nports = [\"443\"]", "host"),
            ("[[allow.internet]]\nhosts = [\"1.2.3.4\"]\nports = [\"443\"]", "host"),
            ("[[allow.internet]]\nhosts = []\nports = [\"443\"]", "empty"),
            ("templates = [\"no-such-template\"]", "template"),
        ];
        for (text, kind) in cases {
            let err = Config::from_toml(text).expect_err(text);
            let matches = match err {
                ConfigError::Syntax(_) => kind == "syntax",
                ConfigError::Origin(_) => kind == "origin",
                ConfigError::Cidr(_) => kind == "cidr",
                ConfigError::Ports(_) => kind == "ports",
                ConfigError::Host { .. } => kind == "host",
                ConfigError::EmptyRule { .. } => kind == "empty",
                ConfigError::UnknownTemplate { .. } => kind == "template",
                ConfigError::BrokenTemplate { .. } => false,
            };
            assert!(matches, "{text:?} gave {err}");
        }
    }

    #[test]
    fn every_built_in_template_loads() {
        for t in templates() {
            let config = Config::from_toml(&format!("templates = [\"{}\"]", t.name)).unwrap();
            assert_eq!(config.templates, [t.name]);
            assert!(config.allowed_origins.is_empty(), "templates must not set origins");
            assert!(!t.description().is_empty());
        }
    }

    #[cfg(feature = "template-sideinstall")]
    #[test]
    fn sideinstall_template() {
        let config = Config::from_toml(
            "templates = [\"sideinstall\", \"sideinstall\"]\n[access]\nallowed_origins = [\"https://example.org\"]",
        )
        .unwrap();
        assert_eq!(config.templates, ["sideinstall"]);

        // iPhone pairing and tunnel ports, but not lockdownd or anything low.
        assert!(config.tailnet_allowed(ip("100.101.102.103"), 49152));
        assert!(config.tailnet_allowed(ip("100.101.102.103"), 65535));
        assert!(config.tailnet_allowed(ip("fd7a:115c:a1e0::1234"), 50000));
        assert!(!config.tailnet_allowed(ip("100.101.102.103"), 62078));
        assert!(!config.tailnet_allowed(ip("100.101.102.103"), 22));
        assert!(!config.tailnet_allowed(ip("192.168.1.23"), 49152));

        let hosts = [
            "gsa.apple.com",
            "developerservices2.apple.com",
            "apps.mzstatic.com",
            "new.ani.sidestore.io",
            "win.ani.sidestore.io",
        ];
        for host in hosts {
            assert!(config.internet_allowed(host, 443), "{host}");
            assert!(!config.internet_allowed(host, 80), "{host}");
        }
        // SideStore's Android-library servers, third-party anisette servers and
        // other Apple hosts need their own rule.
        for host in ["ani.sidestore.io", "ani.sidestore.app", "ani.sidestore.zip", "ani.846969.xyz"] {
            assert!(!config.internet_allowed(host, 443), "{host}");
        }
        assert!(!config.internet_allowed("ani.iloader.app", 443));
        assert!(!config.internet_allowed("servers.sidestore.io", 443));
        assert!(!config.internet_allowed("www.apple.com", 443));
        assert!(!config.internet_allowed("example.com", 443));
    }

    #[cfg(not(feature = "template-sideinstall"))]
    #[test]
    fn sideinstall_template_left_out() {
        assert!(template("sideinstall").is_none());
        let err = Config::from_toml("templates = [\"sideinstall\"]").unwrap_err();
        assert!(matches!(err, ConfigError::UnknownTemplate { .. }));
        assert!(err.to_string().contains("isn't built into this relay"));
    }
}

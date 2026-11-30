// Package config reads the Wisp relay's config file, expands its built-in
// templates and decides which pages and destinations are allowed.
//
// It is a port of the Rust crate rust/relay-config and accepts exactly the
// same files: unknown keys, mistyped values and malformed rules are errors,
// never silently ignored. Everything is denied unless a rule allows it.
package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config is a loaded and checked config, with its templates expanded.
type Config struct {
	// AllowedOrigins lists page origins allowed to open the Wisp WebSocket,
	// normalized, compared with the Origin header.
	AllowedOrigins []string
	Limits         Limits
	// Tailnet rules: destinations inside the tailnet, dialed through the
	// relay's own tailnet node (in --dev mode, dialed directly).
	Tailnet []TailnetRule
	// Internet rules: destinations on the internet, dialed with the
	// platform's own TCP.
	Internet []InternetRule
	// Templates this config pulled in, in order.
	Templates []string
}

// Limits from the [limits] table.
type Limits struct {
	MaxStreams             uint32 `json:"max_streams"`
	MaxNewStreamsPerSecond uint32 `json:"max_new_streams_per_second"`
	ConnectTimeoutMs       uint32 `json:"connect_timeout_ms"`
}

// DefaultLimits are used for any limit the file leaves out.
func DefaultLimits() Limits {
	return Limits{MaxStreams: 256, MaxNewStreamsPerSecond: 500, ConnectTimeoutMs: 2000}
}

type TailnetRule struct {
	Cidr  Cidr
	Ports []PortRange
}

type InternetRule struct {
	Hosts []HostPattern
	Ports []PortRange
}

// ErrorKind says what was wrong with a config file.
type ErrorKind int

const (
	// ErrSyntax: not valid TOML, or an unknown or mistyped key.
	ErrSyntax ErrorKind = iota
	ErrUnknownTemplate
	// ErrBrokenTemplate: a built-in template failed to load; a bug in this program.
	ErrBrokenTemplate
	ErrOrigin
	ErrCidr
	ErrPorts
	ErrHost
	ErrEmptyRule
)

// Error is a config error. Its message matches relay-config's.
type Error struct {
	Kind ErrorKind
	// Value is the offending text, the template name, or (for ErrSyntax) the message.
	Value string
	// Reason explains an ErrHost.
	Reason string
	// Available lists the built-in templates, for ErrUnknownTemplate.
	Available []string
	// Section and Field name the empty list, for ErrEmptyRule.
	Section, Field string
	// Inner is the template's own error, for ErrBrokenTemplate.
	Inner error
}

func (e *Error) Error() string {
	switch e.Kind {
	case ErrSyntax:
		return "config syntax: " + e.Value
	case ErrUnknownTemplate:
		if len(e.Available) == 0 {
			return fmt.Sprintf("template `%s` isn't built into this relay (it has no templates)", e.Value)
		}
		return fmt.Sprintf("template `%s` isn't built into this relay (available: %s)", e.Value, strings.Join(e.Available, ", "))
	case ErrBrokenTemplate:
		return fmt.Sprintf("built-in template `%s` is broken: %v", e.Value, e.Inner)
	case ErrOrigin:
		return fmt.Sprintf("`%s` isn't an origin like https://example.com", e.Value)
	case ErrCidr:
		return fmt.Sprintf("`%s` isn't an address or CIDR like 100.64.0.0/10", e.Value)
	case ErrPorts:
		return fmt.Sprintf("`%s` isn't a port or range like 443 or 49152-65535", e.Value)
	case ErrHost:
		return fmt.Sprintf("host `%s`: %s", e.Value, e.Reason)
	case ErrEmptyRule:
		return fmt.Sprintf("an allow.%s rule has an empty `%s` list", e.Section, e.Field)
	}
	return "config error"
}

func syntaxError(msg string) error { return &Error{Kind: ErrSyntax, Value: msg} }

// --- The file as written ----------------------------------------------------
//
// The file is decoded into plain maps and checked by hand, key by key, so
// that unknown keys, wrong spelling (keys are case-sensitive) and mistyped
// values fail exactly as they do with serde's deny_unknown_fields.

type rawConfig struct {
	Templates      []string
	AllowedOrigins []string
	Limits         Limits
	Allow          rawAllow
}

type rawAllow struct {
	Tailnet  []rawTailnetRule
	Internet []rawInternetRule
}

type rawTailnetRule struct {
	Cidr  string
	Ports []string
}

type rawInternetRule struct {
	Hosts []string
	Ports []string
}

// rawTemplate is a template file: a description and allow rules, nothing
// else. Templates can't set origins or limits, so pulling one in never opens
// the relay to another site.
type rawTemplate struct {
	Description string
	Allow       rawAllow
}

type table = map[string]any

func decodeTable(text string) (table, error) {
	doc := table{}
	if _, err := toml.Decode(text, &doc); err != nil {
		return nil, syntaxError(err.Error())
	}
	return doc, nil
}

// checkKeys rejects any key of t not in allowed.
func checkKeys(t table, where string, allowed ...string) error {
	for k := range t {
		if !slices.Contains(allowed, k) {
			return syntaxError(fmt.Sprintf("unknown field `%s`%s, expected one of %s", k, where, quoteList(allowed)))
		}
	}
	return nil
}

func quoteList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = "`" + n + "`"
	}
	return strings.Join(q, ", ")
}

func asTable(v any, key string) (table, error) {
	t, ok := v.(table)
	if !ok {
		return nil, syntaxError(fmt.Sprintf("`%s` must be a table", key))
	}
	return t, nil
}

func asStrings(v any, key string) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, syntaxError(fmt.Sprintf("`%s` must be an array of strings", key))
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, syntaxError(fmt.Sprintf("`%s` must be an array of strings", key))
		}
		out = append(out, s)
	}
	return out, nil
}

func asUint32(v any, key string) (uint32, error) {
	n, ok := v.(int64)
	if !ok || n < 0 || n > 1<<32-1 {
		return 0, syntaxError(fmt.Sprintf("`%s` must be a whole number from 0 to 4294967295", key))
	}
	return uint32(n), nil
}

// asTables accepts an array of tables, written either way.
func asTables(v any, key string) ([]table, error) {
	switch list := v.(type) {
	case []table:
		return list, nil
	case []any:
		out := make([]table, 0, len(list))
		for _, item := range list {
			t, ok := item.(table)
			if !ok {
				return nil, syntaxError(fmt.Sprintf("`%s` must be an array of tables", key))
			}
			out = append(out, t)
		}
		return out, nil
	}
	return nil, syntaxError(fmt.Sprintf("`%s` must be an array of tables", key))
}

func requireKey(t table, key, where string) (any, error) {
	v, ok := t[key]
	if !ok {
		return nil, syntaxError(fmt.Sprintf("missing field `%s`%s", key, where))
	}
	return v, nil
}

func readConfig(doc table) (*rawConfig, error) {
	raw := &rawConfig{Limits: DefaultLimits()}
	if err := checkKeys(doc, "", "templates", "access", "limits", "allow"); err != nil {
		return nil, err
	}
	var err error
	if v, ok := doc["templates"]; ok {
		if raw.Templates, err = asStrings(v, "templates"); err != nil {
			return nil, err
		}
	}
	if v, ok := doc["access"]; ok {
		access, err := asTable(v, "access")
		if err != nil {
			return nil, err
		}
		if err := checkKeys(access, " in [access]", "allowed_origins"); err != nil {
			return nil, err
		}
		if v, ok := access["allowed_origins"]; ok {
			if raw.AllowedOrigins, err = asStrings(v, "access.allowed_origins"); err != nil {
				return nil, err
			}
		}
	}
	if v, ok := doc["limits"]; ok {
		limits, err := asTable(v, "limits")
		if err != nil {
			return nil, err
		}
		if err := checkKeys(limits, " in [limits]", "max_streams", "max_new_streams_per_second", "connect_timeout_ms"); err != nil {
			return nil, err
		}
		for key, dst := range map[string]*uint32{
			"max_streams":                &raw.Limits.MaxStreams,
			"max_new_streams_per_second": &raw.Limits.MaxNewStreamsPerSecond,
			"connect_timeout_ms":         &raw.Limits.ConnectTimeoutMs,
		} {
			if v, ok := limits[key]; ok {
				if *dst, err = asUint32(v, "limits."+key); err != nil {
					return nil, err
				}
			}
		}
	}
	if v, ok := doc["allow"]; ok {
		if raw.Allow, err = readAllow(v); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

func readTemplate(doc table) (*rawTemplate, error) {
	if err := checkKeys(doc, "", "description", "allow"); err != nil {
		return nil, err
	}
	v, err := requireKey(doc, "description", "")
	if err != nil {
		return nil, err
	}
	description, ok := v.(string)
	if !ok {
		return nil, syntaxError("`description` must be a string")
	}
	tmpl := &rawTemplate{Description: description}
	if v, ok := doc["allow"]; ok {
		if tmpl.Allow, err = readAllow(v); err != nil {
			return nil, err
		}
	}
	return tmpl, nil
}

func readAllow(v any) (rawAllow, error) {
	var out rawAllow
	allow, err := asTable(v, "allow")
	if err != nil {
		return out, err
	}
	if err := checkKeys(allow, " in [allow]", "tailnet", "internet"); err != nil {
		return out, err
	}
	if v, ok := allow["tailnet"]; ok {
		rules, err := asTables(v, "allow.tailnet")
		if err != nil {
			return out, err
		}
		for _, rule := range rules {
			const where = " in an allow.tailnet rule"
			if err := checkKeys(rule, where, "cidr", "ports"); err != nil {
				return out, err
			}
			cidrV, err := requireKey(rule, "cidr", where)
			if err != nil {
				return out, err
			}
			cidr, ok := cidrV.(string)
			if !ok {
				return out, syntaxError("`allow.tailnet.cidr` must be a string")
			}
			portsV, err := requireKey(rule, "ports", where)
			if err != nil {
				return out, err
			}
			ports, err := asStrings(portsV, "allow.tailnet.ports")
			if err != nil {
				return out, err
			}
			out.Tailnet = append(out.Tailnet, rawTailnetRule{Cidr: cidr, Ports: ports})
		}
	}
	if v, ok := allow["internet"]; ok {
		rules, err := asTables(v, "allow.internet")
		if err != nil {
			return out, err
		}
		for _, rule := range rules {
			const where = " in an allow.internet rule"
			if err := checkKeys(rule, where, "hosts", "ports"); err != nil {
				return out, err
			}
			hostsV, err := requireKey(rule, "hosts", where)
			if err != nil {
				return out, err
			}
			hosts, err := asStrings(hostsV, "allow.internet.hosts")
			if err != nil {
				return out, err
			}
			portsV, err := requireKey(rule, "ports", where)
			if err != nil {
				return out, err
			}
			ports, err := asStrings(portsV, "allow.internet.ports")
			if err != nil {
				return out, err
			}
			out.Internet = append(out.Internet, rawInternetRule{Hosts: hosts, Ports: ports})
		}
	}
	return out, nil
}

// Parse parses and checks a config file, expanding its `templates`.
func Parse(text string) (*Config, error) {
	doc, err := decodeTable(text)
	if err != nil {
		return nil, err
	}
	raw, err := readConfig(doc)
	if err != nil {
		return nil, err
	}
	config := &Config{Limits: raw.Limits}

	for _, name := range raw.Templates {
		if slices.Contains(config.Templates, name) {
			continue
		}
		found, ok := Lookup(name)
		if !ok {
			available := []string{}
			for _, t := range Templates() {
				available = append(available, t.Name)
			}
			return nil, &Error{Kind: ErrUnknownTemplate, Value: name, Available: available}
		}
		broken := func(err error) error { return &Error{Kind: ErrBrokenTemplate, Value: name, Inner: err} }
		tmpl, err := found.parse()
		if err != nil {
			return nil, broken(err)
		}
		if err := config.addRules(tmpl.Allow); err != nil {
			return nil, broken(err)
		}
		config.Templates = append(config.Templates, name)
	}

	for _, origin := range raw.AllowedOrigins {
		normalized, ok := normalizeOrigin(origin)
		if !ok {
			return nil, &Error{Kind: ErrOrigin, Value: origin}
		}
		if !slices.Contains(config.AllowedOrigins, normalized) {
			config.AllowedOrigins = append(config.AllowedOrigins, normalized)
		}
	}
	if err := config.addRules(raw.Allow); err != nil {
		return nil, err
	}
	return config, nil
}

func (c *Config) addRules(allow rawAllow) error {
	for _, rule := range allow.Tailnet {
		cidr, err := ParseCidr(rule.Cidr)
		if err != nil {
			return err
		}
		ports, err := parsePorts(rule.Ports, "tailnet")
		if err != nil {
			return err
		}
		c.Tailnet = append(c.Tailnet, TailnetRule{Cidr: cidr, Ports: ports})
	}
	for _, rule := range allow.Internet {
		if len(rule.Hosts) == 0 {
			return &Error{Kind: ErrEmptyRule, Section: "internet", Field: "hosts"}
		}
		hosts := make([]HostPattern, 0, len(rule.Hosts))
		for _, h := range rule.Hosts {
			p, err := ParseHostPattern(h)
			if err != nil {
				return err
			}
			hosts = append(hosts, p)
		}
		ports, err := parsePorts(rule.Ports, "internet")
		if err != nil {
			return err
		}
		c.Internet = append(c.Internet, InternetRule{Hosts: hosts, Ports: ports})
	}
	return nil
}

func parsePorts(list []string, section string) ([]PortRange, error) {
	if len(list) == 0 {
		return nil, &Error{Kind: ErrEmptyRule, Section: section, Field: "ports"}
	}
	out := make([]PortRange, 0, len(list))
	for _, p := range list {
		r, err := ParsePortRange(p)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// OriginAllowed reports whether a page with this Origin header may open the
// WebSocket.
func (c *Config) OriginAllowed(origin string) bool {
	o, ok := normalizeOrigin(origin)
	return ok && slices.Contains(c.AllowedOrigins, o)
}

// TailnetAllowed reports whether the relay may dial this tailnet address.
func (c *Config) TailnetAllowed(ip netip.Addr, port uint16) bool {
	for _, r := range c.Tailnet {
		if r.Cidr.Contains(ip) && anyPort(r.Ports, port) {
			return true
		}
	}
	return false
}

// AddressAllowed reports whether some allow.tailnet rule covers ip on any
// port, so a page could dial it at all. GET /api/peers lists only these.
// relay-config's Config::address_allowed is the same check.
func (c *Config) AddressAllowed(ip netip.Addr) bool {
	for _, r := range c.Tailnet {
		if r.Cidr.Contains(ip) && len(r.Ports) > 0 {
			return true
		}
	}
	return false
}

// InternetAllowed reports whether the relay may dial this internet host
// name. IP literals are never allowed here. After resolving the name, check
// every address with IsPublicAddress too, so a name can't point back into a
// private network (DNS rebinding).
func (c *Config) InternetAllowed(host string, port uint16) bool {
	host, ok := NormalizeHost(host)
	if !ok {
		return false
	}
	for _, r := range c.Internet {
		if !anyPort(r.Ports, port) {
			continue
		}
		for _, h := range r.Hosts {
			if h.Matches(host) {
				return true
			}
		}
	}
	return false
}

func anyPort(ports []PortRange, port uint16) bool {
	for _, p := range ports {
		if p.Contains(port) {
			return true
		}
	}
	return false
}

// normalizeOrigin returns `scheme://host[:port]` in lower case with the
// default port dropped, or false if origin isn't one.
func normalizeOrigin(origin string) (string, bool) {
	origin = asciiLower(strings.TrimSpace(origin))
	origin = strings.TrimSuffix(origin, "/")
	scheme, authority, found := strings.Cut(origin, "://")
	if !found {
		return "", false
	}
	var defaultPort string
	switch scheme {
	case "https":
		defaultPort = ":443"
	case "http":
		defaultPort = ":80"
	default:
		return "", false
	}
	if authority == "" || strings.ContainsAny(authority, "/?#@ ") {
		return "", false
	}
	authority = strings.TrimSuffix(authority, defaultPort)
	return scheme + "://" + authority, true
}

// Merge adds other's origins, templates and allow rules to c. c keeps its
// own limits. Used to put a preset (wispproxy --dev) on top of a config file.
func (c *Config) Merge(other *Config) {
	for _, o := range other.AllowedOrigins {
		if !slices.Contains(c.AllowedOrigins, o) {
			c.AllowedOrigins = append(c.AllowedOrigins, o)
		}
	}
	for _, t := range other.Templates {
		if !slices.Contains(c.Templates, t) {
			c.Templates = append(c.Templates, t)
		}
	}
	c.Tailnet = append(c.Tailnet, other.Tailnet...)
	c.Internet = append(c.Internet, other.Internet...)
}

// Summary describes the config in a few lines, for logs and --check.
func (c *Config) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "templates: %s\n", listOrNone(c.Templates))
	fmt.Fprintf(&b, "allowed origins: %s\n", listOrNone(c.AllowedOrigins))
	fmt.Fprintf(&b, "limits: max_streams=%d max_new_streams_per_second=%d connect_timeout_ms=%d\n",
		c.Limits.MaxStreams, c.Limits.MaxNewStreamsPerSecond, c.Limits.ConnectTimeoutMs)
	for _, r := range c.Tailnet {
		fmt.Fprintf(&b, "allow address %s ports %s\n", r.Cidr, portList(r.Ports))
	}
	for _, r := range c.Internet {
		hosts := make([]string, len(r.Hosts))
		for i, h := range r.Hosts {
			hosts[i] = h.String()
		}
		fmt.Fprintf(&b, "allow host %s ports %s\n", strings.Join(hosts, ", "), portList(r.Ports))
	}
	if len(c.Tailnet) == 0 && len(c.Internet) == 0 {
		b.WriteString("no allow rules: every destination is blocked\n")
	}
	return b.String()
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}

func portList(ports []PortRange) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

package rtc

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// AnswerPrefix starts a page's answer line.
const AnswerPrefix = "siw-answer:"

// maxCandidates caps an answer's candidates: a page has a few host
// candidates, and each one is knocked on from several sockets.
const maxCandidates = 32

// ErrNotAnswer is ParseAnswer's error for a line that isn't an answer at
// all (it doesn't start with AnswerPrefix).
var ErrNotAnswer = errors.New("not a page's answer")

// Answer is a page's answer, the line it shows when its checks don't reach
// the proxy (docs/sockets.md, "Answer"; the web app's answerText in
// lib/relay-rtc.ts builds it from the page's local description):
//
//	siw-answer:1.<ufrag>.<pwd>.<fingerprint>.<host:port>,<host:port>,…
//
// With it the proxy knocks first (Sockets.Knock), which opens a host
// firewall that lets in only replies, and checks the page's DTLS
// certificate. Pwd is the page's ICE password: never log it.
type Answer struct {
	// Ufrag and Pwd are the page's ICE username fragment and password.
	Ufrag, Pwd string
	// Fingerprint is the SHA-256 of the page's DTLS certificate.
	Fingerprint [32]byte
	// Candidates are the page's UDP host candidates, in the answer's order,
	// without repeats.
	Candidates []Candidate
}

// Candidate is one of a page's host candidates: an IP address, or the mDNS
// name a browser shows instead (<uuid>.local), and a port.
type Candidate struct {
	// Addr is the address; invalid when Name is set.
	Addr netip.Addr
	// Name is an mDNS name ending in .local, in lower case.
	Name string
	Port uint16
}

func (c Candidate) String() string {
	if c.Name != "" {
		return net.JoinHostPort(c.Name, strconv.Itoa(int(c.Port)))
	}
	return netip.AddrPortFrom(c.Addr, c.Port).String()
}

// candidateList lists the answer's candidates for a log line.
func (a *Answer) candidateList() string {
	list := make([]string, len(a.Candidates))
	for i, c := range a.Candidates {
		list[i] = c.String()
	}
	return strings.Join(list, ", ")
}

// ParseAnswer reads a page's answer line; whitespace around it is ignored.
// A line that doesn't start with AnswerPrefix is ErrNotAnswer; one that
// does but can't be used says why.
func ParseAnswer(line string) (*Answer, error) {
	line = strings.TrimSpace(line)
	rest, ok := strings.CutPrefix(line, AnswerPrefix)
	if !ok {
		return nil, ErrNotAnswer
	}
	if strings.ContainsFunc(rest, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return nil, errors.New("an answer is one line, without spaces")
	}
	// The candidates may hold dots: the first four fields are split off,
	// and the rest is the candidate list.
	f := strings.SplitN(rest, ".", 5)
	if f[0] != "1" {
		if _, err := strconv.ParseUint(f[0], 10, 16); err == nil {
			return nil, fmt.Errorf("answer version %s: this proxy reads version 1 (a newer page needs a newer wispproxy)", f[0])
		}
		return nil, errors.New("no version after " + AnswerPrefix)
	}
	if len(f) < 5 {
		return nil, errors.New("the answer is cut short: it needs a version, ufrag, password, fingerprint and candidates")
	}
	a := &Answer{Ufrag: f[1], Pwd: f[2]}
	if !iceChars(a.Ufrag, 4, 256) {
		return nil, errors.New("the ufrag isn't 4 to 256 ICE characters (letters, digits, + and /)")
	}
	if !iceChars(a.Pwd, 22, 256) {
		return nil, errors.New("the password isn't 22 to 256 ICE characters (letters, digits, + and /)")
	}
	fp, err := base64.RawURLEncoding.DecodeString(f[3])
	if err != nil || len(fp) != len(a.Fingerprint) {
		return nil, errors.New("the fingerprint isn't a SHA-256 in base64url (43 characters)")
	}
	copy(a.Fingerprint[:], fp)
	for _, text := range strings.Split(f[4], ",") {
		if text == "" {
			continue
		}
		c, err := parseCandidate(text)
		if err != nil {
			return nil, err
		}
		dup := false
		for _, d := range a.Candidates {
			dup = dup || d == c
		}
		if !dup {
			a.Candidates = append(a.Candidates, c)
		}
	}
	switch {
	case len(a.Candidates) == 0:
		return nil, errors.New("the answer has no candidates")
	case len(a.Candidates) > maxCandidates:
		return nil, fmt.Errorf("the answer has %d candidates, more than %d", len(a.Candidates), maxCandidates)
	}
	return a, nil
}

// parseCandidate reads host:port, an IPv6 host in brackets, the host an IP
// address or a .local name.
func parseCandidate(text string) (Candidate, error) {
	host, portText, err := net.SplitHostPort(text)
	if err != nil {
		return Candidate{}, fmt.Errorf("candidate %q: not host:port", text)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return Candidate{}, fmt.Errorf("candidate %q: not a port", text)
	}
	c := Candidate{Port: uint16(port)}
	if a, err := netip.ParseAddr(host); err == nil {
		// A zone names the page's own interface, which means nothing here.
		c.Addr = a.Unmap().WithZone("")
		if !c.Addr.IsGlobalUnicast() && !c.Addr.IsLoopback() && !c.Addr.IsLinkLocalUnicast() {
			return Candidate{}, fmt.Errorf("candidate %q: not a unicast address", text)
		}
		return c, nil
	}
	if !mdnsName(host) {
		return Candidate{}, fmt.Errorf("candidate %q: neither an IP address nor an mDNS name (<uuid>.local)", text)
	}
	c.Name = strings.ToLower(host)
	return c, nil
}

// mdnsName reports a host name ending in .local, made of letters, digits
// and hyphens.
func mdnsName(host string) bool {
	if len(host) > 253 || !strings.HasSuffix(strings.ToLower(host), ".local") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// iceChars reports whether s is minLen to maxLen ICE characters (RFC 8839:
// letters, digits, + and /).
func iceChars(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

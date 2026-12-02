package rtc

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/skip2/go-qrcode"
)

// DefaultSite is the page the link opens without --site.
const DefaultSite = "https://sideinstall.github.io/"

// CheckSite checks --site: an http or https URL. Its fragment, if any, is
// replaced by the link's.
func CheckSite(site string) error {
	u, err := url.Parse(site)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return errors.New("not an http or https URL")
	}
	return nil
}

// Page is the page a link opens.
type Page string

const (
	// PageSettings opens the settings, which take the proxy as the page's
	// connection: #/settings?relay=….
	PageSettings Page = "settings"
	// PagePair opens the pairing page, which uses the proxy for pairing
	// only, beside its own connection: #/devices?pair&relay=….
	PagePair Page = "pair"
)

// ParsePage parses --link: "settings" or "pair".
func ParsePage(s string) (Page, error) {
	switch p := Page(s); p {
	case PageSettings, PagePair:
		return p, nil
	}
	return "", fmt.Errorf("%q: pair or settings", s)
}

// Link is the link a page connects with:
//
//	<site>#/settings?relay=<ip>:<port>,<ip>:<port>&rtc=<ufrag>.<pwd>.<fingerprint>
//	<site>#/devices?pair&relay=<ip>:<port>,<ip>:<port>&rtc=<ufrag>.<pwd>.<fingerprint>
//
// addrs are the addresses the page offers as host candidates. The link
// holds the password: treat it like one.
func Link(site string, page Page, addrs []netip.AddrPort, st *State) string {
	site, _, _ = strings.Cut(site, "#")
	list := make([]string, len(addrs))
	for i, a := range addrs {
		list[i] = a.String()
	}
	route := "#/settings?"
	if page == PagePair {
		route = "#/devices?pair&"
	}
	return site + route + "relay=" + strings.Join(list, ",") + "&rtc=" + st.Param()
}

// QR renders text as a QR code for a terminal, two rows per line with
// half-block characters. With color, dark modules are drawn black on a
// bright white background (ANSI colors), so it reads the same on dark and
// light terminals; without, light modules are drawn as blocks, which suits
// the usual dark terminal and a log viewer.
func QR(text string, color bool) (string, error) {
	q, err := qrcode.New(text, qrcode.Low)
	if err != nil {
		return "", err
	}
	if !color {
		return q.ToSmallString(false), nil
	}
	q.DisableBorder = true
	bits := q.Bitmap()
	size := len(bits)
	dark := func(x, y int) bool {
		return x >= 0 && y >= 0 && x < size && y < size && bits[y][x]
	}
	const quiet = 2
	var b strings.Builder
	for y := -quiet; y < size+quiet; y += 2 {
		b.WriteString("\x1b[30;107m")
		for x := -quiet; x < size+quiet; x++ {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String(), nil
}

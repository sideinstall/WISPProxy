package rtc

import (
	"errors"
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

// Link is the link a page connects with:
//
//	<site>#/settings?relay=<ip>:<port>,<ip>:<port>&rtc=<ufrag>.<pwd>.<fingerprint>
//
// addrs are the addresses the page offers as host candidates. The link
// holds the password: treat it like one.
func Link(site string, addrs []netip.AddrPort, st *State) string {
	site, _, _ = strings.Cut(site, "#")
	list := make([]string, len(addrs))
	for i, a := range addrs {
		list[i] = a.String()
	}
	return site + "#/settings?relay=" + strings.Join(list, ",") + "&rtc=" + st.Param()
}

// QR renders text as a QR code for a terminal, two rows per line with
// half-block characters.
func QR(text string) (string, error) {
	q, err := qrcode.New(text, qrcode.Low)
	if err != nil {
		return "", err
	}
	return q.ToSmallString(false), nil
}

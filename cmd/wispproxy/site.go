package main

import (
	"os"
	"strings"

	"github.com/sideinstall/WISPProxy/rtc"
)

// defaultSite is the page the WebRTC link opens without --site: the copy
// of the page this proxy came from, wherever that is published. In order:
// $SIW_SITE, which a site's install.sh sets to itself; on Windows, the page
// the exe was downloaded from (the browser writes it in the file's
// Zone.Identifier as ReferrerUrl; a download straight from GitHub doesn't
// count); then rtc.DefaultSite. As the pairing helper did
// (sideinstall/PairingHelper src/site.rs).
func defaultSite() string {
	if site, ok := siteOf(strings.TrimSpace(os.Getenv("SIW_SITE")), true); ok {
		return site
	}
	if site, ok := downloadedFrom(); ok {
		return site
	}
	return rtc.DefaultSite
}

// siteOf is the site a page's URL is on: scheme, host and the path's
// directory, without query, fragment or file name. http only when
// allowHTTP (a dev server).
func siteOf(url string, allowHTTP bool) (string, bool) {
	scheme, rest := "https", ""
	switch {
	case strings.HasPrefix(url, "https://"):
		rest = url[len("https://"):]
	case allowHTTP && strings.HasPrefix(url, "http://"):
		scheme, rest = "http", url[len("http://"):]
	default:
		return "", false
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	host, path, found := strings.Cut(rest, "/")
	path = "/" + path
	if !found {
		path = "/"
	}
	if host == "" || strings.Contains(host, "@") || strings.ContainsAny(host, " \t\r\n") {
		return "", false
	}
	return scheme + "://" + host + path[:strings.LastIndex(path, "/")+1], true
}

// fromZoneIdentifier is the site a file was downloaded from, from its
// Zone.Identifier text: ReferrerUrl, unless that is GitHub itself (a
// release page, not a site).
func fromZoneIdentifier(text string) (string, bool) {
	for _, line := range strings.Split(text, "\n") {
		referrer, ok := strings.CutPrefix(strings.TrimSpace(line), "ReferrerUrl=")
		if !ok {
			continue
		}
		site, ok := siteOf(strings.TrimSpace(referrer), false)
		if !ok {
			return "", false
		}
		host := strings.ToLower(strings.SplitN(strings.TrimPrefix(site, "https://"), "/", 2)[0])
		host, _, _ = strings.Cut(host, ":")
		if host == "github.com" || strings.HasSuffix(host, ".github.com") || strings.HasSuffix(host, "githubusercontent.com") {
			return "", false
		}
		return site, true
	}
	return "", false
}

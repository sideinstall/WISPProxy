package rtc_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/rtc"
)

var (
	testFingerprint = sha256.Sum256([]byte("a page's certificate"))
	testFP          = base64.RawURLEncoding.EncodeToString(testFingerprint[:])
)

const (
	pageUfrag = "Pg+/"
	pagePwd   = "pageIcePassword+/012345"
	pageName  = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0.local"
)

func TestParseAnswer(t *testing.T) {
	line := fmt.Sprintf("  siw-answer:1.%s.%s.%s.%s:50000,192.0.2.23:50001,[2001:db8::23]:50002,%s:50000,,[::ffff:192.0.2.24]:50003,[fe80::1%%en0]:50004\r\n",
		pageUfrag, pagePwd, testFP, pageName, strings.ToUpper(pageName[:8])+pageName[8:])
	a, err := rtc.ParseAnswer(line)
	if err != nil {
		t.Fatal(err)
	}
	want := &rtc.Answer{
		Ufrag:       pageUfrag,
		Pwd:         pagePwd,
		Fingerprint: testFingerprint,
		Candidates: []rtc.Candidate{
			{Name: pageName, Port: 50000}, // and again in upper case: once
			{Addr: netip.MustParseAddr("192.0.2.23"), Port: 50001},
			{Addr: netip.MustParseAddr("2001:db8::23"), Port: 50002},
			{Addr: netip.MustParseAddr("192.0.2.24"), Port: 50003},
			{Addr: netip.MustParseAddr("fe80::1"), Port: 50004},
		},
	}
	if !reflect.DeepEqual(a, want) {
		t.Errorf("answer\n got %+v\nwant %+v", a, want)
	}
	if got := a.Candidates[0].String() + " " + a.Candidates[2].String(); got != pageName+":50000 [2001:db8::23]:50002" {
		t.Errorf("candidates print as %s", got)
	}

	for _, line := range []string{"", "hello", "siw-answer", "SIW-ANSWER:1.a.b.c.d:1", "relay=192.0.2.10:8791"} {
		if _, err := rtc.ParseAnswer(line); !errors.Is(err, rtc.ErrNotAnswer) {
			t.Errorf("%q: %v, want ErrNotAnswer", line, err)
		}
	}

	head := "siw-answer:1." + pageUfrag + "." + pagePwd + "." + testFP + "."
	bad := map[string]string{
		"siw-answer:2." + pageUfrag + "." + pagePwd + "." + testFP + ".192.0.2.23:1": "version 2",
		"siw-answer:":                   "no version",
		"siw-answer:v1.a":               "no version",
		"siw-answer:1." + pageUfrag:     "cut short",
		head:                            "no candidates",
		head + ",,":                     "no candidates",
		head + "192.0.2.23:1 x":         "one line",
		head + "192.0.2.23":             "not host:port",
		head + "2001:db8::23:50000":     "not host:port",
		head + "192.0.2.23:0":           "not a port",
		head + "192.0.2.23:65536":       "not a port",
		head + "192.0.2.23:http":        "not a port",
		head + "224.0.0.251:5353":       "not a unicast address",
		head + "0.0.0.0:5000":           "not a unicast address",
		head + "example.com:5000":       "neither",
		head + "-x.local:5000":          "neither",
		head + "a_b.local:5000":         "neither",
		head + ".local:5000":            "neither",
		"siw-answer:1.Pg.pwd.x.y:1":     "ufrag",
		"siw-answer:1.Pg+/.short.x.y:1": "password",
		"siw-answer:1.Pg*x." + pagePwd:  "cut short",
		"siw-answer:1.Pg*x." + pagePwd + "." + testFP + ".192.0.2.23:1":                    "ufrag",
		"siw-answer:1." + pageUfrag + "." + pagePwd + "." + testFP[:42] + ".192.0.2.23:1":  "fingerprint",
		"siw-answer:1." + pageUfrag + "." + pagePwd + "." + testFP[:42] + "=.192.0.2.23:1": "fingerprint",
		"siw-answer:1." + pageUfrag + "." + pagePwd + "." + testFP + "AA.192.0.2.23:1":     "fingerprint",
		head + candidates(33): "candidates, more than",
	}
	for line, want := range bad {
		_, err := rtc.ParseAnswer(line)
		if err == nil || errors.Is(err, rtc.ErrNotAnswer) || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want an error saying %q", line, err, want)
		}
	}
	if _, err := rtc.ParseAnswer(head + candidates(32)); err != nil {
		t.Errorf("32 candidates: %v", err)
	}
}

// candidates lists n candidates on different ports.
func candidates(n int) string {
	list := make([]string, n)
	for i := range list {
		list[i] = fmt.Sprintf("192.0.2.30:%d", 50000+i)
	}
	return strings.Join(list, ",")
}

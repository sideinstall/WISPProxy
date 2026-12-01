package rtc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The link format Sideinstall Web parses (web/src/lib/helper-link.ts).
var rtcParam = regexp.MustCompile(`^([A-Za-z0-9]{4,32})\.([A-Za-z0-9]{22,64})\.([A-Za-z0-9_-]{43})$`)

func TestNewState(t *testing.T) {
	st, err := NewState()
	if err != nil {
		t.Fatal(err)
	}
	m := rtcParam.FindStringSubmatch(st.Param())
	if m == nil || len(m[1]) != 8 || len(m[2]) != 24 {
		t.Fatalf("param %q", st.Param())
	}
	fp, err := base64.RawURLEncoding.DecodeString(m[3])
	if err != nil || [32]byte(fp) != sha256.Sum256(st.Cert.Certificate[0]) || st.Fingerprint != [32]byte(fp) {
		t.Fatal("the fingerprint isn't the certificate's SHA-256")
	}
	key, ok := st.Cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		t.Fatalf("key %T", st.Cert.PrivateKey)
	}
	leaf := st.Cert.Leaf
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Errorf("not self-signed: %v", err)
	}
	other, _ := NewState()
	if other.Ufrag == st.Ufrag || other.Pwd == st.Pwd || other.Fingerprint == st.Fingerprint {
		t.Error("two states alike")
	}
}

func TestLoadState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "rtc.json")
	st, created, err := LoadState(path, false)
	if err != nil || !created {
		t.Fatalf("%v %v", created, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	again, created, err := LoadState(path, false)
	if err != nil || created {
		t.Fatalf("%v %v", created, err)
	}
	if again.Param() != st.Param() {
		t.Error("the link changed across a restart")
	}
	rotated, created, err := LoadState(path, true)
	if err != nil || !created || rotated.Ufrag == st.Ufrag || rotated.Pwd == st.Pwd || rotated.Fingerprint == st.Fingerprint {
		t.Fatalf("rotate: %v %v", created, err)
	}
	if back, _, _ := LoadState(path, false); back.Param() != rotated.Param() {
		t.Error("the rotated state wasn't saved")
	}

	for name, text := range map[string]string{
		"not JSON":  "nope",
		"short pwd": `{"ufrag":"abcdefgh","pwd":"short","key":"","cert":""}`,
		"no cert":   `{"ufrag":"abcdefgh","pwd":"abcdefghijklmnopqrstuvwx","key":"","cert":""}`,
	} {
		bad := filepath.Join(t.TempDir(), "rtc.json")
		if err := os.WriteFile(bad, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadState(bad, false); err == nil || !strings.Contains(err.Error(), "--rtc-rotate") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLink(t *testing.T) {
	st, err := NewState()
	if err != nil {
		t.Fatal(err)
	}
	addrs := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:8791"), netip.MustParseAddrPort("100.101.102.103:8791")}
	want := "https://sideinstall.github.io/#/settings?relay=192.0.2.10:8791,100.101.102.103:8791&rtc=" + st.Param()
	if got := Link(DefaultSite, addrs, st); got != want {
		t.Errorf("link\n got %s\nwant %s", got, want)
	}
	if got := Link("http://localhost:5173/#/devices", addrs[:1], st); got != "http://localhost:5173/#/settings?relay=192.0.2.10:8791&rtc="+st.Param() {
		t.Errorf("link %s", got)
	}
	for site, ok := range map[string]bool{
		"https://sideinstall.github.io/": true,
		"http://localhost:5173":          true,
		"sideinstall.github.io":          false,
		"ftp://example.org/":             false,
	} {
		if err := CheckSite(site); (err == nil) != ok {
			t.Errorf("%s: %v", site, err)
		}
	}
	qr, err := QR(want)
	if err != nil || !strings.Contains(qr, "█") || strings.Count(qr, "\n") < 20 {
		t.Errorf("QR %v:\n%s", err, qr)
	}
}

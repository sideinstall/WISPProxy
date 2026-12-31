package swiftrelay_test

import (
	"io"
	"net"
	"os"
	"regexp"
	"testing"
)

// TestSwiftRelayAllowAll: with --allow-all the page reaches what the rules
// refuse, an address and a name that resolves to a private one among them.
func TestSwiftRelayAllowAll(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	usual := startRelay(t, "--ice", "random")
	p := openPage(t, parseLink(t, usual.link))
	p.handshake()
	for i, host := range []string{"127.0.0.1", "localhost"} {
		id := uint32(1 + 2*i)
		p.send(tConnect, id, connectPayload(sTCP, port, host))
		p.expectClosed(id, rBlocked, host+" by the usual rules")
	}

	all := startRelay(t, "--allow-all", "--ice", "random")
	p = openPage(t, parseLink(t, all.link))
	p.handshake()
	if st := p.status(); st["outbound"] != "full" || st["mode"] != "direct" {
		t.Errorf("STATUS %v", st)
	}
	for i, host := range []string{"127.0.0.1", "localhost"} {
		id := uint32(1 + 2*i)
		p.send(tConnect, id, connectPayload(sTCP, port, host))
		p.expect(tContinue, id)
		p.send(tData, id, []byte("hello"))
		if got := string(p.expect(tData, id)); got != "hello" {
			t.Errorf("%s echoed %q", host, got)
		}
		p.send(tClose, id, []byte{rVoluntary})
	}
}

// TestAllowAllSwitches: the switches at the top of the two files are where
// the docs say, and off.
func TestAllowAllSwitches(t *testing.T) {
	for file, want := range map[string]string{
		swiftSource:                  `\Alet allowAll = false `,
		"../../python/wisp-relay.py": `\A#![^\n]*\r?\nALLOW_ALL = False `,
	} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(want).Match(src) {
			t.Errorf("%s doesn't start with its allow-all switch, turned off", file)
		}
	}
}

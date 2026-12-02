package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pion/stun/v4"

	"github.com/sideinstall/WISPProxy/rtc"
)

const (
	testPageUfrag = "Pg+/"
	testPagePwd   = "pageIcePassword+/012345"
	testPageName  = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0.local"
)

func testAnswer(candidates string) string {
	fp := sha256.Sum256([]byte("a page's certificate"))
	return "siw-answer:1." + testPageUfrag + "." + testPagePwd + "." + base64.RawURLEncoding.EncodeToString(fp[:]) + "." + candidates
}

// Lines from standard input: answers are taken, whitespace around them
// and blank lines ignored, other lines noted; the last line needs no
// newline, and the end of input stops reading.
func TestReadAnswers(t *testing.T) {
	input := "\r\n" +
		"hello\r\n" +
		"siw-answer:2.x.y.z.192.0.2.23:9\n" +
		"  " + testAnswer("192.0.2.23:50000,[2001:db8::23]:50001") + " \t\r\n" +
		"\n" +
		testAnswer(testPageName+":50002")
	var took []*rtc.Answer
	var notes []string
	readAnswers(strings.NewReader(input), func(a *rtc.Answer) { took = append(took, a) },
		func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) })
	if len(took) != 2 || len(took[0].Candidates) != 2 || took[1].Candidates[0].Name != testPageName || took[0].Ufrag != testPageUfrag {
		t.Errorf("took %+v", took)
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "isn't a page's answer") || !strings.Contains(notes[1], "version 2") {
		t.Errorf("notes %q", notes)
	}

	// A line too long for an answer, and a read that fails, stop nothing
	// and end reading respectively.
	notes = nil
	readAnswers(io.MultiReader(strings.NewReader(strings.Repeat("x", maxAnswerLine+1)+"\n"), errReader{}),
		func(*rtc.Answer) { t.Error("took an answer") },
		func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) })
	if len(notes) != 1 || !strings.Contains(notes[0], "too long") {
		t.Errorf("notes %q", notes)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, os.ErrClosed }

// Answers come only from a terminal or a pipe, not from /dev/null or a
// file, as a service's standard input is.
func TestAnswersFrom(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if !answersFrom(r) {
		t.Error("not from a pipe")
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if answersFrom(null) {
		t.Error("from " + os.DevNull)
	}
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(testAnswer("192.0.2.23:9")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if answersFrom(file) {
		t.Error("from a file")
	}
}

// An answer pasted into the entry's standard input: its mDNS name resolved
// (here by a stand-in for mDNS), and the page knocked on from the entry's
// socket with checks signed with the page's password.
func TestEntryTakesAnswers(t *testing.T) {
	f, err := parse(t, "--out", "pair", "--rtc", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e, err := newRTCEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	asked := make(chan []string, 1)
	e.resolve = func(_ context.Context, names []string) (map[string][]netip.Addr, error) {
		asked <- names
		return map[string][]netip.Addr{testPageName: {netip.MustParseAddr("127.0.0.1")}}, nil
	}
	page, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer page.Close()
	port := page.LocalAddr().(*net.UDPAddr).Port

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in, out := io.Pipe()
	done := make(chan struct{})
	go func() {
		e.readAnswers(ctx, in)
		close(done)
	}()
	fmt.Fprintf(out, "not an answer\n%s\n", testAnswer(fmt.Sprintf("%s:%d", testPageName, port)))

	buf := make([]byte, 1500)
	_ = page.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, from, err := page.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no knock: %v", err)
	}
	if from.Port != e.port {
		t.Errorf("a knock from %v, not the entry's port %d", from, e.port)
	}
	m := &stun.Message{Raw: bytes.Clone(buf[:n])}
	var user stun.Username
	if err := m.Decode(); err != nil || m.Type != stun.BindingRequest || user.GetFrom(m) != nil || user.String() != testPageUfrag+":"+e.state.Ufrag {
		t.Fatalf("knock %v %v, USERNAME %q", m, err, user)
	}
	if err := stun.NewShortTermIntegrity(testPagePwd).Check(m); err != nil {
		t.Errorf("MESSAGE-INTEGRITY: %v", err)
	}
	if names := <-asked; len(names) != 1 || names[0] != testPageName {
		t.Errorf("resolved %v", names)
	}

	// The end of input ends reading, quietly.
	out.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still reading after the input ended")
	}
}

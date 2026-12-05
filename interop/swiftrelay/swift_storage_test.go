package swiftrelay_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const storageHost = "storage.sideinstall.invalid"

// storageRequest opens a stream to the relay's storage, sends one HTTP
// request (head, then body in DATA packets within the credit), and reads
// the answer until the relay closes the stream.
func storageRequest(t *testing.T, p *page, id uint32, method, path string, header map[string]string, body []byte) (*http.Response, []byte) {
	t.Helper()
	p.send(tConnect, id, connectPayload(sTCP, 80, storageHost))
	credit := binary.LittleEndian.Uint32(p.expect(tContinue, id))
	var req bytes.Buffer
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n", method, path, storageHost, len(body))
	for k, v := range header {
		fmt.Fprintf(&req, "%s: %s\r\n", k, v)
	}
	req.WriteString("\r\n")
	req.Write(body)
	var got bytes.Buffer
	data := req.Bytes()
	for len(data) > 0 {
		for credit == 0 {
			pk := p.next("CONTINUE on the storage stream", func(pk packet) bool { return pk.id == id })
			switch pk.typ {
			case tContinue:
				credit = binary.LittleEndian.Uint32(pk.payload)
			case tData:
				got.Write(pk.payload)
			default:
				t.Fatalf("packet 0x%02x on the storage stream while sending", pk.typ)
			}
		}
		n := min(len(data), 3000)
		p.send(tData, id, data[:n])
		data = data[n:]
		credit--
	}
	for {
		pk := p.next("the storage's answer", func(pk packet) bool { return pk.id == id && pk.typ != tContinue })
		if pk.typ == tClose {
			if len(pk.payload) < 1 || pk.payload[0] != rVoluntary {
				t.Fatalf("%s %s: CLOSE %x", method, path, pk.payload)
			}
			break
		}
		if pk.typ != tData {
			t.Fatalf("packet 0x%02x on the storage stream", pk.typ)
		}
		got.Write(pk.payload)
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(got.Bytes())), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("%s %s: %v\n%q", method, path, err, got.Bytes())
	}
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: body: %v", method, path, err)
	}
	return resp, out
}

func TestSwiftRelayStorage(t *testing.T) {
	dir := t.TempDir()
	r := startRelay(t, "--out", "sign", "--store", dir)
	if !strings.Contains(r.link, "store=relay") {
		t.Fatalf("the link doesn't turn the storage on: %s", mask(r.link))
	}
	o := parseLink(t, r.link)
	p := openPage(t, o)
	p.handshake()
	if st := p.status(); st["storage"] != true {
		t.Fatalf("STATUS %v", st)
	}

	id := uint32(1)
	do := func(method, path string, header map[string]string, body []byte, want int) []byte {
		t.Helper()
		resp, out := storageRequest(t, p, id, method, path, header, body)
		id += 2
		if resp.StatusCode != want {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, resp.StatusCode, want, out)
		}
		return out
	}
	do("OPTIONS", "/", nil, nil, 200)
	do("MKCOL", "/IPAs/", nil, nil, 201)
	do("MKCOL", "/IPAs/", nil, nil, 405)
	// More than a buffer's worth of packets.
	ipa := bytes.Repeat([]byte("0123456789abcdef"), 40000)
	do("PUT", "/IPAs/A%20B.ipa", nil, ipa, 201)
	do("PUT", "/IPAs/A%20B.ipa", nil, ipa, 204)
	do("PUT", "/missing/x.ipa", nil, []byte("x"), 409)
	do("PUT", "/IPAs/.hidden", nil, []byte("x"), 403)
	if b, err := os.ReadFile(filepath.Join(dir, "IPAs", "A B.ipa")); err != nil || !bytes.Equal(b, ipa) {
		t.Fatalf("the stored file: %v (%d bytes)", err, len(b))
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "IPAs", ".put-*")); len(left) > 0 {
		t.Fatalf("uploads left %v", left)
	}
	list := string(do("PROPFIND", "/IPAs/", map[string]string{"Depth": "1"}, nil, 207))
	if !strings.Contains(list, "A%20B.ipa") || !strings.Contains(list, fmt.Sprintf("<D:getcontentlength>%d</D:getcontentlength>", len(ipa))) {
		t.Fatalf("PROPFIND: %s", list)
	}
	if got := do("GET", "/IPAs/A%20B.ipa", nil, nil, 200); !bytes.Equal(got, ipa) {
		t.Fatalf("GET: %d bytes", len(got))
	}
	do("GET", "/IPAs/", nil, nil, 405)
	do("MOVE", "/IPAs/A%20B.ipa", nil, nil, 405)
	do("DELETE", "/IPAs/A%20B.ipa", nil, nil, 204)
	do("GET", "/IPAs/A%20B.ipa", nil, nil, 404)

	// Another port of the storage's name: refused.
	p.send(tConnect, id, connectPayload(sTCP, 81, storageHost))
	p.expectClosed(id, rBlocked, "the storage's name on another port")
}

func TestSwiftRelayWithoutStorage(t *testing.T) {
	r := startRelay(t, "--out", "sign", "--no-store")
	if strings.Contains(r.link, "store=") {
		t.Fatalf("the link turns on a storage it doesn't have: %s", mask(r.link))
	}
	p := openPage(t, parseLink(t, r.link))
	p.handshake()
	if st := p.status(); st["storage"] != nil {
		t.Fatalf("STATUS %v", st)
	}
	p.send(tConnect, 1, connectPayload(sTCP, 80, storageHost))
	p.expectClosed(1, rBlocked, "no storage")
}

package server

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sideinstall/WISPProxy/wisp"
)

func storageDo(t *testing.T, h http.Handler, method, target, body string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "http://"+StorageHost+target, strings.NewReader(body))
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestStorageServesTheFolder(t *testing.T) {
	dir := t.TempDir()
	h := StorageHandler(dir)
	if w := storageDo(t, h, "MKCOL", "/IPAs/", "", nil); w.Code != http.StatusCreated {
		t.Fatalf("MKCOL: %d %s", w.Code, w.Body)
	}
	if w := storageDo(t, h, http.MethodPut, "/IPAs/A%20B.ipa", "first", nil); w.Code != http.StatusCreated {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	if w := storageDo(t, h, http.MethodPut, "/IPAs/A%20B.ipa", "second!", nil); w.Code != http.StatusNoContent {
		t.Fatalf("PUT again: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "IPAs", "A B.ipa")); string(b) != "second!" {
		t.Fatalf("file holds %q", b)
	}
	w := storageDo(t, h, "PROPFIND", "/IPAs/", "", map[string]string{"Depth": "1"})
	if w.Code != http.StatusMultiStatus || !strings.Contains(w.Body.String(), "A%20B.ipa") || !strings.Contains(w.Body.String(), "<D:getcontentlength>7</D:getcontentlength>") {
		t.Fatalf("PROPFIND: %d %s", w.Code, w.Body)
	}
	if w := storageDo(t, h, http.MethodGet, "/IPAs/A%20B.ipa", "", nil); w.Code != http.StatusOK || w.Body.String() != "second!" {
		t.Fatalf("GET: %d %q", w.Code, w.Body)
	}
	if w := storageDo(t, h, http.MethodDelete, "/IPAs/A%20B.ipa", "", nil); w.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", w.Code)
	}
	if w := storageDo(t, h, http.MethodGet, "/IPAs/A%20B.ipa", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("GET after DELETE: %d", w.Code)
	}
}

func TestStorageRefusesWhatItDoesNotServe(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".secret"), []byte("x"), 0o600)
	h := StorageHandler(dir)
	for _, c := range []struct {
		method, target string
		want           int
	}{
		{http.MethodGet, "/.secret", http.StatusForbidden},
		{http.MethodGet, "/a/../.secret", http.StatusForbidden},
		{http.MethodPut, "/.put-1234", http.StatusForbidden},
		{"MOVE", "/a.ipa", http.StatusMethodNotAllowed},
		{"LOCK", "/a.ipa", http.StatusMethodNotAllowed},
		{http.MethodPut, "/missing/a.ipa", http.StatusConflict},
	} {
		if w := storageDo(t, h, c.method, c.target, "x", nil); w.Code != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.target, w.Code, c.want)
		}
	}
}

func TestStoragePutLeavesNoHalfFile(t *testing.T) {
	dir := t.TempDir()
	r := httptest.NewRequest(http.MethodPut, "http://"+StorageHost+"/a.ipa", strings.NewReader("short"))
	r.ContentLength = 100
	w := httptest.NewRecorder()
	StorageHandler(dir).ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PUT: %d", w.Code)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}

func TestStorageIsReachedThroughAConnect(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.ipa"), []byte("hello"), 0o600)
	s := New(Options{Storage: StorageHandler(dir), Logf: t.Logf})
	conn, reason, detail := s.dial(context.Background(), wisp.Connect{StreamType: wisp.StreamTCP, Host: StorageHost, Port: StoragePort}, "test")
	if conn == nil {
		t.Fatalf("dial: 0x%02x %s", reason, detail)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /a.ipa HTTP/1.1\r\nHost: "+StorageHost+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "hello" {
		t.Fatalf("GET: %d %q", resp.StatusCode, body)
	}
	if !s.Status().Storage {
		t.Fatal("STATUS doesn't report the storage")
	}

	// Another port, or a relay without --store: refused.
	if conn, reason, _ := s.dial(context.Background(), wisp.Connect{StreamType: wisp.StreamTCP, Host: StorageHost, Port: 81}, "test"); conn != nil || reason != wisp.ReasonBlocked {
		t.Fatalf("port 81: %v 0x%02x", conn, reason)
	}
	none := New(Options{Logf: t.Logf})
	if conn, reason, _ := none.dial(context.Background(), wisp.Connect{StreamType: wisp.StreamTCP, Host: StorageHost, Port: StoragePort}, "test"); conn != nil || reason != wisp.ReasonBlocked {
		t.Fatalf("without --store: %v 0x%02x", conn, reason)
	}
	if none.Status().Storage {
		t.Fatal("STATUS reports a storage it doesn't have")
	}
}

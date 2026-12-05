package server

// The relay's IPA storage (wispproxy --store): a folder a page keeps IPAs
// in, so that it can sign and install them again without the file being
// picked again (docs/storage.md). The page reaches it as a WebDAV server at
// http://storage.sideinstall.invalid/ through its own Wisp session: a
// CONNECT to StorageHost:StoragePort is served by the relay itself over the
// stream, with no socket, so nothing else on the host or the network can
// reach the folder, and no allow rule has to let the page in to loopback.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"
)

// StorageHost and StoragePort are where a page finds the relay's storage.
// ".invalid" never resolves (RFC 6761), so the name means nothing else.
const (
	StorageHost = "storage.sideinstall.invalid"
	StoragePort = 80
)

// storageMethods are the WebDAV methods the storage answers; the others
// (locks, properties, COPY, MOVE) get 405.
var storageMethods = map[string]bool{
	http.MethodOptions: true, "PROPFIND": true, http.MethodGet: true, http.MethodHead: true,
	http.MethodPut: true, http.MethodDelete: true, "MKCOL": true,
}

// StorageHandler serves dir as the storage's WebDAV: OPTIONS, PROPFIND,
// GET, HEAD, PUT, DELETE and MKCOL. Names that start with a dot are
// refused (the relay's own files, and uploads in progress), and a PUT
// writes to a temporary file that takes the name only once it is whole.
func StorageHandler(dir string) http.Handler {
	dav := &webdav.Handler{FileSystem: webdav.Dir(dir), LockSystem: webdav.NewMemLS()}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !storageMethods[r.Method] {
			w.Header().Set("Allow", "OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MKCOL")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		for _, part := range strings.Split(clean, "/") {
			if strings.HasPrefix(part, ".") {
				http.Error(w, "names starting with a dot are not served", http.StatusForbidden)
				return
			}
		}
		if r.Method == http.MethodPut {
			putFile(w, r, dir, clean)
			return
		}
		dav.ServeHTTP(w, r)
	})
}

// putFile writes a PUT's body to dir/name through a temporary file in the
// same folder: a broken upload leaves no half file under the name.
func putFile(w http.ResponseWriter, r *http.Request, dir, name string) {
	if strings.HasSuffix(r.URL.Path, "/") || name == "/" {
		http.Error(w, "not a file name", http.StatusMethodNotAllowed)
		return
	}
	target := filepath.Join(dir, filepath.FromSlash(name))
	parent, err := os.Stat(filepath.Dir(target))
	if err != nil || !parent.IsDir() {
		http.Error(w, "no such folder", http.StatusConflict)
		return
	}
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		http.Error(w, "a folder has that name", http.StatusMethodNotAllowed)
		return
	}
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	tmp := filepath.Join(filepath.Dir(target), ".put-"+hex.EncodeToString(suffix[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	n, err := io.Copy(f, r.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && r.ContentLength >= 0 && n != r.ContentLength {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		os.Remove(tmp)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_, existed := os.Stat(target)
	if err := os.Rename(tmp, target); err != nil {
		os.Remove(tmp)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if existed == nil {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

// storageListener hands the relay's ends of storage streams to an
// http.Server.
type storageListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *storageListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *storageListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *storageListener) Addr() net.Addr { return storageAddr{} }

type storageAddr struct{}

func (storageAddr) Network() string { return "wisp" }
func (storageAddr) String() string  { return StorageHost }

// isStorage reports whether a CONNECT's host is the storage's.
func isStorage(host string) bool {
	return strings.EqualFold(strings.TrimSuffix(host, "."), StorageHost)
}

// openStorage serves a new storage stream: it returns the stream's end of
// an in-memory connection whose other end the storage's HTTP server reads.
func (s *Server) openStorage(ctx context.Context) (net.Conn, error) {
	s.storageOnce.Do(func() {
		s.storageLn = &storageListener{conns: make(chan net.Conn), done: make(chan struct{})}
		srv := &http.Server{
			Handler:           s.opts.Storage,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       time.Minute,
			ErrorLog:          nil,
		}
		go func() {
			if err := srv.Serve(s.storageLn); err != nil && !errors.Is(err, net.ErrClosed) {
				s.logf("storage: %v", err)
			}
		}()
	})
	page, relay := net.Pipe()
	select {
	case s.storageLn.conns <- relay:
		return page, nil
	case <-ctx.Done():
		page.Close()
		relay.Close()
		return nil, ctx.Err()
	}
}

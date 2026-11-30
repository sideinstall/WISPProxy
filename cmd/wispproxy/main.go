// Command wispproxy is a Wisp proxy: web pages open TCP connections through
// it over one WebSocket (https://github.com/MercuryWorkshop/wisp-protocol),
// limited to the pages and destinations its config file allows.
//
// Listeners can be combined: plain HTTP (--listen, also for running behind a
// TLS reverse proxy), HTTPS with your own certificate (--tls-cert/--tls-key),
// HTTPS with a Let's Encrypt certificate (--acme), and a Tailscale node of its
// own (--tailnet). --dev is a preset for local development.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/mdns"
	"github.com/sideinstall/WISPProxy/server"
)

const devListen = "0.0.0.0:8790"

type flags struct {
	configPath string
	listen     string
	trustProxy bool

	tlsListen string
	tlsCert   string
	tlsKey    string

	acmeDomains string
	acmeCache   string
	acmeEmail   string

	tailnet    bool
	hostname   string
	stateDir   string
	controlURL string
	ephemeral  bool

	dev     bool
	verbose bool

	check        bool
	listTemps    bool
	showTemplate string
	version      bool
}

func parseFlags() *flags {
	f := &flags{}
	flag.StringVar(&f.configPath, "config", "", "config `file` (TOML): allowed origins, limits and allow rules")
	flag.StringVar(&f.listen, "listen", "", "serve plain HTTP/WebSocket (ws://) on `addr`, e.g. 127.0.0.1:8790 behind a reverse proxy")
	flag.BoolVar(&f.trustProxy, "trust-proxy", false, "take the client address and scheme from X-Forwarded-For/-Proto (only behind a reverse proxy you run)")
	flag.StringVar(&f.tlsListen, "tls-listen", ":443", "`addr` for the HTTPS listener of --tls-cert or --acme; empty: none (with --tailnet, --tls-cert then serves only the tailnet)")
	flag.StringVar(&f.tlsCert, "tls-cert", "", "serve HTTPS/wss with this certificate chain `file` (PEM; reloaded when it changes); with --tailnet, also used on the tailnet instead of Tailscale's certificate")
	flag.StringVar(&f.tlsKey, "tls-key", "", "private key `file` (PEM) for --tls-cert")
	flag.StringVar(&f.acmeDomains, "acme", "", "serve HTTPS/wss with Let's Encrypt certificates for these `domains` (comma-separated; TLS-ALPN-01, needs --tls-listen reachable on port 443); implies accepting Let's Encrypt's subscriber agreement")
	flag.StringVar(&f.acmeCache, "acme-cache", "", "`dir` for ACME account and certificates (default: user cache dir/wispproxy/acme)")
	flag.StringVar(&f.acmeEmail, "acme-email", "", "contact `email` for the ACME account (optional)")
	flag.BoolVar(&f.tailnet, "tailnet", false, "join a tailnet as its own node and serve wss on its ts.net name; allow.tailnet destinations are dialed through that node")
	flag.StringVar(&f.hostname, "hostname", "wispproxy", "tailnet node `name` for --tailnet (it appears in Certificate Transparency logs)")
	flag.StringVar(&f.stateDir, "state-dir", "", "`dir` for the tailnet node's keys and certificates (default: user config dir/wispproxy/tsnet-<hostname>)")
	flag.StringVar(&f.controlURL, "control-url", "", "coordination server `url` for --tailnet, e.g. a Headscale server (default: Tailscale)")
	flag.BoolVar(&f.ephemeral, "ephemeral", false, "register the tailnet node as ephemeral")
	flag.BoolVar(&f.dev, "dev", false, "local development preset: listen on "+devListen+" (unless --listen), the sideinstall template, this host's private subnets (ports 49152-65535) and http://localhost:5173-style origins; added to --config if given")
	flag.BoolVar(&f.verbose, "v", false, "log every stream, and tsnet's own logs")
	flag.BoolVar(&f.check, "check", false, "check the config, print what it allows, and exit")
	flag.BoolVar(&f.listTemps, "templates", false, "list the built-in templates and exit")
	flag.StringVar(&f.showTemplate, "show-template", "", "print a built-in template's TOML and exit")
	flag.BoolVar(&f.version, "version", false, "print the version and exit")
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "wispproxy %s: a Wisp proxy for web pages\n\n", server.Version)
		fmt.Fprintf(out, "usage:\n")
		fmt.Fprintf(out, "  wispproxy --dev                                     # local development\n")
		fmt.Fprintf(out, "  wispproxy --config wispproxy.toml --acme wisp.example.com\n")
		fmt.Fprintf(out, "  wispproxy --config wispproxy.toml --tailnet --hostname wisp\n")
		fmt.Fprintf(out, "  wispproxy --config wispproxy.toml --listen 127.0.0.1:8790 --trust-proxy\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	return f
}

func main() {
	log.SetFlags(log.LstdFlags)
	f := parseFlags()

	switch {
	case f.version:
		fmt.Println("wispproxy", server.Version)
		return
	case f.listTemps:
		for _, t := range config.Templates() {
			fmt.Printf("%s\t%s\n", t.Name, t.Description())
		}
		if len(config.Templates()) == 0 {
			fmt.Println("(this build has no built-in templates)")
		}
		return
	case f.showTemplate != "":
		t, ok := config.Lookup(f.showTemplate)
		if !ok {
			fatalf("template %q isn't built into this proxy", f.showTemplate)
		}
		fmt.Print(t.Source)
		return
	}

	cfg, err := loadConfig(f)
	if err != nil {
		fatalf("%v", err)
	}
	if f.check {
		fmt.Print(cfg.Summary())
		return
	}

	listen := f.listen
	if f.dev && listen == "" {
		listen = devListen
	}
	if (f.tlsCert == "") != (f.tlsKey == "") {
		fatalf("--tls-cert and --tls-key go together")
	}
	if f.tlsCert != "" && f.acmeDomains != "" {
		fatalf("use either --tls-cert or --acme, not both")
	}
	if f.tlsListen == "" && !f.tailnet && (f.tlsCert != "" || f.acmeDomains != "") {
		fatalf("--tls-listen is empty: --tls-cert and --acme need an address")
	}
	if listen == "" && f.tlsCert == "" && f.acmeDomains == "" && !f.tailnet {
		fmt.Fprintln(os.Stderr, "nothing to serve: give --listen, --tls-cert/--tls-key, --acme, --tailnet or --dev")
		flag.Usage()
		os.Exit(2)
	}
	if len(cfg.AllowedOrigins) == 0 {
		log.Printf("warning: no allowed_origins in the config, so every page is refused")
	}
	if len(cfg.Tailnet) == 0 && len(cfg.Internet) == 0 {
		log.Printf("warning: no allow rules in the config, so every destination is blocked")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := server.Options{Config: cfg, Dev: f.dev, TrustProxy: f.trustProxy, Verbose: f.verbose}
	var node *tailnetNode
	if f.tailnet {
		node, err = newTailnetNode(f)
		if err != nil {
			fatalf("%v", err)
		}
		opts.DialTailnet = node.ts.Dial
		opts.Tailnet = node.info
		opts.Peers = node
	} else if len(cfg.Tailnet) > 0 {
		// Direct mode: browse the LAN. Without allow.tailnet rules no
		// address could be listed, so it stays at "none".
		opts.Peers = lanPeers{mdns.NewBrowser()}
	}

	var manager *autocert.Manager
	if f.acmeDomains != "" {
		manager, err = acmeManager(f)
		if err != nil {
			fatalf("%v", err)
		}
	}

	if listen != "" {
		opts.Listeners = append(opts.Listeners, "http "+listen)
	}
	hostTLS := f.tlsListen != ""
	if f.tlsCert != "" && hostTLS {
		opts.Listeners = append(opts.Listeners, "https "+f.tlsListen+" (certificate file)")
	}
	if manager != nil && hostTLS {
		opts.Listeners = append(opts.Listeners, "https "+f.tlsListen+" (ACME: "+f.acmeDomains+")")
	}
	if node != nil {
		cert := "Tailscale certificate"
		if f.tlsCert != "" {
			cert = "certificate file"
		}
		opts.Listeners = append(opts.Listeners, "tailnet "+f.hostname+":443 ("+cert+")")
	}
	srv := server.New(opts)
	log.Printf("wispproxy %s\n%s", server.Version, indent(cfg.Summary()))

	errc := make(chan error, 4)
	var (
		mu      sync.Mutex
		servers []*http.Server
	)
	serve := func(ln net.Listener, handler http.Handler, what string) {
		hs := &http.Server{Handler: handler, ReadHeaderTimeout: 15 * time.Second, ErrorLog: log.New(os.Stderr, "http: ", log.LstdFlags)}
		mu.Lock()
		servers = append(servers, hs)
		mu.Unlock()
		go func() {
			if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s: %w", what, err)
			}
		}()
	}

	if listen != "" {
		ln, err := net.Listen("tcp", listen)
		if err != nil {
			fatalf("--listen: %v", err)
		}
		var handler http.Handler = srv
		if manager != nil {
			// Also answers ACME HTTP-01 challenges when this listener is on port 80.
			handler = manager.HTTPHandler(srv)
		}
		serve(ln, handler, "--listen")
		for _, u := range wsURLs("ws", ln.Addr().(*net.TCPAddr)) {
			log.Printf("serving %s", u)
		}
	}
	var certs *certFiles
	if f.tlsCert != "" {
		certs, err = newCertFiles(f.tlsCert, f.tlsKey)
		if err != nil {
			fatalf("--tls-cert: %v", err)
		}
	}
	if certs != nil && hostTLS {
		ln, err := tlsListen(f.tlsListen, &tls.Config{GetCertificate: certs.get})
		if err != nil {
			fatalf("--tls-listen: %v", err)
		}
		serve(ln, srv, "--tls-cert")
		log.Printf("serving wss://%s/wisp/ with %s (%s)", hostForURL(f.tlsListen, certs.names()), f.tlsCert, strings.Join(certs.names(), ", "))
	}
	if manager != nil && hostTLS {
		tc := manager.TLSConfig()
		ln, err := tlsListen(f.tlsListen, tc)
		if err != nil {
			fatalf("--tls-listen: %v", err)
		}
		serve(ln, srv, "--acme")
		for _, d := range splitList(f.acmeDomains) {
			log.Printf("serving wss://%s/wisp/ (Let's Encrypt certificate fetched on the first connection)", hostForURL(f.tlsListen, []string{d}))
		}
	}
	if node != nil {
		go func() {
			ln, err := node.listen(ctx, certs)
			if err != nil {
				if ctx.Err() == nil {
					errc <- fmt.Errorf("--tailnet: %w", err)
				}
				return
			}
			serve(ln, srv, "--tailnet")
		}()
	}

	exitCode := 0
	select {
	case <-ctx.Done():
		log.Printf("shutting down")
	case err := <-errc:
		log.Printf("%v", err)
		exitCode = 1
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	mu.Lock()
	for _, hs := range servers {
		_ = hs.Shutdown(shutdown)
	}
	mu.Unlock()
	cancel()
	if node != nil {
		node.ts.Close()
	}
	os.Exit(exitCode)
}

// loadConfig reads --config and applies the --dev preset.
func loadConfig(f *flags) (*config.Config, error) {
	cfg := &config.Config{Limits: config.DefaultLimits()}
	if f.configPath != "" {
		text, err := os.ReadFile(f.configPath)
		if err != nil {
			return nil, err
		}
		cfg, err = config.Parse(string(text))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.configPath, err)
		}
	} else if !f.dev && !f.listTemps && f.showTemplate == "" {
		log.Printf("warning: no --config, so nothing is allowed")
	}
	if f.dev {
		preset, text, err := devPreset()
		if err != nil {
			return nil, fmt.Errorf("--dev preset: %w", err)
		}
		if f.verbose {
			log.Printf("--dev preset:\n%s", indent(text))
		}
		cfg.Merge(preset)
	}
	return cfg, nil
}

// tlsListen listens with TLS offering HTTP/1.1 only: WebSockets over HTTP/2
// (RFC 8441) aren't supported, and a browser must not pick h2 for them.
func tlsListen(addr string, tc *tls.Config) (net.Listener, error) {
	tc = tc.Clone()
	protos := []string{"http/1.1"}
	for _, p := range tc.NextProtos {
		if p == acme.ALPNProto {
			protos = append(protos, p)
		}
	}
	tc.NextProtos = protos
	tc.MinVersion = tls.VersionTLS12
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(ln, tc), nil
}

func acmeManager(f *flags) (*autocert.Manager, error) {
	domains := splitList(f.acmeDomains)
	if len(domains) == 0 {
		return nil, errors.New("--acme needs at least one domain")
	}
	dir := f.acmeCache
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("no --acme-cache and no user cache dir: %w", err)
		}
		dir = filepath.Join(base, "wispproxy", "acme")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	log.Printf("ACME certificates for %s, cached in %s", strings.Join(domains, ", "), dir)
	return &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(dir),
		HostPolicy: autocert.HostWhitelist(domains...),
		Email:      f.acmeEmail,
	}, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// wsURLs lists URLs a page could use for a plain listener.
func wsURLs(scheme string, addr *net.TCPAddr) []string {
	port := addr.Port
	if !addr.IP.IsUnspecified() {
		return []string{fmt.Sprintf("%s://%s/wisp/", scheme, net.JoinHostPort(addr.IP.String(), fmt.Sprint(port)))}
	}
	urls := []string{fmt.Sprintf("%s://localhost:%d/wisp/", scheme, port)}
	for _, ip := range ownIPv4s() {
		urls = append(urls, fmt.Sprintf("%s://%s:%d/wisp/", scheme, ip, port))
	}
	return urls
}

func hostForURL(listen string, names []string) string {
	host := "<host>"
	if len(names) > 0 {
		host = names[0]
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "443" || port == "https" {
		return host
	}
	return net.JoinHostPort(host, port)
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n  ")
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "wispproxy: "+format+"\n", args...)
	os.Exit(1)
}

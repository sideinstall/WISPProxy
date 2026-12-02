// Command wispproxy is a Wisp proxy: web pages open TCP connections through
// it over one WebSocket (https://github.com/MercuryWorkshop/wisp-protocol),
// limited to the pages and destinations its config file allows.
//
// Listeners can be combined: plain HTTP (--listen, also for running behind a
// TLS reverse proxy), HTTPS with your own certificate (--tls-cert/--tls-key),
// HTTPS with a Let's Encrypt certificate (--acme), and a Tailscale node of its
// own (--tailnet). Where the proxy reaches devices are two switches that
// combine: the tailnet (--tailnet) and this host's own LAN (--lan, its mDNS
// peers). --rtc adds an entry over WebRTC data channels for pages on the LAN
// without a certificate they trust. --dev is a preset for local development
// and implies --lan. --pairing is a preset that only lets a page pair an
// iPhone on this host's LAN, in place of the old pairing helper; started
// with no arguments at all (double-clicked), the proxy runs it.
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
	"github.com/sideinstall/WISPProxy/netif"
	"github.com/sideinstall/WISPProxy/rtc"
	"github.com/sideinstall/WISPProxy/server"
)

const devListen = "0.0.0.0:8790"

// errNoTailnet is what --tailnet and --exit-node say in a build without the
// tailnet.
var errNoTailnet = errors.New("not in this build (it was built with -tags no_tailnet)")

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
	exitNode   string

	lan bool

	rtcAddr   string
	rtcState  string
	rtcRotate bool
	rtcFrom   string
	site      string
	link      string
	linkPage  rtc.Page // --link, resolved by checkFlags

	pairing bool
	dev     bool
	verbose bool

	check        bool
	listTemps    bool
	showTemplate string
	version      bool

	// set lists the flags given on the command line.
	set map[string]bool
}

// newFlagSet defines the flags on a new flag set, writing into f.
func newFlagSet(f *flags, handling flag.ErrorHandling) *flag.FlagSet {
	fs := flag.NewFlagSet("wispproxy", handling)
	fs.StringVar(&f.configPath, "config", "", "config `file` (TOML): allowed origins, limits and allow rules")
	fs.StringVar(&f.listen, "listen", "", "serve plain HTTP/WebSocket (ws://) on `addr`, e.g. 127.0.0.1:8790 behind a reverse proxy")
	fs.BoolVar(&f.trustProxy, "trust-proxy", false, "take the client address and scheme from X-Forwarded-For/-Proto (only behind a reverse proxy you run)")
	fs.StringVar(&f.tlsListen, "tls-listen", ":443", "`addr` for the HTTPS listener of --tls-cert or --acme; empty: none (with --tailnet, --tls-cert then serves only the tailnet)")
	fs.StringVar(&f.tlsCert, "tls-cert", "", "serve HTTPS/wss with this certificate chain `file` (PEM; reloaded when it changes); with --tailnet, also used on the tailnet instead of Tailscale's certificate")
	fs.StringVar(&f.tlsKey, "tls-key", "", "private key `file` (PEM) for --tls-cert")
	fs.StringVar(&f.acmeDomains, "acme", "", "serve HTTPS/wss with Let's Encrypt certificates for these `domains` (comma-separated; TLS-ALPN-01, needs --tls-listen reachable on port 443); implies accepting Let's Encrypt's subscriber agreement")
	fs.StringVar(&f.acmeCache, "acme-cache", "", "`dir` for ACME account and certificates (default: user cache dir/wispproxy/acme)")
	fs.StringVar(&f.acmeEmail, "acme-email", "", "contact `email` for the ACME account (optional)")
	fs.BoolVar(&f.tailnet, "tailnet", false, "join a tailnet as its own node: serve wss on its ts.net name with Tailscale's certificate, list tailnet peers in PEERS, and dial what the tailnet owns (tailnet addresses, other nodes' subnet routes) through the node")
	fs.StringVar(&f.hostname, "hostname", "wispproxy", "tailnet node `name` for --tailnet (it appears in Certificate Transparency logs)")
	fs.StringVar(&f.stateDir, "state-dir", "", "`dir` for the tailnet node's keys and certificates (default: user config dir/wispproxy/tsnet-<hostname>)")
	fs.StringVar(&f.controlURL, "control-url", "", "coordination server `url` for --tailnet, e.g. a Headscale server (default: Tailscale)")
	fs.BoolVar(&f.ephemeral, "ephemeral", false, "register the tailnet node as ephemeral")
	fs.StringVar(&f.exitNode, "exit-node", "", "with --tailnet: the exit is this Tailscale exit `node` (name or Tailscale IP): destinations the tailnet doesn't own (other addresses, internet hosts) leave through it instead of from this host, and are refused while it is offline or unknown")
	fs.BoolVar(&f.lan, "lan", false, "use this host's own LAN: list Apple devices on it (mDNS) in PEERS. It changes no dialing and serves nothing by itself: pages connect through --listen, --tls-cert, --acme, --tailnet or --rtc")
	fs.StringVar(&f.rtcAddr, "rtc", "", "accept Wisp sessions over WebRTC data channels on this UDP `addr` (e.g. :8791, one socket on each of this host's addresses; or 192.0.2.10:8791): pages on this host's LAN reach it without a certificate they trust. Prints a link and a QR code that open the page with it; the link holds a password")
	fs.StringVar(&f.rtcState, "rtc-state", "", "`file` keeping --rtc's ICE username, password and DTLS certificate, so links keep working across restarts (default: user config dir/wispproxy/rtc.json; with --pairing, new ones on every start)")
	fs.BoolVar(&f.rtcRotate, "rtc-rotate", false, "make a new --rtc username, password and certificate: links printed before stop working")
	fs.StringVar(&f.rtcFrom, "rtc-from", "", "answer --rtc only from these comma-separated `cidrs` (default: local addresses: private, link-local, carrier-grade NAT and tailnet, loopback)")
	fs.StringVar(&f.site, "site", "", "the `url` of the page --rtc's link opens (default: $SIW_SITE; on Windows the site this program was downloaded from; else "+rtc.DefaultSite+")")
	fs.StringVar(&f.link, "link", "", "the `page` --rtc's link opens: settings (the page's connection) or pair (pairing only, beside the page's own connection); default settings, pair with --pairing")
	fs.BoolVar(&f.pairing, "pairing", false, "pairing mode, in place of the pairing helper: only the WebRTC entry (UDP "+pairingRTC[1:]+" unless --rtc), only the built-in pairing template (a TCP listener and mDNS announcements on this host's LAN; it connects nowhere), a new link and QR code that open the pairing page on every start. The default when started with no arguments")
	fs.BoolVar(&f.dev, "dev", false, "local development preset: --lan, listen on "+devListen+" (unless --listen), the sideinstall template, this host's private subnets (ports 49152-65535) and http://localhost:5173-style origins; added to --config if given")
	fs.BoolVar(&f.verbose, "v", false, "log every stream, and tsnet's own logs")
	fs.BoolVar(&f.check, "check", false, "check the config, print what it allows, and exit")
	fs.BoolVar(&f.listTemps, "templates", false, "list the built-in templates and exit")
	fs.StringVar(&f.showTemplate, "show-template", "", "print a built-in template's TOML and exit")
	fs.BoolVar(&f.version, "version", false, "print the version and exit")
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "wispproxy %s: a Wisp proxy for web pages\n\n", server.Version)
		fmt.Fprintf(out, "usage:\n")
		fmt.Fprintf(out, "  wispproxy                                           # pairing mode, as --pairing (also when double-clicked)\n")
		fmt.Fprintf(out, "  wispproxy --dev                                     # local development\n")
		fmt.Fprintf(out, "  wispproxy --config wispproxy.toml --acme wisp.example.com\n")
		fmt.Fprintf(out, "  wispproxy --config wispproxy.toml --tailnet --hostname wisp\n")
		fmt.Fprintf(out, "  wispproxy --config wispproxy.toml --listen 127.0.0.1:8790 --trust-proxy\n")
		fmt.Fprintf(out, "  wispproxy --config wispproxy.toml --lan --rtc :8791    # prints a link and a QR code\n\n")
		fmt.Fprintf(out, "three independent switches:\n")
		fmt.Fprintf(out, "  --tailnet            the proxy is a tailnet node: wss on its ts.net name, tailnet peers, and what the\n")
		fmt.Fprintf(out, "                       tailnet owns (tailnet addresses, subnet routes) dialed through it\n")
		fmt.Fprintf(out, "  --lan                this host's LAN: Apple devices on it (mDNS) in PEERS\n")
		fmt.Fprintf(out, "  --exit-node <node>   everything else leaves through a Tailscale exit node (needs --tailnet);\n")
		fmt.Fprintf(out, "                       without it, from this host\n\n")
		fmt.Fprintf(out, "the WebRTC entry:\n")
		fmt.Fprintf(out, "  --rtc <addr>         Wisp over WebRTC data channels on a UDP port, for an https page on this host's\n")
		fmt.Fprintf(out, "                       LAN (or tailnet) without a certificate it trusts: the link and QR code it prints\n")
		fmt.Fprintf(out, "                       carry the certificate's fingerprint and a password. Treat the link like a password.\n")
		fmt.Fprintf(out, "                       If this host's firewall keeps the page out, the page shows a line starting with\n")
		fmt.Fprintf(out, "                       siw-answer: paste it into the proxy's standard input (its window) and press Enter\n\n")
		fmt.Fprintf(out, "pairing mode, in place of the pairing helper:\n")
		fmt.Fprintf(out, "  --pairing            only the WebRTC entry on UDP %s and the pairing template: a page may pair an\n", pairingRTC[1:])
		fmt.Fprintf(out, "                       iPhone on this host's LAN (a TCP listener, mDNS announcements) and connect nowhere.\n")
		fmt.Fprintf(out, "                       Scan the QR code it prints with the iPhone's camera\n\n")
		fmt.Fprintf(out, "the socket extension (TCP listeners, UDP sockets, multicast) needs allow.listen and allow.udp rules;\n")
		fmt.Fprintf(out, "the sideinstall template has the ones pairing needs. --check shows what a config allows.\n\n")
		fmt.Fprintf(out, "setups for Sideinstall Web (pairing, in any of them, needs this host on the iPhone's Wi-Fi):\n")
		fmt.Fprintf(out, "  tailnet only  --tailnet          the iPhone runs the Tailscale app; Safari uses wss://<hostname>.<tailnet>.ts.net/wisp/\n")
		fmt.Fprintf(out, "                                   (Tailscale's certificate); installing works over the tailnet\n")
		fmt.Fprintf(out, "  LAN only      --lan --rtc :8791  Safari connects over WebRTC with the printed link (or to a listener with a\n")
		fmt.Fprintf(out, "                                   certificate it trusts); installing works if this host reaches the iPhone without NAT\n")
		fmt.Fprintf(out, "  both          --tailnet --lan    the iPhone runs the Tailscale app; Safari uses the ts.net name; installing over\n")
		fmt.Fprintf(out, "                                   the tailnet\n")
		fmt.Fprintf(out, "  pairing only  --pairing          next to a page connected some other way: the page pairs through this\n")
		fmt.Fprintf(out, "                                   host, which only needs to be on the iPhone's Wi-Fi\n\n")
		if !tailnetBuilt {
			fmt.Fprintf(out, "this build leaves out the tailnet (-tags no_tailnet): --tailnet and --exit-node fail.\n\n")
		}
		fs.PrintDefaults()
	}
	return fs
}

// parseArgs parses the command line.
func parseArgs(args []string, handling flag.ErrorHandling) (*flags, error) {
	f := &flags{set: map[string]bool{}}
	fs := newFlagSet(f, handling)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	fs.Visit(func(fl *flag.Flag) { f.set[fl.Name] = true })
	return f, nil
}

// pairingExcludes are the flags --pairing leaves no room for.
var pairingExcludes = []string{
	"config", "dev", "listen", "trust-proxy", "tls-listen", "tls-cert", "tls-key",
	"acme", "acme-cache", "acme-email", "tailnet", "hostname", "state-dir", "control-url",
	"ephemeral", "exit-node", "lan",
}

// checkFlags checks the flags go together and applies the --pairing
// preset and the defaults that depend on others: --rtc's port, --link and
// --site.
func checkFlags(f *flags) error {
	if !tailnetBuilt {
		if f.tailnet {
			return fmt.Errorf("--tailnet: %w", errNoTailnet)
		}
		if f.exitNode != "" {
			return fmt.Errorf("--exit-node: %w", errNoTailnet)
		}
	}
	if f.pairing {
		for _, name := range pairingExcludes {
			if f.set[name] {
				return fmt.Errorf("--pairing serves only the WebRTC entry, with the pairing template: leave out --%s", name)
			}
		}
		if f.rtcAddr == "" {
			f.rtcAddr = pairingRTC
		}
	}
	if f.exitNode != "" && !f.tailnet {
		return errors.New("--exit-node needs --tailnet: the exit node is used through the proxy's own tailnet node")
	}
	if (f.tlsCert == "") != (f.tlsKey == "") {
		return errors.New("--tls-cert and --tls-key go together")
	}
	if f.tlsCert != "" && f.acmeDomains != "" {
		return errors.New("use either --tls-cert or --acme, not both")
	}
	if f.tlsListen == "" && !f.tailnet && (f.tlsCert != "" || f.acmeDomains != "") {
		return errors.New("--tls-listen is empty: --tls-cert and --acme need an address")
	}
	link := f.link
	if link == "" {
		link = string(rtc.PageSettings)
		if f.pairing {
			link = string(rtc.PagePair)
		}
	}
	page, err := rtc.ParsePage(link)
	if err != nil {
		return fmt.Errorf("--link %w", err)
	}
	f.linkPage = page
	if f.site == "" {
		f.site = defaultSite()
	}
	return nil
}

func main() {
	log.SetFlags(log.LstdFlags)
	args := os.Args[1:]
	if len(args) == 0 {
		// Double-clicked (Windows), or started bare: pairing mode, in a
		// window that stays open on an error.
		args = []string{"--pairing"}
		waitOnError = true
	}
	f, err := parseArgs(args, flag.ExitOnError)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		newFlagSet(&flags{}, flag.ExitOnError).Usage()
		exit(2)
	}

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

	if err := checkFlags(f); err != nil {
		fatalf("%v", err)
	}

	cfg, err := loadConfig(f)
	if err != nil {
		fatalf("%v", err)
	}
	if f.check {
		fmt.Print(cfg.Summary())
		return
	}

	lan := f.lan || f.dev
	listen := f.listen
	if f.dev && listen == "" {
		listen = devListen
	}
	if listen == "" && f.tlsCert == "" && f.acmeDomains == "" && !f.tailnet && f.rtcAddr == "" {
		fmt.Fprintln(os.Stderr, "nothing to serve: give --listen, --tls-cert/--tls-key, --acme, --tailnet, --rtc, --dev or --pairing")
		newFlagSet(&flags{}, flag.ExitOnError).Usage()
		exit(2)
	}
	if len(cfg.AllowedOrigins) == 0 && (listen != "" || f.tlsCert != "" || f.acmeDomains != "" || f.tailnet) {
		log.Printf("warning: no allowed_origins in the config, so the WebSocket endpoint refuses every page")
	}
	if !cfg.HasRules() {
		log.Printf("warning: no allow rules in the config, so every destination is blocked")
	}
	if f.pairing {
		printPairingIntro(os.Stdout)
	}
	var entry *rtcEntry
	if f.rtcAddr != "" {
		if entry, err = newRTCEntry(f); err != nil {
			fatalf("--rtc: %v", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := server.Options{Config: cfg, Dev: f.dev, LAN: lan, TrustProxy: f.trustProxy, Verbose: f.verbose}
	if f.pairing {
		opts.Profile = server.ProfilePairing
	}
	if entry != nil {
		opts.RTC = &server.RTCInfo{Port: entry.port}
		opts.Listeners = append(opts.Listeners, "webrtc udp "+entry.describe())
	}
	var node *tailnetNode
	var peers []server.ViaSource
	if f.tailnet {
		node, err = newTailnetNode(f)
		if err != nil {
			fatalf("%v", err)
		}
		opts.DialTailnet = node.dial
		opts.TailnetRoutes = node.subnetRoutes
		if f.exitNode != "" {
			opts.ExitNode = node.exitNode
		}
		opts.Tailnet = node.info
		peers = append(peers, server.ViaSource{Via: "tailnet", Source: node})
	}
	// Browse the LAN. Without allow.tailnet rules no address found could be
	// listed, so don't.
	if lan && len(cfg.Tailnet) > 0 {
		peers = append(peers, server.ViaSource{Via: "lan", Source: lanPeers{mdns.NewBrowser()}})
	}
	switch len(peers) {
	case 1:
		opts.Peers = peers[0].Source
	case 2:
		opts.Peers = server.MergePeers(peers...)
	}
	if !f.pairing {
		logRouting(f, lan)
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
	if !f.pairing || f.verbose {
		log.Printf("wispproxy %s\n%s", server.Version, indent(cfg.Summary()))
	}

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
		ln = server.WrapListener(ln, log.Printf) // iSH: no accept4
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
	if entry != nil {
		entry.start(ctx, srv)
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
			if entry != nil {
				entry.addTailnet(node)
			}
		}()
	}

	exitCode := 0
	select {
	case <-ctx.Done():
		log.Printf("shutting down")
	case err := <-errc:
		log.Printf("error: %v", err)
		exitCode = 1
	}
	stop()
	if entry != nil {
		entry.close()
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	mu.Lock()
	for _, hs := range servers {
		_ = hs.Shutdown(shutdown)
	}
	mu.Unlock()
	cancel()
	if node != nil {
		node.close()
	}
	exit(exitCode)
}

// logRouting says where destinations go and which interfaces --lan uses.
func logRouting(f *flags, lan bool) {
	exit := "this host (local exit)"
	if f.exitNode != "" {
		exit = "Tailscale exit node " + f.exitNode
	}
	if f.tailnet {
		log.Printf("routing: tailnet addresses and other nodes' subnet routes through the tailnet node; everything else out of %s", exit)
	} else {
		log.Printf("routing: everything from this host")
	}
	if !lan {
		return
	}
	ifaces, err := netif.LAN()
	switch {
	case err != nil:
		log.Printf("warning: --lan: listing network interfaces: %v", err)
	case len(ifaces) == 0:
		log.Printf("warning: --lan, but this host has no LAN interface (up, multicast, not a tunnel, with a private IPv4 address) yet: PEERS finds nothing until one comes up")
	default:
		names := make([]string, len(ifaces))
		for i, iface := range ifaces {
			names[i] = iface.String()
		}
		log.Printf("LAN: PEERS browses mDNS on %s", strings.Join(names, ", "))
	}
}

// loadConfig reads --config and applies the --dev preset, or makes
// --pairing's config: the pairing template alone.
func loadConfig(f *flags) (*config.Config, error) {
	if f.pairing {
		return pairingConfig()
	}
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
	return tls.NewListener(server.WrapListener(ln, log.Printf), tc), nil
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
	exit(1)
}

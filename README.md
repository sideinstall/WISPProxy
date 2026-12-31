# wispproxy

A [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) proxy for web pages.
Browsers can't open TCP connections, so a page speaks Wisp to this proxy: TCP
streams multiplexed over one WebSocket. The proxy opens the real connections.

Run it on any network the iPhone (or any browser) can reach that has internet
access: a Linux box or VM at home, a VPS, or as its own node on a tailnet.
Pages can also listen for connections and send UDP (multicast too) through it
with the [socket extension](#socket-extension), which is how Sideinstall Web
pairs an iPhone when the proxy is on the iPhone's Wi-Fi, and reach it on the
LAN without a certificate over the [WebRTC entry](#webrtc-entry---rtc).
Started with no arguments (double-clicked), it is a
[Sideinstall Web relay](#sideinstall-web-relay---out---in---ice): a small download on a computer on the
iPhone's Wi-Fi that a page pairs and installs through. Three settings say
what it does for the page (`--out`), whom it serves (`--in`, for example
only the iPhone it runs on, in iSH) and whether its link keeps working
(`--ice`).

A config file decides which pages may connect and which destinations they may
reach. **Nothing is allowed by default.** The built-in `sideinstall` template
carries the rules [Sideinstall Web](https://github.com/sideinstall/SideInstall)
needs.

- [Tailnet, LAN and exit: three switches](#tailnet-lan-and-exit-three-switches)
- [Which setup gives a certificate Safari trusts](#which-setup-gives-a-certificate-safari-trusts)
- [Install](#install): [release builds](#release-builds), [the installer](#the-installer), [from source](#from-source)
- [Config file](#config-file)
- [Deploy](#deploy): [VPS](#on-a-vps), [behind a reverse proxy](#behind-a-reverse-proxy), [on the iPhone's LAN](#on-the-iphones-lan---lan), [tailnet](#on-a-tailnet), [systemd](#systemd)
- [Local development (`--dev`)](#local-development---dev)
- [Socket extension](#socket-extension)
- [WebRTC entry (`--rtc`)](#webrtc-entry---rtc)
- [Sideinstall Web relay (`--out`, `--in`, `--ice`)](#sideinstall-web-relay---out---in---ice)
- [Relay information: PEERS and STATUS](#relay-information-peers-and-status)
- [HTTP endpoints](#http-endpoints)
- [Protocol details](#protocol-details)
- [Security notes](#security-notes)
- [Swift relay](#swift-relay)
- [Development](#development)

## Tailnet, LAN and exit: three switches

Where the proxy reaches devices is set by three independent switches. None of
them changes the allow rules: every destination still needs one.

| Switch | What it does |
|---|---|
| `--tailnet` | The proxy joins your tailnet as a node of its own. It serves `wss://<hostname>.<tailnet>.ts.net/wisp/` with Tailscale's certificate, lists tailnet peers in [PEERS](#relay-information-peers-and-status), and dials what the tailnet owns through that node: tailnet addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and the subnet routes other nodes advertise (the node accepts them). |
| `--lan` | This host's own LAN is used: PEERS lists Apple devices found on it with mDNS. It changes no dialing, and serves nothing by itself: pages reach the proxy through `--listen`, `--tls-cert`, `--acme`, `--tailnet` or `--rtc`. `--dev` turns it on. |
| exit | Where everything the tailnet doesn't own leaves from: other addresses (an iPhone on a LAN) and the internet hosts of `allow.internet`. By default this host itself (the local exit). `--exit-node <name or Tailscale IP>` (needs `--tailnet`) sends it out of a Tailscale exit node instead; while that node is offline or unknown, those connections are refused, never sent from this host. |

Without `--tailnet`, everything is dialed from this host. Host names are
always resolved by the proxy and checked to be public before they are dialed
through the exit.

For [Sideinstall Web](https://github.com/sideinstall/SideInstall), three
setups, a fourth for pairing alone, and a fifth on the iPhone itself. Pairing
works in each of them when the proxy's host is on the iPhone's Wi-Fi (same
L2 network), or is the iPhone: the page
announces itself over mDNS and takes the iPhone's connection through the
[socket extension](#socket-extension), with the `sideinstall` (or `pairing`)
template's rules.

| Setup | Flags | Safari connects to | Installing |
|---|---|---|---|
| Tailnet only | `--tailnet` | `wss://<hostname>.<tailnet>.ts.net/wisp/` (Tailscale's certificate), through the Tailscale app on the iPhone | Works: the proxy reaches the iPhone over the tailnet |
| LAN only | `--lan` and `--rtc :8791` (or a listener with a certificate Safari trusts: `--tls-cert/--tls-key`, `--acme`, or `--listen` behind a TLS reverse proxy) | The [WebRTC entry](#webrtc-entry---rtc), with the link the proxy prints | Works if the proxy reaches the iPhone directly (no NAT between them) |
| Both | `--tailnet --lan` | `wss://<hostname>.<tailnet>.ts.net/wisp/`, through the Tailscale app | Works over the tailnet |
| Helping | No arguments (double-click it), or the [installer](#the-installer), on any computer on the iPhone's Wi-Fi | Its [WebRTC entry](#sideinstall-web-relay---out---in---ice), from the QR code it prints, as the page's connection | Works: the proxy dials the iPhone at its Wi-Fi address |
| Pairing only | `--out pair` on any computer on the iPhone's Wi-Fi | Its [WebRTC entry](#sideinstall-web-relay---out---in---ice), for pairing only, beside the page's own connection (any setup above, or another relay) | Not through it: it connects nowhere |
| On the device | `--in self` in iSH on the iPhone itself (the installer runs it there), with LocalDevVPN, or with the WireGuard app and [`--wg-key`](#wireguard-loop---wg-key) | Its [WebRTC entry](#sideinstall-web-relay---out---in---ice), with the link it prints (it keeps working), as the page's connection | Works: the proxy dials the iPhone at `10.7.0.1`, which LocalDevVPN loops back to it |

The two with `--tailnet` can add `--exit-node` to send what the tailnet
doesn't own (Apple's and the anisette servers' hosts, LAN addresses) out of a
Tailscale exit node instead of from the proxy's host.

## Which setup gives a certificate Safari trusts

A page served over https (for example `https://sideinstall.github.io`) can
only open `wss://` WebSockets. Safari blocks `ws://` from https pages, and
refuses certificates it doesn't trust, without asking. So pick a listener
whose certificate Safari already trusts:

| Setup | Flags | Certificate | Usable from an https page |
|---|---|---|---|
| VPS with a domain name | `--acme wisp.example.com` | Let's Encrypt, fetched and renewed by wispproxy. Needs the name's DNS pointing at the host and port 443 reachable from the internet | Yes |
| Behind a TLS reverse proxy | `--listen 127.0.0.1:8790 --trust-proxy` | Whatever Caddy, nginx or Cloudflare Tunnel serves (usually Let's Encrypt) | Yes |
| Tailnet node | `--tailnet --hostname wisp` | Tailscale's Let's Encrypt certificate for `wisp.<tailnet>.ts.net`. The tailnet needs MagicDNS and HTTPS Certificates turned on, and the iPhone needs Tailscale connected | Yes |
| Your own certificate | `--tls-cert fullchain.pem --tls-key privkey.pem` | From a public CA (for example certbot with a DNS-01 challenge, which also works for a name that points at a LAN address): trusted. Self-signed: only after you install it on the iPhone and turn it on under Settings › General › About › Certificate Trust Settings | Yes, if the certificate is trusted |
| WebRTC entry | `--rtc :8791` | None: the [link](#webrtc-entry---rtc) the proxy prints carries its certificate's fingerprint | Yes, from the proxy's LAN (or tailnet), over a WebRTC data channel instead of a WebSocket |
| Plain HTTP | `--listen 0.0.0.0:8790` | None (`ws://`) | No: only from http pages, such as a dev server on `http://localhost:5173` |

Listeners can be combined, for example `--listen 127.0.0.1:8790 --tailnet`.
`--lan` and `--exit-node` add no listener.

## Install

### Release builds

Each [release](https://github.com/sideinstall/WISPProxy/releases/latest)
has static builds (no install, no dependencies) and their `SHA256SUMS`:

| Asset | For |
|---|---|
| `wispproxy-linux-x86_64`, `wispproxy-linux-aarch64` | Linux (also WSL1, or a Raspberry Pi with a 64-bit system), statically linked |
| `wispproxy-macos` | macOS, universal (Apple silicon and Intel) |
| `wispproxy-windows-x86_64.exe` | Windows 10 and 11 (ARM ones run it emulated) |
| `wispproxy-lite-*` | The same four without the tailnet (built with `-tags no_tailnet`): about 10 MB instead of 24 MB. Everything but `--tailnet` and `--exit-node`, which say "not in this build". Made for the [Sideinstall Web relay](#sideinstall-web-relay---out---in---ice). `wispproxy-lite-windows-x86_64-pair.exe` is the same Windows program under a name that, double-clicked, pairs only: started with no arguments, wispproxy takes `-pair` (`--out pair`) and `-self` (`--in self`) in its file name as its settings |
| `wispproxy-lite-linux-i386` | Lite only: 32-bit x86 Linux, for [iSH](https://ish.app) on the iPhone itself |

The builds are unsigned. On Windows, SmartScreen may say "Windows protected
your PC": More info, then Run anyway. A macOS build downloaded with a browser
is quarantined: `xattr -d com.apple.quarantine wispproxy-macos` (one fetched
with `curl` isn't).

### The installer

[`install.sh`](install.sh) downloads the lite build for this machine (Linux
x86_64, aarch64 or i386, macOS) from the latest release, checks it against
the release's `SHA256SUMS`, and runs it as a [Sideinstall Web
relay](#sideinstall-web-relay---out---in---ice) with the defaults: it helps an iPhone on this machine's
Wi-Fi. Options after `sh -s --` go to wispproxy, except `--keepalive`.
Without `--in self` nothing is installed (the build goes to `$TMPDIR`).

```sh
curl -fsSL https://raw.githubusercontent.com/sideinstall/WISPProxy/main/install.sh | sh
curl -fsSL https://raw.githubusercontent.com/sideinstall/WISPProxy/main/install.sh | sh -s -- --out pair
wget -qO- https://raw.githubusercontent.com/sideinstall/WISPProxy/main/install.sh | sh -s -- --in self --keepalive ish   # in iSH on the iPhone itself, without curl
```

It picks the build by the machine's architecture (`i386` to `i686` Linux,
such as [iSH](https://ish.app) on an iPhone, gets `wispproxy-lite-linux-i386`)
and passes its options on; it ties no mode to a platform. With `--in self`
(the device it runs on alone: the page in Safari on it pairs and installs
onto it through LocalDevVPN, and the link keeps working) it keeps the
build in `~/.local/bin`, asks once whether to start the relay whenever the
shell opens (a marked block in `~/.profile` with the same options, logging
to `~/.wispproxy.log`; delete it to stop that), and reminds you to connect
LocalDevVPN before installing apps.

`--keepalive <method>` is the installer's own option: how the App it runs
in keeps running while Safari is in front, which each iOS App does its own
way, so it is chosen rather than guessed. `ish` reads iSH's `/dev/location`
in the background, and stops that when the relay ends (set iSH's Location
access to Always, and allow Local Network when iOS asks); it goes into the
`~/.profile` block too. `none`, the default, does nothing: on an iPad,
the App and Safari side by side in multiple windows both stay in front. Others (a-Shell,
Minis, …) may come later. iSH lacks a few things wispproxy otherwise uses: it can't
list interfaces (INTERFACES is empty, and `--rtc` binds `0.0.0.0`), it has
no `accept4` (the linux/386 build then accepts TCP connections with plain
`accept`), and multicast doesn't leave it (the page sends its mDNS
announcement to the iPhone by unicast).

A site that publishes Sideinstall Web serves a copy as `relay.sh` with its
own address in the `# published-site` line (SideInstall's
`scripts/publish-site.sh` fills it in), so the QR code opens that site;
`$SIW_SITE` overrides it. On Windows, download
`wispproxy-lite-windows-x86_64.exe` and double-click it, or
`wispproxy-lite-windows-x86_64-pair.exe` (the same program) for pairing
only.

### From source

Go 1.27.4 or newer (with the default `GOTOOLCHAIN=auto`, an older Go
downloads the right toolchain itself).

```sh
go install github.com/sideinstall/WISPProxy/cmd/wispproxy@latest
# or, from a checkout:
go build -o wispproxy ./cmd/wispproxy
```

Cross-compile for a Raspberry Pi or a VPS with
`GOOS=linux GOARCH=arm64 go build -o wispproxy ./cmd/wispproxy`.
[`scripts/build.sh`](scripts/build.sh) builds the release assets into
`dist/` (the macOS one only on a Mac, for `lipo`).

Build tags leave parts out:

| Tag | Leaves out |
|---|---|
| `no_tailnet` | tsnet: `--tailnet` and `--exit-node` fail with "not in this build". The lite builds |
| `no_sideinstall_template` | The `sideinstall` template. A config that names it then fails to load ("template `sideinstall` isn't built into this relay") instead of quietly allowing nothing |
| `no_pairing_template` | The `pairing` template, and so `--out pair` |

```
wispproxy --help                         # all flags
wispproxy --templates                    # built-in templates
wispproxy --show-template sideinstall    # a template's rules, to copy and edit
wispproxy --config wispproxy.toml --check  # what a config allows
```

## Config file

TOML, in the same format as the Rust relay's `relay-config` crate. Unknown
keys, misspelled keys (keys are case-sensitive) and malformed values stop the
proxy; nothing is silently ignored. Start from
[`wispproxy.example.toml`](wispproxy.example.toml).

```toml
templates = ["sideinstall"]          # built-in rules; they only add up

[access]
allowed_origins = ["https://sideinstall.github.io"]   # pages allowed to connect

[limits]                             # all optional; these are the defaults
max_streams = 256                    # open streams per WebSocket (0: no limit)
max_new_streams_per_second = 500     # per WebSocket (0: no limit)
connect_timeout_ms = 2000            # (0: the system's own timeout)
max_listeners = 8                    # socket extension, per WebSocket (0: no limit)
max_udp_sockets = 8                  # socket extension, per WebSocket (0: no limit)

[[allow.tailnet]]                    # destinations by address
cidr = "192.168.1.0/24"              # an address or CIDR, IPv4 or IPv6
ports = ["49152-65535"]              # "443" or "49152-65535"

[[allow.internet]]                   # destinations by host name
hosts = ["anisette.example.net", "*.example.org", "p*-buy.itunes.apple.com"]
ports = ["443"]

[[allow.listen]]                     # socket extension: listeners and UDP sockets on this host
protocols = ["tcp", "udp"]           # optional; default both
address = "0.0.0.0/0"                # local addresses that may be bound
ports = ["0", "50890"]               # local ports; "0": the system picks one
from = ["192.168.1.0/24"]            # optional: who may connect or send in (default: local addresses)

[[allow.udp]]                        # socket extension: where datagrams may go, groups to join
cidr = "224.0.0.251/32"
ports = ["5353"]

[[allow.udp]]
cidr = "local"                       # the local addresses (as allow.listen's default `from`)
ports = ["5353"]
```

- **Origins** are `scheme://host[:port]`, compared with the WebSocket's
  `Origin` header (case and a default port don't matter).
- **`allow.tailnet`** rules match destinations given as IP addresses. With
  `--tailnet`, the ones the tailnet owns (tailnet addresses, other nodes'
  subnet routes) are dialed through the proxy's own tailnet node and the rest
  through the [exit](#tailnet-lan-and-exit-three-switches). Without it they
  are dialed directly, so they cover whatever the host can reach: its LAN, or
  the tailnet through the host's own Tailscale.
- **`allow.internet`** rules match host names only, never IP addresses.
  `*.example.org` matches any name under example.org but not example.org
  itself. A `*` inside the leftmost label (`p*-buy.itunes.apple.com`) never
  crosses a dot. Names are resolved by the proxy, and only public addresses are
  dialed: a name that resolves to loopback, a private network, link-local,
  carrier-grade NAT or the tailnet is refused, which stops DNS rebinding.
- A destination no rule covers is refused with "blocked".
- **`allow.listen`** and **`allow.udp`** rules are the firewall of the
  [socket extension](#socket-extension): what pages may listen on or bind,
  who may connect or send in, and where their datagrams may go. An
  `allow.udp` `cidr` of `"local"` means the local addresses: private,
  link-local, carrier-grade NAT and tailnet, and loopback.
- **Templates** hold only `description` and allow rules; they can't add
  origins or change limits.
- Wisp's own UDP streams (connected, type `0x02`) are always refused; pages
  send UDP through the socket extension's UDP sockets instead.

## Deploy

Make the config first, then pick a listener. Check the result from the page,
or with `curl https://<name>/api/status`.

### On a VPS

Point a DNS name at the VPS, open port 443, and let wispproxy get a Let's
Encrypt certificate (TLS-ALPN-01 on port 443; HTTP-01 too if you also give
`--listen :80`):

```sh
wispproxy --config /etc/wispproxy/wispproxy.toml \
  --acme wisp.example.com --acme-email you@example.com \
  --acme-cache /var/lib/wispproxy/acme
```

`--acme` accepts Let's Encrypt's subscriber agreement for you. The page then
uses `wss://wisp.example.com/wisp/`.

To reach an iPhone from a VPS, put the VPS on your tailnet (Tailscale on the
host, `allow.tailnet` rules for `100.64.0.0/10`, which the `sideinstall`
template already has), or use `--tailnet`.

### Behind a reverse proxy

Let Caddy, nginx or a Cloudflare Tunnel terminate TLS and forward to a local
plain listener. `--trust-proxy` takes the client address for the logs from
`X-Forwarded-For` (the last entry, the one your proxy adds) and the scheme
from `X-Forwarded-Proto`; only set it when a proxy you run is in front.

```sh
wispproxy --config /etc/wispproxy/wispproxy.toml --listen 127.0.0.1:8790 --trust-proxy
```

Caddy (gets its own certificate):

```
wisp.example.com {
	reverse_proxy /wisp/* 127.0.0.1:8790
	reverse_proxy /api/* 127.0.0.1:8790
}
```

nginx:

```nginx
location /wisp/ {
    proxy_pass http://127.0.0.1:8790;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 1h;
}
```

The proxy must keep the `Origin` header (Caddy and nginx do by default) and
use HTTP/1.1 to wispproxy.

### On the iPhone's LAN (`--lan`)

A Linux box, VM (with bridged networking) or Mac on the iPhone's Wi-Fi, with
internet. `--lan` lists the iPhone in PEERS; the `sideinstall`
template's [socket extension](#socket-extension) rules let the page pair
through the proxy. The simplest way in for Safari is the
[WebRTC entry](#webrtc-entry---rtc), which needs no certificate:

```sh
wispproxy --config /etc/wispproxy/wispproxy.toml --lan \
  --rtc :8791 --rtc-state /var/lib/wispproxy/rtc.json
```

Open the link it prints (or scan its QR code) on the iPhone. Or give Safari a
listener with a certificate it trusts:

- `--tls-cert` with a certificate for a name you own, from certbot's DNS-01
  challenge (no inbound port needed), with the name pointing at the box's
  LAN address:

  ```sh
  wispproxy --config /etc/wispproxy/wispproxy.toml --lan \
    --tls-cert /etc/letsencrypt/live/wisp.example.com/fullchain.pem \
    --tls-key /etc/letsencrypt/live/wisp.example.com/privkey.pem
  ```

- `--acme`, if the name points at the box and port 443 is reachable from the
  internet.
- A Cloudflare Tunnel (or another TLS reverse proxy) to
  `--listen 127.0.0.1:8790` (the proxy is then reachable from the internet;
  keep the allow rules tight).
- Or skip the certificate: add `--tailnet` and let Safari come in over
  Tailscale ([both](#tailnet-and-lan-together)).

Add your LAN to the config to reach an iPhone on it directly (installing
needs that; pairing doesn't: the iPhone connects to the proxy):

```toml
[[allow.tailnet]]
cidr = "192.168.1.0/24"
ports = ["49152-65535"]
```

Installing works when the proxy reaches the iPhone without NAT in between;
pairing only when the proxy is on the iPhone's own Wi-Fi, where the page's
mDNS announcements reach the iPhone. For pairing alone, beside a proxy
somewhere else, [`--out pair`](#sideinstall-web-relay---out---in---ice) is enough.

### On a tailnet

wispproxy joins your tailnet as a node of its own (with
[tsnet](https://pkg.go.dev/tailscale.com/tsnet); no Tailscale install needed on
the host) and serves `wss://<hostname>.<tailnet>.ts.net/wisp/` with Tailscale's
certificate.

1. In the Tailscale admin console, turn on MagicDNS and HTTPS Certificates.
2. Start it. On the first start, either set `TS_AUTHKEY` to an auth key or
   open the login URL it prints:

   ```sh
   TS_AUTHKEY=tskey-auth-... wispproxy --config wispproxy.toml \
     --tailnet --hostname wisp --state-dir /var/lib/wispproxy/tsnet
   ```

3. The page uses `wss://wisp.<tailnet>.ts.net/wisp/`. The first connection
   waits a few seconds while the certificate is issued.

Tailnet addresses, and the subnet routes other nodes advertise, are dialed
through this node, so the proxy reaches tailnet devices even when the host
itself isn't on the tailnet. Everything else (other addresses, internet hosts)
leaves from the host, unless `--exit-node` names a Tailscale exit node for it:

```sh
wispproxy --config wispproxy.toml --tailnet --hostname wisp --exit-node home-router
```

The exit node must offer to be one (`tailscale set --advertise-exit-node`,
approved in the admin console). While it is offline or unknown, those
connections fail as unreachable and the log says why; they never fall back to
the host. STATUS (and `/api/status`) report it under `exit`.

The node name appears in public Certificate Transparency logs; don't use a
name that identifies you. The state directory holds the node's keys and
certificate; keep it.

Options: `--ephemeral` registers an ephemeral node; `--control-url` uses
another coordination server such as Headscale. Headscale doesn't issue ts.net
certificates, so add `--tls-cert/--tls-key` with a certificate for a name
that points at the node's tailnet address; the tailnet listener then uses it
(add `--tls-listen=` to skip the extra listener on the host's own network).
tsnet uploads its logs to Tailscale; set `TS_NO_LOGS_NO_SUPPORT=true` to turn
that off.

#### Tailnet and LAN together

On a box on the iPhone's Wi-Fi, `--tailnet --lan` gives both: Safari comes in
over Tailscale (no certificate of your own), the proxy installs over the
tailnet, and the page pairs over the LAN through it.

```sh
TS_AUTHKEY=tskey-auth-... wispproxy --config wispproxy.toml \
  --tailnet --hostname wisp --lan --state-dir /var/lib/wispproxy/tsnet
```

PEERS then lists tailnet peers and the LAN's Apple devices together.

### systemd

[`deploy/wispproxy.service`](deploy/wispproxy.service) runs wispproxy as a
dynamic user with its state in `/var/lib/wispproxy`, allowed to bind port 443:

```sh
sudo install -m 755 wispproxy /usr/local/bin/
sudo install -D -m 644 wispproxy.example.toml /etc/wispproxy/wispproxy.toml
sudo cp deploy/wispproxy.service /etc/systemd/system/
sudoedit /etc/systemd/system/wispproxy.service   # pick an ExecStart
sudo systemctl daemon-reload
sudo systemctl enable --now wispproxy
journalctl -u wispproxy -f
```

Put `TS_AUTHKEY=...` (first `--tailnet` start) in `/etc/wispproxy/env`.
Always pass `--state-dir`, `--acme-cache` and `--rtc-state` under
`/var/lib/wispproxy`: a dynamic user has no home directory for the defaults.
The WebRTC link and its QR code are in the journal.

## Local development (`--dev`)

For working on a web app on this machine, for example Sideinstall Web's Vite
dev server:

```sh
wispproxy --dev
```

`--dev` turns on `--lan`, listens on `0.0.0.0:8790` (unless `--listen` is
given) and allows:

- the `sideinstall` template, with its [socket extension](#socket-extension)
  rules, so the page can pair through the proxy without a separate helper;
- this host's private IPv4 subnets on ports 49152-65535 (an iPhone or a
  pairing helper on the same LAN);
- pages from `http://localhost:5173`, `http://127.0.0.1:5173`,
  `http://[::1]:5173` and `http://<each of this host's private IPv4
  addresses>:5173`.

The page uses `ws://localhost:8790/wisp/`, or `ws://<this host's LAN IP>:8790/wisp/`
when opened from another device (Safari on an iPhone at
`http://<this host's LAN IP>:5173`). `--dev -v --check` prints the preset.
With `--config`, the preset is added to that file's rules and the file keeps
its limits.

To choose the rules yourself, use [`dev.example.toml`](dev.example.toml):

```sh
wispproxy --config dev.example.toml --listen 0.0.0.0:8790
```

## Socket extension

Wisp gives a page outgoing TCP streams. The socket extension, a Wisp v2
extension (`0xF0`, version 1), adds what a socket API has beyond that: TCP
listeners whose connections become streams, unconnected UDP sockets that send
to any address (multicast too), and the host's interface list. The proxy runs
no protocol of its own on top: the config's `allow.listen` and `allow.udp`
rules decide what a page may do. [`docs/sockets.md`](docs/sockets.md) is the
full contract.

- **Negotiation.** The server's INFO lists `0xF0` with the version, `1`; a
  client that lists it too may use the rest. Without it the new stream types
  are refused as invalid (`0x41`).
- **TCP listener** (CONNECT stream type `0xF1`, with the local address and
  port to bind; `""` is every address, port 0 lets the system pick). The
  proxy answers BOUND (`0xF1`) with the port and the addresses it can be
  reached on. Each connection the rule's `from` lets in becomes a stream
  with an ID the proxy picks (top bit set), announced with ACCEPT (`0xF2`)
  on the listener's stream; it then works like any TCP stream. CLOSE on the
  listener stops listening; accepted streams stay open.
- **UDP socket** (stream type `0xF2`). BOUND, then a CONTINUE. Each DATA is
  one datagram with its own address and port: the destination from the
  page, the source from the proxy. SOCKOPT (`0xF3`) picks the multicast
  interface (a name, an IPv4 address, or `*`: each multicast datagram goes
  out of every LAN interface), the TTL and multicast loopback, and joins
  groups.
- **INTERFACES** (`0xF4`): the host's interfaces as JSON, each marked `lan`
  or not by the rule PEERS' mDNS browse uses (up, multicast, not loopback,
  point-to-point, a tunnel or a virtual bridge, with a private IPv4
  address). `"arrived": true` marks the one holding the local address the
  session came in on: the address the page's WebRTC checks went to, or the
  WebSocket's local address. None for a session through the tailnet node or
  a reverse proxy on loopback. A page that announces itself for pairing uses
  that interface, or every `lan` one when none is marked. A host that
  can't list its interfaces (iSH) answers `[]`, and logs that once.
- **Rules.** `allow.listen` rules say which local addresses (`address`, a
  CIDR) and ports (`"0"`: the system picks) a page may bind, for which
  `protocols` (`tcp`, `udp`; default both), and `from` where connections and
  datagrams may come (default: local addresses, that is private, link-local,
  carrier-grade NAT and tailnet, and loopback). Binding a family's
  unspecified address needs a rule for its whole space, `0.0.0.0/0` or
  `::/0`. `allow.udp` rules say where datagrams may go, by address (no host
  names; `cidr = "local"` is the same local set), and which multicast
  groups a socket may join.
- **Refusals.** A bind no rule allows is closed as blocked (`0x48`), a
  datagram to a destination no rule allows closes its socket the same way,
  and connections and datagrams from outside `from` are dropped. Each is
  logged with the client and the reason.
- **Limits.** `max_listeners` and `max_udp_sockets` per session (default 8
  each), counted with `max_streams`. Everything a session opened closes
  with it.

For Sideinstall Web's pairing, the `sideinstall` template (and the
`pairing` template, which has nothing else) allows a TCP listener on port
50890 or one the system picks (IPv4 and IPv6) and an IPv4 UDP socket on a
port the system picks that may send to the mDNS group (`224.0.0.251`, port
5353), or to port 5353 of a local address (`cidr = "local"`: the
announcement sent straight to the iPhone's own Wi-Fi address, for a proxy
that can't send multicast, such as one in iSH on the iPhone itself), all
from local addresses only.
iOS's Settings › Privacy & Security › Developer Mode › "Pair with …" lists
the hosts announced over mDNS on the iPhone's network and connects to the
one picked: the page announces itself through the proxy and takes that
connection. The pairing itself (keys, the code) runs in the page.

## WebRTC entry (`--rtc`)

A page served over https can open `wss://` only to a host whose certificate
it trusts, which a proxy on a LAN rarely has. WebRTC needs none: the
proxy's certificate fingerprint travels in a link.

```sh
wispproxy --config wispproxy.toml --lan --rtc :8791
```

`--rtc <addr>` takes Wisp sessions over WebRTC data channels on that UDP
address, and prints a link and its QR code at startup:

```
https://sideinstall.github.io/#/settings?relay=192.0.2.10:8791&rtc=<ufrag>.<password>.<fingerprint>
```

- **One socket per address.** With no address in `--rtc` (`:8791`, or an
  unspecified one such as `0.0.0.0:8791`), the proxy binds a UDP socket on
  each address of this host's up interfaces (link-local IPv6 ones with their
  zone, loopback included), all on that port, and looks again every 30
  seconds: a new address gets a socket, a gone one loses it, and the link is
  printed again when its addresses change. So the proxy answers a page from
  the address the page used, and the session knows which one that was
  (INTERFACES' [`arrived`](#socket-extension)). `--rtc 192.0.2.10:8791`
  binds that address alone.
- **A host that can't list its addresses** (iSH has no netlink), or finds
  none: one socket on `0.0.0.0:<port>`, and `[::]:<port>` if that binds;
  the link carries the default route's IPv4 address. It keeps trying to
  list them every 30 seconds, and binds a socket per address once it can.
- `relay` lists the IPv4 addresses of the proxy's LAN interfaces (or the
  address `--rtc` names) with the port. With `--tailnet` the tailnet node
  answers on its IPv4 too, and the link is printed again with that address
  once the node is up.
- `rtc` is the ICE username fragment, the ICE password and the SHA-256
  fingerprint of the proxy's self-signed certificate (base64url). They are
  kept in `--rtc-state` (default `<user config dir>/wispproxy/rtc.json`,
  mode 0600), so a link keeps working across restarts. `--rtc-rotate` makes
  new ones; links printed before stop working.
- `--link settings` (the default) opens the page's settings, which take the
  proxy as the page's connection; `--link pair` opens its pairing page
  (`#/devices?pair&relay=…&rtc=…`), which uses the proxy for pairing only,
  beside its own connection.
- `--site <url>` sets the page the link opens. Without it: `$SIW_SITE`; on
  Windows, the site the exe was downloaded from (the browser writes it in
  the file's Zone.Identifier as ReferrerUrl; a download straight from
  GitHub doesn't count); else `https://sideinstall.github.io/`.
  [`--in`](#sideinstall-web-relay---out---in---ice) limits whose checks are answered (default: local
  addresses), and [`--ice`](#sideinstall-web-relay---out---in---ice) whether the link keeps working.

The page builds the proxy's offer from the link (ICE-lite, the proxy as the
DTLS server), answers it, and opens a pre-negotiated data channel (id 0).
The proxy needn't see that answer, as with the
[pairing helper](https://github.com/sideinstall/PairingHelper) (unless its
host lets nothing in, below): it answers the STUN checks signed with its
password, runs DTLS and SCTP ([pion](https://github.com/pion)), and then
the same Wisp v2 session a WebSocket gets, with the same rules, limits and
logs; there is no `Origin` to check. Several pages can be connected at
once. STATUS reports `"rtc":{"port":8791}`, never the link's secrets.

**When the proxy's host lets nothing in.** A host firewall that drops
incoming UDP (Windows Defender Firewall after its prompt was declined, say)
keeps the page's checks out. After a few seconds without a connection the
page shows its answer, one line starting with `siw-answer:` (and a QR
code). Paste the line into the proxy's window and press Enter: the proxy
resolves the page's candidates (browsers show `<uuid>.local` mDNS names,
looked up with a one-shot query on its LAN interfaces), sends each one five
signed STUN checks from its sockets, which lets the page's own checks in
as replies, and for two minutes requires the page's DTLS certificate to
match the answer's fingerprint. Answers are read from standard input when
it is a terminal or a pipe (a service's `/dev/null` is left alone); the log
lists the addresses knocked on, never the page's password. See
[docs/sockets.md](docs/sockets.md), "Answer".

**The link is a credential.** Anyone who has it, and reaches the port from
an address `--in` lets in, can use the proxy within its rules. Share it
only with your own devices, and rotate it if it leaks.

## Sideinstall Web relay (`--out`, `--in`, `--ice`)

A proxy for Sideinstall Web that serves only the
[WebRTC entry](#webrtc-entry---rtc), on UDP 50891 unless `--rtc` says
otherwise: none of `--listen`, `--tls-cert`, `--acme`, `--tailnet` or
`--dev`. It is what wispproxy runs with no arguments at all (double-clicked
on Windows, where it then waits for Enter on an error before its window
closes), and what the [installer](#the-installer) runs. It replaces the old
[pairing helper](https://github.com/sideinstall/PairingHelper), on the
[socket extension](#socket-extension) instead of a protocol of its own.
Three settings, each with a default (*):

| Setting | Values |
|---|---|
| `--out`: what it does for the page | `pair`: a TCP listener and mDNS to pair an iPhone; it connects nowhere (the built-in `pairing` template). *`sign`: pairing, and installing: the `sideinstall` template plus `allow.tailnet` rules added in code (the template stays as it is, for VPS relays) for `10.7.0.1/32`, `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`, ports `49152-62077` and `62079-65535`, dialed directly. `full`, or `--allow-all`: anything, anywhere, this network's hosts included, for when a host the page needs is refused, or for debugging (it says so when it starts). `--config FILE` instead: your own rules (`custom`) |
| `--in`: whom it serves | `self`: this host itself: loopback, its own addresses (re-read; in iSH, where they can't be listed, the default route's), and `10.7.0.1`, which LocalDevVPN loops a device's own traffic back from. *`lan`: local addresses (private, link-local, carrier-grade NAT and tailnet, loopback), and the networks this host's own interfaces are on, where it can list them (not in iSH or Termux), so a LAN that hands out public addresses (a campus Wi-Fi) works too; `sign` dials the device's ports there as well. Or comma-separated CIDRs (`custom`), mixed with the two words if needed. It applies to the WebRTC entry's checks and to who may connect to pages' listeners |
| `--ice`: its username, password and certificate | `random`: new on every start, so the last run's link stops working. `fixed`: made once and kept in `--rtc-state` (default: the user config dir's `wispproxy/rtc.json`), so the link keeps working; with no user config dir (no `$HOME`), random with a warning. *`fixed` with `--in self` (no one else can use its link), *`random` otherwise (and `fixed` when `--rtc-state` is given) |

```sh
wispproxy                    # helping an iPhone on this computer's Wi-Fi: --out sign --in lan --ice random
wispproxy --out pair         # pairing only, beside the page's own connection
wispproxy --in self          # in iSH on the iPhone itself, with LocalDevVPN: --out sign --ice fixed
wispproxy --in self --wg-key <key>   # the same, with the WireGuard app in place of LocalDevVPN
wispproxy --allow-all        # helping, with no limit on the hosts the page connects to
```

What it prints and where the link goes follow the settings:

- **Helping** (`--in lan`): steps, a QR code and the link. Scan the QR code
  with the iPhone's camera: the page opens and takes the proxy as its
  connection (`#/settings?relay=…&rtc=…`). Pair through it (in the page,
  Devices › Add an iPhone › Wireless Pair › Direct; then on the iPhone,
  Settings › Privacy & Security › Developer Mode › "Pair with …", and type
  the code the page shows), then install. The proxy reaches the iPhone at
  its Wi-Fi address.
- **Pairing only** (`--out pair`): the link opens the pairing page
  (`#/devices?pair&relay=…&rtc=…`), which uses the proxy for pairing only,
  beside its own connection. Then the same steps on the iPhone.
- **On the device** (`--in self`): no QR code (nothing else could scan it);
  open the link in Safari on the device. Its first address is `10.7.0.1`,
  which LocalDevVPN loops back to the device on every network, then the
  device's Wi-Fi address: the link keeps working across restarts and
  networks. Connect LocalDevVPN before installing: iOS takes the device's
  own pairing and tunnel connections only through a VPN tunnel, and the
  proxy dials the device at `10.7.0.1`. A LAN host could forge a check from
  `10.7.0.1`, but can't finish ICE and DTLS: the answers go into the
  tunnel, back to the device.

In every case the page announces itself over mDNS through the proxy (to
the group, or by unicast to the iPhone) and takes the iPhone's connection on
a TCP listener; the pairing itself (keys, the code) runs in the page. If
the page shows a line starting with `siw-answer:` instead of connecting
(this computer's firewall keeps it out), paste it into the window and press
Enter ([why](#webrtc-entry---rtc)). `--link`, `--site`, `--rtc` and `-v`
still apply; `--out` and `--config` exclude each other, and `--dev` has its
own rules. STATUS reports `"outbound"` and `"inbound"`.

## WireGuard loop (`--wg-key`)

LocalDevVPN loops a device's traffic to `10.7.0.1` back to the device
itself, with source and destination swapped: the device's own services
(lockdownd, its pairing and tunnel listeners) then see a connection from
`10.7.0.1`, not from the device, and the relay reaches them there.
`--wg-key` does the same for the WireGuard app, so LocalDevVPN isn't needed:

```sh
wispproxy --wg-genkey                       # prints a private key and its public key
wispproxy --in self --wg-key <private key>  # answers WireGuard on UDP 127.0.0.1:51820
```

In the WireGuard app, make a tunnel (Create from scratch): any address but
`10.7.0.1` (say `10.7.0.2/32`), and a peer with the public key the proxy
logs, endpoint `127.0.0.1:51820`, allowed IPs `10.7.0.1/32`.

- It is a minimal WireGuard peer (`wgloop/`): it answers handshakes and
  sends every data packet back to where it came from with its IPv4 or IPv6
  source and destination swapped (the checksums are sums over both, so they
  stay right). It never starts a handshake. Left out: cookies (no under-load
  mode), replay windows, handshake timestamp checks and preshared keys.
- `--wg-peer <public key>` answers only that key (the WireGuard app's);
  without it any key is answered, and each peer only ever gets its own
  packets back.
- `--wg-listen <addr>` (default `127.0.0.1:51820`): `:51820` lets a
  WireGuard client on another host use the loop too (its packets go back to
  it over the network).
- `--wg-key` adds the loop to whatever else the proxy serves; it serves
  nothing else by itself.

## IPA storage (`--store`)

`--store <dir>` keeps a folder of IPAs for the page, made if missing, so it
reinstalls an app (other entitlements, a refresh that needs a reinstall)
without the file being picked again, and lists what is in it to install:

```sh
wispproxy --in self --store ~/Sideinstall
```

The page reaches it as WebDAV at `http://storage.sideinstall.invalid/`
through its own Wisp session: the proxy serves that name itself, with no
socket. STATUS says `"storage": true`, and `--rtc`'s settings link ends
with `&store=relay`, which turns it on in the page. Not with `--out pair`.
[`docs/storage.md`](docs/storage.md) is the contract.

## Relay information: PEERS and STATUS

What a page used to ask over HTTP travels in its Wisp session (extension
`0xF1`, version 1), so it works the same over a WebSocket and over WebRTC,
and only for a page that may use the proxy. Both are requests on stream 0
with an empty payload, answered with JSON in the order they came. Without
the extension listed in the client's INFO, they are ignored.
[`docs/sockets.md`](docs/sockets.md) is the contract.

- **PEERS** (`0xF5`): the hosts a page could pick as a device's address, so
  it can offer a list instead of asking for an IP address.

  ```json
  {"source":"tailnet",
   "peers":[{"ip":"100.101.102.103","name":"iphone171","os":"iOS","online":true}]}
  ```

  `source` says where the list comes from:

  | `source` | When | What |
  |---|---|---|
  | `tailnet` | `--tailnet` | The proxy's own node's peers. `name` is the first label of the MagicDNS name, `os` and `online` are what Tailscale reports |
  | `mdns` | `--lan` (including `--dev`) | A one-shot mDNS browse of the LAN for `_remotepairing._tcp` (iOS 17+ devices), `_remotepairing-manual-pairing._tcp` (Apple TV and Vision Pro waiting to be paired) and `_apple-mobdev2._tcp` (Wi-Fi sync). Legacy unicast queries go out of each LAN interface (up, multicast, not a tunnel or virtual, with a private IPv4 address), answers are collected for 1.5 seconds, and the result is reused for 10 seconds. Only private and carrier-grade NAT addresses; `online` is always true |
  | `tailnet+mdns` | `--tailnet --lan` | Both lists in one, asked at the same time. Each peer has `"via":"tailnet"` or `"via":"lan"`. An address both list appears once, as the tailnet's. If one source fails, `error` names it and the other's peers are still listed |
  | `self` | Reserved | A relay that reports only its own address, such as one inside a VPN app. wispproxy doesn't use it |
  | `none` | Neither `--tailnet` nor `--lan`, `--lan` without `allow.tailnet` rules, or `--out pair` | Nothing to list |

  `peers` has IPv4 addresses only, one entry per address, sorted by name.
  Only addresses some `allow.tailnet` rule covers are listed, and never the
  proxy's own. `os` is `iOS`, `tvOS`, `visionOS`, `macOS` and so on, or `""`
  when unknown. If discovery fails, `peers` is empty and `error` says why:

  ```json
  {"source":"mdns","peers":[],"error":"no LAN interface (up, multicast-capable, not a tunnel or virtual, with a private IPv4 address)"}
  ```

- **STATUS** (`0xF6`): what the proxy is and how it is set up, never a
  secret.

  ```json
  {"name":"wispproxy","version":"0.3.0","outbound":"custom","inbound":"lan","mode":"tailnet","dev":false,"lan":true,
   "rtc":{"port":8791},
   "exit":{"kind":"local"},
   "listeners":["webrtc udp :8791 (each address of this host)","tailnet wisp:443 (Tailscale certificate)"],
   "tailnet":{"name":"wisp.example-tailnet.ts.net","ips":["100.101.102.103","fd7a:115c:a1e0::1"]},
   "connections":1,"streams":3,"templates":["sideinstall"],
   "limits":{"max_streams":256,"max_new_streams_per_second":500,"connect_timeout_ms":2000,
             "max_listeners":8,"max_udp_sockets":8},
   "uptime_secs":42,
   "session":{"relay_ip":"192.0.2.10","peer_ip":"192.0.2.23"}}
  ```

  - `outbound` is what the proxy does for the page: `pair`, `sign` or
    `full` ([`--out`](#sideinstall-web-relay---out---in---ice)), `custom` with a config file. `inbound` is
    whom it serves: `self`, `lan` or `custom` ([`--in`](#sideinstall-web-relay---out---in---ice)).
  - `mode` is `tailnet` when the proxy is a tailnet node (`--tailnet`) and
    dials what the tailnet owns through it, `direct` when it dials everything
    from the host.
  - `lan` is `--lan`. `rtc` is the [WebRTC entry](#webrtc-entry---rtc)'s
    UDP port, only with `--rtc`. `connections` counts WebSockets and WebRTC
    channels alike.
  - `exit` is where everything the tailnet doesn't own leaves from:
    `{"kind":"local"}` (this host), or
    `{"kind":"tailscale","node":"home-router","online":true}` with
    `--exit-node`; `online` is false while the exit node can't carry
    connections.
  - `session` is the asking session's own: `relay_ip`, the local address
    it came in on (the WebSocket's, or the one the page's WebRTC checks
    went to; when that is unspecified or loopback, this host's
    default-route IPv4), and `peer_ip`, the client's address as the
    transport sees it (the TCP peer, never `X-Forwarded-For`, or where the
    WebRTC checks come from; loopback as it is). Plain IP addresses; each
    is left out when unknown, and `session` when both are. A page uses
    them to send its mDNS announcement by unicast to its own device and to
    name the proxy in it. `/api/status` has the same for its HTTP
    connection.

## HTTP endpoints

- **`/wisp/`** (also `/wisp`): the Wisp WebSocket. The `Origin` header must be
  in `allowed_origins`, otherwise 403.
- **`GET /api/status`**: STATUS's JSON, for curl; pages use
  [STATUS](#relay-information-peers-and-status). Pages from allowed origins
  still get a CORS header.
- `/api/peers` is gone (404): the list maps out the network behind the
  proxy, so it is only in a session, as PEERS.

## Protocol details

- **Wisp v1.** Wisp v2 is used when the client asks for a WebSocket
  subprotocol (any one), and always over the WebRTC entry: the proxy sends
  INFO (version 2.0, with the stream-open confirmation extension `0x05`, the
  [socket extension](#socket-extension) `0xF0` and the
  [relay information](#relay-information-peers-and-status) extension
  `0xF1`), waits for the client's INFO, then sends the initial CONTINUE. No
  v2 password or key authentication yet.
- **Initial CONTINUE** on stream 0: 128 packets per stream.
- **Connect confirmation.** Once a stream's TCP connection is up, the proxy
  sends a CONTINUE for it (the v2 stream-open confirmation; a harmless extra
  CONTINUE in v1). Clients can wait for it to tell "connected" from
  "refused".
- **Flow control.** Each stream buffers up to 4 times the advertised packets.
  A new CONTINUE (128 minus what's still queued) goes out every 64 packets
  written to the destination. WebSocket messages from clients may be up to
  1 MiB (over WebRTC, 256 KiB); DATA to clients is at most 64 KiB.
- **Close reasons** for a stream that couldn't open:

  | Reason | Meaning |
  |---|---|
  | `0x41` | invalid CONNECT (no host, port 0, unknown stream type, a stream ID with the top bit set), or a malformed socket extension request |
  | `0x42` | unreachable (no such host, no route) |
  | `0x43` | connect timed out (`connect_timeout_ms`) |
  | `0x44` | connection refused |
  | `0x48` | blocked: no allow rule covers it, a host name resolved only to non-public addresses, or a Wisp UDP stream |
  | `0x49` | throttled: `max_streams`, `max_new_streams_per_second`, `max_listeners` or `max_udp_sockets` |

  An open stream closes with `0x02` when the destination closes its side,
  `0x03` on a network error (for a listener or UDP socket, also when the bind
  fails).
- When the client closes a stream, data it sent before the CLOSE is still
  written to the destination (for up to 10 seconds), then the connection is
  closed.
- The proxy pings each WebSocket every 30 seconds and drops it if no pong
  comes back within 20. A WebRTC page that stops checking in (ICE consent)
  for 60 seconds is dropped.

## Security notes

- The `Origin` check stops other web pages from using the proxy through a
  visitor's browser. Programs other than browsers can send any `Origin`, so
  on a proxy reachable from the internet, anyone can use it within the allow
  rules. Keep the rules to what your pages need. (Key-based authentication
  through the Wisp v2 handshake is planned.)
- Host names are matched before resolving, and only public addresses are
  dialed, so an allowed name can't be pointed at your LAN.
- IP addresses are reachable only through `allow.tailnet` rules.
- `allow.listen` and `allow.udp` are the firewall for the
  [socket extension](#socket-extension): a page can listen only where a rule
  says, connections and datagrams come in only from its `from` (local
  addresses unless the rule says otherwise), and datagrams go only where an
  `allow.udp` rule says. A listener is reachable from wherever the host is,
  within `from`: keep `from` narrow, and the ports closed to the internet in
  front of the host.
- The [WebRTC entry](#webrtc-entry---rtc)'s link holds its password: anyone
  with the link, from an address `--in` lets in, can use the proxy within
  its rules, like a page from an allowed origin. `--rtc-rotate` revokes it.
  With `--ice random` (the default but for `--in self`) the link lasts one
  run; `--in self` lets only the device itself in, so its link can last.
  `--out pair`'s rules let a page listen and announce on the LAN, from and
  to local addresses only, and connect nowhere.
- PEERS lists hosts behind the proxy, so it is answered only inside a
  session (a page from an allowed origin, or one with the WebRTC link);
  there is no `/api/peers` any more. STATUS and `/api/status` hold no
  secrets.
- [`install.sh`](install.sh) checks the download against the release's
  `SHA256SUMS`, which guards against a broken or swapped download, not
  against the release itself: both come from this repository's GitHub
  releases over https.
- With `--exit-node`, connections the exit node should carry are refused
  while it is down; they never leave from the host instead.
- Traffic through the proxy is whatever the page sends; for Sideinstall Web it
  is end-to-end encrypted (TLS to Apple, encrypted device pairing).

## Swift and Python relays

`swift/` holds a relay in Swift for an iPad (Swift Playgrounds), written
against the same contract ([`docs/sockets.md`](docs/sockets.md)); see
[`swift/README.md`](swift/README.md). `python/` holds its port to Python
for a-Shell on an iPhone; see [`python/README.md`](python/README.md). Both
run the [WireGuard loop](#wireguard-loop---wg-key) too, so a device needs
only the WireGuard app to install onto itself.

## Development

```sh
go test ./...                                  # config, codec, mDNS parsing, routing, end-to-end server, socket extension, relay information and WebRTC tests
go test -tags no_tailnet ./...                 # the lite build: --tailnet fails, and no tsnet package is linked
go test -tags "no_sideinstall_template no_pairing_template" ./config ./cmd/...   # the builds without the templates
go test -race ./...
sh scripts/build.sh                            # the release assets, into dist/
```

- CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs `go vet`
  and the tests, full and `no_tailnet`, on Linux, macOS and Windows, and
  the Rust crate's tests. A `v*` tag runs
  [`release.yml`](.github/workflows/release.yml): the tag must match
  `wispproxy --version`; it builds with `scripts/build.sh` on a Mac and
  attaches the assets and `SHA256SUMS` to a release.
- `config/` is a port of the Rust crate `relay-config` (`rust/relay-config`,
  for the future Rust relay) and must accept exactly the same files and make
  the same decisions; its tests are ported from there
  (`cargo test --manifest-path rust/relay-config/Cargo.toml`, with
  `--no-default-features` for the build without templates).
- Templates are maintained in `templates/`; `config/templates/` holds the
  copies `go:embed` uses. Run `go generate ./...` after changing one (a test
  fails if the copies differ). A new template also needs a file like
  `config/template_pairing.go` with its own build tag, and a cargo feature
  in `rust/relay-config`.
- `interop/interop.mts` runs Sideinstall Web's TypeScript Wisp client
  (`web/src/worker/wisp-dialer.ts` in sideinstall/SideInstall) against a
  freshly built wispproxy: `node interop/interop.mts` with a SideInstall clone
  next to this one (Node 24; `WISPPROXY_BIN` to use an existing binary,
  `WISP_DIALER` for another path to the client).
- [`docs/sockets.md`](docs/sockets.md) is the contract of the socket
  extension, the relay information extension, the WebRTC entry and pairing
  mode, which clients and relays are written against.
- `docs/spec.zh-TW.md` is the original design (Traditional Chinese).

## Layout

```
cmd/wispproxy/   the command: flags, listeners, ACME, tailnet (tsnet), exit node, WebRTC entry, --dev, the Sideinstall Web relay's --out, --in and --ice
config/          config file, allow rules, built-in templates
server/          WebSocket endpoint, Wisp sessions and streams, socket extension, PEERS and STATUS, dial policy and routing, /api/status
rtc/             WebRTC entry (--rtc): a socket per address, STUN, DTLS, SCTP and data channels, state file, link and QR code
netif/           this host's interfaces and addresses, and the LAN rule
wgloop/          the WireGuard loop (--wg-key)
mdns/            one-shot mDNS browse of the LAN, for PEERS with --lan
wisp/            Wisp packet encoding
templates/       the built-in templates' sources
deploy/          systemd unit
interop/         test against the TypeScript client
rust/            relay-config, the Rust crate config/ is a port of
swift/           the Swift relay (an iPad's)
python/          the Python relay (a-Shell on an iPhone)
scripts/         build.sh: the release assets
install.sh       the installer (relay.sh on the site)
```

## License

MIT, see [LICENSE](LICENSE). Built for [Sideinstall Web](https://github.com/sideinstall/SideInstall), but nothing in it is specific to that project except the optional `sideinstall` template.

# wispproxy

A [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) proxy for web pages.
Browsers can't open TCP connections, so a page speaks Wisp to this proxy: TCP
streams multiplexed over one WebSocket. The proxy opens the real connections.

Run it on any network the iPhone (or any browser) can reach that has internet
access: a Linux box or VM at home, a VPS, or as its own node on a tailnet.

A config file decides which pages may connect and which destinations they may
reach. **Nothing is allowed by default.** The built-in `sideinstall` template
carries the rules [Sideinstall Web](https://github.com/sideinstall/SideInstall)
needs.

- [Which setup gives a certificate Safari trusts](#which-setup-gives-a-certificate-safari-trusts)
- [Install](#install)
- [Config file](#config-file)
- [Deploy](#deploy): [VPS](#on-a-vps), [behind a reverse proxy](#behind-a-reverse-proxy), [home server](#on-a-home-linux-box-or-vm), [tailnet](#on-a-tailnet), [systemd](#systemd)
- [Local development (`--dev`)](#local-development---dev)
- [HTTP endpoints](#http-endpoints)
- [Protocol details](#protocol-details)
- [Security notes](#security-notes)
- [Development](#development)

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
| Plain HTTP | `--listen 0.0.0.0:8790` | None (`ws://`) | No: only from http pages, such as a dev server on `http://localhost:5173` |

Listeners can be combined, for example `--listen 127.0.0.1:8790 --tailnet`.

## Install

Go 1.27.4 or newer (with the default `GOTOOLCHAIN=auto`, an older Go
downloads the right toolchain itself).

```sh
go install github.com/sideinstall/WISPProxy/cmd/wispproxy@latest
# or, from a checkout:
go build -o wispproxy ./cmd/wispproxy
```

Cross-compile for a Raspberry Pi or a VPS with
`GOOS=linux GOARCH=arm64 go build -o wispproxy ./cmd/wispproxy`.

Builds without the `sideinstall` template:
`go build -tags no_sideinstall_template ./cmd/wispproxy`. A config that names
it then fails to load ("template `sideinstall` isn't built into this relay")
instead of quietly allowing nothing.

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

[[allow.tailnet]]                    # destinations by address
cidr = "192.168.1.0/24"              # an address or CIDR, IPv4 or IPv6
ports = ["49152-65535"]              # "443" or "49152-65535"

[[allow.internet]]                   # destinations by host name
hosts = ["anisette.example.net", "*.example.org", "p*-buy.itunes.apple.com"]
ports = ["443"]
```

- **Origins** are `scheme://host[:port]`, compared with the WebSocket's
  `Origin` header (case and a default port don't matter).
- **`allow.tailnet`** rules match destinations given as IP addresses. With
  `--tailnet` they are dialed through the proxy's own tailnet node. Otherwise
  they are dialed directly, so they cover whatever the host can reach: its LAN,
  or the tailnet through the host's own Tailscale.
- **`allow.internet`** rules match host names only, never IP addresses.
  `*.example.org` matches any name under example.org but not example.org
  itself. A `*` inside the leftmost label (`p*-buy.itunes.apple.com`) never
  crosses a dot. Names are resolved by the proxy, and only public addresses are
  dialed: a name that resolves to loopback, a private network, link-local,
  carrier-grade NAT or the tailnet is refused, which stops DNS rebinding.
- A destination no rule covers is refused with "blocked".
- **Templates** hold only `description` and allow rules; they can't add
  origins or change limits.
- UDP streams are always refused.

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

### On a home Linux box or VM

The iPhone reaches the box on the same Wi-Fi, and the box has internet. An
https page still needs a trusted certificate, so the simplest options are:

- `--tailnet` (below): the iPhone connects through Tailscale and the
  certificate comes from Tailscale.
- `--tls-cert` with a certificate for a name you own, from certbot's DNS-01
  challenge (no inbound port needed), with the name pointing at the box's
  LAN address.
- A Cloudflare Tunnel to `--listen 127.0.0.1:8790` (the proxy is then
  reachable from the internet; keep the allow rules tight).

Add your LAN to the config to reach an iPhone on it directly:

```toml
[[allow.tailnet]]
cidr = "192.168.1.0/24"
ports = ["49152-65535"]
```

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

`allow.tailnet` rules are dialed through this node, so the proxy reaches
tailnet devices even when the host itself isn't on the tailnet. The node name
appears in public Certificate Transparency logs; don't use a name that
identifies you. The state directory holds the node's keys and certificate;
keep it.

Options: `--ephemeral` registers an ephemeral node; `--control-url` uses
another coordination server such as Headscale. Headscale doesn't issue ts.net
certificates, so add `--tls-cert/--tls-key` with a certificate for a name
that points at the node's tailnet address; the tailnet listener then uses it
(add `--tls-listen=` to skip the extra listener on the host's own network).
tsnet uploads its logs to Tailscale; set `TS_NO_LOGS_NO_SUPPORT=true` to turn
that off.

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
Always pass `--state-dir` and `--acme-cache` under `/var/lib/wispproxy`: a
dynamic user has no home directory for the defaults.

## Local development (`--dev`)

For working on a web app on this machine, for example Sideinstall Web's Vite
dev server:

```sh
wispproxy --dev
```

`--dev` listens on `0.0.0.0:8790` (unless `--listen` is given) and allows:

- the `sideinstall` template;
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

## HTTP endpoints

- **`/wisp/`** (also `/wisp`): the Wisp WebSocket. The `Origin` header must be
  in `allowed_origins`, otherwise 403.
- **`GET /api/status`**: JSON. Pages from allowed origins get a CORS header so
  they can read it.

  ```json
  {"name":"wispproxy","version":"0.1.0","mode":"tailnet","dev":false,
   "listeners":["tailnet wisp:443 (Tailscale certificate)"],
   "tailnet":{"name":"wisp.example-tailnet.ts.net","ips":["100.101.102.103","fd7a:115c:a1e0::1"]},
   "connections":1,"streams":3,"templates":["sideinstall"],
   "limits":{"max_streams":256,"max_new_streams_per_second":500,"connect_timeout_ms":2000},
   "uptime_secs":42}
  ```

  `mode` is `tailnet` when `allow.tailnet` destinations go through the
  proxy's own tailnet node, `direct` otherwise.
- **`GET /api/peers`**: the hosts a page could connect to, so it can offer a
  list instead of asking for an IP address.

  ```json
  {"source":"tailnet",
   "peers":[{"ip":"100.101.102.103","name":"iphone171","os":"iOS","online":true}]}
  ```

  Same access rule as the WebSocket: the `Origin` header must be in
  `allowed_origins`, otherwise 403. This is stricter than `/api/status`,
  because the list maps out the network behind the proxy. Allowed origins get
  the same CORS headers as `/api/status`.

  `source` says where the list comes from:

  | `source` | When | What |
  |---|---|---|
  | `tailnet` | `--tailnet` | The proxy's own node's peers. `name` is the first label of the MagicDNS name, `os` and `online` are what Tailscale reports |
  | `mdns` | Direct mode, including `--dev` | A one-shot mDNS browse of the LAN for `_remotepairing._tcp` (iOS 17+ devices), `_remotepairing-manual-pairing._tcp` (Apple TV and Vision Pro waiting to be paired) and `_apple-mobdev2._tcp` (Wi-Fi sync). Legacy unicast queries go out of each interface with a private IPv4 address, answers are collected for 1.5 seconds, and the result is reused for 10 seconds. Only private and carrier-grade NAT addresses; `online` is always true |
  | `self` | Reserved | A relay that reports only its own address, such as one inside a VPN app. wispproxy doesn't use it |
  | `none` | Direct mode without `allow.tailnet` rules | Nothing to list |

  `peers` has IPv4 addresses only, one entry per address, sorted by name.
  Only addresses some `allow.tailnet` rule covers are listed, and never the
  proxy's own. `os` is `iOS`, `tvOS`, `visionOS`, `macOS` and so on, or `""`
  when unknown. If discovery fails, the status is still 200, `peers` is
  empty and `error` says why:

  ```json
  {"source":"mdns","peers":[],"error":"no up, multicast-capable network interface with a private IPv4 address"}
  ```

## Protocol details

- **Wisp v1.** Wisp v2 is used when the client asks for a WebSocket
  subprotocol (any one): the proxy sends INFO (version 2.0, with the
  stream-open confirmation extension), waits for the client's INFO, then sends
  the initial CONTINUE. No v2 password or key authentication yet.
- **Initial CONTINUE** on stream 0: 128 packets per stream.
- **Connect confirmation.** Once a stream's TCP connection is up, the proxy
  sends a CONTINUE for it (the v2 stream-open confirmation; a harmless extra
  CONTINUE in v1). Clients can wait for it to tell "connected" from
  "refused".
- **Flow control.** Each stream buffers up to 4 times the advertised packets.
  A new CONTINUE (128 minus what's still queued) goes out every 64 packets
  written to the destination. WebSocket messages from clients may be up to
  1 MiB; DATA to clients is at most 64 KiB.
- **Close reasons** for a stream that couldn't open:

  | Reason | Meaning |
  |---|---|
  | `0x41` | invalid CONNECT (no host, port 0, unknown stream type) |
  | `0x42` | unreachable (no such host, no route) |
  | `0x43` | connect timed out (`connect_timeout_ms`) |
  | `0x44` | connection refused |
  | `0x48` | blocked: no allow rule covers it, a host name resolved only to non-public addresses, or UDP |
  | `0x49` | throttled: `max_streams` or `max_new_streams_per_second` |

  An open stream closes with `0x02` when the destination closes its side,
  `0x03` on a network error.
- When the client closes a stream, data it sent before the CLOSE is still
  written to the destination (for up to 10 seconds), then the connection is
  closed.
- The proxy pings each WebSocket every 30 seconds and drops it if no pong
  comes back within 20.

## Security notes

- The `Origin` check stops other web pages from using the proxy through a
  visitor's browser. Programs other than browsers can send any `Origin`, so
  on a proxy reachable from the internet, anyone can use it within the allow
  rules. Keep the rules to what your pages need. (Key-based authentication
  through the Wisp v2 handshake is planned.)
- Host names are matched before resolving, and only public addresses are
  dialed, so an allowed name can't be pointed at your LAN.
- IP addresses are reachable only through `allow.tailnet` rules.
- Traffic through the proxy is whatever the page sends; for Sideinstall Web it
  is end-to-end encrypted (TLS to Apple, encrypted device pairing).

## Development

```sh
go test ./...                                  # config, codec, mDNS parsing, end-to-end server tests
go test -tags no_sideinstall_template ./...    # the build without the template
go test -race ./...
```

- `config/` is a port of the Rust crate `relay-config` (`rust/relay-config`,
  for the future Rust relay) and must accept exactly the same files and make
  the same decisions; its tests are ported from there
  (`cargo test --manifest-path rust/relay-config/Cargo.toml`).
- Templates are maintained in `templates/`; `config/templates/` holds the
  copies `go:embed` uses. Run `go generate ./...` after changing one (a test
  fails if the copies differ). A new template also needs a file like
  `config/template_sideinstall.go` with its own build tag.
- `interop/interop.mts` runs Sideinstall Web's TypeScript Wisp client
  (`web/src/worker/wisp-dialer.ts` in sideinstall/SideInstall) against a
  freshly built wispproxy: `node interop/interop.mts` with a SideInstall clone
  next to this one (Node 24; `WISPPROXY_BIN` to use an existing binary,
  `WISP_DIALER` for another path to the client).
- `docs/spec.zh-TW.md` is the original design (Traditional Chinese).

## Layout

```
cmd/wispproxy/   the command: flags, listeners, ACME, tailnet (tsnet), --dev preset
config/          config file, allow rules, built-in templates
server/          WebSocket endpoint, Wisp sessions and streams, dial policy, /api/status, /api/peers
mdns/            one-shot mDNS browse of the LAN, for /api/peers in direct mode
wisp/            Wisp packet encoding
deploy/          systemd unit
interop/         test against the TypeScript client
```

## License

MIT, see [LICENSE](LICENSE). Built for [Sideinstall Web](https://github.com/sideinstall/SideInstall), but nothing in it is specific to that project except the optional `sideinstall` template.

# Socket extension and WebRTC entry

Wisp gives a page outgoing TCP (and connected UDP) streams. Some pages also
need what a socket API has beyond that: listening for connections from the
LAN, and sending UDP to any address, multicast included (an mDNS
announcement, say). This extension adds those as generic operations. The
proxy runs no protocol of its own on top: what a page may do is decided by
the config's allow rules, the proxy's firewall.

It also describes the WebRTC entry: Wisp over a WebRTC data channel, for a
proxy on a LAN with no certificate a browser trusts.

Everything here is version 1. Integers are little-endian, as in Wisp.

## Negotiation

Wisp v2 only (over WebSocket the client asks for a subprotocol; over WebRTC
it is always v2). The server's INFO lists extension `0xF0` ("sockets", in
the private range) with a one-byte payload: the version, `1`. A client that
wants it lists `0xF0` with the same payload in its own INFO. Without it on
both sides, a CONNECT with the stream types below is refused like any
unknown one (CLOSE `0x41`, invalid), a SOCKOPT closes its stream with
`0x41`, and an INTERFACES request is ignored (a CLOSE on stream 0 would end
the whole session).

## Stream types (CONNECT)

CONNECT keeps its layout: stream type (u8), port (u16), host (UTF-8). Two new
stream types:

| Type | Name | `host`, `port` |
|---|---|---|
| `0xF1` | TCP listener | Local address to listen on and local port. `""` is the unspecified address (every address of the host, IPv4 and IPv6; see the `address` rule below); port `0` lets the system pick |
| `0xF2` | UDP socket | Local address and port to bind, as above. Not connected: each datagram carries its own address |

`host` is an IP address (IPv6 may be in brackets, or carry a zone like
`fe80::1%en0`; IPv4-mapped IPv6 counts as IPv4), never a host name.

The server checks the allow rules (below) and then:

- on success sends **BOUND** on that stream, and for a UDP socket also a
  CONTINUE with its buffer (flow control for the client's DATA, as on any
  stream);
- on failure sends CLOSE: `0x48` blocked (no rule allows it), `0x41` invalid
  (malformed address, or a stream ID with the top bit set), `0x03` network
  error (the bind itself failed, for example the port is taken), `0x49`
  throttled (`max_streams`, `max_listeners`, `max_udp_sockets` or
  `max_new_streams_per_second`).

## Packet types

| Type | Name | Direction | Stream | Payload |
|---|---|---|---|---|
| `0xF1` | BOUND | server → client | listener or socket | port (u16) the system bound, then the addresses it can be reached on, UTF-8, comma-separated: the bound address, or for the unspecified address every address (link-local included, without zones) of the host's up, non-loopback interfaces, in the families bound |
| `0xF2` | ACCEPT | server → client | listener | new stream ID (u32), peer port (u16), peer address (UTF-8; IPv4-mapped IPv6 as IPv4, link-local IPv6 with its zone) |
| `0xF3` | SOCKOPT | client → server | socket | option (u8), value |
| `0xF4` | INTERFACES | both | 0 | client: empty (a request); server: JSON, below |

### Listener

- Each incoming connection the rules let in becomes a new stream, announced
  with ACCEPT on the listener's stream. The new stream is then an ordinary
  TCP stream, as if the client had opened it: the server sends a CONTINUE
  with its buffer, then DATA and CLOSE work as usual in both directions.
- Stream IDs the server picks have the top bit set (`0x80000000` and up).
  Clients never use those for CONNECT.
- Connections from addresses the rule doesn't let in are closed at once and
  logged; the client isn't told. So are connections that would go over
  `max_streams`.
- The client never sends DATA on a listener stream; DATA or a SOCKOPT there
  closes it (`0x41`). CLOSE from the client stops listening; connections
  already accepted stay open. An ACCEPT may still arrive just after the
  client's CLOSE; the client takes that stream or closes it.

### UDP socket

- `""` binds an IPv4 and an IPv6 socket on the same port, for each family
  a rule covers; datagrams go out of the one for their destination's family.
- Each DATA packet is one datagram: port (u16), address length (u8),
  address (UTF-8), then the datagram. From the client it names the
  destination: an IP address (IPv6 may carry a zone, `ff02::fb%en0`); a
  host name, port 0 or a malformed header closes the stream (`0x41`). From
  the server, the source: IPv4-mapped IPv6 as IPv4, link-local IPv6 with
  its zone.
- Client datagrams use the stream's flow control like any DATA.
- A datagram to a destination no rule allows closes the stream (CLOSE `0x48`)
  and is logged. Datagrams from sources the rule doesn't let in are dropped
  and logged (once per source). Datagrams to a family the socket didn't bind,
  and ones the system fails to send, are dropped, as UDP would.
- SOCKOPTs apply in order with the datagrams around them, also when sent
  before BOUND (they wait for the bind). They aren't DATA and take no
  buffer.
- SOCKOPT options; a refused or failed option closes the stream with the
  matching reason: an unknown option, a value of the wrong size, an unknown
  interface or a group of a family the socket didn't bind `0x41`, a group no
  `allow.udp` rule covers `0x48`, the system refusing `0x03`:

| Option | Name | Value | Default |
|---|---|---|---|
| `0x01` | multicast interface | UTF-8: an interface name, one of its IPv4 addresses, or `*`: every interface INTERFACES marks `lan`, each multicast datagram sent once on each. Applies to both families (IPv4 only if the interface has an IPv4 address) | the system's choice |
| `0x02` | multicast TTL / hop limit | u8, both families | the system's (often 1) |
| `0x03` | join group | UTF-8 group address, optionally `%` and an interface name or `*` (every `lan` interface; also when omitted; none, or failing on all of them, is `0x03`). The group must be a destination some `allow.udp` rule covers, on any port | none |
| `0x04` | multicast loopback | u8, 0 or 1 | the system's |

### INTERFACES

The server answers with a JSON array of the host's up, non-loopback
interfaces:

```json
[{"name":"eth0","index":2,"lan":true,"addrs":["192.0.2.10/24","2001:db8::10/64","fe80::1/64"]}]
```

`lan` follows the LAN rule used elsewhere (the mDNS browse of PEERS):
up, multicast, not loopback or point-to-point, not a tunnel or virtual
interface by name, with a private IPv4 address. `addrs` carry no zones.

On a host that can't list its interfaces (iSH, an x86 Linux App on iOS,
has no netlink), the answer is `[]`; the session goes on, and the server
logs the failure once. STATUS's `session.relay_ip` still names an address
the page can use there.

`"arrived": true` marks the interface that holds the local address this
session came in on: the address the page's WebRTC checks were sent to, or
the local address of the WebSocket's TCP connection. At most one
interface has it; none when that address is on no listed interface (a
tailnet node's netstack, a reverse proxy on loopback). A page that wants
to reach the network it came from (an mDNS announcement for the iPhone the
page runs on) uses that interface, or every `lan` interface when none is
marked.

## Relay information (extension `0xF1`)

What a page used to ask over HTTP (`/api/peers`, `/api/status`) travels in
the Wisp session too, so it works the same over a WebSocket and over WebRTC.
The server lists extension `0xF1` with a one-byte payload, the version `1`;
a client that wants it lists it back with the same payload. Without it on
both sides, these requests are ignored.

| Type | Name | Direction | Stream | Payload |
|---|---|---|---|---|
| `0xF5` | PEERS | both | 0 | client: empty (a request); server: JSON |
| `0xF6` | STATUS | both | 0 | client: empty (a request); server: JSON |

Answers come in the order of the requests.

- **PEERS**: the hosts a page could pick as a device's address.

  ```json
  {"source":"tailnet+mdns",
   "peers":[{"ip":"100.64.0.5","name":"iphone","os":"iOS","online":true,"via":"tailnet"},
            {"ip":"192.0.2.23","name":"iPhone","os":"iOS","online":true,"via":"lan"}]}
  ```

  `source` is `tailnet` (the proxy's own tailnet node's peers), `mdns` (a
  one-shot Bonjour browse of the LAN for `_remotepairing._tcp`,
  `_remotepairing-manual-pairing._tcp` and `_apple-mobdev2._tcp`, answers
  collected for about 1.5 s and reused for 10 s), `tailnet+mdns` (both,
  deduplicated by IP, each peer with `via`), or `none`. IPv4 only, one entry
  per address, sorted by name; only addresses the proxy's rules would let
  the page connect to, never the proxy's own. If discovery fails, `peers` is
  empty and `error` says why.
- **STATUS**: what the proxy is and how it is set up, never a secret:

  ```json
  {"name":"wispproxy","version":"0.3.0","outbound":"custom","inbound":"lan","mode":"tailnet",
   "lan":true,"exit":{"kind":"tailscale","node":"exit1","online":true},
   "tailnet":{"name":"wisp.example.ts.net","ips":["100.64.0.1"]},
   "rtc":{"port":8791},"connections":1,"streams":3,
   "limits":{"max_streams":256,"max_new_streams_per_second":500,"connect_timeout_ms":2000,"max_listeners":8,"max_udp_sockets":8},
   "uptime_secs":42}
  ```

  `outbound` is what the proxy does for the page: `pair` (it lets a page
  pair and connects nowhere for it), `sign` (pairing and installing),
  `full` (anything, for debugging) or `custom` (a config file's rules).
  `inbound` is whom it serves: `self` (the host itself), `lan` (local
  addresses) or `custom`. See "Sideinstall Web relay". Fields a proxy
  doesn't have are left out.

  `session` is about the session that asked, not the proxy:

  ```json
  "session":{"relay_ip":"192.0.2.10","peer_ip":"192.0.2.23"}
  ```

  Plain IP addresses, without port or zone (IPv4-mapped IPv6 as IPv4).
  - `relay_ip`: the local address the session came in on: the WebSocket's
    TCP connection's, or the one the page's WebRTC checks were sent to
    (the address INTERFACES' `arrived` uses). When that is unspecified
    (`0.0.0.0`, `::`: a socket on every address) or loopback, the host's
    default-route IPv4 address instead: the local address of a UDP socket
    "connected" to `192.0.2.1:9` (nothing is sent).
  - `peer_ip`: the client's address as the transport sees it: the
    WebSocket's TCP peer (never `X-Forwarded-For`), or where the page's
    WebRTC checks come from. A loopback one is reported as it is (a page
    treats it as unknown).

  Each is left out when unknown (`relay_ip` also when the default route
  fails or is loopback), and `session` when both are. A page that
  announces itself by unicast (`allow.udp` `cidr = "local"`, below) sends
  to its device's own address and needs the proxy's for the records.
  `/api/status` carries the same for its HTTP connection.

## Allow rules

The config's `[allow]` gets two more rule kinds. As before, nothing is
allowed unless a rule says so, and templates may carry them.

```toml
[[allow.listen]]                  # TCP listeners and UDP sockets on this host
protocols = ["tcp", "udp"]        # optional; default both
address = "0.0.0.0/0"             # local addresses that may be bound (CIDR)
ports = ["0", "50890"]            # local ports; "0" lets the system pick
from = ["192.168.0.0/16"]         # who may connect in, or send datagrams in (CIDRs)

[[allow.udp]]                     # where datagrams may go, and which groups may be joined
cidr = "224.0.0.251/32"
ports = ["5353"]

[[allow.udp]]
cidr = "local"                    # the "local" addresses, below
ports = ["5353"]
```

- `address`: binding the unspecified address of a family (`0.0.0.0`, `::`)
  needs a rule whose `address` is that family's whole space, `0.0.0.0/0` or
  `::/0`. `""` binds each family such a rule covers (both: a dual-stack TCP
  listener, or two UDP sockets on one port); if neither, it is blocked.
- `protocols`: `"tcp"` and `"udp"`, nothing else; `ports`: `"0"` only on its
  own, never in a range. Empty lists are config errors.
- `from`: optional. Omitted means "local" addresses only: private
  (RFC 1918, ULA), link-local, CGNAT/tailnet and loopback. `["0.0.0.0/0",
  "::/0"]` lets anyone in. It is checked against the rules that allowed the
  bind for the peer's address family.
- `allow.udp` destinations are addresses only (no host names); multicast
  and unicast alike. `cidr = "local"` (exactly that word) is the same
  "local" set as `from`'s default: private, ULA, link-local, CGNAT/tailnet
  and loopback. Those are unicast, so it covers no group to join.
- Limits (`[limits]`): `max_listeners` (per WebSocket or data channel,
  default 8) and `max_udp_sockets` (default 8), counted with `max_streams`;
  0 means no limit, as for the others.

## WebRTC entry

`--rtc <addr>` (UDP, e.g. `:8791`) accepts Wisp sessions over WebRTC data
channels, so a page served over https can reach a proxy on its LAN without a
certificate it trusts: the DTLS certificate's fingerprint travels in a link,
not through a CA. The page is the browser's RTCPeerConnection; the proxy is
ICE-lite and never sees the page's SDP, as the pairing helper does
(sideinstall/PairingHelper `src/rtc`, and the web app's
`lib/helper-rtc.ts`, which builds the offer below).

- The proxy keeps an ICE username fragment (8 letters and digits), an ICE
  password (24) and a self-signed ECDSA P-256 certificate in a state file
  (`--rtc-state`, default the user config dir's `wispproxy/rtc.json`, JSON,
  mode 0600), so a link keeps working across restarts. `--rtc-rotate` makes
  new ones.
- One UDP socket per local address (with the unspecified address in
  `--rtc`: every address of the up interfaces, re-read every 30 s so a new
  address is picked up and a gone one dropped), so the proxy knows which
  address each page reached it on and answers from that address. Pages are
  told apart by address (RFC 7983: STUN 0-3, DTLS 20-63) and by the page's
  ufrag. With `--tailnet` and no address in `--rtc`, the tailnet node's IPv4
  answers on the same port too, and the link is printed again with it once
  the node is up.
- Where the addresses can't be listed (iSH: no netlink, no `SIOCGIFCONF`)
  or none are found, the proxy binds one socket on `0.0.0.0:<port>` instead,
  and `[::]:<port>` too if that binds, logs it once, and keeps trying to
  list them every 30 s (when it can, it goes back to a socket per address).
  The link then carries the default-route IPv4 address (as STATUS's
  `relay_ip`). Answers leave such a socket from whatever address the
  system picks.
- It prints a link and a QR code:
  `<site>#/settings?relay=<ip>:<port>,<ip>:<port>&rtc=<ufrag>.<pwd>.<fingerprint>`
  where the addresses are its `lan` interfaces' IPv4 addresses (and, with
  `--tailnet`, its tailnet IPv4) with the `--rtc` port, or the address
  `--rtc` names, or on a host that can't list them its default-route IPv4
  address, and the fingerprint is the certificate's SHA-256 in
  base64url without padding (43 characters). `--site` sets `<site>` (a
  fragment in it is replaced); without it, `$SIW_SITE`, then on Windows the
  site the exe was downloaded from (its Zone.Identifier's ReferrerUrl, unless
  that is GitHub), then `https://sideinstall.github.io/`.
- The offer the page builds from it: `a=ice-lite`, one `m=application`
  section (`UDP/DTLS/SCTP webrtc-datachannel`), `a=setup:passive` (the proxy
  is the DTLS server), `a=sctp-port:5000`, `a=max-message-size:262144`, and
  one host candidate per address.
- STUN binding requests are answered when their USERNAME starts with the
  proxy's ufrag and a colon (and the page's ufrag follows), their
  MESSAGE-INTEGRITY checks out with the proxy's password and their
  FINGERPRINT, if any, too; the source address must be one the `--in`
  CIDRs allow (default the "local" set above). The answer carries
  XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY and FINGERPRINT. Other requests get
  no answer and are logged. DTLS is taken only from addresses whose checks
  were answered.
- DTLS 1.2, the proxy the server, the extended master secret required. The
  page must present a certificate, as WebRTC requires, but it isn't checked
  unless the page's answer was pasted (see "Answer"): otherwise the answer,
  with its fingerprint, never comes back, and the link's password is the
  credential; treat the link like one.
- Over DTLS and SCTP, the page opens a pre-negotiated data channel, id 0,
  ordered and reliable. Each message is one Wisp packet, at most 262144
  bytes either way; binary (PPID 53) and string (51) messages alike, empty
  ones ignored; the proxy sends binary. The session is Wisp v2 with the
  server's INFO first, and then exactly the session a WebSocket gets: the
  same rules and limits, `allowed_origins` aside (there is no Origin).
  Several pages may be connected at once (up to 32).
- A page has 30 seconds from its first answered check to open the channel,
  and is dropped after 60 seconds without a check or a DTLS record (browsers
  check every few seconds). When a session ends, the proxy sends an SCTP
  ABORT and a DTLS close_notify, and leaves that page's checks unanswered
  for 2 minutes, so its browser sees the connection fail.
- STATUS (and `/api/status`, for people) report `"rtc": {"port": <the --rtc
  port>}`, never the link's secrets.

## Answer (when the proxy's host lets nothing in)

The entry above needs the page's checks to reach the proxy. When the
proxy's host drops incoming UDP (a firewall that blocks what it didn't ask
for, such as Windows Defender Firewall after its prompt was declined), they
never do. Host firewalls let in replies to what went out, so the proxy
knocks first: it sends checks to the page, which opens its firewall for the
page's address, and the page's own checks get through from then on.

The page shows its answer, after a few seconds without a connection, as one
line (and as a QR code):

```
siw-answer:1.<ufrag>.<pwd>.<fingerprint>.<candidate>,<candidate>,…
```

- `ufrag`, `pwd`: the page's ICE credentials (ICE characters only: letters,
  digits, `+` and `/`; never a dot).
- `fingerprint`: the SHA-256 of the page's DTLS certificate, base64url
  without padding (43 characters).
- `candidate`: `host:port` for each of the page's UDP host candidates, IPv6
  in brackets. A host may be an mDNS name (`<uuid>.local`): browsers hide
  local addresses unless the page has camera or microphone access.

The proxy takes the line from its standard input (the user pastes it into
its window and presses Enter; whitespace around it is ignored, other lines
are ignored with a note), and the Swift relay also from a QR code it scans.
Standard input is read, a line at a time, only when it is a terminal or a
pipe; its end just stops reading, so a service whose input is `/dev/null`
is unaffected. Then:

1. It resolves mDNS names with a one-shot mDNS query on its `lan`
   interfaces (A and AAAA, legacy unicast with the unicast-response bit;
   about 2 s, or a moment after every name has an address), and leaves out
   candidates it can't resolve or that `--in` doesn't let in.
2. From each of its WebRTC sockets whose address family matches (and
   scope: both loopback, both link-local, or neither), it sends each
   candidate a STUN Binding request: USERNAME `<page ufrag>:<proxy
   ufrag>`, PRIORITY (a peer-reflexive candidate's), ICE-CONTROLLED with a
   random tie-breaker, MESSAGE-INTEGRITY with the page's password,
   FINGERPRINT; five times, 400 ms apart. The page answers them (and the
   responses are ignored apart from logging); what matters is that its own
   checks now get through, and are answered as usual.
3. It remembers the page's fingerprint for that page ufrag for 2 minutes:
   a DTLS handshake from a page whose checks carried that ufrag must present
   that certificate, else it is dropped (with the answer, the proxy can check
   what it otherwise can't).

It logs what it does (the candidates, resolved or not, never the password).
The page keeps waiting about 75 s once it has shown the answer; a new
attempt makes a new answer.

## Sideinstall Web relay

A proxy that serves only the WebRTC entry (none of `--listen`,
`--tls-cert`, `--acme`, `--tailnet` or `--dev`), on UDP 50891 unless
`--rtc` says otherwise, in place of the old pairing helper. It is what a
build runs when started with no arguments at all (double-clicked on
Windows; on an error it then waits for Enter before the window closes, when
its input is a terminal). Three settings:

- `--out`, what it does for the page (STATUS `outbound`):
  - `pair`: only the built-in `pairing` template: TCP listeners on
    `0.0.0.0/0` and `::/0`, ports `0` and `50890`; IPv4 UDP sockets on port
    `0` that may send to `224.0.0.251:5353`, and to port 5353 of local
    addresses (`cidr = "local"`: an announcement sent straight to the
    iPhone's own Wi-Fi address, which iOS takes from an address on its
    subnet within a moment of its own query, for a proxy that can't send
    multicast, such as one in iSH on the iPhone itself); no
    `allow.tailnet` or `allow.internet`: it connects nowhere for the page.
  - `sign` (the default): the built-in `sideinstall` template, and
    `allow.tailnet` rules added in code rather than to the template
    (relays elsewhere use the template) for `10.7.0.1/32` (LocalDevVPN's
    loop to the device the proxy runs on), `10.0.0.0/8`, `172.16.0.0/12`
    and `192.168.0.0/16` (an iPhone on the LAN), ports `49152-62077` and
    `62079-65535` (not lockdownd), dialed directly. `--check` shows them.
  - `full`: anything, anywhere: every address and port, every host name
    whatever it resolves to. For debugging; it says so when it starts.
  - `--config FILE` instead of `--out`: the file's rules (`custom`).
- `--in`, whom it serves (STATUS `inbound`): whose WebRTC checks are
  answered, and who may connect or send to pages' listeners and UDP sockets
  (on top of the rules' own `from`):
  - `self`: the host itself: loopback, its own addresses (re-read; where
    they can't be listed, as in iSH, the default route's), and `10.7.0.1`,
    which LocalDevVPN loops a device's own traffic back from. A LAN host
    may forge a check from `10.7.0.1` (it needs the link's password too),
    but can't finish ICE and DTLS: the answers go into the tunnel, back to
    the device.
  - `lan` (the default): local addresses (private, link-local,
    carrier-grade NAT and tailnet, loopback), and the networks this host's
    own interfaces are on (re-read every 30 s; none where they can't be
    listed), so a LAN with public addresses works too. The same set is
    `local` everywhere else: listeners' default `from`, `allow.udp`'s
    `cidr = "local"`; and `sign` dials the device's ports on those networks.
  - comma-separated CIDRs, mixed with the two words if needed (`custom`).
- `--ice`, the entry's ICE username and password and its certificate:
  - `random`: new on every start (each run prints a new link).
  - `fixed`: made once and kept in `--rtc-state` (default: the user config
    dir's `wispproxy/rtc.json`), so the link keeps working across restarts;
    with no user config dir (no `$HOME`), random with a warning.
    `--rtc-rotate` makes new ones.
  - The default: `fixed` with `--in self` (no one else can use the link),
    or when `--rtc-state` is given; `random` otherwise.

The link: with `--in self`, `10.7.0.1:<port>` first, then the usual
addresses (the default route's where they can't be listed), so it works on
every network while LocalDevVPN is connected; it is logged without a QR
code, since it is opened on the device itself. Otherwise the usual
addresses, with steps and a QR code on standard output. It opens
`<site>#/devices?pair&relay=…&rtc=…` (the pairing page, which uses the
proxy for pairing only, beside the page's own connection) with
`--out pair`, `<site>#/settings?relay=…&rtc=…` (the page takes the proxy
as its connection) otherwise; `--link pair|settings` says which for any
proxy.

Started with no arguments, a build takes `-pair` (`--out pair`) and
`-self` (`--in self`) in its file name as its settings: the release's
`wispproxy-lite-windows-x86_64-pair.exe` is the same program as
`wispproxy-lite-windows-x86_64.exe`.

`install.sh` picks the build by the machine's architecture and passes its
options on. With `--in self` it keeps the build in `~/.local/bin`, offers
to start it whenever the shell opens (a marked block in `~/.profile`), and
says to connect LocalDevVPN before installing apps. Its own `--keepalive
ish` (not passed on) reads iSH's `/dev/location` in the background to keep
the App running; each iOS App keeps running its own way, so that is
chosen, not detected.

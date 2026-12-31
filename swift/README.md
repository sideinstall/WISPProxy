# wisp-relay.swift: a Wisp relay for an iPad

One Swift file that makes an iPad a Wisp relay for Sideinstall Web, reached
straight over the LAN with WebRTC: no Tailscale, no WebSocket, no
certificate. It replaces the old pairing helper's Swift version
(sideinstall/PairingHelper `swift/pair-helper.swift`); its WebRTC side is
that helper's, and the old SIWH link is gone: the data channel carries Wisp
v2 with WISPProxy's socket extension (`0xF0`) and relay information
extension (`0xF1`), as [docs/sockets.md](../docs/sockets.md) describes.

On a Mac, run WISPProxy instead (`wispproxy`, with the same three settings).
The Swift file runs on a Mac too, but only for development and testing.

## On an iPad

1. In Swift Playgrounds, make a new playground, paste the whole file in,
   and set the three settings at the top (below), or keep the defaults:
   installing onto an iPhone next to the iPad.
2. Run it, and allow Local Network access when asked.
3. For an iPhone next to the iPad (on the same Wi-Fi): scan the QR code it
   shows with the iPhone's camera. The page opens and connects to the
   relay. If the page shows its answer instead (a line that starts with
   `siw-answer:` and a QR code), tap **Scan answer** and point the iPad's
   camera at that QR code, or paste the line into the field and tap
   **Use** (see "The page's answer" below). For this iPad itself
   (`.thisDevice`): tap **Open here** to use the page right in the live
   view, or **Open in Safari** (or **Copy link**), as below.
4. Keep Swift Playgrounds open and in the foreground while the page uses
   the relay. In the background iPadOS suspends it and the page loses the
   connection.

If the log says a host was blocked that the page needs (an anisette server
of your own, say), change the file's first line to `let allowAll = true` and
run it again: the page may then connect to any host, this network's
included. Change it back when you no longer need it.

The settings at the top of the file:

| Setting | Default | What it does |
|---|---|---|
| `allowAll` (first line) | `false` | `true`: any host, port and address, as `.full`, whatever `chosenOutbound` says (`--allow-all` on a Mac) |
| `chosenOutbound` | `.sign` | what it does for the page: `.pair` (pairing only; it connects nowhere), `.sign` (pairing and installing), `.full` (anything, anywhere). Rules of your own: edit `dialPlan()` |
| `chosenInbound` | `.lan` | whom it serves (its WebRTC checks, and connections to the page's listeners): `.thisDevice` (this iPad: loopback, its own addresses, and 10.7.0.1), `.lan` (any local address, and the networks this device's own interfaces are on, so a LAN with public addresses works too), or `.cidrs(["192.168.1.0/24"])` |
| `chosenICE` | `nil` | the link's password: `.random` (new on every run) or `.fixed` (kept in this app's UserDefaults, so the link keeps working); `nil` is `.fixed` for `.thisDevice`, `.random` otherwise |
| `chosenPort` | `50891` | the UDP port the page connects to |
| `chosenWireGuard` | `nil` | the [WireGuard loop](#the-wireguard-loop), in place of LocalDevVPN: `true`, `false`, or `nil`, which is on for `.thisDevice` |
| `chosenStorage` | `nil` | the [IPA storage](../docs/storage.md): the page keeps the IPAs it installs from a file in this playground's `Documents/Sideinstall`, to reinstall apps without picking the file again. `true`, `false`, or `nil`, which is on in Swift Playgrounds (`--store DIR` / `--no-store` on a Mac) |

The same settings as [WISPProxy's](../README.md#sideinstall-web-relay---out---in---ice)
`--out`, `--in` and `--ice`, with the same STATUS `outbound` and `inbound`.
The link (and its QR code) holds the relay's ICE password: whoever has it,
from an address the relay serves, can use the relay. Share it only with
your own devices.

### What it does for the page

- **`.pair`** (STATUS `outbound: "pair"`): exactly WISPProxy's
  `pairing` template. TCP listeners on any address, on port 50890 or one
  the system picks (port 0), taking connections from local addresses only
  (private, link-local, carrier-grade NAT, loopback); IPv4 UDP sockets on
  port 0 that may send only mDNS: to `224.0.0.251:5353`, or to port 5353
  of a local address (unicast to the iPhone, below); every CONNECT is
  refused with `0x48`. The link opens `#/devices?pair&relay=…&rtc=…`: the
  page uses it for pairing only, beside its own connection. In the page,
  pair; when it says so, on the iPhone open Settings › Privacy & Security ›
  Developer Mode › Pair with … and type the code the page shows.
- **`.sign`** (`outbound: "sign"`): pairing's rules, plus outgoing TCP
  (stream type 1) to
  - private and carrier-grade NAT IPv4, ULA and link-local IPv6
    addresses, ports 49152-65535 except 62078 (the iPhone's pairing and
    tunnel listeners; WISPProxy `--dev`'s LAN rule);
  - the hosts and ports of the `allow.internet` rules of
    [templates/sideinstall.toml](../templates/sideinstall.toml) (Apple
    sign-in, the developer API, the ADI library download, SideStore's
    anisette servers). The relay resolves them and dials only public
    addresses.

  The link opens `#/settings?relay=…&rtc=…`: the page takes the relay as
  its connection. It works on the iPad's LAN only: there is no tailnet.

### Installing onto this iPad, or onto an iPhone next to it

`.sign` serves both; the page tells them apart by STATUS `session` (the
relay's address and the page's) and picks the device's address:

- **Onto this iPad** (`.thisDevice`; the page runs on the same iPad, in
  [the relay's own browser](#the-page-in-the-live-view-open-here) or in
  Safari). A device's
  services take connections from outside only, so the relay reaches the
  iPad through a VPN tunnel that loops `10.7.0.1` back to the device: the
  relay's own [WireGuard loop](#the-wireguard-loop) with the WireGuard app
  (on by default here), or
  [LocalDevVPN](https://apps.apple.com/app/id6755608044). `.sign`'s
  rule covers it (a private address, ports 49152-65535). The link lists
  `10.7.0.1` first and keeps its password (`.fixed`), so Safari's saved
  connection keeps working on every network while the tunnel is
  connected: no QR code, no copying the next time. Turn the tunnel on on
  the iPad, and keep Swift Playgrounds on screen, next to Settings while
  you pair (and next to Safari, if the page is there): a playground in the
  background is suspended. Pair through the
  relay first ("Direct" in the page: it announces by unicast to the iPad
  itself), and the page then reaches the iPad at 10.7.0.1. Other devices
  can't use the relay.
- **Onto an iPhone on the same Wi-Fi** (`.lan`, the default; the page runs
  on the iPhone): the
  page reaches the iPhone at the Wi-Fi address the relay sees it come from;
  no VPN on either. The iPad stays on Swift Playgrounds meanwhile.

### The page in the live view (Open here)

**Open here** shows the page in a web view over the relay's own view, so
Safari isn't needed: Swift Playgrounds and Settings are all that has to be
on screen. **Relay** goes back to the relay (the page keeps running behind
it), and **Reload** loads the page again.

- Its data (devices, Apple IDs, settings) is apart from Safari's: pair
  there again, or export in Safari and import the file here (Settings ›
  Export and import).
- Downloads (a pairing file, an export) ask where to save them. The
  temporary copy is deleted afterwards.
- Links to other sites open in Safari.
- Adding a passkey failed there (in the simulator): lock the data, and an
  export, with a passphrase instead.
- It is part of the playground, so it stops with it in the background.

### The WireGuard loop

In place of LocalDevVPN, the relay can be the other end of a WireGuard
tunnel itself: a minimal WireGuard peer on UDP `127.0.0.1:51820`, on a
thread and socket of its own, that answers handshakes and sends every
packet back with its IPv4 or IPv6 source and destination swapped (the
checksums are sums over both, so they stay right). The relay's connection
to `10.7.0.1` goes into the WireGuard app's tunnel, comes back swapped, and
reaches the iPad's own listener as if from `10.7.0.1`. It is WISPProxy's
[`--wg-key`](../README.md#wireguard-loop---wg-key), with the same
limits: it never starts a handshake, and leaves out cookies, replay
windows, timestamp checks and preshared keys.

- On by default for `.thisDevice` (`chosenWireGuard`). Its key and the
  WireGuard app's are made once and kept in this app's UserDefaults.
- Once: under the link, **Share to WireGuard** hands the app its config
  (`wgloop.conf`: `Address = 10.7.0.2/32`, the loop's public key,
  `Endpoint = 127.0.0.1:51820`, `AllowedIPs = 10.7.0.1/32`); or Save to
  Files and import it in WireGuard (+ › Create from file or archive).
  Then turn that tunnel on whenever the page installs.
- On a Mac, `--wg-key <private key>` turns it on (`--wg-peer` answers one
  public key only, `--wg-listen` moves it), for testing with a WireGuard
  client there.

The relay's work is native here (DTLS with CryptoKit's AES-GCM), so it is
much faster than WISPProxy's 32-bit build running in iSH on an iPhone,
which an iPhone, without Swift Playgrounds, has to use to install onto
itself.

### Untested on an iPad

The file type-checks for iOS 15 and later (Swift 5 and Swift 6 language
modes) against a stand-in `PlaygroundSupport`, but it has not been run in
Swift Playgrounds on an iPad, nor used from a real Safari on a real iPhone.

- **Local Network**: iPadOS asks once; without it no page can connect and
  nothing is announced.
- **Bonjour and NSBonjourServices**: Bonjour is needed only for
  announcements to `224.0.0.251` (the page's broadcast mode), for PEERS in
  `.sign`, and for resolving `.local` candidates of the page's
  answer; unicast announcing (below) doesn't use it. iPadOS may refuse
  Bonjour registrations and browses for service types an app doesn't
  declare in `NSBonjourServices`, and a playground may have no way to
  declare them. The relay then logs Bonjour error -65570 ("not allowed")
  and closes the page's UDP socket with `0x03`, so the page says the
  announcement failed. An App project in Swift Playgrounds can declare the
  Local Network capability with these Bonjour types (also untested):
  `_remotepairing-pairable-host._tcp` (announcing for pairing), and for
  PEERS with `.sign` `_remotepairing._tcp`,
  `_remotepairing-manual-pairing._tcp` and `_apple-mobdev2._tcp`.
- **Unicast to an iPhone's port 5353**: untested from an iPad. iOS's
  mDNSResponder takes an mDNS response sent by plain unicast to the
  iPhone's own address when it comes from the iPhone's subnet within 2 s
  of its QU query (the page sends one every second). That needs only Local
  Network access: no Bonjour, no multicast entitlement.
- **Installing onto this iPad**: reaching the iPad's own services at
  10.7.0.1 through LocalDevVPN or the WireGuard loop, and Split View
  keeping the playground running while Safari is in front, are untested.
  The loop itself works with wireguard-go (the WireGuard apps' engine) on
  a Mac: a connection to 10.7.0.1 comes back to its sender, 50 MB intact.
- **Open here**: tried in an iPad simulator, inside a small app around this
  file: the page connects to the relay, reaches Apple through it, and
  saving and choosing files work. Untested: inside Swift Playgrounds,
  pairing and installing from it, whether its data outlives a new run,
  and the camera and Picture in Picture in the page.
- **Foreground**: the relay stops when Swift Playgrounds leaves the
  foreground or the iPad locks.
- **Camera** (Scan answer): asked for only when you tap the button. A
  playground may not be allowed to use the camera at all; the relay then
  says so, and the field takes the line instead.

## The page's answer

When the relay's device lets nothing in (a firewall), the page's checks
never arrive. After a few seconds the page shows its answer, as a line and
as a QR code (docs/sockets.md, "Answer"):

```
siw-answer:1.<ufrag>.<pwd>.<fingerprint>.<host:port>,<host:port>…
```

Give it to the relay: on an iPad with **Scan answer** (the camera reads the
page's QR code) or by pasting the line into the field and tapping **Use**;
on a Mac by pasting it into the terminal and pressing Enter (standard
input, one line at a time; other lines are ignored with a note). The relay
then:

1. resolves `.local` candidates with Bonjour (`DNSServiceGetAddrInfo`, A and
   AAAA, up to 2 s), and leaves out candidates that don't resolve or aren't
   local addresses;
2. knocks: from the WebRTC port, from each of the link's addresses of the
   candidate's family, it sends each candidate five STUN Binding requests
   400 ms apart (USERNAME `<page ufrag>:<relay ufrag>`, PRIORITY,
   ICE-CONTROLLED with a random tie-breaker, MESSAGE-INTEGRITY with the
   page's password, FINGERPRINT). That opens the firewall for the page's
   address, and its own checks get through and are answered as usual. The
   page's answers to the knocks are logged;
3. remembers the certificate fingerprint for that page ufrag for 2 minutes:
   the page's DTLS handshake must then present that certificate, with a
   CertificateVerify that checks out, or it is refused.

It logs the candidates, resolved or not, and never the password.

## On a Mac (development and testing)

```sh
swift wisp-relay.swift                  # pairing and installing, for the LAN
swift wisp-relay.swift --out pair       # pairing only
swift wisp-relay.swift --in self        # for this device alone, its link kept
swift wisp-relay.swift --allow-all      # any host, not only those of the rules
swift wisp-relay.swift --help
swiftc -O -o wisp-relay wisp-relay.swift && ./wisp-relay   # faster
```

Options: `--out pair|sign|full`, `--allow-all` (`--out full`), `--in self|lan|CIDRs`, `--ice
random|fixed`, `--port N`, `--site URL` (or `$SIW_SITE`;
the default is the site this copy was published on: the
`// published-site` line, which the site's publish script rewrites),
`--rtc-state FILE` (keep the link in a file, for tests; fixed unless
`--ice random`), `--rtc-rotate` (a new link, kept), `-v` (log every
stream). With `--ice fixed` and no `--rtc-state`, the link is kept in
UserDefaults, as on the iPad. The state is WISPProxy's `rtc.json` format (`ufrag`, `pwd`,
`key` as PKCS #8 PEM, `cert` as PEM).

It prints the link, a QR code (none for `--in self`), what it does and for
whom, the steps, and a log of
pages, refusals, unicast destinations and Bonjour registrations (never
payload bytes), for example:

```
Sideinstall Web relay (Swift 1.0.0): pairing only, for this LAN
(On a Mac this is for development and testing: run WISPProxy there, with the same --out, --in and --ice.)
https://sideinstall.github.io/#/devices?pair&relay=192.0.2.10:50891&rtc=…
08:10:00 Page 1 connected from 192.0.2.23.
08:10:01 Announcing "Sideinstall Web" (_remotepairing-pairable-host._tcp, port 50890) on en0 for page 1.
08:10:09 192.0.2.23:49731 connected to port 50890 of page 1.
```

## Where it differs from docs/sockets.md

- **Entry**: WebRTC only, on one UDP port; no WebSocket, no tailnet, no
  `/api/status`. One Network.framework UDP listener serves every local
  address: it keeps a flow per page address and answers from the address
  the page used, and that flow's local address is INTERFACES' `arrived`.
  Checks are answered only from local addresses (WISPProxy's default
  `--rtc-from`; not configurable). The DTLS server asks for the page's
  certificate and checks its CertificateVerify when it is ECDSA P-256 (as
  browsers' WebRTC certificates are); it insists on it only for a page
  whose answer named its fingerprint, and then refuses RSA certificates,
  whose signatures it can't check. Up to 32 pages; 30 s to open the
  channel, 60 s of silence, 2 minutes of unanswered checks after a session
  ends, as in the doc.
- **The answer**: knocks go out from the link's addresses (one flow each,
  Network.framework, on the WebRTC port), IPv4 only, as the link has only
  IPv4 addresses; `.local` names are resolved with `DNSServiceGetAddrInfo`,
  and the relay knocks once all of them have resolved or timed out.
- **UDP sockets are not sockets.** Nothing is bound: BOUND carries a pseudo
  port (a random one from 49152-65535) and the host's IPv4 addresses, and
  no datagram ever comes from the relay. Multicast TTL and loopback are
  checked (one byte) and ignored. Joining a group is refused with `0x48`
  (`0x41` if it isn't a multicast address): the relay receives nothing.
- **Unicast mDNS is sent as it is**, whatever `--out` says: a datagram to port
  5353 of a local address (private and carrier-grade NAT IPv4, IPv4
  link-local, ULA and link-local IPv6, which may carry a zone; never
  loopback). Each destination gets a Network.framework UDP flow of the
  socket's own, reused for its later datagrams, from the address and port
  the system picks (not BOUND's pseudo port); replies are never read. The
  flows close half a second after the socket or the session does, so a
  goodbye sent just before the CLOSE gets out. A failed send is logged
  once per destination and leaves the socket open (the next datagram makes
  a new flow). IPv6 destinations are sent too, though BOUND lists IPv4
  only. This is the page's unicast mode: the announcement goes to the
  iPhone's own address, and iOS takes it from its subnet within 2 s of
  its QU query. Any other destination but `224.0.0.251:5353` closes the
  socket with `0x48`.
- **Announcements to the mDNS group go to Bonjour, not to the LAN.** A
  datagram to `224.0.0.251:5353` that is a DNS response announcing DNS-SD
  services (the web engine's PTR, SRV, TXT and A records; compressed names
  are read too) is registered with `DNSServiceRegister`: instance and
  service type from the records, the port from SRV, TXT as sent. The host
  name and addresses are the iPad's own; the announcement's SRV target and
  address records are ignored. A repeat with the same port and TXT changes
  nothing (the page repeats it every 2 s), a new TXT updates the record, a
  new port registers again, TTL 0 (the goodbye) withdraws it, and closing
  the socket or the session withdraws all it registered. The name is never
  renamed (it is the pairing identity): a conflict, or Bonjour refusing,
  closes the socket with `0x03`. Anything else to `224.0.0.251:5353` (a
  query, a response with no SRV) closes the socket with `0x48`, where
  WISPProxy would send it as it is.
- **Multicast interface** picks where the registration is made: an
  interface name, or one of its IPv4 addresses; `*` (and the default) is
  every interface Bonjour uses (`kDNSServiceInterfaceIndexAny`), not each
  `lan` interface on its own. Unicast datagrams go where the system routes
  them.
- **`.sign`'s rules**: the LAN rule covers every private and carrier-grade
  NAT IPv4 and ULA and link-local IPv6 address, not only the host's own
  subnets as WISPProxy `--dev` does; a link-local destination may carry a
  zone (`fe80::1%en0`), which WISPProxy refuses. UDP streams (type 2) are
  refused with `0x48` whatever `--out` says. Host names are resolved with
  `getaddrinfo` and dialed by address, public ones only
  (`config.IsPublicAddress`'s rule), in order within the 2 s connect
  timeout.
- **PEERS**: a pairing relay answers `{"source":"none","peers":[]}` (it
  connects nowhere, so no host is one the page could use). With `.sign`, the relay
  browses with `DNSServiceBrowse`, `DNSServiceResolve` and
  `DNSServiceGetAddrInfo` (source `mdns`, about 1.5 s, reused for 10 s), and
  lists private and carrier-grade NAT IPv4 addresses that aren't its own.
- **STATUS**: `name` `wisp-relay-swift`, `version` `1.0.0`, `outbound`,
  `inbound`, `rtc.port`, `connections`, `streams`, `limits`,
  `uptime_secs`; with `.sign` or `.full` it adds `"mode":"direct"`, `"lan":true`, `"exit":{"kind":"local"}`.
  Each answer also carries the asking page's `session`:
  `{"relay_ip":"192.0.2.10","peer_ip":"192.0.2.23"}`, plain addresses (no
  port, no zone). `relay_ip` is the local address the page's WebRTC checks
  arrived at (the link address it reached; INTERFACES' `arrived` holds
  it), `peer_ip` the page's source address on them. A key that isn't known
  is left out, and `session` too when neither is.
- **Flow control**: CONTINUE as WISPProxy sends it (buffer 128, a new
  CONTINUE every 64 packets written). A page that sends more than 512 DATA
  packets beyond its credit on a TCP stream gets that stream closed with
  `0x49`; WISPProxy would hold the session up instead.
- **INTERFACES' LAN rule** also counts `pdp_ip*` (cellular) as virtual.
- **SCTP** is minimal: one ordered reliable stream, at most 512 KB in
  flight within the page's window, a fixed 1 s retransmission timeout that
  backs off, gap-acknowledged chunks not sent again, no fast retransmit.

## Tests

From the repository root:

```sh
go test ./interop/swiftrelay/                                   # the host list
SWIFT_RELAY=1 go test -v -timeout 10m ./interop/swiftrelay/     # the relay itself (macOS)
```

The first checks that the rules between the `// BEGIN allow.internet` and
`// END allow.internet` lines of `wisp-relay.swift` are the
`allow.internet` rules of `templates/sideinstall.toml`; when they differ it
prints the lines to paste.

The second builds the relay with `swiftc -O` (`SWIFT_RELAY_BIN=<path>`
reuses a build, or a script that runs `swift wisp-relay.swift "$@"`), runs
it as a process whatever `--out` says, and drives it as the page does: pion
answers the offer the web app builds from the link, on the Mac's LAN
address, and speaks Wisp v2 with both extensions over the data channel. It
checks STATUS, PEERS (with a made-up iPhone registered on this Mac only),
the page's answer (below),
INTERFACES' `arrived`, listeners and the connections they accept (data both
ways, the page's last data before its CLOSE), refusals whatever `--out` says,
CONNECT to an echo server on the LAN address with more than a buffer's
worth of data, the stream-open confirmation and `0x44` for a closed port,
the kept link across restarts, and the handshake's failures. It sends real
announcements built like the engine's, for a test service type
(`_siw-swift-test._tcp`, not the pairing one), and follows them with
`dns-sd -B` and `dns-sd -L`: registered once despite repeats, on the chosen
interface, with the right port and TXT, updated, and withdrawn by the
goodbye, by closing the socket and by the page leaving. That puts the test
service on the LAN for a few seconds.

The answer tests put a small UDP forwarder between the page and the relay
that drops the page's packets until the relay has sent it one, as the
relay's host firewall would. The page's answer line is built from pion's
local description as `relay-rtc.ts`'s `answerText` builds it, with the
forwarder's address (under a `.local` name registered on this Mac only, and
next to one that doesn't resolve) as the page's candidate. The relay takes
it on standard input, knocks, and the channel opens and runs Wisp v2 with
the page's certificate checked. With another fingerprint in the answer the
relay refuses the page's certificate, and junk lines are noted and
ignored.

# wisp-relay.py: a Wisp relay for a-Shell on an iPhone

One Python file that makes an iPhone its own Wisp relay for Sideinstall Web,
in [a-Shell](https://holzschu.github.io/a-Shell_iOS/) (native CPython with
the `cryptography` module, which a-Shell ships). It is a port of the
iPad's [Swift relay](../swift/README.md): the same WebRTC entry (ICE-lite,
DTLS 1.2, SCTP, one pre-negotiated data channel carrying Wisp v2 with
WISPProxy's socket extension `0xF0` and relay information extension
`0xF1`), the same settings and the same log. It adds the
[WireGuard loop](../README.md#wireguard-loop---wg-key), so the WireGuard
app takes LocalDevVPN's place.

## In a-Shell

```sh
curl -O <where this file is published>/wisp-relay.py
python3 wisp-relay.py
```

With no arguments in a-Shell it:

- serves this device alone (`--in self`), with a link that keeps working
  (`--ice fixed`, kept in `~/Documents/.wisp-relay-rtc.json`);
- runs the WireGuard loop on UDP `127.0.0.1:51820`, with a key made once
  and kept in `~/Documents/.ashell-wg.json`, and writes the WireGuard app's
  config to `~/Documents/ashell-loop.conf`;
- keeps the page's IPAs in `~/Documents/Sideinstall` (the Files app shows
  it: On My iPhone › a-Shell › Sideinstall), so it reinstalls apps without
  the file being picked again and lists what is there to install
  ([IPA storage](../docs/storage.md); `--no-store` to keep none);
- opens Sideinstall Web in a-Shell's own browser with the link, so the page
  takes this relay as its connection.

It runs the same in a-Shell and a-Shell mini (both ship Python with
`cryptography`); each keeps its own `~/Documents`.

Once, in the WireGuard app: + › Create from file or archive › On My iPhone ›
a-Shell (or a-Shell mini) › `ashell-loop.conf` (`Address = 10.7.0.2/32`, the loop's public
key, `Endpoint = 127.0.0.1:51820`, `AllowedIPs = 10.7.0.1/32`). Turn that
tunnel on whenever the page installs: the page reaches this iPhone at
10.7.0.1, which the loop brings back to it as if from another host. Then, in
the page, pair (Devices › Add › Wireless Pair › Direct: it announces by
unicast to this iPhone itself) and install.

Keep a-Shell running. In the background iOS suspends it unless something
plays audio in it; a-Shell may play audio in the background, and a page in
its browser that plays a sound (even silence) keeps both the page and this
relay running while Settings is in front.

a-Shell percent-encodes a URL that has no `%` in it, `#` included, which
would break the link. The URL it is given writes each `:` of `relay=` as
`%3A`; the page decodes it.

The page may connect to the device's ports, Apple's hosts and the anisette
servers in `INTERNET_RULES` only. If the log says a host was blocked that
the page needs, run `python3 wisp-relay.py --allow-all`, or change the
file's second line to `ALLOW_ALL = True`: any host is then allowed, this
network's included.

## Elsewhere

The command line is the Swift relay's on a Mac, plus the loop's flags:

```
python3 wisp-relay.py [--out pair|sign|full | --allow-all] [--in self|lan|CIDRs] [--ice random|fixed]
                      [--port N] [--site URL] [--rtc-state FILE] [--rtc-rotate]
                      [--wg-key KEY] [--wg-peer KEY] [--wg-listen ADDR] [--no-wg] [--no-browser]
                      [--store DIR] [--no-store] [-v]
```

Outside a-Shell `--in` defaults to `lan`, and the loop runs only with
`--wg-key`. `--wg-peer` answers one public key only.

## Where it differs from the Swift relay

- **Sockets**: one UDP socket on each of this device's IPv4 addresses (so a
  page is answered from the address it used) and one on `0.0.0.0` for
  addresses that come later, such as the tunnel's; the list is read again
  every 30 seconds. Network interfaces are listed with `getifaddrs` through
  `ctypes`; where that fails, the default route's IPv4 stands in.
- **Bonjour**: Apple's `dns_sd` API through `ctypes`, as the Swift relay
  uses it: announcements are registered with Bonjour, PEERS browses the LAN,
  `.local` names in the page's answer are resolved. Without it (not
  Darwin, or no `ctypes`): announcements go to `224.0.0.251:5353` as they
  are (a-Shell may not be allowed to send multicast: pair by unicast),
  PEERS lists nothing, and `.local` names go to `getaddrinfo`.
- **SCTP checksums** of what arrives aren't checked: SCTP travels inside
  DTLS, whose AES-GCM already rejects anything damaged, and CRC32c is slow
  in Python. What it sends carries a checksum, as browsers check.
- **No QR code**: the link is printed (and, in a-Shell, opened).
- STATUS calls it `wisp-relay-python`.

## Tests

From the repository root, the Swift relay's tests drive this one too, through a
script that runs it:

```sh
printf '#!/bin/sh\nexec python3 -u "$PWD/python/wisp-relay.py" "$@"\n' > "${TMPDIR:-/tmp}/pyrelay.sh" && chmod +x "${TMPDIR:-/tmp}/pyrelay.sh"
SWIFT_RELAY=1 SWIFT_RELAY_BIN="${TMPDIR:-/tmp}/pyrelay.sh" go test -v -timeout 10m ./interop/swiftrelay/
```

All of them pass on macOS: STATUS, PEERS (Bonjour), the page's answer and
knocking, listeners and their connections, refusals, CONNECT with more than
a buffer's worth of data, Bonjour announcements, updates and withdrawals,
and the kept link. The WireGuard loop passes wireguard-go's handshake and a
50 MB echo through 10.7.0.1.

Untested: a-Shell itself (`ctypes` and `dns_sd` there, `internalbrowser`
with the site, the page's WebRTC in a-Shell's WKWebView, keeping it running),
and throughput on an iPhone.

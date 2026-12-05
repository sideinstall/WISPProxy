# IPA storage

A relay can keep a folder of IPAs for the page (`wispproxy --store DIR`;
the Python relay in a-Shell and the Swift relay in Swift Playgrounds keep
one by default). The page stores the IPAs it installs from a file there, so
it can sign and install an app again (other entitlements, a refresh that
needs a reinstall) without the file being picked again, and it lists the
IPAs in the folder, including ones put there by hand, to install.

## Where the page finds it

A Wisp CONNECT (TCP) to `storage.sideinstall.invalid` port 80 is served by
the relay itself, over the stream: there is no socket, so nothing on the
host or the network can reach the folder, and no allow rule has to let the
page in to loopback. `.invalid` never resolves (RFC 6761), so the name
can't mean anything else. Any other port of that name, or a relay without
storage, closes the stream with `0x48` (blocked). A relay that only pairs
(`--out pair`) keeps no storage.

- STATUS says `"storage": true` when the relay keeps one.
- The relay's settings link (`#/settings?relay=…&rtc=…`) ends with
  `&store=relay` when it keeps one: the page then turns its storage on,
  as `http://storage.sideinstall.invalid/`.

## What it answers

One HTTP/1.1 request per stream, answered with `Connection: close`, after
which the relay closes the stream (`0x02`). The WebDAV methods the page
uses:

| Method | Answer |
|---|---|
| `OPTIONS` | 200, `DAV: 1` |
| `PROPFIND` (`Depth: 0` or `1`) | 207 multistatus: `href`, `displayname`, `resourcetype`, `getcontentlength`, `getlastmodified` |
| `GET`, `HEAD` | 200 with the file (405 for a folder) |
| `PUT` (`Content-Length`) | 201 new, 204 replaced; 409 without the folder; the body goes to a temporary file that takes the name only once it is whole |
| `DELETE` | 204 (a folder with what it holds) |
| `MKCOL` | 201; 405 if it exists, 409 without the parent |

Others get 405. Names that start with a dot are refused (403) and left out
of listings: the relay's own files, and uploads in progress
(`.put-<random>`). A chunked body gets 411.

wispproxy serves it with `golang.org/x/net/webdav` (PUT through the
temporary file); the Python and Swift relays answer these methods
themselves. `interop/swiftrelay`'s `TestSwiftRelayStorage` drives either
over WebRTC as the page does.

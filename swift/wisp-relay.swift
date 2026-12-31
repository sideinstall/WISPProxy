let allowAll = false // true: let the page connect to any host, port and address (the same as --allow-all)

// Sideinstall Web: a Wisp relay for an iPad, in one Swift file.
//
// Run it in Swift Playgrounds on an iPad: paste this whole file into a new
// playground and run it (allow Local Network access when asked). Keep
// Swift Playgrounds in the foreground while the page uses it.
//
// On a Mac, run WISPProxy instead (`wispproxy`, with the same settings).
// `swift wisp-relay.swift` works there too, for development and testing.
//
// Settings: allowAll above, and the rest just below (on a Mac, --allow-all,
// --out, --in, --ice and --wg-key):
//
// - What it does for the page (chosenOutbound). `.pair`: the page listens
//   for the iPhone here (TCP port 50890, or one the system picks) and
//   announces itself, by unicast to the iPhone's port 5353 or through
//   Bonjour, so Settings › Privacy & Security › Developer Mode lists
//   "Pair with …"; it connects nowhere for the page. `.sign` (the
//   default): pairing, and the page's Wisp relay (Settings › Connection),
//   with no Tailscale: TCP to private addresses on ports 49152-65535 except
//   62078 (the device's pairing and tunnel listeners; 10.7.0.1, which
//   LocalDevVPN loops back to this iPad, among them) and to the Apple and
//   anisette hosts of WISPProxy's sideinstall template. `.full`: anything;
//   allowAll, on this file's first line, is the short way to it, for when
//   a host the page needs is refused (an anisette server of your own, say).
// - Whom it serves (chosenInbound). `.lan` (the default): an iPhone next to
//   this iPad scans the QR code it shows, and the page connects straight
//   over the LAN (WebRTC), with no certificate. `.thisDevice`: only the
//   page on this iPad, which opens the link (it lists 10.7.0.1 first) and
//   installs onto this iPad through the WireGuard loop below (or
//   LocalDevVPN): in the relay's own browser (Open here), or in Safari
//   with the playground and Safari side by side.
// - The link's password (chosenICE): new on every run, or kept so the link
//   keeps working; kept by default for `.thisDevice` only.
// - The WireGuard loop (chosenWireGuard), in place of LocalDevVPN: on by
//   default for `.thisDevice`. A WireGuard peer on 127.0.0.1:51820 that
//   sends every packet of the WireGuard app's tunnel back with source and
//   destination swapped, so this device reaches itself at 10.7.0.1.
//
// The page reaches it over WebRTC only (UDP 50891). This side is ICE-lite:
// its offer is in the QR code (ICE ufrag and password, and the SHA-256 of
// its certificate), the page answers and checks in, and the answer never
// has to come back. DTLS 1.2 with this side the server, then SCTP with one
// pre-negotiated data channel (id 0) carrying Wisp v2, with WISPProxy's
// socket extension (0xF0) and relay information extension (0xF1): the
// contract is WISPProxy's docs/sockets.md, and swift/README.md says where
// this relay differs. One file, nothing but Apple's frameworks.
//
// When this device lets nothing in (a firewall), the page's checks never
// arrive, and after a few seconds the page shows its answer: a line that
// starts with siw-answer: and its QR code. Give it to the relay (on an
// iPad: Scan answer, or paste it into the field; on a Mac: paste it into
// the terminal): the relay sends checks to the page, which opens the way
// for the page's own, and from then on only that page's certificate is
// taken for it.

import CoreImage
import CryptoKit
import Foundation
import Network
import dnssd
#if canImport(PlaygroundSupport)
import PlaygroundSupport
import SwiftUI
#if canImport(UIKit)
import AVFoundation
import UIKit
import WebKit
#endif
#endif

// MARK: - Settings: change these, then run

/// What the relay does for the page. `.pair`: lets it pair an iPhone, and
/// connects nowhere for it. `.sign`: pairing, and installing: the device's
/// ports (49152-65535 but 62078) on private, carrier-grade NAT, ULA and
/// link-local addresses (10.7.0.1, LocalDevVPN's loop to this device,
/// among them), and Apple's sign-in, developer and anisette hosts. `.full`:
/// anything, anywhere; allowAll, on the first line, picks it whatever this
/// says. For rules of your own, edit dialPlan() below.
let chosenOutbound = Outbound.sign
/// Whom it serves: whose WebRTC checks are answered, and who may connect to
/// the page's listeners. `.thisDevice`: only this device (a page in Safari
/// on this iPad, with LocalDevVPN connected): loopback, its own addresses
/// and 10.7.0.1. `.lan`: any local address, such as an iPhone next to this
/// iPad. `.cidrs(["192.168.1.0/24"])`: the addresses listed.
let chosenInbound = Inbound.lan
/// The link's password (ICE credentials and certificate). `.random`: new
/// on every run. `.fixed`: kept from run to run (in this app's settings,
/// UserDefaults), so the link keeps working. nil: `.fixed` for
/// `.thisDevice` (no one else can use its link), `.random` otherwise.
let chosenICE: ICEMode? = nil
/// The UDP port the page reaches this relay on.
let chosenPort: UInt16 = 50891
/// The WireGuard loop, in place of LocalDevVPN: a WireGuard peer on this
/// device (UDP 127.0.0.1:51820) for the WireGuard app's tunnel. It sends
/// every packet back with its source and destination swapped, so the page
/// reaches this device at 10.7.0.1. Its keys are made once and kept (in
/// this app's settings); share its config to the WireGuard app once (the
/// button under the link). nil: on for `.thisDevice`, off otherwise.
let chosenWireGuard: Bool? = nil
/// The IPA storage: a folder the page keeps IPAs in, so it reinstalls an
/// app without the file being picked again (WebDAV the page reaches through
/// this relay; nothing listens for it). nil: on in Swift Playgrounds (this
/// playground's Documents/Sideinstall), off otherwise.
let chosenStorage: Bool? = nil

// MARK: - Basics

enum Outbound: String { case pair, sign, full }
enum Inbound: Equatable {
    case thisDevice, lan, cidrs([String])
    /// As STATUS says it: self, lan or custom.
    var label: String {
        switch self {
        case .thisDevice: return "self"
        case .lan: return "lan"
        case .cidrs: return "custom"
        }
    }
}
enum ICEMode: String { case random, fixed }

let relayVersion = "1.3.0"
let queue = DispatchQueue(label: "sideinstall.wisp-relay")

/// The page the link opens: --site URL, else $SIW_SITE, else the site this
/// copy came from (a site publishing Sideinstall Web writes itself here).
func publishedSite() -> String {
    if let s = ProcessInfo.processInfo.environment["SIW_SITE"], s.hasPrefix("https://") || s.hasPrefix("http://") { return s }
    return "https://sideinstall.github.io/" // published-site
}

/// Limits, as WISPProxy's defaults.
let wispBuffer: UInt32 = 128 // packets per stream, the initial CONTINUE
let maxStreams = 256
let maxListeners = 8
let maxUdpSockets = 8
let maxNewStreamsPerSecond = 500.0
let connectTimeout = 2.0 // seconds
let maxPages = 32
let readChunk = 32 * 1024 // largest DATA payload sent to the page

/// Where a page finds the IPA storage: the relay serves it over the
/// stream itself. ".invalid" never resolves, so the name means nothing else.
let storageHost = "storage.sideinstall.invalid"
let storagePort: UInt16 = 80
let storageHeadMax = 64 * 1024 // a request's head
let storageBodyMax = 1 << 20 // a request's body, but a PUT's

struct Options {
    var outbound = allowAll ? Outbound.full : chosenOutbound
    var inbound = chosenInbound
    var ice = chosenICE
    var port = chosenPort
    var site = publishedSite()
    var stateFile: String?
    var rotate = false
    var verbose = false
    var wireGuard = chosenWireGuard
    var wgKey: String?
    var wgPeer: String?
    var wgListen = "127.0.0.1:51820"
    var storage = chosenStorage
    var storeDir: String?

    /// The folder the page keeps IPAs in, or nil. A relay that only pairs
    /// installs nothing.
    var storageFolder: String? {
        guard outbound != .pair else { return nil }
        if let storeDir { return URL(fileURLWithPath: (storeDir as NSString).expandingTildeInPath).standardizedFileURL.path }
        #if canImport(PlaygroundSupport)
        let on = storage ?? true
        #else
        let on = storage ?? false
        #endif
        guard on, let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else { return nil }
        return docs.appendingPathComponent("Sideinstall").path
    }

    /// The WireGuard loop: as chosen, else with --wg-key, else (in a
    /// playground) for this device alone.
    var wgOn: Bool {
        if let wireGuard { return wireGuard }
        if wgKey != nil { return true }
        #if canImport(PlaygroundSupport)
        return inbound == .thisDevice
        #else
        return false
        #endif
    }

    /// --ice, or its default: fixed for this device alone (or a state file).
    var fixedICE: Bool { (ice ?? (inbound == .thisDevice || stateFile != nil ? .fixed : .random)) == .fixed }
}

let usage = """
Usage: swift wisp-relay.swift [--out pair|sign|full | --allow-all] [--in self|lan|CIDRs] [--ice random|fixed] [options]

A Wisp relay for Sideinstall Web that a page reaches over WebRTC on this
LAN. It is made for an iPad (Swift Playgrounds); on a Mac, run WISPProxy
(wispproxy, with the same --out, --in and --ice): this works there for
development and testing.

  --out WHAT        what it does for the page: pair (connecting nowhere), sign (pairing and
                    installing; default) or full (anything anywhere)
  --allow-all       the same as --out full: when a host the page needs is refused, such as an
                    anisette server of your own (or set allowAll = true on this file's first line)
  --in WHO          whom it serves: self (this device: the link lists 10.7.0.1, LocalDevVPN's,
                    first), lan (any local address; default) or comma-separated CIDRs
  --ice MODE        the link's password: random (new on every run) or fixed (kept);
                    default fixed with --in self, random otherwise
  --port N          UDP port the page connects to (default \(chosenPort))
  --site URL        the page the link opens (default $SIW_SITE, else the site this copy came from)
  --rtc-state FILE  keep the link's credentials in FILE (for testing)
  --rtc-fresh       a new link this run, kept nowhere
  --rtc-rotate      a new link this run, kept for the next ones
  --wg-key KEY      answer WireGuard on --wg-listen with this private key (base64), sending every
                    packet back with source and destination swapped, as LocalDevVPN does: the
                    WireGuard app (Endpoint 127.0.0.1:51820, AllowedIPs 10.7.0.1/32) then reaches
                    this device at 10.7.0.1
  --wg-peer KEY     with --wg-key, answer only this public key (the WireGuard app's)
  --wg-listen ADDR  IPv4 address and UDP port for --wg-key (default 127.0.0.1:51820)
  --store DIR       keep the page's IPAs in DIR, so it reinstalls an app without the file being
                    picked again (in Swift Playgrounds: its Documents/Sideinstall)
  --no-store        keep no IPAs
  -v, --verbose     log every stream
  -h, --help        this help

The link is new on every run with --pairing, and kept (in UserDefaults) with
--full. It holds the relay's password: treat it like one.

If the page shows its answer (a line that starts with siw-answer:), paste it
here and press Enter.
"""

func parseOptions() -> Options {
    var o = Options()
    #if !canImport(PlaygroundSupport)
    var args = Array(CommandLine.arguments.dropFirst())
    func bad(_ text: String) -> Never {
        FileHandle.standardError.write(Data("wisp-relay: \(text)\n\n\(usage)\n".utf8))
        exit(2)
    }
    func value(_ flag: String) -> String {
        guard !args.isEmpty else { bad("\(flag) needs a value") }
        return args.removeFirst()
    }
    while !args.isEmpty {
        let arg = args.removeFirst()
        switch arg {
        case "--out":
            guard let out = Outbound(rawValue: value(arg)) else { bad("--out takes pair, sign or full") }
            o.outbound = out
        case "--allow-all": o.outbound = .full
        case "--in":
            let v = value(arg)
            switch v {
            case "self": o.inbound = .thisDevice
            case "lan": o.inbound = .lan
            default:
                let list = v.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                guard !list.isEmpty, list.allSatisfy({ Cidr.parse($0) != nil }) else { bad("--in takes self, lan or CIDRs like 192.168.1.0/24") }
                o.inbound = .cidrs(list)
            }
        case "--ice":
            guard let m = ICEMode(rawValue: value(arg)) else { bad("--ice takes random or fixed") }
            o.ice = m
        case "--port":
            guard let p = UInt16(value(arg)), p > 0 else { bad("--port takes a port number") }
            o.port = p
        case "--site":
            let s = value(arg)
            guard s.hasPrefix("https://") || s.hasPrefix("http://") else { bad("--site takes an http or https URL") }
            o.site = s
        case "--rtc-state": o.stateFile = value(arg)
        case "--rtc-rotate": o.rotate = true
        case "--wg-key":
            let k = value(arg)
            guard WGKey.parse(k) != nil else { bad("--wg-key takes a WireGuard private key (44 characters of base64)") }
            o.wgKey = k
        case "--wg-peer":
            let k = value(arg)
            guard WGKey.parse(k) != nil else { bad("--wg-peer takes a WireGuard public key (44 characters of base64)") }
            o.wgPeer = k
        case "--wg-listen":
            let v = value(arg)
            guard splitIPv4Port(v) != nil else { bad("--wg-listen takes an IPv4 address and port, like 127.0.0.1:51820") }
            o.wgListen = v
        case "--store":
            o.storeDir = value(arg)
            o.storage = true
        case "--no-store":
            o.storeDir = nil
            o.storage = false
        case "-v", "--verbose": o.verbose = true
        case "-h", "--help":
            print(usage)
            exit(0)
        default: bad("unknown option \(arg)")
        }
    }
    if o.wgKey == nil && (o.wgPeer != nil || o.wgListen != "127.0.0.1:51820") {
        bad("--wg-peer and --wg-listen go with --wg-key")
    }
    if o.storeDir != nil && o.outbound == .pair {
        bad("--store: a relay that only pairs (--out pair) installs nothing")
    }
    #endif
    return o
}

nonisolated(unsafe) var options = Options()

// MARK: - Output

/// The local time, HH:MM:SS.
func clock() -> String {
    var now = time(nil), t = tm()
    localtime_r(&now, &t)
    return String(format: "%02d:%02d:%02d", t.tm_hour, t.tm_min, t.tm_sec)
}

/// A line for the person running this (also shown in the playground).
func say(_ text: String) {
    print(text)
    fflush(stdout)
    #if canImport(PlaygroundSupport)
    DispatchQueue.main.async {
        screen.lines.append(text)
        if screen.lines.count > 300 { screen.lines.removeFirst(screen.lines.count - 300) }
    }
    #endif
}

func log(_ text: String) { say("\(clock()) \(text)") }

func vlog(_ text: String) { if options.verbose { log(text) } }

// MARK: - Bytes

typealias Bytes = [UInt8]

extension Array where Element == UInt8 {
    // Big-endian: STUN, DTLS, SCTP and DNS.
    func u16(_ i: Int) -> Int { Int(self[i]) << 8 | Int(self[i + 1]) }
    func u24(_ i: Int) -> Int { Int(self[i]) << 16 | Int(self[i + 1]) << 8 | Int(self[i + 2]) }
    func u32(_ i: Int) -> UInt32 {
        UInt32(self[i]) << 24 | UInt32(self[i + 1]) << 16 | UInt32(self[i + 2]) << 8 | UInt32(self[i + 3])
    }
    mutating func put16(_ v: Int) { append(contentsOf: [UInt8(v >> 8 & 0xff), UInt8(v & 0xff)]) }
    mutating func put24(_ v: Int) { append(contentsOf: [UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)]) }
    mutating func put32(_ v: UInt32) {
        append(contentsOf: [UInt8(v >> 24 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)])
    }
    mutating func pad4() { while count % 4 != 0 { append(0) } }
    // Little-endian: Wisp.
    func le16(_ i: Int) -> UInt16 { UInt16(self[i]) | UInt16(self[i + 1]) << 8 }
    func le32(_ i: Int) -> UInt32 {
        UInt32(self[i]) | UInt32(self[i + 1]) << 8 | UInt32(self[i + 2]) << 16 | UInt32(self[i + 3]) << 24
    }
    mutating func putLE16(_ v: UInt16) { append(contentsOf: [UInt8(v & 0xff), UInt8(v >> 8)]) }
    mutating func putLE32(_ v: UInt32) {
        append(contentsOf: [UInt8(v & 0xff), UInt8(v >> 8 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 24)])
    }
}

func randomBytes(_ n: Int) -> Bytes {
    var g = SystemRandomNumberGenerator()
    return (0..<n).map { _ in UInt8.random(in: 0...255, using: &g) }
}

func randomU32() -> UInt32 { randomBytes(4).u32(0) }

/// Letters and digits (ICE's ufrag and password).
func randomToken(_ n: Int) -> String {
    let chars = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
    var g = SystemRandomNumberGenerator()
    return String((0..<n).map { _ in chars[Int.random(in: 0..<chars.count, using: &g)] })
}

func base64url(_ b: Bytes) -> String {
    Data(b).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

/// Eight tables of 256 for a CRC eight bytes at a time ("slicing by 8"):
/// table k (at k * 256) is the CRC of a byte followed by k zero bytes.
func crcTable(_ poly: UInt32) -> [UInt32] {
    var t = [UInt32](repeating: 0, count: 8 * 256)
    for i in 0..<256 {
        var c = UInt32(i)
        for _ in 0..<8 { c = c & 1 != 0 ? poly ^ (c >> 1) : c >> 1 }
        t[i] = c
    }
    for i in 256..<2048 { t[i] = t[i - 256] >> 8 ^ t[Int(t[i - 256] & 0xff)] }
    return t
}

let crc32Table = crcTable(0xEDB8_8320) // STUN's FINGERPRINT
let crc32cTable = crcTable(0x82F6_3B78) // SCTP's checksum

/// Eight bytes a turn: besides being faster, few statements per byte keep
/// the relay usable with Swift Playgrounds' Enable Results on, which logs
/// every statement a loop runs (three a byte with the plain loop).
func crc(_ table: [UInt32], _ data: Bytes) -> UInt32 {
    var c: UInt32 = ~0
    table.withUnsafeBufferPointer { t in
        data.withUnsafeBytes { d in
            let whole = d.count - d.count % 8
            for i in stride(from: 0, to: whole, by: 8) {
                let a: UInt32 = c ^ d.loadUnaligned(fromByteOffset: i, as: UInt32.self).littleEndian
                let b: UInt32 = d.loadUnaligned(fromByteOffset: i + 4, as: UInt32.self).littleEndian
                let high: UInt32 = t[1792 + Int(a & 0xff)] ^ t[1536 + Int(a >> 8 & 0xff)] ^ t[1280 + Int(a >> 16 & 0xff)] ^ t[1024 + Int(a >> 24)]
                c = high ^ t[768 + Int(b & 0xff)] ^ t[512 + Int(b >> 8 & 0xff)] ^ t[256 + Int(b >> 16 & 0xff)] ^ t[Int(b >> 24)]
            }
            for i in whole..<d.count { c = t[Int((c ^ UInt32(d[i])) & 0xff)] ^ (c >> 8) }
        }
    }
    return ~c
}

/// Serial number arithmetic for 32-bit sequence numbers.
func after(_ a: UInt32, _ b: UInt32) -> Bool { a != b && a &- b < 1 << 31 }

/// A flag that callbacks on the relay's queue share.
final class Flag: @unchecked Sendable { var on = false }

// MARK: - Addresses

/// An IP address: 4 bytes (IPv4-mapped IPv6 is taken as IPv4) or 16, and
/// for IPv6 maybe a zone (an interface name).
struct IP: Hashable, CustomStringConvertible {
    let bytes: Bytes
    var zone = ""

    init(bytes: Bytes, zone: String = "") {
        if bytes.count == 16 && bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xff && bytes[11] == 0xff {
            self.bytes = Array(bytes[12...])
        } else {
            self.bytes = bytes
            self.zone = bytes.count == 16 ? zone : ""
        }
    }

    /// An address as a page writes it: IPv6 maybe in brackets, maybe with a zone.
    static func parse(_ text: String) -> IP? {
        var t = text
        if t.count > 2 && t.hasPrefix("[") && t.hasSuffix("]") { t = String(t.dropFirst().dropLast()) }
        var zone = ""
        if let pct = t.firstIndex(of: "%") {
            zone = String(t[t.index(after: pct)...])
            t = String(t[..<pct])
            if zone.isEmpty { return nil }
        }
        if zone.isEmpty && !t.contains(":") {
            var a = in_addr()
            guard inet_pton(AF_INET, t, &a) == 1 else { return nil }
            return IP(bytes: withUnsafeBytes(of: &a) { Bytes($0) })
        }
        var a6 = in6_addr()
        guard inet_pton(AF_INET6, t, &a6) == 1 else { return nil }
        let ip = IP(bytes: withUnsafeBytes(of: &a6) { Bytes($0) }, zone: zone)
        return ip.isV4 && !zone.isEmpty ? nil : ip
    }

    var isV4: Bool { bytes.count == 4 }
    var unzoned: IP { IP(bytes: bytes) }

    /// Without the zone.
    var plain: String {
        var out = [CChar](repeating: 0, count: 64)
        var b = bytes
        _ = b.withUnsafeMutableBytes { inet_ntop(isV4 ? AF_INET : AF_INET6, $0.baseAddress, &out, socklen_t(out.count)) }
        return out.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    }

    var description: String { zone.isEmpty ? plain : "\(plain)%\(zone)" }
    /// For "address:port".
    var hostText: String { isV4 ? description : "[\(description)]" }

    var isLoopback: Bool { isV4 ? bytes[0] == 127 : bytes == Bytes(repeating: 0, count: 15) + [1] }
    var isPrivate: Bool {
        isV4 ? bytes[0] == 10 || (bytes[0] == 172 && bytes[1] & 0xf0 == 16) || (bytes[0] == 192 && bytes[1] == 168)
             : bytes[0] & 0xfe == 0xfc // ULA
    }
    var isLinkLocal: Bool { isV4 ? bytes[0] == 169 && bytes[1] == 254 : bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80 }
    var isCGNAT: Bool { isV4 && bytes[0] == 100 && bytes[1] & 0xc0 == 64 }
    var isMulticast: Bool { isV4 ? bytes[0] & 0xf0 == 224 : bytes[0] == 0xff }
    var isUnspecified: Bool { bytes.allSatisfy { $0 == 0 } }
    /// "Local": private, link-local, carrier-grade NAT or loopback. Who may
    /// connect in, and who may check in over WebRTC.
    var isLocal: Bool { isPrivate || isLinkLocal || isLoopback || isCGNAT }

    /// On the public internet (WISPProxy's config.IsPublicAddress): what a
    /// host name may be dialed at, so a name can't lead back into the LAN.
    var isPublic: Bool {
        if isV4 { return IP.publicV4(bytes) }
        let seg = { (i: Int) -> Int in Int(self.bytes[2 * i]) << 8 | Int(self.bytes[2 * i + 1]) }
        if seg(0) == 0x64 && seg(1) == 0xff9b && (2...5).allSatisfy({ seg($0) == 0 }) { // NAT64
            return IP.publicV4(Array(bytes[12...]))
        }
        return seg(0) & 0xe000 == 0x2000 && !(seg(0) == 0x2001 && seg(1) == 0x0db8)
    }

    /// The IPv4 blocks that aren't public: this network, private, loopback,
    /// link-local, multicast and reserved, documentation, shared (carrier-
    /// grade NAT), IETF protocol assignments and benchmarking. (A list, not
    /// one expression: that took Swift Playgrounds' type checker too long.)
    static let specialV4: [Cidr] = [
        Cidr(ip: IP(bytes: [0, 0, 0, 0]), bits: 8),
        Cidr(ip: IP(bytes: [10, 0, 0, 0]), bits: 8),
        Cidr(ip: IP(bytes: [172, 16, 0, 0]), bits: 12),
        Cidr(ip: IP(bytes: [192, 168, 0, 0]), bits: 16),
        Cidr(ip: IP(bytes: [127, 0, 0, 0]), bits: 8),
        Cidr(ip: IP(bytes: [169, 254, 0, 0]), bits: 16),
        Cidr(ip: IP(bytes: [224, 0, 0, 0]), bits: 4),
        Cidr(ip: IP(bytes: [240, 0, 0, 0]), bits: 4),
        Cidr(ip: IP(bytes: [192, 0, 2, 0]), bits: 24),
        Cidr(ip: IP(bytes: [198, 51, 100, 0]), bits: 24),
        Cidr(ip: IP(bytes: [203, 0, 113, 0]), bits: 24),
        Cidr(ip: IP(bytes: [100, 64, 0, 0]), bits: 10),
        Cidr(ip: IP(bytes: [192, 0, 0, 0]), bits: 24),
        Cidr(ip: IP(bytes: [198, 18, 0, 0]), bits: 15),
    ]

    static func publicV4(_ o: Bytes) -> Bool {
        let ip = IP(bytes: o)
        return !specialV4.contains { $0.contains(ip) }
    }

    static let mdnsGroup = IP(bytes: [224, 0, 0, 251])
    /// LocalDevVPN loops it back to this device through its tunnel.
    static let localDevVPN = IP(bytes: [10, 7, 0, 1])
}

/// An address block, for --in's CIDRs.
struct Cidr {
    let ip: IP
    let bits: Int
    static func parse(_ text: String) -> Cidr? {
        let parts = text.split(separator: "/", maxSplits: 1).map(String.init)
        guard let ip = IP.parse(parts[0]) else { return nil }
        let max = ip.isV4 ? 32 : 128
        guard let bits = parts.count == 2 ? Int(parts[1]) : max, bits >= 0, bits <= max else { return nil }
        return Cidr(ip: ip.unzoned, bits: bits)
    }
    func contains(_ other: IP) -> Bool {
        guard other.isV4 == ip.isV4 else { return false }
        let a = ip.bytes, b = other.unzoned.bytes
        var left = bits
        for k in 0..<a.count where left > 0 {
            let take = min(8, left)
            let mask = UInt8(truncatingIfNeeded: 0xff << (8 - take))
            if a[k] & mask != b[k] & mask { return false }
            left -= take
        }
        return true
    }
}

func ipFromSockaddr(_ sa: UnsafePointer<sockaddr>) -> IP? {
    switch Int32(sa.pointee.sa_family) {
    case AF_INET:
        return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { p in
            var a = p.pointee.sin_addr
            return IP(bytes: withUnsafeBytes(of: &a) { Bytes($0) })
        }
    case AF_INET6:
        return sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { p in
            var a = p.pointee.sin6_addr
            var b = withUnsafeBytes(of: &a) { Bytes($0) }
            if b[0] == 0xfe && b[1] & 0xc0 == 0x80 { b[2] = 0; b[3] = 0 } // the KAME scope inside link-local addresses
            return IP(bytes: b)
        }
    default:
        return nil
    }
}

func nwHost(_ ip: IP) -> NWEndpoint.Host {
    if ip.isV4, let a = IPv4Address(Data(ip.bytes)) { return .ipv4(a) }
    if let a = IPv6Address(ip.description) { return .ipv6(a) }
    return NWEndpoint.Host(ip.description)
}

/// The address and port of an endpoint; a link-local IPv6 address keeps its zone.
func endpointIP(_ e: NWEndpoint?) -> (ip: IP, port: UInt16)? {
    guard let e, case .hostPort(let host, let port) = e else { return nil }
    switch host {
    case .ipv4(let a):
        return (IP(bytes: Bytes(a.rawValue)), port.rawValue)
    case .ipv6(let a):
        let ip = IP(bytes: Bytes(a.rawValue))
        let zone = ip.isLinkLocal ? (a.interface?.name ?? "") : ""
        return (IP(bytes: ip.bytes, zone: zone), port.rawValue)
    case .name(let name, _):
        return IP.parse(name).map { ($0, port.rawValue) }
    @unknown default:
        return nil
    }
}

// MARK: - Interfaces

/// One of the host's up, non-loopback interfaces.
struct Iface {
    let name: String
    let index: Int
    let flags: Int32
    var addrs: [(ip: IP, prefix: Int)] = []

    static let virtualPrefixes = ["lo", "utun", "tun", "tap", "tailscale", "wg", "zt", "docker", "br-", "veth", "virbr",
                                  "awdl", "llw", "anpi", "bridge", "gif", "stf", "ipsec", "ppp", "pdp_ip"]

    /// The LAN rule (WISPProxy's netif): up, multicast, not loopback or
    /// point-to-point, not a tunnel or virtual interface by name, with a
    /// private IPv4 address.
    var lan: Bool {
        flags & Int32(IFF_MULTICAST) != 0 && flags & Int32(IFF_LOOPBACK | IFF_POINTOPOINT) == 0 &&
            !Iface.virtualPrefixes.contains(where: name.lowercased().hasPrefix) &&
            addrs.contains { $0.ip.isV4 && $0.ip.isPrivate }
    }

    /// IPv4 addresses a host on its LAN could reach it at.
    var ipv4: [IP] { addrs.map { $0.ip }.filter { $0.isV4 && !$0.isLinkLocal && !$0.isUnspecified && !$0.isLoopback } }
}

func prefixLength(_ mask: UnsafePointer<sockaddr>, v4: Bool) -> Int {
    let len = Int(mask.pointee.sa_len)
    let (offset, count) = v4 ? (4, 4) : (8, 16)
    let raw = UnsafeRawPointer(mask)
    var bits = 0
    for i in 0..<count {
        let b: UInt8 = offset + i < len ? raw.load(fromByteOffset: offset + i, as: UInt8.self) : 0
        if b == 0xff {
            bits += 8
            continue
        }
        bits += (~b).leadingZeroBitCount
        break
    }
    return bits
}

func listInterfaces() -> [Iface] {
    var out: [Iface] = []
    var at: [String: Int] = [:]
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0 else { return [] }
    defer { freeifaddrs(list) }
    var cursor = list
    while let entry = cursor?.pointee {
        defer { cursor = entry.ifa_next }
        let flags = Int32(entry.ifa_flags)
        guard flags & Int32(IFF_UP) != 0, flags & Int32(IFF_LOOPBACK) == 0 else { continue }
        let name = String(cString: entry.ifa_name)
        if at[name] == nil {
            at[name] = out.count
            out.append(Iface(name: name, index: Int(if_nametoindex(name)), flags: flags))
        }
        guard let addr = entry.ifa_addr, let ip = ipFromSockaddr(addr) else { continue }
        let prefix = entry.ifa_netmask.map { prefixLength($0, v4: ip.isV4) } ?? (ip.isV4 ? 32 : 128)
        if !out[at[name]!].addrs.contains(where: { $0.ip == ip }) { out[at[name]!].addrs.append((ip, prefix)) }
    }
    return out
}

/// Where the link points: the LAN interfaces' IPv4 addresses.
func linkAddresses(_ ifaces: [Iface] = listInterfaces()) -> [String] {
    var out: [String] = []
    for i in ifaces where i.lan {
        for a in i.ipv4 where !out.contains(a.description) { out.append(a.description) }
    }
    return out
}

/// An interface by name or by one of its IPv4 addresses: its index.
func interfaceIndex(_ text: String) -> UInt32? {
    let byName = if_nametoindex(text)
    if byName != 0 { return byName }
    if let ip = IP.parse(text), ip.isV4 {
        for i in listInterfaces() where i.addrs.contains(where: { $0.ip == ip }) { return UInt32(i.index) }
    }
    return nil
}

// MARK: - Rules

// The allow.internet rules of WISPProxy's templates/sideinstall.toml: the
// hosts a full relay dials for the page. Keep them as they are there
// (interop/swiftrelay's test compares them).
// BEGIN allow.internet
let internetRules: [(hosts: [String], ports: [String])] = [
    (hosts: ["gsa.apple.com", "developerservices2.apple.com"], ports: ["443"]),
    (hosts: ["apps.mzstatic.com"], ports: ["443"]),
    (hosts: ["new.ani.sidestore.io", "win.ani.sidestore.io", "mac-ani.jkcoxson.com"], ports: ["443"]),
]
// END allow.internet

/// "443" or "49152-65535".
func portInRange(_ port: UInt16, _ range: String) -> Bool {
    let parts = range.split(separator: "-").map { UInt16($0.trimmingCharacters(in: .whitespaces)) }
    if parts.count == 1, let p = parts[0] { return port == p }
    if parts.count == 2, let lo = parts[0], let hi = parts[1] { return lo <= port && port <= hi }
    return false
}

/// A host name as WISPProxy compares them: lower case, no trailing dot,
/// letters, digits, `-` and dots; nil if it isn't one.
func normalizeHost(_ host: String) -> String? {
    var h = host.trimmingCharacters(in: .whitespaces).lowercased()
    if h.hasSuffix(".") { h.removeLast() }
    guard !h.isEmpty, IP.parse(h) == nil, h.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({ !$0.isEmpty }),
          h.unicodeScalars.allSatisfy({ ($0.isASCII && CharacterSet.alphanumerics.contains($0)) || $0 == "-" || $0 == "." })
    else { return nil }
    return h
}

/// A rule's host pattern: a name, or one `*` in its leftmost label that
/// never crosses a dot.
func hostMatches(_ pattern: String, _ host: String) -> Bool {
    let p = pattern.lowercased()
    guard let dot = p.firstIndex(of: ".") else { return false }
    let first = String(p[..<dot]), rest = String(p[p.index(after: dot)...])
    if first == "*" { return host.count > rest.count + 1 && host.hasSuffix("." + rest) }
    guard let hdot = host.firstIndex(of: "."), String(host[host.index(after: hdot)...]) == rest else { return false }
    let head = String(host[..<hdot])
    guard let star = first.firstIndex(of: "*") else { return head == first }
    let pre = String(first[..<star]), post = String(first[first.index(after: star)...])
    return head.count >= pre.count + post.count && head.hasPrefix(pre) && head.hasSuffix(post)
}

func internetAllowed(_ host: String, _ port: UInt16) -> Bool {
    internetRules.contains { rule in
        rule.ports.contains { portInRange(port, $0) } && rule.hosts.contains { hostMatches($0, host) }
    }
}

/// This device's own addresses and the networks they are on, re-read at
/// most every few seconds.
nonisolated(unsafe) var ownAddresses: (at: Date, ips: Set<IP>, nets: [Cidr]) = (.distantPast, [], [])

func noteOwnAddresses() {
    guard Date().timeIntervalSince(ownAddresses.at) > 5 else { return }
    let addrs = listInterfaces().flatMap { $0.addrs }
    // Networks no wider than /8 (IPv4) or /32 (IPv6), loopback aside.
    let nets = addrs.filter { !$0.ip.isLoopback && $0.prefix >= ($0.ip.isV4 ? 8 : 32) }
        .map { Cidr(ip: $0.ip.unzoned, bits: $0.prefix) }
    ownAddresses = (Date(), Set(addrs.map { $0.ip.unzoned }), nets)
}

/// Whether ip is on one of this device's own networks: local too, so a LAN
/// that hands out public addresses (a campus Wi-Fi, say) works like a
/// private one.
func onOwnNetwork(_ ip: IP) -> Bool {
    noteOwnAddresses()
    return ownAddresses.nets.contains { $0.contains(ip) }
}

/// Whether ip is this device itself: loopback, one of its addresses, or
/// 10.7.0.1, which LocalDevVPN loops this device's own traffic back from.
/// A LAN host may forge a check from 10.7.0.1 (it needs the link's password
/// too), but can't finish ICE and DTLS: while LocalDevVPN is connected, the
/// answers to 10.7.0.1 go into its tunnel, back to this device.
func isThisDevice(_ ip: IP) -> Bool {
    let ip = ip.unzoned
    if ip.isLoopback || ip == IP.localDevVPN { return true }
    noteOwnAddresses()
    return ownAddresses.ips.contains(ip)
}

/// Whether this relay serves ip (--in): its WebRTC checks, and connections
/// to the page's listeners.
func serves(_ ip: IP) -> Bool {
    switch options.inbound {
    case .lan: return ip.isLocal || onOwnNetwork(ip)
    case .thisDevice: return isThisDevice(ip)
    case .cidrs(let list): return list.contains { Cidr.parse($0)?.contains(ip) ?? false }
    }
}

/// Whom the relay serves, for people.
func servesText() -> String {
    switch options.inbound {
    case .lan: return "local addresses (this LAN and this device's own networks)"
    case .thisDevice: return "this device only"
    case .cidrs(let list): return list.joined(separator: ", ")
    }
}

/// The full relay's LAN rule (WISPProxy --dev's): private and carrier-grade
/// NAT IPv4, ULA and link-local IPv6, ports 49152-65535 but not 62078
/// (lockdownd, which this project never uses).
func lanAllowed(_ ip: IP, _ port: UInt16) -> Bool {
    let address = (ip.isV4 ? ip.isPrivate || ip.isCGNAT : ip.isPrivate || ip.isLinkLocal) || (!ip.isLoopback && onOwnNetwork(ip))
    return address && port >= 49152 && port != 62078 && (ip.zone.isEmpty || ip.isLinkLocal)
}

/// Pairing's unicast rule (both profiles): port 5353 of a local address,
/// loopback aside (mDNS to the iPhone, which takes a response from its
/// subnet within 2 s of its QU query).
func unicastAllowed(_ ip: IP, _ port: UInt16) -> Bool {
    port == 5353 && (ip.isLocal || onOwnNetwork(ip)) && !ip.isLoopback && (ip.zone.isEmpty || ip.isLinkLocal)
}

/// Pairing's listener rule (both profiles): any address, ports 0 and 50890.
let listenPorts: Set<UInt16> = [0, 50890]

enum DialPlan {
    case ip(IP), name(String), blocked(String), invalid(String)
}

func dialPlan(_ host: String, _ port: UInt16) -> DialPlan {
    guard port != 0, !host.isEmpty else { return .invalid("no host or port") }
    switch options.outbound {
    case .pair:
        return .blocked("a pairing relay connects nowhere for the page (--out sign does)")
    case .full:
        if let ip = IP.parse(host) { return .ip(ip) }
        guard let name = normalizeHost(host) else { return .invalid("not a host name") }
        return .name(name)
    case .sign:
        break
    }
    if let ip = IP.parse(host) {
        return lanAllowed(ip, port) ? .ip(ip) : .blocked("only this LAN's private addresses, ports 49152-65535 but 62078, are allowed")
    }
    guard let name = normalizeHost(host), internetAllowed(name, port) else {
        return .blocked("no allow.internet rule covers this host and port (allowAll = true on the first line, or --allow-all, lets everything through)")
    }
    return .name(name)
}

/// The host's addresses for a name (getaddrinfo), or why not.
func resolve(_ name: String) -> (ips: [IP], error: String?) {
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    hints.ai_socktype = SOCK_STREAM
    var res: UnsafeMutablePointer<addrinfo>?
    let rc = getaddrinfo(name, nil, &hints, &res)
    guard rc == 0, let first = res else { return ([], String(cString: gai_strerror(rc))) }
    defer { freeaddrinfo(first) }
    var out: [IP] = []
    var p: UnsafeMutablePointer<addrinfo>? = first
    while let ai = p {
        if let sa = ai.pointee.ai_addr, let ip = ipFromSockaddr(sa), !out.contains(ip) { out.append(ip) }
        p = ai.pointee.ai_next
    }
    return (out, nil)
}

// MARK: - WebRTC: the DTLS identity and the link's state

func der(_ tag: UInt8, _ content: Bytes) -> Bytes {
    var out: Bytes = [tag]
    let n = content.count
    if n < 0x80 {
        out.append(UInt8(n))
    } else if n < 0x100 {
        out += [0x81, UInt8(n)]
    } else {
        out += [0x82, UInt8(n >> 8), UInt8(n & 0xff)]
    }
    return out + content
}

func derSeq(_ parts: [Bytes]) -> Bytes { der(0x30, parts.flatMap { $0 }) }

/// One DER element at pos: its tag and the range of its content.
func derElement(_ b: Bytes, _ pos: Int) -> (tag: UInt8, start: Int, end: Int)? {
    guard pos + 2 <= b.count else { return nil }
    var len = Int(b[pos + 1]), start = pos + 2
    if len & 0x80 != 0 {
        let n = len & 0x7f
        guard (1...3).contains(n), start + n <= b.count else { return nil }
        len = 0
        for i in 0..<n { len = len << 8 | Int(b[start + i]) }
        start += n
    }
    guard start + len <= b.count else { return nil }
    return (b[pos], start, start + len)
}

func derChildren(_ b: Bytes, _ start: Int, _ end: Int) -> [(tag: UInt8, start: Int, end: Int)] {
    var out: [(tag: UInt8, start: Int, end: Int)] = []
    var pos = start
    while pos < end, let e = derElement(b, pos), e.end <= end {
        out.append(e)
        pos = e.end
    }
    return out
}

/// The public key of an X.509 certificate, when it is ECDSA P-256.
func p256Key(certificate der: Bytes) -> P256.Signing.PublicKey? {
    guard let cert = derElement(der, 0), cert.tag == 0x30, let tbs = derChildren(der, cert.start, cert.end).first, tbs.tag == 0x30 else { return nil }
    var fields = derChildren(der, tbs.start, tbs.end)
    if fields.first?.tag == 0xa0 { fields.removeFirst() } // the version
    // serial, signature algorithm, issuer, validity, subject, then the key
    guard fields.count >= 6, fields[5].tag == 0x30 else { return nil }
    let spki = derChildren(der, fields[5].start, fields[5].end)
    guard spki.count == 2, spki[0].tag == 0x30, spki[1].tag == 0x03 else { return nil }
    let algorithm = Data(der[spki[0].start..<spki[0].end])
    let ecPublicKey = Data([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])
    let prime256v1 = Data([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])
    guard algorithm.range(of: ecPublicKey) != nil, algorithm.range(of: prime256v1) != nil,
          spki[1].end - spki[1].start == 66, der[spki[1].start] == 0 else { return nil }
    return try? P256.Signing.PublicKey(x963Representation: Data(der[spki[1].start + 1..<spki[1].end]))
}

/// A P-256 key and its self-signed certificate. Browsers check only that
/// the certificate's SHA-256 matches the fingerprint in the offer (the link).
struct Identity {
    let key: P256.Signing.PrivateKey
    let cert: Bytes
    let fingerprint: Bytes

    init(key: P256.Signing.PrivateKey, cert: Bytes) {
        self.key = key
        self.cert = cert
        fingerprint = Bytes(SHA256.hash(data: cert))
    }

    static func fresh() -> Identity {
        let key = P256.Signing.PrivateKey()
        let ecdsaWithSHA256: Bytes = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
        let ecPublicKey: Bytes = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
        let prime256v1: Bytes = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
        let commonName: Bytes = [0x06, 0x03, 0x55, 0x04, 0x03]
        let algorithm = derSeq([ecdsaWithSHA256])
        let name = derSeq([der(0x31, derSeq([commonName, der(0x0c, Bytes("wisp-relay-swift".utf8))]))])
        var serial = randomBytes(8)
        serial[0] = serial[0] & 0x7f | 0x01
        let validity = derSeq([der(0x17, Bytes("250101000000Z".utf8)), der(0x17, Bytes("491231235959Z".utf8))])
        let publicKey = derSeq([derSeq([ecPublicKey, prime256v1]), der(0x03, [0] + Bytes(key.publicKey.x963Representation))])
        let tbs = derSeq([der(0xa0, der(0x02, [2])), der(0x02, serial), algorithm, name, validity, name, publicKey])
        let signature = Bytes(try! key.signature(for: Data(tbs)).derRepresentation)
        return Identity(key: key, cert: derSeq([tbs, algorithm, der(0x03, [0] + signature)]))
    }
}

/// What the link carries: the ICE ufrag and password, and the certificate.
struct LinkState {
    let ufrag: String
    let pwd: String
    let id: Identity

    static func fresh() -> LinkState { LinkState(ufrag: randomToken(8), pwd: randomToken(24), id: .fresh()) }

    var param: String { "\(ufrag).\(pwd).\(base64url(id.fingerprint))" }

    /// The JSON WISPProxy's --rtc-state uses: ufrag, pwd, key (PKCS #8
    /// PEM) and cert (PEM).
    var json: Data {
        let cert = Data(id.cert).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let fields = ["ufrag": ufrag, "pwd": pwd, "key": id.key.pemRepresentation,
                      "cert": "-----BEGIN CERTIFICATE-----\n\(cert)\n-----END CERTIFICATE-----\n"]
        return (try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys])) ?? Data()
    }

    init(ufrag: String, pwd: String, id: Identity) {
        self.ufrag = ufrag
        self.pwd = pwd
        self.id = id
    }

    init?(json: Data) {
        guard let f = (try? JSONSerialization.jsonObject(with: json)) as? [String: String],
              let ufrag = f["ufrag"], let pwd = f["pwd"], let keyPem = f["key"], let certPem = f["cert"],
              ufrag.count >= 4, ufrag.count <= 32, pwd.count >= 22, pwd.count <= 64,
              (ufrag + pwd).allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }),
              let key = try? P256.Signing.PrivateKey(pemRepresentation: keyPem) else { return nil }
        let body = certPem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        guard let cert = Data(base64Encoded: body, options: .ignoreUnknownCharacters), !cert.isEmpty,
              cert.range(of: key.publicKey.x963Representation) != nil else { return nil } // the key's certificate
        self.init(ufrag: ufrag, pwd: pwd, id: Identity(key: key, cert: Bytes(cert)))
    }
}

let stateDefaultsKey = "wisp-relay-swift.rtc-state"

/// The link's state: kept in UserDefaults (or --rtc-state's file) when
/// asked, otherwise new.
func linkState() -> LinkState {
    guard options.fixedICE else { return .fresh() }
    if !options.rotate {
        if let file = options.stateFile {
            if let data = FileManager.default.contents(atPath: file) {
                if let s = LinkState(json: data) { return s }
                log("Can't read the link's state in \(file); making a new link.")
            }
        } else if let data = UserDefaults.standard.data(forKey: stateDefaultsKey) {
            if let s = LinkState(json: data) { return s }
            log("The saved link's state is unreadable; making a new link.")
        }
    }
    let s = LinkState.fresh()
    if let file = options.stateFile {
        let url = URL(fileURLWithPath: file)
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        if !FileManager.default.createFile(atPath: file, contents: s.json, attributes: [.posixPermissions: 0o600]) {
            log("Can't write the link's state to \(file): the link is new on every run.")
        }
    } else {
        UserDefaults.standard.set(s.json, forKey: stateDefaultsKey)
        UserDefaults.standard.synchronize()
    }
    return s
}

// MARK: - WebRTC: ICE-lite (STUN)

let stunMagic: Bytes = [0x21, 0x12, 0xA4, 0x42]

/// RFC 7983: STUN starts with 0–3, DTLS with 20–63.
func isStun(_ p: Bytes) -> Bool { p.count >= 20 && p[0] < 4 && Array(p[4..<8]) == stunMagic }

struct StunCheck {
    let remoteUfrag: String
    let nominated: Bool
    let response: Bytes
}

func stunAttribute(_ m: inout Bytes, _ type: Int, _ value: Bytes) {
    m.put16(type)
    m.put16(value.count)
    m += value
    m.pad4()
}

func setStunLength(_ m: inout Bytes, extra: Int) {
    let len = m.count - 20 + extra
    m[2] = UInt8(len >> 8)
    m[3] = UInt8(len & 0xff)
}

/// Checks a binding request against our credentials and builds the answer:
/// USERNAME "<our ufrag>:<the page's>", MESSAGE-INTEGRITY with our password,
/// and FINGERPRINT if there is one.
func stunAnswer(_ p: Bytes, ufrag: String, pwd: String, from: NWEndpoint) -> StunCheck? {
    guard isStun(p), p.u16(0) == 0x0001 else { return nil }
    let len = p.u16(2)
    guard len % 4 == 0, 20 + len <= p.count else { return nil }
    let msg = Array(p[0..<20 + len])
    var username: String?, integrity: (Int, Bytes)?, fingerprint: (Int, Bytes)?, nominated = false
    var pos = 20
    while pos + 4 <= msg.count {
        let type = msg.u16(pos), alen = msg.u16(pos + 2)
        guard pos + 4 + alen <= msg.count else { return nil }
        let value = Array(msg[pos + 4..<pos + 4 + alen])
        if integrity == nil {
            if type == 0x0006 { username = String(bytes: value, encoding: .utf8) }
            if type == 0x0025 { nominated = true }
            if type == 0x0008 { integrity = (pos, value) }
        } else if type == 0x8028 {
            fingerprint = (pos, value)
        }
        pos += 4 + (alen + 3) / 4 * 4
    }
    guard let parts = username?.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false), parts.count == 2,
          parts[0] == ufrag, !parts[1].isEmpty, let (at, mac) = integrity, mac.count == 20 else { return nil }
    if let (fat, value) = fingerprint {
        guard value.count == 4, value.u32(0) == crc(crc32Table, Array(msg[0..<fat])) ^ 0x5354_554e else { return nil }
    }
    var signed = Array(msg[0..<at])
    setStunLength(&signed, extra: 24)
    let key = SymmetricKey(data: Bytes(pwd.utf8))
    guard HMAC<Insecure.SHA1>.isValidAuthenticationCode(mac, authenticating: signed, using: key) else { return nil }

    // A binding success with the address we saw.
    var m: Bytes = [0x01, 0x01, 0, 0] + stunMagic + Array(msg[8..<20])
    guard let (ip, port) = endpointIP(from) else { return nil }
    var xored: Bytes = [0, ip.isV4 ? 1 : 2]
    xored.put16(Int(port) ^ 0x2112)
    let mask = stunMagic + Array(msg[8..<20])
    xored += zip(ip.bytes, mask).map { $0 ^ $1 }
    stunAttribute(&m, 0x0020, xored)
    setStunLength(&m, extra: 24)
    stunAttribute(&m, 0x0008, Bytes(HMAC<Insecure.SHA1>.authenticationCode(for: m, using: key)))
    setStunLength(&m, extra: 8)
    var crcValue = Bytes()
    crcValue.put32(crc(crc32Table, m) ^ 0x5354_554e)
    stunAttribute(&m, 0x8028, crcValue)
    return StunCheck(remoteUfrag: String(parts[1]), nominated: nominated, response: m)
}

/// A check to the page (a knock): USERNAME "<page ufrag>:<our ufrag>",
/// PRIORITY, ICE-CONTROLLED, MESSAGE-INTEGRITY with the page's password,
/// FINGERPRINT. Returns it and its transaction ID.
func stunKnock(pageUfrag: String, pagePwd: String, ufrag: String, tieBreaker: Bytes) -> (Bytes, Bytes) {
    let tx = randomBytes(12)
    var m: Bytes = [0x00, 0x01, 0, 0] + stunMagic + tx
    stunAttribute(&m, 0x0006, Bytes("\(pageUfrag):\(ufrag)".utf8))
    var priority = Bytes()
    priority.put32(2_130_706_431) // a host candidate's
    stunAttribute(&m, 0x0024, priority)
    stunAttribute(&m, 0x8029, tieBreaker) // ICE-CONTROLLED: the page controls
    setStunLength(&m, extra: 24)
    let key = SymmetricKey(data: Bytes(pagePwd.utf8))
    stunAttribute(&m, 0x0008, Bytes(HMAC<Insecure.SHA1>.authenticationCode(for: m, using: key)))
    setStunLength(&m, extra: 8)
    var crcValue = Bytes()
    crcValue.put32(crc(crc32Table, m) ^ 0x5354_554e)
    stunAttribute(&m, 0x8028, crcValue)
    return (m, tx)
}

// MARK: - WebRTC: DTLS 1.2 server

/// The TLS 1.2 PRF with SHA-256.
func prf(_ secret: Bytes, _ label: String, _ seed: Bytes, _ n: Int) -> Bytes {
    let key = SymmetricKey(data: secret)
    let labelSeed = Bytes(label.utf8) + seed
    func h(_ d: Bytes) -> Bytes { Bytes(HMAC<SHA256>.authenticationCode(for: d, using: key)) }
    var a = h(labelSeed), out = Bytes()
    while out.count < n {
        out += h(a + labelSeed)
        a = h(a)
    }
    return Array(out.prefix(n))
}

enum DtlsEvent {
    case send(Bytes), connected, data(Bytes), closed(String)
}

/// Just what a browser's WebRTC client needs: ECDHE-ECDSA-AES128-GCM-SHA256
/// on P-256, the extended master secret when offered. It asks for the
/// page's certificate (WebRTC clients always have one) and checks its
/// CertificateVerify when it is ECDSA P-256; the certificate must be the one
/// the page's answer named, when there is one (requiredFingerprint).
final class Dtls {
    enum Stage { case hello, keyExchange, certificateVerify, finished, connected, closed }
    let version: Bytes = [0xfe, 0xfd]
    let id: Identity
    var stage = Stage.hello
    var clientRandom = Bytes(repeating: 0, count: 32)
    let serverRandom = randomBytes(32)
    var transcript = Bytes()
    var secret: P256.KeyAgreement.PrivateKey?
    var extendedMasterSecret = false
    var master = Bytes()
    var clientKey: SymmetricKey?, serverKey: SymmetricKey?
    var clientIV = Bytes(), serverIV = Bytes()
    var seq: [UInt64] = [0, 0]
    var clientSeq = 0, serverSeq = 0
    var partial: (kind: UInt8, seq: Int, body: Bytes, have: [Bool])?
    var flight = Bytes()
    /// The page's certificate (DER), and whether its CertificateVerify checked out.
    var clientCert: Bytes?
    var clientCertVerified = false
    /// The SHA-256 the page's certificate must have, if its answer named one.
    var requiredFingerprint: () -> Bytes? = { nil }

    init(id: Identity) { self.id = id }

    func handle(_ d: Bytes) -> [DtlsEvent] {
        var events: [DtlsEvent] = []
        var repeatFlight = false
        var pos = 0
        while pos + 13 <= d.count && stage != .closed {
            let kind = d[pos], epoch = d.u16(pos + 3), seq8 = Array(d[pos + 3..<pos + 11]), len = d.u16(pos + 11)
            guard pos + 13 + len <= d.count else { break }
            let body = Array(d[pos + 13..<pos + 13 + len])
            pos += 13 + len
            var plain: Bytes
            if epoch == 0 {
                plain = body
            } else if epoch == 1, let p = open(kind, seq8, body) {
                plain = p
            } else {
                continue // not ours, or damaged: drop it
            }
            switch kind {
            case 22: onHandshake(plain, &events, &repeatFlight)
            case 21:
                if plain.count >= 2 && (plain[0] == 2 || plain[1] == 0) {
                    stage = .closed
                    events.append(.closed("the browser ended DTLS (alert \(plain[1]))"))
                }
            case 23 where epoch == 1 && stage == .connected:
                events.append(.data(plain))
            default:
                break
            }
        }
        if repeatFlight && !flight.isEmpty && stage != .closed { events.append(.send(flight)) }
        return events
    }

    func fail(_ events: inout [DtlsEvent], _ alert: UInt8, _ why: String) {
        events.append(.send(serverKey != nil ? seal(21, [2, alert]) : plainRecord(21, [2, alert])))
        stage = .closed
        events.append(.closed(why))
    }

    func onHandshake(_ r: Bytes, _ events: inout [DtlsEvent], _ repeatFlight: inout Bool) {
        var pos = 0
        while pos + 12 <= r.count && stage != .closed {
            let kind = r[pos], total = r.u24(pos + 1), seq = r.u16(pos + 4), offset = r.u24(pos + 6), len = r.u24(pos + 9)
            guard pos + 12 + len <= r.count else { return }
            let fragment = Array(r[pos + 12..<pos + 12 + len])
            pos += 12 + len
            if seq < clientSeq {
                // The client didn't hear our answer to its last flight.
                if kind == 1 || kind == 20 { repeatFlight = true }
                continue
            }
            if seq > clientSeq || offset + len > total || total > 16 * 1024 { continue }
            var complete: Bytes?
            if offset == 0 && len == total {
                complete = fragment
            } else {
                if partial == nil { partial = (kind, seq, Bytes(repeating: 0, count: total), Array(repeating: false, count: total)) }
                guard var p = partial, p.kind == kind, p.seq == seq, p.body.count == total else { continue }
                p.body.replaceSubrange(offset..<offset + len, with: fragment)
                for i in offset..<offset + len { p.have[i] = true }
                partial = p
                if p.have.allSatisfy({ $0 }) {
                    complete = p.body
                    partial = nil
                }
            }
            if let body = complete {
                clientSeq += 1
                onMessage(kind, seq, body, &events)
            }
        }
    }

    func message(_ kind: UInt8, _ seq: Int, _ body: Bytes) -> Bytes {
        var m: Bytes = [kind]
        m.put24(body.count)
        m.put16(seq)
        m += [0, 0, 0]
        m.put24(body.count)
        return m + body
    }

    func onMessage(_ kind: UInt8, _ seq: Int, _ body: Bytes, _ events: inout [DtlsEvent]) {
        let msg = message(kind, seq, body)
        switch (stage, kind) {
        case (.hello, 1):
            guard let hello = parseClientHello(body) else {
                return fail(&events, 40, "the browser offered no cipher suite this relay has")
            }
            transcript += msg
            serverFlight(random: hello.random, ems: hello.ems, srtp: hello.srtp)
            events.append(.send(flight))
            stage = .keyExchange
        case (.keyExchange, 11): // the page's certificate, which CertificateRequest asked for
            transcript += msg
            guard let list = parseCertificateList(body) else { return fail(&events, 50, "a malformed Certificate") }
            clientCert = list
        case (.keyExchange, 16):
            transcript += msg
            guard deriveKeys(body) else { return fail(&events, 47, "bad ClientKeyExchange") }
            stage = clientCert == nil ? .finished : .certificateVerify
        case (.certificateVerify, 15): // signed over everything up to here
            clientCertVerified = verifyClientSignature(body)
            transcript += msg
            stage = .finished
        case (.finished, 20):
            let expected = prf(master, "client finished", Bytes(SHA256.hash(data: transcript)), 12)
            guard body == expected else { return fail(&events, 51, "the browser's Finished didn't match") }
            if let required = requiredFingerprint() {
                guard let cert = clientCert, Bytes(SHA256.hash(data: cert)) == required, clientCertVerified else {
                    return fail(&events, 42, "its DTLS certificate isn't the one its answer named")
                }
            }
            transcript += msg
            let verify = prf(master, "server finished", Bytes(SHA256.hash(data: transcript)), 12)
            let finished = message(20, serverSeq, verify)
            serverSeq += 1
            flight = plainRecord(20, [1]) + seal(22, finished)
            events.append(.send(flight))
            stage = .connected
            events.append(.connected)
        default:
            fail(&events, 10, "unexpected DTLS handshake message")
        }
    }

    func parseClientHello(_ b: Bytes) -> (random: Bytes, ems: Bool, srtp: Bytes?)? {
        guard b.count >= 35 else { return nil }
        let random = Array(b[2..<34])
        var pos = 34
        func skip8() -> Bool {
            guard pos < b.count else { return false }
            pos += 1 + Int(b[pos])
            return pos <= b.count
        }
        guard skip8(), skip8(), pos + 2 <= b.count else { return nil } // session id, cookie
        let n = b.u16(pos)
        guard pos + 2 + n <= b.count else { return nil }
        let suites = Array(b[pos + 2..<pos + 2 + n])
        guard stride(from: 0, to: suites.count - 1, by: 2).contains(where: { suites[$0] == 0xc0 && suites[$0 + 1] == 0x2b }) else { return nil }
        pos += 2 + n
        guard skip8() else { return nil } // compression
        var ems = false, srtp: Bytes?
        if pos + 2 <= b.count {
            let end = min(b.count, pos + 2 + b.u16(pos))
            pos += 2
            while pos + 4 <= end {
                let type = b.u16(pos), len = b.u16(pos + 2)
                guard pos + 4 + len <= end else { break }
                if type == 0x0017 { ems = true }
                if type == 0x000e && len >= 4 { srtp = [b[pos + 6], b[pos + 7]] } // answering keeps every browser happy
                pos += 4 + len
            }
        }
        return (random, ems, srtp)
    }

    func serverFlight(random: Bytes, ems: Bool, srtp: Bytes?) {
        clientRandom = random
        extendedMasterSecret = ems
        var ext = Bytes()
        func add(_ type: Int, _ data: Bytes) {
            ext.put16(type)
            ext.put16(data.count)
            ext += data
        }
        add(0xff01, [0]) // renegotiation_info
        if ems { add(0x0017, []) }
        add(0x000b, [1, 0]) // uncompressed points
        if let p = srtp { add(0x000e, [0, 2, p[0], p[1], 0]) }
        var hello = version + serverRandom + [0, 0xc0, 0x2b, 0]
        // CertificateRequest: RSA or ECDSA certificates; ECDSA P-256 SHA-256,
        // RSA-PSS and RSA PKCS #1 SHA-256 signatures; any issuer.
        let certificateRequest: Bytes = [2, 1, 64, 0, 6, 4, 3, 8, 4, 4, 1, 0, 0]
        hello.put16(ext.count)
        hello += ext

        var certificate = Bytes()
        certificate.put24(id.cert.count + 3)
        certificate.put24(id.cert.count)
        certificate += id.cert

        let ephemeral = P256.KeyAgreement.PrivateKey()
        secret = ephemeral
        let point = Bytes(ephemeral.publicKey.x963Representation)
        let params: Bytes = [3, 0, 23, UInt8(point.count)] + point
        let signature = Bytes(try! id.key.signature(for: Data(clientRandom + serverRandom + params)).derRepresentation)
        var keyExchange = params + [4, 3]
        keyExchange.put16(signature.count)
        keyExchange += signature

        flight = []
        for (kind, body) in [(UInt8(2), hello), (11, certificate), (12, keyExchange), (13, certificateRequest), (14, [])] {
            let m = message(kind, serverSeq, body)
            serverSeq += 1
            transcript += m
            flight += plainRecord(22, m)
        }
    }

    /// The first (the page's own) certificate of a Certificate message;
    /// nil for a malformed one, [] for none.
    func parseCertificateList(_ b: Bytes) -> Bytes?? {
        guard b.count >= 3, 3 + b.u24(0) <= b.count else { return nil }
        if b.u24(0) == 0 { return .some(nil) }
        guard b.count >= 6, 6 + b.u24(3) <= b.count, b.u24(3) > 0 else { return nil }
        return .some(Array(b[6..<6 + b.u24(3)]))
    }

    /// CertificateVerify: ECDSA P-256 with SHA-256 over the handshake so far,
    /// by the key in the page's certificate. Other kinds aren't checked.
    func verifyClientSignature(_ b: Bytes) -> Bool {
        guard b.count >= 4, b[0] == 4, b[1] == 3, 4 + b.u16(2) <= b.count, let cert = clientCert,
              let key = p256Key(certificate: cert),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: b[4..<4 + b.u16(2)]) else { return false }
        return key.isValidSignature(signature, for: Data(transcript))
    }

    func deriveKeys(_ body: Bytes) -> Bool {
        guard let n = body.first, body.count >= 1 + Int(n), let secret,
              let theirs = try? P256.KeyAgreement.PublicKey(x963Representation: Data(body[1..<1 + Int(n)])),
              let shared = try? secret.sharedSecretFromKeyAgreement(with: theirs) else { return false }
        let premaster = shared.withUnsafeBytes { Bytes($0) }
        if extendedMasterSecret {
            master = prf(premaster, "extended master secret", Bytes(SHA256.hash(data: transcript)), 48)
        } else {
            master = prf(premaster, "master secret", clientRandom + serverRandom, 48)
        }
        let block = prf(master, "key expansion", serverRandom + clientRandom, 40)
        clientKey = SymmetricKey(data: block[0..<16])
        serverKey = SymmetricKey(data: block[16..<32])
        clientIV = Array(block[32..<36])
        serverIV = Array(block[36..<40])
        return true
    }

    func header(_ kind: UInt8, _ seq8: Bytes, _ len: Int) -> Bytes {
        var h = [kind] + version + seq8
        h.put16(len)
        return h
    }

    func nextSeq8(_ epoch: Int) -> Bytes {
        let n = seq[epoch]
        seq[epoch] += 1
        var s = Bytes()
        s.put16(epoch)
        for shift in stride(from: 40, through: 0, by: -8) { s.append(UInt8(n >> UInt64(shift) & 0xff)) }
        return s
    }

    func plainRecord(_ kind: UInt8, _ body: Bytes) -> Bytes {
        header(kind, nextSeq8(0), body.count) + body
    }

    /// Epoch 1: AES-128-GCM, the record's epoch and sequence number as the explicit nonce.
    func seal(_ kind: UInt8, _ plain: Bytes) -> Bytes {
        let seq8 = nextSeq8(1)
        var aad = seq8 + [kind] + version
        aad.put16(plain.count)
        let box = try! AES.GCM.seal(plain, using: serverKey!, nonce: try! AES.GCM.Nonce(data: serverIV + seq8), authenticating: aad)
        let payload = seq8 + Bytes(box.ciphertext) + Bytes(box.tag)
        return header(kind, seq8, payload.count) + payload
    }

    func open(_ kind: UInt8, _ seq8: Bytes, _ body: Bytes) -> Bytes? {
        guard let clientKey, body.count >= 24 else { return nil }
        let ciphertext = Array(body[8..<body.count - 16]), tag = Array(body[(body.count - 16)...])
        var aad = seq8 + [kind] + version
        aad.put16(ciphertext.count)
        guard let nonce = try? AES.GCM.Nonce(data: clientIV + Array(body[0..<8])),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag),
              let plain = try? AES.GCM.open(box, using: clientKey, authenticating: aad) else { return nil }
        return Bytes(plain)
    }

    func send(_ data: Bytes) -> Bytes? { stage == .connected ? seal(23, data) : nil }

    func closeNotify() -> Bytes? {
        defer { stage = .closed }
        return stage == .connected ? seal(21, [1, 0]) : nil
    }
}

// MARK: - WebRTC: SCTP, one reliable ordered channel

enum SctpEvent {
    case send(Bytes), open, message(Bytes), closed(String)
}

/// The server side of an association with the one pre-negotiated channel
/// (id 0): no DCEP, every message delivered in TSN order. Each message is
/// one Wisp packet, at most 262144 bytes, fragmented into chunks.
final class Sctp {
    enum State { case listen, established, closed }
    struct Outgoing {
        let tsn: UInt32
        let chunk: Bytes
        var sent: Date
        var tries: Int
        var acked = false
        /// Counted in inFlightBytes: sent, not acknowledged, not taken as lost.
        var counted = true
        /// Taken as lost (a timeout, or three miss indications): to be sent again.
        var resend = false
        /// SACKs that acknowledged a later TSN while this one stayed missing.
        var misses = 0
        var fastRetransmitted = false
    }
    var state = State.listen
    var ports: Bytes = [0x13, 0x88, 0x13, 0x88]
    var myTag: UInt32 = 0, peerTag: UInt32 = 0
    var cookie = Bytes(), initAck = Bytes()
    var nextTSN: UInt32 = 0, ssn = 0
    var peerCum: UInt32 = 0
    var early: [UInt32: (flags: UInt8, ppid: UInt32, data: Bytes)] = [:]
    var messageBuffer = Bytes()
    var oversized = false
    var peerWindow: UInt32 = 0
    var unacked: [Outgoing] = [] // in TSN order
    var queued: [(tsn: UInt32, chunk: Bytes)] = []
    var queuedHead = 0
    var queuedBytes = 0, inFlightBytes = 0, resendBytes = 0
    let maxPayload = 1100, maxPacket = 1200, ourWindow: UInt32 = 1 << 20
    let maxInFlight = 512 * 1024, maxMessage = 262_144
    /// Congestion control (RFC 9260 section 7.2): without it a burst of
    /// packets overflows a send buffer or the Wi-Fi on the way, and the
    /// lost ones hold every later message back until they come again.
    var cwnd = 4380, ssthresh = Int.max, partialBytesAcked = 0
    /// In fast recovery (no further cut) until the cumulative TSN reaches this.
    var fastRecoveryExit: UInt32?
    /// Fast retransmission: the next flush sends one packet of lost chunks whatever the window.
    var forceResend = false
    /// The retransmission timeout (RFC 9260 section 6.3), from the round trips measured.
    var rto = 1.0, srtt: Double?, rttvar = 0.0
    /// The page acknowledges within tens of milliseconds on a LAN; the
    /// floor still leaves room for Wi-Fi's slower moments.
    let rtoMin = 0.1, rtoMax = 8.0, maxTries = 12

    /// What waits to reach the page: the channel's buffered amount.
    var bufferedBytes: Int { queuedBytes + inFlightBytes + resendBytes }

    func chunk(_ type: UInt8, _ flags: UInt8, _ value: Bytes) -> Bytes {
        var c: Bytes = [type, flags]
        c.put16(4 + value.count)
        c += value
        c.pad4()
        return c
    }

    func packet(_ chunks: Bytes) -> Bytes {
        var p = ports
        p.put32(peerTag)
        p += [0, 0, 0, 0] + chunks
        let sum = crc(crc32cTable, p)
        // Least significant byte first (RFC 9260 appendix A).
        p[8] = UInt8(sum & 0xff); p[9] = UInt8(sum >> 8 & 0xff); p[10] = UInt8(sum >> 16 & 0xff); p[11] = UInt8(sum >> 24)
        return p
    }

    func handle(_ p: Bytes) -> [SctpEvent] {
        var events: [SctpEvent] = []
        // The checksum goes unchecked: DTLS has already authenticated every
        // byte of the packet (RFC 9653 drops it on the wire for this reason).
        guard p.count >= 16, state != .closed else { return events }
        let tag = p.u32(4)
        var replies = Bytes(), gotData = false, opened = false
        var pos = 12
        while pos + 4 <= p.count {
            let type = p[pos], flags = p[pos + 1], len = p.u16(pos + 2)
            guard len >= 4, pos + len <= p.count else { break }
            let value = Array(p[pos + 4..<pos + len])
            pos += (len + 3) / 4 * 4
            if type == 1 { // INIT comes alone
                if tag == 0 { onInit(p, value, &events) }
                return events
            }
            guard tag == myTag, myTag != 0 else { return events }
            switch type {
            case 10 where value == cookie: // COOKIE ECHO
                replies += chunk(11, 0, [])
                if state == .listen {
                    state = .established
                    opened = true
                }
            case 0 where state == .established && value.count > 12: // DATA
                gotData = true
                onData(flags, value.u32(0), value.u32(8), Array(value[12...]), &events)
            case 3 where value.count >= 12: // SACK
                onSack(value)
            case 4: // HEARTBEAT
                replies += chunk(5, 0, value)
            case 192 where value.count >= 4: // FORWARD TSN
                let cum = value.u32(0)
                if after(cum, peerCum) {
                    peerCum = cum
                    early = early.filter { after($0.key, cum) }
                    messageBuffer = []
                    deliver(&events)
                }
                gotData = true
            case 6: // ABORT
                state = .closed
                events.append(.closed("the browser aborted the association"))
                return events
            case 7: // SHUTDOWN
                events.append(.send(packet(chunk(8, 0, []))))
                state = .closed
                events.append(.closed("the page closed the connection"))
                return events
            case 14, 130: // SHUTDOWN COMPLETE; RE-CONFIG (a stream reset: the channel closed)
                state = .closed
                events.append(.closed("the page closed the channel"))
                return events
            default:
                break
            }
        }
        if gotData { replies += sack() }
        if !replies.isEmpty { events.append(.send(packet(replies))) }
        // Open only after the COOKIE ACK is on its way: what the page is sent
        // on open (the Wisp INFO) would otherwise reach it first, be dropped,
        // and arrive only when retransmitted a second later.
        if opened { events.append(.open) }
        events += flush()
        return events
    }

    func onInit(_ p: Bytes, _ v: Bytes, _ events: inout [SctpEvent]) {
        guard v.count >= 16 else { return }
        let initiateTag = v.u32(0)
        guard initiateTag != 0 else { return }
        if state == .listen && initiateTag == peerTag && !initAck.isEmpty {
            events.append(.send(initAck)) // the browser didn't hear us: same answer
            return
        }
        guard state == .listen else { return }
        ports = [p[2], p[3], p[0], p[1]]
        peerTag = initiateTag
        peerWindow = v.u32(4)
        peerCum = v.u32(12) &- 1
        repeat { myTag = randomU32() } while myTag == 0
        nextTSN = randomU32()
        cookie = randomBytes(16)
        var value = Bytes()
        value.put32(myTag)
        value.put32(ourWindow)
        value.put16(0xffff) // outbound streams
        value.put16(0xffff) // inbound streams
        value.put32(nextTSN)
        value.put16(7) // state cookie
        value.put16(4 + cookie.count)
        value += cookie
        initAck = packet(chunk(2, 0, value))
        events.append(.send(initAck))
    }

    func onSack(_ v: Bytes) {
        let cum = v.u32(0)
        peerWindow = v.u32(4)
        let now = Date(), flightBefore = inFlightBytes
        var ackedBytes = 0, cumAdvanced = false
        var newest: UInt32? // the highest TSN this SACK acknowledges for the first time
        var rtt: Double?
        func acknowledge(_ i: Int) {
            if unacked[i].counted {
                inFlightBytes -= unacked[i].chunk.count
                unacked[i].counted = false
            }
            if unacked[i].resend {
                unacked[i].resend = false
                resendBytes -= unacked[i].chunk.count
            }
            ackedBytes += unacked[i].chunk.count
            if unacked[i].tries == 1 { rtt = now.timeIntervalSince(unacked[i].sent) } // Karn: first sends only
            newest = unacked[i].tsn
        }
        var done = 0
        while done < unacked.count && !after(unacked[done].tsn, cum) {
            if !unacked[done].acked {
                acknowledge(done)
                cumAdvanced = true
            }
            done += 1
        }
        unacked.removeFirst(done)
        // Gap ack blocks: received, not to be sent again.
        if let first = unacked.first?.tsn {
            let gaps = v.u16(8)
            for g in 0..<gaps where 12 + g * 4 + 4 <= v.count {
                let start = cum &+ UInt32(v.u16(12 + g * 4)), end = cum &+ UInt32(v.u16(14 + g * 4))
                var tsn = start
                while !after(tsn, end) {
                    let i = Int(tsn &- first)
                    if i >= 0 && i < unacked.count && !unacked[i].acked {
                        unacked[i].acked = true
                        acknowledge(i)
                    }
                    tsn = tsn &+ 1
                }
            }
        }
        if let r = rtt {
            if let sr = srtt {
                rttvar = 0.75 * rttvar + 0.25 * abs(sr - r)
                srtt = 0.875 * sr + 0.125 * r
            } else {
                srtt = r
                rttvar = r / 2
            }
            rto = min(rtoMax, max(rtoMin, (srtt ?? r) + 4 * rttvar))
        }
        if let exit = fastRecoveryExit, !after(exit, cum) { fastRecoveryExit = nil }
        // The window grows while it is used in full: by a packet per SACK in
        // slow start, by a packet per window's worth afterwards.
        if cumAdvanced && fastRecoveryExit == nil && flightBefore + maxPacket >= cwnd {
            if cwnd <= ssthresh {
                cwnd += min(ackedBytes, maxPacket)
            } else {
                partialBytesAcked += ackedBytes
                if partialBytesAcked >= cwnd {
                    partialBytesAcked -= cwnd
                    cwnd += maxPacket
                }
            }
        }
        if inFlightBytes == 0 { partialBytesAcked = 0 }
        // Miss indications (RFC 9260 section 7.2.4, HTNA): a chunk still
        // missing below the newest TSN acknowledged; at three, it goes again.
        guard let h = newest else { return }
        var lost = false
        for i in unacked.indices {
            guard after(h, unacked[i].tsn) else { break } // in TSN order
            guard unacked[i].counted else { continue }
            unacked[i].misses += 1
            if unacked[i].misses >= 3 && !unacked[i].fastRetransmitted {
                unacked[i].fastRetransmitted = true
                markLost(i)
                lost = true
            }
        }
        if lost {
            if fastRecoveryExit == nil {
                ssthresh = max(cwnd / 2, 4 * maxPacket)
                cwnd = ssthresh
                partialBytesAcked = 0
                fastRecoveryExit = nextTSN &- 1
            }
            forceResend = true
        }
    }

    /// Takes a chunk as lost: out of the flight, to be sent again.
    func markLost(_ i: Int) {
        unacked[i].counted = false
        unacked[i].resend = true
        unacked[i].misses = 0
        inFlightBytes -= unacked[i].chunk.count
        resendBytes += unacked[i].chunk.count
    }

    func onData(_ flags: UInt8, _ tsn: UInt32, _ ppid: UInt32, _ data: Bytes, _ events: inout [SctpEvent]) {
        guard after(tsn, peerCum), early.count < 4096 else { return }
        early[tsn] = (flags, ppid, data)
        deliver(&events)
    }

    func deliver(_ events: inout [SctpEvent]) {
        while let d = early.removeValue(forKey: peerCum &+ 1) {
            peerCum = peerCum &+ 1
            if d.flags & 2 != 0 { // B
                messageBuffer = []
                oversized = false
            }
            if d.ppid != 56 && d.ppid != 57 && !oversized { messageBuffer += d.data } // 56/57: an empty message
            if messageBuffer.count > maxMessage + 1024 { // too big for a Wisp packet: dropped
                oversized = true
                messageBuffer = []
            }
            if d.flags & 1 != 0 { // E
                if !oversized && !messageBuffer.isEmpty { events.append(.message(messageBuffer)) }
                messageBuffer = []
                oversized = false
            }
        }
    }

    func sack() -> Bytes {
        var gaps: [(Int, Int)] = []
        for off in early.keys.map({ Int($0 &- peerCum) }).filter({ $0 <= 0xffff }).sorted() {
            if let last = gaps.last, last.1 + 1 == off { gaps[gaps.count - 1].1 = off } else { gaps.append((off, off)) }
        }
        var v = Bytes()
        v.put32(peerCum)
        v.put32(ourWindow)
        v.put16(gaps.count)
        v.put16(0)
        for (start, end) in gaps {
            v.put16(start)
            v.put16(end)
        }
        return chunk(3, 0, v)
    }

    /// Queues one message (binary, PPID 53) in as many chunks as it takes:
    /// B on the first, E on the last, one stream sequence number for all.
    func send(_ data: Bytes) -> [SctpEvent] {
        guard state == .established, !data.isEmpty else { return [] }
        var i = 0
        while i < data.count {
            let end = min(i + maxPayload, data.count)
            var v = Bytes()
            v.put32(nextTSN)
            v.put16(0) // stream 0
            v.put16(ssn)
            v.put32(53)
            v += data[i..<end]
            let flags: UInt8 = (i == 0 ? 2 : 0) | (end == data.count ? 1 : 0)
            let c = chunk(0, flags, v)
            queued.append((nextTSN, c))
            queuedBytes += c.count
            nextTSN = nextTSN &+ 1
            i = end
        }
        ssn = (ssn + 1) & 0xffff
        return flush()
    }

    /// Sends what the windows let in, small chunks bundled: first the chunks
    /// taken as lost, in TSN order, then new ones.
    func flush() -> [SctpEvent] {
        var events: [SctpEvent] = []
        var bundle = Bytes()
        let now = Date()
        let window = min(Int(peerWindow), maxInFlight, cwnd)
        // A fast retransmission sends its first packet whatever the window.
        var force = forceResend
        forceResend = false
        func add(_ c: Bytes) {
            if !bundle.isEmpty && bundle.count + c.count > maxPacket - 12 {
                events.append(.send(packet(bundle)))
                bundle = []
                force = false
            }
            bundle += c
        }
        if resendBytes > 0 {
            for i in unacked.indices where unacked[i].resend {
                let size = unacked[i].chunk.count
                if !force && inFlightBytes > 0 && inFlightBytes + size > window { break }
                add(unacked[i].chunk)
                unacked[i].resend = false
                unacked[i].counted = true
                unacked[i].sent = now
                unacked[i].tries += 1
                inFlightBytes += size
                resendBytes -= size
            }
        }
        while resendBytes == 0 && queuedHead < queued.count {
            let q = queued[queuedHead]
            if inFlightBytes > 0 && inFlightBytes + q.chunk.count > window { break }
            add(q.chunk)
            unacked.append(Outgoing(tsn: q.tsn, chunk: q.chunk, sent: now, tries: 1))
            inFlightBytes += q.chunk.count
            queuedBytes -= q.chunk.count
            queuedHead += 1
        }
        if !bundle.isEmpty { events.append(.send(packet(bundle))) }
        if queuedHead > 256 && queuedHead * 2 > queued.count {
            queued.removeFirst(queuedHead)
            queuedHead = 0
        }
        return events
    }

    /// Takes what the browser hasn't acknowledged in time as lost: the
    /// window drops to one packet and the timeout doubles (RFC 9260
    /// sections 6.3.3 and 7.2.3).
    func tick() -> [SctpEvent] {
        guard state == .established else { return [] }
        let now = Date()
        var expired = false
        for i in unacked.indices where unacked[i].counted && now.timeIntervalSince(unacked[i].sent) >= rto {
            if unacked[i].tries >= maxTries {
                state = .closed
                return [.closed("the page stopped acknowledging")]
            }
            markLost(i)
            expired = true
        }
        if expired {
            ssthresh = max(cwnd / 2, 4 * maxPacket)
            cwnd = maxPacket
            partialBytesAcked = 0
            fastRecoveryExit = nil
            rto = min(rto * 2, rtoMax)
        }
        return flush()
    }

    func abort() -> Bytes? {
        defer { state = .closed }
        return state == .established ? packet(chunk(6, 0, [])) : nil
    }
}

// MARK: - WebRTC: the listener

/// One page: its ICE ufrag, DTLS and SCTP, and the Wisp session on top.
final class RtcPeer: @unchecked Sendable {
    let ufrag: String
    let number: Int
    var conn: NWConnection // the page's address we answer to
    var conns: [NWConnection] = []
    let dtls: Dtls
    let sctp = Sctp()
    var session: WispSession?
    weak var server: RtcServer?
    let born = Date()
    var seen = Date()
    var writable: [() -> Void] = []
    let remote: String

    init(ufrag: String, number: Int, conn: NWConnection, id: Identity, server: RtcServer) {
        self.ufrag = ufrag
        self.number = number
        self.conn = conn
        self.server = server
        dtls = Dtls(id: id)
        remote = endpointIP(conn.endpoint)?.ip.description ?? "\(conn.endpoint)"
    }

    /// The local address the page reached us at (INTERFACES' "arrived").
    var localIP: IP? { endpointIP(conn.currentPath?.localEndpoint)?.ip.unzoned }
    /// The page's address, as its checks come from.
    var remoteIP: IP? { endpointIP(conn.endpoint)?.ip.unzoned }

    func sendMessage(_ m: Bytes) { server?.onSctp(ufrag, sctp.send(m)) }

    /// Runs f once the channel holds less than a megabyte waiting to reach the page.
    func whenWritable(_ f: @escaping () -> Void) {
        if sctp.bufferedBytes < 1 << 20 { f() } else { writable.append(f) }
    }

    func checkWritable() {
        guard !writable.isEmpty, sctp.bufferedBytes < 256 * 1024 else { return }
        let ready = writable
        writable = []
        for f in ready { f() }
    }

    func close(_ why: String) { server?.drop(ufrag, why) }
}

final class RtcServer: @unchecked Sendable {
    let state: LinkState
    let port: UInt16
    var listener: NWListener?
    var peers: [String: RtcPeer] = [:]
    /// The page's ufrag for each page address ("ip#port") whose checks were answered.
    var paths: [String: String] = [:]
    /// Flows that carried an answered check (the others go away after a minute).
    var checked = Set<ObjectIdentifier>()
    var ended: [String: Date] = [:]
    var ignoredSources = Set<String>()
    var timer: DispatchSourceTimer?
    var pageNumber = 0
    /// Answers taken in the last 2 minutes, by the page's ufrag: the
    /// certificate SHA-256 its DTLS handshake must present.
    var answers: [String: (fingerprint: Bytes, at: Date)] = [:]
    /// Knocks sent: transaction ID → where to.
    var knocks: [Bytes: (to: String, at: Date)] = [:]
    var answeredKnocks = Set<String>()
    let tieBreaker = randomBytes(8)

    init(state: LinkState, port: UInt16) {
        self.state = state
        self.port = port
    }

    func start(ready: @escaping @Sendable () -> Void, failed: @escaping @Sendable (String) -> Void) {
        guard let p = NWEndpoint.Port(rawValue: port), let l = try? NWListener(using: .udp, on: p) else {
            return failed("can't listen on UDP port \(port)")
        }
        let reported = Flag()
        l.stateUpdateHandler = { [port] state in
            switch state {
            case .ready:
                if !reported.on {
                    reported.on = true
                    ready()
                }
            case .failed(let error), .waiting(let error):
                if !reported.on {
                    reported.on = true
                    failed("can't listen on UDP port \(port): \(error)")
                } else {
                    log("The WebRTC listener stopped: \(error)")
                }
            default:
                break
            }
        }
        l.newConnectionHandler = { [weak self] conn in self?.accept(conn) }
        l.start(queue: queue)
        listener = l
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 0.05, repeating: 0.05)
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        timer = t
    }

    /// Network.framework makes one connection per page address.
    func accept(_ conn: NWConnection) {
        conn.start(queue: queue)
        receive(conn)
        // Addresses that never pass a check go away by themselves.
        queue.asyncAfter(deadline: .now() + 60) { [weak self] in
            if self?.checked.contains(ObjectIdentifier(conn)) != true { conn.cancel() }
        }
    }

    func pathKey(_ conn: NWConnection) -> String {
        endpointIP(conn.endpoint).map { "\($0.ip)#\($0.port)" } ?? "\(conn.endpoint)"
    }

    func receive(_ conn: NWConnection) {
        conn.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if let data, !data.isEmpty { self.datagram(conn, Bytes(data)) }
            if error == nil && conn.state != .cancelled { self.receive(conn) }
        }
    }

    func datagram(_ conn: NWConnection, _ d: Bytes) {
        if isStun(d) {
            if d.u16(0) == 0x0101 || d.u16(0) == 0x0111 { // the page answering a knock
                if let knock = knocks[Array(d[8..<20])], answeredKnocks.insert(knock.to).inserted {
                    log("The page answered the knock at \(knock.to)\(d.u16(0) == 0x0111 ? " (with an error)" : "").")
                }
                return
            }
            guard let from = endpointIP(conn.endpoint)?.ip, serves(from) else {
                let who = endpointIP(conn.endpoint)?.ip.description ?? "\(conn.endpoint)"
                if ignoredSources.insert(who).inserted {
                    log("Ignored WebRTC checks from \(who): this relay serves \(servesText()) (--in).")
                }
                return
            }
            guard let check = stunAnswer(d, ufrag: state.ufrag, pwd: state.pwd, from: conn.endpoint) else {
                if ignoredSources.insert("bad \(from)").inserted {
                    log("Ignored a WebRTC check from \(from) with other credentials (an old link?).")
                }
                return
            }
            let u = check.remoteUfrag
            if let t = ended[u], Date().timeIntervalSince(t) < 120 { return } // that page's session is over
            var peer = peers[u]
            if peer == nil {
                if peers.count >= maxPages {
                    guard let idle = peers.values.filter({ $0.session == nil }).min(by: { $0.seen < $1.seen }) else { return }
                    drop(idle.ufrag, "too many pages")
                }
                pageNumber += 1
                let p = RtcPeer(ufrag: u, number: pageNumber, conn: conn, id: state.id, server: self)
                p.dtls.requiredFingerprint = { [weak self] in self?.answerFingerprint(u) }
                peers[u] = p
                peer = p
                vlog("Page \(p.number) checks in from \(p.remote).")
            }
            guard let peer else { return }
            conn.send(content: Data(check.response), completion: .idempotent)
            peer.seen = Date()
            if check.nominated || peer.session == nil { peer.conn = conn }
            if !peer.conns.contains(where: { $0 === conn }) { peer.conns.append(conn) }
            paths[pathKey(conn)] = u
            checked.insert(ObjectIdentifier(conn))
            return
        }
        // DTLS only from addresses whose checks were answered.
        guard (20...63).contains(d[0]), let u = paths[pathKey(conn)], let peer = peers[u] else { return }
        peer.seen = Date()
        peer.conn = conn
        if !peer.conns.contains(where: { $0 === conn }) {
            peer.conns.append(conn)
            checked.insert(ObjectIdentifier(conn))
        }
        for e in peer.dtls.handle(d) {
            switch e {
            case .send(let r): conn.send(content: Data(r), completion: .idempotent)
            case .connected:
                let cert = peer.dtls.clientCert == nil ? "none" : peer.dtls.clientCertVerified ? "its signature checked" : "not checked"
                vlog("Page \(peer.number): DTLS up (the page's certificate: \(cert)).")
            case .data(let packet): if !onSctp(u, peer.sctp.handle(packet)) { return }
            case .closed(let why):
                if peer.session == nil { log("Refused page \(peer.number) (\(peer.remote)): \(why).") }
                return drop(u, why)
            }
        }
        peer.checkWritable()
    }

    /// Returns false when the peer is gone.
    @discardableResult
    func onSctp(_ u: String, _ events: [SctpEvent]) -> Bool {
        for e in events {
            guard let peer = peers[u] else { return false }
            switch e {
            case .send(let p):
                if let r = peer.dtls.send(p) { peer.conn.send(content: Data(r), completion: .idempotent) }
            case .open:
                guard peer.session == nil else { break }
                let session = WispSession(peer: peer)
                peer.session = session
                log("Page \(peer.number) connected from \(peer.remote).")
                session.start()
            case .message(let m):
                peer.session?.receive(m)
            case .closed(let why):
                drop(u, why)
                return false
            }
        }
        return true
    }

    func tick() {
        let now = Date()
        for (u, peer) in peers {
            if now.timeIntervalSince(peer.seen) > 60 {
                drop(u, "no word from the page for a minute")
            } else if peer.session == nil && now.timeIntervalSince(peer.born) > 30 {
                drop(u, "no channel 30 s after the first check")
            } else {
                onSctp(u, peer.sctp.tick())
            }
        }
        ended = ended.filter { now.timeIntervalSince($0.value) < 120 }
        answers = answers.filter { now.timeIntervalSince($0.value.at) < 120 }
        knocks = knocks.filter { now.timeIntervalSince($0.value.at) < 120 }
    }

    /// Ends a page's session: SCTP ABORT and DTLS close_notify, so its
    /// browser sees the connection fail, and its checks unanswered for 2
    /// minutes.
    func drop(_ u: String, _ why: String) {
        guard let peer = peers.removeValue(forKey: u) else { return }
        ended[u] = Date()
        if let a = peer.sctp.abort(), let r = peer.dtls.send(a) { peer.conn.send(content: Data(r), completion: .idempotent) }
        if let r = peer.dtls.closeNotify() { peer.conn.send(content: Data(r), completion: .idempotent) }
        if let session = peer.session {
            session.end(why)
        } else {
            vlog("Page \(peer.number) went away before opening the channel (\(why)).")
        }
        peer.session = nil
        peer.writable = []
        for (k, v) in paths where v == u { paths.removeValue(forKey: k) }
        let conns = peer.conns
        for c in conns { checked.remove(ObjectIdentifier(c)) }
        queue.asyncAfter(deadline: .now() + 0.5) { for c in conns { c.cancel() } }
    }

    // The page's answer: when this device lets nothing in (a firewall), the
    // page's checks never arrive. Knocking (checks sent to the page) opens
    // the firewall for the page's addresses; the page's own checks then get
    // through and are answered as usual.

    /// The certificate SHA-256 a page must present: the one its answer named
    /// in the last 2 minutes.
    func answerFingerprint(_ u: String) -> Bytes? {
        guard let a = answers[u], Date().timeIntervalSince(a.at) < 120 else { return nil }
        return a.fingerprint
    }

    /// Sends each of the page's candidates five checks, 400 ms apart, from
    /// each address of the link of its family, on the WebRTC port.
    func knock(_ answer: PageAnswer, _ targets: [(ip: IP, port: UInt16)]) {
        answers[answer.ufrag] = (answer.fingerprint, Date())
        let locals = (shownAddresses ?? linkAddresses()).compactMap { IP.parse($0) }
        var flows = 0
        for t in targets {
            let to = "\(t.ip.hostText):\(t.port)"
            let from = locals.filter { $0.isV4 == t.ip.isV4 }
            if from.isEmpty {
                log("Can't knock at \(to): the link has no \(t.ip.isV4 ? "IPv4" : "IPv6") address of this device.")
                continue
            }
            for local in from {
                knockFlow(from: local, to: t.ip, port: t.port, answer: answer)
                flows += 1
            }
        }
        if flows > 0 { log("Knocking at the page (\(flows) path\(flows == 1 ? "" : "s"), five checks each): its own checks should get through now.") }
    }

    func knockFlow(from local: IP, to remote: IP, port remotePort: UInt16, answer: PageAnswer) {
        guard let ours = NWEndpoint.Port(rawValue: port), let theirs = NWEndpoint.Port(rawValue: remotePort) else { return }
        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true // the listener holds the port too
        params.requiredLocalEndpoint = .hostPort(host: nwHost(local), port: ours)
        let conn = NWConnection(host: nwHost(remote), port: theirs, using: params)
        let to = "\(remote.hostText):\(remotePort)"
        conn.stateUpdateHandler = { state in
            if case .failed(let error) = state { log("Couldn't knock at \(to) from \(local): \(error).") }
        }
        accept(conn) // read like the listener's flows: the page's checks may come in on it
        for i in 0..<5 {
            queue.asyncAfter(deadline: .now() + 0.4 * Double(i)) { [weak self] in
                guard let self, conn.state != .cancelled else { return }
                let (message, tx) = stunKnock(pageUfrag: answer.ufrag, pagePwd: answer.pwd, ufrag: self.state.ufrag, tieBreaker: self.tieBreaker)
                self.knocks[tx] = (to, Date())
                conn.send(content: Data(message), completion: .idempotent)
            }
        }
    }

    func shutdown() {
        for u in Array(peers.keys) { drop(u, "the relay stopped") }
        listener?.cancel()
    }
}

// MARK: - The page's answer

/// What the page shows when it can't reach the relay (docs/sockets.md,
/// "Answer"): siw-answer:1.<ufrag>.<pwd>.<fingerprint>.<host:port>,…
struct PageAnswer {
    let ufrag: String
    let pwd: String
    let fingerprint: Bytes // SHA-256 of the page's DTLS certificate
    let candidates: [(host: String, port: UInt16)]
}

/// Reads an answer line; nil and why not for one that can't be read.
func parseAnswer(_ line: String) -> (answer: PageAnswer?, error: String?) {
    let prefix = "siw-answer:1."
    guard line.hasPrefix(prefix) else { return (nil, "a version of the answer this relay doesn't know") }
    let parts = line.dropFirst(prefix.count).split(separator: ".", maxSplits: 3, omittingEmptySubsequences: false).map(String.init)
    guard parts.count == 4 else { return (nil, "it doesn't have the ufrag, password, fingerprint and candidates") }
    let ice = { (s: String) in s.unicodeScalars.allSatisfy { ($0.isASCII && CharacterSet.alphanumerics.contains($0)) || $0 == "+" || $0 == "/" } }
    guard (4...256).contains(parts[0].count), (22...256).contains(parts[1].count), ice(parts[0]), ice(parts[1]) else {
        return (nil, "its ICE credentials aren't well-formed")
    }
    let b64 = parts[2].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "="
    guard parts[2].count == 43, parts[2].allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }),
          let fp = Data(base64Encoded: b64), fp.count == 32 else { return (nil, "its fingerprint isn't 43 characters of base64url") }
    var candidates: [(host: String, port: UInt16)] = []
    for c in parts[3].split(separator: ",").prefix(16) {
        let text = String(c)
        guard let colon = text.lastIndex(of: ":"), let port = UInt16(text[text.index(after: colon)...]), port > 0 else { continue }
        var host = String(text[..<colon])
        if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) } else if host.contains(":") { continue }
        if !host.isEmpty { candidates.append((host, port)) }
    }
    guard !candidates.isEmpty else { return (nil, "it has no candidate (host:port)") }
    return (PageAnswer(ufrag: parts[0], pwd: parts[1], fingerprint: Bytes(fp), candidates: candidates), nil)
}

/// A one-shot Bonjour lookup of a .local name (A and AAAA), for up to 2 s.
final class NameLookup: @unchecked Sendable {
    nonisolated(unsafe) static var live: [Int: NameLookup] = [:]
    nonisolated(unsafe) static var nextToken = 1
    let token: Int
    var ref: DNSServiceRef?
    var found: [IP] = []
    var done: (([IP]) -> Void)?

    init(_ name: String, done: @escaping ([IP]) -> Void) {
        token = NameLookup.nextToken
        NameLookup.nextToken += 1
        self.done = done
        var ref: DNSServiceRef?
        let err = DNSServiceGetAddrInfo(&ref, 0, 0, DNSServiceProtocol(kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6), name,
                                        { _, flags, ifIndex, err, _, address, _, context in
                                            NameLookup.got(Int(bitPattern: context), flags, ifIndex, err, address)
                                        }, UnsafeMutableRawPointer(bitPattern: token))
        guard err == DNSServiceErrorType(kDNSServiceErr_NoError), let ref else {
            queue.async { [self] in finish() }
            return
        }
        DNSServiceSetDispatchQueue(ref, queue)
        self.ref = ref
        NameLookup.live[token] = self
        queue.asyncAfter(deadline: .now() + 2) { [self] in finish() }
    }

    static func got(_ token: Int, _ flags: DNSServiceFlags, _ ifIndex: UInt32, _ err: DNSServiceErrorType, _ address: UnsafePointer<sockaddr>?) {
        guard let lookup = live[token], err == DNSServiceErrorType(kDNSServiceErr_NoError),
              flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0, let address, var ip = ipFromSockaddr(address) else { return }
        if !ip.isV4 && ip.isLinkLocal {
            var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE) + 1)
            if if_indextoname(ifIndex, &name) != nil { ip = IP(bytes: ip.bytes, zone: name.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }) }
        }
        if !lookup.found.contains(ip) { lookup.found.append(ip) }
        if lookup.found.count == 1 { queue.asyncAfter(deadline: .now() + 0.3) { lookup.finish() } } // the other family, if any
    }

    func finish() {
        if let ref { DNSServiceRefDeallocate(ref) }
        ref = nil
        NameLookup.live.removeValue(forKey: token)
        let d = done
        done = nil
        d?(found)
    }
}

/// Takes a line that may be the page's answer (typed, pasted or scanned):
/// resolves its candidates, keeps the local ones, and knocks.
func takeAnswer(_ raw: String, from source: String) {
    let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !line.isEmpty, let rtc else { return }
    guard line.hasPrefix("siw-answer:") else {
        log("Ignored a line from \(source): the page's answer starts with siw-answer:.")
        return
    }
    let (parsed, error) = parseAnswer(line)
    guard let answer = parsed else {
        log("Ignored the answer from \(source): \(error ?? "it can't be read").")
        return
    }
    log("Took the page's answer from \(source): \(answer.candidates.count) candidate\(answer.candidates.count == 1 ? "" : "s").")
    var targets: [(ip: IP, port: UInt16)] = []
    var waiting = answer.candidates.count
    func add(_ ips: [IP], _ c: (host: String, port: UInt16), _ why: String = "didn't resolve") {
        let shown = c.host.contains(":") ? "[\(c.host)]:\(c.port)" : "\(c.host):\(c.port)"
        if ips.isEmpty {
            log("  \(shown): \(why), left out.")
        }
        for ip in ips {
            let resolved = ip.description == c.host ? shown : "\(shown) (\(ip))"
            if !serves(ip) {
                log("  \(resolved): not an address this relay serves, left out.")
            } else if !targets.contains(where: { $0.ip == ip && $0.port == c.port }) {
                log("  \(resolved)")
                targets.append((ip, c.port))
            }
        }
        waiting -= 1
        if waiting == 0 {
            if targets.isEmpty {
                log("Nothing in the answer to knock at.")
            } else {
                rtc.knock(answer, targets)
            }
        }
    }
    for c in answer.candidates {
        if let ip = IP.parse(c.host) {
            add([ip], c)
        } else if c.host.lowercased().hasSuffix(".local") || c.host.lowercased().hasSuffix(".local.") {
            _ = NameLookup(c.host) { ips in add(ips, c) }
        } else {
            add([], c, "not an address or a .local name")
        }
    }
}

#if !canImport(PlaygroundSupport)
/// The page's answer, pasted into this window: one line each. The end of
/// the input stops this quietly.
func readAnswers() {
    let reader = Thread {
        while let line = readLine() {
            queue.async { takeAnswer(line, from: "the terminal") }
        }
    }
    reader.start()
}
#endif

// MARK: - Wisp

enum Wisp {
    static let connect: UInt8 = 0x01, data: UInt8 = 0x02, cont: UInt8 = 0x03, close: UInt8 = 0x04, info: UInt8 = 0x05
    static let bound: UInt8 = 0xF1, accept: UInt8 = 0xF2, sockopt: UInt8 = 0xF3, interfaces: UInt8 = 0xF4
    static let peers: UInt8 = 0xF5, status: UInt8 = 0xF6
    static let tcp: UInt8 = 0x01, udp: UInt8 = 0x02, listener: UInt8 = 0xF1, udpSocket: UInt8 = 0xF2
    static let extOpenConfirm: UInt8 = 0x05, extSockets: UInt8 = 0xF0, extRelayInfo: UInt8 = 0xF1
    static let serverBit: UInt32 = 0x8000_0000
}

enum Reason {
    static let voluntary: UInt8 = 0x02, network: UInt8 = 0x03, incompatible: UInt8 = 0x04
    static let invalid: UInt8 = 0x41, unreachable: UInt8 = 0x42, timeout: UInt8 = 0x43, refused: UInt8 = 0x44
    static let blocked: UInt8 = 0x48, throttled: UInt8 = 0x49
}

func wispPacket(_ type: UInt8, _ id: UInt32, _ payload: Bytes = []) -> Bytes {
    var b: Bytes = [type]
    b.reserveCapacity(5 + payload.count)
    b.putLE32(id)
    return b + payload
}

func wispContinue(_ id: UInt32, _ credit: UInt32) -> Bytes {
    var p = Bytes()
    p.putLE32(credit)
    return wispPacket(Wisp.cont, id, p)
}

func wispClose(_ id: UInt32, _ reason: UInt8) -> Bytes { wispPacket(Wisp.close, id, [reason]) }

func reasonFor(_ error: NWError) -> UInt8 {
    switch error {
    case .posix(let code):
        switch code {
        case .ECONNREFUSED: return Reason.refused
        case .ETIMEDOUT: return Reason.timeout
        case .EHOSTUNREACH, .ENETUNREACH, .EADDRNOTAVAIL, .EHOSTDOWN, .ENETDOWN: return Reason.unreachable
        default: return Reason.network
        }
    case .dns: return Reason.unreachable
    default: return Reason.network
    }
}

/// One Wisp session: a page's data channel and the streams on it.
final class WispSession: @unchecked Sendable {
    weak var peer: RtcPeer?
    let number: Int
    let name: String
    var handshaken = false
    var closing = false
    var ended = false
    var sockets = false
    var relayInfo = false
    var streams: [UInt32: WispStream] = [:]
    var listeners = 0, udpSockets = 0, opened = 0
    var nextServerID = Wisp.serverBit
    var tokens = maxNewStreamsPerSecond
    var lastFill: Date?

    init(peer: RtcPeer) {
        self.peer = peer
        number = peer.number
        name = "page \(peer.number)"
    }

    func send(_ packet: Bytes) {
        guard !ended else { return }
        peer?.sendMessage(packet)
    }

    func whenWritable(_ f: @escaping () -> Void) {
        guard !ended, let peer else { return }
        peer.whenWritable(f)
    }

    /// Wisp v2: the server's INFO first.
    func start() {
        var info: Bytes = [2, 0]
        for (ext, data) in [(Wisp.extOpenConfirm, Bytes()), (Wisp.extSockets, [1]), (Wisp.extRelayInfo, [1])] {
            info.append(ext)
            info.putLE32(UInt32(data.count))
            info += data
        }
        send(wispPacket(Wisp.info, 0, info))
        queue.asyncAfter(deadline: .now() + 15) { [weak self] in
            guard let self, !self.ended, !self.handshaken else { return }
            self.fail("no Wisp INFO from the page in 15 s")
        }
    }

    /// Ends the session after a moment, so a CLOSE just sent gets out.
    func fail(_ why: String) {
        guard !closing else { return }
        closing = true
        queue.asyncAfter(deadline: .now() + 0.5) { [weak self] in self?.peer?.close(why) }
    }

    func end(_ why: String) {
        guard !ended else { return }
        ended = true
        for st in Array(streams.values) {
            st.clientClosed = true
            st.end(0, notify: false)
        }
        streams = [:]
        log("Page \(number) disconnected (\(why); \(opened) streams opened).")
    }

    func receive(_ m: Bytes) {
        guard !ended, !closing, m.count >= 5 else { return }
        let type = m[0], id = m.le32(1), payload = Array(m[5...])
        guard handshaken else { return handshake(type, payload) }
        switch type {
        case Wisp.connect:
            onConnect(id, payload)
        case Wisp.data:
            streams[id]?.onData(payload)
        case Wisp.close:
            guard let st = streams.removeValue(forKey: id) else { return }
            st.clientClosed = true
            vlog("\(name): stream \(id) (\(st.target)) closed by the page: reason 0x\(String(payload.first ?? 0, radix: 16))")
            st.onClientClose()
        case Wisp.sockopt:
            guard let st = streams[id] else { return }
            if sockets && st is UdpStream {
                st.onSockopt(payload)
            } else {
                log("Refused a SOCKOPT on stream \(id) (\(st.target)) of \(name): not a UDP socket.")
                st.end(Reason.invalid, notify: true)
            }
        case Wisp.interfaces:
            if sockets && id == 0 { send(wispPacket(Wisp.interfaces, 0, interfacesJSON(arrived: peer?.localIP))) }
        case Wisp.peers:
            if relayInfo && id == 0 {
                peerBrowser.request { [weak self] json in self?.send(wispPacket(Wisp.peers, 0, json)) }
            }
        case Wisp.status:
            if relayInfo && id == 0 { send(wispPacket(Wisp.status, 0, statusJSON(for: peer))) }
        default:
            break // CONTINUE and INFO from a page mean nothing here, and other types are unknown
        }
    }

    func handshake(_ type: UInt8, _ p: Bytes) {
        switch type {
        case Wisp.info:
            var exts: [UInt8: Bytes] = [:]
            var pos = 2
            var ok = p.count >= 2
            while ok && pos < p.count {
                guard pos + 5 <= p.count else {
                    ok = false
                    break
                }
                let size = Int(p.le32(pos + 1))
                guard size <= p.count - pos - 5 else {
                    ok = false
                    break
                }
                exts[p[pos]] = Array(p[pos + 5..<pos + 5 + size])
                pos += 5 + size
            }
            guard ok else {
                send(wispClose(0, Reason.invalid))
                return fail("a malformed Wisp INFO")
            }
            guard p[0] == 2 else {
                send(wispClose(0, Reason.incompatible))
                return fail("the page speaks Wisp \(p[0]).\(p[1])")
            }
            sockets = exts[Wisp.extSockets]?.first == 1
            relayInfo = exts[Wisp.extRelayInfo]?.first == 1
            handshaken = true
            send(wispContinue(0, wispBuffer))
            vlog("\(name): Wisp v2 (socket extension \(sockets ? "on" : "off"), relay information \(relayInfo ? "on" : "off")).")
        case Wisp.close:
            fail("the page rejected the Wisp handshake")
        default:
            send(wispClose(0, Reason.invalid))
            fail("packet type 0x\(String(type, radix: 16)) before the page's Wisp INFO")
        }
    }

    func allowNewStream() -> Bool {
        let now = Date()
        if let last = lastFill { tokens = min(maxNewStreamsPerSecond, tokens + now.timeIntervalSince(last) * maxNewStreamsPerSecond) }
        lastFill = now
        guard tokens >= 1 else { return false }
        tokens -= 1
        return true
    }

    func refuse(_ id: UInt32, _ target: String, _ reason: UInt8, _ why: String) {
        log("\(reason == Reason.blocked ? "Blocked" : "Refused") \(target) (stream \(id)) of \(name): \(why).")
        send(wispClose(id, reason))
    }

    func onConnect(_ id: UInt32, _ p: Bytes) {
        guard id != 0 else { return }
        guard p.count >= 3, let host = String(bytes: p[3...], encoding: .utf8) else { return send(wispClose(id, Reason.invalid)) }
        let type = p[0], port = p.le16(1)
        let target = targetText(type, host, port)
        if id & Wisp.serverBit != 0 { return refuse(id, target, Reason.invalid, "stream ID \(id) is one the relay picks") }
        if (type == Wisp.listener || type == Wisp.udpSocket) && !sockets {
            return refuse(id, target, Reason.invalid, "the page didn't ask for the socket extension")
        }
        if let old = streams[id] { // a page bug: the ID is still in use
            return old.end(Reason.invalid, notify: true)
        }
        if streams.count >= maxStreams { return refuse(id, target, Reason.throttled, "\(maxStreams) streams open") }
        if type == Wisp.listener && listeners >= maxListeners { return refuse(id, target, Reason.throttled, "\(maxListeners) listeners open") }
        if type == Wisp.udpSocket && udpSockets >= maxUdpSockets { return refuse(id, target, Reason.throttled, "\(maxUdpSockets) UDP sockets open") }
        if !allowNewStream() { return refuse(id, target, Reason.throttled, "too many new streams per second") }
        switch type {
        case Wisp.tcp where host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) == storageHost:
            guard storageDir != nil, port == storagePort else {
                return refuse(id, target, Reason.blocked, "this relay keeps no IPAs (--store)")
            }
            let st = StorageStream(id: id, session: self, target: target)
            adopt(st)
            st.start()
        case Wisp.tcp:
            switch dialPlan(host, port) {
            case .invalid(let why): refuse(id, target, Reason.invalid, why)
            case .blocked(let why): refuse(id, target, Reason.blocked, why)
            case .ip(let ip):
                let st = TcpStream(id: id, session: self, target: target)
                adopt(st)
                st.dial([ip], port: port, deadline: Date() + connectTimeout)
            case .name(let name):
                let st = TcpStream(id: id, session: self, target: target)
                adopt(st)
                st.dialName(name, port: port)
            }
        case Wisp.udp:
            refuse(id, target, Reason.blocked, "this relay has no UDP streams")
        case Wisp.listener:
            let st = ListenerStream(id: id, session: self, target: target)
            adopt(st)
            st.open(host: host, port: port)
        case Wisp.udpSocket:
            let st = UdpStream(id: id, session: self, target: target)
            adopt(st)
            st.open(host: host, port: port)
        default:
            refuse(id, target, Reason.invalid, "unknown stream type \(type)")
        }
    }

    func adopt(_ st: WispStream) {
        streams[st.id] = st
        opened += 1
        if st is ListenerStream { listeners += 1 }
        if st is UdpStream { udpSockets += 1 }
    }

    /// Drops a stream that ended from the session's books.
    func forget(_ st: WispStream) {
        if streams[st.id] === st { streams.removeValue(forKey: st.id) }
        if st is ListenerStream { listeners -= 1 }
        if st is UdpStream { udpSockets -= 1 }
    }

    /// A connection a listener took: a new stream with an ID this relay picks.
    func accepted(_ conn: NWConnection, by listener: ListenerStream) {
        guard let (ip, port) = endpointIP(conn.endpoint) else { return conn.cancel() }
        let from = "\(ip.hostText):\(port)"
        guard serves(ip) else {
            log("Refused a connection from \(from) to \(listener.target) of \(name): this relay serves \(servesText()) (--in).")
            return conn.cancel()
        }
        guard !ended, !listener.ended, !listener.clientClosed else { return conn.cancel() }
        guard streams.count < maxStreams else {
            log("Refused a connection from \(from) to \(listener.target) of \(name): \(maxStreams) streams open.")
            return conn.cancel()
        }
        var id = nextServerID
        while streams[id] != nil { id = id &+ 1 == 0 ? Wisp.serverBit : id &+ 1 }
        nextServerID = id &+ 1 == 0 ? Wisp.serverBit : id &+ 1
        let st = TcpStream(id: id, session: self, target: "tcp from \(from) (listener \(listener.id))")
        streams[id] = st
        opened += 1
        log("\(from) connected to port \(listener.boundPort) of \(name).")
        var accept = Bytes()
        accept.putLE32(id)
        accept.putLE16(port)
        accept += Bytes(ip.description.utf8)
        send(wispPacket(Wisp.accept, listener.id, accept))
        // The new stream starts like one the page opened: a CONTINUE with its buffer.
        send(wispContinue(id, wispBuffer))
        st.attach(conn)
    }
}

func targetText(_ type: UInt8, _ host: String, _ port: UInt16) -> String {
    let kind: String
    switch type {
    case Wisp.tcp: kind = "tcp"
    case Wisp.udp: kind = "udp"
    case Wisp.listener: kind = "listen tcp"
    case Wisp.udpSocket: kind = "udp socket"
    default: kind = "type\(type)"
    }
    return "\(kind) \(host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host):\(port)"
}

/// A Wisp stream: a TCP connection, a TCP listener or a UDP socket.
class WispStream: @unchecked Sendable {
    let id: UInt32
    let session: WispSession
    let target: String
    var ended = false
    var clientClosed = false

    init(id: UInt32, session: WispSession, target: String) {
        self.id = id
        self.session = session
        self.target = target
    }

    func onData(_ payload: Bytes) {}
    func onSockopt(_ payload: Bytes) { end(Reason.invalid, notify: true) }
    /// The page's CLOSE (the stream is already out of the session's map).
    func onClientClose() { end(0, notify: false) }
    /// Releases what the stream holds.
    func teardown() {}

    /// Tears the stream down once; notify sends CLOSE with reason unless
    /// the page closed the stream itself.
    func end(_ reason: UInt8, notify: Bool) {
        guard !ended else { return }
        ended = true
        session.forget(self)
        teardown()
        if notify && !clientClosed { session.send(wispClose(id, reason)) }
        vlog("\(session.name): stream \(id) \(target): closed\(notify && !clientClosed ? String(format: " (0x%02x)", reason) : "")")
    }

    /// Logs why the stream is refused or closed, and closes it.
    func refuse(_ reason: UInt8, _ why: String) {
        if !clientClosed {
            log("\(reason == Reason.blocked ? "Blocked" : "Refused") \(target) (stream \(id)) of \(session.name): \(why).")
        }
        end(reason, notify: true)
    }
}

/// A TCP connection: dialed (full relay) or taken by a listener.
final class TcpStream: WispStream, @unchecked Sendable {
    var conn: NWConnection?
    var ready = false
    var pending: [Bytes] = [] // the page's data before the connection is up
    var buffered = 0 // DATA packets pending or being written
    var sinceContinue = 0

    var credit: UInt32 { UInt32(max(0, Int(wispBuffer) - buffered)) }

    func dialName(_ name: String, port: UInt16) {
        let deadline = Date() + connectTimeout
        DispatchQueue.global().async {
            let found = resolve(name)
            queue.async {
                guard !self.ended else { return }
                if let error = found.error {
                    vlog("\(self.session.name): stream \(self.id) \(self.target): resolve: \(error)")
                    return self.end(Reason.unreachable, notify: true)
                }
                // Public addresses only (no DNS rebinding), unless everything is allowed.
                let ips = options.outbound == .full ? found.ips : found.ips.filter { $0.isPublic }
                guard !ips.isEmpty else {
                    return self.refuse(Reason.blocked, "\(name) resolves only to non-public addresses")
                }
                self.dial(ips, port: port, deadline: deadline)
            }
        }
    }

    /// Dials the addresses in turn until one answers; the connect timeout covers them all.
    func dial(_ addrs: [IP], port: UInt16, deadline: Date) {
        guard !ended, let ip = addrs.first, let nwPort = NWEndpoint.Port(rawValue: port) else { return }
        let rest = Array(addrs.dropFirst())
        let remaining = deadline.timeIntervalSinceNow
        guard remaining > 0.05 else { return end(Reason.timeout, notify: true) }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = max(1, Int(remaining.rounded(.up)))
        let conn = NWConnection(host: nwHost(ip), port: nwPort, using: NWParameters(tls: nil, tcp: tcp))
        self.conn = conn
        let settled = Flag()
        let failed: @Sendable (UInt8, String) -> Void = { [weak self] reason, detail in
            guard let self, !settled.on else { return }
            settled.on = true
            conn.cancel()
            if !rest.isEmpty && deadline.timeIntervalSinceNow > 0.05 { return self.dial(rest, port: port, deadline: deadline) }
            vlog("\(self.session.name): stream \(self.id) \(self.target): \(detail)")
            self.end(reason, notify: true)
        }
        conn.stateUpdateHandler = { [weak self] state in
            guard let self, !self.ended, self.conn === conn else { return }
            switch state {
            case .ready:
                if !settled.on {
                    settled.on = true
                    self.becameReady(confirm: true)
                }
            case .waiting(let error), .failed(let error):
                if self.ready {
                    vlog("\(self.session.name): stream \(self.id) \(self.target): \(error)")
                    self.end(Reason.network, notify: true)
                } else {
                    failed(reasonFor(error), "\(error)")
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
        queue.asyncAfter(deadline: .now() + remaining) { [weak self] in
            guard let self, !self.ended, self.conn === conn else { return }
            failed(Reason.timeout, "connect timed out")
        }
    }

    /// A connection a listener accepted.
    func attach(_ conn: NWConnection) {
        self.conn = conn
        conn.stateUpdateHandler = { [weak self] state in
            guard let self, !self.ended, self.conn === conn else { return }
            switch state {
            case .ready: if !self.ready { self.becameReady(confirm: false) }
            case .failed(let error):
                vlog("\(self.session.name): stream \(self.id) \(self.target): \(error)")
                self.end(Reason.network, notify: true)
            default: break
            }
        }
        conn.start(queue: queue)
    }

    func becameReady(confirm: Bool) {
        ready = true
        vlog("\(session.name): stream \(id) \(target): open")
        // Wisp v2's stream-open confirmation: the stream is up.
        if confirm && !clientClosed { session.send(wispContinue(id, credit)) }
        let waiting = pending
        pending = []
        for b in waiting { write(b) }
        readMore()
    }

    func readMore() {
        guard let conn, !ended, !clientClosed else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: readChunk) { [weak self] data, _, complete, error in
            guard let self, !self.ended, !self.clientClosed else { return }
            if let data, !data.isEmpty { self.session.send(wispPacket(Wisp.data, self.id, Bytes(data))) }
            if complete { return self.end(Reason.voluntary, notify: true) }
            if let error {
                vlog("\(self.session.name): stream \(self.id) \(self.target): read: \(error)")
                return self.end(Reason.network, notify: true)
            }
            self.session.whenWritable { [weak self] in self?.readMore() }
        }
    }

    override func onData(_ payload: Bytes) {
        guard !ended, !clientClosed else { return }
        if buffered >= 4 * Int(wispBuffer) { return refuse(Reason.throttled, "the page sent far more than its CONTINUE credit") }
        buffered += 1
        if ready { write(payload) } else { pending.append(payload) }
    }

    func write(_ b: Bytes) {
        guard let conn else { return }
        conn.send(content: Data(b), completion: .contentProcessed { [weak self] error in
            guard let self, !self.ended else { return }
            self.buffered -= 1
            if let error {
                vlog("\(self.session.name): stream \(self.id) \(self.target): write: \(error)")
                return self.end(Reason.network, notify: true)
            }
            if self.clientClosed {
                if self.buffered == 0 { self.end(0, notify: false) }
                return
            }
            self.sinceContinue += 1
            if self.sinceContinue >= max(1, Int(wispBuffer) / 2) {
                self.sinceContinue = 0
                self.session.send(wispContinue(self.id, self.credit))
            }
        })
    }

    /// The page's CLOSE: stop dialing, write what the page already sent, then close.
    override func onClientClose() {
        if !ready || buffered == 0 { return end(0, notify: false) }
        // Out of the session's map now: this keeps the stream until it's written.
        queue.asyncAfter(deadline: .now() + 10) { self.end(0, notify: false) }
    }

    override func teardown() {
        conn?.cancel()
        pending = []
    }

    deinit { conn?.cancel() }
}


// MARK: - The IPA storage (--store)

/// The folder, once main made it; nil: no storage.
nonisolated(unsafe) var storageDir: String?
let storageAllow = "OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MKCOL"
let storageReasons: [Int: String] = [
    200: "OK", 201: "Created", 204: "No Content", 207: "Multi-Status", 400: "Bad Request", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 409: "Conflict", 411: "Length Required", 413: "Payload Too Large",
    431: "Request Header Fields Too Large", 500: "Internal Server Error",
]
let storageHrefAllowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))

/// A request path's file under the storage folder, or nil for names that
/// start with a dot (the relay's own files, uploads in progress), "..",
/// or a NUL.
func storageTarget(_ raw: String) -> (full: String, parts: [String])? {
    guard let dir = storageDir else { return nil }
    let path = String(raw.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
    guard let decoded = path.removingPercentEncoding else { return nil }
    let parts: [String] = decoded.split(separator: "/").map(String.init).filter { $0 != "." }
    if parts.contains(where: storagePartRefused) { return nil }
    var url = URL(fileURLWithPath: dir)
    for part in parts { url.appendPathComponent(part) }
    return (url.path, parts)
}

/// A path part the storage doesn't serve: hidden (or ".."), a NUL, a backslash.
func storagePartRefused(_ part: String) -> Bool {
    let nul: Character = "\0", backslash: Character = "\\"
    return part.hasPrefix(".") || part.contains(nul) || part.contains(backslash)
}

func httpDate(_ d: Date) -> String {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.timeZone = TimeZone(identifier: "GMT")
    f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
    return f.string(from: d)
}

func xmlEscape(_ s: String) -> String {
    s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
}

func isFolder(_ path: String) -> Bool {
    var dir: ObjCBool = false
    return FileManager.default.fileExists(atPath: path, isDirectory: &dir) && dir.boolValue
}

/// One PROPFIND <response>, or nil if it's gone.
func storageEntry(_ parts: [String], _ full: String) -> String? {
    guard let attrs = try? FileManager.default.attributesOfItem(atPath: full) else { return nil }
    let folder = (attrs[.type] as? FileAttributeType) == .typeDirectory
    let href = "/" + parts.map { $0.addingPercentEncoding(withAllowedCharacters: storageHrefAllowed) ?? $0 }.joined(separator: "/")
        + (folder && !parts.isEmpty ? "/" : "")
    var props = ["<D:displayname>\(xmlEscape(parts.last ?? ""))</D:displayname>"]
    if let m = attrs[.modificationDate] as? Date { props.append("<D:getlastmodified>\(httpDate(m))</D:getlastmodified>") }
    if folder {
        props.append("<D:resourcetype><D:collection/></D:resourcetype>")
    } else {
        props += ["<D:resourcetype/>", "<D:getcontentlength>\((attrs[.size] as? NSNumber)?.intValue ?? 0)</D:getcontentlength>",
                  "<D:getcontenttype>application/octet-stream</D:getcontenttype>"]
    }
    return "<D:response><D:href>\(xmlEscape(href))</D:href><D:propstat><D:prop>\(props.joined())</D:prop>"
        + "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
}

func errnoText() -> String { String(cString: strerror(errno)) }

/// A stream to the IPA storage: one HTTP/1.1 request (WebDAV's OPTIONS,
/// PROPFIND, GET, HEAD, PUT, DELETE, MKCOL), answered by the relay itself,
/// then the stream closes. A PUT goes to a temporary file that takes the
/// name only once it is whole.
final class StorageStream: WispStream, @unchecked Sendable {
    var head = Bytes()
    var method: String?
    var path = ""
    var headers: [String: String] = [:]
    var length = 0 // the body's, from Content-Length
    var received = 0
    var body = Bytes() // a body that isn't a PUT's
    var upload: (handle: FileHandle, tmp: String, full: String)?
    var sending: FileHandle?
    var sinceContinue = 0
    var answered = false

    func start() {
        // Wisp v2's stream-open confirmation: there's nothing to dial.
        session.send(wispContinue(id, wispBuffer))
        vlog("\(session.name): stream \(id) \(target): open")
    }

    override func onData(_ payload: Bytes) {
        guard !ended, !clientClosed, !answered else { return }
        sinceContinue += 1
        if sinceContinue >= max(1, Int(wispBuffer) / 2) {
            sinceContinue = 0
            session.send(wispContinue(id, wispBuffer))
        }
        var data = payload
        if method == nil {
            let from = max(0, head.count - 3)
            head += payload
            guard let end = headEnd(from: from) else {
                if head.count > storageHeadMax { answer(431) }
                return
            }
            data = Array(head[(end + 4)...])
            guard parseHead(Array(head[..<end])) else { return }
        }
        takeBody(data)
    }

    func headEnd(from: Int) -> Int? {
        guard head.count >= 4 else { return nil }
        var i = from
        while i + 3 < head.count {
            if head[i] == 13 && head[i + 1] == 10 && head[i + 2] == 13 && head[i + 3] == 10 { return i }
            i += 1
        }
        return nil
    }

    func parseHead(_ raw: Bytes) -> Bool {
        let lines = (String(bytes: raw, encoding: .isoLatin1) ?? "").components(separatedBy: "\r\n")
        let first = lines[0].split(separator: " ", omittingEmptySubsequences: false).map(String.init)
        guard first.count == 3, first[2].hasPrefix("HTTP/1.") else {
            answer(400)
            return false
        }
        method = first[0]
        path = first[1]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else {
                answer(400)
                return false
            }
            headers[line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        if (headers["transfer-encoding"] ?? "").lowercased().contains("chunked") {
            answer(411)
            return false
        }
        guard let n = Int(headers["content-length"] ?? "0"), n >= 0 else {
            answer(400)
            return false
        }
        length = n
        if method != "PUT" && length > storageBodyMax {
            answer(413)
            return false
        }
        if method == "PUT" && !openUpload() { return false }
        if length == 0 { handle() }
        return true
    }

    func takeBody(_ data: Bytes) {
        guard !data.isEmpty, !answered else { return }
        let piece = data.prefix(length - received)
        received += piece.count
        if let upload {
            do {
                try upload.handle.write(contentsOf: Data(piece))
            } catch {
                dropUpload()
                return answer(500, "\(error.localizedDescription)")
            }
        } else {
            body += piece
        }
        if received >= length { handle() }
    }

    func openUpload() -> Bool {
        guard let (full, parts) = storageTarget(path) else {
            answer(403)
            return false
        }
        if parts.isEmpty || path.hasSuffix("/") || isFolder(full) {
            answer(405)
            return false
        }
        let parent = (full as NSString).deletingLastPathComponent
        guard isFolder(parent) else {
            answer(409)
            return false
        }
        let tmp = (parent as NSString).appendingPathComponent(".put-" + randomBytes(6).map { String(format: "%02x", $0) }.joined())
        guard FileManager.default.createFile(atPath: tmp, contents: nil), let h = FileHandle(forWritingAtPath: tmp) else {
            answer(500, "can't make \(tmp)")
            return false
        }
        upload = (h, tmp, full)
        return true
    }

    func dropUpload() {
        guard let u = upload else { return }
        upload = nil
        try? u.handle.close()
        try? FileManager.default.removeItem(atPath: u.tmp)
    }

    func handle() {
        let m = method ?? ""
        if m == "PUT", let u = upload {
            upload = nil
            let existed = FileManager.default.fileExists(atPath: u.full)
            try? u.handle.close()
            if rename(u.tmp, u.full) != 0 {
                let why = errnoText()
                try? FileManager.default.removeItem(atPath: u.tmp)
                return answer(500, why)
            }
            return answer(existed ? 204 : 201)
        }
        if m == "OPTIONS" { return answer(200, extra: [("DAV", "1"), ("Allow", storageAllow)]) }
        guard ["PROPFIND", "GET", "HEAD", "DELETE", "MKCOL"].contains(m) else { return answer(405, extra: [("Allow", storageAllow)]) }
        guard let (full, parts) = storageTarget(path) else { return answer(403) }
        let fm = FileManager.default
        if m == "MKCOL" {
            if fm.fileExists(atPath: full) { return answer(405) }
            guard isFolder((full as NSString).deletingLastPathComponent) else { return answer(409) }
            do { try fm.createDirectory(atPath: full, withIntermediateDirectories: false) } catch { return answer(500, error.localizedDescription) }
            return answer(201)
        }
        guard fm.fileExists(atPath: full) else { return answer(404) }
        if m == "DELETE" {
            guard !parts.isEmpty else { return answer(403) }
            do { try fm.removeItem(atPath: full) } catch { return answer(500, error.localizedDescription) }
            return answer(204)
        }
        if m == "PROPFIND" {
            var entries = [storageEntry(parts, full)]
            if isFolder(full) && headers["depth"] != "0" {
                guard let names = try? fm.contentsOfDirectory(atPath: full) else { return answer(500, "can't list \(path)") }
                entries += names.sorted().filter { !$0.hasPrefix(".") }.map { storageEntry(parts + [$0], (full as NSString).appendingPathComponent($0)) }
            }
            let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">"
                + entries.compactMap { $0 }.joined() + "</D:multistatus>"
            return answer(207, Bytes(xml.utf8), extra: [("Content-Type", "application/xml; charset=\"utf-8\"")])
        }
        if isFolder(full) { return answer(405) }
        guard let attrs = try? fm.attributesOfItem(atPath: full), let f = FileHandle(forReadingAtPath: full) else {
            return answer(500, "can't open \(path)")
        }
        let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
        var extra = [("Content-Type", "application/octet-stream")]
        if let d = attrs[.modificationDate] as? Date { extra.append(("Last-Modified", httpDate(d))) }
        if m == "HEAD" {
            try? f.close()
            return answer(200, nil, extra: extra, length: size)
        }
        sending = f
        answer(200, nil, extra: extra, length: size, keepOpen: true)
        pump()
    }

    func answer(_ status: Int, _ text: String) { answer(status, Bytes((text + "\n").utf8)) }

    /// Sends the answer's head (and a small body); closes the stream after
    /// it unless a file follows (keepOpen).
    func answer(_ status: Int, _ body: Bytes? = nil, extra: [(String, String)] = [], length: Int? = nil, keepOpen: Bool = false) {
        guard !answered else { return }
        answered = true
        var body = body
        if body == nil && length == nil && status >= 400 { body = Bytes("\(status) \(storageReasons[status] ?? "")\n".utf8) }
        let size = length ?? body?.count ?? 0
        let reason = storageReasons[status] ?? ""
        let head = ["HTTP/1.1 \(status) \(reason)", "Content-Length: \(size)", "Connection: close"] + extra.map { "\($0.0): \($0.1)" }
        if status >= 400 {
            log("Storage: \(method ?? "?") \(path.isEmpty ? "?" : path) of \(session.name): \(status).")
        } else {
            vlog("\(session.name): storage \(method ?? "?") \(path): \(status)")
        }
        let all = Bytes((head.joined(separator: "\r\n") + "\r\n\r\n").utf8) + (body ?? [])
        var i = 0
        while i < all.count {
            session.send(wispPacket(Wisp.data, id, Array(all[i..<min(i + readChunk, all.count)])))
            i += readChunk
        }
        if !keepOpen { end(Reason.voluntary, notify: true) }
    }

    /// Sends the GET's file, pausing while the channel holds a megabyte.
    func pump() {
        while !ended, let f = sending {
            if let peer = session.peer, peer.sctp.bufferedBytes >= 1 << 20 {
                return session.whenWritable { [weak self] in self?.pump() }
            }
            let chunk: Data
            do {
                chunk = try f.read(upToCount: readChunk) ?? Data()
            } catch {
                log("Storage: reading \(path) for \(session.name): \(error.localizedDescription).")
                return end(Reason.network, notify: true)
            }
            if chunk.isEmpty { return end(Reason.voluntary, notify: true) }
            session.send(wispPacket(Wisp.data, id, Bytes(chunk)))
        }
    }

    override func teardown() {
        dropUpload()
        try? sending?.close()
        sending = nil
    }
}

/// Makes the storage folder; without one the page keeps no IPAs here.
func startStorage() {
    guard let d = options.storageFolder else { return }
    do {
        try FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        storageDir = d
    } catch {
        say("Keeping no IPAs: can't make \(d): \(error.localizedDescription).")
    }
}

/// A TCP listener (socket extension): its connections become streams.
final class ListenerStream: WispStream, @unchecked Sendable {
    var listener: NWListener?
    var boundPort: UInt16 = 0

    func open(host: String, port: UInt16) {
        let ip = IP.parse(host)
        if !host.isEmpty && ip == nil { return refuse(Reason.invalid, "\(host) isn't an IP address") }
        let families = ip.map { (v4: $0.isV4, v6: !$0.isV4) } ?? (v4: true, v6: true)
        let specific = ip.flatMap { $0.isUnspecified ? nil : $0 }
        guard listenPorts.contains(port) else {
            return refuse(Reason.blocked, "listeners may take port 50890, or one the system picks (0)")
        }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcp)
        if host == "0.0.0.0" || host == "::" || host == "[::]" {
            (params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = families.v4 ? .v4 : .v6
        }
        let nwPort = port == 0 ? NWEndpoint.Port.any : NWEndpoint.Port(rawValue: port)!
        let l: NWListener
        do {
            if let ip = specific {
                params.requiredLocalEndpoint = .hostPort(host: nwHost(ip), port: nwPort)
                l = try NWListener(using: params)
            } else {
                l = try NWListener(using: params, on: nwPort)
            }
        } catch {
            return refuse(Reason.network, "\(error)")
        }
        listener = l
        let bound = Flag()
        l.stateUpdateHandler = { [weak self] state in
            guard let self, !self.ended else { return }
            switch state {
            case .ready:
                guard !bound.on else { return }
                bound.on = true
                self.boundPort = l.port?.rawValue ?? port
                let addrs = specific.map { [$0.plain] } ?? boundAddresses(v4: families.v4, v6: families.v6)
                var payload = Bytes()
                payload.putLE16(self.boundPort)
                payload += Bytes(addrs.joined(separator: ",").utf8)
                self.session.send(wispPacket(Wisp.bound, self.id, payload))
                vlog("\(self.session.name): stream \(self.id) \(self.target): listening on port \(self.boundPort)")
            case .failed(let error), .waiting(let error):
                self.refuse(Reason.network, "\(error)")
            default:
                break
            }
        }
        l.newConnectionHandler = { [weak self] conn in
            guard let self, !self.ended else { return conn.cancel() }
            self.session.accepted(conn, by: self)
        }
        l.start(queue: queue)
    }

    override func onData(_ payload: Bytes) { refuse(Reason.invalid, "DATA on a listener") }

    override func teardown() { listener?.cancel() }

    deinit { listener?.cancel() }
}

/// Where a listener or socket on the unspecified address can be reached:
/// every address of the host's up, non-loopback interfaces, in the families bound.
func boundAddresses(v4: Bool, v6: Bool) -> [String] {
    var out: [String] = []
    for i in listInterfaces() {
        for a in i.addrs where !a.ip.isLoopback && (a.ip.isV4 ? v4 : v6) && !out.contains(a.ip.plain) { out.append(a.ip.plain) }
    }
    return out
}

// MARK: - UDP sockets and Bonjour

/// A UDP socket (socket extension) for mDNS only: a datagram to port 5353
/// of a local address is sent as it is (one flow per destination); an
/// announcement to 224.0.0.251:5353 is handed to Bonjour instead. No socket
/// is bound and nothing is received, so BOUND carries a pseudo port.
final class UdpStream: WispStream, @unchecked Sendable {
    var ifIndex: UInt32 = 0 // kDNSServiceInterfaceIndexAny: every interface Bonjour uses
    var ifName = "every interface"
    var sinceContinue = 0
    var ads: [String: BonjourAd] = [:]
    var flows: [String: NWConnection] = [:] // unicast, by "address:port"
    var failedTo = Set<String>() // destinations whose failure was logged

    func open(host: String, port: UInt16) {
        if !host.isEmpty {
            guard let ip = IP.parse(host) else { return refuse(Reason.invalid, "\(host) isn't an IP address") }
            guard ip.isV4 else { return refuse(Reason.blocked, "UDP sockets are IPv4 only") }
        }
        guard port == 0 else { return refuse(Reason.blocked, "UDP sockets take a port the system picks (0)") }
        // A pseudo port: nothing is bound, the page never uses it.
        let pseudo = UInt16.random(in: 49152...65535)
        var payload = Bytes()
        payload.putLE16(pseudo)
        let addrs = host.isEmpty || IP.parse(host)!.isUnspecified ? boundAddresses(v4: true, v6: false) : [IP.parse(host)!.plain]
        payload += Bytes(addrs.joined(separator: ",").utf8)
        session.send(wispPacket(Wisp.bound, id, payload))
        session.send(wispContinue(id, wispBuffer))
    }

    override func onData(_ p: Bytes) {
        guard !ended else { return }
        guard p.count >= 3, p.count >= 3 + Int(p[2]) else { return refuse(Reason.invalid, "a malformed datagram") }
        let port = p.le16(0), n = Int(p[2])
        let text = String(decoding: p[3..<3 + n], as: UTF8.self)
        guard let ip = IP.parse(text), port != 0 else {
            return refuse(Reason.invalid, "a datagram to \"\(text)\" port \(port): not an IP address and port")
        }
        let dst = "\(ip.hostText):\(port)"
        let datagram = Array(p[(3 + n)...])
        if unicastAllowed(ip, port) {
            sendUnicast(datagram, to: ip, port: port)
        } else {
            guard ip.unzoned == IP.mdnsGroup && port == 5353 else {
                return refuse(Reason.blocked, "a datagram to \(dst): only mDNS is allowed (224.0.0.251:5353, or port 5353 of a local address)")
            }
            guard let services = parseAnnouncement(datagram) else {
                return refuse(Reason.blocked, "a datagram to \(dst) that isn't an mDNS announcement: this relay hands those to Bonjour and sends nothing else to the group")
            }
            for s in services { announce(s) }
            guard !ended else { return }
        }
        sinceContinue += 1
        if sinceContinue >= max(1, Int(wispBuffer) / 2) {
            sinceContinue = 0
            session.send(wispContinue(id, wispBuffer))
        }
    }

    /// Sends a datagram as it is, on this socket's flow to that address (the
    /// system picks the source). Replies are never read.
    func sendUnicast(_ datagram: Bytes, to ip: IP, port: UInt16) {
        let dst = "\(ip.hostText):\(port)"
        let conn: NWConnection
        if let c = flows[dst] {
            conn = c
        } else {
            conn = NWConnection(host: nwHost(ip), port: NWEndpoint.Port(rawValue: port)!, using: .udp)
            conn.stateUpdateHandler = { [weak self] state in
                switch state {
                case .failed(let error): self?.unicastFailed(dst, conn, error, drop: true)
                case .waiting(let error): self?.unicastFailed(dst, conn, error, drop: false)
                default: break
                }
            }
            conn.start(queue: queue)
            flows[dst] = conn
            if !failedTo.contains(dst) { log("Sending mDNS to \(dst) by unicast for \(session.name).") }
        }
        conn.send(content: Data(datagram), completion: .contentProcessed { [weak self] error in
            if let error { self?.unicastFailed(dst, conn, error, drop: true) }
        })
    }

    /// Logged once per destination; the stream stays open. A failed flow is
    /// dropped, and the next datagram makes a new one.
    func unicastFailed(_ dst: String, _ conn: NWConnection, _ error: NWError, drop: Bool) {
        guard !ended else { return }
        if drop && flows[dst] === conn {
            flows.removeValue(forKey: dst)
            conn.cancel()
        }
        if failedTo.insert(dst).inserted { log("Couldn't send to \(dst) for \(session.name): \(error).") }
    }

    override func onSockopt(_ p: Bytes) {
        guard !ended else { return }
        guard let option = p.first else { return refuse(Reason.invalid, "an empty SOCKOPT") }
        let value = Array(p.dropFirst())
        let text = String(decoding: value, as: UTF8.self)
        switch option {
        case 0x01: // multicast interface: where the announcements are registered
            if text == "*" {
                ifIndex = 0
                ifName = "every interface"
            } else if let index = interfaceIndex(text) {
                ifIndex = index
                ifName = text
            } else {
                refuse(Reason.invalid, "SOCKOPT multicast interface: no interface \"\(text)\"")
            }
        case 0x02: // multicast TTL: accepted, nothing to apply (Bonjour sends)
            if value.count != 1 { refuse(Reason.invalid, "SOCKOPT multicast TTL: want one byte") }
        case 0x03:
            let group = String(text.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
            guard let ip = IP.parse(group), ip.isMulticast else {
                return refuse(Reason.invalid, "SOCKOPT join group: \"\(group)\" isn't a multicast address")
            }
            refuse(Reason.blocked, "SOCKOPT join group \(ip): this relay receives no datagrams")
        case 0x04: // multicast loopback: accepted, nothing to apply
            if value.count != 1 || value[0] > 1 { refuse(Reason.invalid, "SOCKOPT multicast loopback: want one byte, 0 or 1") }
        default:
            refuse(Reason.invalid, "unknown SOCKOPT option 0x\(String(option, radix: 16))")
        }
    }

    /// One service of an announcement: registered, updated, or (TTL 0,
    /// a goodbye) withdrawn. A repeated announcement changes nothing.
    func announce(_ s: AnnouncedService) {
        let same = { (ad: BonjourAd) in ad.instance.lowercased() == s.instance.lowercased() && ad.type.lowercased() == s.type.lowercased() }
        if s.goodbye {
            for (key, ad) in ads where same(ad) {
                ads.removeValue(forKey: key)
                withdraw(ad, "the page's goodbye")
            }
            return
        }
        guard let port = s.port else { return }
        let txt = s.txt ?? []
        let key = "\(s.instance.lowercased())|\(s.type.lowercased())|\(ifIndex)"
        if let ad = ads[key] {
            if ad.port == port && ad.txt == txt { return } // a repeat: already announced
            if ad.port == port, let ref = ad.ref {
                ad.txt = txt
                let err = txt.withUnsafeBytes { DNSServiceUpdateRecord(ref, nil, 0, UInt16(txt.count), $0.baseAddress, 0) }
                if err != DNSServiceErrorType(kDNSServiceErr_NoError) { log("Bonjour didn't take the new TXT of \"\(ad.title)\": error \(err).") }
                return
            }
            ads.removeValue(forKey: key)
            withdraw(ad, "its port changed")
        }
        let ad = BonjourAd(instance: s.instance, type: s.type, port: port, txt: txt, ifIndex: ifIndex, ifName: ifName, owner: self)
        if let err = ad.register() {
            return refuse(Reason.network, "Bonjour refused to announce \"\(ad.title)\" (\(s.type)): \(err)")
        }
        ads[key] = ad
        log("Announcing \"\(ad.title)\" (\(s.type), port \(port)) on \(ifName) for \(session.name).")
        if s.type.lowercased() == "_remotepairing-pairable-host._tcp" {
            say("  On the iPhone: Settings › Privacy & Security › Developer Mode › Pair with \"\(ad.title)\", then type the code the page shows.")
        }
    }

    func withdraw(_ ad: BonjourAd, _ why: String) {
        ad.deregister()
        log("Withdrew \"\(ad.title)\" (\(ad.type)) for \(session.name): \(why).")
    }

    override func teardown() {
        let why = session.ended ? "the page disconnected" : clientClosed ? "the page closed its socket" : "its socket closed"
        for ad in ads.values { withdraw(ad, why) }
        ads = [:]
        // After a moment, so the last datagrams (the page's goodbye) get out.
        let conns = Array(flows.values)
        flows = [:]
        if !conns.isEmpty { queue.asyncAfter(deadline: .now() + 0.5) { for c in conns { c.cancel() } } }
    }

    deinit { for c in flows.values { c.cancel() } }
}

/// A service in a page's mDNS announcement.
struct AnnouncedService {
    var instance: String
    var type: String // "_service._tcp"
    var port: UInt16?
    var txt: Bytes?
    var goodbye = false
}

/// Reads a (possibly compressed) DNS name at pos: its labels and the position after it.
func readName(_ p: Bytes, _ start: Int) -> (labels: [String], next: Int)? {
    var labels: [String] = []
    var pos = start, next: Int?, jumps = 0
    while true {
        guard pos < p.count else { return nil }
        let len = Int(p[pos])
        if len == 0 { return (labels, next ?? pos + 1) }
        if len & 0xc0 == 0xc0 {
            guard pos + 1 < p.count, jumps < 32 else { return nil }
            if next == nil { next = pos + 2 }
            pos = (len & 0x3f) << 8 | Int(p[pos + 1])
            jumps += 1
            continue
        }
        guard len < 64, pos + 1 + len <= p.count, labels.count < 128 else { return nil }
        labels.append(String(decoding: p[pos + 1..<pos + 1 + len], as: UTF8.self))
        pos += 1 + len
    }
}

/// The services an mDNS response announces (the web engine's layout: PTR,
/// SRV, TXT and an address record), or nil if it isn't an announcement.
/// Address records are left out: Bonjour announces this host's own.
func parseAnnouncement(_ p: Bytes) -> [AnnouncedService]? {
    guard p.count >= 12, p[2] & 0x80 != 0, (p[2] >> 3) & 0x0f == 0 else { return nil } // a standard response
    let questions = p.u16(4), records = p.u16(6) + p.u16(8) + p.u16(10)
    var pos = 12
    for _ in 0..<questions {
        guard let n = readName(p, pos), n.next + 4 <= p.count else { return nil }
        pos = n.next + 4
    }
    func lower(_ labels: [String]) -> [String] { labels.map { $0.lowercased() } }
    func isServiceType(_ l: [String]) -> Bool {
        l.count == 3 && l[0].hasPrefix("_") && l[0].count > 1 && (l[1].lowercased() == "_tcp" || l[1].lowercased() == "_udp") && l[2].lowercased() == "local"
    }
    var found: [String: AnnouncedService] = [:]
    var order: [String] = []
    func service(_ full: [String]) -> String? {
        guard full.count == 4, isServiceType(Array(full[1...])), !full[0].isEmpty else { return nil }
        let key = lower(full).joined(separator: ".")
        if found[key] == nil {
            found[key] = AnnouncedService(instance: full[0], type: "\(full[1]).\(full[2])")
            order.append(key)
        }
        return key
    }
    for _ in 0..<records {
        guard let owner = readName(p, pos), owner.next + 10 <= p.count else { return nil }
        let at = owner.next
        let type = p.u16(at), ttl = p.u32(at + 4), len = p.u16(at + 8)
        let start = at + 10
        guard start + len <= p.count else { return nil }
        switch type {
        case 12: // PTR: "_service._tcp.local" → "<instance>._service._tcp.local"
            guard isServiceType(owner.labels), let target = readName(p, start),
                  lower(Array(target.labels.dropFirst())) == lower(owner.labels), let key = service(target.labels) else { break }
            if ttl == 0 { found[key]?.goodbye = true }
        case 33: // SRV
            guard len >= 7, let key = service(owner.labels) else { break }
            found[key]?.port = UInt16(p.u16(start + 4))
            if ttl == 0 { found[key]?.goodbye = true }
        case 16: // TXT
            guard let key = service(owner.labels) else { break }
            found[key]?.txt = Array(p[start..<start + len])
        default:
            break
        }
        pos = start + len
    }
    let services = order.compactMap { found[$0] }.filter { $0.goodbye || $0.port != nil }
    return services.isEmpty ? nil : services
}

/// TXT record strings as key=value.
func txtValues(_ txt: Bytes) -> [String: String] {
    var out: [String: String] = [:]
    var i = 0
    while i < txt.count {
        let n = Int(txt[i])
        i += 1
        guard i + n <= txt.count else { break }
        let entry = String(decoding: txt[i..<i + n], as: UTF8.self)
        i += n
        let parts = entry.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        let key = parts[0].lowercased()
        if parts.count == 2 && out[key] == nil { out[key] = String(parts[1]) }
    }
    return out
}

/// One Bonjour registration made for a page's announcement.
final class BonjourAd: @unchecked Sendable {
    nonisolated(unsafe) static var live: [Int: BonjourAd] = [:]
    nonisolated(unsafe) static var nextToken = 1

    let token: Int
    let instance: String
    let type: String
    let port: UInt16
    var txt: Bytes
    let ifIndex: UInt32
    let ifName: String
    weak var owner: UdpStream?
    var ref: DNSServiceRef?

    var title: String { txtValues(txt)["name"] ?? instance }

    init(instance: String, type: String, port: UInt16, txt: Bytes, ifIndex: UInt32, ifName: String, owner: UdpStream) {
        token = BonjourAd.nextToken
        BonjourAd.nextToken += 1
        self.instance = instance
        self.type = type
        self.port = port
        self.txt = txt
        self.ifIndex = ifIndex
        self.ifName = ifName
        self.owner = owner
    }

    /// Registers it (this host's name and addresses, the page's port and
    /// TXT); nil when that worked, else why not.
    func register() -> String? {
        var ref: DNSServiceRef?
        let err = txt.withUnsafeBytes { raw in
            DNSServiceRegister(&ref, DNSServiceFlags(kDNSServiceFlagsNoAutoRename), ifIndex, instance, type, "local.", nil,
                               port.bigEndian, UInt16(txt.count), raw.baseAddress,
                               { _, _, err, _, _, _, context in BonjourAd.replied(Int(bitPattern: context), err) },
                               UnsafeMutableRawPointer(bitPattern: token))
        }
        guard err == DNSServiceErrorType(kDNSServiceErr_NoError), let ref else { return bonjourError(err) }
        DNSServiceSetDispatchQueue(ref, queue)
        self.ref = ref
        BonjourAd.live[token] = self
        return nil
    }

    func deregister() {
        if let ref { DNSServiceRefDeallocate(ref) } // withdraws it (a goodbye on the LAN)
        ref = nil
        BonjourAd.live.removeValue(forKey: token)
    }

    static func replied(_ token: Int, _ err: DNSServiceErrorType) {
        guard let ad = live[token] else { return }
        if err == DNSServiceErrorType(kDNSServiceErr_NoError) {
            vlog("Bonjour registered \"\(ad.title)\" (\(ad.type)) on \(ad.ifName).")
            return
        }
        ad.deregister()
        if let owner = ad.owner {
            owner.ads = owner.ads.filter { $0.value !== ad }
            owner.refuse(Reason.network, "Bonjour couldn't announce \"\(ad.title)\" (\(ad.type)): \(bonjourError(err))")
        }
    }
}

func bonjourError(_ err: DNSServiceErrorType) -> String {
    switch Int(err) {
    case kDNSServiceErr_NameConflict: return "another host on the LAN has that name (error \(err))"
    case kDNSServiceErr_PolicyDenied: return "not allowed: Local Network access, or a service type not in NSBonjourServices (error \(err))"
    case kDNSServiceErr_BadParam: return "a name or type Bonjour won't take (error \(err))"
    default: return "error \(err)"
    }
}

// MARK: - PEERS: a Bonjour browse of the LAN

/// Finds the LAN's iPhones and other Apple devices (PEERS): browses for
/// a second and a half, resolves each to IPv4 addresses, and reuses the
/// answer for 10 s.
final class PeerBrowser: @unchecked Sendable {
    final class Found: @unchecked Sendable {
        let instance: String
        let type: String
        var target = ""
        var txt: [String: String] = [:]
        var ips: [IP] = []
        init(instance: String, type: String) {
            self.instance = instance
            self.type = type
        }
    }

    static let services = ["_remotepairing._tcp", "_remotepairing-manual-pairing._tcp", "_apple-mobdev2._tcp"]
    var cached: (at: Date, json: Bytes)?
    var waiting: [(Bytes) -> Void] = []
    var running = false
    var browseRefs: [DNSServiceRef] = []
    var refs: [DNSServiceRef] = []
    var found: [Int: Found] = [:]
    var nextToken = 1
    var error: String?

    func request(_ answer: @escaping (Bytes) -> Void) {
        if options.outbound == .pair { // it connects nowhere: no host to pick
            return answer(Bytes(#"{"source":"none","peers":[]}"#.utf8))
        }
        if let c = cached, Date().timeIntervalSince(c.at) < 10, waiting.isEmpty { return answer(c.json) }
        waiting.append(answer)
        guard !running else { return }
        running = true
        found = [:]
        error = nil
        for type in PeerBrowser.services {
            var ref: DNSServiceRef?
            let err = DNSServiceBrowse(&ref, 0, 0, type, "local.", { _, flags, ifIndex, err, name, type, domain, _ in
                peerBrowser.browsed(flags, ifIndex, err, name, type, domain)
            }, nil)
            if err == DNSServiceErrorType(kDNSServiceErr_NoError), let ref {
                DNSServiceSetDispatchQueue(ref, queue)
                browseRefs.append(ref)
            } else {
                error = "Bonjour browse: \(bonjourError(err))"
            }
        }
        queue.asyncAfter(deadline: .now() + 1.5) { [self] in
            for r in browseRefs { DNSServiceRefDeallocate(r) }
            browseRefs = []
        }
        queue.asyncAfter(deadline: .now() + 2.5) { [self] in finish() }
    }

    func browsed(_ flags: DNSServiceFlags, _ ifIndex: UInt32, _ err: DNSServiceErrorType,
                 _ name: UnsafePointer<CChar>?, _ type: UnsafePointer<CChar>?, _ domain: UnsafePointer<CChar>?) {
        guard running else { return }
        guard err == DNSServiceErrorType(kDNSServiceErr_NoError) else {
            error = "Bonjour browse: \(bonjourError(err))"
            return
        }
        guard flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0, let name, let type, let domain else { return }
        let token = nextToken
        nextToken += 1
        found[token] = Found(instance: String(cString: name), type: String(cString: type))
        var ref: DNSServiceRef?
        let e = DNSServiceResolve(&ref, 0, ifIndex, name, type, domain, { _, _, ifIndex, err, _, target, _, txtLen, txt, context in
            peerBrowser.resolved(Int(bitPattern: context), ifIndex, err, target, txtLen, txt)
        }, UnsafeMutableRawPointer(bitPattern: token))
        if e == DNSServiceErrorType(kDNSServiceErr_NoError), let ref {
            DNSServiceSetDispatchQueue(ref, queue)
            refs.append(ref)
        }
    }

    func resolved(_ token: Int, _ ifIndex: UInt32, _ err: DNSServiceErrorType, _ target: UnsafePointer<CChar>?,
                  _ txtLen: UInt16, _ txt: UnsafePointer<UInt8>?) {
        guard running, let f = found[token], err == DNSServiceErrorType(kDNSServiceErr_NoError), let target, f.target.isEmpty else { return }
        f.target = String(cString: target)
        if let txt { f.txt = txtValues(Bytes(UnsafeBufferPointer(start: txt, count: Int(txtLen)))) }
        var ref: DNSServiceRef?
        let e = DNSServiceGetAddrInfo(&ref, 0, ifIndex, DNSServiceProtocol(kDNSServiceProtocol_IPv4), target, { _, _, _, err, _, address, _, context in
            peerBrowser.addressed(Int(bitPattern: context), err, address)
        }, UnsafeMutableRawPointer(bitPattern: token))
        if e == DNSServiceErrorType(kDNSServiceErr_NoError), let ref {
            DNSServiceSetDispatchQueue(ref, queue)
            refs.append(ref)
        }
    }

    func addressed(_ token: Int, _ err: DNSServiceErrorType, _ address: UnsafePointer<sockaddr>?) {
        guard running, let f = found[token], err == DNSServiceErrorType(kDNSServiceErr_NoError), let address,
              let ip = ipFromSockaddr(address), ip.isV4, !f.ips.contains(ip) else { return }
        f.ips.append(ip)
    }

    func finish() {
        for r in refs { DNSServiceRefDeallocate(r) }
        refs = []
        running = false
        // IPv4, one entry per address, never this host's own, only what the
        // full relay's rules would let the page connect to; sorted by name.
        let own = Set(listInterfaces().flatMap { $0.addrs.map { $0.ip.unzoned } })
        var peers: [PeerJSON] = []
        var at: [IP: Int] = [:]
        for token in found.keys.sorted() {
            guard let f = found[token] else { continue }
            let name = f.txt["name"].flatMap { $0.isEmpty ? nil : $0 } ?? f.target.split(separator: ".").first.map(String.init) ?? f.instance
            let os = osFor(f.type, f.txt["model"] ?? "")
            for ip in f.ips where (ip.isPrivate || ip.isCGNAT) && !own.contains(ip) {
                if let i = at[ip] {
                    if peers[i].os.isEmpty { peers[i].os = os }
                    continue
                }
                at[ip] = peers.count
                peers.append(PeerJSON(ip: ip.description, name: name, os: os, online: true))
            }
        }
        peers.sort { a, b in
            let (x, y) = (a.name.lowercased(), b.name.lowercased())
            return x != y ? x < y : (IP.parse(a.ip)?.bytes ?? []).lexicographicallyPrecedes(IP.parse(b.ip)?.bytes ?? [])
        }
        let json = encodeJSON(PeersJSON(source: "mdns", peers: peers, error: peers.isEmpty ? error : nil))
        cached = (Date(), json)
        let answers = waiting
        waiting = []
        for a in answers { a(json) }
    }
}

/// The OS of a device found under a service. Only a TXT model= tells an
/// Apple TV or a Vision Pro from an iPhone.
func osFor(_ type: String, _ model: String) -> String {
    if model.hasPrefix("AppleTV") { return "tvOS" }
    if model.hasPrefix("RealityDevice") { return "visionOS" }
    if model.hasPrefix("iPhone") || model.hasPrefix("iPad") || model.hasPrefix("iPod") { return "iOS" }
    if model.contains("Mac") { return "macOS" }
    return type.hasPrefix("_remotepairing-manual-pairing") ? "" : "iOS"
}

let peerBrowser = PeerBrowser()

// MARK: - JSON answers

struct PeerJSON: Encodable {
    let ip: String
    let name: String
    var os: String
    let online: Bool
}

struct PeersJSON: Encodable {
    let source: String
    let peers: [PeerJSON]
    let error: String?
}

struct InterfaceJSON: Encodable {
    let name: String
    let index: Int
    let lan: Bool
    let addrs: [String]
    let arrived: Bool?
}

struct StatusJSON: Encodable {
    struct Rtc: Encodable { let port: Int }
    struct Exit: Encodable { let kind: String }
    struct Session: Encodable {
        let relay_ip: String?
        let peer_ip: String?
    }
    struct Limits: Encodable {
        let max_streams: Int
        let max_new_streams_per_second: Int
        let connect_timeout_ms: Int
        let max_listeners: Int
        let max_udp_sockets: Int
    }
    let name: String
    let version: String
    let outbound: String
    let inbound: String
    let mode: String?
    let lan: Bool?
    let exit: Exit?
    let rtc: Rtc
    let connections: Int
    let streams: Int
    let limits: Limits
    let uptime_secs: Int
    let session: Session?
    let storage: Bool?
}

func encodeJSON<T: Encodable>(_ value: T) -> Bytes {
    let e = JSONEncoder()
    e.outputFormatting = [.withoutEscapingSlashes]
    return (try? e.encode(value)).map { Bytes($0) } ?? Bytes("{}".utf8)
}

/// INTERFACES: the host's up, non-loopback interfaces; "arrived" marks the
/// one holding the address the page reached this relay at.
func interfacesJSON(arrived: IP?) -> Bytes {
    var marked = false
    let list = listInterfaces().map { i -> InterfaceJSON in
        var here = false
        if let arrived, !marked, i.addrs.contains(where: { $0.ip == arrived }) {
            here = true
            marked = true
        }
        return InterfaceJSON(name: i.name, index: i.index, lan: i.lan, addrs: i.addrs.map { "\($0.ip.plain)/\($0.prefix)" },
                             arrived: here ? true : nil)
    }
    return encodeJSON(list)
}

let startTime = Date()

/// STATUS for a page; "session" holds the two ends of its WebRTC flow, the
/// relay's address it reached and its own, when known.
func statusJSON(for peer: RtcPeer?) -> Bytes {
    let sessions = rtc?.peers.values.compactMap { $0.session } ?? []
    let full = options.outbound != .pair
    let known = { (ip: IP?) in ip.flatMap { $0.isUnspecified ? nil : $0.plain } }
    let relayIP = known(peer?.localIP), peerIP = known(peer?.remoteIP)
    return encodeJSON(StatusJSON(
        name: "wisp-relay-swift", version: relayVersion, outbound: options.outbound.rawValue, inbound: options.inbound.label,
        mode: full ? "direct" : nil, lan: full ? true : nil, exit: full ? .init(kind: "local") : nil,
        rtc: .init(port: Int(options.port)), connections: sessions.count,
        streams: sessions.reduce(0) { $0 + $1.streams.count },
        limits: .init(max_streams: maxStreams, max_new_streams_per_second: Int(maxNewStreamsPerSecond),
                      connect_timeout_ms: Int(connectTimeout * 1000), max_listeners: maxListeners, max_udp_sockets: maxUdpSockets),
        uptime_secs: Int(Date().timeIntervalSince(startTime)),
        session: relayIP == nil && peerIP == nil ? nil : .init(relay_ip: relayIP, peer_ip: peerIP),
        storage: storageDir != nil ? true : nil))
}

// MARK: - The WireGuard loop

// A minimal WireGuard peer for the WireGuard app's tunnel on this device
// (AllowedIPs 10.7.0.1/32, Endpoint 127.0.0.1:51820): it answers
// handshakes and sends every data packet back with its source and
// destination swapped, as LocalDevVPN does, so this device reaches its own
// services at 10.7.0.1 from an address that isn't its own. It runs on a
// thread of its own with its own socket, apart from the relay's queue: the
// two meet only through iOS's routing. It only answers. Left out on
// purpose: cookies, replay windows, timestamp checks, preshared keys.

/// BLAKE2s (RFC 7693), which WireGuard hashes with and CryptoKit lacks.
struct BLAKE2s {
    private static let iv: [UInt32] = [
        0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
        0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
    ]
    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    private var h: [UInt32]
    private var t: UInt64 = 0
    private var buffer: [UInt8] = []
    private let outLength: Int

    /// A hash of outLength bytes (1...32), keyed if key isn't empty (up to 32 bytes).
    init(outLength: Int = 32, key: [UInt8] = []) {
        precondition((1...32).contains(outLength) && key.count <= 32)
        self.outLength = outLength
        h = Self.iv
        h[0] ^= 0x0101_0000 ^ (UInt32(key.count) << 8) ^ UInt32(outLength)
        if !key.isEmpty {
            buffer = key + [UInt8](repeating: 0, count: 64 - key.count)
        }
    }

    mutating func update<S: Sequence>(_ data: S) where S.Element == UInt8 {
        for byte in data {
            if buffer.count == 64 {
                t += 64
                compress(last: false)
                buffer.removeAll(keepingCapacity: true)
            }
            buffer.append(byte)
        }
    }

    mutating func finalize() -> [UInt8] {
        t += UInt64(buffer.count)
        buffer += [UInt8](repeating: 0, count: 64 - buffer.count)
        compress(last: true)
        var out: [UInt8] = []
        out.reserveCapacity(32)
        for word in h {
            out += [UInt8(word & 0xFF), UInt8(word >> 8 & 0xFF), UInt8(word >> 16 & 0xFF), UInt8(word >> 24)]
        }
        return Array(out.prefix(outLength))
    }

    static func hash(_ parts: [UInt8]..., outLength: Int = 32, key: [UInt8] = []) -> [UInt8] {
        var b = BLAKE2s(outLength: outLength, key: key)
        for p in parts { b.update(p) }
        return b.finalize()
    }

    private mutating func compress(last: Bool) {
        var m = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            m[i] = UInt32(buffer[i * 4]) | UInt32(buffer[i * 4 + 1]) << 8 | UInt32(buffer[i * 4 + 2]) << 16 | UInt32(buffer[i * 4 + 3]) << 24
        }
        var v = h + Self.iv
        v[12] ^= UInt32(truncatingIfNeeded: t)
        v[13] ^= UInt32(truncatingIfNeeded: t >> 32)
        if last { v[14] = ~v[14] }
        @inline(__always) func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { x >> n | x << (32 - n) }
        @inline(__always) func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = rotr(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 12)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = rotr(v[d] ^ v[a], 8)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 7)
        }
        for s in Self.sigma {
            g(0, 4, 8, 12, m[s[0]], m[s[1]])
            g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]])
            g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]])
            g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]])
            g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
    }
}

enum WGKey {
    static func newPrivate() -> [UInt8] {
        var k = [UInt8](Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        k[0] &= 248
        k[31] = k[31] & 127 | 64
        return k
    }

    static func publicKey(_ priv: [UInt8]) throws -> [UInt8] {
        [UInt8](try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: priv).publicKey.rawRepresentation)
    }

    static func parse(_ s: String) -> [UInt8]? {
        guard let d = Data(base64Encoded: s.trimmingCharacters(in: .whitespacesAndNewlines)), d.count == 32 else { return nil }
        return [UInt8](d)
    }

    static func string(_ k: [UInt8]) -> String { Data(k).base64EncodedString() }
}

/// Sendable: the sessions are its thread's alone; stats and notes go through lock.
final class WGLoop: @unchecked Sendable {
    struct Stats {
        var handshakes = 0
        var lastHandshake: Date?
        var peer = ""
        var from = ""
        var reflected = 0
        var bytes = 0
        var lastPacket: Date?
    }

    private final class Session {
        let recv: SymmetricKey
        let send: SymmetricKey
        let peerIndex: [UInt8]
        var sent: UInt64 = 0
        let created = Date()

        init(recv: [UInt8], send: [UInt8], peerIndex: [UInt8]) {
            self.recv = SymmetricKey(data: recv)
            self.send = SymmetricKey(data: send)
            self.peerIndex = peerIndex
        }
    }

    private static let construction = Array("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
    private static let identifier = Array("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
    private static let labelMAC1 = Array("mac1----".utf8)
    private static let rejectAfter: TimeInterval = 180
    private static let maxSessions = 256

    let privateKey: [UInt8]
    let publicKey: [UInt8]
    let peer: [UInt8]?
    var log: (String) -> Void = { print($0) }

    private let chain0: [UInt8]
    private let hash0: [UInt8]
    private let mac1Key: [UInt8]
    private var sessions: [UInt32: Session] = [:]
    private var seen = Set<String>()
    private let lock = NSLock()
    private var current = Stats()
    private var fd: Int32 = -1
    private var running = false

    /// peer: the only public key answered; nil answers any.
    init(privateKey: [UInt8], peer: [UInt8]?) throws {
        self.privateKey = privateKey
        self.peer = peer
        publicKey = try WGKey.publicKey(privateKey)
        chain0 = BLAKE2s.hash(Self.construction)
        hash0 = BLAKE2s.hash(BLAKE2s.hash(chain0, Self.identifier), publicKey)
        mac1Key = BLAKE2s.hash(Self.labelMAC1, publicKey)
    }

    var stats: Stats {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    // MARK: The socket

    /// Binds host:port (UDP) and answers on a thread of its own until stop().
    func start(host: String, port: UInt16) throws {
        let s = socket(AF_INET, SOCK_DGRAM, 0)
        guard s >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else {
            close(s)
            throw POSIXError(.EINVAL)
        }
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var size: Int32 = 4 << 20
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard bound == 0 else {
            let e = errno
            close(s)
            throw POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO)
        }
        fd = s
        running = true
        let thread = Thread { [self] in serve(s) }
        thread.name = "wgloop"
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    func stop() {
        running = false
    }

    private func serve(_ s: Int32) {
        var buf = [UInt8](repeating: 0, count: 65536)
        var from = sockaddr_storage()
        while running {
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(s, &buf, buf.count, 0, $0, &len) }
            }
            if n < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR { continue }
                log("receive: \(String(cString: strerror(errno)))")
                Thread.sleep(forTimeInterval: 0.2)
                continue
            }
            guard let reply = handle(buf[0..<n], from: describe(from)) else { continue }
            _ = reply.withUnsafeBytes { r in
                withUnsafePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(s, r.baseAddress, r.count, 0, $0, len) }
                }
            }
        }
        close(s)
    }

    private func describe(_ a: sockaddr_storage) -> String {
        var a = a
        guard a.ss_family == sa_family_t(AF_INET) else { return "?" }
        return withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { p in
                var ip = p.pointee.sin_addr
                var text = [CChar](repeating: 0, count: 32)
                inet_ntop(AF_INET, &ip, &text, socklen_t(text.count))
                let host = String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                return "\(host):\(UInt16(bigEndian: p.pointee.sin_port))"
            }
        }
    }

    // MARK: WireGuard

    /// The reply to one datagram, if any.
    func handle(_ msg: ArraySlice<UInt8>, from: String) -> [UInt8]? {
        let m = Array(msg)
        guard m.count >= 4, m[1] == 0, m[2] == 0, m[3] == 0 else { return nil }
        switch m[0] {
        case 1: return try? initiation(m, from: from)
        case 4: return data(m)
        default: return nil
        }
    }

    private func initiation(_ m: [UInt8], from: String) throws -> [UInt8]? {
        guard m.count == 148, BLAKE2s.hash(Array(m[0..<116]), outLength: 16, key: mac1Key) == Array(m[116..<132]) else { return nil }
        let sender = Array(m[4..<8])
        let e = Array(m[8..<40])
        var h = BLAKE2s.hash(hash0, e)
        var c = kdf(1, chain0, e)[0]
        var k: [UInt8]
        (c, k) = kdf2(c, try dh(privateKey, e))
        let peerKey = try open(k, 0, Array(m[40..<88]), aad: h)
        h = BLAKE2s.hash(h, Array(m[40..<88]))
        let peerString = WGKey.string(peerKey)
        if let peer, peer != peerKey {
            note("refused \(peerString)", "refused a handshake from \(from): its public key \(peerString) isn't the one allowed")
            return nil
        }
        (c, k) = kdf2(c, try dh(privateKey, peerKey))
        _ = try open(k, 0, Array(m[88..<116]), aad: h)
        h = BLAKE2s.hash(h, Array(m[88..<116]))

        let eph = WGKey.newPrivate()
        let ephPub = try WGKey.publicKey(eph)
        let index = newIndex()
        h = BLAKE2s.hash(h, ephPub)
        c = kdf(1, c, ephPub)[0]
        c = kdf(1, c, try dh(eph, e))[0]
        c = kdf(1, c, try dh(eph, peerKey))[0]
        let ctk = kdf(3, c, [UInt8](repeating: 0, count: 32))
        c = ctk[0]
        h = BLAKE2s.hash(h, ctk[1])
        let empty = try seal(ctk[2], 0, [], aad: h)

        var r: [UInt8] = [2, 0, 0, 0]
        r += withUnsafeBytes(of: index.littleEndian, Array.init)
        r += sender + ephPub + empty
        r += BLAKE2s.hash(r, outLength: 16, key: BLAKE2s.hash(Self.labelMAC1, peerKey))
        r += [UInt8](repeating: 0, count: 16)

        let keys = kdf(2, c, [])
        sessions[index] = Session(recv: keys[0], send: keys[1], peerIndex: sender)
        lock.lock()
        current.handshakes += 1
        current.lastHandshake = Date()
        current.peer = peerString
        current.from = from
        lock.unlock()
        note(peerString + " " + from, "handshake from \(from), public key \(peerString)")
        return r
    }

    private func newIndex() -> UInt32 {
        let now = Date()
        sessions = sessions.filter { now.timeIntervalSince($0.value.created) <= Self.rejectAfter }
        while sessions.count >= Self.maxSessions, let oldest = sessions.min(by: { $0.value.created < $1.value.created }) {
            sessions[oldest.key] = nil
        }
        while true {
            let i = UInt32.random(in: .min ... .max)
            if sessions[i] == nil { return i }
        }
    }

    private func data(_ m: [UInt8]) -> [UInt8]? {
        guard m.count >= 32 else { return nil }
        let index = UInt32(m[4]) | UInt32(m[5]) << 8 | UInt32(m[6]) << 16 | UInt32(m[7]) << 24
        guard let s = sessions[index], Date().timeIntervalSince(s.created) <= Self.rejectAfter else { return nil }
        var counter: UInt64 = 0
        for i in 0..<8 { counter |= UInt64(m[8 + i]) << (8 * UInt64(i)) }
        guard let sealed = try? ChaChaPoly.SealedBox(combined: nonce(counter) + m[16...]),
              let opened = try? ChaChaPoly.open(sealed, using: s.recv) else { return nil }
        var p = [UInt8](opened)
        guard !p.isEmpty, swap(&p) else { return nil } // empty: a keepalive
        guard let box = try? ChaChaPoly.seal(p, using: s.send, nonce: ChaChaPoly.Nonce(data: nonce(s.sent))) else { return nil }
        var out: [UInt8] = [4, 0, 0, 0]
        out += s.peerIndex
        out += withUnsafeBytes(of: s.sent.littleEndian, Array.init)
        out += box.ciphertext
        out += box.tag
        s.sent += 1
        lock.lock()
        current.reflected += 1
        current.bytes += p.count
        current.lastPacket = Date()
        lock.unlock()
        return out
    }

    /// Swaps an IPv4 or IPv6 packet's source and destination. The checksums
    /// are sums over both, so they stay right.
    private func swap(_ p: inout [UInt8]) -> Bool {
        switch p[0] >> 4 {
        case 4 where p.count >= 20:
            for i in 12..<16 { p.swapAt(i, i + 4) }
        case 6 where p.count >= 40:
            for i in 8..<24 { p.swapAt(i, i + 16) }
        default:
            return false
        }
        return true
    }

    private func note(_ key: String, _ line: String) {
        lock.lock()
        let new = seen.insert(key).inserted
        if seen.count > 1000 { seen.removeAll() }
        lock.unlock()
        if new { log(line) }
    }

    // MARK: Primitives

    private func nonce(_ counter: UInt64) -> [UInt8] {
        [0, 0, 0, 0] + withUnsafeBytes(of: counter.littleEndian, Array.init)
    }

    private func dh(_ priv: [UInt8], _ pub: [UInt8]) throws -> [UInt8] {
        let shared = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: priv)
            .sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub))
        return shared.withUnsafeBytes { Array($0) }
    }

    private func seal(_ key: [UInt8], _ counter: UInt64, _ plain: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        let box = try ChaChaPoly.seal(plain, using: SymmetricKey(data: key), nonce: ChaChaPoly.Nonce(data: nonce(counter)), authenticating: aad)
        return [UInt8](box.ciphertext) + [UInt8](box.tag)
    }

    private func open(_ key: [UInt8], _ counter: UInt64, _ sealed: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        let box = try ChaChaPoly.SealedBox(combined: nonce(counter) + sealed)
        return [UInt8](try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: aad))
    }

    private func hmac(_ key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        var k = key + [UInt8](repeating: 0, count: 64 - key.count)
        let inner = BLAKE2s.hash(k.map { $0 ^ 0x36 }, data)
        k = k.map { $0 ^ 0x5C }
        return BLAKE2s.hash(k, inner)
    }

    /// WireGuard's HKDF over HMAC-BLAKE2s, n outputs.
    private func kdf(_ n: Int, _ key: [UInt8], _ input: [UInt8]) -> [[UInt8]] {
        let prk = hmac(key, input)
        var out: [[UInt8]] = []
        var prev: [UInt8] = []
        for i in 1...n {
            prev = hmac(prk, prev + [UInt8(i)])
            out.append(prev)
        }
        return out
    }

    private func kdf2(_ key: [UInt8], _ input: [UInt8]) -> ([UInt8], [UInt8]) {
        let o = kdf(2, key, input)
        return (o[0], o[1])
    }
}

/// "1.2.3.4:5" as an IPv4 address and port.
func splitIPv4Port(_ text: String) -> (host: String, port: UInt16)? {
    let parts = text.split(separator: ":", omittingEmptySubsequences: false)
    guard parts.count == 2, let port = UInt16(parts[1]), port > 0 else { return nil }
    var a = in_addr()
    guard inet_pton(AF_INET, String(parts[0]), &a) == 1 else { return nil }
    return (String(parts[0]), port)
}

nonisolated(unsafe) var wgLoop: WGLoop?
nonisolated(unsafe) var wgTimer: DispatchSourceTimer?

/// A WireGuard key made once and kept in this app's settings.
func keptWGKey(_ name: String) -> [UInt8] {
    if let s = UserDefaults.standard.string(forKey: name), let k = WGKey.parse(s) { return k }
    let k = WGKey.newPrivate()
    UserDefaults.standard.set(WGKey.string(k), forKey: name)
    return k
}

/// Starts the WireGuard loop (--wg-key, or kept keys in a playground).
func startWireGuard() {
    let serverKey = options.wgKey.flatMap(WGKey.parse) ?? keptWGKey("wgServerKey")
    // With a key of its own (--wg-key), the WireGuard app keeps its own
    // key too; otherwise this side makes the app's, for a config to share.
    let clientKey = options.wgKey == nil ? keptWGKey("wgClientKey") : nil
    let peer = options.wgPeer.flatMap(WGKey.parse)
    guard let (host, port) = splitIPv4Port(options.wgListen) else { return }
    let loop: WGLoop
    do {
        loop = try WGLoop(privateKey: serverKey, peer: peer)
        loop.log = { line in queue.async { log("WireGuard: " + line) } }
        try loop.start(host: host, port: port)
    } catch {
        say("The WireGuard loop can't listen on UDP \(options.wgListen): \(error.localizedDescription). Is another one running?")
        return
    }
    wgLoop = loop
    let pub = WGKey.string(loop.publicKey)
    let endpoint = host == "0.0.0.0" ? "127.0.0.1:\(port)" : options.wgListen
    say("WireGuard loop on UDP \(options.wgListen) (\(peer == nil ? "any peer key" : "only " + WGKey.string(peer!))): every packet goes back with its source and destination swapped.")
    say("  The WireGuard app's tunnel: [Peer] PublicKey = \(pub), Endpoint = \(endpoint), AllowedIPs = \(IP.localDevVPN)/32.")
    #if canImport(PlaygroundSupport)
    var config = ""
    if let clientKey {
        config = "[Interface]\nPrivateKey = \(WGKey.string(clientKey))\nAddress = 10.7.0.2/32\n\n[Peer]\nPublicKey = \(pub)\nAllowedIPs = \(IP.localDevVPN)/32\nEndpoint = \(endpoint)\n"
    }
    DispatchQueue.main.async {
        screen.wgKey = pub
        screen.wgConfig = config
        screen.wg = "Waiting for the WireGuard app's handshake."
    }
    let t = DispatchSource.makeTimerSource(queue: queue)
    t.schedule(deadline: .now() + 1, repeating: 1)
    t.setEventHandler {
        let s = loop.stats
        guard let at = s.lastHandshake else { return }
        var text = "Handshake \(Int(-at.timeIntervalSinceNow)) s ago (\(s.handshakes) in all); \(s.reflected) packets looped back, " + String(format: "%.1f MB", Double(s.bytes) / 1e6)
        if let last = s.lastPacket { text += ", the last \(Int(-last.timeIntervalSinceNow)) s ago" }
        DispatchQueue.main.async { screen.wg = text + "." }
    }
    t.resume()
    wgTimer = t
    #else
    _ = clientKey
    #endif
}

// MARK: - QR code

/// The QR code's modules (true = dark), from Core Image.
func qrModules(_ text: String) -> [[Bool]]? {
    guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
    filter.setValue(Data(text.utf8), forKey: "inputMessage")
    filter.setValue("L", forKey: "inputCorrectionLevel")
    guard let image = filter.outputImage else { return nil }
    let w = Int(image.extent.width), h = Int(image.extent.height)
    var pixels = Bytes(repeating: 0, count: w * h * 4)
    CIContext().render(image, toBitmap: &pixels, rowBytes: w * 4, bounds: image.extent, format: .RGBA8, colorSpace: CGColorSpaceCreateDeviceRGB())
    var rows = (0..<h).map { y in (0..<w).map { x in pixels[(y * w + x) * 4] < 128 } }
    // Core Image adds its own margin: keep just the symbol.
    let dark = rows.indices.filter { rows[$0].contains(true) }
    let cols = (0..<w).filter { x in rows.contains { $0[x] } }
    guard let top = dark.first, let bottom = dark.last, let left = cols.first, let right = cols.last else { return nil }
    rows = rows[top...bottom].map { Array($0[left...right]) }
    // The top-right corner holds a finder pattern; if it doesn't, the bitmap came out upside down.
    let n = rows.count
    var finder = true
    for i in 0..<7 {
        for j in 0..<7 where rows[i][n - 7 + j] != finderDark(i, j) {
            finder = false
        }
    }
    return finder ? rows : rows.reversed()
}

/// Whether module (i, j) of a 7×7 finder pattern is dark: its outer ring
/// and its 3×3 center. (Kept apart from qrModules: as one expression it
/// took Swift Playgrounds' type checker too long.)
func finderDark(_ i: Int, _ j: Int) -> Bool {
    let ring: Bool = i == 0 || i == 6 || j == 0 || j == 6
    let center: Bool = (2...4).contains(i) && (2...4).contains(j)
    return ring || center
}

/// Half blocks, two rows of modules per line. With color: dark on bright
/// white. Without: the light modules are drawn, for the usual dark terminal.
func qrText(_ m: [[Bool]], color: Bool) -> String {
    let quiet = 2, n = m.count
    func at(_ x: Int, _ y: Int) -> Bool {
        let dark = x >= 0 && y >= 0 && x < n && y < n && m[y][x]
        return color ? dark : !dark && y < n + quiet
    }
    var out = ""
    for y in stride(from: -quiet, to: n + quiet, by: 2) {
        if color { out += "\u{1b}[30;107m" }
        for x in -quiet..<n + quiet {
            switch (at(x, y), at(x, y + 1)) {
            case (true, true): out += "█"
            case (true, false): out += "▀"
            case (false, true): out += "▄"
            default: out += " "
            }
        }
        if color { out += "\u{1b}[0m" }
        out += "\n"
    }
    return out
}

#if canImport(PlaygroundSupport)
final class Screen: ObservableObject {
    @Published var title = "Starting the relay…"
    @Published var warning = ""
    @Published var qr: CGImage?
    @Published var link = ""
    @Published var steps: [String] = []
    @Published var lines: [String] = []
    @Published var scanning = false
    @Published var note = ""
    @Published var wg = ""
    @Published var wgKey = ""
    @Published var wgConfig = ""
    /// Whether the page shows in place of the relay (Open here).
    @Published var browsing = false
}

let screen = Screen()

/// The QR code as a bitmap: one pixel per module, in a two-module quiet
/// zone. Made once; the live view only scales it (without smoothing), so
/// resizing the live view runs none of this page's code for it.
func qrImage(_ m: [[Bool]]) -> CGImage? {
    let quiet = 2, n = m.count + 2 * quiet
    var pixels = Bytes(repeating: 255, count: n * n)
    for (y, row) in m.enumerated() {
        for (x, dark) in row.enumerated() where dark {
            pixels[(y + quiet) * n + x + quiet] = 0
        }
    }
    guard let provider = CGDataProvider(data: Data(pixels) as CFData) else { return nil }
    let info = CGBitmapInfo(rawValue: CGImageAlphaInfo.none.rawValue)
    return CGImage(width: n, height: n, bitsPerComponent: 8, bitsPerPixel: 8, bytesPerRow: n, space: CGColorSpaceCreateDeviceGray(), bitmapInfo: info, provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent)
}

/// The QR code's side: as large as the live view allows with the title
/// (and a warning, if any) above it and the playground's Stop button
/// below, so it shows whole.
func qrSide(_ size: CGSize, above: CGFloat) -> CGFloat {
    let fit: CGFloat = min(size.width - 32, size.height - 140 - above)
    return max(160, min(400, fit))
}

/// Whether Swift Playgrounds' Enable Results is on. It logs every step
/// this page takes, a few calls into its logger for each turn of a loop,
/// which makes the relay several times slower: the iPhone's tunnel then
/// times out. 2000 turns of a plain loop take a few hundredths of a
/// millisecond without it and several milliseconds with it; the fastest
/// of three runs keeps a busy moment from counting.
func resultsAreLogged() -> Bool {
    var fastest = UInt64.max
    var x: UInt32 = 0
    for _ in 0..<3 {
        let start = DispatchTime.now().uptimeNanoseconds
        var i = 0
        while i < 2000 {
            x = x &* 31 &+ 7
            i += 1
        }
        fastest = min(fastest, DispatchTime.now().uptimeNanoseconds - start)
    }
    withExtendedLifetime(x) {}
    return fastest > 1_500_000
}

/// The relay's lines. A view of its own, compared before it's drawn
/// again, so resizing the live view doesn't lay out all of them again.
struct LogLines: View, Equatable {
    let lines: [String]
    var body: some View {
        LazyVStack(alignment: .leading, spacing: 12) {
            ForEach(Array(lines.enumerated()), id: \.offset) { line in
                Text(line.element).font(.system(.caption, design: .monospaced))
            }
        }
    }
}

struct ScreenView: View {
    @ObservedObject var model: Screen
    @State var answer = ""
    /// Opens the link in Safari. (A playground book runs as an app
    /// extension, where UIApplication.shared isn't available.)
    @Environment(\.openURL) var openURL
    #if canImport(UIKit)
    @StateObject var browser = Browser()
    #endif
    var body: some View {
        GeometryReader { geo in
            let above: CGFloat = model.warning.isEmpty ? 0 : 80
            ScrollView { content(qrSide(geo.size, above: above)) }
        }
        #if canImport(UIKit)
        .overlay { if model.browsing || browser.used { BrowserPanel(model: model, browser: browser) } }
        #endif
    }

    /// The QR code first, so it shows without scrolling; then the rest.
    func content(_ side: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(model.title).font(.headline)
            if !model.warning.isEmpty {
                Text(model.warning).font(.callout).foregroundColor(.orange)
            }
            if let qr = model.qr {
                Image(decorative: qr, scale: 1)
                    .interpolation(.none)
                    .resizable()
                    .frame(width: side, height: side)
                    .frame(maxWidth: .infinity)
            }
            answerControls
            ForEach(model.steps, id: \.self) { Text($0).font(.callout) }
            Text(model.link).font(.caption2).textSelection(.enabled)
            #if canImport(UIKit)
            if !model.link.isEmpty {
                HStack {
                    Button("Open here") {
                        browser.openOutside = { openURL($0) }
                        browser.open(model.link)
                        model.browsing = true
                    }
                    Button("Copy link") { UIPasteboard.general.string = model.link }
                    Button("Open in Safari") { if let url = URL(string: model.link) { openURL(url) } }
                }
            }
            #endif
            if !model.wgKey.isEmpty { wireGuardBox }
            Divider()
            LogLines(lines: model.lines).equatable()
        }
        .padding()
    }

    /// The WireGuard loop: its state, and its config for the WireGuard app.
    var wireGuardBox: some View {
        GroupBox("WireGuard loop") {
            VStack(alignment: .leading, spacing: 6) {
                Text(model.wg).font(.callout)
                Text("Public key: \(model.wgKey)").font(.system(.caption2, design: .monospaced)).textSelection(.enabled)
                #if canImport(UIKit)
                if !model.wgConfig.isEmpty {
                    HStack {
                        if #available(iOS 16.0, *) {
                            ShareLink(item: wgConfigFile(model.wgConfig)) {
                                Label("Share to WireGuard", systemImage: "square.and.arrow.up")
                            }
                        }
                        Button("Copy config") { UIPasteboard.general.string = model.wgConfig }
                    }
                    Text("Once: Share to WireGuard (or Save to Files, then WireGuard › + › Create from file). Then turn that tunnel on whenever the page installs.")
                        .font(.footnote).foregroundColor(.secondary)
                }
                #endif
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    /// The page's answer, when it can't reach the relay: typed, pasted or scanned.
    var answerControls: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                TextField("siw-answer:…", text: $answer)
                    .textFieldStyle(.roundedBorder)
                    .disableAutocorrection(true)
                Button("Use") {
                    let text = answer
                    answer = ""
                    queue.async { takeAnswer(text, from: "the field") }
                }
                #if canImport(UIKit)
                Button(model.scanning ? "Stop" : "Scan answer") {
                    if model.scanning { model.scanning = false } else { startScanning() }
                }
                #endif
            }
            #if canImport(UIKit)
            if model.scanning {
                ScannerPanel().frame(height: 320)
            }
            #endif
            if !model.note.isEmpty { Text(model.note).font(.footnote).foregroundColor(.secondary) }
        }
    }
}

#if canImport(UIKit)
/// The page in the relay's own live view, so this iPad needs no Safari next
/// to Swift Playgrounds. A web view leaves to its app what Safari does
/// itself: saving downloads, the page's confirm() and alert() boxes, and
/// links to other sites. It keeps its data (devices, Apple IDs) apart from
/// Safari's.
@MainActor final class Browser: NSObject, ObservableObject, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate, UIDocumentPickerDelegate {
    @Published var used = false
    @Published var problem = ""
    var openOutside: (URL) -> Void = { _ in }
    private var opened = ""
    /// Downloads on their way to a place the user picks: each in a folder of its own.
    private var arriving: [ObjectIdentifier: URL] = [:]
    private var saving: [ObjectIdentifier: URL] = [:]

    lazy var view: WKWebView = {
        let config = WKWebViewConfiguration()
        config.allowsInlineMediaPlayback = true
        config.allowsPictureInPictureMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        // As Safari says it: the page reads the iPadOS version from this.
        let v = ProcessInfo.processInfo.operatingSystemVersion
        config.applicationNameForUserAgent = "Version/\(v.majorVersion).\(v.minorVersion) Safari/605.1.15"
        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = self
        view.uiDelegate = self
        return view
    }()

    /// Shows the page; loads the link only when it isn't the one loaded, so
    /// going back to the relay and here again keeps what the page is doing.
    func open(_ link: String) {
        used = true
        guard link != opened, let url = URL(string: link) else { return }
        opened = link
        problem = ""
        view.load(URLRequest(url: url))
    }

    func reload() {
        problem = ""
        if view.url == nil, let url = URL(string: opened) { view.load(URLRequest(url: url)) } else { view.reload() }
    }

    // Navigation

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        if action.shouldPerformDownload { return .download }
        if action.navigationType == .linkActivated, let url = action.request.url, url.host != webView.url?.host {
            openOutside(url)
            return .cancel
        }
        return .allow
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse) async -> WKNavigationResponsePolicy {
        response.canShowMIMEType ? .allow : .download
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        let e = error as NSError
        if e.domain == NSURLErrorDomain && e.code == NSURLErrorCancelled { return }
        if e.domain == "WebKitErrorDomain" && e.code == 102 { return } // became a download, or opened outside
        problem = "The page didn't load: \(error.localizedDescription)"
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        problem = "iPadOS stopped the page (often: out of memory). Tap Reload."
    }

    /// A link that asks for a new window: Safari's.
    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let url = action.request.url { openOutside(url) }
        return nil
    }

    // The page's alert(), confirm() and prompt()

    /// Whatever is in front, to show a box or a picker over.
    private var front: UIViewController? {
        var top = view.window?.rootViewController
        while let next = top?.presentedViewController, !next.isBeingDismissed { top = next }
        return top
    }

    private func ask(_ text: String, cancel: Bool, field: String? = nil) async -> String? {
        guard let front else { return nil }
        return await withCheckedContinuation { done in
            let box = UIAlertController(title: nil, message: text, preferredStyle: .alert)
            if let field { box.addTextField { $0.text = field } }
            if cancel { box.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in done.resume(returning: nil) }) }
            box.addAction(UIAlertAction(title: "OK", style: .default) { [weak box] _ in done.resume(returning: box?.textFields?.first?.text ?? "") })
            front.present(box, animated: true)
        }
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo) async {
        _ = await ask(message, cancel: false)
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo) async -> Bool {
        await ask(message, cancel: true) != nil
    }

    func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String, defaultText: String?, initiatedByFrame frame: WKFrameInfo) async -> String? {
        await ask(prompt, cancel: true, field: defaultText ?? "")
    }

    // Downloads: to a temporary file, then wherever the user picks. The
    // temporary file goes either way: a pairing file or a backup is a secret.

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) { download.delegate = self }
    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) { download.delegate = self }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String) async -> URL? {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sideinstall-\(UUID().uuidString)")
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            problem = "Couldn't save the file: \(error.localizedDescription)"
            return nil
        }
        let name = (suggestedFilename as NSString).lastPathComponent
        let file = dir.appendingPathComponent(name.isEmpty || name == "/" || name == ".." ? "download" : name)
        arriving[ObjectIdentifier(download)] = file
        return file
    }

    func downloadDidFinish(_ download: WKDownload) {
        guard let file = arriving.removeValue(forKey: ObjectIdentifier(download)) else { return }
        guard let front else {
            discard(file)
            problem = "Couldn't show where to save the file."
            return
        }
        let picker = UIDocumentPickerViewController(forExporting: [file], asCopy: true)
        picker.delegate = self
        saving[ObjectIdentifier(picker)] = file
        front.present(picker, animated: true)
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        if let file = arriving.removeValue(forKey: ObjectIdentifier(download)) { discard(file) }
        problem = "Couldn't save the file: \(error.localizedDescription)"
    }

    func documentPicker(_ picker: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) { finish(picker) }
    func documentPickerWasCancelled(_ picker: UIDocumentPickerViewController) { finish(picker) }

    private func finish(_ picker: UIDocumentPickerViewController) {
        if let file = saving.removeValue(forKey: ObjectIdentifier(picker)) { discard(file) }
    }

    private func discard(_ file: URL) { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
}

struct WebPage: UIViewRepresentable {
    let browser: Browser
    func makeUIView(context: Context) -> WKWebView { browser.view }
    func updateUIView(_ view: WKWebView, context: Context) {}
}

/// The page over the relay's own view. Going back to the relay only makes
/// it invisible: taken out of the window, the page would be paused.
struct BrowserPanel: View {
    @ObservedObject var model: Screen
    @ObservedObject var browser: Browser
    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button { model.browsing = false } label: { Label("Relay", systemImage: "chevron.left") }
                Spacer()
                Button { browser.reload() } label: { Label("Reload", systemImage: "arrow.clockwise") }
            }
            .padding(10)
            if !browser.problem.isEmpty {
                Text(browser.problem).font(.callout).foregroundColor(.orange).padding([.horizontal, .bottom], 10)
            }
            Divider()
            WebPage(browser: browser)
        }
        .background(Color(UIColor.systemBackground))
        .opacity(model.browsing ? 1 : 0)
        .allowsHitTesting(model.browsing)
        .accessibilityHidden(!model.browsing)
    }
}

/// The WireGuard app's config as a file to share (wgloop.conf names the tunnel).
func wgConfigFile(_ text: String) -> URL {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("wgloop.conf")
    try? text.write(to: url, atomically: true, encoding: .utf8)
    return url
}

/// Asks for the camera once, then shows the scanner.
@MainActor func startScanning() {
    let denied = "The camera isn't allowed: turn it on for Swift Playgrounds in Settings › Privacy & Security › Camera, or paste the line into the field."
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
        screen.note = ""
        screen.scanning = true
    case .notDetermined:
        AVCaptureDevice.requestAccess(for: .video) { granted in
            DispatchQueue.main.async {
                screen.note = granted ? "" : denied
                screen.scanning = granted
            }
        }
    default:
        screen.note = denied
    }
}

final class SessionBox: @unchecked Sendable {
    let session = AVCaptureSession()
}

/// The camera, looking for the QR code of the page's answer.
final class ScannerView: UIView, AVCaptureMetadataOutputObjectsDelegate {
    let box = SessionBox()
    var preview: AVCaptureVideoPreviewLayer?
    var taken = false

    /// Starts the camera; why not, if it can't.
    func start() -> String? {
        let session = box.session
        guard let camera = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: camera),
              session.canAddInput(input) else { return "There is no camera to scan with: paste the line into the field." }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return "The camera can't read QR codes here: paste the line into the field." }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return "The camera can't read QR codes here: paste the line into the field." }
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        self.layer.addSublayer(layer)
        preview = layer
        let box = self.box
        DispatchQueue.global(qos: .userInitiated).async { box.session.startRunning() }
        return nil
    }

    func stop() {
        let box = self.box
        DispatchQueue.global(qos: .userInitiated).async { box.session.stopRunning() }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        preview?.frame = bounds
    }

    nonisolated func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject], from connection: AVCaptureConnection) {
        let texts = metadataObjects.compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
        MainActor.assumeIsolated { self.took(texts) } // the delegate runs on the main queue
    }

    func took(_ texts: [String]) {
        guard !taken, let text = texts.first(where: { $0.hasPrefix("siw-answer:") }) else { return }
        taken = true
        stop()
        screen.scanning = false
        screen.note = "Took the answer from the camera."
        queue.async { takeAnswer(text, from: "the camera") }
    }
}

struct ScannerPanel: UIViewRepresentable {
    func makeUIView(context: Context) -> ScannerView {
        let view = ScannerView()
        if let why = view.start() {
            DispatchQueue.main.async {
                screen.scanning = false
                screen.note = why
            }
        }
        return view
    }

    func updateUIView(_ view: ScannerView, context: Context) {}

    static func dismantleUIView(_ view: ScannerView, coordinator: ()) { view.stop() }
}
#endif
#endif

// MARK: - Main

nonisolated(unsafe) var rtc: RtcServer?
nonisolated(unsafe) var shownAddresses: [String]?
nonisolated(unsafe) var signalSources: [DispatchSourceSignal] = []
nonisolated(unsafe) var refreshTimer: DispatchSourceTimer?

func profileTitle() -> String {
    let what: String
    switch options.outbound {
    case .pair: what = "pairing only"
    case .sign: what = "pairing and installing"
    case .full: what = "everything allowed"
    }
    let whom = options.inbound == .thisDevice ? "for this iPad" : options.inbound == .lan ? "for this LAN" : "for \(servesText())"
    return "Sideinstall Web relay (Swift \(relayVersion)): \(what), \(whom)"
}

func steps() -> [String] {
    var out: [String]
    if options.inbound == .thisDevice {
        let vpn = options.wgOn ? "the WireGuard tunnel" : "LocalDevVPN"
        #if canImport(PlaygroundSupport)
        let open = "Tap Open here, or open the link in Safari on this iPad", front = "keep Swift Playgrounds on screen, next to Settings while you pair and next to Safari if the page is there"
        #else
        let open = "Open the link in Safari on this iPad", front = "keep the relay and Safari side by side (Split View)"
        #endif
        out = ["1. \(open): the page takes this relay as its connection. The link keeps working: at 10.7.0.1 while \(vpn) is connected, else at this iPad's Wi-Fi address.",
               "2. Connect \(vpn)\(options.wgOn ? " (the WireGuard loop below)" : ""), and \(front): in the background it is suspended.",
               "3. Pair in the page (Devices › Add › Wireless Pair › Direct), then install. The page reaches this iPad at 10.7.0.1."]
        #if !canImport(PlaygroundSupport)
        out.append("Keep this running while the page uses it (Ctrl+C stops it).")
        #endif
        return out
    }
    out = ["1. On the iPhone, on this same Wi-Fi, scan the QR code with the Camera app and open the link: the page connects to this relay."]
    if options.outbound == .pair {
        out.append("2. Pair in the page. When it says so, on the iPhone: Settings › Privacy & Security › Developer Mode › Pair with … (the page's name), and type the code the page shows.")
    } else {
        out.append("2. The page opens Settings › Connection with this relay filled in: save it. It works on this LAN only (no Tailscale): pairing, the iPhone on this network, and Apple's and the anisette servers through this device.")
    }
    #if canImport(PlaygroundSupport)
    out.append("If the page shows its answer instead (a siw-answer: line and a QR code), tap Scan answer, or paste the line into the field and tap Use.")
    out.append("Keep Swift Playgrounds open and in the foreground while the page uses this relay.")
    #else
    out.append("If the page shows its answer instead (a line that starts with siw-answer:), paste it here and press Enter.")
    out.append("Keep this running while the page uses it (Ctrl+C stops it).")
    #endif
    return out
}

/// Prints the link and its QR code, again whenever the LAN addresses change.
func showLink() {
    guard let rtc else { return }
    let addrs = (options.inbound == .thisDevice ? [IP.localDevVPN.description] : []) + linkAddresses()
    guard addrs != shownAddresses else { return }
    shownAddresses = addrs
    guard !addrs.isEmpty, addrs != [IP.localDevVPN.description] || options.inbound == .thisDevice else {
        say("No Wi-Fi or Ethernet address on a private network yet: join the iPhone's Wi-Fi. The link appears once there is one.")
        return
    }
    let base = String(options.site.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
    let route = options.outbound == .pair ? "#/devices?pair&relay=" : "#/settings?relay="
    let store = storageDir != nil && options.outbound != .pair ? "&store=relay" : ""
    let link = base + route + addrs.map { "\($0):\(options.port)" }.joined(separator: ",") + "&rtc=" + rtc.state.param + store
    // On this device alone there is nothing to scan the QR code with.
    let modules = options.inbound == .thisDevice ? nil : qrModules(link)
    say("")
    say(profileTitle())
    #if !canImport(PlaygroundSupport) && os(macOS)
    say("(On a Mac this is for development and testing: run WISPProxy there, with the same --out, --in and --ice.)")
    #endif
    if let modules { print(qrText(modules, color: isatty(1) != 0), terminator: "") }
    say(link)
    for s in steps() { say(s) }
    if let storageDir { say("The page keeps its IPAs in \(storageDir), to reinstall apps without picking the file again.") }
    if options.outbound == .full { say("Everything is allowed (allowAll, or --out full): the page may connect to any host through this relay, this network's included. Go back to the usual rules when you no longer need it.") }
    say(options.fixedICE
        ? "The link holds this relay's password and keeps working from run to run: share it only with your own devices."
        : "The link holds this relay's password, for this run only: share it only with your own devices.")
    say("")
    #if canImport(PlaygroundSupport)
    let title = profileTitle(), list = steps()
    DispatchQueue.main.async {
        screen.title = title
        screen.qr = modules.flatMap(qrImage)
        screen.link = link
        screen.steps = list
    }
    #endif
}

func stop(_ text: String) {
    say(text)
    #if canImport(PlaygroundSupport)
    DispatchQueue.main.async { screen.title = text }
    #else
    exit(1)
    #endif
}

func main() {
    options = parseOptions()
    #if canImport(PlaygroundSupport)
    if resultsAreLogged() {
        let text = "Enable Results is on: Swift Playgrounds logs every step of this page, which makes the relay several times slower, and the iPhone's connection can time out. Turn Enable Results off and run the page again."
        say(text)
        DispatchQueue.main.async { screen.warning = text }
    }
    #endif
    let state = linkState()
    let server = RtcServer(state: state, port: options.port)
    rtc = server
    queue.async {
        server.start(ready: {
            startStorage()
            showLink()
            if options.wgOn { startWireGuard() }
            log("Waiting for the page on UDP port \(options.port)…")
        }, failed: { why in
            stop("Can't start: \(why). Is another relay running on this device?")
        })
        // A new address (another Wi-Fi) means a new link.
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 30, repeating: 30)
        t.setEventHandler { showLink() }
        t.resume()
        refreshTimer = t
    }
    #if !canImport(PlaygroundSupport)
    readAnswers()
    for sig in [SIGINT, SIGTERM] {
        signal(sig, SIG_IGN)
        let s = DispatchSource.makeSignalSource(signal: sig, queue: queue)
        s.setEventHandler {
            rtc?.shutdown()
            queue.asyncAfter(deadline: .now() + 0.3) { exit(0) }
        }
        s.resume()
        signalSources.append(s)
    }
    #endif
}

#if canImport(PlaygroundSupport)
MainActor.assumeIsolated { // a playground's top level runs on the main thread
    PlaygroundPage.current.needsIndefiniteExecution = true
    PlaygroundPage.current.setLiveView(ScreenView(model: screen))
}
main()
#else
main()
dispatchMain()
#endif

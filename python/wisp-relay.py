#!/usr/bin/env python3
ALLOW_ALL = False  # True: let the page connect to any host, port and address (the same as --allow-all)
# Sideinstall Web: a Wisp relay in one Python file, for a-Shell on an iPhone.
#
# A port of swift/wisp-relay.swift (the iPad's relay) for a-Shell, whose
# Python is native CPython with the `cryptography` module (3.4.8 there):
# nothing else is needed. A page reaches it over WebRTC on this device or
# its LAN: ICE-lite (its offer is in the link), DTLS 1.2 with this side the
# server, then SCTP with one pre-negotiated data channel (id 0) carrying
# Wisp v2 with WISPProxy's socket extension (0xF0) and relay information
# extension (0xF1). The contract is WISPProxy's docs/sockets.md;
# python/README.md says where this relay differs.
#
# It also runs the WireGuard loop, in place of LocalDevVPN: a WireGuard
# peer on UDP 127.0.0.1:51820 for the WireGuard app's tunnel (AllowedIPs
# 10.7.0.1/32) that sends every packet back with source and destination
# swapped, so this device reaches its own services at 10.7.0.1 from an
# address that isn't its own.
#
# In a-Shell:   python3 wisp-relay.py
#   It serves this device alone (--in self), turns the WireGuard loop on,
#   writes the WireGuard app's config to ~/Documents/ashell-loop.conf, and
#   opens Sideinstall Web in a-Shell's own browser with the link.
# Elsewhere:    python3 wisp-relay.py [--out pair|sign|full] [--in self|lan|CIDRs] [-v]
#   The same command line as the Swift relay on a Mac (for testing).

import asyncio
import base64
import ctypes
import ctypes.util
import email.utils
import errno
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import zlib
from xml.sax.saxutils import escape as xml_escape

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

RELAY_VERSION = "1.1.0"
RELAY_NAME = "wisp-relay-python"
IN_ASHELL = os.environ.get("TERM_PROGRAM") == "a-Shell"  # a-Shell and a-Shell mini alike
APP_NAME = os.environ.get("APPNAME") or "a-Shell"  # its folder in the Files app
DEFAULT_PORT = 50891
WG_LISTEN = "127.0.0.1:51820"

# Limits, as WISPProxy's defaults.
WISP_BUFFER = 128  # packets per stream, the initial CONTINUE
MAX_STREAMS = 256
MAX_LISTENERS = 8
MAX_UDP_SOCKETS = 8
MAX_NEW_STREAMS_PER_SECOND = 500.0
CONNECT_TIMEOUT = 2.0  # seconds
MAX_PAGES = 32
READ_CHUNK = 32 * 1024  # largest DATA payload sent to the page

# The IPA storage (--store): a page reaches it as WebDAV at
# http://storage.sideinstall.invalid/ through its own session; the relay
# serves it over the stream itself, with no socket. ".invalid" never resolves.
STORAGE_HOST = "storage.sideinstall.invalid"
STORAGE_PORT = 80
STORAGE_HEAD_MAX = 64 * 1024  # a request's head
STORAGE_BODY_MAX = 1 << 20  # a request's body, but a PUT's

USAGE = """Usage: python3 wisp-relay.py [--out pair|sign|full | --allow-all] [--in self|lan|CIDRs] [--ice random|fixed] [options]

A Wisp relay for Sideinstall Web that a page reaches over WebRTC, made for
a-Shell on an iPhone (the Swift relay is the iPad's). In a-Shell it serves
this device alone, runs the WireGuard loop, and opens the page in a-Shell's
browser.

  --out WHAT        what it does for the page: pair (connecting nowhere), sign (pairing and
                    installing; default) or full (anything anywhere)
  --allow-all       the same as --out full: when a host the page needs is refused, such as an
                    anisette server of your own (or set ALLOW_ALL = True on this file's second line)
  --in WHO          whom it serves: self (this device: the link lists 10.7.0.1 first), lan (any
                    local address) or comma-separated CIDRs; default self in a-Shell, else lan
  --ice MODE        the link's password: random (new on every run) or fixed (kept);
                    default fixed with --in self, random otherwise
  --port N          UDP port the page connects to (default 50891)
  --site URL        the page the link opens (default $SIW_SITE, else the site this copy came from)
  --rtc-state FILE  keep the link's credentials in FILE
  --rtc-rotate      a new link this run, kept for the next ones
  --wg-key KEY      the WireGuard loop's private key (base64); in a-Shell one is made and kept
  --wg-peer KEY     answer only this public key (the WireGuard app's); default any
  --wg-listen ADDR  IPv4 address and UDP port of the loop (default 127.0.0.1:51820)
  --no-wg           no WireGuard loop (use LocalDevVPN instead)
  --store DIR       keep the page's IPAs in DIR, so it reinstalls an app without the file being
                    picked again; in a-Shell ~/Documents/Sideinstall (the Files app shows it)
  --no-store        keep no IPAs
  --no-browser      don't open the page in a-Shell's browser
  -v, --verbose     log every stream
  -h, --help        this help

The link holds the relay's password: treat it like one. If the page shows its
answer (a line that starts with siw-answer:), paste it here and press Enter."""


def published_site():
    s = os.environ.get("SIW_SITE", "")
    if s.startswith("https://") or s.startswith("http://"):
        return s
    return "https://sideinstall.github.io/"  # published-site


class Options:
    def __init__(self):
        self.outbound = "full" if ALLOW_ALL else "sign"
        self.inbound = None  # "self", "lan" or a list of CIDR texts
        self.ice = None
        self.port = DEFAULT_PORT
        self.site = published_site()
        self.state_file = None
        self.rotate = False
        self.verbose = False
        self.wg = None  # None: on in a-Shell or with --wg-key
        self.wg_key = None
        self.wg_peer = None
        self.wg_listen = WG_LISTEN
        self.browser = True
        self.store = None  # None: on in a-Shell; False: --no-store; else --store's folder

    @property
    def inbound_label(self):
        return self.inbound if self.inbound in ("self", "lan") else "custom"

    @property
    def fixed_ice(self):
        mode = self.ice or ("fixed" if self.inbound == "self" or self.state_file else "random")
        return mode == "fixed"

    @property
    def wg_on(self):
        if self.wg is not None:
            return self.wg
        return self.wg_key is not None or IN_ASHELL

    @property
    def store_dir(self):
        """The folder the page keeps IPAs in, or None. A relay that only pairs installs nothing."""
        if self.store is False or self.outbound == "pair":
            return None
        if self.store:
            return os.path.abspath(os.path.expanduser(self.store))
        return os.path.join(ashell_documents(), "Sideinstall") if IN_ASHELL else None


def parse_options(argv):
    o = Options()
    args = list(argv)

    def bad(text):
        sys.stderr.write("wisp-relay: %s\n\n%s\n" % (text, USAGE))
        sys.exit(2)

    def value(flag):
        if not args:
            bad("%s needs a value" % flag)
        return args.pop(0)

    while args:
        arg = args.pop(0)
        if arg == "--out":
            v = value(arg)
            if v not in ("pair", "sign", "full"):
                bad("--out takes pair, sign or full")
            o.outbound = v
        elif arg == "--allow-all":
            o.outbound = "full"
        elif arg == "--in":
            v = value(arg)
            if v in ("self", "lan"):
                o.inbound = v
            else:
                cidrs = [c.strip() for c in v.split(",") if c.strip()]
                if not cidrs or any(Cidr.parse(c) is None for c in cidrs):
                    bad("--in takes self, lan or CIDRs like 192.168.1.0/24")
                o.inbound = cidrs
        elif arg == "--ice":
            v = value(arg)
            if v not in ("random", "fixed"):
                bad("--ice takes random or fixed")
            o.ice = v
        elif arg == "--port":
            v = value(arg)
            if not v.isdigit() or not 0 < int(v) < 65536:
                bad("--port takes a port number")
            o.port = int(v)
        elif arg == "--site":
            v = value(arg)
            if not (v.startswith("https://") or v.startswith("http://")):
                bad("--site takes an http or https URL")
            o.site = v
        elif arg == "--rtc-state":
            o.state_file = value(arg)
        elif arg == "--rtc-rotate":
            o.rotate = True
        elif arg == "--wg-key":
            v = value(arg)
            if wg_parse_key(v) is None:
                bad("--wg-key takes a WireGuard private key (44 characters of base64)")
            o.wg_key = v
        elif arg == "--wg-peer":
            v = value(arg)
            if wg_parse_key(v) is None:
                bad("--wg-peer takes a WireGuard public key (44 characters of base64)")
            o.wg_peer = v
        elif arg == "--wg-listen":
            v = value(arg)
            if split_ipv4_port(v) is None:
                bad("--wg-listen takes an IPv4 address and port, like 127.0.0.1:51820")
            o.wg_listen = v
        elif arg == "--no-wg":
            o.wg = False
        elif arg == "--no-browser":
            o.browser = False
        elif arg == "--store":
            o.store = value(arg)
        elif arg == "--no-store":
            o.store = False
        elif arg in ("-v", "--verbose"):
            o.verbose = True
        elif arg in ("-h", "--help"):
            print(USAGE)
            sys.exit(0)
        else:
            bad("unknown option %s" % arg)
    if o.inbound is None:
        o.inbound = "self" if IN_ASHELL else "lan"
    if o.wg is False and (o.wg_key or o.wg_peer):
        bad("--no-wg leaves no loop for --wg-key or --wg-peer")
    if o.store and o.outbound == "pair":
        bad("--store: a relay that only pairs (--out pair) installs nothing")
    return o


options = Options()
loop = None  # the relay's event loop: everything but the WireGuard loop runs on it

# --- Output ------------------------------------------------------------------

_print_lock = threading.Lock()


def say(text):
    with _print_lock:
        print(text, flush=True)


def log(text):
    say("%s %s" % (time.strftime("%H:%M:%S"), text))


def vlog(text):
    if options.verbose:
        log(text)


# --- Bytes -------------------------------------------------------------------


def u16(b, i):
    return b[i] << 8 | b[i + 1]


def u24(b, i):
    return b[i] << 16 | b[i + 1] << 8 | b[i + 2]


def u32(b, i):
    return b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3]


def le16(b, i):
    return b[i] | b[i + 1] << 8


def le32(b, i):
    return b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24


def p16(v):
    return bytes((v >> 8 & 0xFF, v & 0xFF))


def p24(v):
    return bytes((v >> 16 & 0xFF, v >> 8 & 0xFF, v & 0xFF))


def p32(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


def pad4(b):
    return b + bytes(-len(b) % 4)


def random_token(n):
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(chars) for _ in range(n))


def random_u32():
    return int.from_bytes(secrets.token_bytes(4), "big")


def base64url(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _crc_table(poly):
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = poly ^ (c >> 1) if c & 1 else c >> 1
        table.append(c)
    return table


_CRC32C = _crc_table(0x82F63B78)  # SCTP's checksum


def crc32c(data):
    c = 0xFFFFFFFF
    t = _CRC32C
    for b in data:
        c = t[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def after(a, b):
    """Serial number arithmetic for 32-bit sequence numbers: a comes after b."""
    return a != b and (a - b) & 0xFFFFFFFF < 1 << 31


# --- Addresses -----------------------------------------------------------------


class IP:
    """An IP address: 4 bytes (IPv4-mapped IPv6 is taken as IPv4) or 16, and
    for IPv6 maybe a zone (an interface name)."""

    __slots__ = ("b", "zone")

    def __init__(self, b, zone=""):
        b = bytes(b)
        if len(b) == 16 and b[:10] == bytes(10) and b[10:12] == b"\xff\xff":
            b = b[12:]
        self.b = b
        self.zone = zone if len(b) == 16 else ""

    @staticmethod
    def parse(text):
        t = text
        if len(t) > 2 and t.startswith("[") and t.endswith("]"):
            t = t[1:-1]
        zone = ""
        if "%" in t:
            t, zone = t.split("%", 1)
            if not zone:
                return None
        try:
            if not zone and ":" not in t:
                return IP(socket.inet_pton(socket.AF_INET, t))
            ip = IP(socket.inet_pton(socket.AF_INET6, t), zone)
        except (OSError, ValueError):
            return None
        return None if ip.v4 and zone else ip

    @property
    def v4(self):
        return len(self.b) == 4

    @property
    def unzoned(self):
        return IP(self.b)

    @property
    def plain(self):
        return socket.inet_ntop(socket.AF_INET if self.v4 else socket.AF_INET6, self.b)

    def __str__(self):
        return self.plain if not self.zone else "%s%%%s" % (self.plain, self.zone)

    __repr__ = __str__

    @property
    def host_text(self):
        return str(self) if self.v4 else "[%s]" % self

    def __eq__(self, other):
        return isinstance(other, IP) and self.b == other.b and self.zone == other.zone

    def __hash__(self):
        return hash((self.b, self.zone))

    @property
    def is_loopback(self):
        return self.b[0] == 127 if self.v4 else self.b == bytes(15) + b"\x01"

    @property
    def is_private(self):
        o = self.b
        if self.v4:
            return o[0] == 10 or (o[0] == 172 and o[1] & 0xF0 == 16) or (o[0] == 192 and o[1] == 168)
        return o[0] & 0xFE == 0xFC  # ULA

    @property
    def is_link_local(self):
        o = self.b
        return (o[0] == 169 and o[1] == 254) if self.v4 else (o[0] == 0xFE and o[1] & 0xC0 == 0x80)

    @property
    def is_cgnat(self):
        return self.v4 and self.b[0] == 100 and self.b[1] & 0xC0 == 64

    @property
    def is_multicast(self):
        return self.b[0] & 0xF0 == 224 if self.v4 else self.b[0] == 0xFF

    @property
    def is_unspecified(self):
        return not any(self.b)

    @property
    def is_local(self):
        """Private, link-local, carrier-grade NAT or loopback."""
        return self.is_private or self.is_link_local or self.is_loopback or self.is_cgnat

    @property
    def is_public(self):
        """On the public internet (WISPProxy's config.IsPublicAddress)."""
        if self.v4:
            return public_v4(self.b)
        seg = [u16(self.b, 2 * i) for i in range(8)]
        if seg[0] == 0x64 and seg[1] == 0xFF9B and not any(seg[2:6]):  # NAT64
            return public_v4(self.b[12:])
        return seg[0] & 0xE000 == 0x2000 and not (seg[0] == 0x2001 and seg[1] == 0x0DB8)


def public_v4(o):
    return not (o[0] == 0 or o[0] == 10 or (o[0] == 172 and o[1] & 0xF0 == 16) or (o[0] == 192 and o[1] == 168)
                or o[0] == 127 or (o[0] == 169 and o[1] == 254) or o[0] & 0xF0 == 224 or o[0] >= 240
                or (o[0] == 192 and o[1] == 0 and o[2] == 2) or (o[0] == 198 and o[1] == 51 and o[2] == 100)
                or (o[0] == 203 and o[1] == 0 and o[2] == 113) or (o[0] == 100 and o[1] & 0xC0 == 64)
                or (o[0] == 192 and o[1] == 0 and o[2] == 0) or (o[0] == 198 and o[1] & 0xFE == 18))


MDNS_GROUP = IP(bytes((224, 0, 0, 251)))
LOOP_ADDR = IP(bytes((10, 7, 0, 1)))  # where the loop (or LocalDevVPN) brings this device's traffic back


class Cidr:
    def __init__(self, ip, bits):
        self.ip, self.bits = ip, bits

    @staticmethod
    def parse(text):
        parts = text.split("/", 1)
        ip = IP.parse(parts[0])
        if ip is None:
            return None
        top = 32 if ip.v4 else 128
        try:
            bits = int(parts[1]) if len(parts) == 2 else top
        except ValueError:
            return None
        if not 0 <= bits <= top:
            return None
        return Cidr(ip.unzoned, bits)

    def contains(self, other):
        if other.v4 != self.ip.v4:
            return False
        a, b, left = self.ip.b, other.b, self.bits
        for k in range(len(a)):
            if left <= 0:
                break
            take = min(8, left)
            mask = 0xFF << (8 - take) & 0xFF
            if a[k] & mask != b[k] & mask:
                return False
            left -= take
        return True


def ip_from_addr(addr):
    """An address tuple from a socket: its IP (a link-local IPv6 one with its zone)."""
    ip = IP.parse(addr[0])
    if ip is None:
        return None
    if not ip.v4 and ip.is_link_local and not ip.zone and len(addr) >= 4 and addr[3]:
        try:
            ip = IP(ip.b, socket.if_indextoname(addr[3]))
        except OSError:
            pass
    return ip


def split_ipv4_port(text):
    host, _, port = text.rpartition(":")
    ip = IP.parse(host)
    if ip is None or not ip.v4 or not port.isdigit() or not 0 < int(port) < 65536:
        return None
    return host, int(port)


# --- Interfaces ------------------------------------------------------------------

IFF_UP, IFF_LOOPBACK, IFF_POINTOPOINT = 0x1, 0x8, 0x10
IFF_MULTICAST = 0x1000 if sys.platform.startswith("linux") else 0x8000
VIRTUAL_PREFIXES = ("lo", "utun", "tun", "tap", "tailscale", "wg", "zt", "docker", "br-", "veth", "virbr",
                    "awdl", "llw", "anpi", "bridge", "gif", "stf", "ipsec", "ppp", "pdp_ip")


class Iface:
    """One of the host's up, non-loopback interfaces."""

    def __init__(self, name, index, flags):
        self.name, self.index, self.flags = name, index, flags
        self.addrs = []  # (IP, prefix length)

    @property
    def lan(self):
        """The LAN rule (WISPProxy's netif): up, multicast, not loopback or
        point-to-point, not a tunnel or virtual interface by name, with a
        private IPv4 address."""
        return (self.flags & IFF_MULTICAST != 0 and self.flags & (IFF_LOOPBACK | IFF_POINTOPOINT) == 0
                and not self.name.lower().startswith(VIRTUAL_PREFIXES)
                and any(ip.v4 and ip.is_private for ip, _ in self.addrs))

    @property
    def ipv4(self):
        """IPv4 addresses a host on its LAN could reach it at."""
        return [ip for ip, _ in self.addrs if ip.v4 and not ip.is_link_local and not ip.is_unspecified and not ip.is_loopback]


class _Ifaddrs(ctypes.Structure):
    pass


_Ifaddrs._fields_ = [("next", ctypes.POINTER(_Ifaddrs)), ("name", ctypes.c_char_p), ("flags", ctypes.c_uint),
                     ("addr", ctypes.c_void_p), ("netmask", ctypes.c_void_p), ("dstaddr", ctypes.c_void_p),
                     ("data", ctypes.c_void_p)]
_libc = None
_ifaddrs_failed = False


def _sockaddr(ptr):
    """(family, address bytes, scope id) of a struct sockaddr, or None."""
    if not ptr:
        return None
    raw = ctypes.string_at(ptr, 28)
    if sys.platform.startswith("linux"):
        family = raw[0] | raw[1] << 8
    else:
        family = raw[1]  # BSD: sa_len first
    if family == socket.AF_INET:
        return family, raw[4:8], 0
    if family == socket.AF_INET6:
        return family, raw[8:24], int.from_bytes(raw[24:28], sys.byteorder)
    return None


def _prefix(mask):
    bits = 0
    for byte in mask:
        if byte == 0xFF:
            bits += 8
            continue
        while byte & 0x80:
            bits += 1
            byte = byte << 1 & 0xFF
        break
    return bits


def default_route_ipv4():
    """This host's address toward the internet (no packet is sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        ip = IP.parse(s.getsockname()[0])
        return None if ip is None or ip.is_unspecified else ip
    except OSError:
        return None
    finally:
        s.close()


def list_interfaces():
    """The up, non-loopback interfaces and their addresses (getifaddrs). Where
    it can't be called, one stand-in interface with the default route's IPv4."""
    global _libc, _ifaddrs_failed
    if not _ifaddrs_failed:
        try:
            if _libc is None:
                _libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
                _libc.getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(_Ifaddrs))]
                _libc.freeifaddrs.argtypes = [ctypes.POINTER(_Ifaddrs)]
            head = ctypes.POINTER(_Ifaddrs)()
            if _libc.getifaddrs(ctypes.byref(head)) != 0:
                raise OSError(ctypes.get_errno(), "getifaddrs")
            try:
                out, at = [], {}
                cur = head
                while cur:
                    e = cur.contents
                    cur = e.next
                    if e.flags & IFF_UP == 0 or e.flags & IFF_LOOPBACK:
                        continue
                    name = e.name.decode(errors="replace")
                    if name not in at:
                        try:
                            index = socket.if_nametoindex(name)
                        except OSError:
                            index = 0
                        at[name] = Iface(name, index, e.flags)
                        out.append(at[name])
                    a = _sockaddr(e.addr)
                    if a is None:
                        continue
                    family, raw, _ = a
                    if family == socket.AF_INET6 and raw[0] == 0xFE and raw[1] & 0xC0 == 0x80:
                        raw = raw[:2] + b"\0\0" + raw[4:]  # the KAME scope inside link-local addresses
                    ip = IP(raw)
                    m = _sockaddr(e.netmask)
                    prefix = _prefix(m[1]) if m and m[0] == family else (32 if ip.v4 else 128)
                    if all(x != ip for x, _ in at[name].addrs):
                        at[name].addrs.append((ip, prefix))
                return out
            finally:
                _libc.freeifaddrs(head)
        except Exception as e:
            _ifaddrs_failed = True
            log("Can't list this device's network interfaces (%s): using the default route's address." % e)
    ip = default_route_ipv4()
    if ip is None:
        return []
    i = Iface("default", 0, IFF_UP | IFF_MULTICAST)
    i.addrs.append((ip, 24))
    return [i]


def link_addresses(ifaces=None):
    """Where the link points: the LAN interfaces' IPv4 addresses."""
    out = []
    for i in ifaces if ifaces is not None else list_interfaces():
        if i.lan:
            for a in i.ipv4:
                if str(a) not in out:
                    out.append(str(a))
    return out


def interface_by(text):
    """An interface by name or by one of its IPv4 addresses."""
    ip = IP.parse(text)
    for i in list_interfaces():
        if i.name == text or (ip is not None and any(a == ip for a, _ in i.addrs)):
            return i
    return None


def bound_addresses(v4, v6):
    """Where a listener or socket on the unspecified address can be reached:
    every address of the host's up, non-loopback interfaces, in the families bound."""
    out = []
    for i in list_interfaces():
        for a, _ in i.addrs:
            if not a.is_loopback and (v4 if a.v4 else v6) and a.plain not in out:
                out.append(a.plain)
    return out


# --- Rules -----------------------------------------------------------------------

# The allow.internet rules of WISPProxy's templates/sideinstall.toml, as the
# Swift relay keeps them.
INTERNET_RULES = [
    (["gsa.apple.com", "developerservices2.apple.com"], ["443"]),
    (["apps.mzstatic.com"], ["443"]),
    (["new.ani.sidestore.io", "win.ani.sidestore.io", "mac-ani.jkcoxson.com"], ["443"]),
]
LISTEN_PORTS = {0, 50890}  # pairing's listener rule


def port_in_range(port, rng):
    parts = [p.strip() for p in rng.split("-")]
    try:
        if len(parts) == 1:
            return port == int(parts[0])
        if len(parts) == 2:
            return int(parts[0]) <= port <= int(parts[1])
    except ValueError:
        pass
    return False


def normalize_host(host):
    """A host name as WISPProxy compares them, or None if it isn't one."""
    h = host.strip().lower()
    if h.endswith("."):
        h = h[:-1]
    if not h or IP.parse(h) is not None or any(not label for label in h.split(".")):
        return None
    if not all(c.isascii() and (c.isalnum() or c in "-.") for c in h):
        return None
    return h


def host_matches(pattern, host):
    """A rule's host pattern: a name, or one * in its leftmost label that
    never crosses a dot."""
    p = pattern.lower()
    if "." not in p:
        return False
    first, rest = p.split(".", 1)
    if first == "*":
        return len(host) > len(rest) + 1 and host.endswith("." + rest)
    if "." not in host or host.split(".", 1)[1] != rest:
        return False
    head = host.split(".", 1)[0]
    if "*" not in first:
        return head == first
    pre, post = first.split("*", 1)
    return len(head) >= len(pre) + len(post) and head.startswith(pre) and head.endswith(post)


def internet_allowed(host, port):
    return any(any(port_in_range(port, r) for r in ports) and any(host_matches(h, host) for h in hosts)
               for hosts, ports in INTERNET_RULES)


_own = {"at": 0.0, "ips": set(), "nets": []}


def note_own_addresses():
    if time.monotonic() - _own["at"] <= 5:
        return
    addrs = [a for i in list_interfaces() for a in i.addrs]
    _own["ips"] = {ip.unzoned for ip, _ in addrs}
    _own["nets"] = [Cidr(ip.unzoned, p) for ip, p in addrs if not ip.is_loopback and p >= (8 if ip.v4 else 32)]
    _own["at"] = time.monotonic()


def on_own_network(ip):
    note_own_addresses()
    return any(n.contains(ip) for n in _own["nets"])


def is_this_device(ip):
    """Loopback, one of this device's addresses, or 10.7.0.1, which the loop
    brings this device's own traffic back from. A LAN host may forge a check
    from 10.7.0.1 (it needs the link's password too), but can't finish ICE
    and DTLS: the answers to 10.7.0.1 go into the tunnel, back to this device."""
    ip = ip.unzoned
    if ip.is_loopback or ip == LOOP_ADDR:
        return True
    note_own_addresses()
    return ip in _own["ips"]


def serves(ip):
    """Whether this relay serves ip (--in): its WebRTC checks, and connections
    to the page's listeners."""
    if options.inbound == "lan":
        return ip.is_local or on_own_network(ip)
    if options.inbound == "self":
        return is_this_device(ip)
    return any(Cidr.parse(c).contains(ip) for c in options.inbound)


def serves_text():
    if options.inbound == "lan":
        return "local addresses (this LAN and this device's own networks)"
    if options.inbound == "self":
        return "this device only"
    return ", ".join(options.inbound)


def lan_allowed(ip, port):
    """The full relay's LAN rule: private and carrier-grade NAT IPv4, ULA and
    link-local IPv6, ports 49152-65535 but not 62078 (lockdownd)."""
    address = (ip.is_private or ip.is_cgnat if ip.v4 else ip.is_private or ip.is_link_local) or (
        not ip.is_loopback and on_own_network(ip))
    return address and port >= 49152 and port != 62078 and (not ip.zone or ip.is_link_local)


def unicast_allowed(ip, port):
    """Pairing's unicast rule: port 5353 of a local address, loopback aside."""
    return port == 5353 and (ip.is_local or on_own_network(ip)) and not ip.is_loopback and (
        not ip.zone or ip.is_link_local)


def dial_plan(host, port):
    """("ip", IP), ("name", str), ("blocked", why) or ("invalid", why)."""
    if not port or not host:
        return "invalid", "no host or port"
    if options.outbound == "pair":
        return "blocked", "a pairing relay connects nowhere for the page (--out sign does)"
    if options.outbound == "full":
        ip = IP.parse(host)
        if ip is not None:
            return "ip", ip
        name = normalize_host(host)
        return ("name", name) if name else ("invalid", "not a host name")
    ip = IP.parse(host)
    if ip is not None:
        if lan_allowed(ip, port):
            return "ip", ip
        return "blocked", "only this LAN's private addresses, ports 49152-65535 but 62078, are allowed"
    name = normalize_host(host)
    if not name or not internet_allowed(name, port):
        return "blocked", "no allow.internet rule covers this host and port (--allow-all lets everything through)"
    return "name", name


# --- WebRTC: the DTLS identity and the link's state --------------------------------


def der(tag, content):
    n = len(content)
    if n < 0x80:
        head = bytes((tag, n))
    elif n < 0x100:
        head = bytes((tag, 0x81, n))
    else:
        head = bytes((tag, 0x82, n >> 8, n & 0xFF))
    return head + content


def der_seq(parts):
    return der(0x30, b"".join(parts))


def der_element(b, pos):
    """One DER element at pos: (tag, start, end) of its content."""
    if pos + 2 > len(b):
        return None
    length, start = b[pos + 1], pos + 2
    if length & 0x80:
        n = length & 0x7F
        if not 1 <= n <= 3 or start + n > len(b):
            return None
        length = int.from_bytes(b[start:start + n], "big")
        start += n
    if start + length > len(b):
        return None
    return b[pos], start, start + length


def der_children(b, start, end):
    out, pos = [], start
    while pos < end:
        e = der_element(b, pos)
        if e is None or e[2] > end:
            break
        out.append(e)
        pos = e[2]
    return out


OID_ECDSA_SHA256 = bytes.fromhex("06082a8648ce3d040302")
OID_EC_PUBLIC_KEY = bytes.fromhex("06072a8648ce3d0201")
OID_PRIME256V1 = bytes.fromhex("06082a8648ce3d030107")
OID_COMMON_NAME = bytes.fromhex("0603550403")


def p256_key(cert):
    """The public key of an X.509 certificate, when it is ECDSA P-256."""
    c = der_element(cert, 0)
    if c is None or c[0] != 0x30:
        return None
    kids = der_children(cert, c[1], c[2])
    if not kids or kids[0][0] != 0x30:
        return None
    fields = der_children(cert, kids[0][1], kids[0][2])
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]  # the version
    if len(fields) < 6 or fields[5][0] != 0x30:
        return None
    spki = der_children(cert, fields[5][1], fields[5][2])
    if len(spki) != 2 or spki[0][0] != 0x30 or spki[1][0] != 0x03:
        return None
    algorithm = cert[spki[0][1]:spki[0][2]]
    point = cert[spki[1][1]:spki[1][2]]
    if OID_EC_PUBLIC_KEY not in algorithm or OID_PRIME256V1 not in algorithm or len(point) != 66 or point[0] != 0:
        return None
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point[1:])
    except ValueError:
        return None


def point_of(key):
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


class Identity:
    """A P-256 key and its self-signed certificate. Browsers check only that
    the certificate's SHA-256 matches the fingerprint in the offer (the link)."""

    def __init__(self, key, cert):
        self.key, self.cert = key, cert
        self.fingerprint = hashlib.sha256(cert).digest()

    @staticmethod
    def fresh():
        key = ec.generate_private_key(ec.SECP256R1())
        algorithm = der_seq([OID_ECDSA_SHA256])
        name = der_seq([der(0x31, der_seq([OID_COMMON_NAME, der(0x0C, b"wisp-relay-python")]))])
        serial = bytearray(secrets.token_bytes(8))
        serial[0] = serial[0] & 0x7F | 0x01
        validity = der_seq([der(0x17, b"250101000000Z"), der(0x17, b"491231235959Z")])
        public = der_seq([der_seq([OID_EC_PUBLIC_KEY, OID_PRIME256V1]), der(0x03, b"\0" + point_of(key.public_key()))])
        tbs = der_seq([der(0xA0, der(0x02, b"\x02")), der(0x02, bytes(serial)), algorithm, name, validity, name, public])
        signature = key.sign(tbs, ec.ECDSA(hashes.SHA256()))
        return Identity(key, der_seq([tbs, algorithm, der(0x03, b"\0" + signature)]))


class LinkState:
    """What the link carries: the ICE ufrag and password, and the certificate."""

    def __init__(self, ufrag, pwd, ident):
        self.ufrag, self.pwd, self.id = ufrag, pwd, ident

    @staticmethod
    def fresh():
        return LinkState(random_token(8), random_token(24), Identity.fresh())

    @property
    def param(self):
        return "%s.%s.%s" % (self.ufrag, self.pwd, base64url(self.id.fingerprint))

    def to_json(self):
        """WISPProxy's --rtc-state: ufrag, pwd, key (PKCS #8 PEM) and cert (PEM)."""
        key = self.id.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()).decode()
        b64 = base64.b64encode(self.id.cert).decode()
        cert = "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(
            b64[i:i + 64] for i in range(0, len(b64), 64))
        return json.dumps({"cert": cert, "key": key, "pwd": self.pwd, "ufrag": self.ufrag}, sort_keys=True)

    @staticmethod
    def from_json(text):
        try:
            f = json.loads(text)
            ufrag, pwd, key_pem, cert_pem = f["ufrag"], f["pwd"], f["key"], f["cert"]
            if not (4 <= len(ufrag) <= 32 and 22 <= len(pwd) <= 64 and (ufrag + pwd).isascii()
                    and (ufrag + pwd).isalnum()):
                return None
            key = serialization.load_pem_private_key(key_pem.encode(), password=None)
            if not isinstance(key, ec.EllipticCurvePrivateKey):
                return None
            body = "".join(line for line in cert_pem.splitlines() if not line.startswith("-----"))
            cert = base64.b64decode(body)
            if not cert or point_of(key.public_key()) not in cert:  # the key's certificate
                return None
            return LinkState(ufrag, pwd, Identity(key, cert))
        except (KeyError, TypeError, ValueError):
            return None


def default_state_file():
    docs = os.path.expanduser("~/Documents")
    return os.path.join(docs if os.path.isdir(docs) else os.path.expanduser("~"), ".wisp-relay-rtc.json")


def link_state():
    """The link's state: kept in --rtc-state's file (or a default one) when
    asked, otherwise new."""
    if not options.fixed_ice:
        return LinkState.fresh()
    path = options.state_file or default_state_file()
    if not options.rotate and os.path.exists(path):
        try:
            with open(path) as f:
                s = LinkState.from_json(f.read())
        except OSError:
            s = None
        if s is not None:
            return s
        log("Can't read the link's state in %s; making a new link." % path)
    s = LinkState.fresh()
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(s.to_json())
    except OSError as e:
        log("Can't write the link's state to %s (%s): the link is new on every run." % (path, e.strerror))
    return s


# --- WebRTC: ICE-lite (STUN) --------------------------------------------------------

STUN_MAGIC = b"\x21\x12\xA4\x42"


def is_stun(p):
    """RFC 7983: STUN starts with 0-3, DTLS with 20-63."""
    return len(p) >= 20 and p[0] < 4 and p[4:8] == STUN_MAGIC


def stun_attribute(m, typ, value):
    m += p16(typ) + p16(len(value)) + value
    m += bytes(-len(value) % 4)


def set_stun_length(m, extra):
    n = len(m) - 20 + extra
    m[2], m[3] = n >> 8, n & 0xFF


def stun_finish(m, key):
    """MESSAGE-INTEGRITY with key, then FINGERPRINT."""
    set_stun_length(m, 24)
    stun_attribute(m, 0x0008, hmac.new(key, bytes(m), hashlib.sha1).digest())
    set_stun_length(m, 8)
    stun_attribute(m, 0x8028, p32(zlib.crc32(bytes(m)) ^ 0x5354554E))


def stun_answer(p, ufrag, pwd, ip, port):
    """Checks a binding request against our credentials and builds the
    answer: (the page's ufrag, nominated, response), or None."""
    if not is_stun(p) or u16(p, 0) != 0x0001:
        return None
    n = u16(p, 2)
    if n % 4 or 20 + n > len(p):
        return None
    msg = p[:20 + n]
    username = integrity = fingerprint = None
    nominated = False
    pos = 20
    while pos + 4 <= len(msg):
        typ, alen = u16(msg, pos), u16(msg, pos + 2)
        if pos + 4 + alen > len(msg):
            return None
        value = msg[pos + 4:pos + 4 + alen]
        if integrity is None:
            if typ == 0x0006:
                username = value.decode(errors="replace")
            elif typ == 0x0025:
                nominated = True
            elif typ == 0x0008:
                integrity = (pos, value)
        elif typ == 0x8028:
            fingerprint = (pos, value)
        pos += 4 + (alen + 3) // 4 * 4
    if username is None or integrity is None or len(integrity[1]) != 20:
        return None
    ours, sep, theirs = username.partition(":")
    if not sep or ours != ufrag or not theirs:
        return None
    if fingerprint is not None:
        at, value = fingerprint
        if len(value) != 4 or u32(value, 0) != zlib.crc32(msg[:at]) ^ 0x5354554E:
            return None
    signed = bytearray(msg[:integrity[0]])
    set_stun_length(signed, 24)
    key = pwd.encode()
    if not hmac.compare_digest(hmac.new(key, bytes(signed), hashlib.sha1).digest(), integrity[1]):
        return None
    # A binding success with the address we saw.
    m = bytearray(b"\x01\x01\0\0" + STUN_MAGIC + msg[8:20])
    mask = STUN_MAGIC + msg[8:20]
    xored = bytes((0, 1 if ip.v4 else 2)) + p16(port ^ 0x2112) + bytes(a ^ b for a, b in zip(ip.b, mask))
    stun_attribute(m, 0x0020, xored)
    stun_finish(m, key)
    return theirs, nominated, bytes(m)


def stun_knock(page_ufrag, page_pwd, ufrag, tie_breaker):
    """A check to the page (a knock): (the message, its transaction ID)."""
    tx = secrets.token_bytes(12)
    m = bytearray(b"\x00\x01\0\0" + STUN_MAGIC + tx)
    stun_attribute(m, 0x0006, ("%s:%s" % (page_ufrag, ufrag)).encode())
    stun_attribute(m, 0x0024, p32(2130706431))  # a host candidate's priority
    stun_attribute(m, 0x8029, tie_breaker)  # ICE-CONTROLLED: the page controls
    stun_finish(m, page_pwd.encode())
    return bytes(m), tx


# --- WebRTC: DTLS 1.2 server ------------------------------------------------------------


def prf(secret, label, seed, n):
    """The TLS 1.2 PRF with SHA-256."""
    label_seed = label.encode() + seed
    a = hmac.new(secret, label_seed, hashlib.sha256).digest()
    out = b""
    while len(out) < n:
        out += hmac.new(secret, a + label_seed, hashlib.sha256).digest()
        a = hmac.new(secret, a, hashlib.sha256).digest()
    return out[:n]


VERSION = b"\xfe\xfd"


class Dtls:
    """Just what a browser's WebRTC client needs: ECDHE-ECDSA-AES128-GCM-SHA256
    on P-256, the extended master secret when offered. It asks for the page's
    certificate and checks its CertificateVerify when it is ECDSA P-256; the
    certificate must be the one the page's answer named, when there is one.
    Events: ("send", bytes), ("connected",), ("data", bytes), ("closed", why)."""

    def __init__(self, ident):
        self.id = ident
        self.stage = "hello"
        self.client_random = bytes(32)
        self.server_random = secrets.token_bytes(32)
        self.transcript = bytearray()
        self.secret = None
        self.ems = False
        self.master = b""
        self.client_key = self.server_key = None
        self.client_iv = self.server_iv = b""
        self.seq = [0, 0]
        self.client_seq = self.server_seq = 0
        self.partial = None
        self.flight = b""
        self.client_cert = None
        self.client_cert_verified = False
        self.required_fingerprint = lambda: None

    def handle(self, d):
        events = []
        repeat = [False]
        pos = 0
        while pos + 13 <= len(d) and self.stage != "closed":
            kind, epoch, seq8, n = d[pos], u16(d, pos + 3), d[pos + 3:pos + 11], u16(d, pos + 11)
            if pos + 13 + n > len(d):
                break
            body = d[pos + 13:pos + 13 + n]
            pos += 13 + n
            if epoch == 0:
                plain = body
            elif epoch == 1:
                plain = self.open(kind, seq8, body)
                if plain is None:
                    continue  # damaged, or not ours: dropped
            else:
                continue
            if kind == 22:
                self.on_handshake(plain, events, repeat)
            elif kind == 21:
                if len(plain) >= 2 and (plain[0] == 2 or plain[1] == 0):
                    self.stage = "closed"
                    events.append(("closed", "the browser ended DTLS (alert %d)" % plain[1]))
            elif kind == 23 and epoch == 1 and self.stage == "connected":
                events.append(("data", plain))
        if repeat[0] and self.flight and self.stage != "closed":
            events.append(("send", self.flight))
        return events

    def fail(self, events, alert, why):
        body = bytes((2, alert))
        events.append(("send", self.seal(21, body) if self.server_key else self.plain_record(21, body)))
        self.stage = "closed"
        events.append(("closed", why))

    def on_handshake(self, r, events, repeat):
        pos = 0
        while pos + 12 <= len(r) and self.stage != "closed":
            kind, total, seq, offset, n = r[pos], u24(r, pos + 1), u16(r, pos + 4), u24(r, pos + 6), u24(r, pos + 9)
            if pos + 12 + n > len(r):
                return
            fragment = r[pos + 12:pos + 12 + n]
            pos += 12 + n
            if seq < self.client_seq:
                if kind in (1, 20):  # the client didn't hear our answer to its last flight
                    repeat[0] = True
                continue
            if seq > self.client_seq or offset + n > total or total > 16 * 1024:
                continue
            complete = None
            if offset == 0 and n == total:
                complete = fragment
            else:
                if self.partial is None:
                    self.partial = [kind, seq, bytearray(total), [False] * total]
                p = self.partial
                if p[0] != kind or p[1] != seq or len(p[2]) != total:
                    continue
                p[2][offset:offset + n] = fragment
                for i in range(offset, offset + n):
                    p[3][i] = True
                if all(p[3]):
                    complete = bytes(p[2])
                    self.partial = None
            if complete is not None:
                self.client_seq += 1
                self.on_message(kind, seq, complete, events)

    @staticmethod
    def message(kind, seq, body):
        return bytes((kind,)) + p24(len(body)) + p16(seq) + b"\0\0\0" + p24(len(body)) + body

    def on_message(self, kind, seq, body, events):
        msg = self.message(kind, seq, body)
        if self.stage == "hello" and kind == 1:
            hello = self.parse_client_hello(body)
            if hello is None:
                return self.fail(events, 40, "the browser offered no cipher suite this relay has")
            self.transcript += msg
            self.server_flight(*hello)
            events.append(("send", self.flight))
            self.stage = "keyExchange"
        elif self.stage == "keyExchange" and kind == 11:  # the page's certificate, which we asked for
            self.transcript += msg
            ok, cert = self.parse_certificate_list(body)
            if not ok:
                return self.fail(events, 50, "a malformed Certificate")
            self.client_cert = cert
        elif self.stage == "keyExchange" and kind == 16:
            self.transcript += msg
            if not self.derive_keys(body):
                return self.fail(events, 47, "bad ClientKeyExchange")
            self.stage = "finished" if self.client_cert is None else "certificateVerify"
        elif self.stage == "certificateVerify" and kind == 15:  # signed over everything up to here
            self.client_cert_verified = self.verify_client_signature(body)
            self.transcript += msg
            self.stage = "finished"
        elif self.stage == "finished" and kind == 20:
            expected = prf(self.master, "client finished", hashlib.sha256(self.transcript).digest(), 12)
            if body != expected:
                return self.fail(events, 51, "the browser's Finished didn't match")
            required = self.required_fingerprint()
            if required is not None:
                if (self.client_cert is None or hashlib.sha256(self.client_cert).digest() != required
                        or not self.client_cert_verified):
                    return self.fail(events, 42, "its DTLS certificate isn't the one its answer named")
            self.transcript += msg
            verify = prf(self.master, "server finished", hashlib.sha256(self.transcript).digest(), 12)
            finished = self.message(20, self.server_seq, verify)
            self.server_seq += 1
            self.flight = self.plain_record(20, b"\x01") + self.seal(22, finished)
            events.append(("send", self.flight))
            self.stage = "connected"
            events.append(("connected",))
        else:
            self.fail(events, 10, "unexpected DTLS handshake message")

    @staticmethod
    def parse_client_hello(b):
        if len(b) < 35:
            return None
        rnd = b[2:34]
        pos = 34
        for _ in range(2):  # session id, cookie
            if pos >= len(b):
                return None
            pos += 1 + b[pos]
        if pos + 2 > len(b):
            return None
        n = u16(b, pos)
        if pos + 2 + n > len(b):
            return None
        suites = b[pos + 2:pos + 2 + n]
        if not any(suites[i] == 0xC0 and suites[i + 1] == 0x2B for i in range(0, len(suites) - 1, 2)):
            return None
        pos += 2 + n
        if pos >= len(b):
            return None
        pos += 1 + b[pos]  # compression
        if pos > len(b):
            return None
        ems, srtp = False, None
        if pos + 2 <= len(b):
            end = min(len(b), pos + 2 + u16(b, pos))
            pos += 2
            while pos + 4 <= end:
                typ, n = u16(b, pos), u16(b, pos + 2)
                if pos + 4 + n > end:
                    break
                if typ == 0x0017:
                    ems = True
                if typ == 0x000E and n >= 4:
                    srtp = b[pos + 6:pos + 8]  # answering keeps every browser happy
                pos += 4 + n
        return rnd, ems, srtp

    def server_flight(self, rnd, ems, srtp):
        self.client_random = rnd
        self.ems = ems
        ext = b""

        def add(typ, data):
            return p16(typ) + p16(len(data)) + data

        ext += add(0xFF01, b"\0")  # renegotiation_info
        if ems:
            ext += add(0x0017, b"")
        ext += add(0x000B, b"\x01\x00")  # uncompressed points
        if srtp is not None:
            ext += add(0x000E, b"\x00\x02" + srtp + b"\x00")
        hello = VERSION + self.server_random + b"\x00\xc0\x2b\x00" + p16(len(ext)) + ext
        # CertificateRequest: RSA or ECDSA certificates; ECDSA P-256 SHA-256,
        # RSA-PSS and RSA PKCS #1 SHA-256 signatures; any issuer.
        certificate_request = bytes((2, 1, 64, 0, 6, 4, 3, 8, 4, 4, 1, 0, 0))
        certificate = p24(len(self.id.cert) + 3) + p24(len(self.id.cert)) + self.id.cert
        self.secret = ec.generate_private_key(ec.SECP256R1())
        point = point_of(self.secret.public_key())
        params = bytes((3, 0, 23, len(point))) + point
        signature = self.id.key.sign(self.client_random + self.server_random + params, ec.ECDSA(hashes.SHA256()))
        key_exchange = params + b"\x04\x03" + p16(len(signature)) + signature
        self.flight = b""
        for kind, body in ((2, hello), (11, certificate), (12, key_exchange), (13, certificate_request), (14, b"")):
            m = self.message(kind, self.server_seq, body)
            self.server_seq += 1
            self.transcript += m
            self.flight += self.plain_record(22, m)

    @staticmethod
    def parse_certificate_list(b):
        """(ok, the page's own certificate or None)."""
        if len(b) < 3 or 3 + u24(b, 0) > len(b):
            return False, None
        if u24(b, 0) == 0:
            return True, None
        if len(b) < 6 or 6 + u24(b, 3) > len(b) or u24(b, 3) == 0:
            return False, None
        return True, b[6:6 + u24(b, 3)]

    def verify_client_signature(self, b):
        """CertificateVerify: ECDSA P-256 with SHA-256 over the handshake so
        far, by the key in the page's certificate. Other kinds aren't checked."""
        if len(b) < 4 or b[0] != 4 or b[1] != 3 or 4 + u16(b, 2) > len(b) or self.client_cert is None:
            return False
        key = p256_key(self.client_cert)
        if key is None:
            return False
        try:
            key.verify(b[4:4 + u16(b, 2)], bytes(self.transcript), ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False

    def derive_keys(self, body):
        if not body or len(body) < 1 + body[0] or self.secret is None:
            return False
        try:
            theirs = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), body[1:1 + body[0]])
            premaster = self.secret.exchange(ec.ECDH(), theirs)
        except ValueError:
            return False
        if self.ems:
            self.master = prf(premaster, "extended master secret", hashlib.sha256(self.transcript).digest(), 48)
        else:
            self.master = prf(premaster, "master secret", self.client_random + self.server_random, 48)
        block = prf(self.master, "key expansion", self.server_random + self.client_random, 40)
        self.client_key, self.server_key = AESGCM(block[0:16]), AESGCM(block[16:32])
        self.client_iv, self.server_iv = block[32:36], block[36:40]
        return True

    def next_seq8(self, epoch):
        n = self.seq[epoch]
        self.seq[epoch] += 1
        return p16(epoch) + n.to_bytes(6, "big")

    def plain_record(self, kind, body):
        return bytes((kind,)) + VERSION + self.next_seq8(0) + p16(len(body)) + body

    def seal(self, kind, plain):
        """Epoch 1: AES-128-GCM, the record's epoch and sequence number as the explicit nonce."""
        seq8 = self.next_seq8(1)
        aad = seq8 + bytes((kind,)) + VERSION + p16(len(plain))
        payload = seq8 + self.server_key.encrypt(self.server_iv + seq8, plain, aad)
        return bytes((kind,)) + VERSION + seq8 + p16(len(payload)) + payload

    def open(self, kind, seq8, body):
        if self.client_key is None or len(body) < 24:
            return None
        aad = seq8 + bytes((kind,)) + VERSION + p16(len(body) - 24)
        try:
            return self.client_key.decrypt(self.client_iv + body[:8], body[8:], aad)
        except InvalidTag:
            return None

    def send(self, data):
        return self.seal(23, data) if self.stage == "connected" else None

    def close_notify(self):
        was = self.stage
        self.stage = "closed"
        return self.seal(21, b"\x01\x00") if was == "connected" else None


# --- WebRTC: SCTP, one reliable ordered channel -------------------------------------------


class Outgoing:
    __slots__ = ("tsn", "chunk", "sent", "tries", "acked")

    def __init__(self, tsn, chunk, sent):
        self.tsn, self.chunk, self.sent, self.tries, self.acked = tsn, chunk, sent, 1, False


class Sctp:
    """The server side of an association with the one pre-negotiated channel
    (id 0): no DCEP, every message delivered in TSN order. Each message is one
    Wisp packet. Events: ("send", packet), ("open",), ("message", bytes),
    ("closed", why).

    The checksum of what arrives isn't checked: it travels inside DTLS, whose
    AES-GCM already rejects anything damaged (and CRC32c is slow in Python)."""

    MAX_PAYLOAD, MAX_PACKET, OUR_WINDOW, RTO = 1100, 1200, 1 << 20, 1.0
    MAX_IN_FLIGHT, MAX_MESSAGE = 512 * 1024, 262144

    def __init__(self):
        self.state = "listen"
        self.ports = b"\x13\x88\x13\x88"
        self.my_tag = self.peer_tag = 0
        self.cookie = self.init_ack = b""
        self.next_tsn = self.ssn = 0
        self.peer_cum = 0
        self.early = {}
        self.message_buffer = bytearray()
        self.oversized = False
        self.peer_window = 0
        self.unacked = []  # in TSN order
        self.queued = []
        self.queued_head = 0
        self.queued_bytes = self.in_flight_bytes = 0

    @property
    def buffered_bytes(self):
        return self.queued_bytes + self.in_flight_bytes

    @staticmethod
    def chunk(typ, flags, value):
        return pad4(bytes((typ, flags)) + p16(4 + len(value)) + value)

    def packet(self, chunks):
        p = bytearray(self.ports + p32(self.peer_tag) + b"\0\0\0\0" + chunks)
        p[8:12] = struct.pack("<I", crc32c(p))  # least significant byte first (RFC 9260 appendix A)
        return bytes(p)

    def handle(self, p):
        events = []
        if len(p) < 16 or self.state == "closed":
            return events
        tag = u32(p, 4)
        replies = b""
        got_data = False
        opened = False
        pos = 12
        while pos + 4 <= len(p):
            typ, flags, n = p[pos], p[pos + 1], u16(p, pos + 2)
            if n < 4 or pos + n > len(p):
                break
            value = p[pos + 4:pos + n]
            pos += (n + 3) // 4 * 4
            if typ == 1:  # INIT comes alone
                if tag == 0:
                    self.on_init(p, value, events)
                return events
            if tag != self.my_tag or self.my_tag == 0:
                return events
            if typ == 10 and value == self.cookie:  # COOKIE ECHO
                replies += self.chunk(11, 0, b"")
                if self.state == "listen":
                    self.state = "established"
                    opened = True
            elif typ == 0 and self.state == "established" and len(value) > 12:  # DATA
                got_data = True
                self.on_data(flags, u32(value, 0), u32(value, 8), value[12:], events)
            elif typ == 3 and len(value) >= 12:  # SACK
                self.on_sack(value)
            elif typ == 4:  # HEARTBEAT
                replies += self.chunk(5, 0, value)
            elif typ == 192 and len(value) >= 4:  # FORWARD TSN
                cum = u32(value, 0)
                if after(cum, self.peer_cum):
                    self.peer_cum = cum
                    self.early = {k: v for k, v in self.early.items() if after(k, cum)}
                    self.message_buffer = bytearray()
                    self.deliver(events)
                got_data = True
            elif typ == 6:  # ABORT
                self.state = "closed"
                events.append(("closed", "the browser aborted the association"))
                return events
            elif typ == 7:  # SHUTDOWN
                events.append(("send", self.packet(self.chunk(8, 0, b""))))
                self.state = "closed"
                events.append(("closed", "the page closed the connection"))
                return events
            elif typ in (14, 130):  # SHUTDOWN COMPLETE; RE-CONFIG (a stream reset: the channel closed)
                self.state = "closed"
                events.append(("closed", "the page closed the channel"))
                return events
        if got_data:
            replies += self.sack()
        if replies:
            events.append(("send", self.packet(replies)))
        # Open only after the COOKIE ACK is on its way: what the page is sent
        # on open (the Wisp INFO) would otherwise reach it first, be dropped,
        # and arrive only when retransmitted a second later.
        if opened:
            events.append(("open",))
        events += self.flush()
        return events

    def on_init(self, p, v, events):
        if len(v) < 16:
            return
        initiate_tag = u32(v, 0)
        if initiate_tag == 0:
            return
        if self.state == "listen" and initiate_tag == self.peer_tag and self.init_ack:
            events.append(("send", self.init_ack))  # the browser didn't hear us: same answer
            return
        if self.state != "listen":
            return
        self.ports = p[2:4] + p[0:2]
        self.peer_tag = initiate_tag
        self.peer_window = u32(v, 4)
        self.peer_cum = (u32(v, 12) - 1) & 0xFFFFFFFF
        while self.my_tag == 0:
            self.my_tag = random_u32()
        self.next_tsn = random_u32()
        self.cookie = secrets.token_bytes(16)
        value = (p32(self.my_tag) + p32(self.OUR_WINDOW) + p16(0xFFFF) + p16(0xFFFF) + p32(self.next_tsn)
                 + p16(7) + p16(4 + len(self.cookie)) + self.cookie)
        self.init_ack = self.packet(self.chunk(2, 0, value))
        events.append(("send", self.init_ack))

    def on_sack(self, v):
        cum = u32(v, 0)
        self.peer_window = u32(v, 4)
        done = 0
        while done < len(self.unacked) and not after(self.unacked[done].tsn, cum):
            if not self.unacked[done].acked:
                self.in_flight_bytes -= len(self.unacked[done].chunk)
            done += 1
        del self.unacked[:done]
        if not self.unacked:
            return
        first = self.unacked[0].tsn
        for g in range(u16(v, 8)):  # gap ack blocks: received, not to be sent again
            if 12 + g * 4 + 4 > len(v):
                break
            start = (cum + u16(v, 12 + g * 4)) & 0xFFFFFFFF
            end = (cum + u16(v, 14 + g * 4)) & 0xFFFFFFFF
            tsn = start
            while not after(tsn, end):
                i = (tsn - first) & 0xFFFFFFFF
                if i < len(self.unacked) and not self.unacked[i].acked:
                    self.unacked[i].acked = True
                    self.in_flight_bytes -= len(self.unacked[i].chunk)
                tsn = (tsn + 1) & 0xFFFFFFFF

    def on_data(self, flags, tsn, ppid, data, events):
        if not after(tsn, self.peer_cum) or len(self.early) >= 4096:
            return
        self.early[tsn] = (flags, ppid, data)
        self.deliver(events)

    def deliver(self, events):
        while True:
            d = self.early.pop((self.peer_cum + 1) & 0xFFFFFFFF, None)
            if d is None:
                return
            self.peer_cum = (self.peer_cum + 1) & 0xFFFFFFFF
            flags, ppid, data = d
            if flags & 2:  # B
                self.message_buffer = bytearray()
                self.oversized = False
            if ppid not in (56, 57) and not self.oversized:  # 56/57: an empty message
                self.message_buffer += data
            if len(self.message_buffer) > self.MAX_MESSAGE + 1024:  # too big for a Wisp packet: dropped
                self.oversized = True
                self.message_buffer = bytearray()
            if flags & 1:  # E
                if not self.oversized and self.message_buffer:
                    events.append(("message", bytes(self.message_buffer)))
                self.message_buffer = bytearray()
                self.oversized = False

    def sack(self):
        gaps = []
        for off in sorted((k - self.peer_cum) & 0xFFFFFFFF for k in self.early):
            if off > 0xFFFF:
                continue
            if gaps and gaps[-1][1] + 1 == off:
                gaps[-1][1] = off
            else:
                gaps.append([off, off])
        v = p32(self.peer_cum) + p32(self.OUR_WINDOW) + p16(len(gaps)) + p16(0)
        for start, end in gaps:
            v += p16(start) + p16(end)
        return self.chunk(3, 0, v)

    def send(self, data):
        """Queues one message (binary, PPID 53) in as many chunks as it takes."""
        if self.state != "established" or not data:
            return []
        i = 0
        while i < len(data):
            end = min(i + self.MAX_PAYLOAD, len(data))
            flags = (2 if i == 0 else 0) | (1 if end == len(data) else 0)
            c = self.chunk(0, flags, p32(self.next_tsn) + p16(0) + p16(self.ssn) + p32(53) + data[i:end])
            self.queued.append((self.next_tsn, c))
            self.queued_bytes += len(c)
            self.next_tsn = (self.next_tsn + 1) & 0xFFFFFFFF
            i = end
        self.ssn = (self.ssn + 1) & 0xFFFF
        return self.flush()

    def flush(self):
        """Sends what the page's window lets in, small chunks bundled."""
        events = []
        bundle = b""
        now = time.monotonic()
        while self.queued_head < len(self.queued):
            tsn, c = self.queued[self.queued_head]
            window = min(self.peer_window, self.MAX_IN_FLIGHT)
            if self.in_flight_bytes > 0 and self.in_flight_bytes + len(c) > window:
                break
            if bundle and len(bundle) + len(c) > self.MAX_PACKET - 12:
                events.append(("send", self.packet(bundle)))
                bundle = b""
            bundle += c
            self.unacked.append(Outgoing(tsn, c, now))
            self.in_flight_bytes += len(c)
            self.queued_bytes -= len(c)
            self.queued_head += 1
        if bundle:
            events.append(("send", self.packet(bundle)))
        if self.queued_head > 256 and self.queued_head * 2 > len(self.queued):
            del self.queued[:self.queued_head]
            self.queued_head = 0
        return events

    def tick(self):
        """Resends what the browser hasn't acknowledged in time."""
        if self.state != "established":
            return []
        events = []
        now = time.monotonic()
        for o in self.unacked:
            if not o.acked and now - o.sent >= self.RTO * (1 << min(o.tries - 1, 3)):
                o.sent = now
                o.tries += 1
                if o.tries > 10:
                    self.state = "closed"
                    return [("closed", "the page stopped acknowledging")]
                events.append(("send", self.packet(o.chunk)))
        return events

    def abort(self):
        was = self.state
        self.state = "closed"
        return self.packet(self.chunk(6, 0, b"")) if was == "established" else None


# --- WebRTC: the listener -------------------------------------------------------------------


class RtcSocket(asyncio.DatagramProtocol):
    """One UDP socket of the WebRTC entry: on one of this device's
    addresses, or the catch-all on 0.0.0.0 (for addresses that come later,
    such as the tunnel's)."""

    def __init__(self, server, ip):
        self.server, self.ip, self.transport = server, ip, None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        try:
            self.server.datagram(self, data, addr)
        except Exception as e:  # one bad packet mustn't stop the relay
            log("WebRTC: %r" % e)

    def error_received(self, exc):
        vlog("WebRTC socket on %s: %s" % (self.ip or "0.0.0.0", exc))

    def send(self, data, addr):
        if self.transport is not None:
            self.transport.sendto(data, addr)


class RtcPeer:
    """One page: its ICE ufrag, DTLS and SCTP, and the Wisp session on top."""

    def __init__(self, ufrag, number, sock, addr, ident, server):
        self.ufrag, self.number = ufrag, number
        self.sock, self.addr = sock, addr  # the path we answer on
        self.paths = set()
        self.dtls = Dtls(ident)
        self.sctp = Sctp()
        self.session = None
        self.server = server
        self.born = self.seen = time.monotonic()
        self.writable = []
        self.remote = addr[0]

    @property
    def local_ip(self):
        """The local address the page reached us at (INTERFACES' "arrived")."""
        return self.sock.ip

    @property
    def remote_ip(self):
        ip = IP.parse(self.addr[0])
        return ip.unzoned if ip else None

    def send_raw(self, data):
        self.sock.send(data, self.addr)

    def send_message(self, m):
        self.server.on_sctp(self.ufrag, self.sctp.send(m))

    def when_writable(self, f):
        """Runs f once the channel holds less than a megabyte waiting to reach the page."""
        if self.sctp.buffered_bytes < 1 << 20:
            f()
        else:
            self.writable.append(f)

    def check_writable(self):
        if not self.writable or self.sctp.buffered_bytes >= 256 * 1024:
            return
        ready, self.writable = self.writable, []
        for f in ready:
            f()

    def close(self, why):
        self.server.drop(self.ufrag, why)


class RtcServer:
    def __init__(self, state, port):
        self.state, self.port = state, port
        self.socks = {}  # local IPv4 text (or "" for 0.0.0.0) → RtcSocket
        self.peers = {}
        self.paths = {}  # (page ip, port) → the page's ufrag
        self.ended = {}
        self.ignored = set()
        self.page_number = 0
        self.answers = {}  # the page's ufrag → (certificate SHA-256, when)
        self.knocks = {}  # transaction ID → (where to, when)
        self.answered_knocks = set()
        self.tie_breaker = secrets.token_bytes(8)

    async def bind(self, host):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # A specific address beside the catch-all on 0.0.0.0, same port.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, self.port))
        except OSError:
            s.close()
            raise
        s.setblocking(False)
        proto = RtcSocket(self, IP.parse(host) if host else None)
        await loop.create_datagram_endpoint(lambda: proto, sock=s)
        self.socks[host] = proto

    async def start(self):
        await self.bind("")
        await self.rescan()
        loop.call_later(0.2, self.tick)

    async def rescan(self):
        """A socket on each of this device's IPv4 addresses (so the page is
        answered from the address it used); gone ones closed."""
        want = {"127.0.0.1"}
        for i in list_interfaces():
            for a, _ in i.addrs:
                if a.v4 and not a.is_unspecified:
                    want.add(str(a))
        for host in sorted(want - set(self.socks)):
            try:
                await self.bind(host)
            except OSError as e:
                vlog("WebRTC: can't listen on %s:%d: %s" % (host, self.port, e.strerror))
        for host in [h for h in self.socks if h and h not in want]:
            self.socks.pop(host).transport.close()

    def datagram(self, sock, d, addr):
        ip = ip_from_addr(addr)
        if ip is None:
            return
        key = (str(ip), addr[1])
        if is_stun(d):
            typ = u16(d, 0)
            if typ in (0x0101, 0x0111):  # the page answering a knock
                knock = self.knocks.get(d[8:20])
                if knock and knock[0] not in self.answered_knocks:
                    self.answered_knocks.add(knock[0])
                    log("The page answered the knock at %s%s." % (knock[0], " (with an error)" if typ == 0x0111 else ""))
                return
            if not serves(ip):
                if str(ip) not in self.ignored:
                    self.ignored.add(str(ip))
                    log("Ignored WebRTC checks from %s: this relay serves %s (--in)." % (ip, serves_text()))
                return
            check = stun_answer(d, self.state.ufrag, self.state.pwd, ip, addr[1])
            if check is None:
                if "bad " + str(ip) not in self.ignored:
                    self.ignored.add("bad " + str(ip))
                    log("Ignored a WebRTC check from %s with other credentials (an old link?)." % ip)
                return
            u, nominated, response = check
            if u in self.ended and time.monotonic() - self.ended[u] < 120:
                return  # that page's session is over
            peer = self.peers.get(u)
            if peer is None:
                if len(self.peers) >= MAX_PAGES:
                    idle = [p for p in self.peers.values() if p.session is None]
                    if not idle:
                        return
                    self.drop(min(idle, key=lambda p: p.seen).ufrag, "too many pages")
                self.page_number += 1
                peer = RtcPeer(u, self.page_number, sock, addr, self.state.id, self)
                peer.dtls.required_fingerprint = lambda u=u: self.answer_fingerprint(u)
                self.peers[u] = peer
                vlog("Page %d checks in from %s." % (peer.number, peer.remote))
            sock.send(response, addr)
            peer.seen = time.monotonic()
            if nominated or peer.session is None:
                peer.sock, peer.addr = sock, addr
            peer.paths.add(key)
            self.paths[key] = u
            return
        # DTLS only from addresses whose checks were answered.
        if not 20 <= d[0] <= 63:
            return
        u = self.paths.get(key)
        peer = self.peers.get(u) if u else None
        if peer is None:
            return
        peer.seen = time.monotonic()
        peer.sock, peer.addr = sock, addr
        for e in peer.dtls.handle(d):
            if e[0] == "send":
                sock.send(e[1], addr)
            elif e[0] == "connected":
                cert = "none" if peer.dtls.client_cert is None else (
                    "its signature checked" if peer.dtls.client_cert_verified else "not checked")
                vlog("Page %d: DTLS up (the page's certificate: %s)." % (peer.number, cert))
            elif e[0] == "data":
                if not self.on_sctp(u, peer.sctp.handle(e[1])):
                    return
            elif e[0] == "closed":
                if peer.session is None:
                    log("Refused page %d (%s): %s." % (peer.number, peer.remote, e[1]))
                return self.drop(u, e[1])
        peer.check_writable()

    def on_sctp(self, u, events):
        """False when the peer is gone."""
        for e in events:
            peer = self.peers.get(u)
            if peer is None:
                return False
            if e[0] == "send":
                r = peer.dtls.send(e[1])
                if r is not None:
                    peer.send_raw(r)
            elif e[0] == "open":
                if peer.session is None:
                    peer.session = WispSession(peer)
                    log("Page %d connected from %s." % (peer.number, peer.remote))
                    peer.session.start()
            elif e[0] == "message":
                if peer.session is not None:
                    peer.session.receive(e[1])
            elif e[0] == "closed":
                self.drop(u, e[1])
                return False
        return True

    def tick(self):
        now = time.monotonic()
        for u, peer in list(self.peers.items()):
            if now - peer.seen > 60:
                self.drop(u, "no word from the page for a minute")
            elif peer.session is None and now - peer.born > 30:
                self.drop(u, "no channel 30 s after the first check")
            else:
                self.on_sctp(u, peer.sctp.tick())
                p = self.peers.get(u)
                if p is not None:
                    p.check_writable()
        self.ended = {k: v for k, v in self.ended.items() if now - v < 120}
        self.answers = {k: v for k, v in self.answers.items() if now - v[1] < 120}
        self.knocks = {k: v for k, v in self.knocks.items() if now - v[1] < 120}
        loop.call_later(0.2, self.tick)

    def drop(self, u, why):
        """Ends a page's session: SCTP ABORT and DTLS close_notify, so its
        browser sees the connection fail, and its checks unanswered for 2 minutes."""
        peer = self.peers.pop(u, None)
        if peer is None:
            return
        self.ended[u] = time.monotonic()
        a = peer.sctp.abort()
        if a is not None:
            r = peer.dtls.send(a)
            if r is not None:
                peer.send_raw(r)
        r = peer.dtls.close_notify()
        if r is not None:
            peer.send_raw(r)
        if peer.session is not None:
            peer.session.end(why)
        else:
            vlog("Page %d went away before opening the channel (%s)." % (peer.number, why))
        peer.session = None
        peer.writable = []
        for k in peer.paths:
            if self.paths.get(k) == u:
                del self.paths[k]

    # The page's answer: when this device lets nothing in (a firewall), the
    # page's checks never arrive. Knocking (checks sent to the page) opens
    # the firewall for the page's addresses; the page's own checks then get
    # through and are answered as usual.

    def answer_fingerprint(self, u):
        a = self.answers.get(u)
        return a[0] if a and time.monotonic() - a[1] < 120 else None

    def knock(self, answer, targets):
        """Sends each of the page's candidates five checks, 400 ms apart, from
        each address of the link of its family, on the WebRTC port."""
        self.answers[answer["ufrag"]] = (answer["fingerprint"], time.monotonic())
        locals_ = [IP.parse(a) for a in (shown_addresses or link_addresses())]
        flows = 0
        for ip, port in targets:
            to = "%s:%d" % (ip.host_text, port)
            froms = [a for a in locals_ if a is not None and a.v4 == ip.v4 and str(a) in self.socks]
            if not froms:
                log("Can't knock at %s: the link has no %s address of this device." % (to, "IPv4" if ip.v4 else "IPv6"))
                continue
            for local in froms:
                sock = self.socks[str(local)]
                for i in range(5):
                    loop.call_later(0.4 * i, self.knock_once, sock, answer, ip, port, to)
                flows += 1
        if flows:
            log("Knocking at the page (%d path%s, five checks each): its own checks should get through now."
                % (flows, "" if flows == 1 else "s"))

    def knock_once(self, sock, answer, ip, port, to):
        message, tx = stun_knock(answer["ufrag"], answer["pwd"], self.state.ufrag, self.tie_breaker)
        self.knocks[tx] = (to, time.monotonic())
        sock.send(message, (ip.plain, port))

    def shutdown(self):
        for u in list(self.peers):
            self.drop(u, "the relay stopped")


rtc = None
shown_addresses = None

# --- Bonjour (dns_sd, where the system has it) ---------------------------------------------
#
# Apple's dns_sd API through ctypes, as the Swift relay uses it: announcing
# a page's services, browsing for PEERS, and resolving .local names. Each
# request's socket is read on the relay's loop. Without it (no ctypes, or
# not Darwin), announcements go to the group as they are, PEERS lists
# nothing, and .local names go to getaddrinfo.

K_ADD, K_NO_AUTO_RENAME = 0x2, 0x8
K_IPV4, K_IPV6 = 0x1, 0x2
_CB = ctypes.CFUNCTYPE
_GetAddrInfoReply = _CB(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32, ctypes.c_char_p,
                        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p)
_RegisterReply = _CB(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32, ctypes.c_char_p, ctypes.c_char_p,
                     ctypes.c_char_p, ctypes.c_void_p)
_BrowseReply = _CB(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32, ctypes.c_char_p,
                   ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p)
_ResolveReply = _CB(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32, ctypes.c_char_p,
                    ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint16, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_void_p)


def bonjour_error(err):
    return {-65548: "another host on the LAN has that name (error %d)",
            -65570: "not allowed: Local Network access, or a service type the app doesn't declare (error %d)",
            -65540: "a name or type Bonjour won't take (error %d)"}.get(err, "error %d") % err


class Request:
    """One dns_sd request: its reply goes to on_reply, on the relay's loop."""

    def __init__(self, sd, on_reply):
        self.sd, self.on_reply = sd, on_reply
        self.ref = ctypes.c_void_p()
        self.fd = None
        self.token = None

    def close(self):
        if self.fd is not None:
            loop.remove_reader(self.fd)
            self.fd = None
        if self.ref:
            self.sd.lib.DNSServiceRefDeallocate(self.ref)
            self.ref = ctypes.c_void_p()
        self.sd.live.pop(self.token, None)

    @property
    def open(self):
        return bool(self.ref)


class DnsSd:
    def __init__(self):
        self.ok = False
        self.live = {}
        self.next_token = 1
        if sys.platform.startswith("linux") or sys.platform.startswith("win"):
            return
        try:
            lib = ctypes.CDLL(None)
            P = ctypes.POINTER(ctypes.c_void_p)
            lib.DNSServiceGetAddrInfo.argtypes = [P, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p,
                                                  _GetAddrInfoReply, ctypes.c_void_p]
            lib.DNSServiceRegister.argtypes = [P, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p,
                                               ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint16,
                                               ctypes.c_char_p, _RegisterReply, ctypes.c_void_p]
            lib.DNSServiceBrowse.argtypes = [P, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p,
                                             _BrowseReply, ctypes.c_void_p]
            lib.DNSServiceResolve.argtypes = [P, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p,
                                              ctypes.c_char_p, _ResolveReply, ctypes.c_void_p]
            lib.DNSServiceUpdateRecord.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint16,
                                                   ctypes.c_char_p, ctypes.c_uint32]
            for name in ("DNSServiceGetAddrInfo", "DNSServiceRegister", "DNSServiceBrowse", "DNSServiceResolve",
                         "DNSServiceUpdateRecord", "DNSServiceProcessResult"):
                getattr(lib, name).restype = ctypes.c_int32
            lib.DNSServiceRefSockFD.argtypes = [ctypes.c_void_p]
            lib.DNSServiceRefSockFD.restype = ctypes.c_int
            lib.DNSServiceProcessResult.argtypes = [ctypes.c_void_p]
            lib.DNSServiceRefDeallocate.argtypes = [ctypes.c_void_p]
            lib.DNSServiceRefDeallocate.restype = None
        except (AttributeError, OSError):
            return
        self.lib = lib
        # Kept for as long as the library may call them.
        self.addr_cb = _GetAddrInfoReply(self._addr)
        self.register_cb = _RegisterReply(self._register)
        self.browse_cb = _BrowseReply(self._browse)
        self.resolve_cb = _ResolveReply(self._resolve)
        self.ok = True

    def _start(self, req, err):
        """Watches a new request's socket; returns its error, 0 when it's running."""
        if err != 0 or not req.ref:
            req.ref = ctypes.c_void_p()
            return err or -65537
        req.fd = self.lib.DNSServiceRefSockFD(req.ref)
        loop.add_reader(req.fd, self._process, req)
        return 0

    def _process(self, req):
        if req.ref and self.lib.DNSServiceProcessResult(req.ref) != 0:
            req.close()

    def _new(self, on_reply):
        req = Request(self, on_reply)
        req.token = self.next_token
        self.next_token += 1
        self.live[req.token] = req
        return req

    def _reply(self, ctx, *args):
        req = self.live.get(ctx or 0)
        if req is not None:
            try:
                req.on_reply(*args)
            except Exception as e:
                log("Bonjour: %r" % e)

    def _addr(self, ref, flags, if_index, err, host, address, ttl, ctx):
        ip = None
        a = _sockaddr(address) if err == 0 and address else None
        if a is not None:
            ip = IP(a[1])
            if not ip.v4 and ip.is_link_local:
                try:
                    ip = IP(ip.b[:2] + b"\0\0" + ip.b[4:], socket.if_indextoname(if_index))
                except OSError:
                    pass
        self._reply(ctx, flags, err, ip)

    def _register(self, ref, flags, err, name, regtype, domain, ctx):
        self._reply(ctx, err)

    def _browse(self, ref, flags, if_index, err, name, regtype, domain, ctx):
        self._reply(ctx, flags, if_index, err, name, regtype, domain)

    def _resolve(self, ref, flags, if_index, err, fullname, target, port, txt_len, txt, ctx):
        data = bytes(txt[:txt_len]) if txt and txt_len else b""
        self._reply(ctx, if_index, err, target, data)

    def get_addr_info(self, name, if_index, protocols, on_reply):
        req = self._new(on_reply)
        err = self.lib.DNSServiceGetAddrInfo(ctypes.byref(req.ref), 0, if_index, protocols, name.encode(), self.addr_cb, req.token)
        return req, self._start(req, err)

    def register(self, instance, regtype, port, txt, if_index, on_reply):
        req = self._new(on_reply)
        err = self.lib.DNSServiceRegister(ctypes.byref(req.ref), K_NO_AUTO_RENAME, if_index, instance.encode(), regtype.encode(),
                                          b"local.", None, socket.htons(port), len(txt), txt, self.register_cb, req.token)
        return req, self._start(req, err)

    def update_txt(self, req, txt):
        return self.lib.DNSServiceUpdateRecord(req.ref, None, 0, len(txt), txt, 0)

    def browse(self, regtype, on_reply):
        req = self._new(on_reply)
        err = self.lib.DNSServiceBrowse(ctypes.byref(req.ref), 0, 0, regtype.encode(), b"local.", self.browse_cb, req.token)
        return req, self._start(req, err)

    def resolve(self, if_index, name, regtype, domain, on_reply):
        req = self._new(on_reply)
        err = self.lib.DNSServiceResolve(ctypes.byref(req.ref), 0, if_index, name, regtype, domain, self.resolve_cb, req.token)
        return req, self._start(req, err)


dnssd = None


class PeerBrowser:
    """PEERS: the LAN's iPhones and other Apple devices. Browses for a second
    and a half, resolves each to IPv4 addresses, and reuses the answer for 10 s."""

    SERVICES = ("_remotepairing._tcp", "_remotepairing-manual-pairing._tcp", "_apple-mobdev2._tcp")

    def __init__(self):
        self.cached = None
        self.waiting = []
        self.running = False
        self.reqs = []
        self.found = []
        self.error = None

    def request(self, answer):
        if options.outbound == "pair":  # it connects nowhere: no host to pick
            return answer(encode({"source": "none", "peers": []}))
        if dnssd is None or not dnssd.ok:
            return answer(encode({"source": "none", "peers": []}))
        if self.cached and time.monotonic() - self.cached[0] < 10 and not self.waiting:
            return answer(self.cached[1])
        self.waiting.append(answer)
        if self.running:
            return
        self.running, self.found, self.error = True, [], None
        browsers = []
        for typ in self.SERVICES:
            req, err = dnssd.browse(typ, lambda flags, i, err, name, regtype, domain, typ=typ: self.browsed(flags, i, err, name, regtype, domain, typ))
            if err:
                self.error = "Bonjour browse: " + bonjour_error(err)
            else:
                browsers.append(req)
                self.reqs.append(req)
        loop.call_later(1.5, lambda: [r.close() for r in browsers])
        loop.call_later(2.5, self.finish)

    def browsed(self, flags, if_index, err, name, regtype, domain, typ):
        if not self.running:
            return
        if err:
            self.error = "Bonjour browse: " + bonjour_error(err)
            return
        if not flags & K_ADD or not name:
            return
        f = {"instance": name.decode(errors="replace"), "type": typ, "target": "", "txt": {}, "ips": []}
        self.found.append(f)
        req, e = dnssd.resolve(if_index, name, regtype, domain, lambda i, err, target, txt, f=f: self.resolved(f, i, err, target, txt))
        if not e:
            self.reqs.append(req)

    def resolved(self, f, if_index, err, target, txt):
        if not self.running or err or not target or f["target"]:
            return
        f["target"] = target.decode(errors="replace")
        f["txt"] = txt_values(txt)
        req, e = dnssd.get_addr_info(f["target"], if_index, K_IPV4, lambda flags, err, ip, f=f: self.addressed(f, err, ip))
        if not e:
            self.reqs.append(req)

    def addressed(self, f, err, ip):
        if self.running and not err and ip is not None and ip.v4 and ip not in f["ips"]:
            f["ips"].append(ip)

    def finish(self):
        for r in self.reqs:
            r.close()
        self.reqs = []
        self.running = False
        # IPv4, one entry per address, never this host's own, only what the
        # full relay's rules would let the page connect to; sorted by name.
        own = {ip.unzoned for i in list_interfaces() for ip, _ in i.addrs}
        peers, at = [], {}
        for f in self.found:
            name = f["txt"].get("name") or (f["target"].split(".")[0] if f["target"] else "") or f["instance"]
            os_name = os_for(f["type"], f["txt"].get("model", ""))
            for ip in f["ips"]:
                if not (ip.is_private or ip.is_cgnat) or ip in own:
                    continue
                if ip in at:
                    if not peers[at[ip]]["os"]:
                        peers[at[ip]]["os"] = os_name
                    continue
                at[ip] = len(peers)
                peers.append({"ip": str(ip), "name": name, "os": os_name, "online": True})
        peers.sort(key=lambda p: (p["name"].lower(), IP.parse(p["ip"]).b))
        data = encode({"source": "mdns", "peers": peers, "error": self.error if not peers else None})
        self.cached = (time.monotonic(), data)
        answers, self.waiting = self.waiting, []
        for a in answers:
            a(data)


def os_for(typ, model):
    """The OS of a device found under a service. Only a TXT model= tells an
    Apple TV or a Vision Pro from an iPhone."""
    if model.startswith("AppleTV"):
        return "tvOS"
    if model.startswith("RealityDevice"):
        return "visionOS"
    if model.startswith(("iPhone", "iPad", "iPod")):
        return "iOS"
    if "Mac" in model:
        return "macOS"
    return "" if typ.startswith("_remotepairing-manual-pairing") else "iOS"


peer_browser = PeerBrowser()

# --- The page's answer -----------------------------------------------------------------


def parse_answer(line):
    """siw-answer:1.<ufrag>.<pwd>.<fingerprint>.<host:port>,…: (answer, None) or (None, why)."""
    prefix = "siw-answer:1."
    if not line.startswith(prefix):
        return None, "a version of the answer this relay doesn't know"
    parts = line[len(prefix):].split(".", 3)
    if len(parts) != 4:
        return None, "it doesn't have the ufrag, password, fingerprint and candidates"

    def ice(s):
        return all(c.isascii() and (c.isalnum() or c in "+/") for c in s)

    if not (4 <= len(parts[0]) <= 256 and 22 <= len(parts[1]) <= 256 and ice(parts[0]) and ice(parts[1])):
        return None, "its ICE credentials aren't well-formed"
    fp = None
    if len(parts[2]) == 43 and all(c.isascii() and (c.isalnum() or c in "-_") for c in parts[2]):
        try:
            fp = base64.urlsafe_b64decode(parts[2] + "=")
        except ValueError:
            fp = None
    if fp is None or len(fp) != 32:
        return None, "its fingerprint isn't 43 characters of base64url"
    candidates = []
    for c in parts[3].split(",")[:16]:
        host, sep, port = c.rpartition(":")
        if not sep or not port.isdigit() or not 0 < int(port) < 65536:
            continue
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        elif ":" in host:
            continue
        if host:
            candidates.append((host, int(port)))
    if not candidates:
        return None, "it has no candidate (host:port)"
    return {"ufrag": parts[0], "pwd": parts[1], "fingerprint": fp, "candidates": candidates}, None


async def lookup_local(name):
    """A .local name's addresses, for up to 2 s: Bonjour's, else the system resolver's."""
    if dnssd is not None and dnssd.ok:
        found = []
        done = loop.create_future()

        def got(flags, err, ip):
            if err or not flags & K_ADD or ip is None or ip in found:
                return
            found.append(ip)
            if len(found) == 1:  # the other family, if any
                loop.call_later(0.3, lambda: done.done() or done.set_result(None))

        req, err = dnssd.get_addr_info(name, 0, K_IPV4 | K_IPV6, got)
        if not err:
            try:
                await asyncio.wait_for(asyncio.shield(done), 2)
            except asyncio.TimeoutError:
                pass
            req.close()
        return found
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(name, None, type=socket.SOCK_DGRAM), 2)
    except (OSError, asyncio.TimeoutError):
        return []
    out = []
    for info in infos:
        ip = ip_from_addr(info[4])
        if ip is not None and ip not in out:
            out.append(ip)
    return out


async def take_answer(raw, source):
    """A line that may be the page's answer: resolves its candidates, keeps
    the local ones, and knocks."""
    line = raw.strip()
    if not line or rtc is None:
        return
    if not line.startswith("siw-answer:"):
        log("Ignored a line from %s: the page's answer starts with siw-answer:." % source)
        return
    answer, why = parse_answer(line)
    if answer is None:
        log("Ignored the answer from %s: %s." % (source, why))
        return
    n = len(answer["candidates"])
    log("Took the page's answer from %s: %d candidate%s." % (source, n, "" if n == 1 else "s"))
    targets = []
    for host, port in answer["candidates"]:
        shown = "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)
        ip = IP.parse(host)
        if ip is not None:
            ips = [ip]
        elif host.lower().rstrip(".").endswith(".local"):
            ips = await lookup_local(host)
            if not ips:
                log("  %s: didn't resolve, left out." % shown)
        else:
            ips = []
            log("  %s: not an address or a .local name, left out." % shown)
        for ip in ips:
            resolved = shown if str(ip) == host else "%s (%s)" % (shown, ip)
            if not serves(ip):
                log("  %s: not an address this relay serves, left out." % resolved)
            elif (ip, port) not in targets:
                log("  " + resolved)
                targets.append((ip, port))
    if not targets:
        log("Nothing in the answer to knock at.")
    else:
        rtc.knock(answer, targets)


def read_answers():
    """The page's answer, pasted into this window: one line each. The end of
    the input stops this quietly."""
    def run():
        try:
            for line in sys.stdin:
                asyncio.run_coroutine_threadsafe(take_answer(line, "the terminal"), loop)
        except (OSError, ValueError, RuntimeError):
            pass
    threading.Thread(target=run, daemon=True).start()


# --- Wisp ------------------------------------------------------------------------------

T_CONNECT, T_DATA, T_CONTINUE, T_CLOSE, T_INFO = 0x01, 0x02, 0x03, 0x04, 0x05
T_BOUND, T_ACCEPT, T_SOCKOPT, T_INTERFACES, T_PEERS, T_STATUS = 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6
S_TCP, S_UDP, S_LISTENER, S_UDP_SOCKET = 0x01, 0x02, 0xF1, 0xF2
EXT_OPEN_CONFIRM, EXT_SOCKETS, EXT_RELAY_INFO = 0x05, 0xF0, 0xF1
SERVER_BIT = 0x80000000
R_VOLUNTARY, R_NETWORK, R_INCOMPATIBLE = 0x02, 0x03, 0x04
R_INVALID, R_UNREACHABLE, R_TIMEOUT, R_REFUSED, R_BLOCKED, R_THROTTLED = 0x41, 0x42, 0x43, 0x44, 0x48, 0x49


def wisp_packet(typ, sid, payload=b""):
    return bytes((typ,)) + struct.pack("<I", sid) + payload


def wisp_continue(sid, credit):
    return wisp_packet(T_CONTINUE, sid, struct.pack("<I", credit))


def wisp_close(sid, reason):
    return wisp_packet(T_CLOSE, sid, bytes((reason,)))


def reason_for(exc):
    if isinstance(exc, ConnectionRefusedError):
        return R_REFUSED
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return R_TIMEOUT
    if isinstance(exc, socket.gaierror):
        return R_UNREACHABLE
    if isinstance(exc, OSError) and exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EADDRNOTAVAIL,
                                                   errno.EHOSTDOWN, errno.ENETDOWN):
        return R_UNREACHABLE
    if isinstance(exc, OSError) and exc.errno == errno.ETIMEDOUT:
        return R_TIMEOUT
    return R_NETWORK


def error_text(exc):
    if isinstance(exc, OSError) and exc.strerror:
        return "%s (%s)" % (exc.strerror, errno.errorcode.get(exc.errno, exc.errno))
    return str(exc) or type(exc).__name__


def target_text(typ, host, port):
    kind = {S_TCP: "tcp", S_UDP: "udp", S_LISTENER: "listen tcp", S_UDP_SOCKET: "udp socket"}.get(typ, "type%d" % typ)
    return "%s %s:%d" % (kind, "[%s]" % host if ":" in host and not host.startswith("[") else host, port)


class WispSession:
    """One Wisp session: a page's data channel and the streams on it."""

    def __init__(self, peer):
        self.peer = peer
        self.number = peer.number
        self.name = "page %d" % peer.number
        self.handshaken = self.closing = self.ended = False
        self.sockets = self.relay_info = False
        self.streams = {}
        self.listeners = self.udp_sockets = self.opened = 0
        self.next_server_id = SERVER_BIT
        self.tokens = MAX_NEW_STREAMS_PER_SECOND
        self.last_fill = None

    def send(self, packet):
        if not self.ended:
            self.peer.send_message(packet)

    def when_writable(self, f):
        if not self.ended:
            self.peer.when_writable(f)

    def start(self):
        """Wisp v2: the server's INFO first."""
        info = b"\x02\x00"
        for ext, data in ((EXT_OPEN_CONFIRM, b""), (EXT_SOCKETS, b"\x01"), (EXT_RELAY_INFO, b"\x01")):
            info += bytes((ext,)) + struct.pack("<I", len(data)) + data
        self.send(wisp_packet(T_INFO, 0, info))
        loop.call_later(15, lambda: (not self.ended and not self.handshaken) and self.fail("no Wisp INFO from the page in 15 s"))

    def fail(self, why):
        """Ends the session after a moment, so a CLOSE just sent gets out."""
        if self.closing:
            return
        self.closing = True
        loop.call_later(0.5, self.peer.close, why)

    def end(self, why):
        if self.ended:
            return
        self.ended = True
        for st in list(self.streams.values()):
            st.client_closed = True
            st.end(0, notify=False)
        self.streams = {}
        log("Page %d disconnected (%s; %d streams opened)." % (self.number, why, self.opened))

    def receive(self, m):
        if self.ended or self.closing or len(m) < 5:
            return
        typ, sid, payload = m[0], le32(m, 1), m[5:]
        if not self.handshaken:
            return self.handshake(typ, payload)
        if typ == T_CONNECT:
            self.on_connect(sid, payload)
        elif typ == T_DATA:
            st = self.streams.get(sid)
            if st is not None:
                st.on_data(payload)
        elif typ == T_CLOSE:
            st = self.streams.pop(sid, None)
            if st is None:
                return
            st.client_closed = True
            vlog("%s: stream %d (%s) closed by the page: reason 0x%x" % (self.name, sid, st.target, payload[0] if payload else 0))
            st.on_client_close()
        elif typ == T_SOCKOPT:
            st = self.streams.get(sid)
            if st is None:
                return
            if self.sockets and isinstance(st, UdpStream):
                st.on_sockopt(payload)
            else:
                log("Refused a SOCKOPT on stream %d (%s) of %s: not a UDP socket." % (sid, st.target, self.name))
                st.end(R_INVALID, notify=True)
        elif typ == T_INTERFACES:
            if self.sockets and sid == 0:
                self.send(wisp_packet(T_INTERFACES, 0, interfaces_json(self.peer.local_ip)))
        elif typ == T_PEERS:
            if self.relay_info and sid == 0:
                peer_browser.request(lambda data: self.send(wisp_packet(T_PEERS, 0, data)))
        elif typ == T_STATUS:
            if self.relay_info and sid == 0:
                self.send(wisp_packet(T_STATUS, 0, status_json(self.peer)))
        # CONTINUE and INFO from a page mean nothing here, and other types are unknown

    def handshake(self, typ, p):
        if typ == T_INFO:
            exts, pos, ok = {}, 2, len(p) >= 2
            while ok and pos < len(p):
                if pos + 5 > len(p):
                    ok = False
                    break
                size = le32(p, pos + 1)
                if size > len(p) - pos - 5:
                    ok = False
                    break
                exts[p[pos]] = p[pos + 5:pos + 5 + size]
                pos += 5 + size
            if not ok:
                self.send(wisp_close(0, R_INVALID))
                return self.fail("a malformed Wisp INFO")
            if p[0] != 2:
                self.send(wisp_close(0, R_INCOMPATIBLE))
                return self.fail("the page speaks Wisp %d.%d" % (p[0], p[1]))
            self.sockets = exts.get(EXT_SOCKETS, b"")[:1] == b"\x01"
            self.relay_info = exts.get(EXT_RELAY_INFO, b"")[:1] == b"\x01"
            self.handshaken = True
            self.send(wisp_continue(0, WISP_BUFFER))
            vlog("%s: Wisp v2 (socket extension %s, relay information %s)." % (
                self.name, "on" if self.sockets else "off", "on" if self.relay_info else "off"))
        elif typ == T_CLOSE:
            self.fail("the page rejected the Wisp handshake")
        else:
            self.send(wisp_close(0, R_INVALID))
            self.fail("packet type 0x%x before the page's Wisp INFO" % typ)

    def allow_new_stream(self):
        now = time.monotonic()
        if self.last_fill is not None:
            self.tokens = min(MAX_NEW_STREAMS_PER_SECOND, self.tokens + (now - self.last_fill) * MAX_NEW_STREAMS_PER_SECOND)
        self.last_fill = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True

    def refuse(self, sid, target, reason, why):
        log("%s %s (stream %d) of %s: %s." % ("Blocked" if reason == R_BLOCKED else "Refused", target, sid, self.name, why))
        self.send(wisp_close(sid, reason))

    def on_connect(self, sid, p):
        if sid == 0:
            return
        if len(p) < 3:
            return self.send(wisp_close(sid, R_INVALID))
        try:
            host = p[3:].decode()
        except UnicodeDecodeError:
            return self.send(wisp_close(sid, R_INVALID))
        typ, port = p[0], le16(p, 1)
        target = target_text(typ, host, port)
        if sid & SERVER_BIT:
            return self.refuse(sid, target, R_INVALID, "stream ID %d is one the relay picks" % sid)
        if typ in (S_LISTENER, S_UDP_SOCKET) and not self.sockets:
            return self.refuse(sid, target, R_INVALID, "the page didn't ask for the socket extension")
        old = self.streams.get(sid)
        if old is not None:  # a page bug: the ID is still in use
            return old.end(R_INVALID, notify=True)
        if len(self.streams) >= MAX_STREAMS:
            return self.refuse(sid, target, R_THROTTLED, "%d streams open" % MAX_STREAMS)
        if typ == S_LISTENER and self.listeners >= MAX_LISTENERS:
            return self.refuse(sid, target, R_THROTTLED, "%d listeners open" % MAX_LISTENERS)
        if typ == S_UDP_SOCKET and self.udp_sockets >= MAX_UDP_SOCKETS:
            return self.refuse(sid, target, R_THROTTLED, "%d UDP sockets open" % MAX_UDP_SOCKETS)
        if not self.allow_new_stream():
            return self.refuse(sid, target, R_THROTTLED, "too many new streams per second")
        if typ == S_TCP and host.rstrip(".").lower() == STORAGE_HOST:
            if storage_dir is None or port != STORAGE_PORT:
                return self.refuse(sid, target, R_BLOCKED, "this relay keeps no IPAs (--store)")
            st = StorageStream(sid, self, target)
            self.adopt(st)
            st.start()
        elif typ == S_TCP:
            kind, what = dial_plan(host, port)
            if kind == "invalid":
                return self.refuse(sid, target, R_INVALID, what)
            if kind == "blocked":
                return self.refuse(sid, target, R_BLOCKED, what)
            st = TcpStream(sid, self, target)
            self.adopt(st)
            st.task = loop.create_task(st.dial(what, port))
        elif typ == S_UDP:
            self.refuse(sid, target, R_BLOCKED, "this relay has no UDP streams")
        elif typ == S_LISTENER:
            st = ListenerStream(sid, self, target)
            self.adopt(st)
            st.open(host, port)
        elif typ == S_UDP_SOCKET:
            st = UdpStream(sid, self, target)
            self.adopt(st)
            st.open(host, port)
        else:
            self.refuse(sid, target, R_INVALID, "unknown stream type %d" % typ)

    def adopt(self, st):
        self.streams[st.id] = st
        self.opened += 1
        if isinstance(st, ListenerStream):
            self.listeners += 1
        if isinstance(st, UdpStream):
            self.udp_sockets += 1

    def forget(self, st):
        if self.streams.get(st.id) is st:
            del self.streams[st.id]
        if isinstance(st, ListenerStream):
            self.listeners -= 1
        if isinstance(st, UdpStream):
            self.udp_sockets -= 1

    def accepted(self, transport, listener):
        """A connection a listener took: a new stream with an ID this relay
        picks; None if it's refused."""
        peername = transport.get_extra_info("peername")
        ip = ip_from_addr(peername) if peername else None
        if ip is None:
            transport.abort()
            return None
        frm = "%s:%d" % (ip.host_text, peername[1])
        if not serves(ip):
            log("Refused a connection from %s to %s of %s: this relay serves %s (--in)." % (frm, listener.target, self.name, serves_text()))
            transport.abort()
            return None
        if self.ended or listener.ended or listener.client_closed:
            transport.abort()
            return None
        if len(self.streams) >= MAX_STREAMS:
            log("Refused a connection from %s to %s of %s: %d streams open." % (frm, listener.target, self.name, MAX_STREAMS))
            transport.abort()
            return None
        sid = self.next_server_id
        while sid in self.streams:
            sid = SERVER_BIT if sid + 1 > 0xFFFFFFFF else sid + 1
        self.next_server_id = SERVER_BIT if sid + 1 > 0xFFFFFFFF else sid + 1
        st = TcpStream(sid, self, "tcp from %s (listener %d)" % (frm, listener.id))
        self.streams[sid] = st
        self.opened += 1
        log("%s connected to port %d of %s." % (frm, listener.bound_port, self.name))
        self.send(wisp_packet(T_ACCEPT, listener.id, struct.pack("<IH", sid, peername[1]) + str(ip).encode()))
        # The new stream starts like one the page opened: a CONTINUE with its buffer.
        self.send(wisp_continue(sid, WISP_BUFFER))
        return st


class WispStream:
    """A Wisp stream: a TCP connection, a TCP listener or a UDP socket."""

    def __init__(self, sid, session, target):
        self.id, self.session, self.target = sid, session, target
        self.ended = self.client_closed = False

    def on_data(self, payload):
        pass

    def on_sockopt(self, payload):
        self.end(R_INVALID, notify=True)

    def on_client_close(self):
        """The page's CLOSE (the stream is already out of the session's map)."""
        self.end(0, notify=False)

    def teardown(self):
        pass

    def end(self, reason, notify):
        """Tears the stream down once; notify sends CLOSE with reason unless
        the page closed the stream itself."""
        if self.ended:
            return
        self.ended = True
        self.session.forget(self)
        self.teardown()
        told = notify and not self.client_closed
        if told:
            self.session.send(wisp_close(self.id, reason))
        vlog("%s: stream %d %s: closed%s" % (self.session.name, self.id, self.target, " (0x%02x)" % reason if told else ""))

    def refuse(self, reason, why):
        if not self.client_closed:
            log("%s %s (stream %d) of %s: %s." % ("Blocked" if reason == R_BLOCKED else "Refused", self.target, self.id, self.session.name, why))
        self.end(reason, notify=True)


class TcpProtocol(asyncio.Protocol):
    """A TCP connection's socket side, for its stream."""

    def __init__(self, stream=None, listener=None):
        self.stream, self.listener, self.transport = stream, listener, None

    def connection_made(self, transport):
        self.transport = transport
        s = transport.get_extra_info("socket")
        if s is not None:
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        if self.stream is not None:  # dialed
            self.stream.proto = self
        elif self.listener is not None:  # taken by a listener
            st = self.listener.session.accepted(transport, self.listener) if not self.listener.ended else None
            if st is None:
                if not transport.is_closing():
                    transport.abort()
                return
            self.stream = st
            st.attach(self)

    def data_received(self, data):
        if self.stream is not None:
            self.stream.from_socket(data)

    def eof_received(self):
        if self.stream is not None:
            self.stream.end(R_VOLUNTARY, notify=True)
        return False

    def connection_lost(self, exc):
        st = self.stream
        if st is not None and not st.ended:
            if exc is not None:
                vlog("%s: stream %d %s: %s" % (st.session.name, st.id, st.target, error_text(exc)))
            st.end(R_NETWORK if exc else R_VOLUNTARY, notify=True)

    def pause_writing(self):
        if self.stream is not None:
            self.stream.write_paused = True

    def resume_writing(self):
        if self.stream is not None:
            self.stream.writes_done()


class TcpStream(WispStream):
    """A TCP connection: dialed, or taken by a listener."""

    def __init__(self, sid, session, target):
        super().__init__(sid, session, target)
        self.proto = None
        self.task = None
        self.ready = False
        self.pending = []  # the page's data before the connection is up
        self.unwritten = 0  # DATA packets the socket hasn't taken yet
        self.since_continue = 0
        self.write_paused = False
        self.reading_paused = False
        self.early = []  # what the socket sent before the stream was confirmed

    @property
    def credit(self):
        return max(0, WISP_BUFFER - self.unwritten - len(self.pending))

    async def dial(self, what, port):
        deadline = time.monotonic() + CONNECT_TIMEOUT
        try:
            if isinstance(what, IP):
                addrs = [what]
            else:
                try:
                    infos = await asyncio.wait_for(loop.getaddrinfo(what, None, type=socket.SOCK_STREAM),
                                                   max(0.05, deadline - time.monotonic()))
                except (OSError, asyncio.TimeoutError) as e:
                    vlog("%s: stream %d %s: resolve: %s" % (self.session.name, self.id, self.target, error_text(e)))
                    return self.end(R_UNREACHABLE, notify=True)
                addrs = []
                for info in infos:
                    ip = ip_from_addr(info[4])
                    if ip is not None and ip not in addrs:
                        addrs.append(ip)
                # Public addresses only (no DNS rebinding), unless everything is allowed.
                if options.outbound != "full":
                    addrs = [ip for ip in addrs if ip.is_public]
                if not addrs:
                    return self.refuse(R_BLOCKED, "%s resolves only to non-public addresses" % what)
            last = None
            for ip in addrs:
                remaining = deadline - time.monotonic()
                if remaining <= 0.05 or self.ended:
                    break
                host = ip.plain if not ip.zone else "%s%%%s" % (ip.plain, ip.zone)
                try:
                    await asyncio.wait_for(loop.create_connection(lambda: TcpProtocol(self), host, port), remaining)
                    if self.ended:
                        if self.proto is not None:
                            self.proto.transport.abort()
                        return
                    self.became_ready(confirm=True)
                    return
                except (OSError, asyncio.TimeoutError) as e:
                    last = e
            if self.ended:
                return
            if last is None:
                last = asyncio.TimeoutError()
            vlog("%s: stream %d %s: %s" % (self.session.name, self.id, self.target,
                                           "connect timed out" if isinstance(last, asyncio.TimeoutError) else error_text(last)))
            self.end(reason_for(last), notify=True)
        except asyncio.CancelledError:
            pass

    def attach(self, proto):
        """A connection a listener accepted."""
        self.proto = proto
        self.became_ready(confirm=False)

    def became_ready(self, confirm):
        self.ready = True
        vlog("%s: stream %d %s: open" % (self.session.name, self.id, self.target))
        # Wisp v2's stream-open confirmation: the stream is up.
        if confirm and not self.client_closed:
            self.session.send(wisp_continue(self.id, self.credit))
        waiting, self.pending = self.pending, []
        for b in waiting:
            self.write(b)
        early, self.early = self.early, []
        for b in early:
            self.from_socket(b)
        if self.client_closed:
            self.close_gracefully()

    def from_socket(self, data):
        if self.ended or self.client_closed:
            return
        if not self.ready:
            self.early.append(data)
            return
        for i in range(0, len(data), READ_CHUNK):
            self.session.send(wisp_packet(T_DATA, self.id, data[i:i + READ_CHUNK]))
        peer = self.session.peer
        if peer.sctp.buffered_bytes >= 1 << 20 and not self.reading_paused and self.proto is not None:
            self.reading_paused = True
            self.proto.transport.pause_reading()
            self.session.when_writable(self.resume_reading)

    def resume_reading(self):
        self.reading_paused = False
        if not self.ended and self.proto is not None and not self.proto.transport.is_closing():
            self.proto.transport.resume_reading()

    def on_data(self, payload):
        if self.ended or self.client_closed:
            return
        if self.unwritten + len(self.pending) >= 4 * WISP_BUFFER:
            return self.refuse(R_THROTTLED, "the page sent far more than its CONTINUE credit")
        if self.ready:
            self.write(payload)
        else:
            self.pending.append(payload)

    def write(self, b):
        if self.proto is None or self.proto.transport.is_closing():
            return
        self.proto.transport.write(b)
        if self.write_paused:
            self.unwritten += 1  # counted once the socket takes them (resume_writing)
        else:
            self.written(1)

    def writes_done(self):
        """The socket took what was waiting."""
        self.write_paused = False
        n, self.unwritten = self.unwritten, 0
        if n:
            self.written(n)

    def written(self, n):
        if self.ended or self.client_closed:
            return
        self.since_continue += n
        if self.since_continue >= max(1, WISP_BUFFER // 2):
            self.since_continue = 0
            self.session.send(wisp_continue(self.id, self.credit))

    def on_client_close(self):
        """The page's CLOSE: stop dialing, write what the page already sent, then close."""
        if not self.ready:
            return self.end(0, notify=False)
        self.close_gracefully()

    def close_gracefully(self):
        self.ended = True
        self.session.forget(self)
        self.pending = []
        if self.proto is not None and not self.proto.transport.is_closing():
            self.proto.transport.close()  # after what it holds is written
        vlog("%s: stream %d %s: closed" % (self.session.name, self.id, self.target))

    def teardown(self):
        if self.task is not None and not self.task.done():
            self.task.cancel()
        if self.proto is not None and self.proto.transport is not None and not self.proto.transport.is_closing():
            self.proto.transport.abort()
        self.pending = []


# --- The IPA storage (--store) -----------------------------------------------------------------

storage_dir = None  # the folder, once main_async made it; None: no storage
STORAGE_ALLOW = "OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MKCOL"
STORAGE_REASONS = {200: "OK", 201: "Created", 204: "No Content", 207: "Multi-Status", 400: "Bad Request",
                   403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
                   411: "Length Required", 413: "Payload Too Large", 431: "Request Header Fields Too Large",
                   500: "Internal Server Error", 501: "Not Implemented"}


def storage_target(raw):
    """A request path's file under the storage folder: (path, its parts), or
    None for names that start with a dot (the relay's own files, uploads in
    progress), "..", or a NUL."""
    path = urllib.parse.unquote(raw.split("?", 1)[0].split("#", 1)[0])
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if any(p.startswith(".") or "\0" in p or "\\" in p for p in parts):
        return None
    return os.path.join(storage_dir, *parts), parts


def storage_entry(parts, full):
    """One PROPFIND <response>, or None if it's gone."""
    try:
        st = os.stat(full)
    except OSError:
        return None
    folder = os.path.isdir(full)
    href = "/" + "/".join(urllib.parse.quote(p) for p in parts) + ("/" if folder and parts else "")
    props = ["<D:displayname>%s</D:displayname>" % xml_escape(parts[-1] if parts else ""),
             "<D:getlastmodified>%s</D:getlastmodified>" % email.utils.formatdate(st.st_mtime, usegmt=True)]
    if folder:
        props.append("<D:resourcetype><D:collection/></D:resourcetype>")
    else:
        props += ["<D:resourcetype/>", "<D:getcontentlength>%d</D:getcontentlength>" % st.st_size,
                  "<D:getcontenttype>application/octet-stream</D:getcontenttype>"]
    return ("<D:response><D:href>%s</D:href><D:propstat><D:prop>%s</D:prop>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>" % (xml_escape(href), "".join(props)))


class StorageStream(WispStream):
    """A stream to the IPA storage: one HTTP/1.1 request (WebDAV's OPTIONS,
    PROPFIND, GET, HEAD, PUT, DELETE, MKCOL), answered by the relay itself,
    then the stream closes. A PUT goes to a temporary file that takes the
    name only once it is whole."""

    def __init__(self, sid, session, target):
        super().__init__(sid, session, target)
        self.head = bytearray()
        self.method = self.path = None
        self.length = 0  # the body's, from Content-Length
        self.received = 0
        self.body = bytearray()  # a body that isn't a PUT's
        self.upload = None  # (file, temporary path, target path) of a PUT
        self.sending = None  # a GET's open file
        self.since_continue = 0
        self.answered = False

    def start(self):
        # Wisp v2's stream-open confirmation: there's nothing to dial.
        self.session.send(wisp_continue(self.id, WISP_BUFFER))
        vlog("%s: stream %d %s: open" % (self.session.name, self.id, self.target))

    def on_data(self, payload):
        if self.ended or self.client_closed or self.answered:
            return
        self.since_continue += 1
        if self.since_continue >= max(1, WISP_BUFFER // 2):
            self.since_continue = 0
            self.session.send(wisp_continue(self.id, WISP_BUFFER))
        if self.method is None:
            self.head += payload
            end = self.head.find(b"\r\n\r\n")
            if end < 0:
                if len(self.head) > STORAGE_HEAD_MAX:
                    self.answer(431)
                return
            rest = bytes(self.head[end + 4:])
            if not self.parse_head(bytes(self.head[:end])):
                return
            payload = rest
        self.take_body(payload)

    def parse_head(self, raw):
        lines = raw.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            self.answer(400)
            return False
        self.method, self.path = parts[0], parts[1]
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if not sep:
                self.answer(400)
                return False
            headers[name.strip().lower()] = value.strip()
        self.headers = headers
        if "chunked" in headers.get("transfer-encoding", "").lower():
            self.answer(411)
            return False
        length = headers.get("content-length", "0")
        if not length.isdigit():
            self.answer(400)
            return False
        self.length = int(length)
        if self.method != "PUT" and self.length > STORAGE_BODY_MAX:
            self.answer(413)
            return False
        if self.method == "PUT" and not self.open_upload():
            return False
        if self.length == 0:
            self.handle()
        return True

    def take_body(self, data):
        if not data or self.answered:
            return
        data = data[:self.length - self.received]
        self.received += len(data)
        if self.upload is not None:
            try:
                self.upload[0].write(data)
            except OSError as e:
                self.drop_upload()
                return self.answer(500, error_text(e))
        else:
            self.body += data
        if self.received >= self.length:
            self.handle()

    def open_upload(self):
        found = storage_target(self.path)
        if found is None:
            self.answer(403)
            return False
        full, parts = found
        if not parts or self.path.endswith("/") or os.path.isdir(full):
            self.answer(405)
            return False
        if not os.path.isdir(os.path.dirname(full)):
            self.answer(409)
            return False
        tmp = os.path.join(os.path.dirname(full), ".put-" + secrets.token_hex(6))
        try:
            self.upload = (open(tmp, "xb"), tmp, full)
        except OSError as e:
            self.answer(500, error_text(e))
            return False
        return True

    def drop_upload(self):
        if self.upload is not None:
            f, tmp, _ = self.upload
            self.upload = None
            try:
                f.close()
                os.remove(tmp)
            except OSError:
                pass

    def handle(self):
        m = self.method
        if m == "PUT":
            f, tmp, full = self.upload
            self.upload = None
            existed = os.path.exists(full)
            try:
                f.close()
                os.replace(tmp, full)
            except OSError as e:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                return self.answer(500, error_text(e))
            return self.answer(204 if existed else 201)
        if m == "OPTIONS":
            return self.answer(200, extra=[("DAV", "1"), ("Allow", STORAGE_ALLOW)])
        if m not in ("PROPFIND", "GET", "HEAD", "DELETE", "MKCOL"):
            return self.answer(405, extra=[("Allow", STORAGE_ALLOW)])
        found = storage_target(self.path)
        if found is None:
            return self.answer(403)
        full, parts = found
        if m == "MKCOL":
            if os.path.exists(full):
                return self.answer(405)
            if not os.path.isdir(os.path.dirname(full)):
                return self.answer(409)
            try:
                os.mkdir(full)
            except OSError as e:
                return self.answer(500, error_text(e))
            return self.answer(201)
        if not os.path.exists(full):
            return self.answer(404)
        if m == "DELETE":
            if not parts:
                return self.answer(403)
            try:
                if os.path.isdir(full):
                    shutil.rmtree(full)
                else:
                    os.remove(full)
            except OSError as e:
                return self.answer(500, error_text(e))
            return self.answer(204)
        if m == "PROPFIND":
            entries = [storage_entry(parts, full)]
            if os.path.isdir(full) and self.headers.get("depth", "1") != "0":
                try:
                    names = sorted(os.listdir(full))
                except OSError as e:
                    return self.answer(500, error_text(e))
                entries += [storage_entry(parts + [n], os.path.join(full, n)) for n in names if not n.startswith(".")]
            xml = ('<?xml version="1.0" encoding="utf-8"?>\n<D:multistatus xmlns:D="DAV:">%s</D:multistatus>'
                   % "".join(e for e in entries if e))
            return self.answer(207, xml.encode(), [("Content-Type", 'application/xml; charset="utf-8"')])
        if os.path.isdir(full):
            return self.answer(405)
        try:
            f = open(full, "rb")
            size = os.fstat(f.fileno()).st_size
            mtime = os.fstat(f.fileno()).st_mtime
        except OSError as e:
            return self.answer(500, error_text(e))
        extra = [("Content-Type", "application/octet-stream"),
                 ("Last-Modified", email.utils.formatdate(mtime, usegmt=True))]
        if m == "HEAD":
            f.close()
            return self.answer(200, None, extra, length=size)
        self.sending = f
        self.answer(200, None, extra, length=size, keep_open=True)
        self.pump()

    def answer(self, status, body=None, extra=(), length=None, keep_open=False):
        """Sends the answer's head (and a small body); closes the stream
        after it unless a file follows (keep_open)."""
        if self.answered:
            return
        self.answered = True
        if isinstance(body, str):
            body = (body + "\n").encode()
        if body is None and length is None and status >= 400:
            body = ("%d %s\n" % (status, STORAGE_REASONS.get(status, ""))).encode()
        size = length if length is not None else len(body or b"")
        head = ["HTTP/1.1 %d %s" % (status, STORAGE_REASONS.get(status, "")), "Content-Length: %d" % size,
                "Connection: close"] + ["%s: %s" % kv for kv in extra]
        if status >= 400:
            log("Storage: %s %s of %s: %d." % (self.method or "?", self.path or "?", self.session.name, status))
        else:
            vlog("%s: storage %s %s: %d" % (self.session.name, self.method, self.path, status))
        self.send_bytes(("\r\n".join(head) + "\r\n\r\n").encode() + (body or b""))
        if not keep_open:
            self.end(R_VOLUNTARY, notify=True)

    def send_bytes(self, data):
        for i in range(0, len(data), READ_CHUNK):
            self.session.send(wisp_packet(T_DATA, self.id, data[i:i + READ_CHUNK]))

    def pump(self):
        """Sends the GET's file, pausing while the channel holds a megabyte."""
        while not self.ended and self.sending is not None:
            if self.session.peer.sctp.buffered_bytes >= 1 << 20:
                return self.session.when_writable(self.pump)
            try:
                chunk = self.sending.read(READ_CHUNK)
            except OSError as e:
                log("Storage: reading %s for %s: %s." % (self.path, self.session.name, error_text(e)))
                return self.end(R_NETWORK, notify=True)
            if not chunk:
                return self.end(R_VOLUNTARY, notify=True)
            self.session.send(wisp_packet(T_DATA, self.id, chunk))

    def teardown(self):
        self.drop_upload()
        if self.sending is not None:
            self.sending.close()
            self.sending = None


class ListenerStream(WispStream):
    """A TCP listener (socket extension): its connections become streams."""

    def __init__(self, sid, session, target):
        super().__init__(sid, session, target)
        self.server = None
        self.bound_port = 0

    def open(self, host, port):
        ip = IP.parse(host) if host else None
        if host and ip is None:
            return self.refuse(R_INVALID, "%s isn't an IP address" % host)
        if port not in LISTEN_PORTS:
            return self.refuse(R_BLOCKED, "listeners may take port 50890, or one the system picks (0)")
        if ip is None:  # both families, one port
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            addr, families = ("::", port), (True, True)
        elif ip.v4:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            addr, families = (ip.plain, port), (True, False)
        else:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            addr, families = (str(ip), port, 0, 0), (False, True)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(addr)
            s.listen(16)
            s.setblocking(False)
        except OSError as e:
            s.close()
            return self.refuse(R_NETWORK, error_text(e))
        self.bound_port = s.getsockname()[1]
        loop.create_task(self.serve(s, ip, families))

    async def serve(self, s, ip, families):
        try:
            self.server = await loop.create_server(lambda: TcpProtocol(listener=self), sock=s)
        except OSError as e:
            s.close()
            return self.refuse(R_NETWORK, error_text(e))
        if self.ended:
            self.server.close()
            return
        specific = ip is not None and not ip.is_unspecified
        addrs = [ip.plain] if specific else bound_addresses(*families)
        self.session.send(wisp_packet(T_BOUND, self.id, struct.pack("<H", self.bound_port) + ",".join(addrs).encode()))
        vlog("%s: stream %d %s: listening on port %d" % (self.session.name, self.id, self.target, self.bound_port))

    def on_data(self, payload):
        self.refuse(R_INVALID, "DATA on a listener")

    def teardown(self):
        if self.server is not None:
            self.server.close()


# --- UDP sockets: mDNS ----------------------------------------------------------------------


def read_name(p, start):
    """A (possibly compressed) DNS name at start: (labels, position after it)."""
    labels, pos, nxt, jumps = [], start, None, 0
    while True:
        if pos >= len(p):
            return None
        n = p[pos]
        if n == 0:
            return labels, nxt if nxt is not None else pos + 1
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(p) or jumps >= 32:
                return None
            if nxt is None:
                nxt = pos + 2
            pos = (n & 0x3F) << 8 | p[pos + 1]
            jumps += 1
            continue
        if n >= 64 or pos + 1 + n > len(p) or len(labels) >= 128:
            return None
        labels.append(p[pos + 1:pos + 1 + n].decode(errors="replace"))
        pos += 1 + n


def dns_records(p):
    """The records of a DNS message: [(owner labels, type, TTL offset, ttl, rdata start, rdata end)], or None."""
    if len(p) < 12:
        return None
    questions, count = u16(p, 4), u16(p, 6) + u16(p, 8) + u16(p, 10)
    pos = 12
    for _ in range(questions):
        n = read_name(p, pos)
        if n is None or n[1] + 4 > len(p):
            return None
        pos = n[1] + 4
    out = []
    for _ in range(count):
        owner = read_name(p, pos)
        if owner is None or owner[1] + 10 > len(p):
            return None
        at = owner[1]
        start = at + 10
        end = start + u16(p, at + 8)
        if end > len(p):
            return None
        out.append((owner[0], u16(p, at), at + 4, u32(p, at + 4), start, end))
        pos = end
    return out


def parse_announcement(p):
    """The services an mDNS response announces (the web engine's layout:
    PTR, SRV, TXT and an address record), or None if it isn't one. Each is a
    dict: instance, type, port, txt, goodbye."""
    if len(p) < 12 or not p[2] & 0x80 or (p[2] >> 3) & 0x0F:  # a standard response
        return None
    records = dns_records(p)
    if records is None:
        return None

    def is_service_type(labels):
        return (len(labels) == 3 and labels[0].startswith("_") and len(labels[0]) > 1
                and labels[1].lower() in ("_tcp", "_udp") and labels[2].lower() == "local")

    found, order = {}, []

    def service(full):
        if len(full) != 4 or not is_service_type(full[1:]) or not full[0]:
            return None
        key = ".".join(full).lower()
        if key not in found:
            found[key] = {"instance": full[0], "type": "%s.%s" % (full[1], full[2]), "port": None, "txt": None, "goodbye": False}
            order.append(key)
        return key

    for owner, typ, _, ttl, start, end in records:
        if typ == 12:  # PTR: "_service._tcp.local" → "<instance>._service._tcp.local"
            target = read_name(p, start)
            if not is_service_type(owner) or target is None or [x.lower() for x in target[0][1:]] != [x.lower() for x in owner]:
                continue
            key = service(target[0])
            if key and ttl == 0:
                found[key]["goodbye"] = True
        elif typ == 33:  # SRV
            key = service(owner)
            if key and end - start >= 7:
                found[key]["port"] = u16(p, start + 4)
                if ttl == 0:
                    found[key]["goodbye"] = True
        elif typ == 16:  # TXT
            key = service(owner)
            if key:
                found[key]["txt"] = p[start:end]
    services = [found[k] for k in order if found[k]["goodbye"] or found[k]["port"] is not None]
    return services or None


def goodbye_of(p):
    """The same announcement with every record's TTL 0: a withdrawal."""
    records = dns_records(p)
    if records is None:
        return None
    b = bytearray(p)
    for _, _, ttl_at, _, _, _ in records:
        b[ttl_at:ttl_at + 4] = b"\0\0\0\0"
    return bytes(b)


def txt_values(txt):
    out, i = {}, 0
    while i < len(txt):
        n = txt[i]
        i += 1
        if i + n > len(txt):
            break
        entry = txt[i:i + n].decode(errors="replace")
        i += n
        key, sep, value = entry.partition("=")
        if sep and key.lower() not in out:
            out[key.lower()] = value
    return out


class UdpStream(WispStream):
    """A UDP socket (socket extension) for mDNS only: a datagram to port 5353
    of a local address is sent as it is; an announcement to 224.0.0.251:5353
    is handed to Bonjour (or, without it, sent to the group as it is).
    Nothing is received, so BOUND carries a pseudo port."""

    def __init__(self, sid, session, target):
        super().__init__(sid, session, target)
        self.sock = None
        self.if_index = 0  # every interface Bonjour uses
        self.if_name = "every interface"
        self.since_continue = 0
        self.ads = {}  # "instance|type|interface" → dict
        self.failed_to = set()
        self.unicast_to = set()

    def open(self, host, port):
        if host:
            ip = IP.parse(host)
            if ip is None:
                return self.refuse(R_INVALID, "%s isn't an IP address" % host)
            if not ip.v4:
                return self.refuse(R_BLOCKED, "UDP sockets are IPv4 only")
        if port != 0:
            return self.refuse(R_BLOCKED, "UDP sockets take a port the system picks (0)")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        pseudo = 49152 + secrets.randbelow(16384)  # nothing the page uses
        addrs = bound_addresses(True, False) if not host or IP.parse(host).is_unspecified else [IP.parse(host).plain]
        self.session.send(wisp_packet(T_BOUND, self.id, struct.pack("<H", pseudo) + ",".join(addrs).encode()))
        self.session.send(wisp_continue(self.id, WISP_BUFFER))

    def on_data(self, p):
        if self.ended:
            return
        if len(p) < 3 or len(p) < 3 + p[2]:
            return self.refuse(R_INVALID, "a malformed datagram")
        port, n = le16(p, 0), p[2]
        text = p[3:3 + n].decode(errors="replace")
        ip = IP.parse(text)
        if ip is None or port == 0:
            return self.refuse(R_INVALID, "a datagram to \"%s\" port %d: not an IP address and port" % (text, port))
        dst = "%s:%d" % (ip.host_text, port)
        datagram = p[3 + n:]
        if unicast_allowed(ip, port):
            self.send_to(datagram, ip, port, dst, unicast=True)
        else:
            if ip.unzoned != MDNS_GROUP or port != 5353:
                return self.refuse(R_BLOCKED, "a datagram to %s: only mDNS is allowed (224.0.0.251:5353, or port 5353 of a local address)" % dst)
            services = parse_announcement(datagram)
            if services is None:
                return self.refuse(R_BLOCKED, "a datagram to %s that isn't an mDNS announcement: this relay hands those to Bonjour and sends nothing else to the group" % dst)
            for s in services:
                self.announce(s, datagram)
                if self.ended:
                    return
        self.since_continue += 1
        if self.since_continue >= max(1, WISP_BUFFER // 2):
            self.since_continue = 0
            self.session.send(wisp_continue(self.id, WISP_BUFFER))

    def send_to(self, datagram, ip, port, dst, unicast):
        if unicast and dst not in self.unicast_to and dst not in self.failed_to:
            self.unicast_to.add(dst)
            log("Sending mDNS to %s by unicast for %s." % (dst, self.session.name))
        try:
            self.sock.sendto(datagram, (ip.plain if not ip.zone else str(ip), port))
            return True
        except OSError as e:
            if dst not in self.failed_to:
                self.failed_to.add(dst)
                log("Couldn't send to %s for %s: %s." % (dst, self.session.name, error_text(e)))
            return False

    def on_sockopt(self, p):
        if self.ended:
            return
        if not p:
            return self.refuse(R_INVALID, "an empty SOCKOPT")
        option, value = p[0], p[1:]
        text = value.decode(errors="replace")
        if option == 0x01:  # multicast interface: where the announcements go
            if text == "*":
                self.if_index, self.if_name = 0, "every interface"
                return
            try:
                index = socket.if_nametoindex(text)
            except OSError:
                index = 0
            i = interface_by(text)
            if not index and i is not None:
                index = i.index
            if not index:
                return self.refuse(R_INVALID, "SOCKOPT multicast interface: no interface \"%s\"" % text)
            self.if_index, self.if_name = index, text
            v4 = i.ipv4 if i is not None else []
            if v4:
                try:
                    self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, v4[0].b)
                except OSError:
                    pass
        elif option == 0x02:  # multicast TTL: accepted
            if len(value) != 1:
                self.refuse(R_INVALID, "SOCKOPT multicast TTL: want one byte")
        elif option == 0x03:
            group = text.split("%", 1)[0]
            ip = IP.parse(group)
            if ip is None or not ip.is_multicast:
                return self.refuse(R_INVALID, "SOCKOPT join group: \"%s\" isn't a multicast address" % group)
            self.refuse(R_BLOCKED, "SOCKOPT join group %s: this relay receives no datagrams" % ip)
        elif option == 0x04:  # multicast loopback: accepted
            if len(value) != 1 or value[0] > 1:
                self.refuse(R_INVALID, "SOCKOPT multicast loopback: want one byte, 0 or 1")
        else:
            self.refuse(R_INVALID, "unknown SOCKOPT option 0x%x" % option)

    def announce(self, s, datagram):
        """One service of an announcement: registered, updated, or (TTL 0, a
        goodbye) withdrawn. A repeated announcement changes nothing."""
        def same(ad):
            return ad["instance"].lower() == s["instance"].lower() and ad["type"].lower() == s["type"].lower()

        if s["goodbye"]:
            for key, ad in list(self.ads.items()):
                if same(ad):
                    del self.ads[key]
                    self.withdraw(ad, "the page's goodbye")
            return
        port, txt = s["port"], s["txt"] or b""
        if port is None:
            return
        key = "%s|%s|%d" % (s["instance"].lower(), s["type"].lower(), self.if_index)
        ad = self.ads.get(key)
        if ad is not None:
            if ad["port"] == port and ad["txt"] == txt:
                return  # a repeat: already announced
            if ad["port"] == port and ad["req"] is not None:
                ad["txt"] = txt
                err = dnssd.update_txt(ad["req"], txt)
                if err:
                    log("Bonjour didn't take the new TXT of \"%s\": error %d." % (ad["title"], err))
                return
            if ad["port"] == port:  # no Bonjour: the new announcement as it is
                ad["txt"], ad["datagram"] = txt, datagram
                self.send_to(datagram, MDNS_GROUP, 5353, "224.0.0.251:5353", unicast=False)
                return
            del self.ads[key]
            self.withdraw(ad, "its port changed")
        title = txt_values(txt).get("name") or s["instance"]
        ad = {"instance": s["instance"], "type": s["type"], "port": port, "txt": txt, "title": title,
              "datagram": datagram, "req": None}
        if dnssd is not None and dnssd.ok:
            req, err = dnssd.register(s["instance"], s["type"], port, txt, self.if_index,
                                      lambda err, ad=ad: self.registered(ad, err))
            if err:
                return self.refuse(R_NETWORK, "Bonjour refused to announce \"%s\" (%s): %s" % (title, s["type"], bonjour_error(err)))
            ad["req"] = req
        elif not self.send_to(datagram, MDNS_GROUP, 5353, "224.0.0.251:5353", unicast=False):
            return self.refuse(R_NETWORK, "multicast isn't allowed here: pair by unicast instead (the page's Direct)")
        self.ads[key] = ad
        log("Announcing \"%s\" (%s, port %d) on %s for %s." % (title, s["type"], port, self.if_name, self.session.name))
        if s["type"].lower() == "_remotepairing-pairable-host._tcp":
            say("  On the iPhone: Settings › Privacy & Security › Developer Mode › Pair with \"%s\", then type the code the page shows." % title)

    def registered(self, ad, err):
        if err == 0:
            vlog("Bonjour registered \"%s\" (%s) on %s." % (ad["title"], ad["type"], self.if_name))
            return
        if ad["req"] is not None:
            ad["req"].close()
            ad["req"] = None
        self.ads = {k: v for k, v in self.ads.items() if v is not ad}
        self.refuse(R_NETWORK, "Bonjour couldn't announce \"%s\" (%s): %s" % (ad["title"], ad["type"], bonjour_error(err)))

    def withdraw(self, ad, why):
        if ad["req"] is not None:
            ad["req"].close()  # withdraws it (a goodbye on the LAN)
            ad["req"] = None
        else:
            bye = goodbye_of(ad["datagram"])
            if bye and self.sock is not None:
                try:
                    self.sock.sendto(bye, (MDNS_GROUP.plain, 5353))
                except OSError:
                    pass
        log("Withdrew \"%s\" (%s) for %s: %s." % (ad["title"], ad["type"], self.session.name, why))

    def teardown(self):
        why = "the page disconnected" if self.session.ended else "the page closed its socket" if self.client_closed else "its socket closed"
        for ad in list(self.ads.values()):
            self.withdraw(ad, why)
        self.ads = {}
        if self.sock is not None:
            s, self.sock = self.sock, None
            loop.call_later(0.5, s.close)  # the last datagrams (the page's goodbye) get out first


# --- Relay information: PEERS, STATUS, INTERFACES ---------------------------------------------

START = time.monotonic()


def encode(value):
    def strip(v):
        if isinstance(v, dict):
            return {k: strip(x) for k, x in v.items() if x is not None}
        if isinstance(v, list):
            return [strip(x) for x in v]
        return v
    return json.dumps(strip(value), separators=(",", ":"), ensure_ascii=False).encode()


def interfaces_json(arrived):
    out, marked = [], False
    for i in list_interfaces():
        here = False
        if arrived is not None and not marked and any(a == arrived for a, _ in i.addrs):
            here = marked = True
        out.append({"name": i.name, "index": i.index, "lan": i.lan,
                    "addrs": ["%s/%d" % (a.plain, p) for a, p in i.addrs], "arrived": True if here else None})
    return encode(out)


def status_json(peer):
    sessions = [p.session for p in rtc.peers.values() if p.session is not None] if rtc else []
    full = options.outbound != "pair"

    def known(ip):
        return None if ip is None or ip.is_unspecified else ip.plain

    relay_ip = known(peer.local_ip) if peer else None
    if relay_ip is None and peer is not None:
        relay_ip = known(default_route_ipv4())
    peer_ip = known(peer.remote_ip) if peer else None
    return encode({
        "name": RELAY_NAME, "version": RELAY_VERSION, "outbound": options.outbound, "inbound": options.inbound_label,
        "mode": "direct" if full else None, "lan": True if full else None, "exit": {"kind": "local"} if full else None,
        "rtc": {"port": options.port}, "connections": len(sessions), "streams": sum(len(s.streams) for s in sessions),
        "limits": {"max_streams": MAX_STREAMS, "max_new_streams_per_second": int(MAX_NEW_STREAMS_PER_SECOND),
                   "connect_timeout_ms": int(CONNECT_TIMEOUT * 1000), "max_listeners": MAX_LISTENERS,
                   "max_udp_sockets": MAX_UDP_SOCKETS},
        "uptime_secs": int(time.monotonic() - START),
        "storage": True if storage_dir else None,
        "session": None if relay_ip is None and peer_ip is None else {"relay_ip": relay_ip, "peer_ip": peer_ip},
    })


# --- The WireGuard loop ----------------------------------------------------------------------
#
# A minimal WireGuard peer (Noise IKpsk2, the whitepaper's section 5.4) on a
# thread and socket of its own: the relay and it meet only through iOS's
# routing. It only answers. Left out on purpose: cookies, replay windows,
# timestamp checks, preshared keys.

WG_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
WG_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
WG_LABEL_MAC1 = b"mac1----"


def wg_parse_key(s):
    try:
        k = base64.b64decode(s.strip(), validate=True)
    except ValueError:
        return None
    return k if len(k) == 32 else None


def wg_new_key():
    k = bytearray(secrets.token_bytes(32))
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    return bytes(k)


def wg_public(priv):
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _wg_dh(priv, pub):
    return X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(pub))


def _blake(*parts):
    return hashlib.blake2s(b"".join(parts)).digest()


def _mac(key, data):
    return hashlib.blake2s(data, key=key, digest_size=16).digest()


def _kdf(n, key, data):
    prk = hmac.new(key, data, hashlib.blake2s).digest()
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac.new(prk, prev + bytes((i,)), hashlib.blake2s).digest()
        out.append(prev)
    return out


def _wg_nonce(counter):
    return b"\0\0\0\0" + struct.pack("<Q", counter)


def _swap(p):
    """Swaps an IPv4 or IPv6 packet's source and destination in place. The
    checksums are sums over both, so they stay right."""
    v = p[0] >> 4
    if v == 4 and len(p) >= 20:
        p[12:16], p[16:20] = p[16:20], p[12:16]
    elif v == 6 and len(p) >= 40:
        p[8:24], p[24:40] = p[24:40], p[8:24]
    else:
        return False
    return True


class WGLoop:
    REJECT_AFTER = 180  # seconds a session's keys are used
    MAX_SESSIONS = 256

    def __init__(self, priv, peer):
        self.priv, self.peer = priv, peer
        self.pub = wg_public(priv)
        self.chain0 = _blake(WG_CONSTRUCTION)
        self.hash0 = _blake(_blake(self.chain0, WG_IDENTIFIER), self.pub)
        self.mac1_key = _blake(WG_LABEL_MAC1, self.pub)
        self.sessions = {}
        self.seen = set()
        self.handshakes = self.reflected = 0
        self.sock = None

    def start(self, host, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((host, port))
        s.settimeout(1)
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
            except OSError:
                pass
        self.sock = s
        threading.Thread(target=self.serve, name="wgloop", daemon=True).start()

    def serve(self):
        s = self.sock
        while self.sock is s:
            try:
                b, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self.sock is not s:
                    return
                time.sleep(0.2)
                continue
            try:
                out = self.handle(b, addr)
                if out:
                    s.sendto(out, addr)
            except Exception as e:  # one bad packet mustn't stop the loop
                log("WireGuard: %r" % e)

    def handle(self, b, addr):
        if len(b) < 4 or b[1:4] != b"\0\0\0":
            return None
        if b[0] == 1:
            return self.initiation(b, addr)
        if b[0] == 4:
            return self.data(b)
        return None

    def note(self, key, line):
        if key not in self.seen:
            if len(self.seen) > 1000:
                self.seen.clear()
            self.seen.add(key)
            log("WireGuard: " + line)

    def initiation(self, m, addr):
        if len(m) != 148 or not hmac.compare_digest(_mac(self.mac1_key, m[:116]), m[116:132]):
            return None
        sender, e = m[4:8], m[8:40]
        h = _blake(self.hash0, e)
        c = _kdf(1, self.chain0, e)[0]
        try:
            c, k = _kdf(2, c, _wg_dh(self.priv, e))
            peer = ChaCha20Poly1305(k).decrypt(_wg_nonce(0), m[40:88], h)
            h = _blake(h, m[40:88])
            if self.peer and not hmac.compare_digest(peer, self.peer):
                self.note(("refused", peer), "refused a handshake from %s:%d: its public key %s isn't --wg-peer"
                          % (addr[0], addr[1], base64.b64encode(peer).decode()))
                return None
            c, k = _kdf(2, c, _wg_dh(self.priv, peer))
            ChaCha20Poly1305(k).decrypt(_wg_nonce(0), m[88:116], h)
            h = _blake(h, m[88:116])
            eph = wg_new_key()
            eph_pub = wg_public(eph)
            index = self.new_index()
            h = _blake(h, eph_pub)
            c = _kdf(1, c, eph_pub)[0]
            c = _kdf(1, c, _wg_dh(eph, e))[0]
            c = _kdf(1, c, _wg_dh(eph, peer))[0]
            c, tau, k = _kdf(3, c, bytes(32))
            h = _blake(h, tau)
            empty = ChaCha20Poly1305(k).encrypt(_wg_nonce(0), b"", h)
        except (InvalidTag, ValueError):
            return None
        r = b"\x02\0\0\0" + struct.pack("<I", index) + sender + eph_pub + empty
        r += _mac(_blake(WG_LABEL_MAC1, peer), r) + bytes(16)
        recv, send = _kdf(2, c, b"")
        self.sessions[index] = [ChaCha20Poly1305(recv), ChaCha20Poly1305(send), sender, 0, time.monotonic()]
        self.handshakes += 1
        self.note((peer, addr[:2]), "handshake from %s:%d, public key %s" % (addr[0], addr[1], base64.b64encode(peer).decode()))
        return r

    def new_index(self):
        now = time.monotonic()
        for i, s in list(self.sessions.items()):
            if now - s[4] > self.REJECT_AFTER:
                del self.sessions[i]
        while len(self.sessions) >= self.MAX_SESSIONS:
            del self.sessions[min(self.sessions, key=lambda i: self.sessions[i][4])]
        while True:
            i = secrets.randbits(32)
            if i not in self.sessions:
                return i

    def data(self, m):
        if len(m) < 32:
            return None
        s = self.sessions.get(struct.unpack_from("<I", m, 4)[0])
        if s is None or time.monotonic() - s[4] > self.REJECT_AFTER:
            return None
        try:
            p = s[0].decrypt(b"\0\0\0\0" + m[8:16], m[16:], None)
        except InvalidTag:
            return None
        if not p:
            return None  # a keepalive
        p = bytearray(p)
        if not _swap(p):
            return None
        out = b"\x04\0\0\0" + s[2] + struct.pack("<Q", s[3]) + s[1].encrypt(_wg_nonce(s[3]), bytes(p), None)
        s[3] += 1
        self.reflected += 1
        return out


wg_loop = None


def ashell_documents():
    docs = os.path.expanduser("~/Documents")
    return docs if os.path.isdir(docs) else os.path.expanduser("~")


def start_wireguard():
    """Starts the WireGuard loop: --wg-key's key, or (in a-Shell) one made
    once and kept, with the WireGuard app's config written beside it."""
    global wg_loop
    client = None
    if options.wg_key:
        priv = wg_parse_key(options.wg_key)
    else:
        keep = os.path.join(ashell_documents(), ".ashell-wg.json")
        try:
            with open(keep) as f:
                saved = json.load(f)
            priv, client = wg_parse_key(saved["key"]), wg_parse_key(saved["client"])
        except (OSError, ValueError, KeyError, TypeError):
            priv = client = None
        if priv is None or client is None:
            priv, client = wg_new_key(), wg_new_key()
            fd = os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"key": base64.b64encode(priv).decode(), "client": base64.b64encode(client).decode()}, f)
    peer = wg_parse_key(options.wg_peer) if options.wg_peer else None
    host, port = split_ipv4_port(options.wg_listen)
    w = WGLoop(priv, peer)
    try:
        w.start(host, port)
    except OSError as e:
        say("The WireGuard loop can't listen on UDP %s: %s. Is another one running?" % (options.wg_listen, error_text(e)))
        return
    wg_loop = w
    pub = base64.b64encode(w.pub).decode()
    endpoint = "127.0.0.1:%d" % port if host == "0.0.0.0" else options.wg_listen
    say("WireGuard loop on UDP %s (%s): every packet goes back with its source and destination swapped."
        % (options.wg_listen, "only " + options.wg_peer if peer else "any peer key"))
    say("  The WireGuard app's tunnel: [Peer] PublicKey = %s, Endpoint = %s, AllowedIPs = %s/32." % (pub, endpoint, LOOP_ADDR))
    if client is not None:
        conf = os.path.join(ashell_documents(), "ashell-loop.conf")
        with open(conf, "w") as f:
            f.write("[Interface]\nPrivateKey = %s\nAddress = 10.7.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = %s\n"
                    % (base64.b64encode(client).decode(), pub, LOOP_ADDR, endpoint))
        say("  Its config: %s (in the Files app: On My iPhone › %s › ashell-loop.conf)." % (conf, APP_NAME))


# --- The link ---------------------------------------------------------------------------------


def profile_title():
    what = {"pair": "pairing only", "sign": "pairing and installing", "full": "everything allowed"}[options.outbound]
    whom = "for this device" if options.inbound == "self" else "for this LAN" if options.inbound == "lan" else "for " + serves_text()
    return "Sideinstall Web relay (Python %s): %s, %s" % (RELAY_VERSION, what, whom)


def steps():
    vpn = "the WireGuard tunnel" if options.wg_on else "LocalDevVPN"
    if options.inbound == "self":
        where = "%s opens it in its own browser" % APP_NAME if IN_ASHELL and options.browser else "open it in Safari on this device"
        out = ["1. The link: %s, and the page takes this relay as its connection. It keeps working: at 10.7.0.1 while %s is connected, else at this device's Wi-Fi address." % (where, vpn)]
        if options.wg_on and wg_loop is not None and IN_ASHELL and not options.wg_key:
            out.append("2. Once: in the WireGuard app, + › Create from file or archive › On My iPhone › %s › ashell-loop.conf. Then turn that tunnel on whenever the page installs." % APP_NAME)
        else:
            out.append("2. Connect %s." % vpn)
        out.append("3. Pair in the page (Devices › Add › Wireless Pair › Direct), then install. The page reaches this device at 10.7.0.1.")
        out.append("Keep %s running: in the background iOS suspends it unless something plays audio (the page's keepalive)." % APP_NAME if IN_ASHELL
                   else "Keep this running while the page uses it (Ctrl+C stops it).")
        return out
    out = ["1. On the iPhone, on this same Wi-Fi, open the link: the page connects to this relay."]
    if options.outbound == "pair":
        out.append("2. Pair in the page. When it says so, on the iPhone: Settings › Privacy & Security › Developer Mode › Pair with … (the page's name), and type the code the page shows.")
    else:
        out.append("2. The page opens Settings › Connection with this relay filled in: save it. It works on this LAN only: pairing, the iPhone on this network, and Apple's and the anisette servers through this device.")
    out.append("If the page shows its answer instead (a line that starts with siw-answer:), paste it here and press Enter.")
    out.append("Keep this running while the page uses it (Ctrl+C stops it).")
    return out


def show_link():
    """Prints the link, again whenever the LAN addresses change."""
    global shown_addresses
    if rtc is None:
        return None
    addrs = ([str(LOOP_ADDR)] if options.inbound == "self" else []) + link_addresses()
    if addrs == shown_addresses:
        return None
    first = shown_addresses is None
    shown_addresses = addrs
    if not addrs or (addrs == [str(LOOP_ADDR)] and options.inbound != "self"):
        say("No Wi-Fi or Ethernet address on a private network yet: join the iPhone's Wi-Fi. The link appears once there is one.")
        return None
    base = options.site.split("#", 1)[0]
    route = "#/devices?pair&relay=" if options.outbound == "pair" else "#/settings?relay="
    relay = ",".join("%s:%d" % (a, options.port) for a in addrs)
    store = "&store=relay" if storage_dir and options.outbound != "pair" else ""
    link = base + route + relay + "&rtc=" + rtc.state.param + store
    say("")
    say(profile_title())
    say(link)
    for s in steps():
        say(s)
    if storage_dir:
        where = (" (in the Files app: On My iPhone › %s › %s)" % (APP_NAME, os.path.relpath(storage_dir, ashell_documents()))
                 if IN_ASHELL and storage_dir.startswith(ashell_documents() + os.sep) else "")
        say("The page keeps its IPAs in %s%s, to reinstall apps without picking the file again." % (storage_dir, where))
    if options.outbound == "full":
        say("Everything is allowed (ALLOW_ALL, --allow-all or --out full): the page may connect to any host through this relay, this network's included. Go back to the usual rules when you no longer need it.")
    say("The link holds this relay's password and keeps working from run to run: share it only with your own devices."
        if options.fixed_ice else "The link holds this relay's password, for this run only: share it only with your own devices.")
    say("")
    if IN_ASHELL and options.browser and first:
        # a-Shell percent-encodes a URL with no % in it, "#" included, which
        # would break the link: a %3A for each ":" of relay= keeps it whole
        # (the page decodes the query).
        url = base + route + relay.replace(":", "%3A") + "&rtc=" + rtc.state.param + store
        try:
            subprocess.run(["internalbrowser", url], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as e:
            say("internalbrowser: %s" % e)
    return link


def start_storage():
    """Makes --store's folder; without one the page keeps no IPAs here."""
    global storage_dir
    d = options.store_dir
    if d is None:
        return
    try:
        os.makedirs(d, exist_ok=True)
    except OSError as e:
        say("Keeping no IPAs: can't make %s: %s." % (d, error_text(e)))
        return
    storage_dir = d


async def relink():
    while True:
        await asyncio.sleep(30)
        await rtc.rescan()
        show_link()


async def main_async():
    global rtc, loop, dnssd
    loop = asyncio.get_running_loop()
    dnssd = DnsSd()
    state = link_state()
    rtc = RtcServer(state, options.port)
    try:
        await rtc.start()
    except OSError as e:
        say("Can't start: can't listen on UDP port %d: %s. Is another relay running on this device?" % (options.port, error_text(e)))
        return 1
    if options.wg_on:
        start_wireguard()
    start_storage()
    show_link()
    log("Waiting for the page on UDP port %d…" % options.port)
    read_answers()
    stop = asyncio.Event()
    for sig in ("SIGINT", "SIGTERM"):
        try:
            loop.add_signal_handler(getattr(__import__("signal"), sig), stop.set)
        except (NotImplementedError, RuntimeError, ValueError, AttributeError):
            pass
    relinker = loop.create_task(relink())
    try:
        await stop.wait()
    finally:
        relinker.cancel()
        rtc.shutdown()
        await asyncio.sleep(0.3)
    return 0


def main():
    global options
    options = parse_options(sys.argv[1:])
    try:
        code = asyncio.run(main_async())
    except KeyboardInterrupt:
        code = 0
    sys.exit(code)


if __name__ == "__main__":
    main()

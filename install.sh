#!/bin/sh
# wispproxy in pairing mode, in place of Sideinstall Web's pairing helper:
# downloads the small build for this machine (wispproxy-lite, without the
# tailnet) from the latest release of https://github.com/sideinstall/WISPProxy,
# checks it against the release's SHA256SUMS, and runs it with --pairing.
# A site publishing Sideinstall Web serves this script as relay.sh, with its
# own address below, so the QR code opens that site. Options go to
# wispproxy, after --pairing:
#
#   curl -fsSL https://sideinstall.github.io/relay.sh | sh
#   curl -fsSL https://sideinstall.github.io/relay.sh | sh -s -- --rtc :50892
#   wget -qO- https://sideinstall.github.io/relay.sh | sh   # iSH, without curl
#
# In iSH (an x86 Linux App on the iPhone itself) it runs the 32-bit x86
# build and keeps iSH running in the background while Safari is in front.
#
# $WISPPROXY_BASE downloads from elsewhere (a file:// URL of a dist/ folder,
# to try a local build with curl).
set -eu

releases=https://github.com/sideinstall/WISPProxy/releases/latest/download
base="${WISPPROXY_BASE:-$releases}"
# The page the QR code opens (SideInstall's publish-site.sh fills this in).
site="${SIW_SITE:-https://sideinstall.github.io/}" # published-site
os=$(uname -s)
arch=$(uname -m)
# iSH: its kernel release ends in -ish; any 32-bit x86 Linux gets the same build.
ish=
case "$(uname -r)" in *-ish) ish=1 ;; esac
case "$arch" in i386 | i486 | i586 | i686) ish=1 ;; esac
[ -n "$ish" ] && os=Linux arch=i386
case "$os-$arch" in
  Linux-i386) file=wispproxy-lite-linux-i386 ;;
  Linux-x86_64 | Linux-amd64) file=wispproxy-lite-linux-x86_64 ;;
  Linux-aarch64 | Linux-arm64) file=wispproxy-lite-linux-aarch64 ;;
  Darwin-*) file=wispproxy-lite-macos ;;
  MINGW* | MSYS* | CYGWIN*)
    echo "On Windows, download $releases/wispproxy-lite-windows-x86_64.exe and double-click it." >&2
    exit 1
    ;;
  *)
    echo "No wispproxy build for $os $arch. With Go installed:" >&2
    echo "  go install -tags no_tailnet github.com/sideinstall/WISPProxy/cmd/wispproxy@latest && wispproxy --pairing" >&2
    exit 1
    ;;
esac

fetch() { # url, file
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    echo "Needs curl or wget." >&2
    exit 1
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | sed 's/^.*= *//'
  else
    echo "Needs sha256sum, shasum or openssl to check the download." >&2
    exit 1
  fi
}

bin="${TMPDIR:-/tmp}/sideinstall-wispproxy-lite"
fetch "$base/$file" "$bin.part"
fetch "$base/SHA256SUMS" "$bin.sums"
want=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$bin.sums")
rm -f "$bin.sums"
if [ -z "$want" ]; then
  rm -f "$bin.part"
  echo "SHA256SUMS of the release doesn't list $file." >&2
  exit 1
fi
got=$(sha256 "$bin.part")
if [ "$got" != "$want" ]; then
  rm -f "$bin.part"
  echo "$file doesn't match the release's SHA256SUMS (got $got, want $want); not running it." >&2
  exit 1
fi
chmod +x "$bin.part"
mv "$bin.part" "$bin"
SIW_SITE="$site"
export SIW_SITE
if [ -z "$ish" ]; then
  exec "$bin" --pairing "$@"
fi
# iSH stops when Safari comes to the front unless it reads the location.
echo "iSH: set iSH's Location access to Always (iOS Settings) so it keeps running beside Safari, and allow Local Network when asked." >&2
cat /dev/location >/dev/null 2>&1 &
keepalive=$!
trap 'kill "$keepalive" 2>/dev/null' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
"$bin" --pairing "$@"

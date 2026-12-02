#!/bin/sh
# wispproxy for Sideinstall Web: downloads the small build for this machine
# (wispproxy-lite, without the tailnet) from the latest release of
# https://github.com/sideinstall/WISPProxy, checks it against the release's
# SHA256SUMS, and runs it. By default it helps an iPhone on this machine's
# Wi-Fi: the page pairs and installs through it (--out sign --in lan). A
# site publishing Sideinstall Web serves this script as relay.sh, with its
# own address below, so the QR code opens that site. Options go to
# wispproxy:
#
#   curl -fsSL https://sideinstall.github.io/relay.sh | sh
#   curl -fsSL https://sideinstall.github.io/relay.sh | sh -s -- --out pair
#   wget -qO- https://sideinstall.github.io/relay.sh | sh   # iSH, without curl
#
# For the device it runs on alone, as on an iPhone in iSH (an x86 Linux
# App): `sh -s -- --in self`. The page in Safari on that device then pairs
# and installs onto it through LocalDevVPN. With --in self it keeps the
# build in ~/.local/bin and offers to start the relay whenever the shell
# opens.
#
# --keepalive <method> is for this script, not wispproxy: how the App it
# runs in keeps running while Safari is in front, which each App does its
# own way. ish: read iSH's /dev/location in the background (iSH's Location
# access set to Always). none, the default: nothing, as on an iPad with the
# App and Safari side by side, or on a computer.
#
#   wget -qO- https://sideinstall.github.io/relay.sh | sh -s -- --in self --keepalive ish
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
case "$os-$arch" in
  Linux-i386 | Linux-i486 | Linux-i586 | Linux-i686) file=wispproxy-lite-linux-i386 ;;
  Linux-x86_64 | Linux-amd64) file=wispproxy-lite-linux-x86_64 ;;
  Linux-aarch64 | Linux-arm64) file=wispproxy-lite-linux-aarch64 ;;
  Darwin-*) file=wispproxy-lite-macos ;;
  MINGW* | MSYS* | CYGWIN*)
    echo "On Windows, download $releases/wispproxy-lite-windows-x86_64.exe and double-click it." >&2
    exit 1
    ;;
  *)
    echo "No wispproxy build for $os $arch. With Go installed:" >&2
    echo "  go install -tags no_tailnet github.com/sideinstall/WISPProxy/cmd/wispproxy@latest && wispproxy" >&2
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

# --keepalive <method> comes out of the options; the rest go to wispproxy.
keepalive=
n=$#
while [ "$n" -gt 0 ]; do
  a=$1
  shift
  n=$((n - 1))
  case "$a" in
    --keepalive=*) keepalive=${a#--keepalive=} ;;
    --keepalive)
      if [ "$n" -eq 0 ]; then
        echo "--keepalive needs a method: ish or none." >&2
        exit 2
      fi
      keepalive=$1
      shift
      n=$((n - 1))
      ;;
    *) set -- "$@" "$a" ;;
  esac
done
case "$keepalive" in
  "" | none) keepalive= ;;
  ish)
    if [ ! -e /dev/location ]; then
      echo "--keepalive ish reads iSH's /dev/location, which isn't here: this isn't iSH." >&2
      exit 2
    fi
    ;;
  *)
    echo "No --keepalive method $keepalive: there are ish and none." >&2
    exit 2
    ;;
esac

# --in self: the relay is for this device alone, kept to start again.
self=
prev=
for a in "$@"; do
  case "$prev $a" in "--in self" | *" --in=self") self=1 ;; esac
  prev=$a
done
bin="${TMPDIR:-/tmp}/sideinstall-wispproxy-lite"
if [ -n "$self" ]; then
  mkdir -p "$HOME/.local/bin"
  bin="$HOME/.local/bin/wispproxy"
  if pgrep -f "$bin" >/dev/null 2>&1; then
    echo "wispproxy is running already (started when the shell opened). Its link, which keeps working:" >&2
    grep -o "https://[^ ]*rtc=[^ ]*" "$HOME/.wispproxy.log" 2>/dev/null | tail -n 1 >&2
    exit 0
  fi
fi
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
# --in self: offer to start the relay whenever the shell opens (the script
# came through a pipe, so the answer comes from the terminal).
quote() { printf "'%s'" "$(printf %s "$1" | sed "s/'/'\\\\''/g")"; }
if [ -n "$self" ]; then
  profile="$HOME/.profile"
  marker="# >>> wispproxy (Sideinstall Web) >>>"
  if ! grep -qF "$marker" "$profile" 2>/dev/null && [ -r /dev/tty ]; then
    printf "Start the relay whenever this shell opens? [Y/n] " >&2
    read -r answer </dev/tty || answer=n
    case "$answer" in
      [nN]*) ;;
      *)
        args=
        for a in "$@"; do args="$args $(quote "$a")"; done
        {
          echo
          echo "$marker"
          echo "# Starts the relay for Safari when the shell opens. Delete these lines to stop that."
          echo "if ! pgrep -f $(quote "$bin") >/dev/null 2>&1; then"
          if [ "$keepalive" = ish ]; then
            echo "  cat /dev/location >/dev/null 2>&1 &"
          fi
          echo "  SIW_SITE=$(quote "$site") nohup $(quote "$bin")$args >>\"\$HOME/.wispproxy.log\" 2>&1 &"
          echo "  echo \"wispproxy is running for Safari (log: ~/.wispproxy.log)\""
          echo "fi"
          echo "# <<< wispproxy (Sideinstall Web) <<<"
        } >>"$profile"
        echo "Added to $profile: the relay starts whenever the shell opens. Delete the wispproxy lines there to stop that." >&2
        ;;
    esac
  fi
  echo "Connect LocalDevVPN before installing apps." >&2
fi
if [ -z "$keepalive" ]; then
  exec "$bin" "$@"
fi
# --keepalive ish: iSH stops when Safari comes to the front unless it reads
# the location.
echo "iSH: set iSH's Location access to Always (iOS Settings) so it keeps running beside Safari, and allow Local Network when asked." >&2
cat /dev/location >/dev/null 2>&1 &
reader=$!
trap 'kill "$reader" 2>/dev/null' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
"$bin" "$@"

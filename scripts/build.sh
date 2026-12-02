#!/bin/sh
# Builds wispproxy's release assets into dist/, as the release workflow
# does (.github/workflows/release.yml), and their SHA256SUMS:
#   wispproxy-linux-x86_64, wispproxy-linux-aarch64      static (CGO off)
#   wispproxy-macos                                      universal (Apple silicon and Intel), on a Mac only (lipo)
#   wispproxy-windows-x86_64.exe                         Windows 10/11 (ARM ones run it emulated)
# and the same as wispproxy-lite-*: built with -tags no_tailnet, without
# tsnet, for the Sideinstall Web relay (install.sh runs it), plus
#   wispproxy-lite-linux-i386                            32-bit x86 Linux, for iSH on an iPhone
# Local paths stay out of the binaries (-trimpath), and symbols are stripped.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/dist"
rm -rf "$out"
mkdir -p "$out"
cd "$root"

build() { # GOOS, GOARCH, tags, output
  env CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -trimpath -ldflags="-s -w" -tags "$3" -o "$4" ./cmd/wispproxy
}

for variant in full lite; do
  name=wispproxy
  tags=""
  if [ "$variant" = lite ]; then
    name=wispproxy-lite
    tags=no_tailnet
  fi
  build linux amd64 "$tags" "$out/$name-linux-x86_64"
  build linux arm64 "$tags" "$out/$name-linux-aarch64"
  if [ "$variant" = lite ]; then
    build linux 386 "$tags" "$out/$name-linux-i386"
  fi
  build windows amd64 "$tags" "$out/$name-windows-x86_64.exe"
  if [ "$variant" = lite ]; then
    # The same program under another name: double-clicked, it pairs only
    # (main.go's namedDefaults). One file, so SmartScreen's reputation is
    # shared.
    cp "$out/$name-windows-x86_64.exe" "$out/$name-windows-x86_64-pair.exe"
  fi
  if command -v lipo >/dev/null 2>&1; then
    build darwin arm64 "$tags" "$out/$name-macos-arm64"
    build darwin amd64 "$tags" "$out/$name-macos-x86_64"
    lipo -create -output "$out/$name-macos" "$out/$name-macos-arm64" "$out/$name-macos-x86_64"
    rm "$out/$name-macos-arm64" "$out/$name-macos-x86_64"
  else
    echo "no lipo (not on a Mac): skipping $name-macos" >&2
  fi
done

cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum wispproxy* > SHA256SUMS
else
  shasum -a 256 wispproxy* > SHA256SUMS
fi
ls -l wispproxy* | awk '{ printf "%-36s %6.1f MB\n", $NF, $5 / 1048576 }'

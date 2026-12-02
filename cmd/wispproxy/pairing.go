package main

// What a proxy serving only the WebRTC entry prints for people, not for a
// log: what to do, the QR code to scan and the link. --out pair lets a
// page pair an iPhone on this host's LAN (in place of the old pairing
// helper); --out sign is the page's connection, to pair and install.

import (
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/sideinstall/WISPProxy/rtc"
	"github.com/sideinstall/WISPProxy/server"
)

// firewallHint is what to do when Windows asks about the proxy listening.
const firewallHint = "If Windows asks whether to allow wispproxy on networks, allow it (private networks is enough)."

// printIntro says what the proxy does, before it starts: out is --out.
func printIntro(w io.Writer, out string) {
	switch out {
	case server.OutboundPair:
		fmt.Fprintf(w, "wispproxy %s: a page pairs an iPhone on this network through this computer.\n", server.Version)
		fmt.Fprintln(w, "It lets the page listen for the iPhone and announce itself here, and connects nowhere else (--out pair).")
	default:
		fmt.Fprintf(w, "wispproxy %s: a page pairs an iPhone on this network and installs apps onto it through this computer.\n", server.Version)
		fmt.Fprintln(w, "It lets the page reach the iPhone's own ports and Apple's servers (--out sign).")
		if out == server.OutboundFull {
			fmt.Fprintln(w, "--out full: the page may connect anywhere through it. That is for debugging; don't leave it running.")
		}
	}
	if runtime.GOOS == "windows" {
		fmt.Fprintln(w, firewallHint)
	}
	fmt.Fprintln(w)
}

// printLinkSteps prints the steps, the link's QR code and the link. pair:
// --out pair (the link opens the pairing page; else the page takes this
// computer as its connection); again: the addresses changed since the last
// one; ephemeral: the link works for this run only; answers: a page's
// answer may be pasted.
func printLinkSteps(w io.Writer, link string, pair, again, ephemeral, answers bool) {
	if again {
		fmt.Fprintln(w, "This computer's addresses changed. Scan this new QR code instead:")
	} else {
		if pair {
			fmt.Fprintln(w, "To pair an iPhone:")
		} else {
			fmt.Fprintln(w, "To pair an iPhone and install apps onto it:")
		}
		fmt.Fprintln(w, "  1. Keep this window open, with this computer on the iPhone's Wi-Fi.")
		if pair {
			fmt.Fprintln(w, "  2. Scan this QR code with the iPhone's camera. It opens the page, which connects to this computer:")
		} else {
			fmt.Fprintln(w, "  2. Scan this QR code with the iPhone's camera. It opens the page, which takes this computer as its")
			fmt.Fprintln(w, "     connection (Settings › Connection):")
		}
	}
	fmt.Fprintln(w)
	color := false
	if f, ok := w.(*os.File); ok {
		color = colors(f)
	}
	if qr, err := rtc.QR(link, color); err == nil {
		fmt.Fprint(w, qr)
	}
	fmt.Fprintln(w, link)
	fmt.Fprintln(w)
	if again {
		return
	}
	if pair {
		fmt.Fprintln(w, "  3. On the iPhone, open Settings › Privacy & Security › Developer Mode and tap")
		fmt.Fprintln(w, "     \"Pair with …\" (the name the page announces).")
		fmt.Fprintln(w, "  4. Type the code the page shows.")
	} else {
		fmt.Fprintln(w, "  3. Pair: in the page, Devices › Add an iPhone › Wireless Pair › Direct; then on the iPhone, Settings ›")
		fmt.Fprintln(w, "     Privacy & Security › Developer Mode › \"Pair with …\", and type the code the page shows.")
		fmt.Fprintln(w, "  4. Install apps from the page.")
	}
	fmt.Fprintln(w)
	if answers {
		fmt.Fprintln(w, answerHint)
	}
	if ephemeral {
		fmt.Fprintln(w, "The link holds a password for this run only: each start makes a new QR code (--ice random).")
	} else {
		fmt.Fprintln(w, "The link holds a password and keeps working across restarts (--ice fixed): share it only with your own devices.")
	}
	fmt.Fprintln(w, "Ctrl+C, or closing this window, stops it.")
	fmt.Fprintln(w)
}

// printNoAddress says why there is no QR code yet.
func printNoAddress(w io.Writer) {
	fmt.Fprintln(w, "This computer isn't on a Wi-Fi or wired network with a private IPv4 address yet, so there's no QR code.")
	fmt.Fprintln(w, "Connect it to the iPhone's Wi-Fi; the QR code appears within 30 seconds.")
	fmt.Fprintln(w)
}

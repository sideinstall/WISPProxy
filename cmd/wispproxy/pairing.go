package main

// Pairing mode (--pairing, docs/sockets.md): a proxy that only lets a page
// pair an iPhone on this host's LAN, in place of the old pairing helper
// (sideinstall/PairingHelper). It prints for people, not for a log: what to
// do, the QR code to scan and the link.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/rtc"
	"github.com/sideinstall/WISPProxy/server"
)

// pairingRTC is --pairing's WebRTC entry: the pairing helper's page port.
const pairingRTC = ":50891"

// pairingConfig is --pairing's config: the pairing template alone, with
// the default limits and no origins (there is no WebSocket).
func pairingConfig() (*config.Config, error) {
	if _, ok := config.Lookup("pairing"); !ok {
		return nil, errors.New("--pairing: the pairing template isn't built into this proxy (it was built with -tags no_pairing_template)")
	}
	return config.Parse(`templates = ["pairing"]`)
}

// firewallHint is what to do when Windows asks about the proxy listening.
const firewallHint = "If Windows asks whether to allow wispproxy on networks, allow it (private networks is enough)."

// printPairingIntro says what pairing mode is, before it starts.
func printPairingIntro(w io.Writer) {
	fmt.Fprintf(w, "wispproxy %s, pairing mode: a page pairs an iPhone on this network through this computer.\n", server.Version)
	fmt.Fprintln(w, "It lets the page listen for the iPhone and announce itself here, and connects nowhere else.")
	if runtime.GOOS == "windows" {
		fmt.Fprintln(w, firewallHint)
	}
	fmt.Fprintln(w)
}

// printPairingLink prints the steps to pair, the link's QR code and the
// link. again: the addresses changed since the last one; ephemeral: the
// link works for this run only; answers: a page's answer may be pasted.
func printPairingLink(w io.Writer, link string, again, ephemeral, answers bool) {
	if again {
		fmt.Fprintln(w, "This computer's addresses changed. Scan this new QR code instead:")
	} else {
		fmt.Fprintln(w, "To pair an iPhone:")
		fmt.Fprintln(w, "  1. Keep this window open, with this computer on the iPhone's Wi-Fi.")
		fmt.Fprintln(w, "  2. Scan this QR code with the iPhone's camera. It opens the page, which connects to this computer:")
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
	fmt.Fprintln(w, "  3. On the iPhone, open Settings › Privacy & Security › Developer Mode and tap")
	fmt.Fprintln(w, "     \"Pair with …\" (the name the page announces).")
	fmt.Fprintln(w, "  4. Type the code the page shows.")
	fmt.Fprintln(w)
	if answers {
		fmt.Fprintln(w, answerHint)
	}
	if ephemeral {
		fmt.Fprintln(w, "The link holds a password for this run only: each start makes a new QR code.")
	} else {
		fmt.Fprintln(w, "The link holds a password: share it only with your own devices.")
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

package main

// The three settings of a proxy that serves pages over WebRTC:
//   - --out, what it does for them: pair (a TCP listener and mDNS, and it
//     connects nowhere), sign (pairing, and the device's ports and Apple's
//     hosts, to install), full (anything anywhere, for debugging); or
//     --config for one's own rules.
//   - --in, whom it serves: self (this host itself), lan (local addresses),
//     or CIDRs.
//   - --ice, its username, password and certificate: random (new on every
//     start) or fixed (kept, so its link keeps working); fixed by default
//     only for --in self, whose link no one else can use.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/sideinstall/WISPProxy/config"
	"github.com/sideinstall/WISPProxy/netif"
	"github.com/sideinstall/WISPProxy/server"
)

// pairingRTC is the WebRTC entry's address when nothing else is served.
const pairingRTC = ":50891"

// onDeviceAddr is where LocalDevVPN loops a device's own traffic back to
// it: a proxy on the device reaches the device's own services there, and a
// page on the device reaches the proxy there, on every network.
const onDeviceAddr = "10.7.0.1"

// devicePorts are a device's pairing and tunnel listeners (iOS hands them
// out upward from 49152), without lockdownd's 62078, which this project
// never uses.
var devicePorts = []string{"49152-62077", "62079-65535"}

// signAddrs are where --out sign reaches a device besides the tailnet (in
// the sideinstall template): this device through LocalDevVPN, and an
// iPhone on the LAN.
var signAddrs = []string{onDeviceAddr + "/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}

// namedDefaults are the settings a program's file name asks for when it
// is started with no arguments (double-clicked): "-pair" in the name is
// --out pair, "-self" is --in self. One build serves under several names,
// such as wispproxy-lite-windows-x86_64-pair.exe; a browser's " (1)" after a
// second download doesn't matter.
func namedDefaults(path string) []string {
	name := strings.ToLower(filepath.Base(path))
	var args []string
	if strings.Contains(name, "-pair") {
		args = append(args, "--out", server.OutboundPair)
	}
	if strings.Contains(name, "-self") {
		args = append(args, "--in", server.InboundSelf)
	}
	return args
}

// watchHostSubnets keeps config's host subnets (the networks this host's
// interfaces are on, local too) current until ctx ends; nothing where the
// interfaces can't be listed (iSH, Termux).
func watchHostSubnets(ctx context.Context) {
	note := func() {
		list, err := netif.List()
		if err != nil {
			config.SetHostSubnets(nil)
			return
		}
		var nets []netip.Prefix
		for _, i := range list {
			nets = append(nets, i.Addrs...)
		}
		config.SetHostSubnets(nets)
	}
	note()
	go func() {
		t := time.NewTicker(rescanEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				note()
			}
		}
	}()
}

// outboundConfig is the config for --out.
func outboundConfig(out string) (*config.Config, error) {
	need := func(name string) error {
		if _, ok := config.Lookup(name); !ok {
			return fmt.Errorf("--out %s: the %s template isn't built into this proxy (it was built with -tags no_%s_template)", out, name, name)
		}
		return nil
	}
	switch out {
	case server.OutboundPair:
		if err := need("pairing"); err != nil {
			return nil, err
		}
		return config.Parse(`templates = ["pairing"]`)
	case server.OutboundSign, server.OutboundFull:
		if err := need("sideinstall"); err != nil {
			return nil, err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# wispproxy --out %s\ntemplates = [\"sideinstall\"]\n", out)
		for _, cidr := range signAddrs {
			fmt.Fprintf(&b, "[[allow.tailnet]]\ncidr = %q\nports = [%q, %q]\n", cidr, devicePorts[0], devicePorts[1])
		}
		cfg, err := config.Parse(b.String())
		if err != nil {
			return nil, err
		}
		cfg.AllowAll = out == server.OutboundFull
		// An iPhone on this host's own network, wherever that is: a campus
		// Wi-Fi may hand out public addresses.
		for _, text := range devicePorts {
			r, err := config.ParsePortRange(text)
			if err != nil {
				return nil, err
			}
			cfg.HostSubnetPorts = append(cfg.HostSubnetPorts, r)
		}
		return cfg, nil
	}
	return nil, errors.New("--out: give pair, sign or full")
}

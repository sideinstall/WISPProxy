//go:build no_tailnet

package main

import (
	"os/exec"
	"strings"
	"testing"
)

// Without the tailnet, --tailnet and --exit-node say so.
func TestNoTailnet(t *testing.T) {
	for _, args := range [][]string{{"--tailnet"}, {"--exit-node", "exit1"}, {"--tailnet", "--exit-node", "exit1"}} {
		_, err := parse(t, args...)
		if err == nil || !strings.Contains(err.Error(), "not in this build") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := newTailnetNode(&flags{tailnet: true}); err == nil {
		t.Error("a tailnet node")
	}
	if _, err := parse(t, "--out", "pair"); err != nil {
		t.Error(err)
	}
}

// ...and tsnet isn't in the binary at all.
func TestNoTailscalePackages(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	out, err := exec.Command(gobin, "list", "-deps", "-tags", "no_tailnet", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.HasPrefix(pkg, "tailscale.com/") || strings.HasPrefix(pkg, "gvisor.dev/") {
			t.Fatalf("the no_tailnet build has %s", pkg)
		}
	}
}

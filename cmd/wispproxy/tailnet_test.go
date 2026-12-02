//go:build !no_tailnet

package main

import "testing"

func TestTailnetFlags(t *testing.T) {
	f, err := parse(t, "--tailnet", "--exit-node", "exit1")
	if err != nil || !f.tailnet || f.exitNode != "exit1" {
		t.Errorf("%v %v", f, err)
	}
}

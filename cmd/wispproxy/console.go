package main

import (
	"bufio"
	"fmt"
	"os"

	"golang.org/x/term"
)

// waitOnError is set when the proxy was started with no arguments at all,
// as a double-click on Windows does: the console window is its own and
// closes when it exits, so an error waits for Enter first.
var waitOnError bool

// exit ends the program with code, after waiting for Enter on an error
// when waitOnError is set and someone is at the terminal.
func exit(code int) {
	if code != 0 && waitOnError && isTerminal(os.Stdin) {
		fmt.Fprint(os.Stderr, "Press Enter to close this window.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(code)
}

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// colors reports whether f takes ANSI colors: a terminal (a Windows console
// gets them turned on), unless NO_COLOR is set or TERM is dumb.
func colors(f *os.File) bool {
	if !isTerminal(f) || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return enableColors(f)
}

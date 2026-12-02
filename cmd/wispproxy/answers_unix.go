//go:build unix

package main

import (
	"errors"
	"os/signal"
	"syscall"
)

// readFromBackground lets a background job's reads of its terminal fail
// (EIO) instead of stopping the proxy (SIGTTIN), so `wispproxy … &` keeps
// running while it reads answers.
func readFromBackground() { signal.Ignore(syscall.SIGTTIN) }

// readPaused reports a read that failed because the proxy is a background
// job of its terminal: it works again once in the foreground.
func readPaused(err error) bool { return errors.Is(err, syscall.EIO) }

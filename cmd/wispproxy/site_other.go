//go:build !windows

package main

// downloadedFrom: only Windows records where a file came from in a way a
// program can read.
func downloadedFrom() (string, bool) { return "", false }

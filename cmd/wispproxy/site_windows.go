package main

import "os"

// downloadedFrom reads the site this exe was downloaded from out of its
// Zone.Identifier, an NTFS alternate data stream the browser writes.
func downloadedFrom() (string, bool) {
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	text, err := os.ReadFile(exe + ":Zone.Identifier")
	if err != nil {
		return "", false
	}
	return fromZoneIdentifier(string(text))
}

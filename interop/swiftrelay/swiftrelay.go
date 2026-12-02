// Package swiftrelay holds the tests of the Swift relay
// (swift/wisp-relay.swift): its embedded allow.internet rules against
// templates/sideinstall.toml, and, with SWIFT_RELAY=1 on macOS, the relay
// itself, built with swiftc and driven over WebRTC as the page drives it.
//
//	go test ./interop/swiftrelay/                         # the host list only
//	SWIFT_RELAY=1 go test -v -timeout 10m ./interop/swiftrelay/
//
// The second one sends real Bonjour registrations on this Mac's LAN for a
// few seconds (a test service type, not the pairing one) and withdraws them.
package swiftrelay

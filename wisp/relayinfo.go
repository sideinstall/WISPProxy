package wisp

// The relay information extension (docs/sockets.md): what a page used to
// ask over HTTP (/api/peers, /api/status) in the Wisp session itself, so it
// works the same over a WebSocket and over WebRTC. A Wisp v2 extension in
// the private range, used only when both sides list it in their INFO.

// ExtRelayInfo is the relay information extension's ID; its INFO payload is
// one byte, the version (RelayInfoVersion).
const (
	ExtRelayInfo     byte = 0xF1
	RelayInfoVersion byte = 1
)

// Packet types the relay information extension adds, both on stream 0:
// empty from the client (a request), JSON from the server. Answers come in
// the order of the requests.
const (
	TypePeers  byte = 0xF5 // the hosts a page could pick as a device's address
	TypeStatus byte = 0xF6 // what the relay is and how it is set up
)

// RelayInfo is the relay information extension's INFO record.
func RelayInfo() Extension {
	return Extension{ID: ExtRelayInfo, Data: []byte{RelayInfoVersion}}
}

// HasRelayInfo reports whether an INFO lists the relay information
// extension, version 1.
func (i Info) HasRelayInfo() bool {
	for _, e := range i.Extensions {
		if e.ID == ExtRelayInfo && len(e.Data) >= 1 && e.Data[0] == RelayInfoVersion {
			return true
		}
	}
	return false
}

// MarshalPeers builds a PEERS packet: empty from the client, the JSON list
// from the server.
func MarshalPeers(payload []byte) []byte {
	return Packet{Type: TypePeers, Stream: 0, Payload: payload}.Marshal()
}

// MarshalStatus builds a STATUS packet: empty from the client, the JSON
// status from the server.
func MarshalStatus(payload []byte) []byte {
	return Packet{Type: TypeStatus, Stream: 0, Payload: payload}.Marshal()
}

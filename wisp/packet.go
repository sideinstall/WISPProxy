// Package wisp encodes and decodes Wisp protocol packets
// (https://github.com/MercuryWorkshop/wisp-protocol): TCP and UDP streams
// multiplexed over one WebSocket, one packet per binary message.
//
// Every packet is a type byte, a little-endian uint32 stream ID and a payload
// that fills the rest of the message. sockets.go adds the socket extension's
// stream and packet types, relayinfo.go the relay information extension's
// (docs/sockets.md).
package wisp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// Packet types.
const (
	TypeConnect  byte = 0x01
	TypeData     byte = 0x02
	TypeContinue byte = 0x03
	TypeClose    byte = 0x04
	TypeInfo     byte = 0x05 // Wisp v2 handshake
)

// Stream types in a CONNECT packet.
const (
	StreamTCP byte = 0x01
	StreamUDP byte = 0x02
)

// Close reasons.
const (
	ReasonUnknown        byte = 0x01
	ReasonVoluntary      byte = 0x02 // normal close, like a FIN or a reset from one side
	ReasonNetworkError   byte = 0x03
	ReasonIncompatible   byte = 0x04 // v2 handshake: incompatible extensions
	ReasonInvalid        byte = 0x41 // stream creation failed: invalid information
	ReasonUnreachable    byte = 0x42 // stream creation failed: destination unreachable
	ReasonConnectTimeout byte = 0x43 // stream creation timed out: destination didn't respond
	ReasonRefused        byte = 0x44 // stream creation failed: destination refused the connection
	ReasonDataTimeout    byte = 0x47 // TCP data transfer timed out
	ReasonBlocked        byte = 0x48 // destination blocked by the server's policy
	ReasonThrottled      byte = 0x49 // throttled by the server
	ReasonClientError    byte = 0x81 // client hit an unexpected error
)

// Wisp v2 extension IDs.
const (
	ExtUDP               byte = 0x01
	ExtPasswordAuth      byte = 0x02
	ExtKeyAuth           byte = 0x03
	ExtMOTD              byte = 0x04
	ExtStreamOpenConfirm byte = 0x05 // server sends CONTINUE once a stream's socket is up
)

// HeaderLen is the size of the type byte and stream ID.
const HeaderLen = 5

// Packet is one decoded Wisp packet. Payload aliases the decoded message.
type Packet struct {
	Type    byte
	Stream  uint32
	Payload []byte
}

var errShort = errors.New("wisp: packet shorter than its header")

// Parse decodes a packet from one WebSocket message.
func Parse(msg []byte) (Packet, error) {
	if len(msg) < HeaderLen {
		return Packet{}, errShort
	}
	return Packet{Type: msg[0], Stream: binary.LittleEndian.Uint32(msg[1:5]), Payload: msg[HeaderLen:]}, nil
}

// Marshal encodes the packet into a new message.
func (p Packet) Marshal() []byte {
	b := make([]byte, HeaderLen+len(p.Payload))
	PutHeader(b, p.Type, p.Stream)
	copy(b[HeaderLen:], p.Payload)
	return b
}

// PutHeader writes the type and stream ID into b[:5], so a payload read
// straight into b[5:] can be sent without a copy.
func PutHeader(b []byte, typ byte, stream uint32) {
	b[0] = typ
	binary.LittleEndian.PutUint32(b[1:5], stream)
}

// Connect is a CONNECT packet's payload.
type Connect struct {
	StreamType byte
	Port       uint16
	Host       string
}

// ParseConnect decodes a CONNECT payload.
func ParseConnect(payload []byte) (Connect, error) {
	if len(payload) < 3 {
		return Connect{}, errors.New("wisp: CONNECT payload too short")
	}
	host := payload[3:]
	if !utf8.Valid(host) {
		return Connect{}, errors.New("wisp: CONNECT host isn't UTF-8")
	}
	return Connect{
		StreamType: payload[0],
		Port:       binary.LittleEndian.Uint16(payload[1:3]),
		Host:       string(host),
	}, nil
}

// MarshalConnect builds a CONNECT packet.
func MarshalConnect(stream uint32, c Connect) []byte {
	b := make([]byte, HeaderLen+3+len(c.Host))
	PutHeader(b, TypeConnect, stream)
	b[5] = c.StreamType
	binary.LittleEndian.PutUint16(b[6:8], c.Port)
	copy(b[8:], c.Host)
	return b
}

// MarshalData builds a DATA packet.
func MarshalData(stream uint32, data []byte) []byte {
	return Packet{Type: TypeData, Stream: stream, Payload: data}.Marshal()
}

// MarshalContinue builds a CONTINUE packet: how many more DATA packets the
// server can buffer for the stream.
func MarshalContinue(stream uint32, remaining uint32) []byte {
	b := make([]byte, HeaderLen+4)
	PutHeader(b, TypeContinue, stream)
	binary.LittleEndian.PutUint32(b[5:], remaining)
	return b
}

// ParseContinue decodes a CONTINUE payload.
func ParseContinue(payload []byte) (uint32, error) {
	if len(payload) < 4 {
		return 0, errors.New("wisp: CONTINUE payload too short")
	}
	return binary.LittleEndian.Uint32(payload), nil
}

// MarshalClose builds a CLOSE packet.
func MarshalClose(stream uint32, reason byte) []byte {
	return []byte{TypeClose, byte(stream), byte(stream >> 8), byte(stream >> 16), byte(stream >> 24), reason}
}

// ParseClose decodes a CLOSE payload.
func ParseClose(payload []byte) (byte, error) {
	if len(payload) < 1 {
		return 0, errors.New("wisp: CLOSE payload too short")
	}
	return payload[0], nil
}

// Extension is one extension record in an INFO packet.
type Extension struct {
	ID   byte
	Data []byte
}

// Info is a Wisp v2 INFO packet's payload.
type Info struct {
	Major, Minor byte
	Extensions   []Extension
}

// MarshalInfo builds an INFO packet (always on stream 0).
func MarshalInfo(info Info) []byte {
	n := HeaderLen + 2
	for _, e := range info.Extensions {
		n += 5 + len(e.Data)
	}
	b := make([]byte, n)
	PutHeader(b, TypeInfo, 0)
	b[5], b[6] = info.Major, info.Minor
	off := 7
	for _, e := range info.Extensions {
		b[off] = e.ID
		binary.LittleEndian.PutUint32(b[off+1:], uint32(len(e.Data)))
		copy(b[off+5:], e.Data)
		off += 5 + len(e.Data)
	}
	return b
}

// ParseInfo decodes an INFO payload.
func ParseInfo(payload []byte) (Info, error) {
	if len(payload) < 2 {
		return Info{}, errors.New("wisp: INFO payload too short")
	}
	info := Info{Major: payload[0], Minor: payload[1]}
	rest := payload[2:]
	for len(rest) > 0 {
		if len(rest) < 5 {
			return Info{}, errors.New("wisp: truncated INFO extension header")
		}
		size := binary.LittleEndian.Uint32(rest[1:5])
		if uint64(size) > uint64(len(rest)-5) {
			return Info{}, fmt.Errorf("wisp: INFO extension 0x%02x claims %d bytes, %d left", rest[0], size, len(rest)-5)
		}
		info.Extensions = append(info.Extensions, Extension{ID: rest[0], Data: rest[5 : 5+size]})
		rest = rest[5+size:]
	}
	return info, nil
}

// Has reports whether the INFO lists an extension.
func (i Info) Has(id byte) bool {
	for _, e := range i.Extensions {
		if e.ID == id {
			return true
		}
	}
	return false
}

// ReasonString names a close reason, for logs.
func ReasonString(reason byte) string {
	switch reason {
	case ReasonUnknown:
		return "unknown"
	case ReasonVoluntary:
		return "closed"
	case ReasonNetworkError:
		return "network error"
	case ReasonIncompatible:
		return "incompatible extensions"
	case ReasonInvalid:
		return "invalid"
	case ReasonUnreachable:
		return "unreachable"
	case ReasonConnectTimeout:
		return "timeout"
	case ReasonRefused:
		return "refused"
	case ReasonDataTimeout:
		return "data timeout"
	case ReasonBlocked:
		return "blocked"
	case ReasonThrottled:
		return "throttled"
	case ReasonClientError:
		return "client error"
	}
	return fmt.Sprintf("reason 0x%02x", reason)
}

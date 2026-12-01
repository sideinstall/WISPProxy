package wisp

// The socket extension (docs/sockets.md): TCP listeners and unconnected UDP
// sockets on the server's host. A Wisp v2 extension in the private range,
// used only when both sides list it in their INFO.

import (
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf8"
)

// ExtSockets is the socket extension's ID; its INFO payload is one byte,
// the version (SocketsVersion).
const (
	ExtSockets     byte = 0xF0
	SocketsVersion byte = 1
)

// Stream types the socket extension adds to CONNECT. Host and port are the
// local address and port to bind; "" is the unspecified address, port 0 lets
// the system pick.
const (
	StreamTCPListener byte = 0xF1
	StreamUDPSocket   byte = 0xF2
)

// Packet types the socket extension adds.
const (
	TypeBound      byte = 0xF1 // server → client, on a listener or socket: what was bound
	TypeAccept     byte = 0xF2 // server → client, on a listener: a new connection's stream
	TypeSockopt    byte = 0xF3 // client → server, on a socket: an option
	TypeInterfaces byte = 0xF4 // on stream 0: empty from the client, JSON from the server
)

// SOCKOPT options.
const (
	OptMulticastInterface byte = 0x01 // UTF-8: interface name, one of its IPv4 addresses, or "*"
	OptMulticastTTL       byte = 0x02 // u8
	OptJoinGroup          byte = 0x03 // UTF-8: group, optionally "%" and an interface name or "*"
	OptMulticastLoopback  byte = 0x04 // u8, 0 or 1
)

// ServerStreamBit is set in the IDs of streams the server opens (accepted
// connections). Clients never use such IDs.
const ServerStreamBit uint32 = 0x80000000

// SocketsInfo is the socket extension's INFO record.
func SocketsInfo() Extension {
	return Extension{ID: ExtSockets, Data: []byte{SocketsVersion}}
}

// HasSockets reports whether an INFO lists the socket extension, version 1.
func (i Info) HasSockets() bool {
	for _, e := range i.Extensions {
		if e.ID == ExtSockets && len(e.Data) >= 1 && e.Data[0] == SocketsVersion {
			return true
		}
	}
	return false
}

// MarshalBound builds a BOUND packet: the bound port, then the addresses
// it can be reached on, comma-separated.
func MarshalBound(stream uint32, port uint16, addrs []string) []byte {
	list := strings.Join(addrs, ",")
	b := make([]byte, HeaderLen+2+len(list))
	PutHeader(b, TypeBound, stream)
	binary.LittleEndian.PutUint16(b[5:7], port)
	copy(b[7:], list)
	return b
}

// ParseBound decodes a BOUND payload.
func ParseBound(payload []byte) (port uint16, addrs []string, err error) {
	if len(payload) < 2 {
		return 0, nil, errors.New("wisp: BOUND payload too short")
	}
	if !utf8.Valid(payload[2:]) {
		return 0, nil, errors.New("wisp: BOUND addresses aren't UTF-8")
	}
	if len(payload) > 2 {
		addrs = strings.Split(string(payload[2:]), ",")
	}
	return binary.LittleEndian.Uint16(payload), addrs, nil
}

// Accept is an ACCEPT packet's payload.
type Accept struct {
	Stream uint32 // the new stream's ID (ServerStreamBit set)
	Port   uint16 // the peer's port
	Addr   string // the peer's address
}

// MarshalAccept builds an ACCEPT packet on a listener's stream.
func MarshalAccept(listener uint32, a Accept) []byte {
	b := make([]byte, HeaderLen+6+len(a.Addr))
	PutHeader(b, TypeAccept, listener)
	binary.LittleEndian.PutUint32(b[5:9], a.Stream)
	binary.LittleEndian.PutUint16(b[9:11], a.Port)
	copy(b[11:], a.Addr)
	return b
}

// ParseAccept decodes an ACCEPT payload.
func ParseAccept(payload []byte) (Accept, error) {
	if len(payload) < 6 {
		return Accept{}, errors.New("wisp: ACCEPT payload too short")
	}
	if !utf8.Valid(payload[6:]) {
		return Accept{}, errors.New("wisp: ACCEPT address isn't UTF-8")
	}
	return Accept{
		Stream: binary.LittleEndian.Uint32(payload),
		Port:   binary.LittleEndian.Uint16(payload[4:6]),
		Addr:   string(payload[6:]),
	}, nil
}

// Datagram is one datagram on a UDP socket stream: the destination (from
// the client) or the source (from the server), and the data.
type Datagram struct {
	Port uint16
	Addr string
	Data []byte
}

// MarshalDatagram builds a DATA packet carrying one datagram. Addresses are
// at most 255 bytes.
func MarshalDatagram(stream uint32, d Datagram) []byte {
	addr := d.Addr
	if len(addr) > 255 {
		addr = addr[:255]
	}
	b := make([]byte, HeaderLen+3+len(addr)+len(d.Data))
	PutHeader(b, TypeData, stream)
	PutDatagramHeader(b[HeaderLen:], d.Port, addr)
	copy(b[HeaderLen+3+len(addr):], d.Data)
	return b
}

// DatagramHeaderLen is the size of a datagram's header for an address.
func DatagramHeaderLen(addr string) int { return 3 + len(addr) }

// PutDatagramHeader writes port, address length and address into
// b[:DatagramHeaderLen(addr)]. addr must be at most 255 bytes.
func PutDatagramHeader(b []byte, port uint16, addr string) {
	binary.LittleEndian.PutUint16(b[0:2], port)
	b[2] = byte(len(addr))
	copy(b[3:], addr)
}

// ParseDatagram decodes a DATA payload on a UDP socket stream. Data aliases
// the payload.
func ParseDatagram(payload []byte) (Datagram, error) {
	if len(payload) < 3 || len(payload) < 3+int(payload[2]) {
		return Datagram{}, errors.New("wisp: datagram shorter than its header")
	}
	n := int(payload[2])
	addr := payload[3 : 3+n]
	if !utf8.Valid(addr) {
		return Datagram{}, errors.New("wisp: datagram address isn't UTF-8")
	}
	return Datagram{Port: binary.LittleEndian.Uint16(payload), Addr: string(addr), Data: payload[3+n:]}, nil
}

// Sockopt is a SOCKOPT packet's payload.
type Sockopt struct {
	Option byte
	Value  []byte
}

// MarshalSockopt builds a SOCKOPT packet.
func MarshalSockopt(stream uint32, o Sockopt) []byte {
	b := make([]byte, HeaderLen+1+len(o.Value))
	PutHeader(b, TypeSockopt, stream)
	b[5] = o.Option
	copy(b[6:], o.Value)
	return b
}

// ParseSockopt decodes a SOCKOPT payload. Value aliases the payload.
func ParseSockopt(payload []byte) (Sockopt, error) {
	if len(payload) < 1 {
		return Sockopt{}, errors.New("wisp: SOCKOPT payload too short")
	}
	return Sockopt{Option: payload[0], Value: payload[1:]}, nil
}

// MarshalInterfaces builds an INTERFACES packet (always on stream 0): empty
// from the client, the JSON list from the server.
func MarshalInterfaces(payload []byte) []byte {
	return Packet{Type: TypeInterfaces, Stream: 0, Payload: payload}.Marshal()
}

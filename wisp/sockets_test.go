package wisp

import (
	"bytes"
	"reflect"
	"testing"
)

func TestSocketsNegotiation(t *testing.T) {
	info := Info{Major: 2, Extensions: []Extension{{ID: ExtStreamOpenConfirm, Data: []byte{}}, SocketsInfo()}}
	msg := MarshalInfo(info)
	// INFO: 2.0, extension 0x05 (empty), extension 0xF0 with the version.
	want := []byte{0x05, 0, 0, 0, 0, 2, 0, 0x05, 0, 0, 0, 0, 0xF0, 1, 0, 0, 0, 1}
	if !bytes.Equal(msg, want) {
		t.Fatalf("INFO %x, want %x", msg, want)
	}
	p, _ := Parse(msg)
	got, err := ParseInfo(p.Payload)
	if err != nil || !got.HasSockets() {
		t.Fatalf("%+v %v", got, err)
	}
	for _, other := range []Info{
		{Major: 2},
		{Major: 2, Extensions: []Extension{{ID: ExtSockets, Data: []byte{}}}},
		{Major: 2, Extensions: []Extension{{ID: ExtSockets, Data: []byte{2}}}},
	} {
		if other.HasSockets() {
			t.Errorf("%+v has sockets", other)
		}
	}
}

func TestBoundAndAccept(t *testing.T) {
	b := MarshalBound(3, 50890, []string{"192.0.2.10", "2001:db8::10"})
	if !bytes.Equal(b[:7], []byte{TypeBound, 3, 0, 0, 0, 0xCA, 0xC6}) || string(b[7:]) != "192.0.2.10,2001:db8::10" {
		t.Fatalf("BOUND %x", b)
	}
	p, _ := Parse(b)
	port, addrs, err := ParseBound(p.Payload)
	if err != nil || port != 50890 || !reflect.DeepEqual(addrs, []string{"192.0.2.10", "2001:db8::10"}) {
		t.Fatalf("%d %v %v", port, addrs, err)
	}
	if _, addrs, _ := ParseBound([]byte{1, 0}); addrs != nil {
		t.Errorf("empty list %v", addrs)
	}

	a := MarshalAccept(3, Accept{Stream: ServerStreamBit | 1, Port: 61000, Addr: "198.51.100.7"})
	if !bytes.Equal(a[:11], []byte{TypeAccept, 3, 0, 0, 0, 1, 0, 0, 0x80, 0x48, 0xEE}) {
		t.Fatalf("ACCEPT %x", a)
	}
	p, _ = Parse(a)
	got, err := ParseAccept(p.Payload)
	if err != nil || got != (Accept{Stream: 0x80000001, Port: 61000, Addr: "198.51.100.7"}) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ParseAccept([]byte{1, 2, 3}); err == nil {
		t.Error("short ACCEPT parsed")
	}
}

func TestDatagrams(t *testing.T) {
	msg := MarshalDatagram(5, Datagram{Port: 5353, Addr: "224.0.0.251", Data: []byte("mdns")})
	want := append([]byte{TypeData, 5, 0, 0, 0, 0xE9, 0x14, 11}, "224.0.0.251mdns"...)
	if !bytes.Equal(msg, want) {
		t.Fatalf("datagram %x, want %x", msg, want)
	}
	p, _ := Parse(msg)
	d, err := ParseDatagram(p.Payload)
	if err != nil || d.Port != 5353 || d.Addr != "224.0.0.251" || string(d.Data) != "mdns" {
		t.Fatalf("%+v %v", d, err)
	}
	// An empty datagram, and a header in place.
	buf := make([]byte, DatagramHeaderLen("ff02::fb"))
	PutDatagramHeader(buf, 1, "ff02::fb")
	if d, err := ParseDatagram(buf); err != nil || d.Addr != "ff02::fb" || len(d.Data) != 0 {
		t.Fatalf("%+v %v", d, err)
	}
	for _, bad := range [][]byte{{}, {1, 0}, {1, 0, 4, 'a'}, {1, 0, 1, 0xff}} {
		if _, err := ParseDatagram(bad); err == nil {
			t.Errorf("%x parsed", bad)
		}
	}
}

func TestSockoptAndInterfaces(t *testing.T) {
	msg := MarshalSockopt(9, Sockopt{Option: OptJoinGroup, Value: []byte("224.0.0.251%*")})
	p, _ := Parse(msg)
	o, err := ParseSockopt(p.Payload)
	if err != nil || p.Type != TypeSockopt || o.Option != OptJoinGroup || string(o.Value) != "224.0.0.251%*" {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := ParseSockopt(nil); err == nil {
		t.Error("empty SOCKOPT parsed")
	}
	if got := MarshalInterfaces(nil); !bytes.Equal(got, []byte{TypeInterfaces, 0, 0, 0, 0}) {
		t.Errorf("INTERFACES %x", got)
	}
}

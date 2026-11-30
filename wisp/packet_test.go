package wisp

import (
	"bytes"
	"reflect"
	"testing"
)

func TestConnectRoundTrip(t *testing.T) {
	msg := MarshalConnect(0x01020304, Connect{StreamType: StreamTCP, Port: 49152, Host: "gsa.apple.com"})
	want := append([]byte{0x01, 0x04, 0x03, 0x02, 0x01, 0x01, 0x00, 0xc0}, "gsa.apple.com"...)
	if !bytes.Equal(msg, want) {
		t.Fatalf("CONNECT bytes\n got %x\nwant %x", msg, want)
	}
	p, err := Parse(msg)
	if err != nil || p.Type != TypeConnect || p.Stream != 0x01020304 {
		t.Fatalf("parse: %+v %v", p, err)
	}
	c, err := ParseConnect(p.Payload)
	if err != nil || c != (Connect{StreamType: StreamTCP, Port: 49152, Host: "gsa.apple.com"}) {
		t.Fatalf("connect: %+v %v", c, err)
	}
	if _, err := ParseConnect([]byte{1, 2}); err == nil {
		t.Error("short CONNECT parsed")
	}
	if _, err := ParseConnect([]byte{1, 0, 1, 0xff, 0xfe}); err == nil {
		t.Error("non-UTF-8 host parsed")
	}
}

func TestDataContinueClose(t *testing.T) {
	data := MarshalData(7, []byte("hi"))
	if !bytes.Equal(data, []byte{0x02, 7, 0, 0, 0, 'h', 'i'}) {
		t.Fatalf("DATA %x", data)
	}
	cont := MarshalContinue(0, 128)
	if !bytes.Equal(cont, []byte{0x03, 0, 0, 0, 0, 128, 0, 0, 0}) {
		t.Fatalf("CONTINUE %x", cont)
	}
	p, _ := Parse(cont)
	if n, err := ParseContinue(p.Payload); err != nil || n != 128 {
		t.Fatalf("continue %d %v", n, err)
	}
	cl := MarshalClose(0xdeadbeef, ReasonBlocked)
	if !bytes.Equal(cl, []byte{0x04, 0xef, 0xbe, 0xad, 0xde, 0x48}) {
		t.Fatalf("CLOSE %x", cl)
	}
	p, _ = Parse(cl)
	if r, err := ParseClose(p.Payload); err != nil || r != ReasonBlocked || p.Stream != 0xdeadbeef {
		t.Fatalf("close %x %v", r, err)
	}
	if _, err := Parse([]byte{1, 2, 3, 4}); err == nil {
		t.Error("short packet parsed")
	}
	if _, err := ParseContinue([]byte{1, 2, 3}); err == nil {
		t.Error("short CONTINUE parsed")
	}
	if _, err := ParseClose(nil); err == nil {
		t.Error("empty CLOSE parsed")
	}
}

func TestPutHeaderNoCopy(t *testing.T) {
	buf := make([]byte, HeaderLen+3)
	copy(buf[HeaderLen:], "abc")
	PutHeader(buf, TypeData, 258)
	if !bytes.Equal(buf, MarshalData(258, []byte("abc"))) {
		t.Fatalf("%x", buf)
	}
}

func TestInfoRoundTrip(t *testing.T) {
	info := Info{Major: 2, Minor: 0, Extensions: []Extension{{ID: ExtUDP, Data: []byte{}}, {ID: ExtMOTD, Data: []byte("hello")}}}
	msg := MarshalInfo(info)
	want := []byte{0x05, 0, 0, 0, 0, 2, 0, 0x01, 0, 0, 0, 0, 0x04, 5, 0, 0, 0, 'h', 'e', 'l', 'l', 'o'}
	if !bytes.Equal(msg, want) {
		t.Fatalf("INFO\n got %x\nwant %x", msg, want)
	}
	p, _ := Parse(msg)
	got, err := ParseInfo(p.Payload)
	if err != nil || !reflect.DeepEqual(got, info) {
		t.Fatalf("info %+v %v", got, err)
	}
	if !got.Has(ExtMOTD) || got.Has(ExtStreamOpenConfirm) {
		t.Error("Has")
	}
	for _, bad := range [][]byte{{2}, {2, 0, 1, 0}, {2, 0, 1, 9, 0, 0, 0, 'x'}} {
		if _, err := ParseInfo(bad); err == nil {
			t.Errorf("%x parsed", bad)
		}
	}
}

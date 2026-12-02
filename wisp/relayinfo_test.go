package wisp

import (
	"bytes"
	"testing"
)

func TestRelayInfoNegotiation(t *testing.T) {
	info := Info{Major: 2, Extensions: []Extension{SocketsInfo(), RelayInfo()}}
	msg := MarshalInfo(info)
	// INFO: 2.0, extension 0xF0 with its version, extension 0xF1 with its version.
	want := []byte{0x05, 0, 0, 0, 0, 2, 0, 0xF0, 1, 0, 0, 0, 1, 0xF1, 1, 0, 0, 0, 1}
	if !bytes.Equal(msg, want) {
		t.Fatalf("INFO %x, want %x", msg, want)
	}
	p, _ := Parse(msg)
	got, err := ParseInfo(p.Payload)
	if err != nil || !got.HasRelayInfo() || !got.HasSockets() {
		t.Fatalf("%+v %v", got, err)
	}
	for _, other := range []Info{
		{Major: 2},
		{Major: 2, Extensions: []Extension{SocketsInfo()}},
		{Major: 2, Extensions: []Extension{{ID: ExtRelayInfo, Data: []byte{}}}},
		{Major: 2, Extensions: []Extension{{ID: ExtRelayInfo, Data: []byte{2}}}},
	} {
		if other.HasRelayInfo() {
			t.Errorf("%+v has relay information", other)
		}
	}
}

func TestPeersAndStatusPackets(t *testing.T) {
	if b := MarshalPeers(nil); !bytes.Equal(b, []byte{0xF5, 0, 0, 0, 0}) {
		t.Errorf("PEERS request %x", b)
	}
	if b := MarshalStatus(nil); !bytes.Equal(b, []byte{0xF6, 0, 0, 0, 0}) {
		t.Errorf("STATUS request %x", b)
	}
	p, err := Parse(MarshalStatus([]byte(`{"name":"wispproxy"}`)))
	if err != nil || p.Type != TypeStatus || p.Stream != 0 || string(p.Payload) != `{"name":"wispproxy"}` {
		t.Errorf("%+v %v", p, err)
	}
}

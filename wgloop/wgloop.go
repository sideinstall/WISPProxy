// Package wgloop is a minimal WireGuard peer that sends every packet back
// to where it came from with its source and destination addresses swapped,
// as LocalDevVPN does. A device whose WireGuard tunnel routes 10.7.0.1 here
// reaches its own services at 10.7.0.1, from an address that isn't its own.
//
// It only answers: it never starts a handshake, and it sends nothing but
// replies (handshake responses, and each data packet reflected). Left out
// on purpose: cookies (no under-load mode), replay windows and handshake
// timestamp checks, and preshared keys.
package wgloop

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"net"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// Key is a Curve25519 key, private or public.
type Key [32]byte

// ParseKey reads a key in WireGuard's format (standard base64).
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, errors.New("not a WireGuard key (44 characters of base64)")
	}
	copy(k[:], b)
	return k, nil
}

// GenerateKey makes a new private key.
func GenerateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, err
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return k, nil
}

func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Public is the public key of a private key.
func (k Key) Public() Key {
	var pub Key
	p, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	copy(pub[:], p)
	return pub
}

// Config says who the loop is and whom it answers.
type Config struct {
	PrivateKey Key
	// Peer is the only public key allowed to connect; nil allows any.
	// Everyone gets only their own packets back either way.
	Peer *Key
	// Logf, if set, gets one line per new peer and per dropped handshake.
	Logf func(format string, args ...any)
}

const (
	msgInitiation = 1
	msgResponse   = 2
	msgData       = 4

	initiationSize = 148
	responseSize   = 92
	dataHeader     = 16
	tagSize        = chacha20poly1305.Overhead

	// rejectAfter is how long a session's keys are used (WireGuard's
	// Reject-After-Time); the client starts a new handshake well before.
	rejectAfter = 180 * time.Second
	maxSessions = 256
)

var (
	construction = []byte("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
	identifier   = []byte("WireGuard v1 zx2c4 Jason@zx2c4.com")
	labelMAC1    = []byte("mac1----")
)

type session struct {
	recv, send cipher.AEAD
	peerIndex  uint32
	sent       uint64
	created    time.Time
}

// Loop answers WireGuard on one socket.
type Loop struct {
	conn net.PacketConn
	cfg  Config
	pub  Key

	chain0, hash0 [32]byte // the handshake's state after our public key
	mac1Key       [32]byte

	sessions map[uint32]*session
	seen     map[string]bool // peer key and address pairs already logged
}

// New makes a loop on conn; Serve runs it.
func New(conn net.PacketConn, cfg Config) *Loop {
	l := &Loop{conn: conn, cfg: cfg, pub: cfg.PrivateKey.Public(), sessions: map[uint32]*session{}, seen: map[string]bool{}}
	l.chain0 = blake(construction)
	l.hash0 = blake(l.chain0[:], identifier)
	l.hash0 = blake(l.hash0[:], l.pub[:])
	l.mac1Key = blake(labelMAC1, l.pub[:])
	return l
}

// PublicKey is the loop's public key, for the client's [Peer] section.
func (l *Loop) PublicKey() Key { return l.pub }

// Serve answers until the socket is closed.
func (l *Loop) Serve() error {
	buf := make([]byte, 65536)
	out := make([]byte, 65536+dataHeader+tagSize)
	for {
		n, addr, err := l.conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		msg := buf[:n]
		if n < 4 || msg[1]|msg[2]|msg[3] != 0 {
			continue
		}
		var reply []byte
		switch msg[0] {
		case msgInitiation:
			reply = l.initiation(msg, addr, out)
		case msgData:
			reply = l.data(msg, out)
		}
		if reply != nil {
			l.conn.WriteTo(reply, addr)
		}
	}
}

func (l *Loop) logf(format string, args ...any) {
	if l.cfg.Logf != nil {
		l.cfg.Logf(format, args...)
	}
}

// initiation checks a handshake initiation and writes the response into
// out (Noise IKpsk2, WireGuard whitepaper section 5.4).
func (l *Loop) initiation(msg []byte, addr net.Addr, out []byte) []byte {
	if len(msg) != initiationSize || !hmac.Equal(mac(l.mac1Key[:], msg[:116]), msg[116:132]) {
		return nil
	}
	sender := binary.LittleEndian.Uint32(msg[4:8])
	ephemeral := msg[8:40]

	h := blake(l.hash0[:], ephemeral)
	c := kdf1(l.chain0[:], ephemeral)
	ss, err := curve25519.X25519(l.cfg.PrivateKey[:], ephemeral)
	if err != nil {
		return nil
	}
	c, k := kdf2(c[:], ss)
	static, err := aead(k[:]).Open(nil, nonce(0), msg[40:88], h[:])
	if err != nil {
		return nil
	}
	var peer Key
	copy(peer[:], static)
	h = blake(h[:], msg[40:88])
	if l.cfg.Peer != nil && subtle.ConstantTimeCompare(peer[:], l.cfg.Peer[:]) != 1 {
		if !l.seen["refused "+peer.String()] {
			l.seen["refused "+peer.String()] = true
			l.logf("wireguard: refused a handshake from %s: its public key %s isn't --wg-peer", addr, peer)
		}
		return nil
	}
	ss, err = curve25519.X25519(l.cfg.PrivateKey[:], peer[:])
	if err != nil {
		return nil
	}
	c, k = kdf2(c[:], ss)
	if _, err := aead(k[:]).Open(nil, nonce(0), msg[88:116], h[:]); err != nil {
		return nil
	}
	h = blake(h[:], msg[88:116])

	// The response.
	eph, err := GenerateKey()
	if err != nil {
		return nil
	}
	ephPub := eph.Public()
	index := l.newIndex()
	r := out[:responseSize]
	clear(r)
	r[0] = msgResponse
	binary.LittleEndian.PutUint32(r[4:8], index)
	binary.LittleEndian.PutUint32(r[8:12], sender)
	copy(r[12:44], ephPub[:])
	h = blake(h[:], ephPub[:])
	c = kdf1(c[:], ephPub[:])
	ss, err = curve25519.X25519(eph[:], ephemeral)
	if err != nil {
		return nil
	}
	c = kdf1(c[:], ss)
	ss, err = curve25519.X25519(eph[:], peer[:])
	if err != nil {
		return nil
	}
	c = kdf1(c[:], ss)
	var psk [32]byte
	c, tau, k := kdf3(c[:], psk[:])
	h = blake(h[:], tau[:])
	aead(k[:]).Seal(r[44:44], nonce(0), nil, h[:])
	peerMAC1 := blake(labelMAC1, peer[:])
	copy(r[60:76], mac(peerMAC1[:], r[:60]))

	recv, send := kdf2(c[:], nil)
	l.sessions[index] = &session{recv: aead(recv[:]), send: aead(send[:]), peerIndex: sender, created: time.Now()}
	if seen := peer.String() + " " + addr.String(); !l.seen[seen] {
		if len(l.seen) > 1000 {
			clear(l.seen)
		}
		l.seen[seen] = true
		l.logf("wireguard: handshake from %s, public key %s", addr, peer)
	}
	return r
}

// newIndex picks an unused session index, dropping sessions too old to
// use (and the oldest, past maxSessions).
func (l *Loop) newIndex() uint32 {
	now := time.Now()
	var oldest uint32
	for i, s := range l.sessions {
		if now.Sub(s.created) > rejectAfter {
			delete(l.sessions, i)
		} else if l.sessions[oldest] == nil || s.created.Before(l.sessions[oldest].created) {
			oldest = i
		}
	}
	if len(l.sessions) >= maxSessions {
		delete(l.sessions, oldest)
	}
	var b [4]byte
	for {
		rand.Read(b[:])
		i := binary.LittleEndian.Uint32(b[:])
		if l.sessions[i] == nil {
			return i
		}
	}
}

// data decrypts a data packet, swaps its IP addresses, and encrypts it
// back into out. Keepalives (empty) get no reply.
func (l *Loop) data(msg, out []byte) []byte {
	if len(msg) < dataHeader+tagSize {
		return nil
	}
	s := l.sessions[binary.LittleEndian.Uint32(msg[4:8])]
	if s == nil || time.Since(s.created) > rejectAfter {
		return nil
	}
	counter := binary.LittleEndian.Uint64(msg[8:16])
	packet, err := s.recv.Open(msg[dataHeader:dataHeader], nonce(counter), msg[dataHeader:], nil)
	if err != nil || len(packet) == 0 || !swap(packet) {
		return nil
	}
	clear(out[:dataHeader])
	out[0] = msgData
	binary.LittleEndian.PutUint32(out[4:8], s.peerIndex)
	binary.LittleEndian.PutUint64(out[8:16], s.sent)
	sealed := s.send.Seal(out[dataHeader:dataHeader], nonce(s.sent), packet, nil)
	s.sent++
	return out[:dataHeader+len(sealed)]
}

// swap exchanges an IPv4 or IPv6 packet's source and destination. The
// header and TCP/UDP checksums are sums over both, so they stay right.
func swap(p []byte) bool {
	switch {
	case p[0]>>4 == 4 && len(p) >= 20:
		for i := 12; i < 16; i++ {
			p[i], p[i+4] = p[i+4], p[i]
		}
	case p[0]>>4 == 6 && len(p) >= 40:
		for i := 8; i < 24; i++ {
			p[i], p[i+16] = p[i+16], p[i]
		}
	default:
		return false
	}
	return true
}

func nonce(counter uint64) []byte {
	var n [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(n[4:], counter)
	return n[:]
}

func aead(key []byte) cipher.AEAD {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err) // keys are always 32 bytes
	}
	return a
}

func blake(parts ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// mac is WireGuard's MAC: keyed BLAKE2s with a 16-byte digest.
func mac(key, data []byte) []byte {
	h, _ := blake2s.New128(key)
	h.Write(data)
	return h.Sum(nil)
}

func hmacBlake(key []byte, parts ...[]byte) [32]byte {
	m := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	for _, p := range parts {
		m.Write(p)
	}
	var sum [32]byte
	m.Sum(sum[:0])
	return sum
}

// kdf1, kdf2 and kdf3 are WireGuard's HKDF over HMAC-BLAKE2s.
func kdf1(key, input []byte) [32]byte {
	prk := hmacBlake(key, input)
	return hmacBlake(prk[:], []byte{1})
}

func kdf2(key, input []byte) (a, b [32]byte) {
	prk := hmacBlake(key, input)
	a = hmacBlake(prk[:], []byte{1})
	b = hmacBlake(prk[:], a[:], []byte{2})
	return a, b
}

func kdf3(key, input []byte) (a, b, c [32]byte) {
	prk := hmacBlake(key, input)
	a = hmacBlake(prk[:], []byte{1})
	b = hmacBlake(prk[:], a[:], []byte{2})
	c = hmacBlake(prk[:], b[:], []byte{3})
	return a, b, c
}

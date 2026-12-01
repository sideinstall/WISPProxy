package rtc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// State is the entry's identity, the part of the link that must stay the
// same for the link to keep working: the ICE username fragment and password,
// and the DTLS certificate whose fingerprint the page checks.
type State struct {
	// Ufrag is the ICE username fragment, 8 letters and digits.
	Ufrag string
	// Pwd is the ICE password, 24 letters and digits. The link's credential:
	// whoever has it can open sessions.
	Pwd string
	// Cert is the self-signed ECDSA P-256 certificate and its key.
	Cert tls.Certificate
	// Fingerprint is the SHA-256 of the certificate (DER).
	Fingerprint [32]byte
}

// Param is the link's rtc= value: "<ufrag>.<pwd>.<fingerprint>", the
// fingerprint in base64url without padding (43 characters).
func (s *State) Param() string {
	return s.Ufrag + "." + s.Pwd + "." + base64.RawURLEncoding.EncodeToString(s.Fingerprint[:])
}

// NewState makes a fresh ufrag, password and certificate.
func NewState() (*State, error) {
	ufrag, err := token(8)
	if err != nil {
		return nil, err
	}
	pwd, err := token(24)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, err
	}
	// Browsers check only the fingerprint of a WebRTC certificate, never its
	// names or dates; it lasts as long as the state file.
	tmpl := &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)),
		Subject:      pkix.Name{CommonName: "wispproxy"},
		NotBefore:    time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second),
		NotAfter:     time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return newState(ufrag, pwd, der, key)
}

func newState(ufrag, pwd string, der []byte, key *ecdsa.PrivateKey) (*State, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &State{
		Ufrag:       ufrag,
		Pwd:         pwd,
		Cert:        tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
		Fingerprint: sha256.Sum256(der),
	}, nil
}

// token is n random letters and digits, each one equally likely.
func token(n int) (string, error) {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, 0, n)
	buf := make([]byte, 32)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			// 62 * 4 = 248: the rest would make some characters likelier.
			if b < 248 && len(out) < n {
				out = append(out, chars[b%62])
			}
		}
	}
	return string(out), nil
}

// stateFile is the state file's JSON.
type stateFile struct {
	Ufrag string `json:"ufrag"`
	Pwd   string `json:"pwd"`
	Key   string `json:"key"`  // PKCS #8, PEM
	Cert  string `json:"cert"` // PEM
}

// DefaultStatePath is where the state is kept without --rtc-state: the user
// config dir's wispproxy/rtc.json.
func DefaultStatePath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "wispproxy", "rtc.json"), nil
}

// LoadState reads the state from path, or makes a new one and saves it
// there (mode 0600) when the file doesn't exist or rotate is set. created
// says a new one was made.
func LoadState(path string, rotate bool) (st *State, created bool, err error) {
	if !rotate {
		data, err := os.ReadFile(path)
		if err == nil {
			st, err := parseState(data)
			if err != nil {
				return nil, false, fmt.Errorf("%s: %w (--rtc-rotate makes a new one, and new links)", path, err)
			}
			return st, false, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, err
		}
	}
	st, err = NewState()
	if err != nil {
		return nil, false, err
	}
	if err := saveState(path, st); err != nil {
		return nil, false, err
	}
	return st, true, nil
}

func parseState(data []byte) (*State, error) {
	var f stateFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	if !alnum(f.Ufrag, 4, 32) {
		return nil, errors.New("the ufrag must be 4 to 32 letters and digits")
	}
	if !alnum(f.Pwd, 22, 64) {
		return nil, errors.New("the password must be 22 to 64 letters and digits")
	}
	pair, err := tls.X509KeyPair([]byte(f.Cert), []byte(f.Key))
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("the key isn't ECDSA P-256")
	}
	return newState(f.Ufrag, f.Pwd, pair.Certificate[0], key)
}

func saveState(path string, st *State) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(st.Cert.PrivateKey)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(stateFile{
		Ufrag: st.Ufrag,
		Pwd:   st.Pwd,
		Key:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		Cert:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: st.Cert.Certificate[0]})),
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Written next to it and renamed, so a crash never leaves half a file.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rtc-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func alnum(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9') {
			return false
		}
	}
	return true
}

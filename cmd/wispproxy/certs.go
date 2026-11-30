package main

import (
	"crypto/tls"
	"crypto/x509"
	"log"
	"os"
	"sync"
	"time"
)

// certFiles serves a certificate from PEM files and reloads them when they
// change (for example after certbot renews them).
type certFiles struct {
	certPath, keyPath string

	mu       sync.Mutex
	current  *tls.Certificate
	modCert  time.Time
	modKey   time.Time
	lastStat time.Time
}

func newCertFiles(certPath, keyPath string) (*certFiles, error) {
	c := &certFiles{certPath: certPath, keyPath: keyPath}
	if err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *certFiles) load() error {
	certInfo, err := os.Stat(c.certPath)
	if err != nil {
		return err
	}
	keyInfo, err := os.Stat(c.keyPath)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(c.certPath, c.keyPath)
	if err != nil {
		return err
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	c.current = &cert
	c.modCert, c.modKey = certInfo.ModTime(), keyInfo.ModTime()
	return nil
}

func (c *certFiles) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.lastStat) > time.Minute {
		c.lastStat = time.Now()
		certInfo, err1 := os.Stat(c.certPath)
		keyInfo, err2 := os.Stat(c.keyPath)
		if err1 == nil && err2 == nil && (!certInfo.ModTime().Equal(c.modCert) || !keyInfo.ModTime().Equal(c.modKey)) {
			old := c.current
			if err := c.load(); err != nil {
				log.Printf("reloading %s: %v (keeping the old certificate)", c.certPath, err)
				c.current = old
			} else {
				log.Printf("reloaded %s", c.certPath)
			}
		}
	}
	return c.current, nil
}

// names lists the DNS names the certificate covers.
func (c *certFiles) names() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil || c.current.Leaf == nil {
		return nil
	}
	return c.current.Leaf.DNSNames
}

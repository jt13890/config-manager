// Package ca is the server's internal certificate authority.
//
// Files in the CA directory: ca.crt/ca.key sign certificates. next.crt/next.key
// (prepared rotation) and old.crt (after activation) are additionally trusted.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	AgentLifetime  = 30 * 24 * time.Hour
	ServerLifetime = 397 * 24 * time.Hour
	caLifetime     = 10 * 365 * 24 * time.Hour
)

type CA struct {
	dir     string
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	trusted []*x509.Certificate // signer first
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err) // the system random source is broken
	}
	return n
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func keyPEM(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), err
}

func generate(dir, name string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Config Manager CA " + time.Now().UTC().Format("2006-01-02T15:04:05")},
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(caLifetime),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return err
	}
	k, err := keyPEM(key)
	if err != nil {
		return err
	}
	// The key is written first: a certificate without a key is never left behind.
	return errors.Join(os.WriteFile(filepath.Join(dir, name+".key"), k, 0o600),
		os.WriteFile(filepath.Join(dir, name+".crt"), certPEM(der), 0o644))
}

func readCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, fmt.Errorf("%s: not PEM", path)
	}
	return x509.ParseCertificate(b.Bytes)
}

// Open loads the CA, creating it on first start.
func Open(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.crt")); errors.Is(err, fs.ErrNotExist) {
		if err := generate(dir, "ca"); err != nil {
			return nil, err
		}
	}
	c := &CA{dir: dir}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("CA key must be ECDSA")
	}
	c.key = key
	if c.cert, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
		return nil, err
	}
	c.trusted = []*x509.Certificate{c.cert}
	for _, n := range []string{"next.crt", "old.crt"} {
		extra, err := readCert(filepath.Join(dir, n))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		c.trusted = append(c.trusted, extra)
	}
	return c, nil
}

// Rotate runs one rotation step: prepare, activate or retire. Restart the
// server afterwards.
func Rotate(dir, step string) error {
	p := func(n string) string { return filepath.Join(dir, n) }
	switch step {
	case "prepare":
		if _, err := os.Stat(p("next.crt")); err == nil {
			return errors.New("a new CA is already prepared")
		}
		return generate(dir, "next")
	case "activate":
		if _, err := tls.LoadX509KeyPair(p("next.crt"), p("next.key")); err != nil {
			return fmt.Errorf("nothing prepared: %w", err)
		}
		data, err := os.ReadFile(p("ca.crt"))
		if err != nil {
			return err
		}
		if err := os.WriteFile(p("old.crt"), data, 0o644); err != nil {
			return err
		}
		return errors.Join(os.Rename(p("next.key"), p("ca.key")), os.Rename(p("next.crt"), p("ca.crt")))
	case "retire":
		return os.Remove(p("old.crt"))
	}
	return errors.New("step must be prepare, activate or retire")
}

// Fingerprint identifies the signing CA in enrollment commands.
func (c *CA) Fingerprint() string {
	sum := sha256.Sum256(c.cert.Raw)
	return hex.EncodeToString(sum[:])
}

// Bundle is every trusted CA certificate, signer first.
func (c *CA) Bundle() []byte {
	var out []byte
	for _, t := range c.trusted {
		out = append(out, certPEM(t.Raw)...)
	}
	return out
}

// Generation changes whenever the bundle or the signer changes.
func (c *CA) Generation() string {
	sum := sha256.Sum256(c.Bundle())
	return hex.EncodeToString(sum[:8])
}

func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	for _, t := range c.trusted {
		p.AddCert(t)
	}
	return p
}

func (c *CA) sign(t *x509.Certificate, pub any, life time.Duration) ([]byte, error) {
	t.SerialNumber = serial()
	t.NotBefore = time.Now().Add(-5 * time.Minute)
	t.NotAfter = time.Now().Add(life)
	t.KeyUsage = x509.KeyUsageDigitalSignature
	return x509.CreateCertificate(rand.Reader, t, c.cert, pub, c.key)
}

// SignAgent issues a client certificate. Only the public key is taken from the
// request; the identity is chosen by the server.
func (c *CA) SignAgent(csrPEM, agentID string, life time.Duration) ([]byte, error) {
	b, _ := pem.Decode([]byte(csrPEM))
	if b == nil {
		return nil, errors.New("invalid CSR")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("invalid CSR")
	}
	if k, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("CSR key must be ECDSA P-256")
	}
	der, err := c.sign(&x509.Certificate{Subject: pkix.Name{CommonName: agentID}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, csr.PublicKey, life)
	if err != nil {
		return nil, err
	}
	return certPEM(der), nil
}

// ServerCert issues a certificate for the given DNS names and IP addresses. The
// chain includes the CA so that enrolling agents can pin it.
func (c *CA) ServerCert(names []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(names) == 0 {
		return tls.Certificate{}, errors.New("no server names")
	}
	t := &x509.Certificate{Subject: pkix.Name{CommonName: names[0]}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	der, err := c.sign(t, &key.PublicKey, ServerLifetime)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key}, nil
}

// IssuePEM is ServerCert as PEM files, for a TLS-terminating proxy.
func (c *CA) IssuePEM(names []string) (crt, key []byte, err error) {
	t, err := c.ServerCert(names)
	if err != nil {
		return nil, nil, err
	}
	key, err = keyPEM(t.PrivateKey.(*ecdsa.PrivateKey))
	return append(certPEM(t.Certificate[0]), certPEM(t.Certificate[1])...), key, err
}

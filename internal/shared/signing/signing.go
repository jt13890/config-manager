// Package signing creates and verifies agent release manifests.
package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.sig" // base64 Ed25519 signature of manifest.json
)

type Artifact struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"` // amd64 or armv7
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	Version   string     `json:"version"`
	Artifacts []Artifact `json:"artifacts"`
}

// Encode writes one artifact per line, which the install script relies on.
func (m Manifest) Encode() ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "{\"version\":%q,\"artifacts\":[\n", m.Version)
	for i, a := range m.Artifacts {
		line, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			b.WriteString(",\n")
		}
		b.Write(line)
	}
	b.WriteString("\n]}\n")
	return b.Bytes(), nil
}

// Keys travel as base64 DER, which OpenSSL also reads.
func EncodePublic(k ed25519.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	return base64.StdEncoding.EncodeToString(der), err
}

func ParsePublic(s string) (ed25519.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 public key")
	}
	return pub, nil
}

func EncodePrivate(k ed25519.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	return base64.StdEncoding.EncodeToString(der), err
}

func ParsePrivate(s string) (ed25519.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 private key")
	}
	return priv, nil
}

func Sign(k ed25519.PrivateKey, manifest []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(k, manifest)) + "\n")
}

// Verify checks the signature before parsing anything.
func Verify(pub ed25519.PublicKey, manifest, signature []byte) (Manifest, error) {
	var m Manifest
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signature)))
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, manifest, sig) {
		return m, errors.New("manifest signature is not valid")
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return m, err
	}
	if _, err := parseVersion(m.Version); err != nil {
		return m, err
	}
	return m, nil
}

// CheckFile verifies a binary against its manifest entry.
func CheckFile(a Artifact, data []byte) error {
	sum := sha256.Sum256(data)
	if int64(len(data)) != a.Size || hex.EncodeToString(sum[:]) != a.SHA256 {
		return fmt.Errorf("%s does not match the signed hash", a.File)
	}
	return nil
}

var versionRE = regexp.MustCompile(`^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(-[0-9A-Za-z.]+)?$`)

type version struct {
	n   [3]int
	pre string
}

func parseVersion(s string) (v version, err error) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return v, fmt.Errorf("invalid version %q (want 1.2.3)", s)
	}
	for i := range v.n {
		v.n[i], _ = strconv.Atoi(m[i+1]) // the pattern guarantees digits
	}
	v.pre = m[4]
	return v, nil
}

func ValidVersion(s string) bool { _, err := parseVersion(s); return err == nil }

// Compare returns -1, 0 or 1. A pre-release sorts before its release, and
// pre-releases are compared as text.
func Compare(a, b string) (int, error) {
	x, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	y, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := range x.n {
		if x.n[i] != y.n[i] {
			if x.n[i] < y.n[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	switch {
	case x.pre == y.pre:
		return 0, nil
	case x.pre == "":
		return 1, nil
	case y.pre == "":
		return -1, nil
	}
	return strings.Compare(x.pre, y.pre), nil
}

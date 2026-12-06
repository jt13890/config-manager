// Package client enrolls the agent and talks to the server. It only ever
// opens outbound connections.
package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jt13890/config-manager/internal/agent/apply"
	"github.com/jt13890/config-manager/internal/shared/protocol"
	"github.com/jt13890/config-manager/internal/shared/signing"
)

const (
	maxJSON = 4 << 20
	maxBlob = 16 << 20
	maxFile = 128 << 20
)

type config struct {
	Server  string `json:"server"`
	AgentID string `json:"agent_id"`
	// ReleaseKey was pinned at enrollment. It replaces any built-in key.
	ReleaseKey string `json:"release_key,omitempty"`
}

// Client is an enrolled agent's connection to its server.
type Client struct {
	dir   string
	cfg   config
	http  *http.Client
	Leaf  *x509.Certificate
	roots *x509.CertPool
}

// ReleaseKey is the update key pinned at enrollment, or "".
func (c *Client) ReleaseKey() string { return c.cfg.ReleaseKey }

func serverURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("server must be an https URL, got %q", raw)
	}
	return u, nil
}

// pinned verifies the server against the CA with the given fingerprint, during
// the handshake, so nothing is sent to an unverified peer.
func pinned(fingerprint, host string) (*tls.Config, error) {
	want, err := hex.DecodeString(strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(fingerprint, "sha256:"), ":", "")))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("CA fingerprint must be a SHA-256 in hex")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Standard verification is replaced, not removed, by VerifyConnection.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			roots, inter := x509.NewCertPool(), x509.NewCertPool()
			found := false
			for _, c := range cs.PeerCertificates {
				sum := sha256.Sum256(c.Raw)
				if bytes.Equal(sum[:], want) {
					roots.AddCert(c)
					found = true
				} else {
					inter.AddCert(c)
				}
			}
			if !found {
				return errors.New("server did not present the pinned CA")
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host})
			return err
		},
	}, nil
}

func newKey(hostname string) (keyPEM []byte, csrPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: hostname}}, key)
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})), nil
}

func httpClient(t *tls.Config) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = t
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not allowed")
	}}
}

// StatusError is a non-200 reply.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string { return fmt.Sprintf("server returned %d: %s", e.Code, e.Body) }

func do(ctx context.Context, h *http.Client, method, u string, in any, limit int64) ([]byte, error) {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{resp.StatusCode, strings.TrimSpace(string(data[:min(len(data), 300)]))}
	}
	if int64(len(data)) > limit {
		return nil, errors.New("response too large")
	}
	return data, nil
}

// Enroll exchanges a one-time token for a client certificate.
// releaseKey, if not empty, is the base64 key this host accepts updates from.
func Enroll(ctx context.Context, dir, server, token, fingerprint, hostname, releaseKey string) (string, error) {
	u, err := serverURL(server)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, "identity.pem")); err == nil {
		return "", fmt.Errorf("already enrolled; remove %s to enroll again", dir)
	}
	tlsCfg, err := pinned(fingerprint, u.Hostname())
	if err != nil {
		return "", err
	}
	if releaseKey != "" {
		if _, err := signing.ParsePublic(releaseKey); err != nil {
			return "", fmt.Errorf("release key: %w", err)
		}
	}
	// Create the directory first so the token is not spent if it fails.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	key, csr, err := newKey(hostname)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	data, err := do(ctx, httpClient(tlsCfg), http.MethodPost, u.String()+protocol.PathEnroll,
		protocol.EnrollRequest{Token: token, Hostname: hostname, CSR: csr}, maxJSON)
	if err != nil {
		return "", err
	}
	var resp protocol.CertResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return "", err
	}
	// The CA we store must be the one the operator pinned.
	block, _ := pem.Decode([]byte(resp.CA))
	if block == nil {
		return "", errors.New("server sent no CA")
	}
	sum := sha256.Sum256(block.Bytes)
	want := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(fingerprint, "sha256:"), ":", ""))
	if hex.EncodeToString(sum[:]) != want {
		return "", errors.New("returned CA does not match the pinned fingerprint")
	}
	if err := save(dir, key, resp); err != nil {
		return "", err
	}
	cfg, err := json.Marshal(config{Server: u.String(), AgentID: resp.AgentID, ReleaseKey: releaseKey})
	if err != nil {
		return "", err
	}
	return resp.AgentID, apply.WriteAtomic(filepath.Join(dir, "agent.json"), cfg, 0o600)
}

// save checks the certificate before replacing the current identity. Key and
// certificate share one file so they are swapped in a single rename.
func save(dir string, key []byte, resp protocol.CertResponse) error {
	identity := append(append([]byte{}, key...), resp.Certificate...)
	pair, err := tls.X509KeyPair(identity, identity)
	if err != nil {
		return fmt.Errorf("certificate does not match key: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(resp.CA)) {
		return errors.New("invalid CA bundle")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("certificate is not signed by the CA: %w", err)
	}
	if err := apply.WriteAtomic(filepath.Join(dir, "ca.pem"), []byte(resp.CA), 0o600); err != nil {
		return err
	}
	return apply.WriteAtomic(filepath.Join(dir, "identity.pem"), identity, 0o600)
}

// Load opens an enrolled agent's identity.
func Load(dir string) (*Client, error) {
	c := &Client{dir: dir}
	data, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if err != nil {
		return nil, fmt.Errorf("not enrolled: %w", err)
	}
	if err := json.Unmarshal(data, &c.cfg); err != nil {
		return nil, err
	}
	return c, c.reload()
}

func (c *Client) reload() error {
	u, err := serverURL(c.cfg.Server)
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(c.dir, "identity.pem"), filepath.Join(c.dir, "identity.pem"))
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(filepath.Join(c.dir, "ca.pem"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid ca.pem")
	}
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	c.Leaf, c.roots = leaf, roots
	c.http = httpClient(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: u.Hostname(), Certificates: []tls.Certificate{pair}})
	return nil
}

// NeedsRenewal is true once two thirds of the certificate's life has passed.
func (c *Client) NeedsRenewal(now time.Time) bool {
	return now.After(c.Leaf.NotBefore.Add(c.Leaf.NotAfter.Sub(c.Leaf.NotBefore) * 2 / 3))
}

// Renew rotates both key and certificate.
func (c *Client) Renew(ctx context.Context) error {
	key, csr, err := newKey(c.Leaf.Subject.CommonName)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	data, err := do(ctx, c.http, http.MethodPost, c.cfg.Server+protocol.PathRenew, protocol.RenewRequest{CSR: csr}, maxJSON)
	if err != nil {
		return err
	}
	var resp protocol.CertResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return err
	}
	if err := save(c.dir, key, resp); err != nil {
		return err
	}
	return c.reload()
}

func (c *Client) Checkin(ctx context.Context, req protocol.CheckinRequest) (*protocol.CheckinResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.WaitSeconds+30)*time.Second)
	defer cancel()
	data, err := do(ctx, c.http, http.MethodPost, c.cfg.Server+protocol.PathCheckin, req, maxJSON)
	if err != nil {
		return nil, err
	}
	var resp protocol.CheckinResponse
	return &resp, json.Unmarshal(data, &resp)
}

// Blob downloads content by hash. The apply engine verifies it.
func (c *Client) Blob(ctx context.Context, sha string) ([]byte, error) {
	if b, err := hex.DecodeString(sha); err != nil || len(b) != sha256.Size {
		return nil, errors.New("invalid content hash")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return do(ctx, c.http, http.MethodGet, c.cfg.Server+protocol.PathBlobs+sha, nil, maxBlob)
}

// Release downloads a file of an agent release. The updater verifies it.
func (c *Client) Release(ctx context.Context, version, file string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	return do(ctx, c.http, http.MethodGet, c.cfg.Server+protocol.PathRelease+url.PathEscape(version)+"/"+url.PathEscape(file), nil, maxFile)
}

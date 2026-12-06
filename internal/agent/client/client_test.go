package client

import (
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
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jt13890/config-manager/internal/agent/apply"
	"github.com/jt13890/config-manager/internal/shared/protocol"
)

// fakeServer is a test double. The real server does not exist yet.
type fakeServer struct {
	*httptest.Server
	ca          *x509.Certificate
	key         *ecdsa.PrivateKey
	fingerprint string
	requests    atomic.Int32
	life        time.Duration
}

func (f *fakeServer) issue(tmpl *x509.Certificate, pub any) []byte {
	tmpl.SerialNumber, _ = rand.Int(rand.Reader, big.NewInt(1<<62))
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.ca, pub, f.key)
	if err != nil {
		panic(err)
	}
	return der
}

func (f *fakeServer) sign(w http.ResponseWriter, csrPEM string) {
	b, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, "bad csr", 400)
		return
	}
	der := f.issue(&x509.Certificate{Subject: pkix.Name{CommonName: "a1"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(f.life), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, csr.PublicKey)
	json.NewEncoder(w).Encode(protocol.CertResponse{AgentID: "a1",
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CA:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw}))})
}

func newFake(t *testing.T) *fakeServer {
	f := &fakeServer{life: time.Hour}
	f.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.ca = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, f.ca, f.ca, &f.key.PublicKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.ca, _ = x509.ParseCertificate(der)
	sum := sha256.Sum256(der)
	f.fingerprint = hex.EncodeToString(sum[:])
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := f.issue(&x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &leafKey.PublicKey)
	pool := x509.NewCertPool()
	pool.AddCert(f.ca)
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != protocol.PathEnroll && len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "no client certificate", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case protocol.PathEnroll, protocol.PathRenew:
			f.sign(w, body["csr"].(string))
		case protocol.PathCheckin:
			json.NewEncoder(w).Encode(protocol.CheckinResponse{Revision: "1", PollSeconds: 10})
		default:
			http.NotFound(w, r)
		}
	}))
	f.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf, der}, PrivateKey: leafKey}}}
	f.StartTLS()
	t.Cleanup(f.Close)
	return f
}

func TestEnrollPinning(t *testing.T) {
	f := newFake(t)
	_, err := Enroll(context.Background(), t.TempDir(), f.URL, "tok", strings.Repeat("0", 64), "h", "")
	if err == nil || f.requests.Load() != 0 {
		t.Fatal("token sent to an unpinned server", err)
	}
	if _, err := Enroll(context.Background(), t.TempDir(), "http://x", "tok", f.fingerprint, "h", ""); err == nil {
		t.Fatal("plain http accepted")
	}
}

func TestEnrollCheckinRenewOffline(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := Enroll(ctx, dir, f.URL, "tok", f.fingerprint, "h", ""); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir + "/identity.pem"); st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	if _, err := Enroll(ctx, dir, f.URL, "tok", f.fingerprint, "h", ""); err == nil {
		t.Fatal("re-enrollment overwrote identity")
	}
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	l := &Loop{Client: c, Engine: &apply.Engine{StateDir: t.TempDir()}, Log: slog.New(slog.DiscardHandler)}
	if d, err := l.Once(ctx); err != nil || d < 7*time.Second || d > 13*time.Second {
		t.Fatal(d, err)
	}
	old := c.Leaf.SerialNumber
	if c.NeedsRenewal(time.Now()) || !c.NeedsRenewal(c.Leaf.NotAfter.Add(-time.Minute)) {
		t.Fatal("renewal window")
	}
	if err := c.Renew(ctx); err != nil || c.Leaf.SerialNumber.Cmp(old) == 0 {
		t.Fatal("not rotated", err)
	}
	if _, err := l.Once(ctx); err != nil {
		t.Fatal("new certificate unusable", err)
	}
	f.Close()
	l.queue(protocol.Result{Service: "x"})
	first, err := l.Once(ctx)
	if err == nil || len(l.pending) != 1 {
		t.Fatal("results lost while offline", err)
	}
	for i := 0; i < 5; i++ {
		l.Once(ctx)
	}
	if later, _ := l.Once(ctx); later <= first {
		t.Fatal("no backoff", first, later)
	}
}

func TestBackoffBounds(t *testing.T) {
	for _, n := range []int{0, 1, 5, 100} {
		if d := Backoff(n); d <= 0 || d > 5*time.Minute {
			t.Fatal(n, d)
		}
	}
}

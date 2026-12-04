//go:build e2e

package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jt13890/config-manager/internal/server/ca"
)

func identity(t *testing.T, authority *ca.CA, id string, life time.Duration) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := authority.SignAgent(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), id, life)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(crt)
	return tls.Certificate{Certificate: [][]byte{b.Bytes}, PrivateKey: key}
}

// checkin returns the status code, or 0 if the connection itself failed.
func checkin(url string, roots *x509.CertPool, cert *tls.Certificate, local string, wait int, header string) (int, error) {
	cfg := &tls.Config{RootCAs: roots}
	if cert != nil {
		// Send the certificate even if the server's hints do not match it.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	}
	tr := &http.Transport{TLSClientConfig: cfg}
	if local != "" {
		tr.DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}).DialContext
	}
	defer tr.CloseIdleConnections()
	body, err := json.Marshal(map[string]any{"hostname": "probe", "wait_seconds": wait, "revision": revision})
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest("POST", url+"/v1/checkin", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if header != "" {
		req.Header.Set("X-CM-Client-Cert", header)
	}
	r, err := (&http.Client{Transport: tr, Timeout: 70 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = r.Body.Close() }()
	var out struct{ Revision string }
	if json.NewDecoder(r.Body).Decode(&out) == nil && out.Revision != "" {
		revision = out.Revision
	}
	return r.StatusCode, nil
}

var revision string

func authorityOf(t *testing.T, s *server) (*ca.CA, *x509.CertPool) {
	a, err := ca.Open(s.data + "/ca")
	if err != nil {
		t.Fatal(err)
	}
	return a, a.Pool()
}

func TestMTLSNegative(t *testing.T) {
	s := newServer(t)
	a := newAgent(t, s, "web", "systemd")
	authority, roots := authorityOf(t, s)
	url := "https://" + s.agent
	good := identity(t, authority, a.id, time.Hour)
	if code, err := checkin(url, roots, &good, "", 0, ""); code != 200 {
		t.Fatal("control case", code, err)
	}
	if code, err := checkin(url, roots, nil, "", 0, ""); code != 401 {
		t.Error("no certificate:", code, err)
	}
	foreign, err := ca.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wrong := identity(t, foreign, a.id, time.Hour)
	if code, err := checkin(url, roots, &wrong, "", 0, ""); code != 0 {
		t.Error("wrong CA accepted:", code)
	} else {
		t.Log("wrong CA:", err)
	}
	expired := identity(t, authority, a.id, -time.Minute)
	if code, err := checkin(url, roots, &expired, "", 0, ""); code != 0 {
		t.Error("expired accepted:", code)
	} else {
		t.Log("expired:", err)
	}
	header := base64.StdEncoding.EncodeToString(good.Certificate[0])
	if code, _ := checkin(url, roots, nil, "", 0, header); code != 401 {
		t.Error("spoofed header with proxy mode off:", code)
	}
	s.api("POST", "/api/hosts/"+a.id+"/revoke", map[string]any{}, nil)
	if code, _ := checkin(url, roots, &good, "", 0, ""); code != 403 {
		t.Error("revoked:", code)
	}
}

func TestDrainLongPolls(t *testing.T) {
	s := newServer(t)
	a := newAgent(t, s, "web", "systemd")
	authority, roots := authorityOf(t, s)
	good := identity(t, authority, a.id, time.Hour)
	url := "https://" + s.agent
	revision = ""
	if code, err := checkin(url, roots, &good, "", 0, ""); code != 200 {
		t.Fatal(code, err)
	}
	const n = 5
	results := make(chan int, n)
	for range n {
		go func() { code, _ := checkin(url, roots, &good, "", 50, ""); results <- code }()
	}
	eventually(t, "long-polls in flight", 10*time.Second, func() bool {
		r, err := http.Get("http://" + s.ops + "/metrics")
		if err != nil {
			return false
		}
		defer func() { _ = r.Body.Close() }()
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		return strings.Contains(b.String(), "cm_longpolls_in_flight 5")
	})
	start := time.Now()
	s.stop() // requires exit status 0
	for range n {
		if code := <-results; code != 200 {
			t.Fatal("long-poll was cut off:", code)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatal("slow shutdown", d)
	} else {
		t.Log("drained", n, "long-polls and exited in", d)
	}
}

func TestCertificateAndCARotation(t *testing.T) {
	s := newServer(t)
	a := newAgent(t, s, "web", "systemd")
	s.config("haproxy", hap, "web", "# one\n")
	a.start()
	a.waitFile(hap, "# one\n")
	read := func() string { d, _ := os.ReadFile(a.state + "/identity.pem"); return string(d) }
	for _, step := range []string{"prepare", "activate", "retire"} {
		before := read()
		s.stop()
		if err := sh(repo, []string{"CM_DATA_DIR=" + s.data}, bin+"/server", "ca-rotate", step); err != nil {
			t.Fatal(err)
		}
		s.start()
		eventually(t, "renewal after "+step, 40*time.Second, func() bool { return read() != before })
		s.config("haproxy", hap, "web", "# after "+step+"\n")
		a.waitFile(hap, "# after "+step+"\n")
	}
}

// Uses a real HAProxy as the reverse proxy in front of the real server.
func TestReverseProxy(t *testing.T) {
	haproxy, err := exec.LookPath("haproxy")
	if err != nil {
		t.Skip("haproxy not installed")
	}
	run := func(t *testing.T, conf string) {
		f := t.TempDir() + "/proxy.cfg"
		write(t, f, conf)
		var log logBuf
		c := exec.Command(haproxy, "-db", "-f", f)
		c.Stdout, c.Stderr = &log, &log
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = c.Process.Kill()
			_ = c.Wait()
			if t.Failed() {
				t.Log(log.String())
			}
		})
		time.Sleep(time.Second)
	}
	const defaults = "defaults\n timeout connect 5s\n timeout client 70s\n timeout server 70s\n"
	t.Run("passthrough", func(t *testing.T) {
		s := newServer(t)
		front := freePort(t)
		run(t, defaults+" mode tcp\nlisten agents\n bind "+front+"\n server s "+s.agent+"\n")
		s.agent = front
		a := newAgent(t, s, "web", "systemd")
		s.config("haproxy", hap, "web", "# via passthrough\n")
		a.start()
		a.waitFile(hap, "# via passthrough\n")
	})
	t.Run("terminating", func(t *testing.T) {
		s := newServer(t, "CM_TRUSTED_PROXIES=127.0.0.2/32")
		dir := t.TempDir()
		if err := sh(repo, []string{"CM_DATA_DIR=" + s.data}, bin+"/server", "issue-cert", dir+"/proxy", "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		crt, err1 := os.ReadFile(dir + "/proxy.crt")
		key, err2 := os.ReadFile(dir + "/proxy.key")
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		write(t, dir+"/proxy.pem", string(crt)+string(key))
		front := freePort(t)
		cacrt := s.data + "/ca/ca.crt"
		run(t, defaults+" mode http\nfrontend agents\n bind "+front+" ssl crt "+dir+"/proxy.pem ca-file "+cacrt+" verify optional\n"+
			" http-request del-header X-CM-Client-Cert\n http-request set-header X-CM-Client-Cert %[ssl_c_der,base64] if { ssl_c_used }\n default_backend server\n"+
			"backend server\n server s "+s.agent+" ssl verify required ca-file "+cacrt+" sni str(localhost) verifyhost localhost source 127.0.0.2\n")
		direct := s.agent
		s.agent = front
		a := newAgent(t, s, "web", "systemd")
		s.config("haproxy", hap, "web", "# via terminating proxy\n")
		a.start()
		a.waitFile(hap, "# via terminating proxy\n")
		authority, roots := authorityOf(t, s)
		stolen := base64.StdEncoding.EncodeToString(identity(t, authority, a.id, time.Hour).Certificate[0])
		if code, err := checkin("https://"+direct, roots, nil, "", 0, stolen); code != 401 {
			t.Error("direct spoofed header:", code, err)
		}
		if code, err := checkin("https://"+front, roots, nil, "", 0, stolen); code != 401 {
			t.Error("spoofed header through the proxy without a certificate:", code, err)
		}
	})
}

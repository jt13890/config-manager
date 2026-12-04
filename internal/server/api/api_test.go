package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jt13890/config-manager/internal/server/auth"
	"github.com/jt13890/config-manager/internal/server/ca"
	"github.com/jt13890/config-manager/internal/server/secrets"
	"github.com/jt13890/config-manager/internal/server/store"
	"github.com/jt13890/config-manager/internal/shared/protocol"
)

type rig struct {
	t     *testing.T
	s     *Server
	admin http.Handler
	log   *bytes.Buffer
}

func newRig(t *testing.T) *rig {
	dir := t.TempDir()
	st, err := store.Open(context.Background(), "sqlite", filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	authority, err := ca.Open(filepath.Join(dir, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	box, err := secrets.Open(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	log := &bytes.Buffer{}
	s := New(Options{Store: st, CA: authority, Box: box, ReleasesDir: filepath.Join(dir, "rel"), Log: slog.New(slog.NewTextHandler(log, nil))})
	return &rig{t: t, s: s, admin: s.AdminHandler(), log: log}
}

func (r *rig) call(h http.Handler, method, path, token string, body any, mod ...func(*http.Request)) (int, []byte) {
	var b bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&b).Encode(body); err != nil {
			r.t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &b)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, m := range mod {
		m(req)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

func (r *rig) must(method, path, token string, body any, out any) {
	r.t.Helper()
	code, data := r.call(r.admin, method, path, token, body)
	if code != 200 {
		r.t.Fatalf("%s %s: %d %s", method, path, code, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			r.t.Fatal(err)
		}
	}
}

const password = "correct horse battery"

func (r *rig) login(name, role string) string {
	if err := r.s.CreateUser(context.Background(), name, role, password); err != nil {
		r.t.Fatal(err)
	}
	var out struct{ Token string }
	r.must("POST", "/api/login", "", map[string]string{"username": name, "password": password}, &out)
	return out.Token
}

func csr(t *testing.T) string {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (r *rig) token(admin, group string, ttl int) string {
	var out struct{ Token string }
	r.must("POST", "/api/tokens", admin, map[string]any{"group": group, "ttl_seconds": ttl}, &out)
	return out.Token
}

func (r *rig) enroll(token, name string) (int, protocol.CertResponse) {
	code, data := r.call(r.s.AgentHandler(), "POST", protocol.PathEnroll, "", protocol.EnrollRequest{Token: token, Hostname: name, CSR: csr(r.t)})
	var out protocol.CertResponse
	_ = json.Unmarshal(data, &out) // empty on errors
	return code, out
}

func TestEnrollmentTokens(t *testing.T) {
	r := newRig(t)
	admin := r.login("root", auth.Admin)
	tok := r.token(admin, "web", 60)
	if code, _ := r.enroll(tok, "h1"); code != 200 {
		t.Fatal("first use", code)
	}
	if code, _ := r.enroll(tok, "h2"); code != 403 {
		t.Fatal("reuse accepted", code)
	}
	expired := r.token(admin, "web", 1)
	time.Sleep(1100 * time.Millisecond)
	if code, _ := r.enroll(expired, "h3"); code != 403 {
		t.Fatal("expired accepted", code)
	}
	if code, _ := r.enroll("made-up", "h4"); code != 403 {
		t.Fatal("unknown accepted", code)
	}
	// Concurrent use: exactly one wins.
	tok = r.token(admin, "web", 60)
	codes := make(chan int, 8)
	for range 8 {
		go func() { c, _ := r.enroll(tok, "race"); codes <- c }()
	}
	wins := 0
	for range 8 {
		if <-codes == 200 {
			wins++
		}
	}
	if wins != 1 {
		t.Fatal("token used", wins, "times")
	}
}

func TestRBAC(t *testing.T) {
	r := newRig(t)
	tokens := map[string]string{}
	for _, role := range []string{auth.Admin, auth.Operator, auth.ReadOnly} {
		tokens[role] = r.login(role, role)
	}
	cfg := map[string]any{"service": "haproxy", "path": "/etc/haproxy/haproxy.cfg", "scope": "group", "target": "web", "content": "x"}
	for _, tc := range []struct {
		method, path, role string
		body               any
		want               int
	}{
		{"GET", "/api/hosts", "", nil, 401},
		{"GET", "/api/hosts", auth.ReadOnly, nil, 200},
		{"POST", "/api/configs", auth.ReadOnly, cfg, 403},
		{"POST", "/api/configs", auth.Operator, cfg, 200},
		{"GET", "/api/secrets", auth.ReadOnly, nil, 403},
		{"POST", "/api/tokens", auth.Operator, map[string]any{}, 403},
		{"GET", "/api/users", auth.Operator, nil, 403},
		{"PUT", "/api/rollout", auth.Operator, map[string]any{"agent_version": "1.0.0", "allow_downgrade": true}, 403},
		{"PUT", "/api/rollout", auth.Admin, map[string]any{"agent_version": "1.0.0", "allow_downgrade": true}, 200},
		{"GET", "/api/users", auth.Admin, nil, 200},
	} {
		if code, data := r.call(r.admin, tc.method, tc.path, tokens[tc.role], tc.body); code != tc.want {
			t.Errorf("%s %s as %q: %d %s", tc.method, tc.path, tc.role, code, data)
		}
	}
	code, _ := r.call(r.admin, "POST", "/api/configs", tokens[auth.Admin], cfg, func(q *http.Request) { q.Header.Set("Content-Type", "text/plain") })
	if code != 415 {
		t.Error("non-JSON accepted", code)
	}
}

func TestLoginTOTPAndThrottle(t *testing.T) {
	r := newRig(t)
	tok := r.login("alice", auth.Admin)
	var setup struct{ Secret string }
	r.must("POST", "/api/me/totp", tok, map[string]string{}, &setup)
	step := time.Now().Unix() / 30
	code, _ := auth.TOTPCode(setup.Secret, step-1)
	r.must("POST", "/api/me/totp/confirm", tok, map[string]string{"code": code}, nil)
	login := func(pw, totp string) int {
		c, _ := r.call(r.admin, "POST", "/api/login", "", map[string]string{"username": "alice", "password": pw, "totp": totp})
		return c
	}
	if login(password, "") != 401 || login(password, code) != 401 {
		t.Fatal("missing or replayed code accepted")
	}
	next, _ := auth.TOTPCode(setup.Secret, step)
	if got := login(password, next); got != 200 {
		t.Fatal("valid code refused", got)
	}
	for range maxFailures {
		login("wrong password!!", "")
	}
	if got := login(password, next); got != 429 {
		t.Fatal("not throttled", got)
	}
}

func TestPrecedenceSecretsVersionsRollback(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	admin := r.login("root", auth.Admin)
	code, cert := r.enroll(r.token(admin, "web", 60), "h1")
	if code != 200 {
		t.Fatal(code)
	}
	id := cert.AgentID
	const path = "/etc/sssd/sssd.conf"
	save := func(scope, target, content string) string {
		var out struct{ ID string }
		r.must("POST", "/api/configs", admin, map[string]any{"service": "sssd", "path": path, "scope": scope, "target": target, "content": content, "template": true}, &out)
		return out.ID
	}
	r.must("PUT", "/api/groups/web", admin, map[string]any{"vars": map[string]string{"a": "group", "b": "group"}, "drift_policy": "overwrite"}, nil)
	r.must("PUT", "/api/hosts/"+id, admin, map[string]any{"group": "web", "vars": map[string]string{"b": "host"}}, nil)
	gid := save("group", "web", "[sssd]\nx = {{.Vars.a}} {{.Vars.b}} {{.Host.Hostname}}\npw = {{secret \"bind\"}}\n")
	var h Host
	get := func() rendered {
		if err := r.s.Store.Get(ctx, kHost, id, &h); err != nil {
			t.Fatal(err)
		}
		d, err := r.s.desired(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := get(); len(d.resp.Services) != 0 || d.errors["sssd"] == "" {
		t.Fatal("service with a missing secret was delivered", d.resp)
	}
	const secret = "s3cr3t-value-xyz"
	r.must("PUT", "/api/secrets", admin, map[string]string{"scope": "group", "target": "web", "name": "bind", "value": secret}, nil)
	content := func() string {
		d := get()
		if len(d.resp.Services) != 1 {
			t.Fatal(d.errors)
		}
		return string(d.blobs[d.resp.Services[0].Files[0].SHA256])
	}
	if c := content(); c != "[sssd]\nx = group host h1\npw = "+secret+"\n" {
		t.Fatal(c)
	}
	if get().resp.Services[0].DriftPolicy != "overwrite" {
		t.Fatal("group policy ignored")
	}
	for _, kind := range []string{kSecret, kAudit, kConfig, kVersion, kHost} {
		docs, _ := r.s.Store.List(ctx, kind, "", false, 0)
		if bytes.Contains(bytes.Join(docs, nil), []byte(secret)) {
			t.Fatal("plaintext secret stored in", kind)
		}
	}
	_, view := r.call(r.admin, "GET", "/api/hosts/"+id, admin, nil)
	_, listing := r.call(r.admin, "GET", "/api/secrets", admin, nil)
	if strings.Contains(string(view)+string(listing)+r.log.String(), secret) {
		t.Fatal("secret exposed by API or log")
	}
	hid := save("host", id, "[sssd]\nhost = override\n")
	if content() != "[sssd]\nhost = override\n" {
		t.Fatal("host override lost")
	}
	r.must("DELETE", "/api/configs/"+hid, admin, nil, nil)
	save("group", "web", "[sssd]\nv = 2\n")
	r.must("POST", "/api/configs/"+gid+"/rollback", admin, map[string]int{"version": 1}, nil)
	var versions []Version
	r.must("GET", "/api/configs/"+gid+"/versions", admin, nil, &versions)
	if len(versions) != 3 || versions[1].Content != "[sssd]\nv = 2\n" || versions[0].Content != versions[2].Content {
		t.Fatalf("%+v", versions)
	}
	var diff struct{ Diff string }
	r.must("GET", "/api/configs/"+gid+"/diff?from=2&to=3", admin, nil, &diff)
	if !strings.Contains(diff.Diff, "-v = 2") {
		t.Fatal(diff.Diff)
	}
	// Server-side syntax check.
	if code, _ := r.call(r.admin, "POST", "/api/configs", admin, map[string]any{"service": "sssd", "path": path, "scope": "group", "target": "web", "content": "garbage"}); code != 400 {
		t.Fatal("bad syntax accepted", code)
	}
}

func TestProxyHeader(t *testing.T) {
	r := newRig(t)
	admin := r.login("root", auth.Admin)
	_, cert := r.enroll(r.token(admin, "", 60), "h1")
	b, _ := pem.Decode([]byte(cert.Certificate))
	r.s.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")}
	send := func(remote string, values ...string) int {
		code, _ := r.call(r.s.AgentHandler(), "POST", protocol.PathCheckin, "", protocol.CheckinRequest{Hostname: "h1"}, func(q *http.Request) {
			q.RemoteAddr = remote
			q.TLS = nil
			for _, v := range values {
				q.Header.Add(ClientCertHeader, v)
			}
		})
		return code
	}
	nginx, haproxy := url.PathEscape(cert.Certificate), base64.StdEncoding.EncodeToString(b.Bytes)
	if send("10.0.0.5:1", nginx) != 200 || send("10.0.0.5:1", haproxy) != 200 {
		t.Fatal("proxy refused")
	}
	for name, code := range map[string]int{
		"spoofed from elsewhere": send("10.0.0.6:1", haproxy),
		"proxy without header":   send("10.0.0.5:1"),
		"duplicated header":      send("10.0.0.5:1", haproxy, haproxy),
		"garbage":                send("10.0.0.5:1", "x"),
	} {
		if code != 401 {
			t.Error(name, code)
		}
	}
	r.s.TrustedProxies = nil
	if send("10.0.0.5:1", haproxy) != 401 {
		t.Fatal("header accepted with proxy mode off")
	}
}

package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jt13890/config-manager/internal/server/auth"
)

var enc = base64.RawURLEncoding.EncodeToString

// fake is a stand-in provider, just enough to hand out chosen tokens. The
// test against a real provider is in test/e2e.
type fake struct {
	url   string
	token string
	rsa   *rsa.PrivateKey
	ec    *ecdsa.PrivateKey
	form  map[string]string
	basic [2]string
}

func newFake(t *testing.T) (*fake, *Provider) {
	f := &fake{}
	var err error
	if f.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if f.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	point, err := f.ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v any
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			v = map[string]any{"issuer": f.url, "authorization_endpoint": f.url + "/auth", "token_endpoint": f.url + "/token", "jwks_uri": f.url + "/keys"}
		case "/keys":
			v = map[string]any{"keys": []jwk{
				{Kty: "RSA", Kid: "r", Use: "sig", N: enc(f.rsa.N.Bytes()), E: enc(big.NewInt(int64(f.rsa.E)).Bytes())},
				{Kty: "EC", Kid: "e", Crv: "P-256", X: enc(point[1:33]), Y: enc(point[33:])},
			}}
		case "/token":
			_ = r.ParseForm()
			f.form = map[string]string{}
			for k := range r.PostForm {
				f.form[k] = r.PostForm.Get(k)
			}
			f.basic[0], f.basic[1], _ = r.BasicAuth()
			v = map[string]any{"id_token": f.token, "access_token": "unused"}
		default:
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	p, err := New(Config{Issuer: f.url, ClientID: "cm", ClientSecret: "s3cret", RedirectURL: "https://cm.example/api/oidc/callback",
		Groups: map[string][]string{auth.Admin: {"Server Admins"}, auth.ReadOnly: {"staff"}}, Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return f, p
}

func (f *fake) sign(t *testing.T, alg, kid string, claims map[string]any) string {
	head, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid})
	body, _ := json.Marshal(claims)
	signed := enc(head) + "." + enc(body)
	d := sha256.Sum256([]byte(signed))
	var sig []byte
	switch alg {
	case "RS256":
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, f.rsa, crypto.SHA256, d[:]); err != nil {
			t.Fatal(err)
		}
	case "ES256":
		r, s, err := ecdsa.Sign(rand.Reader, f.ec, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "HS256": // the classic confusion: the public key used as an HMAC key
		m := hmac.New(sha256.New, f.rsa.N.Bytes())
		m.Write([]byte(signed))
		sig = m.Sum(nil)
	}
	return signed + "." + enc(sig)
}

func (f *fake) claims(change map[string]any) map[string]any {
	c := map[string]any{"iss": f.url, "sub": "abc", "aud": "cm", "nonce": "n", "iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "joe", "groups": []string{"staff", "Server Admins"}}
	for k, v := range change {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func TestExchange(t *testing.T) {
	f, p := newFake(t)
	ctx := context.Background()
	for alg, kid := range map[string]string{"RS256": "r", "ES256": "e"} {
		f.token = f.sign(t, alg, kid, f.claims(nil))
		id, err := p.Exchange(ctx, "code", "verifier", "n")
		if err != nil {
			t.Fatal(alg, err)
		}
		if id.Subject != "abc" || id.Username != "joe" || p.Role(id.Groups) != auth.Admin {
			t.Fatalf("%s: %+v", alg, id)
		}
	}
	if f.form["code_verifier"] != "verifier" || f.form["client_secret"] != "" || f.basic != [2]string{"cm", "s3cret"} {
		t.Error("token request:", f.form, f.basic)
	}
	if p.Role([]string{"other"}) != "" || p.Role(nil) != "" {
		t.Error("unmapped groups granted a role")
	}
	good := f.sign(t, "RS256", "r", f.claims(nil))
	parts := strings.Split(good, ".")
	other, _ := json.Marshal(f.claims(map[string]any{"sub": "someone-else"}))
	for name, token := range map[string]string{
		"unsigned":        enc([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".",
		"HMAC":            f.sign(t, "HS256", "r", f.claims(nil)),
		"altered claims":  parts[0] + "." + enc(other) + "." + parts[2],
		"unknown key":     f.sign(t, "RS256", "zzz", f.claims(nil)),
		"key type":        f.sign(t, "RS256", "e", f.claims(nil)),
		"wrong issuer":    f.sign(t, "RS256", "r", f.claims(map[string]any{"iss": "https://evil.example"})),
		"wrong audience":  f.sign(t, "RS256", "r", f.claims(map[string]any{"aud": "other"})),
		"extra audience":  f.sign(t, "RS256", "r", f.claims(map[string]any{"aud": []string{"cm", "other"}})),
		"wrong azp":       f.sign(t, "RS256", "r", f.claims(map[string]any{"azp": "other"})),
		"expired":         f.sign(t, "RS256", "r", f.claims(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})),
		"no expiry":       f.sign(t, "RS256", "r", f.claims(map[string]any{"exp": nil})),
		"from the future": f.sign(t, "RS256", "r", f.claims(map[string]any{"iat": time.Now().Add(time.Hour).Unix()})),
		"wrong nonce":     f.sign(t, "RS256", "r", f.claims(map[string]any{"nonce": "x"})),
		"no subject":      f.sign(t, "RS256", "r", f.claims(map[string]any{"sub": nil})),
		"garbage":         "a.b",
	} {
		f.token = token
		if _, err := p.Exchange(ctx, "code", "verifier", "n"); err == nil {
			t.Error(name, "was accepted")
		}
	}
}

func TestConfiguration(t *testing.T) {
	ok := Config{Issuer: "https://id.example/app/", ClientID: "c", RedirectURL: "https://cm.example/cb",
		Groups: map[string][]string{auth.Admin: {"a"}}}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"plain http issuer":   func(c *Config) { c.Issuer = "http://id.example" },
		"plain http redirect": func(c *Config) { c.RedirectURL = "http://cm.example/cb" },
		"no client":           func(c *Config) { c.ClientID = "" },
		"no groups":           func(c *Config) { c.Groups = nil },
	} {
		c := ok
		change(&c)
		if _, err := New(c); err == nil {
			t.Error(name, "was accepted")
		}
	}
	// The provider must call itself by the configured issuer, to the letter.
	f, p := newFake(t)
	p.Issuer = f.url + "/"
	if _, err := p.AuthURL(context.Background(), "s", "n", "v"); err == nil {
		t.Error("issuer mismatch was accepted")
	}
}

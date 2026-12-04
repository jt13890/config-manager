package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jt13890/config-manager/internal/server/auth"
	"github.com/jt13890/config-manager/internal/server/oidc"
)

// idp is a stand-in provider written for this test, not a real product. It
// enforces PKCE and single-use codes, and signs real RS256 tokens.
type idp struct {
	srv       *httptest.Server
	url       string
	key       *rsa.PrivateKey
	user, sub string
	groups    []string
	codes     map[string]url.Values // code -> authorization request
}

func newIDP(t *testing.T) (*idp, *oidc.Provider) {
	p := &idp{user: "joe", sub: "1", groups: []string{"Server Admins"}, codes: map[string]url.Values{}}
	var err error
	if p.key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v any
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			v = map[string]any{"issuer": p.url, "authorization_endpoint": p.url + "/auth", "token_endpoint": p.url + "/token", "jwks_uri": p.url + "/keys"}
		case "/keys":
			v = map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k", "n": b64(p.key.N.Bytes()), "e": b64(big.NewInt(int64(p.key.E)).Bytes())}}}
		case "/token":
			_ = r.ParseForm()
			req, found := p.codes[r.PostForm.Get("code")]
			id, secret, _ := r.BasicAuth()
			if !found || id != "cm" || secret != "client-secret" || oidc.Challenge(r.PostForm.Get("code_verifier")) != req.Get("code_challenge") {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			delete(p.codes, r.PostForm.Get("code"))
			head := b64([]byte(`{"alg":"RS256","kid":"k"}`))
			claims, _ := json.Marshal(map[string]any{"iss": p.url, "aud": "cm", "sub": p.sub, "nonce": req.Get("nonce"),
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "preferred_username": p.user, "groups": p.groups})
			d := sha256.Sum256([]byte(head + "." + b64(claims)))
			sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, d[:])
			if err != nil {
				t.Error(err)
			}
			v = map[string]string{"id_token": head + "." + b64(claims) + "." + b64(sig)}
		}
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	p.url, p.srv = srv.URL, srv
	provider, err := oidc.New(oidc.Config{Issuer: p.url, ClientID: "cm", ClientSecret: "client-secret",
		RedirectURL: "https://cm.example/api/oidc/callback", Client: srv.Client(),
		Groups: map[string][]string{auth.Admin: {"Server Admins"}, auth.ReadOnly: {"staff"}}})
	if err != nil {
		t.Fatal(err)
	}
	return p, provider
}

// browser keeps cookies between requests to the admin handler.
type browser struct {
	r       *rig
	cookies map[string]*http.Cookie
}

func (b *browser) do(method, target, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	b.r.admin.ServeHTTP(w, req)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
			continue
		}
		if !c.Secure || !c.HttpOnly || c.Path != "/" || c.SameSite == 0 {
			b.r.t.Error("weak cookie", c.String())
		}
		b.cookies[c.Name] = c
	}
	return w
}

// signIn runs the flow and returns the final fragment and the session token.
func (b *browser) signIn(p *idp) (string, string) {
	b.r.t.Helper()
	w := b.do("GET", "/api/oidc/login", "", "")
	to, err := url.Parse(w.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(to.String(), p.url+"/auth?") {
		b.r.t.Fatal(w.Code, w.Header())
	}
	q := to.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
		b.r.t.Fatal(q)
	}
	code, _ := auth.NewToken()
	p.codes[code] = q
	w = b.do("GET", "/api/oidc/callback?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), "", "")
	where := w.Header().Get("Location")
	if where != "/#oidc" {
		return where, ""
	}
	w = b.do("POST", "/api/oidc/session", "{}", "")
	var s struct{ Token, Role string }
	if err := json.Unmarshal(w.Body.Bytes(), &s); w.Code != 200 || err != nil {
		b.r.t.Fatal(w.Code, w.Body)
	}
	return where, s.Token
}

func TestOIDCSignIn(t *testing.T) {
	r := newRig(t)
	p, provider := newIDP(t)
	r.s.OIDC = provider
	b := &browser{r, map[string]*http.Cookie{}}
	me := func(token string) (int, string) {
		w := b.do("GET", "/api/me", "", token)
		return w.Code, w.Body.String()
	}

	_, admin := b.signIn(p)
	if code, body := me(admin); code != 200 || !strings.Contains(body, `"oidc:joe"`) || !strings.Contains(body, `"admin"`) {
		t.Fatal(code, body)
	}
	if w := b.do("POST", "/api/oidc/session", "{}", ""); w.Code != 401 {
		t.Error("the session was handed out twice:", w.Code)
	}
	// A demotion applies to existing sessions at the next sign-in.
	p.groups = []string{"staff"}
	_, reader := b.signIn(p)
	if w := b.do("GET", "/api/users", "", admin); w.Code != 403 {
		t.Error("old session kept admin:", w.Code)
	}
	p.groups = []string{"strangers"}
	if where, _ := b.signIn(p); where != "/#oidc-error=norole" {
		t.Error(where)
	}
	if code, _ := me(reader); code != 403 {
		t.Error("access survived losing every group:", code)
	}
	// The same username from another subject must not take the account over.
	p.groups, p.sub = []string{"Server Admins"}, "2"
	if where, _ := b.signIn(p); where != "/#oidc-error=denied" {
		t.Error("takeover:", where)
	}
	p.sub = "1"
	if _, token := b.signIn(p); token == "" {
		t.Fatal("rightful owner refused")
	}
	// A replayed or foreign state is refused.
	w := b.do("GET", "/api/oidc/login", "", "")
	to, _ := url.Parse(w.Header().Get("Location"))
	code, _ := auth.NewToken()
	p.codes[code] = to.Query()
	w = b.do("GET", "/api/oidc/callback?code="+code+"&state=forged", "", "")
	if got := w.Header().Get("Location"); got != "/#oidc-error=expired" {
		t.Error(got)
	}
	// Turning single sign-on off ends its sessions.
	_, token := b.signIn(p)
	r.s.OIDC = nil
	if code, _ := me(token); code != 401 {
		t.Error("session outlived single sign-on:", code)
	}
	if strings.Contains(r.log.String(), "client-secret") || strings.Contains(r.log.String(), token) {
		t.Error("a secret reached the log")
	}
}

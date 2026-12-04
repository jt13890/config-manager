package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jt13890/config-manager/internal/server/auth"
	"github.com/jt13890/config-manager/internal/server/oidc"
)

// Without a provider configured nothing changes, and with one that cannot be
// reached local sign-in keeps working. The full flow is tested in test/e2e.
func TestOIDCEdges(t *testing.T) {
	r := newRig(t)
	if code, body := r.call(r.admin, "GET", "/api/oidc", "", nil); code != 200 || !strings.Contains(string(body), `"enabled":false`) {
		t.Fatal(code, string(body))
	}
	if code, _ := r.call(r.admin, "GET", "/api/oidc/login", "", nil); code != 404 {
		t.Error("login without a provider:", code)
	}
	p, err := oidc.New(oidc.Config{Issuer: "https://127.0.0.1:1", ClientID: "c", RedirectURL: "https://cm.example/api/oidc/callback",
		Groups: map[string][]string{auth.Admin: {"a"}}})
	if err != nil {
		t.Fatal(err)
	}
	r.s.OIDC = p
	redirect := func(path string) string {
		w := httptest.NewRecorder()
		r.admin.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusSeeOther {
			t.Fatal(path, w.Code, w.Body)
		}
		return w.Header().Get("Location")
	}
	if got := redirect("/api/oidc/login"); got != "/#oidc-error=unavailable" {
		t.Error(got)
	}
	// A callback this browser never started is refused before anything is sent.
	if got := redirect("/api/oidc/callback?code=x&state=y"); got != "/#oidc-error=expired" {
		t.Error(got)
	}
	if code, _ := r.call(r.admin, "POST", "/api/oidc/session", "", struct{}{}); code != 401 {
		t.Error("session without a sign-in:", code)
	}
	if err := r.s.CreateUser(t.Context(), "root", auth.Admin, "a-long-password"); err != nil {
		t.Fatal(err)
	}
	var login struct{ Token string }
	code, body := r.call(r.admin, "POST", "/api/login", "", map[string]string{"username": "root", "password": "a-long-password"})
	if err := json.Unmarshal(body, &login); code != 200 || err != nil {
		t.Fatal(code, string(body))
	}
	// External accounts cannot be given a password, which would bypass the provider.
	if err := r.s.Store.Insert(t.Context(), kUser, "oidc:joe", User{Name: "oidc:joe", Role: auth.Admin, Subject: "i|s"}); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]map[string]any{
		"password": {"role": "admin", "password": "another-long-password"},
		"totp":     {"role": "admin", "reset_totp": true},
	} {
		if code, _ := r.call(r.admin, "PUT", "/api/users/oidc:joe", login.Token, body); code != 400 {
			t.Error(name, code)
		}
	}
	r.must("PUT", "/api/users/oidc:joe", login.Token, map[string]any{"role": "admin", "disabled": true}, nil)
	if code, _ := r.call(r.admin, "POST", "/api/login", "", map[string]string{"username": "oidc:joe", "password": ""}); code != 401 {
		t.Error("external account signed in locally:", code)
	}
}

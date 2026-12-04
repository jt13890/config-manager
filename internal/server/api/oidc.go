package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"time"

	"github.com/jt13890/config-manager/internal/server/auth"
	"github.com/jt13890/config-manager/internal/server/store"
)

// Accounts from the identity provider are stored under this prefix. Local
// names cannot contain a colon, so the two never collide.
const oidcPrefix = "oidc:"

// oidcReset marks an account that the next sign-in with its name may claim.
// It is not empty, so the account stays an external one.
const oidcReset = "reset"

var oidcNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@+-]{0,127}$`)

// The two cookies only carry a sign-in across the redirects. The API itself
// still authenticates with bearer tokens alone.
const (
	flowCookie   = "__Host-cm_oidc_flow"
	resultCookie = "__Host-cm_oidc_result"
	flowLife     = 10 * time.Minute
	resultLife   = time.Minute
)

type oidcFlow struct {
	State, Nonce, Verifier string
	Expires                int64
}

type oidcResult struct {
	Token, Role string
	Expires     int64
}

func (s *Server) setSealed(w http.ResponseWriter, name string, v any, life time.Duration, site http.SameSite) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: s.Box.Seal(string(data), name), Path: "/",
		MaxAge: int(life / time.Second), Secure: true, HttpOnly: true, SameSite: site})
	return nil
}

// takeSealed reads a cookie and tells the browser to drop it.
func (s *Server) takeSealed(w http.ResponseWriter, r *http.Request, name string, v any) error {
	c, err := r.Cookie(name)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: name, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
	data, err := s.Box.Unseal(c.Value, name)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(data), v)
}

func (s *Server) oidcRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/oidc", s.wrap(func(w http.ResponseWriter, _ *http.Request) error {
		if s.OIDC == nil {
			return ok(w, map[string]any{"enabled": false})
		}
		return ok(w, map[string]any{"enabled": true, "name": s.OIDC.Name})
	}))
	mux.HandleFunc("GET /api/oidc/login", s.wrap(s.oidcLogin))
	mux.HandleFunc("GET /api/oidc/callback", s.wrap(s.oidcCallback))
	mux.HandleFunc("POST /api/oidc/session", s.wrap(s.oidcSession))
}

// toUI sends the browser back to the page with a note in the fragment. Errors
// are codes the page translates, so a crafted link cannot put text on it.
func toUI(w http.ResponseWriter, r *http.Request, fragment string) error {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/#"+fragment, http.StatusSeeOther)
	return nil
}

func uiError(w http.ResponseWriter, r *http.Request, code string) error {
	return toUI(w, r, "oidc-error="+code)
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) error {
	if s.OIDC == nil {
		return fail(404, "not found")
	}
	state, _ := auth.NewToken()
	nonce, _ := auth.NewToken()
	verifier, _ := auth.NewToken()
	target, err := s.OIDC.AuthURL(r.Context(), state, nonce, verifier)
	if err != nil {
		s.Log.Warn("identity provider unavailable", "error", err)
		return uiError(w, r, "unavailable")
	}
	flow := oidcFlow{state, nonce, verifier, time.Now().Add(flowLife).Unix()}
	// Lax: the cookie must come back on the redirect from the provider.
	if err := s.setSealed(w, flowCookie, flow, flowLife, http.SameSiteLaxMode); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther)
	return nil
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) error {
	if s.OIDC == nil {
		return fail(404, "not found")
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	refuse := func(who, reason, code string) error {
		s.authFailures.Add(1)
		s.Log.Warn("single sign-on refused", "remote", ip, "user", who, "reason", reason)
		s.audit(r.Context(), who, "login.failed", ip, "oidc: "+clip(reason, 200))
		return uiError(w, r, code)
	}
	var flow oidcFlow
	q := r.URL.Query()
	if err := s.takeSealed(w, r, flowCookie, &flow); err != nil || time.Now().Unix() >= flow.Expires ||
		subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(flow.State)) != 1 {
		return uiError(w, r, "expired")
	}
	if e := q.Get("error"); e != "" || q.Get("code") == "" {
		return refuse(oidcPrefix, "provider returned "+clip(e, 60), "provider")
	}
	id, err := s.OIDC.Exchange(r.Context(), q.Get("code"), flow.Verifier, flow.Nonce)
	if err != nil {
		return refuse(oidcPrefix, err.Error(), "failed")
	}
	if !oidcNameRE.MatchString(id.Username) {
		return refuse(oidcPrefix, "missing or unusable username claim "+s.OIDC.UsernameClaim, "username")
	}
	name := oidcPrefix + id.Username
	role := s.OIDC.Role(id.Groups)
	subject := s.OIDC.Issuer + "|" + id.Subject
	var u User
	denied := ""
	update := func() error {
		switch {
		case u.Subject != subject && u.Subject != oidcReset:
			denied = "username is bound to another identity"
		case u.Disabled:
			denied = "account is disabled"
		case role == "":
			// Keep the record in step, so that old sessions end too.
			u.Role = ""
			return nil
		default:
			u.Role, u.Subject = role, subject
			return nil
		}
		return errors.New(denied)
	}
	err = s.Store.Update(r.Context(), kUser, name, &u, update)
	if errors.Is(err, store.ErrNotFound) && role != "" {
		u = User{Name: name, Role: role, Subject: subject}
		err = s.Store.Insert(r.Context(), kUser, name, u)
	}
	switch {
	case denied != "":
		return refuse(name, denied, "denied")
	case role == "":
		return refuse(name, "no group grants a role", "norole")
	case err != nil:
		return err
	}
	token, hash := auth.NewToken()
	if err := s.Store.Insert(r.Context(), kSession, hash, Session{User: name, Expires: time.Now().Add(sessionLife).Unix()}); err != nil {
		return err
	}
	s.audit(r.Context(), name, "login", ip, "oidc")
	res := oidcResult{token, role, time.Now().Add(resultLife).Unix()}
	if err := s.setSealed(w, resultCookie, res, resultLife, http.SameSiteStrictMode); err != nil {
		return err
	}
	return toUI(w, r, "oidc")
}

// oidcSession hands the new session token to the page, once.
func (s *Server) oidcSession(w http.ResponseWriter, r *http.Request) error {
	// decode insists on a JSON content type, which other sites cannot send.
	if err := decode(w, r, &struct{}{}); err != nil {
		return err
	}
	var res oidcResult
	if err := s.takeSealed(w, r, resultCookie, &res); err != nil || time.Now().Unix() >= res.Expires {
		return fail(401, "sign in again")
	}
	return ok(w, map[string]string{"token": res.Token, "role": res.Role})
}

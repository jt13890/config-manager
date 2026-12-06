package api

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jt13890/config-manager/internal/modules/registry"
	"github.com/jt13890/config-manager/internal/server/auth"
	"github.com/jt13890/config-manager/internal/server/render"
	"github.com/jt13890/config-manager/internal/server/secrets"
	"github.com/jt13890/config-manager/internal/server/store"
	"github.com/jt13890/config-manager/internal/shared/protocol"
	"github.com/jt13890/config-manager/internal/shared/signing"
)

//go:embed ui
var ui embed.FS

const sessionLife = 12 * time.Hour

type userHandler func(w http.ResponseWriter, r *http.Request, u User) error

// AdminHandler serves the web UI and the admin API.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern, role string, h userHandler) { mux.HandleFunc(pattern, s.wrap(s.user(role, h))) }
	mux.HandleFunc("POST /api/login", s.wrap(s.login))
	s.oidcRoutes(mux)
	route("POST /api/logout", auth.ReadOnly, s.logout)
	route("GET /api/me", auth.ReadOnly, func(w http.ResponseWriter, _ *http.Request, u User) error {
		return ok(w, map[string]any{"name": u.Name, "role": u.Role, "totp": u.TOTP != ""})
	})
	route("POST /api/me/totp", auth.ReadOnly, s.totpBegin)
	route("POST /api/me/totp/confirm", auth.ReadOnly, s.totpConfirm)

	route("GET /api/users", auth.Admin, s.listUsers)
	route("PUT /api/users/{name}", auth.Admin, s.putUser)

	route("GET /api/tokens", auth.Admin, list[Token](s, kToken))
	route("POST /api/tokens", auth.Admin, s.newToken)

	route("GET /api/hosts", auth.ReadOnly, list[Host](s, kHost))
	route("GET /api/hosts/{id}", auth.ReadOnly, s.getHost)
	route("PUT /api/hosts/{id}", auth.Operator, s.putHost)
	route("POST /api/hosts/{id}/revoke", auth.Admin, s.revoke)
	route("POST /api/hosts/{id}/clear-cache", auth.Operator, s.clearCache)

	route("GET /api/groups", auth.ReadOnly, list[Group](s, kGroup))
	route("PUT /api/groups/{name}", auth.Operator, s.putGroup)

	route("GET /api/configs", auth.ReadOnly, list[Config](s, kConfig))
	route("POST /api/configs", auth.Operator, s.saveConfig)
	route("DELETE /api/configs/{id}", auth.Operator, s.deleteConfig)
	route("GET /api/configs/{id}/versions", auth.ReadOnly, s.versions)
	route("GET /api/configs/{id}/diff", auth.ReadOnly, s.diff)
	route("POST /api/configs/{id}/rollback", auth.Operator, s.rollback)

	route("GET /api/secrets", auth.Operator, s.listSecrets)
	route("PUT /api/secrets", auth.Operator, s.putSecret)

	route("GET /api/deployments", auth.ReadOnly, s.deployments)
	route("GET /api/audit", auth.Operator, func(w http.ResponseWriter, r *http.Request, _ User) error {
		a, err := store.All[Audit](r.Context(), s.Store, kAudit, "", true, 500)
		if err != nil {
			return err
		}
		return ok(w, a)
	})
	route("GET /api/releases", auth.ReadOnly, func(w http.ResponseWriter, _ *http.Request, _ User) error {
		m, err := s.Releases()
		if err != nil {
			return err
		}
		return ok(w, m)
	})
	route("POST /api/releases", auth.Admin, s.uploadRelease)
	route("GET /api/rollout", auth.ReadOnly, func(w http.ResponseWriter, r *http.Request, _ User) error {
		var v Setting
		if err := s.Store.Get(r.Context(), kSetting, "rollout", &v); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return ok(w, v)
	})
	route("PUT /api/rollout", auth.Operator, s.putRollout)

	static, err := fs.Sub(ui, "ui")
	if err != nil {
		panic(err) // the directory is embedded at build time
	}
	mux.Handle("GET /", http.FileServerFS(static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

// user authenticates a bearer session token and enforces the role. Cookies are
// not used, so other sites cannot act for a signed-in user.
func (s *Server) user(role string, next userHandler) handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !found {
			return fail(401, "sign in first")
		}
		var sess Session
		var u User
		err := s.Store.Get(r.Context(), kSession, auth.TokenHash(token), &sess)
		if err == nil {
			err = s.Store.Get(r.Context(), kUser, sess.User, &u)
		}
		// Provider accounts stop working when single sign-on is turned off.
		if errors.Is(err, store.ErrNotFound) || (err == nil && (time.Now().Unix() >= sess.Expires || u.Disabled || (u.Subject != "" && s.OIDC == nil))) {
			return fail(401, "session is invalid or expired")
		}
		if err != nil {
			return err
		}
		if !auth.Allows(u.Role, role) {
			return fail(403, "requires the %s role", role)
		}
		return next(w, r, u)
	}
}

func list[T any](s *Server, kind string) userHandler {
	return func(w http.ResponseWriter, r *http.Request, _ User) error {
		v, err := store.All[T](r.Context(), s.Store, kind, "", false, 0)
		if err != nil {
			return err
		}
		return ok(w, v)
	}
}

const maxFailures = 5

func (s *Server) throttled(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.failures[key]
	return f.count >= maxFailures && time.Now().Before(f.until)
}

func (s *Server) noteLogin(key string, success bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if success {
		delete(s.failures, key)
		return
	}
	if len(s.failures) > 10000 {
		clear(s.failures)
	}
	f := s.failures[key]
	if time.Now().After(f.until) {
		f.count = 0
	}
	s.failures[key] = failure{f.count + 1, time.Now().Add(time.Minute)}
}

// dummyHash makes unknown users cost as much as wrong passwords.
var dummyHash, _ = auth.HashPassword("not-a-real-password")

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var req struct{ Username, Password, TOTP string }
	if err := decode(w, r, &req); err != nil {
		return err
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	key := ip + "|" + req.Username
	if s.throttled(key) {
		return fail(429, "too many attempts; wait a minute")
	}
	bad := func() error {
		s.noteLogin(key, false)
		s.audit(r.Context(), clip(req.Username, 64), "login.failed", ip, "")
		return fail(401, "wrong username, password or code")
	}
	var u User
	err := s.Store.Get(r.Context(), kUser, req.Username, &u)
	if errors.Is(err, store.ErrNotFound) {
		auth.CheckPassword(dummyHash, req.Password)
		return bad()
	}
	if err != nil {
		return err
	}
	if !auth.CheckPassword(u.Password, req.Password) || u.Disabled {
		return bad()
	}
	if u.TOTP != "" {
		secret, err := s.Box.Unseal(u.TOTP, "totp/"+u.Name)
		if err != nil {
			return err
		}
		errCode := errors.New("bad code")
		err = s.Store.Update(r.Context(), kUser, u.Name, &u, func() error {
			c, valid := auth.CheckTOTP(secret, req.TOTP, u.TOTPCounter, time.Now())
			if !valid {
				return errCode
			}
			u.TOTPCounter = c
			return nil
		})
		if errors.Is(err, errCode) {
			return bad()
		}
		if err != nil {
			return err
		}
	}
	s.noteLogin(key, true)
	token, hash := auth.NewToken()
	if err := s.Store.Insert(r.Context(), kSession, hash, Session{User: u.Name, Expires: time.Now().Add(sessionLife).Unix()}); err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "login", ip, "")
	return ok(w, map[string]string{"token": token, "role": u.Role})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, _ User) error {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if err := s.Store.Delete(r.Context(), kSession, auth.TokenHash(token)); err != nil {
		return err
	}
	return ok(w, map[string]bool{"ok": true})
}

func (s *Server) totpBegin(w http.ResponseWriter, r *http.Request, u User) error {
	secret := auth.NewTOTPSecret()
	if u.Subject != "" {
		return fail(400, "set up two-factor sign-in at the identity provider")
	}
	err := s.Store.Update(r.Context(), kUser, u.Name, &u, func() error {
		if u.TOTP != "" {
			return fail(409, "TOTP is already on; an admin can reset it")
		}
		u.TOTPPending = s.Box.Seal(secret, "totp/"+u.Name)
		return nil
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]string{"secret": secret,
		"url": "otpauth://totp/ConfigManager:" + url.PathEscape(u.Name) + "?issuer=ConfigManager&secret=" + secret})
}

func (s *Server) totpConfirm(w http.ResponseWriter, r *http.Request, u User) error {
	var req struct{ Code string }
	if err := decode(w, r, &req); err != nil {
		return err
	}
	err := s.Store.Update(r.Context(), kUser, u.Name, &u, func() error {
		secret, err := s.Box.Unseal(u.TOTPPending, "totp/"+u.Name)
		if err != nil {
			return fail(400, "start TOTP setup first")
		}
		c, valid := auth.CheckTOTP(secret, req.Code, 0, time.Now())
		if !valid {
			return fail(400, "wrong code")
		}
		u.TOTP, u.TOTPPending, u.TOTPCounter = u.TOTPPending, "", c
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "totp.enable", u.Name, "")
	return ok(w, map[string]bool{"ok": true})
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, _ User) error {
	users, err := store.All[User](r.Context(), s.Store, kUser, "", false, 0)
	if err != nil {
		return err
	}
	out := []map[string]any{}
	for _, u := range users {
		out = append(out, map[string]any{"name": u.Name, "role": u.Role, "totp": u.TOTP != "", "disabled": u.Disabled, "sso": u.Subject != ""})
	}
	return ok(w, out)
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// CreateUser adds a user; used by the API and for the first administrator.
func (s *Server) CreateUser(ctx context.Context, name, role, password string) error {
	if !nameRE.MatchString(name) || !auth.ValidRole(role) {
		return errors.New("invalid user name or role")
	}
	h, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	return s.Store.Insert(ctx, kUser, name, User{Name: name, Role: role, Password: h})
}

// Bootstrap creates the first administrator if there are no users.
func (s *Server) Bootstrap(ctx context.Context, name, password string) error {
	users, err := s.Store.List(ctx, kUser, "", false, 1)
	if err != nil || len(users) > 0 {
		return err
	}
	if password == "" {
		if s.InitialPasswordFile == "" {
			return errors.New("no users exist: set CM_ADMIN_PASSWORD or CM_ADMIN_PASSWORD_FILE")
		}
		if password, err = s.newInitialPassword(); err != nil {
			return err
		}
		s.Log.Info("created the first administrator with a generated password", "user", name, "password_file", s.InitialPasswordFile)
	}
	if err := s.CreateUser(ctx, name, auth.Admin, password); err != nil {
		return err
	}
	s.audit(ctx, "system", "user.bootstrap", name, "")
	return nil
}

// newInitialPassword stores a random password where only someone with access
// to the server's data can read it. It is never logged.
func (s *Server) newInitialPassword() (string, error) {
	password, _ := auth.NewToken()
	if err := os.MkdirAll(filepath.Dir(s.InitialPasswordFile), 0o700); err != nil {
		return "", err
	}
	// Left over if an earlier start stopped before creating the user.
	if err := os.Remove(s.InitialPasswordFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return password, secrets.Create(s.InitialPasswordFile, []byte(password+"\n"), 0o600)
}

// forgetInitialPassword removes the file once the password in it was replaced.
func (s *Server) forgetInitialPassword(oldHash string) {
	if s.InitialPasswordFile == "" {
		return
	}
	data, err := os.ReadFile(s.InitialPasswordFile)
	if err == nil && auth.CheckPassword(oldHash, strings.TrimSpace(string(data))) {
		if err := os.Remove(s.InitialPasswordFile); err != nil {
			s.Log.Warn("cannot remove the initial password file", "error", err.Error())
		}
	}
}

func (s *Server) putUser(w http.ResponseWriter, r *http.Request, actor User) error {
	var req struct {
		Role      string `json:"role"`
		Password  string `json:"password"`
		Disabled  bool   `json:"disabled"`
		ResetTOTP bool   `json:"reset_totp"`
		// ResetIdentity lets the next single sign-on with this name claim
		// the account, for example after the provider was rebuilt.
		ResetIdentity bool `json:"reset_identity"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	name := r.PathValue("name")
	external, isExternal := strings.CutPrefix(name, oidcPrefix)
	validName := nameRE.MatchString(name) || (isExternal && oidcNameRE.MatchString(external))
	if !auth.ValidRole(req.Role) || !validName {
		return fail(400, "invalid user name or role")
	}
	if isExternal && (req.Password != "" || req.ResetTOTP) {
		return fail(400, "single sign-on accounts have no password or TOTP here")
	}
	if name == actor.Name && (req.Disabled || req.Role != auth.Admin) {
		return fail(400, "you cannot remove your own admin access")
	}
	var hash string
	if req.Password != "" {
		var err error
		if hash, err = auth.HashPassword(req.Password); err != nil {
			return fail(400, "%v", err)
		}
	}
	var u User
	var oldHash string
	err := s.Store.Update(r.Context(), kUser, name, &u, func() error {
		oldHash = u.Password
		u.Role, u.Disabled = req.Role, req.Disabled
		if req.ResetIdentity && isExternal {
			u.Subject = oidcReset
		}
		if hash != "" {
			u.Password = hash
		}
		if req.ResetTOTP {
			u.TOTP, u.TOTPPending, u.TOTPCounter = "", "", 0
		}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		if req.Password == "" {
			return fail(400, "a new user needs a password")
		}
		err = s.CreateUser(r.Context(), name, req.Role, req.Password)
	}
	if err != nil {
		return err
	}
	if hash != "" && oldHash != "" {
		s.forgetInitialPassword(oldHash)
	}
	s.audit(r.Context(), actor.Name, "user.save", name, fmt.Sprintf("role=%s disabled=%t password_changed=%t totp_reset=%t", req.Role, req.Disabled, hash != "", req.ResetTOTP))
	return ok(w, map[string]bool{"ok": true})
}

func (s *Server) newToken(w http.ResponseWriter, r *http.Request, u User) error {
	var req struct {
		Group string `json:"group"`
		TTL   int    `json:"ttl_seconds"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if req.TTL == 0 {
		req.TTL = 3600
	}
	if req.TTL < 1 || req.TTL > 7*24*3600 || (req.Group != "" && !nameRE.MatchString(req.Group)) {
		return fail(400, "ttl_seconds must be 1..604800 and group a simple name")
	}
	token, hash := auth.NewToken()
	t := Token{ID: hash[:12], Group: req.Group, Expires: time.Now().Add(time.Duration(req.TTL) * time.Second).Unix(), CreatedBy: u.Name}
	if err := s.Store.Insert(r.Context(), kToken, hash, t); err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "token.create", t.ID, "group="+req.Group)
	out := map[string]any{"token": token, "expires": t.Expires, "ca_fingerprint": s.CA.Fingerprint(), "server": s.PublicURL}
	if command, err := s.installCommand(r.Context(), req.Group, token); err == nil {
		out["install_command"] = command
	} else {
		out["install_unavailable"] = err.Error()
	}
	return ok(w, out)
}

func (s *Server) getHost(w http.ResponseWriter, r *http.Request, _ User) error {
	var h Host
	if err := s.Store.Get(r.Context(), kHost, r.PathValue("id"), &h); err != nil {
		return err
	}
	d, err := s.desired(r.Context(), h)
	if err != nil {
		return err
	}
	// Hashes only: rendered content may contain secrets.
	return ok(w, map[string]any{"host": h, "desired": d.resp.Services, "render_errors": d.errors})
}

func checkSettings(v Settings, u User) error {
	switch v.DriftPolicy {
	case "", protocol.DriftAlert, protocol.DriftOverwrite:
	default:
		return fail(400, "drift_policy must be alert or overwrite")
	}
	if v.AgentVersion != "" && !signing.ValidVersion(v.AgentVersion) {
		return fail(400, "invalid agent_version")
	}
	if v.AllowDowngrade && !auth.Allows(u.Role, auth.Admin) {
		return fail(403, "only an admin may allow a downgrade")
	}
	for svc, addrs := range v.HealthTCP {
		for _, a := range addrs {
			if _, _, err := net.SplitHostPort(a); err != nil {
				return fail(400, "health_tcp %s: %q is not host:port", svc, a)
			}
		}
	}
	return nil
}

func (s *Server) putHost(w http.ResponseWriter, r *http.Request, u User) error {
	var req struct {
		Group string `json:"group"`
		Settings
		Hold bool `json:"hold"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if err := checkSettings(req.Settings, u); err != nil {
		return err
	}
	if req.Group != "" && !nameRE.MatchString(req.Group) {
		return fail(400, "invalid group name")
	}
	var h Host
	err := s.Store.Update(r.Context(), kHost, r.PathValue("id"), &h, func() error {
		h.Group, h.Settings, h.Hold = req.Group, req.Settings, req.Hold
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "host.update", h.Hostname, fmt.Sprintf("group=%s drift=%s version=%s hold=%t downgrade=%t", h.Group, h.DriftPolicy, h.AgentVersion, h.Hold, h.AllowDowngrade))
	s.notify()
	return ok(w, h)
}

func (s *Server) putGroup(w http.ResponseWriter, r *http.Request, u User) error {
	var req Settings
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if err := checkSettings(req, u); err != nil {
		return err
	}
	g := Group{Name: r.PathValue("name"), Settings: req}
	if !nameRE.MatchString(g.Name) {
		return fail(400, "invalid group name")
	}
	if err := s.Store.Put(r.Context(), kGroup, g.Name, g); err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "group.save", g.Name, fmt.Sprintf("drift=%s version=%s downgrade=%t", g.DriftPolicy, g.AgentVersion, g.AllowDowngrade))
	s.notify()
	return ok(w, g)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, u User) error {
	var h Host
	if err := s.Store.Update(r.Context(), kHost, r.PathValue("id"), &h, func() error { h.Revoked = true; return nil }); err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "host.revoke", h.Hostname, h.ID)
	s.notify()
	return ok(w, h)
}

func (s *Server) clearCache(w http.ResponseWriter, r *http.Request, u User) error {
	var req struct {
		Service string `json:"service"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if req.Service != "sssd" {
		return fail(400, "only sssd has a cache to clear")
	}
	var h Host
	err := s.Store.Update(r.Context(), kHost, r.PathValue("id"), &h, func() error {
		if h.ClearCache == nil {
			h.ClearCache = map[string]string{}
		}
		h.ClearCache[req.Service] = randomID()
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "host.clear-cache", h.Hostname, req.Service)
	s.notify()
	return ok(w, h)
}

func configID(scope, target, p string) string {
	sum := sha256.Sum256([]byte(scope + "\x00" + target + "\x00" + p))
	return hex.EncodeToString(sum[:12])
}

func versionID(config string, n int) string { return fmt.Sprintf("%s/%08d", config, n) }

func (s *Server) checkTarget(ctx context.Context, scope, target string) error {
	switch {
	case scope == scopeGroup && nameRE.MatchString(target):
		return nil
	case scope == scopeHost:
		var h Host
		return s.Store.Get(ctx, kHost, target, &h)
	}
	return fail(400, "scope must be group or host, with a valid target")
}

// addVersion appends an immutable version and then makes it current. The
// assignment never disappears in between.
func (s *Server) addVersion(ctx context.Context, c Config, v Version) (Version, error) {
	fresh := c
	fresh.Latest, fresh.Deleted = 0, true // unassigned until a version exists
	if err := s.Store.Insert(ctx, kConfig, c.ID, fresh); err != nil && !errors.Is(err, store.ErrExists) {
		return v, err
	}
	if err := s.Store.Get(ctx, kConfig, c.ID, &c); err != nil {
		return v, err
	}
	v.Config, v.Time = c.ID, now()
	for n := c.Latest + 1; ; n++ {
		v.Number = n
		err := s.Store.Insert(ctx, kVersion, versionID(c.ID, n), v)
		if err == nil {
			break
		}
		if !errors.Is(err, store.ErrExists) || n > c.Latest+100 {
			return v, err
		}
	}
	err := s.Store.Update(ctx, kConfig, c.ID, &c, func() error {
		c.Latest, c.Deleted = max(c.Latest, v.Number), false
		return nil
	})
	s.notify()
	return v, err
}

func (s *Server) saveConfig(w http.ResponseWriter, r *http.Request, u User) error {
	var req struct {
		Service  string `json:"service"`
		Path     string `json:"path"`
		Scope    string `json:"scope"`
		Target   string `json:"target"`
		Content  string `json:"content"`
		Template bool   `json:"template"`
		Absent   bool   `json:"absent"`
		Comment  string `json:"comment"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	m, found := registry.All()[req.Service]
	if !found {
		return fail(400, "unknown service %q", req.Service)
	}
	spec, err := m.Spec(req.Path)
	if err != nil || path.Clean(req.Path) != req.Path {
		return fail(400, "path is not managed by %s", req.Service)
	}
	if req.Absent {
		if spec.Required {
			return fail(400, "this file cannot be removed")
		}
		req.Content, req.Template = "", false
	} else if err := render.Check(req.Service, req.Content, req.Template); err != nil {
		return fail(400, "syntax check: %v", err)
	}
	if err := s.checkTarget(r.Context(), req.Scope, req.Target); err != nil {
		return err
	}
	c := Config{ID: configID(req.Scope, req.Target, req.Path), Service: req.Service, Path: req.Path, Scope: req.Scope, Target: req.Target}
	v, err := s.addVersion(r.Context(), c, Version{Content: req.Content, Template: req.Template, Absent: req.Absent, Author: u.Name, Comment: clip(req.Comment, 500)})
	if err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "config.save", req.Scope+"/"+req.Target+" "+req.Path, fmt.Sprintf("version %d", v.Number))
	return ok(w, map[string]any{"id": c.ID, "version": v.Number})
}

func (s *Server) deleteConfig(w http.ResponseWriter, r *http.Request, u User) error {
	var c Config
	if err := s.Store.Update(r.Context(), kConfig, r.PathValue("id"), &c, func() error { c.Deleted = true; return nil }); err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "config.unassign", c.Scope+"/"+c.Target+" "+c.Path, "")
	s.notify()
	return ok(w, c)
}

func (s *Server) versions(w http.ResponseWriter, r *http.Request, _ User) error {
	v, err := store.All[Version](r.Context(), s.Store, kVersion, r.PathValue("id")+"/", true, 0)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) version(ctx context.Context, id, n string) (Version, error) {
	var v Version
	var num int
	if _, err := fmt.Sscanf(n, "%d", &num); err != nil {
		return v, fail(400, "invalid version number")
	}
	return v, s.Store.Get(ctx, kVersion, versionID(id, num), &v)
}

func (s *Server) diff(w http.ResponseWriter, r *http.Request, _ User) error {
	a, err := s.version(r.Context(), r.PathValue("id"), r.URL.Query().Get("from"))
	if err != nil {
		return err
	}
	b, err := s.version(r.Context(), r.PathValue("id"), r.URL.Query().Get("to"))
	if err != nil {
		return err
	}
	return ok(w, map[string]string{"diff": render.Diff(a.Content, b.Content)})
}

// rollback publishes a copy of an old version as a new one.
func (s *Server) rollback(w http.ResponseWriter, r *http.Request, u User) error {
	var req struct {
		Version int `json:"version"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	var c Config
	if err := s.Store.Get(r.Context(), kConfig, r.PathValue("id"), &c); err != nil {
		return err
	}
	var old Version
	if err := s.Store.Get(r.Context(), kVersion, versionID(c.ID, req.Version), &old); err != nil {
		return err
	}
	old.Author, old.Comment = u.Name, fmt.Sprintf("rollback to version %d", req.Version)
	v, err := s.addVersion(r.Context(), c, old)
	if err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "config.rollback", c.Scope+"/"+c.Target+" "+c.Path, old.Comment)
	return ok(w, map[string]any{"id": c.ID, "version": v.Number})
}

func (s *Server) listSecrets(w http.ResponseWriter, r *http.Request, _ User) error {
	v, err := store.All[Secret](r.Context(), s.Store, kSecret, "", false, 0)
	if err != nil {
		return err
	}
	for i := range v {
		v[i].Value = "" // values are write-only
	}
	return ok(w, v)
}

func (s *Server) putSecret(w http.ResponseWriter, r *http.Request, u User) error {
	var req Secret
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if !nameRE.MatchString(req.Name) {
		return fail(400, "invalid secret name")
	}
	if err := s.checkTarget(r.Context(), req.Scope, req.Target); err != nil {
		return err
	}
	id := req.Scope + "/" + req.Target + "/" + req.Name
	action := "secret.save"
	if req.Value == "" {
		action = "secret.delete"
		if err := s.Store.Delete(r.Context(), kSecret, id); err != nil {
			return err
		}
	} else {
		req.Value = s.Box.Seal(req.Value, id)
		if err := s.Store.Put(r.Context(), kSecret, id, req); err != nil {
			return err
		}
	}
	s.audit(r.Context(), u.Name, action, id, "")
	s.notify()
	return ok(w, map[string]bool{"ok": true})
}

func (s *Server) deployments(w http.ResponseWriter, r *http.Request, _ User) error {
	prefix := ""
	if h := r.URL.Query().Get("host"); h != "" {
		prefix = h + "/"
	}
	v, err := store.All[Deployment](r.Context(), s.Store, kDeployment, prefix, true, 200)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) uploadRelease(w http.ResponseWriter, r *http.Request, u User) error {
	if r.Header.Get("Content-Type") != "application/gzip" {
		return fail(415, "Content-Type must be application/gzip")
	}
	m, err := s.ImportRelease(http.MaxBytesReader(w, r.Body, maxRelease))
	if err != nil {
		return fail(400, "%v", err)
	}
	s.audit(r.Context(), u.Name, "release.import", m.Version, "")
	return ok(w, m)
}

func (s *Server) putRollout(w http.ResponseWriter, r *http.Request, u User) error {
	var req Setting
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if err := checkSettings(Settings{AgentVersion: req.AgentVersion, AllowDowngrade: req.AllowDowngrade}, u); err != nil {
		return err
	}
	if err := s.Store.Put(r.Context(), kSetting, "rollout", req); err != nil {
		return err
	}
	s.audit(r.Context(), u.Name, "rollout.set", req.AgentVersion, fmt.Sprintf("downgrade=%t", req.AllowDowngrade))
	s.notify()
	return ok(w, req)
}

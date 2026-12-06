// Package api serves the agent protocol and the admin API.
package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jt13890/config-manager/internal/server/ca"
	"github.com/jt13890/config-manager/internal/server/oidc"
	"github.com/jt13890/config-manager/internal/server/secrets"
	"github.com/jt13890/config-manager/internal/server/store"
)

// ClientCertHeader carries the URL-escaped client certificate from a
// TLS-terminating proxy.
const ClientCertHeader = "X-CM-Client-Cert"

type Options struct {
	Store       store.Store
	CA          *ca.CA
	Box         *secrets.Box
	ReleasesDir string
	ReleaseKey  ed25519.PublicKey // optional: verify uploads
	// InitialPasswordFile, if set, receives a generated password when the
	// first administrator is created without one.
	InitialPasswordFile string
	OIDC                *oidc.Provider // optional single sign-on
	// TrustedProxies enables reverse-proxy mode (b). Empty means the header is
	// never accepted.
	TrustedProxies []netip.Prefix
	AgentLifetime  time.Duration
	PollSeconds    int
	MaxWait        time.Duration
	PublicURL      string // agent URL shown in enrollment commands
	Log            *slog.Logger
}

type Server struct {
	Options
	mu       sync.Mutex
	changed  chan struct{} // closed and replaced on every change
	draining chan struct{}
	drain    sync.Once
	failures map[string]failure // login throttling

	checkins, enrollments, authFailures, waiting atomic.Int64
}

type failure struct {
	count int
	until time.Time
}

func New(o Options) *Server {
	if o.AgentLifetime == 0 {
		o.AgentLifetime = ca.AgentLifetime
	}
	if o.PollSeconds == 0 {
		o.PollSeconds = 5
	}
	if o.MaxWait == 0 {
		o.MaxWait = 55 * time.Second
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Server{Options: o, changed: make(chan struct{}), draining: make(chan struct{}), failures: map[string]failure{}}
}

// Drain releases every long-poll so that shutdown can complete.
func (s *Server) Drain() { s.drain.Do(func() { close(s.draining) }) }

func (s *Server) notify() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Server) watch() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

type httpError struct {
	code int
	msg  string
}

func (e httpError) Error() string { return e.msg }

func fail(code int, format string, a ...any) error { return httpError{code, fmt.Sprintf(format, a...)} }

type handler func(w http.ResponseWriter, r *http.Request) error

func (s *Server) wrap(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := h(w, r)
		if err == nil {
			return
		}
		var he httpError
		switch {
		case errors.As(err, &he):
		case errors.Is(err, store.ErrNotFound):
			he = httpError{404, "not found"}
		case errors.Is(err, store.ErrExists):
			he = httpError{409, "already exists"}
		default:
			s.Log.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
			he = httpError{500, "internal error"}
		}
		if he.code == 401 || he.code == 403 {
			s.authFailures.Add(1)
			s.Log.Warn("request refused", "path", r.URL.Path, "remote", r.RemoteAddr, "reason", he.msg)
		}
		_ = reply(w, he.code, map[string]string{"error": he.msg}) // the client is gone if this fails
	}
}

func reply(w http.ResponseWriter, code int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	return json.NewEncoder(w).Encode(v)
}

func ok(w http.ResponseWriter, v any) error { return reply(w, 200, v) }

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	// Requiring JSON also blocks cross-site form posts.
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return fail(415, "Content-Type must be application/json")
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fail(400, "invalid JSON: %v", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fail(400, "unexpected data after JSON")
	}
	return nil
}

func randomID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// timeID sorts by creation time.
func timeID() string { return time.Now().UTC().Format("20060102T150405.000000000") + "-" + randomID() }

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func (s *Server) audit(ctx context.Context, actor, action, target, detail string) {
	a := Audit{Time: now(), Actor: actor, Action: action, Target: target, Detail: detail}
	if err := s.Store.Insert(context.WithoutCancel(ctx), kAudit, timeID(), a); err != nil {
		s.Log.Error("audit write failed", "error", err, "actor", actor, "action", action)
	}
	s.Log.Info("audit", "actor", actor, "action", action, "target", target)
}

// Ready reports whether the server can serve requests.
func (s *Server) Ready(ctx context.Context) error {
	select {
	case <-s.draining:
		return errors.New("shutting down")
	default:
		return s.Store.Ping(ctx)
	}
}

// OpsHandler serves liveness, readiness and metrics.
func (s *Server) OpsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Ready(r.Context()); err != nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			s.Log.Warn("not ready", "error", err)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("GET /metrics", s.wrap(s.metrics))
	return mux
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) error {
	hosts, err := store.All[Host](r.Context(), s.Store, kHost, "", false, 0)
	if err != nil {
		return err
	}
	var revoked, recent, failed int
	for _, h := range hosts {
		if h.Revoked {
			revoked++
		} else if time.Since(time.Unix(h.LastSeen, 0)) < 3*time.Minute {
			recent++
		}
		for _, res := range h.LastResults {
			if res.Status != "applied" && res.Status != "validated" && res.Status != "updated" {
				failed++
			}
		}
	}
	m := map[string]int64{
		"cm_checkins_total": s.checkins.Load(), "cm_enrollments_total": s.enrollments.Load(),
		"cm_auth_failures_total": s.authFailures.Load(), "cm_longpolls_in_flight": s.waiting.Load(),
		"cm_hosts": int64(len(hosts)), "cm_hosts_revoked": int64(revoked), "cm_hosts_seen_recently": int64(recent),
		"cm_services_failing": int64(failed),
	}
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	for _, n := range names {
		kind := "gauge"
		if strings.HasSuffix(n, "_total") {
			kind = "counter"
		}
		if _, err := fmt.Fprintf(w, "# TYPE %s %s\n%s %d\n", n, kind, n, m[n]); err != nil {
			return err
		}
	}
	return nil
}

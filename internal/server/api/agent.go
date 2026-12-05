package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jt13890/config-manager/internal/server/auth"
	"github.com/jt13890/config-manager/internal/server/render"
	"github.com/jt13890/config-manager/internal/server/store"
	"github.com/jt13890/config-manager/internal/shared/protocol"
	"github.com/jt13890/config-manager/internal/shared/signing"
)

// AgentHandler serves the agent-facing port.
func (s *Server) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.PathCA, s.wrap(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, err := w.Write(s.CA.Bundle())
		return err
	}))
	mux.HandleFunc("GET "+protocol.PathRelease+"{version}/{file}", s.wrap(s.releaseFile))
	mux.HandleFunc("GET /v1/install.sh", s.wrap(s.serveInstall))
	mux.HandleFunc("POST "+protocol.PathEnroll, s.wrap(s.enroll))
	mux.HandleFunc("POST "+protocol.PathCheckin, s.wrap(s.agent(s.checkin)))
	mux.HandleFunc("POST "+protocol.PathRenew, s.wrap(s.agent(s.renew)))
	mux.HandleFunc("GET "+protocol.PathBlobs+"{sha}", s.wrap(s.agent(s.blob)))
	return mux
}

func (s *Server) trustedProxy(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(s.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(ip.Unmap()) })
}

// parseForwarded accepts URL-escaped PEM (nginx) or base64 DER (HAProxy, Caddy).
func parseForwarded(value string) (*x509.Certificate, error) {
	text, err := url.PathUnescape(value)
	if err != nil {
		return nil, err
	}
	if b, _ := pem.Decode([]byte(text)); b != nil {
		return x509.ParseCertificate(b.Bytes)
	}
	der, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// clientCert returns the verified client certificate of a request.
func (s *Server) clientCert(r *http.Request) (*x509.Certificate, error) {
	forwarded := r.Header.Values(ClientCertHeader)
	if s.trustedProxy(r.RemoteAddr) {
		// From the proxy only the header counts, never the proxy's own TLS.
		if len(forwarded) != 1 || forwarded[0] == "" {
			return nil, fail(401, "no client certificate")
		}
		cert, err := parseForwarded(forwarded[0])
		if err != nil {
			return nil, fail(401, "invalid forwarded certificate")
		}
		// The proxy proves possession of the key; the chain is checked again here.
		if _, err := cert.Verify(x509.VerifyOptions{Roots: s.CA.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return nil, fail(401, "forwarded certificate is not valid")
		}
		return cert, nil
	}
	if len(forwarded) > 0 {
		return nil, fail(401, "identity header from an untrusted address")
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return nil, fail(401, "no client certificate")
	}
	return r.TLS.VerifiedChains[0][0], nil
}

type agentHandler func(w http.ResponseWriter, r *http.Request, h Host) error

func (s *Server) agent(next agentHandler) handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		cert, err := s.clientCert(r)
		if err != nil {
			return err
		}
		// A kept-alive connection can outlive its certificate.
		if time.Now().After(cert.NotAfter) {
			return fail(401, "certificate expired")
		}
		h, err := s.activeHost(r.Context(), cert.Subject.CommonName)
		if err != nil {
			return err
		}
		return next(w, r, h)
	}
}

func (s *Server) activeHost(ctx context.Context, id string) (Host, error) {
	var h Host
	err := s.Store.Get(ctx, kHost, id, &h)
	if errors.Is(err, store.ErrNotFound) || (err == nil && h.Revoked) {
		return h, fail(403, "agent is unknown or revoked")
	}
	return h, err
}

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,252})$`)

func (s *Server) issue(csr, id string) (protocol.CertResponse, error) {
	crt, err := s.CA.SignAgent(csr, id, s.AgentLifetime)
	if err != nil {
		return protocol.CertResponse{}, fail(400, "%v", err)
	}
	return protocol.CertResponse{AgentID: id, Certificate: string(crt), CA: string(s.CA.Bundle())}, nil
}

var errTokenSpent = fail(403, "enrollment token is invalid, expired or already used")

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) error {
	var req protocol.EnrollRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if !hostnameRE.MatchString(req.Hostname) {
		return fail(400, "invalid hostname")
	}
	id := randomID()
	resp, err := s.issue(req.CSR, id) // validate the CSR before spending the token
	if err != nil {
		return err
	}
	var t Token
	err = s.Store.Update(r.Context(), kToken, auth.TokenHash(req.Token), &t, func() error {
		if t.Used != 0 || time.Now().Unix() >= t.Expires {
			return errTokenSpent
		}
		t.Used = time.Now().Unix()
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return errTokenSpent
	}
	if err != nil {
		return err
	}
	h := Host{ID: id, Hostname: req.Hostname, Group: t.Group, Enrolled: time.Now().Unix(), CAGen: s.CA.Generation(),
		CertExpiry: time.Now().Add(s.AgentLifetime).Unix()}
	if err := s.Store.Insert(r.Context(), kHost, id, h); err != nil {
		return err
	}
	s.enrollments.Add(1)
	s.audit(r.Context(), "agent:"+id, "host.enroll", req.Hostname, "token "+t.ID)
	return ok(w, resp)
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request, h Host) error {
	var req protocol.RenewRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	resp, err := s.issue(req.CSR, h.ID)
	if err != nil {
		return err
	}
	err = s.Store.Update(r.Context(), kHost, h.ID, &h, func() error {
		h.CAGen, h.CertExpiry = s.CA.Generation(), time.Now().Add(s.AgentLifetime).Unix()
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r.Context(), "agent:"+h.ID, "host.renew", h.Hostname, "")
	return ok(w, resp)
}

type rendered struct {
	resp   protocol.CheckinResponse
	blobs  map[string][]byte
	errors map[string]string // service -> why it could not be rendered
}

func merge(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// desired computes what a host should look like. Host assignments and settings
// take precedence over those of its group.
func (s *Server) desired(ctx context.Context, h Host) (rendered, error) {
	out := rendered{blobs: map[string][]byte{}, errors: map[string]string{}}
	var g Group
	if h.Group != "" {
		if err := s.Store.Get(ctx, kGroup, h.Group, &g); err != nil && !errors.Is(err, store.ErrNotFound) {
			return out, err
		}
	}
	configs, err := store.All[Config](ctx, s.Store, kConfig, "", false, 0)
	if err != nil {
		return out, err
	}
	byPath := map[string]Config{}
	for _, scope := range []struct{ kind, target string }{{scopeGroup, h.Group}, {scopeHost, h.ID}} {
		for _, c := range configs {
			if !c.Deleted && c.Scope == scope.kind && c.Target == scope.target && scope.target != "" {
				byPath[c.Path] = c
			}
		}
	}
	data := render.Data{Host: render.Host{ID: h.ID, Hostname: h.Hostname, Group: h.Group}, Vars: merge(g.Vars, h.Vars)}
	if h.Report != nil {
		data.Host.OS, data.Host.Arch = h.Report.OS, h.Report.Arch
	}
	secret := func(name string) (string, error) {
		for _, scope := range []struct{ kind, target string }{{scopeHost, h.ID}, {scopeGroup, h.Group}} {
			var sec Secret
			id := scope.kind + "/" + scope.target + "/" + name
			err := s.Store.Get(ctx, kSecret, id, &sec)
			if err == nil {
				return s.Box.Unseal(sec.Value, id)
			}
			if !errors.Is(err, store.ErrNotFound) {
				return "", err
			}
		}
		return "", errors.New("secret " + name + " is not defined for this host")
	}
	services := map[string]*protocol.Service{}
	paths := make([]string, 0, len(byPath))
	for p := range byPath {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		c := byPath[p]
		var v Version
		if err := s.Store.Get(ctx, kVersion, versionID(c.ID, c.Latest), &v); err != nil {
			return out, err
		}
		svc := services[c.Service]
		if svc == nil {
			policy := firstNonEmpty(h.DriftPolicy, g.DriftPolicy, protocol.DriftAlert)
			dry := g.DryRun != nil && *g.DryRun
			if h.DryRun != nil {
				dry = *h.DryRun
			}
			tcp := h.HealthTCP[c.Service]
			if tcp == nil {
				tcp = g.HealthTCP[c.Service]
			}
			svc = &protocol.Service{Name: c.Service, DriftPolicy: policy, DryRun: dry, HealthTCP: tcp, ClearCache: h.ClearCache[c.Service]}
			services[c.Service] = svc
		}
		f := protocol.File{Path: c.Path, Version: v.Number, Absent: v.Absent}
		if !v.Absent {
			content := []byte(v.Content)
			if v.Template {
				if content, err = render.Render(v.Content, data, secret); err != nil {
					out.errors[c.Service] = p + ": " + err.Error()
					continue
				}
			}
			sum := sha256.Sum256(content)
			f.SHA256 = hex.EncodeToString(sum[:])
			out.blobs[f.SHA256] = content
		}
		svc.Files = append(svc.Files, f)
	}
	names := make([]string, 0, len(services))
	for n := range services {
		if out.errors[n] == "" { // never deliver half a service
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		out.resp.Services = append(out.resp.Services, *services[n])
	}
	out.resp.PollSeconds = s.PollSeconds
	out.resp.Renew = h.CAGen != s.CA.Generation()
	if !h.Hold {
		var global Setting
		if err := s.Store.Get(ctx, kSetting, "rollout", &global); err != nil && !errors.Is(err, store.ErrNotFound) {
			return out, err
		}
		for _, t := range []protocol.Update{{Version: h.AgentVersion, AllowDowngrade: h.AllowDowngrade},
			{Version: g.AgentVersion, AllowDowngrade: g.AllowDowngrade}, {Version: global.AgentVersion, AllowDowngrade: global.AllowDowngrade}} {
			if t.Version != "" {
				if h.Report == nil || h.Report.AgentVersion != t.Version {
					out.resp.Update = &t
				}
				break
			}
		}
	}
	raw, err := json.Marshal(out.resp)
	if err != nil {
		return out, err
	}
	sum := sha256.Sum256(raw)
	out.resp.Revision = hex.EncodeToString(sum[:])
	return out, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

func (s *Server) checkin(w http.ResponseWriter, r *http.Request, h Host) error {
	var req protocol.CheckinRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	s.checkins.Add(1)
	results := req.Results
	if len(results) > 200 {
		return fail(400, "too many results")
	}
	report := req
	report.Results = nil
	record := func() error {
		return s.Store.Update(ctx, kHost, h.ID, &h, func() error {
			h.LastSeen, h.Report = time.Now().Unix(), &report
			if hostnameRE.MatchString(req.Hostname) {
				h.Hostname = req.Hostname
			}
			for _, res := range results {
				if h.LastResults == nil {
					h.LastResults = map[string]protocol.Result{}
				}
				res.Message = clip(res.Message, 2000)
				h.LastResults[clip(res.Service, 64)] = res
			}
			return nil
		})
	}
	if err := record(); err != nil {
		return err
	}
	for _, res := range results {
		res.Message = clip(res.Message, 2000)
		if err := s.Store.Insert(ctx, kDeployment, h.ID+"/"+timeID(), Deployment{Host: h.ID, Hostname: h.Hostname, Result: res}); err != nil {
			return err
		}
	}
	wait := min(time.Duration(max(req.WaitSeconds, 0))*time.Second, s.MaxWait)
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	s.waiting.Add(1)
	defer s.waiting.Add(-1)
	for {
		changed := s.watch() // before computing, so no change is missed
		d, err := s.desired(ctx, h)
		if err != nil {
			return err
		}
		done := wait == 0 || req.Revision != d.resp.Revision
		if !done {
			select {
			case <-changed:
			case <-time.After(5 * time.Second): // changes made by another instance
			case <-deadline.C:
				done = true
			case <-s.draining:
				done = true
			case <-ctx.Done():
				return nil
			}
		}
		// Revocation must take effect on a waiting request too.
		if h, err = s.activeHost(ctx, h.ID); err != nil {
			return err
		}
		if done {
			if err := s.Store.Update(ctx, kHost, h.ID, &h, func() error { h.RenderError = d.errors; return nil }); err != nil {
				return err
			}
			return ok(w, d.resp)
		}
	}
}

// blob serves content only to a host whose desired state contains it.
func (s *Server) blob(w http.ResponseWriter, r *http.Request, h Host) error {
	d, err := s.desired(r.Context(), h)
	if err != nil {
		return err
	}
	data, found := d.blobs[r.PathValue("sha")]
	if !found {
		return fail(404, "not part of this host's configuration")
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	_, err = w.Write(data)
	return err
}

var fileRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (s *Server) releaseFile(w http.ResponseWriter, r *http.Request) error {
	v, f := r.PathValue("version"), r.PathValue("file")
	if !signing.ValidVersion(v) || !fileRE.MatchString(f) {
		return fail(404, "not found")
	}
	file, err := os.Open(filepath.Join(s.ReleasesDir, v, f))
	if err != nil {
		return fail(404, "not found")
	}
	defer func() { _ = file.Close() }()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return fail(404, "not found")
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, f, st.ModTime(), file)
	return nil
}

// Command server is the Config Manager server.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jt13890/config-manager/internal/server/api"
	"github.com/jt13890/config-manager/internal/server/auth"
	"github.com/jt13890/config-manager/internal/server/ca"
	"github.com/jt13890/config-manager/internal/server/oidc"
	"github.com/jt13890/config-manager/internal/server/secrets"
	"github.com/jt13890/config-manager/internal/server/store"
	"github.com/jt13890/config-manager/internal/shared/signing"
)

// env reads NAME, or the file named by NAME_FILE (Docker secrets).
func env(name, def string) (string, error) {
	if f := os.Getenv(name + "_FILE"); f != "" {
		data, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimRight(string(data), "\r\n"), nil
	}
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return def, nil
}

type config struct {
	errs []error
	// releaseKey is set when this server signs agent releases itself.
	releaseKey ed25519.PrivateKey
}

func (c *config) get(name, def string) string {
	v, err := env(name, def)
	if err != nil {
		c.errs = append(c.errs, err)
	}
	return v
}

func open(ctx context.Context, log *slog.Logger) (*api.Server, *ca.CA, *config, func() error, error) {
	c := &config{}
	data := c.get("CM_DATA_DIR", "/data")
	authority, err := ca.Open(c.get("CM_CA_DIR", filepath.Join(data, "ca")))
	if err != nil {
		return nil, nil, c, nil, fmt.Errorf("CA: %w", err)
	}
	box, err := secrets.Open(c.get("CM_SECRET_KEY_FILE", filepath.Join(data, "keys", "secret.key")))
	if err != nil {
		return nil, nil, c, nil, fmt.Errorf("secrets key: %w", err)
	}
	driver := c.get("CM_DB_DRIVER", "sqlite")
	var dsn string
	if driver == "sqlite" {
		dsn = c.get("CM_DB_PATH", filepath.Join(data, "db", "config-manager.db"))
		if err := os.MkdirAll(filepath.Dir(dsn), 0o700); err != nil {
			return nil, nil, c, nil, err
		}
	} else {
		u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(c.get("DB_HOST", "localhost"), c.get("DB_PORT", "5432")),
			User: url.UserPassword(c.get("DB_USER", "config_manager"), c.get("DB_PASSWORD", "")), Path: "/" + c.get("DB_NAME", "config_manager"),
			RawQuery: "sslmode=" + url.QueryEscape(c.get("DB_SSLMODE", "require"))}
		dsn = u.String()
	}
	opts := api.Options{CA: authority, Box: box, Log: log,
		ReleasesDir: c.get("CM_RELEASES_DIR", filepath.Join(data, "releases")), PublicURL: c.get("CM_PUBLIC_URL", "https://localhost:8443"),
		InitialPasswordFile: initialPasswordFile(data)}
	if k := c.get("CM_RELEASE_PUBKEY", ""); k != "" {
		if opts.ReleaseKey, err = signing.ParsePublic(k); err != nil {
			return nil, nil, c, nil, fmt.Errorf("CM_RELEASE_PUBKEY: %w", err)
		}
	} else {
		if c.releaseKey, err = secrets.ReleaseKey(releaseKeyFile(data)); err != nil {
			return nil, nil, c, nil, fmt.Errorf("release key: %w", err)
		}
		opts.ReleaseKey = c.releaseKey.Public().(ed25519.PublicKey)
	}
	for _, p := range strings.Split(c.get("CM_TRUSTED_PROXIES", ""), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, nil, c, nil, fmt.Errorf("CM_TRUSTED_PROXIES: %w", err)
		}
		opts.TrustedProxies = append(opts.TrustedProxies, prefix)
	}
	if v := c.get("CM_POLL_SECONDS", ""); v != "" {
		if opts.PollSeconds, err = strconv.Atoi(v); err != nil {
			return nil, nil, c, nil, fmt.Errorf("CM_POLL_SECONDS: %w", err)
		}
	}
	if v := c.get("CM_AGENT_CERT_LIFETIME", ""); v != "" {
		if opts.AgentLifetime, err = time.ParseDuration(v); err != nil {
			return nil, nil, c, nil, fmt.Errorf("CM_AGENT_CERT_LIFETIME: %w", err)
		}
	}
	if opts.OIDC, err = openOIDC(c); err != nil {
		return nil, nil, c, nil, fmt.Errorf("single sign-on: %w", err)
	}
	if err := errors.Join(c.errs...); err != nil {
		return nil, nil, c, nil, err
	}
	if opts.Store, err = store.Open(ctx, driver, dsn); err != nil {
		return nil, nil, c, nil, fmt.Errorf("database: %w", err)
	}
	return api.New(opts), authority, c, opts.Store.Close, nil
}

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func releaseKeyFile(data string) string { return filepath.Join(data, "keys", "release.key") }

func initialPasswordFile(data string) string {
	return filepath.Join(data, "keys", "initial-admin-password")
}

// serverNames are the names in the server certificate: the configured ones and
// the host agents are told to connect to.
func serverNames(configured, publicURL string) []string {
	names := list(configured)
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" && !slices.Contains(names, u.Hostname()) {
		names = append(names, u.Hostname())
	}
	return names
}

// initSecret creates a random password file for another container, such as the
// database, unless it exists. The file is world-readable because that container
// runs as another user; keep it on a volume only the two of them mount.
func initSecret(path string) error {
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return secrets.Create(path, []byte(hex.EncodeToString(b)+"\n"), 0o444)
}

// openOIDC returns nil unless CM_OIDC_ISSUER is set.
func openOIDC(c *config) (*oidc.Provider, error) {
	issuer := c.get("CM_OIDC_ISSUER", "")
	if issuer == "" {
		return nil, nil
	}
	conf := oidc.Config{
		Issuer: issuer, ClientID: c.get("CM_OIDC_CLIENT_ID", ""), ClientSecret: c.get("CM_OIDC_CLIENT_SECRET", ""),
		RedirectURL: c.get("CM_OIDC_REDIRECT_URL", ""), Name: c.get("CM_OIDC_NAME", ""),
		Scopes:        strings.Fields(c.get("CM_OIDC_SCOPES", "")),
		UsernameClaim: c.get("CM_OIDC_USERNAME_CLAIM", ""), GroupsClaim: c.get("CM_OIDC_GROUPS_CLAIM", ""),
		// Group names may contain spaces, so only commas separate them.
		Groups: map[string][]string{
			auth.Admin:    list(c.get("CM_OIDC_ADMIN_GROUPS", "")),
			auth.Operator: list(c.get("CM_OIDC_OPERATOR_GROUPS", "")),
			auth.ReadOnly: list(c.get("CM_OIDC_READONLY_GROUPS", "")),
		},
	}
	if file := os.Getenv("CM_OIDC_CA_FILE"); file != "" {
		pem, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", file)
		}
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
		conf.Client = &http.Client{Transport: t}
	}
	return oidc.New(conf)
}

func healthcheck() error {
	addr, err := env("CM_OPS_LISTEN", "127.0.0.1:8081")
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://127.0.0.1:" + port + "/readyz")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		return fmt.Errorf("not ready: %s", resp.Status)
	}
	return nil
}

func serve(ctx context.Context, log *slog.Logger) error {
	s, authority, c, closeStore, err := open(ctx, log)
	if err != nil {
		return err
	}
	defer func() { _ = closeStore() }()
	if err := s.Bootstrap(ctx, c.get("CM_ADMIN_USER", "admin"), c.get("CM_ADMIN_PASSWORD", "")); err != nil {
		return err
	}
	if c.releaseKey != nil {
		// A broken bundle must not keep the server from managing hosts.
		version, err := s.PublishBundled(c.get("CM_AGENT_DIR", "/usr/local/share/config-manager/agents"), c.releaseKey)
		switch {
		case err != nil:
			log.Error("cannot publish the bundled agent", "error", err.Error())
		case version != "":
			log.Info("bundled agent published", "version", version)
		}
	}
	cert, err := authority.ServerCert(serverNames(c.get("CM_SERVER_NAMES", "localhost,127.0.0.1"), s.PublicURL))
	if err != nil {
		return err
	}
	adminCert := cert
	if crt := c.get("CM_ADMIN_TLS_CERT", ""); crt != "" {
		if adminCert, err = tls.LoadX509KeyPair(crt, os.Getenv("CM_ADMIN_TLS_KEY")); err != nil {
			return err
		}
	}
	server := func(h http.Handler, t *tls.Config) *http.Server {
		return &http.Server{Handler: h, TLSConfig: t, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute,
			IdleTimeout: 2 * time.Minute, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	}
	listeners := []struct {
		name, addr string
		srv        *http.Server
	}{
		{"agent", c.get("CM_AGENT_LISTEN", ":8443"), server(s.AgentHandler(), &tls.Config{MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{cert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: authority.Pool()})},
		{"admin", c.get("CM_ADMIN_LISTEN", ":8444"), server(s.AdminHandler(), &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{adminCert}})},
		{"ops", c.get("CM_OPS_LISTEN", "127.0.0.1:8081"), server(s.OpsHandler(), nil)},
	}
	errc := make(chan error, len(listeners))
	for _, l := range listeners {
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			return fmt.Errorf("%s listener: %w", l.name, err)
		}
		log.Info("listening", "port", l.name, "address", ln.Addr().String())
		go func() {
			var err error
			if l.srv.TLSConfig != nil {
				err = l.srv.ServeTLS(ln, "", "")
			} else {
				err = l.srv.Serve(ln)
			}
			if !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s: %w", l.name, err)
			}
		}()
	}
	log.Info("CA ready", "fingerprint", authority.Fingerprint())
	select {
	case err = <-errc:
	case <-ctx.Done():
		log.Info("shutting down")
	}
	s.Drain() // release long-polls first
	stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, l := range listeners {
		err = errors.Join(err, l.srv.Shutdown(stop))
	}
	log.Info("stopped", "clean", err == nil)
	return err
}

func run(ctx context.Context, args []string) error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		return serve(ctx, log)
	case "healthcheck":
		return healthcheck()
	}
	c := &config{}
	data := c.get("CM_DATA_DIR", "/data")
	dir := c.get("CM_CA_DIR", filepath.Join(data, "ca"))
	switch {
	case cmd == "admin-password":
		pw, err := os.ReadFile(initialPasswordFile(data))
		if errors.Is(err, fs.ErrNotExist) {
			return errors.New("no generated password: it was set through CM_ADMIN_PASSWORD, or has since been changed")
		}
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(pw)
		return err
	case cmd == "release-pubkey":
		// The key this server signs with, when CM_RELEASE_PUBKEY is not set.
		text, err := os.ReadFile(releaseKeyFile(data))
		if err != nil {
			return err
		}
		key, err := signing.ParsePrivate(string(text))
		if err != nil {
			return err
		}
		pub, err := signing.EncodePublic(key.Public().(ed25519.PublicKey))
		if err != nil {
			return err
		}
		fmt.Println(pub)
		return nil
	case cmd == "init-secret" && len(args) == 1:
		return initSecret(args[0])
	case cmd == "ca-rotate" && len(args) == 1:
		if err := ca.Rotate(dir, args[0]); err != nil {
			return err
		}
		fmt.Println("done; restart the server")
		return nil
	case cmd == "ca-fingerprint":
		a, err := ca.Open(dir)
		if err != nil {
			return err
		}
		fmt.Println(a.Fingerprint())
		return nil
	case cmd == "ca-cert":
		a, err := ca.Open(dir)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(a.Bundle())
		return err
	case cmd == "issue-cert" && len(args) >= 2:
		// For a TLS-terminating proxy: issue-cert OUTPUT-PREFIX NAME...
		a, err := ca.Open(dir)
		if err != nil {
			return err
		}
		crt, key, err := a.IssuePEM(args[1:])
		if err != nil {
			return err
		}
		return errors.Join(os.WriteFile(args[0]+".crt", crt, 0o644), os.WriteFile(args[0]+".key", key, 0o600))
	}
	return errors.New("usage: server [serve | healthcheck | admin-password | release-pubkey | init-secret FILE | ca-fingerprint | ca-cert | ca-rotate prepare|activate|retire | issue-cert PREFIX NAME...]")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

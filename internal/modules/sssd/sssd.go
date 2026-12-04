// Package sssd manages /etc/sssd/sssd.conf and /etc/sssd/conf.d/*.conf.
package sssd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jt13890/config-manager/internal/modules"
)

const (
	Main    = "/etc/sssd/sssd.conf"
	Dir     = "/etc/sssd/conf.d"
	cacheDB = "/var/lib/sss/db"
	schema  = "/usr/share/sssd/cfg_rules.ini"
)

// settle multiplies the usual number of consecutive health checks.
const settle = 5

type Module struct{}

func (Module) Name() string { return "sssd" }

func (Module) Spec(p string) (modules.Spec, error) {
	if err := modules.CheckPath(p); err != nil {
		return modules.Spec{}, err
	}
	if p != Main && !modules.InDir(p, Dir, ".conf") {
		return modules.Spec{}, fmt.Errorf("sssd does not manage %q", p)
	}
	return modules.Spec{Owner: "root", Group: "root", Mode: 0o600, Required: p == Main,
		// Some packaged sssd.service files add group read on every start.
		// Rewriting the file in response would restart SSSD forever.
		Tolerated: []modules.Attr{{Owner: "root", Group: "root", Mode: 0o640}, {Owner: "root", Group: "sssd", Mode: 0o640}}}, nil
}

func (Module) Existing(env modules.Env) ([]string, error) {
	return modules.List(env, Main, Dir, ".conf")
}

// Validate builds a private copy of the whole candidate tree, because
// sssctl checks a main file together with a snippet directory.
func (Module) Validate(ctx context.Context, env modules.Env, c modules.Candidate) error {
	if _, ok := c[Main]; !ok {
		return fmt.Errorf("%s is missing", Main)
	}
	tmp, err := os.MkdirTemp(env.Root+filepath.Dir(Main), ".cm-validate-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	snippets := filepath.Join(tmp, "conf.d")
	if err := os.Mkdir(snippets, 0o700); err != nil {
		return err
	}
	for logical, src := range c {
		dst := filepath.Join(snippets, filepath.Base(logical))
		if logical == Main {
			dst = filepath.Join(tmp, "sssd.conf")
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
	}
	out, err := env.Run(ctx, "sssctl", "config-check", "-c", filepath.Join(tmp, "sssd.conf"), "-s", snippets)
	if err == nil {
		return nil
	}
	if schemaMissing(env, out) {
		if err := basicCheck(c); err != nil {
			return fmt.Errorf("basic check: %w", err)
		}
		return modules.Warning("only basic syntax was checked: sssctl has no schema on this host (" + schema + " is missing)")
	}
	return fmt.Errorf("sssctl config-check: %w: %s", err, strings.TrimSpace(out))
}

// Apply restarts SSSD, clearing the cache only when explicitly requested.
func (Module) Apply(ctx context.Context, env modules.Env, o modules.Options) error {
	if !o.ClearCache {
		return env.Init.Restart(ctx, "sssd")
	}
	if err := env.Init.Stop(ctx, "sssd"); err != nil {
		return err
	}
	files, err := filepath.Glob(env.Root + cacheDB + "/cache_*.ldb")
	for _, f := range files {
		err = errors.Join(err, os.Remove(f))
	}
	return errors.Join(err, env.Init.Start(ctx, "sssd"))
}

func (m Module) Rollback(ctx context.Context, env modules.Env, o modules.Options) error {
	o.ClearCache = false
	return m.Apply(ctx, env, o)
}

func (Module) Health(ctx context.Context, env modules.Env, o modules.Options) error {
	// SSSD detaches before its helpers have started, so a bad config can
	// look healthy for a few seconds. Watch it for longer.
	return modules.Stable(ctx, env, "sssd", o.HealthTCP, settle*modules.HealthNeeded)
}

func (Module) Version(ctx context.Context, env modules.Env) string {
	out, err := env.Run(ctx, "sssd", "--version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

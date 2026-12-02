// Package haproxy manages /etc/haproxy/haproxy.cfg and /etc/haproxy/conf.d/*.cfg.
// The host's service definition must load conf.d for those files to take effect.
package haproxy

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/jt13890/config-manager/internal/modules"
)

const (
	Main = "/etc/haproxy/haproxy.cfg"
	Dir  = "/etc/haproxy/conf.d"
)

type Module struct{}

func (Module) Name() string { return "haproxy" }

func (Module) Spec(p string) (modules.Spec, error) {
	if err := modules.CheckPath(p); err != nil {
		return modules.Spec{}, err
	}
	if p != Main && !modules.InDir(p, Dir, ".cfg") {
		return modules.Spec{}, fmt.Errorf("haproxy does not manage %q", p)
	}
	return modules.Spec{Owner: "root", Group: "root", Mode: 0o644, Required: p == Main}, nil
}

func (Module) Existing(env modules.Env) ([]string, error) {
	return modules.List(env, Main, Dir, ".cfg")
}

func (Module) Validate(ctx context.Context, env modules.Env, c modules.Candidate) error {
	main, ok := c[Main]
	if !ok {
		return fmt.Errorf("%s is missing", Main)
	}
	var extra []string
	for p := range c {
		if p != Main {
			extra = append(extra, p)
		}
	}
	sort.Strings(extra) // the order HAProxy loads a directory in
	args := []string{"-c", "-f", main}
	for _, p := range extra {
		args = append(args, "-f", c[p])
	}
	if out, err := env.Run(ctx, "haproxy", args...); err != nil {
		return fmt.Errorf("haproxy -c: %w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// Apply reloads gracefully, or starts the service if it is not running.
func (Module) Apply(ctx context.Context, env modules.Env, _ modules.Options) error {
	if env.Init.Active(ctx, "haproxy") != nil {
		return env.Init.Restart(ctx, "haproxy")
	}
	return env.Init.Reload(ctx, "haproxy")
}

func (m Module) Rollback(ctx context.Context, env modules.Env, o modules.Options) error {
	return m.Apply(ctx, env, o)
}

func (Module) Health(ctx context.Context, env modules.Env, o modules.Options) error {
	return modules.Healthy(ctx, env, "haproxy", o.HealthTCP)
}

func (Module) Version(ctx context.Context, env modules.Env) string {
	out, err := env.Run(ctx, "haproxy", "-v")
	f := strings.Fields(out)
	if err != nil || len(f) < 3 {
		return ""
	}
	return f[2]
}

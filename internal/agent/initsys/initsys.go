// Package initsys drives systemd or OpenRC.
package initsys

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	Systemd = "systemd"
	OpenRC  = "openrc"
)

// Runner executes a command and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

// Exec is the production Runner.
func Exec(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	return string(out), err
}

type Manager struct {
	Kind string
	Run  Runner
}

// Detect returns the running init system. root is "/" in production.
func Detect(root string) (string, error) {
	if st, err := os.Stat(root + "/run/systemd/system"); err == nil && st.IsDir() {
		return Systemd, nil
	}
	for _, p := range []string{"/run/openrc", "/sbin/openrc-run"} {
		if _, err := os.Stat(root + p); err == nil {
			return OpenRC, nil
		}
	}
	return "", errors.New("neither systemd nor OpenRC detected; set -init")
}

func (m Manager) do(ctx context.Context, verb, service string) error {
	var name string
	var args []string
	switch m.Kind {
	case Systemd:
		name, args = "systemctl", []string{verb, service}
		if verb == "status" {
			args = []string{"is-active", "--quiet", service}
		}
	case OpenRC:
		name, args = "rc-service", []string{service, verb}
	default:
		return fmt.Errorf("unknown init system %q", m.Kind)
	}
	if out, err := m.Run(ctx, name, args...); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

func (m Manager) Start(ctx context.Context, s string) error   { return m.do(ctx, "start", s) }
func (m Manager) Stop(ctx context.Context, s string) error    { return m.do(ctx, "stop", s) }
func (m Manager) Restart(ctx context.Context, s string) error { return m.do(ctx, "restart", s) }
func (m Manager) Reload(ctx context.Context, s string) error  { return m.do(ctx, "reload", s) }
func (m Manager) Active(ctx context.Context, s string) error  { return m.do(ctx, "status", s) }

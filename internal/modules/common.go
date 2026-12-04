package modules

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// CheckPath verifies that path is clean and absolute.
func CheckPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("path %q is not clean and absolute", path)
	}
	return nil
}

// InDir reports whether path is a visible file with the suffix directly in dir.
func InDir(path, dir, suffix string) bool {
	base := filepath.Base(path)
	return filepath.Dir(path) == dir && strings.HasSuffix(base, suffix) && !strings.HasPrefix(base, ".")
}

// List returns main (if present) followed by the matching files in dir, sorted.
func List(env Env, main, dir, suffix string) ([]string, error) {
	var out []string
	if _, err := os.Stat(env.Root + main); err == nil {
		out = append(out, main)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	entries, err := os.ReadDir(env.Root + dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var extra []string
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if !e.IsDir() && InDir(p, dir, suffix) {
			extra = append(extra, p)
		}
	}
	sort.Strings(extra)
	return append(out, extra...), nil
}

// Timing of health checks; tests shorten these.
var (
	HealthInterval = time.Second
	HealthNeeded   = 3  // consecutive successes
	HealthAttempts = 15 // total tries
)

// Healthy requires the service to stay active, and every TCP address to
// accept connections, for several consecutive checks.
func Healthy(ctx context.Context, env Env, service string, tcp []string) error {
	return Stable(ctx, env, service, tcp, HealthNeeded)
}

// Stable is Healthy for services that can take longer to fail, requiring the
// given number of consecutive successes.
func Stable(ctx context.Context, env Env, service string, tcp []string, needed int) error {
	good := 0
	var last error
	for i := 0; i < needed+HealthAttempts-HealthNeeded; i++ {
		last = env.Init.Active(ctx, service)
		for _, addr := range tcp {
			if last != nil {
				break
			}
			conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
			if err != nil {
				last = err
			} else {
				_ = conn.Close()
			}
		}
		if last == nil {
			if good++; good >= needed {
				return nil
			}
		} else {
			good = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(HealthInterval):
		}
	}
	if last == nil {
		last = errors.New("service did not stay healthy")
	}
	return fmt.Errorf("health check of %s: %w", service, last)
}

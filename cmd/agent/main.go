// Command agent is the Config Manager host agent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jt13890/config-manager/internal/agent/apply"
	"github.com/jt13890/config-manager/internal/agent/client"
	"github.com/jt13890/config-manager/internal/agent/initsys"
	"github.com/jt13890/config-manager/internal/agent/update"
	"github.com/jt13890/config-manager/internal/modules"
	"github.com/jt13890/config-manager/internal/modules/registry"
	"github.com/jt13890/config-manager/internal/shared/protocol"
	"github.com/jt13890/config-manager/internal/shared/signing"
)

// Set with -ldflags at release time.
var (
	version   = "dev"
	updateKey = "" // base64 Ed25519 public key, unless one is pinned at enrollment
)

func osRelease(root string) (id, ver string) {
	data, err := os.ReadFile(root + "/etc/os-release")
	if err != nil {
		return "unknown", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "ID":
			id = strings.Trim(v, `"'`)
		case "VERSION_ID":
			ver = strings.Trim(v, `"'`)
		}
	}
	return id, ver
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: config-manager-agent <enroll|run|version|update-guard|update-watchdog> [flags]")
	}
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	stateDir := fs.String("state-dir", "/var/lib/config-manager", "agent state directory")
	root := fs.String("root", "", "filesystem prefix for managed files (testing)")
	kind := fs.String("init", "", "systemd or openrc (default: detect)")
	server := fs.String("server", "", "server URL (enroll)")
	tokenFile := fs.String("token-file", "", "file holding the enrollment token, - for stdin (enroll)")
	fingerprint := fs.String("ca-fingerprint", "", "SHA-256 of the server CA (enroll)")
	wait := fs.Int("wait", 50, "long-poll seconds (run)")
	binary := fs.String("binary", "/usr/local/bin/config-manager-agent", "installed agent path (self-update)")
	releaseKey := fs.String("release-key", "", "base64 Ed25519 key to accept updates from (enroll)")
	updateTimeout := fs.Duration("update-timeout", 3*time.Minute, "time a new version has to check in")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}
	updater := func() (*update.Updater, error) {
		u := &update.Updater{StateDir: *stateDir, Binary: *binary, Version: version, Arch: runtime.GOARCH,
			Timeout: *updateTimeout, Watchdog: update.Detach, Init: initsys.Manager{Kind: *kind, Run: initsys.Exec}}
		if u.Arch == "arm" {
			u.Arch = "armv7"
		}
		if updateKey != "" {
			if u.Key, err = signing.ParsePublic(updateKey); err != nil {
				return nil, fmt.Errorf("embedded release key: %w", err)
			}
		}
		return u, nil
	}
	switch cmd {
	case "update-guard", "update-watchdog":
		u, err := updater()
		if err != nil {
			return err
		}
		if cmd == "update-guard" {
			return u.Guard()
		}
		return u.Watch(ctx)
	case "version":
		_, err := fmt.Fprintln(stdout, version)
		return err
	case "enroll":
		// The token is never taken from argv, where other users could read it.
		token := os.Getenv("CM_ENROLL_TOKEN")
		if *tokenFile != "" {
			var data []byte
			if *tokenFile == "-" {
				data, err = io.ReadAll(io.LimitReader(stdin, 4096))
			} else {
				data, err = os.ReadFile(*tokenFile)
			}
			if err != nil {
				return err
			}
			token = string(data)
		}
		if token = strings.TrimSpace(token); token == "" {
			return errors.New("set CM_ENROLL_TOKEN or -token-file")
		}
		id, err := client.Enroll(ctx, *stateDir, *server, token, *fingerprint, hostname, *releaseKey)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, "enrolled as", id)
		return err
	case "run":
		if *kind == "" {
			if *kind, err = initsys.Detect(*root); err != nil {
				return err
			}
		}
		if *kind != initsys.Systemd && *kind != initsys.OpenRC {
			return fmt.Errorf("unknown init system %q", *kind)
		}
		c, err := client.Load(*stateDir)
		if err != nil {
			return err
		}
		env := modules.Env{Root: strings.TrimRight(*root, "/"), Run: initsys.Exec, Init: initsys.Manager{Kind: *kind, Run: initsys.Exec}}
		mods := registry.All()
		versions := map[string]string{}
		for name, m := range mods {
			if v := m.Version(ctx, env); v != "" {
				versions[name] = v
			}
		}
		osID, osVer := osRelease(env.Root)
		log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		log.Info("agent started", "version", version, "init", *kind)
		u, err := updater()
		if err != nil {
			return err
		}
		if k := c.ReleaseKey(); k != "" {
			if u.Key, err = signing.ParsePublic(k); err != nil {
				return fmt.Errorf("enrolled release key: %w", err)
			}
		}
		(&client.Loop{
			Client: c, Log: log, Wait: *wait, Updater: u,
			Engine: &apply.Engine{StateDir: *stateDir, Env: env, Modules: mods},
			Info: protocol.CheckinRequest{Hostname: hostname, OS: osID, OSVersion: osVer, Arch: runtime.GOARCH,
				Init: *kind, AgentVersion: version, ServiceVersions: versions},
		}).Run(ctx)
		return nil
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

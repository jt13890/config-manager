// Package update replaces the agent binary with a signed release and rolls
// back if the new version does not check in.
//
// The previous binary is kept as <binary>.bak. It runs the watchdog, which
// restarts the service and waits for confirmation, and the start guard, which
// covers a reboot or a lost watchdog.
package update

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jt13890/config-manager/internal/agent/apply"
	"github.com/jt13890/config-manager/internal/agent/initsys"
	"github.com/jt13890/config-manager/internal/shared/protocol"
	"github.com/jt13890/config-manager/internal/shared/signing"
)

const (
	ServiceName  = "config-manager-agent"
	AgentService = "agent" // service name used in results

	StatusUpdated = "updated"
	StatusRefused = "update_refused"

	maxStarts = 3
)

// Fetch downloads one file of a release.
type Fetch func(ctx context.Context, version, file string) ([]byte, error)

type Updater struct {
	StateDir string
	Binary   string // installed path of the agent
	Version  string // running version
	Arch     string // amd64 or armv7
	Key      ed25519.PublicKey
	Init     initsys.Manager
	Timeout  time.Duration // time the new version has to check in
	// Watchdog launches the detached watchdog process.
	Watchdog func(u *Updater) error
}

type pending struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Deadline time.Time `json:"deadline"`
	Starts   int       `json:"starts"`
	Manifest string    `json:"manifest"` // SHA-256 of the manifest used
}

type failed struct {
	Version  string `json:"version"`
	Manifest string `json:"manifest"`
	Reason   string `json:"reason"`
	Report   bool   `json:"report"` // not yet sent to the server
}

func (u *Updater) path(n string) string { return filepath.Join(u.StateDir, n) }
func (u *Updater) backup() string       { return u.Binary + ".bak" }

func load(path string, v any) bool {
	data, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(data, v) == nil
}

func save(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return apply.WriteAtomic(path, data, 0o600)
}

func (u *Updater) lock() (func(), error) {
	if err := os.MkdirAll(u.StateDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(u.path("update.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return func() { _ = f.Close() }, nil
}

func result(status, format string, a ...any) *protocol.Result {
	return &protocol.Result{Service: AgentService, Status: status, Message: fmt.Sprintf(format, a...), Time: time.Now().UTC().Format(time.RFC3339)}
}

// Pending reports whether an update is awaiting confirmation.
func (u *Updater) Pending() bool {
	_, err := os.Stat(u.path("update.json"))
	return !errors.Is(err, fs.ErrNotExist)
}

// Start verifies and installs the requested version. A nil result and nil error
// means there is nothing to do.
func (u *Updater) Start(ctx context.Context, req protocol.Update, fetch Fetch) (*protocol.Result, error) {
	unlock, err := u.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if req.Version == u.Version || u.Pending() {
		return nil, nil
	}
	var last failed
	load(u.path("update-failed.json"), &last)
	// refuse records the decision so it is reported once, not on every poll.
	refuse := func(manifest, format string, a ...any) (*protocol.Result, error) {
		reason := fmt.Sprintf(format, a...)
		if last.Version == req.Version && last.Manifest == manifest && last.Reason == reason {
			return nil, nil
		}
		return result(StatusRefused, "%s: %s", req.Version, reason),
			save(u.path("update-failed.json"), failed{Version: req.Version, Manifest: manifest, Reason: reason})
	}
	if u.Key == nil {
		return refuse("", "this agent was built without a release key")
	}
	if cmp, err := signing.Compare(req.Version, u.Version); err != nil {
		return refuse("", "cannot compare with running version %q: %v", u.Version, err)
	} else if cmp < 0 && !req.AllowDowngrade {
		return refuse("downgrade", "downgrade from %s is not allowed", u.Version)
	}
	manifest, err := fetch(ctx, req.Version, signing.ManifestName)
	if err != nil {
		return nil, err
	}
	sig, err := fetch(ctx, req.Version, signing.SignatureName)
	if err != nil {
		return nil, err
	}
	id := apply.Hash(append(append([]byte{}, manifest...), sig...))
	if last.Version == req.Version && last.Manifest == id {
		return nil, nil // this exact release already failed here
	}
	m, err := signing.Verify(u.Key, manifest, sig)
	if err != nil {
		return refuse(id, "%v", err)
	}
	// The signed version must be the requested one, or an old release could be
	// served under a new name.
	if m.Version != req.Version {
		return refuse(id, "manifest is for version %s", m.Version)
	}
	var art *signing.Artifact
	for i := range m.Artifacts {
		if m.Artifacts[i].OS == "linux" && m.Artifacts[i].Arch == u.Arch {
			art = &m.Artifacts[i]
		}
	}
	if art == nil {
		return refuse(id, "release has no linux/%s binary", u.Arch)
	}
	data, err := fetch(ctx, req.Version, art.File)
	if err != nil {
		return nil, err
	}
	if err := signing.CheckFile(*art, data); err != nil {
		return refuse(id, "%v", err)
	}
	next := u.Binary + ".new"
	if err := apply.WriteAtomic(next, data, 0o755); err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(next) }() // gone after a successful swap
	out, err := exec.CommandContext(ctx, next, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != req.Version {
		return refuse(id, "new binary does not run or reports another version")
	}
	old, err := os.ReadFile(u.Binary)
	if err != nil {
		return nil, err
	}
	if err := apply.WriteAtomic(u.backup(), old, 0o755); err != nil {
		return nil, err
	}
	p := pending{From: u.Version, To: req.Version, Deadline: time.Now().Add(u.Timeout), Manifest: id}
	if err := save(u.path("update.json"), p); err != nil {
		return nil, err
	}
	if err := os.Rename(next, u.Binary); err != nil {
		return nil, errors.Join(err, os.Remove(u.path("update.json")))
	}
	if err := u.Watchdog(u); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot start watchdog: %w", err), u.rollback(p, "watchdog did not start"))
	}
	return nil, nil
}

// Confirm is called after every successful check-in. It returns a result to
// report if an update just succeeded or was rolled back.
func (u *Updater) Confirm() (*protocol.Result, error) {
	unlock, err := u.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	var p pending
	if load(u.path("update.json"), &p) && p.To == u.Version {
		if err := os.Remove(u.path("update.json")); err != nil {
			return nil, err
		}
		return result(StatusUpdated, "updated from %s to %s", p.From, p.To), nil
	}
	var f failed
	if load(u.path("update-failed.json"), &f) && f.Report {
		f.Report = false
		return result(protocol.StatusRolledBack, "update to %s rolled back: %s", f.Version, f.Reason), save(u.path("update-failed.json"), f)
	}
	return nil, nil
}

func (u *Updater) rollback(p pending, reason string) error {
	data, err := os.ReadFile(u.backup())
	if err != nil {
		return err
	}
	if err := apply.WriteAtomic(u.Binary, data, 0o755); err != nil {
		return err
	}
	if err := save(u.path("update-failed.json"), failed{Version: p.To, Manifest: p.Manifest, Reason: reason, Report: true}); err != nil {
		return err
	}
	return os.Remove(u.path("update.json"))
}

func (u *Updater) rollbackIf(reason string, when func(*pending) bool) (bool, error) {
	unlock, err := u.lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	var p pending
	if !load(u.path("update.json"), &p) || !when(&p) {
		return false, nil
	}
	return true, u.rollback(p, reason)
}

// Guard runs before every service start.
func (u *Updater) Guard() error {
	var saveErr error
	_, err := u.rollbackIf("new version kept restarting or missed its deadline", func(p *pending) bool {
		p.Starts++
		if p.Starts > maxStarts || time.Now().After(p.Deadline) {
			return true
		}
		saveErr = save(u.path("update.json"), p)
		return false
	})
	return errors.Join(err, saveErr)
}

// Watch restarts the service into the new binary and waits for confirmation.
func (u *Updater) Watch(ctx context.Context) error {
	var p pending
	if !load(u.path("update.json"), &p) {
		return nil
	}
	restartErr := u.Init.Restart(ctx, ServiceName)
	for restartErr == nil && time.Now().Before(p.Deadline) {
		if !u.Pending() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	reason := "no successful check-in before the deadline"
	if restartErr != nil {
		reason = "restart failed"
	}
	done, err := u.rollbackIf(reason, func(*pending) bool { return true })
	if err != nil || !done {
		return err
	}
	return u.Init.Restart(ctx, ServiceName)
}

// Detach starts the watchdog outside the service, so that restarting the
// service does not kill it.
func Detach(u *Updater) error {
	args := []string{u.backup(), "update-watchdog", "-state-dir", u.StateDir, "-binary", u.Binary, "-init", u.Init.Kind}
	if u.Init.Kind == initsys.Systemd {
		args = append([]string{"systemd-run", "--collect", "--quiet", "--unit", ServiceName + "-watchdog-" + fmt.Sprint(time.Now().Unix()), "--"}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if u.Init.Kind == initsys.Systemd {
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	log, err := os.OpenFile(u.path("watchdog.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

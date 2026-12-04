// Package apply implements the safe apply procedure.
//
// Per service: download and verify, stage next to the live files, validate,
// back up, journal, rename, apply, health check. Until the journal is removed,
// a crash is undone by Recover on the next start.
package apply

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/jt13890/config-manager/internal/modules"
	"github.com/jt13890/config-manager/internal/shared/protocol"
)

// Fetch downloads a blob by hash.
type Fetch func(ctx context.Context, sha string) ([]byte, error)

type Engine struct {
	StateDir string // private to the agent, holds state, journal and backups
	Env      modules.Env
	Modules  map[string]modules.Module
	// crash lets tests stop the process between steps.
	crash func(step string)
}

type serviceState struct {
	Applied      map[string]string `json:"applied"` // path -> hash last installed
	Failed       string            `json:"failed,omitempty"`
	DryRun       string            `json:"dry_run,omitempty"`
	CacheCleared string            `json:"cache_cleared,omitempty"`
}

type State struct {
	Services map[string]*serviceState `json:"services"`
}

type entry struct {
	Path    string `json:"path"`
	Backup  string `json:"backup,omitempty"` // empty: the file did not exist
	Temp    string `json:"temp,omitempty"`   // empty: removal
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	Mode    uint32 `json:"mode"`
	NewHash string `json:"new_hash"`
}

type journal struct {
	Service string          `json:"service"`
	Options modules.Options `json:"options"`
	Entries []entry         `json:"entries"`
}

// Outcome is what one pass produced.
type Outcome struct {
	Results []protocol.Result
	Drift   []protocol.Drift
}

var ErrLocked = errors.New("another apply is running")

func (e *Engine) lock() (func(), error) {
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(e.StateDir, "apply.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, ErrLocked
	}
	return func() { _ = f.Close() }, nil
}

func (e *Engine) statePath() string   { return filepath.Join(e.StateDir, "state.json") }
func (e *Engine) journalPath() string { return filepath.Join(e.StateDir, "journal.json") }

// LoadState returns an empty state on first run.
func (e *Engine) LoadState() (*State, error) {
	s := &State{}
	err := readJSON(e.statePath(), s)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if s.Services == nil {
		s.Services = map[string]*serviceState{}
	}
	return s, err
}

// ManagedHashes returns the on-disk hash of every file the agent has installed.
func (e *Engine) ManagedHashes() (map[string]string, error) {
	s, err := e.LoadState()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, svc := range s.Services {
		for p := range svc.Applied {
			h, err := fileHash(e.Env.Root + p)
			if err != nil {
				h = "unreadable"
			}
			out[p] = h
		}
	}
	return out, nil
}

// Recover undoes an apply that was interrupted. It returns nil if there was
// nothing to do.
func (e *Engine) Recover(ctx context.Context) (*protocol.Result, error) {
	unlock, err := e.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return e.recover(ctx)
}

func (e *Engine) recover(ctx context.Context) (*protocol.Result, error) {
	var j journal
	if err := readJSON(e.journalPath(), &j); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("unreadable journal: %w", err)
	}
	m, ok := e.Modules[j.Service]
	if !ok {
		return nil, fmt.Errorf("journal names unknown service %q", j.Service)
	}
	res := e.rollback(ctx, m, j, errors.New("apply was interrupted"))
	if e.pendingJournal() {
		return &res, errors.New(res.Message)
	}
	return &res, nil
}

func (e *Engine) pendingJournal() bool {
	_, err := os.Lstat(e.journalPath())
	return !errors.Is(err, fs.ErrNotExist)
}

// rollback restores the backups and re-applies. The journal is kept only if the
// files could not be restored. If they were, but the service still fails, the
// agent must stay able to receive a corrected config.
func (e *Engine) rollback(ctx context.Context, m modules.Module, j journal, cause error) protocol.Result {
	// A cancelled context must not stop us from restoring the old config.
	ctx = context.WithoutCancel(ctx)
	var errs error
	for _, en := range j.Entries {
		live := e.Env.Root + en.Path
		if en.Temp != "" {
			_ = os.Remove(en.Temp) // best effort; hidden from services
		}
		if en.Backup == "" {
			if err := os.Remove(live); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = errors.Join(errs, err)
			}
			continue
		}
		errs = errors.Join(errs, restore(en, live))
	}
	if errs == nil {
		errs = os.Remove(e.journalPath())
	}
	if errs == nil {
		errs = m.Rollback(ctx, e.Env, j.Options)
	}
	if errs == nil {
		errs = m.Health(ctx, e.Env, j.Options)
	}
	if errs != nil {
		return result(j.Service, protocol.StatusRollbackFailed, fmt.Errorf("%v; rollback failed: %w", cause, errs), nil)
	}
	return result(j.Service, protocol.StatusRolledBack, cause, nil)
}

func restore(en entry, live string) error {
	data, err := os.ReadFile(en.Backup)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(live), "."+filepath.Base(live)+".cmold-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // no-op after rename
	var chown error
	if os.Geteuid() == 0 {
		chown = f.Chown(en.UID, en.GID)
	}
	_, werr := f.Write(data)
	if err := errors.Join(chown, f.Chmod(fs.FileMode(en.Mode)), werr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), live); err != nil {
		return err
	}
	return syncDir(filepath.Dir(live))
}

var secretLine = regexp.MustCompile(`(?im)^.*(password|authtok|secret).*$`)

func result(service, status string, err error, hashes map[string]string) protocol.Result {
	r := protocol.Result{Service: service, Status: status, Hashes: hashes, Time: time.Now().UTC().Format(time.RFC3339)}
	if err != nil {
		// Validators may echo config lines, so strip anything secret-looking.
		msg := secretLine.ReplaceAllString(err.Error(), "[redacted]")
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		r.Message = strings.ToValidUTF8(msg, "")
	}
	return r
}

func fingerprint(s protocol.Service) string {
	parts := []string{s.ClearCache, strings.Join(s.HealthTCP, ",")}
	for _, f := range s.Files {
		parts = append(parts, fmt.Sprintf("%s=%s/%t", f.Path, f.SHA256, f.Absent))
	}
	sort.Strings(parts[2:])
	return Hash([]byte(strings.Join(parts, "\n")))
}

// Run brings every service to its desired state.
func (e *Engine) Run(ctx context.Context, desired []protocol.Service, fetch Fetch) (Outcome, error) {
	var out Outcome
	unlock, err := e.lock()
	if err != nil {
		return out, err
	}
	defer unlock()
	if r, err := e.recover(ctx); r != nil || err != nil {
		if r != nil {
			out.Results = append(out.Results, *r)
		}
		if err != nil {
			return out, err
		}
	}
	state, err := e.LoadState()
	if err != nil {
		return out, err
	}
	for _, svc := range desired {
		if state.Services[svc.Name] == nil {
			state.Services[svc.Name] = &serviceState{}
		}
		st := state.Services[svc.Name]
		if st.Applied == nil {
			st.Applied = map[string]string{}
		}
		res, drift := e.service(ctx, svc, st, fetch)
		out.Drift = append(out.Drift, drift...)
		if res != nil {
			out.Results = append(out.Results, *res)
		}
		if err := writeJSON(e.statePath(), state); err != nil {
			return out, err
		}
		if e.pendingJournal() {
			return out, errors.New("an interrupted apply could not be undone") // resolve it before anything else
		}
	}
	return out, nil
}

type change struct {
	file protocol.File
	spec modules.Spec
	got  string // hash on disk before the change
}

func (e *Engine) service(ctx context.Context, svc protocol.Service, st *serviceState, fetch Fetch) (*protocol.Result, []protocol.Drift) {
	fail := func(status string, err error) *protocol.Result {
		r := result(svc.Name, status, err, nil)
		return &r
	}
	m, ok := e.Modules[svc.Name]
	if !ok {
		return fail(protocol.StatusError, fmt.Errorf("no module for service %q", svc.Name)), nil
	}

	var changes []change
	var drift []protocol.Drift
	seen := map[string]bool{}
	for _, f := range svc.Files {
		spec, err := m.Spec(f.Path)
		if err != nil {
			return fail(protocol.StatusError, err), drift
		}
		if seen[f.Path] || (f.Absent && spec.Required) {
			return fail(protocol.StatusError, fmt.Errorf("duplicate entry or forbidden removal: %s", f.Path)), drift
		}
		seen[f.Path] = true
		want := f.SHA256
		if f.Absent {
			want = ""
		}
		live := e.Env.Root + f.Path
		got, err := fileHash(live)
		if err != nil {
			return fail(protocol.StatusError, err), drift
		}
		if got == want && (f.Absent || attrsMatch(live, spec)) {
			if !svc.DryRun {
				st.Applied[f.Path] = want
			}
			continue
		}
		last, managed := st.Applied[f.Path]
		// Drift: the server's intent is unchanged but the host differs from it.
		if managed && last == want {
			drift = append(drift, protocol.Drift{Service: svc.Name, Path: f.Path, Want: want, Got: got})
			if svc.DriftPolicy != protocol.DriftOverwrite {
				continue
			}
		}
		changes = append(changes, change{f, spec, got})
	}

	clearCache := svc.ClearCache != "" && svc.ClearCache != st.CacheCleared
	if len(changes) == 0 && !clearCache {
		return nil, drift
	}
	// A failed attempt is not repeated until the server's intent or the
	// files on disk differ from that attempt.
	fp := fingerprint(svc)
	for _, c := range changes {
		fp += "/" + c.file.Path + ":" + c.got
	}
	if svc.DryRun {
		if st.DryRun == fp {
			return nil, drift
		}
	} else if st.Failed == fp {
		return nil, drift
	}

	opts := modules.Options{ClearCache: clearCache, HealthTCP: svc.HealthTCP}
	res := e.change(ctx, m, changes, opts, svc.DryRun, fetch)
	switch res.Status {
	case protocol.StatusValidated:
		st.DryRun = fp
	case protocol.StatusApplied:
		st.Failed = ""
		for _, c := range changes {
			st.Applied[c.file.Path] = c.file.SHA256
			if c.file.Absent {
				st.Applied[c.file.Path] = ""
			}
		}
		if clearCache {
			st.CacheCleared = svc.ClearCache
		}
	case protocol.StatusInvalid, protocol.StatusRolledBack, protocol.StatusRollbackFailed:
		if svc.DryRun {
			st.DryRun = fp
		} else {
			st.Failed = fp
		}
	}
	return &res, drift
}

func (e *Engine) change(ctx context.Context, m modules.Module, changes []change, opts modules.Options, dry bool, fetch Fetch) protocol.Result {
	fail := func(status string, err error) protocol.Result { return result(m.Name(), status, err, nil) }
	existing, err := m.Existing(e.Env)
	if err != nil {
		return fail(protocol.StatusError, err)
	}
	cand := modules.Candidate{}
	for _, p := range existing {
		cand[p] = e.Env.Root + p
	}

	j := journal{Service: m.Name(), Options: opts}
	var temps []string
	committed := false
	defer func() {
		if !committed {
			for _, t := range temps {
				_ = os.Remove(t)
			}
		}
	}()

	// 1-2: download, verify, stage.
	for _, c := range changes {
		live := e.Env.Root + c.file.Path
		en := entry{Path: c.file.Path, NewHash: c.file.SHA256}
		if c.file.Absent {
			delete(cand, c.file.Path)
		} else {
			data, err := fetch(ctx, c.file.SHA256)
			if err != nil {
				return fail(protocol.StatusError, fmt.Errorf("download %s: %w", c.file.Path, err))
			}
			if Hash(data) != c.file.SHA256 {
				return fail(protocol.StatusError, fmt.Errorf("hash mismatch for %s", c.file.Path))
			}
			if err := os.MkdirAll(filepath.Dir(live), 0o755); err != nil {
				return fail(protocol.StatusError, err)
			}
			removeStale(live)
			if en.Temp, err = writeTemp(live, data, c.spec); err != nil {
				return fail(protocol.StatusError, err)
			}
			temps = append(temps, en.Temp)
			cand[c.file.Path] = en.Temp
		}
		j.Entries = append(j.Entries, en)
	}

	// 3: validate the whole candidate set.
	var warning error
	if len(changes) > 0 {
		if err := m.Validate(ctx, e.Env, cand); err != nil {
			var w modules.Warning
			if !errors.As(err, &w) {
				return fail(protocol.StatusInvalid, err)
			}
			warning = w
		}
	}
	if dry {
		return fail(protocol.StatusValidated, warning)
	}

	// 4: back up.
	backups := filepath.Join(e.StateDir, "backups", m.Name())
	if err := os.MkdirAll(backups, 0o700); err != nil {
		return fail(protocol.StatusError, err)
	}
	for i := range j.Entries {
		en := &j.Entries[i]
		live := e.Env.Root + en.Path
		st, err := os.Lstat(live)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return fail(protocol.StatusError, err)
		}
		data, err := os.ReadFile(live)
		if err != nil {
			return fail(protocol.StatusError, err)
		}
		sys := st.Sys().(*syscall.Stat_t)
		en.UID, en.GID, en.Mode = int(sys.Uid), int(sys.Gid), uint32(st.Mode().Perm())
		en.Backup = filepath.Join(backups, Hash([]byte(en.Path))+".bak")
		if err := WriteAtomic(en.Backup, data, 0o600); err != nil {
			return fail(protocol.StatusError, err)
		}
	}
	if err := writeJSON(e.journalPath(), j); err != nil {
		return fail(protocol.StatusError, err)
	}
	committed = true // from here the journal owns cleanup
	e.step("journaled")

	// 5: atomic renames.
	for _, en := range j.Entries {
		live := e.Env.Root + en.Path
		var err error
		if en.Temp == "" {
			if err = os.Remove(live); errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
		} else {
			err = os.Rename(en.Temp, live)
		}
		if err == nil {
			err = syncDir(filepath.Dir(live))
		}
		if err != nil {
			return e.rollback(ctx, m, j, err)
		}
		e.step("renamed")
	}

	// 6-7: apply and check health.
	if err := m.Apply(ctx, e.Env, opts); err != nil {
		return e.rollback(ctx, m, j, fmt.Errorf("apply: %w", err))
	}
	e.step("applied")
	if err := m.Health(ctx, e.Env, opts); err != nil {
		return e.rollback(ctx, m, j, err)
	}
	if err := os.Remove(e.journalPath()); err != nil {
		return e.rollback(ctx, m, j, err)
	}

	// 8: report.
	hashes := map[string]string{}
	for _, en := range j.Entries {
		hashes[en.Path] = en.NewHash
	}
	return result(m.Name(), protocol.StatusApplied, warning, hashes)
}

func (e *Engine) step(s string) {
	if e.crash != nil {
		e.crash(s)
	}
}

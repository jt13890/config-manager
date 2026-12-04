package apply

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jt13890/config-manager/internal/modules"
	"github.com/jt13890/config-manager/internal/shared/protocol"
)

const path = "/etc/fake/main.conf"

// fake is a stand-in module; real modules are tested in their own packages.
type fake struct {
	validate, apply, health func(content string) error
	applies                 int
	root                    string
}

func (f *fake) Name() string { return "fake" }
func (f *fake) Spec(p string) (modules.Spec, error) {
	if !strings.HasPrefix(p, "/etc/fake/") || filepath.Clean(p) != p {
		return modules.Spec{}, errors.New("unmanaged path")
	}
	return modules.Spec{Owner: "root", Group: "root", Mode: 0o600, Required: p == path,
		Tolerated: []modules.Attr{{Owner: "root", Group: "root", Mode: 0o640}}}, nil
}
func (f *fake) Existing(env modules.Env) ([]string, error) {
	return modules.List(env, path, "/etc/fake/conf.d", ".conf")
}
func call(fn func(string) error, file string) error {
	if fn == nil {
		return nil
	}
	data, _ := os.ReadFile(file)
	return fn(string(data))
}
func (f *fake) Validate(_ context.Context, _ modules.Env, c modules.Candidate) error {
	return call(f.validate, c[path])
}
func (f *fake) Apply(context.Context, modules.Env, modules.Options) error {
	f.applies++
	return call(f.apply, f.root+path)
}
func (f *fake) Health(context.Context, modules.Env, modules.Options) error {
	return call(f.health, f.root+path)
}
func (f *fake) Rollback(ctx context.Context, e modules.Env, o modules.Options) error {
	return f.Apply(ctx, e, o)
}
func (f *fake) Version(context.Context, modules.Env) string { return "1" }

type rig struct {
	t     *testing.T
	e     *Engine
	m     *fake
	blobs map[string][]byte
}

func newRig(t *testing.T) *rig {
	root := t.TempDir()
	m := &fake{root: root}
	r := &rig{t: t, m: m, blobs: map[string][]byte{}, e: &Engine{
		StateDir: t.TempDir(), Env: modules.Env{Root: root}, Modules: map[string]modules.Module{"fake": m}}}
	r.write("old")
	return r
}
func (r *rig) write(s string) {
	os.MkdirAll(filepath.Dir(r.m.root+path), 0o755)
	if err := os.WriteFile(r.m.root+path, []byte(s), 0o600); err != nil {
		r.t.Fatal(err)
	}
}
func (r *rig) live() string {
	data, err := os.ReadFile(r.m.root + path)
	if err != nil {
		r.t.Fatal(err)
	}
	return string(data)
}
func (r *rig) want(content, policy string) []protocol.Service {
	h := Hash([]byte(content))
	r.blobs[h] = []byte(content)
	return []protocol.Service{{Name: "fake", DriftPolicy: policy, Files: []protocol.File{{Path: path, SHA256: h}}}}
}
func (r *rig) fetch(_ context.Context, h string) ([]byte, error) { return r.blobs[h], nil }
func (r *rig) run(d []protocol.Service) Outcome {
	r.t.Helper()
	out, err := r.e.Run(context.Background(), d, r.fetch)
	if err != nil {
		r.t.Fatal(err)
	}
	return out
}
func (r *rig) expect(out Outcome, status, live string) {
	r.t.Helper()
	if len(out.Results) != 1 || out.Results[0].Status != status {
		r.t.Fatalf("want %s, got %+v", status, out.Results)
	}
	if got := r.live(); got != live {
		r.t.Fatalf("live = %q, want %q", got, live)
	}
}
func (r *rig) noLeftovers() {
	r.t.Helper()
	entries, _ := os.ReadDir(filepath.Dir(r.m.root + path))
	if len(entries) != 1 {
		r.t.Fatalf("leftover files: %v", entries)
	}
	if r.e.pendingJournal() {
		r.t.Fatal("journal left behind")
	}
}

func failOn(bad string) func(string) error {
	return func(c string) error {
		if c == bad {
			return errors.New("boom")
		}
		return nil
	}
}

func TestApplyAndIdempotence(t *testing.T) {
	r := newRig(t)
	d := r.want("new", protocol.DriftAlert)
	r.expect(r.run(d), protocol.StatusApplied, "new")
	st, _ := os.Stat(r.m.root + path)
	if st.Mode().Perm() != 0o600 {
		t.Fatal("mode", st.Mode())
	}
	if out := r.run(d); len(out.Results) != 0 || r.m.applies != 1 {
		t.Fatalf("not idempotent: %+v applies=%d", out, r.m.applies)
	}
	r.noLeftovers()
}

func TestFailuresKeepOldConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		set     func(*fake)
		status  string
		applies int
	}{
		"validation": {func(f *fake) { f.validate = failOn("new") }, protocol.StatusInvalid, 0},
		"reload":     {func(f *fake) { f.apply = failOn("new") }, protocol.StatusRolledBack, 2},
		"health":     {func(f *fake) { f.health = failOn("new") }, protocol.StatusRolledBack, 2},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			tc.set(r.m)
			d := r.want("new", protocol.DriftAlert)
			r.expect(r.run(d), tc.status, "old")
			if out := r.run(d); len(out.Results) != 0 || r.m.applies != tc.applies {
				t.Fatalf("retried a failed config: %+v applies=%d", out, r.m.applies)
			}
			r.noLeftovers()
			r.expect(r.run(r.want("fixed", protocol.DriftAlert)), protocol.StatusApplied, "fixed")
		})
	}
}

// A service that is broken even with the old file must not wedge the agent.
func TestRollbackFailureDoesNotBlockFix(t *testing.T) {
	r := newRig(t)
	r.m.health = func(c string) error {
		if c != "fixed" {
			return errors.New("down")
		}
		return nil
	}
	r.expect(r.run(r.want("new", protocol.DriftAlert)), protocol.StatusRollbackFailed, "old")
	r.expect(r.run(r.want("fixed", protocol.DriftAlert)), protocol.StatusApplied, "fixed")
}

func TestCrashRecovery(t *testing.T) {
	for _, at := range []string{"journaled", "renamed", "applied"} {
		t.Run(at, func(t *testing.T) {
			r := newRig(t)
			r.e.crash = func(s string) {
				if s == at {
					panic("crash")
				}
			}
			func() {
				defer func() { recover() }()
				r.e.Run(context.Background(), r.want("new", protocol.DriftAlert), r.fetch)
				t.Fatal("did not crash")
			}()
			r.e.crash = nil
			res, err := r.e.Recover(context.Background())
			if err != nil || res == nil || res.Status != protocol.StatusRolledBack || r.live() != "old" {
				t.Fatal(res, err, r.live())
			}
			r.expect(r.run(r.want("new", protocol.DriftAlert)), protocol.StatusApplied, "new")
			r.noLeftovers()
		})
	}
}

func TestLockContention(t *testing.T) {
	r := newRig(t)
	unlock, err := r.e.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.Run(context.Background(), r.want("new", ""), r.fetch); !errors.Is(err, ErrLocked) {
		t.Fatal("want ErrLocked, got", err)
	}
	unlock()
	r.expect(r.run(r.want("new", "")), protocol.StatusApplied, "new")
}

func TestDriftPolicies(t *testing.T) {
	r := newRig(t)
	d := r.want("new", protocol.DriftAlert)
	r.run(d)
	r.write("edited")
	out := r.run(d)
	if len(out.Drift) != 1 || len(out.Results) != 0 || r.live() != "edited" {
		t.Fatalf("alert: %+v %q", out, r.live())
	}
	d[0].DriftPolicy = protocol.DriftOverwrite
	out = r.run(d)
	if len(out.Drift) != 1 {
		t.Fatal("overwrite must still report drift")
	}
	r.expect(out, protocol.StatusApplied, "new")
	r.write("edited")
	d = r.want("newer", protocol.DriftAlert) // a new version wins over drift
	r.expect(r.run(d), protocol.StatusApplied, "newer")
}

func TestDryRun(t *testing.T) {
	r := newRig(t)
	d := r.want("new", "")
	d[0].DryRun = true
	r.expect(r.run(d), protocol.StatusValidated, "old")
	if r.m.applies != 0 || len(r.run(d).Results) != 0 {
		t.Fatal("dry run applied or repeated")
	}
	r.noLeftovers()
}

func TestRejects(t *testing.T) {
	r := newRig(t)
	d := r.want("new", "")
	d[0].Files[0].Path = "/etc/passwd"
	r.expect(r.run(d), protocol.StatusError, "old")
	d = r.want("new", "")
	r.blobs[d[0].Files[0].SHA256] = []byte("tampered")
	r.expect(r.run(d), protocol.StatusError, "old")
	r.expect(r.run([]protocol.Service{{Name: "fake", Files: []protocol.File{{Path: path, Absent: true}}}}), protocol.StatusError, "old")
	target := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(target, []byte("x"), 0o600)
	os.Remove(r.m.root + path)
	os.Symlink(target, r.m.root+path)
	out := r.run(r.want("new", ""))
	if data, _ := os.ReadFile(target); string(data) != "x" || out.Results[0].Status != protocol.StatusError {
		t.Fatal("symlink followed", out)
	}
}

func TestExtraFileAddRollbackAndRemove(t *testing.T) {
	r := newRig(t)
	extra := "/etc/fake/conf.d/a.conf"
	d := r.want("new", "")
	h := Hash([]byte("a"))
	r.blobs[h] = []byte("a")
	d[0].Files = append(d[0].Files, protocol.File{Path: extra, SHA256: h})
	r.m.health = failOn("new")
	r.expect(r.run(d), protocol.StatusRolledBack, "old")
	if _, err := os.Stat(r.m.root + extra); err == nil {
		t.Fatal("added file survived rollback")
	}
	r.m.health = nil
	d[0].ClearCache = "retry"
	r.expect(r.run(d), protocol.StatusApplied, "new")
	d[0].Files[1] = protocol.File{Path: extra, Absent: true}
	r.expect(r.run(d), protocol.StatusApplied, "new")
	if _, err := os.Stat(r.m.root + extra); err == nil {
		t.Fatal("not removed")
	}
}

func TestSecretsRedacted(t *testing.T) {
	r := newRig(t)
	r.m.validate = func(string) error { return errors.New("bad line:\nldap_default_authtok = hunter2\nend") }
	out := r.run(r.want("new", ""))
	if strings.Contains(out.Results[0].Message, "hunter2") {
		t.Fatal(out.Results[0].Message)
	}
}

// A service that loosens the mode on start must not cause a rewrite loop.
func TestToleratedMode(t *testing.T) {
	r := newRig(t)
	d := r.want("new", protocol.DriftOverwrite)
	r.run(d)
	if err := os.Chmod(r.m.root+path, 0o640); err != nil {
		t.Fatal(err)
	}
	if out := r.run(d); len(out.Results) != 0 || len(out.Drift) != 0 || r.m.applies != 1 {
		t.Fatalf("tolerated mode treated as drift: %+v", out)
	}
	if err := os.Chmod(r.m.root+path, 0o644); err != nil {
		t.Fatal(err)
	}
	if out := r.run(d); len(out.Drift) != 1 {
		t.Fatalf("world-readable file not reported: %+v", out)
	}
	if st, err := os.Stat(r.m.root + path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal("mode not repaired", err)
	}
}

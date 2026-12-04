package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jt13890/config-manager/internal/agent/initsys"
	"github.com/jt13890/config-manager/internal/shared/protocol"
	"github.com/jt13890/config-manager/internal/shared/signing"
)

func script(v string) []byte { return []byte("#!/bin/sh\necho " + v + "\n") }

type rig struct {
	t     *testing.T
	u     *Updater
	key   ed25519.PrivateKey
	files map[string][]byte
	calls int
}

func newRig(t *testing.T) *rig {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	r := &rig{t: t, key: key, files: map[string][]byte{}}
	r.u = &Updater{StateDir: filepath.Join(dir, "state"), Binary: filepath.Join(dir, "agent"), Version: "1.0.0", Arch: "amd64", Key: pub,
		Timeout: time.Second, Watchdog: func(*Updater) error { r.calls++; return nil },
		Init: initsys.Manager{Kind: initsys.Systemd, Run: func(context.Context, string, ...string) (string, error) { return "", nil }}}
	if err := os.WriteFile(r.u.Binary, script("1.0.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) release(version string, key ed25519.PrivateKey) {
	data := script(version)
	sum := sha256.Sum256(data)
	m, err := signing.Manifest{Version: version, Artifacts: []signing.Artifact{{OS: "linux", Arch: "amd64", File: "agent", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}}}.Encode()
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[version+"/agent"], r.files[version+"/manifest.json"], r.files[version+"/manifest.sig"] = data, m, signing.Sign(key, m)
}

func (r *rig) start(v string, downgrade bool) *protocol.Result {
	r.t.Helper()
	res, err := r.u.Start(context.Background(), protocol.Update{Version: v, AllowDowngrade: downgrade}, func(_ context.Context, v, f string) ([]byte, error) {
		d, found := r.files[v+"/"+f]
		if !found {
			return nil, errors.New("404")
		}
		return d, nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return res
}

func (r *rig) binary() string { d, _ := os.ReadFile(r.u.Binary); return string(d) }

func TestRejects(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, damage := range map[string]func(*rig){
		"tampered binary":   func(r *rig) { r.files["1.1.0/agent"] = script("evil") },
		"tampered manifest": func(r *rig) { r.files["1.1.0/manifest.json"] = append(r.files["1.1.0/manifest.json"], ' ') },
		"wrong key":         func(r *rig) { r.release("1.1.0", other) },
		"relabelled old release": func(r *rig) {
			r.release("0.9.0", r.key)
			for _, f := range []string{"agent", "manifest.json", "manifest.sig"} {
				r.files["1.1.0/"+f] = r.files["0.9.0/"+f]
			}
		},
		"no embedded key": func(r *rig) { r.u.Key = nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.release("1.1.0", r.key)
			damage(r)
			res := r.start("1.1.0", false)
			if res == nil || res.Status != StatusRefused || r.binary() != string(script("1.0.0")) || r.calls != 0 || r.u.Pending() {
				t.Fatal(res, r.binary())
			}
			if again := r.start("1.1.0", false); again != nil {
				t.Fatal("reported twice", again)
			}
		})
	}
}

func TestDowngrade(t *testing.T) {
	r := newRig(t)
	r.release("0.9.0", r.key)
	if res := r.start("0.9.0", false); res == nil || res.Status != StatusRefused {
		t.Fatal("downgrade accepted", res)
	}
	if res := r.start("0.9.0", true); res != nil || r.binary() != string(script("0.9.0")) {
		t.Fatal("allowed downgrade refused", res)
	}
}

func TestConfirm(t *testing.T) {
	r := newRig(t)
	r.release("1.1.0", r.key)
	if res := r.start("1.1.0", false); res != nil || r.calls != 1 || r.binary() != string(script("1.1.0")) {
		t.Fatal(res)
	}
	if res, _ := r.u.Confirm(); res != nil {
		t.Fatal("old version confirmed the update")
	}
	r.u.Version = "1.1.0"
	res, err := r.u.Confirm()
	if err != nil || res == nil || res.Status != StatusUpdated || r.u.Pending() {
		t.Fatal(res, err)
	}
}

func TestWatchdogAndGuardRollback(t *testing.T) {
	for name, act := range map[string]func(*Updater) error{
		"watchdog": func(u *Updater) error { return u.Watch(context.Background()) },
		"crash loop": func(u *Updater) error {
			var err error
			for range maxStarts + 1 {
				err = errors.Join(err, u.Guard())
			}
			return err
		},
		"missed deadline": func(u *Updater) error { time.Sleep(1100 * time.Millisecond); return u.Guard() },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.release("1.1.0", r.key)
			r.start("1.1.0", false)
			if err := act(r.u); err != nil || r.binary() != string(script("1.0.0")) || r.u.Pending() {
				t.Fatal(err, r.binary())
			}
			res, _ := r.u.Confirm()
			if res == nil || res.Status != protocol.StatusRolledBack {
				t.Fatal("rollback not reported", res)
			}
			if r.start("1.1.0", false) != nil || r.calls != 1 {
				t.Fatal("failed release retried")
			}
		})
	}
}

func TestCompare(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{{"1.2.3", "1.2.3", 0}, {"1.10.0", "1.9.0", 1}, {"v2.0.0", "1.9.9", 1}, {"1.0.0-rc1", "1.0.0", -1}} {
		if got, err := signing.Compare(tc.a, tc.b); err != nil || got != tc.want {
			t.Error(tc, got, err)
		}
	}
	if _, err := signing.Compare("dev", "1.0.0"); err == nil {
		t.Error("dev compared")
	}
}

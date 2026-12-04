package server_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jt13890/config-manager/internal/server/auth"
	"github.com/jt13890/config-manager/internal/server/ca"
	"github.com/jt13890/config-manager/internal/server/render"
	"github.com/jt13890/config-manager/internal/server/secrets"
	"github.com/jt13890/config-manager/internal/server/store"
)

type doc struct{ N int }

func exercise(t *testing.T, s store.Store) {
	ctx := context.Background()
	kind := "t" + time.Now().Format("150405.000000")
	if err := s.Insert(ctx, kind, "a/1", doc{1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Insert(ctx, kind, "a/1", doc{9}); !errors.Is(err, store.ErrExists) {
		t.Fatal("overwrote", err)
	}
	if err := errors.Join(s.Put(ctx, kind, "a/2", doc{2}), s.Put(ctx, kind, "b/1", doc{3})); err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	for range 20 {
		go func() {
			var d doc
			done <- s.Update(ctx, kind, "a/1", &d, func() error { d.N++; return nil })
		}()
	}
	for range 20 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	var d doc
	if err := s.Get(ctx, kind, "a/1", &d); err != nil || d.N != 21 {
		t.Fatal("lost update", d.N, err)
	}
	l, err := store.All[doc](ctx, s, kind, "a/", true, 0)
	if err != nil || len(l) != 2 || l[0].N != 2 {
		t.Fatal(l, err)
	}
	if err := s.Delete(ctx, kind, "a/2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Get(ctx, kind, "a/2", &d); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestSQLite(t *testing.T) {
	s, err := store.Open(context.Background(), "sqlite", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	exercise(t, s)
}

func TestPostgres(t *testing.T) {
	dsn := os.Getenv("CM_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("set CM_TEST_POSTGRES to run against a real PostgreSQL")
	}
	s, err := store.Open(context.Background(), "postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	exercise(t, s)
}

func TestPasswordsAndTOTP(t *testing.T) {
	h, err := auth.HashPassword("a long password")
	if err != nil || !strings.HasPrefix(h, "argon2id$") || !auth.CheckPassword(h, "a long password") || auth.CheckPassword(h, "other password!") {
		t.Fatal(h, err)
	}
	if _, err := auth.HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	// RFC 6238 test vector (SHA-1), truncated to six digits.
	code, err := auth.TOTPCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59/30)
	if err != nil || code != "287082" {
		t.Fatal(code, err)
	}
}

func TestSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	a, err := secrets.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	sealed := a.Seal("hunter2", "ctx")
	b, err := secrets.Open(path) // survives a restart
	if err != nil {
		t.Fatal(err)
	}
	if p, err := b.Unseal(sealed, "ctx"); err != nil || p != "hunter2" || strings.Contains(sealed, "hunter2") {
		t.Fatal(p, err)
	}
	if _, err := b.Unseal(sealed, "other"); err == nil {
		t.Fatal("ciphertext moved between records")
	}
	other, _ := secrets.Open(filepath.Join(t.TempDir(), "k2"))
	if _, err := other.Unseal(sealed, "ctx"); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestRender(t *testing.T) {
	d := render.Data{Host: render.Host{Hostname: "h"}, Vars: map[string]string{"x": "1"}}
	none := func(string) (string, error) { return "", errors.New("none") }
	out, err := render.Render("{{.Host.Hostname}}={{.Vars.x}}", d, none)
	if err != nil || string(out) != "h=1" {
		t.Fatal(string(out), err)
	}
	for _, bad := range []string{"{{.Vars.missing}}", `{{secret "no"}}`, "{{"} {
		if _, err := render.Render(bad, d, none); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if got := render.Diff("a\nb\nc", "a\nx\nc"); got != " a\n-b\n+x\n c\n" {
		t.Fatalf("%q", got)
	}
}

func TestCARotation(t *testing.T) {
	dir := t.TempDir()
	first, err := ca.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := ca.Open(dir)
	if again.Fingerprint() != first.Fingerprint() {
		t.Fatal("CA not persistent")
	}
	if err := ca.Rotate(dir, "prepare"); err != nil {
		t.Fatal(err)
	}
	prepared, _ := ca.Open(dir)
	if prepared.Fingerprint() != first.Fingerprint() || prepared.Generation() == first.Generation() {
		t.Fatal("prepare changed the signer or not the bundle")
	}
	if err := ca.Rotate(dir, "activate"); err != nil {
		t.Fatal(err)
	}
	active, _ := ca.Open(dir)
	if active.Fingerprint() == first.Fingerprint() || strings.Count(string(active.Bundle()), "BEGIN") != 2 {
		t.Fatal("activate")
	}
	if err := ca.Rotate(dir, "retire"); err != nil {
		t.Fatal(err)
	}
	final, _ := ca.Open(dir)
	if strings.Count(string(final.Bundle()), "BEGIN") != 1 {
		t.Fatal("old CA still trusted")
	}
}

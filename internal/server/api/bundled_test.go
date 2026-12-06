package api

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jt13890/config-manager/internal/server/secrets"
)

func bundle(t *testing.T, version, content string) string {
	dir := t.TempDir()
	for name, text := range map[string]string{"VERSION": version + "\n",
		"config-manager-agent-linux-amd64": content, "config-manager-agent-linux-armv7": content} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPublishBundled(t *testing.T) {
	r := newRig(t)
	newKey := func() ed25519.PrivateKey {
		path := filepath.Join(t.TempDir(), "keys", "release.key")
		key, err := secrets.ReleaseKey(path)
		if err != nil {
			t.Fatal(err)
		}
		again, err := secrets.ReleaseKey(path)
		if err != nil || !key.Equal(again) {
			t.Fatal("key was not kept:", err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal("key file mode:", info.Mode(), err)
		}
		return key
	}
	publish := func(key ed25519.PrivateKey, dir string) (string, error) {
		r.s.ReleaseKey = key.Public().(ed25519.PublicKey)
		return r.s.PublishBundled(dir, key)
	}
	key := newKey()
	if v, err := publish(key, t.TempDir()); v != "" || err != nil {
		t.Fatal("no bundle:", v, err)
	}
	for range 2 { // a restart publishes nothing new
		if v, err := publish(key, bundle(t, "1.0.0", "one")); v != "1.0.0" || err != nil {
			t.Fatal(v, err)
		}
	}
	if _, err := publish(key, bundle(t, "1.0.0", "two")); err == nil || !strings.Contains(err.Error(), "new VERSION") {
		t.Error("a published release was replaced:", err)
	}
	// After losing the key no agent could use the old signature.
	if v, err := publish(newKey(), bundle(t, "1.0.0", "two")); v != "1.0.0" || err != nil {
		t.Fatal(v, err)
	}
	if _, err := publish(key, bundle(t, "../x", "one")); err == nil {
		t.Error("invalid version accepted")
	}
	if list, err := r.s.Releases(); err != nil || len(list) != 1 {
		t.Error(list, err)
	}
}

func TestInitialPassword(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "keys", "initial-admin-password")
	r.s.InitialPasswordFile = file
	if err := r.s.Bootstrap(ctx, "admin", ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pw := strings.TrimSpace(string(data))
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 || len(pw) < 32 {
		t.Fatal("password file:", info.Mode(), len(pw), err)
	}
	if strings.Contains(r.log.String(), pw) {
		t.Fatal("the password was logged")
	}
	var login struct{ Token string }
	r.must("POST", "/api/login", "", map[string]string{"username": "admin", "password": pw}, &login)
	// Other accounts and settings leave the file alone.
	r.must("PUT", "/api/users/other", login.Token, map[string]string{"role": "readonly", "password": password}, nil)
	r.must("PUT", "/api/users/other", login.Token, map[string]string{"role": "readonly", "password": password + " 2"}, nil)
	if _, err := os.Stat(file); err != nil {
		t.Fatal("removed too early:", err)
	}
	r.must("PUT", "/api/users/admin", login.Token, map[string]string{"role": "admin", "password": password}, nil)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the replaced password is still on disk:", err)
	}
	// With users present nothing is generated.
	if err := r.s.Bootstrap(ctx, "admin", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("a second password was generated")
	}
}

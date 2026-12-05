package modules_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jt13890/config-manager/internal/agent/initsys"
	"github.com/jt13890/config-manager/internal/modules"
	"github.com/jt13890/config-manager/internal/modules/haproxy"
	"github.com/jt13890/config-manager/internal/modules/sssd"
)

// recorder stands in for systemctl and rc-service.
type recorder struct {
	calls []string
	fail  string
}

func (r *recorder) run(_ context.Context, name string, args ...string) (string, error) {
	c := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, c)
	if r.fail != "" && strings.Contains(c, r.fail) {
		return "forced", errors.New("exit 1")
	}
	return "", nil
}

func env(t *testing.T, kind string, r *recorder) modules.Env {
	return modules.Env{Root: t.TempDir(), Run: r.run, Init: initsys.Manager{Kind: kind, Run: r.run}}
}

func TestPathAllowList(t *testing.T) {
	for _, m := range []modules.Module{haproxy.Module{}, sssd.Module{}} {
		for _, p := range []string{"/etc/passwd", "/etc/haproxy/../passwd", "/etc/sssd/conf.d/../../shadow",
			"/etc/haproxy/conf.d/.hidden.cfg", "/etc/sssd/conf.d/sub/x.conf", "etc/sssd/sssd.conf"} {
			if _, err := m.Spec(p); err == nil {
				t.Errorf("%s accepted %s", m.Name(), p)
			}
		}
	}
	s, err := sssd.Module{}.Spec(sssd.Main)
	if err != nil || s.Mode != 0o600 || s.Owner != "root" || !s.Required {
		t.Fatal(s, err)
	}
}

func TestInitCommands(t *testing.T) {
	ctx := context.Background()
	for kind, want := range map[string][]string{
		initsys.Systemd: {"systemctl is-active --quiet haproxy", "systemctl reload haproxy", "systemctl restart sssd", "systemctl stop sssd", "systemctl start sssd"},
		initsys.OpenRC:  {"rc-service haproxy status", "rc-service haproxy reload", "rc-service sssd restart", "rc-service sssd stop", "rc-service sssd start"},
	} {
		r := &recorder{}
		e := env(t, kind, r)
		cache := e.Root + "/var/lib/sss/db"
		os.MkdirAll(cache, 0o700)
		os.WriteFile(cache+"/cache_x.ldb", nil, 0o600)
		os.WriteFile(cache+"/config.ldb", nil, 0o600)
		err := errors.Join(haproxy.Module{}.Apply(ctx, e, modules.Options{}),
			sssd.Module{}.Apply(ctx, e, modules.Options{}))
		if _, serr := os.Stat(cache + "/cache_x.ldb"); serr != nil {
			t.Fatal("cache cleared without a request")
		}
		err = errors.Join(err, sssd.Module{}.Apply(ctx, e, modules.Options{ClearCache: true}))
		if err != nil || !slices.Equal(r.calls, want) {
			t.Fatal(kind, err, r.calls)
		}
		left, _ := os.ReadDir(cache)
		if len(left) != 1 || left[0].Name() != "config.ldb" {
			t.Fatal(left)
		}
	}
}

func TestHealth(t *testing.T) {
	modules.HealthInterval = time.Millisecond
	r := &recorder{}
	e := env(t, initsys.Systemd, r)
	if err := (haproxy.Module{}).Health(context.Background(), e, modules.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := (haproxy.Module{}).Health(context.Background(), e, modules.Options{HealthTCP: []string{"127.0.0.1:1"}}); err == nil {
		t.Fatal("closed port reported healthy")
	}
	r.fail = "is-active"
	if err := (sssd.Module{}).Health(context.Background(), e, modules.Options{}); err == nil {
		t.Fatal("inactive service reported healthy")
	}
}

func real(t *testing.T, tool string) modules.Env {
	if _, err := exec.LookPath(tool); err != nil {
		t.Skipf("real %s not installed", tool)
	}
	return modules.Env{Root: t.TempDir(), Run: initsys.Exec}
}

func put(t *testing.T, e modules.Env, p, content string) string {
	f := e.Root + p
	os.MkdirAll(filepath.Dir(f), 0o755)
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRealHAProxyValidate(t *testing.T) {
	e := real(t, "haproxy")
	main := put(t, e, haproxy.Main, "defaults\n mode http\n timeout connect 1s\n timeout client 1s\n timeout server 1s\n")
	good := put(t, e, haproxy.Dir+"/.a.cfg.cmnew-1", "frontend f\n bind 127.0.0.1:18080\n default_backend b\nbackend b\n server s 127.0.0.1:18081\n")
	c := modules.Candidate{haproxy.Main: main, haproxy.Dir + "/a.cfg": good}
	if err := (haproxy.Module{}).Validate(context.Background(), e, c); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(good, []byte("frontend f\n nonsense\n"), 0o600)
	if err := (haproxy.Module{}).Validate(context.Background(), e, c); err == nil {
		t.Fatal("invalid config accepted")
	}
}

func TestRealSSSDValidate(t *testing.T) {
	e := real(t, "sssctl")
	if os.Geteuid() != 0 {
		t.Skip("sssctl needs root")
	}
	f := put(t, e, "/etc/sssd/.sssd.conf.cmnew-1", "[sssd]\nservices = nss\ndomains = d\n\n[domain/d]\nid_provider = ldap\nldap_uri = ldap://127.0.0.1\n")
	c := modules.Candidate{sssd.Main: f}
	invalid := "[sssd]\nnot_a_real_option = 1\n"
	var basic modules.Warning
	if err := (sssd.Module{}).Validate(context.Background(), e, c); errors.As(err, &basic) {
		// Without sssctl's schema (Alpine) only structure is checked.
		t.Log(err)
		invalid = "[sssd]\ndomains = nowhere\n"
	} else if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(f, []byte(invalid), 0o600)
	if err := (sssd.Module{}).Validate(context.Background(), e, c); err == nil || errors.As(err, &basic) {
		t.Fatal("invalid config accepted:", err)
	}
	left, _ := filepath.Glob(e.Root + "/etc/sssd/.cm-validate-*")
	if len(left) != 0 {
		t.Fatal("validation directory left behind", left)
	}
}

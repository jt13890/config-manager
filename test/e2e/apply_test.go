//go:build e2e

package e2e

import (
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	hap   = "/etc/haproxy/haproxy.cfg"
	extra = "/etc/haproxy/conf.d/app.cfg"
	sssd  = "/etc/sssd/sssd.conf"
)

func sssdConf(extra string) string {
	return "[sssd]\ndomains = d\n[domain/d]\nid_provider = ldap\n" + extra
}

func TestDeliveryAndApply(t *testing.T) {
	for kind, calls := range map[string][]string{
		"systemd": {"systemctl reload haproxy", "systemctl restart sssd", "systemctl is-active --quiet sssd"},
		"openrc":  {"rc-service haproxy reload", "rc-service sssd restart", "rc-service sssd status"},
	} {
		t.Run(kind, func(t *testing.T) {
			s := newServer(t)
			a := newAgent(t, s, "web", kind)
			const secret = "LdapBindPw-9f3a"
			s.api("PUT", "/api/secrets", map[string]string{"scope": "group", "target": "web", "name": "bind", "value": secret}, nil)
			s.config("haproxy", hap, "web", "# v1 {{.Host.ID}}\n")
			s.config("haproxy", extra, "web", "# extra\n")
			s.config("sssd", sssd, "web", sssdConf("ldap_default_authtok = {{secret \"bind\"}}\n"))
			a.start()
			a.waitFile(hap, "# v1 "+a.id+"\n")
			a.waitFile(sssd, sssdConf("ldap_default_authtok = "+secret+"\n"))
			a.waitResult("applied", 2)
			st, err := os.Stat(a.root + sssd)
			if err != nil {
				t.Fatal(err)
			}
			sys := st.Sys().(*syscall.Stat_t)
			if st.Mode().Perm() != fs.FileMode(0o600) || (os.Geteuid() == 0 && (sys.Uid != 0 || sys.Gid != 0)) {
				t.Fatal("sssd.conf attributes", st.Mode(), sys.Uid, sys.Gid)
			}
			for _, c := range calls {
				if !strings.Contains(a.calls(), c) {
					t.Errorf("missing call %q in:\n%s", c, a.calls())
				}
			}
			if !strings.Contains(a.calls(), "haproxy -c -f") || !strings.Contains(a.calls(), "sssctl config-check -c") {
				t.Error("validators not called")
			}
			// Idempotent: several more check-ins do nothing.
			before := len(a.results("applied"))
			marks := strings.Count(a.calls(), "reload") + strings.Count(a.calls(), "restart")
			time.Sleep(8 * time.Second)
			if len(a.results("applied")) != before || strings.Count(a.calls(), "reload")+strings.Count(a.calls(), "restart") != marks {
				t.Fatal("re-applied an unchanged state")
			}
			// Changed-only download: only haproxy.cfg changes.
			s.config("haproxy", hap, "web", "# v2\n")
			a.waitFile(hap, "# v2\n")
			eventually(t, "second haproxy result", 20*time.Second, func() bool { return len(a.results("applied")) == before+1 })
			if n := strings.Count(a.calls(), "sssctl config-check"); n != 1 {
				t.Fatal("unchanged service was processed again", n)
			}
			for name, text := range map[string]string{"server log": s.log.String(), "agent log": a.log.String()} {
				if strings.Contains(text, secret) {
					t.Fatal("secret in " + name)
				}
			}
			if out, err := exec.Command("grep", "-r", "--binary-files=text", "-l", secret, s.data).CombinedOutput(); err == nil {
				t.Fatalf("secret stored in plain text: %s", out)
			}
			var hosts []struct {
				LastSeen int64 `json:"last_seen"`
				Report   struct {
					Init         string            `json:"init"`
					AgentVersion string            `json:"agent_version"`
					Files        map[string]string `json:"files"`
				} `json:"report"`
			}
			s.api("GET", "/api/hosts", nil, &hosts)
			if hosts[0].LastSeen == 0 || hosts[0].Report.Init != kind || hosts[0].Report.AgentVersion != "1.0.0" || len(hosts[0].Report.Files) != 3 {
				t.Fatalf("status %+v", hosts)
			}
		})
	}
}

func TestDryRunAndRollbacks(t *testing.T) {
	s := newServer(t)
	a := newAgent(t, s, "web", "systemd")
	s.config("haproxy", hap, "web", "# good\n")
	a.start()
	a.waitFile(hap, "# good\n")

	s.api("PUT", "/api/groups/web", map[string]any{"dry_run": true}, nil)
	s.config("haproxy", hap, "web", "# candidate\n")
	a.waitResult("validated", 1)
	if a.read(hap) != "# good\n" {
		t.Fatal("dry run changed the file")
	}
	s.config("haproxy", hap, "web", "# INVALID\n")
	if d := a.waitResult("validation_failed", 1); !strings.Contains(d.Message, "forced validation failure") {
		t.Fatal(d)
	}
	s.api("PUT", "/api/groups/web", map[string]any{}, nil)
	a.waitResult("validation_failed", 2)
	for i, marker := range []string{"RELOADFAIL", "UNHEALTHY"} {
		s.config("haproxy", hap, "web", "# "+marker+"\n")
		d := a.waitResult("rolled_back", i+1)
		if a.read(hap) != "# good\n" {
			t.Fatal(marker, a.read(hap))
		}
		t.Log(marker, "->", d.Message)
	}
	left, err := os.ReadDir(a.root + "/etc/haproxy")
	if err != nil || len(left) != 1 {
		t.Fatal("leftovers", left, err)
	}
}

func TestDrift(t *testing.T) {
	s := newServer(t)
	a := newAgent(t, s, "web", "systemd")
	s.config("haproxy", hap, "web", "# managed\n")
	a.start()
	a.waitFile(hap, "# managed\n")
	write(t, a.root+hap, "# edited locally\n")
	eventually(t, "drift report", 20*time.Second, func() bool {
		var h struct {
			Host struct {
				Report struct {
					Drift []struct{ Path string }
				}
			}
		}
		s.api("GET", "/api/hosts/"+a.id, nil, &h)
		return len(h.Host.Report.Drift) == 1
	})
	time.Sleep(3 * time.Second)
	if a.read(hap) != "# edited locally\n" {
		t.Fatal("alert policy overwrote")
	}
	s.api("PUT", "/api/hosts/"+a.id, map[string]any{"group": "web", "drift_policy": "overwrite"}, nil)
	a.waitFile(hap, "# managed\n")
}

func TestOfflineAndRevocation(t *testing.T) {
	s := newServer(t)
	a := newAgent(t, s, "web", "systemd")
	s.config("haproxy", hap, "web", "# keep me\n")
	a.start()
	a.waitFile(hap, "# keep me\n")
	s.stop()
	eventually(t, "repeated retries", 30*time.Second, func() bool { return strings.Count(a.log.String(), "keeping current configuration") >= 4 })
	if a.read(hap) != "# keep me\n" {
		t.Fatal("config changed while offline")
	}
	for _, l := range strings.Split(a.log.String(), "\n") {
		if strings.Contains(l, "retry_in") {
			t.Log(l[strings.Index(l, "retry_in"):])
		}
	}
	// Restart the agent while the server is still down.
	a.stop()
	a.start()
	time.Sleep(2 * time.Second)
	if a.read(hap) != "# keep me\n" {
		t.Fatal("agent restart changed the file")
	}
	s.start()
	s.config("haproxy", hap, "web", "# back online\n")
	a.waitFile(hap, "# back online\n")

	s.api("POST", "/api/hosts/"+a.id+"/revoke", map[string]any{}, nil)
	eventually(t, "refusal", 20*time.Second, func() bool { return strings.Contains(a.log.String(), "unknown or revoked") })
	s.config("haproxy", hap, "web", "# after revoke\n")
	time.Sleep(4 * time.Second)
	if a.read(hap) != "# back online\n" {
		t.Fatal("revoked agent received config or lost its file")
	}
}

// Uses the real haproxy binary as validator; the init system is still a shim.
func TestRealHAProxyValidator(t *testing.T) {
	real, err := exec.LookPath("haproxy")
	if err != nil {
		t.Skip("haproxy not installed")
	}
	s := newServer(t)
	a := newAgent(t, s, "web", "systemd")
	shims := strings.TrimPrefix(strings.Split(a.env[0], ":")[0], "PATH=")
	if err := os.Remove(shims + "/haproxy"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, shims+"/haproxy"); err != nil {
		t.Fatal(err)
	}
	good := "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:18090\n  default_backend b\nbackend b\n  server s 127.0.0.1:18091\n"
	s.config("haproxy", hap, "web", good)
	a.start()
	a.waitFile(hap, good)
	s.config("haproxy", hap, "web", good+"  this-is-not-a-keyword\n")
	d := a.waitResult("validation_failed", 1)
	t.Log(d.Message)
	if a.read(hap) != good {
		t.Fatal("invalid config installed")
	}
}

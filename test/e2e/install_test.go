//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The installer runs for real (curl, openssl, enrollment) into a temporary
// prefix. systemctl, rc-service and rc-update are shims.
func TestInstallScript(t *testing.T) {
	s := newServer(t)
	if code, body := upload(s, release(t, "1.0.0", releaseKey, ""), "1.0.0"); code != 200 {
		t.Fatal(body)
	}
	shims := t.TempDir()
	for _, n := range []string{"systemctl", "rc-service", "rc-update"} {
		if err := os.Symlink(repo+"/test/shims/shim", shims+"/"+n); err != nil {
			t.Fatal(err)
		}
	}
	otherPub, err := os.ReadFile(strings.TrimSuffix(otherKey(t), "key") + "pub")
	if err != nil {
		t.Fatal(err)
	}
	install := func(kind, fp, key, token string) (string, string, string, error) {
		prefix, ctl := t.TempDir(), t.TempDir()
		c := exec.Command("sh", repo+"/scripts/install.sh", "--server", "https://"+s.agent, "--ca-fingerprint", fp,
			"--release-key", key, "--version", "1.0.0")
		c.Env = append(os.Environ(), "PATH="+shims+":"+os.Getenv("PATH"), "SHIM_CTL="+ctl, "SHIM_ROOT="+prefix,
			"CM_PREFIX="+prefix, "CM_INIT="+kind, "CM_ENROLL_TOKEN="+token)
		out, err := c.CombinedOutput()
		calls, _ := os.ReadFile(ctl + "/calls.log") // absent if nothing was called
		return prefix, string(out), string(calls), err
	}
	for kind, want := range map[string]struct{ unit, call string }{
		"systemd": {"/etc/systemd/system/config-manager-agent.service", "systemctl restart config-manager-agent"},
		"openrc":  {"/etc/init.d/config-manager-agent", "rc-service config-manager-agent restart"},
	} {
		prefix, out, calls, err := install(kind, s.fingerprint, releasePub, s.enrollToken("web"))
		if err != nil {
			t.Fatal(kind, err, out)
		}
		for _, f := range []string{"/usr/local/bin/config-manager-agent", "/var/lib/config-manager/identity.pem", want.unit} {
			if _, err := os.Stat(prefix + f); err != nil {
				t.Error(kind, err)
			}
		}
		if !strings.Contains(calls, want.call) {
			t.Error(kind, "service not started:", calls)
		}
	}
	// The command the server hands out, pasted into a shell as it is.
	var tok struct {
		Command string `json:"install_command"`
		Missing string `json:"install_unavailable"`
	}
	paste := func(command string) (string, string, error) {
		prefix, ctl := t.TempDir(), t.TempDir()
		c := exec.Command("sh", "-c", command)
		c.Env = append(os.Environ(), "PATH="+shims+":"+os.Getenv("PATH"), "SHIM_CTL="+ctl, "SHIM_ROOT="+prefix,
			"CM_PREFIX="+prefix, "CM_INIT=openrc")
		out, err := c.CombinedOutput()
		return prefix, string(out), err
	}
	s.api("POST", "/api/tokens", map[string]any{"group": "web"}, &tok)
	if tok.Command == "" {
		t.Fatal("no install command: " + tok.Missing)
	}
	prefix, out, err := paste(tok.Command)
	if _, serr := os.Stat(prefix + "/var/lib/config-manager/identity.pem"); err != nil || serr != nil {
		t.Fatal("pasted command:", err, serr, out)
	}
	// A script other than the one the command was made for is not run.
	s.api("POST", "/api/tokens", map[string]any{"group": "web"}, &tok)
	altered := regexp.MustCompile(`[0-9a-f]{64}  `).ReplaceAllString(tok.Command, strings.Repeat("0", 64)+"  ")
	prefix, out, _ = paste(altered)
	if _, err := os.Stat(prefix + "/usr/local/bin/config-manager-agent"); err == nil || strings.Contains(out, "install: ") {
		t.Fatal("a script with the wrong hash ran:", out)
	}
	// A derivative is accepted through ID_LIKE; an unrelated system is not.
	for like, ok := range map[string]bool{"ID=nura\nID_LIKE=alpine\n": true, "ID=plan9\n": false} {
		f := t.TempDir() + "/os-release"
		if err := os.WriteFile(f, []byte(like), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CM_OS_RELEASE", f)
		_, out, _, err := install("openrc", s.fingerprint, releasePub, s.enrollToken("web"))
		if (err == nil) != ok || (!ok && !strings.Contains(out, "unsupported distribution")) {
			t.Error(like, err, out)
		}
	}
	t.Setenv("CM_OS_RELEASE", "")
	for name, tc := range map[string]struct{ fp, key, want string }{
		"wrong fingerprint": {strings.Repeat("0", 64), releasePub, "fingerprint mismatch"},
		"wrong release key": {s.fingerprint, strings.TrimSpace(string(otherPub)), "signature is not valid"},
	} {
		prefix, out, calls, err := install("systemd", tc.fp, tc.key, s.enrollToken("web"))
		if err == nil || !strings.Contains(out, tc.want) || calls != "" {
			t.Error(name, err, out, calls)
		}
		if _, err := os.Stat(prefix + "/usr/local/bin/config-manager-agent"); err == nil {
			t.Error(name, "binary installed anyway")
		}
	}
}

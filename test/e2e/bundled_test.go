//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// agentBundle builds what the server image ships: agents with no built-in
// release key, and their version.
func agentBundle(t *testing.T, version string) string {
	dir := t.TempDir()
	for arch, goarch := range map[string]string{"amd64": "amd64", "armv7": "arm"} {
		if err := sh(repo, []string{"CGO_ENABLED=0", "GOARCH=" + goarch, "GOARM=7"}, "go", "build",
			"-o", dir+"/config-manager-agent-linux-"+arch, "-ldflags", "-X main.version="+version, "./cmd/agent"); err != nil {
			t.Fatal(err)
		}
	}
	write(t, dir+"/VERSION", version+"\n")
	return dir
}

// A server given no keys and no password makes them, signs its own agent, and
// that agent installs from the pasted command and updates itself.
func TestAutomaticSetup(t *testing.T) {
	if prebuilt != "" {
		t.Skip("builds agents, which needs a Go toolchain")
	}
	first, second := agentBundle(t, "1.0.0"), agentBundle(t, "1.1.0")
	s := newServer(t, "CM_RELEASE_PUBKEY=", "CM_ADMIN_PASSWORD_FILE=", "CM_AGENT_DIR="+first)
	read := func(name string) string {
		data, err := os.ReadFile(s.data + "/keys/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(s.data + "/keys/" + name); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal(name, info.Mode(), err)
		}
		return strings.TrimSpace(string(data))
	}
	cli := func(command string) string {
		c := exec.Command(bin+"/server", command)
		c.Env = append(os.Environ(), s.env...)
		out, err := c.Output()
		if err != nil {
			t.Fatal(command, err)
		}
		return strings.TrimSpace(string(out))
	}
	pw, key, pub := read("initial-admin-password"), read("release.key"), cli("release-pubkey")
	if cli("admin-password") != pw {
		t.Fatal("admin-password prints something else")
	}
	if log := s.log.String(); strings.Contains(log, pw) || strings.Contains(log, key) {
		t.Fatal("a generated secret was logged")
	}

	// The command exactly as the server hands it out.
	var tok struct {
		Command string `json:"install_command"`
		Missing string `json:"install_unavailable"`
	}
	s.api("POST", "/api/tokens", map[string]any{"group": "web"}, &tok)
	if tok.Command == "" {
		t.Fatal("no install command: " + tok.Missing)
	}
	shims := t.TempDir()
	for _, n := range []string{"rc-service", "rc-update"} {
		if err := os.Symlink(repo+"/test/shims/shim", shims+"/"+n); err != nil {
			t.Fatal(err)
		}
	}
	prefix := t.TempDir()
	c := exec.Command("sh", "-c", tok.Command)
	c.Env = append(os.Environ(), "PATH="+shims+":"+os.Getenv("PATH"), "SHIM_CTL="+t.TempDir(), "SHIM_ROOT="+prefix,
		"CM_PREFIX="+prefix, "CM_INIT=openrc")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	state := prefix + "/var/lib/config-manager"
	a := newHost(t, s, "openrc", prefix, state, prefix+"/usr/local/bin/config-manager-agent")
	data, err := os.ReadFile(state + "/agent.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		ID  string `json:"agent_id"`
		Key string `json:"release_key"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil || cfg.Key != pub {
		t.Fatal("the server's key was not pinned:", err)
	}
	a.id = cfg.ID
	a.start()
	eventually(t, "first check-in", 30*time.Second, func() bool { return a.version() == "1.0.0" })

	// An upgraded server publishes its newer agent but moves no host by itself.
	a.stop()
	s.stop()
	s.env = append(s.env, "CM_AGENT_DIR="+second)
	s.start()
	if read("release.key") != key || read("initial-admin-password") != pw {
		t.Fatal("keys changed across a restart")
	}
	var releases []struct{ Version string }
	s.api("GET", "/api/releases", nil, &releases)
	if len(releases) != 2 || releases[0].Version != "1.1.0" {
		t.Fatal("releases:", releases)
	}
	// A release signed by anyone else is refused.
	foreign := release(t, "1.2.0", releaseKey, "#!/bin/sh\n")
	archive, err := os.ReadFile(foreign + "/config-manager-release-1.2.0.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if code, body := s.request("POST", "/api/releases", "application/gzip", bytes.NewReader(archive)); code == 200 {
		t.Fatal("a foreign release was accepted:", string(body))
	}
	a.start()
	time.Sleep(3 * time.Second)
	if v := a.version(); v != "1.0.0" {
		t.Fatal("updated without a rollout:", v)
	}
	s.api("PUT", "/api/rollout", map[string]any{"agent_version": "1.1.0"}, nil)
	eventually(t, "self-update with the pinned key", 60*time.Second, func() bool { return a.version() == "1.1.0" })
}

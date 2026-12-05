//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"strings"
	"testing"
	"time"
)

// release builds and signs a release directory. If script is set it is
// published as the agent binary instead of a real build.
func release(t *testing.T, version, key, script string) string {
	dir := t.TempDir()
	for arch, goarch := range map[string]string{"amd64": "amd64", "armv7": "arm"} {
		out := dir + "/config-manager-agent-linux-" + arch
		if script != "" {
			write(t, out, script)
		} else if err := buildAgent(out, version, goarch); err != nil {
			t.Fatal(err)
		}
	}
	if err := sh(repo, nil, bin+"/release-sign", "sign", "-dir", dir, "-version", version, "-key-file", key); err != nil {
		t.Fatal(err)
	}
	return dir
}

func upload(s *server, dir, version string) (int, string) {
	data, err := os.ReadFile(dir + "/config-manager-release-" + version + ".tar.gz")
	if err != nil {
		s.t.Fatal(err)
	}
	code, body := s.request("POST", "/api/releases", "application/gzip", bytes.NewReader(data))
	return code, string(body)
}

// plant copies a release straight into the server's volume, as an attacker who
// controls the server could.
func plant(t *testing.T, s *server, dir, version string) {
	for _, f := range []string{"config-manager-agent-linux-" + hostArch(), "manifest.json", "manifest.sig"} {
		d, err := os.ReadFile(dir + "/" + f)
		if err != nil {
			t.Fatal(err)
		}
		write(t, s.data+"/releases/"+version+"/"+f, string(d))
	}
}

func (a *agent) version() string {
	var h struct {
		Host struct {
			Report struct {
				AgentVersion string `json:"agent_version"`
			}
		}
	}
	a.s.api("GET", "/api/hosts/"+a.id, nil, &h)
	return h.Host.Report.AgentVersion
}

func TestSelfUpdate(t *testing.T) {
	for _, kind := range []string{"systemd", "openrc"} {
		t.Run(kind, func(t *testing.T) {
			s := newServer(t)
			a := newAgent(t, s, "web", kind)
			a.start()
			eventually(t, "first check-in", 20*time.Second, func() bool { return a.version() == "1.0.0" })
			target := func(v string, downgrade bool) {
				s.api("PUT", "/api/rollout", map[string]any{"agent_version": v, "allow_downgrade": downgrade}, nil)
			}

			good := release(t, "1.1.0", releaseKey, "")
			if code, body := upload(s, good, "1.1.0"); code != 200 {
				t.Fatal(body)
			}
			s.api("PUT", "/api/hosts/"+a.id, map[string]any{"group": "web", "hold": true}, nil)
			target("1.1.0", false)
			time.Sleep(4 * time.Second)
			if a.version() != "1.0.0" {
				t.Fatal("held host updated")
			}
			s.api("PUT", "/api/hosts/"+a.id, map[string]any{"group": "web"}, nil)
			d := a.waitResult("updated", 1)
			t.Log(d.Message)
			eventually(t, "new version reporting", 20*time.Second, func() bool { return a.version() == "1.1.0" })
			restart := "systemctl restart config-manager-agent"
			if kind == "openrc" {
				restart = "rc-service config-manager-agent restart"
			}
			if !strings.Contains(a.calls(), restart) || (kind == "systemd" && !strings.Contains(a.calls(), "systemd-run --collect")) {
				t.Fatal("restart not issued through the init system:\n" + a.calls())
			}
			installed, err := os.ReadFile(a.binary)
			if err != nil {
				t.Fatal(err)
			}

			// The server refuses damaged uploads...
			bad := release(t, "1.2.0", releaseKey, "#!/bin/sh\necho 1.2.0\n")
			write(t, bad+"/config-manager-agent-linux-"+hostArch(), "#!/bin/sh\necho tampered\n")
			repack(t, bad, "1.2.0")
			if code, body := upload(s, bad, "1.2.0"); code != 400 || !strings.Contains(body, "signed hash") {
				t.Fatal("server accepted a tampered release", code, body)
			}
			// ...and the agent refuses them even if the server serves them.
			plant(t, s, bad, "1.2.0")
			target("1.2.0", false)
			if d := a.waitResult("update_refused", 1); !strings.Contains(d.Message, "signed hash") {
				t.Fatal(d)
			}
			if code, _ := upload(s, release(t, "9.0.0", otherKey(t), "#!/bin/sh\necho 9.0.0\n"), "9.0.0"); code != 400 {
				t.Fatal("server accepted a foreign signature")
			}
			plant(t, s, release(t, "1.3.0", otherKey(t), "#!/bin/sh\necho 1.3.0\n"), "1.3.0")
			target("1.3.0", false)
			eventually(t, "wrong-key refusal", 20*time.Second, func() bool {
				r := a.results("update_refused")
				return len(r) == 2 && strings.Contains(r[0].Message, "signature")
			})
			if now, _ := os.ReadFile(a.binary); !bytes.Equal(now, installed) {
				t.Fatal("binary changed by a refused release")
			}

			// A correctly signed release that never checks in is rolled back.
			broken := release(t, "1.4.0", releaseKey, "#!/bin/sh\n[ \"$1\" = version ] && { echo 1.4.0; exit 0; }\nexec sleep 600\n")
			if code, body := upload(s, broken, "1.4.0"); code != 200 {
				t.Fatal(body)
			}
			target("1.4.0", false)
			d = a.waitResult("rolled_back", 1)
			t.Log(d.Message)
			if now, _ := os.ReadFile(a.binary); !bytes.Equal(now, installed) {
				t.Fatal("previous binary not restored")
			}
			time.Sleep(5 * time.Second)
			if len(a.results("rolled_back")) != 1 || a.version() != "1.1.0" {
				t.Fatal("failed release retried")
			}

			// Downgrades need an explicit permission.
			if code, body := upload(s, release(t, "1.0.0", releaseKey, ""), "1.0.0"); code != 200 {
				t.Fatal(body)
			}
			target("1.0.0", false)
			eventually(t, "downgrade refusal", 20*time.Second, func() bool {
				r := a.results("update_refused")
				return len(r) == 3 && strings.Contains(r[0].Message, "downgrade")
			})
			target("1.0.0", true)
			a.waitResult("updated", 2)
			eventually(t, "downgraded", 20*time.Second, func() bool { return a.version() == "1.0.0" })
		})
	}
}

func otherKey(t *testing.T) string {
	dir := t.TempDir() + "/k"
	if err := sh(repo, nil, bin+"/release-sign", "keygen", "-out", dir); err != nil {
		t.Fatal(err)
	}
	return dir + "/release.key"
}

// repack rebuilds the archive from the (modified) files.
func repack(t *testing.T, dir, version string) {
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for _, n := range []string{"config-manager-agent-linux-amd64", "config-manager-agent-linux-armv7", "manifest.json", "manifest.sig"} {
		d, err := os.ReadFile(dir + "/" + n)
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(d)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	write(t, dir+"/config-manager-release-"+version+".tar.gz", out.String())
}

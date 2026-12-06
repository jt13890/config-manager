//go:build e2e

// Package e2e runs the real server and agent binaries on localhost. systemd,
// OpenRC, HAProxy and SSSD are replaced by test/shims/shim, except where a test
// says it uses a real tool.
package e2e

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const password = "e2e-admin-password"

var bin, repo, releaseKey, releasePub string

// qemu, if set through CM_E2E_QEMU, runs an armv7 agent under emulation.
var qemu = os.Getenv("CM_E2E_QEMU")

// prebuilt, if set through CM_E2E_PREBUILT, is a directory of binaries built
// elsewhere, for test hosts without a Go toolchain: server, release-sign and
// agent-VERSION-GOARCH, all agents built with the key in keys/release.pub.
var prebuilt = os.Getenv("CM_E2E_PREBUILT")

// hostArch names the agent artifact the agent under test downloads.
func hostArch() string {
	if qemu != "" || runtime.GOARCH == "arm" {
		return "armv7"
	}
	return "amd64"
}

func copyFile(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, data, 0o755)
}

func sh(dir string, env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w\n%s", name, args, err, out)
	}
	return nil
}

func buildAgent(out, version, goarch string) error {
	if prebuilt != "" {
		return copyFile(prebuilt+"/agent-"+version+"-"+goarch, out)
	}
	return sh(repo, []string{"CGO_ENABLED=0", "GOARCH=" + goarch, "GOARM=7"}, "go", "build", "-o", out,
		"-ldflags", "-X main.version="+version+" -X main.updateKey="+releasePub, "./cmd/agent")
}

func TestMain(m *testing.M) {
	code := 1
	defer func() { os.Exit(code) }()
	var err error
	if repo, err = filepath.Abs("../.."); err != nil {
		panic(err)
	}
	if bin, err = os.MkdirTemp("", "cm-e2e-*"); err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(bin) }()
	for _, c := range []string{"server", "release-sign"} {
		if prebuilt != "" {
			err = copyFile(prebuilt+"/"+c, bin+"/"+c)
		} else {
			err = sh(repo, []string{"CGO_ENABLED=0"}, "go", "build", "-o", bin+"/"+c, "./cmd/"+c)
		}
		if err != nil {
			panic(err)
		}
	}
	if prebuilt != "" {
		if err = os.Mkdir(bin+"/keys", 0o700); err == nil {
			err = errors.Join(copyFile(prebuilt+"/keys/release.key", bin+"/keys/release.key"),
				copyFile(prebuilt+"/keys/release.pub", bin+"/keys/release.pub"))
		}
	} else {
		err = sh(bin, nil, bin+"/release-sign", "keygen", "-out", bin+"/keys")
	}
	if err != nil {
		panic(err)
	}
	releaseKey = bin + "/keys/release.key"
	pub, err := os.ReadFile(bin + "/keys/release.pub")
	if err != nil {
		panic(err)
	}
	releasePub = strings.TrimSpace(string(pub))
	arch := "amd64"
	if hostArch() == "armv7" {
		arch = "arm"
	}
	if err := buildAgent(bin+"/agent", "1.0.0", arch); err != nil {
		panic(err)
	}
	code = m.Run()
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *logBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

func eventually(t *testing.T, what string, limit time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal("timed out waiting for " + what)
}

type server struct {
	t                       *testing.T
	data, agent, admin, ops string
	env                     []string
	cmd                     *exec.Cmd
	log                     logBuf
	token, fingerprint      string
	http                    *http.Client
}

func newServer(t *testing.T, env ...string) *server {
	s := &server{t: t, data: t.TempDir(), agent: freePort(t), admin: freePort(t), ops: freePort(t), env: env}
	pw := filepath.Join(t.TempDir(), "pw")
	write(t, pw, password+"\n")
	s.env = append([]string{"CM_DATA_DIR=" + s.data, "CM_AGENT_LISTEN=" + s.agent, "CM_ADMIN_LISTEN=" + s.admin, "CM_OPS_LISTEN=" + s.ops,
		"CM_ADMIN_PASSWORD_FILE=" + pw, "CM_POLL_SECONDS=1", "CM_RELEASE_PUBKEY=" + releasePub, "CM_PUBLIC_URL=https://" + s.agent}, env...)
	s.start()
	t.Cleanup(func() {
		s.stop()
		if t.Failed() {
			t.Log("server log:\n" + tail(s.log.String()))
		}
	})
	return s
}

func tail(s string) string {
	l := strings.Split(s, "\n")
	return strings.Join(l[max(len(l)-30, 0):], "\n")
}

func (s *server) start() {
	s.cmd = exec.Command(bin + "/server")
	s.cmd.Env = append(os.Environ(), s.env...)
	s.cmd.Stdout, s.cmd.Stderr = &s.log, &s.log
	if err := s.cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	eventually(s.t, "server readiness", 20*time.Second, func() bool {
		r, err := http.Get("http://" + s.ops + "/readyz")
		if err == nil {
			_ = r.Body.Close()
		}
		return err == nil && r.StatusCode == 200
	})
	pem, err := os.ReadFile(s.data + "/ca/ca.crt")
	if err != nil {
		s.t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	s.http = &http.Client{Timeout: 70 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	var out struct{ Token string }
	pw := password
	if data, err := os.ReadFile(s.data + "/keys/initial-admin-password"); err == nil {
		pw = strings.TrimSpace(string(data)) // generated by the server
	}
	s.token = ""
	s.api("POST", "/api/login", map[string]string{"username": "admin", "password": pw}, &out)
	s.token = out.Token
	var tok map[string]any
	s.api("POST", "/api/tokens", map[string]any{}, &tok)
	s.fingerprint = tok["ca_fingerprint"].(string)
}

// stop sends SIGTERM and requires a clean exit.
func (s *server) stop() {
	if s.cmd == nil {
		return
	}
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	if err := s.cmd.Wait(); err != nil {
		s.t.Error("server did not exit cleanly:", err)
	}
	s.cmd = nil
}

func (s *server) request(method, path, contentType string, body io.Reader) (int, []byte) {
	req, err := http.NewRequest(method, "https://"+s.admin+path, body)
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	r, err := s.http.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return r.StatusCode, data
}

func (s *server) api(method, path string, in, out any) {
	s.t.Helper()
	var body io.Reader
	if in != nil {
		d, err := json.Marshal(in)
		if err != nil {
			s.t.Fatal(err)
		}
		body = bytes.NewReader(d)
	}
	code, data := s.request(method, path, "application/json", body)
	if code != 200 {
		s.t.Fatalf("%s %s: %d %s", method, path, code, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *server) enrollToken(group string) string {
	var out struct{ Token string }
	s.api("POST", "/api/tokens", map[string]any{"group": group}, &out)
	return out.Token
}

func (s *server) config(service, path, group, content string) string {
	var out struct{ ID string }
	s.api("POST", "/api/configs", map[string]any{"service": service, "path": path, "scope": "group", "target": group, "content": content,
		"template": strings.Contains(content, "{{")}, &out)
	return out.ID
}

type deployment struct{ Service, Status, Message string }

type agent struct {
	t                 *testing.T
	s                 *server
	root, state, ctl  string
	binary, kind, url string
	id                string
	env, args         []string
	log               logBuf
	stopc, done       chan struct{}
}

func newAgent(t *testing.T, s *server, group, kind string) *agent {
	a := newHost(t, s, kind, t.TempDir(), t.TempDir(), t.TempDir()+"/config-manager-agent")
	data, err := os.ReadFile(bin + "/agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.binary, data, 0o755); err != nil {
		t.Fatal(err)
	}
	a.enroll(s.enrollToken(group))
	return a
}

// newHost prepares a host with stand-in services around the given paths.
func newHost(t *testing.T, s *server, kind, root, state, binary string) *agent {
	a := &agent{t: t, s: s, root: root, state: state, binary: binary, ctl: t.TempDir(), kind: kind, url: "https://" + s.agent}
	shims := t.TempDir()
	for _, n := range []string{"systemctl", "rc-service", "systemd-run", "haproxy", "sssctl", "sssd"} {
		if err := os.Symlink(repo+"/test/shims/shim", shims+"/"+n); err != nil {
			t.Fatal(err)
		}
	}
	a.env = []string{"PATH=" + shims + ":" + os.Getenv("PATH"), "SHIM_CTL=" + a.ctl, "SHIM_ROOT=" + a.root}
	t.Cleanup(func() {
		a.stop()
		if t.Failed() {
			t.Log("agent log:\n" + tail(a.log.String()))
		}
	})
	return a
}

func (a *agent) command(binary string, args ...string) *exec.Cmd {
	c := exec.Command(binary, args...)
	if qemu != "" {
		c = exec.Command(qemu, append([]string{binary}, args...)...)
	}
	c.Env = append(os.Environ(), a.env...)
	c.Stdout, c.Stderr = &a.log, &a.log
	return c
}

func (a *agent) enroll(token string) {
	c := a.command(a.binary, "enroll", "-state-dir", a.state, "-server", a.url, "-ca-fingerprint", a.s.fingerprint, "-token-file", "-")
	c.Stdin = strings.NewReader(token)
	if err := c.Run(); err != nil {
		a.t.Fatal("enroll:", err, a.log.String())
	}
	data, err := os.ReadFile(a.state + "/agent.json")
	if err != nil {
		a.t.Fatal(err)
	}
	var cfg struct {
		ID string `json:"agent_id"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		a.t.Fatal(err)
	}
	a.id = cfg.ID
}

// start supervises the agent the way the init system would: it runs the start
// guard, starts the process, and restarts it when a shim asks.
func (a *agent) start() {
	a.stopc, a.done = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(a.done)
		for {
			if _, err := os.Stat(a.binary + ".bak"); err == nil {
				_ = a.command(a.binary+".bak", "update-guard", "-state-dir", a.state, "-binary", a.binary, "-init", a.kind).Run() // as ExecStartPre=-
			}
			_ = os.Remove(a.ctl + "/restart-agent")
			c := a.command(a.binary, append([]string{"run", "-state-dir", a.state, "-root", a.root, "-init", a.kind, "-wait", "3",
				"-binary", a.binary, "-update-timeout", "15s"}, a.args...)...)
			if err := c.Start(); err != nil {
				fmt.Fprintln(&a.log, "start failed:", err)
				return
			}
			exited := make(chan struct{})
			go func() { _ = c.Wait(); close(exited) }()
			kill := func() { _ = c.Process.Signal(syscall.SIGTERM); <-exited }
			for running := true; running; {
				select {
				case <-a.stopc:
					kill()
					return
				case <-exited:
					time.Sleep(time.Second)
					running = false
				case <-time.After(100 * time.Millisecond):
					if _, err := os.Stat(a.ctl + "/restart-agent"); err == nil {
						kill()
						running = false
					}
				}
			}
		}
	}()
}

func (a *agent) stop() {
	if a.stopc != nil {
		close(a.stopc)
		<-a.done
		a.stopc = nil
	}
}

func (a *agent) read(p string) string {
	d, _ := os.ReadFile(a.root + p) // "" when missing
	return string(d)
}
func (a *agent) calls() string { d, _ := os.ReadFile(a.ctl + "/calls.log"); return string(d) }

func (a *agent) results(status string) []deployment {
	var all, out []deployment
	a.s.api("GET", "/api/deployments?host="+a.id, nil, &all)
	for _, d := range all {
		if d.Status == status {
			out = append(out, d)
		}
	}
	return out
}

func (a *agent) waitResult(status string, n int) deployment {
	a.t.Helper()
	eventually(a.t, fmt.Sprintf("%d %q results", n, status), 45*time.Second, func() bool { return len(a.results(status)) >= n })
	return a.results(status)[0]
}

func (a *agent) waitFile(p, content string) {
	a.t.Helper()
	eventually(a.t, "content of "+p, 30*time.Second, func() bool { return a.read(p) == content })
}

func write(t *testing.T, p, content string) {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

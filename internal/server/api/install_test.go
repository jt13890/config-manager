package api

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// The command itself is run for real in test/e2e.
func TestInstallScript(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.s.PublicURL = "https://cm.example.com:8443/"
	if _, err := r.s.installCommand(ctx, "", "tok"); err == nil || !strings.Contains(err.Error(), "release") {
		t.Error("without a release:", err)
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.s.ReleaseKey = pub
	script, err := r.s.installScript("1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "SERVER='https://cm.example.com:8443' FP='"+r.s.CA.Fingerprint()+"'") ||
		!strings.Contains(script, "VERSION='1.2.3'") {
		t.Error("settings were not filled in")
	}
	// Nothing that could leave the single quotes gets into the script.
	for _, bad := range []string{"1.2.3'; reboot '", "../x", ""} {
		if _, err := r.s.installScript(bad); err == nil {
			t.Errorf("version %q was accepted", bad)
		}
	}
	r.s.PublicURL = "https://x/'$(reboot)'"
	if _, err := r.s.installScript("1.2.3"); err == nil {
		t.Error("hostile server URL was accepted")
	}
	r.s.PublicURL = "https://cm.example.com:8443"
	w := httptest.NewRecorder()
	r.s.AgentHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/install.sh?version=1.2.3", nil))
	if w.Code != 200 || w.Body.String() != script || regexp.MustCompile(`CM_ENROLL_TOKEN='`).MatchString(w.Body.String()) {
		t.Error("served script differs:", w.Code)
	}
}

package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/jt13890/config-manager/internal/server/store"
	"github.com/jt13890/config-manager/internal/shared/signing"
	"github.com/jt13890/config-manager/scripts"
)

// installBlank is the line of install.sh that the server fills in.
const installBlank = "SERVER='' FP='' KEY='' VERSION=''\n"

// Only characters that mean nothing to a shell inside single quotes.
var installURLRE = regexp.MustCompile(`^https://[A-Za-z0-9.\-_\[\]:/]+$`)

// installScript is install.sh with this server's address, CA fingerprint,
// release key and the given version as defaults. It holds no secrets.
func (s *Server) installScript(version string) (string, error) {
	server := strings.TrimSuffix(s.PublicURL, "/")
	switch {
	case s.ReleaseKey == nil:
		return "", errors.New("set CM_RELEASE_PUBKEY on the server")
	case !installURLRE.MatchString(server):
		return "", errors.New("CM_PUBLIC_URL must be a plain https URL")
	case !signing.ValidVersion(version):
		return "", errors.New("invalid version")
	}
	key, err := x509.MarshalPKIXPublicKey(s.ReleaseKey)
	if err != nil {
		return "", err
	}
	if !strings.Contains(scripts.Install, installBlank) {
		return "", errors.New("the installer has no place for settings")
	}
	filled := fmt.Sprintf("SERVER='%s' FP='%s' KEY='%s' VERSION='%s'\n",
		server, s.CA.Fingerprint(), base64.StdEncoding.EncodeToString(key), version)
	return strings.Replace(scripts.Install, installBlank, filled, 1), nil
}

// installVersion picks the agent a new host in group should get: the group's
// target, else the global one, else the newest release that is not a
// pre-release.
func (s *Server) installVersion(ctx context.Context, group string) (string, error) {
	releases, err := s.Releases()
	if err != nil {
		return "", err
	}
	if len(releases) == 0 {
		return "", errors.New("upload an agent release first")
	}
	have := make([]string, len(releases))
	for i, m := range releases {
		have[i] = m.Version
	}
	var g Group
	var global Setting
	if group != "" {
		if err := s.Store.Get(ctx, kGroup, group, &g); err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
	}
	if err := s.Store.Get(ctx, kSetting, "rollout", &global); err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	for _, v := range []string{g.AgentVersion, global.AgentVersion} {
		if v != "" && slices.Contains(have, v) {
			return v, nil
		}
	}
	for _, v := range have {
		if !strings.Contains(v, "-") {
			return v, nil
		}
	}
	return have[0], nil
}

// installCommand is what an administrator pastes into a root shell on a new
// host. The download is not verified by TLS, as the host does not know the CA
// yet; instead the command, which came over the administrator's session, pins
// the script's hash, and the script pins the CA.
func (s *Server) installCommand(ctx context.Context, group, token string) (string, error) {
	version, err := s.installVersion(ctx, group)
	if err != nil {
		return "", err
	}
	script, err := s.installScript(version)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`f=$(mktemp) && curl -fsSk '%s/v1/install.sh?version=%s' -o "$f" && echo "%x  $f" | sha256sum -c - && CM_ENROLL_TOKEN='%s' sh "$f"; rm -f "$f"`,
		strings.TrimSuffix(s.PublicURL, "/"), version, sha256.Sum256([]byte(script)), token), nil
}

func (s *Server) serveInstall(w http.ResponseWriter, r *http.Request) error {
	script, err := s.installScript(r.URL.Query().Get("version"))
	if err != nil {
		return fail(404, "no installer: %s", err)
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, err = io.WriteString(w, script)
	return err
}

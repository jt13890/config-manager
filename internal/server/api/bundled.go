package api

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/jt13890/config-manager/internal/shared/signing"
)

// PublishBundled signs the agents shipped with the server (dir holds the
// binaries and a VERSION file) and publishes them as a release. It returns the
// version, or "" if dir holds no agents. It does not change any rollout.
func (s *Server) PublishBundled(dir string, key ed25519.PrivateKey) (string, error) {
	text, err := os.ReadFile(filepath.Join(dir, "VERSION"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(text))
	files, err := signing.Build(key, version, func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) })
	if err != nil {
		return "", err
	}
	published := filepath.Join(s.ReleasesDir, version)
	manifest, err := os.ReadFile(filepath.Join(published, signing.ManifestName))
	if err == nil {
		sig, err := os.ReadFile(filepath.Join(published, signing.SignatureName))
		if err != nil {
			return "", err
		}
		if _, err := signing.Verify(s.ReleaseKey, manifest, sig); err == nil {
			// Releases never change once agents can verify them.
			if !bytes.Equal(manifest, files[len(files)-2].Data) {
				return "", fmt.Errorf("version %s is already published with other binaries; build with a new VERSION", version)
			}
			return version, nil
		}
		// Signed by a key this server no longer has: no agent would accept it.
		if err := os.RemoveAll(published); err != nil {
			return "", err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var archive bytes.Buffer
	if err := signing.Archive(&archive, files); err != nil {
		return "", err
	}
	if _, err := s.ImportRelease(&archive); err != nil {
		return "", err
	}
	return version, nil
}

package api

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/jt13890/config-manager/internal/shared/signing"
)

const maxRelease = 256 << 20

// ImportRelease unpacks a release archive (manifest, signature, binaries),
// verifies it, and publishes it atomically. Versions are immutable.
func (s *Server) ImportRelease(r io.Reader) (m signing.Manifest, err error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return m, fmt.Errorf("not a .tar.gz: %w", err)
	}
	if err := os.MkdirAll(s.ReleasesDir, 0o755); err != nil {
		return m, err
	}
	tmp, err := os.MkdirTemp(s.ReleasesDir, ".import-*")
	if err != nil {
		return m, err
	}
	defer func() { _ = os.RemoveAll(tmp) }() // gone after a successful rename
	tr := tar.NewReader(gz)
	total := int64(0)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, err
		}
		if h.Typeflag != tar.TypeReg || !fileRE.MatchString(h.Name) {
			return m, fmt.Errorf("unexpected archive entry %q", h.Name)
		}
		if total += h.Size; total > maxRelease {
			return m, errors.New("release is too large")
		}
		f, err := os.OpenFile(filepath.Join(tmp, h.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return m, err
		}
		_, cerr := io.Copy(f, tr)
		if err := errors.Join(cerr, f.Close()); err != nil {
			return m, err
		}
	}
	manifest, err := os.ReadFile(filepath.Join(tmp, signing.ManifestName))
	if err != nil {
		return m, errors.New("archive has no manifest.json")
	}
	sig, err := os.ReadFile(filepath.Join(tmp, signing.SignatureName))
	if err != nil {
		return m, errors.New("archive has no manifest.sig")
	}
	if s.ReleaseKey != nil {
		if m, err = signing.Verify(s.ReleaseKey, manifest, sig); err != nil {
			return m, err
		}
	} else if err = json.Unmarshal(manifest, &m); err != nil {
		return m, err
	}
	if !signing.ValidVersion(m.Version) || len(m.Artifacts) == 0 {
		return m, errors.New("manifest has no valid version or artifacts")
	}
	for _, a := range m.Artifacts {
		if !fileRE.MatchString(a.File) {
			return m, fmt.Errorf("invalid file name %q", a.File)
		}
		data, err := os.ReadFile(filepath.Join(tmp, a.File))
		if err != nil {
			return m, err
		}
		if err := signing.CheckFile(a, data); err != nil {
			return m, err
		}
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return m, err
	}
	dst := filepath.Join(s.ReleasesDir, m.Version)
	if _, err := os.Stat(dst); err == nil {
		return m, fmt.Errorf("version %s already exists", m.Version)
	}
	return m, os.Rename(tmp, dst)
}

// Releases lists the published versions.
func (s *Server) Releases() ([]signing.Manifest, error) {
	entries, err := os.ReadDir(s.ReleasesDir)
	if errors.Is(err, os.ErrNotExist) {
		return []signing.Manifest{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []signing.Manifest{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(s.ReleasesDir, e.Name(), signing.ManifestName))
		var m signing.Manifest
		if err == nil && signing.ValidVersion(e.Name()) && json.Unmarshal(data, &m) == nil && m.Version == e.Name() {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { c, _ := signing.Compare(out[i].Version, out[j].Version); return c > 0 })
	return out, nil
}

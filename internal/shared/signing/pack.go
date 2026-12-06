package signing

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// File is one entry of a release archive.
type File struct {
	Name string
	Data []byte
}

// Build signs the agent binaries that read returns. The result holds the
// binaries, then the manifest, then its signature.
func Build(key ed25519.PrivateKey, version string, read func(name string) ([]byte, error)) ([]File, error) {
	if !ValidVersion(version) {
		return nil, fmt.Errorf("invalid version %q", version)
	}
	m := Manifest{Version: version}
	var files []File
	for _, arch := range []string{"amd64", "armv7"} {
		name := "config-manager-agent-linux-" + arch
		data, err := read(name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		m.Artifacts = append(m.Artifacts, Artifact{OS: "linux", Arch: arch, File: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))})
		files = append(files, File{name, data})
	}
	manifest, err := m.Encode()
	if err != nil {
		return nil, err
	}
	return append(files, File{ManifestName, manifest}, File{SignatureName, Sign(key, manifest)}), nil
}

// Archive writes files as the .tar.gz the server imports.
func Archive(w io.Writer, files []File) (err error) {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		err = errors.Join(err, tw.WriteHeader(&tar.Header{Name: f.Name, Mode: 0o644, Size: int64(len(f.Data)), Typeflag: tar.TypeReg}))
		_, werr := tw.Write(f.Data)
		err = errors.Join(err, werr)
	}
	return errors.Join(err, tw.Close(), gz.Close())
}

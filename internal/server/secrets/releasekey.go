package secrets

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/jt13890/config-manager/internal/shared/signing"
)

// ReleaseKey reads the key that signs agent releases, creating it on first
// start. The file has the format release-sign reads.
func ReleaseKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		text, err := signing.EncodePrivate(key)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		return key, Create(path, []byte(text+"\n"), 0o600)
	}
	if err != nil {
		return nil, err
	}
	key, err := signing.ParsePrivate(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

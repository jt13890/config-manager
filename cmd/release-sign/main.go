// Command release-sign creates signing keys and signed agent releases.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jt13890/config-manager/internal/shared/signing"
)

func keygen(dir string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	p, err1 := signing.EncodePublic(pub)
	s, err2 := signing.EncodePrivate(priv)
	if err := errors.Join(err1, err2, os.MkdirAll(dir, 0o700)); err != nil {
		return err
	}
	for name, content := range map[string]string{"release.pub": p, "release.key": s} {
		// Never overwrite an existing key.
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, werr := fmt.Fprintln(f, content)
		if err := errors.Join(werr, f.Close()); err != nil {
			return err
		}
	}
	fmt.Println("public key:", p)
	return nil
}

func sign(dir, version, keyFile string) error {
	if !signing.ValidVersion(version) {
		return fmt.Errorf("invalid version %q", version)
	}
	text := os.Getenv("CM_RELEASE_PRIVATE_KEY")
	if keyFile != "" {
		data, err := os.ReadFile(keyFile)
		if err != nil {
			return err
		}
		text = string(data)
	}
	if strings.TrimSpace(text) == "" {
		return errors.New("set CM_RELEASE_PRIVATE_KEY or -key-file")
	}
	key, err := signing.ParsePrivate(text)
	if err != nil {
		return err
	}
	files, err := signing.Build(key, version, func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) })
	if err != nil {
		return err
	}
	for _, f := range files {
		if f.Name == signing.ManifestName || f.Name == signing.SignatureName {
			if err := os.WriteFile(filepath.Join(dir, f.Name), f.Data, 0o644); err != nil {
				return err
			}
		}
	}
	out, err := os.Create(filepath.Join(dir, "config-manager-release-"+version+".tar.gz"))
	if err != nil {
		return err
	}
	return errors.Join(signing.Archive(out, files), out.Close())
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: release-sign keygen -out DIR | sign -dir DIR -version V [-key-file F]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	out := fs.String("out", "keys", "key directory")
	dir := fs.String("dir", "dist", "directory with the agent binaries")
	version := fs.String("version", "", "release version")
	keyFile := fs.String("key-file", "", "private key file")
	_ = fs.Parse(os.Args[2:]) // ExitOnError
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(*out)
	case "sign":
		err = sign(*dir, *version, *keyFile)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

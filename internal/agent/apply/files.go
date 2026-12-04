package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/jt13890/config-manager/internal/modules"
)

// Hash returns the hex SHA-256 of data.
func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fileHash returns "" for a missing file and refuses anything that is not a
// regular file, so a symlink cannot redirect a write.
func fileHash(path string) (string, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return Hash(data), nil
}

func ids(owner, group string) (int, int, error) {
	u, err := user.Lookup(owner)
	if err != nil {
		return 0, 0, err
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return 0, 0, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(g.Gid)
	return uid, gid, errors.Join(err1, err2)
}

// attrsMatch reports whether mode and ownership satisfy the spec.
func attrsMatch(path string, spec modules.Spec) bool {
	st, err := os.Lstat(path)
	if err != nil {
		return false
	}
	want := append([]modules.Attr{{Owner: spec.Owner, Group: spec.Group, Mode: spec.Mode}}, spec.Tolerated...)
	for _, a := range want {
		if st.Mode().Perm() != a.Mode {
			continue
		}
		if os.Geteuid() != 0 {
			return true // ownership cannot be corrected without root
		}
		uid, gid, err := ids(a.Owner, a.Group)
		sys, ok := st.Sys().(*syscall.Stat_t)
		if err == nil && ok && int(sys.Uid) == uid && int(sys.Gid) == gid {
			return true
		}
	}
	return false
}

// removeStale deletes temporary files left by a crash. Callers hold the lock.
func removeStale(live string) {
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(live), "."+filepath.Base(live)+".cm???-*"))
	for _, f := range old {
		_ = os.Remove(f)
	}
}

// writeTemp creates a hidden file next to dst with the final owner and mode.
// The leading dot keeps services from loading it from an include directory.
func writeTemp(dst string, data []byte, spec modules.Spec) (path string, err error) {
	uid, gid, err := ids(spec.Owner, spec.Group)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".cmnew-*")
	if err != nil {
		return "", err
	}
	defer func() {
		err = errors.Join(err, f.Close())
		if err != nil {
			_ = os.Remove(f.Name())
			path = ""
		}
	}()
	// Only root may give files away. Elsewhere the mode is still enforced.
	if os.Geteuid() == 0 {
		if err := f.Chown(uid, gid); err != nil {
			return f.Name(), err
		}
	}
	if err := f.Chmod(spec.Mode); err != nil {
		return f.Name(), err
	}
	if _, err := f.Write(data); err != nil {
		return f.Name(), err
	}
	return f.Name(), f.Sync()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// WriteAtomic replaces path with data using a synced temporary file.
func WriteAtomic(path string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // no-op after a successful rename
	err = errors.Join(f.Chmod(mode), func() error { _, e := f.Write(data); return e }(), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func writeJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteAtomic(path, data, 0o600)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

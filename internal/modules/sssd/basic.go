package sssd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/jt13890/config-manager/internal/modules"
)

// schemaMissing reports whether sssctl failed only because the package ships
// without its schema, as Alpine's does: its build removes /usr/share.
func schemaMissing(env modules.Env, out string) bool {
	if !strings.Contains(out, "Failed to read sssd.conf schema") {
		return false
	}
	_, err := os.Stat(env.Root + schema)
	return errors.Is(err, fs.ErrNotExist)
}

// basicCheck is the fallback when sssctl cannot run. It catches broken syntax
// and missing domain sections, not misspelled options or bad values. A config
// SSSD refuses to start with is still undone by the rollback.
// Errors name the file and line number but never quote it.
func basicCheck(c modules.Candidate) error {
	paths := make([]string, 0, len(c))
	for p := range c {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	sections := map[string]map[string]string{}
	for _, p := range paths {
		data, err := os.ReadFile(c[p])
		if err != nil {
			return err
		}
		var section map[string]string
		key := ""
		for i, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			bad := func(why string) error { return fmt.Errorf("%s line %d: %s", p, i+1, why) }
			switch {
			case line == "":
				key = ""
			case line[0] == '#' || line[0] == ';':
			case key != "" && (raw[0] == ' ' || raw[0] == '\t'):
				section[key] += " " + line // continued value
			case line[0] == '[':
				name, ok := strings.CutSuffix(line[1:], "]")
				if name = strings.TrimSpace(name); !ok || name == "" {
					return bad("malformed section header")
				}
				if sections[name] == nil {
					sections[name] = map[string]string{}
				}
				section, key = sections[name], ""
			default:
				k, v, ok := strings.Cut(line, "=")
				if k = strings.TrimSpace(k); !ok || k == "" {
					return bad("expected key = value")
				}
				if section == nil {
					return bad("option before the first section")
				}
				section[k], key = strings.TrimSpace(v), k
			}
		}
	}
	main, ok := sections["sssd"]
	if !ok {
		return errors.New("there is no [sssd] section")
	}
	for _, d := range strings.Split(main["domains"], ",") {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		if sections["domain/"+d]["id_provider"] == "" {
			return fmt.Errorf("domain %q has no [domain/%s] section with id_provider", d, d)
		}
	}
	return nil
}

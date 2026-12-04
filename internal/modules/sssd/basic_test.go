package sssd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jt13890/config-manager/internal/modules"
)

const good = `# comment
[sssd]
services = nss, pam
domains = example

[domain/example]
id_provider = ldap
ldap_access_filter = (&(a=TRUE)(|(memberOf=cn=x,dc=y)
    (memberOf=cn=z,dc=y)))
fallback_homedir = /home/%u
`

const noSchema = "[sssd] Failed to read sssd.conf schema [2]: No such file or directory\nFailed to run validators"

func validate(t *testing.T, content, output string, withSchema bool) error {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(root+"/etc/sssd", 0o755); err != nil {
		t.Fatal(err)
	}
	if withSchema {
		if err := os.MkdirAll(root+filepath.Dir(schema), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+schema, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	src := root + "/candidate"
	if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	env := modules.Env{Root: root, Run: func(context.Context, string, ...string) (string, error) {
		return output, errors.New("exit status 1")
	}}
	return Module{}.Validate(context.Background(), env, modules.Candidate{Main: src})
}

func TestMissingSchemaFallback(t *testing.T) {
	var w modules.Warning
	if err := validate(t, good, noSchema, false); !errors.As(err, &w) {
		t.Fatalf("want a warning, got %v", err)
	}
	for name, tc := range map[string]struct {
		content, output string
		schema          bool
	}{
		"other sssctl failure": {good, "Issues identified by validators: 1", false},
		"schema is present":    {good, noSchema, true},
		"bad section":          {"[sssd\n", noSchema, false},
		"not key = value":      {"[sssd]\nhunter2\n", noSchema, false},
		"option first":         {"a = b\n[sssd]\n", noSchema, false},
		"no sssd section":      {"[nss]\n", noSchema, false},
		"missing domain":       {"[sssd]\ndomains = a\n", noSchema, false},
	} {
		err := validate(t, tc.content, tc.output, tc.schema)
		if err == nil || errors.As(err, &w) {
			t.Errorf("%s: want rejection, got %v", name, err)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: error quotes the file: %v", name, err)
		}
	}
}

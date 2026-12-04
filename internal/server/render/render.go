// Package render turns config templates into host files, and checks and diffs them.
package render

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"text/template"
)

type Host struct{ ID, Hostname, Group, OS, Arch string }

type Data struct {
	Host Host
	Vars map[string]string
}

const maxOutput = 1 << 20

type limited struct{ bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if l.Len()+len(p) > maxOutput {
		return 0, errors.New("rendered file is too large")
	}
	return l.Buffer.Write(p)
}

func parse(content string, secret func(string) (string, error)) (*template.Template, error) {
	return template.New("config").Option("missingkey=error").Funcs(template.FuncMap{
		"secret": secret, "split": strings.Split, "join": strings.Join,
	}).Parse(content)
}

// Render executes a template. Unknown variables and secrets are errors, so a
// half-filled file is never delivered.
func Render(content string, d Data, secret func(string) (string, error)) ([]byte, error) {
	t, err := parse(content, secret)
	if err != nil {
		return nil, err
	}
	var out limited
	if err := t.Execute(&out, d); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Check does the syntax checks that are possible without the target host.
func Check(service, content string, isTemplate bool) error {
	if len(content) > maxOutput {
		return errors.New("file is too large")
	}
	if strings.ContainsRune(content, 0) {
		return errors.New("file contains a NUL byte")
	}
	if isTemplate {
		if _, err := parse(content, func(string) (string, error) { return "", nil }); err != nil {
			return err
		}
		return nil
	}
	if service == "sssd" {
		section := false
		for i, line := range strings.Split(content, "\n") {
			s := strings.TrimSpace(line)
			switch {
			case s == "" || s[0] == '#' || s[0] == ';':
			case s[0] == '[':
				if !strings.HasSuffix(s, "]") {
					return fmt.Errorf("line %d: unterminated section", i+1)
				}
				section = true
			case line[0] == ' ' || line[0] == '\t': // continuation
			case !section || !strings.Contains(s, "="):
				return fmt.Errorf("line %d: expected key = value inside a section", i+1)
			}
		}
	}
	return nil
}

// Diff is a line diff: lines start with "+", "-" or " ".
func Diff(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	var out strings.Builder
	line := func(p, s string) { out.WriteString(p + s + "\n") }
	// Trim the common ends, then run LCS on the middle.
	start := 0
	for start < len(x) && start < len(y) && x[start] == y[start] {
		line(" ", x[start])
		start++
	}
	end := 0
	for end < len(x)-start && end < len(y)-start && x[len(x)-1-end] == y[len(y)-1-end] {
		end++
	}
	m, n := x[start:len(x)-end], y[start:len(y)-end]
	if len(m)*len(n) > 4_000_000 {
		for _, s := range m {
			line("-", s)
		}
		for _, s := range n {
			line("+", s)
		}
	} else {
		l := make([][]int, len(m)+1)
		for i := range l {
			l[i] = make([]int, len(n)+1)
		}
		for i := len(m) - 1; i >= 0; i-- {
			for j := len(n) - 1; j >= 0; j-- {
				if m[i] == n[j] {
					l[i][j] = l[i+1][j+1] + 1
				} else {
					l[i][j] = max(l[i+1][j], l[i][j+1])
				}
			}
		}
		i, j := 0, 0
		for i < len(m) || j < len(n) {
			switch {
			case i < len(m) && j < len(n) && m[i] == n[j]:
				line(" ", m[i])
				i, j = i+1, j+1
			case i < len(m) && (j == len(n) || l[i+1][j] >= l[i][j+1]):
				line("-", m[i])
				i++
			default:
				line("+", n[j])
				j++
			}
		}
	}
	for _, s := range x[len(x)-end:] {
		line(" ", s)
	}
	return out.String()
}

// Package modules defines the interface every managed service implements.
// Adding a service means adding a package and registering it in cmd/agent.
package modules

import (
	"context"
	"io/fs"

	"github.com/jt13890/config-manager/internal/agent/initsys"
)

// Spec describes how a managed file must be installed.
type Spec struct {
	Owner, Group string
	Mode         fs.FileMode
	Required     bool // may never be removed
	// Tolerated lists other attributes the service's own unit may set on an
	// installed file. They are not drift; new files still get the ones above.
	Tolerated []Attr
}

// Attr is an ownership and mode combination.
type Attr struct {
	Owner, Group string
	Mode         fs.FileMode
}

// Warning is returned by Validate when the candidate is accepted, but with
// weaker checks than usual. The apply goes ahead and the text is reported.
type Warning string

func (w Warning) Error() string { return string(w) }

// Env is what a module may use to act on the host.
type Env struct {
	Root string // filesystem prefix, "" in production
	Init initsys.Manager
	Run  initsys.Runner
}

// Candidate is the file set as it would look after the change.
// Keys are logical paths (/etc/...); values are where to read the content now.
// Removed files are not listed.
type Candidate map[string]string

type Options struct {
	ClearCache bool
	HealthTCP  []string
}

type Module interface {
	Name() string
	// Spec rejects any path the module does not manage. This is what stops a
	// compromised or buggy server from writing arbitrary files.
	Spec(path string) (Spec, error)
	// Existing lists the logical paths of config files currently on the host.
	Existing(env Env) ([]string, error)
	Validate(ctx context.Context, env Env, c Candidate) error
	Apply(ctx context.Context, env Env, o Options) error
	Health(ctx context.Context, env Env, o Options) error
	// Rollback runs after the previous files have been restored.
	Rollback(ctx context.Context, env Env, o Options) error
	Version(ctx context.Context, env Env) string
}

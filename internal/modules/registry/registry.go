// Package registry lists the available service modules. Adding a service means
// adding its package and one line here.
package registry

import (
	"github.com/jt13890/config-manager/internal/modules"
	"github.com/jt13890/config-manager/internal/modules/haproxy"
	"github.com/jt13890/config-manager/internal/modules/sssd"
)

func All() map[string]modules.Module {
	out := map[string]modules.Module{}
	for _, m := range []modules.Module{haproxy.Module{}, sssd.Module{}} {
		out[m.Name()] = m
	}
	return out
}

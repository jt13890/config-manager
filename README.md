# Config Manager

Centralized configuration management for Linux services: a server (Docker) and a
pull-only agent (systemd or OpenRC). HAProxy and SSSD are the first modules.

**Status: in development. Not usable yet, because the server has not been written.**

| Phase | State |
|---|---|
| 1. Design | done, see [docs/DESIGN.md](docs/DESIGN.md) |
| 2. Agent core | written and tested against a test-double server |
| 4. HAProxy and SSSD modules | written; validators tested against real tools |
| 3, 5, 6, 7. Server, self-update, UI/packaging, end-to-end | not started |

## Develop

    make build vet test   # tests that need haproxy or sssctl skip if absent
    make agents           # static linux/amd64 and linux/armv7 binaries in dist/
    make smoke-arm        # needs qemu-arm-static

## HAProxy include directory

Files in `/etc/haproxy/conf.d/` only take effect if the host's service definition
loads that directory (for example `EXTRAOPTS="-f /etc/haproxy/conf.d"` on Debian
and Ubuntu). The installer does not do this yet.

MIT licensed.

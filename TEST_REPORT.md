# Test report (interim: agent core and modules)

Date: 2026-12-02. Environment: see [docs/DESIGN.md](docs/DESIGN.md) section 1.
Go 1.24.7 (preinstalled; to be replaced by a current release).

## Commands

    make test                      # go test -race -cover ./...
    go test -count=1 -run Real -v ./internal/modules/
    make agents smoke-arm; file dist/*
    GOARCH=arm GOARM=7 CGO_ENABLED=0 go test -count=1 -exec qemu-arm-static ./internal/agent/...
    go vet ./...; golangci-lint run ./...     # golangci-lint 2.5.0
    # test binaries (go test -c) for apply, client and modules, run as uid 65534

## Results

| Check | Result |
|---|---|
| go build, go vet | Passed |
| golangci-lint | Failed first (25 findings, mostly unchecked errors). Fixed the code, excluded errcheck in test files, re-run: 0 issues |
| Unit tests with -race | Passed. Coverage: apply 81.8%, client 70.6%, modules test package 52.5% (61.7% across module packages); cmd/agent 0% |
| Unit tests as non-root | Passed (apply, client, modules) |
| Apply: validation, reload and health failure, crash at three points, idempotence, lock, drift, dry run, path and symlink rejection | Passed, using a stand-in module |
| systemd and OpenRC command selection | Passed with a recording runner in place of systemctl / rc-service |
| `haproxy -c` on valid and invalid config | Passed with real HAProxy 2.8.30 |
| `sssctl config-check` on valid and invalid config | Passed with real sssctl 2.9.4 |
| Enrollment pinning, renewal, offline backoff | Passed against a test-double server in `client_test.go`, not the real server |
| Static cross-compile amd64 and armv7 | Passed (`file`) |
| armv7 binary and agent tests under QEMU | Passed (emulation, not hardware) |
| GitHub Actions workflow | Not run yet at the time of writing |
| staticcheck (standalone) | Not run: not installed (golangci-lint's bundled checks ran) |
| Server, self-update, Docker, installer, end-to-end | Not run: not written yet |
| Real systemd/OpenRC, real service reloads, Alpine and Debian userlands | Not run |

## For you to verify on real hosts

Real reload and restart of HAProxy and SSSD under systemd and OpenRC, SSSD cache
clearing, Alpine's `sssctl` availability, and behaviour on armv7 hardware.

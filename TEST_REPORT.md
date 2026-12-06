# Test report

The sections after "Update, 2026-12-04" describe the first version (up to commit
dada7f0). Where they differ, the update is newer.

## Update, 2026-12-05 (later): automatic keys, dependency updates

| Check | Result |
|---|---|
| Unit tests with `-race` (new: bundled release publishing, generated password, secret file, certificate names) | Passed in the sandbox and on GitHub |
| End to end, new `TestAutomaticSetup`: a server given no key and no password; its pasted install command; the key pinned by the agent; restart with a newer bundled agent; foreign release refused; no update without a rollout, then self-update (init and service tools are **shims**) | Passed in the sandbox and on GitHub |
| All end to end tests, three times in a row, and once restricted to two loaded cores | Passed (sandbox) |
| The real image and compose examples (SQLite, PostgreSQL, proxy) with no secrets provided, first `up --build` on PostgreSQL, the pasted install command into a temporary prefix (init commands do nothing), keys unchanged across re-creation | Passed on GitHub (CI run 47603590574, commit 8d42454). Not runnable in the sandbox: base images cannot be pulled there |
| Real systemd and OpenRC integration | Passed on GitHub (run 47603590613, commit 8d42454), 33 of 33 |
| `release.yml`, including the new image-only path and `docker/login-action` v4 | **Not run**: no tag has been pushed |
| Automatic setup on the armv7 device | **Not run** |

On Dependabot pull request #1 one of two CI runs of the same commit failed in
the end to end step (run 47544916769), the other passed. The failing test could
not be identified from outside, and the failure did not recur in the runs above.
CI now publishes the failing test's output as an annotation.

## Update, 2026-12-05: install command, and real armv7 hardware

Host: a postmarketOS ("nura edge") device, armv7, Linux 3.10.108, 4 cores, 866 MB,
in production as an LDAP outpost. Binaries and test binaries for commit 6e8094d
were cross-compiled with Go 1.27.4 on a separate x86_64 server and sent over
Tailscale. Everything ran from one temporary directory, which was then removed.
Commands outside the test shims that could touch services were blocked; none was
attempted. Checksums of `/etc/sssd/sssd.conf` and `/etc/init.d/sssd` were the
same afterwards, and SSSD and the LDAP outpost were running.

| Check on that device | Result |
|---|---|
| Unit tests: apply, client, update, sssd module, server, api, oidc | Passed |
| Unit tests: modules | `TestRealSSSDValidate` failed: it expected `sssctl` to work, and here it has no schema. The test now accepts the reported basic check on such hosts. **Not re-run on the device**; re-run passed in the sandbox, where `sssctl` has its schema |
| End to end with real armv7 server and agent (init and service tools are **shims**): delivery, dry run and rollback, drift, offline and revocation, install script and pasted install command, mTLS refusals, long-poll drain, certificate and CA rotation, self-update with rollback | Passed |
| Real HAProxy validator, reverse proxy | Not run: HAProxy is not installed there |
| The server's install command pasted into the device's shell (installer detects `nura`, `armv7`, OpenRC; BusyBox `sha256sum`), installing under a temporary prefix | Passed |
| The device's own SSSD settings, comments removed and the password replaced by a dummy secret, managed in a sandbox directory with the **real** `sssctl` and a **shim** `rc-service`: dry run, apply (`600 root root`), broken config refused, secret absent from logs | Passed (basic check only, as reported in each result) |
| Memory in use: agent 5.5 MB, server 47 MB resident | Measured |
| Managing the live SSSD on the device | **Not run**: nothing was installed |

Also on 2026-12-05, in the sandbox: all unit and end-to-end tests passed with the
install command added, and the Enroll page showed the command in headless
Chromium.

## Update, 2026-12-04: SSSD on Alpine, and OIDC

| Check | Where | Result |
|---|---|---|
| Cause of the Alpine SSSD failure | read-only inspection of a real postmarketOS ("nura edge", armv7) host with sssd 2.11.1; Alpine's APKBUILD | `sssctl config-check` fails there too: the package build removes `/usr/share`, including the schema. SSSD itself was running |
| Fallback check, and that it applies only when the schema is missing | sandbox unit test | Passed |
| install.sh accepts `ID=nura ID_LIKE=alpine`, refuses an unknown system | sandbox e2e (shims) | Passed |
| First fallback version on real OpenRC (run 47409224408, commit 8c24c34) | GitHub | Failed: SSSD crashed after apply, and a bad config was reported applied |
| Same, with a longer health watch and an `alpine:edge` test host (run 47412595840, commit 1eeed1a) | GitHub | Failed: SSSD still crashed |
| Cause of the crash (temporary diagnostic workflow) | GitHub | The packaged init script sets `command_background=true` with `sssd -D`. Without that line SSSD starts and stays up, and a bad config fails to start. The inspected postmarketOS host's script, unmodified from its package, lacks the line |
| **All 33 integration checks**, including Alpine SSSD apply (`600 root root`) and rollback of a bad config (run 47463976183, commit 14d008c) | GitHub, **with that line removed from the Alpine test host's init script** | Passed |
| CI: build, lint, tests, containers (run 47463976103, commit 14d008c) | GitHub | Passed |
| Alpine SSSD with the init script as currently packaged | | Fails, as above; not something Config Manager changes |
| Config Manager on the real postmarketOS host | | **Not run**: nothing was installed or changed there |
| Local run of unit and end-to-end tests after the OIDC and SSSD changes | sandbox | Passed. golangci-lint on GitHub failed once (a style finding in the OIDC change); fixed; passed |
| OIDC token checks: RS256, ES256, and 15 kinds of bad token | sandbox, stand-in provider written for the test | Passed |
| OIDC sign-in flow: roles, demotion, takeover by reused username, forged state, one-time hand-off, disabling OIDC | sandbox, stand-in provider | Passed |
| Sign-in, config history and sign-out in headless Chromium, provider on another host name | sandbox, stand-in provider, temporary test not kept in the repository | Failed first: a UI function named `history` hid `window.history`; renamed; passed |
| OIDC against a real provider product (authentik or other) | | **Not run**: installing an npm provider package for this was blocked by the session's permission check |

OIDC token verification is written on the Go standard library, not a maintained
OIDC library, which is a reason to review it and to test it against your provider.


Dates: 2026-12-02 to 2026-12-04. Two places ran tests:

- **Sandbox**: Ubuntu 24.04.5 x86_64 VM, kernel 6.18, 2 CPUs, root, no running
  systemd or OpenRC. Docker 29.9.3. Go 1.24.7 at first, then Go 1.27.4 and
  modules supplied by the repository owner (module checksums verified).
  HAProxy 2.8.30, sssctl 2.9.4, qemu-arm-static, shellcheck, staticcheck.
- **GitHub Actions** (`ubuntu-24.04` runners): `ci.yml` and `integration.yml`.

Network in the sandbox: archive.ubuntu.com, github.com, pypi.org and
registry.npmjs.org reachable. Docker Hub, proxy.golang.org, golang.org,
modernc.org, gitlab.com, deb.debian.org and dl-cdn.alpinelinux.org not
reachable. Base images (alpine, debian, ubuntu, postgres) were supplied by the
owner. Two commands were blocked by the session's permission check and not
retried: fetching Go from PyPI with Alpine files from GitHub, and a command that
included installing an OpenAPI validator.

Part of one working session was lost from the conversation. Its files survived;
every sandbox result below comes from runs after that, except where noted.

## Commands

```sh
make build vet shellcheck          # includes go vet -tags e2e and the installer sync check
staticcheck -tags e2e ./...
make test                          # go test -race -cover ./...
CM_TEST_POSTGRES=postgres://... go test -race -count=1 -coverpkg=./internal/... -coverprofile=cover.out ./internal/...
go tool cover -func=cover.out
go test -tags e2e -count=1 -v ./test/e2e/
CM_E2E_QEMU=/usr/bin/qemu-arm-static go test -tags e2e -count=1 -run 'TestDeliveryAndApply|TestDryRunAndRollbacks|TestDrift|TestOfflineAndRevocation' -v ./test/e2e/
make keys && make agents servers && make release VERSION=0.0.1
file dist/config-manager-*; qemu-arm-static dist/config-manager-agent-linux-armv7 version
sh test/userland/run.sh
CM_SKIP_BUILD=1 bash test/compose/check.sh   # sandbox, image built as below
docker build -f deploy/docker/Dockerfile --build-context build=DIR -t ghcr.io/jt13890/config-manager:latest .
golangci-lint run ./...
```

## Results: build and unit tests

| Check | Where | Result |
|---|---|---|
| go build, go vet, shellcheck, staticcheck | sandbox | Passed |
| golangci-lint | sandbox, Go 1.24 | Failed first (25 findings, mostly unchecked errors); fixed; re-run passed |
| golangci-lint with Go 1.27 | sandbox | Not verifiable: the installed linter is older than the toolchain and crashed |
| golangci-lint with Go 1.27 | GitHub | Passed |
| `go test -race ./...` incl. PostgreSQL | sandbox and GitHub | Passed |
| Coverage of `internal/...` | sandbox | 67.6% combined. Per package: apply 82.3%, update 70.3%, client 65.6%, server/api 57.6%, modules test package 52.5% |
| Apply: validation, reload and health failure, crash between steps, idempotence, lock contention, drift, tolerated mode | sandbox | Passed (stand-in module) |
| Signature and hash: valid, tampered binary and manifest, wrong key, downgrade | sandbox | Passed |
| Templates, host-over-group precedence, secrets, argon2id and TOTP login, RBAC, token single-use and expiry | sandbox | Passed |
| Static cross-compile: agent amd64, armv7; server amd64, arm64, armv7 | sandbox (`file`) and GitHub | Passed |
| Release signing and manifest (`make release`) | sandbox | Passed |
| API routes in `api/openapi.yaml` match the server's (39; only the UI at `GET /` is omitted) | sandbox, script comparing YAML with route registrations | Passed |
| `api/openapi.yaml` against an OpenAPI validator | | Not run |

## Results: end to end in the sandbox

Real server and agent processes on localhost. `systemctl`, `rc-service`,
`haproxy`, `sssctl`, `sssd`, `systemd-run` and `rc-update` are **shims** unless
stated. All passed in the full run (181 s).

| Scenario | Test |
|---|---|
| Enrollment, delivery, secrets not in logs or plain in server data, idempotence, unchanged service not reprocessed (download counts not asserted), systemd and OpenRC commands | TestDeliveryAndApply |
| Dry run, validation failure, reload and health failure rollback | TestDryRunAndRollbacks |
| Drift with both policies | TestDrift |
| Server unreachable, backoff, revocation | TestOfflineAndRevocation |
| **Real** `haproxy -c` through the agent | TestRealHAProxyValidator |
| install.sh with both init kinds; wrong fingerprint and wrong release key refused (**real** curl and openssl) | TestInstallScript |
| No certificate, wrong CA, expired, revoked, spoofed identity header | TestMTLSNegative |
| SIGTERM with long-polls in flight | TestDrainLongPolls |
| Certificate and CA rotation | TestCertificateAndCARotation |
| Reverse proxy: passthrough and terminating, with **real** HAProxy | TestReverseProxy |
| Signed update confirmed; tampered refused; non-checking-in binary rolled back | TestSelfUpdate |

`sssctl config-check` on valid and invalid files was also run with the **real**
tool (module tests).

## Results: containers, architectures, userlands

| Check | Where | Result |
|---|---|---|
| Image build from source for linux/amd64, arm64, arm/v7 | GitHub | Failed first (`.dockerignore` excluded the `secrets` source package); fixed; passed |
| SQLite and PostgreSQL compose: health, uid 65532, read-only root, cap_drop ALL, no-new-privileges, CA and data survive re-create, clean stop | sandbox (binary built outside the golang build stage) and GitHub | Passed |
| Reverse proxy compose example | GitHub | Passed (not runnable in the sandbox: no proxy image) |
| Static binaries in Alpine, Debian, Ubuntu userlands | sandbox and GitHub | Passed in the sandbox; failed first on GitHub (script assumed root); fixed; passed |
| armv7 smoke test | sandbox and GitHub, QEMU | Passed |
| armv7 agent: delivery, dry run, rollback, drift, offline, revocation | sandbox and GitHub, QEMU | Passed |
| armv7 self-update, install script | | Not run |
| hadolint | | Not run: not installed |

## Results: real init systems (GitHub, `make integration`)

Real systemd (Debian, Ubuntu containers), real OpenRC (Alpine), real HAProxy,
real SSSD where available. Run 47323316187, commit 7da0397, and again in run 47325407388, commit dada7f0,
with the same results (CI run 47325407313 on that commit also passed). The
workflow shows green on dada7f0 although Alpine scenario 6 fails, because of
the known-failure handling described below. 29 of 30 pass:

| Scenario | Debian | Ubuntu | Alpine |
|---|---|---|---|
| 1 install.sh and enroll | Passed | Passed | Passed |
| 2 HAProxy deliver, validate, reload | Passed | Passed | Passed |
| 3 validation failure keeps old config | Passed | Passed | Passed |
| 4 health failure rolls back | Passed | Passed | Passed |
| 5 drift overwrite | Passed | Passed | Passed |
| 6 SSSD apply and restart | Passed (`640 root root`) | Passed (`600 root root`) | **Failed, unresolved** |
| 7a server down, config and agent stay | Passed | Passed | Passed |
| 7b check-ins resume | Passed | Passed | Passed |
| 8 signed self-update | Passed | Passed | Passed |
| 9 automatic update rollback | Passed | Passed | Passed |

**Alpine SSSD:** `sssd` is only in `edge/testing`. There, `sssctl config-check`
exits with "Failed to read sssd.conf schema: No such file or directory". The
agent rejects the config and changes nothing. The suite now reports exactly this
error as a known failure (a warning), and still fails on any other.

Earlier failures of this suite, in order:

| Failure | Cause | Fix |
|---|---|---|
| Alpine image did not build | `sssd` is not in Alpine 3.24 | made optional, later taken from edge/testing |
| HAProxy rejected delivered files; job hit the 40 minute limit | test script dropped the final newline | fixed script; UI now adds one |
| SSSD scenario failed on Debian | **product bug**: `sssd.service` adds group read on start, which the agent treated as drift (a restart loop under `overwrite`) | module tolerates 0640; unit test added; passed |
| HAProxy reload failed on Debian | slim test image lacked `/bin/kill` | added `procps`; passed |

## For you to verify on real hardware and hosts

- Real Debian, Ubuntu and Alpine machines or VMs: the tests above use privileged
  containers, which differ in boot order, cgroups and sandboxing.
- armv7 hardware with real services (see the 2026-12-05 update for what ran).
- HAProxy under real traffic, including that reloads are graceful (not measured),
  and `conf.d` loading.
- SSSD against a real LDAP or AD server; logins; cache clearing (shim only).
- SSSD on Alpine.
- A reboot during an agent update.
- `release.yml`: never run. It needs your signing secret, variable and a tag, and
  it publishes the image to ghcr.io.
- PostgreSQL over TLS, backup and restore commands in the README (not run), and
  CA rotation inside a container.
- OpenAPI document against a validator.

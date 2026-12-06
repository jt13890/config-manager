# Phase 1: environment probe, design and layout (for confirmation)

Name: **Config Manager** (repository `config-manager`, public).

## 1. Sandbox probe (2026-12-02)

| Item | Result |
|---|---|
| OS / arch | Ubuntu 24.04.5, x86_64, kernel 6.18, 2 CPUs, 7.8 GiB RAM, ~31 GB free |
| Privileges | root |
| PID 1 | `process_api`: no running systemd (`systemctl` binary exists) and no OpenRC |
| Go | 1.24.7 preinstalled. Latest pgx (5.13.0) needs 1.25+ |
| Docker | 29.9.3 with buildx and compose; daemon started by hand and runs (cgroup v1) |
| Image pulls | Docker Hub refused by the network policy; ghcr.io, quay.io, public.ecr.aws, mirror.gcr.io unreachable or refused |
| Go modules | proxy.golang.org does not resolve; golang.org, modernc.org, gitlab.com refused; github.com works |
| apt | archive.ubuntu.com works. Installed: qemu-user-static, haproxy 2.8.30, sssd-tools 2.9.4, debootstrap, shellcheck |
| Debian / Alpine mirrors | deb.debian.org and dl-cdn.alpinelinux.org unreachable |
| Package registries | pypi.org and registry.npmjs.org reachable |
| armv7 | a static GOARM=7 test program ran under qemu-arm-static |
| sssctl | `config-check` accepts `-c <file>` and `-s <snippet dir>` (from its help; not yet run on a config) |
| gh CLI | the preset token is invalid |

A request to fetch Go 1.27.4 from PyPI and Alpine root filesystems from GitHub was
blocked by the session's permission check and was not retried.

## 2. Stack

Go, CGO disabled. SQLite via `modernc.org/sqlite` (pure Go), PostgreSQL via `pgx`,
argon2id via `golang.org/x/crypto`. TOTP, CA, Ed25519 and templates (`text/template`)
use the standard library. The UI is server-rendered HTML embedded in the binary.

## 3. Architecture

```mermaid
flowchart LR
  subgraph GitHub
    SRC[repo] --> CI[Actions: test, integration]
    SRC --> REL[Release: signed agents + manifest]
    SRC --> IMG[GHCR: multi-arch server image]
  end
  subgraph Server[Server container]
    ADM[admin port: UI + API]
    AGP[agent port: mTLS]
    DB[(SQLite / PostgreSQL)]
    ADM --- DB
    AGP --- DB
  end
  REL -- import, verify --> ADM
  IMG -- docker pull --> Server
  A1[agent: systemd] -- poll over mTLS --> AGP
  A2[agent: OpenRC] -- poll over mTLS --> AGP
  Admin --> ADM
```

## 4. Decisions (defaults)

| Area | Choice |
|---|---|
| Ports | 8443 agents (mTLS), 8444 admin UI/API (HTTPS), plain-HTTP health port bound to localhost |
| Enrollment | separate server-TLS-only path on the agent port; token stored hashed; agent pins CA SHA-256 |
| Certificates | ECDSA P-256; agent certs 30 days, rotated at 2/3 life; revocation checked in the DB on every request |
| Check-in | long-poll (up to 55 s) with jitter; exponential backoff when offline |
| Secrets | AES-256-GCM with a key file on its own volume |
| Reverse proxy | TLS passthrough (mode a) with HAProxy as the main example; header mode (b) supported, off by default, trusted only from listed proxy addresses |
| Update trust | Ed25519 public key pinned at enrollment (or built into the agent). By default the server generates the private key and signs the agents in its image; with `CM_RELEASE_PUBKEY` it never holds one |
| Apply safety | journal file per apply so a crash is recovered on next start |
| Multi-file configs | validate a staged copy of the whole file set, then rename file by file |

## 5. GitHub hosting

- `ci.yml`: build, vet, lint, `go test -race`, cross-compile, sandbox-style e2e, armv7 smoke under QEMU.
- `integration.yml`: compose harness with real systemd (Debian, Ubuntu) and OpenRC (Alpine) containers.
  Hosted runners have Docker, so this can cover what this sandbox cannot.
- `release.yml`: on a `v*` tag, build agents, sign the manifest, attach to a GitHub Release,
  push the server image to `ghcr.io/<owner>/config-manager`.
- Signing key (offline-key mode only; optional): an Actions secret in a protected `release` environment with required approval.
  Offline signing stays possible with `make sign`.
- Also: Dependabot, SECURITY.md, issue templates, pinned action versions, no secrets in the repo.
- The server imports releases by upload, or optionally from the GitHub Releases URL.
  Signatures are verified either way. Agents only ever talk to the server.

## 6. Layout

```
.github/workflows/{ci,integration,release}.yml
cmd/{server,agent,release-sign}/
internal/agent/{enroll,checkin,apply,drift,update,initsys}/
internal/modules/{module.go,haproxy,sssd}/
internal/server/{api,ui,ca,auth,rbac,render,secrets,audit,store/{sqlite,postgres}}/
internal/shared/{protocol,signing}/
deploy/{docker,compose,proxy,systemd,openrc}/  scripts/install.sh
test/{e2e,shims,integration}/
api/openapi.yaml  docs/  Makefile  README.md  SECURITY.md  LICENSE (MIT)  TEST_REPORT.md
```

## 7. Changes made while building

- Storage: JSON documents in one SQL table behind the `store.Store` interface,
  shared by SQLite and PostgreSQL, in place of one table per record type.
- Release import is by upload only; fetching from a GitHub release URL is not built.
- OIDC was added after the first version: authorization code flow with PKCE,
  RS256 or ES256 ID tokens, written on the standard library. Two short-lived
  `__Host-` cookies carry a sign-in across the redirects; the API still takes
  only bearer tokens.
- The toolchain is Go 1.27.4, supplied by the repository owner.

# Config Manager

Centralized configuration management for Linux services. A server (Docker) holds
versioned configs; an agent (a static binary under systemd or OpenRC) pulls them,
validates them with the host's own tools, applies them safely and reports back.
HAProxy and SSSD are included. Read [TEST_REPORT.md](TEST_REPORT.md) before
relying on it: it says what has and has not been verified.

- Design: [docs/DESIGN.md](docs/DESIGN.md), architecture below
- API: [api/openapi.yaml](api/openapi.yaml)

```mermaid
flowchart LR
  Admin -- HTTPS 8444 --> S
  subgraph S[server container]
    UI[UI and admin API] --- DB[(SQLite or PostgreSQL)]
    AG[agent port 8443] --- DB
    CA[internal CA] --- AG
  end
  A[agent on host] -- poll, mutual TLS --> AG
  A --> M{module} --> V[validate] --> W[swap files] --> H[reload and health check]
  H -- failure --> R[restore backup]
```

## Run the server

```sh
git clone https://github.com/jt13890/config-manager && cd config-manager/deploy/compose
export CM_PUBLIC_URL=https://cm.example.com:8443     # the address hosts will use
docker compose up -d --build
docker compose exec server config-manager-server admin-password   # sign in as admin
```

There is nothing else to create. On first start the server generates:

| Generated | Where | Notes |
|---|---|---|
| internal CA and TLS certificate | `ca` volume | the certificate covers the host in `CM_PUBLIC_URL` |
| secrets encryption key | `keys` volume | |
| release signing key | `keys` volume | signs the agent built into the image, which is then published; see [Releases](#releases-remote-update-and-rollback) |
| first administrator's password | `keys` volume | removed once you change it with `PUT /api/users/admin`; set `CM_ADMIN_PASSWORD` to choose it instead |
| PostgreSQL password | `dbsecret` volume | PostgreSQL variant only |

Keep `CM_PUBLIC_URL` set for later `docker compose` commands (a `.env` file next
to `compose.yaml` does that). Until a release is published to `ghcr.io`,
`--build` builds the image locally.

| Variant | Command |
|---|---|
| SQLite | `docker compose up -d` |
| PostgreSQL | `docker compose -f compose.yaml -f compose.postgres.yaml up -d` |
| Behind HAProxy (TLS passthrough) | `docker compose -f compose.yaml -f compose.proxy.yaml up -d` |

The UI is at `https://localhost:8444` on the server, bound to 127.0.0.1 unless
`CM_ADMIN_BIND` says otherwise (add the name you use to `CM_SERVER_NAMES`). Its certificate comes from the internal CA
(`docker compose exec server config-manager-server ca-cert`); set
`CM_ADMIN_TLS_CERT` and `CM_ADMIN_TLS_KEY` to use your own. Turn on TOTP with
`POST /api/me/totp`, then `/api/me/totp/confirm` (there is no UI page for it).

### Settings

Every variable also accepts `NAME_FILE` (except `CM_ADMIN_TLS_KEY`, which is a path).

| Variable | Default |
|---|---|
| `CM_DATA_DIR` | `/data` |
| `CM_DB_DRIVER` | `sqlite` or `postgres` |
| `CM_DB_PATH` | `$CM_DATA_DIR/db/config-manager.db` |
| `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, `DB_SSLMODE` | PostgreSQL; sslmode `require` |
| `CM_CA_DIR`, `CM_SECRET_KEY_FILE`, `CM_RELEASES_DIR` | under `CM_DATA_DIR` |
| `CM_AGENT_LISTEN`, `CM_ADMIN_LISTEN`, `CM_OPS_LISTEN` | `:8443`, `:8444`, `127.0.0.1:8081` |
| `CM_SERVER_NAMES` | `localhost,127.0.0.1`; the host in `CM_PUBLIC_URL` is added |
| `CM_PUBLIC_URL` | agent URL used in install commands, `https://localhost:8443` |
| `CM_ADMIN_USER`, `CM_ADMIN_PASSWORD` | `admin`, generated; used only when no user exists |
| `CM_RELEASE_PUBKEY` | empty: the server generates a signing key. Set: only releases signed with this key are accepted |
| `CM_AGENT_DIR` | bundled agents, `/usr/local/share/config-manager/agents` |
| `CM_TRUSTED_PROXIES` | empty (proxy header refused) |
| `CM_POLL_SECONDS`, `CM_AGENT_CERT_LIFETIME` | `5`, `720h` |
| `CM_OIDC_*` | off; see below |

`/livez`, `/readyz` and `/metrics` are on the ops listener.

### Single sign-on (OIDC)

Optional. Local sign-in keeps working, also while the provider is down.

| Variable | Meaning |
|---|---|
| `CM_OIDC_ISSUER` | issuer URL, exactly as the provider states it; setting it turns OIDC on |
| `CM_OIDC_CLIENT_ID`, `CM_OIDC_CLIENT_SECRET` | the registered client (`_FILE` works) |
| `CM_OIDC_REDIRECT_URL` | `https://<admin address>:8444/api/oidc/callback` |
| `CM_OIDC_ADMIN_GROUPS`, `CM_OIDC_OPERATOR_GROUPS`, `CM_OIDC_READONLY_GROUPS` | comma-separated groups granting each role; at least one is required |
| `CM_OIDC_NAME` | label on the sign-in page |
| `CM_OIDC_SCOPES` | `openid profile email` |
| `CM_OIDC_USERNAME_CLAIM`, `CM_OIDC_GROUPS_CLAIM` | `preferred_username`, `groups` |
| `CM_OIDC_CA_FILE` | extra CA, if the provider's certificate is private |

The provider must use https, support the authorization code flow, sign ID tokens
with **RS256 or ES256**, and put the username and groups **in the ID token**
(the userinfo endpoint is not called). With authentik: create an OAuth2/OpenID
provider with a signing key selected (without one it signs with HS256, which is
refused), add the redirect URL, keep "include claims in id_token" on, and use
`https://<authentik>/application/o/<slug>/` as the issuer, with the final slash.
These authentik steps have not been tried against a real authentik.

Accounts appear as `oidc:<username>` and are tied to the provider's subject.
Roles are refreshed at each sign-in; sessions last 12 hours, so to cut someone
off at once, disable the account (`PUT /api/users/oidc:<name>`). If the provider
is rebuilt and subjects change, send `"reset_identity": true` the same way.
Second factors are the provider's job; local TOTP does not apply.

## Enroll a host

Create a token (UI "Enroll", or `POST /api/tokens`). It works once and expires.
The server shows a command to paste into a root shell on the new host (it needs
`curl` and `openssl` 3). It needs a correct `CM_PUBLIC_URL` and a release, which
a server running from the image publishes itself. The command pins the hash of the installer it downloads,
and the installer pins the server's CA and your release key. The token ends up in
that shell's history; it is useless after first use.

The command is only as trustworthy as the server that shows it. To avoid
trusting the server for the first install, copy `scripts/install.sh` from this
repository instead and run:

```sh
read -rs CM_ENROLL_TOKEN && export CM_ENROLL_TOKEN
sh install.sh --server https://cm.example.com:8443 --ca-fingerprint HEX \
  --release-key "$KEY" --version "$VERSION"
```

`$KEY` is your `CM_RELEASE_PUBKEY`, or the output of
`docker compose exec server config-manager-server release-pubkey`. The version
must be published on the server. The key is pinned on the host at enrollment. Agent state is in
`/var/lib/config-manager`; extra flags go in `CM_AGENT_OPTS`
(`/etc/default/config-manager-agent`, or `/etc/conf.d/config-manager-agent`).

## Manage configs

Assign a file to a group or a host; a host assignment wins. Templates use Go
`text/template`: `{{.Host.Hostname}}`, `{{.Vars.name}}`, `{{secret "name"}}`.
Every save is a new version with diff and rollback. Group and host settings:

| Setting | Meaning |
|---|---|
| `drift_policy` | `alert` (default) or `overwrite` |
| `dry_run` | validate on the host without applying |
| `health_tcp` | per service `host:port` list that must accept connections after apply |
| `vars` | template variables |

Saving settings replaces all of them. Unassigning a config never deletes the file
on hosts.

**Set `health_tcp` for HAProxy.** A reload can report success while the new
configuration fails to serve; the port check is what catches that.

Files in `/etc/haproxy/conf.d/` only take effect if the host's service loads that
directory (for example `EXTRAOPTS="-f /etc/haproxy/conf.d"` in
`/etc/default/haproxy` on Debian and Ubuntu). The installer does not change this.

## Releases, remote update and rollback

Agents only install releases signed with the key pinned at enrollment. Choose who
holds that key **before enrolling hosts**; changing it later means re-enrolling.

**Automatic (default).** The server generates the key and signs the agent built
into its image. To update agents, upgrade the server
(`git pull && docker compose up -d --build`), then target the new version, which
`GET /api/releases` lists. Nothing moves until you do. A source build is numbered
by build date (`0.yymmdd.hhmm`, UTC) unless `--build-arg VERSION=x.y.z` is given.
The catch: whoever controls the server can sign agent binaries.

**Offline key.** The server only verifies. One time: `make keys` on a trusted
machine, and start the server with `CM_RELEASE_PUBKEY` set to
`keys/release.pub`. For releases built by GitHub, create an environment named
`release` with required reviewers, add the contents of `keys/release.key` as its
secret `CM_RELEASE_PRIVATE_KEY`, and add `keys/release.pub` as the repository
variable `CM_RELEASE_PUBKEY`. Keep an offline copy of the key. Per release: push
a tag `vX.Y.Z`. The workflow builds and signs the agents, publishes a GitHub
release and pushes the server image. (Offline instead:
`make release VERSION=1.1.0`.) Upload the archive to your server:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/gzip' \
  --data-binary @config-manager-release-1.1.0.tar.gz https://cm.example.com:8444/api/releases
```

Without those GitHub settings, pushing a tag publishes only the server image.

Target it globally (`PUT /api/rollout`), per group or per host (`agent_version`);
host beats group beats global. `hold: true` freezes a host. An older version is
refused unless an admin sets `allow_downgrade`.

The agent verifies signature and hash, keeps the old binary as `.bak`, swaps and
restarts. If the new version does not check in within 3 minutes, or keeps
restarting, the old one is restored and the failure reported. That release is not
retried. To go back deliberately, target the older version with
`allow_downgrade`.

## Upgrade, back up and restore the server

Upgrade: back up, then `docker compose pull && docker compose up -d`.

| Volume | Holds | If lost |
|---|---|---|
| `db` | all records (SQLite) | configs, hosts, audit log gone |
| `ca` | CA key and certificates | every agent must re-enroll |
| `keys` | secrets encryption key, generated release key, initial password | stored secrets and TOTP unreadable; enrolled agents cannot be updated and must be reinstalled |
| `releases` | signed agent releases | upload them again |

```sh
docker compose stop server
for v in db ca keys releases; do
  docker run --rm -v config-manager_$v:/v:ro -v "$PWD/backup:/b" alpine tar -C /v -czf /b/$v.tar.gz .
done
docker compose start server
```

Restore into empty volumes with the server stopped:
`docker run --rm -v config-manager_ca:/v -v "$PWD/backup:/b" alpine tar -C /v -xzf /b/ca.tar.gz`
(and likewise for the others). With PostgreSQL, use `pg_dump` for the database
instead of the `db` volume. Store the `keys` backup apart from the database.

## Internal CA: persistence and rotation

The CA is created on first start in the `ca` volume and survives container
re-creation. `docker compose down -v` destroys it. Rotate in three steps,
restarting the server after each:

```sh
docker compose exec server config-manager-server ca-rotate prepare   # agents learn the new CA
docker compose restart server
# wait until every active host has checked in and renewed
docker compose exec server config-manager-server ca-rotate activate  # new CA signs
docker compose restart server
# wait for renewal again
docker compose exec server config-manager-server ca-rotate retire    # drop the old CA
docker compose restart server
```

A host offline through the whole rotation must re-enroll. New enrollments use the
new fingerprint after `activate`.

## Reverse proxy

**Mode a, TLS passthrough (preferred):**
[haproxy-passthrough.cfg](deploy/proxy/haproxy-passthrough.cfg). Nothing to
configure on the server.

**Mode b, TLS termination:**
[haproxy-terminate.cfg](deploy/proxy/haproxy-terminate.cfg). The proxy verifies
the client certificate and forwards it in `X-CM-Client-Cert`. Set
`CM_TRUSTED_PROXIES` to the proxy's address only. The server re-checks the chain,
refuses the header from any other address, and ignores TLS client certificates
from the proxy itself. Anyone who controls the proxy address can impersonate any
agent whose certificate they have seen.

## Threat model

| Threat | What limits it | What remains |
|---|---|---|
| Stolen enrollment token | single use, expiry (1 h default), stored hashed, audited; CA fingerprint pinning stops interception | whoever uses it first enrolls a host into its group and receives that group's configs **and secrets**. Use short lifetimes and watch for unknown hosts |
| Stolen agent key | revocation is checked on every request; 30-day certificates | until revoked, the thief reads that host's configs and secrets |
| Compromised server | with an offline release key it cannot ship unsigned agent binaries; agents only write paths their modules own | **it controls the managed services.** HAProxy and SSSD settings can lead to code execution or logins on hosts, so treat the server as root-equivalent. It can also read all secrets, and set `allow_downgrade` to install an older, validly signed agent. **With the default generated key it can also sign any binary and run it as root on every host** |
| Malicious update | Ed25519 key pinned at enrollment or built into the agent; signed version must match; hash and size checked; automatic rollback | whoever holds the signing key (including via a compromised GitHub account or workflow) owns the fleet. Protect the server's `keys` volume, or use an offline key and protect it |
| Spoofed proxy identity header | refused unless from `CM_TRUSTED_PROXIES`; certificate chain re-checked | a broad trusted range, or a compromised proxy, allows impersonation with observed (public) certificates |
| Compromised identity provider | local accounts are separate; the provider can only grant the mapped roles | whoever controls it, or the mapped groups, gets those roles, up to admin |
| Theft of generated passwords | the first password is readable only with access to the `keys` volume and is deleted when changed; it is never logged | the PostgreSQL password file is world-readable inside its volume, which only the database containers and the server mount |
| Database theft | secrets sealed with a key kept on another volume; passwords argon2id; tokens hashed | raw config files are stored in clear, so put passwords in secrets, not in file text |

## Limits

- **SSSD on Alpine and derivatives is checked less strictly.** Alpine's package
  (in `edge/testing`) ships without the schema `sssctl` needs. When exactly that
  is missing, the agent checks only INI syntax and that each domain has a section
  with `id_provider`, and says so in the apply result. Misspelled options and bad
  values get through; a config SSSD cannot start with is rolled back.
- Some builds of Alpine's `sssd-openrc` script set `command_background=true`
  while also running `sssd -D`; in testing OpenRC then reports SSSD as crashed,
  and every apply fails its health check. Check `/etc/init.d/sssd` for that line.
- When importing an existing `sssd.conf`, replace the bind password with a secret
  reference and check that no comment still contains it.
- No automatic import from GitHub releases: upload the archive.
- Records are JSON documents in one SQL table. Run one server instance.
- The server checks template and SSSD INI syntax only; HAProxy is validated on hosts.
- Under OpenRC the agent runs as full root; only the systemd unit drops capabilities.
- Error messages from validators are redacted line by line for password-like
  names; this is a safety net, not a guarantee.

## Develop

    make build vet test        # unit tests (set CM_TEST_POSTGRES for PostgreSQL)
    make e2e                   # real server and agent, shim init and service tools
    make e2e-arm smoke-arm     # armv7 agent under qemu-arm-static
    make userland              # Docker: Alpine, Debian and Ubuntu userlands
    make integration           # Docker: real systemd, OpenRC, HAProxy, SSSD
    bash test/compose/check.sh # Docker: compose examples
    make agents servers image

To add a service, implement `modules.Module` in `internal/modules/<name>` and add
it to `internal/modules/registry`.

MIT licensed.

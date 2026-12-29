# Deployment

Argowei looks at your local network, so *where* it runs matters. On Docker's
default bridge network a container only sees its own virtual subnet, never
your LAN: ARP scans would find nothing. Pick the setup that fits your use.

| Use | Setup |
|---|---|
| Development and experiments | Postgres in Docker, API and CLI via `cargo run` ([1](#1-development)) |
| Always-on at home | `argowei-api` as a systemd service ([2](#2-systemd-service-recommended-for-always-on)) |
| Docker for everything | [Linux Compose quickstart](#first-run-with-docker-compose) |

For experiments, run Argowei on a Raspberry Pi or a VM with a bridged network
interface.

> The API listens on `0.0.0.0:8000` by default. Inventory, discovery and
> configuration routes require authentication. These defaults are for a
> trusted lab network, not an internet-facing deployment. Restrict ports
> 8000 and 4200 with a host firewall; use a TLS reverse proxy before entering
> credentials across an untrusted network. See the [threat model](THREAT-MODEL.md).

The API and `retention` command use `POSTGRES_USER`, `POSTGRES_PASSWORD`
and `POSTGRES_DB` as literal values. If you previously URL-encoded a value
as a workaround, enter its actual database value before upgrading. For
example, `%2F` now means three characters. Use `/` for a slash. Tests and
offline tools that take a single `DATABASE_URL` still use URL syntax.

## 1. Development

Start the database and API. The API applies pending SQL migrations on startup
and fails to start if the database or a migration is unavailable:

```bash
docker compose up -d db
cargo run -p argowei-api
```

Scanning needs raw sockets. Give the CLI binary the capability once instead of
running it with `sudo`:

```bash
cargo build -p argowei-cli
sudo setcap cap_net_raw+ep target/debug/argowei
./target/debug/argowei scan eth0
```

`setcap` applies to that file only and has to be repeated after each rebuild.

## 2. systemd service (recommended for always-on)

For a fresh installation, run these commands from the repository root.
Keep the existing account and environment file when upgrading.

```bash
cargo build --release -p argowei-api
sudo install -m 0755 target/release/argowei-api /usr/local/bin/argowei-api

sudo useradd --system --home-dir /var/lib/argowei --shell /usr/sbin/nologin argowei
sudo install -d -o argowei -g argowei /var/lib/argowei
sudo install -d -m 0750 -g argowei /etc/argowei
sudo test -e /etc/argowei/argowei.env ||
  sudo install -m 0640 -g argowei .env.example /etc/argowei/argowei.env
sudoedit /etc/argowei/argowei.env
```

Set a unique `POSTGRES_PASSWORD` before starting either service. For an
existing database, match its role, password, database name, host and port.
Editing the environment file does not change the password stored in an
existing PostgreSQL volume.

If you use the bundled database, set `POSTGRES_HOST=127.0.0.1` and start
only PostgreSQL with the same environment file as the systemd unit.
Skip this step if you already have a running PostgreSQL server.

```bash
sudo docker compose --env-file /etc/argowei/argowei.env up -d --wait db
```

Once PostgreSQL is ready, start the API. It applies pending migrations
before serving requests.

```bash
sudo install -m 0644 deploy/argowei-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now argowei-api
journalctl -u argowei-api -f      # shows the first-run setup token
```

The unit grants only `CAP_NET_RAW` (ambient, so no `setcap` is needed) and
sandboxes the process.

### Optional alert webhook

The default is off. To enable one destination on a systemd host, provision a
dedicated HTTPS receiver that accepts JSON. Treat the entire URL as a secret.
Keep it out of environment files, command arguments, configuration management
logs and the database. Use an encrypted [systemd credential](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html)
on the service host. Enter the URL at the hidden prompt.

```bash
sudo -v
systemd-ask-password 'Argowei webhook URL' | sudo systemd-creds encrypt --name=argowei-webhook - /etc/argowei/webhook.cred
sudo systemctl edit argowei-api
```

In the service override add the following [credential directive](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#LoadCredentialEncrypted=).

```ini
[Service]
LoadCredentialEncrypted=argowei-webhook:/etc/argowei/webhook.cred
```

Set `ARGOWEI_WEBHOOK_ENABLED=true` in `/etc/argowei/argowei.env` and restart
`argowei-api`. The process reads the runtime credential once at startup.
Use a single HTTPS URL of at most 4096 bytes including the optional newline,
without user information or a fragment. A missing or invalid runtime value
leaves delivery unavailable. If systemd itself cannot load the credential,
the unit may fail to start. Remove the override and disable the flag to
recover. The Compose defaults do not provision this credential.

Each committed scheduled scan that raised alerts produces one summary,
for example `{"type":"device.new","severity":"warning","count":2}`. No
identifiers, addresses or DNS history leave with it. Baseline scans and scans
without new alerts send nothing. There is no replay of historical alerts.

One worker sends directly, ignores redirects and expects a 2xx response
within five seconds. Attempts are spaced at least five seconds apart. A
timeout, connection failure, 408, 429 or 5xx allows two retries after five
and ten seconds. An ambiguous timeout can cause a duplicate. At most 16
summaries wait in memory beside the current delivery. A full queue drops the
incoming summary. Restarting discards the queue and counters. Individual
alerts remain in PostgreSQL.

While signed in, inspect `GET /api/alerts/webhook` for the mode, delivered,
failed and dropped counts, the latest success and failure times, and a
failure category or HTTP status. Failed attempts are logged without receiver
details. With delivery enabled, only Argowei log targets are allowed, even
when `RUST_LOG=trace`.

Open **Alerts → Webhook delivery** to inspect these counters. **Send test**
queues `{"type":"webhook.test"}` through the same worker. The button uses
authenticated `POST /api/alerts/webhook/test` with no arguments. A 202
means queued. The panel polls the latest test result while expanded.
Test results are shared by all sessions, separate from alert counters.
Each server accepts at most one test per minute and refuses tests while
summaries are waiting. A receiver must understand the generic JSON format.

## 3. Docker Compose (host network)

The Compose workflow builds and smoke-tests the API and dashboard on native
Linux amd64 and arm64 runners. It checks the built image architecture, startup
with PostgreSQL, and first-admin setup and sign-in through the frontend proxy.

### First run with Docker Compose

Use Docker with the Compose plugin on Linux. From the repository root, copy
`.env.example` to `.env` if you do not already have one. Use a unique
`POSTGRES_PASSWORD` for a new deployment and leave `ARGOWEI_DISCOVERY_INTERFACES`
empty for the first start.

```bash
test -f .env || cp .env.example .env
```

After saving `.env`, build and start the services. Run the health check once
startup finishes. It should report `"database":"ok"`.

```bash
docker compose up -d --build
curl -fsS --retry 10 --retry-connrefused --retry-max-time 30 http://localhost:4200/api/health
```

1. Run `docker compose logs backend` and copy the value after `first-run setup token:`.
2. Open <http://localhost:4200/setup> on the host. Enter the token, choose a
   username and password, and select **Create admin**. A password requires at
   least 12 characters. The dashboard signs you in after setup.
3. To enable discovery, use `ip -br -4 addr show up` to identify a LAN interface
   on the Linux host. Set `ARGOWEI_DISCOVERY_INTERFACES` in `.env` to that
   interface and run `docker compose up -d` to apply the change.
4. Open **Discovery** and check for a completed scan on that interface. A
   completed scan can report zero sightings. View observed devices in **Devices**.

To stop the stack and keep its database volume, run `docker compose down`.

### Deploy from a release

After a [release](https://github.com/argowei/argowei/releases) is published,
check out its source and set `ARGOWEI_IMAGE_TAG` in `.env` to its exact tag, including
the leading `v`. The release override selects the matching GHCR images and
removes their build definitions. It uses the same database, network settings
and volumes as the source build.

```bash
docker compose -f docker-compose.yml -f docker-compose.release.yml pull
docker compose -f docker-compose.yml -f docker-compose.release.yml up -d --no-build
```

For an experiment, use the `argowei-images.compose.yml` asset from that release.
It pins the API and dashboard to their multi-platform image digests. Save it
next to the Compose files and keep a copy with the experiment records.

```bash
docker compose -f docker-compose.yml -f argowei-images.compose.yml pull
docker compose -f docker-compose.yml -f argowei-images.compose.yml up -d --no-build
```

The PostgreSQL image uses the tag in the base Compose file. Record its resolved
digest as well if your experiment depends on the database image.

Release tags on application `main` must match the stable version in
`Cargo.toml`. The [release workflow](../.github/workflows/container-release.yml)
builds Linux amd64 and arm64 images, attaches SBOM and build provenance,
and publishes release notes after both images are built and attested.
Run the same workflow manually for a build-only verification.
The first publication may require setting package visibility in GHCR.

### Image maintenance

The API and dashboard Dockerfiles pin their base images by multi-platform
index digest. To refresh a base, inspect the tag with
`docker buildx imagetools inspect IMAGE:TAG`, verify the index includes both
Linux `amd64` and `arm64`, and update the digest in the Dockerfile. The Docker
CI workflow builds and smoke-tests both architectures. Debian packages installed
by the API build still resolve against the configured Debian package repository
at build time.

### Compose networking and permissions

Compose passes the `ARGOWEI_*` discovery and hostname settings from `.env` to
the backend. Set `ARGOWEI_DISCOVERY_INTERFACES` to an interface visible on the
Linux host; discovery otherwise stays disabled. The container runs as the
unprivileged `argowei` user with `CAP_NET_RAW` on its executable and
`no-new-privileges` enabled; the capability bounding set contains only
`NET_RAW`.
Compose builds Angular once and serves the static files from an unprivileged
Nginx container on port 4200. It proxies `/api` to the backend while preserving
the browser's `Host` header for the API's Origin check. The Compose frontend
has no source bind mount and does not run the Angular development server.
Keep `ARGOWEI_BIND_ADDRESS` reachable from the Compose bridge network; binding
the API to `127.0.0.1` prevents the frontend container from proxying to it.
If you use a DHCP lease file, mount it read-only in the backend and set
`ARGOWEI_DHCP_LEASES_FILE` to its **container** path.

The `backend` service uses `network_mode: host` so it sees the real LAN, and
runs with all capabilities dropped except `NET_RAW`. Consequences:

- The API is on port 8000 of the host itself (there is no port mapping).
- It reaches Postgres through its loopback-published port.
- `network_mode: host` works on Linux only (not Docker Desktop on macOS/Windows).
- `db` publishes to `127.0.0.1` only.

## 4. Database backup and recovery

The database contains inventory, scan and assessment history, account hashes
and audit records. Create backups with private file permissions and store a protected
copy outside the database host. Keep the matching Argowei revision and
deployment configuration with your recovery records. The logical archive
covers one database. PostgreSQL roles and server settings require their own
backup if you manage PostgreSQL separately.

### Create a backup with Docker Compose

Run from the deployment directory, using the Compose files for that deployment.
PostgreSQL takes a consistent snapshot while Argowei continues running.
Read the database name from the running backend so backups follow a recovery
cutover. If the backend is stopped, set `source_db` explicitly to its database
name in place of the lookup.

Run this example in Bash on Linux. It saves archives under
`~/.local/state/argowei/backups` or `$XDG_STATE_HOME/argowei/backups` if
configured. Keep this directory outside the source checkout and Docker
build contexts.

```bash
(
  set -eu
  source_db=$(docker compose exec -T backend printenv POSTGRES_DB)
  test -n "$source_db"
  umask 077
  backup_dir="${XDG_STATE_HOME:-$HOME/.local/state}/argowei/backups"
  mkdir -p -- "$backup_dir"
  pending=$(mktemp "$backup_dir/argowei-db.XXXXXXXX.dump.partial")
  trap 'rm -f -- "$pending"' EXIT
  docker compose exec -T db sh -ceu '
    exec pg_dump --format=custom -U "$POSTGRES_USER" -d "$1"
  ' sh "$source_db" > "$pending"
  docker compose exec -T db pg_restore --list < "$pending" >/dev/null
  backup=${pending%.partial}
  mv -nT -- "$pending" "$backup"
  test ! -e "$pending"
  printf 'Backup archive: %s\n' "$backup"
)
```

Use the printed `.dump` path for recovery. The command checks the archive
catalog before renaming the file and leaves existing backups untouched.
Discard any `.partial` file left by an interrupted run. Verify the archive
contents with a restore into a fresh database.

### Restore and verify a backup

Set `backup` to the archive path, `active_db` to the currently configured
backend database name, and `restore_db` to a fresh database name. Use a
trusted archive and the PostgreSQL major version used by the backup.
`createdb` fails if the target already exists. The restore assigns objects
to the destination role and loads the archive in one transaction.

```bash
docker compose exec -T db sh -ceu '
  test -n "$1"
  test "$2" != "$1"
  createdb --template=template0 -U "$POSTGRES_USER" -- "$2"
  exec pg_restore --single-transaction --no-owner --no-privileges -U "$POSTGRES_USER" -d "$2"
' sh "$active_db" "$restore_db" < "$backup"
```

Before switching the API, check the restored migration history and a sample
of inventory and event records using read-only SQL. Check the results against
the backup's expected state. Starting a second API could run schedules stored
in the archive.

```bash
docker compose exec -T db sh -ceu '
  exec psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$1"
' sh "$restore_db" <<'SQL'
SELECT version, success FROM _sqlx_migrations ORDER BY version;
SELECT (SELECT count(*) FROM devices) AS devices,
       (SELECT count(*) FROM events) AS events;
SQL
```

For a planned cutover, stop the API and any other writers before making the
final backup. The archive contains data as of its snapshot time. Keep the
previous database available for rollback. With Compose, set `POSTGRES_DB`
for the backend and run
`docker compose up -d --no-deps --force-recreate backend` using the same
Compose files. This applies the new connection without restarting PostgreSQL.
Check `/api/health` and authenticated inventory access after the switch.

The [Docker CI workflow](../.github/workflows/docker.yml) exercises the dump
and restore against a disposable, migrated database. It compares the fixture
devices, addresses and SQLx migration history before and after recovery, then
checks that the next backup follows the backend to its restored database.

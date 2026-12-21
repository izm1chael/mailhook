# Running MailHook with PostgreSQL

MailHook uses **SQLite by default**. PostgreSQL is opt-in and is configured
with `MAILHOOK_DB_DRIVER=postgres` (or `database.driver: postgres` in the Helm
chart). This guide covers when to choose it, how to deploy it, DSN/`sslmode`
details, secrets, backup and restore, migration and pooling.

> PostgreSQL moves only the **relational database**. The `/data` volume is
> still required for EML files, sandbox artifacts, report EMLs and audit
> anchors, and `MAILHOOK_DB_ENCRYPTION_KEY` is still required: MailHook
> encrypts sensitive columns itself before they reach the database.

## When to use PostgreSQL vs SQLite

SQLite is the right default for a single-node, self-hosted deployment:

- zero database operations, one file on the `/data` volume;
- WAL mode gives concurrent readers with a single writer;
- `VACUUM INTO` snapshots and volume snapshots are simple backups;
- the Helm chart and plain manifests are built and tested around it.

Choose PostgreSQL when you already operate one and want:

- managed HA, failover, point-in-time recovery and off-host backups;
- one database server for many services, with your existing monitoring,
  alerting, access control and audit tooling;
- a database that can grow independently of the MailHook node's disk;
- SQL access from external reporting tools without touching the live file.

PostgreSQL does **not** make MailHook horizontally scalable yet. It does not
lift the single-replica limit (see [Multi-replica](#multi-replica-caveats)).
Do not choose it expecting an active-active MailHook.

## What still lives on `/data`

| Content | SQLite | PostgreSQL |
| --- | --- | --- |
| Relational database + WAL | `/data/mailhook.db` | PostgreSQL server |
| EML archive | `/data` | `/data` (**required**) |
| Sandbox artifacts | `/data` | `/data` (**required**) |
| Report EMLs | `/data` | `/data` (**required**) |
| Audit anchor file | `/data` | `/data` (**required**) |
| Daily `VACUUM INTO` snapshots | `/data` | not written |

Keep the `/data` PVC (or directory) mounted, sized and backed up in both modes.

## Configuration reference

| Variable | Default | Meaning |
| --- | --- | --- |
| `MAILHOOK_DB_DRIVER` | `sqlite` | `sqlite` or `postgres`. |
| `MAILHOOK_DB_PATH` | `/data/mailhook.db` | SQLite file. Ignored when the driver is `postgres`. |
| `MAILHOOK_POSTGRES_DSN` | empty | Complete DSN. When set it wins over the parts below. |
| `MAILHOOK_POSTGRES_HOST` | from your deployment | Server host or socket directory. |
| `MAILHOOK_POSTGRES_PORT` | `5432` | Server port. |
| `MAILHOOK_POSTGRES_DATABASE` | `mailhook` | Database name. |
| `MAILHOOK_POSTGRES_USER` | `mailhook` | Login role. |
| `MAILHOOK_POSTGRES_PASSWORD` | empty | Password for the parts form. Prefer a secret. |
| `MAILHOOK_POSTGRES_SSLMODE` | driver default | `disable`, `require`, `verify-ca`, `verify-full`. Always set it explicitly. |
| `MAILHOOK_DB_MAX_OPEN_CONNS` | `10` (PostgreSQL) | Pool size. SQLite keeps its tuned 4-connection WAL pool. |
| `MAILHOOK_DB_MAX_IDLE_CONNS` | `5` | Idle connections kept warm. |
| `MAILHOOK_DB_CONN_MAX_LIFETIME` | `30m` | Recycle connections (helps with failover/DNS). |
| `MAILHOOK_DB_CONN_MAX_IDLE_TIME` | `5m` | Close idle connections. |
| `MAILHOOK_DB_STATEMENT_TIMEOUT` | `30s` | Per-statement timeout; `0` disables. |

Set either the DSN or the individual parts. If both forms are present the DSN
wins. Credentials belong in a secret, never in a values file or committed
`.env`.

## DSN format and `sslmode`

URL form:

```
postgres://USER:PASSWORD@HOST:5432/DATABASE?sslmode=verify-full
```

Key/value form (handy when the password contains characters that are awkward
to percent-encode):

```
host=db.example.com port=5432 user=mailhook password=... dbname=mailhook sslmode=verify-full
```

Notes:

- In the URL form, percent-encode special characters in the password and user
  (`p@ss` → `p%40ss`, `:` → `%3A`, `/` → `%2F`).
- A Unix socket is `host=/var/run/postgresql` in the key/value form.
- Never commit a DSN containing a password. Put it in the Kubernetes Secret,
  the systemd `EnvironmentFile` (mode 0600) or your secret manager.

`sslmode` choices:

| Mode | Encryption | Server certificate verified | Use when |
| --- | --- | --- | --- |
| `disable` | no | – | Loopback or a trusted private Docker network only. |
| `require` | yes | no | You need encryption but cannot distribute the CA. It does **not** stop a MITM. |
| `verify-ca` | yes | CA only | The certificate has no usable hostname. |
| `verify-full` | yes | CA + hostname | **Recommended** for any remote server. |

For `verify-ca`/`verify-full` the CA must be in the system trust store or
referenced with `sslrootcert=/path/ca.pem` in the DSN. Client certificates use
`sslcert`/`sslkey`. Managed providers (RDS, Cloud SQL, Azure, Supabase, ...)
usually require their CA bundle and sometimes `sslmode=require` for the proxy
endpoint; follow the provider's instructions.

## Docker Compose

`docker-compose.postgres.yml` is an override; the default compose file is
unchanged and keeps SQLite.

```bash
cp .env.example .env
# Edit .env and set at least:
#   MAILHOOK_POSTGRES_PASSWORD=...
# Optional: MAILHOOK_POSTGRES_USER, MAILHOOK_POSTGRES_DB,
#           MAILHOOK_POSTGRES_SSLMODE, MAILHOOK_DB_MAX_OPEN_CONNS, ...

docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d
docker compose -f docker-compose.yml -f docker-compose.postgres.yml ps
```

The override:

- adds `postgres:16` (digest-pinned) on the private `backend` network with no
  host port, a healthcheck, a named volume and resource limits;
- sets `MAILHOOK_DB_DRIVER=postgres` and assembles `MAILHOOK_POSTGRES_DSN`
  (libpq keyword/value form, so the password needs no URL encoding) from
  `MAILHOOK_POSTGRES_{USER,PASSWORD,DB,SSLMODE}` in `.env`;
- makes MailHook wait for a healthy database.

Inspect the database:

```bash
docker compose exec postgres psql -U mailhook -d mailhook -c '\dt'
```

Going back to SQLite: stop the stack and start with only
`docker-compose.yml`. The SQLite file in the `mailhook-data` volume is
untouched, but it will **not** contain anything written to PostgreSQL in the
meantime. Migrate or restore instead of switching back blindly.

## Helm

The chart keeps SQLite as the default. To use PostgreSQL, keep
`persistence.enabled=true` (for `/data`) and set the database values:

```yaml
# values-postgres.yaml
database:
  driver: postgres
  postgres:
    host: mailhook-postgres.database.svc.cluster.local
    port: 5432
    name: mailhook
    user: mailhook
    sslmode: verify-full
    # Defaults to the chart's existingSecret when empty.
    existingSecret: mailhook-secrets
    dsnKey: MAILHOOK_POSTGRES_DSN
    passwordKey: MAILHOOK_POSTGRES_PASSWORD
  pool:
    maxOpenConns: 10
    maxIdleConns: 5
    connMaxLifetime: 30m
    connMaxIdleTime: 5m
    statementTimeout: 30s
```

Put the credential in the Secret (DSN preferred; the password key works with
the parts above):

```bash
kubectl create secret generic mailhook-secrets -n mailhook \
  --from-literal=MAILHOOK_ADMIN_PASSWORD_BCRYPT='$2a$12$...' \
  --from-literal=MAILHOOK_CSRF_SECRET="$(openssl rand -hex 32)" \
  --from-literal=MAILHOOK_DB_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
  --from-literal=MAILHOOK_POSTGRES_DSN='postgres://mailhook:...@host:5432/mailhook?sslmode=verify-full'

helm upgrade --install mailhook deploy/helm/mailhook -n mailhook -f values-postgres.yaml
```

The chart never renders the database password. With `driver: postgres` it
renders `MAILHOOK_DB_DRIVER`, the non-secret `MAILHOOK_POSTGRES_*` parts, the
pool settings and Secret references; it also omits `MAILHOOK_DB_PATH` from the
ConfigMap. `replicaCount` must stay `1` (the chart fails to render otherwise).

The optional backup CronJob switches to `pg_dump` in PostgreSQL mode. It does
not mount `/data`, so back up the EML/audit-anchor volume separately:

```yaml
backup:
  enabled: true
  # Use a postgres client image matching or newer than the server.
  postgresImage:
    repository: postgres
    tag: "16"
```

If `networkPolicy.enabled=true`, the chart allows egress to pods labelled
`app.kubernetes.io/name=postgres` on 5432. Add `networkPolicy.postgresCIDRs`
for an external server.

## Plain Kubernetes manifests

`deploy/kubernetes` keeps SQLite by default. `postgres.example.yaml` is an
optional example (headless Service, single-instance StatefulSet,
NetworkPolicies) and is **not** listed in `kustomization.yaml`. Follow the
header of that file: uncomment the PostgreSQL keys in
`configmap.yaml`/`secret.yaml`, apply it, then restart the Deployment. For
production, prefer an external managed database and create only the Secret and
ConfigMap keys.

## Bare metal / systemd

Create the role and database (run as the `postgres` superuser). MailHook runs
schema migrations at startup, so the role must own the database or have
`CREATE` on the schema:

```sql
CREATE ROLE mailhook LOGIN PASSWORD '...';
CREATE DATABASE mailhook OWNER mailhook;
```

Then edit `/etc/mailhook/mailhook.env` (installed from
`packaging/mailhook.env`):

```bash
MAILHOOK_DB_DRIVER=postgres
MAILHOOK_POSTGRES_DSN=postgres://mailhook:...@127.0.0.1:5432/mailhook?sslmode=disable
# Keep MAILHOOK_DATA_DIR and MAILHOOK_DB_ENCRYPTION_KEY as before.
```

`sslmode=disable` is acceptable only on loopback. For a remote server use
`verify-full`. Check `pg_hba.conf` allows the connection (`scram-sha-256` for
TCP), then:

```bash
systemctl restart mailhook
journalctl -u mailhook -f
```

The service user still needs write access to `MAILHOOK_DATA_DIR` for EMLs and
artifacts.

## Required secrets

| Secret | Still required with PostgreSQL? | Purpose |
| --- | --- | --- |
| `MAILHOOK_DB_ENCRYPTION_KEY` | **Yes** | Encrypts IMAP passwords, OAuth tokens and API keys inside the database. Not replaced by database TLS. |
| `MAILHOOK_CSRF_SECRET` | Yes | CSRF token signing. |
| `MAILHOOK_ADMIN_PASSWORD_BCRYPT` | Yes | Bootstrap admin login. |
| PostgreSQL password/DSN | Yes | Database authentication. |
| PostgreSQL CA / client cert | When the server requires it | TLS verification / mTLS. |
| `MAILHOOK_AUDIT_KEY` | Optional | Separate HMAC key for the audit chain. |

Keep the encryption key in a secret manager and include it in the disaster
recovery plan. A database dump without the key cannot be decrypted. Rotating
the database password is independent from rotating the encryption key.

## Backup and restore

A complete backup consists of:

1. the PostgreSQL dump;
2. the `/data` volume (EML archive, sandbox artifacts, report EMLs, audit
   anchors);
3. `MAILHOOK_DB_ENCRYPTION_KEY` (and `MAILHOOK_AUDIT_KEY` if used);
4. the MailHook config (`config.yaml` with IMAP accounts, values/secrets).

Take 1 and 2 at the same time: the database references EMLs on disk, and the
audit chain references its anchor file.

### Dump

```bash
pg_dump --format=custom --no-owner --no-privileges \
  --file="mailhook-$(date -u +%Y%m%dT%H%M%SZ).dump" \
  "$MAILHOOK_POSTGRES_DSN"
```

Custom format is compressed and restorable selectively with `pg_restore`.
Back up roles/globals separately if the cluster is dedicated:
`pg_dumpall --globals-only`.

The Helm `pg_dump` CronJob writes to
`/backup/<backup.destination.subPath>/<timestamp>-postgres/mailhook.dump`.
In Compose:

```bash
docker compose exec -T postgres pg_dump -U mailhook -d mailhook -Fc > mailhook.dump
```

Copy `/data` with a volume snapshot (preferred, consistent) or `rsync` while
MailHook is stopped.

### Restore

Stop MailHook first: restoring under a running process gives it a stale
connection and inconsistent caches.

```bash
# 1. Restore the database (into the same or a fresh database).
pg_restore --clean --if-exists --no-owner --no-privileges \
  --dbname="$MAILHOOK_POSTGRES_DSN" mailhook-....dump

# 2. Restore the matching /data content (EMLs, audit anchors) from the
#    snapshot taken at the same time.

# 3. Restore MAILHOOK_DB_ENCRYPTION_KEY (and MAILHOOK_AUDIT_KEY) from the
#    secret manager, then start MailHook and log in.
```

`--clean --if-exists` drops the objects in the target database: double-check
the DSN before running it. Restoring into a fresh database and switching the
DSN afterwards is safer. If the dump was taken with a different role, grant
the runtime role ownership or use `--no-owner` (as above) and fix privileges
afterwards.

## Migrating from SQLite

The deployment assets do not convert an existing SQLite database: there is no
automatic SQLite → PostgreSQL import. Two supported paths:

- **Fresh start:** deploy with PostgreSQL, then re-add IMAP accounts,
  connectors and settings (keep the old `/data` and encryption key until the
  new instance is verified).
- **Copy the data:** use a one-off conversion job/tool from your MailHook
  release (if provided) with MailHook stopped. Keep the same
  `MAILHOOK_DB_ENCRYPTION_KEY`; otherwise encrypted columns are unreadable.

Upgrade rules:

- Run **one** MailHook instance (or a dedicated migration Job) against the new
  database during the upgrade. Schema migrations run at startup and must not
  race between processes.
- Stop the old instance before starting the new one. Two instances with
  different databases but the same `/data` directory will write conflicting
  EMLs and audit anchors.
- Keep the SQLite file and a `/data` snapshot until the PostgreSQL instance
  has been verified. Writes made after cutover are not in the old file, so
  rolling back means restoring the dump, not just switching the env var.
- A failed migration should be rolled back by restoring the pre-upgrade dump
  and the matching `/data` snapshot.

## Pooling guidance

- `MAILHOOK_DB_MAX_OPEN_CONNS` bounds concurrent database work. Size it to
  expected concurrent scans plus web/background work; 10–20 is reasonable for
  the default 20 concurrent scans. It must stay below the server's
  `max_connections` minus other clients (including the backup job).
- `MAILHOOK_DB_MAX_IDLE_CONNS` should be ≤ max open; 5 keeps connections warm.
- `MAILHOOK_DB_CONN_MAX_LIFETIME=30m` recycles connections, which helps after a
  failover or DNS change.
- `MAILHOOK_DB_CONN_MAX_IDLE_TIME=5m` returns idle capacity to the server.
- `MAILHOOK_DB_STATEMENT_TIMEOUT=30s` stops runaway queries. Migrations or
  maintenance on a large database may need a temporarily higher value (or
  `0`); do not leave it disabled permanently.
- With PgBouncer, session pooling is safest. Transaction pooling can break
  session-level settings and prepared statements; the pg_dump job should
  connect directly, not through a transaction pool.

## Multi-replica caveats

Even with PostgreSQL, MailHook must run as **one replica**:

- web sessions and login state are not shared between processes;
- SSE streams are served by the process that received the event;
- maintenance/digest leases are in-process, so two instances would run the
  same jobs twice;
- IMAP pollers, rate limits and caches are per process.

The Helm chart keeps the `replicaCount: 1` guard in both modes and fails to
render with more. Running PostgreSQL with HA/failover is fine - MailHook stays a
single replica and reconnects during a failover. Horizontal scaling requires
shared session storage, SSE fan-out, database-backed leases and distributed
locks; that is not implemented yet.

## Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| `password authentication failed` | Wrong password, unencoded special characters in the DSN, or `pg_hba.conf` rejects the host/auth method. |
| `SSL is not enabled on the server` with `sslmode=require` | The server has TLS disabled. Fix the server, or use `disable` only on a trusted private network. |
| `x509: certificate signed by unknown authority` | Add the CA via `sslrootcert` or the system trust store. |
| `x509: certificate is valid for ..., not ...` | `verify-full` needs the hostname in the DSN to match the certificate SAN (connect through the real DNS name, not an IP). |
| `too many connections` | Lower `MAILHOOK_DB_MAX_OPEN_CONNS` or raise the server limit. |
| `canceling statement due to statement timeout` | Raise `MAILHOOK_DB_STATEMENT_TIMEOUT` (especially during migrations) or investigate the slow query. |
| `permission denied for schema public` | The role must own the database or be granted `CREATE`/`USAGE` on the schema. |
| Pod starts but exits immediately | The Secret key is missing. Both credential references in the chart are `optional`, so check the key names (`MAILHOOK_POSTGRES_DSN` / `MAILHOOK_POSTGRES_PASSWORD`) and the selected secret. |
| Disk full on `/data` | PostgreSQL does not remove the EML/artifact writes. Check retention and volume size. |

See also [docs/KUBERNETES.md](KUBERNETES.md) for the general deployment guide.

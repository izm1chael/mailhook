# High availability: running MailHook with multiple replicas

MailHook can run more than one replica (pod/process) against one PostgreSQL
database. Every replica serves the web UI and API; background work is handed
out through fenced leases so exactly one replica runs each unit of work at a
time. This document covers the architecture, the storage requirements, the
Helm/manifest configuration, the upgrade procedure and the known limitations.

> **Default is still one replica.** SQLite is single-writer and cannot be
> shared, and without the configuration below MailHook keeps its original
> single-process behaviour. Read this whole page before scaling out.

## Architecture

### Shared state

With `MAILHOOK_DB_DRIVER=postgres`, everything that must agree between
replicas lives in the database:

| State | Table / mechanism | Why it is shared |
| --- | --- | --- |
| Web sessions | `sessions` (token SHA-256, joined with the live user) | A login on one replica works on all of them; a logout or revocation is effective everywhere. |
| Login / token throttling | `rate_limit_buckets` | A brute-force attempt spread over replicas still hits one budget. |
| OIDC / WebAuthn ceremonies | `auth_flows` (payload encrypted, consumed once) | A ceremony started on one replica can finish on another. |
| Leader election | `cluster_leases` + a session advisory lock | Exactly one replica runs singleton jobs (daily maintenance, key rotation, retro scan, ATO poll). |
| Work leases | `work_leases` (owner, fence, expiry) | Exactly one replica owns one IMAP account / connector / mailbox sync. |
| Dashboard events | `sse_events` + `NOTIFY mailhook_sse` | An event produced on any replica reaches SSE clients connected to every replica. |
| Sandbox jobs | `sandbox_jobs` (`lease_owner`, `lease_until`, `SKIP LOCKED`) | A detonation is claimed by one worker and cannot be overwritten by a stale one. |
| EML upload queue | EML upload table (`SKIP LOCKED`) | Failed S3 uploads are retried by one replica at a time. |

### Leader election

`db.AcquireLeader` takes a PostgreSQL **session advisory lock** on a dedicated
connection (outside the query pool), so a long-lived leader never starves
ordinary queries. The lock key is namespaced by `current_schema()`, so two
MailHook schemas in one database do not block each other. The `cluster_leases`
row stores the holder, expiry and a monotonically increasing **epoch** used as
a fencing token: a worker that lost the lock compares its epoch before trusting
side effects it started earlier.

Singleton work guarded this way (`app/main.go`): daily maintenance, key
rotation, the retro scanner and ATO polling. Losing the lock cancels the
leader's context.

### Work leases and fencing

`work_leases` is a named ownership token:

- **TTL 30s, heartbeat every 10s** (`db.WorkLeaseTTL` / `WorkLeaseHeartbeat`).
  A killed process keeps its row for at most the TTL; a live one renews it
  forever.
- **Fencing**: every acquisition increments `fence`. A stale owner whose
  heartbeat no longer matches the row must stop - it can never release or
  overwrite its successor's lease.
- **Database clock**: expiry is written and compared in SQL
  (`CURRENT_TIMESTAMP`), so replicas with skewed clocks agree on who owns a
  name.
- **Identity**: `host:pid:random-hex` (`db.WorkLeaseOwner`), so two processes on
  one host never share an owner string.

Lease names in use:

- `imap:<account>` - one IMAP account: listener, recovery, report-folder watcher
  and backfill. This is the lease exercised by the chaos test.
- `connector:<id>:subs` - a connector's subscription renewal.
- `connector:<id>:mailbox:<id>` - one mailbox sync.

Every replica *registers* the account and can serve HTTP actions for it; only
the lease owner opens the IMAP listener. A standby retries every 5s and takes
over after the TTL expires, so a crash costs roughly TTL + retry (about 35s)
of ingestion delay.

On clean shutdown MailHook stops its workers, then deletes every lease it owns
(`ReleaseAllWorkLeases`) so a successor does not wait for the TTL.

### SSE bridge

The dashboard's live updates are fanned out through the database:

1. A producer on any replica writes the event payload to `sse_events` and
   `NOTIFY`s only the new row id (a `NOTIFY` payload is capped at 8000 bytes;
   one scan event is often a whole scan row).
2. Every replica holds one `LISTEN mailhook_sse` connection and feeds the
   ids into its local SSE hub.
3. Delivery is at-least-once: the table is the source of truth, a NOTIFY is
   only a wake-up. A 2s catch-up poll recovers missed notifications and
   reconnects.

`/api/events` connections are still served by the replica the client is
connected to - no sticky sessions are needed because any replica can produce
the next event.

### What still runs per replica

- HTTP/API serving and the pipeline for messages this replica received.
- Feed refresh: each replica downloads into its own cache; database writes are
  idempotent upserts, so duplicate work is harmless.
- S3 upload worker: the queue is `SKIP LOCKED`, so jobs are claimed once.

## Storage requirements

`/data` (`MAILHOOK_DATA_DIR`) is still required in PostgreSQL mode, because
these writes stay on the filesystem:

| Content | Path | Multi-replica requirement |
| --- | --- | --- |
| EML archive (local backend) | `/data/emls` | ReadWriteMany, or use S3 |
| S3 upload spool (degraded mode) | `/data/s3-spool` | Shared if several replicas drain the upload queue |
| Sandbox artifacts | `/data/sandbox-artifacts` | ReadWriteMany for cross-replica workers |
| Report EMLs | `/data/reports` | ReadWriteMany (intake on one replica is read on another) |
| Audit anchor files | `/data/audit-anchor-*.json`, `/data/enterprise-audit-anchor-*.json` | Shared, or configure an HTTP anchor sink |
| Pending-restore marker / backup store | `/data` | Only meaningful on a shared volume |

Two supported shapes:

1. **ReadWriteMany `/data`** - everything shared; the default EML filesystem
   backend keeps working.
2. **S3 for EMLs** (`MAILHOOK_EML_STORE=s3`) - EMLs are shared through the
   bucket, so the Helm guard accepts S3 instead of RWX. `/data` can then be
   per-pod (e.g. `persistence.enabled=false`, an `emptyDir`), but artifacts,
   report EMLs, anchors and the upload spool become replica-local: use RWX
   anyway if you need those consistent across replicas.

The `/feeds-cache` volume is safe to lose and can stay per-replica.

`MAILHOOK_DB_ENCRYPTION_KEY` (and `MAILHOOK_AUDIT_KEY` if used) must be
**identical on every replica and stable across restarts** - it decrypts columns
stored in the shared database.

## Deployment

### Helm

The chart's guard refuses to render unless all of these hold when
`replicaCount > 1`:

- `multiReplica.enabled=true`;
- `database.driver=postgres`;
- `persistence.accessMode=ReadWriteMany` **or** `storage.s3.enabled=true`.

```yaml
# values-ha.yaml
replicaCount: 2
multiReplica:
  enabled: true

database:
  driver: postgres
  postgres:
    host: mailhook-postgres.database.svc.cluster.local
    port: 5432
    name: mailhook
    user: mailhook
    sslmode: verify-full
    existingSecret: mailhook-secrets

persistence:
  enabled: true
  accessMode: ReadWriteMany   # or leave RWO and enable S3 below
  size: 50Gi

# Optional instead of RWX for the EML archive:
storage:
  s3:
    enabled: true
    bucket: mailhook-eml
    region: eu-west-1
    # endpoint: http://minio:9000   # S3-compatible
    # forcePathStyle: true
    existingSecret: mailhook-secrets

podDisruptionBudget:
  enabled: true
  maxUnavailable: 1
```

With `multiReplica.enabled=true` the Deployment switches to `RollingUpdate`
(`maxUnavailable: 0`, `maxSurge: 1`); the PDB and preferred pod anti-affinity
stay enabled. With the flag off the chart renders exactly as before
(`Recreate`, one replica).

```bash
helm upgrade --install mailhook deploy/helm/mailhook -n mailhook -f values-ha.yaml
```

### Plain Kubernetes manifests

`deploy/kubernetes` documents the same guard in `deployment.yaml` and keeps
`replicas: 1` + `Recreate` by default. To go multi-replica: set
`MAILHOOK_DB_DRIVER=postgres` in `configmap.yaml` (plus the DSN in
`secret.yaml`), make `mailhook-data` ReadWriteMany or enable S3, raise
`replicas`, and switch the strategy to the `RollingUpdate` example in the file.

### PostgreSQL

Any recent PostgreSQL works; the project's Compose and Kubernetes examples pin
`postgres:16`. Managed HA services are recommended so the database itself
survives a node loss. MailHook runs its schema migrations at startup under a
PostgreSQL advisory lock, so replicas starting together cannot race the
migration - but see the upgrade procedure for mixed-version windows.

The role needs to own the database (or have `CREATE` on the schema), and the
connection pool must fit your server: each replica opens up to
`MAILHOOK_DB_MAX_OPEN_CONNS` connections (default 20 on PostgreSQL), plus
dedicated leader/lease connections.

## Upgrade procedure

**Transition rule: the first release that enables shared sessions and leases
must be rolled out with ONE replica and the Recreate strategy.** Only after
every pod runs that release can you enable `multiReplica` and scale out.

Why: an old pod does not participate in leases and keeps sessions in memory.
On shutdown it rewrites the whole sessions table from its snapshot (DELETE all
rows, INSERT its own), logging out every user who logged in elsewhere. A
rolling update would also briefly run old and new code side by side, with the
old pod unaware that another process owns its IMAP account.

1. Back up the PostgreSQL database, the `/data` volume and the encryption
   keys (see `docs/POSTGRES.md`).
2. Deploy the new release with `replicaCount: 1` and
   `multiReplica.enabled=false` (Recreate). This is the release that
   introduces the shared sessions/leases code. Verify `/readyz` and that
   mail is being scanned.
3. Set `multiReplica.enabled=true` and `replicaCount: 2` (or more). The
   Deployment now rolls with `maxUnavailable: 0`, `maxSurge: 1`: the new pod
   must be Ready before the old one is terminated.
4. Verify: `select name, owner, fence from work_leases;` shows one owner per
   IMAP account, and both pods report the account as running in the UI/API.
5. Later upgrades can keep rolling updates as long as schema changes stay
   additive (they are designed to be). Scale back to one replica with
   `Recreate` before rolling back to a pre-HA release.

## Limitations

- **SQLite is not supported** for multiple replicas. One writer per file.
- **`/data` content is not fully shared by S3 alone.** EMLs move to S3, but
  sandbox artifacts, report EMLs, the upload spool and audit anchor files are
  still written to `MAILHOOK_DATA_DIR` (see the table above). Use RWX if you
  need those consistent across replicas; an HTTP audit anchor sink
  (`MAILHOOK_AUDIT_ANCHOR_URL`) makes anchors external.
- **Identical secrets required.** A replica started with another
  `MAILHOOK_DB_ENCRYPTION_KEY` cannot read encrypted columns (and startup
  rotation fails).
- **Failover is not instant.** A crashed IMAP owner is replaced after the
  lease TTL plus retry (~35s). Messages stay on the IMAP server and are picked
  up by the successor.
- **SSE is at-least-once, not a history.** `sse_events` is a short delivery
  buffer, pruned by maintenance; a disconnected browser can miss events and
  should reload.
- **Per-replica caches and connections.** Feed cache, IMAP/HTTP connections
  and in-process caches are per replica; the database-backed state above is
  what keeps them consistent.
- **Mixed versions are a hazard.** Keep the old/new overlap to one rolling
  release and follow the transition rule above.
- **Backups stay split.** The Helm `pg_dump` CronJob backs up PostgreSQL only;
  snapshot `/data` (or the S3 bucket) separately.

## Chaos test

`scripts/ha-chaos.sh` (also `make ha-chaos`) proves the multi-replica behaviour
on real infrastructure:

- builds the binary and `cmd/mailsim` from this tree;
- starts two replicas on ports 8081/8082 with separate data dirs and configs,
  sharing one PostgreSQL database and one GreenMail IMAP account
  (`user1@mailhook.test`, IMAPS 3993, quarantine folder `Quarantine`);
- waits for `/readyz` on both and checks through each replica's API that the
  account is running;
- asserts exactly one `imap:<account>` row in `work_leases`;
- delivers a message and asserts one scan row for its message id;
- `SIGKILL`s the lease owner and waits for the survivor to take over (new
  owner, higher fence);
- delivers a second message and asserts it is scanned exactly once;
- sends `SIGTERM` to the survivor and asserts it exits cleanly and leaves no
  work leases behind.

Every assertion prints `PASS`/`FAIL`; the script exits non-zero on failure and
cleans up its processes and working directory (`HA_CHAOS_KEEP=1` keeps the
logs). It needs Docker, the Go toolchain, curl, jq, the PostgreSQL container
(`mailhook-pg`) and GreenMail (started automatically when missing).

```bash
make ha-chaos
# Overrides, e.g. a different database or ports:
HA_CHAOS_DSN='postgres://mailhook:mailhook@127.0.0.1:55432/mailhook?sslmode=disable' \
HA_CHAOS_PORT_1=18081 HA_CHAOS_PORT_2=18082 scripts/ha-chaos.sh
```

The test uses one fixed test encryption key because the shared database keeps
rows encrypted with it across runs; it is a public test key, never use it in a
real deployment.

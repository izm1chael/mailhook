# S3-compatible EML storage

MailHook stores raw messages (EML) in an object store. The default backend is
the local filesystem (`MAILHOOK_DATA_DIR/emls`); `MAILHOOK_EML_STORE=s3` moves
them to any S3-compatible bucket (AWS S3, MinIO, Ceph RGW, Wasabi, Backblaze B2,
...). The database keeps the same `emls/YYYY/MM/DD/<sha256>.eml` key on both
backends, so switching backends never rewrites `scans.eml_path`.

## Quick start

```dotenv
MAILHOOK_EML_STORE=s3
MAILHOOK_S3_BUCKET=mailhook-eml
MAILHOOK_S3_REGION=eu-central-1
MAILHOOK_S3_ENDPOINT=            # empty for AWS
MAILHOOK_S3_PREFIX=mailhook
MAILHOOK_S3_ACCESS_KEY_ID=...
MAILHOOK_S3_SECRET_ACCESS_KEY=...
```

For MinIO or another S3-compatible gateway also set the endpoint and path-style
addressing:

```dotenv
MAILHOOK_S3_ENDPOINT=https://minio.internal:9000
MAILHOOK_S3_FORCE_PATH_STYLE=true
MAILHOOK_S3_REGION=
```

`MAILHOOK_S3_ENDPOINT` accepts `host:port`, `https://host:port` or
`http://host:port`. Plain `http` (and self-signed TLS) requires
`MAILHOOK_S3_INSECURE=true` and is meant for development only.

## Bucket setup

### AWS S3

```sh
aws s3 mb s3://mailhook-eml --region eu-central-1
aws s3api put-bucket-versioning --bucket mailhook-eml --versioning-configuration Status=Enabled
```

### MinIO

```sh
mc mb local/mailhook-eml
mc anonymous set none local/mailhook-eml
```

## Bucket policy requirements

The bucket must stay **private**: MailHook serves downloads through its own
authenticated API (or a short-lived presigned URL), never public objects.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": ["arn:aws:s3:::mailhook-eml", "arn:aws:s3:::mailhook-eml/*"],
      "Condition": { "Bool": { "aws:SecureTransport": "false" } }
    }
  ]
}
```

Bucket **versioning** is recommended: an accidental delete or overwrite keeps a
previous version of the evidence. **Object Lock** is optional for regulated
retention, but MailHook's own retention (`MAILHOOK_RETENTION_DAYS`,
`MAILHOOK_EML_QUARANTINE_RETENTION_DAYS`) deletes objects, so a lock period must
not exceed the retention you configured.

## Credentials and IAM

Static credentials (`MAILHOOK_S3_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` /
`_SESSION_TOKEN`) are optional. When the access key is empty MailHook uses the
standard AWS credential chain: environment, shared credentials file, then the
instance/container IAM role. Prefer a role (or a Kubernetes workload identity)
in production so no secret sits in the environment.

Minimum IAM permissions for the configured bucket (replace the bucket name):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::mailhook-eml/*"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
      "Resource": "arn:aws:s3:::mailhook-eml"
    }
  ]
}
```

`kms:Encrypt`, `kms:Decrypt` and `kms:GenerateDataKey` on the key are also
required with SSE-KMS.

## Server-side encryption

| `MAILHOOK_S3_SSE` | Meaning | Extra setting |
| --- | --- | --- |
| `AES256` (default) | SSE-S3, provider-managed keys | — |
| `aws:kms` | SSE-KMS, customer-managed key | `MAILHOOK_S3_KMS_KEY_ID` |
| `none` | no object encryption (bucket/disk encryption still applies) | — |

SSE-C (customer-provided keys) is not supported.

## Tuning

| Variable | Default | Meaning |
| --- | --- | --- |
| `MAILHOOK_S3_TIMEOUT` | `30s` | per-operation timeout |
| `MAILHOOK_S3_MAX_RETRIES` | `3` | retries after the first attempt (`0` disables) |
| `MAILHOOK_S3_SPOOL_DIR` | `$MAILHOOK_DATA_DIR/s3-spool` | degraded-mode staging |
| `MAILHOOK_S3_PRESIGN_DOWNLOADS` | `false` | redirect downloads to a 5-minute presigned URL |

Writes are conditional (`If-None-Match: *`) where the server supports it, so an
existing identity-addressed object is never overwritten. Servers without
conditional write support fall back to Head-then-Put; the race is benign
because the key is derived from the message identity and the content is
immutable. Keys are identity addressed today; content addressing (hash of the
raw bytes) is planned as phase 2 and will be a migration, not a flag.

## Migrating existing EMLs

The `mailhook-storage` command reads `scans.eml_path` and copies objects. It
**never modifies the database**: keys are identical on both backends. It uses
the same environment as MailHook and takes an advisory lock so only one
migration runs at a time (Postgres; SQLite is single-process).

Build it with `go build -o mailhook-storage ./cmd/mailhook-storage`; the
examples below assume it is on `PATH`.

```sh
# Plan only (no writes, no deletes)
mailhook-storage migrate --from local --to s3 --dry-run

# Copy and verify every referenced EML
mailhook-storage migrate --from local --to s3

# Copy, verify, then delete the local copy (only after verification)
mailhook-storage migrate --from local --to s3 --delete-after

# Re-check size and SHA-256 of everything already copied
mailhook-storage verify --from local --to s3
```

The migration is keyset-batched and resumable: rerunning it skips objects that
are already verified at the destination. Each upload records its SHA-256 as
object metadata, so `verify` needs only a `Stat` for new objects and streams the
object back for older ones without metadata. A failed verification always keeps
the source copy. Once the copy is verified, switch `MAILHOOK_EML_STORE=s3` and
restart MailHook.

## Degraded mode

If an S3 write fails, MailHook does not lose the message:

1. The EML is fsync'd to `MAILHOOK_S3_SPOOL_DIR`.
2. A row is added to the `eml_upload_queue` table (`key`, `attempts`,
   `next_attempt`, `last_error`, `created_at`).
3. A bounded background worker retries with exponential backoff (15 s doubling,
   capped at 1 h, 10 attempts). An object that still fails is dead-lettered: the
   spool file moves to `s3-spool/dead/<key>` and the queue row is kept with
   `last_error` for operators.
4. Reads check S3 first, then the spool, so previews and rescans keep working
   while the EML is still spooled.

While the backend is unreachable:

| Feature | Behaviour |
| --- | --- |
| Incoming mail scanning | continues; EML is spooled |
| Download / preview / rescan / learn | `503 Service Unavailable` + `Retry-After: 30` |
| Release / delete / quarantine actions | continue (provider actions do not need the EML) |
| Retention purge, orphan reconciliation, `DirSize` | skipped and logged; a failed `List` never deletes anything |
| `/health` | `eml_storage` component `unhealthy`, HTTP 503 |
| Metrics | `mailhook_eml_store_up{backend}`, `mailhook_eml_upload_queue_depth`, `mailhook_eml_uploads_total{result}` |

## Dependency and licence

The S3 client is [`github.com/minio/minio-go/v7`](https://github.com/minio/minio-go)
(Apache-2.0). Its transitive dependencies add a few modules to `go.mod`
(`minio/crc64nvme`, `minio/md5-simd`, `klauspost/crc32`,
`klauspost/cpuid/v2`, `rs/xid`, `zeebo/xxh3`, `dustin/go-humanize`,
`gopkg.in/ini.v1`) and raise some shared indirect versions
(`fatih/color`, `mattn/go-colorable`, `mattn/go-isatty`, `sirupsen/logrus`,
`clipperhouse/displaywidth`, `google.golang.org/protobuf`); those upgrades are
Minimal Version Selection from minio-go's own requirements, not independent
changes.

## Troubleshooting

- **`/health` shows `eml_storage` unhealthy**: check the bucket name, region
  and endpoint, then credentials. `HeadBucket` needs `s3:ListBucket` (or at
  least `s3:GetBucketLocation`). A wrong region usually reports
  `AuthorizationHeaderMalformed` in the MailHook log.
- **`403 AccessDenied` on writes**: the IAM policy is missing `s3:PutObject`
  or the KMS grants for SSE-KMS.
- **`conditional put unsupported`**: the gateway does not implement
  `If-None-Match`; MailHook falls back to Head-then-Put automatically.
- **Downloads return 503 but mail still scans**: S3 is unreachable and the
  EML is in the spool. Check `s3-spool` disk space and the queue depth metric.
  Once the backend recovers the worker drains the queue; nothing is lost.
- **Migration reports a size mismatch**: the destination already contains a
  different object under the same key. Nothing is overwritten and the local
  copy is kept; inspect the object before deleting either side.
- **`verify` reports a checksum mismatch**: the destination copy is corrupt.
  Re-upload by deleting the destination object and rerunning `migrate` (the
  source is untouched).

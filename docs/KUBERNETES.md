# Running MailHook on Kubernetes

MailHook is a stateful, single-instance email security gateway: it keeps its
SQLite database, EML archive and daily database snapshots on one volume. The
Helm chart in `deploy/helm/mailhook` and the plain manifests in
`deploy/kubernetes` are built around that constraint. Read the
[single-writer warning](#single-writer-warning) before scaling anything.

## What is provided

| Path | Purpose |
| --- | --- |
| `deploy/helm/mailhook/` | Production-oriented Helm chart (Deployment, PVCs, Service, optional Ingress, metrics Service/ServiceMonitor, NetworkPolicy, backup CronJob, optional Rspamd/ClamAV sidecars). |
| `deploy/kubernetes/` | Plain manifests for `kubectl apply -k` without Helm (namespace, PVCs, Secret template, ConfigMaps, Deployment, Service, Ingress, NetworkPolicy). |
| `docs/KUBERNETES.md` | This guide. |

## Prerequisites

- Kubernetes **1.25+** (the chart uses `networking.k8s.io/v1` Ingress, CronJob `batch/v1`).
- `kubectl`; Helm **3.x** for the chart path.
- A default StorageClass that can provision **ReadWriteOnce** volumes
  (or pre-created PVs). Do not use `ReadWriteMany`/NFS for the data volume:
  SQLite's locking is not reliable on network filesystems.
- The MailHook image `ghcr.io/izm1chael/mailhook` (released tags are semver,
  e.g. `0.1.5`, plus `latest`), or your own build of `app/Dockerfile`.
- Rspamd and ClamAV somewhere reachable (see
  [Scanners](#rspamd-and-clamav)), or the optional sidecars.
- An Ingress controller and cert-manager only if you want ingress/TLS.

## Single-writer warning

MailHook stores state in **SQLite**, which allows exactly one writer process.
The chart therefore:

- runs **one replica** (`replicaCount: 1`, and it fails to render with more),
- uses a **ReadWriteOnce** PVC for `/data`,
- uses the **Recreate** deployment strategy, so the old pod terminates before
  the new one starts and the WAL is never written by two processes.

Consequences:

- **Do not** enable a HorizontalPodAutoscaler, do not `kubectl scale` the
  Deployment, and do not run a second MailHook against the same PVC.
- Rolling updates intentionally cause a short downtime; that is the correct
  trade-off for a single-writer database.
- Scale *vertically* (CPU/memory) instead. MailHook scans mail concurrently
  inside one process.
- A `ReadWriteOncePod` PVC is incompatible with the backup CronJob (it mounts
  the same claim read-only from a second pod).

## Quick start with Helm

```bash
kubectl create namespace mailhook

# Admin hash for the web UI (run from the repository root).
htpasswd -nbBC 12 '' 'YOUR_PASSWORD' | cut -d: -f2
# or: make setup-password

kubectl create secret generic mailhook-secrets -n mailhook \
  --from-literal=MAILHOOK_ADMIN_USER=admin \
  --from-literal=MAILHOOK_ADMIN_PASSWORD_BCRYPT='$2a$12$...' \
  --from-literal=MAILHOOK_CSRF_SECRET="$(openssl rand -hex 32)" \
  --from-literal=MAILHOOK_DB_ENCRYPTION_KEY="$(openssl rand -hex 32)"

helm install mailhook deploy/helm/mailhook -n mailhook
# or, for upgrades:
# helm upgrade --install mailhook deploy/helm/mailhook -n mailhook
```

Reach the UI:

```bash
kubectl port-forward -n mailhook svc/mailhook 8080:8080
# then open http://localhost:8080/ and log in as "admin"
```

For access through an Ingress instead:

```bash
helm upgrade --install mailhook deploy/helm/mailhook -n mailhook \
  --set ingress.enabled=true \
  --set ingress.className=nginx \
  --set ingress.hosts[0].host=mailhook.example.com \
  --set ingress.tls[0].secretName=mailhook-tls \
  --set ingress.tls[0].hosts[0]=mailhook.example.com
```

First login: the bootstrap administrator (`MAILHOOK_ADMIN_USER`, default
`admin`) with the password whose bcrypt hash you put in the Secret. Change the
password, enable MFA, then create named users/roles and add mailboxes or
Microsoft 365 / Google Workspace connectors.

## The credentials Secret

The chart injects the Secret with `envFrom`, so **every key must be a valid
environment variable name** and is passed to MailHook as-is.

Required:

| Key | Notes |
| --- | --- |
| `MAILHOOK_ADMIN_PASSWORD_BCRYPT` | bcrypt hash of the bootstrap admin password. |
| `MAILHOOK_CSRF_SECRET` | `openssl rand -hex 32`. |
| `MAILHOOK_DB_ENCRYPTION_KEY` | `openssl rand -hex 32`. Encrypts IMAP passwords, OAuth tokens and API keys stored in SQLite. **Lose it and the data is unrecoverable.** |

Common optional keys: `MAILHOOK_ADMIN_USER`, `MAILHOOK_DB_ENCRYPTION_KEY_ID`,
`MAILHOOK_DB_ENCRYPTION_PREVIOUS_KEYS`, `MAILHOOK_AUDIT_KEY`,
`MAILHOOK_VT_API_KEY`, `MAILHOOK_ABUSEIPDB_KEY`, `MAILHOOK_M365_TENANT_ID`,
`MAILHOOK_M365_CLIENT_ID`, `MAILHOOK_M365_CLIENT_SECRET`,
`MAILHOOK_GOOGLE_SERVICE_ACCOUNT_EMAIL`, `MAILHOOK_GOOGLE_PRIVATE_KEY`,
`MAILHOOK_NTFY_TOKEN`. See `.env.example` for the full list.

Back up the encryption key outside the cluster together with your database
backups, and keep previous keys while rotating.

Non-secret settings (scanner URLs, thresholds, retention, metrics CIDRs, ...)
go in the chart's `config` values and are rendered into a ConfigMap. Explicit
`extraEnv` values override both the ConfigMap and the Secret.

## Important values

| Value | Default | Notes |
| --- | --- | --- |
| `replicaCount` | `1` | Must stay 1 (SQLite). |
| `image.repository` / `image.tag` | `ghcr.io/izm1chael/mailhook` / chart `appVersion` | Pin a digest with `image.digest` in production. |
| `existingSecret` | `mailhook-secrets` | Secret with `MAILHOOK_*` credentials. |
| `config.*` | see `values.yaml` | Non-secret environment. |
| `persistence.size` | `20Gi` | `/data`: DB + EMLs + daily snapshots. Size for your EML retention. |
| `persistence.keep` | `true` | PVC survives `helm uninstall`. |
| `feedsCache.persistence.enabled` | `false` | `emptyDir` otherwise; feeds are re-downloaded. |
| `rules.existingConfigMap` / `existingClaim` / `files` | empty | YARA rules mounted at `/rules`. |
| `mailhookConfig.existingSecret` | empty | Secret with a `config.yaml` key for IMAP accounts. |
| `ingress.*` | disabled | Host/TLS configuration. |
| `metrics.serviceMonitor.enabled` | `false` | Requires the prometheus-operator CRD. |
| `backup.enabled` | `false` | Backup CronJob, see below. |
| `networkPolicy.enabled` | `false` | Baseline policy; tune the allowed peers. |
| `rspamd.enabled` / `clamav.enabled` | `false` | Optional sidecars. |

## YARA rules

MailHook reads `/rules` recursively. Three ways to provide rules:

```bash
# 1. Flat ConfigMap (ConfigMap keys cannot contain "/")
kubectl create configmap mailhook-rules -n mailhook \
  --from-file=rules/custom/ --dry-run=client -o yaml | kubectl apply -f -
#    then: --set rules.existingConfigMap=mailhook-rules

# 2. PVC with the full rules/ tree (preserves subdirectories)
kubectl cp rules/ mailhook/<helper-pod>:/rules

# 3. Inline files in values.yaml
#    rules:
#      files:
#        custom.yar: |
#          rule example { condition: true }
```

Rules are mounted read-only, which is also what the read-only root filesystem
expects.

## Persistence, backup and restore

### What lives where

- `/data/mailhook.db` (+ `-wal`, `-shm`): live SQLite database.
- `/data/emls/`: raw EML archive.
- `/data/mailhook-backup-YYYY-MM-DD.db`: daily consistent snapshot written by
  MailHook with SQLite's `VACUUM INTO` and verified with
  `PRAGMA integrity_check`; the last 7 are rotated.
- `/feeds-cache`: threat-feed downloads (safe to lose).
- `/rules`: YARA rules (read-only).

### Backup CronJob

Never copy `mailhook.db` and its WAL from a running pod: that is not a
consistent backup. The chart's CronJob instead archives the newest verified
`mailhook-backup-*.db` snapshot plus the EML store onto a separate PVC.

```bash
helm upgrade --install mailhook deploy/helm/mailhook -n mailhook \
  --set backup.enabled=true \
  --set backup.destination.size=50Gi
```

Because the data PVC is ReadWriteOnce, the job pod is pinned to the MailHook
pod's node with `podAffinity` (it mounts the data PVC read-only). If MailHook is
not running the job stays Pending and runs once it is back. Test it manually:

```bash
kubectl create job --from=cronjob/mailhook-backup mailhook-backup-test -n mailhook
kubectl logs -n mailhook job/mailhook-backup-test
```

For off-cluster protection, snapshot or replicate the backup PVC (or use your
storage's snapshot feature on the data PVC between writes). Archives older than
`backup.retentionDays` are pruned.

### Restore

1. Stop MailHook (never restore under a running writer):
   ```bash
   kubectl scale deployment/mailhook -n mailhook --replicas=0
   ```
2. Start a helper pod that mounts the data and backup PVCs (adjust names):
   ```yaml
   apiVersion: v1
   kind: Pod
   metadata:
     name: restore
     namespace: mailhook
   spec:
     restartPolicy: Never
     securityContext:
       runAsUser: 1000
       runAsGroup: 1000
       fsGroup: 1000
     containers:
       - name: restore
         image: alpine:3.20
         command: ["sleep", "infinity"]
         volumeMounts:
           - {name: data, mountPath: /data}
           - {name: backup, mountPath: /backup}
     volumes:
       - name: data
         persistentVolumeClaim: {claimName: mailhook}
       - name: backup
         persistentVolumeClaim: {claimName: mailhook-backup}
   ```
3. Copy a snapshot back (keep the existing database until you are satisfied):
   ```bash
   kubectl exec -n mailhook restore -- sh -ec '
     set -e
     ts=$(ls -1d /backup/mailhook/* | tail -n1)
     mv /data/mailhook.db /data/mailhook.db.old 2>/dev/null || true
     rm -f /data/mailhook.db-wal /data/mailhook.db-shm
     cp "$ts"/mailhook-backup-*.db /data/mailhook.db
     [ -d "$ts/emls" ] && cp -a "$ts/emls/." /data/emls/ || true
     echo "restored $ts"
   '
   ```
4. Delete the helper pod and scale MailHook back to 1:
   ```bash
   kubectl delete pod -n mailhook restore
   kubectl scale deployment/mailhook -n mailhook --replicas=1
   ```

Restore into an isolated host first if the encryption key may have changed:
without the matching `MAILHOOK_DB_ENCRYPTION_KEY` the database opens but
encrypted values cannot be decrypted.

## Metrics

`/metrics` is served on the same port as the UI (8080) but is **unauthenticated
and CIDR-gated** by `MAILHOOK_METRICS_ALLOWED_CIDRS` (default loopback only).
Prometheus scraping from another pod will get `403` until you widen it:

```bash
# metrics-values.yaml
cat > metrics-values.yaml <<'EOF'
config:
  MAILHOOK_METRICS_ALLOWED_CIDRS: "127.0.0.1/32,::1/128,10.0.0.0/8"
EOF
helm upgrade --install mailhook deploy/helm/mailhook -n mailhook -f metrics-values.yaml
```

(Use a values file rather than `--set` for comma-separated values: Helm treats
commas in `--set` as list separators.)

Use your cluster's pod/service CIDR, not `0.0.0.0/0`. A dedicated metrics
Service is created (`<release>-mailhook-metrics`); enable the ServiceMonitor
when prometheus-operator is installed:

```bash
--set metrics.serviceMonitor.enabled=true \
--set metrics.serviceMonitor.additionalLabels.release=prometheus
```

With `networkPolicy.enabled=true`, also allow the monitoring namespace to reach
port 8080.

## Ingress, TLS and webhooks

- Terminate TLS at the Ingress (cert-manager annotation in
  `deploy/kubernetes/ingress.yaml` and `ingress.annotations` for Helm).
- Session cookies are `Secure` by default. Only set
  `MAILHOOK_INSECURE_COOKIES=true` when serving plain HTTP from a non-localhost
  address; login silently fails otherwise.
- Set `MAILHOOK_TRUSTED_PROXIES` to the ingress controller pod CIDRs so client
  IPs come from `X-Forwarded-For` (rate limiting, audit).
- If you use Microsoft Graph or Gmail push notifications, set
  `MAILHOOK_PUBLIC_BASE_URL=https://mailhook.example.com` (no trailing slash)
  and raise the body-size limit for webhook callbacks if your Ingress
  controller has a small default.

## Rspamd and ClamAV

MailHook calls Rspamd over HTTP (`MAILHOOK_RSPAMD_URL`, default
`http://rspamd:11333`) and ClamAV over TCP (`MAILHOOK_CLAMAV_ADDR`, default
`clamav:3310`). **External, separately managed scanners are recommended for
production**: they have their own update cadence, memory profile and restart
semantics.

- External Services (same namespace or elsewhere):
  ```bash
  --set-string 'config.MAILHOOK_RSPAMD_URL=http://rspamd.mail-scanners.svc:11333'
  --set-string 'config.MAILHOOK_CLAMAV_ADDR=clamav.mail-scanners.svc:3310'
  ```
- Optional sidecars in the MailHook pod:
  ```bash
  helm upgrade --install mailhook deploy/helm/mailhook -n mailhook \
    --set rspamd.enabled=true \
    --set clamav.enabled=true
  ```
  When enabled, MailHook is pointed at `127.0.0.1`. Caveats: the upstream
  images bring their own users, so review `rspamd.securityContext` /
  `clamav.securityContext` for your image version; ClamAV needs its signature
  database volume and several minutes to become ready on first start; the
  sidecars share the pod's memory limit, so raise `resources.limits.memory`
  (ClamAV alone can use ~1.5-2.2 GiB during database reloads).

Rspamd's own configuration can be mounted with
`rspamd.existingConfigMap` (e.g. created from `rspamd-config/local.d`).

## Plain manifests (no Helm)

```bash
# 1. Edit BEFORE applying:
#    - deploy/kubernetes/secret.yaml  (replace every REPLACE_ME)
#    - deploy/kubernetes/ingress.yaml (host/TLS/class) or delete it
#    - deploy/kubernetes/pvc.yaml     (storageClassName)
#    - deploy/kubernetes/configmap.yaml (scanner addresses, metrics CIDRs)
# 2. Apply (kustomize orders Namespace before the namespaced objects):
kubectl apply -k deploy/kubernetes
# Without kustomize, apply namespace.yaml first:
# kubectl apply -f deploy/kubernetes/namespace.yaml
# kubectl apply -f deploy/kubernetes/
```

The plain manifests run one replica on a ReadWriteOnce PVC with `Recreate`,
drop all capabilities, use a read-only root filesystem with a tmpfs `/tmp`,
run as UID/GID 1000 with `fsGroup: 1000`, and set the `restricted` Pod Security
Admission labels on the namespace. They do not include scanner sidecars or the
backup CronJob; use the Helm chart if you want those.

After editing a ConfigMap or Secret in a plain-manifest install:

```bash
kubectl rollout restart deployment/mailhook -n mailhook
```

## Security notes

- Runs as non-root UID/GID 1000 with `runAsNonRoot`, `fsGroup` 1000,
  `seccompProfile: RuntimeDefault`, all capabilities dropped and
  `allowPrivilegeEscalation: false`.
- `readOnlyRootFilesystem: true` for the MailHook container, with a memory
  `emptyDir` at `/tmp`; `/data` and `/feeds-cache` are volumes and `/rules` is
  read-only.
- The ServiceAccount token is not mounted (`automountServiceAccountToken: false`).
- The UI has no TLS of its own: put it behind an Ingress/reverse proxy, or only
  port-forward to localhost.
- Treat `/metrics` and `/api/scan` as internal: keep the CIDR allowlist narrow.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Pod `CreateContainerConfigError`, message about a missing Secret | `mailhook-secrets` does not exist in the namespace or lacks a key. |
| `CrashLoopBackOff` with a bcrypt/validation error | `MAILHOOK_ADMIN_PASSWORD_BCRYPT` is not a valid bcrypt hash, or CSRF/encryption secrets are missing. |
| `Permission denied` writing `/data` | The PVC is not owned by UID 1000 and `fsGroup` could not be applied (check the CSI driver supports fsGroup; `fsGroupChangePolicy: OnRootMismatch`). |
| Second pod stays `Pending` with a volume multi-attach error | Two pods tried to use the RWO data PVC on different nodes. Scale to one; see the single-writer warning. |
| Backup job `Pending` | MailHook pod is not running (podAffinity) or the backup PVC is missing. |
| `/metrics` returns 403 | Prometheus CIDR is missing from `MAILHOOK_METRICS_ALLOWED_CIDRS`. |
| Login "works" but the session is not kept over plain HTTP | Cookie is `Secure`; use HTTPS or set `MAILHOOK_INSECURE_COOKIES=true` for non-localhost HTTP. |

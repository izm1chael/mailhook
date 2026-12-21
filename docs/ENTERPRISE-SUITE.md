# MailHook Enterprise Suite 02-04

This release combines three product stages in one isolated-customer deployment:

1. pilot-ready administration, identity, audit and operations;
2. Google Workspace API integration alongside Microsoft 365 and IMAP;
3. versioned policy management and deeper enterprise email detections.

It is not a shared SaaS control plane. The supported boundary is one MailHook deployment,
database, encryption key, EML store and connector worker set per customer organisation.
Within that deployment, multiple operators, providers and explicitly approved mailboxes are
supported.

## Runtime architecture

```text
IMAP IDLE/recovery ------------+
Microsoft Graph delta/webhook -+--> provider-neutral message --> scanners --> policy --> action
Gmail history/PubSub ----------+

                                      |              |
                                      v              v
                              durable receipts   immutable audit
                              cursor recovery    analyst feedback
```

Provider notifications reduce latency but are not treated as authoritative delivery. Graph
delta links and Gmail history IDs are persisted encrypted and periodically reconciled. A
durable ingestion queue absorbs notifications, retries transient failures, and exposes dead
letters for analyst replay.

## Operator identity and access

Named users belong to the deployment organisation and have one of four roles:

- `admin`: users, MFA, connectors, notifications, policies and message actions;
- `analyst`: investigation, message actions, policy simulation, feedback and replay;
- `auditor`: read-only access to scans and administrative audit;
- `viewer`: read-only dashboards and reports.

Passwords use bcrypt. TOTP seeds are encrypted by the versioned database keyring. The UI
shows active sessions without exposing bearer tokens or token digests, and administrators
can revoke all sessions for a user. MailHook prevents the final active administrator from
being disabled or demoted.

## Enterprise data added in migration v10

- named users and role-aware sessions;
- enterprise administrative audit records;
- immutable policy versions and scoped assignments;
- detection feedback;
- encrypted notification channels;
- scan risk, policy version, mode, decision, matches and detection signals.

Migration v9 from the previous foundation remains in place for organisations, connectors,
mailboxes, OAuth credentials, cursors, subscriptions, ingestion events, message receipts and
connector health.

## Connector administration

The Enterprise operations page can provision or replace Microsoft 365 and Google Workspace
credentials and explicit mailbox allowlists. Credentials and provider metadata are encrypted
before storage. Updating a connector restarts only that connector and reloads its encrypted
configuration. One failing mailbox degrades the connector but does not stop healthy
mailboxes from synchronising.

Automatic tenant-wide mailbox discovery is deliberately omitted. Explicit mailbox selection
keeps directory permissions smaller and makes the local scope auditable. Provider-side
application scoping remains mandatory; the MailHook allowlist is defense in depth, not the
primary authorization boundary.

## Operations

The Enterprise operations page exposes:

- connector provider, mode, health and last error;
- pending, failed and dead-letter ingestion events;
- bounded retry and manual replay;
- encrypted Slack, Teams, ntfy and signed webhook channels;
- attributable administrative audit events.

Generic webhooks can be signed with `X-MailHook-Signature: sha256=<hex-hmac>`. Outbound
notification clients use the SSRF-safe resolver and reject private/special-use destinations.

## Policy rollout

Policies are immutable versioned JSON documents. A new edit creates a new version and hash.
Assignments may be organisation-, connector- or mailbox-scoped. The most specific enabled
assignment wins, then priority and newest version resolve ties.

Use `monitor` mode first. Matches and proposed actions are recorded without replacing the
base scanner verdict. After simulation and analyst review, create an `enforce` version.
Historical scans retain the policy ID, version, mode, decision, risk score, signals and
matching rule identifiers used at scan time.

## Deployment acceptance boundary

Before production use, a customer pilot must pass the runbook in `PILOT-RUNBOOK.md` on the
actual Go 1.26.3 and container platform, using dedicated test mailboxes. The local review
sandbox cannot replace live Graph, Gmail, Pub/Sub, Rspamd, ClamAV, YARA and reverse-proxy
integration testing.

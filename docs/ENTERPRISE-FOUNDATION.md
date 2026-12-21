# MailHook Enterprise Foundation (base architecture)

> This foundation is now extended by `ENTERPRISE-SUITE.md`, which adds Google Workspace, named users, MFA/RBAC, policy management and enterprise detections.

This release introduces the provider-neutral ownership and ingestion layer required for corporate mailbox integrations while preserving the existing IMAP deployment model.

## Deployment boundary

The supported enterprise-pilot topology is **one isolated MailHook deployment per customer organisation**. A deployment may contain multiple connectors and mailboxes, but it is not yet a shared multi-tenant SaaS control plane.

This boundary provides:

- a dedicated SQLite database and EML store;
- a dedicated database-encryption key;
- no cross-customer queries or shared worker state;
- a straightforward backup, deletion, and incident-containment boundary.

The new organisation records are an ownership foundation, not a claim that the current single-admin web UI provides complete tenant isolation.

## Provider-neutral architecture

```text
IMAP adapter ----------------------+
                                    |
Microsoft 365 Graph connector -----+--> normalized message reference
                                    |          |
Google Workspace connector --------+          v
                                         scan pipeline
                                              |
                                      provider action adapter
```

The scanner and verdict code no longer needs to assume that every provider message has an IMAP UID. Provider identifiers are treated as opaque strings and are carried in `connectors.MessageRef`.

Key interfaces live in `app/connectors/types.go`:

- `Connector` — provider identity, mailbox sync, MIME retrieval, health, actions, shutdown;
- `Actions` — quarantine, release, delete, flag, and bulk operations;
- `MessageRef` — organisation, connector, mailbox, provider, folder, and opaque message identity;
- `Mailbox` — provider mailbox identity and folder mapping;
- `SyncPage` — messages plus durable next/delta cursor state.

## Data model

Migration v9 creates:

- `organizations`;
- `connectors`;
- `managed_mailboxes`;
- `oauth_credentials`;
- `sync_cursors`;
- `provider_subscriptions`;
- `ingestion_events`;
- `message_receipts`;
- `connector_health`.

Existing IMAP accounts and scan rows are associated with a default organisation during migration. When a new Microsoft 365 organisation is configured on a previously single-user installation, MailHook reuses and renames that sole default organisation rather than splitting legacy and new records between two tenants.

## Durable ingestion guarantees

Microsoft 365 ingestion is designed around Graph delta reconciliation. Webhooks only wake the reconciler sooner.

The runtime stores:

- one delta cursor per connector, mailbox, and stream;
- a durable ingestion-event queue for webhook and lifecycle notifications;
- one message receipt per provider message ID;
- connector and mailbox sync timestamps;
- subscription ID and expiry.

A provider event can be delivered multiple times without creating duplicate scans. Failed receipts remain retryable. MailHook requests immutable Outlook IDs on every relevant Graph request. As defense in depth, the action handler also stores a completed suppression receipt for the identity returned by a release before the next delta pass.

## Secret handling

OAuth client secrets and provider client-state values use the existing versioned AES-256-GCM encryption layer. They participate in normal key rotation through:

- `MAILHOOK_DB_ENCRYPTION_KEY`;
- `MAILHOOK_DB_ENCRYPTION_KEY_ID`;
- `MAILHOOK_DB_ENCRYPTION_PREVIOUS_KEYS`.

The Microsoft 365 client secret is bootstrap input. After the connector has been successfully provisioned and its health has been verified, the plaintext environment variable can be removed. The encrypted database value remains authoritative.

## Operational surfaces

The protected `GET /api/connectors` endpoint returns non-secret connector state:

- organisation;
- provider and mode;
- enabled/status state;
- mailbox count;
- last sync/success/failure;
- throttling deadline;
- Graph subscription expiry.

The Settings page displays the same data. It never returns access tokens, client secrets, client-state values, message cursors, or delta links.

## Current product boundary

- One isolated deployment per customer organisation is supported.
- SQLite remains appropriate for this isolated deployment model, not a shared hosted control plane.
- Mailbox scope is explicit; broad tenant directory discovery is intentionally disabled.
- Microsoft 365 and Google Workspace setup require customer-controlled provider applications and administrator authorization.
- Live provider, reverse-proxy, Rspamd, ClamAV and backup-recovery testing remains a deployment acceptance requirement.


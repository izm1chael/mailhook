# Microsoft 365 connector setup

MailHook's Microsoft 365 connector uses an Entra ID application with application permissions and Microsoft Graph. It performs near-real-time, post-delivery scanning: Graph notifications wake MailHook, Graph delta queries reconcile mailbox changes, and MailHook retrieves the raw MIME message before applying the existing scanner and verdict pipeline.

## 1. Create an Entra application

Create a single-tenant application registration for the customer organisation.

Record:

- Directory (tenant) ID;
- Application (client) ID;
- a client secret created for MailHook.

Use a short secret lifetime supported by the customer's rotation process. Store the bootstrap secret only in the deployment secret store, never in `config.yaml` or source control.

## 2. Grant Microsoft Graph permission

Grant the application permission:

- `Mail.ReadWrite`

Application permission requires tenant administrator consent. MailHook needs read access for MIME retrieval and write access to move, release, flag, or delete messages according to policy.

Do not grant broad directory permissions for mailbox discovery. This release intentionally requires an explicit mailbox allowlist.

## 3. Restrict mailbox scope

The Graph application permission is tenant-wide unless Exchange Online restricts it. Use **Exchange Online Application RBAC** to assign the application only to the mailboxes or administrative scope intended for MailHook.

Treat the comma-separated `MAILHOOK_M365_MAILBOXES` value as a second allowlist, not as the primary authorization boundary. Both controls should agree.

Avoid building a new deployment around legacy Application Access Policies unless maintaining an existing environment; Application RBAC is the preferred model for new deployments.

## 4. Configure MailHook

Add the following to the deployment secret/environment configuration:

```env
MAILHOOK_M365_ENABLED=true
MAILHOOK_M365_ORGANIZATION_SLUG=acme
MAILHOOK_M365_ORGANIZATION_NAME=Acme Ltd
MAILHOOK_M365_CONNECTOR_NAME=Acme Microsoft 365
MAILHOOK_M365_TENANT_ID=<tenant-guid>
MAILHOOK_M365_CLIENT_ID=<application-guid>
MAILHOOK_M365_CLIENT_SECRET=<bootstrap-secret>
MAILHOOK_M365_MAILBOXES=alice@acme.example,bob@acme.example
MAILHOOK_M365_INITIAL_LOOKBACK=15m
MAILHOOK_ENTERPRISE_SYNC_INTERVAL=1m
```

For polling-only operation, leave this blank:

```env
MAILHOOK_PUBLIC_BASE_URL=
```

For webhook acceleration, set the externally reachable HTTPS origin:

```env
MAILHOOK_PUBLIC_BASE_URL=https://mailhook.acme.example
```

MailHook registers these endpoints:

```text
POST /api/connectors/microsoft365/webhook
POST /api/connectors/microsoft365/lifecycle
```

The reverse proxy must preserve the request body and query string. Do not place dashboard authentication in front of these two paths; Graph must reach them directly. They still use subscription client-state validation, body limits, tenant/subscription checks, and durable event deduplication.

## 5. Start and verify

Start MailHook and inspect logs for:

- organisation reconciliation;
- connector OAuth validation;
- quarantine-folder creation;
- initial delta completion;
- optional subscription creation.

Sign in to the dashboard and open **Enterprise operations**. Confirm:

- provider is Microsoft 365;
- expected mailbox count;
- status is active;
- last-sync timestamp advances;
- subscription expiry appears when `MAILHOOK_PUBLIC_BASE_URL` is configured.

Send a harmless test message containing the EICAR test string only in an authorised test environment, or use a benign rule specifically created for deployment testing. Confirm that the message is scanned and that the selected verdict action is reflected in Exchange Online and the MailHook audit log.

## 6. Remove bootstrap plaintext

After successful provisioning:

1. back up the MailHook data directory and encryption key;
2. remove `MAILHOOK_M365_CLIENT_SECRET` from the deployment environment;
3. set `MAILHOOK_M365_ENABLED=false` if no further environment reconciliation is required;
4. restart MailHook;
5. verify that the existing database connector still reaches active status.

The encrypted OAuth credential remains in SQLite. Do not remove `MAILHOOK_DB_ENCRYPTION_KEY` or any previous key still needed to decrypt a backup.

## 7. Rotation and revocation

To rotate the Entra client secret, temporarily set the new secret and enable provisioning again. Start MailHook, verify connector health, then remove the plaintext bootstrap value.

To revoke the connector immediately:

- disable or delete the Entra service principal credential;
- disable the application assignment/scope in Exchange Online;
- disable the connector record or stop the MailHook deployment.

## 8. Webhook and delta behaviour

Graph webhook delivery is treated as an acceleration signal. MailHook always keeps a durable delta cursor and periodically reconciles each mailbox because notifications can be duplicated, delayed, missed, or delivered after a restart.

A subscription is renewed before expiry. Lifecycle notifications trigger renewal or immediate delta reconciliation. The connector validates that stored `nextLink` and `deltaLink` cursors remain on the configured Microsoft Graph scheme, host, and API path before following them.

## 9. Troubleshooting

### OAuth succeeds but mailbox access fails

Check:

- administrator consent for `Mail.ReadWrite` application permission;
- Exchange Online Application RBAC assignment;
- exact mailbox addresses in `MAILHOOK_M365_MAILBOXES`;
- whether the mailbox exists and is licensed.

### Status is active but no subscription expiry is shown

MailHook is in polling-only mode, or Graph could not create the subscription. Delta polling still processes mail. Confirm that `MAILHOOK_PUBLIC_BASE_URL` is a public absolute HTTPS URL and that both webhook paths are reachable.

### Repeated throttling

Increase `MAILHOOK_ENTERPRISE_SYNC_INTERVAL`, reduce mailbox count per deployment, and inspect Graph service limits. MailHook honours short `Retry-After` responses and exposes the throttling deadline in connector status.

### A released message is scanned again

The release action records the new provider message ID returned by Graph as completed before the next delta pass. If this still occurs, retain the relevant scan ID, audit event, provider IDs, and logs because it indicates a provider-action or receipt-migration defect.

# Corporate mailbox connectors

## Current status

This bundle implements the first provider-neutral enterprise foundation and a Microsoft 365 Graph pilot connector.

| Capability | Status |
|---|---|
| Existing IMAP connector behind provider-neutral message/action model | Implemented |
| Organisation, connector, mailbox, OAuth, cursor, receipt, subscription, and health records | Implemented |
| Microsoft 365 application OAuth | Implemented |
| Microsoft Graph delta reconciliation | Implemented |
| Raw MIME retrieval | Implemented |
| Quarantine-folder creation and move/release/delete actions | Implemented |
| Change and lifecycle notification endpoints | Implemented |
| Subscription creation and renewal | Implemented |
| Durable event queue and message deduplication | Implemented |
| Connector health API and Settings panel | Implemented |
| Google Workspace connector | Planned |
| Interactive admin-consent wizard | Planned |
| Named users, MFA, SSO, and RBAC | Planned |
| Shared multi-tenant SaaS control plane | Not supported by this release |

## Architecture

```text
Provider notification -----> durable event queue -----+
                                                     |
Scheduled reconciliation --> provider delta cursor ---+--> MIME fetch
                                                            |
                                                            v
                                                     scan pipeline
                                                            |
                                                            v
                                                  provider action adapter
```

Notifications are never the source of truth. Every provider needs a durable recovery cursor and idempotent message receipt.

## Microsoft 365

The implemented connector uses:

- Entra ID client credentials;
- Microsoft Graph application permission;
- explicit mailbox provisioning;
- Exchange Online Application RBAC as the recommended authorization scope;
- message delta queries for state recovery;
- change-notification and lifecycle webhook endpoints for lower latency;
- raw MIME retrieval through `/$value`;
- Graph message move/delete/update operations.

See [`MICROSOFT365-SETUP.md`](MICROSOFT365-SETUP.md).

## Google Workspace design

The next provider should use:

1. Workspace administrator consent or domain-wide delegation;
2. explicit mailbox scope;
3. Gmail `watch` registration;
4. Google Cloud Pub/Sub push delivery;
5. Gmail history cursors for recovery;
6. raw RFC 822 retrieval;
7. label-based quarantine and release;
8. watch renewal and durable event deduplication.

It should implement the same `connectors.Connector` and `connectors.Actions` contracts without adding provider-specific assumptions to the scan pipeline.

## Hosted SaaS requirements still outstanding

A shared hosted service additionally requires:

- PostgreSQL and tenant-scoped query enforcement;
- external durable queues;
- object storage;
- KMS/HSM-backed per-tenant envelope encryption;
- named users, SSO, MFA, and RBAC;
- immutable attributable audit events;
- regional data residency and customer deletion/export controls;
- tenant-aware rate limits, quotas, metrics, and billing;
- high-availability workers and subscription ownership coordination.

Until those exist, deploy one isolated MailHook instance per organisation.

## Official references

- Microsoft Graph change notifications: https://learn.microsoft.com/graph/change-notifications-overview
- Microsoft Graph webhook delivery: https://learn.microsoft.com/graph/change-notifications-delivery-webhooks
- Microsoft Graph message delta: https://learn.microsoft.com/graph/delta-query-messages
- Microsoft Graph message MIME: https://learn.microsoft.com/graph/outlook-get-mime-message
- Microsoft Graph message move: https://learn.microsoft.com/graph/api/message-move
- Microsoft Graph permissions: https://learn.microsoft.com/graph/permissions-reference
- Exchange Online Application RBAC: https://learn.microsoft.com/exchange/permissions-exo/application-rbac
- Gmail push notifications: https://developers.google.com/workspace/gmail/api/guides/push
- Google Workspace domain-wide delegation: https://developers.google.com/identity/protocols/oauth2/service-account#delegatingauthority

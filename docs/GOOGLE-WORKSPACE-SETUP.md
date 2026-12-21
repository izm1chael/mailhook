# Google Workspace connector setup

MailHook uses the Gmail API with a service account and Workspace domain-wide delegation.
Each explicitly configured mailbox is impersonated only for Gmail modify operations. Gmail
history reconciliation is the source of truth; Pub/Sub push is optional latency reduction.

## 1. Create the Google Cloud resources

In a customer-controlled Google Cloud project:

1. enable the Gmail API and Pub/Sub API;
2. create a dedicated service account for MailHook;
3. create and securely export one service-account JSON key;
4. record the service account client ID and email;
5. optionally create a Pub/Sub topic for Gmail watch notifications.

Keep the JSON key in the deployment secret store. Prefer a mounted read-only file and
`MAILHOOK_GOOGLE_SERVICE_ACCOUNT_FILE` over an inline environment private key.

## 2. Authorise domain-wide delegation

In the Google Workspace Admin console, authorise the service account client ID for:

```text
https://www.googleapis.com/auth/gmail.modify
```

Do not add broad directory scopes for mailbox discovery. MailHook requires an explicit
mailbox list and does not enumerate the directory.

## 3. Configure polling/history reconciliation

```env
MAILHOOK_GOOGLE_ENABLED=true
MAILHOOK_GOOGLE_ORGANIZATION_SLUG=acme
MAILHOOK_GOOGLE_ORGANIZATION_NAME=Acme Ltd
MAILHOOK_GOOGLE_CONNECTOR_NAME=Acme Google Workspace
MAILHOOK_GOOGLE_SERVICE_ACCOUNT_FILE=/run/secrets/google-service-account.json
MAILHOOK_GOOGLE_MAILBOXES=alice@acme.example,bob@acme.example
MAILHOOK_GOOGLE_INITIAL_LOOKBACK=15m
MAILHOOK_ENTERPRISE_SYNC_INTERVAL=1m
```

For Docker Compose, mount the file read-only into the MailHook container. After successful
provisioning, set `MAILHOOK_GOOGLE_ENABLED=false` and remove the bootstrap file mount if the
connector will be managed only from the encrypted database/UI.

## 4. Optional Pub/Sub push acceleration

Grant the Gmail API push service permission to publish to the topic. Configure an HTTPS push
subscription targeting:

```text
POST https://mailhook.acme.example/api/connectors/google/webhook?token=<verification-token>
```

Set:

```env
MAILHOOK_GOOGLE_PUBSUB_TOPIC=projects/PROJECT/topics/TOPIC
MAILHOOK_GOOGLE_PUBSUB_VERIFICATION_TOKEN=<random-32-plus-character-secret>
MAILHOOK_GOOGLE_PUSH_AUDIENCE=https://mailhook.acme.example/api/connectors/google/webhook
MAILHOOK_GOOGLE_PUSH_SERVICE_ACCOUNT=pubsub-push@PROJECT.iam.gserviceaccount.com
```

Configure the Pub/Sub push subscription to attach an OIDC token for the named push service
account and audience. MailHook validates the verification token, OIDC audience, verified
service-account email, message envelope, mailbox ownership and durable event identity before
accepting work.

The reverse proxy must preserve the query string, Authorization header and body. Do not put
dashboard authentication in front of this public endpoint.

## 5. Start and verify

Confirm in logs and Enterprise operations:

- service-account assertion succeeds for each explicit mailbox;
- the MailHook quarantine label is created;
- initial message/history reconciliation completes;
- the encrypted history cursor advances;
- an optional Gmail watch has a future expiry;
- connector health returns to `active` after a restart.

Then verify with a dedicated test mailbox:

1. benign message remains in Inbox and is scanned once;
2. a controlled malicious fixture receives the MailHook quarantine label and loses Inbox;
3. release removes quarantine and restores Inbox;
4. flag/star and trash actions affect the correct Gmail message;
5. disabling Pub/Sub still allows history polling to ingest new messages;
6. stopping MailHook temporarily and restarting catches missed messages without duplicates.

## 6. Watch and history behavior

MailHook renews active Gmail watches daily. A watch expiry is stored for operations visibility.
Push notifications only wake reconciliation; they do not contain the message body. MailHook
uses the supplied history ID and its persisted cursor to list changed message IDs, then fetches
raw MIME separately.

When Gmail reports that a history cursor is too old, MailHook clears only that mailbox cursor
and performs a bounded initial reconciliation from the configured lookback. Durable message
receipts suppress duplicates.

## 7. Rotation and revocation

To rotate a service-account key:

1. create a replacement key;
2. submit it through the Enterprise operations page or bootstrap environment;
3. confirm connector health and mailbox actions;
4. delete the old key in Google Cloud;
5. remove plaintext bootstrap material.

To revoke immediately, disable domain-wide delegation or the service account, delete its
keys, and disable the local connector.

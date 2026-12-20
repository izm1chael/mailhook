# Isolated-customer pilot runbook

## Gate 1: build and migration

Run on Linux with Go 1.26.3+, libyara headers, a C toolchain and Docker:

```bash
scripts/validate-enterprise-suite.sh --docker
```

Back up the existing data directory, database encryption key, previous keys, `.env` and
`config.yaml`. Start the replacement against a copied database first. Confirm migrations v9
and v10 complete and that existing IMAP scans, credentials and quarantine actions remain
available.

## Gate 2: identity and administrative controls

- sign in with the bootstrap administrator;
- create a second administrator before changing the bootstrap account;
- enrol and confirm TOTP for both administrators;
- create analyst, auditor and viewer test accounts;
- confirm each role can access only intended pages/actions;
- revoke a test analyst session and confirm the existing cookie stops authenticating;
- confirm the final active administrator cannot be disabled or demoted;
- export or preserve administrative audit records for the pilot evidence pack.

## Gate 3: Microsoft 365

Use one dedicated test mailbox and provider-side application scope. Validate OAuth, delta,
MIME retrieval, quarantine, release, delete, flag, webhook validation, lifecycle renewal,
polling-only recovery, restart recovery, throttling and credential rotation.

## Gate 4: Google Workspace

Use one dedicated test mailbox and domain-wide delegation limited to Gmail modify. Validate
service-account impersonation, history reconciliation, raw MIME, quarantine label, release,
trash/star, watch renewal, Pub/Sub authentication, polling-only recovery, cursor expiry
recovery, restart recovery and key rotation.

## Gate 5: policy and detections

- configure the customer protected domains and at least one controlled VIP identity;
- install the default policy in monitor mode;
- exercise lookalike, unauthorized VIP display name, Reply-To mismatch, explicit auth
  failures, QR URL, encrypted ZIP and executable-in-ZIP fixtures;
- simulate proposed policy versions against known benign and malicious scans;
- record analyst dispositions;
- move one test mailbox to enforce mode;
- verify every automated action records policy ID/version/mode/match and audit actor;
- test rollback by assigning a new monitor version rather than editing historical rows.

## Gate 6: failure and recovery

- stop MailHook long enough to miss notifications, then confirm cursor reconciliation;
- block each provider API temporarily and confirm bounded retries/health degradation;
- make one mailbox inaccessible and confirm other mailboxes continue syncing;
- replay a dead-letter event from the operations page;
- replace connector credentials and confirm only that connector restarts;
- restart the full Compose stack and confirm no duplicate scans;
- restore the SQLite backup and EML directory to an isolated host;
- verify old encrypted data after key rotation using configured previous keys.

## Exit criteria

Do not expand beyond the test scope until the full validation script passes, both provider
pilots complete without duplicates or wrong-message actions, policy false positives are
accepted by the customer, backup restoration is demonstrated, and an owner is assigned for
credential, watch/subscription and detection-policy maintenance.

# Maintenance policy

MailHook is security-sensitive software. Changes to authentication, encryption, message parsing, outbound networking, provider connectors, build inputs, and release workflows require explicit review and passing security checks.

## Supported branch

`main` is the supported development branch. Tagged releases are immutable. Security fixes are applied to `main` first and released as soon as validation is complete.

## Dependency handling

- Critical or actively exploited vulnerabilities: triage immediately and target a release within 48 hours.
- High-severity reachable vulnerabilities: triage within two business days and target a release within seven days.
- Routine patch and minor updates: review at least monthly.
- Major and pre-release dependency updates: merge individually after compatibility and integration testing.

Dependabot pull requests must never bypass required checks or human approval. Automatic merging is intentionally disabled.

## Required checks

The protected `main` ruleset requires tests on AMD64 and ARM64, a normal build, security scanning, and CodeQL. Release jobs additionally publish checksums, signatures, provenance, and SBOMs.

## Review expectations

At least one approving review is required. The repository owner may satisfy this requirement for a solo-maintained project, but should review the final diff after automated or AI-assisted changes. Review conversations must be resolved and stale approvals are dismissed after new commits.

## Reporting security issues

Use the private reporting process documented in `SECURITY.md`. Do not open public issues containing exploit details, mailbox data, credentials, tokens, or unredacted email content.

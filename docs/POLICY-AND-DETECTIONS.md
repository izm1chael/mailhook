# Policy and enterprise detection guide

## Detection catalogue

The combined suite adds these local detections to the existing Rspamd, ClamAV, YARA, URL,
reputation and optional AI scanners:

### Identity risk

- protected-domain lookalikes using normalized skeleton and edit distance;
- VIP/executive display-name use by an unauthorised sender;
- cross-domain Reply-To mismatch.

Configure:

```env
MAILHOOK_PROTECTED_DOMAINS=example.com,example.co.uk
MAILHOOK_VIP_IDENTITIES=Chief Executive <ceo@example.com>;Finance Director=@example.com
```

A domain authorization (`Name=@example.com`) permits any sender at that exact domain for the
specified display name. A mailbox authorization permits only that address.

### Email authentication analysis

Explicit `fail`, `softfail`, `temperror` and `permerror` results for SPF, DKIM and DMARC are
scored and exposed as signals. Missing results are not treated as explicit failures. Set
`MAILHOOK_TRUSTED_AUTHSERV_ID` so only the receiving mail system's Authentication-Results
header is trusted.

### Archive analysis

ZIP attachments are inspected without extraction for:

- encrypted members;
- executable/script/image-container member extensions;
- malformed central directories;
- excessive entry count;
- excessive declared expansion ratio or size;
- declared-size integer overflow.

This is static archive triage, not a password cracking or sandbox service.

### QR-linked threats

URLs decoded from image/QR analysis remain visible separately and also enter the existing URL
reputation pipeline. The default policy quarantines QR-bearing messages only when at least two
explicit authentication mechanisms fail.

## Policy document

```json
{
  "schema_version": 1,
  "default_action": "pass",
  "rules": [
    {
      "id": "identity-risk",
      "name": "Quarantine identity impersonation",
      "enabled": true,
      "conditions": {
        "signal_types": ["executive_impersonation", "lookalike_domain"],
        "minimum_risk": 55
      },
      "action": "quarantine",
      "verdict": "PHISH",
      "reason": "identity impersonation policy",
      "stop": true
    }
  ]
}
```

Supported actions are `pass`, `flag`, `quarantine` and `delete`. Supported verdicts are
`CLEAN`, `SPAM`, `PHISH`, `MALWARE` and `SUSPICIOUS`.

Conditions may target:

- providers and mailbox addresses;
- base verdicts;
- scanner names and signal types;
- sender domains;
- attachment extensions;
- minimum aggregate risk;
- number of explicit authentication failures;
- executable presence;
- QR presence.

## Safe rollout

1. Install a new policy version in `monitor` mode.
2. Use the simulator against representative historical scan IDs.
3. Review policy matches and analyst feedback for false positives.
4. Adjust protected domains, VIP authorization and rule thresholds.
5. Create a new immutable version in `enforce` mode.
6. Apply first to one mailbox or connector before organisation-wide assignment.
7. Retain the previous version for explanation and rollback; create another version rather
   than editing database rows.

## Feedback

Admins and analysts can record `true_positive`, `false_positive`, `false_negative` or
`benign` dispositions with a note. Feedback is stored separately from the immutable scan and
policy record so later tuning does not rewrite historical evidence.

# mailsim

`mailsim` generates realistic synthetic email traffic and delivers it over
SMTP, so you can exercise MailHook (or any SMTP/IMAP stack) end to end. It is
the SMTP-side sibling of [`cmd/bench`](../bench/main.go), which posts EML to the
HTTP API instead.

Everything is deterministic from `-seed`: the same seed produces byte-identical
messages. The seed actually used is printed at startup and in the summary, so a
`-seed 0` run can always be replayed.

## Quick start

```sh
# Dry run: print EMLs and a summary, connect to nothing.
go run ./cmd/mailsim -dry-run -n 3 -seed 42

# Send 100 mixed messages to GreenMail.
go run ./cmd/mailsim -smtp 127.0.0.1:3025 -to user1@localhost -n 100 -seed 42

# Machine-readable summary.
go run ./cmd/mailsim -smtp 127.0.0.1:3025 -to user1@localhost -n 20 -json

# Mutate the repository's real sample EMLs and deliver them.
go run ./cmd/mailsim -smtp 127.0.0.1:3025 -to user1@localhost -dir ../testdata/eml -n 20 -seed 7

# Single template.
go run ./cmd/mailsim -dry-run -template ../testdata/eml/bec_cfo_fraud.eml -n 1
```

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-smtp host:port` | `127.0.0.1:3025` | SMTP server to deliver to |
| `-from addr` | `simulator@mailhook.test` | Envelope sender (`MAIL FROM`) |
| `-to addr` | `user1@localhost` | Recipient, repeatable |
| `-n int` | `100` | Number of messages |
| `-seed uint` | `0` | PRNG seed; `0` picks a random seed and reports it |
| `-rate float` | `0` | Max messages/sec; `0` sends as fast as possible |
| `-category name` | `mixed` | `clean`, `phish`, `bec`, `malware-ish`, `dga`, `authfail`, `dmarc-report`, `mixed`; repeatable |
| `-dir path` | | Load every `*.eml` in a directory and mutate it |
| `-template file` | | Load one EML file and mutate it |
| `-subject-prefix s` | | Prefix added to every Subject |
| `-dry-run` | `false` | Print generated EML and a summary, send nothing |
| `-json` | `false` | Emit the summary as JSON (EMLs go to stderr in dry-run) |
| `-user` / `-pass` | | Optional SMTP auth (`smtp.PlainAuth`) |
| `-tls` | `false` | Implicit TLS (SMTPS, port 465 style); STARTTLS is used automatically when advertised |
| `-insecure` | `false` | Skip TLS certificate verification (self-signed test servers) |
| `-timeout dur` | `30s` | Per-message send timeout |

## Categories

| Category | What it looks like |
| --- | --- |
| `clean` | Newsletters (multipart/alternative) and internal mail |
| `phish` | Brand-lookalike/punycode URLs, HTML credential forms |
| `bec` | Urgent wire-transfer and payment-change requests with spoofed exec names |
| `malware-ish` | `invoice.pdf.exe`, macro-enabled `.docm` (real zip, fake `vbaProject.bin`), PDF with `/JavaScript`; all payloads are benign |
| `dga` | Random algorithmically generated domains in links and sender |
| `authfail` | `Authentication-Results` with SPF/DKIM/DMARC failures plus a spoofed `Received` |
| `dmarc-report` | Aggregate DMARC XML report as an attachment |
| `mixed` | Weighted blend of the above (default) |

`-dir`/`-template` messages are mutated without touching MIME structure:
Subject prefix, From display name, Date and Message-ID are rewritten and a
benign sentence is appended (as an extra `text/plain` part for multipart mail).

## Seeding GreenMail

```sh
docker run -d --name greenmail \
  -p 3025:3025 -p 3143:3143 \
  -e GREENMAIL_OPTS='-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=user1:pass1' \
  greenmail/standalone

go run ./cmd/mailsim -smtp 127.0.0.1:3025 -to user1@localhost -n 50 -seed 42
```

GreenMail advertises STARTTLS with a self-signed certificate, so add
`-insecure` if the handshake fails. With `-user user1 -pass pass1` the tool
authenticates via `smtp.PlainAuth`.

## Combining with MailHook

Point MailHook at GreenMail's IMAP (3143) to ingest the seeded mail, or send
straight to MailHook's SMTP listener:

```sh
# MailHook ingests from GreenMail while mailsim keeps feeding it.
go run ./cmd/mailsim -smtp 127.0.0.1:3025 -to user1@localhost -n 500 -rate 5 -seed 2026

# Or hit MailHook's own SMTP port directly.
go run ./cmd/mailsim -smtp 127.0.0.1:2525 -to victim@example.com -category phish -n 20
```

Use `-rate` to stay below a scanner's queue limit and watch verdicts appear in
MailHook's UI as messages arrive.

## Tests

```sh
go test ./cmd/mailsim/ -race -count=1
go vet ./cmd/mailsim/
```

The suite covers generator determinism, EML parseability for every category,
Message-ID uniqueness, template/directory mutation, `-dry-run` never opening a
connection, JSON summary output, and a full SMTP round trip against a minimal
in-process SMTP server (including rate-limit pacing, context cancellation and
non-zero exit on send failure).

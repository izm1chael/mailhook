# MailHook Outlook add-in

A taskpane add-in that reports the selected message's `internetMessageId` to
`POST /api/report` on your MailHook instance. It sends no message content: the
report contains the Message-ID, the signed-in user's address and display name,
and an optional note.

Plain files, no build step.

## Files

| File | Purpose |
| --- | --- |
| `manifest.xml` | Add-in manifest (`ReadWriteItem` mailbox permission, message read surface). |
| `taskpane.html` | Taskpane markup, loads Office.js. |
| `taskpane.js` | Reads the selected item, stores settings, posts the report. |

## 1. Create an API token

In MailHook, open **Settings → API tokens** and create a token (admin or
analyst). Copy the `mh_…` value: it is shown once. The token's role decides
what it can do; reporting only needs an authenticated token.

## 2. Host the taskpane files

Serve this directory over HTTPS from the same origin as your MailHook URL
(for example behind your reverse proxy at
`https://mailhook.example.com/outlook-addin/`). Same-origin avoids CORS:
MailHook does not send `Access-Control-Allow-Origin` for the add-in origin.
Then replace every `https://mailhook.example.com/...` URL in `manifest.xml`
(including the icon URLs) with your real origin.

## 3. Sideload the manifest

- **Outlook on the web / new Outlook**: Settings → **Mail** → **Custom add-ins**
  → **Add a custom add-in** → **Add from file…**, choose `manifest.xml`.
- **Outlook desktop (Windows/Mac)**: **Get Add-ins** → **My add-ins** →
  **Add a custom add-in** → **Add from file…**, choose `manifest.xml`.

Open any message and click **Report message** in the ribbon.

## 4. Configure once

In the taskpane enter:

1. **MailHook URL** — e.g. `https://mailhook.example.com`.
2. **API token** — the `mh_…` value.

Both are saved in Office roaming settings, so they follow the user to other
Outlook clients. The report is then one click per message.

## Notes

- The add-in calls `POST /api/report` with a `Bearer` token and
  `X-MailHook-Client: outlook-addin`, which records the report source as
  `addin`. API-token requests are exempt from the CSRF double-submit check.
- Reports are deduplicated per reporter and message within 24 hours; a repeat
  submission returns the existing report id with HTTP 200.
- If your deployment blocks inline scripts, keep `taskpane.js` external as
  shipped here.

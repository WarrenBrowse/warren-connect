<p align="center">
  <img src=".github/warren-logo.svg" alt="Warren" width="130"/>
</p>

# warren-connect

DiscourseConnect SSO provider for the Warren community forum
(`forum.warrenbrowse.com`). Users sign in by proving control of their Warren
wallet key (Ed25519, the frozen `X-Warren-*` canonical request format from
`warren-contract`); Discourse receives a pairwise opaque handle, a synthetic
`.invalid` email, and never a password, a real email, or a client IP.

Design record and runbook: `warren-core/docs/55-FORUM-DISCOURSE-SUPPORT.md`
(internal design record; warren-core is Warren's private backend repo).

## Endpoints

| Route | Purpose |
|---|---|
| `GET /sso` | DiscourseConnect entry (HMAC-verified): sets the `__Host-warren_login` cookie that binds the sign-in to this browser and renders the approval page |
| `POST /v1/forum/login` | Wallet-signed approval from the Warren app. Body `{"login_version":2,"sid":"<sid>"}`; the answer carries the one-time completion code (and, for a same-device approval, the handoff URL). The form without `login_version` is refused unless `WARREN_CONNECT_LEGACY_APPROVAL=allow`, and always for staff |
| `GET /v1/session/:sid/status` | Browser poll with the cookie: `pending` / `awaiting_code` / `approved` / `completed` / `cancelled`. Without it (the app's preflight): `pending` or 404 |
| `POST /v1/session/:sid/confirm` | The browser presents the code the app received (cookie required, 5 attempts) |
| `GET /v1/session/:sid/complete` | Redirect back into Discourse with the signed payload (cookie required, after the confirm) |
| `POST /v1/session/:sid/cancel` | App-initiated decline of a sign-in still waiting for its approval |
| `GET /handoff` | Page the app opens in its own browser after a same-device approval; the sid and the code ride in the URL fragment |
| `GET /attach?topic=<id>` | Attach-logs page for an existing bug topic: deep link + polling. Sets the `__Host-warren_attach` cookie that binds the session to this browser: a second visit from it gets the same session back (when the browser keeps cookies), any other browser a session of its own |
| `GET /attach?sid=<sid>` | Attach-logs page for a pre-topic session minted by `/v1/attach/new` |
| `POST /v1/forum/attach-logs` | Wallet-signed gzipped problem report from the Warren app |
| `POST /v1/forum/notifications` | Wallet-signed read of the caller's own forum notifications, for the app's activity panel |
| `POST /v1/forum/report` | Wallet-signed in-app bug report: creates (or refreshes, via `sync_sso`) the wallet's forum account, opens a topic in the bug-reports category owned by it and tagged with the platform, and delivers the optional gzipped redacted logs to the staff exactly like attach-logs; returns `{"status","topic_id","topic_url","handle","notify_slot","logs"}` (201). For the user who cannot complete the browser sign-in |
| `POST /v1/attach/new` | Mints a pre-topic attach session (TTL 30 min), returns `{"sid"}` |
| `GET /v1/attach/:sid/meta` | Composer prefill poll: `pending`, then `received` + `version`/`os` parsed from the report |
| `POST /v1/attach/:sid/bind` | Binds a received pre-topic session to a freshly created topic (author check + upload + staff PM + whisper); `409 no_log` before the app delivered |
| `GET /v1/attach/:sid/status` | Browser poll: `pending` / `received` / `done` / `cancelled` |
| `POST /v1/attach/:sid/cancel` | The app's decline of an attach session still waiting for its upload; a no-op once a report is parked or being delivered |
| `POST /v1/help/intake` | Public unauthenticated guest help form: creates a PUBLIC Discourse topic as the intake bot, returns `{"topic_url","reference","code"}` (201) |
| `POST /v1/help/reply` | Public guest follow-up: posts into the topic its `code` was issued for, returns `{"topic_url"}` (201) |
| `GET /internal/by-pubkey/{ss58}` | Support lookup (bearer `INTERNAL_TOKEN`): recompute a wallet's handle + whether it registered |
| `GET /internal/by-handle/{username}` | Support lookup (bearer): the wallet behind a handle |
| `GET /internal/forum/digest` | Unsigned broadcast activity digest (bearer): one unread count per anonymous slot, consumed and signed by warren-core |
| `GET /transparency` | Public what-we-can-and-cannot-see page |
| `GET /notice` | Public DSA art. 16 notice form (EN/FR/RO by `Accept-Language`), no account, no script, no cookie |
| `POST /notice` | The form's submission (urlencoded, 128 KiB cap): one private message to the notice inbox, then a receipt page with the reference |
| `GET /healthz` | Liveness |

Staff is an allowlist of Warren pubkeys configured in `WARREN_ADMIN_PUBKEYS`: a
listed wallet is promoted to Discourse admin/moderator via the SSO payload on
every bound login approved from the same device. The roster is deployment
configuration rather than source, so this repository carries the mechanism
without naming its operators. An entry that is
not a valid Warren address refuses startup, identified by position (the no-log
rule forbids echoing the material). An empty roster leaves the forum with no
staff wallet, logged as a warning at startup. `INTERNAL_TOKEN` (>= 32 bytes, or
empty to disable) gates the `/internal/*` support-lookup endpoints, consumed by
warren-admin.

## Configuration (environment)

| Var | Meaning |
|---|---|
| `LISTEN_ADDR` | default `0.0.0.0:8095` |
| `PUBLIC_HOST` | host embedded in deep links, default `connect.warrenbrowse.com` |
| `DISCOURSE_CONNECT_SECRET` | shared with the Discourse `discourse_connect_secret` setting (>= 32 bytes) |
| `FORUM_HANDLE_SECRET` | keyed pairwise-handle derivation secret (>= 32 bytes, NEVER rotate casually) |
| `FORUM_DATABASE_URL` | own `forum_auth` database (migrations embedded) |
| `WARREN_DATABASE_URL_RO` | Warren API database, SELECT-only role (subscription check) |
| `DISCOURSE_DATABASE_URL_RO` | Discourse's own database, SELECT-only role. Unset disables the activity digest and the notification panel (503 on their endpoints) and nothing else |
| `DISCOURSE_URL` | Discourse base for the admin API, default `http://discourse` (docker alias, bypasses the edge basic_auth) |
| `DISCOURSE_API_KEY` | Discourse admin API key; empty disables the attach-logs feature (its endpoints return 503) |
| `DISCOURSE_API_USERNAME` | acting API user, default `system` |
| `WARREN_STAFF_GROUP` | group receiving the log PMs, default `staff` |
| `WARREN_NOTICE_GROUP` | group receiving the DSA notices, default `WARREN_STAFF_GROUP`; the notice form needs `DISCOURSE_API_KEY` and answers 503 without it |
| `NOTICE_MAX_PER_IP` | DSA notices admitted per IP and per hour, default 5 (a notice refused for a missing or malformed field gives its slot back) |
| `NOTICE_MAX_GLOBAL` | DSA notices admitted in total per hour, default 30 |
| `WARREN_ADMIN_PUBKEYS` | forum staff wallets, comma-separated SS58; empty means no staff |
| `WARREN_CONNECT_LEGACY_APPROVAL` | `allow` accepts the login approval form that predates the completion code from wallets that are not staff; unset or `deny` refuses it; any other value refuses to start. Staff status for this gate also reads `DISCOURSE_DATABASE_URL_RO`, and unset or unreadable counts as staff |
| `DISCOURSE_INTAKE_CATEGORY_ID` | category id (u64) for guest intake topics; unset disables the intake endpoint (503) |
| `DISCOURSE_INTAKE_USERNAME` | low-privilege bot user authoring guest intake topics, default `warren-intake` |
| `DISCOURSE_INTAKE_API_KEY` | user API key minted for the intake bot (the attach-logs key is tied to `system` and cannot impersonate the bot); falls back to `DISCOURSE_API_KEY` when that one is a global key |
| `DISCOURSE_REPORT_API_KEY` | all-users Discourse API key with the granular `topics:write` scope, acting as the reporter so the in-app report topic is theirs; empty disables the report endpoint (503) |
| `DISCOURSE_REPORT_CATEGORY_ID` | category id (u64) the in-app reports are created in (the bug-reports category); required with the key above |
| `REPORT_MAX_PER_WALLET` | in-app reports admitted per wallet and per hour, default 3 |
| `REPORT_MAX_GLOBAL` | in-app reports admitted in total per hour, default 20 (also caps the failed decodes below, in total) |
| `REPORT_MAX_DECODE_FAILURES` | in-app report logs that failed to decode, tolerated per wallet and per hour before the wallet's log-bearing reports are refused, default 3; a failed decode creates nothing and does not count as a report |
| `HELP_REPLY_MAX_PER_IP` | guest follow-ups admitted per IP and per hour, default 10 |
| `HELP_REPLY_MAX_GLOBAL` | guest follow-ups admitted in total per hour, default 60 |

Guest help intake: non-clients (payment blocked, install failures) cannot pass
the ever-paid SSO gate, so the help forms on `https://warren.ro` and
`https://checkout.warrenbrowse.com` (the only two CORS origins) POST
`{"kind": "payment"|"install", "message", "platform"?, "website"}` (no contact field on purpose: the topic is public and there is no mail infrastructure; the returned topic_url is the follow-up channel; an unknown `contact` key from stale forms is ignored by serde)
to `/v1/help/intake`; the service opens a public topic in
`DISCOURSE_INTAKE_CATEGORY_ID` as `DISCOURSE_INTAKE_USERNAME` and returns the
topic URL the guest can follow without an account. Message 20..4000 chars,
platform <= 40; `website` is a honeypot and must be empty. `Content-Type: application/json` is required (CSRF boundary: forces a
CORS preflight for cross-origin browser calls).

Attachments (optional): `"attachments": [{"name", "type", "data"}]`, at most 2,
`data` standard base64, 4 MiB decoded each, whole body capped at 12 MiB. The
declared `type` is checked against the file's magic bytes and only
png/jpeg/webp/gif/pdf pass, so a renamed payload is refused rather than
published. The filename is rebuilt from an allowlist (no path separator, no
markdown metacharacter, extension forced from the sniffed type) because it
lands in a public post as a link label. Each file is uploaded to Discourse
before the topic is created: an upload failure aborts the whole intake with a
502 rather than opening a topic that silently lost the screenshots. Discourse
enforces its own `authorized_extensions`, `max_image_size_kb` and
`max_attachment_size_kb` on top, and the intake bot needs upload rights.
An over-cap body is 413; the rate limiter runs before the body is buffered, so
a body that declares its length costs no budget while one that hides it (no
`Content-Length`) is charged a slot. The per-IP budget buckets on
the RIGHTMOST X-Forwarded-For entry (the one our Caddy appends); budgets are
tunable via `INTAKE_MAX_PER_IP` (default 3/h) and `INTAKE_MAX_GLOBAL`
(default 30/h, a deliberate circuit breaker)
(any violation is the same 422). Rate limits: 3 intakes/hour/IP (requests
without `X-Forwarded-For` share one fail-closed bucket)
plus 30/hour globally, both in-memory only; the client IP is never logged,
persisted, or forwarded to Discourse. Design record: warren-core
`docs/58-SUPPORT-STAFF-GUIDE.md` 9.1-9.2 (internal design record).

Guest follow-up: the intake response also carries a `code`
(`WRN-XXXX-XXXX-XXXX-XXXX`), which the guest posts back to `/v1/help/reply`
with `{"code", "message", "website", "attachments"?}` to add a message to
their own topic without an account. The code is a keyed MAC over the topic id
(48-bit tag, Crockford base32, case- and separator-insensitive on input), so
the service stores no ticket table and a redeploy cannot orphan a code; it is
derived from `FORUM_HANDLE_SECRET`, which therefore also governs the codes.
It is a credential: it is returned once, never logged, and never written into
the public topic. An unknown or tampered code, and a code whose topic is gone,
are the same `404 {"error":"unknown_code"}`; a topic the intake bot does not
own is refused the same way (defence in depth behind the MAC). Follow-ups have
their own budget, `HELP_REPLY_MAX_PER_IP` (default 10/h) and
`HELP_REPLY_MAX_GLOBAL` (default 60/h), so a spam wave of new reports cannot
lock a reporter out of a conversation, and a mistyped code costs one slot
rather than a whole report budget. **Caddy must hand this route the real
client IP like `/v1/help/intake`**, or every visitor worldwide shares one
bucket.

DSA notice form (`/notice`): anyone can report forum content they consider
illegal, with the art. 16(2) elements: the content link, the explanation, a
name and an email (both optional when the notifier ticks that the notice
concerns child sexual abuse material, Directive 2011/93/EU), and the
good-faith statement. Each notice becomes one private message from the API
user to `WARREN_NOTICE_GROUP`, carrying those fields, the UTC date and a
random `DSA-XXXXXXXX` reference, nothing about the transport, plus the steps
and the two email templates the gérant sends from `legal@warrenbrowse.com`
(this service has no mail). The PM gets a Discourse deletion timer 365 days
out. The page posts without a script, so the CSRF boundary is
`Sec-Fetch-Site`: anything but `same-origin` is refused, and its CSP allows
`form-action 'self'` and nothing else. **Caddy must hand `/notice` the real
client IP like `/v1/help/intake`**, or every notifier shares one bucket.
Kit and procedure: `docs/FORUM-DSA-HOSTING-KIT.md` section 3.

The attach-logs flow (topic mode): a topic author opens `/attach?topic=<id>`,
the page deep-links `warren://attach-logs?sid=...&topic=...&host=...` into the
Warren app, the app sends the wallet-signed gzipped redacted report, and this
service verifies the signer is the topic author, uploads the log,
private-messages the staff group with the attachment, and leaves a staff-only
whisper on the public topic. The log never appears publicly. The status read
and the cancel take the sid alone, because the app that calls them holds no
cookie, so the page hands a session only to the browser that opened it (the
`__Host-warren_attach` cookie) and never to whoever else names the same topic.

Pre-topic mode: the forum theme calls `POST /v1/attach/new` while the user is
still composing the report, opens `/attach?sid=<sid>` (deep link carries
`topic=0`), and polls `/v1/attach/:sid/meta` to prefill the form from the
report's `warren-product-version` / `os` metadata lines. The app's signed
upload with `topic_id` 0 is parked in the session (state `received`, at most
16 sessions hold log bytes; the oldest holder is evicted at capacity). Right
after topic creation the theme calls `POST /v1/attach/:sid/bind` with the new
`topic_id`: same author check, then the same three Discourse writes. The
session API (`new`, `meta`, `bind`, `status`, `cancel`) answers CORS for the
origin `https://forum.warrenbrowse.com` only.

## Build and deploy

```bash
git submodule update --init
cargo test
cross build --release --target x86_64-unknown-linux-musl
docker build -t warren-connect:vX.Y.Z .
```

The integration tests replay the shared golden vectors from the `vectors/`
submodule ([warren-vectors](https://github.com/WarrenBrowse/warren-vectors)):
`forum_login_v1.json` pins the exact signed request bytes a client builds for
`/v1/forum/report` and the attach-logs upload, and the login form that
predates the completion code; `forum_login_v2.json` pins the bound login (the
approval request, its completion object, the cookie, the confirm step and the
completion). Both carry the exact answer this service gives per outcome, so
the app and this broker are held to the same bytes. The bound login's
protocol and the app behaviour it expects: [docs/FORUM-LOGIN-V2.md](docs/FORUM-LOGIN-V2.md).

Deployed on the API host as part of the forum compose stack.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).

# Changelog

Notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0]

### Added

- Retry every dead letter of a stream at once, from the API (`retryAllDeadLetters`), the CLI or a "Retry all" button on the stream's admin page. Delivery runs then work through them up to 10 at a time.
- Search by one metadata field, such as `metadata=plan=pro` or `metadata=billing.tier=gold`, in the API, the viewer, the CSV and JSON lines exports and the MCP server.
- `verifyWebhook` in the TypeScript SDK and `verify_webhook` in the Python SDK check a webhook delivery's `auditkeep-signature` header against the raw body in constant time, refuse signatures older than five minutes, and return the payload.

## [0.1.0]

### Added

- Tenants: one per customer of your product, each with its own hash chain, API keys, viewer, retention and streams.
- Recording events over HTTP: actor, action, target, occurred_at, IP address, user agent and metadata, in batches of up to 100 that are stored whole or not at all. Idempotency keys record a retried event once and refuse a key reused for a different event. Size limits on every field, 16 KB of metadata and 1 MB per request.
- Optional schemas per action (required target, metadata fields and their types, extra fields allowed or not), and a strict mode that refuses actions without a schema.
- Append-only storage in SQLite with a SHA-256 hash chain per tenant: each event's hash covers its content and the previous event's hash. Database triggers refuse to change events, checkpoints or the activity log.
- Checkpoints of each chain's head, signed with Ed25519 (key from the environment), made hourly and on request. `auditkeep verify` checks an exported bundle offline against the chain, the signatures and a checkpoint the customer kept earlier.
- Retention per tenant, measured from when events were recorded, with a legal hold that stops all deletion. Retention deletes the oldest events and records a signed tombstone, so the rest of the chain still verifies. It waits for enabled streams to deliver first.
- An embeddable viewer for each tenant, opened with a short-lived HMAC token your app mints (tenant, expiry, view or export scope): search by actor, action or action prefix, target and dates, event details, and CSV, JSON lines and verification bundle downloads. No scripts, and it can be framed only by the origins you list.
- Streams per tenant to an HTTPS webhook (HMAC-signed), an S3-compatible bucket (one JSON-lines file per finished hour), Splunk's HTTP Event Collector and Datadog's log intake. At-least-once delivery with event IDs for deduplication, retries with backoff, dead letters that can be retried, and delivery state in the API and admin pages.
- Admin pages (password and TOTP sign-in) for tenants, keys, streams, checkpoints, schemas and the activity log. API keys per tenant with the scopes events:write, events:read and streams:manage, and admin keys for your backend.
- A JSON API described in `openapi.json`, built from the same table of operations as the admin pages, the `auditkeep` CLI and a read-only MCP server. Every change can run as a dry run.
- Small TypeScript and Python client files in `sdk/` (not published to registries) that record and search events and mint viewer tokens.
- `auditkeep backup` and `auditkeep restore`, `auditkeep keygen`, a health endpoint, rate limits, a Dockerfile and a compose example.

### Security

- API keys and admin sessions are stored only as SHA-256 hashes; passwords with scrypt; each TOTP code works once; sign-ins are rate-limited per address and per account from each address, and wrong codes after a right password per account across all addresses.
- A tenant key or viewer token reaches only its own tenant: another tenant's data answers 404.
- Stream URLs must use HTTPS, and every address a host name resolves to must be public. The connection goes to the address that was checked, so a DNS answer that changes in between (DNS rebinding) can't redirect it. Redirects are refused unless a stream allows them, each hop is checked again, and credentials are not sent to another origin.
- Deleted events are overwritten in the database file (SQLite secure_delete) and the write-ahead log is emptied afterwards.
- Stream credentials (webhook secrets, S3 secret keys, Splunk tokens, Datadog API keys) are encrypted at rest with AES-256-GCM, a fresh nonce for each value and a key from `AUDITKEEP_SECRETS_KEY`, bound to their tenant, type and destination. Backups hold only ciphertext. They are never returned, only a masked hint, and the server refuses to start with streams configured if the key is missing or wrong.
- A restore keeps every key revoked or deleted since the backup revoked, keeps admins' current credentials, ends every admin session, disables streams deleted or changed since, and keeps legal holds placed since and each tenant's longer retention period.
- A stream's stored credential is never sent to a new destination: changing a stream's URL, endpoint, bucket, region or site needs the credential again. At most 10 streams per tenant; tenants are delivered side by side with a time budget each, and every request has one 30-second deadline across redirects.
- API key rate limits count refused calls too. Viewer tokens can't be minted as dry runs. `auditkeep verify` needs the public key unless `--unsigned` is given.
- Checking a chain on the server is for admins only, signs nothing, and gives other requests a turn every 500 events; tenants check their exported bundle offline.
- The server signs a chain only after checking that every event since the last checkpoint it signed still links to it, and never signs events that no checkpoint signed with its key comes before; a new tenant's empty chain is signed when it is created. A chain that fails the check stays unsigned, retention deletes none of its events, and the refusal is logged and kept in the activity log.
- `auditkeep verify` with a public key fails unless a checkpoint with a valid signature matches the export (or a signed record shows the chain was empty), and reports the newest signed position, with the events after it as not authenticated.
- Dead-letter retries keep to the tenant's time budget, at most 10 per stream in a run, and stop when the stream is disabled or goes into its backoff meanwhile. A delivery run skips the tenants an earlier run is still delivering instead of waiting for all of that run to finish.
- A stream whose connection fails at once (such as an IPv6-only host without an IPv6 route) fails that delivery instead of stopping the server.
- A stream's last error keeps a receiver's answer only from the stream's own public destination, never from an allowed internal host or a redirect target, and is one printable line of at most 300 characters.
- Pages escape every value and send a Content-Security-Policy that allows no scripts. CSV exports prefix cells a spreadsheet would read as a formula. CSRF tokens on every form and on API changes made with a browser session.
- The CLI, API client and SDKs refuse path values that are empty, `.`, `..` or contain `/`, `\` or `%`, and check the URL they built before sending it. The MCP server refuses arguments a tool does not declare.

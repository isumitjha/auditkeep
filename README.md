# auditkeep

**Give your enterprise customers the audit log they ask for: searchable, exportable and streamed to their SIEM, from your own server, without per-connection pricing.**

Your app records who did what (an actor, an action, a target, when, from which IP address) through a small HTTP API. auditkeep keeps each customer's events in their own tamper-evident hash chain, shows them in a viewer you embed in your settings page, exports them as CSV or JSON, and streams them to the customer's webhook, S3 bucket, Splunk or Datadog. One process, one SQLite file.

> **Early development.** Everything below is built and covered by tests (100 of them, including the security-sensitive parts: tenant isolation, viewer tokens, hash-chain verification, SSRF protection, encrypted credentials, deletion and restore). auditkeep has not yet run in production, its streams have only been tested against fake receivers (not a real Splunk, Datadog or S3 bucket), and its Docker image has not been built and run outside development. Treat it as a candidate to evaluate, not yet as your system of record.

## Why

Enterprise buyers ask for an audit log their admins can search, export and send to their SIEM. Building one takes weeks, and hosted services price it per SIEM connection: one well-known provider charged $125 a month per connection plus $99 a month per million retained events ([pricing page](https://workos.com/audit-logs), December 2026). The best-known open-source option, Retraced, needs a Kubernetes cluster, and its owner [wrote in 2024](https://www.ory.com/blog/changelog-saml-jackson-2024) that it "didn't have the same level of activity" as their other projects. auditkeep is meant to be the version you can run next to your app in an afternoon.

## What works today

- **Recording events.** `POST /api/v1/tenants/{tenant}/events` with up to 100 events, stored whole or not at all. Idempotency keys, size limits, optional schemas per action. Small TypeScript and Python files in [`sdk/`](sdk/) to copy into your app.
- **Tamper-evident storage.** Each tenant (one of your customers) has its own SHA-256 hash chain, and the server signs the chain's head with Ed25519 every hour. Anyone with the public key can check an export offline with `auditkeep verify`. [What that proves, and what it doesn't](#what-the-integrity-guarantees-mean).
- **An embeddable viewer.** Your app mints a short-lived token and puts the viewer in an iframe. Customers search by actor, action, target, date and metadata field, open any event, and download CSV, JSON lines or a verification bundle. No JavaScript, no third-party scripts, styles or fonts; light and dark; works on a phone.
- **Streams to their systems.** An HTTPS webhook (HMAC-signed), an S3-compatible bucket (one JSON-lines file per hour), Splunk HEC and Datadog logs, configured per tenant, delivered at least once with retries, backoff and dead letters. Delivery state is in the API and on the admin pages.
- **Retention and legal hold.** Per tenant. Deleting old events leaves a signed tombstone, so what remains still verifies. Deleting a tenant removes its events from the database file, not just from view.
- **API first.** Everything is in [`openapi.json`](openapi.json). The admin pages, the `auditkeep` CLI and a read-only MCP server use the same operations. Every change can run as a dry run.
- **Operations.** Admin sign-in with a password and an authenticator code, per-tenant API keys with scopes, an activity log of everything admins and keys did, backups while running, restore, rate limits, `/healthz`, a Dockerfile and a compose example.

## Quick start

With Node.js 24.15 or newer:

```sh
npm ci && npm run build
node dist/bin.js keygen          # prints AUDITKEEP_SIGNING_KEY, AUDITKEEP_SECRETS_KEY, AUDITKEEP_VIEWER_SECRET and the public key
export AUDITKEEP_SIGNING_KEY=… AUDITKEEP_SECRETS_KEY=… AUDITKEEP_VIEWER_SECRET=… AUDITKEEP_DATA_DIR=./data AUDITKEEP_BASE_URL=http://localhost:8080

node dist/bin.js create-admin --email you@example.com --yes          # a password and TOTP secret, shown once
node dist/bin.js create-tenant --id acme --name "Acme Inc." --retention-days 365 --yes
node dist/bin.js create-key --tenant acme --scopes "events:write events:read" --label backend --yes
node dist/bin.js serve
```

Then record an event with the key the last command printed:

```sh
curl -X POST http://localhost:8080/api/v1/tenants/acme/events \
  -H "authorization: Bearer ak_…" -H "content-type: application/json" \
  -d '{"events": [{"action": "user.signed_in", "actor": {"id": "user_42", "name": "Ada"},
       "context": {"ip": "203.0.113.7", "user_agent": "Mozilla/5.0"}, "idempotency_key": "signin-981"}]}'
```

Sign in at http://localhost:8080/admin and open the tenant's audit log. With Docker, follow the steps at the top of [`compose.yaml`](compose.yaml).

## Recording events

An event:

| Field | Required | |
|---|---|---|
| `action` | yes | Dot-separated words, such as `user.signed_in` or `invoice.paid` (up to 128 characters) |
| `actor` | yes | `{id, type?, name?}`: who did it |
| `target` | no | `{id, type?, name?}`: what it was done to |
| `occurred_at` | no | ISO 8601 with a time zone; the time it arrived if left out (up to 5 minutes in the future) |
| `context` | no | `{ip?, user_agent?}` |
| `metadata` | no | Any JSON object up to 16 KB and 8 levels deep |
| `idempotency_key` | no | Sending the same event with the same key again records it once; a different event with a used key is refused (409) |

Unknown fields are refused, so a typo doesn't silently drop data.

**Searching.** `GET /api/v1/tenants/{tenant}/events` (and the viewer, and the CSV and JSON lines exports) filters by `actor`, `action` (or a prefix such as `user.*`), `target`, `from` and `to`, and by one metadata field: `metadata=plan=pro`, or `metadata=billing.tier=gold` for a nested one. Strings match exactly; numbers, `true`, `false` and `null` match as JSON writes them (`seats=5`). The metadata filter is not indexed, so on a large log combine it with a date range.

With the TypeScript SDK:

```ts
import { AuditKeep } from "./auditkeep.ts"; // copied from sdk/typescript/

const audit = new AuditKeep({ url: "https://audit.example.com", key: process.env.AUDITKEEP_KEY! });
await audit.record(org.id, {
    action: "member.role_changed",
    actor: { id: user.id, type: "user", name: user.name },
    target: { id: member.id, type: "user" },
    metadata: { from: "viewer", to: "admin" },
    idempotency_key: `role-${change.id}`,
});
```

The Python file (`sdk/python/auditkeep.py`, standard library only) has the same `record`, `search`, `mint_viewer_token` and `verify_webhook`. Both refuse tenant IDs that are not a single URL path segment.

**Schemas.** Set one per action to make sure your code sends what your customers expect: `PUT /api/v1/schemas/invoice.paid` with `{"schema": {"target": "required", "metadata": {"amount": "integer", "currency": "string", "note": "string?"}, "additionalMetadata": false}}`. Types are string, number, integer, boolean, object, array and any; `?` makes a field optional. With `AUDITKEEP_STRICT_ACTIONS=1`, actions without a schema are refused.

**Keys.** A tenant key acts for one tenant with the scopes you give it: `events:write`, `events:read` and `streams:manage`. An admin key (made without a tenant) can do everything an admin can, so your backend can add a tenant when a customer signs up. Keys are shown once and stored as hashes.

## Embedding the viewer

When a signed-in admin of one of your customers opens "Audit log" in your app, your server mints a viewer token for that customer's tenant and puts the viewer in an iframe:

```ts
import { mintViewerToken, viewerUrl } from "./auditkeep.ts";

const token = mintViewerToken(process.env.AUDITKEEP_VIEWER_SECRET!, {
    tenant: org.id,
    ttlSeconds: 900,     // at most 3600; the server refuses longer-lived tokens
    export: true,        // allow CSV, JSON lines and verification bundle downloads
    subject: user.id,    // kept in auditkeep's activity log, even after the tenant is deleted
});
res.render("audit-log", { src: viewerUrl("https://audit.example.com", token) });
```

```html
<iframe src="{{ src }}" title="Audit log" style="width: 100%; height: 80vh; border: 0"></iframe>
```

Set `AUDITKEEP_FRAME_ANCESTORS` to your app's origin, or browsers will refuse to show it in a frame. The token is the whole authorisation: it names one tenant, expires, and is signed with HMAC-SHA256. Its format (`akv1.<payload>.<signature>`, described in [`src/viewer-token.ts`](src/viewer-token.ts)) is small enough to mint in any language. The viewer sends no referrer, so the token in its address doesn't leak to other sites; keep tokens short-lived anyway, since they can end up in browser history.

## Streaming to a SIEM

Create streams with a `streams:manage` key, for example from your own settings page, or with the CLI. Each tenant can have up to 10. A key can't read a stream's credential back, so changing where a Splunk, Datadog or S3 stream sends (its URL, site, endpoint, bucket or region) needs that credential again.

```sh
auditkeep create-stream --tenant acme --name "Acme Splunk" --type splunk --yes \
  --config '{"url": "https://splunk.acme.example:8088/services/collector/event", "token": "…", "index": "audit"}'
```

| Type | Settings | What is sent |
|---|---|---|
| `webhook` | `url`, `secret` (at least 32 characters, such as `openssl rand -base64 32`; give the receiver the same value) | `POST {"tenant", "events": [...]}`, up to 100 events, with an `auditkeep-signature: t=<unix time>,v1=<hex>` header |
| `s3` | `bucket`, `region`, `accessKeyId`, `secretAccessKey`, optional `prefix`, `endpoint` (MinIO, R2 and others), `pathStyle` | One file per hour once the hour is over: `<prefix><tenant>/YYYY/MM/DD/HH/<first seq>-<last seq>.jsonl`, one event per line, through a presigned PUT |
| `splunk` | `url` (the full HEC endpoint), `token`, optional `index`, `sourcetype` | HEC events with `time`, `source: auditkeep` and the event |
| `datadog` | `site` (such as `datadoghq.com` or `datadoghq.eu`), `apiKey`, optional `service`, `tags` | Log entries with `ddsource: auditkeep`, tags for the tenant and action, and the event as an attribute |

To check a webhook, use `verifyWebhook` from the TypeScript SDK or `verify_webhook` from the Python one, with the raw body as received (before parsing it as JSON):

```ts
app.post("/audit-hook", express.text({ type: "application/json" }), (req, res) => {
    const { tenant, events } = verifyWebhook(process.env.AUDIT_HOOK_SECRET!, req.get("auditkeep-signature"), req.body);
    // Store or forward the events; drop any whose id you already have.
    res.sendStatus(204);
});
```

Both throw unless the signature matches (compared in constant time) and is at most five minutes old, so a recorded delivery can't be replayed. In any other language: compute HMAC-SHA256 with the secret over `<t>.<raw body>`, compare it in constant time with `v1`, and refuse old `t` values.

**Credentials.** The webhook secret, the S3 secret key, the Splunk token and the Datadog API key are encrypted before they are stored (AES-256-GCM, a fresh nonce for each value, with `AUDITKEEP_SECRETS_KEY`), and each one opens only for its own tenant, type and destination. Nothing returns them: the API, CLI, MCP server and admin pages show a hint such as `…7f3a`. Without the key no stream can be added, changed or delivered, and the server refuses to start while streams are configured; with the wrong key it refuses too, and says so.

**Delivery.** Every 5 seconds the server sends what is new for each stream. A stream keeps a cursor: everything up to it has been delivered or dead-lettered, and it moves only after the receiver answered 2xx. If the answer is lost, the same batch is sent again, so receivers should drop events whose `id` they already have (at-least-once delivery). A failed batch is retried after 30 seconds, then 1, 2, 4… minutes up to an hour; after 8 attempts it goes to the dead letters (only its range of events is kept) and the stream moves on. A dead letter can be retried from the admin page or the API, one at a time or all of a stream's at once (`POST /api/v1/tenants/{tenant}/streams/{stream}/dead-letters/retry`, or "Retry all" on the stream's page); each run retries up to 10 of a stream's queued dead letters within its tenant's time budget, and the rest wait for the next run. Retention never deletes events an enabled stream has not delivered yet.

**SSRF protection.** Stream URLs come from tenants, so the server checks every request: HTTPS only, no user name or password in the URL, and every address the host name resolves to must be public (no private, loopback, link-local, carrier-grade NAT, documentation, multicast or IPv4-mapped forms of these). The connection goes to the address that was checked, so a host name that changes its answer (DNS rebinding) can't send it inside your network. Redirects are refused unless the stream has `followRedirects`; then only 307 and 308 are followed, at most three, each checked again, and credentials are dropped when the origin changes. If your bucket is on your own network (a MinIO next to the server), name its host in `AUDITKEEP_STREAM_PRIVATE_HOSTS`: every tenant can then point a stream at it. A stream's last error repeats a receiver's answer only when it came from the stream's own public destination, never from such a host or from wherever a redirect led, and is cut to one clean line of at most 300 characters.

Tenants are delivered side by side, and each tenant gets a time budget per run, so one customer's slow endpoint doesn't hold up the others. A run that starts while an earlier one is still busy skips the tenants that one is delivering, and a stream that went into its backoff meanwhile waits for it. Each request, redirects included, has 30 seconds.

## What the integrity guarantees mean

Each event's `hash` is SHA-256 over all its other fields as canonical JSON, including `prev_hash`, the previous event's hash. `seq` numbers each tenant's events from 1. Checkpoints sign the newest `seq` and `hash` (and where the chain now starts) with the server's Ed25519 key. A tenant's first checkpoint is signed when it is created, for its empty chain. Before it signs anything, the server checks every event since the last checkpoint it signed, by its content, and that they still link to it. If they don't (an event changed in the database file, say), or a tenant has events and no checkpoint signed with the current key before them, it signs nothing for that tenant, retention deletes none of its events, and the refusal goes to the log and the activity log.

`auditkeep verify bundle.jsonl --public-key KEY --checkpoint saved.json` checks a verification bundle (from the viewer or `GET …/bundle`), or JSON lines from a stream:

| If someone… | Detected? |
|---|---|
| changes any field of an event | Yes: its hash no longer matches. |
| changes an event and recomputes its hash | Yes: the next event no longer links to it. |
| reorders, repeats or removes events in the middle | Yes: `seq` and `prev_hash` no longer line up. |
| removes events from the start | Yes, unless a validly signed tombstone records the deletion. |
| removes events from the end | **Only with a checkpoint for a later position.** A shorter chain is still a consistent chain. The bundle carries the server's checkpoints, but whoever cuts the end can cut those too; a checkpoint the customer saved earlier, or a copy streamed to their own systems, is what catches it. |
| rewrites every event, recomputing every hash, and drops the checkpoints | Yes, with `--public-key`: no checkpoint with a valid signature vouches for the chain any more. |
| rewrites the whole chain from some point and re-signs it | Only with a checkpoint saved before the rewrite. Whoever holds the signing key can sign anything, so a checkpoint is evidence only up to the moment the customer kept it. |

What it doesn't prove: that the events are true (your app could send false ones), that your app sent every event it should have, or that `occurred_at` is right (your app says when; the server only adds `received_at`). Signatures are checked only with `--public-key`. With it, at least one checkpoint with a valid signature has to match an event in the export (or, for an export without events, a signed record that the chain was empty), since without one the whole chain could have been rewritten. The check reports the newest `seq` a signature vouches for, and says that the events after it, recorded since the last checkpoint, are not authenticated yet. `--unsigned` checks the chain alone and says so, since a forged checkpoint or tombstone could then hide a deletion at the start. Take the public key from a copy saved earlier (`GET /api/v1/public-key`), not from the bundle being checked.

Admins can also run the same check on the server (`GET /api/v1/tenants/{tenant}/verify`), which signs nothing: events after the newest checkpoint are reported as not authenticated yet. Tenants export the bundle and check it themselves, which keeps a long check off the server's request path. Customers who want the strongest guarantee save a checkpoint now and then (`GET /api/v1/tenants/{tenant}/checkpoints`, or simply their stream archive) and check later exports against it.

## Retention, legal hold and deletion

- **Retention** (days per tenant, or forever) is applied hourly and on request. It deletes the oldest events recorded more than that many days ago, then signs a tombstone saying which `seq` range went and where the chain now starts.
- **Legal hold** stops retention and tenant deletion for that tenant until it is lifted.
- **Deleting a tenant** removes its events, checkpoints, keys and streams. SQLite's secure_delete overwrites the deleted rows in the file, and the write-ahead log is emptied afterwards; a test checks the raw database files for a deleted value. Copies already sent to streams, and backups taken earlier, are out of the server's reach. The activity log keeps what admins and keys did, including the tenant's ID and name and the subjects named in viewer tokens, but no event contents or search filter values.

## API, CLI and MCP

The API is described in [`openapi.json`](openapi.json) and served at `/openapi.json`. Send a key as `Authorization: Bearer ak_…`. Every change accepts `?dryRun=true`, which runs it and then undoes it (except minting a viewer token, which can't be undone and is refused as a dry run). A tenant key that asks for another tenant gets 404, as if it did not exist.

`auditkeep` runs every operation as a command: `auditkeep ops` lists them, and changes are dry runs unless you add `--yes`. On the server it works directly on the database as the operator; elsewhere, set `AUDITKEEP_URL` and `AUDITKEEP_TOKEN` (or `AUDITKEEP_TOKEN_FILE`) to act as a key.

`auditkeep mcp` is a read-only MCP server on stdin and stdout for agents: search events, read checkpoints, check a chain (admins only), see tenants and stream delivery. It can't change anything, and it refuses any argument a tool does not declare. With a tenant key it sees only that tenant.

## Configuration

| Variable | Default | |
|---|---|---|
| `AUDITKEEP_BASE_URL` | `http://localhost:8080` | The address people and your app use (an origin, no path) |
| `AUDITKEEP_SIGNING_KEY` | (required to serve) | The Ed25519 key from `auditkeep keygen` (base64 seed or PEM) |
| `AUDITKEEP_SECRETS_KEY` | (needed for streams) | 32 bytes in base64 from `auditkeep keygen`; encrypts stream credentials |
| `AUDITKEEP_VIEWER_SECRET` | (viewer off) | At least 32 characters; your app mints viewer tokens with it |
| `AUDITKEEP_FRAME_ANCESTORS` | none | Space-separated origins allowed to show the viewer in a frame |
| `AUDITKEEP_DATA_DIR` | `./data` | Where `auditkeep.db` lives |
| `AUDITKEEP_HOST`, `AUDITKEEP_PORT` | `127.0.0.1`, `8080` | Where to listen |
| `AUDITKEEP_TRUST_PROXY` | off | Take the client address from the last `X-Forwarded-For` entry |
| `AUDITKEEP_CHECKPOINT_MINUTES` | `60` | How often chains that moved are signed |
| `AUDITKEEP_STRICT_ACTIONS` | off | Refuse actions without a schema |
| `AUDITKEEP_STREAM_PRIVATE_HOSTS` | none | Host names streams may reach on private addresses |
| `AUDITKEEP_KEY_REQUESTS_PER_MINUTE` | `1200` | Per API key |

Every secret can also come from a file: `AUDITKEEP_SIGNING_KEY_FILE`, `AUDITKEEP_SECRETS_KEY_FILE`, `AUDITKEEP_VIEWER_SECRET_FILE`, `AUDITKEEP_TOKEN_FILE`.

## Backups

`auditkeep backup FILE` writes a consistent copy while the server runs, readable only by its owner, and never overwrites a file. `auditkeep restore FILE --yes` (server stopped) keeps the current database next to it first. A restore can't bring back access you took away: keys revoked or deleted since the backup stay revoked, admins keep their current password and authenticator (and admins removed since can't sign in), every admin session ends, and streams deleted or changed since come back disabled, so events don't flow to a destination you removed. It does bring back events that retention or a tenant deletion removed after the backup was taken; retention runs again when the server starts. A legal hold placed since the backup stays in place, and each tenant keeps the longer of its two retention periods, so that run can't delete events you have since promised to keep; the restore's summary lists the holds it kept. Backups hold stream credentials only as ciphertext; keep `AUDITKEEP_SECRETS_KEY` somewhere else, since a restored database can't deliver its streams without it.

## Security

- No scripts on any page, and a Content-Security-Policy that allows none. Every value is escaped. Admin pages can't be framed; the viewer only by the origins you list.
- CSRF tokens on every form and on API changes made with a browser session; cross-origin changes are refused. `__Host-` cookies, Secure, HttpOnly and SameSite=Lax over HTTPS.
- Passwords hashed with scrypt; each TOTP code works once; keys and sessions stored only as hashes. Sign-ins are limited per address and per account from each address, and wrong authenticator codes after a right password are limited per account across all addresses (10 in 15 minutes), so wrong passwords alone can't lock an admin out.
- CSV exports put an apostrophe before any cell a spreadsheet would read as a formula.
- The database and backups are readable by their owner only. Stream credentials are encrypted at rest with AES-256-GCM and a key that never enters the database, and are never returned, only a masked hint.
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Not built yet

- Importing history from another audit log service.
- Postgres, or more than one server process per database.
- Several targets per event (one for now), and an index for metadata search.
- A web component instead of an iframe, and per-tenant branding of the viewer.
- Rotating `AUDITKEEP_SECRETS_KEY`: for now each stream's credential has to be sent again under the new key.
- Rotating the signing key: the server signs only chains that link to a checkpoint signed with its current key, so a new key refuses to sign tenants that already have events. Customers would also need the old public key for old checkpoints, and nothing records which key was current when.

## Development

```sh
npm ci
npm run check            # lint, typecheck, tests and build, as CI runs them
npm run openapi          # regenerate openapi.json after changing an operation
cd sdk/python && python3 -m unittest
```

Licensed under the [GNU Affero General Public License v3.0 only](LICENSE).

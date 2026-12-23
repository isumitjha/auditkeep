// Every API operation, in one table. The HTTP router, openapi.json, the CLI's commands and the
// MCP server's tools are all built from it, so none of them can drift from the others.

import { SCOPES, type Scope } from "./auth.ts";
import { STREAM_TYPES } from "./core/streams.ts";

export type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
/** `json` is any JSON value (events, stream settings, schemas); the handler checks its shape. */
export type ParamType = "string" | "integer" | "boolean" | "json";

export interface Param {
    name: string;
    in: "path" | "query" | "body";
    type: ParamType;
    required: boolean;
    description: string;
    enum?: readonly string[];
    /** Longest string, or largest integer. */
    max?: number;
    min?: number;
}

/**
 * Who may call it: everyone; admins (a signed-in admin, an admin key or the local CLI); only the
 * local CLI; or a tenant key with that scope (admins too).
 */
export type Access = "public" | "admin" | "operator" | Scope;

export interface Operation<N extends string = string> {
    name: N;
    method: Method;
    path: string;
    summary: string;
    access: Access;
    params: Param[];
    /** The schema in openapi.json that describes a successful answer. */
    result: string;
    /** What a viewer token needs to call it, if a viewer may. */
    viewer?: "view" | "export";
    /** Answers with a file (CSV or JSON lines) instead of JSON. */
    file?: true;
    /** Left out of the MCP server: it hands out secrets or manages credentials. */
    secret?: true;
}

type Extra = Partial<Pick<Param, "enum" | "max" | "min">>;

const param =
    (where: Param["in"], required: boolean) =>
    (name: string, type: ParamType, description: string, extra: Extra = {}): Param => ({
        name,
        in: where,
        type,
        required,
        description,
        ...extra,
    });
const p = param("path", true);
const q = param("query", false);
const b = param("body", false);
const br = param("body", true);

function op<const N extends string>(
    name: N,
    method: Method,
    path: string,
    summary: string,
    access: Access,
    params: Param[],
    result: string,
    extra: { viewer?: "view" | "export"; file?: true; secret?: true } = {},
): Operation<N> {
    return { name, method, path, summary, access, params, result, ...extra };
}

const TENANT = p("tenant", "string", "Tenant ID", { max: 100 });
const STREAM = p("stream", "integer", "Stream ID", { min: 1 });
const FILTERS = [
    q("actor", "string", "Only events by this actor ID", { max: 256 }),
    q("action", "string", "Only this action, or every action under a prefix such as user.*", {
        max: 128,
    }),
    q("target", "string", "Only events on this target ID", { max: 256 }),
    q("from", "string", "From this date (YYYY-MM-DD, UTC) or ISO 8601 time", { max: 40 }),
    q("to", "string", "Through this date (YYYY-MM-DD, UTC), or before this ISO 8601 time", {
        max: 40,
    }),
    q(
        "metadata",
        "string",
        "Only events whose metadata field has this value, written key=value (a.b=value for a nested field)",
        { max: 330 },
    ),
];
const EMAIL = br("email", "string", "Email address (the sign-in name)", { max: 254 });

const T = "/api/v1/tenants/{tenant}";

export const OPERATIONS = [
    op("health", "GET", "/api/v1/health", "Whether the server is up", "public", [], "Health"),
    op(
        "getPublicKey",
        "GET",
        "/api/v1/public-key",
        "The Ed25519 public key that checks checkpoint signatures; keep a copy",
        "public",
        [],
        "PublicKey",
    ),
    op(
        "recordEvents",
        "POST",
        `${T}/events`,
        "Record 1 to 100 events; all of them, or none if any is refused",
        "events:write",
        [TENANT, br("events", "json", "The events (see the Event schema)")],
        "EventsRecorded",
    ),
    op(
        "searchEvents",
        "GET",
        `${T}/events`,
        "Search events, newest first",
        "events:read",
        [
            TENANT,
            ...FILTERS,
            q(
                "before",
                "integer",
                "Only events before this seq: the next value of the previous page",
                {
                    min: 1,
                },
            ),
            q("limit", "integer", "Events per page (default 50)", { min: 1, max: 200 }),
        ],
        "EventPage",
        { viewer: "view" },
    ),
    op(
        "getEvent",
        "GET",
        `${T}/events/{event}`,
        "One event",
        "events:read",
        [TENANT, p("event", "string", "Event ID (evt_…)", { max: 40 })],
        "EventResult",
        { viewer: "view" },
    ),
    op(
        "exportEvents",
        "GET",
        `${T}/export`,
        "Download matching events, oldest first, as CSV or JSON lines",
        "events:read",
        [
            TENANT,
            q("format", "string", "csv (default) or jsonl", { enum: ["csv", "jsonl"] }),
            ...FILTERS,
        ],
        "File",
        { viewer: "export", file: true },
    ),
    op(
        "exportBundle",
        "GET",
        `${T}/bundle`,
        "Download every event and signed checkpoint, for `auditkeep verify`",
        "events:read",
        [TENANT],
        "File",
        { viewer: "export", file: true },
    ),
    op(
        "verifyTenant",
        "GET",
        `${T}/verify`,
        "Check the stored chain and checkpoints, as `auditkeep verify` checks an export (tenants export the bundle and check it themselves)",
        "admin",
        [TENANT],
        "Verification",
    ),
    op(
        "listCheckpoints",
        "GET",
        `${T}/checkpoints`,
        "Signed checkpoints and tombstones, newest first",
        "events:read",
        [TENANT],
        "CheckpointList",
    ),
    op(
        "createCheckpoint",
        "POST",
        `${T}/checkpoints`,
        "Sign the chain's current head now (the server also does this on a timer)",
        "admin",
        [TENANT],
        "CheckpointResult",
    ),
    op(
        "createViewerToken",
        "POST",
        `${T}/viewer-tokens`,
        "Mint a viewer token and link, if you prefer not to mint them in your app",
        "events:read",
        [
            TENANT,
            b("ttlSeconds", "integer", "How long it works (default 900)", { min: 60, max: 3600 }),
            b("export", "boolean", "Allow CSV, JSON and bundle downloads"),
            b("subject", "string", "Who it is for, kept in the activity log", { max: 200 }),
        ],
        "ViewerToken",
        { secret: true },
    ),
    op(
        "listStreams",
        "GET",
        `${T}/streams`,
        "The tenant's streams and their delivery state",
        "streams:manage",
        [TENANT],
        "StreamList",
    ),
    op(
        "createStream",
        "POST",
        `${T}/streams`,
        "Stream events to a webhook, an S3-compatible bucket, Splunk HEC or Datadog",
        "streams:manage",
        [
            TENANT,
            br("name", "string", "A name for people", { max: 100 }),
            br("type", "string", "webhook, s3, splunk or datadog", { enum: STREAM_TYPES }),
            br("config", "json", "Settings for the type (see the README)"),
            b("followRedirects", "boolean", "Follow 307 and 308 redirects (off by default)"),
            b(
                "startAt",
                "string",
                "beginning (default) sends every stored event; now only new ones",
                {
                    enum: ["beginning", "now"],
                },
            ),
        ],
        "StreamResult",
        { secret: true },
    ),
    op(
        "getStream",
        "GET",
        `${T}/streams/{stream}`,
        "One stream",
        "streams:manage",
        [TENANT, STREAM],
        "StreamResult",
    ),
    op(
        "updateStream",
        "PATCH",
        `${T}/streams/{stream}`,
        "Rename, enable, disable or reconfigure a stream; credentials left out are kept",
        "streams:manage",
        [
            TENANT,
            STREAM,
            b("name", "string", "A name for people", { max: 100 }),
            b("enabled", "boolean", "Whether it delivers"),
            b("config", "json", "New settings for the type"),
            b("followRedirects", "boolean", "Follow 307 and 308 redirects"),
        ],
        "StreamResult",
        { secret: true },
    ),
    op(
        "deleteStream",
        "DELETE",
        `${T}/streams/{stream}`,
        "Delete a stream and its dead letters",
        "streams:manage",
        [TENANT, STREAM],
        "Removed",
    ),
    op(
        "listDeadLetters",
        "GET",
        `${T}/streams/{stream}/dead-letters`,
        "Ranges of events the stream gave up on",
        "streams:manage",
        [TENANT, STREAM],
        "DeadLetterList",
    ),
    op(
        "retryDeadLetter",
        "POST",
        `${T}/streams/{stream}/dead-letters/{deadLetter}/retry`,
        "Deliver a dead-lettered range once more on the next run",
        "streams:manage",
        [TENANT, STREAM, p("deadLetter", "integer", "Dead letter ID", { min: 1 })],
        "Queued",
    ),
    op(
        "retryAllDeadLetters",
        "POST",
        `${T}/streams/{stream}/dead-letters/retry`,
        "Deliver every dead-lettered range of a stream once more, up to 10 per delivery run",
        "streams:manage",
        [TENANT, STREAM],
        "Queued",
    ),
    op("listTenants", "GET", "/api/v1/tenants", "Every tenant", "admin", [], "TenantList"),
    op(
        "createTenant",
        "POST",
        "/api/v1/tenants",
        "Add a tenant: one of your customers",
        "admin",
        [
            br("id", "string", "Your ID for the customer, such as its organisation ID", {
                max: 100,
            }),
            b("name", "string", "Its name, for people", { max: 200 }),
            b("retentionDays", "integer", "Delete events this many days after they were recorded", {
                min: 1,
                max: 36_500,
            }),
        ],
        "TenantResult",
    ),
    op("getTenant", "GET", T, "One tenant", "admin", [TENANT], "TenantResult"),
    op(
        "updateTenant",
        "PATCH",
        T,
        "Change a tenant's name, retention or legal hold",
        "admin",
        [
            TENANT,
            b("name", "string", "Its name", { max: 200 }),
            b("retentionDays", "integer", "Days to keep events; 0 keeps them forever", {
                min: 0,
                max: 36_500,
            }),
            b("legalHold", "boolean", "While on, nothing of this tenant is deleted"),
        ],
        "TenantResult",
    ),
    op(
        "deleteTenant",
        "DELETE",
        T,
        "Delete a tenant and every event, checkpoint, key and stream it has",
        "admin",
        [TENANT, br("confirm", "string", "The tenant ID again", { max: 100 })],
        "TenantDeleted",
    ),
    op(
        "applyRetention",
        "POST",
        "/api/v1/retention",
        "Delete events past each tenant's retention now (the server also does this hourly)",
        "admin",
        [],
        "RetentionResult",
    ),
    op(
        "listKeys",
        "GET",
        "/api/v1/keys",
        "API keys (their secrets are never shown again)",
        "admin",
        [q("tenant", "string", "Only this tenant's keys", { max: 100 })],
        "KeyList",
        { secret: true },
    ),
    op(
        "createKey",
        "POST",
        "/api/v1/keys",
        "Create a tenant key with scopes, or an admin key; the secret is shown once",
        "admin",
        [
            b("tenant", "string", "The tenant it acts for; leave out for an admin key", {
                max: 100,
            }),
            b("scopes", "string", `Space-separated: ${SCOPES.join(", ")}`, { max: 200 }),
            br("label", "string", "What it is for", { max: 80 }),
        ],
        "KeyCreated",
        { secret: true },
    ),
    op(
        "revokeKey",
        "DELETE",
        "/api/v1/keys/{key}",
        "Revoke a key",
        "admin",
        [p("key", "integer", "Key ID", { min: 1 })],
        "Revoked",
        { secret: true },
    ),
    op("listSchemas", "GET", "/api/v1/schemas", "Action schemas", "admin", [], "SchemaList"),
    op(
        "putSchema",
        "PUT",
        "/api/v1/schemas/{action}",
        "Set the schema events with this action must match",
        "admin",
        [
            p("action", "string", "The action, such as user.signed_in", { max: 128 }),
            br("schema", "json", "The schema (see the README)"),
        ],
        "SchemaResult",
    ),
    op(
        "deleteSchema",
        "DELETE",
        "/api/v1/schemas/{action}",
        "Remove an action's schema",
        "admin",
        [p("action", "string", "The action", { max: 128 })],
        "Removed",
    ),
    op(
        "listActivity",
        "GET",
        "/api/v1/activity",
        "What admins, keys and the server did, newest first",
        "admin",
        [
            q("before", "integer", "Only entries before this ID", { min: 1 }),
            q("limit", "integer", "Entries per page (default 100)", { min: 1, max: 500 }),
        ],
        "ActivityList",
    ),
    op(
        "createAdmin",
        "POST",
        "/api/v1/admins",
        "Add an admin; prints a password and a TOTP secret once (local CLI only)",
        "operator",
        [EMAIL],
        "Credentials",
        { secret: true },
    ),
    op(
        "resetAdmin",
        "POST",
        "/api/v1/admins/reset",
        "New password and TOTP secret for an admin; ends their sessions (local CLI only)",
        "operator",
        [EMAIL],
        "Credentials",
        { secret: true },
    ),
];

export type OpName = (typeof OPERATIONS)[number]["name"];

export const BY_NAME = new Map<string, Operation>(OPERATIONS.map((o) => [o.name, o]));

/** Operations that change something can run as dry runs (`dryRun`). */
export const isChange = (o: Operation) => o.method !== "GET";

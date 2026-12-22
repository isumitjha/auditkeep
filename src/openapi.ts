import { isChange, OPERATIONS, type Param } from "./operations.ts";

// openapi.json is generated from the operations table (`auditkeep openapi`), and a test checks
// that the committed file matches.

type Schema = Record<string, unknown>;

const str = { type: "string" };
const int = { type: "integer" };
const bool = { type: "boolean" };
const time = { type: "string", format: "date-time" };
const nullable = (s: Schema) => ({ ...s, nullable: true });
const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });
const arr = (item: Schema) => ({ type: "array", items: item });
const obj = (properties: Record<string, Schema>, required = Object.keys(properties)): Schema => ({
    type: "object",
    properties,
    required,
});
const free = (description: string) => ({ type: "object", description });
const party = (what: string) => ({
    ...obj({ id: str, type: str, name: str }, ["id"]),
    description: what,
});

const SCHEMAS: Record<string, Schema> = {
    Error: obj({ error: str }),
    Health: obj({ status: str, name: str, version: str }),
    PublicKey: obj({
        algorithm: str,
        keyId: str,
        publicKey: { ...str, description: "The 32-byte Ed25519 public key in base64" },
        pem: str,
    }),
    EventInput: {
        ...obj(
            {
                action: { ...str, description: "Dot-separated words, such as user.signed_in" },
                actor: party("Who did it"),
                target: party("What it was done to"),
                occurred_at: {
                    ...time,
                    description: "When it happened; the time it arrived if left out",
                },
                context: obj({ ip: str, user_agent: str }, []),
                metadata: free(
                    "Anything else, up to 16 KB; checked against the action's schema if it has one",
                ),
                idempotency_key: {
                    ...str,
                    description: "Sending the same event with the same key again records it once",
                },
            },
            ["action", "actor"],
        ),
        additionalProperties: false,
    },
    Event: {
        ...obj({
            v: int,
            id: str,
            tenant: str,
            seq: { ...int, description: "Its position in the tenant's chain, from 1" },
            action: str,
            occurred_at: time,
            received_at: time,
            actor: party("Who did it"),
            target: nullable(party("What it was done to")),
            context: obj({ ip: str, user_agent: str }, []),
            metadata: free("As recorded"),
            prev_hash: str,
            hash: { ...str, description: "SHA-256 of every other field as canonical JSON" },
        }),
        description:
            "Every field but hash is covered by hash, and prev_hash links it to the event before",
    },
    EventsRecorded: obj({
        events: arr(obj({ id: str, seq: int, hash: str, duplicate: bool })),
    }),
    EventPage: obj({ events: arr(ref("Event")), next: nullable(int) }),
    EventResult: obj({ event: ref("Event") }),
    File: { type: "string", description: "CSV or JSON lines, sent as a download" },
    Checkpoint: {
        ...obj({
            type: { type: "string", enum: ["checkpoint", "tombstone"] },
            v: int,
            tenant: str,
            seq: int,
            hash: str,
            first_seq: int,
            first_prev_hash: str,
            created_at: time,
            key_id: str,
            signature: { ...str, description: "Ed25519 over every other field as canonical JSON" },
        }),
        description: "A tombstone also has deleted_from_seq, deleted_through_seq and reason",
    },
    CheckpointList: obj({ checkpoints: arr(ref("Checkpoint")) }),
    CheckpointResult: obj({ checkpoint: ref("Checkpoint") }),
    Verification: obj({
        tenant: str,
        report: obj({
            ok: bool,
            tenant: nullable(str),
            events: int,
            firstSeq: nullable(int),
            lastSeq: nullable(int),
            head: nullable(str),
            checkpointsMatched: int,
            signedSeq: nullable(int),
            problems: arr(str),
            notes: arr(str),
        }),
    }),
    ViewerToken: obj({ token: str, expiresAt: time, url: str }),
    Stream: obj({
        id: int,
        tenant: str,
        name: str,
        type: { type: "string", enum: ["webhook", "s3", "splunk", "datadog"] },
        enabled: bool,
        followRedirects: bool,
        config: free("Its settings, without the credential"),
        credential: {
            ...str,
            description:
                "A masked hint of the stored credential (its last four characters); the credential itself is never returned",
        },
        delivery: obj({
            cursorSeq: int,
            headSeq: int,
            pending: int,
            delivered: int,
            attempts: int,
            nextAttemptAt: nullable(time),
            lastSuccessAt: nullable(time),
            lastError: nullable(str),
            lastErrorAt: nullable(time),
            deadLetters: int,
        }),
        createdAt: time,
    }),
    StreamList: obj({ streams: arr(ref("Stream")) }),
    StreamResult: obj({ stream: ref("Stream") }),
    DeadLetterList: obj({
        deadLetters: arr(
            obj({
                id: int,
                fromSeq: int,
                toSeq: int,
                error: str,
                status: { type: "string", enum: ["dead", "retrying", "delivered"] },
                createdAt: time,
                updatedAt: time,
            }),
        ),
    }),
    Queued: obj({ queued: int }),
    Removed: free("What was removed"),
    Tenant: obj({
        id: str,
        name: str,
        retentionDays: nullable(int),
        legalHold: bool,
        createdAt: time,
        events: int,
        chain: obj({ headSeq: int, headHash: str, firstSeq: int }),
    }),
    TenantList: obj({ tenants: arr(ref("Tenant")) }),
    TenantResult: obj({ tenant: ref("Tenant") }),
    TenantDeleted: obj({ deleted: str, events: int }),
    RetentionResult: obj({
        deleted: arr(obj({ tenant: str, deleted: int, throughSeq: int })),
        refused: arr(obj({ tenant: str, error: str })),
    }),
    Key: obj({
        id: int,
        tenant: nullable(str),
        prefix: str,
        label: str,
        scopes: arr(str),
        createdAt: time,
        lastUsedAt: nullable(time),
        revokedAt: nullable(time),
    }),
    KeyList: obj({ keys: arr(ref("Key")) }),
    KeyCreated: obj({ key: ref("Key"), secret: { ...str, description: "Shown once" } }),
    Revoked: obj({ revoked: int }),
    SchemaList: obj({
        schemas: arr(obj({ action: str, schema: free("The schema"), updatedAt: time })),
        strict: bool,
    }),
    SchemaResult: obj({ action: str, schema: free("The schema as stored") }),
    ActivityList: obj({
        activity: arr(
            obj({ id: int, at: time, actor: str, action: str, subject: str, detail: str }),
        ),
        next: nullable(int),
    }),
    Credentials: obj({
        admin: obj({ id: int, email: str }),
        credentials: obj({ password: str, totpSecret: str, otpauth: str }),
    }),
};

const ERRORS: Record<string, string> = {
    "400": "Invalid parameters",
    "401": "Not authenticated",
    "403": "Not allowed",
    "404": "Not found (also another tenant's data)",
    "409": "Conflicts with what is stored",
    "429": "Too many requests",
};

function schemaOf(p: Param): Schema {
    if (p.type === "json")
        return p.name === "events" ? arr(ref("EventInput")) : free(p.description);
    const base: Schema = { type: p.type };
    if (p.enum) base.enum = [...p.enum];
    if (p.type === "string" && p.max !== undefined) base.maxLength = p.max;
    if (p.type === "integer" && p.max !== undefined) base.maximum = p.max;
    if (p.min !== undefined) base.minimum = p.min;
    return base;
}

export function buildOpenApi(serverUrl = "http://localhost:8080"): Record<string, unknown> {
    const paths: Record<string, Record<string, unknown>> = {};
    for (const op of OPERATIONS) {
        const body = op.params.filter((p) => p.in === "body");
        const change = isChange(op);
        const parameters: Schema[] = op.params
            .filter((p) => p.in !== "body")
            .map((p) => ({
                name: p.name,
                in: p.in,
                required: p.required,
                description: p.description,
                schema: schemaOf(p),
            }));
        if (change)
            parameters.push({
                name: "dryRun",
                in: "query",
                required: false,
                description:
                    "Validate and run the change, then undo it; the answer is { dryRun: true, result }",
                schema: bool,
            });
        const content = op.file
            ? {
                  "text/csv": { schema: ref("File") },
                  "application/x-ndjson": { schema: ref("File") },
              }
            : { "application/json": { schema: ref(op.result) } };
        const responses: Record<string, unknown> = {
            [change && /^(create|record)/.test(op.name) ? "201" : "200"]: {
                description: "OK",
                content,
            },
        };
        for (const [code, description] of Object.entries(ERRORS))
            responses[code] = {
                description,
                content: { "application/json": { schema: ref("Error") } },
            };
        const entry: Record<string, unknown> = {
            operationId: op.name,
            summary: op.summary,
            description: `Access: ${op.access === "admin" || op.access === "public" || op.access === "operator" ? op.access : `a tenant key with the ${op.access} scope, or an admin`}.${op.viewer ? ` Viewer tokens with the ${op.viewer} scope may call it too.` : ""}`,
            parameters,
            responses,
        };
        if (body.length > 0)
            entry.requestBody = {
                required: body.some((p) => p.required),
                content: {
                    "application/json": {
                        schema: {
                            type: "object",
                            additionalProperties: false,
                            properties: Object.fromEntries(
                                body.map((p) => [
                                    p.name,
                                    { ...schemaOf(p), description: p.description },
                                ]),
                            ),
                            required: body.filter((p) => p.required).map((p) => p.name),
                        },
                    },
                },
            };
        if (op.access !== "public") entry.security = [{ bearer: [] }, { session: [] }];
        paths[op.path] = { ...paths[op.path], [op.method.toLowerCase()]: entry };
    }
    return {
        openapi: "3.0.3",
        info: {
            title: "auditkeep API",
            // The API contract's own version, separate from the package's.
            version: "1",
            description:
                "Record audit events for your customers (tenants), search and export them, stream them to their systems, and check their hash chain. Send an API key as `Authorization: Bearer ak_…`. Every change accepts `dryRun`.",
            license: { name: "AGPL-3.0-only" },
        },
        servers: [{ url: serverUrl }],
        paths,
        components: {
            schemas: SCHEMAS,
            securitySchemes: {
                bearer: { type: "http", scheme: "bearer", description: "An API key (ak_…)" },
                session: {
                    type: "apiKey",
                    in: "header",
                    name: "x-csrf-token",
                    description: "An admin's browser session cookie plus the page's CSRF token",
                },
            },
        },
    };
}

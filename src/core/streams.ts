import { ApiError, badRequest, notFound } from "../errors.ts";
import { checkUrl, DeliveryError } from "../net.ts";
import { hint, open, seal } from "../secrets.ts";
import { canonical } from "./canonical.ts";
import { activity, actor, type Ctx, iso, line, type P, type Principal } from "./context.ts";
import { requireTenant } from "./tenants.ts";

// Streams send a tenant's events to its own systems: a webhook, an S3-compatible bucket,
// Splunk's HTTP Event Collector or Datadog's log intake. Each keeps a cursor: every event up
// to it has been delivered or dead-lettered. Delivery is at least once; event IDs dedupe.
//
// Each stream's credential (the webhook's signing secret, the S3 secret key, the Splunk token
// or the Datadog API key) is stored apart from its settings, encrypted (src/secrets.ts), and
// opened only to deliver. Nothing returns it: the API shows a masked hint.

export const STREAM_TYPES = ["webhook", "s3", "splunk", "datadog"] as const;
export type StreamType = (typeof STREAM_TYPES)[number];

export const DATADOG_SITES = [
    "datadoghq.com",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
    "datadoghq.eu",
    "ap1.datadoghq.com",
    "ap2.datadoghq.com",
    "ddog-gov.com",
] as const;

export interface WebhookConfig {
    url: string;
    secret: string;
}
export interface S3StreamConfig {
    bucket: string;
    region: string;
    prefix: string;
    endpoint: string;
    pathStyle: boolean;
    accessKeyId: string;
    secretAccessKey: string;
}
export interface SplunkConfig {
    url: string;
    token: string;
    index?: string;
    sourcetype?: string;
}
export interface DatadogConfig {
    site: (typeof DATADOG_SITES)[number];
    apiKey: string;
    service: string;
    tags?: string;
}
export type StreamConfig = WebhookConfig | S3StreamConfig | SplunkConfig | DatadogConfig;

export const MAX_STREAMS_PER_TENANT = 10;

/** The settings that decide where a stream's credential is sent. */
const DESTINATION: Record<StreamType, string[]> = {
    webhook: ["url"],
    s3: ["endpoint", "bucket", "region", "pathStyle"],
    splunk: ["url"],
    datadog: ["site"],
};

/** The credential in each kind of config: stored encrypted, used, never sent back. */
const SECRET_FIELD: Record<StreamType, string> = {
    webhook: "secret",
    s3: "secretAccessKey",
    splunk: "token",
    datadog: "apiKey",
};

export interface StreamRow {
    id: number;
    tenant: string;
    name: string;
    type: StreamType;
    /** The settings, without the credential. */
    config: string;
    /** The credential, sealed with AUDITKEEP_SECRETS_KEY. */
    secret: string;
    secret_hint: string;
    follow_redirects: number;
    enabled: number;
    cursor_seq: number;
    attempts: number;
    next_attempt_at: number;
    delivered: number;
    last_success_at: number | null;
    last_error: string | null;
    last_error_at: number | null;
    created_at: number;
}

const isObject = (v: unknown): v is Record<string, unknown> =>
    typeof v === "object" && v !== null && !Array.isArray(v);

function field(c: Record<string, unknown>, name: string, re: RegExp, required: boolean) {
    const v = c[name];
    if (v === undefined || v === null || v === "") {
        if (required) throw badRequest(`config.${name} is required`);
        return undefined;
    }
    if (typeof v !== "string" || !re.test(v)) throw badRequest(`config.${name} is not valid`);
    return v;
}

function streamUrl(value: string, name: string, privateHosts: readonly string[]): string {
    let url: URL;
    try {
        url = new URL(value);
    } catch {
        throw badRequest(`config.${name} is not a URL`);
    }
    try {
        checkUrl(url, privateHosts);
    } catch (err) {
        throw badRequest(`config.${name}: ${(err as DeliveryError).message}`);
    }
    return url.href;
}

const TOKEN = /^[\x21-\x7e]{1,512}$/;
const NAME = /^[A-Za-z0-9_.:-]{1,100}$/;

/** Checks a stream's settings. `keep` holds the current credentials when they are not resent. */
export function parseConfig(
    ctx: Ctx,
    type: StreamType,
    raw: unknown,
    keep: Record<string, string> = {},
): StreamConfig {
    if (!isObject(raw)) throw badRequest("config must be a JSON object");
    const allowed: Record<StreamType, string[]> = {
        webhook: ["url", "secret"],
        s3: [
            "bucket",
            "region",
            "prefix",
            "endpoint",
            "pathStyle",
            "accessKeyId",
            "secretAccessKey",
        ],
        splunk: ["url", "token", "index", "sourcetype"],
        datadog: ["site", "apiKey", "service", "tags"],
    };
    const extra = Object.keys(raw).find((k) => !allowed[type].includes(k));
    if (extra !== undefined) throw badRequest(`a ${type} stream has no setting ${extra}`);
    const c = { ...keep, ...raw };
    const hosts = ctx.settings.privateStreamHosts;
    switch (type) {
        case "webhook":
            return {
                url: streamUrl(field(c, "url", /./, true) as string, "url", hosts),
                // Shared with the receiver, which checks signatures with it: at least 32 characters.
                secret: field(c, "secret", /^[\x21-\x7e]{32,512}$/, true) as string,
            };
        case "s3": {
            const region = field(c, "region", /^[a-z0-9-]{1,40}$/, false) ?? "us-east-1";
            const custom = field(c, "endpoint", /./, false);
            let prefix = field(c, "prefix", /^[A-Za-z0-9!_.*'()/-]{0,200}$/, false) ?? "";
            if (prefix.startsWith("/") || prefix.split("/").some((s) => s === "." || s === ".."))
                throw badRequest("config.prefix can't start with / or contain . or .. segments");
            if (prefix !== "" && !prefix.endsWith("/")) prefix += "/";
            if (c.pathStyle !== undefined && typeof c.pathStyle !== "boolean")
                throw badRequest("config.pathStyle must be true or false");
            return {
                bucket: field(c, "bucket", /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/, true) as string,
                region,
                prefix,
                endpoint: streamUrl(
                    custom ?? `https://s3.${region}.amazonaws.com`,
                    "endpoint",
                    hosts,
                ).replace(/\/$/, ""),
                // Custom endpoints (MinIO, R2 and others) usually want path-style URLs.
                pathStyle: (c.pathStyle as boolean | undefined) ?? custom !== undefined,
                accessKeyId: field(c, "accessKeyId", /^[\x21-\x7e]{1,128}$/, true) as string,
                secretAccessKey: field(c, "secretAccessKey", TOKEN, true) as string,
            };
        }
        case "splunk": {
            const out: SplunkConfig = {
                url: streamUrl(field(c, "url", /./, true) as string, "url", hosts),
                token: field(c, "token", TOKEN, true) as string,
            };
            const index = field(c, "index", NAME, false);
            const sourcetype = field(c, "sourcetype", NAME, false);
            if (index !== undefined) out.index = index;
            if (sourcetype !== undefined) out.sourcetype = sourcetype;
            return out;
        }
        case "datadog": {
            const site = c.site ?? "datadoghq.com";
            if (!DATADOG_SITES.includes(site as DatadogConfig["site"]))
                throw badRequest(`config.site must be one of ${DATADOG_SITES.join(", ")}`);
            const out: DatadogConfig = {
                site: site as DatadogConfig["site"],
                apiKey: field(c, "apiKey", TOKEN, true) as string,
                service: field(c, "service", NAME, false) ?? "auditkeep",
            };
            const tags = field(c, "tags", /^[A-Za-z0-9_.:/,-]{1,500}$/, false);
            if (tags !== undefined) out.tags = tags;
            return out;
        }
    }
}

export function requireStream(ctx: Ctx, tenant: string, id: unknown): StreamRow {
    const row = ctx.db.get<StreamRow>("SELECT * FROM streams WHERE id = $id AND tenant = $t", {
        id: Number(id),
        t: tenant,
    });
    if (row === undefined) throw notFound("no such stream");
    return row;
}

const noKey = () =>
    new ApiError(
        503,
        "stream credentials are encrypted: set AUDITKEEP_SECRETS_KEY (see `auditkeep keygen`) to manage streams",
    );

/** What the sealed credential is bound to: its tenant, its type and where it is sent. */
function aadOf(tenant: string, type: StreamType, settings: Record<string, unknown>): string {
    const destination = Object.fromEntries(DESTINATION[type].map((k) => [k, settings[k] ?? null]));
    return canonical({ purpose: "auditkeep stream credential", tenant, type, destination });
}

/** A parsed config, split into the settings stored as they are and the sealed credential. */
function sealConfig(ctx: Ctx, tenant: string, type: StreamType, config: StreamConfig) {
    const key = ctx.settings.secretsKey;
    if (key === null) throw noKey();
    const { [SECRET_FIELD[type]]: secret, ...settings } = config as unknown as Record<
        string,
        unknown
    >;
    return {
        settings,
        sealed: seal(key, String(secret), aadOf(tenant, type, settings)),
        hint: hint(String(secret)),
    };
}

/** The stream's credential in the clear, or null if the key is missing or not the one it was stored with. */
function openSecret(ctx: Ctx, s: StreamRow): string | null {
    const key = ctx.settings.secretsKey;
    return key === null ? null : open(key, s.secret, aadOf(s.tenant, s.type, JSON.parse(s.config)));
}

const WRONG_KEY =
    "AUDITKEEP_SECRETS_KEY does not open this stream's credential: it is not the key the credential was stored with";

/** Settings and credential together, for delivery only. */
export function deliveryConfig(ctx: Ctx, s: StreamRow): { config: StreamConfig; secret: string } {
    if (ctx.settings.secretsKey === null)
        throw new DeliveryError("AUDITKEEP_SECRETS_KEY is not set");
    const secret = openSecret(ctx, s);
    if (secret === null) throw new DeliveryError(WRONG_KEY);
    return { config: { ...JSON.parse(s.config), [SECRET_FIELD[s.type]]: secret }, secret };
}

/** Why the server can't deliver the stored streams with its key, or null when it can. */
export function streamKeyProblem(ctx: Ctx): string | null {
    const streams = ctx.db.all<StreamRow>("SELECT * FROM streams ORDER BY id");
    if (streams.length === 0) return null;
    if (ctx.settings.secretsKey === null)
        return `${streams.length} stream(s) are configured, and their credentials are encrypted: set AUDITKEEP_SECRETS_KEY to the key they were stored with`;
    const locked = streams.filter((s) => openSecret(ctx, s) === null);
    if (locked.length > 0)
        return `AUDITKEEP_SECRETS_KEY does not open the credentials of ${locked.length} of ${streams.length} stream(s) (first: ${locked[0]?.tenant} stream ${locked[0]?.id}): it is not the key they were stored with`;
    return null;
}

export function streamJson(ctx: Ctx, s: StreamRow) {
    const config = JSON.parse(s.config) as Record<string, unknown>;
    const head =
        ctx.db.get<{ head_seq: number }>("SELECT head_seq FROM chains WHERE tenant = $t", {
            t: s.tenant,
        })?.head_seq ?? 0;
    const dead =
        ctx.db.get<{ n: number }>(
            "SELECT COUNT(*) AS n FROM dead_letters WHERE stream_id = $id AND status <> 'delivered'",
            { id: s.id },
        )?.n ?? 0;
    return {
        id: s.id,
        tenant: s.tenant,
        name: s.name,
        type: s.type,
        enabled: s.enabled === 1,
        followRedirects: s.follow_redirects === 1,
        config,
        credential: s.secret_hint,
        delivery: {
            cursorSeq: s.cursor_seq,
            headSeq: head,
            pending: Math.max(0, head - s.cursor_seq),
            delivered: s.delivered,
            attempts: s.attempts,
            nextAttemptAt: s.attempts > 0 ? iso(s.next_attempt_at) : null,
            lastSuccessAt: iso(s.last_success_at),
            lastError: s.last_error,
            lastErrorAt: iso(s.last_error_at),
            deadLetters: dead,
        },
        createdAt: iso(s.created_at),
    };
}

export function listStreams(ctx: Ctx, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    return {
        streams: ctx.db
            .all<StreamRow>("SELECT * FROM streams WHERE tenant = $t ORDER BY id", { t: tenant })
            .map((s) => streamJson(ctx, s)),
    };
}

export function getStream(ctx: Ctx, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    return { stream: streamJson(ctx, requireStream(ctx, tenant, p.stream)) };
}

export function createStream(ctx: Ctx, who: Principal, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const type = p.type as StreamType;
    const count =
        ctx.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM streams WHERE tenant = $t", {
            t: tenant,
        })?.n ?? 0;
    if (count >= MAX_STREAMS_PER_TENANT)
        throw badRequest(`a tenant can have at most ${MAX_STREAMS_PER_TENANT} streams`);
    const {
        settings,
        sealed,
        hint: masked,
    } = sealConfig(ctx, tenant, type, parseConfig(ctx, type, p.config));
    const head =
        ctx.db.get<{ head_seq: number }>("SELECT head_seq FROM chains WHERE tenant = $t", {
            t: tenant,
        })?.head_seq ?? 0;
    const now = ctx.now();
    const { id } = ctx.db.run(
        `INSERT INTO streams (tenant, name, type, config, secret, secret_hint, follow_redirects, enabled, cursor_seq, created_at, updated_at)
         VALUES ($t, $name, $type, $config, $secret, $hint, $follow, 1, $cursor, $now, $now)`,
        {
            t: tenant,
            name: line(p.name, "name", 1, 100),
            type,
            config: JSON.stringify(settings),
            secret: sealed,
            hint: masked,
            follow: p.followRedirects === true ? 1 : 0,
            cursor: p.startAt === "now" ? head : 0,
            now,
        },
    );
    activity(ctx, actor(who), "stream.create", `${tenant}/stream:${id}`, { type });
    return { stream: streamJson(ctx, requireStream(ctx, tenant, id)) };
}

export function updateStream(ctx: Ctx, who: Principal, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const s = requireStream(ctx, tenant, p.stream);
    const current = JSON.parse(s.config) as Record<string, string>;
    let stored = {
        settings: current as Record<string, unknown>,
        sealed: s.secret,
        hint: s.secret_hint,
    };
    if (p.config !== undefined) {
        if (ctx.settings.secretsKey === null) throw noKey();
        const plain = openSecret(ctx, s);
        if (plain === null) throw new ApiError(503, WRONG_KEY);
        const secretField = SECRET_FIELD[s.type];
        const config = parseConfig(ctx, s.type, p.config, { [secretField]: plain });
        // A credential the caller can't read must never follow the stream to a new
        // destination: whoever moves it there has to send the credential again. A webhook's
        // secret is this server's own signing key, not the receiver's credential.
        const moved = DESTINATION[s.type].some(
            (k) =>
                JSON.stringify((config as unknown as Record<string, unknown>)[k]) !==
                JSON.stringify(current[k]),
        );
        const resent = Object.hasOwn(p.config as object, secretField);
        if (s.type !== "webhook" && moved && !resent)
            throw badRequest(`config.${secretField} is required when the destination changes`);
        // Sealed again either way: a fresh nonce, and bound to the new destination.
        stored = sealConfig(ctx, tenant, s.type, config);
    }
    const enabled = p.enabled === undefined ? s.enabled : p.enabled ? 1 : 0;
    ctx.db.run(
        `UPDATE streams SET name = $name, config = $config, secret = $secret, secret_hint = $hint,
            enabled = $enabled, follow_redirects = $follow,
            attempts = CASE WHEN $enabled = 1 AND enabled = 0 THEN 0 ELSE attempts END,
            next_attempt_at = CASE WHEN $enabled = 1 AND enabled = 0 THEN 0 ELSE next_attempt_at END,
            updated_at = $now
         WHERE id = $id`,
        {
            id: s.id,
            name: p.name === undefined ? s.name : line(p.name, "name", 1, 100),
            config: JSON.stringify(stored.settings),
            secret: stored.sealed,
            hint: stored.hint,
            enabled,
            follow:
                p.followRedirects === undefined ? s.follow_redirects : p.followRedirects ? 1 : 0,
            now: ctx.now(),
        },
    );
    activity(ctx, actor(who), "stream.update", `${tenant}/stream:${s.id}`, {
        enabled: enabled === 1,
        config: p.config !== undefined,
    });
    return getStream(ctx, { tenant, stream: s.id });
}

export function deleteStream(ctx: Ctx, who: Principal, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const s = requireStream(ctx, tenant, p.stream);
    ctx.db.run("DELETE FROM streams WHERE id = $id", { id: s.id });
    activity(ctx, actor(who), "stream.delete", `${tenant}/stream:${s.id}`);
    return { deleted: s.id };
}

export function listDeadLetters(ctx: Ctx, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const s = requireStream(ctx, tenant, p.stream);
    return {
        deadLetters: ctx.db
            .all<{
                id: number;
                from_seq: number;
                to_seq: number;
                error: string;
                status: string;
                created_at: number;
                updated_at: number;
            }>("SELECT * FROM dead_letters WHERE stream_id = $id ORDER BY id DESC LIMIT 200", {
                id: s.id,
            })
            .map((d) => ({
                id: d.id,
                fromSeq: d.from_seq,
                toSeq: d.to_seq,
                error: d.error,
                status: d.status,
                createdAt: iso(d.created_at),
                updatedAt: iso(d.updated_at),
            })),
    };
}

/** Queues every dead-lettered range of a stream; each run retries up to 10 of them. */
export function retryAllDeadLetters(ctx: Ctx, who: Principal, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const s = requireStream(ctx, tenant, p.stream);
    const queued = ctx.db.run(
        "UPDATE dead_letters SET status = 'retrying', updated_at = $now WHERE stream_id = $s AND status = 'dead'",
        { s: s.id, now: ctx.now() },
    ).changes;
    activity(ctx, actor(who), "stream.retry_all", `${tenant}/stream:${s.id}`, { queued });
    return { queued };
}

/** Queues a dead-lettered range for one more delivery on the next run. */
export function retryDeadLetter(ctx: Ctx, who: Principal, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const s = requireStream(ctx, tenant, p.stream);
    const r = ctx.db.run(
        "UPDATE dead_letters SET status = 'retrying', updated_at = $now WHERE id = $id AND stream_id = $s AND status = 'dead'",
        { id: Number(p.deadLetter), s: s.id, now: ctx.now() },
    );
    if (r.changes === 0) throw notFound("no such dead letter waiting for a retry");
    activity(ctx, actor(who), "stream.retry", `${tenant}/stream:${s.id}`, {
        deadLetter: Number(p.deadLetter),
    });
    return { queued: Number(p.deadLetter) };
}

import { randomBytes } from "node:crypto";
import { isIP } from "node:net";
import { badRequest, conflict, notFound } from "../errors.ts";
import { HAS_CONTROL } from "../text.ts";
import { canonical, sha256Hex } from "./canonical.ts";
import type { Ctx, P } from "./context.ts";
import { ACTION, schemaFor, schemaProblem } from "./schemas.ts";
import { requireTenant } from "./tenants.ts";
import type { ChainEvent } from "./verify.ts";

export const MAX_BATCH = 100;
export const MAX_METADATA_BYTES = 16 * 1024;
const MAX_DEPTH = 8;
/** Clocks drift: an event may say it happened up to five minutes in the future. */
const FUTURE_SLACK_MS = 5 * 60_000;

export interface Party {
    id: string;
    type?: string;
    name?: string;
}

interface EventInput {
    action: string;
    actor: Party;
    target: Party | null;
    occurred_at: string | null;
    context: { ip?: string; user_agent?: string };
    metadata: Record<string, unknown>;
    idempotency_key: string | null;
}

/** An event as stored, exported and streamed: its hashed fields plus the hash. */
export interface EventJson extends ChainEvent {
    action: string;
    occurred_at: string;
    received_at: string;
    actor: Party;
    target: Party | null;
    context: { ip?: string; user_agent?: string };
    metadata: Record<string, unknown>;
}

const isObject = (v: unknown): v is Record<string, unknown> =>
    typeof v === "object" && v !== null && !Array.isArray(v);

function onlyKeys(v: Record<string, unknown>, allowed: string[], where: string): void {
    const extra = Object.keys(v).find((k) => !allowed.includes(k));
    if (extra !== undefined) throw badRequest(`${where} has no field ${extra}`);
}

function str(v: unknown, where: string, max: number, required: boolean): string | undefined {
    if (v === undefined || v === null) {
        if (required) throw badRequest(`${where} is required`);
        return undefined;
    }
    if (typeof v !== "string") throw badRequest(`${where} must be a string`);
    if (required && v.trim() === "") throw badRequest(`${where} is required`);
    if (v.length > max) throw badRequest(`${where} must be at most ${max} characters`);
    if (HAS_CONTROL.test(v)) throw badRequest(`${where} can't contain control characters`);
    return v;
}

function party(v: unknown, where: string): Party {
    if (!isObject(v)) throw badRequest(`${where} must be an object with an id`);
    onlyKeys(v, ["id", "type", "name"], where);
    const out: Party = { id: str(v.id, `${where}.id`, 256, true) as string };
    const type = str(v.type, `${where}.type`, 64, false);
    const name = str(v.name, `${where}.name`, 256, false);
    if (type !== undefined) out.type = type;
    if (name !== undefined) out.name = name;
    return out;
}

/** Stops looking once it is past the limit, so a hostile nesting can't exhaust the stack. */
function tooDeep(v: unknown, level = 1): boolean {
    if (level > MAX_DEPTH) return Array.isArray(v) || isObject(v);
    if (Array.isArray(v)) return v.some((x) => tooDeep(x, level + 1));
    if (isObject(v)) return Object.values(v).some((x) => tooDeep(x, level + 1));
    return false;
}

/** Checks one event of a batch; `where` names it in errors, such as events[3]. */
export function parseEvent(raw: unknown, where: string, nowMs: number): EventInput {
    if (!isObject(raw)) throw badRequest(`${where} must be an object`);
    onlyKeys(
        raw,
        ["action", "actor", "target", "occurred_at", "context", "metadata", "idempotency_key"],
        where,
    );
    const action = str(raw.action, `${where}.action`, 128, true) as string;
    if (!ACTION.test(action))
        throw badRequest(`${where}.action must be dot-separated words such as user.signed_in`);
    const occurred = str(raw.occurred_at, `${where}.occurred_at`, 40, false) ?? null;
    if (occurred !== null) {
        const ms = Date.parse(occurred);
        if (
            !/^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d{1,9})?)?(Z|[+-]\d\d:\d\d)$/.test(occurred) ||
            Number.isNaN(ms)
        )
            throw badRequest(`${where}.occurred_at must be an ISO 8601 time with a time zone`);
        if (ms > nowMs + FUTURE_SLACK_MS || ms < 0)
            throw badRequest(`${where}.occurred_at is too far in the future or the past`);
    }
    const context: EventInput["context"] = {};
    if (raw.context !== undefined && raw.context !== null) {
        if (!isObject(raw.context)) throw badRequest(`${where}.context must be an object`);
        onlyKeys(raw.context, ["ip", "user_agent"], `${where}.context`);
        const ip = str(raw.context.ip, `${where}.context.ip`, 45, false);
        if (ip !== undefined) {
            if (isIP(ip) === 0) throw badRequest(`${where}.context.ip must be an IP address`);
            context.ip = ip;
        }
        const ua = str(raw.context.user_agent, `${where}.context.user_agent`, 512, false);
        if (ua !== undefined) context.user_agent = ua;
    }
    let metadata: Record<string, unknown> = {};
    if (raw.metadata !== undefined && raw.metadata !== null) {
        if (!isObject(raw.metadata)) throw badRequest(`${where}.metadata must be an object`);
        if (tooDeep(raw.metadata))
            throw badRequest(`${where}.metadata is nested more than ${MAX_DEPTH} levels deep`);
        if (Buffer.byteLength(canonical(raw.metadata)) > MAX_METADATA_BYTES)
            throw badRequest(`${where}.metadata is larger than ${MAX_METADATA_BYTES} bytes`);
        metadata = raw.metadata;
    }
    return {
        action,
        actor: party(raw.actor, `${where}.actor`),
        target:
            raw.target === undefined || raw.target === null
                ? null
                : party(raw.target, `${where}.target`),
        occurred_at: occurred,
        context,
        metadata,
        idempotency_key: str(raw.idempotency_key, `${where}.idempotency_key`, 200, false) ?? null,
    };
}

/** Event IDs: evt_ and 26 random base32 characters. */
function newEventId(): string {
    const alphabet = "0123456789abcdefghjkmnpqrstvwxyz";
    let out = "evt_";
    for (const b of randomBytes(26)) out += alphabet[b & 31];
    return out;
}

interface ChainRow {
    head_seq: number;
    head_hash: string;
    last_received_at: number;
}

/** Records a batch: all of it, or nothing if any event is refused. */
export function recordEvents(ctx: Ctx, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const raw = p.events;
    if (!Array.isArray(raw) || raw.length === 0)
        throw badRequest("events must be a list of 1 to 100 events");
    if (raw.length > MAX_BATCH) throw badRequest(`send at most ${MAX_BATCH} events at a time`);
    const now = ctx.now();
    const inputs = raw.map((e, i) => parseEvent(e, `events[${i}]`, now));
    for (const [i, e] of inputs.entries()) {
        const schema = schemaFor(ctx, e.action);
        if (schema === null) {
            if (ctx.settings.strictActions)
                throw badRequest(`events[${i}].action ${e.action} has no schema`);
            continue;
        }
        const problem = schemaProblem(schema, e);
        if (problem !== null) throw badRequest(`events[${i}]: ${problem}`);
    }
    return ctx.db.tx(() => {
        const chain = ctx.db.get<ChainRow>(
            "SELECT head_seq, head_hash, last_received_at FROM chains WHERE tenant = $t",
            { t: tenant },
        ) as ChainRow;
        let { head_seq: seq, head_hash: prev } = chain;
        const received = Math.max(now, chain.last_received_at);
        const results: { id: string; seq: number; hash: string; duplicate: boolean }[] = [];
        for (const [i, e] of inputs.entries()) {
            const { idempotency_key: key, ...content } = e;
            const requestHash = sha256Hex(canonical(content));
            if (key !== null) {
                const existing = ctx.db.get<{
                    id: string;
                    seq: number;
                    hash: string;
                    request_hash: string;
                }>(
                    "SELECT id, seq, hash, request_hash FROM events WHERE tenant = $t AND idempotency_key = $k",
                    { t: tenant, k: key },
                );
                if (existing !== undefined) {
                    if (existing.request_hash !== requestHash)
                        throw conflict(
                            `events[${i}].idempotency_key was already used for a different event`,
                        );
                    results.push({
                        id: existing.id,
                        seq: existing.seq,
                        hash: existing.hash,
                        duplicate: true,
                    });
                    continue;
                }
            }
            seq++;
            const occurredMs = e.occurred_at === null ? received : Date.parse(e.occurred_at);
            const body = {
                v: 1,
                id: newEventId(),
                tenant,
                seq,
                action: e.action,
                occurred_at: new Date(occurredMs).toISOString(),
                received_at: new Date(received).toISOString(),
                actor: e.actor,
                target: e.target,
                context: e.context,
                metadata: e.metadata,
                prev_hash: prev,
            };
            const text = canonical(body);
            const hash = sha256Hex(text);
            ctx.db.run(
                `INSERT INTO events (tenant, seq, id, action, actor_id, target_id, occurred_at, received_at,
                    idempotency_key, request_hash, body, hash)
                 VALUES ($t, $seq, $id, $action, $actor, $target, $occurred, $received, $key, $rh, $body, $hash)`,
                {
                    t: tenant,
                    seq,
                    id: body.id,
                    action: e.action,
                    actor: e.actor.id,
                    target: e.target?.id ?? null,
                    occurred: occurredMs,
                    received,
                    key,
                    rh: requestHash,
                    body: text,
                    hash,
                },
            );
            prev = hash;
            results.push({ id: body.id, seq, hash, duplicate: false });
        }
        ctx.db.run(
            "UPDATE chains SET head_seq = $seq, head_hash = $hash, last_received_at = $r WHERE tenant = $t",
            { seq, hash: prev, r: received, t: tenant },
        );
        return { events: results };
    });
}

export const toEventJson = (row: { body: string; hash: string }): EventJson =>
    ({ ...JSON.parse(row.body), hash: row.hash }) as EventJson;

// --- search -------------------------------------------------------------------------------

export interface Filters {
    actor?: string;
    action?: string;
    target?: string;
    from?: number;
    to?: number;
    /** A JSON path into the event, and the value it must have, as text. */
    metadata?: { path: string; value: string };
}

const METADATA_FILTER = /^([A-Za-z0-9_-]{1,64}(?:\.[A-Za-z0-9_-]{1,64}){0,7})=(.{0,256})$/s;

/** "plan=pro" or "billing.tier=gold": a field of the metadata (nested with dots) and a value. */
function metadataFilter(value: unknown): Filters["metadata"] {
    if (value === undefined) return undefined;
    const m = METADATA_FILTER.exec(String(value));
    if (m === null)
        throw badRequest(
            "metadata must be key=value, with a key of letters, digits, _ and - (dots for nested fields)",
        );
    // The key's characters can't close the quotes, so the path is safe to hand to SQLite.
    const path = `$.metadata${(m[1] as string)
        .split(".")
        .map((k) => `."${k}"`)
        .join("")}`;
    return { path, value: m[2] as string };
}

/** A date (the whole day, UTC) or an ISO time. `end` makes a date mean the end of that day. */
function timeParam(value: unknown, field: string, end: boolean): number | undefined {
    if (value === undefined) return undefined;
    const s = String(value);
    if (/^\d{4}-\d\d-\d\d$/.test(s)) {
        const ms = Date.parse(`${s}T00:00:00Z`);
        if (Number.isNaN(ms)) throw badRequest(`${field} is not a real date`);
        return end ? ms + 86_400_000 : ms;
    }
    const ms = Date.parse(s);
    if (Number.isNaN(ms) || !/^\d{4}-\d\d-\d\dT/.test(s))
        throw badRequest(`${field} must be a date (YYYY-MM-DD) or an ISO 8601 time`);
    return ms;
}

export function filtersOf(p: P): Filters {
    const f: Filters = {};
    for (const k of ["actor", "action", "target"] as const)
        if (typeof p[k] === "string" && p[k] !== "") f[k] = p[k] as string;
    const from = timeParam(p.from, "from", false);
    const to = timeParam(p.to, "to", true);
    if (from !== undefined) f.from = from;
    if (to !== undefined) f.to = to;
    const metadata = metadataFilter(p.metadata);
    if (metadata !== undefined) f.metadata = metadata;
    return f;
}

function where(
    tenant: string,
    f: Filters,
): { sql: string; params: Record<string, string | number> } {
    const parts = ["tenant = $tenant"];
    const params: Record<string, string | number> = { tenant };
    if (f.actor !== undefined) {
        parts.push("actor_id = $actor");
        params.actor = f.actor;
    }
    if (f.target !== undefined) {
        parts.push("target_id = $target");
        params.target = f.target;
    }
    if (f.action !== undefined) {
        // "user.*" matches user.signed_in and user.invited; anything else matches exactly.
        if (f.action.endsWith(".*")) {
            parts.push("substr(action, 1, $plen) = $prefix");
            params.prefix = f.action.slice(0, -1);
            params.plen = f.action.length - 1;
        } else {
            parts.push("action = $action");
            params.action = f.action;
        }
    }
    if (f.from !== undefined) {
        parts.push("occurred_at >= $from");
        params.from = f.from;
    }
    if (f.to !== undefined) {
        parts.push("occurred_at < $to");
        params.to = f.to;
    }
    if (f.metadata !== undefined) {
        // Strings compare by their text, numbers, booleans and null by how JSON writes them
        // (seats=5, trial=true). Not indexed: it reads each event the other filters leave.
        parts.push(
            "(CASE json_type(body, $mpath) WHEN 'text' THEN body ->> $mpath ELSE body -> $mpath END) = $mvalue",
        );
        params.mpath = f.metadata.path;
        params.mvalue = f.metadata.value;
    }
    return { sql: parts.join(" AND "), params };
}

/** Newest first, a page at a time: pass `before` the `next` seq of the previous page. */
export function searchEvents(ctx: Ctx, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const f = filtersOf(p);
    const limit = typeof p.limit === "number" ? p.limit : 50;
    const w = where(tenant, f);
    const params: Record<string, string | number> = { ...w.params, limit: limit + 1 };
    let sql = `SELECT seq, body, hash FROM events WHERE ${w.sql}`;
    if (typeof p.before === "number") {
        sql += " AND seq < $before";
        params.before = p.before;
    }
    const rows = ctx.db.all<{ seq: number; body: string; hash: string }>(
        `${sql} ORDER BY seq DESC LIMIT $limit`,
        params,
    );
    const page = rows.slice(0, limit);
    return {
        events: page.map(toEventJson),
        next: rows.length > limit ? (page[page.length - 1]?.seq ?? null) : null,
    };
}

export function getEvent(ctx: Ctx, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const row = ctx.db.get<{ body: string; hash: string }>(
        "SELECT body, hash FROM events WHERE tenant = $t AND id = $id",
        { t: tenant, id: String(p.event) },
    );
    if (row === undefined) throw notFound("no such event");
    return { event: toEventJson(row) };
}

/** Every matching event, oldest first, read a page at a time. */
export function* exportRows(ctx: Ctx, tenant: string, f: Filters): Generator<EventJson> {
    const w = where(tenant, f);
    let after = 0;
    for (;;) {
        const rows = ctx.db.all<{ seq: number; body: string; hash: string }>(
            `SELECT seq, body, hash FROM events WHERE ${w.sql} AND seq > $after ORDER BY seq LIMIT 500`,
            { ...w.params, after },
        );
        for (const r of rows) yield toEventJson(r);
        const last = rows[rows.length - 1];
        if (last === undefined || rows.length < 500) return;
        after = last.seq;
    }
}

export const CSV_COLUMNS = [
    "id",
    "seq",
    "occurred_at",
    "received_at",
    "action",
    "actor_id",
    "actor_type",
    "actor_name",
    "target_id",
    "target_type",
    "target_name",
    "ip",
    "user_agent",
    "metadata",
    "hash",
];

export const csvCells = (e: EventJson) => [
    e.id,
    e.seq,
    e.occurred_at,
    e.received_at,
    e.action,
    e.actor.id,
    e.actor.type,
    e.actor.name,
    e.target?.id,
    e.target?.type,
    e.target?.name,
    e.context.ip,
    e.context.user_agent,
    JSON.stringify(e.metadata),
    e.hash,
];

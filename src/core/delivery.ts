import { createHmac } from "node:crypto";
import { DeliveryError, hostOf, type OutRequest, send } from "../net.ts";
import { presignPut } from "../s3.ts";
import { clip, printable } from "../text.ts";
import { VERSION } from "../version.ts";
import type { Ctx } from "./context.ts";
import { type EventJson, toEventJson } from "./events.ts";
import {
    type DatadogConfig,
    deliveryConfig,
    type S3StreamConfig,
    type SplunkConfig,
    type StreamConfig,
    type StreamRow,
    type WebhookConfig,
} from "./streams.ts";

// The delivery worker. Each run takes every enabled stream that is due and sends what is new,
// a batch at a time. A failed batch is retried with backoff; after MAX_ATTEMPTS it goes to the
// dead letters (only its seq range is kept) and the stream moves on. The cursor moves only
// after the receiver accepted a batch, so a crash means a batch is sent again: receivers dedupe
// on the event ID.

export const MAX_ATTEMPTS = 8;
const BATCH = 100;
const S3_BATCH = 5000;
const HOUR = 3_600_000;

/** 30 s, 1 min, 2 min, … up to an hour between attempts. */
export const backoffMs = (attempts: number) => Math.min(30_000 * 2 ** (attempts - 1), HOUR);

function rows(ctx: Ctx, tenant: string, afterSeq: number, limit: number, throughSeq?: number) {
    return ctx.db
        .all<{ body: string; hash: string }>(
            `SELECT body, hash FROM events WHERE tenant = $t AND seq > $after${throughSeq === undefined ? "" : " AND seq <= $through"} ORDER BY seq LIMIT $limit`,
            {
                t: tenant,
                after: afterSeq,
                limit,
                ...(throughSeq === undefined ? {} : { through: throughSeq }),
            },
        )
        .map(toEventJson);
}

const hourOf = (e: EventJson) => Math.floor(Date.parse(e.received_at) / HOUR) * HOUR;

/** The next batch after the cursor. S3 files hold one finished hour, so they wait for it to end. */
function nextBatch(ctx: Ctx, s: StreamRow): EventJson[] {
    if (s.type !== "s3") return rows(ctx, s.tenant, s.cursor_seq, BATCH);
    const events = rows(ctx, s.tenant, s.cursor_seq, S3_BATCH);
    const first = events[0];
    if (first === undefined || hourOf(first) + HOUR > ctx.now()) return [];
    const hour = hourOf(first);
    return events.filter((e) => hourOf(e) === hour);
}

const jsonl = (events: EventJson[]) => events.map((e) => `${JSON.stringify(e)}\n`).join("");

/** The requests that deliver `events`; S3 gets one file per hour. */
function requests(ctx: Ctx, s: StreamRow, config: StreamConfig, events: EventJson[]): OutRequest[] {
    const ua = `auditkeep/${VERSION}`;
    switch (s.type) {
        case "webhook": {
            const c = config as WebhookConfig;
            const body = JSON.stringify({ tenant: s.tenant, events });
            const t = Math.floor(ctx.now() / 1000);
            const mac = createHmac("sha256", c.secret).update(`${t}.${body}`).digest("hex");
            const first = events[0] as EventJson;
            const last = events[events.length - 1] as EventJson;
            return [
                {
                    method: "POST",
                    url: new URL(c.url),
                    headers: {
                        "content-type": "application/json",
                        "user-agent": ua,
                        "auditkeep-signature": `t=${t},v1=${mac}`,
                        "auditkeep-delivery": `${s.id}-${first.seq}-${last.seq}`,
                    },
                    body,
                },
            ];
        }
        case "splunk": {
            const c = config as SplunkConfig;
            const body = events
                .map((e) =>
                    JSON.stringify({
                        time: Date.parse(e.occurred_at) / 1000,
                        source: "auditkeep",
                        sourcetype: c.sourcetype ?? "auditkeep:event",
                        ...(c.index ? { index: c.index } : {}),
                        event: e,
                    }),
                )
                .join("\n");
            return [
                {
                    method: "POST",
                    url: new URL(c.url),
                    headers: {
                        "content-type": "application/json",
                        "user-agent": ua,
                        authorization: `Splunk ${c.token}`,
                    },
                    body,
                },
            ];
        }
        case "datadog": {
            const c = config as DatadogConfig;
            const body = JSON.stringify(
                events.map((e) => ({
                    ddsource: "auditkeep",
                    service: c.service,
                    ddtags: [`tenant:${e.tenant}`, `action:${e.action}`, c.tags]
                        .filter(Boolean)
                        .join(","),
                    message: `${e.action} by ${e.actor.id}`,
                    date: e.occurred_at,
                    event: e,
                })),
            );
            return [
                {
                    method: "POST",
                    url: new URL(`https://http-intake.logs.${c.site}/api/v2/logs`),
                    headers: {
                        "content-type": "application/json",
                        "user-agent": ua,
                        "dd-api-key": c.apiKey,
                    },
                    body,
                },
            ];
        }
        case "s3": {
            const c = config as S3StreamConfig;
            const byHour = new Map<number, EventJson[]>();
            for (const e of events) byHour.set(hourOf(e), [...(byHour.get(hourOf(e)) ?? []), e]);
            return [...byHour].map(([hour, group]) => {
                const d = new Date(hour).toISOString();
                const key = `${c.prefix}${s.tenant}/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/${(group[0] as EventJson).seq}-${(group[group.length - 1] as EventJson).seq}.jsonl`;
                return {
                    method: "PUT",
                    url: new URL(presignPut(c, key, ctx.now())),
                    headers: { "content-type": "application/x-ndjson", "user-agent": ua },
                    body: jsonl(group),
                };
            });
        }
    }
}

async function deliver(ctx: Ctx, s: StreamRow, events: EventJson[]): Promise<void> {
    const { config, secret } = deliveryConfig(ctx, s);
    try {
        await deliverWith(ctx, s, config, events);
    } catch (err) {
        // Whatever a receiver or a library says, the stored error never repeats the credential.
        if (err instanceof Error) err.message = err.message.replaceAll(secret, "…");
        throw err;
    }
}

async function deliverWith(ctx: Ctx, s: StreamRow, config: StreamConfig, events: EventJson[]) {
    const chunks: EventJson[][] = [];
    const size = s.type === "s3" ? S3_BATCH : BATCH;
    for (let i = 0; i < events.length; i += size) chunks.push(events.slice(i, i + size));
    for (const chunk of chunks) {
        for (const req of requests(ctx, s, config, chunk)) {
            const res = await send(req, ctx.net, {
                privateHosts: ctx.settings.privateStreamHosts,
                followRedirects: s.follow_redirects === 1,
            });
            if (res.status < 200 || res.status > 299) {
                // The answer's text is kept only when it came from the stream's own public
                // destination. A tenant could otherwise read an allowed internal host, or any
                // other host a redirect led to, through its stream's error text.
                const own =
                    !res.redirected && !ctx.settings.privateStreamHosts.includes(hostOf(res.url));
                throw new DeliveryError(
                    `${res.url.host} answered ${res.status}${own ? `: ${res.body}` : ""}`,
                );
            }
        }
    }
}

/** The stream's last error as stored and shown: one line, printable, at most 300 characters. */
const errorText = (err: unknown) =>
    clip(
        printable(
            err instanceof DeliveryError
                ? err.message
                : `delivery failed: ${String((err as Error)?.message ?? err)}`,
        ).trim(),
        300,
    );

/** Dead letters one run retries for a stream; the rest stay queued for the next run. */
export const MAX_RETRIES_PER_RUN = 10;

/**
 * The stream as it is now, if it is still enabled and due. Read before every request: an admin
 * may have changed or disabled it, and another run may have put it into its backoff since this
 * run listed it.
 */
const current = (ctx: Ctx, s: StreamRow) =>
    ctx.db.get<StreamRow>(
        "SELECT * FROM streams WHERE id = $id AND tenant = $t AND enabled = 1 AND next_attempt_at <= $now",
        { id: s.id, t: s.tenant, now: ctx.now() },
    );

async function retryDeadLetters(ctx: Ctx, stream: StreamRow, deadline: number): Promise<void> {
    const queued = ctx.db.all<{ id: number; from_seq: number; to_seq: number }>(
        "SELECT id, from_seq, to_seq FROM dead_letters WHERE stream_id = $s AND status = 'retrying' ORDER BY id LIMIT $max",
        { s: stream.id, max: MAX_RETRIES_PER_RUN },
    );
    for (const d of queued) {
        if (Date.now() >= deadline) return;
        const s = current(ctx, stream);
        if (s === undefined) return;
        const events = rows(ctx, s.tenant, d.from_seq - 1, d.to_seq - d.from_seq + 1, d.to_seq);
        let status = "delivered";
        let error = "";
        if (events.length === 0) {
            status = "dead";
            error = "these events were deleted by retention before the retry";
        } else {
            try {
                await deliver(ctx, s, events);
            } catch (err) {
                status = "dead";
                error = errorText(err);
            }
        }
        ctx.db.run(
            "UPDATE dead_letters SET status = $status, error = CASE WHEN $error = '' THEN error ELSE $error END, updated_at = $now WHERE id = $id AND status = 'retrying'",
            { id: d.id, status, error, now: ctx.now() },
        );
    }
}

/** How long one run may keep starting new batches for one tenant's streams. */
const TENANT_BUDGET_MS = 60_000;
/** Tenants delivered at the same time, across runs. */
const CONCURRENCY = 8;

async function deliverStream(ctx: Ctx, stream: StreamRow, deadline: number, maxBatches: number) {
    await retryDeadLetters(ctx, stream, deadline);
    let sent = 0;
    for (let i = 0; i < maxBatches && Date.now() < deadline; i++) {
        const s = current(ctx, stream);
        if (s === undefined) break;
        const batch = nextBatch(ctx, s);
        const first = batch[0];
        const last = batch[batch.length - 1];
        if (first === undefined || last === undefined) break;
        try {
            await deliver(ctx, s, batch);
        } catch (err) {
            failed(ctx, s, first.seq, last.seq, errorText(err));
            break;
        }
        ctx.db.run(
            `UPDATE streams SET cursor_seq = MAX(cursor_seq, $seq), attempts = 0, next_attempt_at = 0,
                delivered = delivered + $n, last_success_at = $now WHERE id = $id AND tenant = $t`,
            { id: s.id, t: s.tenant, seq: last.seq, n: batch.length, now: ctx.now() },
        );
        sent += batch.length;
    }
    return sent;
}

/** The tenants each server is delivering right now: a run never starts one that is in flight. */
const inFlight = new WeakMap<Ctx, Set<string>>();

/**
 * One delivery run over every enabled stream that is due. Returns how many events went out.
 * Tenants are delivered side by side, each one's streams in turn, and a tenant stops starting
 * new batches after its time budget. A run may start while an earlier one is still busy: it
 * skips the tenants that one is delivering, so a slow endpoint holds up only its own tenant.
 */
export async function deliverStreams(ctx: Ctx, maxBatches = 10): Promise<number> {
    const busy = inFlight.get(ctx) ?? new Set<string>();
    inFlight.set(ctx, busy);
    const due = ctx.db.all<StreamRow>(
        "SELECT * FROM streams WHERE enabled = 1 AND next_attempt_at <= $now ORDER BY id",
        { now: ctx.now() },
    );
    const byTenant = new Map<string, StreamRow[]>();
    for (const s of due) byTenant.set(s.tenant, [...(byTenant.get(s.tenant) ?? []), s]);
    const queue = [...byTenant].filter(([tenant]) => !busy.has(tenant));
    let sent = 0;
    const worker = async () => {
        for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
            const [tenant, streams] = next;
            // Taken by another run since this one listed it, or every slot is in use.
            if (busy.has(tenant)) continue;
            if (busy.size >= CONCURRENCY) return;
            busy.add(tenant);
            try {
                const deadline = Date.now() + TENANT_BUDGET_MS;
                for (const s of streams) {
                    // Not `sent += await …`: that reads `sent` before waiting and loses other workers' counts.
                    const n = await deliverStream(ctx, s, deadline, maxBatches);
                    sent += n;
                }
            } finally {
                busy.delete(tenant);
            }
        }
    };
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, worker));
    return sent;
}

function failed(ctx: Ctx, s: StreamRow, from: number, to: number, error: string): void {
    const now = ctx.now();
    const attempts = s.attempts + 1;
    ctx.db.tx(() => {
        // Deleted while the batch was on its way: nothing left to record against.
        if (
            ctx.db.get("SELECT 1 FROM streams WHERE id = $id AND tenant = $t", {
                id: s.id,
                t: s.tenant,
            }) === undefined
        )
            return;
        if (attempts >= MAX_ATTEMPTS) {
            ctx.db.run(
                "INSERT INTO dead_letters (stream_id, from_seq, to_seq, error, status, created_at, updated_at) VALUES ($s, $from, $to, $error, 'dead', $now, $now)",
                { s: s.id, from, to, error, now },
            );
            ctx.db.run(
                "UPDATE streams SET cursor_seq = MAX(cursor_seq, $to), attempts = 0, next_attempt_at = 0, last_error = $error, last_error_at = $now WHERE id = $id",
                { id: s.id, to, error, now },
            );
        } else {
            ctx.db.run(
                "UPDATE streams SET attempts = $attempts, next_attempt_at = $next, last_error = $error, last_error_at = $now WHERE id = $id",
                { id: s.id, attempts, next: now + backoffMs(attempts), error, now },
            );
        }
    });
}

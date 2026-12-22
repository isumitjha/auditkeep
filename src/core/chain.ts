import { createPublicKey, type KeyObject } from "node:crypto";
import { ApiError } from "../errors.ts";
import { GENESIS } from "./canonical.ts";
import { activity, actor, type Ctx, type P, type Principal } from "./context.ts";
import { exportRows, toEventJson } from "./events.ts";
import { checkSignature, keyId, publicKeyInfo, signRecord } from "./signing.ts";
import { requireTenant } from "./tenants.ts";
import { ChainVerifier, type Checkpoint, eventHash } from "./verify.ts";

interface ChainRow {
    head_seq: number;
    head_hash: string;
    first_seq: number;
    first_prev_hash: string;
    last_checkpoint_seq: number;
}

const noKey = () =>
    new ApiError(
        503,
        "no signing key: set AUDITKEEP_SIGNING_KEY (see `auditkeep keygen`) to make checkpoints",
    );

function chainOf(ctx: Ctx, tenant: string): ChainRow {
    return ctx.db.get<ChainRow>("SELECT * FROM chains WHERE tenant = $t", {
        t: tenant,
    }) as ChainRow;
}

/** The newest checkpoint or tombstone of `tenant` that `key` signed and that still checks out. */
function lastSigned(ctx: Ctx, tenant: string, key: KeyObject): Checkpoint | null {
    const id = keyId(key);
    const pub = createPublicKey(key);
    for (let before = Number.MAX_SAFE_INTEGER; ; ) {
        const row = ctx.db.get<{ id: number; record: string }>(
            "SELECT id, record FROM checkpoints WHERE tenant = $t AND id < $before ORDER BY id DESC LIMIT 1",
            { t: tenant, before },
        );
        if (row === undefined) return null;
        const cp = JSON.parse(row.record) as Checkpoint;
        if (cp.tenant === tenant && cp.key_id === id && checkSignature(pub, cp)) return cp;
        before = row.id;
    }
}

const unlinked = (tenant: string, why: string) =>
    new ApiError(409, `not signing the chain of ${tenant}: ${why}`);

/**
 * Checks, before anything is signed, that the chain still links to the last checkpoint this key
 * signed: every event after it, by its content, up to the head. Signing would otherwise vouch
 * for an event changed or slipped into the database since. A chain with events and no signed
 * checkpoint before them has nothing to check them against, so it is refused too.
 */
function checkLinked(ctx: Ctx, tenant: string, key: KeyObject): void {
    const c = chainOf(ctx, tenant);
    const anchor = lastSigned(ctx, tenant, key);
    if (anchor === null) {
        const newest =
            ctx.db.get<{ seq: number | null }>(
                "SELECT MAX(seq) AS seq FROM events WHERE tenant = $t",
                { t: tenant },
            )?.seq ?? null;
        if (c.head_seq === 0 && newest === null) return;
        throw unlinked(
            tenant,
            `it has events (up to seq ${Math.max(c.head_seq, newest ?? 0)}) and no checkpoint signed with this key before them`,
        );
    }
    const signed = `the ${anchor.type} of ${anchor.created_at} (seq ${anchor.seq})`;
    let seq = anchor.seq;
    let hash = anchor.hash;
    if (seq > 0) {
        const at = ctx.db.get<{ body: string; hash: string }>(
            "SELECT body, hash FROM events WHERE tenant = $t AND seq = $seq",
            { t: tenant, seq },
        );
        // Gone only if that record itself says every event up to it was deleted.
        if (at === undefined ? anchor.first_seq !== seq + 1 : eventHash(toEventJson(at)) !== hash)
            throw unlinked(tenant, `event seq ${seq} is not the one signed by ${signed}`);
    } else if (hash !== GENESIS) throw unlinked(tenant, `${signed} does not start a chain`);
    for (;;) {
        const rows = ctx.db.all<{ body: string; hash: string }>(
            "SELECT body, hash FROM events WHERE tenant = $t AND seq > $after ORDER BY seq LIMIT 500",
            { t: tenant, after: seq },
        );
        for (const row of rows) {
            const e = toEventJson(row);
            if (
                e.tenant !== tenant ||
                e.seq !== seq + 1 ||
                e.prev_hash !== hash ||
                eventHash(e) !== e.hash
            )
                throw unlinked(
                    tenant,
                    `event seq ${e.seq} does not link to ${signed}: an event was changed, added or removed`,
                );
            seq = e.seq;
            hash = e.hash;
        }
        if (rows.length < 500) break;
    }
    if (seq !== c.head_seq || hash !== c.head_hash)
        throw unlinked(
            tenant,
            `its recorded head (seq ${c.head_seq}) is not its last event (seq ${seq})`,
        );
}

/** Signs the tenant's current head and stores the record. Callers check the chain first. */
function writeCheckpoint(
    ctx: Ctx,
    tenant: string,
    type: Checkpoint["type"],
    extra: Record<string, unknown> = {},
): Checkpoint {
    const key = ctx.settings.signingKey;
    if (key === null) throw noKey();
    const c = chainOf(ctx, tenant);
    const now = ctx.now();
    const record = signRecord(key, {
        type,
        v: 1,
        tenant,
        seq: c.head_seq,
        hash: c.head_hash,
        first_seq: c.first_seq,
        first_prev_hash: c.first_prev_hash,
        created_at: new Date(now).toISOString(),
        key_id: keyId(key),
        ...extra,
    }) as Checkpoint;
    ctx.db.run(
        "INSERT INTO checkpoints (tenant, type, seq, created_at, record) VALUES ($t, $type, $seq, $now, $r)",
        { t: tenant, type, seq: c.head_seq, now, r: JSON.stringify(record) },
    );
    ctx.db.run("UPDATE chains SET last_checkpoint_seq = $seq WHERE tenant = $t", {
        seq: c.head_seq,
        t: tenant,
    });
    return record;
}

/** Checks the chain and signs its head; throws (409) if it doesn't link. */
function signHead(ctx: Ctx, tenant: string): Checkpoint {
    const key = ctx.settings.signingKey;
    if (key === null) throw noKey();
    checkLinked(ctx, tenant, key);
    return writeCheckpoint(ctx, tenant, "checkpoint");
}

/** A new tenant's first checkpoint, for its empty chain: later signing checks against it. */
export function signNewChain(ctx: Ctx, tenant: string): void {
    if (ctx.settings.signingKey !== null) signHead(ctx, tenant);
}

export function createCheckpoint(ctx: Ctx, who: Principal, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const checkpoint = signHead(ctx, tenant);
    activity(ctx, actor(who), "checkpoint.create", tenant, { seq: checkpoint.seq });
    return { checkpoint };
}

/**
 * A checkpoint for every tenant whose chain moved since its last one. Run on a timer. A chain
 * that doesn't link is left unsigned, logged and recorded in the activity log, and the others
 * are still signed. Returns how many were signed.
 */
export function checkpointAll(ctx: Ctx): number {
    if (ctx.settings.signingKey === null) return 0;
    const due = ctx.db.all<{ tenant: string }>(
        "SELECT tenant FROM chains WHERE head_seq <> last_checkpoint_seq",
    );
    let signed = 0;
    for (const { tenant } of due) {
        try {
            ctx.db.tx(() => signHead(ctx, tenant));
            signed++;
        } catch (err) {
            if (!refused(ctx, "checkpoint.refused", tenant, err)) throw err;
        }
    }
    return signed;
}

/** Whether `err` is a refusal to sign, which is then logged and kept in the activity log. */
function refused(ctx: Ctx, action: string, tenant: string, err: unknown): err is ApiError {
    if (!(err instanceof ApiError) || err.status !== 409) return false;
    ctx.log(err.message);
    activity(ctx, "server", action, tenant, err.message);
    return true;
}

export function listCheckpoints(ctx: Ctx, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    return {
        checkpoints: ctx.db
            .all<{ record: string }>(
                "SELECT record FROM checkpoints WHERE tenant = $t ORDER BY id DESC LIMIT 200",
                { t: tenant },
            )
            .map((r) => JSON.parse(r.record) as Checkpoint),
    };
}

export function getPublicKey(ctx: Ctx) {
    const key = ctx.settings.signingKey;
    if (key === null) throw noKey();
    return publicKeyInfo(key);
}

// --- retention ------------------------------------------------------------------------------

const DAY = 86_400_000;

/**
 * Deletes, for each tenant with a retention period and no legal hold, the events recorded
 * longer ago than that period. Events are kept until every enabled stream has delivered (or
 * dead-lettered) them. The deletion and a signed tombstone that records where the chain now
 * starts happen in one transaction, so the remaining chain still verifies. A chain that doesn't
 * link to its last checkpoint keeps every event and is reported instead.
 */
export function applyRetention(ctx: Ctx, who: Principal) {
    const tenants = ctx.db.all<{ id: string; retention_days: number }>(
        "SELECT id, retention_days FROM tenants WHERE retention_days IS NOT NULL AND legal_hold = 0",
    );
    const results: { tenant: string; deleted: number; throughSeq: number }[] = [];
    const refusals: { tenant: string; error: string }[] = [];
    for (const t of tenants) {
        const cutoff = ctx.now() - t.retention_days * DAY;
        const run = () =>
            ctx.db.tx(() => {
                const c = chainOf(ctx, t.id);
                const old = ctx.db.get<{ seq: number | null }>(
                    "SELECT MAX(seq) AS seq FROM events WHERE tenant = $t AND received_at < $cutoff",
                    { t: t.id, cutoff },
                )?.seq;
                const streams = ctx.db.get<{ seq: number | null }>(
                    "SELECT MIN(cursor_seq) AS seq FROM streams WHERE tenant = $t AND enabled = 1",
                    { t: t.id },
                )?.seq;
                const through = Math.min(old ?? 0, streams ?? Number.MAX_SAFE_INTEGER);
                if (through < c.first_seq) return null;
                const key = ctx.settings.signingKey;
                if (key === null) throw noKey();
                // The tombstone will vouch for what remains: check the chain before anything goes.
                checkLinked(ctx, t.id, key);
                const anchor = ctx.db.get<{ hash: string }>(
                    "SELECT hash FROM events WHERE tenant = $t AND seq = $seq",
                    { t: t.id, seq: through },
                ) as { hash: string };
                ctx.db.run("INSERT INTO deletions (tenant, through_seq) VALUES ($t, $seq)", {
                    t: t.id,
                    seq: through,
                });
                const deleted = ctx.db.run("DELETE FROM events WHERE tenant = $t AND seq <= $seq", {
                    t: t.id,
                    seq: through,
                }).changes;
                ctx.db.run("DELETE FROM deletions WHERE tenant = $t", { t: t.id });
                ctx.db.run(
                    "UPDATE chains SET first_seq = $first, first_prev_hash = $prev WHERE tenant = $t",
                    { first: through + 1, prev: anchor.hash, t: t.id },
                );
                writeCheckpoint(ctx, t.id, "tombstone", {
                    deleted_from_seq: c.first_seq,
                    deleted_through_seq: through,
                    reason: `retention: recorded more than ${t.retention_days} days ago`,
                });
                activity(ctx, actor(who), "retention.delete", t.id, {
                    deleted,
                    throughSeq: through,
                });
                return { tenant: t.id, deleted, throughSeq: through };
            });
        try {
            const done = run();
            if (done !== null) results.push(done);
        } catch (err) {
            if (!refused(ctx, "retention.refused", t.id, err)) throw err;
            refusals.push({ tenant: t.id, error: err.message });
        }
    }
    if (results.length > 0) ctx.db.flush();
    return { deleted: results, refused: refusals };
}

// --- verification ---------------------------------------------------------------------------

function storedCheckpoints(ctx: Ctx, tenant: string): Checkpoint[] {
    return ctx.db
        .all<{ record: string }>("SELECT record FROM checkpoints WHERE tenant = $t ORDER BY id", {
            t: tenant,
        })
        .map((r) => JSON.parse(r.record) as Checkpoint);
}

/** Events hashed between pauses: about a millisecond's work, so other requests keep moving. */
const VERIFY_PAGE = 500;

/**
 * Checks the stored chain the same way `auditkeep verify` checks an export. A long chain takes
 * a while, so it gives the event loop a turn after every page instead of holding the server.
 */
export async function verifyTenant(ctx: Ctx, p: P) {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const key = ctx.settings.signingKey;
    const v = new ChainVerifier(storedCheckpoints(ctx, tenant), key && createPublicKey(key));
    let n = 0;
    for (const e of exportRows(ctx, tenant, {})) {
        v.add(e);
        if (++n % VERIFY_PAGE === 0) await new Promise((resolve) => setImmediate(resolve));
    }
    return { tenant, report: v.finish() };
}

/** The verification bundle: a header line, every checkpoint, then every event, as JSON lines. */
export function* bundleLines(ctx: Ctx, tenant: string): Generator<string> {
    const key = ctx.settings.signingKey;
    yield `${JSON.stringify({
        type: "bundle",
        v: 1,
        tenant,
        exported_at: new Date(ctx.now()).toISOString(),
        key_id: key ? keyId(key) : null,
        note: "Check with: auditkeep verify FILE --public-key KEY. Take the key from a copy you saved earlier, not from this file.",
    })}\n`;
    for (const cp of storedCheckpoints(ctx, tenant)) yield `${JSON.stringify(cp)}\n`;
    for (const e of exportRows(ctx, tenant, {})) yield `${JSON.stringify(e)}\n`;
}

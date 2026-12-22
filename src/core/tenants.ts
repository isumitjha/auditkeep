import { SCOPES } from "../auth.ts";
import { badRequest, conflict, forbidden, notFound } from "../errors.ts";
import { GENESIS } from "./canonical.ts";
import { signNewChain } from "./chain.ts";
import {
    activity,
    actor,
    type Ctx,
    iso,
    line,
    type P,
    type Principal,
    TENANT_ID,
} from "./context.ts";

export interface TenantRow {
    id: string;
    name: string;
    retention_days: number | null;
    legal_hold: number;
    created_at: number;
    updated_at: number;
}

interface ChainState {
    head_seq: number;
    head_hash: string;
    first_seq: number;
}

export function requireTenant(ctx: Ctx, id: string): TenantRow {
    const row = ctx.db.get<TenantRow>("SELECT * FROM tenants WHERE id = $id", { id });
    if (row === undefined) throw notFound("no such tenant");
    return row;
}

function tenantJson(ctx: Ctx, t: TenantRow) {
    const chain = ctx.db.get<ChainState>(
        "SELECT head_seq, head_hash, first_seq FROM chains WHERE tenant = $t",
        { t: t.id },
    ) as ChainState;
    return {
        id: t.id,
        name: t.name,
        retentionDays: t.retention_days,
        legalHold: t.legal_hold === 1,
        createdAt: iso(t.created_at),
        events: Math.max(0, chain.head_seq - chain.first_seq + 1),
        chain: { headSeq: chain.head_seq, headHash: chain.head_hash, firstSeq: chain.first_seq },
    };
}

export function listTenants(ctx: Ctx) {
    return {
        tenants: ctx.db
            .all<TenantRow>("SELECT * FROM tenants ORDER BY id")
            .map((t) => tenantJson(ctx, t)),
    };
}

export function getTenant(ctx: Ctx, p: P) {
    return { tenant: tenantJson(ctx, requireTenant(ctx, String(p.tenant))) };
}

function retention(value: unknown): number | null {
    if (value === undefined || value === 0) return null;
    return value as number;
}

export function createTenant(ctx: Ctx, who: Principal, p: P) {
    const id = String(p.id);
    if (!TENANT_ID.test(id))
        throw badRequest(
            "id must start with a letter or digit and use only letters, digits, _, . and - (at most 100)",
        );
    if (ctx.db.get("SELECT 1 FROM tenants WHERE id = $id", { id }) !== undefined)
        throw conflict(`tenant ${id} already exists`);
    const name = line(p.name ?? id, "name", 1, 200);
    const now = ctx.now();
    ctx.db.run(
        "INSERT INTO tenants (id, name, retention_days, legal_hold, created_at, updated_at) VALUES ($id, $name, $r, 0, $now, $now)",
        { id, name, r: retention(p.retentionDays), now },
    );
    ctx.db.run(
        "INSERT INTO chains (tenant, head_seq, head_hash, first_seq, first_prev_hash) VALUES ($id, 0, $g, 1, $g)",
        { id, g: GENESIS },
    );
    signNewChain(ctx, id);
    activity(ctx, actor(who), "tenant.create", id, {
        name,
        retentionDays: p.retentionDays ?? null,
    });
    return getTenant(ctx, { tenant: id });
}

export function updateTenant(ctx: Ctx, who: Principal, p: P) {
    const t = requireTenant(ctx, String(p.tenant));
    const name = p.name === undefined ? t.name : line(p.name, "name", 1, 200);
    const days = p.retentionDays === undefined ? t.retention_days : retention(p.retentionDays);
    const hold = p.legalHold === undefined ? t.legal_hold : p.legalHold ? 1 : 0;
    ctx.db.run(
        "UPDATE tenants SET name = $name, retention_days = $days, legal_hold = $hold, updated_at = $now WHERE id = $id",
        { id: t.id, name, days, hold, now: ctx.now() },
    );
    const changes: Record<string, unknown> = {};
    if (name !== t.name) changes.name = name;
    if (days !== t.retention_days) changes.retentionDays = days;
    if (hold !== t.legal_hold) changes.legalHold = hold === 1;
    activity(ctx, actor(who), "tenant.update", t.id, changes);
    return getTenant(ctx, { tenant: t.id });
}

/**
 * Deletes a tenant and everything stored for it: events, checkpoints, keys and streams. The
 * rows are overwritten in the file (secure_delete) and the write-ahead log is emptied after.
 * Copies already delivered to streams, and backups, are outside this server's reach.
 */
export function deleteTenant(ctx: Ctx, who: Principal, p: P) {
    const t = requireTenant(ctx, String(p.tenant));
    if (p.confirm !== t.id) throw badRequest("confirm must repeat the tenant ID");
    if (t.legal_hold === 1)
        throw forbidden("this tenant is under legal hold; lift the hold before deleting it");
    const events = ctx.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM events WHERE tenant = $t", {
        t: t.id,
    })?.n;
    ctx.db.run(
        "INSERT INTO deletions (tenant, through_seq, whole_tenant) VALUES ($t, 9007199254740991, 1)",
        { t: t.id },
    );
    ctx.db.run("DELETE FROM events WHERE tenant = $t", { t: t.id });
    ctx.db.run("DELETE FROM checkpoints WHERE tenant = $t", { t: t.id });
    ctx.db.run("DELETE FROM tenants WHERE id = $t", { t: t.id });
    ctx.db.run("DELETE FROM deletions WHERE tenant = $t", { t: t.id });
    activity(ctx, actor(who), "tenant.delete", t.id, { events });
    return { deleted: t.id, events };
}

// --- API keys -----------------------------------------------------------------------------

interface KeyListRow {
    id: number;
    tenant: string | null;
    prefix: string;
    label: string;
    scopes: string;
    created_at: number;
    last_used_at: number | null;
    revoked_at: number | null;
}

const keyJson = (k: KeyListRow) => ({
    id: k.id,
    tenant: k.tenant,
    prefix: k.prefix,
    label: k.label,
    scopes: k.scopes.split(" "),
    createdAt: iso(k.created_at),
    lastUsedAt: iso(k.last_used_at),
    revokedAt: iso(k.revoked_at),
});

export function listKeys(ctx: Ctx, p: P) {
    const rows =
        p.tenant === undefined
            ? ctx.db.all<KeyListRow>("SELECT * FROM api_keys ORDER BY id")
            : ctx.db.all<KeyListRow>("SELECT * FROM api_keys WHERE tenant = $t ORDER BY id", {
                  t: String(p.tenant),
              });
    return { keys: rows.map(keyJson) };
}

/** A tenant key with the scopes asked for, or an admin key when no tenant is given. */
export function createKey(ctx: Ctx, who: Principal, p: P) {
    const label = line(p.label, "label", 1, 80);
    const tenant = p.tenant === undefined ? null : requireTenant(ctx, String(p.tenant)).id;
    let scopes: string[];
    if (tenant === null) {
        if (p.scopes !== undefined) throw badRequest("admin keys (no tenant) take no scopes");
        scopes = ["admin"];
    } else {
        scopes = [
            ...new Set(
                String(p.scopes ?? "")
                    .split(/[\s,]+/)
                    .filter(Boolean),
            ),
        ];
        if (scopes.length === 0 || !scopes.every((s) => (SCOPES as readonly string[]).includes(s)))
            throw badRequest(`scopes must be one or more of ${SCOPES.join(", ")}`);
    }
    const created = ctx.auth.createKey(tenant, scopes, label);
    activity(ctx, actor(who), "key.create", `key:${created.id}`, { tenant, scopes, label });
    const row = ctx.db.get<KeyListRow>("SELECT * FROM api_keys WHERE id = $id", {
        id: created.id,
    }) as KeyListRow;
    return { key: keyJson(row), secret: created.key };
}

export function revokeKey(ctx: Ctx, who: Principal, p: P) {
    const id = Number(p.key);
    const r = ctx.db.run(
        "UPDATE api_keys SET revoked_at = $now WHERE id = $id AND revoked_at IS NULL",
        { id, now: ctx.now() },
    );
    if (r.changes === 0) throw notFound("no such key, or it is already revoked");
    activity(ctx, actor(who), "key.revoke", `key:${id}`);
    return { revoked: id };
}

export function listActivity(ctx: Ctx, p: P) {
    const limit = typeof p.limit === "number" ? p.limit : 100;
    const params: Record<string, number> = { limit };
    let sql = "SELECT * FROM activity";
    if (typeof p.before === "number") {
        sql += " WHERE id < $before";
        params.before = p.before;
    }
    const rows = ctx.db.all<{
        id: number;
        at: number;
        actor: string;
        action: string;
        subject: string;
        detail: string;
    }>(`${sql} ORDER BY id DESC LIMIT $limit`, params);
    return {
        activity: rows.map((r) => ({ ...r, at: iso(r.at) })),
        next: rows.length === limit ? (rows[rows.length - 1]?.id ?? null) : null,
    };
}

// A small auditkeep client for Node.js 22 or newer. Copy this file into your app: it has no
// dependencies and is not published to a registry.
//
//   const audit = new AuditKeep({ url: "https://audit.example.com", key: process.env.AUDITKEEP_KEY });
//   await audit.record("acme", { action: "user.signed_in", actor: { id: user.id, name: user.name } });
//   const link = viewerUrl("https://audit.example.com", mintViewerToken(secret, { tenant: "acme" }));
//   const { tenant, events } = verifyWebhook(secret, req.headers["auditkeep-signature"], rawBody);

import { createHmac, timingSafeEqual } from "node:crypto";

export interface Party {
    id: string;
    type?: string;
    name?: string;
}

export interface AuditEvent {
    action: string;
    actor: Party;
    target?: Party;
    /** When it happened; the time the server received it if left out. */
    occurred_at?: string | Date;
    context?: { ip?: string; user_agent?: string };
    metadata?: Record<string, unknown>;
    /** Sending an event again with the same key records it once. */
    idempotency_key?: string;
}

export interface Recorded {
    id: string;
    seq: number;
    hash: string;
    duplicate: boolean;
}

export interface SearchFilters {
    actor?: string;
    action?: string;
    target?: string;
    from?: string;
    to?: string;
    /** One metadata field and its value: "plan=pro", or "billing.tier=gold" for a nested one. */
    metadata?: string;
    before?: number;
    limit?: number;
}

export class AuditKeepError extends Error {
    readonly status: number;

    constructor(status: number, message: string) {
        super(message);
        this.status = status;
    }
}

/**
 * Whether a value can be one URL path segment. "." and ".." would be resolved away, and a
 * slash, backslash or percent sign could split it or decode into another path.
 */
export function safeSegment(value: string): boolean {
    return value !== "" && value !== "." && value !== ".." && !/[/\\%]/.test(value);
}

export class AuditKeep {
    private readonly base: URL;
    private readonly key: string;
    private readonly fetch: typeof fetch;
    private readonly timeoutMs: number;

    constructor(o: { url: string; key: string; fetch?: typeof fetch; timeoutMs?: number }) {
        this.base = new URL(o.url.replace(/\/+$/, ""));
        this.key = o.key;
        this.fetch = o.fetch ?? fetch;
        this.timeoutMs = o.timeoutMs ?? 10_000;
    }

    private url(tenant: string, rest: string): URL {
        if (!safeSegment(tenant))
            throw new AuditKeepError(
                400,
                `tenant ${JSON.stringify(tenant)} can't be part of a URL path`,
            );
        const prefix = this.base.pathname.replace(/\/$/, "");
        const path = `${prefix}/api/v1/tenants/${encodeURIComponent(tenant)}/${rest}`;
        const url = new URL(path, this.base);
        // The URL as sent must be exactly the path built here: nothing resolved, split or decoded.
        if (url.pathname !== path)
            throw new AuditKeepError(400, "the request would not reach its own endpoint");
        return url;
    }

    private async send(url: URL, init: RequestInit): Promise<unknown> {
        const res = await this.fetch(url, {
            ...init,
            headers: {
                authorization: `Bearer ${this.key}`,
                "content-type": "application/json",
                accept: "application/json",
            },
            redirect: "error",
            signal: AbortSignal.timeout(this.timeoutMs),
        });
        const text = await res.text();
        let data: unknown;
        try {
            data = JSON.parse(text);
        } catch {
            data = { error: text.slice(0, 300) };
        }
        if (!res.ok)
            throw new AuditKeepError(
                res.status,
                (data as { error?: string }).error ?? `HTTP ${res.status}`,
            );
        return data;
    }

    /** Records up to 100 events in one batch: all of them, or none. */
    async record(tenant: string, events: AuditEvent | AuditEvent[]): Promise<Recorded[]> {
        const list = (Array.isArray(events) ? events : [events]).map((e) =>
            e.occurred_at instanceof Date ? { ...e, occurred_at: e.occurred_at.toISOString() } : e,
        );
        const data = (await this.send(this.url(tenant, "events"), {
            method: "POST",
            body: JSON.stringify({ events: list }),
        })) as { events: Recorded[] };
        return data.events;
    }

    /** Newest first; pass the answer's `next` as `before` for the next page. */
    async search(
        tenant: string,
        filters: SearchFilters = {},
    ): Promise<{ events: unknown[]; next: number | null }> {
        const url = this.url(tenant, "events");
        for (const [k, v] of Object.entries(filters))
            if (v !== undefined) url.searchParams.set(k, String(v));
        return (await this.send(url, { method: "GET" })) as {
            events: unknown[];
            next: number | null;
        };
    }
}

/**
 * A viewer token for one tenant, signed with AUDITKEEP_VIEWER_SECRET. Mint it on your server
 * when a signed-in customer admin opens their audit log; it works for `ttlSeconds` (at most 3600).
 */
export function mintViewerToken(
    secret: string,
    o: { tenant: string; ttlSeconds?: number; export?: boolean; subject?: string },
    nowMs = Date.now(),
): string {
    const payload: Record<string, unknown> = {
        tenant: o.tenant,
        exp: Math.floor(nowMs / 1000) + (o.ttlSeconds ?? 900),
        scopes: o.export ? ["view", "export"] : ["view"],
    };
    if (o.subject !== undefined) payload.sub = o.subject;
    const signed = `akv1.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`;
    return `${signed}.${createHmac("sha256", secret).update(signed).digest("base64url")}`;
}

/** The address to put in an iframe's src. */
export const viewerUrl = (baseUrl: string, token: string) =>
    `${baseUrl.replace(/\/+$/, "")}/viewer?token=${encodeURIComponent(token)}`;

/**
 * Checks a webhook delivery from auditkeep and returns its payload. Pass the raw request body,
 * exactly as received (before any JSON parsing), and the `auditkeep-signature` header. Throws
 * unless the signature matches in constant time and was made within `toleranceSeconds` (300 by
 * default) of now, so a recorded delivery can't be replayed later.
 */
export function verifyWebhook(
    secret: string,
    header: string | null | undefined,
    rawBody: string,
    o: { toleranceSeconds?: number; nowMs?: number } = {},
): { tenant: string; events: unknown[] } {
    const parts = new Map<string, string[]>();
    for (const item of (header ?? "").split(",")) {
        const [k = "", v = ""] = item.trim().split("=", 2);
        parts.set(k, [...(parts.get(k) ?? []), v]);
    }
    const t = Number(parts.get("t")?.[0]);
    if (!Number.isSafeInteger(t))
        throw new AuditKeepError(401, "no valid auditkeep-signature header");
    const age = Math.abs(Math.floor((o.nowMs ?? Date.now()) / 1000) - t);
    if (age > (o.toleranceSeconds ?? 300))
        throw new AuditKeepError(401, "the webhook signature is too old");
    const expected = createHmac("sha256", secret).update(`${t}.${rawBody}`).digest();
    const ok = (parts.get("v1") ?? []).some((hex) => {
        const given = Buffer.from(/^[0-9a-f]{64}$/.test(hex) ? hex : "", "hex");
        return given.length === expected.length && timingSafeEqual(given, expected);
    });
    if (!ok) throw new AuditKeepError(401, "the webhook signature does not match");
    return JSON.parse(rawBody) as { tenant: string; events: unknown[] };
}

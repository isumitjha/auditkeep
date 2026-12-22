import type { KeyObject } from "node:crypto";
import type { Auth } from "../auth.ts";
import type { Db } from "../db.ts";
import { ApiError, badRequest } from "../errors.ts";
import type { Limiter } from "../limits.ts";
import type { NetDeps } from "../net.ts";
import { cleanLine } from "../text.ts";
import type { ViewerScope } from "../viewer-token.ts";

export interface Settings {
    /** Signs checkpoints; without it no checkpoint or tombstone can be made. */
    signingKey: KeyObject | null;
    /** Encrypts stream credentials; without it no stream can be added, changed or delivered. */
    secretsKey: Buffer | null;
    /** Verifies viewer tokens; without it the viewer is off. */
    viewerSecret: string | null;
    /** Origins allowed to show the viewer in a frame. */
    frameAncestors: string[];
    /** Refuse events whose action has no schema. */
    strictActions: boolean;
    /** Host names streams may reach even though they resolve to private addresses. */
    privateStreamHosts: string[];
    /** Requests per minute for each API key. */
    keyRequestsPerMinute: number;
}

export const DEFAULT_SETTINGS: Settings = {
    signingKey: null,
    secretsKey: null,
    viewerSecret: null,
    frameAncestors: [],
    strictActions: false,
    privateStreamHosts: [],
    keyRequestsPerMinute: 1200,
};

export interface Ctx {
    db: Db;
    auth: Auth;
    limiter: Limiter;
    /** The server's public origin, for viewer links. */
    baseUrl: string;
    now: () => number;
    settings: Settings;
    /** DNS and HTTP for streams; tests replace both. */
    net: NetDeps;
    log: (message: string) => void;
}

/** Who is calling. The local CLI is the operator and may do anything an admin can. */
export type Principal =
    | { kind: "operator" }
    | { kind: "anonymous" }
    | { kind: "admin"; adminId: number; email: string }
    | { kind: "key"; keyId: number; tenant: string | null; scopes: string[] }
    | { kind: "viewer"; tenant: string; scopes: ViewerScope[]; sub: string | null };

export type P = Record<string, unknown>;

/** The operator, a signed-in admin, or an admin key (a key without a tenant). */
export function isAdmin(who: Principal): boolean {
    return (
        who.kind === "operator" ||
        who.kind === "admin" ||
        (who.kind === "key" && who.tenant === null)
    );
}

/** Who did it, for the activity log. */
export function actor(who: Principal): string {
    switch (who.kind) {
        case "operator":
            return "operator";
        case "admin":
            return `admin:${who.email}`;
        case "key":
            return `key:${who.keyId}`;
        case "viewer":
            return `viewer:${who.tenant}${who.sub ? `/${who.sub}` : ""}`;
        default:
            return "anonymous";
    }
}

export function activity(
    ctx: Ctx,
    who: string,
    action: string,
    subject = "",
    detail: unknown = "",
) {
    const text = typeof detail === "string" ? detail : JSON.stringify(detail);
    ctx.db.run(
        "INSERT INTO activity (at, actor, action, subject, detail) VALUES ($at, $actor, $action, $subject, $detail)",
        {
            at: ctx.now(),
            actor: who,
            action,
            subject,
            detail: text.length > 2000 ? `${text.slice(0, 1999)}…` : text,
        },
    );
}

export const iso = (ms: number | null | undefined) =>
    ms === null || ms === undefined ? null : new Date(ms).toISOString();

/** A one-line field: trimmed, whitespace collapsed, within its length limits. */
export function line(value: unknown, field: string, min: number, max: number): string {
    const s = cleanLine(String(value ?? ""));
    if (s.length < min) throw badRequest(`${field} is required`);
    if (s.length > max) throw badRequest(`${field} must be at most ${max} characters`);
    return s;
}

/** Tenant IDs are yours (an organisation ID from your app) and appear in URLs. */
export const TENANT_ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;

export const unauthorized = () => new ApiError(401, "authenticate first");

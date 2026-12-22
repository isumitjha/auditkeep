import { createHmac, timingSafeEqual } from "node:crypto";

// Viewer tokens: your app mints one when a customer's admin opens the audit log, and the
// embedded viewer accepts it until it expires. The format is small enough to write in any
// language (the SDKs in sdk/ do):
//
//   akv1.<base64url(JSON payload)>.<base64url(HMAC-SHA256(secret, "akv1." + payload part))>
//   payload: {"tenant": "acme", "exp": <unix seconds>, "scopes": ["view", "export"], "sub": "..."}

export const VIEWER_PREFIX = "akv1";
/** Tokens may live at most this long, whatever their expiry says. */
export const MAX_VIEWER_TTL_SECONDS = 3600;
export const VIEWER_SCOPES = ["view", "export"] as const;
export type ViewerScope = (typeof VIEWER_SCOPES)[number];

export interface ViewerClaims {
    tenant: string;
    exp: number;
    scopes: ViewerScope[];
    sub: string | null;
}

const mac = (secret: string, signed: string) =>
    createHmac("sha256", secret).update(signed).digest();

export function mintViewerToken(
    secret: string,
    claims: { tenant: string; ttlSeconds: number; scopes?: ViewerScope[]; sub?: string },
    nowMs: number,
): { token: string; expiresAt: number } {
    const exp = Math.floor(nowMs / 1000) + claims.ttlSeconds;
    const payload: Record<string, unknown> = {
        tenant: claims.tenant,
        exp,
        scopes: claims.scopes ?? ["view"],
    };
    if (claims.sub !== undefined) payload.sub = claims.sub;
    const part = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const signed = `${VIEWER_PREFIX}.${part}`;
    return {
        token: `${signed}.${mac(secret, signed).toString("base64url")}`,
        expiresAt: exp * 1000,
    };
}

/** The token's claims, or why it was refused. Expiry, tenant ID and scopes are all checked. */
export function readViewerToken(
    secret: string,
    token: string,
    nowMs: number,
): ViewerClaims | { error: string } {
    const invalid = { error: "the viewer token is not valid" };
    if (token.length > 2000) return invalid;
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== VIEWER_PREFIX) return invalid;
    const [, part = "", sig = ""] = parts;
    if (!/^[\w-]+$/.test(part) || !/^[\w-]+$/.test(sig)) return invalid;
    const expected = mac(secret, `${VIEWER_PREFIX}.${part}`);
    const given = Buffer.from(sig, "base64url");
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return invalid;
    let payload: Record<string, unknown>;
    try {
        payload = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    } catch {
        return invalid;
    }
    const { tenant, exp, scopes, sub } = payload ?? {};
    if (
        typeof tenant !== "string" ||
        typeof exp !== "number" ||
        !Number.isSafeInteger(exp) ||
        !Array.isArray(scopes) ||
        scopes.length === 0 ||
        !scopes.every((s) => VIEWER_SCOPES.includes(s)) ||
        !scopes.includes("view") ||
        (sub !== undefined && (typeof sub !== "string" || sub.length > 200))
    )
        return invalid;
    const now = Math.floor(nowMs / 1000);
    if (exp <= now) return { error: "the viewer token has expired; reopen the audit log" };
    if (exp - now > MAX_VIEWER_TTL_SECONDS)
        return { error: `viewer tokens may live at most ${MAX_VIEWER_TTL_SECONDS} seconds` };
    return {
        tenant,
        exp,
        scopes: scopes as ViewerScope[],
        sub: (sub as string | undefined) ?? null,
    };
}

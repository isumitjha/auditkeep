import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type App, openApp } from "../src/app.ts";
import { base32Decode, hotp, totpStep } from "../src/auth.ts";
import type { Principal, Settings } from "../src/core/context.ts";
import { newSigningKey, privateKeyFrom } from "../src/core/signing.ts";
import type { Address, NetDeps, OutRequest, OutResponse } from "../src/net.ts";

export const BASE = "https://audit.example.com";
export const OPERATOR: Principal = { kind: "operator" };
export const ANON: Principal = { kind: "anonymous" };
export const VIEWER_SECRET = "test-viewer-secret-that-is-long-enough-0123456789";
/** Encrypts stream credentials in tests. */
export const SECRETS_KEY = randomBytes(32);
/** A webhook signing secret, shared with the receiver. */
export const HOOK_SECRET = "whsec_test_0123456789abcdefghijklmnopqrstuvwxyz";
export const SIGNING = newSigningKey();
export const KEY = privateKeyFrom(SIGNING.seed);

/** API answers in tests: their shapes are asserted, not declared. */
// biome-ignore lint/suspicious/noExplicitAny: tests read answers by asserting on them
export type Answer = any;

/** No network unless a test gives its own: any attempt fails loudly. */
export const NO_NET: NetDeps = {
    resolve: async () => {
        throw new Error("no DNS in tests");
    },
    transport: async () => {
        throw new Error("no network in tests");
    },
};

/** A fake DNS and HTTP: answers from `hosts`, responses from `respond`, every request recorded. */
export function fakeNet(
    hosts: Record<string, string[] | (() => string[])>,
    respond: (req: OutRequest, to: Address) => OutResponse | Promise<OutResponse> = () => ({
        status: 200,
        location: null,
        body: "",
    }),
) {
    const sent: { req: OutRequest; to: Address }[] = [];
    const lookups: string[] = [];
    const net: NetDeps = {
        resolve: async (host) => {
            lookups.push(host);
            const entry = hosts[host];
            if (entry === undefined) throw new Error(`ENOTFOUND ${host}`);
            const list = typeof entry === "function" ? entry() : entry;
            return list.map(
                (address) => ({ address, family: address.includes(":") ? 6 : 4 }) as Address,
            );
        },
        transport: async (req, to) => {
            sent.push({ req, to });
            return respond(req, to);
        },
    };
    return { net, sent, lookups };
}

export interface World {
    app: App;
    dir: string;
    now: { ms: number };
    call: (
        who: Principal,
        op: string,
        params?: Record<string, unknown>,
    ) => Promise<{ status: number; data: Answer }>;
    ok: (op: string, params?: Record<string, unknown>, who?: Principal) => Promise<Answer>;
    /** A tenant key's principal and secret. */
    key: (tenant: string, scopes: string) => Promise<{ secret: string; who: Principal }>;
    /** An HTTP request to the server's handler (no port is bound). */
    http: (
        method: string,
        path: string,
        o?: { key?: string; body?: unknown; headers?: Record<string, string> },
    ) => Promise<Response>;
    record: (tenant: string, events: unknown[], who?: Principal) => Promise<Answer>;
}

export function world(o: { settings?: Partial<Settings>; net?: NetDeps } = {}): World {
    const now = { ms: Date.parse("2026-06-01T12:00:00Z") };
    const dir = mkdtempSync(join(tmpdir(), "auditkeep-test-"));
    const app = openApp({
        dbPath: join(dir, "auditkeep.db"),
        baseUrl: BASE,
        now: () => now.ms,
        settings: {
            signingKey: KEY,
            secretsKey: SECRETS_KEY,
            viewerSecret: VIEWER_SECRET,
            ...o.settings,
        },
        net: o.net ?? NO_NET,
    });
    const call: World["call"] = async (who, op, params = {}) => {
        const r = await app.api.call(who, "203.0.113.9", op, params);
        return { status: r.status, data: r.data as Answer };
    };
    const ok: World["ok"] = async (op, params = {}, who = OPERATOR) => {
        const r = await call(who, op, params);
        if (r.status >= 400)
            throw new Error(`${op} failed (${r.status}): ${JSON.stringify(r.data)}`);
        return r.data;
    };
    const key: World["key"] = async (tenant, scopes) => {
        const r = await ok("createKey", { tenant, scopes, label: "test" });
        return {
            secret: r.secret,
            who: { kind: "key", keyId: r.key.id, tenant, scopes: scopes.split(" ") },
        };
    };
    const http: World["http"] = (method, path, opts = {}) => {
        const headers = new Headers(opts.headers);
        if (opts.key) headers.set("authorization", `Bearer ${opts.key}`);
        if (opts.body !== undefined) headers.set("content-type", "application/json");
        return app.web.handle(
            new Request(`${BASE}${path}`, {
                method,
                headers,
                ...(opts.body === undefined ? {} : { body: JSON.stringify(opts.body) }),
            }),
            "198.51.100.7",
        );
    };
    const record: World["record"] = (tenant, events, who = OPERATOR) =>
        ok("recordEvents", { tenant, events }, who);
    return { app, dir, now, call, ok, key, http, record };
}

export const event = (n: number, extra: Record<string, unknown> = {}) => ({
    action: "user.signed_in",
    actor: { id: `user_${n}`, type: "user", name: `User ${n}` },
    context: { ip: "203.0.113.5", user_agent: "test" },
    metadata: { n },
    ...extra,
});

/** The current code from a TOTP secret, as an authenticator app shows it. */
export const totpNow = (secret: string, ms: number) => hotp(base32Decode(secret), totpStep(ms));

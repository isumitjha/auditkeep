import { describe, expect, it } from "vitest";
import type { Principal } from "../src/core/context.ts";
import { mintViewerToken, readViewerToken } from "../src/viewer-token.ts";
import { ANON, event, fakeNet, HOOK_SECRET, VIEWER_SECRET, world } from "./helpers.ts";

async function twoTenants() {
    const w = world({ net: fakeNet({ "hooks.example.com": ["93.184.215.14"] }).net });
    await w.ok("createTenant", { id: "acme" });
    await w.ok("createTenant", { id: "globex" });
    await w.record("acme", [event(1, { metadata: { owner: "acme-only" } })]);
    await w.record("globex", [event(2, { metadata: { owner: "globex-only" } })]);
    return w;
}

const viewer = (
    tenant: string,
    ms: number,
    o: { ttl?: number; scopes?: ("view" | "export")[] } = {},
) =>
    mintViewerToken(
        VIEWER_SECRET,
        { tenant, ttlSeconds: o.ttl ?? 600, scopes: o.scopes ?? ["view"] },
        ms,
    ).token;

describe("tenant isolation", () => {
    it("keeps each key to its own tenant and its own scopes", async () => {
        const w = await twoTenants();
        const writer = await w.key("acme", "events:write");
        const reader = await w.key("acme", "events:read");
        // Through HTTP, as a real client would.
        const post = await w.http("POST", "/api/v1/tenants/acme/events", {
            key: writer.secret,
            body: { events: [event(3)] },
        });
        expect(post.status).toBe(201);
        const cross = await w.http("POST", "/api/v1/tenants/globex/events", {
            key: writer.secret,
            body: { events: [event(3)] },
        });
        expect(cross.status).toBe(404);
        expect(
            (await w.http("GET", "/api/v1/tenants/acme/events", { key: writer.secret })).status,
        ).toBe(403);
        const own = await w.http("GET", "/api/v1/tenants/acme/events", { key: reader.secret });
        expect(JSON.stringify(await own.json())).not.toContain("globex-only");
        for (const path of [
            "/api/v1/tenants/globex/events",
            "/api/v1/tenants/globex/export?format=jsonl",
            "/api/v1/tenants/globex/bundle",
            "/api/v1/tenants/globex/checkpoints",
        ])
            expect((await w.http("GET", path, { key: reader.secret })).status, path).toBe(404);
        const globexEvent = (await w.ok("searchEvents", { tenant: "globex" })).events[0].id;
        expect(
            (
                await w.http("GET", `/api/v1/tenants/acme/events/${globexEvent}`, {
                    key: reader.secret,
                })
            ).status,
        ).toBe(404);
        // Tenant keys never reach admin operations.
        for (const [method, path] of [
            ["GET", "/api/v1/tenants"],
            ["GET", "/api/v1/keys"],
            ["POST", "/api/v1/retention"],
            ["GET", "/api/v1/tenants/acme/verify"],
            ["GET", "/api/v1/tenants/globex/verify"],
        ])
            expect(
                (await w.http(method as string, path as string, { key: reader.secret })).status,
            ).toBe(403);
        expect(
            (await w.http("GET", "/api/v1/tenants/acme/events", { key: "ak_wrong" })).status,
        ).toBe(401);
        expect((await w.http("GET", "/api/v1/tenants/acme/events")).status).toBe(401);
    });

    it("keeps streams to their tenant", async () => {
        const w = await twoTenants();
        const acme = await w.key("acme", "streams:manage");
        const created = await w.ok("createStream", {
            tenant: "globex",
            name: "globex hook",
            type: "webhook",
            config: { secret: HOOK_SECRET, url: "https://hooks.example.com/g" },
        });
        const id = created.stream.id;
        expect((await w.call(acme.who, "listStreams", { tenant: "globex" })).status).toBe(404);
        expect((await w.ok("listStreams", { tenant: "acme" }, acme.who)).streams).toEqual([]);
        for (const op of ["getStream", "deleteStream", "listDeadLetters", "retryAllDeadLetters"])
            expect((await w.call(acme.who, op, { tenant: "acme", stream: id })).status, op).toBe(
                404,
            );
        expect(
            (await w.call(acme.who, "updateStream", { tenant: "acme", stream: id, enabled: false }))
                .status,
        ).toBe(404);
        expect((await w.ok("getStream", { tenant: "globex", stream: id })).stream.enabled).toBe(
            true,
        );
    });

    it("stops a revoked key at once", async () => {
        const w = await twoTenants();
        const k = await w.key("acme", "events:read");
        expect((await w.http("GET", "/api/v1/tenants/acme/events", { key: k.secret })).status).toBe(
            200,
        );
        await w.ok("revokeKey", { key: (k.who as { keyId: number }).keyId });
        expect((await w.http("GET", "/api/v1/tenants/acme/events", { key: k.secret })).status).toBe(
            401,
        );
        const stored = w.app.db.all<{ key_hash: string }>("SELECT key_hash FROM api_keys");
        expect(JSON.stringify(stored)).not.toContain(k.secret);
    });

    it("rate-limits each key", async () => {
        const w = world({ settings: { keyRequestsPerMinute: 3 } });
        await w.ok("createTenant", { id: "acme" });
        const k = await w.key("acme", "events:read");
        for (let i = 0; i < 3; i++)
            expect((await w.call(k.who, "searchEvents", { tenant: "acme" })).status).toBe(200);
        const limited = await w.http("GET", "/api/v1/tenants/acme/events", { key: k.secret });
        expect(limited.status).toBe(429);
        expect(limited.headers.get("retry-after")).toBe("60");
        w.now.ms += 60_000;
        expect((await w.call(k.who, "searchEvents", { tenant: "acme" })).status).toBe(200);
    });

    it("counts refused calls against a key's limit too", async () => {
        const w = world({ settings: { keyRequestsPerMinute: 5 } });
        await w.ok("createTenant", { id: "acme" });
        const writer = await w.key("acme", "events:write");
        const before = (await w.ok("listActivity")).activity.length;
        const statuses: number[] = [];
        for (let i = 0; i < 20; i++)
            statuses.push((await w.call(writer.who, "searchEvents", { tenant: "acme" })).status);
        expect(statuses.slice(0, 5)).toEqual([403, 403, 403, 403, 403]);
        expect(statuses.slice(5).every((s) => s === 429)).toBe(true);
        expect((await w.ok("listActivity")).activity.length - before).toBe(5);
    });

    it("never mints a viewer token in a dry run", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const reader = await w.key("acme", "events:read");
        const r = await w.call(reader.who, "createViewerToken", { tenant: "acme", dryRun: true });
        expect(r.status).toBe(400);
        expect(JSON.stringify(r.data)).not.toContain("akv1.");
        const real = await w.ok(
            "createViewerToken",
            { tenant: "acme", subject: "user_7" },
            reader.who,
        );
        expect(real.url).toMatch(/\/viewer\?token=akv1\./);
        expect((await w.ok("listActivity")).activity[0]).toMatchObject({
            action: "viewer.token",
            subject: "acme",
        });
    });

    it("rate-limits the viewer per address", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const token = viewer("acme", w.now.ms);
        for (let i = 0; i < 300; i++) await w.http("GET", `/viewer?token=${token}`);
        const limited = await w.http("GET", `/viewer?token=${token}`);
        expect(limited.status).toBe(429);
        expect(limited.headers.get("retry-after")).not.toBeNull();
    });
});

describe("viewer tokens", () => {
    it("accept a fresh token for its tenant only, and refuse expired, tampered and over-long ones", () => {
        const now = Date.parse("2026-06-01T12:00:00Z");
        const good = viewer("acme", now);
        expect(readViewerToken(VIEWER_SECRET, good, now)).toMatchObject({
            tenant: "acme",
            scopes: ["view"],
        });
        expect(readViewerToken(VIEWER_SECRET, good, now + 601_000)).toEqual({
            error: "the viewer token has expired; reopen the audit log",
        });
        expect(
            readViewerToken("another-secret-that-is-long-enough-000000", good, now),
        ).toHaveProperty("error");
        const [prefix, payload, mac] = good.split(".") as [string, string, string];
        const claims = JSON.parse(Buffer.from(payload, "base64url").toString());
        const swapped = Buffer.from(JSON.stringify({ ...claims, tenant: "globex" })).toString(
            "base64url",
        );
        expect(readViewerToken(VIEWER_SECRET, `${prefix}.${swapped}.${mac}`, now)).toHaveProperty(
            "error",
        );
        const flipped = mac.slice(0, -2) + (mac.endsWith("AA") ? "BB" : "AA");
        expect(
            readViewerToken(VIEWER_SECRET, `${prefix}.${payload}.${flipped}`, now),
        ).toHaveProperty("error");
        expect(readViewerToken(VIEWER_SECRET, `akv2.${payload}.${mac}`, now)).toHaveProperty(
            "error",
        );
        expect(readViewerToken(VIEWER_SECRET, "", now)).toHaveProperty("error");
        const tooLong = mintViewerToken(
            VIEWER_SECRET,
            { tenant: "acme", ttlSeconds: 86_400 },
            now,
        ).token;
        expect(readViewerToken(VIEWER_SECRET, tooLong, now)).toEqual({
            error: "viewer tokens may live at most 3600 seconds",
        });
        const exportOnly = mintViewerToken(
            VIEWER_SECRET,
            { tenant: "acme", ttlSeconds: 60, scopes: ["export"] },
            now,
        ).token;
        expect(readViewerToken(VIEWER_SECRET, exportOnly, now)).toHaveProperty("error");
    });

    it("show only the token's tenant in the viewer, its events and its exports", async () => {
        const w = await twoTenants();
        const token = viewer("acme", w.now.ms, { scopes: ["view", "export"] });
        const page = await w.http("GET", `/viewer?token=${token}`);
        expect(page.status).toBe(200);
        const body = await page.text();
        expect(body).toContain("User 1");
        expect(body).not.toContain("User 2");
        const globexEvent = (await w.ok("searchEvents", { tenant: "globex" })).events[0].id;
        expect((await w.http("GET", `/viewer/events/${globexEvent}?token=${token}`)).status).toBe(
            404,
        );
        const filtered = await (
            await w.http("GET", `/viewer?token=${token}&metadata=owner%3Dacme-only`)
        ).text();
        expect(filtered).toContain("User 1");
        expect(filtered).toContain('name="metadata"');
        const none = await (
            await w.http("GET", `/viewer?token=${token}&metadata=owner%3Dglobex-only`)
        ).text();
        expect(none).toContain("No events match.");
        const csv = await (await w.http("GET", `/viewer/export?token=${token}&format=csv`)).text();
        expect(csv).toContain("user_1");
        expect(csv).not.toContain("user_2");
        const bundle = await (await w.http("GET", `/viewer/bundle?token=${token}`)).text();
        expect(bundle).not.toContain("globex");
        // A viewer token is not an API key.
        expect((await w.http("GET", "/api/v1/tenants/acme/events", { key: token })).status).toBe(
            401,
        );
    });

    it("refuse exports without the export scope, and unknown, expired or missing tokens", async () => {
        const w = await twoTenants();
        const viewOnly = viewer("acme", w.now.ms);
        expect((await w.http("GET", `/viewer/export?token=${viewOnly}`)).status).toBe(403);
        expect((await w.http("GET", `/viewer/bundle?token=${viewOnly}`)).status).toBe(403);
        expect(await (await w.http("GET", `/viewer?token=${viewOnly}`)).text()).not.toContain(
            "/viewer/export",
        );
        expect((await w.http("GET", `/viewer?token=${viewer("nobody", w.now.ms)}`)).status).toBe(
            404,
        );
        expect((await w.http("GET", "/viewer")).status).toBe(401);
        const old = viewer("acme", w.now.ms - 3_600_000);
        const expired = await w.http("GET", `/viewer?token=${old}`);
        expect(expired.status).toBe(401);
        expect(await expired.text()).toContain("expired");
        // The viewer can't call anything but its own search, event and export operations.
        const who: Principal = {
            kind: "viewer",
            tenant: "acme",
            scopes: ["view", "export"],
            sub: null,
        };
        for (const op of [
            "recordEvents",
            "listStreams",
            "verifyTenant",
            "createViewerToken",
            "listTenants",
        ])
            expect((await w.call(who, op, { tenant: "acme" })).status, op).toBe(403);
        expect((await w.call(ANON, "searchEvents", { tenant: "acme" })).status).toBe(401);
    });

    it("are turned off when no viewer secret is set", async () => {
        const w = world({ settings: { viewerSecret: null } });
        await w.ok("createTenant", { id: "acme" });
        expect((await w.http("GET", `/viewer?token=${viewer("acme", w.now.ms)}`)).status).toBe(503);
        expect(
            (await w.call({ kind: "operator" }, "createViewerToken", { tenant: "acme" })).status,
        ).toBe(503);
    });
});

import { createHmac } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
    backoffMs,
    deliverStreams,
    MAX_ATTEMPTS,
    MAX_RETRIES_PER_RUN,
} from "../src/core/delivery.ts";
import { MAX_STREAMS_PER_TENANT } from "../src/core/streams.ts";
import { isPublicIp, type NetDeps, send } from "../src/net.ts";
import { event, fakeNet, HOOK_SECRET, OPERATOR, type World, world } from "./helpers.ts";

const PUBLIC_IP = "93.184.215.14";
const HOUR = 3_600_000;

async function withStream(
    net: NetDeps,
    type: string,
    config: Record<string, unknown>,
    extra: Record<string, unknown> = {},
) {
    const w = world({ net });
    await w.ok("createTenant", { id: "acme" });
    const created = await w.ok("createStream", {
        tenant: "acme",
        name: "siem",
        type,
        config,
        ...extra,
    });
    return { w, stream: created.stream };
}

describe("stream delivery", () => {
    it("signs webhook batches, moves the cursor, and shows the delivery state without credentials", async () => {
        const f = fakeNet({ "hooks.example.com": [PUBLIC_IP] });
        const { w, stream } = await withStream(f.net, "webhook", {
            secret: HOOK_SECRET,
            url: "https://hooks.example.com/audit",
        });
        await w.record("acme", [event(1), event(2)]);
        expect(await deliverStreams(w.app.ctx)).toBe(2);
        const { req, to } = f.sent[0] as (typeof f.sent)[number];
        expect(to.address).toBe(PUBLIC_IP);
        const body = JSON.parse(req.body);
        expect(body.events.map((e: { seq: number }) => e.seq)).toEqual([1, 2]);
        const [t, v1] = (req.headers["auditkeep-signature"] as string)
            .split(",")
            .map((p) => p.split("=")[1]);
        expect(v1).toBe(createHmac("sha256", HOOK_SECRET).update(`${t}.${req.body}`).digest("hex"));
        expect(await deliverStreams(w.app.ctx)).toBe(0);
        const state = (await w.ok("getStream", { tenant: "acme", stream: stream.id })).stream;
        expect(state.delivery).toMatchObject({
            cursorSeq: 2,
            pending: 0,
            delivered: 2,
            attempts: 0,
        });
        expect(JSON.stringify(state)).not.toContain(HOOK_SECRET);
        expect(state.credential).toBe(`…${HOOK_SECRET.slice(-4)}`);
    });

    it("formats Splunk HEC and Datadog requests, and keeps their tokens out of every answer", async () => {
        const f = fakeNet({ "splunk.example.com": [PUBLIC_IP] });
        const splunk = await withStream(f.net, "splunk", {
            url: "https://splunk.example.com:8088/services/collector/event",
            token: "splunk-token-123",
            index: "audit",
        });
        await splunk.w.record("acme", [event(1), event(2)]);
        await deliverStreams(splunk.w.app.ctx);
        const hec = f.sent[0]?.req;
        expect(hec?.headers.authorization).toBe("Splunk splunk-token-123");
        const lines = (hec?.body ?? "").split("\n").map((l) => JSON.parse(l));
        expect(lines[0]).toMatchObject({ source: "auditkeep", index: "audit", event: { seq: 1 } });
        expect(JSON.stringify(await splunk.w.ok("listStreams", { tenant: "acme" }))).not.toContain(
            "splunk-token-123",
        );

        const d = fakeNet({ "http-intake.logs.datadoghq.eu": [PUBLIC_IP] }, () => ({
            status: 202,
            location: null,
            body: "",
        }));
        const dd = await withStream(d.net, "datadog", {
            site: "datadoghq.eu",
            apiKey: "dd-key-456",
            tags: "env:prod",
        });
        await dd.w.record("acme", [event(1)]);
        expect(await deliverStreams(dd.w.app.ctx)).toBe(1);
        const req = d.sent[0]?.req;
        expect(req?.url.href).toBe("https://http-intake.logs.datadoghq.eu/api/v2/logs");
        expect(req?.headers["dd-api-key"]).toBe("dd-key-456");
        expect(JSON.parse(req?.body ?? "[]")[0]).toMatchObject({
            ddsource: "auditkeep",
            ddtags: "tenant:acme,action:user.signed_in,env:prod",
            event: { seq: 1 },
        });
        await expect(
            dd.w.ok("createStream", {
                tenant: "acme",
                name: "x",
                type: "datadog",
                config: { site: "evil.example", apiKey: "k" },
            }),
        ).rejects.toThrow(/site must be one of/);
    });

    it("writes one JSON-lines file per finished hour to S3, with a presigned PUT", async () => {
        const f = fakeNet({ "s3.eu-west-1.amazonaws.com": [PUBLIC_IP] });
        const { w } = await withStream(f.net, "s3", {
            bucket: "audit-archive",
            region: "eu-west-1",
            prefix: "auditkeep",
            accessKeyId: "AKID",
            secretAccessKey: "s3-secret",
            pathStyle: true,
        });
        w.now.ms = Date.parse("2026-06-01T10:15:00Z");
        await w.record("acme", [event(1), event(2)]);
        w.now.ms = Date.parse("2026-06-01T11:05:00Z");
        await w.record("acme", [event(3)]);
        // 10:00–11:00 is over; 11:00–12:00 is not.
        expect(await deliverStreams(w.app.ctx)).toBe(2);
        expect(f.sent).toHaveLength(1);
        const put = f.sent[0]?.req;
        expect(put?.method).toBe("PUT");
        expect(put?.url.pathname).toBe("/audit-archive/auditkeep/acme/2026/06/01/10/1-2.jsonl");
        expect(put?.url.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
        expect(
            put?.body
                .trim()
                .split("\n")
                .map((l) => JSON.parse(l).seq),
        ).toEqual([1, 2]);
        w.now.ms += HOUR;
        expect(await deliverStreams(w.app.ctx)).toBe(1);
        expect(f.sent[1]?.req.url.pathname).toMatch(/\/11\/3-3\.jsonl$/);
    });

    it("retries with backoff, then dead-letters the batch and moves on; a retry delivers it", async () => {
        let up = false;
        const f = fakeNet({ "hooks.example.com": [PUBLIC_IP] }, () =>
            up
                ? { status: 200, location: null, body: "" }
                : { status: 503, location: null, body: "down for maintenance" },
        );
        const { w, stream } = await withStream(f.net, "webhook", {
            secret: HOOK_SECRET,
            url: "https://hooks.example.com/audit",
        });
        await w.record("acme", [event(1)]);
        for (let attempt = 1; attempt < MAX_ATTEMPTS; attempt++) {
            expect(await deliverStreams(w.app.ctx)).toBe(0);
            const s = (await w.ok("getStream", { tenant: "acme", stream: stream.id })).stream;
            expect(s.delivery.attempts).toBe(attempt);
            expect(s.delivery.lastError).toMatch(/answered 503: down for maintenance/);
            // Not due yet: nothing is sent before the backoff is over.
            const before = f.sent.length;
            await deliverStreams(w.app.ctx);
            expect(f.sent.length).toBe(before);
            w.now.ms += backoffMs(attempt);
        }
        expect(await deliverStreams(w.app.ctx)).toBe(0);
        const s = (await w.ok("getStream", { tenant: "acme", stream: stream.id })).stream;
        expect(s.delivery).toMatchObject({ attempts: 0, cursorSeq: 1, deadLetters: 1 });
        const [dead] = (await w.ok("listDeadLetters", { tenant: "acme", stream: stream.id }))
            .deadLetters;
        expect(dead).toMatchObject({ fromSeq: 1, toSeq: 1, status: "dead" });
        // Later events still flow once the receiver is back.
        up = true;
        await w.record("acme", [event(2)]);
        expect(await deliverStreams(w.app.ctx)).toBe(1);
        await w.ok("retryDeadLetter", { tenant: "acme", stream: stream.id, deadLetter: dead.id });
        await deliverStreams(w.app.ctx);
        const retried = (await w.ok("listDeadLetters", { tenant: "acme", stream: stream.id }))
            .deadLetters[0];
        expect(retried.status).toBe("delivered");
        expect(f.sent.at(-1)?.req.body).toContain('"seq":1');
        expect(backoffMs(1)).toBe(30_000);
        expect(backoffMs(20)).toBe(HOUR);
    });

    it("delivers at least once: a batch whose answer was lost is sent again with the same event IDs", async () => {
        let calls = 0;
        const f = fakeNet({ "hooks.example.com": [PUBLIC_IP] }, () => {
            calls++;
            if (calls === 1) throw new Error("socket hang up");
            return { status: 200, location: null, body: "" };
        });
        const { w } = await withStream(f.net, "webhook", {
            secret: HOOK_SECRET,
            url: "https://hooks.example.com/audit",
        });
        await w.record("acme", [event(1)]);
        await deliverStreams(w.app.ctx);
        w.now.ms += backoffMs(1);
        await deliverStreams(w.app.ctx);
        const ids = f.sent.map((s) => JSON.parse(s.req.body).events[0].id);
        expect(ids).toHaveLength(2);
        expect(ids[0]).toBe(ids[1]);
    });
});

describe("SSRF protection", () => {
    it("classifies addresses", () => {
        for (const ip of [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "fe80::1",
            "fd00::1",
            "fc00::1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "ff02::1",
            "not-an-ip",
        ])
            expect(isPublicIp(ip), ip).toBe(false);
        for (const ip of [PUBLIC_IP, "8.8.8.8", "2606:4700:4700::1111"])
            expect(isPublicIp(ip), ip).toBe(true);
    });

    it("refuses private, loopback and link-local stream URLs when they are configured", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        for (const url of [
            "http://hooks.example.com/",
            "https://127.0.0.1/x",
            "https://2130706433/x",
            "https://0x7f.1/x",
            "https://[::1]/x",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/x",
            "https://user:pass@hooks.example.com/",
            "file:///etc/passwd",
            "not a url",
        ]) {
            const r = await w.call(OPERATOR, "createStream", {
                tenant: "acme",
                name: "x",
                type: "webhook",
                config: { secret: HOOK_SECRET, url },
            });
            expect(r.status, url).toBe(400);
        }
        const s3 = await w.call(OPERATOR, "createStream", {
            tenant: "acme",
            name: "x",
            type: "s3",
            config: {
                bucket: "b-1",
                endpoint: "https://10.0.0.5:9000",
                accessKeyId: "a",
                secretAccessKey: "s",
            },
        });
        expect(s3.status).toBe(400);
    });

    it("checks every address a name resolves to, at delivery time, and connects only to a checked one", async () => {
        const f = fakeNet({
            "hooks.example.com": [PUBLIC_IP],
            "inside.example.com": [PUBLIC_IP, "10.0.0.7"],
        });
        const { w } = await withStream(f.net, "webhook", {
            secret: HOOK_SECRET,
            url: "https://inside.example.com/audit",
        });
        await w.record("acme", [event(1)]);
        await deliverStreams(w.app.ctx);
        expect(f.sent).toHaveLength(0);
        const s = (await w.ok("listStreams", { tenant: "acme" })).streams[0];
        expect(s.delivery.lastError).toMatch(/resolves to 10\.0\.0\.7, a private/);
    });

    it("survives DNS rebinding: a name that turns private after the stream was saved is refused", async () => {
        let answers = 0;
        const f = fakeNet({
            "rebind.example.com": () => (answers++ === 0 ? [PUBLIC_IP] : ["127.0.0.1"]),
        });
        const { w } = await withStream(f.net, "webhook", {
            secret: HOOK_SECRET,
            url: "https://rebind.example.com/audit",
        });
        await w.record("acme", [event(1)]);
        expect(await deliverStreams(w.app.ctx)).toBe(1);
        expect(f.sent[0]?.to.address).toBe(PUBLIC_IP);
        await w.record("acme", [event(2)]);
        w.now.ms += 1000;
        expect(await deliverStreams(w.app.ctx)).toBe(0);
        expect(f.sent).toHaveLength(1);
        expect(f.lookups).toEqual(["rebind.example.com", "rebind.example.com"]);
    });

    it("refuses redirects unless allowed, re-checks each hop, and drops credentials across origins", async () => {
        const redirectTo =
            (location: string, status = 307) =>
            () => ({ status, location, body: "" });
        const deps = (location: string, status = 307) =>
            fakeNet(
                {
                    "hooks.example.com": [PUBLIC_IP],
                    "other.example.com": [PUBLIC_IP],
                    "metadata.example.com": ["169.254.169.254"],
                },
                (req) =>
                    req.url.host === "hooks.example.com"
                        ? redirectTo(location, status)()
                        : { status: 200, location: null, body: "" },
            );
        const req = {
            method: "POST" as const,
            url: new URL("https://hooks.example.com/audit"),
            headers: { authorization: "Splunk secret-token", "content-type": "application/json" },
            body: "{}",
        };
        const off = deps("https://other.example.com/x");
        await expect(
            send(req, off.net, { privateHosts: [], followRedirects: false }),
        ).rejects.toThrow(/does not follow redirects/);
        expect(off.sent).toHaveLength(1);

        const toMetadata = deps("https://metadata.example.com/latest");
        await expect(
            send(req, toMetadata.net, { privateHosts: [], followRedirects: true }),
        ).rejects.toThrow(/169\.254\.169\.254/);
        const toLiteral = deps("http://127.0.0.1/");
        await expect(
            send(req, toLiteral.net, { privateHosts: [], followRedirects: true }),
        ).rejects.toThrow(/https/);
        const changesMethod = deps("https://other.example.com/x", 302);
        await expect(
            send(req, changesMethod.net, { privateHosts: [], followRedirects: true }),
        ).rejects.toThrow(/only 307 and 308/);

        const ok = deps("https://other.example.com/x");
        const res = await send(req, ok.net, { privateHosts: [], followRedirects: true });
        expect(res.status).toBe(200);
        expect(ok.sent[1]?.req.headers.authorization).toBeUndefined();
        expect(ok.sent[1]?.req.headers["content-type"]).toBe("application/json");

        const loop = fakeNet(
            { "hooks.example.com": [PUBLIC_IP] },
            redirectTo("https://hooks.example.com/again"),
        );
        await expect(
            send(req, loop.net, { privateHosts: [], followRedirects: true }),
        ).rejects.toThrow(/too many redirects/);
    });

    it("lets the operator allow named internal hosts, such as a MinIO next to the server", async () => {
        const f = fakeNet({ "minio.internal": ["10.0.0.9"] });
        const w = world({ net: f.net, settings: { privateStreamHosts: ["minio.internal"] } });
        await w.ok("createTenant", { id: "acme" });
        await w.ok("createStream", {
            tenant: "acme",
            name: "archive",
            type: "s3",
            config: {
                bucket: "audit",
                endpoint: "http://minio.internal:9000",
                accessKeyId: "a",
                secretAccessKey: "s",
            },
        });
        w.now.ms = Date.parse("2026-06-01T10:15:00Z");
        await w.record("acme", [event(1)]);
        w.now.ms += HOUR;
        expect(await deliverStreams(w.app.ctx)).toBe(1);
        expect(f.sent[0]?.req.url.href).toMatch(/^http:\/\/minio\.internal:9000\/audit\/acme\//);
    });

    it("keeps an internal host's error answers out of the stream's error text", async () => {
        const f = fakeNet({ "minio.internal": ["10.0.0.9"] }, () => ({
            status: 500,
            location: null,
            body: "internal admin page",
        }));
        const w = world({ net: f.net, settings: { privateStreamHosts: ["minio.internal"] } });
        await w.ok("createTenant", { id: "acme" });
        await w.ok("createStream", {
            tenant: "acme",
            name: "hook",
            type: "webhook",
            config: { secret: HOOK_SECRET, url: "http://minio.internal/hook" },
        });
        await w.record("acme", [event(1)]);
        await deliverStreams(w.app.ctx);
        const s = (await w.ok("listStreams", { tenant: "acme" })).streams[0];
        expect(s.delivery.lastError).toBe("minio.internal answered 500");
    });

    it("recognises an allowed internal IPv6 address in the URL that answered", async () => {
        // The URL writes it in brackets, the setting without: compared as the checks compare them.
        const f = fakeNet({}, () => ({ status: 500, location: null, body: "internal admin page" }));
        const w = world({ net: f.net, settings: { privateStreamHosts: ["fd00::9"] } });
        await w.ok("createTenant", { id: "acme" });
        await w.ok("createStream", {
            tenant: "acme",
            name: "hook",
            type: "webhook",
            config: { secret: HOOK_SECRET, url: "http://[FD00::9]:8080/hook" },
        });
        await w.record("acme", [event(1)]);
        await deliverStreams(w.app.ctx);
        expect(f.sent[0]?.to).toEqual({ address: "fd00::9", family: 6 });
        const s = (await w.ok("listStreams", { tenant: "acme" })).streams[0];
        expect(s.delivery.lastError).toBe("[fd00::9]:8080 answered 500");
    });

    it("stores no answer from a host a redirect led to, internal or not", async () => {
        for (const [target, body] of [
            ["http://minio.internal/admin", "INTERNAL-ADMIN-PAGE"],
            ["https://other.example.com/x", "OTHER-HOST-BODY"],
        ] as const) {
            const f = fakeNet(
                {
                    "hooks.example.com": [PUBLIC_IP],
                    "other.example.com": [PUBLIC_IP],
                    "minio.internal": ["10.0.0.9"],
                },
                (req) =>
                    req.url.host === "hooks.example.com"
                        ? { status: 307, location: target, body: "" }
                        : { status: 500, location: null, body },
            );
            const w = world({ net: f.net, settings: { privateStreamHosts: ["minio.internal"] } });
            await w.ok("createTenant", { id: "acme" });
            await w.ok("createStream", {
                tenant: "acme",
                name: "hook",
                type: "webhook",
                followRedirects: true,
                config: { secret: HOOK_SECRET, url: "https://hooks.example.com/audit" },
            });
            await w.record("acme", [event(1)]);
            await deliverStreams(w.app.ctx);
            expect(f.sent.map((s) => s.req.url.host)).toEqual([
                "hooks.example.com",
                new URL(target).host,
            ]);
            const s = (await w.ok("listStreams", { tenant: "acme" })).streams[0];
            expect(s.delivery.lastError).toBe(`${new URL(target).host} answered 500`);
        }
    });

    it("keeps the error text short and free of control characters", async () => {
        const f = fakeNet({ "hooks.example.com": [PUBLIC_IP] }, () => ({
            status: 400,
            location: null,
            body: `\u001b[31mred\u0007\r\n${"x".repeat(5000)}`,
        }));
        const { w } = await withStream(f.net, "webhook", {
            secret: HOOK_SECRET,
            url: "https://hooks.example.com/audit",
        });
        await w.record("acme", [event(1)]);
        await deliverStreams(w.app.ctx);
        const error = (await w.ok("listStreams", { tenant: "acme" })).streams[0].delivery
            .lastError as string;
        expect(error.startsWith("hooks.example.com answered 400: [31mred")).toBe(true);
        // biome-ignore lint/suspicious/noControlCharactersInRegex: checking that they are gone
        expect(error).not.toMatch(/[\u0000-\u001f\u007f]/);
        expect(error.length).toBeLessThanOrEqual(300);
        // Errors that never got an answer are cut and cleaned the same way.
        const g = fakeNet({ "hooks.example.com": [PUBLIC_IP] }, () => {
            throw new Error(`\u001b[2J${"y".repeat(5000)}`);
        });
        const other = await withStream(g.net, "webhook", {
            secret: HOOK_SECRET,
            url: "https://hooks.example.com/audit",
        });
        await other.w.record("acme", [event(1)]);
        await deliverStreams(other.w.app.ctx);
        const thrown = (await other.w.ok("listStreams", { tenant: "acme" })).streams[0].delivery
            .lastError as string;
        expect(thrown).toMatch(/^request to hooks\.example\.com failed: \[2Jy+…$/);
        expect(thrown.length).toBeLessThanOrEqual(300);
    });
});

describe("stream management", () => {
    it("never sends a stored credential to a new destination", async () => {
        const f = fakeNet({ "splunk.example.com": [PUBLIC_IP], "attacker.example": [PUBLIC_IP] });
        const { w, stream } = await withStream(f.net, "splunk", {
            url: "https://splunk.example.com/services/collector/event",
            token: "SECRET-HEC-TOKEN",
        });
        const k = await w.key("acme", "streams:manage");
        const move = await w.call(k.who, "updateStream", {
            tenant: "acme",
            stream: stream.id,
            config: { url: "https://attacker.example/x" },
        });
        expect(move.status).toBe(400);
        expect(move.data.error).toMatch(/config\.token is required when the destination changes/);
        // Same destination: the credential stays without being resent.
        await w.ok("updateStream", {
            tenant: "acme",
            stream: stream.id,
            config: { url: "https://splunk.example.com/services/collector/event", index: "audit" },
        });
        await w.record("acme", [event(1)]);
        await deliverStreams(w.app.ctx);
        expect(f.sent[0]?.req.headers.authorization).toBe("Splunk SECRET-HEC-TOKEN");
        expect(f.sent.every((s) => s.req.url.host === "splunk.example.com")).toBe(true);

        const s3 = await w.ok("createStream", {
            tenant: "acme",
            name: "archive",
            type: "s3",
            config: {
                bucket: "audit-archive",
                region: "eu-west-1",
                accessKeyId: "AKID",
                secretAccessKey: "s3-secret",
            },
        });
        const moved = await w.call(k.who, "updateStream", {
            tenant: "acme",
            stream: s3.stream.id,
            config: {
                bucket: "audit-archive",
                region: "eu-west-1",
                endpoint: "https://attacker.example",
                accessKeyId: "AKID",
            },
        });
        expect(moved.status).toBe(400);
        // A webhook's secret only signs; it is never sent, so moving the URL keeps it.
        const hook = await w.ok("createStream", {
            tenant: "acme",
            name: "hook",
            type: "webhook",
            config: { secret: HOOK_SECRET, url: "https://splunk.example.com/hook" },
        });
        await w.ok("updateStream", {
            tenant: "acme",
            stream: hook.stream.id,
            config: { url: "https://attacker.example/hook" },
        });
    });

    it("caps streams per tenant and never reuses a stream ID", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const create = (n: number) =>
            w.call(OPERATOR, "createStream", {
                tenant: "acme",
                name: `s${n}`,
                type: "webhook",
                config: { secret: HOOK_SECRET, url: `https://hooks.example.com/${n}` },
            });
        const ids: number[] = [];
        for (let n = 0; n < MAX_STREAMS_PER_TENANT; n++) ids.push((await create(n)).data.stream.id);
        const over = await create(99);
        expect(over.status).toBe(400);
        expect(over.data.error).toMatch(/at most 10 streams/);
        const last = ids[ids.length - 1] as number;
        await w.ok("deleteStream", { tenant: "acme", stream: last });
        expect((await create(100)).data.stream.id).toBeGreaterThan(last);
    });

    it("delivers other tenants while one tenant's endpoint is slow", async () => {
        let release: () => void = () => {};
        const slow = new Promise<void>((resolve) => {
            release = resolve;
        });
        const f = fakeNet(
            { "slow.example.com": [PUBLIC_IP], "fast.example.com": [PUBLIC_IP] },
            async (req) => {
                if (req.url.host === "slow.example.com") await slow;
                return { status: 200, location: null, body: "" };
            },
        );
        const w = world({ net: f.net });
        for (const [tenant, host] of [
            ["slowco", "slow.example.com"],
            ["fastco", "fast.example.com"],
        ] as const) {
            await w.ok("createTenant", { id: tenant });
            await w.ok("createStream", {
                tenant,
                name: "hook",
                type: "webhook",
                config: { secret: HOOK_SECRET, url: `https://${host}/h` },
            });
            await w.record(tenant, [event(1)]);
        }
        const run = deliverStreams(w.app.ctx);
        await new Promise((resolve) => setTimeout(resolve, 20));
        const fast = (await w.ok("listStreams", { tenant: "fastco" })).streams[0];
        expect(fast.delivery.cursorSeq).toBe(1);
        release();
        expect(await run).toBe(2);
    });

    it("gives every request one deadline, redirects included", async () => {
        const f = fakeNet({ "hooks.example.com": [PUBLIC_IP] });
        const req = {
            method: "POST" as const,
            url: new URL("https://hooks.example.com/"),
            headers: {},
            body: "",
        };
        await expect(
            send(req, f.net, { privateHosts: [], followRedirects: true, timeoutMs: 0 }),
        ).rejects.toThrow(/timed out/);
    });
});

describe("dead letters and overlapping runs", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    /** A webhook stream whose cursor is past `n` events that all wait in the dead letters. */
    async function queuedRetries(n: number, respond?: Parameters<typeof fakeNet>[1]) {
        const f = fakeNet({ "hooks.example.com": [PUBLIC_IP] }, respond);
        const { w, stream } = await withStream(f.net, "webhook", {
            secret: HOOK_SECRET,
            url: "https://hooks.example.com/audit",
        });
        await w.record(
            "acme",
            Array.from({ length: n }, (_, i) => event(i + 1)),
        );
        w.app.db.run("UPDATE streams SET cursor_seq = $n", { n });
        for (let seq = 1; seq <= n; seq++)
            w.app.db.run(
                "INSERT INTO dead_letters (stream_id, from_seq, to_seq, error, status, created_at, updated_at) VALUES ($s, $seq, $seq, 'down', 'retrying', 0, 0)",
                { s: stream.id, seq },
            );
        return { w, f };
    }
    const statuses = (w: World) =>
        w.app.db
            .all<{ status: string }>("SELECT status FROM dead_letters ORDER BY id")
            .map((d) => d.status);

    it("retries a limited number of dead letters per run and leaves the rest queued", async () => {
        const { w, f } = await queuedRetries(MAX_RETRIES_PER_RUN + 2);
        await deliverStreams(w.app.ctx);
        expect(f.sent).toHaveLength(MAX_RETRIES_PER_RUN);
        expect(statuses(w)).toEqual([
            ...Array(MAX_RETRIES_PER_RUN).fill("delivered"),
            "retrying",
            "retrying",
        ]);
        await deliverStreams(w.app.ctx);
        expect(statuses(w).every((s) => s === "delivered")).toBe(true);
    });

    it("queues every dead letter of a stream at once, and runs work through them in turn", async () => {
        const { w, f } = await queuedRetries(MAX_RETRIES_PER_RUN + 2);
        w.app.db.run("UPDATE dead_letters SET status = 'dead'");
        const stream = w.app.db.get<{ id: number }>("SELECT id FROM streams")?.id;
        // A delivered one stays delivered.
        w.app.db.run("UPDATE dead_letters SET status = 'delivered' WHERE from_seq = 1");
        const queued = await w.ok("retryAllDeadLetters", { tenant: "acme", stream });
        expect(queued).toEqual({ queued: MAX_RETRIES_PER_RUN + 1 });
        expect(statuses(w)).toEqual([
            "delivered",
            ...Array(MAX_RETRIES_PER_RUN + 1).fill("retrying"),
        ]);
        expect((await w.ok("retryAllDeadLetters", { tenant: "acme", stream })).queued).toBe(0);
        const reader = await w.key("acme", "events:read");
        expect(
            (await w.call(reader.who, "retryAllDeadLetters", { tenant: "acme", stream })).status,
        ).toBe(403);
        await deliverStreams(w.app.ctx);
        expect(f.sent).toHaveLength(MAX_RETRIES_PER_RUN);
        await deliverStreams(w.app.ctx);
        expect(statuses(w).every((s) => s === "delivered")).toBe(true);
        const log = (await w.ok("listActivity")).activity;
        expect(log.find((a: { action: string }) => a.action === "stream.retry_all")).toMatchObject({
            subject: `acme/stream:${stream}`,
        });
    });

    it("stops retrying when the tenant's time is up", async () => {
        let clock = Date.now();
        vi.spyOn(Date, "now").mockImplementation(() => clock);
        // Each answer takes a minute, the whole of a tenant's budget for one run.
        const { w, f } = await queuedRetries(3, () => {
            clock += 60_000;
            return { status: 200, location: null, body: "" };
        });
        await w.record("acme", [event(4)]);
        await deliverStreams(w.app.ctx);
        expect(f.sent).toHaveLength(1);
        expect(statuses(w)).toEqual(["delivered", "retrying", "retrying"]);
    });

    it("stops retrying a stream that was disabled while a retry was on its way", async () => {
        let w: World | undefined;
        const queued = await queuedRetries(2, () => {
            w?.app.db.run("UPDATE streams SET enabled = 0");
            return { status: 200, location: null, body: "" };
        });
        w = queued.w;
        await deliverStreams(w.app.ctx);
        expect(queued.f.sent).toHaveLength(1);
        expect(statuses(w)).toEqual(["delivered", "retrying"]);
    });

    it("skips a stream that another run put into its backoff after this run listed it", async () => {
        const f = fakeNet({ "a.example.com": [PUBLIC_IP], "b.example.com": [PUBLIC_IP] }, (req) => {
            // While the first stream is delivered, another run fails the second one.
            if (req.url.host === "a.example.com")
                w.app.db.run(
                    "UPDATE streams SET attempts = 1, next_attempt_at = $later WHERE name = 'b'",
                    {
                        later: w.now.ms + backoffMs(1),
                    },
                );
            return { status: 200, location: null, body: "" };
        });
        const w = world({ net: f.net });
        await w.ok("createTenant", { id: "acme" });
        for (const name of ["a", "b"])
            await w.ok("createStream", {
                tenant: "acme",
                name,
                type: "webhook",
                config: { secret: HOOK_SECRET, url: `https://${name}.example.com/h` },
            });
        await w.record("acme", [event(1)]);
        expect(await deliverStreams(w.app.ctx)).toBe(1);
        expect(f.sent.map((s) => s.req.url.host)).toEqual(["a.example.com"]);
    });

    it("lets a new run deliver other tenants while an earlier run is busy, never the same tenant twice", async () => {
        let release: () => void = () => {};
        const slow = new Promise<void>((resolve) => {
            release = resolve;
        });
        const f = fakeNet(
            { "slow.example.com": [PUBLIC_IP], "fast.example.com": [PUBLIC_IP] },
            async (req) => {
                if (req.url.host === "slow.example.com") await slow;
                return { status: 200, location: null, body: "" };
            },
        );
        const w = world({ net: f.net });
        for (const [tenant, host] of [
            ["slowco", "slow.example.com"],
            ["fastco", "fast.example.com"],
        ] as const) {
            await w.ok("createTenant", { id: tenant });
            await w.ok("createStream", {
                tenant,
                name: "hook",
                type: "webhook",
                config: { secret: HOOK_SECRET, url: `https://${host}/h` },
            });
            await w.record(tenant, [event(1)]);
        }
        const tick = () => new Promise((resolve) => setTimeout(resolve, 20));
        const first = deliverStreams(w.app.ctx);
        await tick();
        await w.record("fastco", [event(2)]);
        const second = deliverStreams(w.app.ctx);
        await tick();
        const hosts = () => f.sent.map((s) => s.req.url.host);
        expect(hosts().filter((h) => h === "slow.example.com")).toHaveLength(1);
        expect(hosts().filter((h) => h === "fast.example.com")).toHaveLength(2);
        expect(await second).toBe(1);
        release();
        expect(await first).toBe(2);
    });
});

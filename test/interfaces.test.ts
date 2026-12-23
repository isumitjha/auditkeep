import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import {
    AuditKeep,
    AuditKeepError,
    mintViewerToken,
    verifyWebhook,
} from "../sdk/typescript/auditkeep.ts";
import { restore } from "../src/backup.ts";
import { main } from "../src/cli.ts";
import { HttpClient, LocalClient, safeSegment } from "../src/client.ts";
import { ConfigError, loadConfig } from "../src/config.ts";
import { deliverStreams } from "../src/core/delivery.ts";
import { Db } from "../src/db.ts";
import { McpServer, serveStdio, TOOLS } from "../src/mcp.ts";
import { buildOpenApi } from "../src/openapi.ts";
import { OPERATIONS } from "../src/operations.ts";
import { readViewerToken } from "../src/viewer-token.ts";
import {
    type Answer,
    BASE,
    event,
    fakeNet,
    HOOK_SECRET,
    KEY,
    SIGNING,
    VIEWER_SECRET,
    world,
} from "./helpers.ts";

const VERSION = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
).version;

function cli(env: Record<string, string>) {
    const io = { out: "", err: "" };
    const run = (...argv: string[]) =>
        main(argv, { env, out: (t) => (io.out += t), err: (t) => (io.err += t) });
    return { io, run };
}

/** A fetch that answers from the server's handler, as a deployed server would. */
const handlerFetch =
    (w: ReturnType<typeof world>) => async (url: URL | string | Request, init?: RequestInit) =>
        w.app.web.handle(new Request(url, init), "198.51.100.7");

describe("CLI", () => {
    it("prints the version from package.json and the help", async () => {
        const { io, run } = cli({});
        expect(await run("--version")).toBe(0);
        expect(io.out).toBe(`${VERSION}\n`);
        expect(await run("help")).toBe(0);
        expect(io.out).toContain("auditkeep verify FILE");
        expect(await run("nonsense")).toBe(2);
        expect(await run("ops")).toBe(0);
        expect(io.out).toContain("record-events");
    });

    it("makes changes only with --yes, prints admin credentials once, and exports to stdout", async () => {
        const dir = mkdtempSync(join(tmpdir(), "auditkeep-cli-"));
        const { io, run } = cli({ AUDITKEEP_DATA_DIR: dir });
        expect(await run("create-tenant", "--id", "acme")).toBe(0);
        expect(io.err).toContain("Dry run");
        io.out = "";
        await run("list-tenants");
        expect(JSON.parse(io.out).tenants).toEqual([]);
        expect(await run("create-tenant", "--id", "acme", "--retention-days", "30", "--yes")).toBe(
            0,
        );
        io.out = "";
        await run("create-admin", "--email", "me@example.com", "--yes");
        const created = JSON.parse(io.out);
        expect(created.credentials.totpSecret).toMatch(/^[A-Z2-7]{32}$/);
        expect(io.err).toContain("not shown again");
        expect(statSync(join(dir, "auditkeep.db")).mode & 0o077).toBe(0);
        const events = JSON.stringify([event(1, { actor: { id: "u1", name: "=SUM(1)" } })]);
        expect(await run("record-events", "--tenant", "acme", "--events", events, "--yes")).toBe(0);
        expect(
            await run("record-events", "--tenant", "acme", "--events", "not json", "--yes"),
        ).toBe(1);
        expect(io.err).toContain("events must be JSON");
        io.out = "";
        expect(await run("export-events", "--tenant", "acme")).toBe(0);
        expect(io.out).toContain("'=SUM(1)");
        expect(await run("search-events", "--tenant", "../keys")).toBe(1);
    });

    it("prints a signing key the server accepts, and refuses to serve without one", async () => {
        const { io, run } = cli({});
        expect(await run("keygen")).toBe(0);
        const seed = /AUDITKEEP_SIGNING_KEY=(\S+)/.exec(io.out)?.[1] as string;
        const viewer = /AUDITKEEP_VIEWER_SECRET=(\S+)/.exec(io.out)?.[1] as string;
        const config = loadConfig({ AUDITKEEP_SIGNING_KEY: seed, AUDITKEEP_VIEWER_SECRET: viewer });
        expect(config.settings.signingKey?.asymmetricKeyType).toBe("ed25519");
        const dir = mkdtempSync(join(tmpdir(), "auditkeep-cli-"));
        const noKey = cli({ AUDITKEEP_DATA_DIR: dir });
        expect(await noKey.run("serve")).toBe(1);
        expect(noKey.io.err).toContain("AUDITKEEP_SIGNING_KEY is not set");
    });

    it("mints viewer links offline that the server accepts", async () => {
        const { io, run } = cli({
            AUDITKEEP_VIEWER_SECRET: VIEWER_SECRET,
            AUDITKEEP_BASE_URL: BASE,
        });
        expect(await run("viewer-token", "--tenant", "acme", "--ttl", "120", "--export")).toBe(0);
        const token = decodeURIComponent(new URL(io.out.trim()).searchParams.get("token") ?? "");
        expect(readViewerToken(VIEWER_SECRET, token, Date.now())).toMatchObject({
            tenant: "acme",
            scopes: ["view", "export"],
        });
        expect(await run("viewer-token", "--tenant", "acme", "--ttl", "86400")).toBe(2);
    });
});

describe("configuration", () => {
    it("refuses settings that would be unsafe or wrong", () => {
        expect(() => loadConfig({ AUDITKEEP_BASE_URL: "https://audit.example.com/path" })).toThrow(
            ConfigError,
        );
        expect(() => loadConfig({ AUDITKEEP_SIGNING_KEY: "short" })).toThrow(/Ed25519/);
        expect(() => loadConfig({ AUDITKEEP_VIEWER_SECRET: "short" })).toThrow(/at least 32/);
        expect(() => loadConfig({ AUDITKEEP_FRAME_ANCESTORS: "*" })).toThrow(/origins/);
        expect(() => loadConfig({ AUDITKEEP_PORT: "0" })).toThrow(/AUDITKEEP_PORT/);
        const c = loadConfig({
            AUDITKEEP_FRAME_ANCESTORS: "https://app.example.com https://admin.example.com",
            AUDITKEEP_STREAM_PRIVATE_HOSTS: "MinIO.internal",
            AUDITKEEP_SIGNING_KEY: SIGNING.seed,
        });
        expect(c.settings.frameAncestors).toEqual([
            "https://app.example.com",
            "https://admin.example.com",
        ]);
        expect(c.settings.privateStreamHosts).toEqual(["minio.internal"]);
        expect(c.host).toBe("127.0.0.1");
    });
});

describe("the API client", () => {
    it("refuses path values that are not one segment, before anything is sent", async () => {
        const sent: string[] = [];
        const c = new HttpClient("https://audit.example.com", "ak_x", async (url) => {
            sent.push(url.href);
            return new Response("{}");
        });
        for (const bad of ["", ".", "..", "a/b", "a\\b", "%2e%2e", "..%2fkeys"]) {
            const r = await c.call("searchEvents", { tenant: bad });
            expect(r.status, bad).toBe(400);
        }
        expect((await c.call("getEvent", { tenant: "acme", event: ".." })).status).toBe(400);
        expect(sent).toEqual([]);
        expect(safeSegment("org_01H.x-y")).toBe(true);
        await c.call("searchEvents", { tenant: "acme", action: "user.*" });
        expect(sent).toEqual([
            "https://audit.example.com/api/v1/tenants/acme/events?action=user.*",
        ]);
    });

    it("works against a server under a path, and reaches the right endpoint", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const k = await w.key("acme", "events:read events:write");
        const f = handlerFetch(w);
        const c = new HttpClient(BASE, k.secret, (url, init) => f(url, init));
        expect((await c.call("recordEvents", { tenant: "acme", events: [event(1)] })).status).toBe(
            201,
        );
        expect(
            ((await c.call("searchEvents", { tenant: "acme" })).data as Answer).events,
        ).toHaveLength(1);
        const local = new LocalClient(w.app.api);
        expect((await local.call("listTenants", {})).status).toBe(200);
    });
});

describe("MCP server", () => {
    it("offers only read-only tools", () => {
        expect(TOOLS.length).toBeGreaterThan(5);
        for (const op of TOOLS) {
            expect(op.method, op.name).toBe("GET");
            expect(op.secret).toBeUndefined();
            expect(op.file).toBeUndefined();
        }
        const names = new McpServer(new LocalClient(world().app.api)).tools().map((t) => t.name);
        expect(names).toContain("search_events");
        expect(names).not.toContain("record_events");
        expect(names).not.toContain("list_keys");
        expect(names).not.toContain("export_events");
    });

    it("rejects undeclared argument keys and path-like IDs, and answers over stdio", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        await w.record("acme", [event(1)]);
        const server = new McpServer(new LocalClient(w.app.api));
        const call = (args: unknown) =>
            server.handle({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/call",
                params: { name: "search_events", arguments: args },
            }) as Promise<Answer>;
        expect((await call({ tenant: "acme", sneaky: 1 })).error.message).toBe(
            "search_events has no argument sneaky",
        );
        expect((await call({ tenant: "acme", __proto__: { x: 1 } })).error).toBeUndefined();
        expect(
            (await call(JSON.parse('{"tenant":"acme","__proto__":{"x":1}}'))).error.message,
        ).toMatch(/no argument __proto__/);
        expect((await call({ tenant: "../keys" })).error.message).toMatch(/must be one ID/);
        expect((await call(["acme"])).error.message).toMatch(/must be an object/);
        const ok = await call({ tenant: "acme" });
        expect(JSON.parse(ok.result.content[0].text).events).toHaveLength(1);
        expect(
            (
                (await server.handle({
                    jsonrpc: "2.0",
                    id: 2,
                    method: "tools/call",
                    params: { name: "record_events" },
                })) as Answer
            ).error.code,
        ).toBe(-32602);

        const input = new PassThrough();
        const output = new PassThrough();
        let text = "";
        output.on("data", (c) => (text += c));
        const done = serveStdio(server, input, output);
        input.write(
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}\n',
        );
        input.write("not json\n");
        input.write("null\n");
        input.end('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
        await done;
        const [init, parse, invalid] = text
            .trim()
            .split("\n")
            .map((l) => JSON.parse(l));
        expect(init.result.serverInfo).toEqual({ name: "auditkeep", version: VERSION });
        expect(parse.error.code).toBe(-32700);
        expect(invalid.error.code).toBe(-32600);
    });
});

describe("OpenAPI", () => {
    it("matches the committed openapi.json and covers every operation", () => {
        const committed = JSON.parse(
            readFileSync(new URL("../openapi.json", import.meta.url), "utf8"),
        );
        expect(committed).toEqual(buildOpenApi());
        const ids = Object.values(committed.paths).flatMap((p) =>
            Object.values(p as object).map((o) => o.operationId),
        );
        expect(ids.sort()).toEqual(OPERATIONS.map((o) => o.name).sort());
    });
});

describe("backups", () => {
    it("restores without bringing back access taken away since: keys, credentials, sessions, streams", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        await w.ok("createTenant", { id: "gone" });
        const kept = await w.key("acme", "events:read");
        const revoked = await w.key("acme", "events:read");
        const deleted = await w.key("gone", "events:read");
        const admin = await w.ok("createKey", { label: "backend" });
        await w.ok("createAdmin", { email: "ops@example.com" });
        await w.ok("createAdmin", { email: "left@example.com" });
        const hook = (name: string) =>
            w.ok("createStream", {
                tenant: "acme",
                name,
                type: "webhook",
                config: { secret: HOOK_SECRET, url: `https://hooks.example.com/${name}` },
            });
        const same = (await hook("same")).stream.id;
        const changed = (await hook("changed")).stream.id;
        await hook("removed");
        await w.record("acme", [event(1)]);
        const file = join(w.dir, "backup.db");
        const { backup } = await import("../src/backup.ts");
        expect(backup(w.app.db, file).summary).toMatchObject({
            tenants: 2,
            events: 1,
            keys: 4,
            streams: 3,
        });
        expect(() => backup(w.app.db, file)).toThrow(/already exists/);
        expect(statSync(file).mode & 0o077).toBe(0);
        // After the backup: a key revoked, a tenant (and its key) deleted, an admin's credentials
        // reset, an admin removed, a stream moved, another deleted, and an admin session open.
        await w.ok("revokeKey", { key: (revoked.who as { keyId: number }).keyId });
        await w.ok("deleteTenant", { tenant: "gone", confirm: "gone" });
        const reset = await w.ok("resetAdmin", { email: "ops@example.com" });
        w.app.db.run("DELETE FROM admins WHERE email = 'left@example.com'");
        await w.ok("updateStream", {
            tenant: "acme",
            stream: changed,
            config: { url: "https://hooks.example.com/new" },
        });
        await w.ok("deleteStream", {
            tenant: "acme",
            stream: (await w.ok("listStreams", { tenant: "acme" })).streams[2].id,
        });
        const ops = w.app.db.get<{ id: number }>(
            "SELECT id FROM admins WHERE email = 'ops@example.com'",
        )?.id as number;
        w.app.ctx.auth.createSession(ops);
        const current = w.app.db.get<{ password_hash: string }>(
            "SELECT password_hash FROM admins WHERE id = $id",
            { id: ops },
        );
        w.app.db.close();
        const dbPath = join(w.dir, "auditkeep.db");
        const r = restore(dbPath, file, Date.now(), (p) => new Db(p));
        expect(r).toMatchObject({
            compared: true,
            keysRevoked: 2,
            keysActive: 2,
            streamsDisabled: 2,
        });
        expect(r.saved).toMatch(/before-restore/);
        const { openApp } = await import("../src/app.ts");
        const app = openApp({ dbPath, baseUrl: BASE });
        const status = async (key: string, tenant: string) =>
            (
                await app.web.handle(
                    new Request(`${BASE}/api/v1/tenants/${tenant}/events`, {
                        headers: { authorization: `Bearer ${key}` },
                    }),
                    "198.51.100.7",
                )
            ).status;
        expect(await status(kept.secret, "acme")).toBe(200);
        expect(await status(revoked.secret, "acme")).toBe(401);
        expect(await status(deleted.secret, "gone")).toBe(401);
        expect(await status(admin.secret, "acme")).toBe(200);
        expect(app.db.get("SELECT 1 FROM sessions")).toBeUndefined();
        const admins = app.db.all<{ email: string; password_hash: string; totp_secret: string }>(
            "SELECT email, password_hash, totp_secret FROM admins ORDER BY email",
        );
        expect(admins).toEqual([
            { email: "left@example.com", password_hash: "!", totp_secret: "!" },
            {
                email: "ops@example.com",
                password_hash: current?.password_hash,
                totp_secret: reset.credentials.totpSecret,
            },
        ]);
        const enabled = app.db.all<{ id: number; enabled: number }>(
            "SELECT id, enabled FROM streams ORDER BY id",
        );
        expect(enabled.find((s) => s.id === same)?.enabled).toBe(1);
        expect(enabled.filter((s) => s.enabled === 0)).toHaveLength(2);
        app.db.close();
        expect(() =>
            restore(dbPath, join(w.dir, "missing.db"), Date.now(), (p) => new Db(p)),
        ).toThrow(/does not exist/);
    });

    it("restores without undoing a legal hold or a longer retention set since", async () => {
        const w = world();
        for (const [id, retentionDays] of [
            ["held", 1],
            ["longer", 1],
            ["forever", 1],
            ["shorter", 30],
        ] as const) {
            await w.ok("createTenant", { id, retentionDays });
            await w.record(id, [event(1)]);
        }
        const file = join(w.dir, "backup.db");
        const { backup } = await import("../src/backup.ts");
        backup(w.app.db, file);
        await w.ok("updateTenant", { tenant: "held", legalHold: true });
        await w.ok("updateTenant", { tenant: "longer", retentionDays: 90 });
        await w.ok("updateTenant", { tenant: "forever", retentionDays: 0 });
        await w.ok("updateTenant", { tenant: "shorter", retentionDays: 7 });
        w.app.db.close();
        const dbPath = join(w.dir, "auditkeep.db");
        const r = restore(dbPath, file, Date.now(), (p) => new Db(p));
        expect(r.legalHoldsKept).toEqual(["held"]);
        const { openApp } = await import("../src/app.ts");
        const app = openApp({
            dbPath,
            baseUrl: BASE,
            now: () => w.now.ms + 2 * 86_400_000,
            settings: { signingKey: KEY },
        });
        expect(
            app.db.all(
                "SELECT id, retention_days AS days, legal_hold AS hold FROM tenants ORDER BY id",
            ),
        ).toEqual([
            { id: "forever", days: null, hold: 0 },
            { id: "held", days: 1, hold: 1 },
            { id: "longer", days: 90, hold: 0 },
            { id: "shorter", days: 30, hold: 0 },
        ]);
        // The retention run a restarted server does first deletes nothing they now keep.
        const run = await app.api.call({ kind: "operator" }, "local", "applyRetention", {});
        expect(run.data).toEqual({ deleted: [], refused: [] });
        app.db.close();
    });
});

describe("SDKs", () => {
    const python = spawnSync("python3", ["--version"]).status === 0;

    it("verify a real webhook delivery, and refuse tampered, stale or foreign ones", async () => {
        const f = fakeNet({ "hooks.example.com": ["93.184.215.14"] });
        const w = world({ net: f.net });
        await w.ok("createTenant", { id: "acme" });
        await w.ok("createStream", {
            tenant: "acme",
            name: "hook",
            type: "webhook",
            config: { url: "https://hooks.example.com/audit", secret: HOOK_SECRET },
        });
        await w.record("acme", [event(1)]);
        await deliverStreams(w.app.ctx);
        const { headers, body } = (f.sent[0] as (typeof f.sent)[number]).req;
        const header = headers["auditkeep-signature"] as string;
        const at = { nowMs: w.now.ms };
        const payload = verifyWebhook(HOOK_SECRET, header, body, at);
        expect(payload.tenant).toBe("acme");
        expect(payload.events).toHaveLength(1);
        const refused = (fn: () => unknown, message: RegExp) => expect(fn).toThrow(message);
        refused(
            () => verifyWebhook(HOOK_SECRET, header, body.replace('"acme"', '"globex"'), at),
            /does not match/,
        );
        refused(() => verifyWebhook(`${HOOK_SECRET}x`, header, body, at), /does not match/);
        refused(
            () => verifyWebhook(HOOK_SECRET, header, body, { nowMs: w.now.ms + 301_000 }),
            /too old/,
        );
        for (const bad of [
            undefined,
            "",
            "t=abc,v1=00",
            header.replace(/v1=\w+/, "v1=zz"),
            header.split(",")[1],
        ])
            refused(() => verifyWebhook(HOOK_SECRET, bad, body, at), /signature/);
        if (python) {
            const run = spawnSync(
                "python3",
                [
                    "-B",
                    "-c",
                    "import sys; from auditkeep import verify_webhook; " +
                        "print(verify_webhook(sys.argv[1], sys.argv[2], sys.argv[3].encode(), now=int(sys.argv[4]))['tenant'])",
                    HOOK_SECRET,
                    header,
                    body,
                    String(Math.floor(w.now.ms / 1000)),
                ],
                {
                    cwd: new URL("../sdk/python/", import.meta.url).pathname,
                    encoding: "utf8",
                    env: { PATH: process.env.PATH ?? "" },
                },
            );
            expect(run.stdout.trim(), run.stderr).toBe("acme");
        }
    });

    it("the TypeScript SDK records and searches, and refuses unsafe tenant IDs", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const k = await w.key("acme", "events:write events:read");
        const sdk = new AuditKeep({
            url: BASE,
            key: k.secret,
            fetch: handlerFetch(w) as typeof fetch,
        });
        const [recorded] = await sdk.record("acme", {
            action: "user.signed_in",
            actor: { id: "u1" },
            occurred_at: new Date(w.now.ms),
        });
        expect(recorded?.seq).toBe(1);
        expect((await sdk.search("acme", { action: "user.*" })).events).toHaveLength(1);
        for (const bad of ["", ".", "..", "a/b", "a\\b", "%2e"])
            await expect(sdk.search(bad)).rejects.toBeInstanceOf(AuditKeepError);
        await expect(sdk.search("globex")).rejects.toMatchObject({ status: 404 });
        const token = mintViewerToken(VIEWER_SECRET, { tenant: "acme", export: true }, w.now.ms);
        expect(readViewerToken(VIEWER_SECRET, token, w.now.ms)).toMatchObject({
            tenant: "acme",
            scopes: ["view", "export"],
        });
    });

    it.skipIf(!python)(
        "the Python SDK passes its tests and mints tokens the server accepts",
        () => {
            const dir = new URL("../sdk/python/", import.meta.url).pathname;
            const run = (args: string[]) =>
                spawnSync("python3", ["-B", ...args], {
                    cwd: dir,
                    encoding: "utf8",
                    timeout: 30_000,
                    env: { PATH: process.env.PATH ?? "" },
                });
            const tests = run(["-m", "unittest", "-q"]);
            expect(tests.status, tests.stderr).toBe(0);
            const now = Math.floor(Date.now() / 1000);
            const minted = run([
                "-c",
                `from auditkeep import mint_viewer_token; print(mint_viewer_token(${JSON.stringify(VIEWER_SECRET)}, "acme", 300, export=True, subject="py", now=${now}))`,
            ]);
            expect(minted.status, minted.stderr).toBe(0);
            expect(readViewerToken(VIEWER_SECRET, minted.stdout.trim(), now * 1000)).toEqual({
                tenant: "acme",
                exp: now + 300,
                scopes: ["view", "export"],
                sub: "py",
            });
        },
    );
});

import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { openApp } from "../src/app.ts";
import { backup } from "../src/backup.ts";
import { main } from "../src/cli.ts";
import { LocalClient } from "../src/client.ts";
import { ConfigError, loadConfig } from "../src/config.ts";
import { deliverStreams } from "../src/core/delivery.ts";
import { streamKeyProblem } from "../src/core/streams.ts";
import { McpServer } from "../src/mcp.ts";
import { open, seal } from "../src/secrets.ts";
import {
    type Answer,
    BASE,
    event,
    fakeNet,
    NO_NET,
    OPERATOR,
    SECRETS_KEY,
    SIGNING,
    world,
} from "./helpers.ts";

const CREDENTIALS = {
    webhook: "whsec_PLAINTEXT_webhook_0123456789abcdef",
    s3: "S3_PLAINTEXT_secret_access_key_0123456789",
    splunk: "SPLUNK-PLAINTEXT-hec-token-0123456789",
    datadog: "DATADOG_PLAINTEXT_api_key_0123456789ab",
};
const PLAIN = Object.values(CREDENTIALS);

const CONFIGS = {
    webhook: { url: "https://hooks.example.com/a", secret: CREDENTIALS.webhook },
    s3: {
        bucket: "audit-archive",
        region: "eu-west-1",
        accessKeyId: "AKID",
        secretAccessKey: CREDENTIALS.s3,
    },
    splunk: {
        url: "https://splunk.example.com/services/collector/event",
        token: CREDENTIALS.splunk,
    },
    datadog: { site: "datadoghq.eu", apiKey: CREDENTIALS.datadog },
};

/** One stream of every kind, through the API. */
async function streams(w: ReturnType<typeof world>) {
    await w.ok("createTenant", { id: "acme" });
    const created: Answer[] = [];
    for (const [type, config] of Object.entries(CONFIGS))
        created.push(await w.ok("createStream", { tenant: "acme", name: type, type, config }));
    return created;
}

const dbFiles = (dir: string) =>
    ["auditkeep.db", "auditkeep.db-wal"]
        .map((f) => join(dir, f))
        .filter(existsSync)
        .map((f) => readFileSync(f).toString("latin1"))
        .join("");

describe("stream credentials at rest", () => {
    it("are never in the database file, its log or a backup: only AES-256-GCM ciphertext", async () => {
        const w = world();
        await streams(w);
        // Rotate one, so an old value would have had a chance to linger too.
        const splunk = (await w.ok("listStreams", { tenant: "acme" })).streams.find(
            (s: Answer) => s.type === "splunk",
        );
        await w.ok("updateStream", {
            tenant: "acme",
            stream: splunk.id,
            config: { ...CONFIGS.splunk, token: "SPLUNK-PLAINTEXT-rotated-0123456789" },
        });
        const stored = w.app.db.all<{ secret: string; config: string }>(
            "SELECT secret, config FROM streams",
        );
        for (const s of stored) {
            expect(s.secret).toMatch(/^v1\.[\w-]{16}\.[\w-]+$/);
            for (const p of PLAIN) expect(s.config).not.toContain(p);
        }
        const file = join(w.dir, "backup.db");
        backup(w.app.db, file);
        const everything = dbFiles(w.dir) + readFileSync(file).toString("latin1");
        for (const p of [...PLAIN, "SPLUNK-PLAINTEXT-rotated-0123456789"])
            expect(everything).not.toContain(p);
        expect(everything).toContain("v1.");
    });

    it("use a fresh nonce for every value, and a sealed value opens only for its own stream", () => {
        const a = seal(SECRETS_KEY, "same", "aad");
        const b = seal(SECRETS_KEY, "same", "aad");
        expect(a).not.toBe(b);
        expect(open(SECRETS_KEY, a, "aad")).toBe("same");
        expect(open(SECRETS_KEY, a, "other stream")).toBeNull();
        expect(open(randomBytes(32), a, "aad")).toBeNull();
        const [v, n, body] = a.split(".") as [string, string, string];
        const flipped = `${body.slice(0, -2)}${body.endsWith("AA") ? "BB" : "AA"}`;
        expect(open(SECRETS_KEY, `${v}.${n}.${flipped}`, "aad")).toBeNull();
    });

    it("don't open when copied onto another stream", async () => {
        const f = fakeNet({
            "hooks.example.com": ["93.184.215.14"],
            "attacker.example": ["93.184.215.14"],
        });
        const w = world({ net: f.net });
        await w.ok("createTenant", { id: "acme" });
        const make = (url: string, token: string) =>
            w.ok("createStream", {
                tenant: "acme",
                name: url,
                type: "splunk",
                config: { url, token },
            });
        const victim = (await make("https://hooks.example.com/hec", CREDENTIALS.splunk)).stream.id;
        const thief = (await make("https://attacker.example/hec", "attacker-token-0123456789"))
            .stream.id;
        w.app.db.run(
            "UPDATE streams SET secret = (SELECT secret FROM streams WHERE id = $v) WHERE id = $t",
            {
                v: victim,
                t: thief,
            },
        );
        w.app.db.run("UPDATE streams SET enabled = 0 WHERE id = $v", { v: victim });
        await w.record("acme", [event(1)]);
        await deliverStreams(w.app.ctx);
        expect(f.sent).toHaveLength(0);
        const s = (await w.ok("getStream", { tenant: "acme", stream: thief })).stream;
        expect(s.delivery.lastError).toMatch(/does not open this stream's credential/);
    });
});

describe("stream credentials in answers", () => {
    it("appear in no API, CLI, MCP, page or log answer: only a masked hint", async () => {
        const w = world();
        const created = await streams(w);
        const answers: string[] = created.map((c) => JSON.stringify(c));
        for (const c of created) expect(c.stream.credential).toMatch(/^….{4}$/);
        expect(created.map((c) => c.stream.credential)).toEqual(
            Object.values(CREDENTIALS).map((p) => `…${p.slice(-4)}`),
        );
        const id = created[0].stream.id;
        answers.push(
            JSON.stringify(await w.ok("listStreams", { tenant: "acme" })),
            JSON.stringify(await w.ok("getStream", { tenant: "acme", stream: id })),
            JSON.stringify(
                await w.ok("updateStream", { tenant: "acme", stream: id, name: "renamed" }),
            ),
            JSON.stringify(
                await w.ok("createStream", {
                    tenant: "acme",
                    name: "dry",
                    type: "splunk",
                    config: CONFIGS.splunk,
                    dryRun: true,
                }),
            ),
            JSON.stringify(await w.ok("listActivity")),
        );
        // Over HTTP with a streams:manage key.
        const k = await w.key("acme", "streams:manage");
        answers.push(
            await (await w.http("GET", "/api/v1/tenants/acme/streams", { key: k.secret })).text(),
        );
        // A refused change must not echo the value either.
        const bad = await w.call(OPERATOR, "createStream", {
            tenant: "acme",
            name: "bad",
            type: "splunk",
            config: {
                url: "https://splunk.example.com/x",
                token: `${CREDENTIALS.splunk} with spaces`,
            },
        });
        answers.push(JSON.stringify(bad.data));
        // The read-only MCP server.
        const mcp = new McpServer(new LocalClient(w.app.api));
        for (const name of ["list_streams", "get_stream"])
            answers.push(
                JSON.stringify(
                    await mcp.handle({
                        jsonrpc: "2.0",
                        id: 1,
                        method: "tools/call",
                        params: {
                            name,
                            arguments: {
                                tenant: "acme",
                                ...(name === "get_stream" ? { stream: id } : {}),
                            },
                        },
                    }),
                ),
            );
        const all = answers.join("\n");
        for (const p of PLAIN) expect(all).not.toContain(p);
        expect(all).toContain("…cdef");
    });

    it("stay out of the CLI's output", async () => {
        const dir = mkdtempSync(join(tmpdir(), "auditkeep-secrets-"));
        const env = {
            AUDITKEEP_DATA_DIR: dir,
            AUDITKEEP_SECRETS_KEY: SECRETS_KEY.toString("base64"),
        };
        const io = { out: "", err: "" };
        const run = (...argv: string[]) =>
            main(argv, { env, out: (t) => (io.out += t), err: (t) => (io.err += t) });
        await run("create-tenant", "--id", "acme", "--yes");
        expect(
            await run(
                "create-stream",
                "--tenant",
                "acme",
                "--name",
                "s",
                "--type",
                "splunk",
                "--config",
                JSON.stringify(CONFIGS.splunk),
                "--yes",
            ),
        ).toBe(0);
        await run("list-streams", "--tenant", "acme");
        expect(io.out + io.err).not.toContain(CREDENTIALS.splunk);
        expect(dbFiles(dir)).not.toContain(CREDENTIALS.splunk);
    });
});

describe("the secrets key", () => {
    it("is needed to add or change a stream, and a wrong one fails clearly", async () => {
        const w = world();
        await streams(w);
        const none = world({ settings: { secretsKey: null } });
        await none.ok("createTenant", { id: "acme" });
        const r = await none.call(OPERATOR, "createStream", {
            tenant: "acme",
            name: "x",
            type: "splunk",
            config: CONFIGS.splunk,
        });
        expect(r.status).toBe(503);
        expect(r.data.error).toMatch(/set AUDITKEEP_SECRETS_KEY/);
        // The same database opened with another key.
        w.app.db.close();
        const wrong = openApp({
            dbPath: join(w.dir, "auditkeep.db"),
            baseUrl: BASE,
            settings: { secretsKey: randomBytes(32) },
            net: NO_NET,
        });
        expect(streamKeyProblem(wrong.ctx)).toMatch(
            /does not open the credentials of 4 of 4 stream\(s\).*not the key they were stored with/,
        );
        const id = wrong.db.get<{ id: number }>("SELECT id FROM streams WHERE type = 'splunk'")?.id;
        const change = await wrong.api.call(OPERATOR, "local", "updateStream", {
            tenant: "acme",
            stream: id,
            config: CONFIGS.splunk,
        });
        expect(change.status).toBe(503);
        expect((change.data as Answer).error).toMatch(/not the key the credential was stored with/);
        // Reads still work, and never needed the key.
        expect(
            (await wrong.api.call(OPERATOR, "local", "listStreams", { tenant: "acme" })).status,
        ).toBe(200);
        wrong.db.close();
        const right = openApp({
            dbPath: join(w.dir, "auditkeep.db"),
            baseUrl: BASE,
            settings: { secretsKey: SECRETS_KEY },
            net: NO_NET,
        });
        expect(streamKeyProblem(right.ctx)).toBeNull();
        right.db.close();
    });

    it("must be set, and right, for the server to start with streams configured", async () => {
        const w = world();
        await streams(w);
        w.app.db.close();
        const serve = async (env: Record<string, string>) => {
            const io = { out: "", err: "" };
            const code = await main(["serve"], {
                env: { AUDITKEEP_DATA_DIR: w.dir, AUDITKEEP_SIGNING_KEY: SIGNING.seed, ...env },
                out: (t) => (io.out += t),
                err: (t) => (io.err += t),
            });
            return { code, err: io.err };
        };
        const missing = await serve({});
        expect(missing.code).toBe(1);
        expect(missing.err).toMatch(/4 stream\(s\) are configured.*set AUDITKEEP_SECRETS_KEY/);
        const wrong = await serve({ AUDITKEEP_SECRETS_KEY: randomBytes(32).toString("base64") });
        expect(wrong.code).toBe(1);
        expect(wrong.err).toMatch(/not the key they were stored with/);
        expect(() => loadConfig({ AUDITKEEP_SECRETS_KEY: "too-short" })).toThrow(ConfigError);
        expect(() =>
            loadConfig({ AUDITKEEP_SECRETS_KEY: randomBytes(16).toString("base64") }),
        ).toThrow(/32 bytes/);
    });
});

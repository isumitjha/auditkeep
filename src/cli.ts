import { randomBytes } from "node:crypto";
import { createReadStream, existsSync, mkdirSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { type App, openApp } from "./app.ts";
import { BackupError, backup, releaseLease, restore, takeLease } from "./backup.ts";
import { type Client, HttpClient, LocalClient } from "./client.ts";
import { type Config, ConfigError, dbPath, loadConfig, secret } from "./config.ts";
import { applyRetention, checkpointAll } from "./core/chain.ts";
import { deliverStreams } from "./core/delivery.ts";
import { KeyError, newSigningKey, publicKeyFrom } from "./core/signing.ts";
import { streamKeyProblem } from "./core/streams.ts";
import {
    ChainVerifier,
    type Checkpoint,
    isChainEvent,
    isCheckpoint,
    type VerifyReport,
} from "./core/verify.ts";
import { Db } from "./db.ts";
import { McpServer, serveStdio } from "./mcp.ts";
import { listen } from "./node.ts";
import { buildOpenApi } from "./openapi.ts";
import { isChange, OPERATIONS, type Operation } from "./operations.ts";
import { printable } from "./text.ts";
import { VERSION } from "./version.ts";
import { mintViewerToken } from "./viewer-token.ts";

export interface Io {
    env: Record<string, string | undefined>;
    out: (text: string) => void;
    err: (text: string) => void;
    stdin?: Readable;
    stdout?: Writable;
}

const kebab = (name: string) => name.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
const COMMANDS = new Map<string, Operation>(OPERATIONS.map((op) => [kebab(op.name), op]));

const HELP = `auditkeep ${VERSION}: audit logs for your customers, from your own server.

Server:
  auditkeep keygen                   print a new signing key, secrets key and viewer secret
  auditkeep serve                    run the server (settings come from the environment)
  auditkeep create-admin --email you@example.com --yes
                                     add an admin; prints a password and a TOTP secret once
  auditkeep backup FILE              copy the database to FILE (safe while the server runs)
  auditkeep restore FILE [--yes]     replace the database with a backup (server stopped)
  auditkeep mcp                      a read-only MCP server on stdin and stdout
  auditkeep openapi                  print the OpenAPI document

Anywhere:
  auditkeep verify FILE --public-key KEY [--checkpoint FILE] [--json]
                                     check an exported bundle or JSON lines offline
  auditkeep viewer-token --tenant ID [--ttl SECONDS] [--export] [--subject WHO]
                                     mint a viewer link with AUDITKEEP_VIEWER_SECRET

API (every operation of the JSON API; run "auditkeep ops" for the list):
  auditkeep create-tenant --id acme --name "Acme Inc." --retention-days 365 --yes
  auditkeep create-key --tenant acme --scopes "events:write events:read" --label backend --yes
  auditkeep search-events --tenant acme --action "user.*"
  auditkeep export-events --tenant acme --format csv > acme.csv

Changes are dry runs unless --yes is given. Commands work on the local database
(AUDITKEEP_DATA_DIR) as the operator, or on a server when AUDITKEEP_URL and AUDITKEEP_TOKEN are set.
`;

/** "--name value", "--name=value" and bare "--flag" (true). Flags are kebab-case; params camelCase. */
function parseArgs(args: string[]): { positional: string[]; flags: Map<string, string> } {
    const positional: string[] = [];
    const flags = new Map<string, string>();
    const camel = (s: string) => s.replace(/-([a-z])/g, (_m, c: string) => c.toUpperCase());
    for (let i = 0; i < args.length; i++) {
        const a = args[i] as string;
        if (!a.startsWith("--")) {
            positional.push(a);
            continue;
        }
        const eq = a.indexOf("=");
        if (eq > 0) flags.set(camel(a.slice(2, eq)), a.slice(eq + 1));
        else if (i + 1 < args.length && !(args[i + 1] as string).startsWith("--"))
            flags.set(camel(a.slice(2)), args[++i] as string);
        else flags.set(camel(a.slice(2)), "true");
    }
    return { positional, flags };
}

function appFor(config: Config, log?: (m: string) => void): App {
    mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
    return openApp({
        dbPath: config.dbPath,
        baseUrl: config.baseUrl,
        settings: config.settings,
        ...(log ? { log } : {}),
    });
}

function client(io: Io): { client: Client; close: () => void } {
    const url = io.env.AUDITKEEP_URL;
    if (url) {
        const token = secret(io.env, "AUDITKEEP_TOKEN");
        if (!token)
            throw new ConfigError(
                "AUDITKEEP_URL is set, so AUDITKEEP_TOKEN (or AUDITKEEP_TOKEN_FILE) is needed too",
            );
        return { client: new HttpClient(url, token), close: () => {} };
    }
    const app = appFor(loadConfig(io.env));
    return { client: new LocalClient(app.api), close: () => app.db.close() };
}

async function runOperation(op: Operation, flags: Map<string, string>, io: Io): Promise<number> {
    const yes = flags.get("yes") === "true";
    flags.delete("yes");
    const params: Record<string, unknown> = Object.fromEntries(flags);
    if (isChange(op)) params.dryRun = yes ? "false" : "true";
    const { client: c, close } = client(io);
    try {
        const r = await c.call(op.name, params, true);
        if (r.status >= 400) {
            io.err(
                `error ${r.status}: ${(r.data as { error?: string }).error ?? JSON.stringify(r.data)}\n`,
            );
            return 1;
        }
        if (r.file) {
            for (const chunk of r.file.chunks) io.out(chunk);
            return 0;
        }
        io.out(`${JSON.stringify(r.data, null, 2)}\n`);
        if (isChange(op) && !yes)
            io.err("Dry run: nothing was changed. Rerun with --yes to do it.\n");
        if (yes && (op.secret || op.name === "createAdmin"))
            io.err("Save any secret above now: it is not shown again.\n");
        return 0;
    } finally {
        close();
    }
}

async function serve(io: Io): Promise<number> {
    const config = loadConfig(io.env);
    if (config.settings.signingKey === null) {
        io.err("AUDITKEEP_SIGNING_KEY is not set: run `auditkeep keygen` and set it first\n");
        return 1;
    }
    const log = (m: string) => io.err(`${new Date().toISOString()} ${printable(m)}\n`);
    const app = appFor(config, log);
    const locked = streamKeyProblem(app.ctx);
    if (locked !== null) {
        io.err(`${locked}\n`);
        app.db.close();
        return 1;
    }
    const owner = `${process.pid}-${randomBytes(6).toString("hex")}`;
    if (!takeLease(app.db, owner, Date.now())) {
        io.err("another auditkeep server is using this database\n");
        app.db.close();
        return 1;
    }
    if (config.settings.viewerSecret === null)
        log("AUDITKEEP_VIEWER_SECRET is not set: the viewer is off");
    let server: Awaited<ReturnType<typeof listen>>;
    try {
        server = await listen((req, ip) => app.web.handle(req, ip), {
            host: config.host,
            port: config.port,
            baseUrl: config.baseUrl,
            trustProxy: config.trustProxy,
            log,
        });
    } catch (err) {
        releaseLease(app.db, owner);
        app.db.close();
        throw err;
    }
    const safely = (what: string, fn: () => unknown) => {
        try {
            fn();
        } catch (err) {
            log(`${what} failed: ${err instanceof Error ? err.message : String(err)}`);
        }
    };
    const timers = [
        setInterval(() => {
            if (!takeLease(app.db, owner, Date.now()))
                log("lost the database lease to another server");
        }, 30_000),
        // A run skips the tenants an earlier one is still delivering.
        setInterval(() => {
            deliverStreams(app.ctx).catch((err: unknown) =>
                log(`delivery failed: ${err instanceof Error ? err.message : String(err)}`),
            );
        }, 5_000),
        setInterval(
            () => safely("checkpoint", () => checkpointAll(app.ctx)),
            config.checkpointMinutes * 60_000,
        ),
        setInterval(() => safely("retention", () => retention(app)), 3_600_000),
    ];
    safely("retention", () => retention(app));
    log(
        `auditkeep ${VERSION} listening on ${config.host}:${config.port}, served as ${config.baseUrl}`,
    );
    await new Promise<void>((resolve) => {
        const stop = () => {
            for (const t of timers) clearInterval(t);
            server.close(() => resolve());
        };
        process.once("SIGTERM", stop);
        process.once("SIGINT", stop);
    });
    safely("checkpoint", () => checkpointAll(app.ctx));
    releaseLease(app.db, owner);
    app.db.close();
    log("stopped");
    return 0;
}

function retention(app: App): void {
    const r = app.ctx.db.tx(() => applyRetention(app.ctx, { kind: "operator" }));
    app.ctx.db.flush();
    for (const d of r.deleted) app.ctx.log(`retention deleted ${d.deleted} events of ${d.tenant}`);
}

// --- offline verification ------------------------------------------------------------------

async function* jsonLines(file: string): AsyncGenerator<{ n: number; value: unknown }> {
    const lines = createInterface({
        input: createReadStream(file),
        crlfDelay: Number.POSITIVE_INFINITY,
    });
    let n = 0;
    for await (const line of lines) {
        n++;
        if (line.trim() === "") continue;
        let value: unknown;
        try {
            value = JSON.parse(line);
        } catch {
            value = Symbol.for("bad");
        }
        yield { n, value };
    }
}

function readKey(value: string): ReturnType<typeof publicKeyFrom> {
    const text =
        /^[A-Za-z0-9+/]{43}=$/.test(value) || value.startsWith("-----BEGIN")
            ? value
            : readFileSync(value, "utf8");
    return publicKeyFrom(text);
}

async function verify(positional: string[], flags: Map<string, string>, io: Io): Promise<number> {
    const file = positional[0];
    if (file === undefined || !existsSync(file)) {
        io.err(
            "usage: auditkeep verify FILE --public-key KEY [--checkpoint FILE] [--json] [--unsigned]\n",
        );
        return 2;
    }
    const keyArg = flags.get("publicKey");
    let key: ReturnType<typeof publicKeyFrom> | null = null;
    if (keyArg === "true" || keyArg === "") {
        io.err("--public-key needs a value: the key in base64, a PEM, or a file holding one\n");
        return 2;
    }
    // Without the key a forged checkpoint passes, so skipping it has to be asked for.
    if (keyArg === undefined && flags.get("unsigned") !== "true") {
        io.err(
            "give --public-key (from a copy you saved earlier), or --unsigned to check the chain without checking signatures\n",
        );
        return 2;
    }
    if (keyArg !== undefined) {
        try {
            key = readKey(keyArg);
        } catch (err) {
            io.err(
                `${err instanceof KeyError ? err.message : `can't read the public key: ${(err as Error).message}`}\n`,
            );
            return 2;
        }
    }
    const bad: string[] = [];
    const checkpoints: Checkpoint[] = [];
    // Checkpoints first (the bundle has them before its events), then the events.
    for await (const { n, value } of jsonLines(file)) {
        if (isCheckpoint(value)) checkpoints.push(value);
        else if (typeof value === "symbol") bad.push(`${file} line ${n} is not JSON`);
    }
    const external = flags.get("checkpoint");
    if (external !== undefined && external !== "true") {
        if (!existsSync(external)) {
            io.err(`${external} does not exist\n`);
            return 2;
        }
        // One checkpoint as saved from the API (any formatting), a JSON array, or JSON lines.
        const text = readFileSync(external, "utf8");
        let values: unknown[];
        try {
            const whole: unknown = JSON.parse(text);
            values = Array.isArray(whole) ? whole : [whole];
        } catch {
            values = text
                .split("\n")
                .filter((l) => l.trim() !== "")
                .map((l) => {
                    try {
                        return JSON.parse(l);
                    } catch {
                        return null;
                    }
                });
        }
        for (const v of values) {
            const cp = (v as { checkpoint?: unknown } | null)?.checkpoint ?? v;
            if (isCheckpoint(cp)) checkpoints.push(cp);
            else bad.push(`${external} holds something that is not a checkpoint`);
        }
    }
    const verifier = new ChainVerifier(checkpoints, key);
    for await (const { n, value } of jsonLines(file)) {
        if (isChainEvent(value)) verifier.add(value);
        else if (
            typeof value !== "symbol" &&
            !isCheckpoint(value) &&
            (value as { type?: unknown } | null)?.type !== "bundle"
        )
            bad.push(`${file} line ${n} is neither an event nor a checkpoint`);
    }
    const report: VerifyReport = verifier.finish();
    if (bad.length > 0) {
        report.problems.unshift(...bad.slice(0, 20));
        report.ok = false;
    }
    if (flags.get("json") === "true") io.out(`${JSON.stringify(report, null, 2)}\n`);
    else {
        io.out(
            report.ok
                ? `OK: ${report.events} events${report.firstSeq === null ? "" : ` (seq ${report.firstSeq}–${report.lastSeq})`} of ${report.tenant ?? "an unknown tenant"} are intact; ${report.checkpointsMatched} checkpoint(s) matched${report.signedSeq === null ? " (signatures not checked)" : `, signed through seq ${report.signedSeq}`}.\n`
                : `FAILED: ${report.problems.length} problem(s) in ${report.events} events.\n`,
        );
        for (const p of report.problems) io.out(`  problem: ${printable(p)}\n`);
        for (const n of report.notes) io.out(`  note: ${printable(n)}\n`);
    }
    return report.ok ? 0 : 1;
}

export async function main(argv: string[], io: Io): Promise<number> {
    const [command, ...rest] = argv;
    const { positional, flags } = parseArgs(rest);
    try {
        switch (command) {
            case undefined:
            case "help":
            case "--help":
            case "-h":
                io.out(HELP);
                return 0;
            case "--version":
            case "version":
                io.out(`${VERSION}\n`);
                return 0;
            case "ops":
                for (const op of OPERATIONS) io.out(`${kebab(op.name).padEnd(22)} ${op.summary}\n`);
                return 0;
            case "openapi":
                io.out(`${JSON.stringify(buildOpenApi(loadConfig(io.env).baseUrl), null, 2)}\n`);
                return 0;
            case "keygen": {
                const k = newSigningKey();
                io.out(
                    `AUDITKEEP_SIGNING_KEY=${k.seed}\nAUDITKEEP_SECRETS_KEY=${randomBytes(32).toString("base64")}\nAUDITKEEP_VIEWER_SECRET=${randomBytes(32).toString("base64url")}\n# public key ${k.publicKey} (key id ${k.keyId})\n`,
                );
                io.err(
                    "Keep these secrets out of version control, and keep AUDITKEEP_SECRETS_KEY apart from backups. Publish the public key for your customers.\n",
                );
                return 0;
            }
            case "serve":
                return await serve(io);
            case "verify":
                return await verify(positional, flags, io);
            case "viewer-token": {
                const viewerSecret = secret(io.env, "AUDITKEEP_VIEWER_SECRET");
                const tenant = flags.get("tenant");
                if (!viewerSecret || !tenant || tenant === "true") {
                    io.err(
                        "usage: AUDITKEEP_VIEWER_SECRET=… auditkeep viewer-token --tenant ID [--ttl SECONDS] [--export]\n",
                    );
                    return 2;
                }
                const ttl = Number(flags.get("ttl") ?? 900);
                if (!Number.isInteger(ttl) || ttl < 60 || ttl > 3600) {
                    io.err("--ttl must be from 60 to 3600 seconds\n");
                    return 2;
                }
                const subject = flags.get("subject");
                const minted = mintViewerToken(
                    viewerSecret,
                    {
                        tenant,
                        ttlSeconds: ttl,
                        scopes: flags.get("export") === "true" ? ["view", "export"] : ["view"],
                        ...(subject && subject !== "true" ? { sub: subject } : {}),
                    },
                    Date.now(),
                );
                io.out(
                    `${loadConfig(io.env).baseUrl}/viewer?token=${encodeURIComponent(minted.token)}\n`,
                );
                return 0;
            }
            case "backup": {
                const file = positional[0];
                if (!file) {
                    io.err("usage: auditkeep backup FILE\n");
                    return 2;
                }
                const config = loadConfig(io.env);
                if (!existsSync(config.dbPath)) {
                    io.err(`no database at ${config.dbPath}\n`);
                    return 1;
                }
                const db = new Db(config.dbPath);
                try {
                    const r = backup(db, file);
                    io.out(`${JSON.stringify(r, null, 2)}\n`);
                } finally {
                    db.close();
                }
                return 0;
            }
            case "restore": {
                const file = positional[0];
                if (!file) {
                    io.err("usage: auditkeep restore FILE --yes\n");
                    return 2;
                }
                if (flags.get("yes") !== "true") {
                    io.err(
                        "This replaces the database (a copy of it is kept). Rerun with --yes to do it.\n",
                    );
                    return 1;
                }
                mkdirSync(loadConfig(io.env).dataDir, { recursive: true, mode: 0o700 });
                const r = restore(dbPath(io.env), file, Date.now(), (p) => new Db(p));
                io.out(`${JSON.stringify(r, null, 2)}\n`);
                io.err(
                    r.compared
                        ? `Restored. ${r.keysRevoked} key(s) revoked or deleted since the backup stay revoked, ${r.streamsDisabled} stream(s) deleted or changed since are disabled, and admins sign in again with their current credentials. Legal holds placed since stay in place${r.legalHoldsKept.length > 0 ? ` (${r.legalHoldsKept.join(", ")})` : ""}, and each tenant keeps the longer of its two retention periods.\n`
                        : `Restored. There was no database to compare with: ${r.keysActive} key(s) from the backup work again. Revoke any that should not.\n`,
                );
                return 0;
            }
            case "mcp": {
                const { client: c, close } = client(io);
                try {
                    await serveStdio(
                        new McpServer(c),
                        io.stdin ?? process.stdin,
                        io.stdout ?? process.stdout,
                    );
                } finally {
                    close();
                }
                return 0;
            }
            default: {
                const op = command === undefined ? undefined : COMMANDS.get(command);
                if (op === undefined) {
                    io.err(`unknown command ${command}; run auditkeep help\n`);
                    return 2;
                }
                return await runOperation(op, flags, io);
            }
        }
    } catch (err) {
        if (err instanceof ConfigError || err instanceof BackupError) {
            io.err(`${err.message}\n`);
            return 1;
        }
        throw err;
    }
}

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { DEFAULT_SETTINGS, type Settings } from "./core/context.ts";
import { type KeyError, privateKeyFrom } from "./core/signing.ts";
import { type SecretsKeyError, secretsKeyFrom } from "./secrets.ts";

export interface Config {
    dataDir: string;
    dbPath: string;
    baseUrl: string;
    host: string;
    port: number;
    trustProxy: boolean;
    checkpointMinutes: number;
    settings: Settings;
}

export class ConfigError extends Error {}

type Env = Record<string, string | undefined>;

/** A setting, or its value read from the file named by NAME_FILE (for container secrets). */
export function secret(env: Env, name: string): string | undefined {
    const file = env[`${name}_FILE`];
    if (file) return readFileSync(file, "utf8").trim();
    return env[name] || undefined;
}

export function dataDir(env: Env): string {
    return resolve(env.AUDITKEEP_DATA_DIR || "./data");
}

export function dbPath(env: Env): string {
    return join(dataDir(env), "auditkeep.db");
}

const yes = (v: string | undefined) => ["1", "true", "yes"].includes((v ?? "").toLowerCase());

function int(env: Env, name: string, fallback: number, min: number, max: number): number {
    const raw = env[name];
    if (!raw) return fallback;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min || n > max)
        throw new ConfigError(`${name} must be a whole number from ${min} to ${max}`);
    return n;
}

function origins(value: string | undefined): string[] {
    const list = (value ?? "").split(/[\s,]+/).filter(Boolean);
    for (const o of list) {
        let url: URL | null = null;
        try {
            url = new URL(o);
        } catch {}
        if (url === null || url.origin !== o || !/^https?:$/.test(url.protocol))
            throw new ConfigError(
                `AUDITKEEP_FRAME_ANCESTORS takes origins such as https://app.example.com, not ${o}`,
            );
    }
    return list;
}

export function loadConfig(env: Env): Config {
    const raw = (env.AUDITKEEP_BASE_URL || "http://localhost:8080").replace(/\/+$/, "");
    let base: URL;
    try {
        base = new URL(raw);
    } catch {
        throw new ConfigError(`AUDITKEEP_BASE_URL is not a URL: ${raw}`);
    }
    if (
        (base.protocol !== "https:" && base.protocol !== "http:") ||
        base.pathname !== "/" ||
        base.search ||
        base.hash
    )
        throw new ConfigError(
            "AUDITKEEP_BASE_URL must be an origin such as https://audit.example.com, without a path",
        );
    const port = int(env, "AUDITKEEP_PORT", 8080, 1, 65535);
    let signingKey: Settings["signingKey"] = null;
    const keyText = secret(env, "AUDITKEEP_SIGNING_KEY");
    if (keyText !== undefined) {
        try {
            signingKey = privateKeyFrom(keyText);
        } catch (err) {
            throw new ConfigError(`AUDITKEEP_SIGNING_KEY: ${(err as KeyError).message}`);
        }
    }
    let secretsKey: Settings["secretsKey"] = null;
    const secretsText = secret(env, "AUDITKEEP_SECRETS_KEY");
    if (secretsText !== undefined) {
        try {
            secretsKey = secretsKeyFrom(secretsText);
        } catch (err) {
            throw new ConfigError(`AUDITKEEP_SECRETS_KEY ${(err as SecretsKeyError).message}`);
        }
    }
    const viewerSecret = secret(env, "AUDITKEEP_VIEWER_SECRET") ?? null;
    if (viewerSecret !== null && viewerSecret.length < 32)
        throw new ConfigError("AUDITKEEP_VIEWER_SECRET must be at least 32 characters");
    return {
        dataDir: dataDir(env),
        dbPath: dbPath(env),
        baseUrl: base.origin,
        host: env.AUDITKEEP_HOST || "127.0.0.1",
        port,
        trustProxy: yes(env.AUDITKEEP_TRUST_PROXY),
        checkpointMinutes: int(env, "AUDITKEEP_CHECKPOINT_MINUTES", 60, 1, 10_080),
        settings: {
            ...DEFAULT_SETTINGS,
            signingKey,
            secretsKey,
            viewerSecret,
            frameAncestors: origins(env.AUDITKEEP_FRAME_ANCESTORS),
            strictActions: yes(env.AUDITKEEP_STRICT_ACTIONS),
            privateStreamHosts: (env.AUDITKEEP_STREAM_PRIVATE_HOSTS ?? "")
                .split(/[\s,]+/)
                .filter(Boolean)
                .map((h) => h.toLowerCase()),
            keyRequestsPerMinute: int(env, "AUDITKEEP_KEY_REQUESTS_PER_MINUTE", 1200, 1, 1_000_000),
        },
    };
}

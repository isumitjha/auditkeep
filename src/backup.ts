import { copyFileSync, existsSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { APP_ID, type Db } from "./db.ts";

const LEASE_MS = 90_000;

export class BackupError extends Error {}

/** One server per database: a lease renewed while it runs, which restore also respects. */
export function takeLease(db: Db, owner: string, now: number): boolean {
    return db.tx(() => {
        const held = db.get<{ owner: string; expires_at: number }>(
            "SELECT owner, expires_at FROM lease WHERE id = 1",
        );
        if (held && held.owner !== owner && held.expires_at > now) return false;
        db.run(
            "INSERT INTO lease (id, owner, expires_at) VALUES (1, $o, $e) ON CONFLICT (id) DO UPDATE SET owner = $o, expires_at = $e",
            { o: owner, e: now + LEASE_MS },
        );
        return true;
    });
}

export function releaseLease(db: Db, owner: string): void {
    db.run("DELETE FROM lease WHERE id = 1 AND owner = $o", { o: owner });
}

export function leaseHeld(db: Db, now: number): boolean {
    return db.get("SELECT 1 FROM lease WHERE id = 1 AND expires_at > $now", { now }) !== undefined;
}

/**
 * A consistent copy of the database, safe to take while the server runs, never overwriting:
 * VACUUM INTO a new file only its owner can read, since a copy holds every event and the
 * streams' credentials. The empty file is created first (0600, never overwriting).
 */
function copyInto(db: Db, file: string): void {
    try {
        writeFileSync(file, "", { flag: "wx", mode: 0o600 });
    } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EEXIST")
            throw new BackupError(`${file} already exists; choose a new file name`);
        throw err;
    }
    db.sql.prepare("VACUUM INTO ?").run(file);
}

export interface BackupSummary {
    tenants: number;
    events: number;
    keys: number;
    streams: number;
}

export function backup(
    db: Db,
    file: string,
): { file: string; bytes: number; summary: BackupSummary } {
    copyInto(db, file);
    return { file, bytes: statSync(file).size, summary: inspect(file) };
}

/** Checks that a file is an intact auditkeep database and counts what is in it. */
export function inspect(file: string): BackupSummary {
    if (!existsSync(file)) throw new BackupError(`${file} does not exist`);
    let db: DatabaseSync;
    try {
        db = new DatabaseSync(file, { readOnly: true });
    } catch {
        throw new BackupError(`${file} is not a SQLite database`);
    }
    try {
        const integrity = db.prepare("PRAGMA integrity_check").get() as
            | { integrity_check: string }
            | undefined;
        if (integrity?.integrity_check !== "ok") throw new BackupError(`${file} is damaged`);
        let app: { value: string } | undefined;
        try {
            app = db.prepare("SELECT value FROM meta WHERE key = 'app'").get() as
                | { value: string }
                | undefined;
        } catch {
            app = undefined;
        }
        if (app?.value !== APP_ID) throw new BackupError(`${file} is not an auditkeep database`);
        const count = (sql: string) => (db.prepare(sql).get() as { n: number }).n;
        return {
            tenants: count("SELECT COUNT(*) AS n FROM tenants"),
            events: count("SELECT COUNT(*) AS n FROM events"),
            keys: count("SELECT COUNT(*) AS n FROM api_keys WHERE revoked_at IS NULL"),
            streams: count("SELECT COUNT(*) AS n FROM streams"),
        };
    } catch (err) {
        if (err instanceof BackupError) throw err;
        throw new BackupError(`${file} could not be read: ${(err as Error).message}`);
    } finally {
        db.close();
    }
}

/**
 * Replaces the database with a backup. Refuses while a server holds the lease. The current
 * database is first saved next to it as auditkeep.db.before-restore-<time>.
 *
 * A backup can't bring back access that was taken away after it was made: every key that the
 * current database has revoked, or no longer has at all, is revoked in the restored one; admins
 * keep their current password and TOTP secret (and admins added only in the backup can't sign
 * in); every admin session ends; and a stream that was deleted or changed since is restored
 * disabled, so events don't go back to a destination that was removed. Nor can it undo a
 * promise to keep events: a legal hold placed since stays, and each tenant keeps the longer of
 * its two retention periods, before retention runs again on the restored events. With no
 * current database there is nothing to compare with, and the answer says how many keys work
 * again.
 */
export function restore(
    dbPath: string,
    file: string,
    now: number,
    open: (path: string) => Db,
): {
    saved: string | null;
    summary: BackupSummary;
    keysRevoked: number;
    keysActive: number;
    streamsDisabled: number;
    /** Tenants whose legal hold, placed after the backup, was kept. */
    legalHoldsKept: string[];
    compared: boolean;
} {
    const summary = inspect(file);
    let saved: string | null = null;
    let current: {
        keys: { key_hash: string; revoked_at: number | null }[];
        admins: {
            email: string;
            password_hash: string;
            totp_secret: string;
            totp_last_step: number;
        }[];
        streams: {
            id: number;
            tenant: string;
            type: string;
            config: string;
            secret: string;
            enabled: number;
        }[];
        tenants: { id: string; retention_days: number | null; legal_hold: number }[];
    } | null = null;
    if (existsSync(dbPath)) {
        const db = open(dbPath);
        try {
            if (leaseHeld(db, now))
                throw new BackupError("an auditkeep server is using this database; stop it first");
            current = {
                keys: db.all("SELECT key_hash, revoked_at FROM api_keys"),
                admins: db.all(
                    "SELECT email, password_hash, totp_secret, totp_last_step FROM admins",
                ),
                streams: db.all("SELECT id, tenant, type, config, secret, enabled FROM streams"),
                tenants: db.all("SELECT id, retention_days, legal_hold FROM tenants"),
            };
            saved = `${dbPath}.before-restore-${new Date(now).toISOString().replace(/[:.]/g, "-")}`;
            copyInto(db, saved);
        } finally {
            db.close();
        }
    }
    const temp = `${dbPath}.restoring`;
    copyFileSync(file, temp);
    for (const suffix of ["-wal", "-shm"]) rmSync(`${dbPath}${suffix}`, { force: true });
    renameSync(temp, dbPath);
    const restored = open(dbPath);
    let keysRevoked = 0;
    let keysActive = 0;
    let streamsDisabled = 0;
    const legalHoldsKept: string[] = [];
    try {
        restored.tx(() => {
            // A backup taken while the server ran carries its lease; the restored copy has no server yet.
            restored.run("DELETE FROM lease");
            restored.run("DELETE FROM sessions");
            if (current !== null) {
                const live = new Set(
                    current.keys.filter((k) => k.revoked_at === null).map((k) => k.key_hash),
                );
                for (const k of restored.all<{ id: number; key_hash: string }>(
                    "SELECT id, key_hash FROM api_keys WHERE revoked_at IS NULL",
                )) {
                    if (live.has(k.key_hash)) continue;
                    restored.run("UPDATE api_keys SET revoked_at = $now WHERE id = $id", {
                        id: k.id,
                        now,
                    });
                    keysRevoked++;
                }
                const admins = new Map(current.admins.map((a) => [a.email.toLowerCase(), a]));
                for (const a of restored.all<{ id: number; email: string }>(
                    "SELECT id, email FROM admins",
                )) {
                    const kept = admins.get(a.email.toLowerCase());
                    // "!" is not a password hash, so no password matches it.
                    restored.run(
                        "UPDATE admins SET password_hash = $h, totp_secret = $t, totp_last_step = $s WHERE id = $id",
                        {
                            id: a.id,
                            h: kept?.password_hash ?? "!",
                            t: kept?.totp_secret ?? "!",
                            s: kept?.totp_last_step ?? 0,
                        },
                    );
                }
                const streams = new Map(current.streams.map((s) => [s.id, s]));
                for (const s of restored.all<{
                    id: number;
                    tenant: string;
                    type: string;
                    config: string;
                    secret: string;
                }>("SELECT id, tenant, type, config, secret FROM streams WHERE enabled = 1")) {
                    const live = streams.get(s.id);
                    if (
                        live?.tenant === s.tenant &&
                        live.type === s.type &&
                        live.config === s.config &&
                        live.secret === s.secret &&
                        live.enabled === 1
                    )
                        continue;
                    restored.run("UPDATE streams SET enabled = 0 WHERE id = $id", { id: s.id });
                    streamsDisabled++;
                }
                const tenants = new Map(current.tenants.map((t) => [t.id, t]));
                for (const t of restored.all<{
                    id: string;
                    retention_days: number | null;
                    legal_hold: number;
                }>("SELECT id, retention_days, legal_hold FROM tenants")) {
                    const latest = tenants.get(t.id);
                    if (latest === undefined) continue;
                    // No retention (NULL) keeps events forever: the longest of all.
                    const days =
                        t.retention_days === null || latest.retention_days === null
                            ? null
                            : Math.max(t.retention_days, latest.retention_days);
                    const hold = Math.max(t.legal_hold, latest.legal_hold);
                    if (hold > t.legal_hold) legalHoldsKept.push(t.id);
                    restored.run(
                        "UPDATE tenants SET retention_days = $days, legal_hold = $hold WHERE id = $id",
                        { id: t.id, days, hold },
                    );
                }
            }
        });
        keysActive =
            restored.get<{ n: number }>(
                "SELECT COUNT(*) AS n FROM api_keys WHERE revoked_at IS NULL",
            )?.n ?? 0;
    } finally {
        restored.close();
    }
    return {
        saved,
        summary,
        keysRevoked,
        keysActive,
        streamsDisabled,
        legalHoldsKept,
        compared: current !== null,
    };
}

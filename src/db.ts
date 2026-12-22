import { chmodSync } from "node:fs";
import { DatabaseSync, type SQLInputValue, type StatementSync } from "node:sqlite";

// node:sqlite is still marked experimental in Node 24 and 26; this module is the only place that
// opens it. Events and checkpoints are append-only: triggers refuse to change them, and refuse
// to delete them except inside a deletion the retention job or a tenant deletion opened first.

export const APP_ID = "auditkeep";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lease (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    owner TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    -- The last 30-second step a code was accepted for, so a code works only once.
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    admin_id INTEGER NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    -- Days events are kept after they were recorded; NULL keeps them forever.
    retention_days INTEGER,
    legal_hold INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
-- A tenant key acts for one tenant with its scopes; a key without a tenant is an admin key.
-- Revoked keys keep their row, so a restore can tell which keys in a backup were revoked since.
CREATE TABLE IF NOT EXISTS api_keys (
    -- AUTOINCREMENT: an ID is never given to another key, even after its tenant is deleted.
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT REFERENCES tenants (id) ON DELETE CASCADE,
    key_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    label TEXT NOT NULL,
    scopes TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at INTEGER
);
-- Each tenant's chain: the newest event, and the oldest one still kept.
CREATE TABLE IF NOT EXISTS chains (
    tenant TEXT PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    head_seq INTEGER NOT NULL DEFAULT 0,
    head_hash TEXT NOT NULL,
    first_seq INTEGER NOT NULL DEFAULT 1,
    first_prev_hash TEXT NOT NULL,
    -- Never goes backwards, so events are in time order and retention deletes a prefix.
    last_received_at INTEGER NOT NULL DEFAULT 0,
    last_checkpoint_seq INTEGER NOT NULL DEFAULT -1
);
CREATE TABLE IF NOT EXISTS events (
    tenant TEXT NOT NULL,
    seq INTEGER NOT NULL,
    id TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    target_id TEXT,
    occurred_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    idempotency_key TEXT,
    request_hash TEXT NOT NULL,
    -- The canonical JSON that was hashed, prev_hash included; hash covers exactly this text.
    body TEXT NOT NULL,
    hash TEXT NOT NULL,
    PRIMARY KEY (tenant, seq),
    UNIQUE (tenant, idempotency_key)
);
CREATE INDEX IF NOT EXISTS events_actor ON events (tenant, actor_id, seq);
CREATE INDEX IF NOT EXISTS events_action ON events (tenant, action, seq);
CREATE INDEX IF NOT EXISTS events_target ON events (tenant, target_id, seq);
CREATE INDEX IF NOT EXISTS events_occurred ON events (tenant, occurred_at);
CREATE TABLE IF NOT EXISTS checkpoints (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('checkpoint', 'tombstone')),
    seq INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    -- The signed record, as exported.
    record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS checkpoints_tenant ON checkpoints (tenant, id);
-- Opened inside the transaction that deletes, and closed before it commits.
CREATE TABLE IF NOT EXISTS deletions (
    tenant TEXT PRIMARY KEY,
    through_seq INTEGER NOT NULL,
    whole_tenant INTEGER NOT NULL DEFAULT 0
);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_guarded_delete BEFORE DELETE ON events
WHEN NOT EXISTS (SELECT 1 FROM deletions d WHERE d.tenant = OLD.tenant AND OLD.seq <= d.through_seq)
BEGIN SELECT RAISE(ABORT, 'events are deleted only by retention or by deleting their tenant'); END;
CREATE TRIGGER IF NOT EXISTS checkpoints_no_update BEFORE UPDATE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
CREATE TRIGGER IF NOT EXISTS checkpoints_guarded_delete BEFORE DELETE ON checkpoints
WHEN NOT EXISTS (SELECT 1 FROM deletions d WHERE d.tenant = OLD.tenant AND d.whole_tenant = 1)
BEGIN SELECT RAISE(ABORT, 'checkpoints are deleted only with their tenant'); END;
CREATE TABLE IF NOT EXISTS action_schemas (
    action TEXT PRIMARY KEY,
    schema TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS streams (
    -- AUTOINCREMENT: a delivery still running for a deleted stream can't touch a new one.
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('webhook', 's3', 'splunk', 'datadog')),
    -- Settings as JSON, without the credential.
    config TEXT NOT NULL,
    -- The credential, encrypted with AUDITKEEP_SECRETS_KEY (AES-256-GCM), and a masked hint.
    secret TEXT NOT NULL,
    secret_hint TEXT NOT NULL,
    follow_redirects INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    -- Every event up to this seq has been delivered or dead-lettered.
    cursor_seq INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    delivered INTEGER NOT NULL DEFAULT 0,
    last_success_at INTEGER,
    last_error TEXT,
    last_error_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
-- A range of events a stream gave up on after its retries; only the seq range is kept.
CREATE TABLE IF NOT EXISTS dead_letters (
    id INTEGER PRIMARY KEY,
    stream_id INTEGER NOT NULL REFERENCES streams (id) ON DELETE CASCADE,
    from_seq INTEGER NOT NULL,
    to_seq INTEGER NOT NULL,
    error TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('dead', 'retrying', 'delivered')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
-- What admins, keys and the server itself did: the audit log of the audit log.
CREATE TABLE IF NOT EXISTS activity (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER IF NOT EXISTS activity_no_update BEFORE UPDATE ON activity
BEGIN SELECT RAISE(ABORT, 'the activity log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS activity_no_delete BEFORE DELETE ON activity
BEGIN SELECT RAISE(ABORT, 'the activity log is append-only'); END;
`;

export type Params = Record<string, SQLInputValue>;

/** A SQLite database with statement caching and nestable transactions. */
export class Db {
    readonly sql: DatabaseSync;
    readonly path: string;
    private readonly statements = new Map<string, StatementSync>();
    private depth = 0;

    constructor(path: string) {
        this.path = path;
        this.sql = new DatabaseSync(path);
        // secure_delete overwrites deleted rows with zeros, so deleted events are gone from the
        // file, not just unlinked.
        this.sql.exec(
            "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA secure_delete = ON;",
        );
        if (path !== ":memory:") {
            // Events, stream credentials and key hashes: owner only. SQLite gives its WAL and
            // shared-memory files the same permissions.
            chmodSync(path, 0o600);
            this.sql.exec("PRAGMA journal_mode = WAL;");
        }
        this.sql.exec(SCHEMA);
        const app = this.get<{ value: string }>("SELECT value FROM meta WHERE key = 'app'");
        if (app === undefined) {
            this.run("INSERT INTO meta (key, value) VALUES ('app', $app), ('schema', '1')", {
                app: APP_ID,
            });
        } else if (app.value !== APP_ID) {
            throw new Error(`${path} belongs to another application`);
        }
    }

    private prepare(sql: string): StatementSync {
        let stmt = this.statements.get(sql);
        if (stmt === undefined) {
            stmt = this.sql.prepare(sql);
            this.statements.set(sql, stmt);
        }
        return stmt;
    }

    get<T>(sql: string, params: Params = {}): T | undefined {
        return this.prepare(sql).get(params) as T | undefined;
    }

    all<T>(sql: string, params: Params = {}): T[] {
        return this.prepare(sql).all(params) as T[];
    }

    run(sql: string, params: Params = {}): { changes: number; id: number } {
        const r = this.prepare(sql).run(params);
        return { changes: Number(r.changes), id: Number(r.lastInsertRowid) };
    }

    /** Runs `fn` in a transaction (a savepoint when nested): all of it happens or none of it. */
    tx<T>(fn: () => T): T {
        return this.scoped(fn, false);
    }

    /** Runs `fn` and then undoes every change it made: a dry run with real validation. */
    rollback<T>(fn: () => T): T {
        return this.scoped(fn, true);
    }

    private scoped<T>(fn: () => T, undo: boolean): T {
        const name = `sp${this.depth}`;
        this.sql.exec(this.depth === 0 ? "BEGIN IMMEDIATE" : `SAVEPOINT ${name}`);
        this.depth++;
        let result: T;
        try {
            result = fn();
            if (result instanceof Promise) throw new Error("a transaction can't wait for I/O");
        } catch (err) {
            this.depth--;
            this.abort(name);
            throw err;
        }
        this.depth--;
        if (undo) {
            this.abort(name);
            return result;
        }
        try {
            this.sql.exec(this.depth === 0 ? "COMMIT" : `RELEASE ${name}`);
        } catch (err) {
            if (this.sql.isTransaction) this.abort(name);
            throw err;
        }
        return result;
    }

    private abort(name: string): void {
        if (this.depth === 0) this.sql.exec("ROLLBACK");
        else this.sql.exec(`ROLLBACK TO ${name}; RELEASE ${name}`);
    }

    /** Copies the write-ahead log into the database and empties it, so deleted rows leave both. */
    flush(): void {
        if (this.path !== ":memory:" && this.depth === 0)
            this.sql.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    }

    close(): void {
        this.statements.clear();
        this.sql.close();
    }
}

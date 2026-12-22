import { createPublicKey } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { main } from "../src/cli.ts";
import { canonical, GENESIS, sha256Hex } from "../src/core/canonical.ts";
import { checkpointAll } from "../src/core/chain.ts";
import { newSigningKey, privateKeyFrom } from "../src/core/signing.ts";
import { ChainVerifier, type Checkpoint, eventHash } from "../src/core/verify.ts";
import {
    type Answer,
    event,
    HOOK_SECRET,
    KEY,
    OPERATOR,
    SIGNING,
    type World,
    world,
} from "./helpers.ts";

const PUBLIC = createPublicKey(KEY);
const DAY = 86_400_000;

async function bundle(w: World, tenant: string): Promise<Answer[]> {
    const r = await w.app.api.call(OPERATOR, "local", "exportBundle", { tenant });
    return [...(r.file?.chunks ?? [])]
        .join("")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
}

function check(lines: Answer[], external: Checkpoint[] = [], key = PUBLIC) {
    const cps = [
        ...lines.filter((l) => l.type === "checkpoint" || l.type === "tombstone"),
        ...external,
    ];
    const v = new ChainVerifier(cps, key);
    for (const l of lines) if (l.type === undefined) v.add(l);
    return v.finish();
}

const events = (lines: Answer[]) => lines.filter((l) => l.type === undefined);
const withoutCheckpoints = (lines: Answer[]) =>
    lines.filter((l) => l.type !== "checkpoint" && l.type !== "tombstone");

/** Changes an event in the database file, as someone with write access could, keeping its hash. */
function tamper(w: World, tenant: string, seq: number) {
    w.app.db.run("DROP TRIGGER IF EXISTS events_no_update");
    w.app.db.run(
        "UPDATE events SET body = replace(body, $from, '\"n\":999') WHERE tenant = $t AND seq = $seq",
        { from: `"n":${seq}`, t: tenant, seq },
    );
}

/** Rewrites every event from `from` on and recomputes their hashes, so the chain still links. */
function rewrite(w: World, tenant: string, from: number) {
    w.app.db.run("DROP TRIGGER IF EXISTS events_no_update");
    let prev =
        w.app.db.get<{ hash: string }>("SELECT hash FROM events WHERE tenant = $t AND seq = $s", {
            t: tenant,
            s: from - 1,
        })?.hash ?? GENESIS;
    for (const row of w.app.db.all<{ seq: number; body: string }>(
        "SELECT seq, body FROM events WHERE tenant = $t AND seq >= $from ORDER BY seq",
        { t: tenant, from },
    )) {
        const body = canonical({
            ...JSON.parse(row.body),
            metadata: { rewritten: true },
            prev_hash: prev,
        });
        prev = sha256Hex(body);
        w.app.db.run(
            "UPDATE events SET body = $body, hash = $hash WHERE tenant = $t AND seq = $seq",
            {
                body,
                hash: prev,
                t: tenant,
                seq: row.seq,
            },
        );
    }
    w.app.db.run("UPDATE chains SET head_hash = $h WHERE tenant = $t", { h: prev, t: tenant });
}

const checkpointCount = (w: World) =>
    w.app.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM checkpoints")?.n;

async function seeded(n = 5) {
    const w = world();
    await w.ok("createTenant", { id: "acme" });
    await w.record(
        "acme",
        Array.from({ length: n }, (_, i) => event(i + 1)),
    );
    return w;
}

describe("the hash chain", () => {
    it("verifies an untouched export, and the server agrees", async () => {
        const w = await seeded();
        const { checkpoint } = await w.ok("createCheckpoint", { tenant: "acme" });
        expect(checkpoint.seq).toBe(5);
        const report = check(await bundle(w, "acme"));
        expect(report.ok).toBe(true);
        expect(report.events).toBe(5);
        expect(report.checkpointsMatched).toBe(1);
        expect((await w.ok("verifyTenant", { tenant: "acme" })).report.ok).toBe(true);
    });

    it("checks a chain online only for admins, a page at a time, letting other work run", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        for (let i = 0; i < 25; i++)
            await w.record(
                "acme",
                Array.from({ length: 100 }, (_, j) => event(i * 100 + j)),
            );
        // A tenant's own read key exports the bundle and checks it offline instead.
        const reader = await w.key("acme", "events:read");
        const denied = await w.call(reader.who, "verifyTenant", { tenant: "acme" });
        expect(denied.status).toBe(403);
        const order: string[] = [];
        setImmediate(() => order.push("other work"));
        const report = await w.ok("verifyTenant", { tenant: "acme" });
        order.push("verified");
        expect(report.report).toMatchObject({ ok: true, events: 2500 });
        expect(order).toEqual(["other work", "verified"]);
    });

    it("with a public key, passes only what a valid signature vouches for", async () => {
        const w = await seeded();
        const lines = await bundle(w, "acme");
        // A tenant's empty chain is signed when it is created: the events recorded since are
        // intact, and reported as not authenticated until a checkpoint covers them.
        const fresh = check(lines);
        expect(fresh).toMatchObject({ ok: true, signedSeq: 0, checkpointsMatched: 0 });
        expect(fresh.notes.join()).toMatch(/after seq 0 \(seq 1–5\) are not authenticated/);
        // With nothing signed, a chain that links proves nothing.
        const bare = check(events(lines));
        expect(bare).toMatchObject({ ok: false, signedSeq: null });
        expect(bare.problems.join()).toMatch(/no checkpoint with a valid signature vouches/);
        expect(bare.notes.join()).toMatch(/whole chain could have been rewritten/);
        // Checking without the key says so instead of failing.
        const unsigned = new ChainVerifier([], null);
        for (const e of events(lines)) unsigned.add(e);
        expect(unsigned.finish()).toMatchObject({ ok: true, signedSeq: null });
        // Signed through the newest checkpoint that matches.
        await w.ok("createCheckpoint", { tenant: "acme" });
        await w.record("acme", [event(6), event(7)]);
        const later = check(await bundle(w, "acme"));
        expect(later).toMatchObject({ ok: true, signedSeq: 5, checkpointsMatched: 1 });
        expect(later.notes.join()).toMatch(/after seq 5 \(seq 6–7\) are not authenticated/);
        // An export without events passes only with a signed record that the chain was empty.
        const genesis = lines.find((l) => l.type === "checkpoint" && l.seq === 0);
        expect(check([]).ok).toBe(false);
        expect(check([genesis])).toMatchObject({ ok: true, events: 0, signedSeq: 0 });
    });

    it("signs a chain only if it links to the last checkpoint it signed", async () => {
        const w = await seeded();
        await w.ok("createCheckpoint", { tenant: "acme" });
        await w.record("acme", [event(6), event(7)]);
        const before = checkpointCount(w);
        // An event changed after the checkpoint, its stored hash kept.
        tamper(w, "acme", 6);
        const changed = await w.call(OPERATOR, "createCheckpoint", { tenant: "acme" });
        expect(changed.status).toBe(409);
        expect(changed.data.error).toMatch(/event seq 6 does not link to the checkpoint/);
        // Signed history rewritten, every hash recomputed so that it still links.
        const other = await seeded();
        await other.ok("createCheckpoint", { tenant: "acme" });
        await other.record("acme", [event(6)]);
        rewrite(other, "acme", 4);
        const rewritten = await other.call(OPERATOR, "createCheckpoint", { tenant: "acme" });
        expect(rewritten.status).toBe(409);
        expect(rewritten.data.error).toMatch(/event seq 5 is not the one signed by the checkpoint/);
        // The timer leaves such a chain unsigned, logs it and keeps it in the activity log.
        const logged: string[] = [];
        w.app.ctx.log = (m) => logged.push(m);
        await w.ok("createTenant", { id: "fine" });
        await w.record("fine", [event(1)]);
        expect(checkpointAll(w.app.ctx)).toBe(1);
        expect(logged.join()).toMatch(/not signing the chain of acme/);
        const log = (await w.ok("listActivity")).activity;
        expect(log.find((a: Answer) => a.action === "checkpoint.refused")).toMatchObject({
            actor: "server",
            subject: "acme",
        });
        expect(checkpointCount(w)).toBe((before ?? 0) + 2);
    });

    it("refuses to sign events that no signed checkpoint comes before", async () => {
        // Tenants made before there was a signing key, or signed with another key since.
        const w = world({ settings: { signingKey: null } });
        await w.ok("createTenant", { id: "acme" });
        await w.ok("createTenant", { id: "empty" });
        await w.record("acme", [event(1), event(2)]);
        w.app.ctx.settings.signingKey = KEY;
        const r = await w.call(OPERATOR, "createCheckpoint", { tenant: "acme" });
        expect(r.status).toBe(409);
        expect(r.data.error).toMatch(
            /has events \(up to seq 2\) and no checkpoint signed with this key/,
        );
        // An empty chain has nothing to vouch for, so it can still be signed.
        expect(checkpointAll(w.app.ctx)).toBe(1);
        w.app.ctx.settings.signingKey = privateKeyFrom(newSigningKey().seed);
        await w.record("empty", [event(1)]);
        expect((await w.call(OPERATOR, "createCheckpoint", { tenant: "empty" })).status).toBe(409);
    });

    it("checks a chain online without signing it, and reports what no checkpoint covers", async () => {
        const w = await seeded();
        await w.ok("createCheckpoint", { tenant: "acme" });
        await w.record("acme", [event(6), event(7)]);
        const before = checkpointCount(w);
        const { report } = await w.ok("verifyTenant", { tenant: "acme" });
        expect(checkpointCount(w)).toBe(before);
        expect(report).toMatchObject({ ok: true, signedSeq: 5, lastSeq: 7 });
        expect(report.notes.join()).toMatch(/after seq 5 \(seq 6–7\) are not authenticated/);
        tamper(w, "acme", 6);
        const broken = (await w.ok("verifyTenant", { tenant: "acme" })).report;
        expect(broken.ok).toBe(false);
        expect(broken.problems.join()).toMatch(/seq 6 .* was changed/);
        expect(checkpointCount(w)).toBe(before);
    });

    it("finds a changed event", async () => {
        const w = await seeded();
        const lines = await bundle(w, "acme");
        const e = events(lines)[2];
        e.metadata = { n: 999 };
        const report = check(lines);
        expect(report.ok).toBe(false);
        expect(report.problems.join()).toMatch(/seq 3 .* was changed/);
        // Recomputing that event's hash to hide the change breaks the link to the next one.
        e.hash = eventHash(e);
        expect(check(lines).problems.join()).toMatch(/seq 4 .* does not link/);
    });

    it("finds reordered, repeated and missing events", async () => {
        const w = await seeded();
        const lines = events(await bundle(w, "acme"));
        const swapped = [lines[0], lines[2], lines[1], lines[3], lines[4]];
        expect(check(swapped).problems.join()).toMatch(/out of order/);
        expect(check([...lines.slice(0, 3), lines[2], ...lines.slice(3)]).ok).toBe(false);
        expect(check([...lines.slice(0, 2), ...lines.slice(3)]).problems.join()).toMatch(/missing/);
        expect(check(lines.slice(1)).problems.join()).toMatch(/seq 1–1 are missing/);
    });

    it("detects events cut off the end only with a checkpoint for a later position", async () => {
        const w = await seeded();
        const { checkpoint } = await w.ok("createCheckpoint", { tenant: "acme" });
        // Cut events 4 and 5, and the checkpoint that signed them, keeping the tenant's first one.
        const truncated = (await bundle(w, "acme")).filter((l) => l.seq <= 3);
        // A shorter chain is still a consistent chain; its events are just not authenticated.
        const blind = check(truncated);
        expect(blind).toMatchObject({ ok: true, signedSeq: 0 });
        expect(blind.notes.join()).toMatch(/after seq 0 \(seq 1–3\) are not authenticated/);
        // With the checkpoint the customer kept, it is caught.
        const caught = check(truncated, [checkpoint]);
        expect(caught.ok).toBe(false);
        expect(caught.problems.join()).toMatch(/past the last event .*removed from the end/);
    });

    it("refuses forged and foreign checkpoints, and a rewritten chain under a kept checkpoint", async () => {
        const w = await seeded();
        const { checkpoint } = await w.ok("createCheckpoint", { tenant: "acme" });
        const forged = { ...checkpoint, seq: 3 };
        expect(check([], [forged]).problems.join()).toMatch(/bad signature/);
        const other = (await import("../src/core/signing.ts")).newSigningKey();
        const otherKey = (await import("../src/core/signing.ts")).publicKeyFrom(other.publicKey);
        expect(check(await bundle(w, "acme"), [], otherKey).problems.join()).toMatch(
            /signed by another key/,
        );
        // Rewrite the whole chain consistently from event 2: hashes all recomputed.
        const lines = events(await bundle(w, "acme"));
        let prev = lines[0].hash;
        for (const e of lines.slice(1)) {
            e.metadata = { rewritten: true };
            e.prev_hash = prev;
            e.hash = eventHash(e);
            prev = e.hash;
        }
        // It links, but nothing signed vouches for it; the checkpoint kept earlier shows the rewrite.
        expect(check(lines).problems.join()).toMatch(/no checkpoint with a valid signature/);
        expect(check(lines, [checkpoint]).problems.join()).toMatch(/does not match .*rewritten/);
    });

    it("checks a bundle offline with `auditkeep verify`, exiting 1 on any problem", async () => {
        const w = await seeded();
        const { checkpoint } = await w.ok("createCheckpoint", { tenant: "acme" });
        const lines = await bundle(w, "acme");
        const file = join(w.dir, "bundle.jsonl");
        writeFileSync(file, `${lines.map((l) => JSON.stringify(l)).join("\n")}\n`);
        const kept = join(w.dir, "checkpoint.json");
        writeFileSync(kept, JSON.stringify({ checkpoint }, null, 2));
        const run = async (...args: string[]) => {
            const io = { out: "", err: "" };
            const code = await main(["verify", ...args], {
                env: {},
                out: (t) => (io.out += t),
                err: (t) => (io.err += t),
            });
            return { code, ...io };
        };
        const good = await run(file, "--public-key", SIGNING.publicKey, "--checkpoint", kept);
        expect(good.code).toBe(0);
        expect(good.out).toMatch(
            /^OK: 5 events \(seq 1–5\) of acme are intact; 2 checkpoint\(s\) matched, signed through seq 5\./,
        );
        const cut = join(w.dir, "cut.jsonl");
        writeFileSync(
            cut,
            `${lines
                .filter((l) => l.seq !== 5)
                .map((l) => JSON.stringify(l))
                .join("\n")}\n`,
        );
        const bad = await run(cut, "--public-key", SIGNING.publicKey, "--checkpoint", kept);
        expect(bad.code).toBe(1);
        expect(bad.out).toMatch(/FAILED/);
        expect(
            (await run(cut, "--public-key", SIGNING.publicKey, "--checkpoint", kept, "--json")).out,
        ).toContain('"ok": false');
        // The cut also removed the checkpoints at seq 5: without the kept one, the cut doesn't
        // show, and the command says that nothing after the tenant's first checkpoint is signed.
        const blind = await run(cut, "--public-key", SIGNING.publicKey);
        expect(blind.code).toBe(0);
        expect(blind.out).toMatch(
            /signed through seq 0\.\n {2}note: Events after seq 0 \(seq 1–4\) are not authenticated/,
        );
        // With no checkpoint at all, a chain that links is not enough.
        const bare = join(w.dir, "bare.jsonl");
        writeFileSync(
            bare,
            `${events(lines)
                .map((l) => JSON.stringify(l))
                .join("\n")}\n`,
        );
        const unvouched = await run(bare, "--public-key", SIGNING.publicKey);
        expect(unvouched.code).toBe(1);
        expect(unvouched.out).toMatch(/whole chain could have been rewritten/);
        expect((await run(join(w.dir, "missing.jsonl"))).code).toBe(2);
        // Without the key a forged checkpoint would pass: skipping it must be asked for.
        expect((await run(file)).code).toBe(2);
        const unsigned = await run(file, "--unsigned");
        expect(unsigned.code).toBe(0);
        expect(unsigned.out).toContain("(signatures not checked)");
        expect((await run(file, "--public-key", "not-a-key")).code).toBe(2);
    });

    it("makes periodic checkpoints only for chains that moved", async () => {
        const w = await seeded(2);
        // A new tenant's empty chain is signed when it is created, so only acme has moved.
        await w.ok("createTenant", { id: "idle" });
        expect(checkpointAll(w.app.ctx)).toBe(1);
        expect(checkpointAll(w.app.ctx)).toBe(0);
        await w.record("acme", [event(3)]);
        expect(checkpointAll(w.app.ctx)).toBe(1);
        const none = world({ settings: { signingKey: null } });
        await none.ok("createTenant", { id: "acme" });
        expect(checkpointAll(none.app.ctx)).toBe(0);
        expect((await none.call(OPERATOR, "createCheckpoint", { tenant: "acme" })).status).toBe(
            503,
        );
    });
});

describe("retention and deletion", () => {
    it("deletes old events and leaves a chain that still verifies from a signed tombstone", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme", retentionDays: 30 });
        await w.record("acme", [event(1), event(2)]);
        const { checkpoint: early } = await w.ok("createCheckpoint", { tenant: "acme" });
        w.now.ms += 20 * DAY;
        await w.record("acme", [event(3)]);
        w.now.ms += 15 * DAY;
        const r = await w.ok("applyRetention");
        expect(r.deleted).toEqual([{ tenant: "acme", deleted: 2, throughSeq: 2 }]);
        const lines = await bundle(w, "acme");
        expect(events(lines).map((e) => e.seq)).toEqual([3]);
        const tomb = lines.find((l) => l.type === "tombstone");
        expect(tomb).toMatchObject({ deleted_from_seq: 1, deleted_through_seq: 2, first_seq: 3 });
        const report = check(lines, [early]);
        expect(report.ok).toBe(true);
        expect(report.notes.join()).toMatch(/older than the oldest event/);
        // Without the tombstone, the gap at the start shows.
        expect(check(withoutCheckpoints(lines)).problems.join()).toMatch(/seq 1–2 are missing/);
        // Nothing more to delete: no second tombstone.
        expect((await w.ok("applyRetention")).deleted).toEqual([]);
        expect((await w.ok("getTenant", { tenant: "acme" })).tenant.chain.firstSeq).toBe(3);
    });

    it("keeps every event of a chain that doesn't link to its last checkpoint, and says so", async () => {
        const w = world();
        for (const id of ["acme", "other"]) {
            await w.ok("createTenant", { id, retentionDays: 1 });
            await w.record(id, [event(1), event(2)]);
        }
        tamper(w, "acme", 2);
        w.now.ms += 2 * DAY;
        const r = await w.ok("applyRetention");
        expect(r.deleted).toEqual([{ tenant: "other", deleted: 2, throughSeq: 2 }]);
        expect(r.refused).toEqual([
            { tenant: "acme", error: expect.stringMatching(/event seq 2 does not link/) },
        ]);
        const left = w.app.db.get<{ n: number }>(
            "SELECT COUNT(*) AS n FROM events WHERE tenant = 'acme'",
        );
        expect(left?.n).toBe(2);
    });

    it("deletes nothing under legal hold, and refuses to delete a tenant on hold", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme", retentionDays: 1 });
        await w.record("acme", [event(1)]);
        await w.ok("updateTenant", { tenant: "acme", legalHold: true });
        w.now.ms += 10 * DAY;
        expect((await w.ok("applyRetention")).deleted).toEqual([]);
        const r = await w.call(OPERATOR, "deleteTenant", { tenant: "acme", confirm: "acme" });
        expect(r.status).toBe(403);
        await w.ok("updateTenant", { tenant: "acme", legalHold: false });
        expect((await w.ok("applyRetention")).deleted[0].deleted).toBe(1);
    });

    it("keeps events a stream has not delivered yet", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme", retentionDays: 1 });
        await w.record("acme", [event(1), event(2)]);
        await w.ok("createStream", {
            tenant: "acme",
            name: "siem",
            type: "webhook",
            config: { secret: HOOK_SECRET, url: "https://hooks.example.com/audit" },
        });
        w.now.ms += 2 * DAY;
        expect((await w.ok("applyRetention")).deleted).toEqual([]);
        w.app.db.run("UPDATE streams SET cursor_seq = 1");
        expect((await w.ok("applyRetention")).deleted[0].throughSeq).toBe(1);
    });

    it("really deletes: nothing of a deleted tenant's events stays in the database files", async () => {
        const w = world();
        const marker = "ERASE-ME-7f3a9c";
        await w.ok("createTenant", { id: "acme", retentionDays: 1 });
        await w.ok("createTenant", { id: "gone" });
        await w.record("acme", [event(1, { metadata: { secret: `${marker}-retention` } })]);
        await w.record("gone", [
            event(1, { actor: { id: `${marker}-tenant` }, metadata: { note: `${marker}-tenant` } }),
        ]);
        await w.ok("createKey", { tenant: "gone", scopes: "events:write", label: "k" });
        const files = () =>
            ["", "-wal", "-shm"]
                .map((s) => join(w.dir, `auditkeep.db${s}`))
                .filter(existsSync)
                .map((f) => readFileSync(f).toString("latin1"))
                .join("");
        expect(files()).toContain(marker);
        await expect(w.ok("deleteTenant", { tenant: "gone", confirm: "nope" })).rejects.toThrow(
            /confirm/,
        );
        const r = await w.ok("deleteTenant", { tenant: "gone", confirm: "gone" });
        expect(r).toEqual({ deleted: "gone", events: 1 });
        w.now.ms += 2 * DAY;
        await w.ok("applyRetention");
        expect(files()).not.toContain(marker);
        expect(w.app.db.get("SELECT 1 FROM api_keys WHERE tenant = 'gone'")).toBeUndefined();
        expect((await w.call(OPERATOR, "searchEvents", { tenant: "gone" })).status).toBe(404);
        const log = (await w.ok("listActivity")).activity.map((a: { action: string }) => a.action);
        expect(log).toContain("tenant.delete");
        expect(log).toContain("retention.delete");
    });
});

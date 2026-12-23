import { describe, expect, it } from "vitest";
import { MAX_BATCH } from "../src/core/events.ts";
import { event, OPERATOR, world } from "./helpers.ts";

describe("recording events", () => {
    it("records a batch with chain positions and hashes, and reads them back", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme", name: "Acme Inc." });
        const r = await w.record("acme", [
            event(1),
            event(2, { target: { id: "doc_9", type: "document" } }),
        ]);
        expect(r.events.map((e: { seq: number }) => e.seq)).toEqual([1, 2]);
        expect(r.events[0].id).toMatch(/^evt_[0-9a-z]{26}$/);
        const page = await w.ok("searchEvents", { tenant: "acme" });
        expect(page.events.map((e: { seq: number }) => e.seq)).toEqual([2, 1]);
        const [second, first] = page.events;
        expect(second.prev_hash).toBe(first.hash);
        expect(first.prev_hash).toBe("0".repeat(64));
        expect(second.target).toEqual({ id: "doc_9", type: "document" });
        expect(first.occurred_at).toBe(first.received_at);
        expect(first.context).toEqual({ ip: "203.0.113.5", user_agent: "test" });
    });

    it("refuses a whole batch when any event is invalid, naming it", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const bad: [unknown, RegExp][] = [
            [{ ...event(1), action: "Not An Action" }, /events\[1\]\.action/],
            [{ ...event(1), actor: { name: "no id" } }, /events\[1\]\.actor\.id is required/],
            [{ ...event(1), actor: "alice" }, /actor must be an object/],
            [{ ...event(1), extra: true }, /has no field extra/],
            [{ ...event(1), actor: { id: "a", role: "x" } }, /actor has no field role/],
            [{ ...event(1), context: { ip: "not-an-ip" } }, /context\.ip must be an IP address/],
            [{ ...event(1), occurred_at: "yesterday" }, /occurred_at must be an ISO 8601 time/],
            [{ ...event(1), occurred_at: "2026-06-01T12:00:00" }, /with a time zone/],
            [{ ...event(1), occurred_at: "2026-06-02T12:00:00Z" }, /too far in the future/],
            [{ ...event(1), metadata: [1, 2] }, /metadata must be an object/],
            [{ ...event(1), actor: { id: "a\u0000b" } }, /control characters/],
            [{ ...event(1), metadata: { big: "x".repeat(17_000) } }, /larger than 16384 bytes/],
            [
                {
                    ...event(1),
                    metadata: { a: { b: { c: { d: { e: { f: { g: { h: {} } } } } } } } },
                },
                /nested more than 8/,
            ],
        ];
        for (const [e, message] of bad) {
            const r = await w.call(OPERATOR, "recordEvents", {
                tenant: "acme",
                events: [event(0), e],
            });
            expect(r.status, JSON.stringify(e)).toBe(400);
            expect(r.data.error).toMatch(message);
        }
        expect((await w.ok("searchEvents", { tenant: "acme" })).events).toHaveLength(0);
    });

    it("limits batch size and refuses unknown tenants", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const tooMany = Array.from({ length: MAX_BATCH + 1 }, (_, i) => event(i));
        expect(
            (await w.call(OPERATOR, "recordEvents", { tenant: "acme", events: tooMany })).status,
        ).toBe(400);
        expect(
            (await w.call(OPERATOR, "recordEvents", { tenant: "acme", events: [] })).status,
        ).toBe(400);
        expect(
            (await w.call(OPERATOR, "recordEvents", { tenant: "nope", events: [event(1)] })).status,
        ).toBe(404);
        expect(
            (await w.ok("recordEvents", { tenant: "acme", events: tooMany.slice(1) })).events,
        ).toHaveLength(MAX_BATCH);
    });

    it("refuses request bodies over 1 MB before reading them whole", async () => {
        const { readBody, BodyTooLarge } = await import("../src/node.ts");
        async function* chunks() {
            for (let i = 0; i < 20; i++) yield Buffer.alloc(64 * 1024);
        }
        await expect(readBody(chunks())).rejects.toBeInstanceOf(BodyTooLarge);
    });

    it("records an event once per idempotency key, and refuses the key for a different event", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const once = { ...event(1), idempotency_key: "signin-1" };
        const first = await w.record("acme", [once]);
        w.now.ms += 60_000;
        const again = await w.record("acme", [once, { ...event(2), idempotency_key: "signin-2" }]);
        expect(again.events[0]).toEqual({ ...first.events[0], duplicate: true });
        expect(again.events[1].seq).toBe(2);
        const differs = await w.call(OPERATOR, "recordEvents", {
            tenant: "acme",
            events: [{ ...event(9), idempotency_key: "signin-1" }],
        });
        expect(differs.status).toBe(409);
        // Inside one batch too.
        const inBatch = await w.record("acme", [
            { ...event(3), idempotency_key: "k3" },
            { ...event(3), idempotency_key: "k3" },
        ]);
        expect(inBatch.events.map((e: { duplicate: boolean }) => e.duplicate)).toEqual([
            false,
            true,
        ]);
        expect((await w.ok("searchEvents", { tenant: "acme" })).events).toHaveLength(3);
        // Keys are per tenant.
        await w.ok("createTenant", { id: "globex" });
        expect((await w.record("globex", [once])).events[0].duplicate).toBe(false);
    });

    it("checks events against their action's schema, and refuses unknown actions in strict mode", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        await w.ok("putSchema", {
            action: "invoice.paid",
            schema: {
                target: "required",
                metadata: { amount: "integer", note: "string?" },
                additionalMetadata: false,
            },
        });
        const paid = (metadata: unknown, target: unknown = { id: "inv_1" }) => ({
            action: "invoice.paid",
            actor: { id: "u1" },
            target,
            metadata,
        });
        const fails = async (e: unknown, message: RegExp) => {
            const r = await w.call(OPERATOR, "recordEvents", { tenant: "acme", events: [e] });
            expect(r.status).toBe(400);
            expect(r.data.error).toMatch(message);
        };
        await fails(paid({}), /metadata\.amount is required/);
        await fails(paid({ amount: 1.5 }), /must be an integer/);
        await fails(
            paid({ amount: 1, extra: 1 }),
            /metadata\.extra is not in this action's schema/,
        );
        await fails(paid({ amount: 1 }, null), /target is required/);
        await w.record("acme", [paid({ amount: 100, note: "ok" })]);
        await expect(
            w.ok("putSchema", { action: "x.y", schema: { metadata: { a: "date" } } }),
        ).rejects.toThrow(/must be one of/);
        expect((await w.ok("listSchemas")).schemas).toHaveLength(1);

        const strict = world({ settings: { strictActions: true } });
        await strict.ok("createTenant", { id: "acme" });
        const r = await strict.call(OPERATOR, "recordEvents", {
            tenant: "acme",
            events: [event(1)],
        });
        expect(r.status).toBe(400);
        expect(r.data.error).toMatch(/has no schema/);
    });

    it("searches by actor, action prefix, target and dates, a page at a time", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        await w.record("acme", [
            { ...event(1), occurred_at: "2026-05-01T10:00:00Z" },
            {
                ...event(2),
                action: "user.invited",
                target: { id: "user_9" },
                occurred_at: "2026-05-02T10:00:00Z",
            },
            { ...event(1), action: "invoice.paid", occurred_at: "2026-05-03T10:00:00Z" },
        ]);
        const ids = async (p: Record<string, unknown>) =>
            (await w.ok("searchEvents", { tenant: "acme", ...p })).events.map(
                (e: { seq: number }) => e.seq,
            );
        expect(await ids({ actor: "user_1" })).toEqual([3, 1]);
        expect(await ids({ action: "user.*" })).toEqual([2, 1]);
        expect(await ids({ action: "user" })).toEqual([]);
        expect(await ids({ target: "user_9" })).toEqual([2]);
        expect(await ids({ from: "2026-05-02", to: "2026-05-02" })).toEqual([2]);
        expect(await ids({ from: "2026-05-02T12:00:00Z" })).toEqual([3]);
        const first = await w.ok("searchEvents", { tenant: "acme", limit: 2 });
        expect(first.next).toBe(2);
        expect(await ids({ before: first.next })).toEqual([1]);
        expect(
            (await w.call(OPERATOR, "searchEvents", { tenant: "acme", from: "soon" })).status,
        ).toBe(400);
    });

    it("searches by a metadata field, nested or not, as text, number or boolean", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        await w.record("acme", [
            event(1, {
                metadata: { plan: "pro", seats: 5, trial: true, billing: { tier: "gold" } },
            }),
            event(2, { metadata: { plan: "free", seats: 50, note: 'say "hi"', "with-dash": "x" } }),
            event(3, { metadata: {} }),
        ]);
        const seqs = async (metadata: string, extra: Record<string, unknown> = {}) =>
            (await w.ok("searchEvents", { tenant: "acme", metadata, ...extra })).events.map(
                (e: { seq: number }) => e.seq,
            );
        expect(await seqs("plan=pro")).toEqual([1]);
        expect(await seqs("plan=Pro")).toEqual([]);
        expect(await seqs("seats=5")).toEqual([1]);
        expect(await seqs("seats=50")).toEqual([2]);
        expect(await seqs("trial=true")).toEqual([1]);
        expect(await seqs("billing.tier=gold")).toEqual([1]);
        expect(await seqs('note=say "hi"')).toEqual([2]);
        expect(await seqs("with-dash=x")).toEqual([2]);
        expect(await seqs("plan=pro", { actor: "user_2" })).toEqual([]);
        expect(await seqs("missing=")).toEqual([]);
        for (const bad of ["plan", "=pro", 'pl"an=pro', "a..b=1", "$.x=1", "plan pro=1"]) {
            const r = await w.call(OPERATOR, "searchEvents", { tenant: "acme", metadata: bad });
            expect(r.status, bad).toBe(400);
            expect(r.data.error).toMatch(/metadata must be key=value/);
        }
        const csv = await w.app.api.call(OPERATOR, "local", "exportEvents", {
            tenant: "acme",
            metadata: "plan=free",
        });
        const lines = [...(csv.file?.chunks ?? [])].join("").trim().split("\r\n");
        expect(lines).toHaveLength(2);
        expect(lines[1]).toContain("user_2");
    });

    it("keeps events append-only in the database itself", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        await w.record("acme", [event(1)]);
        expect(() => w.app.db.run("UPDATE events SET action = 'x'")).toThrow(/append-only/);
        expect(() => w.app.db.run("DELETE FROM events")).toThrow(/deleted only by retention/);
        expect(() => w.app.db.run("DELETE FROM activity")).toThrow(/append-only/);
    });

    it("runs changes as dry runs on request", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const r = await w.ok("recordEvents", { tenant: "acme", events: [event(1)], dryRun: true });
        expect(r.dryRun).toBe(true);
        expect(r.result.events[0].seq).toBe(1);
        expect((await w.ok("searchEvents", { tenant: "acme" })).events).toHaveLength(0);
    });
});

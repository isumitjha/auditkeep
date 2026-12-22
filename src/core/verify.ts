import type { KeyObject } from "node:crypto";
import { canonical, GENESIS, sha256Hex } from "./canonical.ts";
import { checkSignature, keyId } from "./signing.ts";

// Checks a tenant's exported events against their hash chain and against signed checkpoints.
// The same code runs on the server (GET .../verify) and offline (`auditkeep verify`).
//
// What passing proves: every event in the export is byte-for-byte what was recorded, they are
// in the order they were recorded, and none is missing between the first and the last. Each
// checkpoint that matches proves the chain up to its position is the one that was signed then.
// Events removed from the end leave a shorter chain that is still consistent: only a checkpoint
// for a later position (one you kept, or one in the export) reveals that. With a public key, at
// least one signed checkpoint has to vouch for the export: a chain nothing signed could have
// been rewritten from its first event, and still link. Events after the newest signed position
// are reported as not authenticated.

export interface ChainEvent {
    v: number;
    id: string;
    tenant: string;
    seq: number;
    prev_hash: string;
    hash: string;
    [key: string]: unknown;
}

export interface Checkpoint {
    type: "checkpoint" | "tombstone";
    v: number;
    tenant: string;
    /** The newest event when it was made (0 for none) and that event's hash. */
    seq: number;
    hash: string;
    /** The oldest event still kept and the hash it links back to. */
    first_seq: number;
    first_prev_hash: string;
    created_at: string;
    key_id: string;
    signature: string;
    [key: string]: unknown;
}

export const eventHash = (e: Record<string, unknown>) => {
    const { hash: _hash, ...body } = e;
    return sha256Hex(canonical(body));
};

export function isCheckpoint(x: unknown): x is Checkpoint {
    const r = x as Record<string, unknown> | null;
    return (
        typeof r === "object" &&
        r !== null &&
        (r.type === "checkpoint" || r.type === "tombstone") &&
        typeof r.seq === "number" &&
        typeof r.hash === "string" &&
        typeof r.first_seq === "number" &&
        typeof r.first_prev_hash === "string"
    );
}

export function isChainEvent(x: unknown): x is ChainEvent {
    const r = x as Record<string, unknown> | null;
    return (
        typeof r === "object" &&
        r !== null &&
        !("type" in r) &&
        typeof r.seq === "number" &&
        typeof r.hash === "string" &&
        typeof r.prev_hash === "string" &&
        typeof r.tenant === "string"
    );
}

export interface VerifyReport {
    ok: boolean;
    tenant: string | null;
    events: number;
    firstSeq: number | null;
    lastSeq: number | null;
    head: string | null;
    checkpointsMatched: number;
    /** With a key: the newest position a valid signature vouches for (0: an empty chain). */
    signedSeq: number | null;
    problems: string[];
    notes: string[];
}

const MAX_PROBLEMS = 50;

/** Feed checkpoints first (constructor), then events in export order, then call finish(). */
export class ChainVerifier {
    private readonly checkpoints: Checkpoint[] = [];
    private readonly wanted = new Map<number, string>();
    private readonly seen = new Map<number, string>();
    private tenant: string | null = null;
    private count = 0;
    private first: ChainEvent | null = null;
    private last: ChainEvent | null = null;
    private matched = 0;
    private readonly signaturesChecked: boolean;
    readonly problems: string[] = [];
    readonly notes: string[] = [];

    constructor(checkpoints: Checkpoint[], key: KeyObject | null) {
        this.signaturesChecked = key !== null;
        if (key === null && checkpoints.length > 0)
            this.notes.push(
                "Checkpoint signatures were not checked: give the server's public key to check them.",
            );
        for (const cp of checkpoints) {
            const where = `${cp.type} at seq ${cp.seq} (${cp.created_at})`;
            if (key !== null) {
                if (cp.key_id !== keyId(key)) {
                    this.problem(
                        `${where} is signed by another key (${cp.key_id}); it can't be trusted`,
                    );
                    continue;
                }
                if (!checkSignature(key, cp)) {
                    this.problem(`${where} has a bad signature: it was changed after signing`);
                    continue;
                }
            }
            this.useTenant(cp.tenant, where);
            this.checkpoints.push(cp);
            if (cp.seq > 0) this.wanted.set(cp.seq, cp.hash);
        }
    }

    private problem(text: string): void {
        if (this.problems.length < MAX_PROBLEMS) this.problems.push(text);
        else if (this.problems.length === MAX_PROBLEMS) this.problems.push("…and more problems");
    }

    private useTenant(tenant: string, where: string): void {
        if (this.tenant === null) this.tenant = tenant;
        else if (tenant !== this.tenant)
            this.problem(`${where} belongs to tenant ${tenant}, not ${this.tenant}`);
    }

    add(e: ChainEvent): void {
        const where = `event seq ${e.seq} (${e.id})`;
        this.useTenant(e.tenant, where);
        this.count++;
        if (eventHash(e) !== e.hash)
            this.problem(`${where} was changed: its contents no longer match its hash`);
        if (this.last === null) {
            this.first = e;
        } else {
            if (e.seq !== this.last.seq + 1)
                this.problem(
                    `${where} follows seq ${this.last.seq}: events are missing, repeated or out of order`,
                );
            if (e.prev_hash !== this.last.hash)
                this.problem(`${where} does not link to the event before it`);
        }
        if (this.wanted.has(e.seq)) this.seen.set(e.seq, e.hash);
        this.last = e;
    }

    finish(): VerifyReport {
        // Where the chain should start: seq 1, or where a signed record says older events were deleted.
        let start = { seq: 1, prev: GENESIS, by: "the start of the chain" };
        for (const cp of this.checkpoints)
            if (cp.first_seq > start.seq)
                start = {
                    seq: cp.first_seq,
                    prev: cp.first_prev_hash,
                    by: `the ${cp.type} of ${cp.created_at}`,
                };
        const first = this.first;
        const last = this.last;
        if (first !== null) {
            if (first.seq > start.seq)
                this.problem(
                    `events seq ${start.seq}–${first.seq - 1} are missing, and no signed tombstone records their deletion`,
                );
            else if (first.seq === start.seq && first.prev_hash !== start.prev)
                this.problem(
                    `the first event (seq ${first.seq}) does not link to ${start.by}: events before it were changed or replaced`,
                );
            else if (first.seq < start.seq)
                this.notes.push(
                    `The export still holds events before seq ${start.seq}, which ${start.by} says were deleted.`,
                );
        }
        const lastSeq = last?.seq ?? (first === null ? start.seq - 1 : 0);
        let signed: number | null = null;
        for (const cp of this.checkpoints) {
            const where = `the ${cp.type} of ${cp.created_at} (seq ${cp.seq})`;
            if (cp.seq > lastSeq) {
                this.problem(
                    `${where} is past the last event in the export (seq ${lastSeq}): events were removed from the end`,
                );
            } else if (first !== null && cp.seq >= first.seq) {
                if (this.seen.get(cp.seq) !== cp.hash)
                    this.problem(
                        `${where} does not match the event at that position: the chain was rewritten`,
                    );
                else {
                    this.matched++;
                    signed = Math.max(signed ?? 0, cp.seq);
                }
            } else if (cp.seq === 0 || cp.first_seq === cp.seq + 1) {
                // Signed when the chain held no events: it vouches for where the chain starts.
                signed = Math.max(signed ?? 0, cp.seq);
            } else {
                this.notes.push(
                    `${where} is older than the oldest event in the export; not compared.`,
                );
            }
        }
        const signedSeq = this.signaturesChecked ? signed : null;
        if (this.signaturesChecked && signedSeq === null) {
            this.problem(
                "no checkpoint with a valid signature vouches for these events (or for an empty chain)",
            );
            this.notes.push(
                "Without a signed checkpoint the whole chain could have been rewritten: a chain that links proves only that it is consistent.",
            );
        } else if (!this.signaturesChecked && this.checkpoints.length === 0) {
            this.notes.push(
                "No checkpoint was given: without one the whole chain could have been rewritten, and events removed from the end can't be detected.",
            );
        }
        if (signedSeq !== null && last !== null && last.seq > signedSeq)
            this.notes.push(
                `Events after seq ${signedSeq} (seq ${Math.max(signedSeq + 1, first?.seq ?? 0)}–${last.seq}) are not authenticated: no signed checkpoint covers them yet, so they could have been changed or added since.`,
            );
        return {
            ok: this.problems.length === 0,
            tenant: this.tenant,
            events: this.count,
            firstSeq: first?.seq ?? null,
            lastSeq: last?.seq ?? null,
            head: last?.hash ?? null,
            checkpointsMatched: this.matched,
            signedSeq,
            problems: this.problems,
            notes: this.notes,
        };
    }
}

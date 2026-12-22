import { createHash } from "node:crypto";

// The one way an event or a checkpoint becomes bytes before it is hashed or signed: JSON with
// object keys sorted at every level and no whitespace. Parsing the output and writing it again
// gives the same text, so an exported line can be checked against its hash anywhere.

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export function canonical(value: unknown): string {
    if (value === null || typeof value === "boolean" || typeof value === "string")
        return JSON.stringify(value);
    if (typeof value === "number") {
        if (!Number.isFinite(value)) throw new Error("numbers must be finite");
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
    if (typeof value === "object") {
        const keys = Object.keys(value).sort();
        const record = value as Record<string, unknown>;
        return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(record[k])}`).join(",")}}`;
    }
    throw new Error(`can't hash a ${typeof value}`);
}

export const sha256Hex = (text: string) => createHash("sha256").update(text).digest("hex");

/** The previous hash of a tenant's first event. */
export const GENESIS = "0".repeat(64);
